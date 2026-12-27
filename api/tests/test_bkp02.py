# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-02: GET /cluster/backup-copies (app/backupcopies.py) over the mock PBS: the contract, every state of a copy, every
sync option, and everything that can be unreadable."""
from __future__ import annotations

import copy
import json
import logging
from dataclasses import replace
from pathlib import Path

import certifi
import httpx
import pytest

from app import backupcopies as bc
from app.config import ConfigError
from app.main import create_app
from app.site import BackupServer
from tests import pbsmock, pvemock
from tests.pbsmock import DAY, HOUR, NOW, Pbs, run, snap, sync

URL = "/api/v1/cluster/backup-copies"
EXAMPLE = json.loads((Path(__file__).resolve().parents[2] / "fixtures/bkp02-contract.example.json").read_text())
MAIN, COPY = "pbs-a/vault", "pbs-a/copy-s3"
P = 1794942000  # the newest backup of guest 205, before the sync that started at 1794969000
STORAGES = [{"storage": s, "type": "pbs", "server": "10.30.0.44", "datastore": "vault", "content": "backup", "username": "backup@pbs!acme-lab"}
            for s in ("backup-a-enc", "backup-a")] + [{"storage": "local", "type": "dir", "path": "/var/lib/vz", "content": "backup"}]


@pytest.fixture
def world(settings, make, upstream, clock, tmp_path):
    """world(): the answer's data. world.pbs, .storages, .guests and .servers can be changed before."""
    class World:
        def __init__(self):
            self.pbs, self.storages = Pbs(), copy.deepcopy(STORAGES)
            self.guests = [{"type": "qemu", "vmid": g["vmid"], "node": "node1", "name": f"vm{g['vmid']}"} for g in EXAMPLE["guests"]]
            token = tmp_path / "pbs-token"
            token.write_text(pbsmock.SECRET)
            self.servers = [BackupServer(id="pbs-a", name="Backup server A", endpoint="https://10.20.0.44:8007", host="10.20.0.44", port=8007,
                                         tls_name="pbs-a.acme.example", cert=certifi.where(), token_id=pbsmock.TOKEN_ID,
                                         token_file=str(token), addresses=("10.30.0.44",), labels={"copy-s3": "Offsite"})]
            self.client = None
            upstream.override = lambda path, params: {"/storage": (200, {"data": self.storages}),
                                                      "/cluster/resources": (200, {"data": self.guests})}.get(path)
            upstream.router.route(host="10.20.0.44", port=8007).mock(side_effect=lambda r: self.pbs.handler(r))
            clock.t = NOW - 1_791_187_200.0

        def add_server(self, pbs: Pbs, **over) -> None:
            self.servers.append(replace(self.servers[0], **{"id": "pbs-b", "name": "Backup server B", "endpoint": "https://10.20.0.45:8007",
                                                            "host": "10.20.0.45", "addresses": (), "labels": {}, **over}))
            upstream.router.route(host="10.20.0.45", port=8007).mock(side_effect=pbs.handler)

        def get(self, **kw):
            if self.client is None:
                self.client = make(with_settings=replace(settings, site=replace(settings.site, backup_servers=tuple(self.servers))), **kw)
            return self.client.get(URL)

        def __call__(self) -> dict:
            r = self.get()
            assert r.status_code == 200, r.text
            return r.json()["data"]

        def later(self, seconds: float) -> None:
            clock.t += seconds
    return World()


def copies(d: dict, vmid: int = 205) -> dict:
    return {c["location"]: c for c in next(g for g in d["guests"] if g["vmid"] == vmid)["copies"]}


def state(d: dict, vmid: int = 205, where: str = COPY) -> tuple:
    c = copies(d, vmid)[where]
    return c["state"], c["behind"], c["why"]


def without_newest(w, vmid: int = 205) -> None:
    """The copy lacks the guest's newest backup."""
    rows = w.pbs.snapshots[("copy-s3", "")]
    rows.remove(max((r for r in rows if r["backup-id"] == str(vmid)), key=lambda r: r["backup-time"]))


# ---- the contract ----

def shape(v):
    """The keys and the kinds of value, with the kinds a list's entries have together."""
    if isinstance(v, dict):
        return {k: shape(x) for k, x in v.items()}
    if isinstance(v, list):
        return [json.loads(s) for s in sorted({json.dumps(shape(x), sort_keys=True) for x in v})]
    return type(v).__name__


def test_the_mock_gives_exactly_the_contracts_example(world):
    d = world()
    assert shape(d) == shape(EXAMPLE)
    assert d == EXAMPLE


def test_the_envelope_and_the_clusters_own_path(world):
    r = world.get().json()
    assert set(r) == {"data", "fetched_at", "stale"} and r["stale"] is False and r["fetched_at"] == NOW
    assert world.client.get("/api/v1/clusters/acme-lab/cluster/backup-copies").json() == r


@pytest.mark.parametrize("role,status", [("viewer", 200), ("admin", 200), (None, 401)])
def test_any_signed_in_role(world, role, status):
    assert world.get(role=role).status_code == status


def test_only_reads_and_each_list_once(world):
    world()
    paths = world.pbs.paths()
    assert sorted(paths) == ["/access/permissions?path=%2Fdatastore%2Fcopy-s3", "/access/permissions?path=%2Fdatastore%2Fvault",
                             "/admin/datastore/copy-s3/snapshots", "/admin/datastore/vault/snapshots", "/admin/gc", "/admin/prune",
                             "/admin/sync?sync-direction=all", "/admin/verify", "/status/datastore-usage", "/version"]
    world()
    assert world.pbs.paths() == paths  # cached
    world.later(60)
    world()
    assert [p for p in world.pbs.paths()[len(paths):] if "snapshots" in p] == []  # the lists of snapshots are kept 120 s
    world.later(61)
    world()
    assert sorted(p for p in world.pbs.paths()[len(paths):] if "snapshots" in p) == sorted(p for p in paths if "snapshots" in p)


def test_nothing_but_id_name_and_labels_of_the_setting_reaches_the_browser(world):
    text = world.get().text + world.client.get("/api/v1/site").text
    for secret in ("10.20.0.44", "10.30.0.44", "pbs-a.acme.example", pbsmock.TOKEN_ID, pbsmock.SECRET, "pbs-token", "8007", "UPID", "root@pam"):
        assert secret not in text, secret


# ---- not configured ----

def test_without_a_backup_server(world):
    world.servers = []
    d = world()
    assert d == {"configured": False, "why": "No backup server is set up in site.json", "servers": [], "locations": [], "guests": [], "deleted": None, "errors": []}


@pytest.mark.parametrize("change", [{"server": "10.30.0.45"}, {"port": 8008}, {"type": "cifs"}, {"disable": 1}, {"server": None}, {"port": "x"}])
def test_no_storage_of_the_cluster_is_on_it(world, change):
    for s in world.storages[:2]:
        s.update(change)
    d = world()
    assert d["configured"] is False and "No storage of this cluster" in d["why"] and d["servers"] == d["locations"] == d["guests"] == []
    assert world.pbs.calls == []


@pytest.mark.parametrize("change", [{"server": "10.20.0.44"}, {"port": 8007}, {"server": "PBS-A.lan"}])
def test_the_ways_a_storage_belongs_to_the_server(world, change):
    world.servers[0] = replace(world.servers[0], addresses=("10.30.0.44", "pbs-a.lan"))
    for s in world.storages[:2]:
        s.update(change)
    assert world()["configured"] is True


# ---- the states ----

def test_synced_needs_the_newest_backup_itself_in_the_copy(world):
    assert state(world()) == ("synced", 0, None)


def test_a_running_sync(world):
    without_newest(world)
    world.pbs.sync = [sync(**run(P + HOUR))]
    d = world()
    assert state(d) == ("syncing", 1, None)
    assert d["servers"][0]["syncs"][0]["last"] == {"state": "running", "started": P + HOUR, "ended": None, "why": None}


def test_waiting_until_the_run_is_900_seconds_overdue(world):
    without_newest(world)
    world.pbs.sync = [sync(**run(P - HOUR, P - 60), **{"next-run": NOW - 900})]
    assert state(world()) == ("waiting", 1, None)
    world.later(1)
    assert state(world()) == ("behind", 1, "The sync that was due has not started")


def test_a_run_that_started_with_the_backup_is_not_after_it(world):
    without_newest(world)
    world.pbs.sync = [sync(**run(P, P + HOUR))]
    assert state(world())[0] == "waiting"
    world.pbs.sync = [sync(**run(P + 1, P + HOUR))]
    world.later(31)
    assert state(world())[0] == "behind"


@pytest.mark.parametrize("said,why,last,last_why", [
    ("OK", "The last sync ended without this guest's newest backup", "ok", None),
    ("WARNINGS: 1", "The last sync ended without this guest's newest backup", "warnings", "The job ended with 1 warning"),
    ("WARNINGS: 3", "The last sync ended without this guest's newest backup", "warnings", "The job ended with 3 warnings"),
    ("WARNINGS: many", "The last sync failed and ended without this guest's newest backup", "failed",
     "The job ended with an error: its task log on the backup server says which"),
    ("sync from 10.20.0.99 failed", "The last sync failed and ended without this guest's newest backup", "failed",
     "The job ended with an error: its task log on the backup server says which")])
def test_behind_after_a_run(world, said, why, last, last_why):
    without_newest(world)
    world.pbs.sync = [sync(**run(P + HOUR, P + 2 * HOUR, said))]
    d = world()
    assert state(d) == ("behind", 1, why)
    assert d["servers"][0]["syncs"][0]["last"] == {"state": last, "started": P + HOUR, "ended": P + 2 * HOUR, "why": last_why}


def test_a_run_whose_end_pbs_lost_has_ended_all_the_same(world):
    without_newest(world)
    world.pbs.sync = [sync(**run(P + HOUR, P + HOUR, "unknown"))]
    d = world()
    assert state(d)[0] == "behind" and d["servers"][0]["syncs"][0]["last"] == {
        "state": "unknown", "started": P + HOUR, "ended": None, "why": "The backup server does not know how the last run ended"}


def test_missing_only_after_a_run_since_the_first_backup(world):
    first = P - 3 * DAY
    world.pbs.sync = [sync(**run(first, first + 60))]  # started with the first backup, not after it
    assert state(world(), 220) == ("waiting", 4, None)
    world.pbs.sync = [sync(**run(first + 1, first + 60))]
    world.later(31)
    assert state(world(), 220)[:2] == ("missing", 4)
    world.pbs.sync = [sync(**run(P + HOUR, P + 2 * HOUR, "connection error"))]
    world.later(31)
    got = state(world(), 220)
    assert got[0] == "missing" and got[2].endswith(": the last one failed")


def test_a_new_guest_waits_for_its_first_sync(world):
    world.guests.append({"type": "lxc", "vmid": 250, "node": "node1"})
    world.pbs.rows("vault").append(snap(250, NOW - HOUR, kind="ct"))
    d = world()
    assert state(d, 250) == ("waiting", 1, None) and copies(d, 250)[COPY]["count"] == 0


def test_a_new_guest_whose_first_sync_is_overdue_is_behind(world):
    world.pbs.snapshots[("copy-s3", "")] = []
    world.pbs.sync = [sync(**run(P - 40 * DAY, P - 40 * DAY + 60), **{"next-run": NOW - HOUR})]
    assert state(world(), 220) == ("behind", 4, "The sync that was due has not started")


@pytest.mark.parametrize("job,why", [
    ({"last-run-upid": None, "last-run-state": None, "last-run-endtime": None}, "No run of the sync job is recorded"),
    ({"last-run-upid": "UPID:broken"}, "The state of the sync job was not understood"),
    ({"last-run-upid": 7}, "The state of the sync job was not understood"),
    ({"last-run-state": None}, "The state of the sync job was not understood"),
    ({"last-run-state": 5}, "The state of the sync job was not understood"),
    ({"last-run-state": ""}, "The state of the sync job was not understood"),
    ({"last-run-endtime": None}, "The state of the sync job was not understood"),
    ({"last-run-endtime": "soon"}, "The state of the sync job was not understood"),
    ({"last-run-endtime": 1}, "The state of the sync job was not understood"),
    ({**run(NOW + 601, NOW + 700)}, "The sync job's last run is dated in the future: a clock was wrong"),
    ({**run(P - HOUR, P - 60), "next-run": None}, "The sync job has no next run, and none has started since the newest backup"),
    ({**run(P - HOUR, P - 60), "next-run": "x"}, "The sync job has no next run, and none has started since the newest backup")])
def test_unknown_for_a_job_that_says_too_little(world, job, why):
    without_newest(world)
    world.pbs.sync = [sync(**job)]
    d = world()
    assert state(d) == ("unknown", None, why)
    assert state(d, 215)[0] == "unknown"
    world.pbs.snapshots[("copy-s3", "")].append(snap(205, P))  # what is there is there, whatever the job says
    world.later(121)
    assert state(world())[0] == "synced"


def test_a_run_dated_a_little_ahead_is_clock_skew(world):
    without_newest(world)
    world.pbs.sync = [sync(**run(NOW + 600, NOW + 601))]
    assert state(world())[0] == "behind"


def test_a_backup_dated_a_little_ahead_waits(world):
    world.pbs.rows("vault").append(snap(205, NOW + 600))
    assert state(world()) == ("waiting", 1, None)


def test_a_backup_dated_in_the_future_never_waits(world):
    world.pbs.rows("vault").append(snap(205, NOW + 601))
    assert state(world()) == ("unknown", None, "The newest backup is dated in the future: a clock was wrong")


def test_a_copy_whose_source_is_empty(world):
    world.pbs.snapshots[("vault", "")] = [r for r in world.pbs.rows("vault") if r["backup-id"] != "205"]
    d = world()
    assert copies(d)[MAIN]["count"] == 0 and copies(d)[COPY]["count"] == 7
    assert state(d) == ("unknown", None, "The source holds no backup of this guest to compare with")


def test_an_unfinished_backup_is_none_and_an_unfinished_copy_neither(world):
    for r in world.pbs.rows("copy-s3"):
        if r["backup-id"] == "205" and r["backup-time"] == P:
            del r["size"]
    world.pbs.sync = [sync(**run(P + HOUR))]
    d = world()
    assert state(d) == ("syncing", 1, None) and copies(d)[COPY]["count"] == 6 and copies(d)[MAIN]["last"] == P


# ---- the sync options ----

@pytest.mark.parametrize("filters,vm,ct", [
    ([], True, True), (["type:vm"], True, False), (["exclude:type:vm"], False, True), (["include:group:vm/205"], True, False),
    (["group:vm/20"], False, False), (["group:vm/205", "exclude:group:vm/205"], False, False), (["exclude:group:ct/300"], True, False),
    (["regex:^vm/2"], True, False), (["regex:/(205|300)$"], True, True), (["exclude:regex:0[0-9]$"], False, False),
    (["regex:5"], True, False), (["type:host", "regex:ct/\\d{3}"], False, True), (["regex:(?:vm|ct)/[^a-z]+"], True, True)])
def test_group_filters_as_pbs_applies_them(filters, vm, ct):
    assert (bc.included(tuple(filters), "vm/205"), bc.included(tuple(filters), "ct/300")) == (vm, ct)


@pytest.mark.parametrize("rule", ["regex:[[:digit:]]", "regex:(?i)VM", "regex:\\p{L}", "regex:[a&&b]", "regex:a*+", "regex:(?<n>a)", "regex:(",
                                  "regex:" + "a" * 201, "type:tape", "owner:x", "205", "", "regex:\\z", "exclude:x",
                                  "regex:{", "regex:a{,3}", "regex:^*", "regex:$*", "regex:a)", "regex:(a", "regex:*a", "regex:(|*)", "regex:a{3,2}", "regex:[9-0]"])
def test_a_filter_that_is_not_understood(world, rule):
    assert bc.included((rule,), "vm/205") is None
    without_newest(world)
    world.pbs.sync[0]["group-filter"] = [rule]
    assert state(world()) == ("unknown", None, "The sync job's group filter was not understood")


def test_the_limits_of_a_regex():
    assert bc.included(("regex:" + "|" * 194 + "vm/205",), "vm/205") is True
    assert bc.included(("regex:" + "|" * 195 + "vm/205",), "vm/205") is None
    assert bc.included(("regex:^(vm)+/(2)+05$",), "vm/205") is True
    assert bc.included(("regex:^(vm)+/(2)+(05)+$",), "vm/205") is True


@pytest.mark.parametrize("files,known", [
    (pbsmock.files(), True), (pbsmock.files("none"), False), ([], None), (None, None), ("x", None), (["x"], None), ([{"crypt-mode": "encrypt"}], None),
    ([{"filename": 5, "crypt-mode": "encrypt"}], None), ([{"filename": "a", "crypt-mode": "new"}], None), ([{"filename": "a"}], None),
    ([{"filename": "a", "crypt-mode": "encrypt"}, {"filename": "b", "crypt-mode": "none"}], False),
    ([{"filename": "index.json.blob", "crypt-mode": "encrypt"}], None)])  # nothing but the manifest
def test_whether_a_backup_is_encrypted(files, known):
    assert bc.encrypted(files) is known


def test_excluded_by_the_group_filter(world):
    world.pbs.sync[0]["group-filter"] = ["type:ct"]
    d = world()
    assert state(d, 210) == ("excluded", None, "The sync job's group filter leaves this guest out")
    assert state(d)[0] == "synced"  # it is there all the same
    assert d["servers"][0]["syncs"][0]["limits"]["group_filter"] == ["type:ct"]


def test_encrypted_only(world):
    world.pbs.sync[0]["encrypted-only"] = True
    d = world()
    assert state(d, 220) == ("missing", 4, "No backup of this guest is in the copy, though a sync has run since its first backup")  # its older ones
    for r in world.pbs.rows("vault"):
        if r["backup-id"] == "220":
            r["files"] = pbsmock.files("sign-only")
    world.later(121)
    d = world()
    assert state(d, 220) == ("excluded", None, "The sync job copies encrypted backups only, and the newest one is not encrypted")
    assert copies(d, 220)[MAIN]["encrypted"] is False  # signed, with a key's fingerprint, is not encrypted
    assert state(d, 210)[0] == "behind" and d["servers"][0]["syncs"][0]["limits"]["encrypted_only"] is True


def test_encrypted_only_with_older_encrypted_backups_in_the_copy(world):
    world.pbs.sync[0]["encrypted-only"] = True
    world.pbs.rows("vault").append(snap(205, P + HOUR, mode="none"))
    assert state(world())[0] == "excluded"
    without_newest(world)  # the newest encrypted one should be there
    world.later(121)
    assert state(world())[:2] == ("behind", 2)


def test_encrypted_only_when_pbs_does_not_say(world):
    world.pbs.sync[0]["encrypted-only"] = True
    world.pbs.rows("vault").append({**snap(205, P + HOUR), "files": None})
    d = world()
    assert state(d)[0] == "unknown" and copies(d)[MAIN]["encrypted"] is None


def test_verified_only(world):
    world.pbs.sync[0]["verified-only"] = True
    d = world()
    # 215's newest is from after the last sync: it may be verified before the next one
    assert state(d, 215) == ("waiting", 1, None) and d["servers"][0]["syncs"][0]["limits"]["verified_only"] is True
    assert state(d, 210)[0] == "behind"
    world.pbs.rows("vault").append(snap(205, P + HOUR))  # from before the sync, and still not verified
    world.later(121)
    assert state(world()) == ("excluded", None, "The sync job copies verified backups only, and the newest one is not verified")
    world.pbs.rows("vault")[-1] = snap(205, NOW - HOUR, verified="failed")  # from after it, and the next run will not take it
    world.later(121)
    assert state(world()) == ("excluded", None, "The sync job copies verified backups only, and the newest one failed its verification")
    without_newest(world)
    world.later(121)
    assert state(world())[:2] == ("behind", 2)


def test_verified_only_and_a_run_that_started_with_the_newest_backup(world):
    world.pbs.rows("vault").append(snap(205, P + HOUR))
    world.pbs.sync = [sync(**{"verified-only": True, **run(P + HOUR, P + 2 * HOUR)})]
    assert state(world()) == ("waiting", 1, None)


def test_verified_only_says_nothing_about_encryption(world):
    world.pbs.sync[0]["verified-only"] = True
    world.pbs.rows("vault").append(snap(205, NOW - HOUR, mode="none"))
    assert state(world()) == ("waiting", 1, None)
    world.pbs.sync[0]["encrypted-only"] = True
    world.later(31)
    assert state(world()) == ("excluded", None, "The sync job copies encrypted backups only, and the newest one is not encrypted")


def test_verified_only_before_anything_was_verified(world):
    world.pbs.sync[0]["verified-only"] = True
    world.pbs.snapshots[("vault", "")] = [snap(205, P - 2 * DAY), snap(205, NOW - HOUR)]
    world.pbs.snapshots[("copy-s3", "")] = []
    assert state(world()) == ("waiting", 2, None)  # the run since the first one had nothing to copy
    world.pbs.sync = [sync(**{"verified-only": True, **run(NOW - 60)})]
    world.later(31)
    assert state(world())[0] == "syncing"


def test_transfer_last_remove_vanished_and_resync_change_no_state(world):
    before = world()
    world.pbs.sync[0].update({"transfer-last": 1, "remove-vanished": True, "resync-corrupt": True})
    world.later(31)
    assert world() == before


# ---- namespaces ----

def namespaced(world, ns: str = "acme/lab") -> None:
    for s in world.storages[:2]:
        s["namespace"] = ns
    world.pbs.snapshots[("vault", ns)] = world.pbs.snapshots.pop(("vault", ""))
    world.pbs.snapshots[("copy-s3", ns)] = world.pbs.snapshots.pop(("copy-s3", ""))
    # another cluster's guests with the same numbers
    world.pbs.snapshots[("vault", "")] = [snap(205, NOW - 60)]
    world.pbs.snapshots[("copy-s3", "")] = [snap(240, P)]


def test_a_sync_without_max_depth_copies_the_namespaces_below(world):
    namespaced(world)
    d = world()
    assert [(x["key"], x["ns"], x["label"], x["role"]) for x in d["locations"]] == [
        ("pbs-a/vault/acme/lab", "acme/lab", "vault/acme/lab", "primary"), ("pbs-a/copy-s3/acme/lab", "acme/lab", "Offsite/acme/lab", "copy")]
    assert state(d, where="pbs-a/copy-s3/acme/lab") == ("synced", 0, None) and copies(d)["pbs-a/vault/acme/lab"]["last"] == P
    assert copies(d, 240) == {}  # the other cluster's


@pytest.mark.parametrize("job,copy_ns", [
    ({"remote-ns": "acme", "ns": "from-a"}, "from-a/lab"), ({"remote-ns": "acme/lab"}, None), ({"remote-ns": "acme/lab", "ns": "x"}, "x"),
    ({"max-depth": 2}, "acme/lab"), ({"remote-ns": "acme", "max-depth": 1}, "lab")])
def test_where_a_namespace_goes(world, job, copy_ns):
    namespaced(world)
    if copy_ns != "acme/lab":
        world.pbs.snapshots[("copy-s3", copy_ns or "")] = world.pbs.snapshots.pop(("copy-s3", "acme/lab"))
    world.pbs.sync = [sync(**job)]
    d = world()
    assert d["locations"][1]["ns"] == (copy_ns or "")
    assert state(d, where=d["locations"][1]["key"]) == ("synced", 0, None)


@pytest.mark.parametrize("ns", ["acm", "acme/la", "other"])
def test_a_job_for_another_namespace_makes_no_copy(world, ns):
    namespaced(world)
    world.pbs.sync = [sync(**{"remote-ns": ns})]
    assert [x["role"] for x in world()["locations"]] == ["primary"]


def test_max_depth_leaves_a_namespace_out(world):
    namespaced(world)
    del world.pbs.snapshots[("copy-s3", "acme/lab")]  # it was never made there
    world.pbs.sync = [sync(**{"max-depth": 1})]
    d = world()
    assert state(d, where="pbs-a/copy-s3/acme/lab") == ("excluded", None, "The sync job's max-depth leaves this namespace out")
    assert d["servers"][0]["syncs"][0]["limits"]["max_depth"] == 1 and d["errors"] == []
    world.pbs.sync.append(sync("other", store="copy-s3", **{"remote-ns": "acme", "ns": "b"}))
    world.pbs.snapshots[("copy-s3", "b/lab")] = [snap(205, P)]
    world.later(31)
    d = world()  # another job does copy it: only that one counts
    assert [x["key"] for x in d["locations"]] == ["pbs-a/vault/acme/lab", "pbs-a/copy-s3/b/lab"] and state(d, where="pbs-a/copy-s3/b/lab")[0] == "synced"


def test_max_depth_includes_its_own_level(world):
    namespaced(world)
    without = world.pbs.snapshots[("copy-s3", "acme/lab")]
    without.remove(max((r for r in without if r["backup-id"] == "205"), key=lambda r: r["backup-time"]))
    world.pbs.sync = [sync(**{"max-depth": 2})]
    assert state(world(), where="pbs-a/copy-s3/acme/lab")[0] == "behind"


def test_a_job_that_does_not_reach_never_takes_the_place_of_one_that_does(world):
    namespaced(world)
    world.storages.append({**world.storages[0], "storage": "b", "datastore": "vault2"})
    world.pbs.snapshots[("vault2", "acme/lab")] = [snap(205, P)]
    world.pbs.sync = [sync("a-shallow", **{"max-depth": 0}), sync("b-deep", **{"remote-store": "vault2"})]
    d = world()
    assert [(x["key"], x["from"], x["via"]) for x in d["locations"]][2:] == [("pbs-a/copy-s3/acme/lab", "pbs-a/vault2/acme/lab", "b-deep")]
    assert d["errors"] == [{"location": "pbs-a/vault/acme/lab", "error": "Sync job a-shallow does not copy this: its max-depth leaves the namespace out"}]


@pytest.mark.parametrize("levels,fits", [(5, True), (6, False)])
def test_seven_levels_are_the_most_a_copy_can_have(world, levels, fits):
    namespaced(world)
    ns = "/".join("abcdef"[:levels])
    world.pbs.snapshots[("copy-s3", f"{ns}/acme/lab")] = []
    world.pbs.sync = [sync(ns=ns)]
    d = world()
    assert len(d["locations"]) == (2 if fits else 1)
    assert [e["error"].split(":")[0] for e in d["errors"]] == ([] if fits else ["Sync job vault-to-s3 cannot copy this"])


def test_a_namespace_that_the_first_sync_has_yet_to_make(world):
    namespaced(world)
    del world.pbs.snapshots[("copy-s3", "acme/lab")]
    d = world()
    assert state(d, where="pbs-a/copy-s3/acme/lab")[0] == "missing" and copies(d)["pbs-a/copy-s3/acme/lab"]["count"] == 0
    world.pbs.broken["/admin/datastore/copy-s3/namespace"] = 403  # is it not there, or not shown?
    world.later(121)
    d = world()
    assert state(d, where="pbs-a/copy-s3/acme/lab")[0] == "unknown" and copies(d)["pbs-a/copy-s3/acme/lab"]["count"] is None


# ---- several jobs, places and servers ----

def test_two_jobs_that_share_the_guests_of_one_copy(world):
    without_newest(world)
    world.pbs.sync = [sync("a-containers", **{"group-filter": ["type:ct"]}), sync("b-vms", **{"group-filter": ["type:vm"]})]
    d = world()
    assert state(d)[0] == "behind" and [x["key"] for x in d["locations"]] == [MAIN, COPY]
    world.pbs.sync[1].update(run(P - HOUR, P - 60))
    world.later(31)
    assert state(world())[0] == "waiting"
    world.pbs.sync[1]["group-filter"] = ["type:host"]
    world.later(31)
    assert state(world())[0] == "excluded"


def test_a_copy_the_cluster_has_a_storage_for_is_still_a_copy(world):
    world.storages.append({**world.storages[0], "storage": "offsite", "datastore": "copy-s3"})
    d = world()
    assert d["locations"][1] == {**EXAMPLE["locations"][1], "storages": ["offsite"]} and state(d)[0] == "synced"


def test_two_jobs_in_a_circle(world):
    world.storages.append({**world.storages[0], "storage": "offsite", "datastore": "copy-s3"})
    world.pbs.sync.append(sync("z-back", store="vault", **{"remote-store": "copy-s3"}))
    assert [(x["key"], x["from"]) for x in world()["locations"]] == [(MAIN, None), (COPY, MAIN)]


def test_a_copy_of_a_copy_and_a_second_datastore(world):
    world.storages += [{**world.storages[0], "storage": "b", "datastore": "vault2"}, {**world.storages[0], "storage": "o", "datastore": "copy-s3"}]
    world.pbs.sync += [sync("third", store="third", **{"remote-store": "copy-s3"}), sync("zzz", **{"remote-store": "vault2"})]
    world.pbs.snapshots |= {("vault2", ""): [snap(240, P)], ("third", ""): [snap(205, P)]}
    d = world()
    assert [(x["key"], x["from"]) for x in d["locations"]] == [(MAIN, None), ("pbs-a/vault2", None), (COPY, MAIN), ("pbs-a/third", COPY)]
    assert list(copies(d)) == [MAIN, COPY, "pbs-a/third"] and list(copies(d, 240)) == ["pbs-a/vault2", COPY, "pbs-a/third"]
    assert [state(d, 240, x)[0] for x in (COPY, "pbs-a/third")] == ["missing", "missing"] and d["errors"] == []


def other_server() -> Pbs:
    b = Pbs()
    b.usage, b.verify, b.prune, b.gc = [{**b.usage[0], "store": "archive", "backend-type": "filesystem"}], [], [], [{**b.gc[0], "store": "archive"}]
    b.snapshots = {("archive", ""): b.snapshots[("copy-s3", "")]}
    b.sync = [sync("pull-a", store="archive", remote="server-a")]
    b.remotes = [{"name": "server-a", "host": "10.30.0.44", "auth-id": "sync@pbs", "fingerprint": "aa:bb"}]
    return b


def test_a_copy_on_a_second_server_that_pulls(world):
    world.pbs.sync = []
    world.add_server(other_server())
    d = world()
    assert [(x["key"], x["role"], x["via"]) for x in d["locations"]] == [(MAIN, "primary", None), ("pbs-b/archive", "copy", "pull-a")]
    assert [state(d, v, "pbs-b/archive")[0] for v in (205, 210, 215, 220)] == ["synced", "behind", "waiting", "missing"]
    assert d["servers"][1]["syncs"][0]["from"] == {"remote": "server-a", "server": "pbs-a", "store": "vault", "ns": ""}
    assert d["servers"][1]["syncs"][0]["to"] == {"remote": None, "server": "pbs-b", "store": "archive", "ns": ""} and d["errors"] == []


def test_a_copy_on_a_second_server_that_is_pushed_to(world):
    b = other_server()
    b.sync = []
    world.pbs.sync = [sync("push-b", store="vault", remote="server-b", **{"remote-store": "archive", "sync-direction": "push"})]
    world.pbs.remotes = [{"name": "server-b", "host": "10.20.0.45", "port": 8007}]
    world.add_server(b)
    d = world()
    assert state(d, where="pbs-b/archive")[0] == "synced"
    s = d["servers"][0]["syncs"][0]
    assert (s["direction"], s["from"], s["to"]) == ("push", {"remote": None, "server": "pbs-a", "store": "vault", "ns": ""},
                                                       {"remote": "server-b", "server": "pbs-b", "store": "archive", "ns": ""})


def test_a_push_to_a_server_that_is_not_set_up(world):
    world.pbs.sync = [sync("push-x", store="vault", remote="elsewhere", **{"remote-store": "archive", "sync-direction": "push"})]
    d = world()
    assert [x["key"] for x in d["locations"]] == [MAIN] and d["servers"][0]["syncs"][0]["id"] == "push-x"
    assert d["servers"][0]["syncs"][0]["to"] == {"remote": "elsewhere", "server": None, "store": "archive", "ns": ""}
    assert d["errors"] == []  # `server` null says it


def test_a_second_server_without_a_part_in_this_cluster_is_left_out_unless_it_is_silent(world):
    b = other_server()
    b.sync = []
    world.add_server(b)
    assert [s["id"] for s in world()["servers"]] == ["pbs-a"]
    b.broken[""] = "connect"
    world.later(31)
    assert [(s["id"], s["known"]) for s in world()["servers"]] == [("pbs-a", True), ("pbs-b", False)]


# ---- what cannot be read ----

def assert_unknown(d: dict, why: str) -> None:
    s = d["servers"][0]
    assert s == {"id": "pbs-a", "name": "Backup server A", "known": False, "why": why, "version": None, "datastores": [], "syncs": []}
    assert d["configured"] is True and d["locations"] == [EXAMPLE["locations"][0]]
    assert copies(d) == {MAIN: {"location": MAIN, "count": None, "first": None, "last": None, "verified": None, "encrypted": None,
                                "state": None, "behind": None, "why": None}}
    assert d["errors"] == [{"location": MAIN, "error": why}]


@pytest.mark.parametrize("how,why", [
    ("connect", "The backup server does not answer"), ("timeout", "The backup server did not answer in time"), (401, "The backup server refused the token"),
    ("certificate", "The backup server's certificate is not the expected one"), (500, "The backup server answered with an error (500)")])
def test_a_server_that_cannot_be_read(world, how, why):
    world.pbs.broken[""] = how
    assert_unknown(world(), why)
    asked = len(world.pbs.calls)
    assert asked == 1
    world.later(29)
    world()
    assert len(world.pbs.calls) == asked  # not asked again at once
    world.pbs.broken.clear()
    world.later(2)
    assert world() == EXAMPLE


def test_a_wrong_token(world):
    world.pbs.token = "overvisor@pbs!console:another"
    assert_unknown(world(), "The backup server refused the token")


@pytest.mark.parametrize("path,rows", [
    ("/version", {}), ("/status/datastore-usage", [{"total": 1}]), ("/admin/sync", [{"id": "vault-to-s3"}]), ("/admin/verify", [{"store": "vault"}]),
    ("/admin/prune", [{"id": "abc"}]), ("/admin/gc", [{"schedule": "x"}])])
@pytest.mark.parametrize("bad", ["type", "key", "row", "null", "json", "nodata"])
def test_a_malformed_answer_is_not_no_jobs(world, path, rows, bad):
    world.pbs.broken[path] = {"type": ("data", "text"), "key": ("data", rows), "row": ("data", ["x"]), "null": ("data", None),
                              "json": httpx.Response(200, text="<html>"), "nodata": httpx.Response(200, json=[])}[bad]
    assert_unknown(world(), "The backup server's answer was not understood")


@pytest.mark.parametrize("option", [{"max-depth": "1"}, {"encrypted-only": "yes"}, {"group-filter": "type:vm"}, {"sync-direction": "both"}, {"ns": "../x"},
                                    {"remote": 5}, {"group-filter": [1]}])
def test_a_sync_option_that_is_not_understood(world, option):
    world.pbs.sync[0].update(option)
    assert_unknown(world(), "The backup server's answer was not understood")


def test_empty_lists(world):
    world.pbs.usage = world.pbs.verify = world.pbs.prune = world.pbs.gc = world.pbs.sync = []
    world.pbs.snapshots = {("vault", ""): []}
    d = world()
    assert d["servers"][0]["known"] and d["servers"][0]["datastores"] == d["servers"][0]["syncs"] == []
    assert d["locations"] == [EXAMPLE["locations"][0]] and all(g["copies"] == [] for g in d["guests"]) and len(d["guests"]) == 6


def test_a_datastore_without_a_garbage_collection_or_sizes(world):
    world.pbs.gc = [{"store": "vault", "disk-bytes": 0, "disk-chunks": 0}]  # never collected
    world.pbs.usage[1] = {"store": "vault", "backend-type": "filesystem", "mount-status": "nonremovable"}
    d = world()
    vault = d["servers"][0]["datastores"][0]
    assert vault["stored"] is None and vault["disk"] == {"used": None, "total": None, "avail": None}
    assert vault["gc"] == {"schedule": None, "next_run": None, "last": bc.NEVER}
    assert d["servers"][0]["datastores"][1]["gc"] == {"schedule": None, "next_run": None, "last": bc.UNLISTED}  # copy-s3 is not in the list
    assert [e["location"] for e in d["errors"]] == [MAIN, COPY] and "no sizes" in d["errors"][0]["error"]
    assert d["errors"][1]["error"] == "PBS says nothing about this datastore's garbage collection: whether one is scheduled is not known"


@pytest.mark.parametrize("how,state_", [({"last-run-state": None, "last-run-endtime": None}, "running"), ({"last-run-state": "aborted"}, "failed")])
def test_what_is_stored_is_from_a_collection_that_ended_well(world, how, state_):
    world.pbs.gc[0].update(how)
    vault = world()["servers"][0]["datastores"][0]
    assert vault["gc"]["last"]["state"] == state_ and vault["stored"] is None


def test_a_collection_with_warnings_went_to_its_end_too(world):
    world.pbs.gc[0]["last-run-state"] = "WARNINGS: 2"
    vault = world()["servers"][0]["datastores"][0]
    assert vault["gc"]["last"]["state"] == "warnings" and vault["stored"] == EXAMPLE["servers"][0]["datastores"][0]["stored"]


def test_a_server_from_before_s3(world):
    del world.pbs.usage[1]["backend-type"]
    assert world()["servers"][0]["datastores"][0]["backend"] == "filesystem"


def test_a_403_on_the_copys_datastore_only(world):
    world.pbs.broken["/admin/datastore/copy-s3/snapshots"] = 403
    d = world()
    assert d["servers"][0]["known"] and [x["key"] for x in d["locations"]] == [MAIN] and list(copies(d)) == [MAIN]
    assert d["errors"] == [{"location": COPY, "error": "The token has no right to read this"}]


def test_a_403_on_a_copy_that_the_cluster_has_a_storage_for(world):
    world.storages.append({**world.storages[0], "storage": "offsite", "datastore": "copy-s3"})
    world.pbs.broken["/admin/datastore/copy-s3/snapshots"] = 403
    d = world()  # that it exists is known, so it is listed
    assert [x["key"] for x in d["locations"]] == [MAIN, COPY] and state(d) == ("unknown", None, "Offsite: The token has no right to read this")


@pytest.mark.parametrize("wrong", [{"datastore": "a/b"}, {"datastore": None}, {"namespace": "../x"}, {"namespace": 5}])
def test_a_storage_that_is_not_understood_is_named(world, wrong):
    world.storages[1].update(wrong)
    d = world()
    assert d["locations"][0]["storages"] == ["backup-a-enc"]
    assert d["errors"] == [{"location": None, "error": "The datastore of storage backup-a was not understood"}]


def test_a_403_on_the_source_only(world):
    world.pbs.broken["/admin/datastore/vault/snapshots"] = 403
    d = world()
    assert copies(d)[MAIN]["count"] is None and copies(d)[COPY]["count"] == 7
    assert state(d) == ("unknown", None, "vault: The token has no right to read this")


@pytest.mark.parametrize("how", ["timeout", 500, ("data", "text"), ("data", [{"backup-type": "vm"}]), ("data", None),
                                 ("data", [{**snap(205, P), "backup-time": "x"}]), ("data", [{**snap(205, P), "backup-id": "../1"}])])
def test_a_copy_whose_list_cannot_be_read(world, how):
    world.pbs.broken["/admin/datastore/copy-s3/snapshots"] = how
    d = world()
    c = copies(d)[COPY]
    assert (c["state"], c["count"], c["behind"]) == ("unknown", None, None) and c["why"].startswith("Offsite: The backup server")
    assert copies(d)[MAIN]["count"] == 7 and [e["location"] for e in d["errors"]] == [COPY]
    assert state(d, 240)[0] == "unknown"  # nor is it known that a guest without a backup has none there


def test_a_copy_is_read_again_once_its_sync_has_ended(world):
    """A list from while the sync was running does not hold what the sync brought: that must not look like a fault."""
    without_newest(world)
    world.pbs.sync = [sync(**run(NOW - 60))]
    assert state(world())[0] == "syncing"
    world.pbs.sync = [sync(**run(NOW - 60, NOW + 5))]
    world.pbs.rows("copy-s3").append(snap(205, P))
    world.later(31)
    assert state(world())[0] == "synced"


def test_a_cluster_that_does_not_answer(world, upstream):
    world()
    upstream.override = None
    upstream.hook = lambda r: httpx.Response(503) if r.url.host != "10.20.0.44" else None
    world.later(20)
    r = world.get()
    assert r.status_code == 200 and r.json()["stale"] is True and r.json()["fetched_at"] == NOW
    world.later(200)
    assert world.get().status_code == 503


# ---- the token, and the start ----

def test_no_log_line_error_or_answer_holds_the_token(world, caplog):
    seen = []

    class H(logging.Handler):
        def emit(self, record):
            seen.append(self.format(record))
    h = H()
    names = ["", "overvisor.pve", "overvisor.access", "httpx", "httpcore"]
    levels = {n: logging.getLogger(n).level for n in names}
    for n in names:
        logging.getLogger(n).addHandler(h)
        logging.getLogger(n).setLevel(logging.DEBUG)
    try:
        for how in (None, "connect", "certificate", "timeout", 401, 403, 500, ("data", "x")):
            world.pbs.broken = {} if how is None else {"": how}
            seen.append(world.get().text)
            world.later(301)
    finally:
        for n in names:
            logging.getLogger(n).removeHandler(h)
            logging.getLogger(n).setLevel(levels[n])
    reader = world.client.app.state.clusters["acme-lab"].app
    assert reader is not None and any("backup server pbs-a" in s for s in seen)
    assert not [s for s in seen + caplog.messages if pbsmock.SECRET in s or "PBSAPIToken" in s]


@pytest.mark.parametrize("key", ["token_file", "cert"])
def test_a_missing_file_stops_the_start(settings, tmp_path, key):
    token = tmp_path / "t"
    token.write_text(pbsmock.SECRET)
    files = {"token_file": str(token), "cert": certifi.where(), key: str(tmp_path / "absent")}
    s = BackupServer(id="pbs-a", name="A", endpoint="https://10.20.0.44:8007", host="10.20.0.44", port=8007, tls_name="a", token_id="a@pbs!b", **files)
    with pytest.raises(ConfigError, match="backup server pbs-a: .*absent"):
        create_app(replace(settings, site=replace(settings.site, backup_servers=(s,))), env={})


def test_the_example_cluster_without_the_feature(make):
    assert make().get(URL).json()["data"]["configured"] is False
    assert pvemock.load("storage_cfg")
