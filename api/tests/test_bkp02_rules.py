# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-02: the rules for copies of copies, copies that several clusters fill, verified-only against the time of the
verification, jobs that never ran, filters that would take too long, and the token's own rights."""
from __future__ import annotations

import asyncio
import random
import re
import time
from pathlib import Path

import httpx
import pytest

from app import backupcopies as bc
from app.pbs import PbsReader
from tests import pbsmock
from tests.pbsmock import DAY, HOUR, NOW, run, snap, sync
from tests.test_bkp02 import COPY, MAIN, P, copies, namespaced, other_server, state, without_newest, world  # noqa: F401  (world is a fixture)

THIRD = "pbs-a/third"
NEVER_RAN = {"last-run-upid": None, "last-run-state": None, "last-run-endtime": None}


# ---- a job's last run ----

@pytest.mark.parametrize("job,state_,why", [
    ({}, "unknown", "No run of this job is recorded"), ({"last-run-upid": "x"}, "unknown", "What the backup server says about the last run was not understood"),
    (run(NOW, NOW - 1), "unknown", "What the backup server says about the last run was not understood"), (run(NOW, NOW), "ok", None),
    (run(NOW, NOW, "WARNINGS: 12"), "warnings", "The job ended with 12 warnings"),
    (run(NOW, NOW, "token overvisor@pbs!console at 10.20.0.99"), "failed", "The job ended with an error: its task log on the backup server says which")])
def test_the_reason_of_a_run_is_ours_and_never_the_servers_text(job, state_, why):
    r = bc.last_run(job).public()
    assert (r["state"], r["why"]) == (state_, why)


def test_the_sentence_that_the_page_compares():
    """`gcOf` in src/lib/backupCopies.js tells "no job" from "unknown" by this sentence. Change both, and the test in
    src/lib/backups.test.js."""
    said = "No run of this job is recorded"
    page = Path(__file__).resolve().parents[2] / "src/lib/backupCopies.js"
    assert bc.NEVER["why"] == bc.last_run({}).public()["why"] == said and f"const NO_RUN = '{said}'\n" in page.read_text()


# ---- a copy of a copy ----

def chain(world, *third, **options) -> None:
    """vault -> copy-s3 -> third, with a storage on copy-s3 too."""
    world.storages.append({**world.storages[0], "storage": "offsite", "datastore": "copy-s3"})
    world.pbs.sync = [sync(), sync("third", store="third", **{"remote-store": "copy-s3", **options})]
    world.pbs.snapshots[("third", "")] = list(third)


def test_a_copy_of_a_copy_is_compared_with_the_first_place(world):
    chain(world, snap(205, P - DAY))
    without_newest(world)
    d = world()
    assert state(d) == state(d, where=THIRD) == ("behind", 1, "The last sync ended without this guest's newest backup")
    assert d["locations"][2]["from"] == COPY
    world.pbs.rows("third").append(snap(205, P))
    world.later(121)
    assert state(world(), where=THIRD) == ("synced", 0, None)  # it is there, though the copy before it lacks it now


def test_a_copy_of_a_copy_counts_what_the_first_place_has(world):
    chain(world, snap(205, P - 2 * DAY))
    assert state(world(), where=THIRD)[:2] == ("behind", 2)


def test_a_copy_of_a_copy_when_the_first_sync_leaves_the_guest_out(world):
    chain(world, snap(230, P - DAY))
    world.pbs.sync[0]["group-filter"] = ["exclude:group:vm/230"]
    d = world()
    assert state(d, 230) == state(d, 230, THIRD) == ("excluded", None, "The sync job's group filter leaves this guest out")


def test_what_came_through_the_first_sync_must_be_in_the_second_copy(world):
    chain(world, snap(205, P - DAY))
    world.pbs.rows("vault").append(snap(205, P + HOUR, mode="none"))
    world.pbs.sync[0]["encrypted-only"] = True
    d = world()
    assert state(d)[0] == "excluded" and state(d, where=THIRD)[:2] == ("behind", 2)
    world.pbs.rows("third").append(snap(205, P))
    world.later(121)
    assert state(world(), where=THIRD) == ("excluded", None, "The sync job copies encrypted backups only, and the newest one is not encrypted")


def test_a_copy_of_a_copy_that_cannot_be_read(world):
    chain(world, snap(205, P), snap(210, P - DAY))
    world.pbs.broken["/admin/datastore/copy-s3/snapshots"] = 500
    d = world()
    assert state(d, where=THIRD) == ("unknown", None, "Offsite: The backup server answered with an error (500)")  # a storage writes there too
    assert state(d, 210, THIRD) == ("unknown", None, "Offsite: The backup server answered with an error (500)")


def test_a_storage_on_the_copy_itself(world):
    """What it wrote there counts like any other backup of the cluster."""
    world.storages.append({**world.storages[0], "storage": "direct", "datastore": "copy-s3"})
    without_newest(world)
    world.pbs.rows("copy-s3").append(snap(205, P - 60))
    assert state(world())[:2] == ("behind", 1)  # vault has a newer one
    world.pbs.rows("copy-s3").append(snap(205, P + HOUR))
    world.later(121)
    assert state(world()) == ("synced", 0, None)
    world.pbs.rows("vault").append(snap(205, P + HOUR + 60))
    world.later(121)
    assert state(world())[1] == 1 and state(world())[0] != "synced"
    world.pbs.rows("vault").pop()
    world.pbs.rows("copy-s3").append(snap(205, NOW + 30 * DAY))  # then PBS copies nothing more, so it must not look healthy
    world.later(121)
    assert state(world())[:2] == ("behind", 1)


def test_a_storage_on_the_copy_does_not_make_up_for_an_unread_source(world):
    second(world, snap(205, P - DAY))
    world.storages.append({**world.storages[0], "storage": "direct", "datastore": "copy-s3"})
    without_newest(world)
    world.pbs.rows("copy-s3").append(snap(205, P + HOUR))
    world.pbs.broken["/admin/datastore/vault2/snapshots"] = 500
    assert state(world()) == ("unknown", None, "vault2: The backup server answered with an error (500)")


def test_a_copy_with_something_newer_than_its_source_is_not_behind_by_nothing(world):
    """No storage writes there, so what the source has now decides: its newest backup is the one that is missing."""
    without_newest(world)
    world.pbs.rows("copy-s3").append(snap(205, P + HOUR))
    assert state(world())[:2] == ("behind", 1)


def test_a_second_copy_that_leaves_the_guest_out_itself(world):
    chain(world, **{"group-filter": ["type:ct"]})
    world.pbs.sync[0]["group-filter"] = ["regex:["]
    without_newest(world)
    d = world()
    assert state(d)[0] == "unknown" and state(d, where=THIRD)[0] == "excluded"


def test_verified_only_looks_at_the_place_the_job_reads(world):
    """A sync does not copy the verification: 205's newest backup is verified in vault, and not in copy-s3."""
    chain(world, snap(205, P - DAY), **{"verified-only": True})
    d = world()
    assert copies(d)[MAIN]["verified"] == "ok" and copies(d)[COPY]["verified"] is None
    assert state(d, where=THIRD) == ("excluded", None, "The sync job copies verified backups only, and the newest one is not verified")


def test_a_copy_of_a_copy_of_a_guest_that_the_first_place_does_not_hold(world):
    chain(world, snap(240, P))
    assert state(world(), 240, THIRD) == ("unknown", None, "The source holds no backup of this guest to compare with")


# ---- a copy that something else fills too ----

FOREIGN = "Sync job other fills this copy from a place that is not this cluster's: these can be another guest's backups"


def test_a_copy_that_another_datastore_fills_too_is_unknown_and_named(world):
    world.pbs.sync.append(sync("other", **{"remote-store": "vault2"}))
    d = world()
    assert state(d) == ("unknown", None, FOREIGN) and state(d, 215)[0] == "unknown"
    assert d["errors"] == [{"location": COPY, "error": "Sync job other fills this copy too, from pbs-a/vault2, which holds none of this cluster's storages: "
                            "a guest with the same number there cannot be told apart"}]


@pytest.mark.parametrize("rule,state_", [("exclude:group:vm/205", "synced"), ("type:ct", "synced"), ("group:vm/205", "unknown"), ("regex:[", "unknown")])
def test_a_filter_of_the_other_job_that_leaves_the_guest_out(world, rule, state_):
    world.pbs.sync.append(sync("other", **{"remote-store": "vault2", "group-filter": [rule]}))
    d = world()
    assert state(d)[0] == state_ and len(d["errors"]) == 1


def test_a_copy_of_a_copy_that_something_else_fills(world):
    chain(world, snap(205, P))
    world.pbs.sync.append(sync("other", **{"remote-store": "vault2"}))
    assert state(world(), where=THIRD) == ("unknown", None, FOREIGN.replace("this copy", COPY))


def test_a_pull_from_an_unknown_server_into_a_copy(world):
    world.pbs.sync.append(sync("other", remote="elsewhere"))
    d = world()
    assert state(d) == ("unknown", None, FOREIGN)
    assert [(e["location"], "addresses" in e["error"], "a backup server that is not set up here" in e["error"]) for e in d["errors"]] == [
        (COPY, True, False), (COPY, False, True)]


@pytest.mark.parametrize("remote_ns,ns,depth,there,mixed", [
    ("", "", None, True, True), ("", "", None, False, False),  # the namespace is in the other datastore, or not
    ("", "", 1, True, False), ("", "", 2, True, True),  # the job goes that deep, or not
    ("x", "acme/lab", None, False, True), ("", "acme/other", None, True, False), ("", "acme/lab/below", None, True, False)])
def test_which_namespaces_the_other_job_writes_into(world, remote_ns, ns, depth, there, mixed):
    namespaced(world)
    world.pbs.snapshots[("vault2", "")] = []
    if there:
        world.pbs.snapshots[("vault2", "acme/lab")] = []
    world.pbs.sync = [sync(), sync("other", **{"remote-store": "vault2", "remote-ns": remote_ns, "ns": ns, "max-depth": depth})]
    d = world()
    assert (state(d, where="pbs-a/copy-s3/acme/lab")[0], len(d["errors"])) == (("unknown", 1) if mixed else ("synced", 0))


def test_a_namespace_that_may_be_in_the_other_datastore(world):
    namespaced(world)
    world.pbs.broken["/admin/datastore/vault2/namespace"] = 403
    world.pbs.sync.append(sync("other", **{"remote-store": "vault2"}))
    assert state(world(), where="pbs-a/copy-s3/acme/lab")[0] == "unknown"


def test_another_clusters_namespace_beside_this_ones_is_no_second_source(world):
    namespaced(world)
    world.pbs.sync = [sync(**{"remote-ns": "acme", "ns": "acme"}), sync("other", **{"remote-ns": "beta", "ns": "beta"}),
                      sync("elsewhere", store="fourth", **{"remote-store": "vault2"})]
    d = world()
    assert state(d, where="pbs-a/copy-s3/acme/lab")[0] == "synced" and d["errors"] == []


def test_a_pull_from_a_remote_that_is_not_recognised(world):
    b = other_server()
    b.remotes = []  # as when the token may not see it
    world.pbs.sync = []
    world.add_server(b)
    d = world()
    assert [x["key"] for x in d["locations"]] == [MAIN]
    assert d["errors"] == [{"location": "pbs-b/archive", "error": "Sync job pull-a copies from the remote server-a, which is not known as one of the backup "
                            "servers set up here: what it copies is not shown. If it is one of them, check its `addresses`, and that the token may see "
                            "the remote"}]


# ---- verified-only, and when the verification was ----

def verified(world, at: int, *, time: int = P) -> None:
    r = next(r for r in world.pbs.rows("vault") if r["backup-id"] == "205" and r["backup-type"] == "vm" and r["backup-time"] == time and "size" in r)
    r["verification"] = {"state": "ok", "upid": pbsmock.upid(at, "verificationjob")}


def test_a_verification_that_began_after_the_run(world):
    without_newest(world)
    started = 1794969000
    world.pbs.sync[0]["verified-only"] = True
    verified(world, started)
    assert state(world()) == ("waiting", 1, None)
    verified(world, started - 1)
    world.later(121)
    assert state(world())[0] == "behind"  # the run could take it
    verified(world, started + HOUR)
    world.pbs.sync[0]["verified-only"] = False
    world.later(121)
    assert state(world())[0] == "behind"  # then the verification does not matter


def test_a_verified_only_sync_that_fails_every_day_does_not_wait_for_ever(world):
    without_newest(world)
    world.pbs.sync = [sync(**{"verified-only": True, **run(1794969000, 1794969060, "connection error")})]
    verified(world, 1794969000 + HOUR)
    assert state(world())[0] == "waiting"
    rows = world.pbs.rows("copy-s3")
    rows.remove(next(r for r in rows if r["backup-id"] == "205" and r["backup-time"] == P - DAY))
    world.later(121)
    assert state(world()) == ("behind", 2, "The last sync failed and ended without this guest's newest backup")


@pytest.mark.parametrize("started,newest_checked,before_checked,state_", [
    (P, P + HOUR, P - HOUR, "waiting"),  # the run began with the backup: it is not after it
    (P + HOUR, P + HOUR, P - HOUR, "behind"),  # it began with the verification: it could not take the newest, but the one before
    (P + HOUR, P + HOUR + 1, P + HOUR, "waiting"),  # neither of the two could be taken
    (P + HOUR, P + HOUR + 1, P + HOUR - 1, "behind")])
def test_what_a_run_could_take_to_the_second(world, started, newest_checked, before_checked, state_):
    world.pbs.snapshots[("vault", "")] = [snap(205, P - DAY, verified="ok"), snap(205, P, verified="ok")]
    world.pbs.snapshots[("copy-s3", "")] = [snap(205, P - 2 * DAY)]
    verified(world, newest_checked)
    verified(world, before_checked, time=P - DAY)
    world.pbs.sync = [sync(**{"verified-only": True, **run(started, started + 60)})]
    assert state(world())[0] == state_


def test_a_first_backup_verified_after_the_run_is_not_missing(world):
    world.pbs.sync[0]["verified-only"] = True
    world.pbs.snapshots[("vault", "")] = [snap(205, P, verified="ok")]
    world.pbs.snapshots[("copy-s3", "")] = []
    verified(world, 1794969000 + HOUR)
    assert state(world()) == ("waiting", 1, None)
    verified(world, 1794969000 - HOUR)
    world.later(121)
    assert state(world())[0] == "missing"


@pytest.mark.parametrize("upid", [None, 5, "x"])
def test_a_verification_without_a_known_start(world, upid):
    without_newest(world)
    world.pbs.sync[0]["verified-only"] = True
    next(r for r in world.pbs.rows("vault") if r["backup-id"] == "205" and r["backup-time"] == P)["verification"] = {"state": "ok", "upid": upid}
    assert state(world())[0] == "behind"


# ---- a job that never ran ----

def test_a_job_that_never_ran(world):
    without_newest(world)
    world.pbs.sync = [sync(**NEVER_RAN, **{"next-run": NOW - 900})]
    assert state(world()) == ("unknown", None, "No run of the sync job is recorded")
    world.later(1)
    assert state(world()) == ("behind", 1, "The sync that was due has not started")
    world.pbs.sync = [sync(**NEVER_RAN, **{"next-run": None})]
    world.later(31)
    assert state(world())[0] == "unknown"


# ---- one list for each use ----

def test_a_list_is_read_again_after_a_run_and_old_ones_are_forgotten(world):
    class Pbs:
        asked = 0

        async def get(self, path, ns=""):
            self.asked += 1
            return [snap(205, P)]
    t = [1000.0]
    world()
    reader = PbsReader(world.servers[0], Pbs(), clock=lambda: t[0])

    async def go():
        for n in range(1, 6):
            await bc.read_place(bc.Place(reader, "copy-s3", "", by=[(bc.syncs([sync(**run(n, n))])[0], True)]))
            t[0] += 60
    asyncio.run(go())
    assert reader.client.asked == 5 and len(reader._cache._entries) == 2


# ---- filters that would take too long ----

@pytest.mark.parametrize("pattern", [
    ".*" * 24 + "x", "[0-9]?" * 24 + "x", "(|)" * 30 + "x", "(1|1|1|1|1|1|1|1)+x", "(11|11|1|1|1)*x", "((1|1)(1|1))+x", "((1+)+)+x", "(1?1?1?)+x",
    "(?:1|1|1|11)+x", "(1{1,9}){1,9}x", "(?:" + "|" * 44 + ")" + ("(" + "|" * 44 + ")") * 3 + "x"])
def test_a_filter_that_takes_a_search_step_by_step_too_long_is_answered_at_once(pattern):
    """None of them matches, and each says so soon, though Python's own search would take very long for most."""
    began = time.perf_counter()
    assert bc.included((f"regex:{pattern}",), "vm/123456789") is False and time.perf_counter() - began < 1


@pytest.mark.parametrize("pattern", ["^vm/(?:100|101|205)$", "^vm/[0-9]{3}$", "^(vm|ct)/2.*$", "^vm/2\\d+$", ".*/.*5.*", "^(vm|ct)?/?205$", "^vm/(20[0-9]|21[0-5])$"])
def test_filters_as_people_write_them_are_understood(pattern):
    assert bc.included((f"regex:{pattern}",), "vm/205") is True


def test_the_slowest_filters_that_are_understood_are_fast():
    began = time.perf_counter()
    for pattern in (".*.*.*x", "(" + "|" * 69 + ")(" + "|" * 69 + ")x", "(" + "1|" * 28 + ")[0-9]*[0-9]*x", "(1)*(1)*[0-9]*x"):
        assert bc.cheap(pattern), pattern
        for _ in range(20):
            assert bc.included((f"regex:{pattern}",), "vm/111111111") is False
    assert time.perf_counter() - began < 5


@pytest.mark.parametrize("pattern,yes,no", [
    ("^(vm/1[0-9]*|vm/2[0-9]*|ct/3[0-9]*|ct/4[0-9]*)$", "ct/412", "ct/512"), ("^vm/(1[0-9]{2}|2[0-9]{2})$", "vm/205", "vm/305"),
    ("^vm/(1[0-9]{2}|2[0-9]{2})$", "vm/299", "vm/2050"), ("((((a+)+)+)+)+|x/7", "x/7", "x/6"), ("^vm/2{2,3}$", "vm/222", "vm/2"),
    ("^vm/2{2,3}$", "vm/22", "vm/2222"), ("^vm/2{2,}$", "vm/22222", "vm/2"), ("^vm/2{2}$", "vm/22", "vm/222"), ("^vm/20?$", "vm/2", "vm/200"),
    ("^vm/2+$", "vm/22", "vm/"), ("^vm/2*$", "vm/", "vm/3"), ("^(vm/)?2$", "2", "vm/vm/2"), ("a{0}5", "vm/5", "vm/6"), ("(|2){3}5$", "vm/5", "vm/6"),
    ("^(1|22){2}$", "122", "1"), ("5$|^c", "vm/5", "vm/50"), ("[^0-9/]m", "vm/1", "/m"), ("^.m/\\d\\D?$", "vm/5", "vm/55"), ("", "vm/5", None)])
def test_what_a_regular_expression_matches(pattern, yes, no):
    assert bc.included((f"regex:{pattern}",), yes) is True
    assert no is None or bc.included((f"regex:{pattern}",), no) is False


def test_the_matcher_agrees_with_pythons_own_search():
    """On random patterns, short enough for Python to finish."""
    dice = random.Random(2)

    def some(depth: int) -> str:
        out = ""
        for _ in range(dice.randint(0, 3)):
            out += "(" + "|".join(some(depth - 1) for _ in range(dice.randint(1, 3))) + ")" if depth and dice.random() < .4 else dice.choice(
                ["v", "2", "/", ".", "\\d", "\\D", "[0-9]", "[^0-4]", "vm", "05", "(^)", "($)"])
            out += dice.choice(["", "", "*", "+", "?", "{2}", "{1,2}", "{2,}", "{0}", "*?"])
        return out
    for _ in range(3000):
        pattern = some(1)
        for group in ("vm/205", "ct/22", "v"):
            assert bc.included((f"regex:{pattern}",), group) is (re.search(pattern, group) is not None), (pattern, group)


def steps(pattern: str, group: str) -> int:
    work = bc.Work(10**9)
    bc.search(pattern, group, work)
    return 10**9 - work.left


def test_the_work_for_one_guest_is_bounded_to_the_step(monkeypatch):
    pattern, group = "^vm/.*5$", "vm/205"
    need = steps(pattern, group)
    for limit, answer in ((need, True), (need - 1, None)):
        monkeypatch.setattr(bc.Work.__init__, "__defaults__", (limit,))
        bc.included.cache_clear()
        assert bc.included((f"regex:{pattern}",), group) is answer
    # the filters of a job share it
    monkeypatch.setattr(bc.Work.__init__, "__defaults__", (2 * need - 1,))
    bc.included.cache_clear()
    assert bc.included((f"regex:{pattern}",) * 2, group) is None
    bc.included.cache_clear()


def test_the_longest_work_that_is_done_takes_milliseconds():
    pattern = ".*" * 99 + "x"
    assert bc.MAX_STEPS == 20_000 and steps(pattern, "vm/205") < bc.MAX_STEPS < steps(pattern, "vm/123456789")
    assert bc.included((f"regex:{pattern}",), "vm/205") is False
    assert bc.included((f"regex:{pattern}",), "vm/123456789") is None
    assert steps("(){999}x", "vm/205") < 1000  # {999} takes no longer than the text is
    bc.included.cache_clear()
    began = time.perf_counter()
    for vmid in range(100):
        bc.included((f"regex:{pattern}",) * 50, f"vm/{vmid}23456789")
    assert time.perf_counter() - began < 2


def test_a_filter_that_takes_too_long_makes_the_copy_unknown_and_lets_other_requests_through(world, monkeypatch):
    without_newest(world)
    world.guests = [{"type": "qemu", "vmid": v, "node": "node1"} for v in (205, 100000001, 100000002)]
    world.pbs.rows("vault").append(snap(100000001, P))
    world.pbs.sync[0]["group-filter"] = ["regex:" + ".*" * 99 + "x"]
    between = []
    sleep = asyncio.sleep

    async def seen(seconds):
        between.append(seconds)
        await sleep(seconds)
    monkeypatch.setattr(bc.asyncio, "sleep", seen)
    d = world()
    assert state(d) == ("excluded", None, "The sync job's group filter leaves this guest out")
    assert state(d, 100000001) == ("unknown", None, "The sync job's group filter was not understood")
    assert between.count(0) >= 3  # one for each guest


# ---- what the token may do ----

@pytest.mark.parametrize("rights,named", [
    ({"/datastore": ["Datastore.Backup"]}, "copy-s3, vault"), ({}, "copy-s3, vault"), ({"/datastore/vault": ["Datastore.Audit"]}, "copy-s3"),
    ({"/": ["Datastore.Audit"], "/datastore/vault": []}, "vault")])
def test_a_token_without_audit_makes_the_server_unknown(world, rights, named):
    world.pbs.rights = rights
    d = world()
    s = d["servers"][0]
    assert s["known"] is False and s["datastores"] == s["syncs"] == []
    assert s["why"] == f"The token has no Datastore.Audit on {named}: PBS hides jobs and backups from it"
    assert copies(d)[MAIN]["count"] is None and d["errors"] == [{"location": MAIN, "error": s["why"]}]


def test_a_storages_datastore_that_the_token_does_not_see(world):
    world.pbs.usage = world.pbs.usage[:1]  # PBS leaves vault out
    world.pbs.rights = {"/datastore/copy-s3": ["Datastore.Audit"]}
    assert "no Datastore.Audit on vault:" in world()["servers"][0]["why"]


def test_a_namespace_with_too_few_rights_of_its_own(world):
    namespaced(world)
    world.pbs.rights["/datastore/copy-s3/acme"] = ["Datastore.Backup"]
    d = world()
    assert d["servers"][0]["known"] and [x["role"] for x in d["locations"]] == ["primary"]
    assert d["errors"] == [{"location": "pbs-a/copy-s3/acme/lab", "error": "The token has no Datastore.Audit on this namespace"}]


@pytest.mark.parametrize("last,asked", [(19, True), (20, False)])
def test_the_longest_path_of_rights(world, last, asked):
    """/datastore/copy-s3/<ns> of 128 characters is asked about, one more is not: PBS would refuse the question."""
    ns = "/".join(["a" * 29] * 3 + ["a" * last])
    assert len(f"/datastore/copy-s3/{ns}") == (128 if asked else 129)
    namespaced(world, ns)
    world.pbs.rights["/datastore/copy-s3/" + "a" * 29] = ["Datastore.Backup"]
    assert len(world()["errors"]) == (1 if asked else 0)


def test_a_namespace_too_long_to_ask_about(world):
    ns = "/".join("a" * 30 for _ in range(4))
    namespaced(world, ns)
    d = world()
    assert d["errors"] == [] and state(d, where=f"pbs-a/copy-s3/{ns}")[0] == "synced"


@pytest.mark.parametrize("how,why", [(500, "The backup server answered with an error (500)"), (("data", []), "The backup server's answer was not understood"),
                                     (("data", {"/datastore/vault": 1}), "The backup server's answer was not understood"),
                                     (httpx.Response(200, text="x"), "The backup server's answer was not understood")])
def test_rights_that_cannot_be_read(world, how, why):
    world.pbs.broken["/access/permissions"] = how
    s = world()["servers"][0]
    assert (s["known"], s["why"]) == (False, why)


@pytest.mark.parametrize("mount,uses,known", [
    ("notmounted", None, True), ("mounted", None, False), ("nonremovable", None, False), (None, None, False), ("notmounted", "storage", False),
    ("notmounted", "source", False), ("notmounted", "target", False), ("notmounted", "a remote's", True)])
def test_an_unmounted_datastore_that_nothing_uses_is_not_asked_about(world, mount, uses, known):
    """PBS lists it to every token."""
    world.pbs.rights = {"/datastore/vault": ["Datastore.Audit"], "/datastore/copy-s3": ["Datastore.Audit"]}
    world.pbs.usage.append({"store": "usb-disk", "backend-type": "filesystem", **({"mount-status": mount} if mount else {})})
    if uses == "storage":
        world.storages.append({**world.storages[0], "storage": "usb", "datastore": "usb-disk"})
    elif uses:
        world.pbs.sync.append(sync("usb", store="usb-disk" if uses == "target" else "copy-s3", remote="elsewhere" if uses == "a remote's" else None,
                                   **{"remote-store": "vault" if uses == "target" else "usb-disk"}))
    d = world()
    s = d["servers"][0]
    assert s["known"] is known and ("usb-disk" in (s["why"] or "")) is not known
    assert any("usb-disk" in p for p in world.pbs.paths() if "permissions" in p) is not known
    if uses is None and known:
        assert d["errors"] == [] and [x["store"] for x in s["datastores"]] == ["vault", "copy-s3", "usb-disk"]


def test_a_right_that_does_not_propagate(world):
    namespaced(world)
    for ns, value in (("vault", True), ("copy-s3", True), ("vault/acme/lab", False), ("copy-s3/acme/lab", False)):
        world.pbs.propagate[f"/datastore/{ns}"] = value
    d = world()  # what the token may do in the namespace itself is enough there
    assert d["servers"][0]["known"] and state(d, where="pbs-a/copy-s3/acme/lab")[0] == "synced"
    world.pbs.propagate["/datastore/copy-s3"] = False
    world.later(31)
    tail = "The token's Datastore.Audit on copy-s3 does not propagate: PBS hides the jobs and backups of the namespaces from it"
    assert world()["servers"][0]["why"] == tail
    world.pbs.rights["/datastore/vault"] = []
    world.later(31)
    assert world()["servers"][0]["why"] == f"The token has no Datastore.Audit on vault: PBS hides jobs and backups from it. {tail}"


def test_a_right_whose_value_is_not_understood(world):
    world.pbs.broken["/access/permissions"] = ("data", {"/datastore/vault": {"Datastore.Audit": 1}})
    assert world()["servers"][0]["why"] == "The backup server's answer was not understood"


# ---- a copy with several sources of this cluster ----

SECOND = "pbs-a/vault2"


def second(world, *there, **job) -> None:
    """A storage on `vault2` too, and a sync job from there into copy-s3."""
    world.storages.append({**world.storages[0], "storage": "backup-new", "datastore": "vault2"})
    world.pbs.sync.append(sync("vault2-to-s3", **{"remote-store": "vault2", **job}))
    world.pbs.snapshots[("vault2", "")] = list(there)


def test_the_newest_backup_counts_wherever_it_is(world):
    second(world, snap(205, P + HOUR // 2), **run(P + HOUR, P + 2 * HOUR, "error"))
    d = world()
    assert d["errors"] == [] and state(d) == ("behind", 1, "vault2: The last sync failed and ended without this guest's newest backup")
    assert (d["locations"][2]["from"], d["locations"][2]["via"]) == (MAIN, "vault-to-s3")
    assert list(copies(d)) == [MAIN, SECOND, COPY] and list(copies(d, 210)) == [MAIN, COPY]  # vault2 holds nothing of 210
    world.pbs.rows("copy-s3").append(snap(205, P + HOUR // 2))
    world.later(121)
    assert state(world()) == ("synced", 0, None)


@pytest.mark.parametrize("job,state_", [
    (run(P + 2 * HOUR), "syncing"), (run(P - HOUR, P - 60), "waiting"), ({"group-filter": ["type:ct"]}, "excluded"),
    ({"group-filter": ["regex:["]}, "unknown"), (run(P + 2 * HOUR, P + 3 * HOUR), "behind")])
def test_each_source_is_judged_with_its_own_job(world, job, state_):
    second(world, snap(205, P + HOUR), **job)
    assert state(world())[0] == state_  # vault alone would be synced


def test_the_worst_source_counts(world):
    without_newest(world)
    second(world, snap(205, P + HOUR), **run(P - HOUR, P - 60))
    d = world()
    assert state(d) == ("behind", 2, "vault: The last sync ended without this guest's newest backup")
    world.pbs.sync[1]["group-filter"] = ["type:ct"]
    world.later(31)
    assert state(world())[:2] == ("behind", 1)  # what no job brings is not counted


def test_an_older_backup_that_a_sync_would_not_take_any_more_is_no_fault(world):
    """PBS copies nothing older than the copy's newest (src/server/pull.rs, last_sync_time)."""
    second(world, snap(205, P - HOUR))
    assert state(world()) == ("synced", 0, None)
    world.pbs.rows("vault").append(snap(205, NOW - HOUR))
    world.later(121)
    assert state(world()) == ("waiting", 1, None)
    world.pbs.rows("vault2").append(snap(205, P + 1))  # newer than the copy's: this one it would take
    world.later(121)
    assert state(world()) == ("behind", 2, "vault2: The last sync ended without this guest's newest backup")


def test_a_source_that_cannot_be_read_may_hold_the_newest_backup(world):
    second(world, snap(205, P - HOUR))
    world.pbs.broken["/admin/datastore/vault2/snapshots"] = 500
    d = world()
    assert state(d) == ("unknown", None, "vault2: The backup server answered with an error (500)")
    assert state(d, 210)[0] == "behind"


def test_two_sources_and_a_copy_of_the_copy(world):
    chain(world, snap(205, P))
    second(world, snap(205, P + HOUR))
    d = world()
    assert state(d)[:2] == state(d, where=THIRD)[:2] == ("behind", 1)
    for store in ("copy-s3", "third"):
        world.pbs.rows(store).append(snap(205, P + HOUR))
    world.later(121)
    d = world()
    assert state(d)[0] == state(d, where=THIRD)[0] == "synced"


def test_two_ways_from_one_source(world):
    """vault -> vault2 -> copy-s3 and vault -> copy-s3."""
    second(world, snap(205, P))
    world.pbs.sync.append(sync("a-first", store="vault2"))
    assert state(world())[0] == "synced"
    without_newest(world)
    world.pbs.sync[0]["group-filter"] = ["type:ct"]
    world.later(121)
    assert state(world())[0] == "behind"  # the other way does not leave it out


def test_what_a_storage_writes_into_a_copy_counts_for_the_next_one(world):
    chain(world, snap(205, P))
    world.pbs.rows("copy-s3").append(snap(205, P + HOUR))
    d = world()
    assert state(d)[0] == "synced" and state(d, where=THIRD)[:2] == ("behind", 1)


def test_a_copy_on_the_way_without_anything_newer_is_no_source_of_its_own(world):
    chain(world, snap(205, P - 2 * DAY), **run(P - HOUR, P - 60))
    without_newest(world)
    d = world()  # copy-s3 has yesterday's, which the second sync did not take; but it is today's that counts, and that one waits
    assert copies(d)[COPY]["last"] == P - DAY and state(d, where=THIRD)[0] == "waiting"


def test_what_the_first_place_no_longer_has_is_not_counted(world):
    chain(world, snap(205, P - 2 * DAY))
    rows = world.pbs.rows("vault")
    rows.remove(next(r for r in rows if r["backup-id"] == "205" and r["backup-time"] == P - DAY))  # copy-s3 still has it
    assert state(world(), where=THIRD)[:2] == ("behind", 1)


def test_two_sources_that_do_not_go_as_deep(world):
    namespaced(world)
    second(world, **{"max-depth": 0})
    world.storages[-1]["namespace"] = "acme/lab"
    world.pbs.snapshots[("vault2", "acme/lab")] = [snap(205, P + HOUR)]
    d = world()
    assert state(d, where="pbs-a/copy-s3/acme/lab") == ("excluded", None, "vault2/acme/lab: The sync job's max-depth leaves this namespace out")


# ---- what `errors` is about ----

def test_jobs_that_have_nothing_to_do_with_this_cluster_are_listed_and_no_error(world):
    world.pbs.usage.append({"store": "archive", "backend-type": "filesystem", "mount-status": "nonremovable"})  # no sizes, no garbage collection
    world.pbs.sync += [sync("inward", store="archive", remote="elsewhere"), sync("outward", store="archive", remote="elsewhere", **{"sync-direction": "push"}),
                       sync("here", store="archive", **{"remote-store": "attic"})]
    d = world()
    assert d["errors"] == [] and [s["id"] for s in d["servers"][0]["syncs"]] == ["here", "inward", "outward", "vault-to-s3"]
    assert state(d)[0] == "synced"


@pytest.mark.parametrize("job,named", [({}, True), ({"remote-store": "other"}, False), ({"remote-ns": "x"}, False)])
def test_a_pull_from_an_unknown_server_that_may_be_this_clusters_is_named(world, job, named):
    b = other_server()
    b.remotes, b.sync = [], [sync("pull-a", store="archive", remote="server-a", **job)]
    world.pbs.sync = []
    world.add_server(b)
    assert [("pull-a" in e["error"]) for e in world()["errors"]] == ([True] if named else [])


@pytest.mark.parametrize("depth,named", [(None, True), (2, True), (1, False)])
def test_a_pull_from_an_unknown_server_that_does_not_go_as_deep(world, depth, named):
    namespaced(world)
    b = other_server()
    b.remotes, b.sync = [], [sync("pull-a", store="archive", remote="server-a", **{"max-depth": depth})]
    world.pbs.sync = []
    world.add_server(b)
    assert len(world()["errors"]) == named


def test_what_is_said_about_a_job_that_writes_into_a_primary_place(world):
    """Nothing about one from another datastore: only copies are looked at. One from an unknown server is named."""
    world.pbs.sync.append(sync("other", store="vault", **{"remote-store": "attic"}))
    d = world()
    assert d["errors"] == [] and state(d)[0] == "synced" and copies(d)[MAIN]["count"] == 7
    world.pbs.sync[1] = sync("other", store="vault", remote="elsewhere", **{"remote-store": "attic"})
    world.later(31)
    d = world()
    assert [(e["location"], "addresses" in e["error"]) for e in d["errors"]] == [(MAIN, True)] and state(d)[0] == "synced"


# ---- a copy that can hold another guest's backups says nothing about them ----

def test_nothing_of_a_mixed_copy_is_given_as_this_guests(world):
    chain(world, snap(205, P, verified="failed"))
    world.pbs.sync.append(sync("other", **{"remote-store": "attic", "group-filter": ["group:vm/205"]}))
    d = world()
    for where in (COPY, THIRD):
        c = copies(d)[where]
        assert c.pop("why") and c == {"location": where, "count": None, "first": None, "last": None, "verified": None, "encrypted": None,
                                      "state": "unknown", "behind": None}
    assert copies(d)[MAIN]["count"] == 7 and copies(d, 210)[COPY]["count"] == 5
