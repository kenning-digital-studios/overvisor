# SPDX-License-Identifier: AGPL-3.0-or-later
"""The shared token down to nothing, where people sign in to Proxmox themselves: whose eyes read the backups, what is said about what was not read, and what works
without any token. The rules are those of docs/SECURITY.md; tests/test_personpve_sweep.py goes over every changing route."""
from __future__ import annotations

import asyncio
import copy
import json
import re
import subprocess
from dataclasses import replace
from pathlib import Path
from urllib.parse import unquote

import certifi
import httpx
import pytest
import respx

from app import backuplists, personpve
from app.clusters import parse_registry
from app.config import ConfigError
from app.content import shape_content
from app.pbs import PbsError
from app.site import BackupServer
from tests import pbsmock
from tests.conftest import ENDPOINTS, OPS_TOKEN_ID
from tests.pbsmock import HOUR, Pbs, snap
from tests.test_personpve import ADMIN
from tests.test_personpve_changes import AT, OTHER, POWER, Changes, Pve

PAGE, OVERVIEW, GUEST = "/api/v1/cluster/backups", "/api/v1/cluster/overview", "/api/v1/vms/node1/{}/backups"
LIST = "/api/v1/nodes/node1/storage/{}/content?content=backup"
EXAMPLE = json.loads((Path(__file__).parent / "personpve.backups.example.json").read_text())
SIGN_IN = {"storage": "tank-backup", "state": "sign_in", "text": "tank-backup: sign in to Proxmox to see its backups"}
PART = {"storage": "tank-backup", "state": "part", "text": "tank-backup: not all shown. Your Proxmox account may not see every backup on it"}
NOT_READ = "not known: tank-backup was not read (sign in to Proxmox)"
SERVER = {"storage": "backup-a", "type": "pbs", "server": "10.20.0.44", "datastore": "vault", "content": "backup", "username": "backup@pbs!acme-lab", "shared": 1}
TANK = {"storage": "tank-backup", "type": "dir", "path": "/tank", "content": "backup", "shared": 1}


def tank(vmid: int, at: float, kind: str = "qemu") -> dict:
    return {"volid": f"tank-backup:backup/vzdump-{kind}-{vmid}-{int(at)}.vma.zst", "content": "backup", "ctime": int(at), "size": 34359738368, "format": "vma.zst", "subtype": kind, "vmid": vmid}


class Backups(Pve):
    """Proxmox with two backup storages. As the real one it leaves out what an account may not see, without a word."""

    def __init__(self, clock):
        super().__init__(clock)
        self.now = clock.wall()
        self.storages, self.jobs = [SERVER, TANK], []
        self.guests = [{"type": "qemu", "vmid": 205, "name": "db-1", "node": "node1"}, {"type": "qemu", "vmid": 210, "name": "web-1", "node": "node2"},
                       {"type": "lxc", "vmid": 301, "name": "dns-1", "node": "node1"}]
        self.files = [tank(210, self.now - 5 * HOUR), tank(301, self.now - 5 * HOUR, "lxc")]
        self.volumes: dict[str, list] = {}  # of the storages on a backup server
        self.hidden: dict[str, set[int]] = {}  # user -> guests without VM.Backup
        self.read: list[tuple[str, str]] = []  # (user, path) of each list of backups
        self.up.override = self.said

    def said(self, path, params):
        nodes = [{"type": "node", "node": n, "status": "online", "maxcpu": 8, "maxmem": 1 << 36, "mem": 1 << 30, "cpu": 0.1} for n in ("node1", "node2")]
        got = {"/storage": self.storages, "/cluster/resources": [*nodes, *({"status": "running", **g} for g in self.guests)], "/cluster/backup": self.jobs, "/cluster/backup-info/not-backed-up": []}
        return (200, {"data": copy.deepcopy(got[path])}) if path in got else None

    async def __call__(self, request):
        path = request.url.path.removeprefix("/api2/json")
        user = self.owner(unquote(request.headers.get("cookie", "").removeprefix("PVEAuthCookie=")))
        self.entries = ["/", "/vms", *(f"/vms/{v}" for vs in self.hidden.values() for v in vs)]
        if request.url.params.get("content") == "backup" and "/content" in path:
            self.read.append((user or "a token", path))
            got = await super().__call__(request)
            if got.status_code != 200 or user is None and OPS_TOKEN_ID not in request.headers.get("authorization", ""):
                return got if got.status_code != 200 else httpx.Response(200, json={"data": []})
            rows = self.files if "tank-backup" in path else self.volumes.get(path.split("/")[4], [])
            return httpx.Response(200, json={"data": [r for r in rows if r["vmid"] not in self.hidden.get(user, set()) and str(r["vmid"]) == request.url.params.get("vmid", str(r["vmid"]))]})
        if path == "/access/permissions" and self.hidden:  # with an entry of its own a path is in everybody's list, but for those who may do nothing there
            every, self.perms = self.perms, {**self.perms, **{e: {} if int(e[5:]) in self.hidden.get(user, ()) else self.perms["/vms"] for e in self.entries[2:]}}
            try:
                return await super().__call__(request)
            finally:
                self.perms = every
        return await super().__call__(request)


class World(Changes):
    own_sign_in = True

    def __init__(self, settings, jwks, tmp_path, router):
        token = tmp_path / "pbs-token"
        token.write_text(pbsmock.SECRET)
        server = BackupServer(id="pbs-a", name="Backup server A", endpoint="https://10.20.0.44:8007", host="10.20.0.44", port=8007, tls_name="pbs-a.acme.example",
                              cert=certifi.where(), token_id=pbsmock.TOKEN_ID, token_file=str(token), addresses=(), labels={})
        super().__init__(replace(settings, site=replace(settings.site, backup_servers=(server,))), jwks, tmp_path, router)
        router.clear()
        self.pve = {AT: Backups(self.clock)}
        router.route(host__in=tuple(httpx.URL(e).host for e in ENDPOINTS)).mock(side_effect=self.pve[AT])
        self.pbs = Pbs()
        self.pbs.snapshots = {("vault", ""): [snap(205, int(self.p.now) - 5 * HOUR, verified="ok")]}
        router.route(host="10.20.0.44", port=8007).mock(side_effect=lambda r: self.pbs.handler(r))

    def page(self, who) -> dict:
        r = who.ask("GET", PAGE)
        assert r.status_code == 200, r.text
        return r.json()["data"]

    def attention(self, who) -> dict:
        """After the background has read."""
        for _ in range(200):
            c = next(x for x in who.ask("GET", "/api/v1/attention").json()["data"]["checked"] if x["source"] == "backups")
            if "Not read yet" not in json.dumps(c):
                return c
            self.c.portal.call(asyncio.sleep, 0.01)
        raise AssertionError(c)

    def later(self, seconds: float) -> None:
        self.clock.t += seconds


@pytest.fixture
def world(settings, jwks, tmp_path):
    with respx.mock(assert_all_called=False, assert_all_mocked=True) as router:
        x = World(settings, jwks, tmp_path, router).start()
        yield x
        for c in x.opened:
            c.__exit__(None, None, None)
        if x.own_sign_in:
            assert x.p.token == [], "the ops token was used"


@pytest.fixture
def me(world):
    p = world.person()
    p.sign_in()
    return p


def guests(page: dict, *keys: str) -> dict[int, tuple]:
    return {g["vmid"]: tuple(g[k] for k in keys) for g in page["guests"]}


# ---- rule 1: the token on no request ----------------------------------------------------------------------------------

def test_rule_1_no_read_uses_the_token_signed_in_or_not_in_the_background_too(world):
    world.start(node_config=True, sdn_config=True)
    p = world.person()
    sample = {"node": "node1", "vmid": "205", "storage": "tank-backup", "cid": AT, "upid": "UPID:node1:00001234:00005678:6763F1A0:qmstart:205:root@pam:"}
    apps = (world.c.app, world.c.app.state.clusters[AT].app)
    paths = sorted({r.path for a in apps for r in a.routes if "GET" in (getattr(r, "methods", None) or ()) and r.path.startswith("/api/") and "callback" not in r.path})
    assert len(paths) > 60
    for signed_in in (False, True):
        if signed_in:
            p.sign_in()
        for path in paths:
            for query in ("", "?target=node2") if path.endswith("/migrate") else ("?content=backup",) if path.endswith("/content") else ("",):
                world.later(61)
                p.ask("GET", re.sub(r"\{(\w+)\}", lambda m: sample.get(m[1], "x1"), path) + query)
        world.attention(p)
        world.later(400)  # and once more in the background
        world.attention(p)
    assert world.p.token == [] and {u for u, _ in world.p.read} == {f"{ADMIN}@entra"}


# ---- rule 2: a cluster without a token, and one whose token Proxmox refuses -------------------------------------------

ASKED = ("GET", "/access/permissions")  # the token's one read: what it may do itself


def token_asked(world) -> int:
    """How often since the last look; anything else that the token did fails here."""
    n = len(world.p.token)
    assert world.p.token == [ASKED] * n
    world.p.token.clear()
    return n


def bare(world) -> None:
    world.open(world.entry(AT, endpoints=ENDPOINTS, node_config=True, sdn_config=True))


REGISTRY = {"id": AT, "name": AT, "endpoints": list(ENDPOINTS), "ca": "/run/secrets/ca", "read_token_id": "overvisor@pve!console", "read_token_file": "/run/secrets/read"}


def test_rule_2_the_two_keys_may_be_left_out_only_where_people_sign_in(world):
    e, = parse_registry(json.dumps([{**REGISTRY, "person_signin": "entra", "sdn_config": True, "node_config": True}]))
    assert not e.has_ops and e.sdn_config and e.node_config
    with pytest.raises(ConfigError, match="needs an ops token"):
        parse_registry(json.dumps([{**REGISTRY, "sdn_config": True}]))


def test_rule_2_without_a_token_everything_goes_under_the_persons_name(world):
    bare(world)
    p = world.person()
    assert p.ask("GET", "/api/v1/me").json()["writes"] is True
    assert p.ask("POST", "/api/v1/vms/node1/205/power", json={"action": "start"}).json()["code"] == "pve_signin"
    p.sign_in()
    assert p.ask("POST", "/api/v1/vms/node1/205/power", json={"action": "start"}).status_code == 202
    assert guests(world.page(p), "count") == {205: (1,), 210: (1,), 301: (1,)}


def test_rule_2_a_token_file_that_is_missing_stops_nothing_else(world):
    world.open(world.entry(AT, endpoints=ENDPOINTS, ops_token_id=OPS_TOKEN_ID, ops_token_file="/nowhere/ops-token"))
    p = world.person()
    p.sign_in()
    assert p.ask("POST", "/api/v1/vms/node1/205/power", json={"action": "start"}).status_code == 202


@pytest.mark.parametrize("own,says", [("no token", "this cluster has none"), (None, "does not say that it has"), ({"/": {}, "/sdn": {}}, "does not say that it has")])
def test_rule_2_what_an_undo_needs_is_asked_before_the_change(world, own, says):
    if own == "no token":
        bare(world)
    else:
        world.start(sdn_config=True)
        world.p.own = own
    ctx = world.c.app.state.clusters[AT].app.state.ops01.ctx

    def ask(*a):
        return world.c.portal.call(ctx.undo_problem, *a)
    assert "needs Overvisor's own token for the undo" in ask("/", "Sys.Modify") and says in ask("/", "Sys.Modify") and says in ask("/sdn", "SDN.Allocate")
    world.p.own = {"/": {"Sys.Modify": 1}, "/sdn": {"SDN.Allocate": 1}}
    assert (ask("/", "Sys.Modify") is None) is (own != "no token")
    assert token_asked(world) == (0 if own == "no token" else 4)  # each time anew: nothing is kept


def test_rule_2_a_token_whose_secret_is_dead_is_no_way_back(world):
    """The token exists with its rights, but the file holds an old secret (it was made anew elsewhere): the undo would get 401."""
    world.start(sdn_config=True)
    fake = world.p
    fake.own = {"/": {"Sys.Modify": 1}, "/sdn": {"SDN.Allocate": 1}}
    answer = fake.up.handler

    def dead(request):
        if request.headers["authorization"].startswith(f"PVEAPIToken={OPS_TOKEN_ID}="):
            return httpx.Response(401, json={"data": None})
        return answer(request)
    fake.up.handler = dead
    ctx = world.c.app.state.clusters[AT].app.state.ops01.ctx
    assert world.c.portal.call(ctx.undo_problem, "/", "Sys.Modify") is not None and token_asked(world) == 1


def test_rule_2_without_an_answer_about_the_token_there_is_no_way_back(world):
    world.start(sdn_config=True)
    world.p.own = {"/": {"Sys.Modify": 1}}
    ctx = world.c.app.state.clusters[AT].app.state.ops01.ctx
    assert world.c.portal.call(ctx.undo_problem, "/", "Sys.Modify") is None and token_asked(world) == 1
    for how in (httpx.ConnectError("refused"), httpx.ReadTimeout("late"), httpx.Response(500, json={"data": None}), httpx.Response(200, json={"data": []}), httpx.Response(200, text="?")):
        world.p.broken[("", ASKED[1])] = how
        assert "no node answered" in world.c.portal.call(ctx.undo_problem, "/", "Sys.Modify"), how
    assert token_asked(world) >= 5


# ---- rule 3: the backup server gives the rows that Proxmox gives ------------------------------------------------------

T = 1791000000
UPID = "UPID:pbs-a:00004A21:0012D5B0:00000003:6AC0A0A0:verificationjob:x:root@pam:"


def pbs(vmid, at, **more) -> dict:
    return {"backup-type": "vm", "backup-id": str(vmid), "backup-time": at, "owner": "backup@pbs!acme-lab", "protected": False, "size": 1000 + vmid,
            "files": [{"filename": "drive-scsi0.img.fidx", "crypt-mode": "none", "size": 1}, {"filename": "index.json.blob", "crypt-mode": "none", "size": 1}], **more}


def pve(vmid, when, at, kind="vm", **more) -> dict:
    return {"volid": f"backup-a:backup/{kind}/{vmid}/{when}", "content": "backup", "format": f"pbs-{kind}", "subtype": "qemu" if kind == "vm" else "lxc", "vmid": vmid, "ctime": at,
            "size": 1000 + vmid, **more}


SEALED = [{"filename": "drive-scsi0.img.fidx", "crypt-mode": "encrypt", "size": 1}, {"filename": "client.log.blob", "crypt-mode": "none"}, {"filename": "index.json.blob", "crypt-mode": "sign-only"}]
# One answer of each side about the same invented backups
RECORDED = [
    (pbs(205, T, verification={"state": "ok", "upid": UPID}), pve(205, "2026-10-03T04:00:00Z", T, verification={"state": "ok", "upid": UPID})),
    (pbs(301, T + 60, **{"backup-type": "ct"}), pve(301, "2026-10-03T04:01:00Z", T + 60, "ct")),
    (pbs(206, T + 120, fingerprint="a1:b2", files=SEALED), pve(206, "2026-10-03T04:02:00Z", T + 120, encrypted="a1:b2")),
    (pbs(207, T + 180, files=SEALED), pve(207, "2026-10-03T04:03:00Z", T + 180, encrypted="1")),
    (pbs(208, T + 240, verification={"state": "failed", "upid": UPID}), pve(208, "2026-10-03T04:04:00Z", T + 240, verification={"state": "failed", "upid": UPID})),
    (pbs(209, T + 300, protected=True), pve(209, "2026-10-03T04:05:00Z", T + 300, protected=1)),
    (pbs(210, T + 360, comment="web-1\nbefore the update"), pve(210, "2026-10-03T04:06:00Z", T + 360, notes="web-1\nbefore the update")),
    ({k: v for k, v in pbs(211, T + 420).items() if k != "size"}, {**pve(211, "2026-10-03T04:07:00Z", T + 420), "size": 1}),  # unfinished
    (pbs(0, T, **{"backup-type": "host", "backup-id": "admin-pc"}), None),
]


def recorded(ns: str = "") -> tuple[list[dict], list[dict]]:
    return [a for a, _ in RECORDED], [b for _, b in RECORDED if b]


def test_rule_3_the_rows_are_those_of_proxmox():
    ours, theirs = recorded()
    rows, owners = backuplists.as_proxmox(ours)
    assert [{**r, "volid": f"backup-a:{r['volid']}"} for r in rows] == theirs and owners == {"backup@pbs!acme-lab"}
    assert shape_content([{**r, "volid": f"backup-a:{r['volid']}"} for r in rows]) == shape_content(theirs)


@pytest.mark.parametrize("data", [None, {}, [5], [{"backup-type": "vm"}], [pbs(205, "x")], [pbs(205, -1)], [pbs(205, 1 << 60)], [{**pbs(1, T), "backup-id": 205}]])
def test_rule_3_an_answer_that_is_not_understood_is_no_list(data):
    with pytest.raises(PbsError):
        backuplists.as_proxmox(data)


@pytest.mark.parametrize("ns", ["", "site-1/lab"])
def test_rule_3_the_page_cannot_tell_the_difference(world, me, ns):
    """The same page from the backup server, and as a cluster without the setting shows it, from Proxmox with the ops token."""
    st = {**SERVER, **({"namespace": ns} if ns else {})}
    ours, theirs = recorded()
    world.p.storages = [st]
    world.p.guests = [{"type": "lxc" if v == 301 else "qemu", "vmid": v, "name": f"g{v}", "node": "node1"} for v in (205, 301, 206, 207, 208, 209, 211)]
    world.pbs.snapshots = {("vault", ns): ours, **({("vault", ""): [pbs(212, T)]} if ns else {})}
    world.p.volumes["backup-a"] = theirs
    new = [world.page(me), me.ask("GET", OVERVIEW).json()["data"]["backups"], *(me.ask("GET", GUEST.format(v)).json()["data"] for v in (205, 206, 211)), me.ask("GET", LIST.format("backup-a")).json()["data"]]
    assert world.p.token == [] and not [x for x in world.p.read]
    world.own_sign_in = False
    world.start(person_signin=None)
    old = [world.page(me), me.ask("GET", OVERVIEW).json()["data"]["backups"], *(me.ask("GET", GUEST.format(v)).json()["data"] for v in (205, 206, 211)), me.ask("GET", LIST.format("backup-a")).json()["data"]]
    assert world.p.token != []

    def as_before(v):
        if isinstance(v, dict):
            return {k: as_before(x) for k, x in v.items() if k not in ("unread", "unknown", "listed_with")}
        return [as_before(x) for x in v] if isinstance(v, list) else v
    assert as_before(new) == as_before(old) and '"unread"' not in json.dumps(old) and '"unknown"' not in json.dumps(old) and old[0]["guests"] and new[0]["unread"] == []


@pytest.mark.parametrize("how", ["connect", "timeout", 500, "no right"])
def test_rule_3_a_backup_server_that_gives_no_list_is_unread_and_never_no_backups(world, me, how):
    if how == "no right":
        world.pbs.rights = {"/": []}
    else:
        world.pbs.broken[""] = how
    d = world.page(me)
    assert [e["storage"] for e in d["errors"]] == ["backup-a"] and "Could not be read" in d["errors"][0]["error"]
    assert guests(d, "late", "unknown")[205] == (False, "not known: backup-a was not read") and guests(d, "late", "unknown")[210] == (False, None)
    g = me.ask("GET", GUEST.format(205)).json()["data"]
    assert g["backups"] == [] and [e["storage"] for e in g["errors"]] == ["backup-a"]
    r = me.ask("GET", LIST.format("backup-a"))
    assert (r.status_code, r.json()["error"]) == (502, "backup_server")
    c = world.attention(me)
    assert c["state"] == "unknown" and "backup-a" in json.dumps(c)


@pytest.mark.parametrize("change", [{"owner": "backup@pbs!other-lab"}, {"owner": None}])
def test_rule_3_backups_of_somebody_else_in_the_same_place_are_not_shown_as_ours(world, me, change):
    """Another cluster may write there, with the same numbers. Whether Proxmox sees those cannot be known, so it is asked, by the person."""
    world.pbs.snapshots[("vault", "")] = [{**snap(210, int(world.p.now) - HOUR), **change}, snap(205, int(world.p.now) - HOUR)]
    nobody = world.person(OTHER, 2)
    assert {u["storage"] for u in world.page(nobody)["unread"]} == {"backup-a", "tank-backup"} and guests(world.page(nobody), "count")[210] == (0,)
    world.page(me)
    assert (f"{ADMIN}@entra", "/nodes/node1/storage/backup-a/content") in world.p.read


def test_rule_3_whose_a_backup_is():
    assert backuplists.theirs({"a@pbs", "a@pbs!x"}, "a@pbs") and backuplists.theirs(set(), "a@pbs!x")
    assert not backuplists.theirs({"a@pbs"}, "a@pbs!x") and not backuplists.theirs({"ab@pbs"}, "a@pbs") and not backuplists.theirs({"a@pbs"}, None)


# ---- rule 4: other storages, for the person who looks -----------------------------------------------------------------

def test_rule_4_without_a_ticket_nothing_is_asked_and_that_is_said(world):
    p = world.person()
    d = world.page(p)
    assert d["known"] and d["unread"] == [SIGN_IN] and d["errors"] == [] and world.p.read == []
    assert guests(d, "late", "unknown", "count") == {205: (False, None, 1), 210: (False, NOT_READ, 0), 301: (False, NOT_READ, 0)}
    t = p.ask("GET", OVERVIEW).json()["data"]["backups"]
    assert (t["known"], t["count"], t["unknown"], t["unread"]) == (True, 0, 2, [SIGN_IN])
    r = p.ask("GET", LIST.format("tank-backup")).json()
    assert r["data"] == [] and r["unread"] == [SIGN_IN]
    g = p.ask("GET", GUEST.format(210)).json()["data"]
    assert g["backups"] == [] and g["unread"] == [SIGN_IN] and g["errors"] == []


def test_rule_4_signed_in_with_every_right_the_list_is_whole(world, me):
    d = world.page(me)
    assert d["unread"] == [] and guests(d, "late", "unknown", "count") == {205: (False, None, 1), 210: (False, None, 1), 301: (False, None, 1)}
    world.p.files.clear()
    world.later(100)
    assert guests(world.page(me), "late", "unknown")[210] == (True, None)


def test_rule_4_two_people_one_after_the_other_never_share_a_list(world, me):
    other = world.person(OTHER, 2)
    other.sign_in()
    world.p.hidden[f"{OTHER}@entra"] = {210}
    for _ in range(2):  # the second time from what is kept
        whole, half = world.page(me), world.page(other)
        assert whole["unread"] == [] and guests(whole, "count", "unknown")[210] == (1, None)
        assert half["unread"] == [PART] and guests(half, "count", "late")[210] == (0, False) and "read only in part" in guests(half, "unknown")[210][0]
        assert guests(half, "count", "unknown")[301] == (1, None)
        for who, n, unread in ((me, 1, []), (other, 0, [PART])):
            assert len(who.ask("GET", GUEST.format(210)).json()["data"]["backups"]) == n
            r = who.ask("GET", LIST.format("tank-backup")).json()
            assert r["unread"] == unread and ("-210-" in json.dumps(r["data"])) is bool(n)
            assert who.ask("GET", OVERVIEW).json()["data"]["backups"]["unread"] == unread
    third = world.person("bob@acme.example", 3)
    assert world.page(third)["unread"] == [SIGN_IN] and "-210-" not in json.dumps(world.page(third))


def test_rule_4_nothing_is_left_after_a_sign_out(world, me):
    assert guests(world.page(me), "count")[210] == (1,)
    me.ask("DELETE", me.at(AT))
    assert guests(world.page(me), "count")[210] == (0,) and world.page(me)["unread"] == [SIGN_IN]
    n = len(world.p.read)
    me.sign_in()
    world.page(me)
    assert len(world.p.read) > n, "a new sign-in reads for itself"


def test_rule_4_a_ticket_that_proxmox_no_longer_takes(world, me):
    world.p.disabled.add(f"{ADMIN}@entra")
    assert world.page(me)["unread"] == [SIGN_IN] and not me.state()["signed_in"]


def test_rule_4_rights_taken_away_a_moment_ago_do_not_make_a_short_list_whole(world, me):
    me.ask("GET", GUEST.format(301))  # the rights are kept from here
    world.later(40)
    world.p.hidden[f"{ADMIN}@entra"] = {210}
    g = me.ask("GET", GUEST.format(210)).json()["data"]
    assert g["backups"] == [] and [u["state"] for u in g["unread"]] == ["part"]


ALL = {"/vms": {"VM.Backup": 1}, "/storage": {"Datastore.AllocateSpace": 1}}


@pytest.mark.parametrize("perms,entries,whole", [
    (ALL, {"/"}, True), ({**ALL, "/vms/100": {"VM.Backup": 0}}, {"/vms/100"}, True), ({**ALL, "/storage/tank": {"Datastore.AllocateSpace": 0}}, {"/storage/tank"}, True),
    ({"/vms": {"VM.Backup": 1}, "/storage/tank": {"Datastore.AllocateSpace": 0}}, {"/"}, True),
    ({}, {"/"}, False), ({**ALL, "/vms": {"VM.Backup": 0}}, {"/"}, False), ({**ALL, "/vms": {"VM.Audit": 1}}, {"/"}, False), ({**ALL, "/storage": {"Datastore.AllocateSpace": 0}}, {"/"}, False),
    ({**ALL, "/vms/100": {"VM.Audit": 1}}, {"/"}, False),
    (ALL, {"/vms/100"}, False), (ALL, {"/storage/tank"}, False), (ALL, {"/pool/secret"}, False),  # nothing is allowed there, so Proxmox's list leaves it out
    (ALL, {"/storage/other", "/nodes/node1"}, True), ({**ALL, "/storage/tank": {"Datastore.Audit": 1}}, {"/"}, False)])
def test_rule_4_when_a_list_is_whole(perms, entries, whole):
    assert personpve.all_backups(perms, entries, "tank") is whole


def test_rule_4_an_empty_list_of_entries_is_not_a_proof_that_nothing_is_hidden():
    """The read token itself needs an entry. An empty list: Proxmox does not show them to it."""
    assert not personpve.all_backups(ALL, set(), "tank")


def test_rule_4_rights_that_cannot_be_read_are_not_all(world, me, monkeypatch):
    async def none(self, t):
        return None
    monkeypatch.setattr(personpve.SignIns, "_permissions", none)
    assert world.page(me)["unread"] == [PART]


# ---- rule 5: no false alarm, and no false calm ------------------------------------------------------------------------

def test_rule_5_attention_is_ok_when_every_guest_is_fine_by_the_backup_server(world):
    p = world.person()
    assert world.attention(p)["state"] == "unknown" and "tank-backup" in json.dumps(world.attention(p))
    assert "2 guests have no current backup on what was read" in json.dumps(world.attention(p))
    world.pbs.snapshots[("vault", "")] += [snap(210, int(world.p.now) - HOUR), snap(301, int(world.p.now) - HOUR, kind="ct")]
    world.later(400)
    world.attention(p)
    world.c.portal.call(asyncio.sleep, 0.2)
    assert world.attention(p)["state"] == "ok"


def test_rule_5_attention_is_the_same_for_whoever_is_signed_in(world, me):
    world.page(me)
    assert world.attention(me)["state"] == "unknown"


@pytest.mark.parametrize("storages", [[TANK], [SERVER, TANK], []])
def test_rule_5_attention_is_ok_without_a_guest(world, storages):
    world.p.guests, world.p.storages = [], storages
    assert world.attention(world.person())["state"] == "ok"


def test_rule_5_what_is_late_on_storages_that_were_all_read_is_said(world):
    world.p.storages = [SERVER]
    p = world.person()
    assert guests(world.page(p), "late", "unknown") == {205: (False, None), 210: (True, None), 301: (True, None)}
    world.attention(p)
    items = [i for i in p.ask("GET", "/api/v1/attention").json()["data"]["items"] if i["kind"] == "backup"]
    assert len(items) == 1 and items[0]["where"]["count"] == 2


# ---- rule 6: checks and restores --------------------------------------------------------------------------------------

def test_rule_6_the_checks_and_a_restore_ask_for_the_sign_in(world):
    p = world.person()
    asked = [("GET", "/api/v1/vms/node1/205/migrate?target=node2", None), ("GET", "/api/v1/cts/node1/301/migrate?target=node2", None),
             ("POST", "/api/v1/vms/node1/205/move/plan", {"cluster": "lab2", "node": "node1"}), ("POST", "/api/v1/vms/node1/restore", {"archive": "tank-backup:backup/x", "vmid": 999})]
    for method, path, body in asked:
        r = p.ask(method, path, **({"json": body} if body else {}))
        assert (r.status_code, r.json().get("code")) == (409, "pve_signin"), path
    assert world.p.read == [] == world.p.changes


def test_rule_6_the_reads_inside_a_restore_are_the_persons(world, me):
    volid = world.p.files[0]["volid"]
    r = me.ask("POST", "/api/v1/vms/node1/restore", json={"archive": volid, "vmid": 999, "storage": "local-lvm"})
    assert world.p.read == [(f"{ADMIN}@entra", "/nodes/node1/storage/tank-backup/content")], r.text
    world.p.hidden[f"{ADMIN}@entra"] = {210}
    r = me.ask("POST", "/api/v1/vms/node1/restore", json={"archive": volid, "vmid": 999})
    assert (r.status_code, r.json()["error"]) == (404, "not_found")


# ---- what the page is built from --------------------------------------------------------------------------------------

def test_the_example_has_the_keys_of_the_answers(world):
    world.p.jobs = [{"id": "backup-night", "schedule": "06:00", "storage": "tank-backup", "all": 1, "enabled": 1, "mode": "snapshot", "next-run": 1798696800, "comment": "Every night"}]
    p, other = world.person(), world.person(OTHER, 2)
    world.p.hidden[f"{OTHER}@entra"] = {301}

    def answers(who) -> dict:
        return {"backups_page": who.ask("GET", PAGE).json(), "overview_backups": who.ask("GET", OVERVIEW).json()["data"]["backups"], "guest_backups": who.ask("GET", GUEST.format(210)).json(),
                "restore_list": who.ask("GET", LIST.format("tank-backup")).json()}
    got = {"not_read": answers(p)}
    p.sign_in()
    other.sign_in()
    got |= {"whole": answers(p), "part": answers(other)}
    for state, answer in got.items():
        for name, a in answer.items():
            want = EXAMPLE[name][state]
            assert set(a) == set(want), (name, state)
            data, wanted = (a["data"], want["data"]) if isinstance(a.get("data"), dict) else (a, want)
            assert set(data) == set(wanted) and data["unread"] == wanted["unread"], (name, state)
        for key in ("guests", "jobs"):
            assert set(answer["backups_page"]["data"][key][0]) == set(EXAMPLE["backups_page"][state]["data"][key][0])
    page, want = got["not_read"]["backups_page"]["data"], EXAMPLE["backups_page"]["not_read"]["data"]
    assert guests(page, "late", "unknown", "count") == guests(want, "late", "unknown", "count")
    assert guests(got["part"]["backups_page"]["data"], "unknown") == guests(EXAMPLE["backups_page"]["part"]["data"], "unknown")
    assert p.ask("DELETE", p.at(AT)).status_code == 200
    r = p.ask("POST", POWER, json={"action": "shutdown"})
    assert {"status": r.status_code, "body": r.json()} == EXAMPLE["no_ticket"]


def test_with_nothing_read_at_all_the_page_says_so(world):
    world.p.storages = [TANK]
    p = world.person()
    d, want = world.page(p), EXAMPLE["backups_page"]["nothing_read"]["data"]
    assert [d[k] for k in ("known", "why", "unread", "errors")] == [want[k] for k in ("known", "why", "unread", "errors")]
    t = p.ask("GET", OVERVIEW).json()["data"]["backups"]
    assert t == EXAMPLE["overview_backups"]["nothing_read"]


def test_after_a_change_the_lists_are_read_again(world, me):
    world.page(me)
    me.ask("GET", GUEST.format(210))
    world.p.files.pop(0)
    world.c.app.state.clusters[AT].app.state.ops01.invalidate("backups")
    assert me.ask("GET", GUEST.format(210)).json()["data"]["backups"] == []


# ---- what the documents say -------------------------------------------------------------------------------------------

DOCS = Path(__file__).resolve().parents[2] / "docs"


def test_the_documents_say_when_a_connected_backup_server_still_needs_the_sign_in(world):
    world.p.storages = [SERVER]
    world.pbs.snapshots[("vault", "")] = [snap(205, int(world.p.now) - HOUR), {**snap(900, int(world.p.now) - HOUR), "owner": "backup@pbs!old"}]
    page = world.page(world.person(OTHER, 2))
    assert [u["state"] for u in page["unread"]] == ["sign_in"] and guests(page, "count")[205] == (0,)  # one foreign backup of another number is enough
    for name in ("SECURITY.md", "INSTALL.md", "UPGRADING.md"):
        text = (DOCS / name).read_text()
        part = text[text.index({"SECURITY.md": "### Which backups are shown", "INSTALL.md": "### Limits", "UPGRADING.md": ": the shared token can go\n"}[name]):][:1800]
        assert "owner" in part or "belong" in part, name


@pytest.mark.parametrize("name,start,word", [
    ("SECURITY.md", "### What still uses the write token", "secret"),
    ("UPGRADING.md", ": the shared token can go\n", "read-only"),
    ("INSTALL.md", "**8. Only for A", "set `OVERVISOR_PVE_OPS_TOKEN=/dev/null`"),
])
def test_the_documents_tell_of_a_dead_secret_a_read_only_cluster_and_the_token_file(name, start, word):
    text = (DOCS / name).read_text()
    assert word in text[text.index(start):][:2600]


def test_install_step_3_does_not_keep_an_empty_file_as_the_way_back(tmp_path):
    """`pveum` fails once (no quorum); the second run must write the file, not say that it is there."""
    text = (DOCS / "INSTALL.md").read_text()
    block = text[text.index("**3. Write the rights into a file.**"):].split("```bash\n")[1].split("```")[0].replace("/root/", f"{tmp_path}/")
    fake = tmp_path / "pveum"
    for body in ("exit 1", """echo '[{"path":"/","roleid":"OvervisorCluster","propagate":0,"type":"user","ugid":"overvisor-ops@pve"}]'"""):
        fake.write_text(f"#!/bin/sh\n{body}\n")
        fake.chmod(0o755)
        subprocess.run(["bash", "-c", block], env={"PATH": f"{tmp_path}:/usr/bin:/bin"}, capture_output=True, check=False)
    assert "OvervisorCluster" in (tmp_path / "overvisor-ops-rights.txt").read_text()
