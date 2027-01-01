# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 2, point 11 of the third fix round: while a task holds a container, Proxmox does not answer its status/current and interfaces
(test cluster: a rollback of 70 s), and answers its config with `lock`. No request waits for them, and no endpoint is blamed."""
import asyncio
import time

import httpx
import pytest

from app.lxcview import LIVE_VALUES
from tests.conftest import ENDPOINTS, WRITE_HEADERS as H
from tests.test_lxc02_actions import CTS, admin, audit_lines, refused, sent  # noqa: F401 (admin: a fixture)
from tests.test_lxc02_ha_writes import ASSETS1, START, TOGETHER, V, add_rule, resource, stopped_partner, vm_check
from tests.test_lxc02_move import EVERYWHERE, HA, ha_state, storage

PAGE = f"{V}/node4/311"
LIMIT, HANG = 0.05, 4.0  # what the client waits, and what it would wait without a limit


@pytest.fixture
def pve(admin):
    """The read client, with a short limit."""
    client = admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.client
    assert client.status_timeout == 5.0
    assert client.list_timeout == 2.0
    client.status_timeout, client.list_timeout = LIMIT, 0.5  # the lists answer: a busy host must not make them late
    return client


@pytest.fixture
def hangs(upstream, pve):
    """hangs(311): Proxmox leaves the two reads of this container open, or the ones in `reads`. No request may wait until
    one of them is answered. The test itself may take longer: on a busy host many quick requests do."""
    waited = []

    def start(vmid, *reads):
        def hook(request):
            if request.url.path.endswith(tuple(f"/lxc/{vmid}/{x}" for x in reads or ("status/current", "interfaces"))):
                async def late():
                    await asyncio.sleep(HANG)
                    waited.append(request.url.path)
                    return httpx.Response(200, json={"data": {"status": "running"}})
                return late()
            return None
        upstream.hook = hook
    yield start
    assert waited == []


def asked(upstream, vmid=311):
    return [c.url.path for c in upstream.calls if c.url.path.endswith((f"/lxc/{vmid}/status/current", f"/lxc/{vmid}/interfaces"))]


def lock(upstream, vmid=311, how="rollback"):
    upstream.cluster.set_container(vmid, lock=how)


def test_the_page_of_a_locked_container_is_built_without_its_state(admin, upstream, hangs):
    before = admin.get(PAGE).json()["data"]["status"]
    upstream.calls.clear()
    admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.cache.invalidate(lambda k: True)
    lock(upstream)
    hangs(311)
    r = admin.get(PAGE)
    assert r.status_code == 200 and r.json()["stale"] is False and asked(upstream) == []
    d = r.json()["data"]
    assert d["unanswered"] == ["status"]
    assert d["config"]["lock"] == d["status"]["lock"] == "rollback" and d["ct"]["managed"] is True and d["snapshots"]
    assert {k: d["status"][k] for k in ("status", "vmid", "name", "type", "cpus", "maxmem", "maxdisk")} == \
        {k: before[k] for k in ("status", "vmid", "name", "type", "cpus", "maxmem", "maxdisk")}
    assert {d["status"][k] for k in LIVE_VALUES} == {None} and set(LIVE_VALUES) <= set(before)


def test_one_that_does_not_answer_and_has_no_lock_yet(admin, upstream, hangs, pve):
    next(r for r in upstream.cluster.resources if r.get("vmid") == 311)["hastate"] = "started"
    hangs(311)
    r = admin.get(PAGE)
    assert r.status_code == 200 and r.json()["data"]["status"]["status"] == "running" and "lock" not in r.json()["data"]["status"]
    assert r.json()["data"]["status"]["cpu"] is None and r.json()["data"]["status"]["ha"] == {"managed": 1, "state": "started"}
    assert len(asked(upstream)) == 1  # no other endpoint is asked the same
    assert pve.bad_endpoints() == {}  # and none is skipped for it: every other read would pay


def test_an_endpoint_that_fails_is_still_followed_by_the_next(admin, upstream, pve):
    upstream.hook = lambda r: httpx.Response(502) if r.url.path.endswith("/lxc/311/status/current") and str(r.url).startswith(ENDPOINTS[0]) else None
    assert admin.get(PAGE).json()["data"]["status"]["cpu"] is not None and list(pve.bad_endpoints()) == [ENDPOINTS[0]]


@pytest.mark.parametrize("locked", [True, False], ids=["locked", "hanging"])
def test_the_live_values_leave_it_out(admin, upstream, hangs, pve, locked):
    if locked:
        next(r for r in upstream.cluster.resources if r.get("vmid") == 311)["lock"] = "rollback"
    hangs(311)
    guests = admin.get("/api/v1/live").json()["data"]["guests"]
    assert "311" not in guests and {"312", "224"} <= set(guests)
    assert len(asked(upstream)) == (0 if locked else 1) and pve.bad_endpoints() == {}


def test_its_addresses_are_not_asked_for_and_the_answer_is_not_kept(admin, upstream, hangs):
    row = next(r for r in upstream.cluster.resources if r.get("vmid") == 311)
    row["lock"] = "rollback"
    hangs(311)
    assert admin.get(f"{PAGE}/ips").json()["data"] == {"interfaces": [], "reason": "timeout"}
    assert next(x for x in admin.get("/api/v1/ips").json()["data"] if x["vmid"] == 311)["reason"] == "timeout"
    assert asked(upstream) == []
    del row["lock"]
    upstream.hook = None
    admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.cache.invalidate(lambda k: k == "resources")
    assert admin.get(f"{PAGE}/ips").json()["data"]["reason"] is None


NAMED = "assets1 is locked (rollback): wait for its task to end"
UNSAID = "Proxmox did not answer in time for assets1. Nothing was sent: try again in a moment"
NEEDS_STATE = [
    ("POST", f"{CTS}/node4/311/power", {"action": "start"}), ("POST", f"{CTS}/node4/311/power", {"action": "stop", "confirm": "assets1"}),
    ("DELETE", f"{CTS}/node4/311", {"purge": True, "destroy_unreferenced_disks": True, "confirm": "assets1"}),
    ("POST", f"{CTS}/node4/311/clone", {"newid": 990, "hostname": "copy", "full": True}),
    ("POST", f"{CTS}/node4/311/migrate", {"target": "node2", "restart": True}), ("GET", f"{CTS}/node4/311/migrate?target=node2", None),
    ("POST", f"{HA}/resources/ct:311/relocate", {"node": "node2", "restart": True}),
    ("PUT", f"{HA}/resources/ct:311", {"state": "stopped", "digest": "abc123", "confirm": "assets1"}),
    ("POST", f"{CTS}/node4/311/backup", {"storage": "backup-a", "mode": "stop", "confirm": "assets1"})]


@pytest.mark.parametrize("locked", [True, False], ids=["locked", "hanging"])
@pytest.mark.parametrize("method,url,body", NEEDS_STATE, ids=["start", "stop", "delete", "clone", "migrate", "check", "relocate", "ha-stop", "backup-stop"])
def test_what_depends_on_its_state_is_refused_and_not_sent(admin, upstream, hangs, method, url, body, locked):
    if locked:
        lock(upstream)
    hangs(311)
    assert refused(admin.request(method, url, json=body, headers=H), 409, "state_unknown")["detail"] == (NAMED if locked else UNSAID)
    assert upstream.ops_calls() == [] and len(asked(upstream)) == (0 if locked else 1)


def test_what_does_not_depend_on_it_goes_on(admin, upstream, hangs):
    """Proxmox itself refuses what the lock forbids; a rule and an HA setting it allows."""
    lock(upstream, how="backup")
    hangs(311)
    assert admin.post(f"{CTS}/node4/311/snapshots", json={"name": "s1"}, headers=H).status_code == 202
    assert admin.put(f"{HA}/resources/ct:311", json={"max_restart": 2, "digest": "abc123"}, headers=H).status_code == 200
    body = {"rule": "stay", "type": "node-affinity", "resources": ["ct:311"], "nodes": [{"node": "node4"}]}
    assert admin.post(f"{HA}/rules", json=body, headers=H).status_code == 200 and asked(upstream) == []


def test_the_console_opens_by_the_clusters_list(admin, upstream, hangs):
    lock(upstream, how="backup")  # hours, for a large one; the console changes nothing
    hangs(311)
    assert admin.post(f"{CTS}/node4/311/console", json={}, headers=H).status_code == 200
    next(r for r in upstream.cluster.resources if r.get("vmid") == 311)["status"] = "stopped"
    refused(admin.post(f"{CTS}/node4/311/console", json={}, headers=H), 409, "wrong_state")


@pytest.mark.parametrize("locked", [True, False], ids=["locked", "hanging"])
@pytest.mark.parametrize("sid,url,path", START, ids=["vm", "ct"])
def test_a_start_that_would_move_it(admin, upstream, hangs, sid, url, path, locked):
    """Refused, accepted restart or not: with the lock named, or because it is silent (a rollback as it was measured: the status is silent, the
    snapshots still answer, and there is no lock)."""
    stopped_partner(upstream, sid)
    if locked:
        lock(upstream)
    hangs(311, *([] if locked else ["status/current"]))
    for go in ({"action": "start", "restart": True}, {"action": "start"}):
        assert refused(admin.post(f"{url}/power", json=go, headers=H), 409, "state_unknown")["detail"] == (NAMED if locked else UNSAID)
    assert sent(upstream) == [] and len(asked(upstream)) == (0 if locked else 1)


@pytest.mark.parametrize("sid,url,path", START, ids=["vm", "ct"])
def test_one_whose_state_is_an_error_counts_as_running(admin, upstream, sid, url, path):
    """An answer, even a bad one, is not silence: it is asked about as a running one, and the accepted restart is enough."""
    stopped_partner(upstream, sid)
    upstream.override = lambda p, params: (500, {"data": None}) if p.endswith("/lxc/311/status/current") else None
    refused(admin.post(f"{url}/power", json={"action": "start"}, headers=H), 409, "restart_required")
    assert admin.post(f"{url}/power", json={"action": "start", "restart": True}, headers=H).status_code == 202


def test_a_start_does_not_move_a_container_whose_state_is_not_known(admin, upstream, hangs):
    """A rollback as it was measured: the status is silent, the snapshots still answer, and there is no lock."""
    sid, url, _ = START[0]
    stopped_partner(upstream, sid)
    hangs(311, "status/current")
    refused(admin.post(f"{url}/power", json={"action": "start", "restart": True}, headers=H), 409, "state_unknown")
    assert sent(upstream) == []


def test_nor_one_whose_config_is_silent(admin, upstream, hangs, pve):
    sid, url, _ = START[0]
    stopped_partner(upstream, sid)
    hangs(311, "config")
    r = admin.post(f"{url}/power", json={"action": "start", "restart": True}, headers=H)
    assert refused(r, 409, "state_unknown")["detail"] == UNSAID and sent(upstream) == [] and pve.bad_endpoints() == {}


def test_nor_does_a_vms_move(admin, upstream, hangs):
    add_rule(upstream, **TOGETHER)
    vm_check(upstream, "ct:311")
    hangs(311, "status/current")
    r = admin.post(f"{V}/node4/214/migrate", json={"target": "node2", "online": True, "restart": True}, headers=H)
    assert r.status_code == 409 and sent(upstream) == [], r.text
    assert r.json()["blockers"] == [UNSAID]


SLOW = 1.5  # stands for the 10 s of an ordinary read


def test_the_page_does_not_wait_out_a_silent_guest_list(admin, upstream, pve):
    """The list was read a moment ago and its 5 s are over; the first endpoint is silent about it, the container's status too."""
    assert admin.get(PAGE).status_code == 200
    cache = admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.cache
    cache.invalidate(lambda k: k != "resources")
    cache.peek("resources").expires -= 6

    def hook(request):
        async def late():
            await asyncio.sleep(SLOW)
            raise httpx.ReadTimeout("silent", request=request)
        if request.url.path.endswith("/lxc/311/status/current"):
            return late()
        return late() if request.url.path.endswith("/cluster/resources") and str(request.url).startswith(ENDPOINTS[0]) else None
    upstream.hook = hook
    began = time.monotonic()
    assert admin.get(PAGE).json()["data"]["unanswered"] == ["status"]
    assert time.monotonic() - began < SLOW


def test_a_guest_list_that_is_too_old_is_waited_for(admin, upstream, pve):
    """Past the minute for which stale answers are served, and without an old one: as before."""
    pve.list_timeout = LIMIT
    cache = admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.cache
    n = []

    def hook(request):
        async def late():
            await asyncio.sleep(4 * LIMIT)
            return None if n.append(1) else httpx.Response(200, json={"data": upstream.cluster.resources})
        return late() if request.url.path.endswith("/cluster/resources") else None
    upstream.hook = hook
    assert admin.get(PAGE).status_code == 200 and len(n) == 1
    cache.peek("resources").expires -= 5 + 61
    cache.invalidate(lambda k: k != "resources")
    assert admin.get(PAGE).status_code == 200 and len(n) == 2


def test_the_limit_is_for_the_read_and_not_for_each_endpoint(admin, upstream, pve):
    pve.status_timeout = 0.3

    def hook(request):
        async def late():
            await asyncio.sleep(0.25)
            return httpx.Response(502)
        return late() if request.url.path.endswith("/lxc/311/status/current") else None
    upstream.hook = hook
    began = time.monotonic()
    assert admin.get(PAGE).json()["data"]["unanswered"] == ["status"]
    assert time.monotonic() - began < 0.6


def test_the_next_endpoint_gets_what_is_left_of_the_limit(admin, upstream, pve):
    pve.status_timeout = 0.6

    def hook(request):
        async def late():
            await asyncio.sleep(0.5 if str(request.url).startswith(ENDPOINTS[0]) else HANG)
            return httpx.Response(502)
        return late() if request.url.path.endswith("/lxc/311/status/current") else None
    upstream.hook = hook
    began = time.monotonic()
    assert admin.get(PAGE).json()["data"]["unanswered"] == ["status"]
    assert time.monotonic() - began < 0.95 and list(pve.bad_endpoints()) == [ENDPOINTS[0]]


def test_an_ha_rule_that_would_move_it(admin, upstream, hangs):
    lock(upstream)
    hangs(311)
    body = {"rule": "pin", "type": "node-affinity", "resources": ["ct:311"], "nodes": [{"node": "node2"}], "strict": True, "restart": True}
    assert refused(admin.post(f"{HA}/rules", json=body, headers=H), 409, "state_unknown")["detail"] == NAMED
    ha_state(upstream, "ct:311", "ignored")
    assert admin.post(f"{HA}/rules", json=body, headers=H).status_code == 200


def test_a_vms_move_that_takes_it_along(admin, upstream, hangs):
    add_rule(upstream, **TOGETHER)
    vm_check(upstream, "ct:311")
    lock(upstream)
    hangs(311)
    d = admin.get(f"{V}/node4/214/migrate?target=node2").json()["data"]
    assert d["blockers"] == [NAMED] and d["along"] == [{"sid": "ct:311", "name": "assets1", "running": True}]
    r = admin.post(f"{V}/node4/214/migrate", json={"target": "node2", "online": True, "restart": True}, headers=H)
    assert refused(r, 409, "migrate_blocked")["blockers"] == [NAMED]
    assert sent(upstream) == [] and asked(upstream) == []


# ---- the fourth round: the snapshot list stays open too, and the config answers at once without a lock (seen on a test cluster) ----

def reads(upstream, vmid, what):
    return [str(c.url) for c in upstream.calls if c.url.path.endswith(f"/lxc/{vmid}/{what}")]


@pytest.mark.parametrize("silent", [["snapshot"], ["status/current"], ["snapshot", "status/current"]], ids=["snapshots", "status", "both"])
def test_the_page_says_what_did_not_answer(admin, upstream, hangs, pve, silent):
    whole = admin.get(f"{V}/node1/312").json()["data"]
    assert "unanswered" not in whole and len(whole["snapshots"]) == 3
    admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.cache.invalidate(lambda k: True)
    upstream.calls.clear()
    hangs(312, *silent)
    r = admin.get(f"{V}/node1/312")
    d = r.json()["data"]
    assert r.status_code == 200 and r.json()["stale"] is False
    assert d["unanswered"] == [name for read, name in (("snapshot", "snapshots"), ("status/current", "status")) if read in silent]
    assert d["snapshots"] == (None if "snapshot" in silent else whole["snapshots"])
    assert d["config"] == whole["config"] and d["ct"] == whole["ct"] and d["status"]["status"] == "running"
    assert (d["status"]["cpu"] is None) is ("status/current" in silent)
    assert [len(reads(upstream, 312, x)) for x in ("config", "snapshot", "status/current")] == [2, 1, 1] and pve.bad_endpoints() == {}


def test_a_container_without_snapshots_is_not_one_that_did_not_answer(admin, upstream):
    upstream.override = lambda path, params: (200, {"data": None}) if path.endswith("/lxc/313/snapshot") else None
    d = admin.get(f"{V}/node1/313").json()["data"]
    assert d["snapshots"] == [] and "unanswered" not in d


def test_an_error_about_the_snapshots_alone_does_not_fail_the_page(admin, upstream):
    upstream.override = lambda path, params: (500, {"data": None}) if path.endswith("/lxc/312/snapshot") else None
    r = admin.get(f"{V}/node1/312")
    assert r.status_code == 200 and r.json()["data"]["snapshots"] is None and r.json()["data"]["unanswered"] == ["snapshots"]


def test_a_config_that_does_not_answer_is_an_error_about_the_container(admin, upstream, hangs, pve):
    hangs(312, "config")
    r = admin.get(f"{V}/node1/312")
    assert r.status_code == 504 and r.json() == {"error": "container_no_answer", "detail": "Proxmox does not answer for ci1 at the moment. "
                                                 "A task may hold it: try again when the task has ended"}
    assert pve.bad_endpoints() == {} and reads(upstream, 312, "snapshot") == []
    assert admin.get(f"{V}/node1/313").status_code == 200


def test_a_cluster_that_is_gone_is_still_the_clusters_error(admin, upstream):
    assert admin.get("/api/v1/cluster/resources").status_code == 200  # the page knows the container
    upstream.hook = lambda r: httpx.Response(502) if "/lxc/" in r.url.path else None
    r = admin.get(f"{V}/node1/312")
    assert (r.status_code, r.json()) == (503, {"error": "cluster_unreachable"})


def unsaid(name):
    return f"Proxmox did not answer in time for {name}. Nothing was sent: try again in a moment"


NEEDS_SNAPSHOTS = [
    ("POST", f"{CTS}/node1/312/snapshots/clean/rollback", {"confirm": "ci1", "restart": True}), ("DELETE", f"{CTS}/node1/312/snapshots/clean", None),
    ("POST", f"{CTS}/node1/312/clone", {"newid": 990, "hostname": "copy", "full": True, "snapname": "clean"}),
    ("GET", f"{CTS}/node1/312/migrate?target=node2", None), ("POST", f"{CTS}/node1/312/migrate", {"target": "node2", "restart": True})]
IDS = ["rollback", "delete", "clone", "check", "migrate"]


@pytest.mark.parametrize("silent", ["snapshot", "snapshot/clean/config"], ids=["the list", "one config"])
@pytest.mark.parametrize("method,url,body", NEEDS_SNAPSHOTS, ids=IDS)
def test_what_needs_the_snapshots_is_refused_and_not_sent(admin, upstream, hangs, pve, audit_dir, method, url, body, silent):
    hangs(312, silent)
    r = admin.request(method, url, json=body, headers=H)
    if method == "DELETE" and silent != "snapshot":  # needs the list only
        assert r.status_code == 202
        return
    assert refused(r, 409, "state_unknown")["detail"] == unsaid("ci1")
    assert sent(upstream) == [] and pve.bad_endpoints() == {} and len(reads(upstream, 312, silent)) == 1
    assert [x["phase"] for x in audit_lines(audit_dir)] == ([] if method == "GET" else ["attempt", "result"])


@pytest.mark.parametrize("locked", [True, False], ids=["locked", "hanging"])
@pytest.mark.parametrize("method,url,body", NEEDS_SNAPSHOTS[:2], ids=IDS[:2])
def test_a_state_that_nobody_knows_is_enough(admin, upstream, hangs, method, url, body, locked):
    if locked:
        lock(upstream, 312)
    hangs(312, "status/current", "snapshot")
    detail = refused(admin.request(method, url, json=body, headers=H), 409, "state_unknown")["detail"]
    assert detail == ("ci1 is locked (rollback): wait for its task to end" if locked else unsaid("ci1"))
    assert sent(upstream) == [] and reads(upstream, 312, "snapshot") == []  # one wait, not two


def test_a_snapshot_that_is_not_there_is_not_deleted(admin, upstream):
    assert refused(admin.delete(f"{CTS}/node1/312/snapshots/nope", headers=H), 404, "not_found")["detail"] == "Container 312 has no snapshot nope"
    assert upstream.ops_calls() == []


@pytest.mark.parametrize("sid,url,path", START, ids=["vm", "ct"])
def test_a_start_that_would_move_one_with_silent_snapshots(admin, upstream, hangs, pve, sid, url, path):
    stopped_partner(upstream, sid)
    hangs(311, "snapshot")
    d = refused(admin.post(f"{url}/power", json={"action": "start", "restart": True}, headers=H), 409, "state_unknown")
    assert d["detail"] == unsaid("assets1") and sent(upstream) == [] and pve.bad_endpoints() == {}


def test_a_move_that_takes_one_with_silent_snapshots_along(admin, upstream, hangs):
    add_rule(upstream, **TOGETHER)
    vm_check(upstream, "ct:311")
    hangs(311, "snapshot")
    for r in (admin.get(f"{V}/node4/214/migrate?target=node2"),
              admin.post(f"{V}/node4/214/migrate", json={"target": "node2", "online": True, "restart": True}, headers=H),
              admin.post(f"{HA}/resources/vm:214/migrate", json={"node": "node2", "restart": True}, headers=H),
              admin.post(f"{HA}/resources/ct:311/relocate", json={"node": "node2", "restart": True}, headers=H)):
        assert refused(r, 409, "state_unknown")["detail"] == unsaid("assets1")
    assert sent(upstream) == []


def test_maintenance_with_silent_snapshots(admin, upstream, hangs):
    """The plan is a page: the container is one row of it. The write is refused."""
    hangs(311, "snapshot")
    r = admin.get("/api/v1/nodes/node4/maintenance")
    row = next(g for g in r.json()["data"]["guests"] if g["vmid"] == 311)
    assert r.status_code == 200 and row["on_maintenance"] == {"kind": "blocked", "blockers": [
        "Its disks and snapshots could not be read, so Overvisor cannot say whether it can move"]}
    r = admin.put("/api/v1/nodes/node4/maintenance", json={"enable": True}, headers=H)
    assert refused(r, 409, "state_unknown")["detail"] == unsaid("assets1") and sent(upstream) == []


# ---- a rollback with a start afterwards asks as a start does ----

ROLL = [("vm:224", f"{V}/node1/224/snapshots/s1/rollback", {"confirm": "files1", "start": True}, "/nodes/node1/qemu/224/snapshot/s1/rollback", []),
        ("ct:312", f"{CTS}/node1/312/snapshots/clean/rollback", {"confirm": "ci1"}, "/nodes/node1/lxc/312/snapshot/clean/rollback",
         [{"sid": "ct:312", "name": "ci1"}])]
OWN = "The container runs: it is stopped, rolled back to clean and started again"
OTHERS = "This can make HA move assets1, and it restarts a running container when it moves it. Send restart: true to accept that"
both = pytest.mark.parametrize("sid,url,body,path,itself", ROLL, ids=["vm", "ct"])


def pulls(upstream, sid):
    """HA is asked to have `sid` stopped, and its start pulls ct:311 to node1. It stays there itself: fail back is off for it."""
    stopped_partner(upstream, sid)
    resource(upstream, sid, failback=0)


@both
def test_a_rollback_whose_start_pulls_a_running_container(admin, upstream, audit_dir, sid, url, body, path, itself):
    """ct:312 runs while HA is asked to have it stopped: only then does its new start change anything for HA."""
    pulls(upstream, sid)
    d = refused(admin.post(url, json=body, headers=H), 409, "restart_required")
    assert d["containers"] == itself + ASSETS1 and d["detail"] == (f"{OWN}. {OTHERS}" if itself else OTHERS)
    refused(admin.post(url, json={**body, "confirm": "wrong", "restart": True}, headers=H), 409, "confirm_mismatch")
    assert upstream.ops_calls() == []
    assert admin.post(url, json={**body, "restart": True}, headers=H).status_code == 202
    assert upstream.ops_calls() == [("POST", path, {"start": "1"})]
    assert audit_lines(audit_dir)[-1]["params"] == {**body, "restart": True}


@both
def test_and_one_that_cannot_move_stops_the_rollback(admin, upstream, hangs, sid, url, body, path, itself):
    pulls(upstream, sid)
    upstream.cluster.set_container(311, mp0="/srv/data,mp=/data")
    d = refused(admin.post(url, json={**body, "restart": True}, headers=H), 409, "migrate_blocked")
    assert d["sids"] == ["ct:311"] and upstream.ops_calls() == []
    hangs(311, "snapshot")
    assert refused(admin.post(url, json={**body, "restart": True}, headers=H), 409, "state_unknown")["detail"] == unsaid("assets1")
    assert upstream.ops_calls() == []


def test_a_container_that_ha_may_move_itself_is_named_once(admin, upstream):
    """With fail back HA may bring either to the other. Its own volumes count then too, and the snapshots that a rollback needs."""
    stopped_partner(upstream, "ct:312")
    _, url, body, path, itself = ROLL[1]
    assert set(refused(admin.post(url, json=body, headers=H), 409, "migrate_blocked")["sids"]) == {"ct:312"}
    storage(upstream, scratch={**EVERYWHERE, "shared": 1})
    assert refused(admin.post(url, json=body, headers=H), 409, "restart_required")["containers"] == itself + ASSETS1
    assert admin.post(url, json={**body, "restart": True}, headers=H).status_code == 202 and upstream.ops_calls() == [("POST", path, {"start": "1"})]


@both
def test_a_rollback_whose_start_changes_nothing_for_ha(admin, upstream, clock, sid, url, body, path, itself):
    """HA keeps it started already, ignores it, or does not have it: the container's own 409 has no `containers`."""
    stopped_partner(upstream, sid)
    for state in ("started", "ignored", None):
        if state:
            resource(upstream, sid, state=state)
        else:
            upstream.cluster.ha_resources = [r for r in upstream.cluster.ha_resources if r["sid"] != sid]
        if itself:
            d = refused(admin.post(url, json=body, headers=H), 409, "restart_required")
            assert "containers" not in d and d["detail"] == f"{OWN}. Send restart: true to accept that"
        assert admin.post(url, json={**body, "restart": True} if itself else body, headers=H).status_code == 202
        for t in upstream.cluster.tasks.values():  # the next one is another rollback: the container is free again
            t.update(status="stopped", exitstatus="OK", endtime=t["starttime"] + 5)
        clock.t += 11
    assert upstream.ops_calls() == [("POST", path, {"start": "1"})] * 3


@pytest.mark.parametrize("url,body", [(ROLL[0][1], {"confirm": "files1"}), (ROLL[0][1], {"confirm": "files1", "start": False}), (ROLL[1][1], {"confirm": "ci1"})],
                         ids=["vm", "vm-start-false", "ct-stopped"])
def test_a_rollback_without_a_start_does_not_read_ha(admin, upstream, url, body):
    stopped_partner(upstream, "vm:224")
    upstream.cluster.containers[312]["status"] = {"status": "stopped"}
    n = len(upstream.calls)
    assert admin.post(url, json=body, headers=H).status_code == 202 and len(upstream.ops_calls()) == 1
    assert [c for c in upstream.calls[n:] if "/cluster/ha" in c.url.path] == []


@both
def test_ha_that_cannot_be_read_stops_the_rollback(admin, upstream, sid, url, body, path, itself):
    stopped_partner(upstream, sid)
    upstream.override = lambda p, params: (500, {"data": None}) if p == "/cluster/ha/rules" else None
    assert admin.post(url, json={**body, "restart": True}, headers=H).status_code >= 500 and upstream.ops_calls() == []
