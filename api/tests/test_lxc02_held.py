# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 2, fifth fix round: a container that a task holds is not asked for its state again (app/ctstate.py). Each open read of it occupies
one of the node's few API workers until the task ends, and some of them silence every other container of the node (seen on a test cluster).
So these tests count the reads that reach the fake Proxmox. Its time is the `clock` fixture; no test waits for a real limit."""
import ast
import asyncio
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from app.cache import Cache
from app.ctstate import CtStates
from tests.conftest import WRITE_HEADERS as H
from tests.test_lxc02_actions import CTS, refused, sent
from tests.test_lxc02_ha_writes import START, TOGETHER, V, add_rule, stopped_partner, vm_check
from tests.test_lxc02_locked import NEEDS_SNAPSHOTS, NEEDS_STATE, asked, hangs, pve, unsaid  # noqa: F401 (fixtures)
from tests.test_lxc02_move import HA

APP = Path(__file__).resolve().parents[1] / "app"
PAGE, ROLLBACK = f"{V}/node1/312", f"{CTS}/node1/312/snapshots/clean/rollback"
GO = {"confirm": "ci1", "restart": True}


@pytest.fixture
def admin(make, settings):
    """One who may send more in a minute: a hold is many requests here."""
    return make(role="admin", with_settings=replace(settings, writes_per_minute=10_000))


def held_text(name, word="Rollback"):
    return f"{name} is held by a running task ({word}): wait for it to end"


def runtime(admin):
    return admin.app.state.clusters[admin.app.state.default_cluster].app.state


def forget(admin):
    """What the cache keeps, as if its times were over; not what is remembered of the containers."""
    runtime(admin).ops01.cache.invalidate(lambda k: True)


def begin(upstream, kind="vzrollback", vmid=312, node="node1", **more):
    return upstream.cluster.new_task(node, kind, vmid, **more)


def end(upstream):
    for t in upstream.cluster.tasks.values():
        t.update(status="stopped", exitstatus="OK", endtime=t["starttime"] + 5)


def looks(upstream):
    return [c for c in upstream.calls if c.url.path.endswith("/cluster/tasks")]


def everything(admin):
    """Every reader of a container's state, once."""
    forget(admin)
    page = admin.get(PAGE)
    assert page.status_code == 200 and page.json()["data"]["unanswered"] == ["status"]
    assert "312" not in admin.get("/api/v1/live").json()["data"]["guests"]
    assert admin.get(f"{PAGE}/ips").json()["data"] == {"interfaces": [], "reason": "timeout"}
    assert next(x for x in admin.get("/api/v1/ips").json()["data"] if x["vmid"] == 312)["reason"] == "timeout"
    for method, url, body in OWN:
        refused(admin.request(method, url, json=body, headers=H), 409, "state_unknown")
    return page.json()["data"]


# the requests of test_lxc02_locked.py that need the state, for ct:312
OWN = [(m, u.replace("node4/311", "node1/312").replace("ct:311", "ct:312"), {**b, "confirm": "ci1"} if b and "confirm" in b else b)
       for m, u, b in NEEDS_STATE if "/cluster/ha" not in u] + NEEDS_SNAPSHOTS


# ---- one read for the whole hold ----

def test_one_read_for_a_whole_rollback_made_elsewhere(admin, upstream, hangs, clock):
    """The task list does not show it at first, so one read goes out and is not answered. After that: 85 s of pages, polls and checks, and none."""
    hangs(312)
    d = everything(admin)
    assert len(asked(upstream, 312)) == 1 and "held_by" not in d
    upid = begin(upstream, user="root@pam")
    for _ in range(17):
        clock.t += 5
        d = everything(admin)
        assert d["held_by"] == {"type": "vzrollback", "upid": upid, "user": "root@pam", "starttime": 1_791_188_200}
    assert len(asked(upstream, 312)) == 1 and sent(upstream) == []


def test_none_when_the_task_list_shows_the_rollback_first(admin, upstream, hangs, clock):
    begin(upstream)
    hangs(312)
    for _ in range(4):
        assert everything(admin)["held_by"]["type"] == "vzrollback"
        clock.t += 5
    assert asked(upstream, 312) == []


def test_none_after_a_rollback_that_overvisor_sent(admin, upstream, hangs, clock):
    before = len(asked(upstream, 312))
    r = admin.post(ROLLBACK, json=GO, headers=H)
    assert r.status_code == 202 and len(asked(upstream, 312)) == before + 1  # the check before it, while the container was free
    hangs(312)
    d = everything(admin)  # at once: the task list was looked at a moment before the rollback and is not asked again yet
    assert d["held_by"] == {"type": "vzrollback", "upid": r.json()["upid"], "user": "overvisor-ops@pve!console", "starttime": 1_791_188_200}
    for _ in range(4):
        clock.t += 5
        assert everything(admin)["held_by"]["upid"] == r.json()["upid"]
    assert len(asked(upstream, 312)) == before + 1 and len(sent(upstream)) == 1


def test_the_mark_is_there_before_the_rollback_is_sent(admin, upstream):
    """A read between the call and its answer would meet the rollback already."""
    seen, states = [], runtime(admin).ct_states
    upstream.hook = lambda r: seen.append(states.marked(312)) if r.method == "POST" else None
    assert admin.post(ROLLBACK, json=GO, headers=H).status_code == 202 and seen == [True]


@pytest.mark.parametrize("how,code,marked", [((500, {"data": None, "message": "CT is locked\n"}), 502, False), (httpx.ReadTimeout, 504, True),
                                             (httpx.ConnectError, 503, False)], ids=["refused", "uncertain", "not-sent"])
def test_a_rollback_that_did_not_start_marks_nothing(admin, upstream, how, code, marked):
    def hook(request):
        if request.method != "POST":
            return None
        if isinstance(how, tuple):
            return httpx.Response(how[0], json=how[1])
        raise how("x", request=request)
    upstream.hook = hook
    assert admin.post(ROLLBACK, json=GO, headers=H).status_code == code
    assert runtime(admin).ct_states.marked(312) is marked


def test_a_refused_rollback_does_not_take_the_mark_of_the_one_that_runs():
    """Two people roll the same container back: the second request is taken, the first is refused because of its lock, and answers last."""
    states = CtStates(None, Cache(), lambda: 100.0)
    first, second = states.expect(311), states.expect(311)
    second("UPID:node4:00001001:00003001:6AC35CE8:vzrollback:311:overvisor-ops@pve!console:")
    first(None)
    assert states.holder(311) is not None and 311 in states._marks


def test_the_rollback_of_a_stopped_container_is_marked_by_the_list(admin, upstream, clock):
    upstream.cluster.set_container(312, status="stopped")
    assert admin.post(ROLLBACK, json={"confirm": "ci1"}, headers=H).status_code == 202
    assert runtime(admin).ct_states.marked(312) is False
    clock.t += 5
    n = len(asked(upstream, 312))
    assert admin.get(PAGE).json()["data"]["held_by"]["type"] == "vzrollback" and len(asked(upstream, 312)) == n


def test_no_other_container_pays_for_it(admin, upstream, hangs, clock):
    begin(upstream)
    hangs(312)
    assert "unanswered" not in admin.get(f"{V}/node4/311").json()["data"]
    assert {"311", "224"} <= set(admin.get("/api/v1/live").json()["data"]["guests"])
    assert len(asked(upstream, 311)) == 2


# ---- one open read at a time ----

def test_many_requests_at_once_share_one_read(admin, upstream, hangs, pve):
    pve.status_timeout = 0.4
    hangs(312)
    paths = [PAGE, "/api/v1/live", f"{PAGE}/ips", "/api/v1/ips"] * 2
    with ThreadPoolExecutor(len(paths)) as pool:
        assert {r.status_code for r in pool.map(admin.get, paths)} == {200}
    assert len(asked(upstream, 312)) == 1


def test_a_shared_answer_and_never_two_open_reads(admin, upstream, pve):
    """It answers, slowly: the two kinds follow each other, two of a kind are one read, and nobody goes without an answer."""
    pve.status_timeout = 3.0
    now, most = [], []

    def hook(request):
        if not re.search(r"/lxc/312/(status/current|interfaces)$", request.url.path):
            return None

        async def late():
            now.append(1)
            most.append(len(now))
            await asyncio.sleep(0.15)
            now.pop()
            body = upstream.cluster.read(request.url.path.removeprefix("/api2/json"), {})[1]
            return httpx.Response(200, json=body)
        return late()
    upstream.hook = hook
    paths = [PAGE, "/api/v1/live", f"{PAGE}/ips", "/api/v1/ips"]
    with ThreadPoolExecutor(4) as pool:
        page, live, own, every = pool.map(lambda p: admin.get(p).json()["data"], paths)
    assert "unanswered" not in page and "312" in live["guests"] and own["reason"] is None and set(most) == {1}
    assert next(x for x in every if x["vmid"] == 312)["interfaces"] == own["interfaces"] != []
    assert page["status"]["cpu"] is not None


def test_a_client_that_leaves_does_not_end_the_read_of_the_others(admin, upstream, pve):
    async def run():
        from app.cache import Cache
        from app.ctstate import CtStates

        class Client:
            status_timeout = list_timeout = 1.0
            n = 0

            async def get(self, path, params=None, *, within=None):
                if path == "/cluster/tasks":
                    return []
                self.n += 1
                await asyncio.sleep(0.05)
                return {"status": "running"}
        client = Client()
        states = CtStates(client, Cache(), time.monotonic)
        first, second, third = (asyncio.ensure_future(states.status("node1", 312)) for _ in range(3))
        await asyncio.sleep(0.02)
        first.cancel()
        a, b = await asyncio.gather(second, third)
        a.clear()  # each has its own copy: /live takes keys out
        assert b == {"status": "running"} and client.n == 1
        assert await states.status("node1", 312) == {"status": "running"} and client.n == 2 and states._open == {}
    asyncio.run(run())


# ---- when the mark goes ----

def test_the_mark_goes_when_the_task_has_ended_and_one_read_asks_again(admin, upstream, hangs, clock):
    begin(upstream)
    hangs(312)
    assert everything(admin)["held_by"]
    clock.t += 30
    everything(admin)
    end(upstream)
    upstream.hook = None
    clock.t += 5
    forget(admin)
    n = len(asked(upstream, 312))
    d = admin.get(PAGE).json()["data"]
    assert "unanswered" not in d and "held_by" not in d and d["status"]["cpu"] is not None and len(asked(upstream, 312)) == n + 1


def test_its_addresses_are_back_after_the_task(admin, upstream, hangs, clock):
    """The missing answer is not kept for the minute that an answer is."""
    hangs(312)
    assert admin.get(f"{PAGE}/ips").json()["data"] == {"interfaces": [], "reason": "timeout"} and len(asked(upstream, 312)) == 1
    upstream.hook = None
    clock.t += 11
    d = admin.get(f"{PAGE}/ips").json()["data"]
    assert d["interfaces"] and d["reason"] is None and len(asked(upstream, 312)) == 2


def test_silence_that_the_http_client_reports_marks_it_too(admin, upstream):
    def hook(request):
        if request.url.path.endswith("/lxc/312/interfaces"):
            raise httpx.ReadTimeout("silent", request=request)
    upstream.hook = hook
    assert admin.get(f"{PAGE}/ips").json()["data"]["reason"] == "timeout"
    assert admin.get(PAGE).json()["data"]["unanswered"] == ["status"] and len(asked(upstream, 312)) == 1


def test_not_before_ten_seconds(admin, upstream, hangs, clock):
    """Silent, and no task is known: the list may be behind."""
    hangs(312)
    admin.get(PAGE)
    upstream.hook = None
    for wait, reads in ((9.9, 1), (0.2, 2)):
        clock.t += wait
        forget(admin)
        assert ("unanswered" in admin.get(PAGE).json()["data"]) is (reads == 1) and len(asked(upstream, 312)) == reads


def test_one_that_stays_silent_is_asked_once_in_ten_seconds(admin, upstream, hangs, clock):
    hangs(312)
    for n in (1, 1, 1, 2, 2, 2, 3):  # every 4 s
        everything(admin)
        assert len(asked(upstream, 312)) == n
        clock.t += 4


@pytest.mark.parametrize("how", ["error", "silent", "denied"])
def test_sixty_seconds_when_the_task_list_cannot_be_read(admin, upstream, hangs, clock, pve, how):
    pve.list_timeout = 0.05
    hangs(312)
    inner = upstream.hook

    def hook(request):
        if not request.url.path.endswith("/cluster/tasks"):
            return inner(request)
        if how == "silent":
            async def late():
                await asyncio.sleep(0.3)
                return httpx.Response(200, json={"data": []})
            return late()
        return httpx.Response(500 if how == "error" else 403, json={"data": None})
    upstream.hook = hook
    admin.get(PAGE)
    for wait, reads in ((11, 1), (48, 1), (2, 2)):
        clock.t += wait
        forget(admin)
        assert admin.get(PAGE).json()["data"]["unanswered"] == ["status"] and len(asked(upstream, 312)) == reads


def test_an_old_task_list_from_the_cache_does_not_count(admin, upstream, hangs, clock):
    """The cache serves a list for a minute after Proxmox stopped answering for it: it cannot say that a task has ended."""
    hangs(312)
    admin.get(PAGE)
    upstream.override = lambda path, params: (500, {"data": None}) if path == "/cluster/tasks" else None
    clock.t += 12
    assert admin.get(f"{PAGE}/ips").json()["data"]["reason"] == "timeout" and len(asked(upstream, 312)) == 1


def test_the_task_list_is_looked_at_every_five_seconds_at_most(admin, upstream, hangs, clock):
    begin(upstream)
    hangs(312)
    for n in (1, 1, 1, 2, 2, 2, 3):  # every 2 s; everything() empties the cache, so that each look is a read
        for _ in range(2):
            everything(admin)
        assert len(looks(upstream)) == n
        clock.t += 2


def test_an_open_console_holds_nothing(admin, upstream, hangs, clock):
    """Its task runs as long as somebody looks at it. The container answers again after a hiccup."""
    begin(upstream, "vncproxy")
    hangs(312)
    assert "held_by" not in everything(admin)
    upstream.hook = None
    clock.t += 11
    forget(admin)
    assert "unanswered" not in admin.get(PAGE).json()["data"]


@pytest.mark.parametrize("kind,vmid", [("vzdump", 312), ("vzrollback", 313), ("vzdump", "")])
def test_which_task_keeps_it(admin, upstream, hangs, clock, kind, vmid):
    """Any running task of this container; one of another, or without a guest, does not. Only a rollback marks one that was not asked."""
    begin(upstream, kind, vmid)
    hangs(312)
    d = everything(admin)
    assert len(asked(upstream, 312)) == 1 and ("held_by" in d) is (vmid == 312)
    clock.t += 11
    everything(admin)
    assert len(asked(upstream, 312)) == (1 if vmid == 312 else 2)


# ---- what is said ----

@pytest.mark.parametrize("method,url,body", OWN, ids=lambda v: v if isinstance(v, str) and not v.startswith("/") else "")
def test_the_refusal_names_the_task(admin, upstream, hangs, method, url, body):
    begin(upstream)
    hangs(312)
    assert refused(admin.request(method, url, json=body, headers=H), 409, "state_unknown")["detail"] == held_text("ci1")
    assert upstream.ops_calls() == [] and asked(upstream, 312) == []


@pytest.mark.parametrize("sid,url,path", START, ids=["vm", "ct"])
def test_a_start_that_would_move_it_names_the_task(admin, upstream, hangs, sid, url, path):
    stopped_partner(upstream, sid)
    begin(upstream, vmid=311, node="node4")
    hangs(311)
    d = refused(admin.post(f"{url}/power", json={"action": "start", "restart": True}, headers=H), 409, "state_unknown")
    assert d["detail"] == held_text("assets1") and sent(upstream) == [] and asked(upstream) == []


def test_a_move_that_takes_it_along_names_the_task(admin, upstream, hangs):
    add_rule(upstream, **TOGETHER)
    vm_check(upstream, "ct:311")
    begin(upstream, vmid=311, node="node4")
    hangs(311)
    d = admin.get(f"{V}/node4/214/migrate?target=node2").json()["data"]
    assert d["blockers"] == [held_text("assets1")] and d["along"] == [{"sid": "ct:311", "name": "assets1", "running": True}]
    r = admin.post(f"{HA}/resources/vm:214/migrate", json={"node": "node2", "restart": True}, headers=H)
    assert refused(r, 409, "migrate_blocked")["blockers"] == [held_text("assets1")] and asked(upstream) == [] and sent(upstream) == []


def test_silent_snapshots_name_the_task_too(admin, upstream, hangs):
    begin(upstream, "vzdelsnapshot")
    hangs(312, "snapshot")
    assert refused(admin.delete(f"{CTS}/node1/312/snapshots/clean", headers=H), 409, "state_unknown")["detail"] == held_text("ci1", "Delete snapshot")
    d = admin.get(PAGE).json()["data"]
    assert d["unanswered"] == ["snapshots"] and d["held_by"]["type"] == "vzdelsnapshot" and d["status"]["cpu"] is not None


def test_a_locked_container_is_not_asked_and_its_task_is_named(admin, upstream, hangs):
    upstream.cluster.set_container(312, lock="backup")
    begin(upstream, "vzdump")
    hangs(312)
    d = everything(admin)
    assert d["held_by"]["type"] == "vzdump" and d["config"]["lock"] == "backup"


@pytest.mark.parametrize("lock", ["backup", None])
def test_a_first_request_that_is_a_write_names_the_task_too(admin, upstream, hangs, lock):
    if lock:
        upstream.cluster.set_container(312, lock=lock)
    begin(upstream, "vzdump")
    hangs(312)
    r = admin.post(f"{CTS}/node1/312/power", json={"action": "start"}, headers=H)
    assert refused(r, 409, "state_unknown")["detail"] == held_text("ci1", "Backup")


def test_maintenance_names_the_task(admin, upstream, hangs):
    """It reads the snapshots of a container that would move, and never its state."""
    begin(upstream, "vzsnapshot", vmid=311, node="node4")
    hangs(311, "snapshot")
    r = admin.put("/api/v1/nodes/node4/maintenance", json={"enable": True}, headers=H)
    assert refused(r, 409, "state_unknown")["detail"] == held_text("assets1", "Snapshot") and asked(upstream) == [] and sent(upstream) == []


def test_a_task_that_holds_nothing_back_is_not_named(admin, upstream):
    """A backup runs and the container answers: a complete page."""
    begin(upstream, "vzdump")
    assert {"held_by", "unanswered"} & set(admin.get(PAGE).json()["data"]) == set()


@pytest.mark.parametrize("kind,word", [("vzrollback", "Rollback"), ("vzfuture", "vzfuture"), ("<b>x</b>", "task"), (None, "task")])
def test_the_words(kind, word):
    from app.ctstate import task_word
    assert task_word(kind) == word


def test_the_console_goes_by_the_clusters_list(admin, upstream, hangs):
    begin(upstream)
    hangs(312)
    assert admin.post(f"{CTS}/node1/312/console", json={}, headers=H).status_code == 200 and asked(upstream, 312) == []


# ---- no way around it ----

def test_only_the_memory_reads_a_containers_state():
    """`status/current` elsewhere is HA's, or a VM's: in app/main.py, whose container page returns before it, and in app/fwwrite.py, which
    asks app/ctstate.py for a container (FW-01). A path under /etc is a file of a node that a text names (SDN-01), no call."""
    found = {}
    for p in APP.glob("*.py"):
        tree = ast.parse(p.read_text())
        parts = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in n.values}
        for n in ast.walk(tree):
            if isinstance(n, (ast.JoinedStr, ast.Constant)) and id(n) not in parts and (n := ast.unparse(n).strip("f'\"")).startswith(("/", "{")):
                if re.search(r"/status/current|/interfaces", n) and "ha/status" not in n and not n.startswith(("/api/v1/", "/etc/")):  # Overvisor's own routes are no call (NET-01's /interfaces)
                    found.setdefault(p.name, set()).add(n)
    assert found.pop("ctstate.py") == {"/nodes/{node}/lxc/{vmid}/status/current", "/nodes/{node}/lxc/{vmid}/interfaces"}
    assert found == {"main.py": {"{base}/status/current", "/nodes/{g['node']}/qemu/{g['vmid']}/status/current"},
                     "fwwrite.py": {"/nodes/{node}/qemu/{vmid}/status/current"},
                     "moves.py": {"{base}/status/current", "/nodes/{node}/qemu/{vmid}/status/current"}}
    # Only VMs move to another cluster: app/moves.py asks for a guest only once it is known to be one, and every path that it starts from is a VM's
    moves = (APP / "moves.py").read_text()
    assert "/lxc/" not in moves and set(re.findall(r'base(?:, client)? = f"([^"]+)"', moves)) <= {"/nodes/{node}/qemu/{at.vmid}", "/nodes/{node}/qemu/{vmid}/firewall"}
    assert re.findall(r'client, base = self\.ctx\.client, f"([^"]+)"', moves) == ["/nodes/{node}/qemu/{vmid}"]
    callers = {p.name for p in APP.glob("*.py") if re.search(r"\.agent_get\(", p.read_text())}
    assert callers == {"ctstate.py", "ips.py", "fwwrite.py"}
    assert re.findall(r'\.agent_get\(f"([^"]+)"', (APP / "fwwrite.py").read_text()) == ["/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces"]  # FW-01: a VM's


def test_the_released_vm_page_reads_its_state_as_before(admin, upstream):
    assert admin.get(f"{V}/node1/224").status_code == 200
    assert len([c for c in upstream.calls if c.url.path.endswith("/qemu/224/status/current")]) == 1 and looks(upstream) == []
