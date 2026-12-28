# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2: app/netwatch.py by itself, with a clock of its own."""
import asyncio

import pytest

from app import netwatch
from app.state import StateError
from app.writes import WriteRefused

UPID = "UPID:node3:000A1B2C:0012D687:6952A3F0:srvreload:networking:overvisor-ops@pve!console:"
OWN, OTHER = "https://10.20.0.23:8006", "https://10.20.0.21:8006"
STEPS = [{"text": "Load the file.", "command": "ifreload -a", "lines": []}]


class Store:
    def __init__(self):
        self.saved, self.broken = None, False

    def net_watch(self, _):
        return dict(self.saved) if self.saved else None

    def save_net_watch(self, _, r):
        if self.broken:
            raise StateError("full")
        self.saved = dict(r)


class World:
    """What the node and its neighbours say at each moment. down: (from, to) seconds after the start, per endpoint."""

    def __init__(self, down=None, task=((0, "running"), (3, "OK")), staged_until=1.0, member=True):
        self.t, self.down, self.task, self.staged_until, self.member, self.asked = 1000.0, down or {}, task, staged_until, member, []
        self.text = "the difference"

    def at(self):
        return self.t - 1000.0

    def probe(self, endpoint):
        world = self

        class Probe:
            def up(self):
                return not any(a <= world.at() < b for a, b in world.down.get(endpoint, ()))

            async def get(self, path, params=None):
                world.asked.append((endpoint, path))
                if path == "/cluster/status":
                    return [{"type": "cluster", "quorate": 1}, {"type": "node", "name": "node1"}, *([{"type": "node", "name": "node3", "online": 1}] if world.member else [])]
                if not self.up():
                    raise OSError("595")
                if path.endswith("/log"):
                    return [{"n": 1, "t": "eno5 : error: no such device"}, {"n": 2, "t": "password=hunter2"}]
                if "/tasks/" in path:
                    word = [w for t, w in world.task if world.at() >= t][-1]
                    return {"status": "running"} if word == "running" else {"status": "stopped", "exitstatus": word}
                return {"uptime": 1}

            async def network_get(self, path):
                if not self.up():
                    raise OSError("595")
                return [{"iface": "eno1"}], world.text if world.at() < world.staged_until else None
        return Probe()


def watch(world, store=None, own=(OWN,), others=(OTHER,)):
    tasks = []

    async def sleep(s):
        world.t += s
        await asyncio.sleep(0)
    k = netwatch.Kit("acme-lab", {e: world.probe(e) for e in (OWN, OTHER)}, store or Store(), lambda: world.t, lambda: None, spawn=lambda c: tasks.append(asyncio.ensure_future(c)), sleep=sleep)
    w = netwatch.Watch(k)
    w.tasks = tasks

    def start(upid=UPID):
        w.arm("node3", "someone", list(own), list(others), "the difference", STEPS)
        w.sent(upid)
    w.start = start
    return w


async def until(w, *states, limit=400):
    for _ in range(limit * 20):
        if w.r["state"] in states:
            return
        await asyncio.sleep(0)
    raise AssertionError(w.r)


def run(world, *states, upid=UPID, **more):
    async def go():
        w = watch(world, **more)
        w.start(upid)
        await until(w, *states)
        for t in w.tasks:
            t.cancel()
        return w
    return asyncio.run(go())


def test_applied_after_three_rounds_both_ways():
    world = World()
    w = run(world, "applied")
    assert 6 <= world.at() <= 8 and w.public()["state"] == "applied" and w.public()["recovery"] == STEPS and not w.busy
    assert {(OWN, "/nodes/node3/status"), (OTHER, "/nodes/node3/status")} <= set(world.asked)


def test_ok_is_not_enough_while_one_way_is_dead():
    """The task ends "OK", another node still reaches it, and its own address is gone."""
    world = World(down={OWN: [(1, 9999)]})
    w = run(world, "no_answer")
    assert 60 <= w.r["since"] - w.r["started"] < 64 and w.busy and "by its own address" in w.public()["detail"]
    with pytest.raises(WriteRefused) as e:
        w.refuse()
    assert (e.value.status, e.value.error) == (409, "busy")
    assert "through the other nodes" in run(World(down={OTHER: [(1, 9999)]}), "no_answer").public()["detail"]


def test_a_node_that_comes_back_is_applied_after_all():
    world = World(down={OWN: [(1, 300)], OTHER: [(1, 300)]})
    w = run(world, "applied")
    assert 300 <= world.at() <= 330 and not w.busy


def test_three_rounds_in_a_row_not_three_in_all():
    world = World(down={OWN: [(5, 7), (11, 13), (17, 19)]}, task=((0, "OK"),))
    run(world, "applied")
    assert world.at() >= 22


def test_a_task_that_failed():
    w = run(World(task=((0, "running"), (3, "command 'ifreload -a' failed: exit code 1"))), "failed")
    assert "exit code 1" in w.public()["detail"] and "no such device" in w.public()["detail"] and "hunter2" not in w.public()["detail"]
    # but a node that is gone is `no_answer`, whatever the task says
    run(World(task=((0, "failed"),), down={OWN: [(1, 999)], OTHER: [(1, 999)]}), "no_answer")


def test_a_lost_answer():
    w = run(World(), "applied", upid=None)
    assert w.r["unsure"]
    # the call never arrived: the change is still staged, and nothing sends it again
    world = World(staged_until=9999)
    w = run(world, "failed", upid=None)
    assert world.at() >= 60 and "still staged" in w.public()["detail"]


def test_something_else_is_staged_afterwards():
    world = World(staged_until=9999)
    world.text = "another difference"
    assert "something is staged there" in run(world, "failed").public()["detail"]


def test_a_node_that_left_the_cluster_ends_it():
    w = run(World(member=False, down={OWN: [(1, 999)], OTHER: [(1, 999)]}), "failed")
    assert "not in the cluster" in w.public()["detail"]


def test_one_way_only():
    assert "no other node" in run(World(), "applied", others=()).public()["detail"].lower()
    assert "no address of node3" in run(World(), "applied", own=()).public()["detail"]


def test_a_task_that_never_ends():
    world = World(task=((0, "running"),))
    w = run(world, "failed")
    assert world.at() >= netwatch.TASK_FOR and "still runs" in w.public()["detail"]


def test_nothing_is_sent_when_it_cannot_be_written_down():
    async def go():
        store = Store()
        store.broken = True
        w = watch(World(), store)
        with pytest.raises(WriteRefused) as e:
            w.start()
        assert e.value.error == "state_failed" and w.r is None and not w.tasks
    asyncio.run(go())


def test_refused_by_proxmox_leaves_nothing():
    async def go():
        w = watch(World())
        w.arm("node3", "someone", [OWN], [OTHER], "x", STEPS)
        assert w.busy and w.public()["state"] == "running"
        w.forget()
        assert not w.busy and w.public() is None and w.k.store.saved["state"] == "nothing"
    asyncio.run(go())


@pytest.mark.parametrize("state", ["armed", "running", "no_answer"])
def test_a_restart_goes_on(state):
    async def go():
        store, world = Store(), World(down={OWN: [(0, 200)], OTHER: [(0, 200)]})
        w = watch(world, store)
        w.arm("node3", "someone", [OWN], [OTHER], "the difference", STEPS)
        if state != "armed":
            w.sent(UPID)
        if state == "no_answer":
            await until(w, "no_answer")
        for t in w.tasks:
            t.cancel()
        world.t += 30
        again = watch(world, store)
        assert again.public() is None
        again.resume()
        assert again.busy and again.public()["recovery"] == STEPS and again.public()["started"] == 1000.0
        await until(again, "applied")
        assert world.at() >= 200
        third = watch(world, store)
        third.resume()
        assert third.public()["state"] == "applied" and not third.busy and not third.tasks
    asyncio.run(go())


@pytest.mark.parametrize("saved", [{"state": "running"}, {"state": "nothing"}, {"node": 3, "state": "running", "own": 1}])
def test_a_file_that_makes_no_sense(saved):
    """It may be about a node that does not answer, so nothing is changed until somebody has looked."""
    store = Store()
    store.saved = saved
    w = watch(World(), store)
    w.resume()
    assert w.busy and w.public() is None and not w.tasks and w.k.file in w.blocked and store.saved == saved
    with pytest.raises(WriteRefused) as e:
        w.refuse()
    assert (e.value.status, e.value.error) == (409, "busy") and w.k.file in e.value.detail


def test_an_error_of_our_own_does_not_free_the_other_nodes():
    async def go():
        world = World()
        w = watch(world)

        async def broken():
            raise RuntimeError("x")
        w.round = broken
        w.start()
        for _ in range(200):
            await asyncio.sleep(0)
        assert w.busy and world.at() > 60
        for t in w.tasks:
            t.cancel()
    asyncio.run(go())
