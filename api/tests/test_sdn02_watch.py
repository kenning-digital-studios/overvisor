# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: app/sdnwatch.py with a clock of its own."""
from __future__ import annotations

import asyncio

import pytest

from app import netwatch, sdnwatch
from app.writes import WriteRefused

from .sdn02lab import head
from .test_net02_watch import Store

NODES = ("node1", "node2", "node3")
ENDS = {f"https://10.20.0.2{i}:8006": f"node{i}" for i in (1, 2, 3)}
UPID = "UPID:node1:000A1B2C:0012D687:6952A3F0:reloadnetworkall::overvisor-ops@pve!console:"


def task(node, n=1, type_="srvreload"):
    return f"UPID:{node}:000A1B2C:0012D6{n:02}:6952A3F0:{type_}:networking:overvisor-ops@pve!console:"


class World:
    """down: node → [(from, to)] in seconds. reload: node → [(from, what its task says)], "" while it runs; [] when there never is one. loaded, clean: from when on a node has loaded the file, and nothing waits."""

    def __init__(self, down=None, reload=None, errors=None, listed_from=0.0, loaded=None, member=None, waits_until=1.0, old_tasks=(), zones=("office",), unread=()):
        self.t, self.down, self.errors, self.listed_from, self.member, self.waits_until, self.old = 1000.0, down or {}, errors or {}, listed_from, member or (lambda n: True), waits_until, old_tasks
        self.reload, self.loaded = {n: [(1, ""), (3, "OK")] for n in NODES} | (reload or {}), dict.fromkeys(NODES, 3.0) | (loaded or {})
        self.sent, self.zones, self.unread = [], zones, unread  # unread: the (zone, node) of which nothing can be read

    def at(self):
        return self.t - 1000.0

    def up(self, node):
        return not any(a <= self.at() < b for a, b in self.down.get(node, ()))

    def probe(self, end):
        world, here = self, ENDS[end]

        class Probe:
            async def get(self, path, params=None):
                if not world.up(here):
                    raise OSError("gone")
                if path.startswith("/nodes/"):
                    node = path.split("/")[2]
                    if not world.up(node):
                        raise OSError("595")
                    return [{"t": "error: vmbr9: no such bridge"}, {"t": "password=hunter2"}] if path.endswith("/log") else {"uptime": 1}
                if path == "/cluster/status":
                    return [{"type": "cluster", "quorate": 1}, *({"type": "node", "name": n} for n in NODES if world.member(n))]
                if path == "/cluster/tasks":
                    rows = [{"upid": UPID, "type": "reloadnetworkall", "node": "node1", "starttime": 1, "endtime": 2, "status": "OK"}, *world.old]
                    for n, steps in world.reload.items():
                        said = [s for t, s in steps if world.at() >= t]
                        if said:
                            rows.append({"upid": task(n), "type": "srvreload", "node": n, "starttime": 1, **({"endtime": 3, "status": said[-1]} if said[-1] else {})})
                    return rows
                if path == "/cluster/resources":
                    return [{"type": "network", "network-type": "zone", "network": z, "node": n, "status": "error" if (z, n) in world.errors or world.at() < world.listed_from else "available"}
                            for z in world.zones for n in NODES if (z, n) not in world.unread]
                if path == "/cluster/sdn/zones":
                    return [{"zone": z, "type": "vlan", **({"state": "new", "pending": {}} if world.at() < world.waits_until else {})} for z in world.zones]
                assert path == "/cluster/sdn/vnets", path
                return [{"vnet": "staff", "zone": "office"}]

            async def sdn_get(self, path, params=None):
                if not world.up(here):
                    raise OSError("gone")
                if path == "/cluster/sdn/dry-run":
                    return {"interfaces-diff": head() + ("" if world.at() >= world.loaded[params["node"]] else "@@ -1,1 +1,2 @@\n x\n+auto staff\n")}
                if path.endswith("/content"):
                    if (path.split("/")[5], path.split("/")[2]) in world.unread:
                        raise OSError("500")
                    why = world.errors.get((path.split("/")[5], path.split("/")[2]))
                    return [{"vnet": "staff", **({"status": "error", "statusmsg": why} if why else {})}]
                if path.endswith("/all"):
                    return {"fabrics": [], "nodes": []}
                return []
        return Probe()


def make(world, store=None, known=(), before=(), recovery=({"node": "node1", "steps": []},)):
    tasks = []

    async def sleep(s):
        world.t += s
        await asyncio.sleep(0)
    w = netwatch.Watch(netwatch.Kit("acme-lab", {e: world.probe(e) for e in ENDS}, store or Store(), lambda: world.t, lambda: None, spawn=lambda c: tasks.append(asyncio.ensure_future(c)), sleep=sleep,
                                    sdn=sdnwatch.run))
    w.tasks = tasks

    def start(upid=UPID):
        w.arm("", "someone", [], [], "", list(recovery), {
            "nodes": list(NODES), "silent": [], "before": list(before), "tasks": {}, "known": [list(x) for x in known],
            "ways": {n: {"own": [e for e, at in ENDS.items() if at == n], "others": [e for e, at in ENDS.items() if at != n]} for n in NODES}})
        w.sent(upid)
    w.start = start
    return w


async def until(w, *states):
    for _ in range(8000):
        if w.r["state"] in states:
            return
        await asyncio.sleep(0)
    raise AssertionError(w.r)


def run(world, *states, upid=UPID, **more):
    async def go():
        w = make(world, **more)
        w.start(upid)
        await until(w, *states)
        for t in w.tasks:
            t.cancel()
        return w
    return asyncio.run(go())


def test_applied_when_every_node_answers_and_every_zone_runs():
    world = World()
    w = run(world, "applied", "failed", "no_answer")
    assert w.r["state"] == "applied", w.r["detail"]
    assert 12 <= world.at() <= 20 and w.public()["silent"] == [] and not w.busy


def test_the_task_of_one_node_is_waited_for():
    """`reloadnetworkall` is OK long before: it does not wait for the nodes."""
    world = World(reload={"node3": [(1, ""), (40, "OK")]}, loaded={"node3": 40})
    assert run(world, "applied", "failed", "no_answer").r["state"] == "applied" and world.at() >= 44


def test_a_node_is_cut_off_and_comes_back():
    world = World(down={"node2": [(2, 200)]}, loaded={"node2": 200})
    w = run(world, "no_answer", "applied", "failed")
    assert w.r["state"] == "no_answer" and 60 <= w.r["since"] - 1000 <= 66 and w.public()["silent"] == ["node2"] and "node2 does not answer" in w.r["detail"] and w.busy and "node2" in w.why()
    world = World(down={"node2": [(2, 200)]}, loaded={"node2": 200})
    assert run(world, "applied", "failed").r["state"] == "applied" and world.at() >= 200


def test_all_nodes_are_gone():
    w = run(World(down={n: [(2, 9999)] for n in NODES}), "no_answer", "applied", "failed")
    assert w.r["state"] == "no_answer" and w.r["silent"] == list(NODES)
    with pytest.raises(WriteRefused) as e:
        w.stop("node1", "someone")
    assert e.value.error == "confirm_mismatch"
    w.stop("acme-lab", "someone")
    assert w.r["state"] == "ended" and not w.busy


def test_a_task_ends_with_an_error():
    w = run(World(reload={"node2": [(1, ""), (3, "command 'ifreload -a' failed: exit code 1")]}), "applied", "failed", "no_answer")
    assert w.r["state"] == "failed" and "node2" in w.r["detail"] and "no such bridge" in w.r["detail"] and "hunter2" not in w.r["detail"]


def test_a_zone_that_does_not_work():
    world = World(errors={("office", "node3"): "missing vmbr9"})
    w = run(world, "applied", "failed", "no_answer")
    assert w.r["state"] == "failed" and "office on node3: missing vmbr9" in w.r["detail"] and 90 <= world.at() <= 96
    assert run(World(errors={("office", "node3"): "missing vmbr9"}), "applied", "failed", known=[("office", "node3")]).r["state"] == "applied"


# ---- the texts ----

RUNS = "Every node answers, nothing waits any more, and every zone runs."
TOO_OLD = "local sdn network configuration is too old, please reload"
CUT = {"down": {"node3": [(2, 100)]}, "loaded": {"node3": 9999}}  # node3 is cut off, and comes back with the file repaired by hand


def way(node, n):
    return {"node": node, "steps": [{"text": f"{i}", "command": None, "lines": []} for i in range(1, n + 1)]}


def after(world, state, **more):
    w = run(world, "applied", "failed", **more)
    assert w.r["state"] == state, w.r["detail"]
    return w.r["detail"]


def test_an_error_from_before_is_named_and_not_every_zone_is_said_to_run():
    zones, bad = ("office", "zbad"), {("zbad", "node3"): "missing vmbr9"}
    assert after(World(zones=zones, errors=bad), "applied", known=list(bad)) == "Every node answers, and nothing waits any more. The zone zbad still has an error on node3, as before. Every other zone runs."
    two = {("zbad", "node1"): "x", ("zbad", "node3"): "x"}
    assert "The zone zbad still has an error on node1, node3, as before." in after(World(zones=zones, errors=two), "applied", known=list(two))
    both = {("zbad", "node1"): "x", ("zbad", "node3"): "x", ("old", "node3"): "y"}
    assert after(World(zones=(*zones, "old"), errors=both), "applied", known=list(both)) == \
        "Every node answers, and nothing waits any more. The zone zbad still has an error on node1, as before. The zones old, zbad still have an error on node3, as before. Every other zone runs."


def test_an_error_from_before_that_is_gone_is_not_named():
    assert after(World(zones=("office", "zbad")), "applied", known=[("zbad", "node3")]) == RUNS
    assert after(World(), "applied", known=[("zbad", "node3")]) == RUNS  # the zone is not there any more


def test_an_error_from_before_of_which_nothing_can_be_read():
    said = after(World(zones=("office", "zbad"), unread=[("zbad", "node3")]), "applied", known=[("zbad", "node3")])
    assert said == "Every node answers, and nothing waits any more. Whether the zone zbad still has an error on node3 could not be read. Every other zone runs."


def test_no_other_zone_is_said_to_run_when_there_is_none():
    assert after(World(errors={("office", "node3"): "missing vmbr9"}), "applied", known=[("office", "node3")]) == "Every node answers, and nothing waits any more. The zone office still has an error on node3, as before."


def test_after_a_repair_by_hand_the_first_sentence_says_what_matters():
    zones = ("office", "lab")
    world = World(zones=zones, errors={(z, "node3"): TOO_OLD for z in zones}, **CUT)
    said = after(world, "failed", recovery=[way("node1", 5), way("node3", 6)])
    assert said == f"Every node answers again. node3 does not have what was applied: undo it in Proxmox (step 6).\nAlso: the zones lab, office on node3: {TOO_OLD}."


def test_after_a_repair_by_hand_on_several_nodes():
    two = {"down": {n: [(2, 100)] for n in ("node2", "node3")}, "loaded": {n: 9999 for n in ("node2", "node3")}}
    first = "Every node answers again. node2, node3 do not have what was applied: undo it in Proxmox"
    assert after(World(**two), "failed", recovery=[way("node2", 6), way("node3", 6)]) == f"{first} (step 6)."
    assert after(World(**two), "failed", recovery=[way("node2", 5), way("node3", 6)]) == f"{first} (the last step)."
    assert after(World(**two), "failed") == f"{first}."


def test_a_node_that_came_back_and_has_what_was_applied():
    said = after(World(down=CUT["down"], loaded={"node3": 100}, errors={("office", "node3"): "missing vmbr9"}), "failed")
    assert said == "Every node answers again, but: the zone office on node3: missing vmbr9."


def test_zones_with_the_same_reason_are_one_row():
    zones = ("a1", "b1", "c1")
    errors = {("a1", "node1"): "x", ("a1", "node2"): "x", ("b1", "node1"): "x", ("b1", "node2"): "x", ("c1", "node2"): "x", ("c1", "node3"): "y"}
    # node1 has a1 and b1, node2 all three: not the same zones, so not one row
    assert after(World(zones=zones, errors=errors), "failed") == "Every node answers, but: the zones a1, b1 on node1: x; the zones a1, b1, c1 on node2: x; the zone c1 on node3: y."
    assert after(World(zones=("a1", "b1"), errors={(z, n): "x" for z in ("a1", "b1") for n in ("node1", "node3")}), "failed") == "Every node answers, but: the zones a1, b1 on node1, node3: x."


def test_the_list_of_the_cluster_is_late():
    world = World(listed_from=25)
    assert run(world, "applied", "failed").r["state"] == "applied" and world.at() >= 25


def test_a_node_never_started_its_task():
    world = World(reload={"node3": []}, loaded={"node3": 9999})
    w = run(world, "applied", "failed", "no_answer")
    assert w.r["state"] == "failed" and "node3 has not loaded what was applied" in w.r["detail"]


def test_an_old_task_is_not_taken_for_the_new_one():
    old = {"upid": task("node3", 55), "type": "srvreload", "node": "node3", "starttime": 0, "endtime": 1, "status": "an old error"}
    assert run(World(old_tasks=[old]), "applied", "failed", before=[old["upid"]]).r["state"] == "applied"


def test_it_was_not_applied():
    w = run(World(waits_until=9999), "applied", "failed", upid=None)
    assert w.r["state"] == "failed" and "the zone office still waits" in w.r["detail"]


def test_a_node_leaves_the_cluster():
    world = World(down={"node2": [(2, 9999)]}, member=lambda n: n != "node2")
    w = run(world, "applied", "failed", "no_answer")
    assert w.r["state"] == "applied" and w.r["nodes"] == ["node1", "node3"]


def test_a_restart_goes_on():
    async def go():
        world, store = World(), Store()
        first = make(world, store)
        first.k.spawn = lambda c: c.close()
        first.start()
        second = make(world, store)
        second.resume()
        assert second.busy and second.public()["kind"] == "sdn"
        await until(second, "applied")
    asyncio.run(go())


@pytest.mark.parametrize("broken", [{"nodes": []}, {"ways": {}}, {"known": [["x"]]}, {"kind": "other"}, {"before": None}, {"ways": {n: {"own": 1, "others": []} for n in NODES}}])
def test_a_record_that_lacks_something_blocks(broken):
    store = Store()
    w = make(World(), store)
    w.k.spawn = lambda c: c.close()
    w.start()
    store.saved |= broken
    again = make(World(), store)
    again.resume()
    assert again.blocked and again.busy


def test_a_record_from_before_is_one_of_a_node():
    store = Store()
    w = make(World(), store)
    w.k.spawn = lambda c: c.close()
    w.arm("node3", "someone", [], list(ENDS), "x", [])
    w.sent(None)
    del store.saved["kind"]
    again = make(World(), store)
    again.k.spawn = lambda c: c.close()
    again.resume()
    assert not again.blocked and again.public()["kind"] == "node" and again.public()["nodes"] == ["node3"]
