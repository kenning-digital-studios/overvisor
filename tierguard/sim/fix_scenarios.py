#!/usr/bin/python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""TIER-01 review fixes: simulator scenarios F15-F18 (writes tierguard/sim/scenarios/F*). Run them like the others:

    SKIP_UPSTREAM=1 tierguard/sim/run.sh WORKDIR 'scenarios/F*'

F15 shows the F1 fix in the real HA code: the CRM finishes the recovery while tierguard waits for pvesh, and the
re-read just before the write stops it. F16 and F17 are F10's scenarios for the master and quorum checks (only unit
tests caught those mutants before). F18 is F10's two-nodes-fenced-in-one-failure case (forget-prior-decisions).

Service tuple: (node, requested state, GiB, tier tag, comment or None).
"""
import json
import os

G = 2**30
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenarios")


def mk(name, readme, nodes, services, cmdlist, expect, actions=None, node_mem=None, slow_pvesh=None,
       poll_order=None):
    d = os.path.join(ROOT, name)
    os.makedirs(d, exist_ok=True)

    def w(f, o):
        with open(os.path.join(d, f), "w") as fh:
            fh.write(o if isinstance(o, str) else json.dumps(o, indent=1) + "\n")

    w("README", "" + readme.strip() + "\n")
    w("hardware_status", {n: {"power": "off", "network": "off"} for n in nodes})
    w("manager_status", {})
    sc = {}
    for sid, (n, st, _m, _t, c) in services.items():
        sc[sid] = {"node": n, "state": st}
        if c is not None:
            sc[sid]["comment"] = c
    w("service_config", sc)
    w("static_service_stats", {sid: {"maxcpu": 2, "maxmem": s[2] * G} for sid, s in services.items()})
    w("tiers.json", {sid: s[3] for sid, s in services.items() if s[3]})
    w("node_memory.json", {n: (node_mem or {}).get(n, 32) * G for n in nodes})
    w("cmdlist", json.dumps(cmdlist, indent=1) + "\n")
    w("expect.json", expect)
    for f, o in (("sim_actions.json", actions), ("slow_pvesh.json", slow_pvesh), ("poll_order.json", poll_order)):
        if o:
            w(f, o)


N3 = ["node1", "node2", "node3"]
ON3 = ["power node1 on", "power node2 on", "power node3 on"]
N5 = ["node1", "node2", "node3", "node4", "node5"]
ON5 = [f"power {n} on" for n in N5]

mk("F15-crm-recovers-during-slow-pvesh", """
F1. node3 is fenced at t=160. node1 (the CRM master) starts its poll at t=161, reads manager_status (vm:503, tier 3,
in `fence`) and calls pvesh, which takes 100 s here (slow_pvesh.json). Meanwhile the CRM fences node3, moves vm:503
to `recovery` and starts it on a survivor (t=240). When pvesh returns, tierguard re-reads quorum, manager_status and
resources.cfg just before the write: vm:503 is no longer in fence/recovery, so it writes nothing (`skip:`) and the guest
HA just started keeps running. Before the fix the hold was written here and HA then stopped the running guest.
""", N3, {"vm:501": ("node1", "started", 4, "", None), "vm:503": ("node3", "started", 4, "tier-3", "orig"),
          "vm:504": ("node3", "started", 4, "tier-1", None)},
   [ON3, ["network node3 off"]],
   {"final_requested": {"vm:503": "started", "vm:504": "started"},
    "final_running": {"vm:503": True, "vm:504": True},
    "moved_off": ["vm:503", "vm:504"],
    "final_comment": {"vm:503": "orig"},
    "log_contains": ["node 'node3': state changed from 'unknown' => 'fence'", "pvesh on node1 is slow",
                     "pvesh on node1 answers now",
                     "node1/tierguard: skip: vm:503 (vm503) not held: it is no longer in fence/recovery from node3",
                     "node1/tierguard: late: vm:503"],
    "log_absent": ["ha-manager set", "tierguard: hold:", "stopping service vm:503", "request_stop"]},
   slow_pvesh=[{"node": "node1", "from": 160, "delay": 100}])

mk("F16-non-master-polls-first", """
F10 (skip-master-check). As scenario 01, but the copies poll in the order node3, node2, node1 each round, so the
non-master node2 sees the fence before the master node1 does. Only node1 may hold vm:503; node2 must not write.
""", N3, {"vm:501": ("node1", "started", 4, "", None), "vm:502": ("node2", "started", 4, "", None),
          "vm:503": ("node3", "started", 4, "tier-3", None), "vm:504": ("node3", "started", 4, "tier-1", None)},
   [ON3, ["network node3 off"]],
   {"final_requested": {"vm:503": "stopped", "vm:504": "started"},
    "final_running": {"vm:503": False, "vm:504": True},
    "held_while": {"vm:503": "fence"},
    "log_contains": ["node1/tierguard: hold: vm:503", "node1/tierguard: ha-manager set vm:503 --state stopped"],
    "log_count": {"ha-manager set vm:503 --state stopped": 1},
    "log_absent": ["node2/tierguard: hold", "node2/tierguard: ha-manager set", "node3/tierguard: ha-manager set"]},
   poll_order=["node3", "node2", "node1"])

mk("F17-master-loses-quorum-after-fence-written", """
F10 (skip-quorum-check). Five nodes. node5 is fenced at t=160 by the master node1. At t=161, before node1's
tierguard polls, node1 loses its network: its copy has no quorum, while the manager_status it would read is fresh,
names node1 as master and has vm:505 in fence. A copy without quorum must not decide or write (pmxcfs is read-only
there). The new master recovers node5's guests later in one round (no window), so vm:505 starts (`late:`).
""", N5, {"vm:501": ("node2", "started", 4, "", None), "vm:505": ("node5", "started", 4, "tier-3", None),
          "vm:506": ("node5", "started", 4, "tier-1", None)},
   [ON5, ["network node5 off"]],
   {"final_requested": {"vm:505": "started", "vm:506": "started"},
    "log_contains": ["node 'node5': state changed from 'unknown' => 'fence'", "sim_actions: execute network node1 off",
                     "node1/tierguard: master: node1 is not the CRM master (none, no quorum)"],
    "log_absent": ["node1/tierguard: hold", "node1/tierguard: ha-manager set", "node1/tierguard: DRY-RUN"]},
   actions=[{"at": 161, "cmd": "network node1 off"}])

mk("F18-two-nodes-fenced-one-failure", """
F10 (forget-prior-decisions). Five nodes, 16 GiB each. node3 fails at t=120 (fenced at 160) with vm:531 (tier 1,
6 GiB); node4 fails at t=140 (fenced while node3 is still in fence) with vm:541 (tier 1, 7 GiB). Free memory (16 -
guests - 2 GiB reserve): node1 8, node2 6, node5 0. At node3's fence tierguard places vm:531 on node1 (8 -> 2). At
node4's fence that placement still counts: vm:541 needs 7 GiB, the most free is 6 on node2, so it is held. Re-planning
from scratch at node4's fence (the mutant) would place the larger vm:541 first, on node1, and count vm:531 nowhere.
""", N5, {"vm:501": ("node1", "started", 6, "", None), "vm:502": ("node2", "started", 8, "", None),
          "vm:505": ("node5", "started", 14, "", None),
          "vm:531": ("node3", "started", 6, "tier-1", None),
          "vm:541": ("node4", "started", 7, "tier-1", None)},
   [ON5, ["network node3 off"]],
   {"final_requested": {"vm:531": "started", "vm:541": "stopped"},
    "final_running": {"vm:541": False},
    "log_contains": ["node1/tierguard: decide: vm:531 (vm531, tier 1, 6 GiB) node node3 fenced: restart, fits on node1",
                     "node1/tierguard: hold: vm:541 (vm541, tier 1, 7 GiB) node node4 fenced: tier 1 does not fit: "
                     "needs 7 GiB, the most free is 6 GiB on node2"],
    "log_count": {"ha-manager set vm:541 --state stopped": 1},
    "log_absent": ["ha-manager set vm:531"]},
   actions=[{"at": 140, "cmd": "network node4 off"}],
   node_mem={n: 16 for n in N5})
print("ok")
