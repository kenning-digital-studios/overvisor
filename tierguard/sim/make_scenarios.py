#!/usr/bin/python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""TIER-01: writes tierguard/sim/scenarios/ (the simulator input files, tiers.json, node_memory.json, expect.json)."""
import json, os, sys
G = 2**30
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenarios")  # regenerates the scenario dirs
def mk(name, readme, nodes, services, cmdlist, expect, rules="", actions=None, node_mem=None):
    d = os.path.join(ROOT, name); os.makedirs(d, exist_ok=True)
    w = lambda f, o: open(os.path.join(d, f), "w").write(o if isinstance(o, str) else json.dumps(o, indent=1) + "\n")
    w("README", readme.strip() + "\n")
    w("hardware_status", {n: {"power": "off", "network": "off"} for n in nodes})
    w("manager_status", {})
    w("service_config", {sid: {"node": n, "state": st} for sid, (n, st, _m, _t) in services.items()})
    w("static_service_stats", {sid: {"maxcpu": 2, "maxmem": m * G} for sid, (_n, _s, m, _t) in services.items()})
    w("tiers.json", {sid: t for sid, (_n, _s, _m, t) in services.items() if t})
    w("node_memory.json", {n: (node_mem or {}).get(n, 32) * G for n in nodes})
    w("cmdlist", json.dumps(cmdlist, indent=1) + "\n")
    w("expect.json", expect)
    if rules: w("rules_config", rules.strip() + "\n")
    if actions: w("sim_actions.json", actions)
N3 = ["node1", "node2", "node3"]
ON3 = ["power node1 on", "power node2 on", "power node3 on"]

mk("01-fence-holds-tier3", """
A non-master node (node3) loses its network and is fenced. tierguard (on the master, node1) sees the CRM's `fence`
state and holds the tier-3 guest vm:503 (ha-manager set --state stopped). The CRM recovers it to a survivor and leaves
it stopped; vm:504 (tier 1, fits) is recovered and started. Nodes 32 GiB, guests 4 GiB.
""", N3, {"vm:501": ("node1", "started", 4, "tier-1"), "vm:502": ("node2", "started", 4, ""),
          "vm:503": ("node3", "started", 4, "tier-3"), "vm:504": ("node3", "started", 4, "tier-1")},
   [ON3, ["network node3 off"]],
   {"final_requested": {"vm:503": "stopped", "vm:504": "started"},
    "final_running": {"vm:503": False, "vm:504": True},
    "moved_off": ["vm:503", "vm:504"],
    "never_started_after": {"vm:503": "network node3 off"},
    "held_while": {"vm:503": "fence"},
    "log_contains": ["node1/tierguard: hold: vm:503", "node1/tierguard: ha-manager set vm:503 --state stopped"],
    "log_absent": ["node2/tierguard: hold", "node3/tierguard: hold", "ha-manager set vm:504"]})

mk("02-capacity-tier-order", """
node3 is fenced with three guests: tier-0 (8 GiB), tier-1 (6 GiB), tier-2 (6 GiB). The survivors (16 GiB each, 2 GiB
reserve) already run 6 GiB each: 8 GiB free each. Tier order: the tier-0 guest takes node1 (8 → 0), the tier-1 guest
takes node2 (8 → 2), the tier-2 guest fits nowhere (needs 6, most free 2) and is held.
""", N3, {"vm:501": ("node1", "started", 6, "tier-1"), "vm:502": ("node2", "started", 6, "tier-1"),
          "vm:510": ("node3", "started", 8, "tier-0"), "vm:511": ("node3", "started", 6, ""),
          "vm:512": ("node3", "started", 6, "tier-2")},
   [ON3, ["network node3 off"]],
   {"final_requested": {"vm:510": "started", "vm:511": "started", "vm:512": "stopped"},
    "final_running": {"vm:510": True, "vm:511": True, "vm:512": False},
    "held_while": {"vm:512": "fence"},
    "log_contains": ["decide: vm:510 (vm510, tier 0, 8 GiB) node node3 fenced: restart",
                     "decide: vm:511 (vm511, tier 1 untagged, 6 GiB) node node3 fenced: restart",
                     "hold: vm:512 (vm512, tier 2, 6 GiB) node node3 fenced: tier 2 does not fit: needs 6 GiB, the most free is 2 GiB on node2"],
    "log_absent": ["ha-manager set vm:510", "ha-manager set vm:511", "ALERT"]},
   node_mem={"node1": 16, "node2": 16, "node3": 16})

mk("03-returns-before-fence", """
node3 loses its network for 40 s (less than the CRM's 60 s fence delay), so the CRM marks it `unknown` and back
`online`, never `fence`. tierguard must do nothing: the tier-3 guest vm:503 keeps running on node3. (The network comes
back through sim_actions.json: the cmdlist applies commands only every 100 s.)
""", N3, {"vm:501": ("node1", "started", 4, ""), "vm:503": ("node3", "started", 4, "tier-3")},
   [ON3, ["network node3 off"]],
   {"final_requested": {"vm:503": "started"}, "final_running": {"vm:503": True}, "stayed_on": {"vm:503": "node3"},
    "log_contains": ["node 'node3': state changed from 'online' => 'unknown'",
                     "node 'node3': state changed from 'unknown' => 'online'"],
    "log_absent": ["=> 'fence'", "tierguard: hold", "ha-manager set", "stopping service vm:503"]},
   actions=[{"at": 160, "cmd": "network node3 on"}])

mk("04-naive-hold-on-unknown", """
Negative control, NOT tierguard: what a guard that acted on `unknown` would do. node3 loses its network for 40 s;
while the CRM has it `unknown`, vm:503 is set to `stopped` (what tierguard would write). node3 comes back before the
fence delay and its LRM stops the running guest. This is why tierguard acts only on `fence`.
""", N3, {"vm:501": ("node1", "started", 4, ""), "vm:503": ("node3", "started", 4, "")},
   [ON3, ["network node3 off"]],
   {"final_requested": {"vm:503": "stopped"}, "final_running": {"vm:503": False}, "stayed_on": {"vm:503": "node3"},
    "log_contains": ["node3/lrm: stopping service vm:503"],
    "log_absent": ["=> 'fence'"]},
   actions=[{"at": 140, "cmd": "service vm:503 stopped"}, {"at": 160, "cmd": "network node3 on"}])

mk("05-master-node-fails", """
The node that fails (node1) is the CRM master. The new master (elected after the manager lock expires) goes fence →
recovery → started for node1's guests in one CRM round (the agent lock has long expired; upstream test-basic5 shows the
same), so there is no `fence` window for tierguard: the tier-3 guest vm:503 is recovered and started. tierguard on the
new master logs it as late and counts it (tierguard_late_recoveries_total); it does not stop it (TIER-01 scope).
""", N3, {"vm:501": ("node2", "started", 4, ""), "vm:503": ("node1", "started", 4, "tier-3")},
   [ON3, ["network node1 off"]],
   {"final_requested": {"vm:503": "started"}, "final_running": {"vm:503": True}, "moved_off": ["vm:503"],
    "log_contains": ["late: vm:503 (vm503, tier 3) recovered from node1", "but tier 3 is never restarted"],
    "log_absent": ["tierguard: hold"]})

mk("06-master-failover-in-window", """
node5 is fenced (network off). During the fence window the CRM master (node1) is powered off as well. Five nodes, so
the remaining three keep quorum. A new master is elected; its tierguard copy (it has no decisions from node1) plans
again from the manager status. Expect: the tier-3 guest vm:505 is held exactly once by whichever copy is master while
it is in fence/recovery. Outcome (results/): node1 holds vm:505 at once (it was master during the fence); the
requested state lives in the HA config, so the new master (node3) recovers vm:505 stopped. node3's copy did not
decide on vm:506 (it fits), logs it as "recovered" and does not count it as late.
""", ["node1", "node2", "node3", "node4", "node5"],
   {"vm:501": ("node2", "started", 4, ""), "vm:505": ("node5", "started", 4, "tier-3"),
    "vm:506": ("node5", "started", 4, "tier-1")},
   [["power node1 on", "power node2 on", "power node3 on", "power node4 on", "power node5 on"], ["network node5 off"]],
   {"final_requested": {"vm:505": "stopped", "vm:506": "started"},
    "final_running": {"vm:505": False, "vm:506": True}, "moved_off": ["vm:505", "vm:506"],
    "never_started_after": {"vm:505": "network node5 off"},
    "log_contains": ["node5': state changed from 'unknown' => 'fence'", "node1/tierguard: hold: vm:505",
                     "sim_actions: execute power node1 off"],
    "log_absent": ["late:", "ha-manager set vm:506"]},
   actions=[{"at": 200, "cmd": "power node1 off"}])

mk("07-strict-affinity-and-apart", """
A strict node-affinity rule keeps vm:502 (tier 0, "db1") on node3 (priority 2) or else
node1/node2 (priority 1), never node4, and a negative
resource-affinity rule keeps vm:512 and vm:522 (tier 0, "gw1/gw2") apart. node3 fails with vm:502 (4 GiB), vm:522
(2 GiB) and vm:530 (tier 1, 12 GiB). Survivors 16 GiB: node1 runs vm:512 (2) → 12 free; node2 runs 4 GiB → 10 free;
node4 runs 6 → 8 free. vm:502 → node1 (most free among node1/node2: 12 → 8); vm:522 must avoid node1 (vm:512) → node2
(10 → 8); vm:530 needs 12, most free 8 → held.
""", ["node1", "node2", "node3", "node4"],
   {"vm:512": ("node1", "started", 2, "tier-0"), "vm:601": ("node2", "started", 4, ""),
    "vm:602": ("node4", "started", 6, ""), "vm:502": ("node3", "started", 4, "tier-0"),
    "vm:522": ("node3", "started", 2, "tier-0"), "vm:530": ("node3", "started", 12, "tier-1")},
   [["power node1 on", "power node2 on", "power node3 on", "power node4 on"], ["network node3 off"]],
   {"final_requested": {"vm:502": "started", "vm:522": "started", "vm:530": "stopped"},
    "final_running": {"vm:530": False},
    "log_contains": ["decide: vm:502 (vm502, tier 0, 4 GiB) node node3 fenced: restart, fits on node1",
                     "decide: vm:522 (vm522, tier 0, 2 GiB) node node3 fenced: restart, fits on node2",
                     "hold: vm:530 (vm530, tier 1, 12 GiB) node node3 fenced: tier 1 does not fit: needs 12 GiB, the most free is 8 GiB"],
    "not_on": {"vm:502": ["node4"], "vm:522": ["node1"]}},
   rules="""
node-affinity: db-home
	nodes node3:2,node1:1,node2:1
	resources vm:502
	strict 1

resource-affinity: gw-apart
	resources vm:512,vm:522
	affinity negative
""", node_mem={"node1": 16, "node2": 16, "node3": 16, "node4": 16})
print("ok")
