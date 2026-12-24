#!/usr/bin/python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""More simulator scenarios (R08-R14), for short failures and edge cases. Writes tierguard/sim/scenarios/R*; run them with tierguard/sim/run.sh like the others
(SKIP_UPSTREAM=1 tierguard/sim/run.sh WORKDIR 'scenarios/R*').

Service tuple: (node, requested state, GiB, tier tag, comment or None).
"""
import json
import os

G = 2**30
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenarios")


def mk(name, readme, nodes, services, cmdlist, expect, actions=None, node_mem=None, datacenter=None):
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
    if actions:
        w("sim_actions.json", actions)
    if datacenter:
        w("datacenter.cfg", datacenter)


N3 = ["node1", "node2", "node3"]
ON3 = ["power node1 on", "power node2 on", "power node3 on"]
N4 = ["node1", "node2", "node3", "node4"]
ON4 = ON3 + ["power node4 on"]

mk("R08-master-blip-below-fence-delay", """
The CRM MASTER (node1) loses its network for 40 s (below the 60 s fence delay) and comes back. Its tier-3 guest vm:501
must keep running on node1 and no copy of tierguard may write anything.
""", N3, {"vm:501": ("node1", "started", 4, "tier-3", "orig"), "vm:502": ("node2", "started", 4, "", None),
          "vm:503": ("node3", "started", 4, "tier-3", None)},
   [ON3, ["network node1 off"]],
   {"final_requested": {"vm:501": "started", "vm:503": "started"},
    "final_running": {"vm:501": True, "vm:502": True, "vm:503": True},
    "stayed_on": {"vm:501": "node1", "vm:503": "node3"},
    "final_comment": {"vm:501": "orig"},
    "log_absent": ["=> 'fence'", "tierguard: hold", "ha-manager set", "stopping service", "late:"]},
   actions=[{"at": 160, "cmd": "network node1 on"}])

mk("R09-planned-shutdown-default-policy", """
A planned `shutdown node3` with the default shutdown_policy (conditional: a shutdown fails over). The LRM stops the
guests cleanly and releases its agent lock, so the CRM goes unknown -> fence -> recovery in ONE round (upstream
test-shutdown1): no fence window. Expected: tierguard writes nothing; the tier-3 guest vm:503 is recovered and started
on a survivor (HA's own behaviour). This documents that a planned shutdown is not served by tierguard.
Review fixes (F7): tierguard reads node3's LRM mode (`shutdown`, from its lrm_status) and logs `planned:` instead of
`late:`, so the late alert does not fire on a planned shutdown. (Before the fix this scenario expected `late: vm:503`.)
""", N3, {"vm:501": ("node1", "started", 4, "", None), "vm:503": ("node3", "started", 4, "tier-3", None),
          "vm:504": ("node3", "started", 4, "tier-1", None)},
   [ON3, ["shutdown node3"]],
   {"final_requested": {"vm:503": "started", "vm:504": "started"},
    "final_running": {"vm:503": True, "vm:504": True}, "moved_off": ["vm:503", "vm:504"],
    "log_contains": ["planned: vm:503", "node3's LRM was in shutdown mode"],
    "log_absent": ["ha-manager set", "tierguard: hold", "late:"]})

mk("R10-reboot-freeze-maintenance-migration", """
Planned operations that must never trigger a write: a manual migration of a tier-3 guest (vm:503 node3 -> node2), a
reboot of node3 under the default policy (conditional: a reboot freezes the guests), then node maintenance on node2
(its guests migrate away) and back. Expected: no `ha-manager set` from any copy, no `late:`, every guest requested
started and running at the end.
""", N3, {"vm:501": ("node1", "started", 4, "", None), "vm:502": ("node2", "started", 4, "tier-3", None),
          "vm:503": ("node3", "started", 4, "tier-3", "keep"), "vm:504": ("node3", "started", 4, "tier-2", None)},
   [ON3, ["service vm:503 migrate node2"], ["reboot node3"], ["delay 100"], ["crm node2 enable-node-maintenance"],
    ["delay 200"], ["crm node2 disable-node-maintenance"], ["delay 200"]],
   {"final_requested": {"vm:501": "started", "vm:502": "started", "vm:503": "started", "vm:504": "started"},
    "final_running": {"vm:501": True, "vm:502": True, "vm:503": True, "vm:504": True},
    "final_comment": {"vm:503": "keep"},
    "log_contains": ["to 'freeze'", "=> 'maintenance'"],
    "log_absent": ["ha-manager set", "tierguard: hold", "late:", "=> 'fence'"]})

mk("R11-fence-with-requested-stopped-disabled", """
node3 is fenced while three of its tier-3 guests are already requested stopped (comment "op stop"), disabled (no
comment) and ignored. tierguard must not touch any of them (no write, comments untouched); only vm:506 (tier 3,
requested started) is held.
""", N3, {"vm:501": ("node1", "started", 4, "", None),
          "vm:503": ("node3", "stopped", 4, "tier-3", "op stop"),
          "vm:504": ("node3", "disabled", 4, "tier-3", None),
          "vm:505": ("node3", "ignored", 4, "tier-3", "ign"),
          "vm:506": ("node3", "started", 4, "tier-3", None)},
   [ON3, ["network node3 off"]],
   {"final_requested": {"vm:503": "stopped", "vm:504": "disabled", "vm:505": "ignored", "vm:506": "stopped"},
    "final_comment": {"vm:503": "op stop", "vm:504": None, "vm:505": "ign"},
    "log_contains": ["=> 'fence'", "node1/tierguard: ha-manager set vm:506 --state stopped"],
    "log_absent": ["ha-manager set vm:503", "ha-manager set vm:504", "ha-manager set vm:505"]})

mk("R12-quorum-blip-two-of-four", """
Four nodes. node3 and node4 lose their network at the same moment for 40 s: neither half has a majority (2 of 4), so
the whole cluster is without quorum for 40 s, then everything is back. Expected: no copy writes anything, every guest
still runs where it was.
""", N4, {"vm:501": ("node1", "started", 4, "tier-3", None), "vm:502": ("node2", "started", 4, "", None),
          "vm:503": ("node3", "started", 4, "tier-3", None), "vm:504": ("node4", "started", 4, "tier-2", None)},
   [ON4, ["network node3 off", "network node4 off"]],
   {"final_requested": {"vm:501": "started", "vm:502": "started", "vm:503": "started", "vm:504": "started"},
    "stayed_on": {"vm:501": "node1", "vm:502": "node2", "vm:503": "node3", "vm:504": "node4"},
    "log_absent": ["ha-manager set", "tierguard: hold", "=> 'fence'"]},
   actions=[{"at": 160, "cmd": "network node3 on"}, {"at": 160, "cmd": "network node4 on"}])

mk("R13-held-then-started-comment-restored", """
node3 is fenced; its tier-3 guest vm:503 (comment "orig") is held by the master (node1). After recovery an operator
starts it (`ha-manager set vm:503 --state started`, what overvisor's Start does). Expected: it starts on its
survivor, node1's tierguard restores the comment "orig" exactly once, and nothing re-holds it.
""", N3, {"vm:501": ("node1", "started", 4, "", None), "vm:503": ("node3", "started", 4, "tier-3", "orig")},
   [ON3, ["network node3 off"]],
   {"final_requested": {"vm:503": "started"}, "final_running": {"vm:503": True},
    "final_comment": {"vm:503": "orig"},
    "held_while": {"vm:503": "fence"},
    "log_contains": ["node1/tierguard: released: vm:503", "node1/tierguard: ha-manager set vm:503 --comment 'orig'"],
    "log_count": {"ha-manager set vm:503 --state stopped": 1, "ha-manager set vm:503 --comment 'orig'": 1}},
   actions=[{"at": 400, "cmd": "service vm:503 started"}])

mk("R14-second-failure-of-survivor-holding-guest", """
Five nodes. node3 is fenced; tier-3 vm:503 is held and recovered stopped onto a survivor. Later the node that now has
vm:503's config also fails. vm:503 is requested stopped, so tierguard must not write to it again (no second hold, no
comment change) and must not hold anything that is not on a fenced node.
""", N4 + ["node5"], {"vm:501": ("node1", "started", 4, "", None), "vm:502": ("node2", "started", 4, "", None),
          "vm:503": ("node3", "started", 4, "tier-3", None), "vm:504": ("node4", "started", 4, "", None)},
   [ON4 + ["power node5 on"], ["network node3 off"], ["delay 300"], ["network node2 off"]],
   {"final_requested": {"vm:501": "started", "vm:503": "stopped"},
    "final_running": {"vm:503": False, "vm:501": True},
    "log_count": {"ha-manager set vm:503 --state stopped": 1},
    "log_absent": ["ha-manager set vm:501", "ha-manager set vm:502", "ha-manager set vm:504"]})
print("ok")
