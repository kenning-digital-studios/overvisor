# SPDX-License-Identifier: AGPL-3.0-or-later
"""N1-01 review fixes F8, F9, F13, F14, F16: Proxmox's movable set (app/pveha.py candidates()) against pve-ha-manager
5.2.8's own simulator scenarios and the reviewer's cases.

The four scenarios under docs/reference/pve-ha-manager-5.2.8/sim/test-crs-dynamic-constrained-auto-rebalance{1..4}
(copied unmodified from src/test) end with the move Proxmox issued in its log.expect ("auto rebalance - migrate vm:X to
Y"); the port's candidates must contain that move and must leave out the resources the scenario's README says cannot
move. Manager.pm line numbers refer to docs/reference/pve-ha-manager-5.2.8/src/PVE/HA/Manager.pm."""
from __future__ import annotations

import json
import re
from pathlib import Path

from app import pveha
from tests.test_pveha_golden import parse_section_config

SIM = Path(__file__).resolve().parents[2] / "docs" / "reference" / "pve-ha-manager-5.2.8" / "sim"
NODES = ["node1", "node2", "node3"]
ON = set(NODES)


def scenario(n: int):
    d = SIM / f"test-crs-dynamic-constrained-auto-rebalance{n}"
    sc = json.loads((d / "service_config").read_text())
    ms = json.loads((d / "manager_status").read_text() or "{}")
    ss = {sid: {"state": x.get("state"), "node": x.get("node"), "target": x.get("target")}
          for sid, x in (ms.get("service_status") or {}).items()} or \
         {sid: {"state": x["state"], "node": x["node"]} for sid, x in sc.items()}
    rules = parse_section_config((d / "rules_config").read_text()) if (d / "rules_config").exists() else []
    moves = re.findall(r"auto rebalance - migrate (\S+) to (\S+)", (d / "log.expect").read_text())
    return ss, {sid: True for sid in sc}, pveha.compile_rules(rules, NODES), moves


def flat(cands):
    return {c["leader"]: (c["nodes"], c["resources"]) for c in cands}


def test_scenario_1_strict_node_affinity_keeps_three_on_node1():
    """README: vm:101-103 must stay on node1 (strict) and are not rebalanced; vm:104 (added later) moves to node2."""
    ss, auto, c, moves = scenario(1)
    assert pveha.candidates(ss, auto, c, ON) == []  # before vm:104 is added
    ss["vm:104"] = {"state": "started", "node": "node1"}
    auto["vm:104"] = True
    got = flat(pveha.candidates(ss, auto, c, ON))
    assert got == {"vm:104": (["node2", "node3"], ["vm:104"])}
    assert moves == [("vm:104", "node2")] and moves[0][1] in got["vm:104"][0]


def test_scenario_2_a_positive_bundle_moves_as_one_unit_led_by_the_first_sid():
    ss, auto, c, moves = scenario(2)
    assert flat(pveha.candidates(ss, auto, c, ON)) == {"vm:101": (["node2", "node3"], ["vm:101", "vm:102"])}
    assert moves == [("vm:101", "node2")]


def test_scenario_3_a_moving_partner_keeps_its_bundle_out():
    """vm:101 migrates (manager_status): Manager.pm 239 waits; and the bundle vm:101+vm:103 is skipped (171-172)."""
    ss, auto, c, moves = scenario(3)
    explain: dict = {}
    got = flat(pveha.candidates(ss, auto, c, ON, explain))
    assert "vm:103" not in got and explain["vm:103"]["why"] == "partner_moving"
    assert set(got) == {"vm:102", "vm:104"}
    ss["vm:101"] = {"state": "started", "node": "node1"}  # the migration ended (log line 28)
    got = flat(pveha.candidates(ss, auto, c, ON))
    assert got["vm:101"] == (["node2", "node3"], ["vm:101", "vm:103"])
    assert ("vm:102", "node2") in moves and "node2" in got["vm:102"][0]


def test_scenario_4_negative_affinity_takes_the_partners_node():
    ss, auto, c, moves = scenario(4)
    got = flat(pveha.candidates(ss, auto, c, ON))
    assert got["vm:101"] == (["node3"], ["vm:101"]) and got["vm:102"] == (["node3"], ["vm:102"])
    assert got["vm:103"] == (["node3"], ["vm:103"]) and got["vm:104"] == (["node1", "node2"], ["vm:104"])
    assert moves[0] == ("vm:101", "node3")


# ---- the reviewer's cases and the rest of Manager.pm 147-229 ----

def ss_of(**where):
    return {f"vm:{k[1:]}": {"state": "started", "node": n} for k, n in where.items()}


def test_F8_only_the_highest_priority_online_nodes_are_targets():
    c = pveha.compile_rules([{"rule": "p", "type": "node-affinity", "strict": 1, "nodes": "node1:2,node2:1,node3:1",
                              "resources": "vm:113"}], NODES)
    ex: dict = {}
    assert pveha.candidates(ss_of(v113="node1"), {"vm:113": True}, c, ON, ex) == []
    assert ex["vm:113"]["why"] == "no_target" and ex["vm:113"]["rules"] == ["p"]
    # node1 offline: the next priority is preferred (NodeAffinity.pm 445-456)
    assert flat(pveha.candidates(ss_of(v113="node2"), {"vm:113": True}, c, {"node2", "node3"})) == {
        "vm:113": (["node3"], ["vm:113"])}


def test_F8_a_non_strict_rule_offers_the_other_nodes_only_when_none_of_its_own_is_online():
    c = pveha.compile_rules([{"rule": "p", "type": "node-affinity", "nodes": "node1", "resources": "vm:5"}], NODES)
    assert c.node_affinity["vm:5"] == {"node1": 0, "node2": -1, "node3": -1}
    assert pveha.candidates(ss_of(v5="node1"), {"vm:5": True}, c, ON) == []
    assert flat(pveha.candidates(ss_of(v5="node2"), {"vm:5": True}, c, ON)) == {"vm:5": (["node1"], ["vm:5"])}


def test_F9_a_bundle_with_a_member_that_cannot_move_is_not_movable():
    c = pveha.compile_rules([{"rule": "with", "type": "resource-affinity", "affinity": "positive",
                              "resources": "vm:109,vm:115"}], NODES)
    ex: dict = {}
    assert pveha.candidates(ss_of(v109="node1", v115="node1"), {"vm:109": True, "vm:115": False}, c, ON, ex) == []
    assert ex["vm:109"] == {"why": "partner_auto_off", "partner": "vm:115", "rules": ["with"]}
    assert ex["vm:115"] == {"why": "auto_off"}
    # a partner that is not started is left out of the bundle, which still moves (Manager.pm 175-176)
    ss = ss_of(v109="node1", v115="node1")
    ss["vm:115"]["state"] = "stopped"
    assert flat(pveha.candidates(ss, {"vm:109": True, "vm:115": True}, c, ON)) == {
        "vm:109": (["node2", "node3"], ["vm:109"])}
    # partners on two nodes are not a stationary bundle (183)
    ex = {}
    assert pveha.candidates(ss_of(v109="node1", v115="node2"), {"vm:109": True, "vm:115": True}, c, ON, ex) == []
    assert ex["vm:109"]["why"] == "partner_elsewhere" and ex["vm:109"]["node"] == "node2"


def test_F13_a_negative_node_affinity_rule_is_its_complement():
    c = pveha.compile_rules([{"rule": "not", "type": "node-affinity", "affinity": "negative", "strict": 1,
                              "nodes": "node1,node3", "resources": "vm:7"}], NODES)
    assert c.node_affinity["vm:7"] == {"node2": 0}
    assert pveha.candidates(ss_of(v7="node2"), {"vm:7": True}, c, ON) == []
    assert flat(pveha.candidates(ss_of(v7="node1"), {"vm:7": True}, c, ON)) == {"vm:7": (["node2"], ["vm:7"])}


def test_F14_two_node_affinity_rules_for_one_resource_are_both_dropped():
    c = pveha.compile_rules([
        {"rule": "a", "type": "node-affinity", "strict": 1, "nodes": "node1", "resources": "vm:1,vm:2"},
        {"rule": "b", "type": "node-affinity", "strict": 1, "nodes": "node1,node2", "resources": "vm:1"}], NODES)
    assert c.node_affinity == {} and len(c.dropped) == 2
    assert flat(pveha.candidates(ss_of(v1="node1"), {"vm:1": True}, c, ON)) == {"vm:1": (["node2", "node3"], ["vm:1"])}


def test_a_disabled_rule_is_ignored():
    c = pveha.compile_rules([{"rule": "a", "type": "node-affinity", "strict": 1, "nodes": "node1", "resources": "vm:1",
                              "disable": 1}], NODES)
    assert c.node_affinity == {}


def test_only_started_resources_with_auto_rebalance_lead_a_bundle():
    """Manager.pm 152-155; Config.pm 121 (the default is 1, decided by the caller)."""
    ss = ss_of(v1="node1", v2="node1", v3="node1")
    ss["vm:2"]["state"] = "request_start"
    ex: dict = {}
    got = flat(pveha.candidates(ss, {"vm:1": True, "vm:2": True, "vm:3": False}, pveha.compile_rules([], NODES), ON, ex))
    assert set(got) == {"vm:1"}
    assert ex == {"vm:2": {"why": "state", "state": "request_start"}, "vm:3": {"why": "auto_off"}}


def test_a_maintenance_node_is_no_target():
    """Kills the review's M7: a node in maintenance is not online (NodeStatus.pm 77-88), so it is not a target."""
    c = pveha.compile_rules([], NODES)
    assert flat(pveha.candidates(ss_of(v1="node1"), {"vm:1": True}, c, {"node1", "node3"})) == {
        "vm:1": (["node3"], ["vm:1"])}


def test_used_service_nodes_like_usage_pm():
    on = {"n1", "n2"}
    assert pveha.used_service_nodes(on, {"state": "migrate", "node": "n1", "target": "n2"}) == ("n1", "n2")
    assert pveha.used_service_nodes(on, {"state": "request_start", "node": "n1"}) == (None, None)
    assert pveha.used_service_nodes(on, {"state": "request_start_balance", "node": "n1", "target": "n2"}) == (None, "n2")
    assert pveha.used_service_nodes(on, {"state": "error", "node": "n9"}) == (None, None)


# ---- n1-01-fix2: what UI-04 needs from the shared module ----

def test_a_bare_vmid_is_no_resource_id():
    """Rules.pm decode_value (201-204) keeps only ids that pass pve_verify_ha_resource_id (Tools.pm 33-41,
    `^[a-z]+:\\S+$`, noerr): "100" is left out, so this rule has one resource and Proxmox drops it."""
    rules = [{"rule": "pair", "type": "resource-affinity", "affinity": "positive", "resources": "100,vm:101"}]
    assert pveha.parse_rules(rules)[0].resources == ["vm:101"]
    c = pveha.compile_rules(rules, NODES)
    assert c.positive == {} and c.dropped_ids == {"pair"}
    assert pveha.parse_rules([{"rule": "x", "type": "node-affinity", "resources": "vm:1; ct:2  VM:3,1",
                               "nodes": "node1:2 node2"}])[0].resources == ["vm:1", "ct:2"]  # split_list


def test_parse_rules_reads_every_rule_as_proxmox_does():
    got = pveha.parse_rules([
        {"rule": "a", "type": "node-affinity", "resources": "vm:1", "nodes": "node1:2,node2", "strict": "0"},
        {"rule": "b", "type": "resource-affinity", "affinity": "negative", "resources": "vm:1,vm:2", "disable": 1,
         "comment": "apart"},
        {"rule": "g", "type": "group"}])
    assert got == [
        pveha.Rule(id="a", type="node-affinity", resources=["vm:1"], affinity="positive",
                   nodes={"node1": 2, "node2": 0}, strict=False, disabled=False, order=0),
        pveha.Rule(id="b", type="resource-affinity", resources=["vm:1", "vm:2"], affinity="negative", nodes={},
                   strict=False, disabled=True, order=1, comment="apart")]


def test_dropped_ids_are_the_rules_in_the_drop_log():
    c = pveha.compile_rules([
        {"rule": "a", "type": "node-affinity", "strict": 1, "nodes": "node1", "resources": "vm:1,vm:2"},
        {"rule": "b", "type": "node-affinity", "strict": 1, "nodes": "node1,node2", "resources": "vm:1"},
        {"rule": "c", "type": "node-affinity", "nodes": "node3", "resources": "vm:9"}], NODES)
    assert c.dropped_ids == {"a", "b"} and all(re.search(r"'(a|b)'", x) for x in c.dropped)
