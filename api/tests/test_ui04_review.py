# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-04: tests for its review.

Two kinds of test:
- `test_ok_*`: cases built against pve-ha-manager 5.2.8 (c86bca4) Manager.pm:344 select_service_node, the code path a
  started service takes when its node enters maintenance (Manager.pm:1496 next_state_started). They pass: the port
  follows Proxmox there.
- `test_regression_*`: problems that were found and are now fixed.
"""
import copy

import pytest

from app import pveha
from app.nodes import plan_maintenance
from tests import pvemock
from tests.pvemock import load

NODES = ["node1", "node2", "node3", "node4", "node5"]


@pytest.fixture
def admin(make):
    return make(role="admin")


def cap(name):
    return copy.deepcopy(load(name))


def status(online=NODES):
    return [{"type": "node", "name": n, "online": 1 if n in online else 0} for n in NODES]


def lrm(maint=()):
    return [{"type": "lrm", "node": n, "status": f"{n} ({'maintenance mode' if n in maint else 'active'})"} for n in NODES]


def svc(sid, node, crm="started", req="started"):
    return {"type": "service", "sid": sid, "node": node, "crm_state": crm, "state": crm, "request_state": req}


def vm(vmid, node, status_="running"):
    return {"type": "qemu", "vmid": vmid, "name": f"g{vmid}", "node": node, "status": status_, "maxmem": 1 << 30}


def plan(node, services, rules, online=NODES, maint=(), manager=None, extra_ha=()):
    res = [vm(int(s["sid"].split(":")[1]), s["node"]) for s in services]
    d = plan_maintenance(node, lrm(maint) + list(extra_ha) + services, rules, res, status(online), manager)
    return {g["sid"]: g for g in d["guests"]}


def na(rid, res, nodes, strict=1, affinity="positive", **kw):
    return {"rule": rid, "type": "node-affinity", "resources": res, "nodes": nodes, "strict": strict,
            "affinity": affinity, **kw}


def ra(rid, res, affinity):
    return {"rule": rid, "type": "resource-affinity", "resources": res, "affinity": affinity}


# ---- cases that follow 5.2.8 (pass) ----

def test_ok_non_strict_rule_whose_nodes_are_all_unavailable_falls_back_to_the_other_nodes():
    """NodeAffinity.pm:185 compile: non-strict adds the other nodes at -1; :435 the top class of the online ones."""
    g = plan("node1", [svc("vm:1", "node1")], [na("pref", "vm:1", "node2,node4", strict=0)], online=["node5", "node1"])
    assert g["vm:1"]["on_maintenance"] == {"kind": "moves", "targets": ["node5"]}
    assert g["vm:1"]["node_rules"][0]["strict"] is False


def test_ok_strict_rule_whose_nodes_are_all_unavailable_cannot_move():
    g = plan("node1", [svc("vm:1", "node1")], [na("only", "vm:1", "node2,node4,node1")], online=["node5", "node1"])
    assert g["vm:1"]["on_maintenance"] == {"kind": "no_target"}


def test_ok_only_the_top_priority_class_of_the_online_nodes_counts():
    """get_node_affinity (NodeAffinity.pm:435): the highest priority among the online nodes, nothing lower."""
    rules = [na("p", "vm:1", "node2:3,node4:2,node5:2,node1")]
    assert plan("node1", [svc("vm:1", "node1")], rules)["vm:1"]["on_maintenance"]["targets"] == ["node2"]
    g = plan("node1", [svc("vm:1", "node1")], rules, maint=["node2"])
    assert g["vm:1"]["on_maintenance"]["targets"] == ["node4", "node5"]


def test_ok_negative_resource_affinity_removes_the_top_class_with_no_fallback_to_a_lower_one():
    """Manager.pm:382-383: resource affinity is applied to pri_nodes (the top class) only; an empty result means no
    node, even for a non-strict rule whose -1 class (NodeAffinity.pm:185) has free nodes."""
    rules = [na("p", "vm:1", "node2", strict=0), ra("apart", "vm:1,vm:2", "negative")]
    g = plan("node1", [svc("vm:1", "node1"), svc("vm:2", "node2")], rules)
    assert g["vm:1"]["on_maintenance"] == {"kind": "no_target"}


def test_ok_multi_priority_node_rule_plus_resource_affinity_both_dropped():
    """Rules.pm:622: a node-affinity rule with several priorities and a resource-affinity rule on one of its
    resources are both dropped, so neither restricts anything."""
    rules = [na("p", "vm:1", "node2:2,node4,node5", strict=0), ra("apart", "vm:1,vm:2", "negative")]
    g = plan("node1", [svc("vm:1", "node1"), svc("vm:2", "node2")], rules)["vm:1"]
    assert g["on_maintenance"]["targets"] == ["node2", "node3", "node4", "node5"]
    assert g["node_rules"][0]["dropped"] and g["affinity"][0]["dropped"]


def test_ok_negative_node_affinity_is_the_complement():
    g = plan("node1", [svc("vm:1", "node1")], [na("not3", "vm:1", "node5", affinity="negative")])
    assert g["vm:1"]["on_maintenance"]["targets"] == ["node2", "node3", "node4"]
    assert g["vm:1"]["node_rules"][0]["affinity"] == "negative"


def test_ok_two_node_affinity_rules_on_one_guest_are_both_dropped_and_restrict_nothing():
    rules = [na("a", "vm:1", "node2"), na("b", "vm:1", "node4")]
    g = plan("node1", [svc("vm:1", "node1")], rules)["vm:1"]
    assert [r["dropped"] for r in g["node_rules"]] == [True, True]
    assert g["on_maintenance"]["targets"] == ["node2", "node3", "node4", "node5"]


def test_ok_positive_partner_elsewhere_pins_the_target():
    """ResourceAffinity.pm:566: the partners' majority node only."""
    g = plan("node1", [svc("vm:1", "node1"), svc("vm:2", "node4")], [ra("tog", "vm:1,vm:2", "positive")])
    assert g["vm:1"]["on_maintenance"] == {"kind": "moves", "targets": ["node4"]}


def test_ok_positive_partner_on_a_node_its_rule_forbids_is_ignored():
    """apply_positive_resource_affinity deletes `together` nodes not in pri_nodes first."""
    rules = [na("r", "vm:1,vm:2", "node2,node5,node1"), ra("tog", "vm:1,vm:2", "positive")]
    g = plan("node1", [svc("vm:1", "node1"), svc("vm:2", "node4")], rules)
    assert g["vm:1"]["on_maintenance"]["targets"] == ["node2", "node5"]


def test_ok_any_node_only_when_every_cluster_node_at_one_priority():
    rules = [na("all", "vm:1", "node2,node3,node4,node5,node1"), na("pri", "vm:2", "node2:1,node3,node4,node5,node1"),
             na("three", "vm:3", "node2,node4,node5", strict=0)]
    g = plan("node1", [svc("vm:1", "node1"), svc("vm:2", "node1"), svc("vm:3", "node1")], rules)
    assert [g[s]["node_rules"][0]["any_node"] for s in ("vm:1", "vm:2", "vm:3")] == [True, False, False]


def test_ok_rule_with_disable_0_is_disabled_like_proxmox():
    """Rules.pm:569 `exists($rule->{disable})`: even disable=0 counts as disabled."""
    [r] = pveha.parse_rules([na("x", "vm:1", "node2", disable=0)])  # UI-04 fix part 2: the shared parser
    assert r.disabled and pveha.compile_rules([na("x", "vm:1", "node2", disable=0)], NODES).node_affinity == {}


# ---- regressions ----

def test_regression_F1_disarmed_ha_ignores_maintenance_rows_say_the_guests_stay():
    """With HA disarmed, Proxmox ignores a maintenance request ("ignoring maintenance mode request ... HA stack is
    disarmed", Helpers.pm:76 check_enable_maintenance, Manager.pm:794). In resource-mode 'ignore' the services keep
    crm_state 'started' (Manager.pm:1044-1050) and status/current shows state 'ignore' (API2/HA/Status.pm:360). The fencing
    entry with armed-state is already in /cluster/ha/status/current (Status.pm:255), so no extra read is needed."""
    fencing = {"id": "fencing", "type": "fencing", "node": "node2", "armed-state": "disarmed", "resource_mode": "ignore",
               "status": "disarmed, resource mode: ignore (CRM watchdog released)"}
    s = svc("vm:1", "node1")
    s["state"] = "ignore"
    g = plan("node1", [s], [], extra_ha=[fencing])["vm:1"]
    assert g["on_maintenance"]["kind"] != "moves", g["on_maintenance"]


def test_regression_F2_keep_apart_partner_migrating_elsewhere_counts_its_target(admin, upstream, monkeypatch):
    """get_resource_affinity (ResourceAffinity.pm:504) + Usage.pm:106: a negative partner in 'migrate' blocks its
    current node AND its target. The endpoint reads the HA manager's targets only while a guest of *this* node moves
    (nodes.py), so a partner moving between two other nodes is seen at its source only and the target node is shown
    as allowed. Here web2 (vm:252, keep-apart from web1 on node1) migrates node5 → node2: Proxmox would put web1 on node4
    only; the row says "moves to node2 or node4"."""
    for e in upstream.cluster.ha_status:
        if e.get("sid") == "vm:252":
            e.update(state="migrate", crm_state="migrate")
    syn = copy.deepcopy(pvemock.SYN)
    syn["ha_manager"]["manager_status"]["service_status"] = {"vm:252": {"state": "migrate", "node": "node5",
                                                                        "target": "node2", "uid": "x"}}
    monkeypatch.setattr(pvemock, "SYN", syn)
    d = admin.get("/api/v1/nodes/node1/maintenance").json()["data"]
    web1 = next(g for g in d["guests"] if g["vmid"] == 251)
    assert web1["on_maintenance"] == {"kind": "moves", "targets": ["node3", "node4"]}


def test_ok_keep_together_partner_moving_follows_its_target_when_the_manager_status_is_given():
    """ResourceAffinity.pm:520 (#6801): the partner's target counts. The port is right when it gets the manager
    status; F2 is that the endpoint does not read it for a partner on another node."""
    rules = [ra("tog", "vm:1,vm:2", "positive")]
    services = [svc("vm:1", "node1"), svc("vm:2", "node4", crm="migrate")]
    g = plan("node1", services, rules, manager={"manager_status": {"service_status": {
        "vm:2": {"state": "migrate", "node": "node4", "target": "node5"}}}})
    assert g["vm:1"]["on_maintenance"]["targets"] == ["node5"]


def test_regression_F3_request_start_balance_has_a_target_already():
    """request_start_balance (Manager.pm:1474) already carries the node Proxmox chose (service_status target); the row
    shows a computed set of allowed nodes instead of the real move, and the manager status is not read for it."""
    services = [svc("vm:1", "node1", crm="request_start_balance")]
    g = plan("node1", services, [], manager={"manager_status": {"service_status": {
        "vm:1": {"state": "request_start_balance", "node": "node1", "target": "node4"}}}})["vm:1"]
    assert g["on_maintenance"].get("target") == "node4", g["on_maintenance"]
