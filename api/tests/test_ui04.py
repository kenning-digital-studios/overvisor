# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-04: the node page's VM table. GET /nodes/{node}/maintenance gives every guest on the node with its HA facts and
what maintenance mode does to it, from facts only (no predicted target), and app/pveha.py (shared with N1-01; placement() added by UI-04) follows pve-ha-manager
5.2.8's rule semantics (dropped rules, negative node affinity, priorities, resource affinity)."""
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


def rule(rid, type_="node-affinity", **kw):
    return {"rule": rid, "type": type_, **kw}


# ---- the endpoint on the example data: node1 ----

def test_node1_rows_are_facts_only(admin, upstream):
    d = admin.get("/api/v1/nodes/node1/maintenance").json()["data"]
    rows = {g["vmid"]: g for g in d["guests"]}
    assert set(rows) == {224, 251, 261, 265, 272, 290, 291, 312, 313, 314, 315}
    assert [g["name"] for g in d["guests"]] == ["cache1", "ci1", "files1", "kube2", "license1", "media1", "queue1", "render1",
                                                "web1", "wiki1", "debian-13-ct"]  # LXC-01: four containers, the template last
    for v in (290, 291, 312, 315):  # not HA-managed: no HA facts at all
        g = rows[v]
        assert (g["ha"], g["tier"], g["node_rules"], g["affinity"]) == (None, None, [], [])
        assert g["on_maintenance"] == {"kind": "stays_running"}
    web1 = rows[251]
    assert web1["ha"] == {"state": "started", "request_state": "started"} and web1["tier"] == {"tier": 1, "tagged": False}
    assert web1["status"] == "running" and web1["maxmem"] and "uptime" in web1 and "cpu" in web1
    [nr] = web1["node_rules"]
    assert (nr["rule"], nr["any_node"], nr["strict"], nr["dropped"]) == ("san-nodes", True, True, False)
    assert web1["affinity"] == [{"rule": "web-apart", "affinity": "negative", "dropped": False,
                                 "with": [{"sid": "vm:252", "name": "web2"}]}]
    assert web1["on_maintenance"] == {"kind": "moves", "targets": ["node2", "node3", "node4"]}  # web2 is on node5
    assert rows[224]["on_maintenance"]["targets"] == ["node2", "node4", "node5"]  # db1 is on node3
    assert rows[265]["on_maintenance"]["targets"] == ["node2", "node3", "node5"]  # queue2 is on node4
    assert rows[261]["on_maintenance"]["targets"] == ["node2", "node3", "node4", "node5"]
    text = repr(d)
    assert "strict node-affinity" not in text and "least loaded" not in text and "'target'" not in text
    assert "moves" not in d and "not_ha" not in d and "stays" not in d


def test_no_extra_reads_per_row(admin, upstream):
    """The table needs nothing beyond the four reads the plan already made (resources, HA status, rules, cluster
    status); the HA manager status only while one of the node's guests is moving."""
    admin.get("/api/v1/nodes/node1/maintenance")  # a fresh app first learns the node names (/cluster/status)
    admin.app.state.cache.invalidate(lambda k: True)
    upstream.calls.clear()
    admin.get("/api/v1/nodes/node1/maintenance")
    paths = sorted(c.url.path.removeprefix("/api2/json") for c in upstream.calls)
    assert paths == ["/cluster/ha/rules", "/cluster/ha/status/current", "/cluster/resources", "/cluster/status"]


def test_a_migration_shows_the_ha_managers_target(admin, upstream, monkeypatch):
    for e in upstream.cluster.ha_status:
        if e.get("sid") == "vm:261":
            e.update(state="migrate", crm_state="migrate")
    syn = copy.deepcopy(pvemock.SYN)
    syn["ha_manager"]["manager_status"]["service_status"] = {"vm:261": {"state": "migrate", "node": "node1",
                                                                        "target": "node4", "uid": "x"}}
    monkeypatch.setattr(pvemock, "SYN", syn)
    upstream.calls.clear()
    d = admin.get("/api/v1/nodes/node1/maintenance").json()["data"]
    g = next(x for x in d["guests"] if x["vmid"] == 261)
    assert g["ha"]["state"] == "migrate" and g["on_maintenance"] == {"kind": "moving", "state": "migrate", "target": "node4"}
    assert sum(c.url.path.endswith("/manager_status") for c in upstream.calls) == 1


def test_template_listed_last_with_no_ha_facts():
    res = cap("cluster_resources") + [{"id": "qemu/903", "type": "qemu", "vmid": 903, "name": "aaa-template",
                                       "node": "node1", "status": "stopped", "template": 1, "maxmem": 8 << 30}]
    d = plan_maintenance("node1", cap("ha_status"), cap("ha_rules"), res, cap("cluster_status"))
    assert [g["vmid"] for g in d["guests"] if not g["template"]] == [g["vmid"] for g in d["guests"][:-2]]
    assert [g["vmid"] for g in d["guests"][-2:]] == [903, 314]  # LXC-01: node1 has a container template too
    for g in d["guests"][-2:]:
        assert g["template"] is True and g["on_maintenance"] == {"kind": "template"} and g["ha"] is None


def test_ha_states_requested_state_ignored_and_stopped():
    ha = cap("ha_status")
    for e in ha:
        if e.get("sid") == "vm:272":
            e.update(request_state="stopped", state="started", crm_state="started")
        if e.get("sid") == "vm:224":
            e.update(request_state="ignored")
        if e.get("sid") == "vm:265":
            e.update(crm_state="error", state="error")
    d = plan_maintenance("node1", ha, cap("ha_rules"), cap("cluster_resources"), cap("cluster_status"))
    rows = {g["vmid"]: g for g in d["guests"]}
    assert rows[272]["ha"] == {"state": "started", "request_state": "stopped"}
    assert rows[272]["on_maintenance"] == {"kind": "stays_stopped"}
    assert rows[224]["on_maintenance"] == {"kind": "stays_running"}
    assert rows[265]["on_maintenance"] == {"kind": "stays", "state": "error"}


def test_tier_from_the_tag_lowest_wins():
    res = cap("cluster_resources")
    for r in res:
        if r.get("vmid") == 251:
            r["tags"] = "critical;tier-2;tier-0"
    d = plan_maintenance("node1", cap("ha_status"), cap("ha_rules"), res, cap("cluster_status"))
    assert next(g for g in d["guests"] if g["vmid"] == 251)["tier"] == {"tier": 0, "tagged": True}


def test_no_allowed_node():
    status = cap("cluster_status")
    for e in status:
        if e.get("type") == "node" and e["name"] in ("node2", "node3", "node4"):
            e["online"] = 0
    d = plan_maintenance("node5", cap("ha_status"), cap("ha_rules"), cap("cluster_resources"), status)
    rows = {g["vmid"]: g for g in d["guests"]}
    assert rows[210]["on_maintenance"] == {"kind": "no_target"}  # erp1: node3 to node5 only, node5 is the one it leaves
    assert rows[252]["on_maintenance"] == {"kind": "no_target"}  # web2: only node1 left, where web1 runs
    assert rows[236]["on_maintenance"] == {"kind": "moves", "targets": ["node1"]}


def test_other_nodes_in_maintenance_are_not_targets():
    ha = cap("ha_status")
    for e in ha:
        if e.get("type") == "lrm" and e.get("node") == "node2":
            e["status"] = "maintenance mode"
    d = plan_maintenance("node1", ha, cap("ha_rules"), cap("cluster_resources"), cap("cluster_status"))
    assert d["candidates"] == ["node3", "node4", "node5"]
    assert next(g for g in d["guests"] if g["vmid"] == 261)["on_maintenance"]["targets"] == ["node3", "node4", "node5"]


# ---- pve-ha-manager 5.2.8 rule semantics and placement() (app/pveha.py) ----

def test_two_node_affinity_rules_on_one_guest_are_both_dropped():
    rows = [rule("a", resources="vm:1", nodes="node2", strict=1), rule("b", resources="vm:1,vm:2", nodes="node4", strict=1)]
    c = pveha.compile_rules(rows, NODES)
    assert c.dropped_ids == {"a", "b"} and c.node_affinity == {}
    assert pveha.placement(c, "vm:2", {"node2", "node4", "node5"}, {}) == ["node2", "node4", "node5"]


def test_negative_node_affinity_is_the_complement():
    c = pveha.compile_rules([rule("n", resources="vm:1", nodes="node1", affinity="negative", strict=1)], NODES)
    assert c.node_affinity["vm:1"] == {"node2": 0, "node3": 0, "node4": 0, "node5": 0}
    assert pveha.placement(c, "vm:1", {"node4", "node5", "node1"}, {}) == ["node4", "node5"]


def test_negative_node_affinity_on_every_node_or_with_priorities_is_dropped():
    c = pveha.compile_rules([rule("all", resources="vm:1", nodes="node1,node2,node3,node4,node5", affinity="negative"),
                               rule("pri", resources="vm:2", nodes="node2:2", affinity="negative")], NODES)
    assert c.dropped_ids == {"all", "pri"}


def test_priorities_pick_the_highest_online_class_and_non_strict_falls_back():
    c = pveha.compile_rules([rule("p", resources="vm:1", nodes="node2:2,node4:2,node5:1")], NODES)
    assert pveha.placement(c, "vm:1", {"node1", "node2", "node3", "node4", "node5"}, {}) == ["node2", "node4"]
    assert pveha.placement(c, "vm:1", {"node5", "node1"}, {}) == ["node5"]
    assert pveha.placement(c, "vm:1", {"node1"}, {}) == ["node1"]  # non-strict: the other nodes at priority -1
    s = pveha.compile_rules([rule("p", resources="vm:1", nodes="node2:2,node5:1", strict=1)], NODES)
    assert pveha.placement(s, "vm:1", {"node1"}, {}) == []


def test_disabled_rules_do_not_apply():
    c = pveha.compile_rules([rule("d", resources="vm:1", nodes="node2", strict=1, disable=1)], NODES)
    assert c.node_affinity == {} and c.dropped_ids == set()
    assert [r.disabled for r in pveha.parse_rules([rule("d", resources="vm:1", nodes="node2", disable=1)])] == [True]


def test_resource_affinity_rules_proxmox_drops():
    rows = [rule("one", "resource-affinity", resources="vm:1", affinity="negative"),
            rule("six", "resource-affinity", resources="vm:1,vm:2,vm:3,vm:4,vm:5,vm:8", affinity="negative"),
            rule("pos", "resource-affinity", resources="vm:6,vm:7", affinity="positive"),
            rule("neg", "resource-affinity", resources="vm:6,vm:7", affinity="negative")]
    assert set(pveha.compile_rules(rows, NODES).dropped_ids) == {"one", "six", "pos", "neg"}


def test_positive_resource_affinity_follows_the_partner_and_inherits_its_node_rule():
    rows = [rule("with", "resource-affinity", resources="vm:1,vm:2", affinity="positive"),
            rule("pin", resources="vm:2", nodes="node2,node4", strict=1)]
    c = pveha.compile_rules(rows, NODES)
    assert c.node_affinity["vm:1"] == {"node2": 0, "node4": 0}  # Rules.pm:855
    ss = {"vm:2": {"state": "started", "node": "node4"}}
    assert pveha.placement(c, "vm:1", {"node2", "node4", "node5"}, ss) == ["node4"]
    res = [{"type": "qemu", "vmid": 1, "name": "a", "node": "node1", "status": "running"},
           {"type": "qemu", "vmid": 2, "name": "b", "node": "node4", "status": "running"}]
    ha = [{"type": "service", "sid": "vm:1", "node": "node1", "state": "started", "crm_state": "started",
           "request_state": "started"},
          {"type": "service", "sid": "vm:2", "node": "node4", "state": "started", "crm_state": "started",
           "request_state": "started"}]
    d = plan_maintenance("node1", ha, rows, res, cap("cluster_status"))
    [g] = d["guests"]
    assert g["node_rules"][0]["rule"] == "pin" and g["node_rules"][0]["via"] == [{"sid": "vm:2", "name": "b"}]
    assert g["affinity"][0]["affinity"] == "positive" and g["on_maintenance"] == {"kind": "moves", "targets": ["node4"]}


def test_dropped_rule_is_shown_as_dropped():
    rows = [rule("a", resources="vm:251", nodes="node2", strict=1)] + cap("ha_rules")
    d = plan_maintenance("node1", cap("ha_status"), rows, cap("cluster_resources"), cap("cluster_status"))
    g = next(x for x in d["guests"] if x["vmid"] == 251)
    assert {(r["rule"], r["dropped"]) for r in g["node_rules"]} == {("a", True), ("san-nodes", True)}
    assert g["on_maintenance"] == {"kind": "moves", "targets": ["node2", "node3", "node4"]}  # no node rule left; web2 on node5


def test_negative_rule_display_and_any_node():
    res = [{"type": "qemu", "vmid": 1, "name": "a", "node": "node1", "status": "running"}]
    ha = [{"type": "service", "sid": "vm:1", "node": "node1", "state": "started", "crm_state": "started",
           "request_state": "started"}]
    d = plan_maintenance("node1", ha, [rule("n", resources="vm:1", nodes="node5", affinity="negative", strict=1)], res,
                         cap("cluster_status"))
    [r] = d["guests"][0]["node_rules"]
    assert (r["affinity"], r["any_node"], r["nodes"]) == ("negative", False, [{"node": "node5", "priority": 0}])
    assert d["guests"][0]["on_maintenance"]["targets"] == ["node2", "node3", "node4"]
    d = plan_maintenance("node1", ha, [rule("p", resources="vm:1", nodes="node2:1,node4,node5,node1")], res,
                         cap("cluster_status"))
    assert d["guests"][0]["node_rules"][0]["any_node"] is False  # priorities: it prefers node2
    assert d["guests"][0]["on_maintenance"]["targets"] == ["node2"]


# ---- review F6: one test per mutant the first tests let survive, and L1 ----

def ra(rid, res, affinity):
    return rule(rid, "resource-affinity", resources=res, affinity=affinity)


def test_f6_negative_resource_affinity_with_as_many_resources_as_nodes_is_kept():
    """ResourceAffinity.pm:188: dropped only with MORE resources than cluster nodes (`>`, not `>=`)."""
    c = pveha.compile_rules([ra("four", "vm:1,vm:2,vm:3,vm:4", "negative")], NODES)
    assert c.dropped_ids == set() and c.negative["vm:1"] == {"vm:2", "vm:3", "vm:4"}


def test_f6_positive_and_negative_sharing_one_resource_are_kept():
    """ResourceAffinity.pm:235: dropped only when they share two or more resources."""
    c = pveha.compile_rules([ra("pos", "vm:1,vm:2", "positive"), ra("neg", "vm:2,vm:3", "negative")], NODES)
    assert c.dropped_ids == set()


def test_f6_positive_group_touching_two_node_rules_drops_all_three():
    """Rules.pm:694: a positive group whose resources are in two node-affinity rules: the group and both rules."""
    rows = [ra("pos", "vm:1,vm:2", "positive"), rule("a", resources="vm:1", nodes="node2", strict=1),
            rule("b", resources="vm:2", nodes="node4", strict=1)]
    assert set(pveha.compile_rules(rows, NODES).dropped_ids) == {"pos", "a", "b"}


def test_f6_negative_node_rule_is_complemented_in_the_consistency_check():
    """Rules.pm:763: a negative node-affinity rule counts its complement. "not node2–node5" leaves only node1 for two
    resources that must be apart: both rules dropped. Without the complement it would look like four nodes."""
    rows = [ra("apart", "vm:1,vm:2", "negative"),
            rule("notmost", resources="vm:1,vm:2", nodes="node2,node3,node4,node5", affinity="negative", strict=1)]
    assert set(pveha.compile_rules(rows, NODES).dropped_ids) == {"apart", "notmost"}


def test_f6_connected_positive_rules_are_merged():
    """ResourceAffinity.pm:306: {1,2} and {2,3} become one group {1,2,3}."""
    c = pveha.compile_rules([ra("a", "vm:1,vm:2", "positive"), ra("b", "vm:2,vm:3", "positive")], NODES)
    assert c.positive["vm:1"] == {"vm:2", "vm:3"} and c.positive["vm:3"] == {"vm:1", "vm:2"}


def test_f6_implicit_negative_rules_for_a_positive_group():
    """ResourceAffinity.pm:388: 1 with 2, 2 apart from 3 ⇒ 1 apart from 3."""
    c = pveha.compile_rules([ra("pos", "vm:1,vm:2", "positive"), ra("neg", "vm:2,vm:3", "negative")], NODES)
    assert c.negative["vm:1"] == {"vm:3"} and c.negative["vm:3"] == {"vm:1", "vm:2"}


def test_f6_a_partner_in_error_still_holds_its_node():
    """Usage.pm:113-124: error (like started, fence, freeze, recovery) occupies the node."""
    c = pveha.compile_rules([ra("apart", "vm:1,vm:2", "negative")], NODES)
    ss = {"vm:2": {"state": "error", "node": "node4"}}
    assert pveha.placement(c, "vm:1", {"node2", "node4", "node5"}, ss) == ["node2", "node5"]
    assert pveha.used_service_nodes({"node4"}, {"state": "stopped", "node": "node4"}) == (None, None)


def test_f6_an_offline_target_does_not_count_and_the_current_node_does():
    """Usage.pm:128-130: a target counts only when online; then the keep-together partner is at its current node."""
    c = pveha.compile_rules([ra("tog", "vm:1,vm:2", "positive")], NODES)
    ss = {"vm:2": {"state": "migrate", "node": "node4", "target": "node5"}}
    assert pveha.placement(c, "vm:1", {"node2", "node4"}, ss) == ["node4"]  # node5 offline


def test_f6_a_keep_apart_partner_blocks_its_target_too():
    c = pveha.compile_rules([ra("apart", "vm:1,vm:2", "negative")], NODES)
    ss = {"vm:2": {"state": "migrate", "node": "node4", "target": "node5"}}
    assert pveha.placement(c, "vm:1", {"node2", "node4", "node5"}, ss) == ["node2"]


def test_f6_keep_together_goes_to_the_majority_node():
    """ResourceAffinity.pm:566: the node holding most partners."""
    c = pveha.compile_rules([ra("tog", "vm:1,vm:2,vm:3,vm:4", "positive")], NODES)
    ss = {"vm:2": {"state": "started", "node": "node5"}, "vm:3": {"state": "started", "node": "node4"},
          "vm:4": {"state": "started", "node": "node4"}}
    assert pveha.placement(c, "vm:1", {"node2", "node4", "node5"}, ss) == ["node4"]


def test_l1_a_dropped_negative_rule_on_every_node_is_not_any_node():
    res = [{"type": "qemu", "vmid": 1, "name": "a", "node": "node1", "status": "running"}]
    ha = [{"type": "service", "sid": "vm:1", "node": "node1", "state": "started", "crm_state": "started",
           "request_state": "started"}]
    d = plan_maintenance("node1", ha, [rule("n", resources="vm:1", nodes="node1,node2,node3,node4,node5", affinity="negative")],
                         res, cap("cluster_status"))
    [r] = d["guests"][0]["node_rules"]
    assert (r["affinity"], r["any_node"], r["dropped"]) == ("negative", False, True)
    assert d["guests"][0]["on_maintenance"]["targets"] == ["node2", "node3", "node4", "node5"]
