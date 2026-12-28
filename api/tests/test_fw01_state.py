# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01: app/fwstate.py, the truth table: every reason, every level, both backends, and inputs that were not read."""
import ast
from pathlib import Path

import pytest

from app import fwstate as fw

IPT = {"host_enabled": True, "backend": "iptables", "service": True}
NFT = {**IPT, "backend": "nftables"}
UNREAD = {"error": "timeout"}
ON = [{"key": "net0", "bridge": "vmbr0", "firewall": True}]
OFF = [{"key": "net0", "bridge": "vmbr0", "firewall": False}]


def ok(data):
    return {"data": data}


def r(type="in", action="ACCEPT", enable=1, **kw):
    return {"type": type, "action": action, "enable": enable, "digest": "d1", **{k.replace("_", "-"): v for k, v in kw.items()}}


def cluster(enable=1, rules=(), groups=None, **kw):
    groups = groups or {}
    base = {"options": ok({"enable": enable, "digest": "d0"}), "rules": ok(list(rules)),
            "groups": ok([{"group": g, "digest": "dg"} for g in groups]), "group_rules": [[g, ok(rows)] for g, rows in groups.items()],
            "aliases": ok([]), "ipsets": ok([]), "ipset_entries": [], "vnets": ok([]), "vnet_rules": []}
    return {**base, **kw}


def vnets(**rules):
    """The part of `cluster` for VNets: name → its rules, a list or a read that failed."""
    return {"vnets": ok([{"vnet": v, "type": "vnet"} for v in rules]),
            "vnet_rules": [[v, x if isinstance(x, dict) else ok(x)] for v, x in rules.items()]}


def node(name="node1", options=None, rules=(), pve="running", nft="running", **kw):
    return {"node": name, "online": True, "options": ok({"digest": "dn", **(options or {})}), "rules": ok(list(rules)),
            "pve_firewall": ok({"state": pve}), "proxmox_firewall": ok({"state": nft}), **kw}


def guest(vmid=101, node="node1", enable=1, rules=(), nets=None, **kw):
    return {"vmid": vmid, "name": f"g{vmid}", "node": node, "type": "qemu", "status": "running", "template": False, "online": True,
            "nets": ok(nets or {"net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1"}),
            "options": ok({"enable": enable, "digest": "dv"}), "rules": ok(list(rules)),
            "aliases": ok([]), "ipsets": ok([]), "ipset_entries": [], **kw}


def view(c, nodes, guests=()):
    return fw.firewall(c, ok(list(nodes)), ok(list(guests)))


def states(c, nodes, guests):
    return {g["vmid"]: g["state"] for g in fw.guest_list(c, ok(list(nodes)), ok(list(guests)))["guests"]}


# ---- values ----

@pytest.mark.parametrize("v, want", [(1, True), (0, False), ("1", True), ("0", False), (True, True), (False, False), (1791187200, True),
                                     ("yes", True), ("off", False), ("", None), ("maybe", None), (None, None), ([], None)])
def test_flags(v, want):
    assert fw.flag(v) is want


def test_options_show_what_applies_and_what_is_set():
    o = fw.options({"digest": "x"}, fw.CLUSTER_OPTIONS)
    assert o["set"] == [] and o["digest"] == "x"
    assert (o["values"]["enable"], o["values"]["policy_in"], o["values"]["policy_out"]) == (False, "DROP", "ACCEPT")
    assert o["values"]["policy_forward"] is None  # its default was not verified
    o = fw.options({"enable": 0, "nftables": 1, "digest": "x"}, fw.NODE_OPTIONS)
    assert o["set"] == ["enable", "nftables"] and o["values"]["enable"] is False and o["values"]["nftables"] is True
    assert fw.options({}, fw.NODE_OPTIONS)["values"]["enable"] is True  # a node is on unless it says 0
    assert fw.options({}, fw.GUEST_OPTIONS)["values"]["enable"] is False


def test_every_option_of_the_reference_is_known():
    from tests.apidoc import index
    for path, known in (("/cluster/firewall/options", fw.CLUSTER_OPTIONS), ("/nodes/{node}/firewall/options", fw.NODE_OPTIONS),
                        ("/nodes/{node}/qemu/{vmid}/firewall/options", fw.GUEST_OPTIONS),
                        ("/nodes/{node}/lxc/{vmid}/firewall/options", fw.GUEST_OPTIONS)):
        props = index()[path]["info"]["GET"]["returns"]["properties"]
        assert set(props) == set(known), path
        assert {k for k, p in props.items() if p["type"] == "boolean"} | {"enable"} == {k for k, (kind, _) in known.items() if kind == fw.FLAG}


def test_a_rule_has_the_fields_of_the_contract():
    raw = r(macro="SSH", source="+management", log="info", comment="c", icmp_type="echo-request", ipversion=4, pos=3)
    got = fw.rule(raw, 0)
    assert set(got) == {"pos", "type", "action", "enable", "macro", "proto", "source", "dest", "sport", "dport", "iface", "icmp_type",
                        "log", "comment", "ipversion", "digest", "errors"}
    assert fw.CODES == ("rule_off", "rule_error", "cluster_off", "node_off", "guest_off", "nic_off", "group_unused", "needs_nftables",
                        "service_down", "group_missing", "group_refs_off", "unknown")
    assert got["pos"] == 3 and got["icmp_type"] == "echo-request" and got["ipversion"] == 4 and got["proto"] is None and got["errors"] is None
    assert fw.rule({**raw, "errors": {"dest": "no such alias 'x'\n"}}, 0)["errors"] == {"dest": "no such alias 'x'"}
    from tests.apidoc import index
    shown = {k.replace("-", "_") for k in index()["/cluster/firewall/rules"]["info"]["GET"]["returns"]["items"]["properties"]}
    assert shown <= set(got)


def test_nics_of_vms_and_containers():
    got = fw.nics({"net10": "name=eth1,bridge=vmbr1,firewall=1", "net2": "virtio=BC:24:11:00:00:01,bridge=vmbr0", "netx": "?", "net3": "e1000,firewall=0"})
    assert got == [{"key": "net2", "bridge": "vmbr0", "firewall": False}, {"key": "net3", "bridge": None, "firewall": False},
                   {"key": "net10", "bridge": "vmbr1", "firewall": True}]


# ---- a rule at a node ----

@pytest.mark.parametrize("raw, on, node, why", [
    (r(), True, IPT, []),
    (r(), True, NFT, []),
    (r(enable=0), True, IPT, ["rule_off"]),
    ({**r(), "errors": {"dest": "x"}}, True, IPT, ["rule_error"]),
    (r(), False, IPT, ["cluster_off"]),
    (r(), True, {**IPT, "host_enabled": False}, ["node_off"]),
    (r(), True, {**IPT, "service": False}, ["service_down"]),
    (r(), True, {**NFT, "service": False}, ["service_down"]),
    (r("forward"), True, IPT, ["needs_nftables"]),
    (r("forward"), True, NFT, []),
    # several reasons, always in the same order
    (r("forward", enable=0), False, {**IPT, "host_enabled": False, "service": False},
     ["rule_off", "cluster_off", "node_off", "needs_nftables", "service_down"]),
    # not read: never active, and never a reason that nobody saw
    (r(), None, IPT, ["unknown"]),
    (r(), True, {**IPT, "host_enabled": None}, ["unknown"]),
    (r(), True, {**IPT, "backend": None}, ["unknown"]),
    (r(), True, {**IPT, "service": None}, ["unknown"]),
    ({k: v for k, v in r().items() if k != "enable"}, True, IPT, ["unknown"]),
    # a certain reason is enough
    (r(enable=0), True, {**IPT, "service": None}, ["rule_off"]),
])
def test_a_rule_at_a_node(raw, on, node, why):
    certain, unsure = fw.own(raw, set())
    assert fw.on_node(certain, unsure, raw["type"] == "forward", on, node) == (not why, why)


# ---- a rule at a guest ----

@pytest.mark.parametrize("raw, on, node, enabled, nics, why", [
    (r(), True, IPT, True, ON, []),
    (r(), True, NFT, True, ON, []),
    (r(), True, {**IPT, "host_enabled": False}, True, ON, []),  # the node's own enable does not matter to its guests
    (r(), True, {**IPT, "host_enabled": None}, True, ON, []),
    (r(), True, IPT, False, ON, ["guest_off"]),
    (r(), True, IPT, True, OFF, ["nic_off"]),
    (r(), True, IPT, True, [], ["nic_off"]),
    (r(iface="net0"), True, IPT, True, ON, []),
    (r(iface="net1"), True, IPT, True, ON, ["nic_off"]),
    (r(iface="net1"), True, IPT, True, ON + [{"key": "net1", "bridge": "vmbr0", "firewall": False}], ["nic_off"]),
    (r(enable=0), False, {**IPT, "service": False}, False, OFF, ["rule_off", "cluster_off", "guest_off", "nic_off", "service_down"]),
    (r(), True, IPT, None, ON, ["unknown"]),
    (r(), True, IPT, True, None, ["unknown"]),
    (r(), None, IPT, True, ON, ["unknown"]),
    (r(), True, fw.UNREAD_NODE, True, ON, ["unknown"]),
    (r("forward"), True, IPT, True, ON, ["needs_nftables"]),
    (r("forward"), True, NFT, True, ON, ["unknown"]),
])
def test_a_rule_at_a_guest(raw, on, node, enabled, nics, why):
    certain, unsure = fw.own(raw, set())
    assert fw.on_guest(certain, unsure, raw["type"] == "forward", raw.get("iface"), on, node, enabled, nics) == (not why, why)


# ---- states ----

@pytest.mark.parametrize("failed, on, node, want", [
    (False, True, IPT, "active"), (False, True, NFT, "active"), (False, False, IPT, "cluster_off"),
    (False, True, {**IPT, "host_enabled": False}, "off"), (False, True, {**IPT, "service": False}, "service_down"),
    (False, True, {**IPT, "service": None}, "unknown"), (False, True, {**IPT, "backend": None}, "unknown"),
    (False, True, {**IPT, "host_enabled": None}, "unknown"), (False, None, IPT, "unknown"),
    (True, True, IPT, "unknown"), (True, False, IPT, "unknown"), (True, True, {**IPT, "host_enabled": False}, "unknown")])
def test_node_state(failed, on, node, want):
    assert fw.node_state(failed, on, node) == want


@pytest.mark.parametrize("on, node, enabled, nics, want", [
    (True, IPT, True, ON, "active"), (True, {**IPT, "host_enabled": False}, True, ON, "active"),
    (False, IPT, True, ON, "cluster_off"), (False, IPT, False, OFF, "cluster_off"),
    (True, IPT, False, ON, "off"), (True, IPT, True, OFF, "nic_off"), (True, IPT, True, [], "nic_off"),
    (True, {**NFT, "service": False}, True, ON, "service_down"), (True, fw.UNREAD_NODE, True, ON, "unknown"),
    (True, fw.UNREAD_NODE, False, ON, "off"),  # known without the node
    (True, IPT, None, ON, "unknown"), (True, IPT, True, None, "unknown"), (None, IPT, True, ON, "unknown")])
def test_guest_state(on, node, enabled, nics, want):
    assert fw.guest_state(on, node, enabled, nics) == want


@pytest.mark.parametrize("on, options, nets, want", [
    (1, {"enable": 0}, None, "off"), (0, {"enable": 1}, None, "cluster_off"), (1, {"enable": 1}, None, "active"),
    (1, {"enable": 1}, {"net0": "virtio=x,bridge=vmbr0"}, "nic_off"), (1, {"enable": "perhaps"}, None, "unknown")])
def test_rules_that_were_not_read_do_not_hide_the_state_of_a_guest(on, options, nets, want):
    """The state comes from what decides it. The rules are null and have a row in `errors`."""
    g = guest(nets=nets) | {"options": ok(options), "rules": UNREAD}
    row = fw.guest_list(cluster(enable=on), ok([node()]), ok([g]))
    one = fw.guest_detail(cluster(enable=on), node(), g)
    assert row["guests"][0]["state"] == one["state"] == want
    assert row["guests"][0]["rules"] is row["guests"][0]["rules_on"] is one["rules"] is one["groups"] is None
    for v in (row, one):
        assert {"scope": "guest.rules", "node": "node1", "vmid": 101, "error": "timeout"} in v["errors"]


# ---- the cluster view ----

def test_cluster_rules_say_where_they_apply():
    v = view(cluster(rules=[r(), r("forward"), r(enable=0)]),
             [node("node1"), node("node2", {"nftables": 1}), node("node3", {"enable": 0}), node("node4", pve="dead")])
    plain, forward, off = v["cluster"]["rules"]
    assert [(a["node"], a["active"], a["why"]) for a in plain["applies"]] == [
        ("node1", True, []), ("node2", True, []), ("node3", False, ["node_off"]), ("node4", False, ["service_down"])]
    assert plain["active"] and plain["why"] == []
    assert [a["active"] for a in forward["applies"]] == [False, True, False, False] and forward["active"]
    assert forward["applies"][0]["why"] == ["needs_nftables"]
    assert (off["active"], off["why"]) == (False, ["rule_off"])
    assert [n["state"] for n in v["nodes"]] == ["active", "active", "off", "service_down"]
    assert [n["backend"] for n in v["nodes"]] == ["iptables", "nftables", "iptables", "iptables"]
    assert v["errors"] == []


def test_a_cluster_rule_that_is_nowhere_active_collects_the_reasons():
    v = view(cluster(rules=[r("forward")]), [node("node1"), node("node3", {"enable": 0})])
    assert v["cluster"]["rules"][0]["why"] == ["node_off", "needs_nftables"]


def test_a_cluster_rule_is_unknown_when_the_only_other_node_was_not_read():
    v = view(cluster(rules=[r()]), [node("node1", {"enable": 0}), {"node": "node2", "online": False}])
    assert (v["cluster"]["rules"][0]["active"], v["cluster"]["rules"][0]["why"]) == (False, ["unknown"])
    v = view(cluster(rules=[r()]), [node("node1"), {"node": "node2", "online": False}])
    assert v["cluster"]["rules"][0]["active"] is True  # active on node1 is enough
    v = fw.firewall(cluster(rules=[r(), r(enable=0)]), UNREAD, ok([]))
    assert [x["why"] for x in v["cluster"]["rules"]] == [["unknown"], ["rule_off"]] and v["nodes"] is None


def test_cluster_off_stops_everything_and_says_so():
    c = cluster(enable=0, rules=[r()], groups={"web": [r()], "none": [r()]})
    v = view(c, [node(rules=[r()])], [guest(rules=[r("group", "web")])])
    assert v["cluster"]["enabled"] is False and v["cluster"]["rules"][0]["why"] == ["cluster_off"]
    assert v["nodes"][0]["state"] == "cluster_off" and v["nodes"][0]["rules"][0]["why"] == ["cluster_off"]
    assert v["groups"][0]["rules"][0]["why"] == ["cluster_off"] and v["groups"][1]["rules"][0]["why"] == ["cluster_off", "group_unused"]


def test_an_enable_that_is_no_number_is_no_answer():
    with pytest.raises(ValueError):
        fw.cluster_enabled(cluster(enable="maybe"))


# ---- nodes ----

def test_a_node_whose_parts_were_not_read_is_unknown_with_a_row():
    for part, scope in (("options", "node.options"), ("rules", "node.rules"), ("pve_firewall", "node.services/pve-firewall")):
        v = view(cluster(), [{**node(options={"enable": 0}), part: {"error": "not_permitted"}}])
        assert v["nodes"][0]["state"] == "unknown", part
        assert v["errors"] == [{"scope": scope, "node": "node1", "vmid": None, "error": "not_permitted"}]
    v = view(cluster(), [{**node(), "options": UNREAD, "rules": UNREAD}])
    n = v["nodes"][0]
    assert (n["options"], n["host_enabled"], n["backend"], n["rules"]) == (None, None, None, None)


def test_the_other_backends_service_does_not_matter():
    v = view(cluster(), [node(proxmox_firewall=UNREAD), node("node2", {"nftables": 1}, pve="dead")])
    assert [n["state"] for n in v["nodes"]] == ["active", "active"]
    assert v["nodes"][0]["services"] == {"pve_firewall": "running", "proxmox_firewall": None} and len(v["errors"]) == 1


def test_an_offline_node_is_unknown():
    v = view(cluster(), [{"node": "node9", "online": False}])
    assert v["nodes"] == [{"node": "node9", "online": False, "options": None, "host_enabled": None, "backend": None, "services": None,
                           "state": "unknown", "rules": None}]
    assert v["errors"] == [{"scope": "node", "node": "node9", "vmid": None, "error": "unreachable"}]


def test_a_service_systemd_knows_nothing_about():
    v = view(cluster(), [node(pve="unknown")])
    assert v["nodes"][0]["state"] == "unknown" and v["errors"][0]["error"] == "pve_error"
    # nftables chosen, but its program is not installed: Proxmox falls back to iptables
    v = view(cluster(), [node(options={"nftables": 1}, proxmox_firewall=ok({"state": "dead", "unit-state": "not-found"}))])
    assert v["nodes"][0]["backend"] == "iptables" and v["nodes"][0]["state"] == "active"


# ---- security groups ----

def used(v, i=0):
    return [(u["level"], u["node"], u["vmid"], u["pos"], u["active"]) for u in v["groups"][i]["used_by"]]


def test_a_group_rule_needs_an_active_reference():
    c = cluster(rules=[r("group", "web")], groups={"web": [r(), r(enable=0)], "idle": [r()]})
    v = view(c, [node(rules=[r("group", "web", enable=0)])], [guest(rules=[r(), r("group", "web")]), guest(102, enable=0, rules=[r("group", "web")])])
    assert used(v) == [("cluster", None, None, 0, True), ("node", "node1", None, 0, False), ("guest", "node1", 101, 1, True),
                       ("guest", "node1", 102, 0, False)]
    on, off = v["groups"][0]["rules"]
    assert on["active"] and off["why"] == ["rule_off"]
    assert v["groups"][1]["used_by"] == [] and v["groups"][1]["rules"][0]["why"] == ["group_unused"]


def test_a_group_with_only_inactive_references_says_why():
    c = cluster(groups={"web": [r()]})
    assert view(c, [node()], [guest(enable=0, rules=[r("group", "web")])])["groups"][0]["rules"][0]["why"] == ["guest_off"]
    # the reference is off, not this rule
    assert view(c, [node()], [guest(rules=[r("group", "web", enable=0)])])["groups"][0]["rules"][0]["why"] == ["group_refs_off"]


def test_group_refs_off_and_group_unused():
    """Unused only when no rule names the group; refs_off when every rule that names it is off or has an error; else
    only the reasons of the rules that are on."""
    c = cluster(groups={"web": [r(), r(enable=0)]})
    off, bad, live = r("group", "web", enable=0), r("group", "web", errors={"dest": "x"}), r("group", "web")

    def why(guests, nodes=None, base=c):
        return [x["why"] for x in view(base, nodes or [node()], guests)["groups"][0]["rules"]]
    assert why([]) == [["group_unused"], ["rule_off", "group_unused"]]
    assert why([guest(rules=[off, bad])]) == [["group_refs_off"], ["rule_off", "group_refs_off"]]
    # a reference that is off, at a guest that is off too: its own reasons are not this rule's
    assert why([guest(enable=0, rules=[off])]) == [["group_refs_off"], ["rule_off", "group_refs_off"]]
    assert why([guest(enable=0, rules=[live]), guest(102, rules=[off])], [node(rules=[bad])]) == [["guest_off"], ["rule_off"]]
    assert why([guest(rules=[live]), guest(102, rules=[off])]) == [[], ["rule_off"]]
    # certain only when everybody was read
    assert why([guest(rules=[off]), guest(102) | {"rules": UNREAD}]) == [["unknown"], ["rule_off"]]
    # a reference whose enable nobody can read may be on
    assert why([guest(rules=[r("group", "web", enable="perhaps")])]) == [["unknown"], ["rule_off"]]
    assert why([guest(rules=[off])], base=cluster(enable=0, groups={"web": [r()]})) == [["cluster_off", "group_refs_off"]]


def test_a_group_that_a_vnet_names():
    """What a VNet's firewall does was not verified: such a rule never makes the group active, and never certainly inactive."""
    groups = {"web": [r()]}

    def group(*a, guests=(), enable=1):
        v = view(cluster(enable=enable, groups=groups) | vnets(**a[0]), [node()], guests)
        return v["groups"][0], v["errors"]
    g, errors = group({"vnet1": [r(), r("group", "web")]})
    assert g["used_by"] == [{"level": "vnet", "node": None, "vmid": None, "vnet": "vnet1", "pos": 1, "active": None}]
    assert g["rules"][0]["why"] == ["unknown"] and g["used_by_partial"] is False and errors == []
    assert group({"vnet1": [r("group", "web", enable=0)]})[0]["rules"][0]["why"] == ["group_refs_off"]
    assert group({"vnet1": [r("group", "web")]}, enable=0)[0]["rules"][0]["why"] == ["cluster_off"]
    assert group({"vnet1": [r("group", "web")]}, guests=[guest(rules=[r("group", "web")])])[0]["rules"][0]["active"]
    assert group({"vnet1": [r("group", "web")]}, guests=[guest(enable=0, rules=[r("group", "web")])])[0]["rules"][0]["why"] == ["unknown"]
    g, errors = group({"vnet1": [], "vnet2": UNREAD})
    assert (g["used_by"], g["used_by_partial"], g["rules"][0]["why"]) == ([], True, ["unknown"])
    assert errors == [{"scope": "cluster.vnets/vnet2", "node": None, "vmid": None, "error": "timeout"}]
    v = view(cluster(groups=groups) | {"vnets": UNREAD, "vnet_rules": []}, [node()])
    assert v["groups"][0]["used_by_partial"] and v["groups"][0]["rules"][0]["why"] == ["unknown"] and [e["scope"] for e in v["errors"]] == ["cluster.vnets"]


def test_used_by_partial_is_true_when_anything_that_can_name_a_group_was_not_read():
    c = cluster(groups={"web": [r()]})
    assert view(c, [node()], [guest()])["groups"][0]["used_by_partial"] is False
    for v in (view(c, [node()], [guest() | {"rules": UNREAD}]), view(c, [node() | {"rules": UNREAD}]), view(c | {"rules": UNREAD}, [node()]),
              view(c, [{"node": "node1", "online": False}]), fw.firewall(c, UNREAD, ok([])), fw.firewall(c, ok([node()]), UNREAD)):
        assert v["groups"][0]["used_by_partial"] is True
    # what does not name groups does not count
    assert view(c, [node() | {"options": UNREAD}], [guest() | {"options": UNREAD, "nets": UNREAD}])["groups"][0]["used_by_partial"] is False


def test_applies_is_null_only_when_the_nodes_were_not_read():
    c = cluster(rules=[r(), r(enable=0)])
    assert [x["applies"] for x in fw.firewall(c, UNREAD, ok([]))["cluster"]["rules"]] == [None, None]
    assert [x["applies"] for x in view(c, [])["cluster"]["rules"]] == [[], []]


# ---- a value that is there and is not what it should be ----

@pytest.mark.parametrize("bad", [None, [], {}, "perhaps", 0.5])
def test_a_value_that_is_no_flag_is_null_and_never_the_default(bad):
    for known in (fw.CLUSTER_OPTIONS, fw.NODE_OPTIONS, fw.GUEST_OPTIONS):
        for key, (kind, _) in known.items():
            if kind == fw.FLAG:
                o = fw.options({key: bad}, known)
                assert o["values"][key] is None and o["set"] == [key]
    assert fw.rule(r(enable=bad), 0)["enable"] is None
    v = view(cluster(rules=[r(enable=bad)], ipsets=ok([{"name": "s1"}]), ipset_entries=[["s1", ok([{"cidr": "a", "nomatch": bad}, {"cidr": "b"}])]]), [node()])
    rule = v["cluster"]["rules"][0]
    assert (rule["enable"], rule["active"], rule["why"]) == (None, False, ["unknown"])
    assert [e["nomatch"] for e in v["ipsets"][0]["entries"]] == [None, False]


@pytest.mark.parametrize("bad", [None, [], {}])
def test_a_policy_that_is_no_text_is_not_the_default(bad):
    o = fw.options({"policy_in": bad, "policy_out": "DROP"}, fw.GUEST_OPTIONS)
    assert (o["values"]["policy_in"], o["values"]["policy_out"], o["set"]) == (None, "DROP", ["policy_in", "policy_out"])


def test_how_many_rules_are_on_is_null_when_one_of_them_cannot_be_told():
    rows = fw.guest_list(cluster(), ok([node()]), ok([guest(rules=[r(), r(enable="perhaps")]), guest(102, rules=[r(), r(enable=0)])]))["guests"]
    assert [(g["rules"], g["rules_on"]) for g in rows] == [(2, None), (2, 1)]


@pytest.mark.parametrize("bad", [None, [], {}, 1])
def test_a_nic_that_is_no_text_is_an_error_of_that_guest(bad):
    v = fw.guest_list(cluster(), ok([node()]), ok([guest(nets={"net0": bad}), guest(102)]))
    assert [(g["nics"] is None, g["state"]) for g in v["guests"]] == [(True, "unknown"), (False, "active")]
    assert v["errors"] == [{"scope": "guest.config", "node": "node1", "vmid": 101, "error": "pve_error"}]


def test_a_group_is_never_called_unused_when_somebody_was_not_read():
    c = cluster(groups={"web": [r(), r(enable=0)]})
    for v in (view(c, [node()], [guest() | {"rules": UNREAD}]), view(c, [node() | {"rules": UNREAD}]),
              view(c | {"rules": UNREAD}, [node()]),
              view(c, [node()], [{**guest(), "online": False}]), fw.firewall(c, ok([node()]), UNREAD)):
        assert [x["why"] for x in v["groups"][0]["rules"]] == [["unknown"], ["rule_off"]] and v["errors"]
    # but an active reference elsewhere settles it
    v = view(c, [node()], [guest(rules=[r("group", "web")]), guest(102) | {"rules": UNREAD}])
    assert v["groups"][0]["rules"][0]["active"]


def test_forward_rules_in_a_group():
    c = cluster(rules=[r("group", "fwd")], groups={"fwd": [r("forward")]})
    assert view(c, [node()])["groups"][0]["rules"][0]["why"] == ["needs_nftables"]
    assert view(c, [node(), node("node2", {"nftables": 1})])["groups"][0]["rules"][0]["active"]
    g = cluster(groups={"fwd": [r("forward")]})
    assert view(g, [node(options={"nftables": 1})], [guest(rules=[r("group", "fwd")])])["groups"][0]["rules"][0]["why"] == ["unknown"]


def test_a_reference_to_a_missing_group_is_never_active():
    """Proxmox makes an empty chain and marks no error; names are compared exactly, and the list has lower case."""
    c = cluster(rules=[r("group", "Web"), r("group", "web")], groups={"web": [r()]})
    v = view(c, [node()], [guest(rules=[r("group", "gone")])])
    assert [x["why"] for x in v["cluster"]["rules"]] == [["group_missing"], []]
    assert v["cluster"]["rules"][0]["applies"] == [{"node": "node1", "active": False, "why": ["group_missing"]}]
    d = fw.guest_detail(c, node(), guest(rules=[r("group", "gone")]))
    assert d["rules"][0]["why"] == ["group_missing"] and d["groups"] == ["gone"]
    # certain, whatever else is certain or was not read; always in the order of CODES
    v = view(c, [node(options={"enable": 0}, rules=[r("group", "gone", enable=0)]), node("node2", rules=[r("group", "gone")]) | {"options": UNREAD}])
    assert [n["rules"][0]["why"] for n in v["nodes"]] == [["rule_off", "node_off", "group_missing"], ["group_missing"]]
    # a rule that names nothing at all: not a missing group, nobody knows what Proxmox does with it
    d = fw.guest_detail(c, node(), guest(rules=[r("group", "")]))
    assert d["rules"][0]["why"] == ["unknown"]
    # the group list itself was not read
    v = view(c | {"groups": UNREAD, "group_rules": []}, [node()])
    assert v["groups"] is None and v["cluster"]["rules"][1]["why"] == ["unknown"]


def test_group_and_set_contents_that_were_not_read_are_null_not_empty():
    c = cluster(groups={"web": []}) | {"group_rules": [["web", UNREAD]], "ipsets": ok([{"name": "s1", "digest": "d"}]),
                                       "ipset_entries": [["s1", UNREAD]], "aliases": UNREAD}
    v = view(c, [node()])
    assert v["groups"][0]["rules"] is None and v["ipsets"][0]["entries"] is None and v["aliases"] is None
    assert [e["scope"] for e in v["errors"]] == ["cluster.groups/web", "cluster.aliases", "cluster.ipsets/s1"]


def test_every_list_of_the_contract_is_null_when_it_was_not_read_and_empty_when_there_is_nothing():
    """These are named: cluster.rules, nodes, groups, aliases, ipsets, a group's rules, an IP set's entries, guests."""
    sets = {"ipsets": ok([{"name": "s1", "digest": "d"}])}
    for unread in (False, True):
        read, want = (UNREAD, None) if unread else (ok([]), [])
        v = fw.firewall(cluster() | {k: read for k in ("rules", "groups", "aliases", "ipsets")}, read, read)
        assert [v["cluster"]["rules"], v["nodes"], v["groups"], v["aliases"], v["ipsets"]] == [want] * 5
        assert [e["scope"] for e in v["errors"]] == (["cluster.rules", "cluster.groups", "cluster.aliases", "cluster.ipsets", "nodes", "guests"] if unread else [])
        v = view(cluster(groups={"web": []}) | sets | {"group_rules": [["web", read]], "ipset_entries": [["s1", read]]}, [node() | {"rules": read}])
        assert [v["groups"][0]["rules"], v["ipsets"][0]["entries"], v["nodes"][0]["rules"]] == [want] * 3
        assert fw.guest_list(cluster(), ok([node()]), read)["guests"] == want
        d = fw.guest_detail(cluster(), node(), guest() | {k: read for k in ("rules", "aliases", "ipsets")})
        assert [d["rules"], d["aliases"], d["ipsets"]] == [want] * 3 and len(d["errors"]) == (3 if unread else 0)
        d = fw.guest_detail(cluster(), node(), guest() | sets | {"ipset_entries": [["s1", read]]})
        assert d["ipsets"][0]["entries"] == want and [e["scope"] for e in d["errors"]] == (["guest.ipsets/s1"] if unread else [])


# ---- guests ----

def test_guest_rows():
    v = fw.guest_list(cluster(), ok([node(), node("node2", {"nftables": 1})]), ok([
        guest(101, rules=[r(), r(enable=0)]), guest(102, "node2"), guest(103, nets={"net0": "virtio=x,bridge=vmbr0"}), guest(104, enable=0),
        guest(105) | {"options": UNREAD}, guest(106) | {"rules": UNREAD}, guest(107) | {"nets": UNREAD}, guest(108, "gone")]))
    by = {g["vmid"]: g for g in v["guests"]}
    assert {k: g["state"] for k, g in by.items()} == {101: "active", 102: "active", 103: "nic_off", 104: "off", 105: "unknown",
                                                      106: "active", 107: "unknown", 108: "unknown"}
    assert (by[101]["rules"], by[101]["rules_on"]) == (2, 1) and by[106]["rules"] is by[106]["rules_on"] is None
    assert by[105]["enabled"] is None and by[107]["nics"] is None
    assert by[101]["verified"] and not by[102]["verified"] and not by[108]["verified"]
    assert [(e["scope"], e["vmid"]) for e in v["errors"]] == [("guest.options", 105), ("guest.rules", 106), ("guest.config", 107)]
    assert set(by[101]) == {"vmid", "name", "node", "type", "status", "template", "enabled", "nics", "rules", "rules_on", "state", "verified"}


def test_a_nic_flag_nobody_can_read_is_unknown():
    v = fw.guest_list(cluster(), ok([node()]), ok([guest(nets={"net0": "virtio=x,firewall=perhaps"})]))
    assert v["guests"][0]["state"] == "unknown" and v["errors"][0] == {"scope": "guest.config", "node": "node1", "vmid": 101, "error": "pve_error"}


def test_guest_detail_of_an_offline_node():
    d = fw.guest_detail(cluster(), {"node": "node1", "online": False}, {**guest(), "online": False})
    assert d["state"] == "unknown" and all(d[k] is None for k in ("options", "enabled", "nics", "rules", "aliases", "ipsets", "groups", "node_backend"))


def test_unknown_never_stands_next_to_a_certain_reason_and_every_code_is_in_the_contract():
    """All combinations of what can be on, off or not read."""
    import itertools
    seen = set()
    for on, host, back, svc, en, nic, enable, kind in itertools.product(
            (True, False, None), (True, False, None), ("iptables", "nftables", None), (True, False, None), (True, False, None),
            (ON, OFF, None), (1, 0, None), ("in", "forward")):
        n = {"host_enabled": host, "backend": back, "service": svc}
        certain, unsure = fw.own(r(kind, enable=enable), set())
        for active, why in (fw.on_node(certain, unsure, kind == "forward", on, n), fw.on_guest(certain, unsure, kind == "forward", None, on, n, en, nic)):
            assert active == (why == []) and (why == ["unknown"] or "unknown" not in why)
            seen |= set(why)
        assert not (fw.on_node(certain, unsure, False, on, n)[0] and None in (on, host, back, svc))
        assert not (fw.on_guest(certain, unsure, False, None, on, n, en, nic)[0] and None in (on, back, svc, en, nic))
        st = fw.guest_state(on, n, en, nic)
        assert st == "unknown" or None not in (on, en, nic)
    assert seen == set(fw.CODES) - {"rule_error", "group_unused", "group_missing", "group_refs_off"}  # these have tests of their own


@pytest.mark.parametrize("name, wanted", [("fwstate", {"__future__", "re", "typing", None, "fwvalues"}), ("fwload", {"__future__", "re", "dataclasses", "typing", "fwvalues"}), ("fwvalues", {"__future__", "typing"})])
def test_the_module_is_pure(name, wanted):
    """None: `from . import fwload`. The two it uses are pure too."""
    tree = ast.parse((Path(fw.__file__).with_name(f"{name}.py")).read_text())
    imports = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | {
        n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert imports == wanted and {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module is None for a in n.names} <= {"fwload"}
    assert not [n for n in ast.walk(tree) if isinstance(n, (ast.AsyncFunctionDef, ast.Await))]
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("open", "print", "eval")]
