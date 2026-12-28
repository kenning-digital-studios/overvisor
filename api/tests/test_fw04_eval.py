# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4, app/fweval.py: a table of cases for every door, on both backends, for IPv4 and IPv6, and what makes a node "unknown".
Where a case has a verdict of the slow model too (tests/fwevalmodel.py), both are asked."""
import copy

import pytest

from app import fweval, fwguard, fwstate, fwuse
from tests import fwevallab as lab
from tests import fwevalmodel as model

rule = lab.rule
WEB, SSH = ("console", "admin_web", "peers_web"), ("admin_ssh", "peers_ssh")
OUTSIDE = ("console", "admin_web", "admin_ssh")
ALL = {*WEB, *SSH, "peers_migration", "corosync", "served", "outbound"}
PEERS = {"peers_web", "peers_ssh"}


class At:
    """The invented addresses of one IP version."""

    def __init__(self, version):
        self.version = version
        self.console, self.admin, self.office, self.node2, self.net, self.any = (
            ("10.20.9.5", "10.20.9.8", "10.20.9.0/24", "10.20.0.2", "10.20.0.0/24", "0.0.0.0/1,128.0.0.0/1") if version == 4 else
            ("2001:db8:9::5", "2001:db8:9::8", "2001:db8:9::/64", "2001:db8:20::2", "2001:db8:20::/64", "::/1,8000::/1"))
        self.sources = {"console": [self.console], "admins": [self.admin]}

    def world(self, nft, **more):
        """The firewall is on and everybody who needs a node gets in, by the set `management`."""
        return lab.world(self.version, nft, **{"ipsets": {"management": [{"cidr": self.office}]}, **more})


@pytest.fixture(params=[4, 6], ids=["v4", "v6"])
def at(request):
    return At(request.param)


@pytest.fixture(params=[False, True], ids=["iptables", "nftables"])
def nft(request):
    return request.param


def node1(rows):
    return {c: r for (n, c, _), r in rows.items() if n == "node1"}


def closed(w, at, **more):
    """The checks of node1 that do not pass, as {check: verdict}. The model has to agree on each."""
    got = node1(lab.judge(w, **at.sources, **more))
    out = {c: r["verdict"] for c, r in got.items() if r["verdict"] != "pass"}
    for check, row in got.items():
        if check != "overvisor_guest" and row["verdict"] != "unknown" and row.get("link", 0) is not None:
            assert (model.check(w, "node1", check, link=row.get("link"), **at.sources) is None) == (row["verdict"] == "pass"), (check, row)
    return out


def blocked(*checks):
    return {c: "blocked" for c in checks}


# ---- door: turning the firewall on, and policy_in ----

def test_on_with_a_full_management_set(at, nft):
    w = at.world(nft)
    assert closed(w, at) == {}
    rows = node1(lab.judge(w, **at.sources))
    assert rows["console"]["by"] == {"level": "builtin", "builtin": "management"} and "management" in rows["console"]["detail"]
    assert rows["corosync"]["link"] == 0


def test_on_with_nothing_set(at, nft):
    """Proxmox lets the nodes' own subnet in and nobody else."""
    w = at.world(nft, ipsets={})
    assert closed(w, at) == blocked(*OUTSIDE)
    row = node1(lab.judge(w, **at.sources))["console"]
    assert row["by"] == {"level": "policy", "policy": "policy_in"}
    assert "IN ACCEPT -p tcp -dport 8006" in row["detail"] and at.console in row["detail"]


def test_the_firewall_is_off(at, nft):
    w = at.world(nft, ipsets={}, options={"enable": 0}, rules=[rule("in", "DROP")])
    assert closed(w, at) == {}
    assert closed({**w, "options": {}}, at) == {}
    # the same state, asked for as it would be with the firewall on
    rows = fweval.evaluate(lab.state(lab.marked(w)), {"enable": 1}, lab.around(w, **at.sources))
    assert any(r["verdict"] == "blocked" for r in rows)


@pytest.mark.parametrize("policy", ["DROP", "REJECT", "ACCEPT"])
def test_policy_in(at, nft, policy):
    w = at.world(nft, ipsets={}, options={"enable": 1, "policy_in": policy})
    assert closed(w, at) == ({} if policy == "ACCEPT" else blocked(*OUTSIDE))


def test_a_policy_that_is_not_known(at, nft):
    got = closed(at.world(nft, ipsets={}, options={"enable": 1, "policy_in": "MAYBE"}), at)
    assert got == {c: "unknown" for c in OUTSIDE}


# ---- door: a DROP or REJECT at cluster or node level ----

@pytest.mark.parametrize("action", ["DROP", "REJECT"])
@pytest.mark.parametrize("level", ["cluster", "node", "group", "node group"])
def test_a_drop_beats_the_builtins_on_iptables_only(at, nft, level, action):
    w, drop = at.world(nft), rule("in", action)
    if "group" in level:
        w["groups"] = {"web": [rule("in", "ACCEPT", proto="tcp", dport="443"), drop]}
        drop = rule("group", "web")
    (w["nodes"]["node1"]["rules"] if level.startswith("node") else w["rules"]).append(drop)
    # nftables: everything a node needs is let in before the rules
    assert closed(w, at) == ({} if nft else blocked(*WEB, *SSH, "corosync"))
    if not nft:
        by = node1(lab.judge(w, **at.sources))["corosync"]["by"]
        assert by == {"level": level.split()[0].replace("group", "cluster"), "pos": 0, **({"node": "node1"} if level.startswith("node") else {}),
                      **({"group": "web", "group_pos": 1} if "group" in level else {})}


def test_a_rule_of_one_node_is_for_that_node(at):
    w = at.world(False)
    w["nodes"]["node1"]["rules"] = [rule("in", "DROP")]
    assert {n for (n, _, _), r in lab.judge(w, **at.sources).items() if r["verdict"] != "pass"} == {"node1"}


def test_the_order_of_an_accept_and_a_drop(at, nft):
    """Moved above, moved below, deleted, turned off."""
    accept, drop = rule("in", "ACCEPT", source=at.console, proto="tcp", dport="8006"), rule("in", "DROP", source=at.office)
    base = at.world(nft, ipsets={})
    lost = blocked("admin_web", "admin_ssh")
    assert closed({**base, "rules": [accept, drop]}, at) == lost
    for rules in ([drop, accept], [drop], [{**accept, "enable": 0}, drop]):
        assert closed({**base, "rules": rules}, at) == {**lost, **blocked("console")}
    assert closed({**base, "rules": [{**accept, "source": at.office, "dport": "22,8006"}]}, at) == {}


def test_the_nodes_rules_come_before_the_clusters(at, nft):
    w = at.world(nft, ipsets={}, rules=[rule("in", "DROP", source=at.office)])
    w["nodes"]["node1"]["rules"] = [rule("in", "ACCEPT", source=at.office, proto="tcp")]
    assert closed(w, at) == {}
    w["rules"], w["nodes"]["node1"]["rules"] = w["nodes"]["node1"]["rules"], w["rules"]
    assert closed(w, at) == blocked(*OUTSIDE)


@pytest.mark.parametrize("more, hit", [
    ({"proto": "udp"}, {"corosync"}), ({"proto": "17"}, {"corosync"}), ({"proto": "tcp", "dport": "22"}, set(SSH)), ({"proto": "tcp", "dport": "ssh"}, set(SSH)),
    ({"proto": "tcp", "dport": "80,8000:9000"}, set(WEB)), ({"macro": "SSH"}, set(SSH)), ({"macro": "ssh"}, set(SSH)), ({"macro": "HTTP"}, set()), ({"proto": "sctp"}, set()),
    ({"proto": "udp", "dport": "5405:5412"}, {"corosync"}), ({"proto": "udp", "dport": "5406"}, set())])
def test_what_a_drop_names(at, more, hit):
    assert closed(at.world(False, rules=[rule("in", "DROP", **more)]), at) == blocked(*hit)


def test_a_drop_may_match_and_an_accept_must(at):
    """An interface and a source port are not known here."""
    for more in ({"iface": "vmbr1"}, {"proto": "tcp", "sport": "1024:65535"}):
        got = node1(lab.judge(at.world(False, rules=[rule("in", "DROP", **more)]), **at.sources))
        assert got["console"]["verdict"] == "blocked"
        got = node1(lab.judge(at.world(False, ipsets={}, rules=[rule("in", "ACCEPT", **more)]), **at.sources))
        assert got["console"]["verdict"] == "blocked" and got["console"]["by"]["level"] == "policy"


def test_the_interface_on_the_rule_that_names_a_group(at):
    w = at.world(False, ipsets={}, groups={"web": [rule("in", "ACCEPT")]}, rules=[rule("group", "web", iface="vmbr0")])
    assert node1(lab.judge(w, **at.sources))["console"]["verdict"] == "blocked"
    del w["rules"][0]["iface"]
    assert closed(w, at) == {}


def test_a_drop_for_part_of_a_source_range(at, nft):
    wide = {"console": [at.console], "admins": [at.office]}
    w = at.world(nft, ipsets={}, rules=[rule("in", "DROP", source=at.admin), rule("in", "ACCEPT", source=at.office)])
    got = node1(lab.judge(w, **wide))
    assert (got["admin_ssh"]["verdict"], got["console"]["verdict"]) == ("blocked", "pass")


def test_a_destination(at):
    drop = rule("in", "DROP", dest=at.node2)
    rows = lab.judge(at.world(False, rules=[drop]), **at.sources)
    assert {n for (n, _, _), r in rows.items() if r["verdict"] != "pass"} == {"node2"}


def test_an_accept_for_part_of_the_destinations(at, nft):
    """The node has no address of the source's IP version, so where the packet goes is not known: an ACCEPT for one address is not enough."""
    other = At(10 - at.version)
    w = at.world(nft, ipsets={}, rules=[rule("in", "ACCEPT", dest=other.node2)])
    assert node1(lab.judge(w, console=[other.console], admins=[at.admin]))["console"]["verdict"] == "blocked"
    w["rules"] = [rule("in", "ACCEPT", source=other.console)]
    assert node1(lab.judge(w, console=[other.console], admins=[at.admin]))["console"]["verdict"] == "pass"


def test_a_source_of_the_other_ip_version():
    """No address of the node has the version of the source: the rules have to let it in whatever the address is."""
    w = lab.world(4)
    w["ipsets"] = {"management": [{"cidr": "2001:db8:9::/64"}, {"cidr": "10.20.9.0/24"}]}
    sources = {"console": ["2001:db8:9::5"], "admins": ["10.20.9.8"]}
    assert node1(lab.judge(w, **sources))["console"]["verdict"] == "pass"
    w["ipsets"] = {"management": [{"cidr": "10.20.9.0/24"}]}
    assert node1(lab.judge(w, **sources))["console"]["verdict"] == "blocked"


# ---- door: management, local_network, blacklist, and what a node's rule names ----

def test_the_management_set(at, nft):
    assert closed(at.world(nft, ipsets={"management": []}), at) == blocked(*OUTSIDE)
    assert closed(at.world(nft, ipsets={"management": [{"cidr": at.office}, {"cidr": at.console, "nomatch": 1}]}), at) == blocked("console")


def test_nomatch_is_flat_on_nftables(at, nft):
    """iptables: the narrowest entry decides. nftables: any nomatch entry takes the address out."""
    rows = [{"cidr": at.console}, {"cidr": at.admin}, {"cidr": at.office, "nomatch": 1}]
    assert closed(at.world(nft, ipsets={"management": rows}), at) == (blocked(*OUTSIDE) if nft else {})


def test_what_a_set_only_may_have_lets_nobody_in(at, nft):
    """The same network with and without nomatch, once by an alias (the same text twice is an error): Proxmox takes the last one. An ACCEPT with it does not
    count, a DROP does."""
    for last in (0, 1):
        rows = [{"cidr": at.office, "nomatch": 1 - last}, {"cidr": "site", "nomatch": last}]
        for w in (at.world(nft, ipsets={"management": rows}, aliases={"site": at.office}), at.world(nft, ipsets={"office": rows}, aliases={"site": at.office}, rules=[rule("in", "ACCEPT", source="+office")])):
            assert {node1(lab.judge(w, **at.sources))[c]["verdict"] for c in OUTSIDE} == {"blocked"}
    if not nft:
        w = at.world(nft, aliases={"site": at.office}, rules=[rule("in", "DROP", source="+office")])
        w["ipsets"]["office"] = rows
        assert node1(lab.judge(w, **at.sources))["console"]["verdict"] == "blocked"


def test_the_alias_local_network(at, nft):
    """It takes the place of the node's own subnet, so the other nodes are out."""
    assert closed(at.world(nft, aliases={"local_network": at.net}), at) == {}
    assert closed(at.world(nft, aliases={"local_network": at.office}), at) == blocked(*PEERS)


def test_the_blacklist(at, nft):
    w = at.world(nft)
    w["ipsets"]["blacklist"] = [{"cidr": at.console}]
    row = node1(lab.judge(w, **at.sources))["console"]
    assert row["verdict"] == "blocked" and row["by"] == {"level": "builtin", "builtin": "blacklist"} and "Take the address out" in row["detail"]
    w["ipsets"]["blacklist"] = [{"cidr": at.node2}]
    got = node1(lab.judge(w, **at.sources))
    assert {c for c, r in got.items() if r["verdict"] == "blocked"} == {*PEERS, "corosync"}
    w["ipsets"]["blacklist"] = []
    assert closed(w, at) == {}


@pytest.mark.parametrize("name", ["site", "dc/site", "+office", "+dc/office"])
def test_an_alias_or_set_that_a_nodes_rule_names(at, nft, name):
    w = at.world(nft, ipsets={"office": [{"cidr": "site"}]}, aliases={"site": at.office})
    w["nodes"]["node1"]["rules"] = [rule("in", "ACCEPT", source=name)]
    assert closed(w, at) == {}
    assert closed({**w, "aliases": {"site": at.net}}, at) == blocked(*OUTSIDE)


def test_a_name_that_is_gone(at, nft):
    """Proxmox skips the rule on iptables; on nftables the whole node is unknown."""
    w = at.world(nft, rules=[rule("in", "DROP", source="+gone")])
    assert closed(w, at) == ({c: "unknown" for c in ALL} if nft else {})


def test_a_rule_that_was_faulty_before_the_change(at):
    """Its mark is from before; with the name back the rule may drop."""
    before = lab.marked(at.world(False, rules=[rule("in", "DROP", source="+gone")]))
    w = copy.deepcopy(before)
    w["ipsets"]["gone"] = [{"cidr": at.office}]
    got = node1(lab.judge(w, mark=False, before=before, **at.sources))
    assert got["console"]["verdict"] == "unknown" and got["console"]["by"]["pos"] == 0


def test_a_missing_group(at, nft):
    w = at.world(nft, rules=[rule("group", "gone"), rule("in", "ACCEPT")])
    assert closed(w, at) == ({c: "unknown" for c in ALL} if nft else {})


def test_a_missing_group_in_a_guests_file_stops_an_nftables_node(at, nft):
    guest = {"vmid": 101, "node": "node1", "options": {}, "aliases": {}, "ipsets": {}, "rules": [rule("group", "gone")]}
    w = at.world(nft, guests=[guest])
    assert closed(w, at) == ({c: "unknown" for c in ALL} if nft else {})
    guest["node"] = "node2"
    assert closed(w, at) == {}


# ---- door: corosync ----

def test_corosync_on_a_second_link(at, nft):
    """iptables: 5404 and 5405 only, and what the nodes open themselves does not count."""
    w = at.world(nft)
    second = {n: (f"10.20.7.{i}" if at.version == 4 else f"2001:db8:7::{i}") for i, n in enumerate(lab.NODES, 1)}
    w["links"].append({"port": 5406, "addresses": second})
    rows = lab.judge(w, **at.sources)
    assert rows[("node1", "corosync", 0)]["verdict"] == "pass"
    row = rows[("node1", "corosync", 1)]
    assert row["verdict"] == ("pass" if nft else "blocked")
    if not nft:
        assert "IN ACCEPT -p udp -dport 5405:5412" in row["detail"]
        w["rules"] = [rule("in", "ACCEPT", proto="udp", dport="5405:5412", source=",".join(second.values()))]
        assert lab.judge(w, **at.sources)[("node1", "corosync", 1)]["verdict"] == "pass"


def test_corosync_that_is_not_known(at, nft):
    w = at.world(nft)
    addresses = w["links"][0]["addresses"]
    for links in (None, [], [fweval.Link(0, None, addresses)], [fweval.Link(0, 5405, {**addresses, "node2": None})], [fweval.Link(0, 5405, {"node1": addresses["node1"]})]):
        assert closed(w, at, links=links) == {"corosync": "unknown"}


def test_one_node_alone(at, nft):
    w = at.world(nft)
    w["nodes"] = {"node1": w["nodes"]["node1"]}
    assert closed(w, at, links=None) == {}


# ---- door: what a node sends ----

@pytest.mark.parametrize("policy", ["DROP", "REJECT"])
def test_policy_out(at, nft, policy):
    got = node1(lab.judge(at.world(nft, options={"enable": 1, "policy_out": policy}), **at.sources))
    assert got["outbound"]["verdict"] == "blocked" and got["outbound"]["by"] == {"level": "policy", "policy": "policy_out"} and "policy_out to ACCEPT" in got["outbound"]["detail"]
    assert got["corosync"]["verdict"] == ("blocked" if nft else "pass")  # iptables has a rule of its own for it


@pytest.mark.parametrize("more", [{}, {"proto": "tcp", "dport": "3260"}, {"dest": "192.0.2.10"}, {"macro": "DNS"}, {"iface": "vmbr1"}])
def test_an_outbound_drop(at, nft, more):
    got = node1(lab.judge(at.world(nft, rules=[rule("out", "DROP", **more)]), **at.sources))
    assert got["outbound"]["verdict"] == "blocked" and got["outbound"]["by"] == {"level": "cluster", "pos": 0}
    got = node1(lab.judge(at.world(nft, rules=[rule("out", "ACCEPT"), rule("out", "DROP", **more)]), **at.sources))
    assert got["outbound"]["verdict"] == "pass"


# ---- door: a node changes its backend ----

def test_the_same_rules_on_the_other_backend(at):
    """A second corosync link and a DROP: what one lets through the other does not."""
    rules = [rule("in", "DROP", source=at.console)]
    assert closed(at.world(False, rules=rules), at) == blocked("console")
    assert closed(at.world(True, rules=rules), at) == {}
    w = at.world(["node2"], rules=rules)
    rows = lab.judge(w, **at.sources)
    assert [rows[(n, "console", None)]["verdict"] for n in lab.NODES] == ["blocked", "pass", "blocked"]


# ---- door: the guest that carries Overvisor ----

def carrier(at, nft, node="node1", options=None, rules=(), **more):
    return at.world(nft, guests=[{"vmid": 101, "node": node, "options": options or {}, "aliases": {}, "ipsets": {}, "rules": list(rules), **more}])


def guest_row(w, at, **more):
    return node1(lab.judge(w, **at.sources, **more))["overvisor_guest"]


def test_overvisors_guest(at, nft):
    on = {"enable": 1}
    assert guest_row(at.world(nft), at, overvisor=None)["verdict"] == "unknown"
    assert guest_row(at.world(nft), at, overvisor=fwguard.OUTSIDE)["verdict"] == "pass"
    assert guest_row(at.world(nft), at, overvisor=101)["verdict"] == "unknown"  # no such guest
    assert guest_row(carrier(at, nft), at, overvisor=101)["verdict"] == "pass"
    assert guest_row(carrier(at, nft, "node2", on), at, overvisor=101)["verdict"] == "pass"  # node2's row says it
    row = guest_row(carrier(at, nft, options=on), at, overvisor=101)
    assert row["verdict"] == "blocked" and row["by"] == {"level": "option", "option": "enable", "vmid": 101}
    assert guest_row(carrier(at, nft, options=on, rules=[rule("in", "ACCEPT")]), at, overvisor=101)["verdict"] == "unknown"
    assert guest_row(carrier(at, nft, options=on, nics=[{"key": "net0", "bridge": "vmbr0", "firewall": False}]), at, overvisor=101)["verdict"] == "pass"
    assert guest_row({**carrier(at, nft, options=on), "options": {"enable": 0}}, at, overvisor=101)["verdict"] == "pass"


def test_a_forward_rule_reaches_overvisors_guest_on_nftables(at, nft):
    w = {**carrier(at, nft), "rules": [rule("forward", "DROP")]}
    assert guest_row(w, at, overvisor=101)["verdict"] == ("unknown" if nft else "pass")
    w = {**carrier(at, nft), "options": {"enable": 1, "policy_forward": "DROP"}}
    assert guest_row(w, at, overvisor=101)["verdict"] == ("unknown" if nft else "pass")


# ---- what cannot be told about a whole node ----

def verdicts(w, at, state=None, options=None, **more):
    rows = fweval.evaluate(state or lab.state(lab.marked(w)), options or w["options"], lab.around(w, **{**at.sources, **more}))
    return {r["verdict"] for r in rows if r["node"] == "node1" and r["check"] != "overvisor_guest"}


@pytest.mark.parametrize("change", [
    {"options": {"enable": 2}}, {"versions": {}}, {"versions": {n: lab.versions("6.1.0", "1.3.0") for n in lab.NODES}}, {"versions": {n: lab.versions("5.1.2", "1.1.0") for n in lab.NODES}},
    {"local_network": {}}])
def test_a_node_that_cannot_be_judged(at, nft, change):
    assert verdicts(at.world(nft), at, **change) == {"unknown"}


@pytest.mark.parametrize("change", [{"service": False}, {"service": None}, {"host_enabled": None}, {"backend": None}])
def test_a_node_whose_facts_are_not_known(at, nft, change):
    w = at.world(nft)
    s = lab.state(w)
    s.facts["node1"] = {**s.facts["node1"], **change}
    assert verdicts(w, at, s) == {"unknown"}
    del s.facts["node1"]
    assert verdicts(w, at, s) == {"unknown"}


def test_something_was_not_read(at, nft):
    w = at.world(nft)
    s = lab.state(w)
    s.unread.append("the security group web")
    assert verdicts(w, at, s) == {"unknown"}


def test_sources_and_addresses_that_are_not_known(at, nft):
    w = at.world(nft)
    assert closed(w, at, addresses={}) == {c: "unknown" for c in (*WEB, *SSH)}
    rows = node1(lab.judge(w, console=[], admins=[]))
    assert {c for c, r in rows.items() if r["verdict"] == "unknown"} == set(OUTSIDE)
    rows = node1(lab.judge(w, console=["224.0.0.0/4"], admins=[at.admin]))
    assert rows["console"]["verdict"] == "unknown"


def test_the_node_itself_is_off(at, nft):
    w = at.world(nft, ipsets={}, rules=[rule("in", "DROP")])
    w["nodes"]["node1"]["options"]["enable"] = 0
    assert closed(w, at) == {}


def test_no_neighbours_without_ndp(nft):
    at = At(6)
    w = at.world(nft)
    w["nodes"]["node1"]["options"]["ndp"] = 0
    got = node1(lab.judge(w, **at.sources))
    assert got["console"]["verdict"] == "blocked" and got["console"]["by"] == {"level": "option", "option": "ndp", "node": "node1"}
    four = At(4)
    w = four.world(nft)
    w["nodes"]["node1"]["options"]["ndp"] = 0
    assert closed(w, four) == {}


def test_a_vnet_with_a_firewall_filters_a_node_on_nftables(at, nft):
    for on, want in ((1, "unknown" if nft else "pass"), (0, "pass")):
        w = at.world(nft, vnets={"lab1": {"options": {"enable": on}, "rules": []}})
        assert verdicts(w, at) == {want}
    assert verdicts(w, at, vnets={"lab1": None}) == {"unknown" if nft else "pass"}


@pytest.mark.parametrize("field, value", [
    ("source", "10.20.9.5/24"), ("source", "10.20.9.0/255.255.255.0"), ("source", "10.20.9.5,10.20.9.0/24"), ("source", "+Office"), ("dport", "22,20:30"), ("dport", "nosuchport"),
    ("proto", "nosuchproto"), ("macro", "NoSuchMacro"), ("type", "nosuchtype"), ("action", "LOG")])
def test_what_nftables_may_not_read(field, value):
    """The API marks no error, and a node on nftables could stop applying anything. A rule that is off counts too: the file is read whole."""
    at = At(4)
    for enable in (0, 1):
        bad = {**rule("in", "ACCEPT", **({"proto": "tcp"} if field == "dport" else {})), field: value, "enable": enable}
        w = at.world(True, rules=[bad])
        w["ipsets"]["office"] = [{"cidr": at.office}]
        assert {r["verdict"] for r in node1(lab.judge(w, mark=False, **at.sources)).values()} == {"unknown", "pass"}  # pass: Overvisor's guest
    assert "rule 0 of the cluster" in node1(lab.judge(w, mark=False, **at.sources))["console"]["detail"]


# ---- the form ----

def test_every_node_and_check_is_there(at, nft):
    w = at.world(nft)
    rows = fweval.evaluate(lab.state(w), w["options"], lab.around(w, **at.sources))
    assert [(r["node"], r["check"]) for r in rows] == [(n, c) for n in lab.NODES for c in fweval.CHECKS]
    for r in rows:
        assert set(r) - {"link"} == {"node", "check", "verdict", "by", "detail"} and ("link" in r) == (r["check"] == "corosync")
        assert r["verdict"] in ("pass", "blocked", "unknown") and r["detail"].endswith(".")


def test_the_input_is_not_changed(at, nft):
    w = lab.marked(at.world(nft, rules=[rule("in", "DROP")]))
    s, keep = lab.state(w), copy.deepcopy(w)
    fweval.evaluate(s, w["options"], lab.around(w, **at.sources), s)
    assert w == keep


def test_no_input_or_output():
    """Pure: it imports nothing that reaches a network or a file."""
    text = open(fweval.__file__, encoding="utf-8").read()
    assert not any(f"import {m}" in text for m in ("httpx", "os", "socket", "asyncio", "pathlib")) and "open(" not in text and "await " not in text


@pytest.mark.parametrize("name, port, proto", [("SSH", "22", "tcp"), ("PMG", "8006", "tcp"), ("SMB", "445", "tcp"), ("DNS", "53", "udp")])
def test_the_macro_table(name, port, proto):
    from app import fwmacros
    assert (proto, port) in {(p, d) for p, dports, _ in fwmacros.MACROS[name] for d in (dports or "").split(",")}
    assert len(fwmacros.MACROS) == 84
