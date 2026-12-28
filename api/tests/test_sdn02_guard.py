# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: the table of cases for app/sdnguard.py: what is refused, with which code, and what is allowed."""
from __future__ import annotations

import ipaddress

import pytest

from app import fwuse, sdnguard

from .net02lab import card, changed, device, reads, rows_of
from .sdn02lab import Config, apply, ask, aware, subnet, vnet, world, zone

ALL = ("node1", "node2", "node3")


def base() -> Config:
    return Config([zone("office"), zone("lab", "simple")], [vnet("staff", "office", 10), vnet("apps", "lab")], [subnet("lab", "apps", "10.20.50.0/24", "10.20.50.1")])


def everywhere(change) -> dict:
    return {n: change(rows_of(int(n[-1]))) for n in ALL}


def guest(vmid=102, node="node1", net="virtio=X,bridge=staff", status="running", **more):
    return {"vmid": vmid, "name": f"lab{vmid}", "node": node, "type": "qemu", "status": status, "template": False, "nets": {"data": {"net0": net}}, **more}


def guests(*rows):
    return {"guests": {"data": [*reads()["guests"]["data"], *rows]}}


def codes(w, *a, **k):
    return ask(w, *a, **k)[0]


# ---- what is allowed ----

@pytest.mark.parametrize("ask_for", [
    ("create", "vnet", "voice", dict(zone="office", tag=20)), ("create", "vnet", "web", dict(zone="lab")), ("create", "zone", "more", dict(type_="vlan")), ("create", "zone", "tun", dict(type_="vxlan")),
    ("create", "zone", "outer", dict(type_="qinq", tag=300)), ("create", "zone", "small", dict(type_="simple", nodes=["node1"])),
    ("create", "subnet", "lab-10.20.51.0-24", dict(vnet_="apps", cidr="10.20.51.0/24", gateway="10.20.51.1", snat=True)),
    ("create", "subnet", "office-10.20.61.0-24", dict(vnet_="staff", cidr="10.20.61.0/24", gateway="10.20.61.1")),
    ("change", "vnet", "staff", dict(alias="Staff, floor 2")), ("change", "vnet", "staff", dict(tag=11)), ("change", "zone", "office", dict(nodes=["node1"])), ("change", "zone", "office", dict(mtu=1400)),
    ("change", "subnet", "lab-10.20.50.0-24", dict(snat=True)), ("delete", "vnet", "staff", {}), ("delete", "subnet", "lab-10.20.50.0-24", {})], ids=lambda a: "-".join(a[:3]))
def test_ordinary_changes_pass(ask_for):
    op, kind, id_, more = ask_for
    got, no, _ = ask(world(base()), op, kind, id_, **more)
    assert got == [], no


# ---- names and numbers ----

def test_a_name_that_is_there():
    w = world(base())
    assert codes(w, "create", "zone", "office", type_="simple") == ["exists"]
    assert "exists" in codes(w, "create", "vnet", "Staff", zone="office", tag=30)
    assert codes(w, "create", "subnet", "lab-10.20.50.0-24", vnet_="apps", cidr="10.20.50.0/24")[0] == "exists"


@pytest.mark.parametrize("name", ["vmbr7", "eth0", "eno9", "bond3", "tap1", "lo", "all", "enxaa"])
def test_a_name_that_belongs_to_an_interface(name):
    assert codes(world(base()), "create", "vnet", name, zone="office", tag=30) == ["exists"]


def test_the_name_of_an_interface_of_one_node():
    rows = {"node2": [*rows_of(2), device("backnet", "bridge", bridge_ports="")]}
    assert codes(world(base(), rows=rows), "create", "vnet", "backnet", zone="office", tag=30) == ["exists"]


def test_a_name_that_waits_to_go():
    then = base()
    del then.vnets["staff"]
    assert "exists" in codes(world(base(), then), "create", "vnet", "staff", zone="lab")


def test_a_guest_waits_for_a_bridge_of_this_name():
    assert codes(world(base(), **guests(guest(net="virtio=X,bridge=voice"))), "create", "vnet", "voice", zone="office", tag=30) == ["exists"]


@pytest.mark.parametrize("name", ["eno4.20", "vmbr1.20", "vmbr1v20"])
def test_the_generated_name_is_an_interface(name):
    extra = card(name) if name == "vmbr1v20" else device(name, "vlan", active=0, autostart=0)
    got, no, _ = ask(world(base(), rows={"node3": [*rows_of(3), extra]}), "create", "vnet", "voice", zone="office", tag=20)
    assert got == ["tag_taken"] and "node3" in no[0]["text"]


def test_the_number_is_a_vlan_below_another_name():
    extra = {**device("storage20", "vlan"), "vlan-raw-device": "eno4", "vlan-id": "20"}
    assert codes(world(base(), rows={"node1": [*rows_of(1), extra]}), "create", "vnet", "voice", zone="office", tag=20) == ["tag_taken"]


def test_the_number_is_staged_only():
    after = [*rows_of(1), device("eno4.20", "vlan", active=0)]
    assert codes(world(base(), staged_rows={"node1": after}), "create", "vnet", "voice", zone="office", tag=20) == ["tag_taken"]


def test_management_on_a_vlan_of_the_card():
    """The case that cuts a node off: Proxmox would put eno1.5, with the node's address, below the VNet."""
    rows = everywhere(lambda r: [*(x for x in r if x["iface"] not in ("vmbr0", "bond0")), device("vmbr3", "bridge", bridge_ports="eno1"),
                                 device("eno1.5", "vlan", cidr=r[9]["cidr"], gateway="10.20.0.1")])
    w = world(Config([zone("office", bridge="vmbr3")]), rows=rows)
    assert codes(w, "create", "vnet", "mgmt", zone="office", tag=5) == ["tag_taken"] and codes(w, "create", "vnet", "other", zone="office", tag=6) == []


def test_two_zones_on_one_bridge():
    c = base()
    c.zones["second"] = zone("second")
    c.zones["outer"] = zone("outer", "qinq", tag=200)
    w = world(c)
    assert "tag_taken" in codes(w, "create", "vnet", "voice", zone="second", tag=10)
    assert "tag_taken" in codes(w, "create", "vnet", "voice", zone="second", tag=200)
    assert "tag_taken" in codes(w, "create", "zone", "third", type_="qinq", tag=10)
    assert codes(w, "create", "vnet", "voice", zone="second", tag=12) == []


def test_the_inner_number_of_a_qinq_zone():
    """Found by the walk: the second VNet would take the port of the first, and Proxmox takes it without a word."""
    w = world(Config([zone("outer", "qinq")], [vnet("red", "outer", 10)]))
    assert codes(w, "create", "vnet", "blue", zone="outer", tag=10) == ["tag_taken"] and codes(w, "create", "vnet", "blue", zone="outer", tag=11) == []


def test_two_zones_that_share_no_node():
    c = base()
    c.zones["office"]["nodes"], c.zones["second"] = "node1", zone("second", nodes="node2,node3")
    assert codes(world(c), "create", "vnet", "voice", zone="second", tag=10) == []


def test_a_number_that_still_runs_is_not_free():
    then = base()
    then.vnets["staff"]["tag"] = 11
    assert "tag_taken" in codes(world(base(), then), "create", "vnet", "voice", zone="office", tag=10)


def test_a_guest_has_the_number():
    w = world(base(), **guests(guest(net="virtio=X,bridge=vmbr1,tag=20")))
    assert codes(w, "create", "vnet", "voice", zone="office", tag=20) == ["tag_taken"]
    w = world(base(), rows=everywhere(aware), **guests(guest(net="virtio=X,bridge=vmbr1,tag=20")))
    assert codes(w, "create", "vnet", "voice", zone="office", tag=20) == []


def test_vlan_1_of_an_aware_bridge():
    assert codes(world(base(), rows=everywhere(aware)), "create", "vnet", "voice", zone="office", tag=1) == ["tag_taken"]


def test_the_guest_of_overvisor():
    more = guests(guest(net="virtio=X,bridge=vmbr1,tag=20", vmid=109))
    w = world(base(), rows=everywhere(aware), console_guest=109, **more)
    assert codes(w, "create", "vnet", "voice", zone="office", tag=20) == ["console_guest"]
    on_it = world(base(), console_guest=109, **guests(guest(vmid=109)))
    assert "console_guest" in codes(on_it, "change", "vnet", "staff", alias="x")
    assert "console_guest" in codes(on_it, "change", "zone", "office", mtu=1400)
    assert "console_guest" not in codes(on_it, "create", "vnet", "voice", zone="office", tag=20)


def test_the_same_vxlan_number():
    c = Config([zone("tun", "vxlan"), zone("tun2", "vxlan", nodes="node1")], [vnet("blue", "tun", 5000)])
    assert codes(world(c), "create", "vnet", "red", zone="tun2", tag=5000) == ["tag_taken"] and codes(world(c), "create", "vnet", "red", zone="tun2", tag=5001) == []


def test_names_too_long_for_linux():
    rows = everywhere(lambda r: [*r, device("backbone0", "bridge", bridge_ports="eno5"), card("enp129s0f0np0", 1), device("vmbr7", "bridge", bridge_ports="enp129s0f0np0")])
    w = world(Config([zone("office", bridge="vmbr7")]), rows=rows)
    assert codes(w, "create", "vnet", "voice", zone="office", tag=2000) == ["tag_taken"]
    assert codes(w, "create", "vnet", "voice", zone="office", tag=2) == []
    assert codes(world(Config([zone("office", bridge="backbone0")]), rows=rows), "create", "vnet", "voice", zone="office", tag=2000) == []


# ---- bridges ----

def test_no_such_bridge():
    w = world(base(), rows={"node2": [r for r in rows_of(2) if r["iface"] != "vmbr1"]})
    got, no, _ = ask(w, "create", "zone", "more", "vlan")
    assert got == ["no_bridge"] and "node2" in no[0]["text"]
    assert codes(w, "create", "zone", "more", "vlan", nodes=["node1", "node3"]) == []
    assert codes(world(base()), "create", "zone", "more", "vlan", nodes=["node1", "node9"]) == ["no_bridge"]
    assert codes(world(base()), "create", "zone", "more", "vlan", bridge="eno5") == ["no_bridge"]


def test_an_ovs_bridge():
    rows = everywhere(lambda r: changed(r, "vmbr1", type="OVSBridge", bridge_ports=None, ovs_ports="eno4"))
    assert "no_bridge" in codes(world(base(), rows=rows), "create", "zone", "more", "vlan")


@pytest.mark.parametrize("is_aware,protocol,want", [(True, "802.1ad", ["bridge_protocol"]), (True, "802.1q", ["bridge_protocol"]), (True, None, []), (False, "802.1ad", [])])
def test_the_protocol_of_the_bridge(is_aware, protocol, want):
    rows = everywhere(aware) if is_aware else None
    assert codes(world(base(), rows=rows), "create", "zone", "outer", "qinq", vlan_protocol=protocol) == want


def test_mtu():
    assert codes(world(base()), "create", "zone", "more", "vlan", mtu=9000) == ["mtu"]
    big = everywhere(lambda r: changed(changed(r, "vmbr1", mtu="9000"), "eno4", mtu="9000"))
    assert codes(world(base(), rows=big), "create", "zone", "more", "vlan", mtu=9000) == []
    assert codes(world(base()), "create", "zone", "tun", "vxlan", mtu=1450) == [] and codes(world(base()), "create", "zone", "tun", "vxlan", mtu=1500) == ["mtu"]
    assert codes(world(base()), "create", "zone", "free", "simple", mtu=9000) == []


# ---- addresses ----

@pytest.mark.parametrize("cidr,gateway,code", [
    ("10.20.0.0/24", "10.20.0.7", "address_pulls"), ("10.20.0.0/24", "10.20.0.22", "address_taken"), ("10.20.30.0/28", "10.20.30.9", "address_pulls"), ("10.20.9.0/25", "10.20.9.100", "address_taken"),
    ("10.20.8.0/24", "10.20.8.1", "address_pulls"), ("10.20.50.128/25", "10.20.50.129", "address_pulls"), ("10.0.0.0/8", "10.99.0.1", "address_pulls")])
def test_a_gateway_that_takes_traffic_away(cidr, gateway, code):
    assert code in codes(world(base()), "create", "subnet", "lab-x", vnet_="apps", cidr=cidr, gateway=gateway)


def test_a_subnet_without_an_address_on_the_nodes():
    assert codes(world(base()), "create", "subnet", "lab-x", vnet_="apps", cidr="10.20.0.0/24") == []
    assert codes(world(base()), "create", "subnet", "office-x", vnet_="staff", cidr="10.20.0.0/24", gateway="10.20.0.1") == []


def test_the_guards_are_not_told():
    w = world(base(), guards=(), guards_told=False)
    assert "address_pulls" in codes(w, "create", "subnet", "lab-x", vnet_="apps", cidr="10.20.61.0/24", gateway="10.20.61.1")
    assert codes(w, "create", "vnet", "voice", zone="office", tag=20) == []


def test_a_zone_that_comes_to_a_node_brings_its_address():
    c = base()
    c.zones["lab"]["nodes"] = "node1"
    rows = {"node2": [*rows_of(2), device("eno5", "eth", cidr="10.20.50.9/24")]}
    w = world(c, rows=rows)
    assert codes(w, "change", "zone", "lab", nodes=["node1", "node2"]) == ["address_pulls"] and codes(w, "change", "zone", "lab", nodes=["node1", "node3"]) == []


def test_the_storage_is_reached_over_a_vnet():
    w = world(base(), storage={"data": [{"storage": "nas", "type": "nfs", "server": "10.20.50.5", "content": "images"}]})
    for ask_for in (("change", "vnet", "apps", dict(alias="x")), ("delete", "subnet", "lab-10.20.50.0-24", {}), ("change", "zone", "lab", dict(mtu=1400))):
        assert "carries" in codes(w, *ask_for[:3], **ask_for[3])
    assert codes(w, "create", "vnet", "voice", zone="office", tag=20) == []


# ---- who uses it ----

def test_a_vnet_in_use():
    for status in ("running", "stopped"):
        assert codes(world(base(), **guests(guest(status=status))), "delete", "vnet", "staff") == ["in_use"]
    assert codes(world(base()), "delete", "vnet", "apps") == ["in_use"] and codes(world(base()), "delete", "zone", "office") == ["in_use"]


def test_a_zone_leaves_a_node_with_guests():
    w = world(base(), **guests(guest(node="node2")))
    assert codes(w, "change", "zone", "office", nodes=["node1"]) == ["in_use"] and codes(w, "change", "zone", "office", nodes=["node2"]) == []


@pytest.mark.parametrize("state", [
    fwuse.State(cluster=[{"source": "+sdn/staff-all", "type": "in"}]), fwuse.State(cluster=[{"iface": "staff"}]), fwuse.State(nodes={"node1": [{"dest": "+sdn/staff-gateway"}]}),
    fwuse.State(groups={"web": [{"source": "+sdn/staff-no-gateway"}]}), fwuse.State(ipsets={"all": [{"cidr": "+sdn/staff-all"}]}), fwuse.State(vnets={"staff": [{"action": "ACCEPT"}]})])
def test_the_firewall_names_the_vnet(state):
    assert codes(world(base(), firewall=state), "delete", "vnet", "staff") == ["in_use"]


def test_the_firewall_names_the_subnet_or_was_not_read():
    c = Config([zone("lab", "simple")], [vnet("apps", "lab")], [subnet("lab", "apps", "10.20.50.0/24")])
    state = fwuse.State(cluster=[{"source": "10.20.50.0/24"}])
    assert codes(world(c, firewall=state), "delete", "subnet", "lab-10.20.50.0-24") == ["in_use"]
    assert codes(world(c, firewall=fwuse.State(cluster=[{"source": "10.20.5.0/24"}])), "delete", "subnet", "lab-10.20.50.0-24") == []
    assert codes(world(c, firewall=fwuse.State(unread=["the rules of node1"])), "delete", "subnet", "lab-10.20.50.0-24") == ["partial"]


def test_vlan_aware_with_guests():
    w = world(base(), **guests(guest(net="virtio=X,bridge=staff,tag=5")))
    assert codes(w, "change", "vnet", "staff", vlanaware=True) == ["tagged_guests"] and codes(w, "change", "vnet", "staff", alias="x") == []
    assert codes(world(base()), "change", "vnet", "apps", vlanaware=True) == ["not_possible"]


# ---- what cannot be told ----

def test_not_everything_was_read():
    assert codes(world(base(), waiting={**dict.fromkeys(sdnguard.OTHERS, 0), "fabrics": None}), "create", "vnet", "voice", zone="office", tag=20) == ["partial"]
    w = world(base())
    w.nodes["node3"].nodes["node3"] = "timeout"
    del w.nodes["node3"]
    assert "partial" in codes(w, "create", "vnet", "voice", zone="office", tag=20)
    assert "partial" in codes(world(base(), corosync={"error": "x"}), "create", "vnet", "voice", zone="office", tag=20)


def test_a_node_is_offline_or_no_quorum():
    status = reads()["status"]["data"]
    off = {"data": [{**r, "online": 0} if r.get("name") == "node3" else r for r in status]}
    assert "node_offline" in codes(world(base(), status=off, states={"node1": True, "node2": True, "node3": False}), "create", "vnet", "voice", zone="office", tag=20)
    assert "no_quorum" in codes(world(base(), status={"data": [{**r, "quorate": 0} if r["type"] == "cluster" else r for r in status]}), "create", "vnet", "voice", zone="office", tag=20)


@pytest.mark.parametrize("more", [{"dedicated-vrf": 1}, {"fabric": "f1"}, {"something-new": "x"}, {"multicast-address": "239.1.1.1"}])
def test_a_setting_that_nobody_knows(more):
    c = Config([zone("tun", "vxlan", **more)], [vnet("blue", "tun", 5000)])
    w = world(c)
    assert codes(w, "change", "zone", "tun", mtu=1400) == ["read_only"] and codes(w, "change", "vnet", "blue", alias="x") == ["read_only"]


def test_settings_that_stay_as_they_are():
    c = Config([zone("lab", "simple", dhcp="dnsmasq", dns="d1", ipam="nb")], [vnet("apps", "lab")])
    w = world(c)
    assert codes(w, "change", "zone", "lab", mtu=1400) == [] and w.staged.zones["lab"].keeps == ["dhcp", "dns", "ipam"]


def test_a_zone_of_another_type():
    w = world(Config([zone("wan", "evpn")], [vnet("blue", "wan", 5000)]))
    assert codes(w, "change", "vnet", "blue", alias="x") == ["read_only"]
    assert codes(w, "create", "vnet", "red", zone="wan", tag=5001) == ["read_only"]


# ---- what is only said ----

def test_warnings():
    def said(*a, w=None, **k):
        return [r["code"] for r in ask(w or world(base()), *a, **k)[2]]
    assert said("create", "subnet", "lab-x", vnet_="apps", cidr="10.20.61.0/24", gateway="10.20.61.1") == ["forwarding"]
    assert said("create", "zone", "tun", "vxlan", peers=["10.20.0.21", "10.20.0.22"]) == ["not_a_peer"]
    on_it = world(base(), **guests(guest()))
    assert said("change", "vnet", "staff", w=on_it, tag=12) == ["guests", "console_guest_unknown"] and said("change", "vnet", "staff", w=on_it, alias="x") == [] and said("create", "vnet", "voice", w=on_it, zone="office", tag=20) == []
    on_it.faults = [("office", "node1"), ("lab", "node2")]
    assert said("create", "vnet", "voice", w=on_it, zone="office", tag=20) == ["zone_error"]


# ---- an apply ----

def then_of(change) -> tuple[Config, Config]:
    now, then = base(), base()
    change(then)
    return now, then


def add(kind, row):
    return lambda c: getattr(c, kind).update({row[{"zones": "zone", "vnets": "vnet", "subnets": "subnet"}[kind]]: row})


ALLOWED = {
    "vnet": add("vnets", vnet("voice", "office", 20)), "zone": add("zones", zone("tun", "vxlan")), "tag": lambda c: c.vnets["staff"].update(tag=12), "alias": lambda c: c.vnets["apps"].update(alias="Apps"),
    "goes": lambda c: c.vnets.pop("staff"), "nodes": lambda c: c.zones["office"].update(nodes="node1"), "subnet": add("subnets", subnet("lab", "apps", "10.20.61.0/24", "10.20.61.1", snat=1)),
    "all goes": lambda c: (c.vnets.clear(), c.zones.clear(), c.subnets.clear())}


@pytest.mark.parametrize("complete", [False, True])
@pytest.mark.parametrize("name", ALLOWED)
def test_ordinary_applies_pass(name, complete):
    now, then = then_of(ALLOWED[name])
    got, no, warn = apply(world(now, then), now, then, complete)
    assert got == [], no
    assert ("not_in_dry_run" in [r["code"] for r in warn]) == (name == "subnet" and not complete)


def beside(now, then):
    got, no, warn = apply(world(now, then), now, then, False)
    assert got == [], no
    return [r["text"] for r in warn if r["code"] == "not_in_dry_run"]


def test_what_the_dry_run_leaves_out_is_one_row_for_all_nodes_with_the_same_number_of_lines():
    """Three rows said the same, one for each node."""
    end = " that Proxmox's dry run does not show, because subnets wait."
    now, then = then_of(ALLOWED["subnet"])
    text, = beside(now, then)
    lines = text.split()[3]
    assert text == f"Applying also changes {lines} lines on each of node1, node2, node3{end}"
    # one more zone, on node1 only, with a subnet that waits: node1 has more lines than the others
    for c in (now, then):
        c.zones["solo"], c.vnets["alone"] = zone("solo", "simple", nodes="node1"), vnet("alone", "solo")
    c = subnet("solo", "alone", "10.20.62.0/24", "10.20.62.1")
    then.subnets[c["subnet"]] = c
    one, rest = beside(now, then)
    assert one.endswith(f" lines on node1{end}") and int(one.split()[3]) > int(lines) and rest == f"Applying also changes {lines} lines on each of node2, node3{end}"


REFUSED = {
    "tag": (lambda c: c.vnets.update(voice=vnet("voice", "office", 10)), "tag_taken"), "bridge": (add("zones", zone("more", bridge="vmbr8")), "no_bridge"),
    "address": (add("subnets", subnet("lab", "apps", "10.20.0.0/24", "10.20.0.7")), "address_pulls"), "evpn": (add("zones", zone("wan", "evpn")), "not_offered"),
    "in use": (lambda c: c.zones.pop("office"), "in_use"), "mtu": (lambda c: c.zones["office"].update(mtu=9000), "mtu"), "unknown": (lambda c: c.zones["lab"].update({"dedicated-vrf": 1}), "read_only"),
    "name": (add("vnets", vnet("eth5", "lab")), "exists")}


@pytest.mark.parametrize("name", REFUSED)
def test_what_somebody_else_staged_is_judged_too(name):
    change, code = REFUSED[name]
    now, then = then_of(change)
    assert code in apply(world(now, then), now, then)[0]


def test_an_evpn_zone_that_runs_refuses_each_apply():
    now, then = then_of(ALLOWED["vnet"])
    for c in (now, then):
        c.zones["wan"] = zone("wan", "evpn")
    w = world(now, then)
    assert apply(w, now, then)[0] == ["not_offered"] and sdnguard.not_offered(w, False) == []


def test_other_kinds_that_wait():
    now, then = then_of(ALLOWED["vnet"])
    w = world(now, then, waiting={**dict.fromkeys(sdnguard.OTHERS, 0), "controllers": 1})
    assert apply(w, now, then)[0] == ["not_offered"] and [r["code"] for r in sdnguard.not_offered(w, False)] == ["not_offered"]


def test_a_node_with_a_staged_network():
    now, then = then_of(ALLOWED["vnet"])
    w = world(now, then, staged_rows={"node2": [*rows_of(2), device("eno5.77", "vlan", active=0, cidr="10.20.77.9/24")]})
    assert "node_staged" in apply(w, now, then)[0]


def test_what_only_comes_up():
    now, then = then_of(ALLOWED["vnet"])
    down = [*rows_of(2), device("vmbr5", "bridge", active=0, bridge_ports="eno5")]
    assert [r["code"] for r in apply(world(now, then, rows={"node2": down}), now, then)[2]] == ["comes_up"]
    pulls = [*rows_of(2), device("eno5.9", "vlan", active=0, cidr="10.20.9.7/24")]
    assert apply(world(now, then, rows={"node2": pulls}), now, then)[0] != []


# ---- the dry run ----

LINE = "@@ -1,3 +1,4 @@\n #version:1\n \n auto {0}\n+\tpost-up /root/x\n"


@pytest.mark.parametrize("text", ["@@ -0,0 +1,2 @@\n+auto eth9\n+iface eth9\n", LINE.format("staff"), "nonsense", "@@ -1,9 +1,9 @@\n cut", 7, None, ""])
def test_a_dry_run_that_says_something_else(text):
    now, then = then_of(ALLOWED["vnet"])
    assert "not_understood" in apply(world(now, then), now, then, dry={"node2": text})[0]


@pytest.mark.parametrize("old,new", [("vmbr1v20", "vmbr1v21"), ("+\tbridge_fd 0\n", "+\tbridge_fd 1\n"), ("eno4.20", "eno1.20"), ("+auto voice", "+auto voices"), ("+iface voice", "-iface voice")])
def test_a_line_that_differs(old, new):
    from .sdn02lab import dry_run
    now, then = then_of(ALLOWED["vnet"])
    text = dry_run(now, then, "node2", rows_of(2))
    assert old in text and "not_understood" in apply(world(now, then), now, then, dry={"node2": text.replace(old, new)})[0]


def test_a_secret_line_is_not_shown():
    now, then = then_of(ALLOWED["vnet"])
    text = "@@ -0,0 +1,1 @@\n+\tpost-up curl -u admin:Pa55word --token=abcdef0123456789 https://x\n"
    got, no, _ = apply(world(now, then), now, then, dry={"node2": text})
    assert "not_understood" in got and "Pa55word" not in str(no)


def test_a_dry_run_that_was_not_read():
    now, then = then_of(ALLOWED["vnet"])
    w = world(now, then)
    assert "partial" in {r["code"] for r in sdnguard.staged(w, {})[0]}


# ---- the menus, the way back, the values ----

def test_menus():
    c = base()
    data = {"zones": [{"zone": z} for z in c.zones], "vnets": [{"vnet": "staff", "subnets": []}, {"vnet": "apps", "subnets": [{"cidr": "10.20.50.0/24"}]}]}
    got = sdnguard.with_edit(data, world(c), "abc", None)
    assert got["edit"] == {"can": True, "code": None, "why": None, "digest": "abc"}
    assert got["zones"][0]["edit"] == {"can": True, "code": None, "why": None, "delete": False, "delete_code": "in_use", "delete_why": "The VNet staff is in it."}
    assert got["vnets"][0]["edit"]["delete"] is True and got["vnets"][1]["edit"]["delete_why"] == "It has the subnet 10.20.50.0/24."
    assert got["vnets"][1]["subnets"][0]["edit"] == {"can": True, "code": None, "why": None, "delete": True, "delete_code": None, "delete_why": None} and got["vnets"][1]["subnets"][0]["id"] == "lab-10.20.50.0-24"
    data = {"zones": [{"zone": "office"}], "vnets": None}
    assert sdnguard.with_edit(data, world(c), "abc", ("off", "Off."))["zones"][0]["edit"] == {"can": False, "code": "off", "why": "Off.", "delete": False, "delete_code": "off", "delete_why": "Off."}
    assert sdnguard.with_edit({"zones": None, "vnets": None}, world(c), None, None)["edit"]["why"] == "SDN could not be read completely."


def test_the_way_back():
    now, then = then_of(lambda c: c.vnets["staff"].update(alias="Staff"))
    then.zones["office"]["nodes"] = now.zones["office"]["nodes"] = "node1"
    got = sdnguard.recovery(world(now, then))
    assert [x["node"] for x in got] == ["node1"]
    steps = got[0]["steps"]
    assert [s["command"] for s in steps] == ["cp /etc/network/interfaces.d/sdn /root/sdn.new-state", "nano /etc/network/interfaces.d/sdn", "ifreload -a", "ping -c 3 10.20.0.1", "pvecm status", None]
    assert steps[1]["lines"] == ["  iface staff", "+\talias Staff"]


def test_params_and_what_a_write_left():
    v = {"nodes": ["node1", "node2"], "mtu": None, "bridge": "vmbr1", "vlan_protocol": "802.1q"}
    assert sdnguard.params(v) == {"nodes": "node1,node2", "bridge": "vmbr1", "vlan-protocol": "802.1q"} and sdnguard.gone({**v, "mtu": 1400}, {**v, "nodes": None}) == ["mtu", "nodes"]
    now, then = then_of(lambda c: c.vnets["staff"].update(alias="Staff"))
    w = world(now, then)
    assert sdnguard.differs(w.staged, w.staged) == [] and sdnguard.differs(w.staged, w.running) == ["VNet staff: alias"]


def test_a_network_is_no_name():
    assert ipaddress.ip_network("10.20.9.0/24") in world(base()).any.guards


def test_migrations_and_other_nodes_are_said():
    w = world(base(), options={"data": {"migration": {"network": "10.20.50.0/24", "type": "secure"}}})
    got, _, warn = ask(w, "change", "vnet", "apps", alias="x")
    assert got == [] and "migration" in [r["code"] for r in warn]


def test_the_case_of_the_real_node():
    """The node's own vmbr8.30 with an address, a VLAN zone on vmbr8, a VNet with the tag 30. Proxmox took it, all tasks ended "OK", and the address was gone."""
    rows = {"node1": aware([*rows_of(1), device("vmbr8", "bridge", bridge_ports="eno5"), device("vmbr8.30", "vlan", cidr="10.33.0.1/24")], "vmbr8")}
    now = Config([zone("lab8", bridge="vmbr8", nodes="node1")])
    then = now.copy()
    then.vnets["net30"] = vnet("net30", "lab8", 30)
    assert codes(world(now, rows=rows), "create", "vnet", "net30", zone="lab8", tag=30) == ["tag_taken"]
    w = world(now, then, rows=rows)
    w.raw = {n: rows.get(n) or rows_of(int(n[-1])) for n in ALL}
    got, no, _ = apply(w, now, then)
    assert got == ["tag_taken"], no  # and the dry run itself is understood: it shows nothing of the address
    assert "+\tbridge_ports vmbr8.30" in sdnguard.recovery(w)[0]["steps"][1]["lines"]


def test_the_head_and_the_version_of_a_dry_run_are_no_difference():
    from app import sdnmodel

    from .sdn02lab import head
    assert head() != head() and not any(map(sdnmodel.differs, (None, "", head(), head() + "@@ -1,1 +1,1 @@\n-#version:7\n+#version:8\n")))
    assert sdnmodel.differs("x") and sdnmodel.differs(5) and sdnmodel.differs(head() + "@@ -1,1 +1,2 @@\n #version:7\n+auto x\n")
    now, then = then_of(lambda c: c.zones.update(more=zone("more")))  # a zone without VNets changes no file
    w = world(now, then)
    assert apply(w, now, then, dry=dict.fromkeys(ALL, head()))[0] == []
