# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01: app/netcarry.py: what an interface carries. A table of cases, and random networks (loops, missing members, two gateways, overlapping subnets, IPv6,
names instead of addresses) against a second, simple way to work it out. **A chip that is missing is the serious fault.**"""
import ipaddress
import random

import pytest

from app import netcarry
from app.netcarry import Iface

NODE = "node1"
V4 = "10.20.0.21"


def reads(**over):
    out = {"status": {"data": [{"type": "cluster", "name": "acme-lab"}, {"type": "node", "name": NODE, "ip": V4, "online": 1}]},
           "corosync": {"data": [{"node": NODE, "ring0_addr": V4}]}, "options": {"data": {}}, "storage": {"data": []}, "zones": {"data": []},
           "vnets": {"data": []}, "guests": {"data": []}}
    return out | {k: v if isinstance(v, dict) and ("error" in v or "data" in v) else {"data": v} for k, v in over.items()}


LAN = Iface("vmbr0", "bridge", addresses=[f"{V4}/24"], gateways=["10.20.0.1"], members=["eno1"])
SAN = Iface("bond0.30", "vlan", addresses=["10.20.30.21/24"], raw="bond0")
BASE = [Iface("eno1"), Iface("eno2", active=False), Iface("ens1f0"), Iface("ens1f1", active=False), Iface("bond0", "bond", members=["ens1f0", "ens1f1"]), LAN, SAN]


def chips(rows=BASE, endpoints=(), **over):
    return netcarry.carries(NODE, rows, reads(**over), endpoints)


def of(got, name, what):
    return [(c["detail"], c["how"], c["via"]) for c in got[name] if c["what"] == what]


def where(got, what, text=""):
    return {n for n, cs in got.items() if any(c["what"] == what and text in c["detail"] for c in cs)}


def nic(vmid, *nets, node=NODE, status="running", type_="qemu", error=None):
    return {"vmid": vmid, "node": node, "type": type_, "status": status,
            "nets": {"error": error} if error else {"data": {f"net{i}": v for i, v in enumerate(nets)}}}


def store(name="s1", type_="nfs", **kw):
    return {"storage": name, "type": type_, **kw}


# ---- management and corosync ----

def test_the_usual_node():
    got = chips(endpoints=[(V4, "here")])
    assert of(got, "vmbr0", "management") == [(V4, "address", []), (V4, "endpoint", []), ("10.20.0.1", "gateway", [])]
    assert of(got, "eno1", "management") == [(V4, "address", ["vmbr0"]), (V4, "endpoint", ["vmbr0"]), ("10.20.0.1", "gateway", ["vmbr0"])]
    assert of(got, "vmbr0", "corosync") == [(f"link 0, {V4}", "address", [])] and of(got, "vmbr0", "migration") == [(V4, "default", [])]
    assert got["eno2"] == got["ens1f0"] == got["ens1f1"] == [] and where(got, "unknown") == set()


def test_an_address_that_no_interface_has_is_unknown_everywhere():
    """It may have been put anywhere by a `post-up` line, also on an interface that seems to be free."""
    status = [{"type": "node", "name": NODE, "ip": "10.20.7.7"}]
    got = chips(status=status, corosync=[{"node": NODE, "ring0_addr": "10.20.7.8"}], options={"migration": {"network": "10.20.8.0/24"}})
    for what in ("management: ", "corosync link 0: ", "migration: "):
        assert where(got, "unknown", what) == set(got)


def test_a_name_instead_of_an_address():
    got = chips(corosync=[{"node": NODE, "ring0_addr": "node1.acme.example", "ring1_addr": "10.20.30.21"}])
    assert of(got, "bond0.30", "corosync") == [("link 1, 10.20.30.21", "address", [])]
    assert where(got, "unknown", "corosync link 0: its address is a name, node1.acme.example") == {"vmbr0", "eno1", "bond0.30", "bond0", "ens1f0", "ens1f1"}


@pytest.mark.parametrize("corosync, status, unknown", [
    ([], [{"type": "node", "name": NODE, "ip": V4}], False),  # a node of its own: no cluster
    ([], None, True), ([{"node": "node2", "ring0_addr": "10.20.0.22"}], None, True), ([{"node": NODE}], None, True)])
def test_no_link_of_this_node(corosync, status, unknown):
    got = chips(corosync=corosync, **({"status": status} if status else {}))
    assert bool(where(got, "unknown", "corosync")) is unknown


def test_an_address_from_dhcp():
    got = chips(rows=[Iface("eno1", dynamic=[4]), Iface("eno2")], storage=[store(server="10.20.5.5")])
    assert where(got, "unknown", "management: no interface has the address") == {"eno1", "eno2"}
    assert of(got, "eno1", "unknown")[-1] == ("storage s1: 10.20.5.5 may be behind this interface, whose address is assigned from outside", "dynamic", [])


# ---- storages: where an address leads ----

def test_storage_in_a_subnet_routed_and_backup():
    got = chips(storage=[store("nas", server="10.20.30.32"), store("outside", server="192.0.2.9"), store("backup1", "pbs", server="10.20.30.34"), store("local", "dir")])
    assert of(got, "bond0.30", "storage") == [("nas, 10.20.30.32", "subnet", [])] and of(got, "bond0.30", "backup") == [("backup1, 10.20.30.34", "subnet", [])]
    assert of(got, "vmbr0", "storage") == [("outside, 192.0.2.9", "routed", [])]
    assert of(got, "ens1f1", "storage") == [("nas, 10.20.30.32", "subnet", ["bond0.30", "bond0"])]  # down, and still in the bond
    assert where(got, "unknown") == set()


@pytest.mark.parametrize("row", [store(server="nas1.acme.example"), store("iscsi1", "iscsi", portal="portal1:3260"), store("c", "rbd", monhost="ceph1 ceph2"),
                                 store("c", "rbd"), store("c", "cephfs"), store("x", "somethingnew"), store("n", server=None), store("n", server=7)])
def test_a_storage_that_cannot_be_placed_is_unknown_on_every_interface_with_an_address(row):
    assert where(chips(storage=[row]), "unknown", f"storage {row['storage']}: ") == {"vmbr0", "eno1", "bond0.30", "bond0", "ens1f0", "ens1f1"}


@pytest.mark.parametrize("row", [store(server="10.20.30.32", disable=1), store(server="10.20.30.32", nodes="node2,node3"), store("d", "lvmthin"),
                                 store(server="127.0.0.1")])
def test_a_storage_that_is_not_used_over_the_network_here(row):
    got = chips(storage=[row])
    assert where(got, "storage") == where(got, "unknown") == set()


@pytest.mark.parametrize("value, want", [
    ("10.20.30.32:3260", ["10.20.30.32"]), ("[fd00::5]:3260", ["fd00::5"]), ("fd00::5", ["fd00::5"]), ("san1:3260", ["san1"]),
    ("10.20.0.1 10.20.0.2,10.20.0.3;10.20.0.4", ["10.20.0.1", "10.20.0.2", "10.20.0.3", "10.20.0.4"]),
    ("[v2:10.20.0.1:3300/0,v1:10.20.0.1:6789/0]", ["10.20.0.1"]), ("[v2:[fd00::1]:3300/0]", ["fd00::1"]), ("", []), (None, [])])
def test_the_hosts_of_a_storage(value, want):
    assert netcarry.servers(value) == want


def test_overlapping_subnets_go_where_the_kernel_sends_them():
    wide, narrow = Iface("eno1", addresses=["10.20.0.21/16"], gateways=["10.20.0.1"]), Iface("eno2", addresses=["10.20.30.21/24"])
    s = [store(server="10.20.30.32")]
    assert where(chips(rows=[wide, narrow], storage=s), "storage") == {"eno2"}
    narrow.active = False  # without a link its route is gone, and the wider one is used; when the link is back, the narrow one again
    assert where(chips(rows=[wide, narrow], storage=s), "storage") == {"eno1", "eno2"}


def test_two_gateways_and_none():
    a, b, c = Iface("eno1", addresses=[f"{V4}/24"], gateways=["10.20.0.1"]), Iface("eno2", addresses=["10.21.0.21/24"], gateways=["10.21.0.1"]), Iface("eno3")
    s = [store(server="192.0.2.9")]
    assert where(chips(rows=[a, b, c], storage=s), "storage") == {"eno1", "eno2"}
    a.gateways = b.gateways = []
    got = chips(rows=[a, b, c], storage=s)
    assert where(got, "storage") == set() and where(got, "unknown", "no interface leads to 192.0.2.9") == {"eno1", "eno2"}


def test_ipv6():
    rows = [Iface("eno1", addresses=[f"{V4}/24", "fd00::21/64"], gateways=["10.20.0.1", "fd00::1"]), Iface("eno2", addresses=["fd00:30::21/64"])]
    got = chips(rows=rows, storage=[store("a", server="fd00:30::9"), store("b", server="2001:db8::9")], corosync=[{"node": NODE, "ring0_addr": "FD00:0030::21"}])
    assert of(got, "eno2", "storage") == [("a, fd00:30::9", "subnet", [])] and of(got, "eno1", "storage") == [("b, 2001:db8::9", "routed", [])]
    assert where(got, "corosync") == {"eno2"}


# ---- migration ----

@pytest.mark.parametrize("value", [{"network": "10.20.30.0/24", "type": "secure"}, "type=insecure,network=10.20.30.0/24", "secure,network=10.20.30.21/24"])
def test_a_migration_network(value):
    got = chips(options={"migration": value})
    assert where(got, "migration") == {"bond0.30", "bond0", "ens1f0", "ens1f1"}


def test_a_network_for_replication():
    got = chips(options={"migration": "secure", "replication": {"network": "10.20.30.0/24"}})
    assert of(got, "bond0.30", "migration") == [("replication, 10.20.30.0/24", "address", [])] and of(got, "vmbr0", "migration") == [(V4, "default", [])]


# ---- guests and SDN ----

def test_guests_are_counted_by_bridge_and_vlan():
    got = chips(guests=[nic(101, "virtio=A,bridge=vmbr0", "virtio=B,bridge=vmbr0"), nic(102, "virtio=C,bridge=vmbr0,tag=20", status="stopped"),
                        nic(103, "name=eth0,bridge=vmbr0,tag=20", type_="lxc"), nic(104, "virtio=D,bridge=vmbr0", node="node2")])
    assert of(got, "vmbr0", "guests") == [("1 guest, 1 running", "config", []), ("VLAN 20: 2 guests, 1 running", "config", [])]
    assert of(got, "eno1", "guests")[0] == ("1 guest, 1 running", "config", ["vmbr0"])


@pytest.mark.parametrize("guest, text", [(nic(101, error="timeout"), "the network cards of 1 guest could not be read (no answer in time)"),
                                         (nic(101, "virtio=A,bridge=vmbr9"), "1 guest, 1 running on vmbr9, which this node does not list"),
                                         ({**nic(101), "nets": {"data": {"net0": 5}}}, "could not be read (an error from Proxmox)"),
                                         ({k: v for k, v in nic(101).items() if k != "nets"}, "could not be read (no answer)")])
def test_guests_that_cannot_be_placed_are_unknown_on_the_bridges(guest, text):
    """On the bridges, and on what belongs to nothing: a bridge that Proxmox does not list may be over it. bond0.30 is such a VLAN."""
    assert where(chips(guests=[guest]), "unknown", text) == {"vmbr0", "eno1", "eno2", "bond0.30", "bond0", "ens1f0", "ens1f1"}


def test_a_vm_without_a_bridge_goes_out_as_the_node():
    assert "vmbr0" in where(chips(guests=[nic(101, "virtio=A")]), "unknown", "net0 of 101 has no bridge")
    assert where(chips(guests=[nic(101, "name=eth0", type_="lxc")]), "unknown") == set()


def zone(name="office", type_="vlan", **kw):
    return {"zone": name, "type": type_, **kw}


def test_a_vnet_hands_its_guests_to_the_bridge_of_its_zone():
    vnets = [{"vnet": "staff", "zone": "office"}]
    guests = [nic(101, "virtio=A,bridge=staff")]
    for rows in (BASE, [*BASE, Iface("staff", "vnet")]):  # also when Proxmox does not list what SDN generates
        got = chips(rows=rows, zones=[zone(bridge="vmbr0")], vnets=vnets, guests=guests)
        assert {"vmbr0", "eno1"} <= where(got, "guests") and where(got, "sdn", "zone office") >= {"vmbr0", "eno1"} and where(got, "unknown") == set()
    assert where(chips(zones=[zone(bridge="vmbr0", nodes="node2")]), "sdn") == set()


def test_sdn_objects_that_are_not_applied():
    """With `pending` the running value is beside `pending`, which holds the new one; a new object has only that."""
    rows = [*BASE, Iface("vmbr1", "bridge", members=["eno2"])]
    got = chips(rows=rows, zones=[zone("a", state="new", pending={"bridge": "vmbr1"}), zone("b", state="changed", bridge="vmbr0", pending={"bridge": "vmbr1"}),
                                  zone("c", state="deleted", bridge="vmbr0", pending={"bridge": "deleted"})])
    assert of(got, "vmbr0", "sdn") == [("zone b", "config", []), ("zone c", "config", [])]
    assert of(got, "vmbr1", "sdn") == [("zone a", "staged", []), ("zone b", "staged", [])]


def test_vxlan_goes_to_its_peers():
    got = chips(zones=[zone("v", "vxlan", peers=f"{V4},10.20.30.22")])
    assert of(got, "bond0.30", "sdn") == [("zone v, 10.20.30.22", "subnet", [])] and where(got, "unknown") == set()


@pytest.mark.parametrize("z", [zone("e", "evpn", controller="c1"), zone("v", "vxlan"), zone("v", "vxlan", peers="node2"), zone("w", None), zone("f", "faucet")])
def test_a_zone_that_cannot_be_placed(z):
    assert where(chips(zones=[z]), "unknown", "SDN: ") >= {"vmbr0", "eno1", "bond0.30", "bond0", "ens1f0"}


@pytest.mark.parametrize("over", [dict(zones=[zone("a", bridge="vmbr9")]), dict(zones=[zone("a")]),
                                  dict(rows=[*BASE, Iface("lost1", "vnet")]), dict(rows=[*BASE, Iface("lost1", "vnet")], vnets=[{"vnet": "lost1", "zone": "gone"}])])
def test_sdn_that_names_something_which_is_not_listed(over):
    assert where(chips(**over), "unknown", "SDN: ") >= {"vmbr0", "eno1"}


def test_a_fabric_makes_every_interface_uncertain():
    got = chips(rows=[*BASE, Iface("dummy_f1", "fabric")])
    assert where(got, "unknown", "fabric dummy_f1") == set(got) and where(got, "sdn") == {"dummy_f1"}


# ---- handing down ----

@pytest.mark.parametrize("rows, chain", [
    ([Iface("vmbr0", "bridge", members=["eno1.20"]), Iface("eno1")], {"eno1": ["vmbr0", "eno1.20"]}),  # a port without a paragraph
    ([Iface("vmbr0", "bridge", members=["enx001122334455"]), Iface("eno1", altnames=["enx001122334455"])], {"eno1": ["vmbr0"]}),
    ([Iface("vmbr0", "bridge", members=["eno1.20"]), Iface("eno1.20", "vlan", raw="eno1"), Iface("eno1")], {"eno1.20": ["vmbr0"], "eno1": ["vmbr0", "eno1.20"]}),
    ([Iface("vmbr0", "OVSBridge", members=["bond0", "mgmt"]), Iface("bond0", "OVSBond", members=["eno1"]), Iface("mgmt", "OVSIntPort", raw="vmbr0"), Iface("eno1")],
     {"bond0": ["vmbr0"], "eno1": ["vmbr0", "bond0"]}),
    ([Iface("vmbr0", "bridge", members=["vmbr1"]), Iface("vmbr1", "bridge", members=["vmbr0", "eno1"]), Iface("eno1")], {"vmbr1": ["vmbr0"], "eno1": ["vmbr0", "vmbr1"]})])
def test_what_a_bridge_carries_its_ports_carry(rows, chain):
    got = chips(rows=rows, guests=[nic(101, "virtio=A,bridge=vmbr0")])
    assert {n: of(got, n, "guests")[0][2] for n in where(got, "guests") - {"vmbr0"}} == chain


def test_the_node_itself_on_an_ovs_port():
    rows = [Iface("vmbr0", "OVSBridge", members=["eno1", "mgmt"]), Iface("mgmt", "OVSIntPort", raw="vmbr0", addresses=[f"{V4}/24"]), Iface("eno1", "OVSPort")]
    assert where(chips(rows=rows), "management", V4) == {"mgmt", "vmbr0", "eno1"}


def test_an_alias_is_its_card():
    assert where(chips(rows=[Iface("eno1"), Iface("eno1:0", "alias", addresses=[f"{V4}/24"])]), "management") == {"eno1", "eno1:0"}


def test_a_vlan_whose_raw_device_is_not_named():
    """It may run on a bond too, not only on a card that belongs to nothing (review)."""
    got = chips(rows=[*BASE, Iface("vlan40", "vlan")])
    assert where(got, "unknown", "vlan40") == set(got)


@pytest.mark.parametrize("bad", [Iface("vmbr1", "bridge", members=["eno9"]), Iface("eno9.40", "vlan", raw="eno9")])
def test_a_member_that_is_not_listed(bad):
    """It may be another name of a card that belongs to nothing, or an interface from another file, over a bond or a VLAN that belongs to nothing."""
    got = chips(rows=[*BASE, bad])
    assert where(got, "unknown", bad.name) == {bad.name, "eno2", "bond0.30", "bond0", "ens1f0", "ens1f1"}


def test_an_interface_of_an_unknown_type_that_carries_something():
    got = chips(rows=[Iface("wg0", "unknown", addresses=["10.99.0.1/24"]), LAN, Iface("eno1")], storage=[store(server="10.99.0.2")])
    assert where(got, "storage") == {"wg0"} and where(got, "unknown", "what wg0 runs on") == {"wg0", "vmbr0", "eno1"}


# ---- random networks, and the same worked out in a second, simple way ----

def random_net(r):
    names = [f"eno{i}" for i in range(r.randint(1, 4))] + [f"bond{i}" for i in range(r.randint(0, 2))] + [f"vmbr{i}" for i in range(r.randint(1, 3))]
    names += [f"{r.choice(names)}.{t}" for t in r.sample(range(10, 40), r.randint(0, 3))]
    out = []
    for n in dict.fromkeys(names):
        kind = "vlan" if "." in n else {"e": "eth", "b": "bond", "v": "bridge"}[n[0]]
        i = Iface(n, kind, active=r.random() > .15)
        if kind in ("bond", "bridge"):
            i.members = r.sample([*names, "gone0"], r.randint(0, min(3, len(names))))  # loops, itself, and one that is not there
        if kind == "vlan":
            i.raw = r.choice([n.rpartition(".")[0], r.choice(names), "gone1"])
        if r.random() < .6:
            i.addresses.append(f"10.{r.randint(20, 21)}.{r.randint(0, 2)}.{r.randint(1, 9)}/{r.choice([8, 16, 24, 32])}")
        if r.random() < .3:
            i.addresses.append(f"fd00:{r.randint(0, 2)}::{r.randint(1, 9)}/{r.choice([16, 64, 128])}")
        if r.random() < .25:
            i.gateways = [r.choice(["10.20.0.250", "fd00::250"])]
        if r.random() < .08:
            i.dynamic = [r.choice([4, 6])]
        out.append(i)
    return out


def some_host(r):
    return r.choice([f"10.{r.randint(20, 21)}.{r.randint(0, 2)}.{r.randint(1, 9)}", f"fd00:{r.randint(0, 2)}::{r.randint(1, 9)}", "192.0.2.7", "2001:db8::7", "nas1", None])


def simple_ways(rows, ip):
    """The interfaces a packet to `ip` may leave through, by looking at every interface once per prefix length."""
    out = set()
    for bits in range(128, -1, -1):
        level = [i for i in rows for a in i.addresses if ipaddress.ip_interface(a).network.prefixlen == bits and ip in ipaddress.ip_interface(a).network]
        out |= {i.name for i in level}
        if any(i.active for i in level):
            return out
    return out | {i.name for i in rows for g in i.gateways if ipaddress.ip_address(g).version == ip.version}


def simple_closure(rows, start):
    """Everything below `start`, by repeating "a member or raw device of one of them" until nothing is added."""
    found, by = set(start), {i.name for i in rows}
    while True:
        more = {m for i in rows if i.name in found for m in [*(i.members if i.type != "vlan" else []), i.raw] if m in by} - found
        if not more:
            return found
        found |= more


@pytest.mark.parametrize("seed", range(30))
def test_random_networks(seed):
    r = random.Random(f"net01 carry {seed}")
    for _ in range(60):
        rows = random_net(r)
        host, own, link = some_host(r), some_host(r), some_host(r)
        guests = [nic(100 + i, f"virtio=A,bridge=vmbr{r.randint(0, 3)}") for i in range(r.randint(0, 3))]
        got = netcarry.carries(NODE, rows, reads(
            storage=[store(server=host)], status=[{"type": "cluster"}, {"type": "node", "name": NODE, "ip": own}],
            corosync=[{"node": NODE, "ring0_addr": link}], guests=guests))
        by = {i.name: i for i in rows}
        speaking = {i.name for i in rows if i.addresses or i.gateways or i.dynamic} or set(by)

        def address(x):
            return ipaddress.ip_address(x) if x and x != "nas1" else None

        # storage
        ip = address(host)
        serving = {i.name for i in rows for a in i.addresses if ip and ipaddress.ip_interface(a).ip == ip}  # this node is the storage's server
        want = simple_closure(rows, simple_ways(rows, ip) | serving) if ip else set()
        assert where(got, "storage", "s1") == want, (host, rows)
        if not want:
            sure = {i.name for i in rows if ip and ip.version in i.dynamic} or speaking
            assert where(got, "unknown", "storage s1") == simple_closure(rows, sure), (host, rows)
        # the node's own address, and corosync's
        for what, text, x in (("management", str(address(own)), address(own)), ("corosync", "link 0", address(link))):
            has = {i.name for i in rows for a in i.addresses if x and ipaddress.ip_interface(a).ip == x}
            assert where(got, what, text) >= simple_closure(rows, has) if has else where(got, "unknown", what) >= speaking, (what, x, rows)
            if has:
                assert where(got, what, text) - simple_closure(rows, has) <= where(got, "management", "250")
        # guests
        for b in {v.split("bridge=")[1] for g in guests for v in g["nets"]["data"].values()}:
            if b in by:
                assert where(got, "guests") >= simple_closure(rows, {b})
            else:
                assert where(got, "unknown", f"on {b}") >= {i.name for i in rows if i.type == "bridge"}
        # a member that is not there
        for i in rows:
            if {"gone0", "gone1"} & {*i.members, i.raw}:
                assert i.name in where(got, "unknown", "does not list")
        # `via` is a real way down
        for n, cs in got.items():
            for c in cs:
                for above, below in zip(c["via"], [*c["via"][1:], n]):
                    assert below in [*by[above].members, by[above].raw], (n, c, rows)
