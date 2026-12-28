# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2, the second independent look at the API. Every finding is repaired, so no test has the
mark of an expected failure any more. The tests at the end never had one: they say what was tried, and holds."""
import httpx
import pytest

from app import netguard, netstate

from .net02lab import ask, card, changed, changes, device, facts, net, rows_of
from .test_net02_review import guest, on_top
from .test_net02_write import ENDPOINTS, VL, VLAN, codes, lab, make_lab  # noqa: F401  (fixtures)

ADMINS = net("10.20.9.0/24")


def applied(running, staged, **more):
    """What the guard says to an apply: (the refusals' codes, the refusals, the warnings)"""
    no, warn = netguard.staged(facts(running=running, staged=staged, **more), changes(running, staged))
    return {r["code"] for r in no}, no, warn


# ---- 1: what an apply only brings up ----

WAITS = {"the storage": {"cidr": "10.20.30.6/28"}, "the other nodes and corosync": {"cidr": "10.20.0.99/25"}, "a second default gateway": {"cidr": "10.20.77.9/24", "gateway": "10.20.77.1"}}


@pytest.mark.parametrize("what", WAITS)
def test_what_comes_up_with_an_apply_takes_the_way(what):
    base = on_top(device("eno5.50", "vlan", active=0, **WAITS[what]))
    f = facts(running=base)
    assert "carries" in ask(f, "change", "eno5.50", comment="x")[0], "the guard knows what it is as soon as somebody asks for it"
    got, _, warn = applied(base, changed(base, "vmbr1", mtu=1400))
    assert "comes_up" in {r["code"] for r in warn}
    assert got == {"carries"}


# ---- 2: the VLAN of Overvisor's own guest ----

TAGGED = {"guests": guest("virtio=A,bridge=vmbr1,tag=30"), "console_guest": 101}


def test_a_vlan_with_the_number_of_overvisors_own_guest():
    assert "console_guest" in ask(facts(**TAGGED), "create", "eno4.30", "vlan", raw_device="eno4", id=30)[0]


def test_applying_a_vlan_with_the_number_of_overvisors_own_guest():
    base = rows_of(1)
    assert "console_guest" in applied(base, [*base, device("eno4.30", "vlan", active=0)], **TAGGED)[0]


# ---- a plain cluster: eno1 in vmbr0 (management), eno2 corosync, eno3 storage, eno4 and eno5 spare ----

def plain(n):
    def at(name, cidr):
        ip, _, bits = cidr.partition("/")
        return card(name, 1, autostart=1, cidr=cidr, address=ip, netmask=bits, method="static")
    return [card("eno1", 1), at("eno2", f"10.20.10.{20 + n}/24"), at("eno3", f"10.20.30.{20 + n}/24"), card("eno4"), card("eno5"),
            device("vmbr0", "bridge", cidr=f"10.20.0.{20 + n}/24", gateway="10.20.0.1", bridge_ports="eno1", bridge_vlan_aware=1, bridge_vids="2-4094")]


@pytest.fixture
def office(lab):  # noqa: F811
    """The lab as that cluster. A card that a VLAN, bridge or bond has used stays up when that is gone, as Linux does it."""
    px = lab.px
    px.reads["corosync"]["data"] = [{"node": f"node{i}", "name": f"node{i}", "ring0_addr": f"10.20.10.{20 + i}"} for i in (1, 2, 3)]
    px.reads["guests"]["data"][0]["nets"]["data"]["net0"] = "virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=20"
    for i in (1, 2, 3):
        px.running[f"node{i}"] = px.staged[f"node{i}"] = plain(i)
    up = {n: {r["iface"] for r in rows if r.get("active")} for n, rows in px.running.items()}

    def loaded():
        method, path, _ = px.writes[-1]
        if method != "PUT" or not path.endswith("/network"):
            return
        node = path.split("/")[2]
        rows = px.running[node]
        on = up[node] | {r["iface"] for r in rows if r.get("autostart")}
        for r in rows:
            if r["iface"] in on:
                on |= {*(r.get("bridge_ports") or "").split(), *(r.get("slaves") or "").split(), r.get("vlan-raw-device")}
        up[node] = on & {r["iface"] for r in rows}
        px.running[node] = px.staged[node] = [{**{k: v for k, v in r.items() if k != "active"}, **({"active": 1} if r["iface"] in up[node] else {})} for r in rows]
    px.after = loaded
    return lab


def put_in_force(lab, node="node1"):  # noqa: F811
    r = lab.apply(node)
    assert r.status_code == 200, r.json()["detail"]
    assert lab.until("applied", "failed", "no_answer")["state"] == "applied"
    lab.sign_in()


def make(lab, type_, iface=None, node="node1", **values):  # noqa: F811
    r = lab.send("POST", f"/{node}/interfaces", {"digest": lab.digest(node), "type": type_, "iface": iface, "values": {"autostart": True, **values}})
    assert r.status_code == 200, r.json()["detail"]


def edit(lab, iface, node="node1", **values):  # noqa: F811
    old = netguard.values_of(next(r for r in map(netstate.netdiff.plain, lab.px.staged[node]) if r["iface"] == iface))
    r = lab.send("PUT", f"/{node}/interfaces/{iface}", {"digest": lab.digest(node), "values": {**old, **values}})
    assert r.status_code == 200, r.json()["detail"]


def drop(lab, iface, node="node1"):  # noqa: F811
    r = lab.send("DELETE", f"/{node}/interfaces/{iface}", {"digest": lab.digest(node)})
    assert r.status_code == 200, r.json()["detail"]


AWARE = {"ports": ["eno4"], "vlan_aware": True}


# ---- 3: a card that was used once ----

@pytest.mark.parametrize("again", ["vlan", "bridge", "bond", "mtu"])
def test_a_card_can_be_used_again_after_all_of_it_was_taken_away(office, again):
    make(office, "vlan", raw_device="eno4", id=40)
    put_in_force(office)
    drop(office, "eno4.40")
    put_in_force(office)
    {"vlan": lambda: make(office, "vlan", raw_device="eno4", id=41), "bridge": lambda: make(office, "bridge", "vmbr1", ports=["eno4"], vlan_aware=False),
     "bond": lambda: make(office, "bond", "bond0", slaves=["eno4", "eno5"], mode="802.3ad"), "mtu": lambda: edit(office, "eno4", mtu=9000)}[again]()


# ---- 4: a difference that fits two bridges ----

@pytest.mark.parametrize("values", [{"mtu": 1500}, {"comment": "lab"}])
def test_a_value_can_be_taken_out_of_one_of_two_bridges(office, values):
    make(office, "bridge", "vmbr1", **AWARE, **values)
    put_in_force(office)
    edit(office, "vmbr1", **dict.fromkeys(values))
    put_in_force(office)


# ---- 5: the migration network was set first ----

def test_a_node_gets_its_leg_in_the_migration_network_that_is_set_already(office):
    office.px.reads["options"]["data"] = {"migration": {"type": "secure", "network": "10.20.40.0/24"}}
    make(office, "vlan", raw_device="eno4", id=40, cidr="10.20.40.21/24")


# ---- 6: clusters.json does not say where the admins are ----

def test_without_admin_sources_an_address_is_not_taken_away_silently():
    f = facts(running=on_top(device("eno6.50", "vlan", cidr="10.20.9.21/24")))
    f.guards_told = False
    _, no, warn = ask(f, "delete", "eno6.50")
    assert no or warn


# ---- 7: a route that stands in the paragraph of another interface ----

def test_a_route_in_another_paragraph():
    rows = changed(on_top(device("eno5.40", "vlan", cidr="10.20.40.21/24")), "vmbr0", options=["post-up ip route add 10.20.70.0/24 via 10.20.40.1"])
    f = facts(running=rows, storage={"data": [{"storage": "nas", "type": "nfs", "server": "10.20.70.5"}]})
    assert "carries" in ask(f, "delete", "eno5.40")[0]


# ---- 8: an `auto` line of something that is not listed ----

def test_an_auto_line_of_an_interface_that_proxmox_does_not_list():
    base = rows_of(1)
    after = changed(base, "eno5", mtu=1400)
    text = changes(base, after) + "@@ -90,3 +90,2 @@\n \n-auto vmbr9\n \n"  # vmbr9 stands in a file of interfaces.d
    f = facts(running=base, staged=after)
    f.nodes["node1"] = netstate.understand({"data": after, "changes": text})
    assert "not_understood" in {r["code"] for r in netguard.staged(f, text)[0]}


# ---- 9: small ----

def test_check_and_apply_say_the_same_about_a_vlan_on_a_new_port():
    base = rows_of(1)
    port = [*base, device("vmbr7", "bridge", active=0, bridge_ports="eno5")]
    check = ask(facts(running=base, staged=port), "create", "eno5.30", "vlan", raw_device="eno5", id=30)[0]
    assert bool(check) is bool(applied(base, [*port, device("eno5.30", "vlan", active=0)])[0])


def test_the_address_of_a_container_is_taken():
    there = {"data": [{"vmid": 101, "name": "web01", "node": "node1", "type": "lxc", "status": "running", "nets": {"data": {"net0": "name=eth0,bridge=vmbr1,ip=10.20.40.21/24"}}}]}
    assert "address_taken" in ask(facts(guests=there), "create", "eno5.40", "vlan", cidr="10.20.40.21/24")[0]


# ---- tried, and it holds ----

def test_a_vlan_a_bond_and_a_bridge_on_a_plain_node_and_all_of_it_away(office):
    make(office, "bond", "bond0", slaves=["eno4", "eno5"], mode="802.3ad", hash="layer2+3")
    put_in_force(office)
    make(office, "bridge", "vmbr1", ports=["bond0"], vlan_aware=True)
    make(office, "vlan", raw_device="vmbr1", id=40, cidr="10.20.40.21/24")
    put_in_force(office)
    for iface in ("eno4", "eno5", "bond0", "vmbr1"):  # from the card upwards
        edit(office, iface, mtu=9000)
    put_in_force(office)
    for iface in ("vmbr1.40", "vmbr1", "bond0"):
        drop(office, iface)
        put_in_force(office)
    assert {r["iface"] for r in office.px.running["node1"]} == {r["iface"] for r in plain(1)}


def test_a_migration_network_on_all_nodes_and_away_again(office):
    for i in (1, 2, 3):
        make(office, "vlan", node=f"node{i}", raw_device="eno4", id=40, cidr=f"10.20.40.{20 + i}/24")
        put_in_force(office, f"node{i}")
    options = office.px.reads["options"]
    options["data"] = {"migration": {"type": "secure", "network": "10.20.40.0/24"}}
    for iface in ("eno4", "eno4.40"):
        edit(office, iface, mtu=9000)
    put_in_force(office)
    r = office.send("DELETE", "/node1/interfaces/eno4.40", {"digest": office.digest("node1")})
    assert codes(r) == {"carries"} and "migration" in r.json()["detail"]  # first the datacenter's option
    options["data"] = {}
    for i in (1, 2, 3):
        drop(office, "eno4.40", f"node{i}")
        put_in_force(office, f"node{i}")


def test_what_carries_the_node_stays_refused_on_a_plain_node(office):
    for iface in ("eno1", "eno2", "eno3", "vmbr0"):
        r = office.send("DELETE" if iface == "vmbr0" else "PUT", f"/node1/interfaces/{iface}", {"digest": office.digest("node1"), **(
            {} if iface == "vmbr0" else {"values": {"mtu": 9000, "autostart": True, "comment": None}})})
        assert "carries" in codes(r), iface


def test_ending_the_watch_of_a_node_that_only_overvisor_does_not_reach(lab, monkeypatch):  # noqa: F811
    """The other nodes reach node3, only its own address does not answer: ending the watch frees the other nodes at once. That is intended."""
    real, dead = type(lab.px).__call__, []

    def call(self, request):
        if dead and request.url.host == ENDPOINTS[2].split("/")[2].split(":")[0]:
            raise httpx.ConnectTimeout("gone", request=request)
        return real(self, request)
    monkeypatch.setattr(type(lab.px), "__call__", call)
    assert lab.create().status_code == 200
    lab.px.after = lambda: dead.append(1) if lab.px.writes[-1][1].endswith("/network") else None
    assert lab.apply().status_code == 200
    assert "by its own address" in lab.until("no_answer")["detail"]
    lab.sign_in()
    assert lab.create("node1", values=VL).json()["error"] == "busy"
    assert lab.send("POST", "/watch/end", {"confirm": "node3"}).status_code == 200
    assert lab.create("node1", values=VL).status_code == 200
