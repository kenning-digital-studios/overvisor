# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2, the second fix round. The findings of the second look have their tests in test_net02_look2.py; here is what goes
further. The random walk is in test_net02_walk.py."""
import pytest

from app import netdiff, netguard, netstate

from .net02lab import card, changed, changes, device, facts, net, rows_of
from .test_net02_fix1 import asked, other
from .test_net02_look2 import applied, drop, edit, make, office, plain, put_in_force  # noqa: F401  (fixtures)
from .test_net02_review import guest, on_top
from .test_net02_write import codes, lab, make_lab  # noqa: F401  (fixtures)

ADMINS = net("10.20.9.0/24")


def store(server="10.20.30.5", **more):
    return {"data": [{"storage": "nas", "type": "nfs", "server": server, **more}]}


# ---- `active` is a hint ----

def test_the_digest_leaves_out_what_changes_by_itself():
    rows = rows_of(1)
    same = netstate.digest(rows, None)
    for more in ({"active": 1}, {"active": 0}, {"exists": 0}, {"altnames": ["enp9s0"]}):
        assert netstate.digest(changed(rows, "eno5", **more), None) == same, more
    assert netstate.digest([{k: v for k, v in r.items() if k not in ("active", "exists")} for r in rows], None) == same
    assert netstate.digest(changed(rows, "eno5", autostart=1), None) != same


def test_a_card_that_goes_down_meanwhile_is_no_conflict(lab):  # noqa: F811
    d = lab.digest()
    lab.px.running["node3"] = lab.px.staged["node3"] = changed(rows_of(3), "eno5", active=1, altnames=["enp9s0"])
    r = lab.send("POST", "/node3/check", {"digest": d, "op": "change", "iface": "vmbr1", "values": {
        "mtu": 1400, "autostart": True, "comment": None, "cidr": None, "cidr6": None, "ports": ["eno4"], "vlan_aware": False, "vids": None}})
    assert r.status_code == 200 and r.json()["ok"], r.text


NOT_FOUND = {"a name": {"storage": store("nas.example")}, "iSCSI": {"storage": store(None, type="iscsi", portal="10.20.30.5")},
             "iSCSI that is off": {"storage": store(None, type="iscsi", portal="10.20.30.5", disable=1)}, "Ceph": {"storage": store(None, type="rbd")}, "corosync": {"corosync": {"data": [{"node": f"node{i}", "name": f"node{i}", "ring0_addr": f"10.20.77.{20 + i}"} for i in (1, 2, 3)]}},
             "the node's own address": {"endpoints": ("https://10.20.88.1:8006",)}}


@pytest.mark.parametrize("active", [0, 1], ids=["said to be down", "said to be up"])
@pytest.mark.parametrize("what", NOT_FOUND)
def test_a_card_that_may_carry_what_is_not_found_is_refused(what, active):
    """Whether it is said to be up or down: Proxmox's web API gives an old answer."""
    f = facts(running=changed(rows_of(1), "eno5", active=active), **NOT_FOUND[what])
    assert "carries" in asked(f, "change", "eno5", mtu=9000)[0]
    assert "carries" in asked(f, "create", "eno5.40", "vlan")[0]
    assert "member_busy" in asked(f, "create", "vmbr7", "bridge", ports=["eno5"])[0]
    assert not netguard.menus(f, netguard.chips_of(f))["eno5"]["can"]


def test_a_card_that_belongs_to_nothing_is_a_warning_when_everything_is_found():
    f = facts(running=changed(rows_of(1), "eno5", active=1))
    for a, more in ((("change", "eno5"), {"mtu": 9000}), (("create", "eno5.40", "vlan"), {}), (("create", "vmbr7", "bridge"), {"ports": ["eno5"]}), (("create", "bond7", "bond"), {"slaves": ["eno5"]})):
        got, warn, text = asked(f, *a, **more)
        assert got == [] and "no_use" in warn and "eno5 is up" in text, a
    assert netguard.menus(f, netguard.chips_of(f))["eno5"]["can"]


ROUTED = {"a storage": {"storage": store("10.20.70.5")}, "a backup server": {"storage": store("10.20.70.5", type="pbs")}, "the quorum device": {"qdevice": {"data": {"QNetd host": "10.20.70.9:5403"}}}}


@pytest.mark.parametrize("what", ROUTED)
def test_a_server_behind_the_listed_gateway_is_found(what):
    """Without a gateway on a listed interface it is not: then it may run over an address that somebody set by hand."""
    f = facts(running=changed(rows_of(1), "eno5", active=1), **ROUTED[what])
    got, warn, _ = asked(f, "change", "eno5", mtu=9000)
    assert got == [] and "no_use" in warn
    bare = [{k: v for k, v in r.items() if k not in ("gateway", "gateway6")} for r in changed(rows_of(1), "eno5", active=1)]
    got, _, text = asked(facts(running=bare, **ROUTED[what]), "change", "eno5", mtu=9000)
    assert "carries" in got and "none has a gateway" in text


def test_the_text_says_what_is_not_found():
    f = facts(running=changed(rows_of(1), "eno5", active=1), storage=store("nas.example"))
    assert "nas.example" in asked(f, "change", "eno5", mtu=9000)[2]


# ---- a VLAN as a port ----

TAG = device("eno5.20", "vlan")


def test_a_bridge_on_a_vlan():
    f = facts(running=on_top(TAG))
    assert asked(f, "create", "vmbr7", "bridge", ports=["eno5.20"])[0] == []
    assert asked(facts(running=on_top(device("bond7", "bond", slaves="eno5 eno6"), device("bond7.20", "vlan"))), "create", "vmbr7", "bridge", ports=["bond7.20"])[0] == []
    assert "member_busy" in asked(f, "create", "bond7", "bond", slaves=["eno5.20"])[0]
    base = on_top(TAG)
    assert applied(base, [*base, device("vmbr7", "bridge", active=0, bridge_ports="eno5.20")])[0] == set()


@pytest.mark.parametrize("rows, word", [
    (on_top(device("eno5.20", "vlan", cidr="10.20.60.1/24")), "address"), (on_top(TAG, device("vmbr6", "bridge", bridge_ports="eno5.20")), "belongs to vmbr6"),
    (on_top(device("eno3.20", "vlan")), "storage"), (on_top(device("bond0.20", "vlan")), "management")])
def test_a_vlan_as_a_port_has_the_conditions_of_a_card(rows, word):
    name = next(r["iface"] for r in rows if r["iface"].endswith(".20"))
    got, _, text = asked(facts(running=rows), "create", "vmbr7", "bridge", ports=[name])
    assert set(got) & {"member_busy", "carries"} and word in text


def test_a_vlan_is_no_port_of_the_bridge_that_it_stands_on():
    rows = on_top(device("vmbr7", "bridge", bridge_ports="eno5"), device("vmbr7.20", "vlan"))
    got, _, text = asked(facts(running=rows), "change", "vmbr7", ports=["eno5", "vmbr7.20"])
    assert "member_busy" in got and "vmbr7.20 stands on it" not in text and "stands on vmbr7 itself" in text


def test_a_card_and_a_vlan_in_one_bridge_make_a_loop():
    assert "loop" in asked(facts(running=on_top(TAG)), "create", "vmbr7", "bridge", ports=["eno5.20", "eno6"])[1]


# ---- what only comes up ----

@pytest.mark.parametrize("waits, code", [
    (device("vmbr9", "bridge", active=0, bridge_ports="eno3"), "carries"), (device("eno5.50", "vlan", active=0, cidr="10.20.9.21/24"), "carries")], ids=["a bridge takes the storage's card", "the admins' network"])
def test_what_comes_up_is_asked_for_what_it_takes(waits, code):
    base = on_top(waits)
    got, _, warn = applied(base, changed(base, "vmbr1", mtu=1400), guards=[ADMINS])
    assert code in got and "comes_up" in {r["code"] for r in warn}


def test_a_vlan_that_comes_up_takes_the_number_of_overvisors_guest():
    base = on_top(device("eno4.30", "vlan", active=0))
    got = applied(base, changed(base, "eno6", mtu=1400), guests=guest("virtio=A,bridge=vmbr1,tag=30"), console_guest=101)[0]
    assert got == {"console_guest"}
    assert "console_guest" not in applied(changed(base, "eno4.30", active=1), changed(base, "eno6", mtu=1400, active=1), guests=guest("virtio=A,bridge=vmbr1,tag=31"), console_guest=101)[0]


def test_what_comes_up_and_takes_nothing_is_a_warning():
    base = on_top(device("eno5.50", "vlan", active=0, cidr="10.20.50.21/24"))
    got, _, warn = applied(base, changed(base, "eno6", mtu=1400))
    assert got == set() and "eno5.50 starts with the node" in str(warn)


APART = {"corosync": {"data": [{"node": f"node{i}", "name": f"node{i}", "ring0_addr": f"10.20.30.{20 + i}"} for i in (1, 2, 3)]}}


@pytest.mark.parametrize("cidr, word", [("10.20.0.224/25", None), ("10.20.0.99/25", "the gateway"), ("10.20.0.20/30", "node2"), ("10.20.0.22/32", "node2")])
def test_what_comes_up_in_the_subnet_of_the_other_nodes(cidr, word):
    """Found by the random walk: corosync is on another network, so no chip says that the way to the other nodes and the gateway goes there."""
    base = on_top(device("eno5.50", "vlan", active=0, cidr=cidr))
    got, no, _ = applied(base, changed(base, "eno6", mtu=1400), **APART)
    assert got == {"carries"} and (word or "overlaps") in str(no)
    up = on_top(device("eno5.50", "vlan", cidr=cidr))
    assert ("carries" in asked(facts(running=up, **APART), "delete", "eno5.50")[0]) is bool(word)


def test_a_waiting_bridge_that_somebody_changes_takes_its_card_too():
    """Found by the random walk: vmbr9 waits with the card of vmbr1, on which Overvisor's guest is."""
    base = on_top(device("vmbr9", "bridge", active=0, bridge_ports="eno4"))
    assert applied(base, changed(base, "vmbr9", mtu=1400), console_guest=101)[0] == {"console_guest"}
    assert applied(base, changed(base, "eno6", mtu=1400), console_guest=101)[0] == {"console_guest"}
    assert "console_guest" in asked(facts(running=base, console_guest=101), "change", "vmbr9", comment="x")[0]


def test_the_way_back_names_what_came_up():
    base = on_top(device("eno5.50", "vlan", active=0), device("eno7.60", "vlan", active=0, autostart=0))
    f = facts(running=base, staged=changed(base, "eno6", mtu=1400))
    steps = netguard.recovery(f, f.read.changes)
    at = [s["command"] for s in steps]
    assert at.index("ifdown eno5.50") == at.index("ifreload -a") + 1 and steps[at.index("ifdown eno5.50")]["text"] == "eno5.50 came up too: take it down."
    assert not any("eno7.60" in c for c in at)
    assert "The lines without a sign show the place" in steps[1]["text"]
    f = facts(staged=changed(rows_of(1), "eno6", mtu=1400))
    assert not any("ifdown" in s["command"] for s in netguard.recovery(f, f.read.changes))


# ---- a piece that fits several ----

def two(**more):
    """vmbr6 and vmbr7 with the same lines, one after the other, and something behind them."""
    b = {"bridge_vlan_aware": 1, "bridge_vids": "2-4094", "active": 0}
    return [*rows_of(1), device("vmbr6", "bridge", bridge_ports="eno5", **b), device("vmbr7", "bridge", bridge_ports="eno6", **b), *more.get("last", [])]


def numbered(rows):
    return [{**netdiff.plain(r), "priority": i} for i, r in enumerate(rows, 3)]


@pytest.mark.parametrize("name", ["vmbr6", "vmbr7"])
@pytest.mark.parametrize("last", [[], [device("eno8.9", "vlan", active=0)]], ids=["at the end of the file", "with something behind it"])
def test_a_piece_that_fits_two_bridges_is_told_by_its_place(name, last):
    after = two(last=last)
    before = changed(after, name, mtu="9000")
    got = netdiff.read(numbered(after), changes(before, after))
    assert got.complete and got.state == {name: "changed"}
    assert {r["iface"]: r.get("mtu") for r in got.running if r.get("mtu")} == {name: "9000"}


@pytest.mark.parametrize("spoil", ["no numbers", "the same number", "another order"])
def test_a_place_that_cannot_be_told_stays_unknown(spoil):
    after = two(last=[device("eno8.9", "vlan", active=0)])
    text = changes(changed(after, "vmbr7", mtu="9000"), after)
    rows = numbered(after)
    if spoil == "no numbers":
        rows = [{k: v for k, v in r.items() if k != "priority"} for r in rows]
    elif spoil == "the same number":
        rows = [{**r, "priority": 3} for r in rows]
    else:
        rows = [{**r, "priority": 0} if r["iface"] == "eno8.9" else r for r in rows]
    got = netdiff.read(rows, text)
    assert not got.complete and {"vmbr6", "vmbr7"} <= set(got.state)


def test_what_stands_behind_a_source_line_is_not_taken_for_the_last_one():
    """The `source` line may stand in the middle of the file: only a piece that ends with the file itself is about the last interface."""
    rows = numbered(two())
    text = "@@ -40,7 +40,6 @@\n \tbridge-fd 0\n \tbridge-vlan-aware yes\n \tbridge-vids 2-4094\n-\tmtu 9000\n \n source /etc/network/interfaces.d/*\n \n"
    assert not netdiff.read(rows, text).complete
    assert netdiff.read(rows, text.removesuffix(" \n").replace("-40,7 +40,6", "-40,6 +40,5")).state == {"vmbr7": "changed"}


def test_the_recovery_names_the_same_bridge():
    after = numbered(two())
    f = facts(running=changed(after, "vmbr7", mtu="9000"), staged=after)
    assert netguard.recovery(f, f.read.changes)[1]["lines"] == ["  iface vmbr7", "-\tmtu 9000"]


# ---- a migration network that nobody is in yet ----

LEG = {"options": {"data": {"migration": {"network": "10.20.40.0/24"}}}}


def test_the_migration_network_that_nobody_is_in_yet():
    got, warn, text = asked(facts(**LEG), "create", "eno5.40", "vlan", cidr="10.20.40.21/24")
    assert got == [] and "no interface" not in text  # this is the one that was missing
    got, warn, text = asked(facts(**LEG), "change", "eno5", mtu=9000)
    assert got == [] and "migration" in warn and "10.20.40.0/24" in text
    rows = on_top(device("eno5.40", "vlan", active=0, cidr="10.20.40.21/24"))
    assert "carries" in asked(facts(running=rows, **LEG), "delete", "eno5.40")[0]
    assert "carries" in {r["code"] for r in netguard.staged(facts(running=rows, staged=rows_of(1), **LEG), changes(rows, rows_of(1)))[0]}


# ---- the guard's networks were not read ----

def test_without_the_guards_networks_an_address_is_not_touched():
    rows = on_top(device("eno6.50", "vlan", cidr="10.20.9.21/24"), device("eno7.51", "vlan"))
    f = facts(running=rows)
    f.guards_told = False
    for a in (("delete", "eno6.50"), ("change", "eno6.50"), ("change", "eno6")):
        got, _, text = asked(f, *a, **({} if a[0] == "delete" else {"comment": "x"}))
        assert got == ["carries"] and "admin_sources" in text, a
    assert asked(f, "delete", "eno7.51")[0] == []
    waits = on_top(device("eno6.50", "vlan", active=0, cidr="10.20.50.21/24"))
    f = facts(running=waits, staged=changed(waits, "eno8", mtu=1400))
    f.guards_told = False
    assert {r["code"] for r in netguard.staged(f, changes(waits, changed(waits, "eno8", mtu=1400)))[0]} == {"carries"}


# ---- a line in another paragraph ----

@pytest.mark.parametrize("line", ["post-up ip route add 10.20.70.0/24 via 10.20.40.1", "post-up ip route add 10.20.70.0/24 dev eno5.40", "up route add -net 10.20.70.0/24 gw 10.20.40.1;true"])
@pytest.mark.parametrize("where", ["running", "staged"])
def test_a_line_in_another_paragraph_leads_there(line, where):
    base = on_top(device("eno5.40", "vlan", cidr="10.20.40.21/24"), device("eno6.60", "vlan", cidr="10.20.60.21/24"))
    odd = changed(base, "vmbr2", options=[line])
    f = facts(running=odd, staged=base) if where == "running" else facts(running=base, staged=odd)
    for name in ("eno5.40", "eno5"):
        got, _, text = asked(f, "change", name, comment="x")
        assert "carries" in got and "vmbr2" in text, name
    assert "carries" not in asked(f, "change", "eno6.60", comment="x")[0]


# ---- the address of a container ----

def test_the_address_of_a_container_refuses_only_itself():
    there = lambda net0, **kw: facts(guests={"data": [{"vmid": 102, "name": "db01", "node": "node2", "type": "lxc", "status": "stopped", "nets": {"data": {"net0": net0}}, **kw}]})  # noqa: E731
    f = there("name=eth0,bridge=vmbr1,ip=10.20.40.30/24,ip6=2001:db8::30/64")
    got, warn, text = asked(f, "create", "eno5.40", "vlan", cidr="10.20.40.30/24")
    assert got == ["address_taken"] and "db01 (102)" in text
    assert asked(f, "create", "eno5.40", "vlan", cidr6="2001:db8::30/64")[0] == ["address_taken"]
    got, warn, _ = asked(f, "create", "eno5.40", "vlan", cidr="10.20.40.21/24")
    assert got == [] and "other_nodes" not in warn
    assert asked(there("name=eth0,bridge=vmbr1,ip=dhcp"), "create", "eno5.40", "vlan", cidr="10.20.40.21/24")[0] == []


def test_a_warning_when_something_in_use_does_not_start_any_more():
    got, warn, text = asked(facts(), "change", "vmbr1", autostart=False)
    assert got == [] and "autostart_off" in warn and "web01 (101)" in text
    rows = on_top(device("bond7", "bond", slaves="eno5"), device("bond7.9", "vlan"))
    assert "bond7.9" in asked(facts(running=rows), "change", "bond7", autostart=False)[2] and "autostart_off" in asked(facts(running=rows), "change", "bond7", autostart=False)[1]
    for f, name, more in ((facts(running=rows), "bond7.9", {"autostart": False}), (facts(), "vmbr1", {"comment": "x"}), (facts(running=changed(rows_of(1), "vmbr1", autostart=0)), "vmbr1", {"comment": "x"})):
        assert "autostart_off" not in asked(f, "change", name, **more)[1]
    base = rows_of(1)
    assert "autostart_off" in {r["code"] for r in applied(base, changed(base, "vmbr1", autostart=0))[2]}


def test_a_vlan_on_a_slave_that_waits():
    base = rows_of(1)
    f = facts(running=base, staged=[*base, device("bond7", "bond", active=0, slaves="eno5")])
    assert "member_busy" in asked(f, "create", "eno5.30", "vlan", raw_device="eno5", id=30)[0]


def test_the_other_nodes_may_miss_their_leg_too():
    """node2 has no address in the migration network yet. Its other addresses are no more needed for that."""
    f = facts(others={"node2": other(2, device("eno6.41", "vlan", cidr="10.20.41.22/24"))}, **LEG)
    assert asked(f, "create", "eno6.41", "vlan", raw_device="eno6", id=41, cidr="10.20.41.21/24")[0] == []


def test_a_bridge_on_a_vlan_through_the_routes(office):  # noqa: F811
    make(office, "vlan", raw_device="eno4", id=40)
    put_in_force(office)
    make(office, "bridge", "vmbr1", ports=["eno4.40"], vlan_aware=False)
    put_in_force(office)
    drop(office, "vmbr1")
    put_in_force(office)
    drop(office, "eno4.40")
    put_in_force(office)
    assert {r["iface"] for r in office.px.running["node1"]} == {r["iface"] for r in plain(1)}


# ---- seen on a real node that has VNets ----

@pytest.mark.parametrize("sdn", [[], [{"iface": "lab1", "type": "vnet", "active": "1", "comments": "lab", "ipam": 0, "vlanaware": 0}]], ids=["without VNets", "with a VNet"])
def test_the_rows_of_sdn_do_not_hide_the_order_of_the_file(sdn):
    """Proxmox lists VNets beside the interfaces of the file, without a priority."""
    aware = {"type": "bridge", "active": 1, "autostart": 1, "bridge_ports": "", "bridge_stp": "off", "bridge_fd": "0", "bridge_vlan_aware": 1, "bridge_vids": "2-4094", "families": ["inet"], "method": "manual"}
    rows = [{**aware, "iface": "vmbr1", "priority": 4}, {**aware, "iface": "vmbr2", "priority": 5}, *sdn]
    text = ("--- /etc/network/interfaces\n+++ /etc/network/interfaces.new\n@@ -20,7 +20,6 @@\n \tbridge-fd 0\n \tbridge-vlan-aware yes\n \tbridge-vids 2-4094\n-\tmtu 1400\n \n auto vmbr2\n iface vmbr2 inet manual\n")
    got = netdiff.read(rows, text)
    assert got.complete and got.state.get("vmbr1") == "changed" and got.state.get("vmbr2") is None
