# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2: app/netguard.py, case by case. api/tests/test_net02_guard_model.py compares it with a second guard."""
import pytest

from app import netdiff, netguard, netstate
from .net02lab import ask, card, changed, changes, device, facts, net, reads, rows_of

FREE = dict(op="create", name="eno5.40", kind="vlan", raw_device="eno5", id=40)


def codes(f, op, name, kind=None, **more):
    return ask(f, op, name, kind, **more)[0]


# ---- what passes ----

@pytest.mark.parametrize("op, name, kind, more", [
    ("create", "eno5.40", "vlan", {}),
    ("create", "eno5.40", "vlan", {"cidr": "10.20.40.21/24"}),
    ("create", "vmbr7", "bridge", {"ports": ["eno5"], "vlan_aware": True, "vids": "2-100"}),
    ("create", "vmbr7", "bridge", {}),
    ("create", "bond7", "bond", {"slaves": ["eno5", "eno6"]}),
    ("change", "eno5", None, {"mtu": 9000}),
    ("change", "vmbr1", None, {"comment": "guests"}),
    ("change", "vmbr1", None, {"ports": ["eno4", "eno5"]}),
    ("delete", "vmbr2", None, {})])
def test_a_change_that_touches_nothing_important_passes(op, name, kind, more):
    assert codes(facts(), op, name, kind, **more) == []


# ---- carries, in each state ----

@pytest.mark.parametrize("name, what", [("vmbr0", "management"), ("bond0", "corosync"), ("eno1", "management"), ("eno3", "storage"), ("eno3.30", "storage")])
def test_what_carries_the_node_is_not_changed(name, what):
    got, no, _ = ask(facts(), "change", name, mtu=1400)
    assert "carries" in got and any(what in r["text"] for r in no)


@pytest.mark.parametrize("raw", ["bond0", "vmbr0", "eno1", "eno3"])
def test_a_new_vlan_on_something_that_carries(raw):
    assert "carries" in codes(facts(), "create", f"{raw}.40", "vlan", raw_device=raw)


def test_carries_counts_what_only_runs_and_what_is_only_staged():
    # staged: the storage's VLAN moves from eno3 to eno5. What runs is still on eno3, what will run is on eno5
    moved = [r for r in rows_of(1) if r["iface"] != "eno3.30"] + [device("eno5.30", "vlan", active=0, cidr="10.20.30.21/24")]
    f = facts(staged=moved)
    assert "carries" in codes(f, "change", "eno3", comment="x") and "carries" in codes(f, "change", "eno5", comment="x")
    assert codes(facts(), "change", "eno5", comment="x") == []


def test_what_an_interface_still_stands_on_counts():
    """Somebody has staged that vlan5 moves from the storage's card to a free one. While it runs on eno3, it is not touched."""
    old = device("vlan5", "vlan", active=0, **{"vlan-raw-device": "eno3", "vlan-id": 5})
    f = facts(running=[*rows_of(1), old], staged=[*rows_of(1), {**old, "vlan-raw-device": "eno5"}])
    assert "carries" in codes(f, "change", "vlan5", comment="x")
    assert codes(facts(running=[*rows_of(1), {**old, "vlan-raw-device": "eno5"}]), "change", "vlan5", comment="x") == []


def test_carries_counts_what_the_change_itself_would_bring():
    # a more exact route to the storage: only the state after the change has it
    got, no, _ = ask(facts(), "create", "eno5.40", "vlan", cidr="10.20.30.6/30")
    assert "carries" in got and "address_pulls" in got


def test_what_cannot_be_told_refuses():
    assert "carries" in codes(facts(storage={"data": [{"storage": "nas", "type": "nfs", "server": "nas.example"}]}), "create", "eno5.40", "vlan", cidr="10.20.40.21/24")
    assert "carries" in codes(facts(running=changed(rows_of(1), "eno5", active=1), storage={"data": [{"storage": "nas", "type": "nfs", "server": "nas.example"}]}), "change", "eno5", mtu=9000)  # it may be the way to the storage


def test_sdn_refuses():
    f = facts(zones={"data": [{"zone": "lan", "type": "vlan", "bridge": "vmbr1"}]}, vnets={"data": [{"vnet": "v1", "zone": "lan"}]})
    assert "carries" in codes(f, "change", "vmbr1", comment="x")
    f = facts(zones={"data": [{"zone": "lan", "type": "vlan", "state": "new", "pending": {"bridge": "vmbr2", "type": "vlan"}}]})
    assert {"carries", "in_use"} <= set(codes(f, "delete", "vmbr2"))  # it only waits


# ---- member_busy ----

@pytest.mark.parametrize("member, rows, word", [
    ("eno4", rows_of(1), "belongs to vmbr1"),
    ("eno5", changed(rows_of(1), "eno5", cidr="10.20.50.1/24", address="10.20.50.1", netmask="24", method="static"), "address"),
    ("eno5", changed(rows_of(1), "eno5", gateway="10.20.50.1"), "gateway"),
    ("eno5", [*rows_of(1), device("eno5.9", "vlan", active=0)], "eno5.9 stands on it"),
    ("eno1", rows_of(1), "management"), ("eno9", rows_of(1), "does not list"), ("eno3.30", rows_of(1), "storage")])
def test_a_port_must_carry_nothing(member, rows, word):
    for name, kind, more in (("vmbr7", "bridge", {"ports": [member]}), ("bond7", "bond", {"slaves": [member]})):
        got, no, _ = ask(facts(running=rows), "create", name, kind, **more)
        if kind == "bond" and "." in member:
            word = "no network card"  # a bridge takes a VLAN, a bond does not
        assert any(r["code"] == "member_busy" and word in r["text"] for r in no), (name, no)
    # the same when it is only staged, and when it only runs any more
    for f in (facts(staged=rows), facts(running=rows, staged=rows_of(1))):
        assert "member_busy" in ask(f, "create", "vmbr7", "bridge", ports=[member])[0]


def test_a_card_that_is_up_and_nobody_knows_why_is_busy():
    assert any(r["code"] == "member_busy" and "not known" in r["text"] for r in ask(
        facts(running=changed(rows_of(1), "eno5", active=1), storage={"data": [{"storage": "nas", "type": "nfs", "server": "nas.example"}]}), "create", "vmbr7", "bridge", ports=["eno5"])[1])  # when the storage is not found


def test_a_port_with_guests_on_it_is_busy():
    assert any("guests" in r["text"] for r in ask(facts(), "create", "vmbr7", "bridge", ports=["eno4"])[1])


# ---- addresses ----

@pytest.mark.parametrize("cidr, code", [
    ("10.20.0.22/32", "address_taken"), ("10.20.0.1/32", "address_taken"), ("10.20.30.5/32", "address_taken"), ("10.20.30.23/32", "address_taken"), ("10.20.0.200/32", "address_pulls"),
    ("10.20.0.200/24", "address_pulls"), ("10.20.31.1/16", "address_pulls"), ("10.20.99.9/24", "address_pulls"), ("10.20.99.7/32", "address_taken")])
def test_new_addresses(cidr, code):
    f = facts(guards=[net("10.20.99.7/32")])
    assert code in codes(f, "create", "eno5.40", "vlan", cidr=cidr)


def test_an_address_that_was_there_already_is_not_new():
    rows = [*rows_of(1), device("eno5.40", "vlan", active=0, cidr="10.20.0.77/24")]
    assert "address_pulls" not in codes(facts(running=rows), "change", "eno5.40", comment="x")
    assert "address_pulls" in codes(facts(staged=rows), "change", "eno5.40", comment="x")  # somebody has only staged it


def test_an_address_when_another_one_is_not_known():
    others = {"node2": netstate.understand({"data": [*rows_of(2), device("eno6", "eth", method="dhcp")], "changes": None})}
    assert "address_taken" in codes(facts(others=others), "create", "eno5.40", "vlan", cidr="10.20.40.21/24")
    assert "address_taken" in codes(facts(endpoints=("https://node1.example:8006",)), "create", "eno5.40", "vlan", cidr="10.20.40.21/24")


# ---- in_use, mtu ----

def test_in_use():
    f = facts(running=[*rows_of(1), device("bond7", "bond", active=0, slaves="eno5"), device("bond7.9", "vlan", active=0)])
    assert "in_use" in codes(f, "delete", "bond7")
    assert "in_use" in codes(facts(), "delete", "vmbr1")
    guest = {"vmid": 900, "name": "tpl", "node": "node1", "type": "qemu", "status": "stopped", "template": True, "nets": {"data": {"net1 (waits)": "virtio=X,bridge=vmbr2"}}}
    got, no, _ = ask(facts(guests={"data": [guest]}), "delete", "vmbr2")
    assert "in_use" in got and "template tpl (900)" in str(no)
    assert "in_use" not in codes(facts(guests={"data": [{**guest, "node": "node2"}]}), "delete", "vmbr2")
    # somebody has staged that the VLAN goes: it still runs
    assert "in_use" in codes(facts(running=f.rows and [*rows_of(1), device("bond7", "bond", active=0, slaves="eno5"), device("bond7.9", "vlan", active=0)],
                                   staged=[*rows_of(1), device("bond7", "bond", active=0, slaves="eno5")]), "delete", "bond7")


def test_a_card_is_not_deleted():
    assert codes(facts(), "delete", "eno5") == ["read_only"]


@pytest.mark.parametrize("card_mtu, vlan_mtu, bad", [(None, None, False), (9000, 9000, False), (9000, None, False), (None, 9000, True), (1400, None, True), (1400, 1400, False)])
def test_mtu(card_mtu, vlan_mtu, bad):
    rows = changed(rows_of(1), "eno5", mtu=card_mtu)
    assert ("mtu" in codes(facts(running=rows), "create", "eno5.40", "vlan", mtu=vlan_mtu)) is bad
    rows = [*rows_of(1), device("eno5.40", "vlan", active=0, mtu=vlan_mtu)]
    assert ("mtu" in codes(facts(running=rows), "change", "eno5", mtu=card_mtu)) is bad


# ---- partial, node_offline, no_quorum ----

@pytest.mark.parametrize("name", ["status", "resources", "corosync", "options", "storage", "zones", "vnets", "guests"])
def test_a_read_that_is_missing_refuses(name):
    assert "partial" in codes(facts(**{name: {"error": "timeout"}}), "create", "vmbr7", "bridge")


def test_a_guest_or_a_node_that_was_not_read():
    guest = {"vmid": 300, "node": "node2", "type": "qemu", "nets": {"error": "timeout"}}
    assert "partial" in codes(facts(guests={"data": [guest]}), "create", "vmbr7", "bridge")
    assert "partial" in codes(facts(others={"node3": "timeout"}), "create", "vmbr7", "bridge")
    f = facts()
    del f.nodes["node3"]
    assert "partial" in codes(f, "create", "vmbr7", "bridge")
    assert [r["code"] for r in netguard.change(facts(others={"node1": "timeout"}), "create", "vmbr7", ({}, []))[0]] == ["partial"]


def test_the_cluster_is_not_whole():
    status = reads()["status"]["data"]
    off = {"data": [{**r, "online": 0} if r.get("name") == "node3" else r for r in status]}
    f = facts(status=off)
    del f.nodes["node3"]
    assert codes(f, "create", "vmbr7", "bridge") == ["node_offline"]
    assert codes(facts(status={"data": [{**r, "quorate": 0} if r["type"] == "cluster" else r for r in status]}), "create", "vmbr7", "bridge") == ["no_quorum"]
    assert codes(facts(status={"data": [{**r, "nodes": 4} if r["type"] == "cluster" else r for r in status]}), "create", "vmbr7", "bridge") == ["partial"]


def test_a_difference_that_was_not_understood():
    others = {"node2": netstate.understand({"data": rows_of(2), "changes": "@@ -1,2 +1,2 @@\n nonsense\n-\tmtu 1\n+\tmtu 2\n"})}
    assert "partial" in codes(facts(others=others), "create", "vmbr7", "bridge")


# ---- read only ----

@pytest.mark.parametrize("more", [{"options": ["post-up true"]}, {"gateway": "10.20.9.1"}, {"vrf": "v"}, {"ip-forward": 0}, {"method": "dhcp"}, {"uplink-id": 3}, {"method": "static"}, {"mtu": "big"},
                                  {"method": "static", "address": "10.20.9.9"}, {"comments": "one\ntwo\n"}, {"comments": "password=abc\n"}, {"broadcast": "10.20.9.255"}])
def test_an_interface_with_something_else_is_read_only(more):
    f = facts(running=changed(rows_of(1), "eno5", **more))
    assert "read_only" in codes(f, "change", "eno5", mtu=9000)
    assert "read_only" in codes(facts(running=changed(rows_of(1), "eno5", **more), staged=rows_of(1)), "change", "eno5", mtu=9000)  # it still runs


@pytest.mark.parametrize("row", [device("vxlan5", "vxlan"), device("vmbr9", "OVSBridge"), device("office", "vlan", **{"vlan-raw-device": "eno5", "vlan-id": 7}), device("eno5:1", "alias")])
def test_types_and_names_that_are_read_only(row):
    assert netstate.locked(netdiff.plain(row))


# ---- warnings ----

def test_warnings():
    _, no, warn = ask(facts(), "change", "vmbr1", comment="x")
    assert not no and [r["code"] for r in warn] == ["guests", "console_guest_unknown"] and warn[0]["text"] == "1 guest is on it: web01 (101)."
    assert "guests" in [r["code"] for r in ask(facts(), "change", "eno4", mtu=1500)[2]]
    rows = [*rows_of(1), device("eno6.31", "vlan", active=0, cidr="10.20.31.21/24")]
    f = facts(running=rows, options={"data": {"migration": {"network": "10.20.31.0/24"}}})
    got, no, warn = ask(f, "change", "eno6", comment="x")
    assert got == [] and {r["code"] for r in warn} == {"migration", "comes_up"}
    assert "eno6.31 starts with the node and is down now" in str(warn)


# ---- what is staged ----

def staged(running, after, text=None, **more):
    f = facts(running=running, staged=after, **more)
    no, warn = netguard.staged(f, text or changes(running, after))
    return sorted({r["code"] for r in no}), no, warn


def test_staged_changes_that_pass():
    base = rows_of(1)
    assert staged(base, [*base, device("eno5.40", "vlan", active=0, cidr="10.20.40.21/24")])[0] == []
    assert staged(base, changed(base, "vmbr1", mtu=1400))[0] == []
    assert staged(base, [r for r in base if r["iface"] != "vmbr2"])[0] == []


@pytest.mark.parametrize("after, code", [
    (changed(rows_of(1), "vmbr0", mtu=1400), "carries"), (changed(rows_of(1), "vmbr1", gateway="10.20.9.1"), "read_only"), (changed(rows_of(1), "vmbr1", options=["post-up true"]), "read_only"),
    ([r for r in rows_of(1) if r["iface"] != "vmbr1"], "in_use"), ([*rows_of(1), device("eno5.40", "vlan", active=0, cidr="10.20.0.9/24")], "address_pulls"),
    ([*rows_of(1), device("eno5.40", "vlan", active=0, mtu=9000)], "mtu"), ([*rows_of(1), device("vmbr7", "bridge", active=0, bridge_ports="eno1")], "member_busy"),
    ([*rows_of(1), device("vxlan5", "vxlan", active=0)], "read_only")])
def test_what_somebody_else_staged_is_judged_the_same(after, code):
    assert code in staged(rows_of(1), after)[0]


@pytest.mark.parametrize("line, code", [("+source /etc/network/other", "not_understood"), ("+mapping eno5", "not_understood"), ("+\tmtu ${1}", "not_understood"), ("+#<% x %>", "not_understood"),
                                        ("+#x \\", "not_understood"), ("-\tpassword <redacted>", "hidden")])
def test_a_line_that_nobody_can_explain_refuses(line, code):
    base = rows_of(1)
    after = changed(base, "vmbr1", mtu=1400)
    assert code in staged(base, after, changes(base, after) + line + "\n")[0]


def test_a_line_that_only_moved_is_not_strange():
    assert netguard.strange("@@ -1,2 +1,2 @@\n-source /x\n iface\n+source /x\n") == []
    assert netguard.strange(None)[0]["code"] == "not_understood"


def test_an_interface_that_waits_to_come_up_is_named():
    base = changed(rows_of(1), "eno7", autostart=1)
    assert "eno7 starts with the node" in str(staged(base, changed(base, "vmbr1", mtu=1400))[2])


# ---- values ----

def test_values_and_what_proxmox_gets():
    row = netdiff.plain(device("vmbr7", "bridge", cidr="10.20.40.1/24", bridge_ports="eno6 eno5", bridge_vlan_aware=1, mtu="9000", comments="a\n"))
    v = netguard.values_of(row)
    assert v == {"mtu": 9000, "autostart": True, "comment": "a", "cidr": "10.20.40.1/24", "cidr6": None, "ports": ["eno5", "eno6"], "vlan_aware": True, "vids": "2-4094"}
    new = {**v, "vlan_aware": False, "vids": None, "cidr": None, "ports": []}
    assert netguard.params(new) == {"mtu": 9000, "autostart": True, "comments": "a"}  # never bridge_vlan_aware=0: Proxmox would write "yes"
    assert netguard.gone(v, new) == ["bridge_ports", "bridge_vids", "bridge_vlan_aware", "cidr"]


def test_after_staging_everything_else_is_as_before():
    rows = [netdiff.plain(r) for r in rows_of(1)]
    after = netguard.after_rows(rows, "create", "bond7", "bond", {"mtu": None, "autostart": True, "comment": None, "cidr": None, "cidr6": None, "slaves": ["eno5"], "mode": "802.3ad", "hash": "layer2",
                                                                  "primary": None})
    got = [netdiff.plain(r) for r in changed(rows_of(1), "eno5", autostart=1)] + [netdiff.plain(device("bond7", "bond", active=0, slaves="eno5", bond_mode="802.3ad", bond_xmit_hash_policy="layer2"))]
    assert netguard.differs(after, [{**r, "priority": i} for i, r in enumerate(got)]) == []
    assert netguard.differs(after, changed(got, "vmbr1", mtu="1400")) == ["vmbr1: mtu"]
    assert netguard.differs(after, changed(got, "vmbr1", options=["up true"])) == ["vmbr1: options"]
    assert netguard.differs(after, got[:-1]) == ["bond7 is not there"]


# ---- recovery ----

def test_recovery_names_the_lines_and_their_paragraph():
    base = rows_of(1)
    after = [*changed(base, "vmbr1", mtu=1400), device("eno5.40", "vlan", active=0)]
    f = facts(running=base, staged=after)
    steps = netguard.recovery(f, f.read.changes)
    assert [s["command"] for s in steps] == ["cp /etc/network/interfaces /root/interfaces.new-state", "nano /etc/network/interfaces", "ifreload -a", "ping -c 3 10.20.0.1", "pvecm status"]
    lines = steps[1]["lines"]
    assert lines[:2] == ["  iface vmbr1", "+\tmtu 1400"] and "+iface eno5.40 inet manual" in lines
    for r in (base, after):
        r[:] = [{**x, "comments": "one\ntwo\nthree\nfour\n"} if x["iface"] == "vmbr0" else x for x in r]
    long = changed(after, "vmbr0", comments="one\ntwo\nthree\nfour\nfive\n")
    f = facts(running=after, staged=long)
    assert netguard.recovery(f, f.read.changes)[1]["lines"][-1] == "+#five"
    assert "vmbr0" in netguard.recovery(f, f.read.changes)[1]["lines"][0]


# ---- the menus ----

def test_menus():
    f = facts(staged=[r for r in rows_of(1) if r["iface"] != "vmbr2"])
    m = netguard.menus(f, netguard.chips_of(f))
    assert m["vmbr0"]["can"] is False and "gateway" in m["vmbr0"]["why"] and "management" in m["bond0"]["why"] and m["vmbr0"]["delete"] is False
    assert m["vmbr1"] == {"can": True, "code": None, "why": None, "delete": False, "delete_code": "in_use", "delete_why": "The guest web01 (101) uses vmbr1."}
    assert m["eno5"]["can"] and not m["eno5"]["delete"] and not m["vmbr2"]["can"]


def test_digest():
    rows = rows_of(1)
    assert netstate.digest(rows, None) == netstate.digest(rows[::-1], "") and len(netstate.digest(rows, None)) == 64
    assert len({netstate.digest(rows, None), netstate.digest(rows, "x"), netstate.digest(changed(rows, "eno5", mtu=1), None), netstate.digest(rows, None, b"k")}) == 4
