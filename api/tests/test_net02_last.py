# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2, the last look before the merge. The tests of what it found had a mark until it was repaired; the others say what was tried, and holds."""
import random

import pytest

from app import netdiff, netstate

from .net02lab import ask, card, changed, changes, device, facts, net
from .test_net02_look2 import plain
from .test_net02_review import guest

ADMINS = net("10.20.9.0/24")
VLAN = {"raw_device": "eno4", "id": 40}


def office(running=None, guests="virtio=A,bridge=vmbr0", storage=(), **more):
    """The plain cluster of the second look: eno1 in vmbr0, eno2 corosync, eno3 storage, eno4 and eno5 spare; and a backup server behind the gateway."""
    others = {f"node{i}": netstate.understand({"data": plain(i), "changes": None}) for i in (2, 3)}
    reads = {"corosync": {"data": [{"node": f"node{i}", "name": f"node{i}", "ring0_addr": f"10.20.10.{20 + i}"} for i in (1, 2, 3)]}, "guests": guest(guests),
             "storage": {"data": [{"storage": "nas", "type": "nfs", "server": "10.20.30.5"}, {"storage": "pbs", "type": "pbs", "server": "10.99.0.5"}, *storage]}}
    return facts(running=plain(1) if running is None else running, others=others, guards=(ADMINS,), **{**reads, **more})


# ---- 1: a VLAN that the bridge did not let through before is not lost by this change ----

WIDE = [("trunks=2-4094", "2-100"), ("tag=20,trunks=10;200", "2-100"), ("tag=1", "2-4094")]


@pytest.mark.parametrize("nic, vids", WIDE)
def test_overvisors_own_guest_does_not_stop_a_change_that_has_nothing_to_do_with_it(nic, vids):
    f = office(changed(plain(1), "vmbr0", bridge_vids=vids), f"virtio=A,bridge=vmbr0,{nic}", console_guest=101)
    assert ask(f, "create", "eno4.40", "vlan", **VLAN)[1] == []


@pytest.mark.parametrize("nic, vids", WIDE)
def test_a_comment_on_a_bridge_cuts_no_guest_off(nic, vids):
    rows = [*plain(1), device("vmbr1", "bridge", bridge_ports="eno5", bridge_vlan_aware=1, bridge_vids=vids)]
    assert "guests_cut_off" not in {w["code"] for w in ask(office(rows, f"virtio=A,bridge=vmbr1,{nic}"), "change", "vmbr1", comment="hello")[2]}


def test_a_vlan_that_goes_is_still_said():
    rows = [*plain(1), device("vmbr1", "bridge", bridge_ports="eno5", bridge_vlan_aware=1, bridge_vids="2-100")]
    for nic in ("tag=20", "trunks=2-4094"):
        assert "guests_cut_off" in {w["code"] for w in ask(office(rows, f"virtio=A,bridge=vmbr1,{nic}"), "change", "vmbr1", vids="2-10")[2]}
        assert "console_guest" in ask(office(rows, f"virtio=A,bridge=vmbr1,{nic}", console_guest=101), "change", "vmbr1", vids="2-10")[0]


def test_a_bridge_that_stops_being_vlan_aware_or_becomes_it_is_still_said():
    """The other half of "does the bridge change": not only its list."""
    on = [*plain(1), device("vmbr1", "bridge", bridge_ports="eno5", bridge_vlan_aware=1, bridge_vids="2-100")]
    off = [*plain(1), device("vmbr1", "bridge", bridge_ports="eno5")]
    nic = "virtio=A,bridge=vmbr1,trunks=2-4094"
    assert "guests_cut_off" in {w["code"] for w in ask(office(off, nic), "change", "vmbr1", vlan_aware=True, vids="2-100")[2]}
    assert "guests_cut_off" not in {w["code"] for w in ask(office(on, nic), "change", "vmbr1", vids="2-100", comment="x")[2]}


# ---- what ordinary work needs, and gets ----

SPARE = [("eno4.40", "vlan", VLAN), ("vmbr5", "bridge", {"ports": ["eno4"]}), ("bond1", "bond", {"slaves": ["eno4", "eno5"]})]


@pytest.mark.parametrize("up", [0, 1])
@pytest.mark.parametrize("name, kind, more", SPARE)
def test_spare_cards_with_the_backup_server_behind_the_gateway(name, kind, more, up):
    rows = [{**r, "active": up} if r["iface"] in ("eno4", "eno5") else r for r in plain(1)]
    assert ask(office(rows), "create", name, kind, **more)[1] == []


@pytest.mark.parametrize("name, kind, more", SPARE)
def test_spare_cards_on_a_node_with_vnets(name, kind, more):
    sdn = {"zones": {"data": [{"zone": "lab", "type": "vlan", "bridge": "vmbr0"}]}, "vnets": {"data": [{"vnet": "vnet1", "zone": "lab", "tag": 70}]}}
    assert ask(office([*plain(1), device("vnet1", "vnet")], **sdn), "create", name, kind, **more)[1] == []


def test_a_node_with_one_card_takes_a_bridge_without_a_port_and_keeps_its_way():
    one = [r for r in plain(1) if r["iface"] in ("eno1", "vmbr0")]
    f = office(one, corosync={"data": [{"node": "node1", "name": "node1", "ring0_addr": "10.20.0.21"}]})
    assert ask(f, "create", "vmbr5", "bridge")[1] == []
    for name in ("eno1", "vmbr0"):
        assert "carries" in ask(f, "change", name, comment="x")[0]
    assert "carries" in ask(f, "create", "vmbr0.50", "vlan", raw_device="vmbr0", id=50)[0]


@pytest.mark.parametrize("storage, why", [
    ({"storage": "pool", "type": "rbd", "pool": "p"}, "does not say over what"), ({"storage": "nas2", "type": "nfs", "server": "nas.acme.example"}, "is a name"),
    ({"storage": "san", "type": "iscsi", "portal": "10.20.30.9"}, "is iSCSI"), ({"storage": "six", "type": "nfs", "server": "fd00:20::5"}, "none has a gateway")])
def test_what_is_on_no_listed_interface_keeps_a_spare_card_refused(storage, why):
    codes, no, _ = ask(office(storage=[storage]), "create", "eno4.40", "vlan", **VLAN)
    assert codes == ["carries"] and any(why in r["text"] for r in no)


# ---- netdiff.places: a value never goes to the wrong interface ----

def some(r):
    rows = [card("eno1", 1), card("eno2", 1)]
    for i in range(r.randint(2, 5)):
        rows.append(device(f"vmbr{i}", "bridge", bridge_ports=r.choice(["", "eno1", "eno2"]), **({"bridge_vlan_aware": 1, "bridge_vids": r.choice(["2-4094", "2-100"])} if r.random() < .8 else {}),
                           **({"mtu": r.choice([1400, 9000])} if r.random() < .5 else {}), **({"comments": "a\n"} if r.random() < .4 else {})))
    return rows


def test_the_running_state_out_of_random_differences_on_a_node_with_vnets():
    told = 0
    for seed in range(1500):
        r = random.Random(seed)
        old = some(r)
        new = [dict(x) for x in old]
        x = r.choice(new[2:])
        if r.random() < .3:
            new.remove(x)
        else:
            k, v = r.choice([("mtu", 1400), ("comments", "a\n")])
            x[k] = v if k not in x else None
        if (text := changes(old, new)) is None:
            continue
        rows = [netdiff.plain({k: v for k, v in x.items() if v is not None} | {"priority": p + 2}) for p, x in enumerate(new)] + [device("vnet1", "vnet", mtu=1400)]
        r.shuffle(rows)
        got = netdiff.read(rows, text)
        if got.complete:
            told += 1
            now, was = netstate.view([x for x in got.running if x["type"] != "vnet"])[0], netstate.view([netdiff.plain(x) for x in old])[0]
            assert {n: [p[k] for k in ("mtu", "comment", "members", "vids")] for n, p in now.items()} == {n: [p[k] for k in ("mtu", "comment", "members", "vids")] for n, p in was.items()}, seed
    assert told > 1000
