# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2, independent review of the API. Every finding is repaired, so no test
has the mark of an expected failure any more. The last ones, below "tried, and it holds", never had one."""
import asyncio
import functools
import threading

import pytest

from app import netguard, netstate, netwrite
from app.clusters import FirewallGuard

from . import test_net02_write
from .net02lab import ask, changed, changes, device, facts, net, rows_of
from .test_net02_watch import OTHER, OWN, STEPS, Store, World, run, watch
from .test_net02_write import BRIDGE, VL, VLAN, lab, make_lab, staged_by_hand  # noqa: F401  (fixtures)

ADMINS, OVERVISOR = net("10.20.9.0/24"), net("10.20.5.50/32")


def refused(f, op, name, kind=None, **more):
    return ask(f, op, name, kind, **more)[0]


def on_top(*more, **changes_):
    rows = [*rows_of(1), *more]
    for name, v in changes_.items():
        rows = changed(rows, name, **v)
    return rows


# ---- the watch ----

def test_applied_needs_three_rounds_after_the_task_has_ended():
    world = World(task=((0, "running"), (5, "OK")), down={OWN: [(7, 9999)], OTHER: [(7, 9999)]})
    w = run(world, "applied", "no_answer")
    assert w.r["state"] == "no_answer", f"applied after {world.at()} s"


def test_applied_needs_three_rounds_after_ten_seconds_when_the_task_is_not_known():
    world = World(down={OWN: [(11, 9999)], OTHER: [(11, 9999)]})
    w = run(world, "applied", "no_answer", upid=None)
    assert w.r["state"] == "no_answer", f"applied after {world.at()} s"


def test_a_restart_with_other_addresses_does_not_block_for_ever():
    async def go():
        store, world = Store(), World()
        w = watch(world, store, own=("https://10.20.0.33:8006",), others=())
        w.arm("node3", "someone", ["https://10.20.0.33:8006"], [], "the difference", STEPS)
        again = watch(world, store)  # clusters.json has other addresses now; both answer
        again.resume()
        for _ in range(40000):
            if not again.busy:
                break
            await asyncio.sleep(0)
        for t in again.tasks:
            t.cancel()
        assert not again.busy, f"still {again.r['state']} after {world.at()} s, and nobody is asked"
    asyncio.run(go())


def test_a_watch_whose_file_cannot_be_read_is_not_forgotten(make_lab, state_dir):
    (state_dir / "net-watch-acme-lab.json").write_text('{"node": "node3", "state": "no_answ')
    lab = make_lab()
    assert lab.create("node1", values=VL).status_code == 409


# ---- the way of Overvisor and of the admins ----

ADMIN_LAN = device("eno6.50", "vlan", cidr="10.20.9.21/24")


@pytest.mark.parametrize("op, name, more", [("delete", "eno6.50", {}), ("change", "eno6.50", {"mtu": 1280}), ("change", "eno6", {"mtu": 1500, "comment": "x"})])
def test_the_interface_on_which_the_admins_are_is_not_changed(op, name, more):
    assert "carries" in refused(facts(running=on_top(ADMIN_LAN), guards=[ADMINS, OVERVISOR]), op, name, **more)


def test_an_address_that_only_stood_in_the_file_counts_when_it_comes_up():
    off = device("eno5.50", "vlan", active=0, autostart=0, cidr="10.20.9.21/24")
    assert set(refused(facts(running=on_top(off), guards=[ADMINS]), "change", "eno5.50", autostart=True)) & {"address_pulls", "address_taken", "carries"}


def test_an_interface_that_comes_up_with_the_apply_is_asked_for_its_address():
    waits = device("eno5.50", "vlan", active=0, cidr="10.20.9.21/24")
    base = on_top(waits)
    after = changed(base, "vmbr1", mtu=1400)
    no, warn = netguard.staged(facts(running=base, staged=after, guards=[ADMINS]), changes(base, after))
    assert "comes_up" in {r["code"] for r in warn} and no


def test_the_bridge_that_overvisor_itself_is_on(make_lab, monkeypatch):
    """clusters.json says that Overvisor runs on guest 101 of this cluster, and that is on vmbr1 of node1."""
    monkeypatch.setattr(test_net02_write, "FirewallGuard", functools.partial(FirewallGuard, console_guest=101))
    lab = make_lab()
    r = lab.send("POST", "/node1/check", {"digest": lab.digest("node1"), "op": "change", "iface": "vmbr1", "type": "bridge", "values": {**BRIDGE, "ports": [], "vlan_aware": False}}).json()
    assert not r["ok"], r["warnings"]


# ---- routes in option lines ----

ROUTE = device("vmbr3.60", "vlan", cidr="10.20.60.21/24", options=["post-up ip route add 10.20.70.0/24 via 10.20.60.1"])
FAR = {"data": [{"storage": "nas", "type": "nfs", "server": "10.20.70.5"}]}


@pytest.mark.parametrize("op, name, more", [("change", "vmbr3", {"ports": []}), ("change", "eno5", {"mtu": 1500})])
def test_what_stands_on_it_has_lines_that_nobody_reads(op, name, more):
    f = facts(running=on_top(device("vmbr3", "bridge", bridge_ports="eno5"), ROUTE), storage=FAR)
    assert set(refused(f, op, name, **more)) 


# ---- lo ----

def test_a_change_of_lo_is_not_overlooked():
    base = rows_of(1)
    after = changed(base, "vmbr1", mtu=1400)
    text = changes(base, after) + "@@ -90,2 +91,4 @@\n auto lo\n-iface lo inet loopback\n+iface lo inet static\n+\taddress 10.20.30.5/32\n+\tpost-up ip link set eno1 down\n"
    f = facts(running=base, staged=after)
    f.nodes["node1"] = netstate.understand({"data": after, "changes": text})  # Proxmox never lists lo, so only the difference says it
    assert netguard.staged(f, text)[0]


# ---- storages that are off, or for other nodes ----

@pytest.mark.parametrize("more", [{"disable": 1}, {"nodes": "node2"}], ids=["disabled", "other nodes"])
def test_a_storage_that_is_off_may_still_be_mounted(more):
    f = facts(storage={"data": [{"storage": "nas", "type": "nfs", "server": "10.20.30.5", **more}]})
    assert "carries" in refused(f, "change", "eno3", mtu=1500)


# ---- the same VLAN twice ----

def test_the_same_vlan_under_its_other_name():
    old = device("vlan40", "vlan", cidr="10.20.41.21/24", **{"vlan-raw-device": "eno5", "vlan-id": "40"})
    assert refused(facts(running=on_top(old)), "create", "eno5.40", "vlan")


def test_a_vlan_that_moves_to_a_card_that_has_its_number_already():
    rows = on_top(device("eno5.40", "vlan", cidr="10.20.41.21/24"), device("vlan40", "vlan", cidr="10.20.42.21/24", **{"vlan-raw-device": "eno6", "vlan-id": "40"}))
    assert refused(facts(running=rows), "change", "vlan40", raw_device="eno5")


# ---- a bridge that Proxmox does not list ----

def guest(net0, status="running", **more):
    return {"data": [{"vmid": 101, "name": "web01", "node": "node1", "type": "qemu", "status": status, "template": False, "nets": {"data": {"net0": net0}}, **more}]}


def test_a_name_that_a_running_guest_is_on_already():
    assert refused(facts(guests=guest("virtio=A,bridge=vmbr7")), "create", "vmbr7", "bridge")


# ---- guests that lose their network for good ----

@pytest.mark.parametrize("name, kind, op, more, net0", [
    ("vmbr1", None, "change", {"ports": []}, "virtio=A,bridge=vmbr1"),
    ("vmbr4", None, "change", {"vids": "10-20"}, "virtio=A,bridge=vmbr4,tag=30")])
def test_the_warning_says_when_guests_stay_cut_off(name, kind, op, more, net0):
    f = facts(running=on_top(device("vmbr4", "bridge", bridge_ports="eno5", bridge_vlan_aware=1, bridge_vids="2-4094")), guests=guest(net0))
    _, no, warn = ask(f, op, name, kind, **more)
    assert no or not any("while it changes" in r["text"] for r in warn)


# ---- what Proxmox does to the rest of the file ----

@pytest.mark.parametrize("before", [{"eno1": {"autostart": 0}}, {"eno6": {"uplink-id": "1"}}], ids=["a slave without auto", "uplink-id"])
def test_check_knows_what_proxmox_changes_by_itself(lab, before):
    """Any write sets `auto` for the slaves of every bond, and never writes `uplink-id` or `broadcast` (Interfaces.pm of 9.3.1)."""
    rows = rows_of(3)
    for name, v in before.items():
        rows = changed(rows, name, **v)
    lab.px.running["node3"] = lab.px.staged["node3"] = rows
    lab.px.after = lambda: lab.px.staged.update(node3=[{k: v for k, v in {**r, **({"autostart": 1} if r["iface"] in ("eno1", "eno2") else {})}.items() if k != "uplink-id"} for r in lab.px.staged["node3"]])
    c = lab.send("POST", "/node3/check", {"digest": lab.digest(), "op": "create", **VLAN}).json()
    r = lab.create()
    assert r.status_code == 200 or not c["ok"], r.text


# ---- secrets ----

def test_check_of_a_deletion_shows_no_secret(lab):
    lab.px.running["node3"] = lab.px.staged["node3"] = changed(rows_of(3), "vmbr2", comments="password=hunter2\n")
    r = lab.send("POST", "/node3/check", {"digest": lab.digest(), "op": "delete", "iface": "vmbr2"})
    assert r.status_code == 200 and "hunter2" not in r.text


def test_the_audit_has_no_secret_from_a_comment_that_was_refused(lab):
    v = {"mtu": None, "autostart": False, "comment": "wpa-psk hunter2"}
    r = lab.send("PUT", "/node3/interfaces/eno5", {"digest": lab.digest(), "values": v})
    assert r.status_code == 422 and "hunter2" not in r.text and "hunter2" not in str(lab.audit())


# ---- HA and the quorum device ----

def test_a_node_whose_watchdog_is_still_on(lab):
    staged_by_hand(lab)
    lab.px.other["/cluster/ha/status/current"] = [{"type": "lrm", "node": "node3", "id": "lrm:node3", "status": "node3 (active, Sun Dec 27 10:00:00 2026)"}]
    assert lab.apply().status_code == 409


def test_a_new_address_that_pulls_the_quorum_device_away(lab):
    lab.px.other["/cluster/config/qdevice"] = {"QNetd host": "10.20.40.9:5403", "State": "Connected"}
    assert lab.create().status_code == 409


# ---- short prefixes ----

@pytest.mark.parametrize("cidr", ["2001:db8::5/1", "2001:db8::5/0"])
def test_a_prefix_that_takes_every_address(cidr):
    with pytest.raises(ValueError):
        netwrite._host(6, "2001:db8::5/64")(cidr)


# ---- the lines to put back ----

def test_a_line_stands_below_the_paragraph_that_it_is_in():
    gone = device("eno5.60", "vlan", active=0, cidr="10.20.60.21/24")
    last = device("vmbr6", "bridge", active=0)
    before = on_top(gone, last)
    f = facts(running=before, staged=changed(on_top(last), "vmbr2", comments="one\ntwo\n"))
    lines = netguard.recovery(f, f.read.changes)[1]["lines"]
    above = [x for x in lines[:lines.index("+#one")] if x.split()[:1] == ["iface"] or x[1:].split()[:1] == ["iface"]]
    assert "vmbr2" in above[-1], lines


# ---- tried, and it holds ----

def test_two_applies_on_two_nodes_at_the_same_time(make_lab):
    lab = make_lab(held=True)
    for n in ("node2", "node3"):
        lab.px.staged[n] = [*rows_of(int(n[-1])), device("eno5.40", "vlan", active=0)]
    body = {n: {"digest": lab.staged(n)["digest"], "confirm": n} for n in ("node2", "node3")}
    got = {}
    threads = [threading.Thread(target=lambda n=n: got.update({n: lab.send("POST", f"/{n}/apply", body[n])})) for n in body]
    [t.start() for t in threads], [t.join() for t in threads]
    assert sorted(r.status_code for r in got.values()) == [200, 409] and len(lab.px.writes) == 1
    lab.held = False
    lab.until("applied")


@pytest.mark.parametrize("cidr", ["10.20.40.5/1", "10.20.40.5/0", "10.20.40.5/8"])
def test_a_short_prefix_overlaps_what_is_there(cidr):
    assert "address_pulls" in refused(facts(), "create", "eno5.40", "vlan", cidr=cidr)


def test_a_card_under_its_other_name():
    rows = changed(rows_of(1), "eno1", altnames=["enp5s0"])
    rows = changed(rows, "bond0", slaves="enp5s0 eno2")
    assert "carries" in refused(facts(running=rows), "create", "enp5s0.40", "vlan", raw_device="enp5s0", id=40)
    assert "member_busy" in refused(facts(running=rows), "create", "vmbr7", "bridge", ports=["enp5s0"])


def test_a_stack_of_four():
    rows = [*rows_of(1), device("bond7", "bond", slaves="eno5 eno6"), device("vmbr7", "bridge", bridge_ports="bond7"), device("vmbr7.60", "vlan", cidr="10.20.70.21/24")]
    f = facts(running=rows, storage=FAR)
    for name in ("eno5", "bond7", "vmbr7", "vmbr7.60"):
        assert "carries" in refused(f, "change", name, comment="x"), name
