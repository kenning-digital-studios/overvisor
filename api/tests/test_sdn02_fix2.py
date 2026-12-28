# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2, the second fix round: what is near the findings of the second look and must stay refused or pass, and the two points of the page's review that are the
API's. The findings themselves are in test_sdn02_look2.py."""
from __future__ import annotations

import pytest

from .net02lab import NODES, device, facts, rows_of
from .net02lab import ask as ask_node
from .sdn02lab import Config, apply, ask, aware, diff, file_of, pending, subnet, vnet, world, zone
from .test_net02_write import Lab, make_lab as _make_net_lab  # noqa: F401
from .test_sdn02_fix1 import ON_TOP, broken, deaf
from .test_sdn02_guard import base, guest, guests
from .test_sdn02_look2 import ONE_HAS_IT, RING, on_every_node, ring
from .test_sdn02_write import lab, make_lab  # noqa: F401

AD = {"vlan-protocol": "802.1ad"}


def texts(rows):
    return " ".join(r["text"] for r in rows)


def judge(now, then, rows=None, **more):
    w = world(now, then, rows=rows, **more)
    w.raw = {n: (rows or {}).get(n) or rows_of(int(n[-1])) for n in NODES}
    return apply(w, now, then)


# ---- 1: the number of a QinQ zone ----

def test_vnets_of_a_qinq_zone_with_a_free_number_pass():
    now = Config([zone("cust", "qinq", tag=30)], [vnet("cust1", "cust", 10)])
    assert ask(world(now), "create", "vnet", "cust2", zone="cust", tag=11)[0] == [] == ask(world(now), "change", "vnet", "cust1", tag=12)[0] == ask(world(now), "delete", "vnet", "cust1")[0]


def test_a_vnet_that_somebody_moves_into_an_empty_qinq_zone():
    now = Config([zone("cust", "qinq", tag=30), zone("lab", "simple")], [vnet("apps", "lab")])
    then = now.copy()
    then.vnets["apps"] = vnet("apps", "cust", 10)
    got, no, _ = judge(now, then, on_every_node(ring("vmbr1.30"), is_aware=True), **RING)
    assert "tag_taken" in got and "zone cust" in texts(no)


def test_only_on_the_nodes_of_the_zone():
    rows = {"node3": [*aware(rows_of(3)), ring("vmbr1.30")(3)]}
    assert "tag_taken" in ask(world(Config([zone("cust", "qinq", tag=30)]), rows=rows), "create", "vnet", "cust1", zone="cust", tag=10)[0]
    assert ask(world(Config([zone("cust", "qinq", tag=30, nodes="node1,node2")]), rows=rows), "create", "vnet", "cust1", zone="cust", tag=10)[0] == []


# ---- 2: the protocol of a bridge ----

def with_protocol(**more):
    return Config([zone("cust", "qinq", tag=200, **{**AD, **more}), zone("lab", "simple")], [vnet("cust1", "cust", 10)])


@pytest.mark.parametrize("change", [{"vlan-protocol": None}, {"vlan-protocol": "802.1q"}, {"nodes": "node1"}, {"bridge": "vmbr0"}], ids=["none", "another", "fewer nodes", "another bridge"])
def test_every_way_in_which_the_protocol_of_a_bridge_goes(change):
    now, rows = with_protocol(), on_every_node(is_aware=True)
    then = now.copy()
    then.zones["cust"] = {k: v for k, v in {**now.zones["cust"], **change}.items() if v is not None}
    got, no, _ = judge(now, then, rows)
    assert "bridge_protocol" in got and "whole bridge" in texts(no) and "Proxmox" in texts(no)


def test_a_vnet_that_is_moved_out_takes_the_protocol_with_it():
    now = with_protocol()
    then = now.copy()
    then.vnets["cust1"] = vnet("cust1", "lab")
    assert "bridge_protocol" in judge(now, then, on_every_node(is_aware=True))[0]


def test_where_the_protocol_stays_or_never_ran_nothing_is_refused():
    now, rows = with_protocol(), on_every_node(is_aware=True)
    now.vnets["cust2"] = vnet("cust2", "cust", 11)
    assert ask(world(now, rows=rows), "delete", "vnet", "cust2")[0] == []  # cust1 keeps it
    empty = Config([zone("cust", "qinq", tag=200, **AD)])
    assert ask(world(empty, with_protocol(), rows=rows), "delete", "vnet", "cust1")[0] == []  # it only waits: taking it back changes nothing
    assert ask(world(empty, rows=rows), "delete", "zone", "cust")[0] == []
    assert ask(world(with_protocol()), "delete", "vnet", "cust1")[0] == []  # vmbr1 is not VLAN aware: only the port has the protocol


def test_other_objects_are_not_refused_for_a_protocol_that_is_there():
    now, rows = with_protocol(), on_every_node(is_aware=True)
    now.vnets["apps"] = vnet("apps", "lab")
    assert ask(world(now, rows=rows), "change", "vnet", "apps", alias="Apps")[0] == [] == ask(world(now, rows=rows), "delete", "vnet", "apps")[0]


# ---- 3: a VNet that is moved ----

def test_a_vnet_that_is_moved_where_its_guest_can_follow():
    now = base()
    now.zones["far"] = zone("far", "simple", nodes="node2")
    then = now.copy()
    then.vnets["staff"] = vnet("staff", "far")
    got, no, warn = judge(now, then, **guests(guest(node="node2")))
    assert got == [], no
    assert "guests" in {r["code"] for r in warn}
    got, no, _ = judge(now, then, **guests(guest(node="node1", status="stopped")))
    assert got == ["in_use"] and "far" in texts(no) and "node1" in texts(no) and "lab102" in texts(no)


# ---- 4, 5: zones with an error ----

def test_what_is_still_refused_at_a_zone_with_an_error():
    here = guests(guest(net="virtio=X,bridge=lost"))
    w = world(broken(), rows=ONE_HAS_IT, **here)
    assert ask(w, "change", "zone", "zbad", bridge="vmbr1")[0] == ["carries"]  # another bridge changes the guest's network: only without guests
    assert ask(w, "change", "zone", "zbad", nodes=["node1"], mtu=1400)[0] == ["carries"] and "in_use" in ask(w, "delete", "vnet", "lost")[0]
    assert "no_bridge" in ask(w, "change", "zone", "zbad", nodes=["node1", "node2"])[0]
    rows = {**ONE_HAS_IT, "node2": [*rows_of(2), device("lost.5", "vlan"), device("vmbr5", "bridge", bridge_ports="lost.5")]}
    assert "in_use" in ask(world(broken(), rows=rows, **here), "change", "zone", "zbad", nodes=["node1"])[0]


def test_the_repair_with_a_guest_can_be_applied():
    now = broken()
    then = now.copy()
    then.zones["zbad"]["nodes"] = "node1"
    got, no, _ = judge(now, then, ONE_HAS_IT, **guests(guest(net="virtio=X,bridge=lost")))
    assert got == [], no


def test_only_vnets_and_subnets_of_simple_zones_are_free_of_another_zones_fault():
    w = world(broken())
    assert ask(w, "change", "vnet", "staff", alias="Staff")[0] == ["carries"] == ask(w, "change", "zone", "lab", mtu=1400)[0]
    now = broken()
    then = now.copy()
    then.vnets["apps"] = vnet("apps", "office", 44)  # it was in a Simple zone, and is not any more
    del now.subnets["lab-10.20.50.0-24"], then.subnets["lab-10.20.50.0-24"]
    assert "carries" in judge(now, then)[0]


def test_the_change_in_the_simple_zone_can_be_applied():
    now = broken()
    then = now.copy()
    then.vnets["apps"]["alias"] = "Apps"
    got, no, _ = judge(now, then)
    assert got == [], no


def test_what_a_simple_vnet_really_carries_still_refuses():
    w = world(broken(), rows=on_every_node(lambda i: device("apps", "unknown", cidr=f"10.20.40.2{i}/24")), **RING)
    assert "carries" in ask(w, "change", "vnet", "apps", alias="Apps")[0]


# ---- 7: ways that go silent ----

def way(lab, upstream, *ends):  # noqa: F811
    upstream.hook = lab.px
    if ends:
        deaf(lab, upstream, *ends)


def test_what_was_shown_as_silent_is_sent_back(lab, upstream):  # noqa: F811
    assert lab.new().status_code == 200
    way(lab, upstream, "10.20.0.22")
    w = lab.waits()
    assert w["silent_ways"] == [f"{n} https://10.20.0.22:8006" for n in NODES]
    body = {"digest": w["digest"], "confirm": "acme-lab"}
    r = lab.go("POST", "/apply", body)  # not said that it was seen
    assert (r.status_code, r.json()["error"]) == (409, "changed") and "https://10.20.0.22:8006 does not answer any more for node1, node2, node3" in r.json()["detail"], r.text
    assert lab.px.lock is None and lab.watch.r is None and not any(m == "PUT" for m, _, _ in lab.px.writes)
    way(lab, upstream, "10.20.0.22", "10.20.0.21")  # one more
    r = lab.go("POST", "/apply", {**body, "silent_ways": w["silent_ways"]})
    assert r.json()["error"] == "changed" and "10.20.0.21" in r.json()["detail"] and "10.20.0.22" not in r.json()["detail"], r.text
    way(lab, upstream)  # all answer again: no reason to refuse
    assert lab.go("POST", "/apply", {**body, "silent_ways": w["silent_ways"]}).status_code == 200
    lab.until("applied")


@pytest.mark.parametrize("bad", ["node1", [1], None, {"a": 1}])
def test_silent_ways_is_a_list_of_texts(lab, bad):  # noqa: F811
    r = lab.go("POST", "/apply", {"digest": "0" * 64, "confirm": "acme-lab", "silent_ways": bad})
    assert r.status_code == 422 and lab.px.writes == []


def test_only_the_apply_takes_it(lab):  # noqa: F811
    assert lab.go("DELETE", "/staged", {"digest": "0" * 64, "confirm": "acme-lab", "silent_ways": []}).status_code == 422


def test_the_same_for_the_network_of_a_node(_make_net_lab, upstream):  # noqa: F811
    lab = _make_net_lab()  # noqa: F811
    assert isinstance(lab, Lab) and lab.create().status_code == 200
    w = lab.staged()
    assert w["silent_ways"] == []
    way(lab, upstream, "10.20.0.23")
    r = lab.send("POST", "/node3/apply", {"digest": w["digest"], "confirm": "node3", "silent_ways": []})
    assert (r.status_code, r.json()["error"]) == (409, "changed") and "https://10.20.0.23:8006 does not answer any more for node3" in r.json()["detail"], r.text
    assert lab.watch.r is None and lab.staged()["silent_ways"] == ["node3 https://10.20.0.23:8006"]
    assert lab.apply().status_code == 200


# ---- 8: guests above a VNet ----

def test_guests_above_are_named_once_and_not_for_an_alias():
    rows = {n: [*rows_of(int(n[-1])), *ON_TOP] for n in ("node1", "node2")}
    w = world(base(), rows=rows, **guests(guest(node="node2", net="virtio=X,bridge=vmbr5"), guest(103, node="node1", net="virtio=X,bridge=vmbr5"), guest(104)))
    said = [r["text"] for r in ask(w, "change", "vnet", "staff", tag=12)[2] if r["code"] == "guests"]
    assert len(said) == 1 and said[0].startswith("3 guests are on staff") and all(said[0].count(f"lab{i}") == 1 for i in (102, 103, 104)), said
    assert "guests" not in {r["code"] for r in ask(w, "change", "vnet", "staff", alias="Staff")[2]}


# ---- 9: the DNS server ----

def test_a_dns_server_still_refuses_its_own_address_and_a_new_way_to_it():
    dns = {"dns": {n: {"data": {"dns1": "10.20.61.53"}} for n in NODES}}
    has = {"running": [*rows_of(1), device("eno5.61", "vlan", cidr="10.20.61.5/24")]}
    assert "address_taken" in ask_node(facts(**dns, **has), "change", "eno5.61", cidr="10.20.61.53/24")[0]
    lacks = {"running": [*rows_of(1), device("eno5.61", "vlan", cidr="10.20.62.5/24")]}
    assert "address_pulls" in ask_node(facts(**dns, **lacks), "change", "eno5.61", cidr="10.20.61.6/24")[0]
    staged = {"running": lacks["running"], "staged": has["running"]}  # it only waits, so nobody has judged it
    assert "address_pulls" in ask_node(facts(**dns, **staged), "change", "eno5.61", cidr="10.20.61.6/24")[0]
    w = world(base(), dns={n: {"data": {"dns1": "10.20.50.53"}} for n in NODES})
    assert "address_taken" in ask(w, "change", "subnet", "lab-10.20.50.0-24", vnet_="apps", gateway="10.20.50.53")[0]


# ---- 11: a bridge that has come ----

def test_what_else_nobody_understands_is_still_shown_beside_the_zone():
    now = broken()
    then = now.copy()
    then.vnets["blue"] = vnet("blue", "lab")
    rows = {n: [*rows_of(int(n[-1])), device("vmbr9", "bridge", bridge_ports="eno5")] for n in NODES}
    old, new = {n: file_of(now, n, rows_of(int(n[-1]))) for n in NODES}, {n: file_of(then, n, rows[n]) for n in NODES}
    _, no, _ = apply(world(now, then, rows=rows), now, then, dry={n: diff(old[n], new[n]) for n in NODES})
    assert len(no) == 1 and no[0]["text"].startswith("On node1, node2, node3: the zone zbad has got its bridge vmbr9") and "Apply in Proxmox" in no[0]["text"], no
    _, no, _ = apply(world(now, then, rows=rows), now, then, dry={n: diff(old[n], new[n] + "\nauto odd\niface odd\n\taddress 10.20.77.1/24\n") for n in NODES})
    assert "zbad" in texts(no) and "10.20.77.1" in texts(no), no


# ---- the page's review, 2 and 10 ----

def test_the_simulated_proxmox_gives_the_saved_type():
    [row] = pending({"z": zone("z", bridge="vmbr9")}, {"z": zone("z", "simple")}, "zone")
    assert row == {"zone": "z", "type": "simple", "ipam": "pve", "bridge": "vmbr9", "state": "changed", "pending": {"bridge": "deleted"}}  # as seen on the real one


def test_the_type_of_a_zone_is_in_what_waits(lab):  # noqa: F811
    then = lab.px.now.copy()
    then.zones |= {"lab": zone("lab"), "more": zone("more", "vxlan")}
    del then.zones["office"], then.vnets["staff"], then.vnets["apps"], then.subnets["lab-10.20.50.0-24"]
    lab.px.then = then
    got = {(o["kind"], o["id"]): o for o in lab.waits()["objects"]}
    lab_ = got["zone", "lab"]
    assert (lab_["state"], lab_["before"]["type"], lab_["after"]["type"], lab_["after"]["bridge"]) == ("changed", "simple", "vlan", "vmbr1")
    assert got["zone", "more"]["before"] == {} and got["zone", "more"]["after"]["type"] == "vxlan" and got["zone", "office"]["before"]["type"] == "vlan" and got["zone", "office"]["after"] == {}
    assert "type" not in got["vnet", "staff"]["before"] and "type" not in got["subnet", "lab-10.20.50.0-24"]["before"]


def snat(on, **more):
    c = base()
    c.subnets["lab-10.20.50.0-24"] = subnet("lab", "apps", "10.20.50.0/24", more.pop("gateway", "10.20.50.1"), **({"snat": 1} if on else {}))
    return c


OFF = {"code": "snat_off", "text": "SNAT for 10.20.50.0/24 stops: its guests may lose their way out."}


def test_snat_that_goes_has_its_own_warning():
    name = "lab-10.20.50.0-24"
    warn = ask(world(snat(True)), "change", "subnet", name, vnet_="apps", snat=False)[2]
    assert OFF in warn and "forwarding" not in {r["code"] for r in warn}
    assert OFF in judge(snat(True), snat(False))[2]
    both = ask(world(snat(True)), "change", "subnet", name, vnet_="apps", snat=False, gateway="10.20.50.2")[2]
    assert OFF in both and "10.20.50.2" in texts(r for r in both if r["code"] == "forwarding")
    assert OFF in ask(world(snat(True)), "change", "subnet", name, vnet_="apps", snat=False, gateway=None)[2]
    assert OFF not in ask(world(snat(False), snat(True)), "change", "subnet", name, vnet_="apps", snat=False)[2]  # it never ran


def test_snat_that_comes_does_not_say_that_the_address_comes():
    warn = [r["text"] for r in ask(world(snat(False)), "change", "subnet", "lab-10.20.50.0-24", vnet_="apps", snat=True)[2] if r["code"] == "forwarding"]
    assert len(warn) == 1 and "SNAT" in warn[0] and "get the address" not in warn[0]
    assert [r["code"] for r in ask(world(snat(True)), "change", "vnet", "apps", alias="Apps")[2]] == []
