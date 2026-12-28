# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: the last look before the merge. The first four parts are its findings, repaired since; the rest was tried and is right."""
from __future__ import annotations

import pytest

from app import netguard

from .net02lab import NODES, changed, device, facts, rows_of
from .net02lab import ask as ask_node
from .sdn02lab import Config, apply, ask, diff, file_of, subnet, vnet, world, zone
from .test_sdn02_fix1 import broken
from .test_sdn02_guard import base, guest, guests
from .test_sdn02_look2 import ONE_HAS_IT, on_every_node
from .test_sdn02_look2 import walk as walk_with_faults
from .test_sdn02_walk import walk
from .test_sdn02_watch import World, make

DNS = {"dns": {n: {"data": {"dns1": "10.20.61.53"}} for n in NODES}}
NAS = {"storage": {"data": [{"storage": "nas", "type": "nfs", "server": "10.20.61.53"}]}}


def of_sdn(w, now, then, rows, dry=None):
    w.raw = {n: rows.get(n) or rows_of(int(n[-1])) for n in NODES}
    return apply(w, now, then, dry=dry)


# ---- 1: an interface that is down, and comes up with the apply over the DNS server ----

DOWN = [*rows_of(1), device("eno5.61", "vlan", active=0, cidr="10.20.61.5/24")]  # starts with the node; the way to 10.20.61.53 is the gateway now


@pytest.mark.parametrize("more", [pytest.param(DNS, id="dns"), pytest.param(NAS, id="storage")])
@pytest.mark.parametrize("where", ["SDN", "NET-01"])
def test_what_comes_up_over_an_address_that_the_node_needs(where, more):
    if where == "SDN":
        now = base()
        then = now.copy()
        then.vnets["staff"]["alias"] = "Office"
        got = of_sdn(world(now, then, rows={"node1": DOWN}, **more), now, then, {"node1": DOWN})[0]
    else:
        f = facts(running=DOWN, staged=changed(DOWN, "eno7", comments="Lab\n"), **more)
        got = [r["code"] for r in netguard.staged(f, f.nodes["node1"].changes)[0]]
    assert "carries" in got


def test_the_dns_servers_own_address_is_never_given_to_a_node():
    got = ask(world(base(), dns={n: {"data": {"dns1": "10.20.50.53"}} for n in NODES}), "change", "subnet", "lab-10.20.50.0-24", vnet_="apps", gateway="10.20.50.53")[0]
    assert "address_taken" in got
    up = [*rows_of(1), device("eno5.61", "vlan", cidr="10.20.61.5/24")]
    assert "address_taken" in ask_node(facts(running=up, **DNS), "change", "eno5.61", cidr="10.20.61.53/24")[0]


# ---- 2: 802.1Q is what a bridge has anyway ----

@pytest.mark.parametrize("what", [("delete", "vnet", {}), pytest.param(("change", "zone", {"vlan_protocol": None}), id="the protocol is left empty, as the text asks")])
def test_a_qinq_zone_with_the_usual_protocol_can_go(what):
    op, kind, more = what
    w = world(Config([zone("cust", "qinq", tag=200, **{"vlan-protocol": "802.1q"})], [vnet("cust1", "cust", 10)]), rows=on_every_node(is_aware=True))
    got, no, _ = ask(w, op, kind, "cust1" if kind == "vnet" else "cust", **more)
    assert got == [], no


def test_one_of_two_vnets_goes_and_a_zone_without_a_protocol_too():
    rows = on_every_node(is_aware=True)
    two = Config([zone("cust", "qinq", tag=200, **{"vlan-protocol": "802.1ad"})], [vnet("cust1", "cust", 10), vnet("cust2", "cust", 11)])
    assert ask(world(two, rows=rows), "delete", "vnet", "cust1")[0] == []
    plain = Config([zone("cust", "qinq", tag=200)], [vnet("cust1", "cust", 10)])
    assert ask(world(plain, rows=rows), "delete", "vnet", "cust1")[0] == ask(world(plain, rows=rows), "change", "vnet", "cust1", alias="Lab")[0] == []


# ---- 3: the zone is limited to the node that got its bridge by hand ----

def test_the_refusal_names_the_zone_also_when_its_nodes_wait():
    now = broken()
    then = now.copy()
    then.zones["zbad"]["nodes"] = "node1"
    dry = {n: diff(file_of(now, n, rows_of(int(n[-1]))), file_of(then, n, ONE_HAS_IT.get(n) or rows_of(int(n[-1])))) for n in NODES}  # the files are from before the bridge came
    got, no, _ = of_sdn(world(now, then, rows=ONE_HAS_IT), now, then, ONE_HAS_IT, dry)
    assert "not_understood" in got  # right
    assert "zbad" in " ".join(r["text"] for r in no)


# ---- 4: every node is back, and the refusal of a change says that one is not ----

def test_why_nothing_can_be_changed_while_every_node_answers_again():
    w = make(World())
    w.r = {"kind": "sdn", "state": "no_answer", "node": "", "nodes": list(NODES), "silent": []}
    assert w.busy and "does not answer" not in w.why()


# ---- tried, and right ----

def test_a_vnet_below_another_zone_and_what_it_carries_stay_judged():
    c = Config([zone("lab", "simple"), zone("up", bridge="apps")], [vnet("apps", "lab"), vnet("upv", "up", 30)])
    assert "in_use" in ask(world(c), "delete", "vnet", "apps")[0]
    nas = {"storage": {"data": [{"storage": "nas", "type": "nfs", "server": "10.20.50.5"}]}}
    assert "carries" in ask(world(broken(), **nas), "delete", "subnet", "lab-10.20.50.0-24")[0]  # always_simple skips one chip and no other
    assert "carries" in ask(world(broken()), "change", "vnet", "staff", alias="Lab")[0]  # and not for a VLAN zone


def test_a_repair_leaves_no_guest_behind():
    c = broken()
    c.zones["zbad"]["nodes"] = "node2"
    w = world(c, rows=ONE_HAS_IT, **guests(guest(node="node2", net="virtio=X,bridge=lost")))
    assert "in_use" in ask(w, "change", "zone", "zbad", nodes=["node1"])[0] and "no_bridge" in ask(w, "change", "zone", "zbad", nodes=["node1", "node2"])[0]


def test_snat_that_goes_is_said():
    s = Config([zone("lab", "simple")], [vnet("apps", "lab")], [subnet("lab", "apps", "10.20.50.0/24", "10.20.50.1", snat=1)])
    for more in ({"snat": False}, {"snat": False, "gateway": None}):
        assert [r["code"] for r in ask(world(s), "change", "subnet", "lab-10.20.50.0-24", vnet_="apps", **more)[2]] == ["snat_off"]


@pytest.mark.parametrize("seed", range(91000, 91003))
def test_the_walk_with_faults_from_new_seeds(seed):
    (allowed, _, _), bad = walk_with_faults(seed)
    assert bad == [] and allowed >= 20


def test_the_first_walk_from_a_new_seed():
    assert walk(92000)[2] == []
