# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01, fix round 1: beside the review's own tests (test_sdn01_review.py) the edges of each correction, and whole random
clusters against a model that knows what runs and what is saved."""
import random

import pytest

from app import netcarry, sdnstate
from app.netcarry import Iface
from tests.test_net01_contract import lab2  # noqa: F401  (a fixture)
from tests.test_sdn01_contract import OFFICE, SDN, STAFF, UP, URL, VNETS, ZONES, acme, at, data, lost, sdn2, sdn_answer, subnet, vnet, zone_row  # noqa: F401  (sdn2 is a fixture)
from tests.test_sdn01_review import STAFF as STAFF_NETS, VOICE as VOICE_NETS, moved, pve_pending, subnets_of


def typed(kind, node="lab-a"):
    return {**zone_row("office", node), "zone-type": kind}


# ---- the type ----

@pytest.mark.parametrize("rows, want", [
    ([typed("vlan")], "vlan"), ([typed("vlan"), typed("vlan", "lab-b")], "vlan"),
    ([typed("vlan"), typed("vxlan", "lab-b")], "unknown"),  # a node that missed the last apply
    ([], "unknown"), ([{"type": "sdn", "sdn": "office", "node": "lab-a", "status": "ok"}], "unknown"),  # up to 9.0
    ([{**typed("vlan"), "network": "other"}], "unknown"), ([{**typed("vlan"), "zone-type": ["x"]}], "unknown")])
def test_the_type_that_runs_comes_from_the_resources(sdn2, rows, want):  # noqa: F811
    row = {"zone": "office", **pve_pending({"type": "vlan", "bridge": "vmbr0"}, {"type": "simple", "bridge": "vmbr0"})}
    z = data(sdn2({**SDN, ZONES: [row]}, rows))["zones"][0]
    assert (z["state"], z["type"], z["pending"]) == ("changed", want, {"type": "simple"})


def test_a_type_that_does_not_change_does_not_wait(sdn2):  # noqa: F811
    row = {"zone": "office", "type": "vlan", "bridge": "vmbr0", "state": "changed", "pending": {"mtu": 9000}}
    z = data(sdn2({**SDN, ZONES: [row]}, UP))["zones"][0]
    assert (z["type"], z["pending"]) == ("vlan", {"mtu": 9000})


@pytest.mark.parametrize("state", [None, "deleted", "new"])
def test_where_only_one_type_has_a_say_no_other_read_is_needed(state):
    row = {"zone": "a", "type": "vlan", **({"state": state, "pending": {}} if state else {})}
    assert netcarry.running_type(row, {"error": "timeout"}) == "vlan"


def test_a_zone_of_a_type_that_is_not_known_may_run_on_any_interface():
    """The Nodes page and the later guard: rather unknown than missing."""
    rows = [Iface("eno1"), Iface("vmbr0", "bridge", addresses=["10.20.0.21/24"], gateways=["10.20.0.1"], members=["eno1"])]
    reads = {"status": {"data": [{"type": "node", "name": "node1", "ip": "10.20.0.21", "online": 1}]}, "vnets": {"data": []}, "guests": {"data": []}, "storage": {"data": []},
             "corosync": {"data": []}, "options": {"data": {}}, "zones": {"data": [{"zone": "a", "type": "simple", "state": "changed", "pending": {"peers": "deleted"}, "peers": "10.20.0.22"}]}}

    def about(resources):
        got = netcarry.carries("node1", rows, {**reads, "resources": resources})
        return {(c["what"], c["how"]) for c in got["vmbr0"] if "zone a" in c["detail"] and not c["after"]}
    row = {"type": "network", "network-type": "zone", "network": "a", "node": "node1", "status": "available"}
    assert about({"data": [{**row, "zone-type": "vxlan"}]}) == {("sdn", "subnet")}
    for unsaid in ({"data": []}, {"error": "timeout"}, {"data": [row]}):
        assert about(unsaid) == {("unknown", "not_told")}


# ---- subnets ----

RUNS, WAITS = {"gateway": "10.20.60.1"}, {"gateway": "10.20.60.254"}


def test_a_moved_subnet_runs_in_the_old_vnet_and_waits_in_the_new_one(make, upstream):
    moved(upstream)
    c = make()
    assert subnets_of(c, "staff") == [subnet("10.20.60.0/24", "deleted", **RUNS)]
    assert subnets_of(c, "voice") == [subnet("10.20.60.0/24", "new", WAITS, running=False)]
    paths = [(r.url.path.split("/")[-2], dict(r.url.params)) for r in upstream.calls if r.url.path.endswith("/subnets")]
    # the VNets of the zone that run, and only them, once more
    assert sorted(v for v, p in paths if p == {"running": "1"}) == ["staff", "voice"] and len(paths) == len(ACME_VNETS) + 2


ACME_VNETS = ("apps", "bench", "print", "staff", "visitor", "voice")


def fails(upstream, path, status=500):
    usual = upstream.override
    upstream.override = lambda p, params: (status, {"data": None}) if p == path and params.get("running") else usual(p, params)


def test_the_running_list_of_the_new_vnet_fails(make, upstream):
    """Found in the old one: so it does not run in the new one, and the error is said all the same."""
    moved(upstream)
    fails(upstream, VOICE_NETS)
    d = data(make().get(URL))
    of = {v["vnet"]: v["subnets"] for v in d["vnets"]}
    assert of["voice"] == [subnet("10.20.60.0/24", "new", WAITS, running=False)] and of["staff"] == [subnet("10.20.60.0/24", "deleted", **RUNS)]
    assert lost("sdn.subnets/voice", "pve_error") in d["errors"]


def test_the_running_list_of_the_old_vnet_fails(make, upstream):
    """It may be there: that VNet's subnets are not known, and never an empty list."""
    moved(upstream)
    fails(upstream, STAFF_NETS)
    d = data(make().get(URL))
    of = {v["vnet"]: v["subnets"] for v in d["vnets"]}
    assert of["staff"] is None and of["voice"] == [subnet("10.20.60.0/24", "new", WAITS, running=False)]
    assert lost("sdn.subnets/staff", "pve_error") in d["errors"]


def test_no_running_list_can_be_read(make, upstream):
    moved(upstream)
    fails(upstream, STAFF_NETS)
    fails(upstream, VOICE_NETS)
    d = data(make().get(URL))
    of = {v["vnet"]: v["subnets"] for v in d["vnets"]}
    assert of["staff"] is None
    assert of["voice"] == [{**subnet("10.20.60.0/24", "changed", WAITS, gateway="unknown")}]
    assert [e["scope"] for e in d["errors"] if "subnets" in e["scope"]] == ["sdn.subnets/staff", "sdn.subnets/voice"]


def test_a_subnet_that_changes_where_it_is_stays_there(sdn2):  # noqa: F811
    row = {"subnet": "office-10.20.60.0-24", "cidr": "10.20.60.0/24", "type": "subnet", "vnet": "staff", **RUNS, "state": "changed", "pending": WAITS}
    assert data(sdn2({**SDN, STAFF_NETS: [row]}, UP))["vnets"][0]["subnets"] == [subnet("10.20.60.0/24", "changed", WAITS, **RUNS)]


# ---- the bridge of a zone that Proxmox calls available ----

@pytest.mark.parametrize("bridge, more, want", [
    ("vmbr0", {}, at("lab-a")), ("vmbr9", {}, at("lab-a", "unknown", "bridge vmbr9 is not listed")),
    ("vmbr9", {"/nodes/lab-a/network": 595}, at("lab-a"))])  # not read: then Proxmox's word is all there is
def test_a_bridge_that_the_node_does_not_list(sdn2, bridge, more, want):  # noqa: F811
    d = data(sdn2({**SDN, ZONES: [{**SDN[ZONES][0], "bridge": bridge}], **more}, UP))
    assert d["zones"][0]["nodes"] == [want]


def test_an_error_of_proxmox_stays_an_error(sdn2):  # noqa: F811
    d = data(sdn2({**SDN, ZONES: [{**SDN[ZONES][0], "bridge": "vmbr9"}], "/nodes/lab-a/sdn/zones/office/content": [{"vnet": "staff", "status": "error", "statusmsg": "missing vmbr9"}]},
                  [zone_row("office", "lab-a", "error")]))
    assert d["zones"][0]["nodes"] == [at("lab-a", "error", "missing vmbr9")]


# ---- values ----

def test_an_alias_that_changes_only_in_what_is_cut_still_waits(sdn2):  # noqa: F811
    row = {"vnet": "staff", "type": "vnet", "zone": "office", "alias": "Guests, password: hunter2", "state": "changed", "pending": {"alias": "Guests, password: hunter3"}}
    r = sdn2({**SDN, VNETS: [row]}, UP)
    v = data(r)["vnets"][0]
    assert "hunter" not in r.text and v["alias"] == v["running"]["alias"] == v["pending"]["alias"] == "Guests, password: <redacted>"


@pytest.mark.parametrize("alias", ["Key uplink", "Guests of the token ring", "# 5", "deleted", "Büro"])
def test_an_ordinary_alias_stays(alias):
    assert sdnstate.value("alias", alias) == alias


def test_settings_that_are_not_known_set_and_taken_away():
    row = {"zone": "a", "type": "evpn", "exitnodes-primary": "node1", "rt-import": "1:1", "state": "changed",
           "pending": {"exitnodes-primary": "deleted", "rt-import": "2:2", "advertise-subnets": 1}}
    state, running, pending = sdnstate.sides(row, "zone")
    assert running == {"other": ["exitnodes-primary", "rt-import"]}
    assert pending == {"other": ["advertise-subnets", "rt-import"], "other_removed": ["exitnodes-primary"]}


def test_the_alias_deleted_of_a_vnet_that_runs_is_a_limit():
    """Proxmox's word for "taken away" and the same text cannot be told apart there."""
    row = {"vnet": "v", "type": "vnet", "zone": "a", "alias": "One", "state": "changed", "pending": {"alias": "deleted"}}
    assert sdnstate.sides(row, "vnet")[2] == {"alias": None}


def test_the_nodes_of_the_answer(make, upstream):
    acme(upstream)
    assert data(make().get(URL))["nodes"] == [{"node": f"node{i}", "online": i != 5} for i in range(1, 6)]


# ---- whole random clusters ----

def random_side(r, names):
    """Zones, VNets and subnets as one side of Proxmox's configuration has them: name → settings; a subnet's name is zone and network."""
    zones = {z: {"type": r.choice(["vlan", "simple", "vxlan"]), **({"mtu": r.choice([1450, 9000])} if r.random() < 0.5 else {})} for z in ("za", "zb") if r.random() < 0.8}
    vnets = {v: {"type": "vnet", "zone": r.choice(list(zones)), **({"tag": r.choice([5, 6])} if r.random() < 0.5 else {})} for v in names if zones and r.random() < 0.7}
    nets = {}
    for net in ("10.20.50.0", "10.20.51.0"):
        if vnets and r.random() < 0.7:
            v = r.choice(list(vnets))
            nets[f"{vnets[v]['zone']}-{net}-24"] = {"type": "subnet", "vnet": v, **({"gateway": net[:-1] + r.choice("12")} if r.random() < 0.7 else {})}
    return zones, vnets, nets


def test_random_clusters_against_what_runs_and_what_is_saved():
    r, seen = random.Random("sdn01 fix 1"), set()
    for _ in range(4000):
        now, then = random_side(r, ("v1", "v2", "v3")), random_side(r, ("v1", "v2", "v3"))

        def rows(i, name):
            return [{name: k, **pve_pending(now[i].get(k), then[i].get(k))} for k in sorted({*now[i], *then[i]})]
        zones, vnets, nets = rows(0, "zone"), rows(1, "vnet"), rows(2, "subnet")
        resources = {"data": [{"type": "node", "node": "n1", "status": "online"},
                              *({"type": "network", "network-type": "zone", "network": z, "zone-type": s["type"], "node": "n1", "status": "available"} for z, s in now[0].items())]}
        listed = {"zones": {"data": zones}, "vnets": {"data": vnets}, "resources": resources, "status": {"error": "timeout"}, "guests": {"data": []}, "content": {},
                  "subnets": {v["vnet"]: {"data": [s for s in nets if s["vnet"] == v["vnet"]]} for v in vnets}, **{k: {"data": 0} for k in sdnstate.OTHERS}}
        again = sdnstate.asked_again(listed["vnets"], listed["subnets"])
        assert not again or any(s.get("state") == "changed" for s in nets)
        listed["runs"] = {v: {"data": [{"subnet": k, **s} for k, s in now[2].items() if s["vnet"] == v]} for v in again}
        d = sdnstate.answer(listed, {"n1": {"error": "timeout"}})
        for z in d["zones"]:
            runs, saved = now[0].get(z["zone"]), then[0].get(z["zone"])
            assert z["type"] == (runs or saved)["type"]
            assert (z["pending"] or {}).get("type") == (saved["type"] if runs and saved and runs["type"] != saved["type"] else None)
            seen.add("type" if "type" in (z["pending"] or {}) else z["state"])
        truth = {}
        for v in d["vnets"]:
            here = {}
            for k in {*now[2], *then[2]}:
                runs, saved = ({"gateway": s.get("gateway")} if (s := side[2].get(k)) and s["vnet"] == v["vnet"] else None for side in (now, then))
                if runs or saved:
                    state = "new" if not runs else "deleted" if not saved else "changed" if runs != saved else None
                    here[sdnstate.cidr_of({"subnet": k}), k.split("-")[0]] = (state, runs and runs["gateway"], saved and saved["gateway"])
            truth[v["vnet"]] = [(c, x[0], x[1]) for (c, _), x in here.items()]
            got = [(s["cidr"], s["state"], None if s["running"] is None else s["running"].get("gateway"),
                    None if s["state"] == "deleted" else (s["pending"] or {}).get("gateway", (s["running"] or {}).get("gateway"))) for s in v["subnets"]]
            assert sorted(got, key=repr) == sorted(((c, *x) for (c, _), x in here.items()), key=repr)
            seen |= {f"subnet {x[0]}" for x in here.values()}
            seen |= {"moved" for k in now[2] if k in then[2] and now[2][k]["vnet"] != then[2][k]["vnet"]}
        # and with some of the additional reads lost: what is said is still true, and nothing is left out in silence
        lost_ = {v for v in again if r.random() < 0.5}
        listed["runs"] |= {v: {"error": "timeout"} for v in lost_}
        d = sdnstate.answer(listed, {"n1": {"error": "timeout"}})
        assert {e["scope"] for e in d["errors"] if "subnets" in e["scope"]} == {f"sdn.subnets/{v}" for v in lost_}
        for v in d["vnets"]:
            if v["subnets"] is None:
                assert v["vnet"] in lost_
                seen.add("not read")
                continue
            assert len(v["subnets"]) == len(truth[v["vnet"]])
            for s in v["subnets"]:
                what = truth[v["vnet"]]
                if set((s["running"] or {}).values()) == {"unknown"}:
                    assert v["vnet"] in lost_
                    seen.add("running unknown")
                else:
                    assert (s["cidr"], s["state"], (s["running"] or {}).get("gateway")) in what
    assert seen == {None, "new", "changed", "deleted", "type", "subnet None", "subnet new", "subnet changed", "subnet deleted", "moved", "not read", "running unknown"}


def test_the_nodes_page_says_of_waiting_zones_what_it_says_of_those_that_run():
    """For every pair of types: the chips of what is carried now are those of a list that has only what runs. When no read has the type that runs, a chip may be
    missing only on an interface that says "unknown" about this zone."""
    r, seen = random.Random("sdn01 fix 1 nodes"), {"same": 0, "unknown": 0}
    rows = [Iface("eno1"), Iface("eno2"), Iface("vmbr0", "bridge", addresses=["10.20.0.21/24"], gateways=["10.20.0.1"], members=["eno1"]), Iface("vmbr1", "bridge", members=["eno2"])]
    kinds = {"vlan": {"bridge": "vmbr1"}, "qinq": {"bridge": "vmbr0", "tag": 5}, "simple": {}, "vxlan": {"peers": "10.20.0.21,10.20.0.22"}, "evpn": {"controller": "c1"}, "faucet": {}}
    base = {"status": {"data": [{"type": "node", "name": "node1", "ip": "10.20.0.21", "online": 1}]}, "vnets": {"data": []}, "guests": {"data": []}, "storage": {"data": []},
            "corosync": {"data": []}, "options": {"data": {}}}

    def now(zones, resources):
        got = netcarry.carries("node1", rows, {**base, "zones": {"data": zones}, "resources": {"data": resources}})
        return {n: {(c["what"], c["detail"]) for c in chips if not c["after"]} for n, chips in got.items()}
    for was in kinds:
        for will in kinds:
            for _ in range(20):
                a, b = ({"type": k, **kinds[k], **({"nodes": "node1"} if r.random() < 0.3 else {}), **({"mtu": 1450} if r.random() < 0.3 else {})} for k in (was, will))
                running, listed = [{"zone": "a", **a}], [{"zone": "a", **pve_pending(a, b)}]
                state = {"type": "network", "network-type": "zone", "network": "a", "node": "node1", "status": "available"}
                want = now(running, [])
                assert now(listed, [{**state, "zone-type": was}]) == want
                seen["same"] += 1
                untold = now(listed, [state])
                for n in want:
                    assert want[n] <= untold[n] or any(what == "unknown" and "zone a" in detail for what, detail in untold[n]), (n, a, b)
                    seen["unknown"] += not want[n] <= untold[n]
    assert seen["same"] == 720 and seen["unknown"] > 50
