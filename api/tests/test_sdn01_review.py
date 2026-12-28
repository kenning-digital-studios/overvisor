# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 1: independent review. The findings are F1 to F8; each test with such a
number in its name failed before fix round 1. The others are checks that held from the start. The model `pve_pending` was written from a real cluster's answers before app/sdnstate.py was read, and compared afterwards with
`pending_config` in Proxmox's published PVE/Network/SDN.pm (behaviour only, nothing copied)."""
import asyncio
import copy
import random
import time

import httpx
import pytest

from app import netview, sdnstate, sdnview
from tests.test_net01 import route
from tests.test_net01_contract import lab2  # noqa: F401  (a fixture)
from tests.test_sdn01_contract import SDN, UP, URL, VNETS, ZONES, acme, data, sdn2  # noqa: F401  (sdn2 is a fixture)

STAFF, VOICE = "/cluster/sdn/vnets/staff/subnets", "/cluster/sdn/vnets/voice/subnets"


def pve_pending(running, saved):
    """What `?pending=1` answers for one object. `running`, `saved`: its settings, or None when it is not there.

    `type` and `vnet` stand at the top with the SAVED value, also when another one runs. The only trace of that is the state "changed"."""
    row, wait, state = {}, {}, None
    for key, value in (running or {}).items():
        row[key] = value
        if not saved:
            state = "deleted"
        elif saved.get(key) is None:
            wait[key], state = "deleted", "changed"
        elif str(saved[key]) != str(value):
            state = "changed"
    for key, value in (saved or {}).items():
        have = (running or {}).get(key)
        if key in ("type", "vnet"):
            row[key] = value
        elif have is None or str(have) != str(value):
            wait[key] = value
        if not running:
            state = "new"
        elif have is None:
            state = "changed"
    return {**row, **({"state": state, "pending": wait} if state else {})}


# ---- what holds ----

def test_against_the_reviewers_own_model():
    """Zones of one type and VNets: each side comes back whole, for every way in which the two can differ."""
    r, seen = random.Random("sdn01 review"), set()
    values = {"zone": {"bridge": ["vmbr0", "vmbr1"], "tag": [5, 6], "nodes": ["node1", "node1,node2"], "mtu": [1450, 9000], "ipam": ["pve"]},
              "vnet": {"zone": ["a", "b"], "alias": ["One", "Two"], "tag": [10, 20], "vlanaware": [0, 1], "isolate-ports": [0, 1]}}
    for _ in range(4000):
        kind = r.choice(list(values))

        def side():
            return None if r.random() < 0.15 else {"type": "vlan" if kind == "zone" else "vnet", **{k: r.choice(v) for k, v in values[kind].items() if k == "zone" or r.random() < 0.6}}  # a VNet always has a zone
        runs, saved = side(), side()
        if runs is None and saved is None:
            continue

        def shown(raw):
            return {k.replace("-", "_"): sdnstate.value(k.replace("-", "_"), v) for k, v in raw.items() if k != "type"}
        state, running, pending = sdnstate.sides({kind: "x", **pve_pending(runs, saved)}, kind)
        assert running == (None if runs is None else shown(runs))
        assert state == ("new" if runs is None else "deleted" if saved is None else None if runs == saved else "changed")
        if state in ("new", "changed"):
            assert {k: v for k, v in {**(running or {}), **pending}.items() if v is not None} == shown(saved)
        else:
            assert pending is None
        seen.add(state)
    assert seen == {None, "new", "changed", "deleted"}


@pytest.mark.parametrize("line", ["+ ipv6 ospf6 authentication key-id 1 hash-algo md5 key hunter2", "+ area 0 virtual-link 10.20.0.1 message-digest-key 1 md5 hunter2",
                                  "- area 0 virtual-link 10.20.0.1 authentication-key hunter2", "+ username admin password 0 hunter2", " neighbor fabric password hunter2",
                                  "-! neighbor 10.20.0.1 password hunter2", "+ ip nhrp authentication hunter2", "+\twireguard-private-key hunter2"])
def test_more_secrets_of_frr_are_cut(line):
    assert "hunter2" not in sdnstate.frr_text(line)


def big(upstream, hangs):
    """16 nodes, one zone on all of them, 60 VNets, no guests. → the calls. What `hangs` never answers."""
    nodes, calls = [f"node{i}" for i in range(1, 17)], []

    async def handler(request):
        path = request.url.path[len("/api2/json"):]
        calls.append(path)
        if hangs(path):
            await asyncio.sleep(60)
        got = {"/cluster/status": [{"type": "cluster", "name": "acme-lab", "nodes": 16, "quorate": 1}, *({"type": "node", "name": n, "online": 1, "ip": f"10.20.0.{k + 21}"} for k, n in enumerate(nodes))],
               "/cluster/resources": [*({"type": "node", "node": n, "status": "online"} for n in nodes),
                                      *({"type": "network", "network-type": "zone", "network": "office", "zone-type": "vlan", "node": n, "status": "available"} for n in nodes)],
               "/cluster/sdn/zones": [{"zone": "office", "type": "vlan", "bridge": "vmbr0"}],
               "/cluster/sdn/vnets": [{"vnet": f"net{i}", "type": "vnet", "zone": "office", "tag": i + 1} for i in range(60)],
               "/cluster/sdn/fabrics/all": {"fabrics": [], "nodes": []}, "/cluster/options": {}}.get(path, [])
        return httpx.Response(200, json={"data": got})
    route(upstream, handler)
    return calls


def test_how_many_calls_for_16_nodes_and_60_vnets(make, upstream):
    calls = big(upstream, lambda path: False)
    c = make()
    assert data(c.get(URL))["errors"] == []
    assert len(calls) == len(set(calls)) == 2 + 2 + 60 + 4 + 16
    c.get(URL)
    assert len(calls) == 84


@pytest.mark.parametrize("what, lost", [("/vnets/net7/", "sdn.subnets/net7"), ("/nodes/node3/", "network")])
def test_one_that_hangs_costs_one_time_limit(make, upstream, monkeypatch, what, lost):
    monkeypatch.setattr(netview, "TIMEOUT", 0.4)
    big(upstream, lambda path: what in path)
    with make() as c:
        started = time.monotonic()
        assert [e["scope"] for e in data(c.get(URL))["errors"]] == [lost]
        assert time.monotonic() - started < 1.5


# ---- the type of a zone that was deleted and made again ----

RUNS = {"type": "vlan", "bridge": "vmbr0", "nodes": "lab-a"}


@pytest.mark.parametrize("saved", [{"type": "vxlan", "peers": "10.20.0.31,10.20.0.32", "nodes": "lab-a"}, {**RUNS, "type": "qinq", "tag": 5}, {**RUNS, "type": "simple"}])
def test_f1_the_type_that_waits_is_not_the_one_that_runs(sdn2, saved):  # noqa: F811
    row = {"zone": "office", **pve_pending(RUNS, saved)}
    rows = [{**UP[0], "zone-type": "vlan"}]  # cluster/resources says what runs
    z = data(sdn2({**SDN, ZONES: [row]}, rows))["zones"][0]
    assert z["state"] == "changed" and z["running"]["bridge"] == "vmbr0"
    assert z["type"] in ("vlan", "unknown")


TUNNEL = {"type": "vxlan", "peers": "10.20.0.31,10.20.0.32"}


@pytest.mark.parametrize("saved", [TUNNEL, {"type": "simple"}, {"type": "vlan", "bridge": "vmbr0"}])
def test_f1_the_nodes_page_keeps_what_the_running_zone_uses(sdn2, saved):  # noqa: F811
    d = data(sdn2({**SDN, ZONES: [{"zone": "office", **pve_pending(TUNNEL, saved)}], VNETS: []}, [{**UP[0], "zone-type": "vxlan"}], ""))
    vmbr0 = next(i for n in d["nodes"] if n["node"] == "lab-a" for i in n["interfaces"] if i["iface"] == "vmbr0")
    assert any("zone office" in c["detail"] for c in vmbr0["carries"] if c["what"] in ("sdn", "unknown") and not c["after"])


# ---- a subnet that was deleted in one VNet and made again in another one of the same zone ----

def moved(upstream):
    """10.20.60.0/24 runs in staff and is saved in voice. Its id is zone and network, so for Proxmox it is one object. The three forms of the list answer as Proxmox's."""
    paths = acme(upstream)
    was, will = ({"type": "subnet", "vnet": v, "gateway": g} for v, g in (("staff", "10.20.60.1"), ("voice", "10.20.60.254")))
    usual = upstream.override
    sid = {"id": "office-10.20.60.0-24", "subnet": "office-10.20.60.0-24", "cidr": "10.20.60.0/24", "network": "10.20.60.0", "mask": "24", "zone": "office"}

    def override(path, params):
        if path in (STAFF, VOICE):
            row = pve_pending(was, will) if params.get("pending") else was if params.get("running") else will
            return 200, {"data": [copy.deepcopy({**sid, **row})] if row["vnet"] == path.split("/")[4] else []}
        return usual(path, params)
    upstream.override = override
    return paths


def subnets_of(client, name):
    return next(v for v in data(client.get(URL))["vnets"] if v["vnet"] == name)["subnets"]


def test_f2_a_subnet_does_not_run_where_it_only_waits(make, upstream):
    moved(upstream)
    assert all(s["running"] is None for s in subnets_of(make(), "voice"))


def test_f2_the_vnet_in_which_it_runs_has_not_none(make, upstream):
    moved(upstream)
    assert subnets_of(make(), "staff") != []


# ---- a secret in an alias ----

@pytest.mark.parametrize("row", [{"zone": "office", "alias": "Guests, password: hunter2"}, {"state": "new", "pending": {"zone": "office", "alias": "wifi-psk hunter2"}}])
def test_f5_a_secret_in_an_alias(sdn2, row):  # noqa: F811
    assert "hunter2" not in sdnstate.dry_run({"interfaces-diff": f"+\talias {(row.get('pending') or row)['alias']}\n"})["interfaces"]
    r = sdn2({**SDN, VNETS: [{"vnet": "staff", "type": "vnet", **row}]}, UP)
    assert data(r)["vnets"][0]["vnet"] == "staff" and "hunter2" not in r.text


# ---- settings that Overvisor does not know ----

def test_f6_an_unknown_setting_that_is_taken_away_is_not_like_one_that_is_set():
    base = {"zone": "a", "type": "evpn", "exitnodes-primary": "node1"}
    gone, other = ({**base, "state": "changed", "pending": {"exitnodes-primary": v}} for v in ("deleted", "node2"))
    assert sdnstate.sides(gone, "zone") != sdnstate.sides(other, "zone")


# ---- late reads ----

def test_f7_hanging_subnets_do_not_block_the_nodes_page(make, upstream, monkeypatch):
    monkeypatch.setattr(netview, "TIMEOUT", 0.4)      # 8 s
    monkeypatch.setattr(sdnview, "TOGETHER", 1.0)     # 20 s
    big(upstream, lambda path: path.endswith("/subnets"))
    with make() as c:
        assert len(data(c.get(URL))["errors"]) == 60
        started = time.monotonic()
        assert c.get("/api/v1/network").status_code == 200
        assert time.monotonic() - started < 0.8       # 16 s; it is about 37 s


# ---- the word "deleted" as a real value ----

@pytest.mark.parametrize("row, want", [({"state": "new", "pending": {"zone": "a", "alias": "deleted"}}, {"zone": "a", "alias": "deleted"}),
                                       ({"zone": "a", "state": "changed", "pending": {"zone": "deleted"}}, {"zone": "deleted"})])
def test_f8_deleted_as_a_name(row, want):
    assert sdnstate.sides({"vnet": "v", "type": "vnet", **row}, "vnet")[2] == want
