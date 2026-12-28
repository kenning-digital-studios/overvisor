# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 1: app/sdnstate.py against a table and against a model of what Proxmox answers, and the two routes: what they ask, reads that fail or hang,
who may read, and what is cut out. Whole answers: test_sdn01_contract.py."""
import asyncio
import copy
import random
import re
import time

import httpx
import pytest

from app import sdnstate, sdnview
from app.pve import SDN_PATH
from tests import apidoc
from tests.conftest import OPS_TOKEN_ID, WRITE_HEADERS
from tests.test_net01 import HOSTS, asked, route
from tests.test_sdn01_contract import ACME_ANSWER, SDN, UP, URL, acme, data, sdn2  # noqa: F401  (sdn2 is a fixture)
from tests.test_net01_contract import lab2  # noqa: F401  (a fixture)

DRY = f"{URL}/dry-run"


# ---- one row: the table ----

@pytest.mark.parametrize("kind, row, want", [
    ("zone", {"zone": "a", "type": "simple"}, (None, {}, None)),
    ("zone", {"zone": "a", "type": "vlan", "nodes": "node1", "state": "changed", "pending": {"nodes": "deleted"}}, ("changed", {"nodes": ["node1"]}, {"nodes": None})),
    ("zone", {"zone": "a", "type": "vlan", "state": "new", "pending": {"bridge": "vmbr0", "tag": "7"}}, ("new", None, {"bridge": "vmbr0", "tag": 7})),
    ("zone", {"zone": "a", "type": "vlan", "bridge": "vmbr0", "state": "deleted", "pending": {}}, ("deleted", {"bridge": "vmbr0"}, None)),
    # a setting that is new on an object that runs
    ("zone", {"zone": "a", "type": "vlan", "state": "changed", "pending": {"mtu": 9000}}, ("changed", {}, {"mtu": 9000})),
    # settings that Overvisor does not know are named
    ("zone", {"zone": "a", "type": "vxlan", "vxlan-port": 4790, "mac": "x", "digest": "d", "state": "changed", "pending": {"fabric": "ring", "mac": "deleted"}},
     ("changed", {"other": ["mac", "vxlan-port"]}, {"other": ["fabric"], "other_removed": ["mac"]})),
    ("zone", {"zone": "a", "type": "vlan", "tag": "ten", "mtu": [1], "nodes": {"a": 1}, "bridge": True, "peers": "a b;c"},
     (None, {"tag": "ten", "mtu": "unknown", "nodes": "unknown", "bridge": "unknown", "peers": ["a", "b", "c"]}, None)),
    ("zone", {"zone": "a", "type": "vlan", "bridge": "", "nodes": None}, (None, {}, None)),
    # a state that Proxmox does not have today; one without its word; something that waits and is no object
    ("zone", {"zone": "a", "type": "vlan", "tag": 1, "state": "moved", "pending": {"tag": 2}}, ("unknown", {"tag": 1}, {"tag": 2})),
    ("zone", {"zone": "a", "type": "vlan", "tag": 1, "pending": {"tag": 2}}, ("changed", {"tag": 1}, {"tag": 2})),
    ("zone", {"zone": "a", "type": "vlan", "tag": 1, "state": "changed", "pending": "tag"}, ("changed", {"tag": 1}, {})),
    ("vnet", {"vnet": "v", "type": "vnet", "zone": "a", "vlanaware": "1", "isolate-ports": 0, "state": "changed", "pending": {"zone": "b", "vlanaware": "deleted"}},
     ("changed", {"zone": "a", "vlanaware": True, "isolate_ports": False}, {"zone": "b", "vlanaware": None})),
    ("vnet", {"vnet": "v", "type": "vnet", "alias": 7, "vlanaware": "perhaps"}, (None, {"alias": "7", "vlanaware": "unknown"}, None)),
    ("vnet", {"vnet": "v", "type": "vnet", "alias": "deleted"}, (None, {"alias": "deleted"}, None)),  # a name like any other while it runs
    ("subnet", {"id": "a-10.20.50.0-24", "subnet": "a-10.20.50.0-24", "type": "subnet", "network": "10.20.50.0", "mask": 24, "zone": "a", "vnet": "v", "snat": 1,
                "dhcp-range": ["start-address=10.20.50.9,end-address=10.20.50.10", {"start-address": "10.20.50.20"}]},
     (None, {"snat": True, "dhcp_range": ["10.20.50.9-10.20.50.10", "unknown"]}, None)),
    ("subnet", {"id": "a-10.20.50.0-24", "subnet": "a-10.20.50.0-24", "type": "subnet", "dhcp-range": [], "state": "changed", "pending": {"dhcp-range": "deleted", "dhcp-dns-server": "10.20.0.1"}},
     ("changed", {}, {"dhcp_range": None, "other": ["dhcp-dns-server"]}))])
def test_a_row(kind, row, want):
    before = copy.deepcopy(row)
    assert sdnstate.sides(row, kind) == want and row == before


@pytest.mark.parametrize("row, want", [
    ({"cidr": "10.20.50.0/24"}, "10.20.50.0/24"), ({"subnet": "office-10.20.50.0-24"}, "10.20.50.0/24"), ({"subnet": "office-fd00:5::-64"}, "fd00:5::/64"),
    ({"subnet": "office"}, "unknown"), ({}, "unknown"), ({"subnet": 5}, "unknown")])
def test_the_network_of_a_subnet(row, want):
    assert sdnstate.cidr_of(row) == want


# ---- against a model of Proxmox's answer ----

# field → (its name in Proxmox, values as they are saved and as they are shown)
MODEL = {
    "zone": {"bridge": ("bridge", [("vmbr0", "vmbr0"), ("vmbr1", "vmbr1")]), "tag": ("tag", [(5, 5), ("6", 6)]), "mtu": ("mtu", [(1450, 1450), (9000, 9000)]),
             "nodes": ("nodes", [("node1", ["node1"]), ("node1,node2", ["node1", "node2"])]), "peers": ("peers", [("10.20.0.21,10.20.0.22", ["10.20.0.21", "10.20.0.22"])]),
             "vlan_protocol": ("vlan-protocol", [("802.1q", "802.1q"), ("802.1ad", "802.1ad")]), "vrf_vxlan": ("vrf-vxlan", [(1, 1), (2, 2)]), "ipam": ("ipam", [("pve", "pve")])},
    "vnet": {"zone": ("zone", [("a", "a"), ("b", "b")]), "alias": ("alias", [("One", "One"), ("Two", "Two")]), "tag": ("tag", [(10, 10), (20, 20)]),
             "vlanaware": ("vlanaware", [(1, True), (0, False)]), "isolate_ports": ("isolate-ports", [(1, True)])}}


def some(r, kind):
    """A VNet always has a zone: Proxmox takes none without."""
    return {f: r.choice(values) for f, (_, values) in MODEL[kind].items() if (kind, f) == ("vnet", "zone") or r.random() < 0.6}


def proxmox(name, kind, runs, saved):
    """One row of the list with pending=1, from what runs and what is saved."""
    raw = [None if side is None else {MODEL[kind][f][0]: v[0] for f, v in side.items()} for side in (runs, saved)]
    head = {kind: name, "type": "vlan" if kind == "zone" else "vnet"}
    if raw[0] is None:
        return {**head, "state": "new", "pending": raw[1]}
    if raw[1] is None:
        return {**head, **raw[0], "state": "deleted", "pending": {}}
    waits = {k: raw[1].get(k, "deleted") for k in {*raw[0], *raw[1]} if raw[0].get(k) != raw[1].get(k)}
    return {**head, **raw[0], **({"state": "changed", "pending": waits} if waits else {})}


@pytest.mark.parametrize("kind", MODEL)
def test_random_configurations_come_back_as_they_were(kind):
    """What runs is exactly the running side; the waiting values laid over it are exactly the saved side; and nothing waits that does not differ."""
    r, seen = random.Random(f"sdn01 {kind}"), set()
    for _ in range(5000):
        runs, saved = some(r, kind), some(r, kind)
        if (k := r.random()) < 0.15:
            runs = None
        elif k < 0.3:
            saved = None
        elif k < 0.45:
            saved = dict(runs)
        state, running, pending = sdnstate.sides(proxmox("a", kind, runs, saved), kind)
        shown = [None if side is None else {f: v[1] for f, v in side.items()} for side in (runs, saved)]
        assert running == shown[0]
        assert state == ("new" if runs is None else "deleted" if saved is None else "changed" if {f: v[0] for f, v in runs.items()} != {f: v[0] for f, v in saved.items()} else None)
        if saved is None or runs == saved:
            assert pending is None
        else:
            assert {f: v for f, v in {**(running or {}), **pending}.items() if v is not None} == shown[1]
            assert all((running or {}).get(f) != v for f, v in pending.items())
        assert "deleted" not in repr((running, pending))
        seen.add(state)
    assert seen == {None, "new", "changed", "deleted"}


# ---- where a zone runs ----

def resources(*rows):
    return {"data": [{"type": "node", "node": "node1", "status": "online"}, {"type": "node", "node": "node2", "status": "offline"}, *rows]}


def row(status, node="node1", **more):
    return {"type": "network", "network-type": "zone", "network": "a", "node": node, "status": status, **more}


@pytest.mark.parametrize("rows, nodes, want", [
    ([row("available"), row("available", "node2")], None, [("node1", "ok", None), ("node2", "offline", None)]),
    ([row("ok")], "node1", [("node1", "ok", None)]),
    ([row("pending")], "node1", [("node1", "unknown", "Proxmox says: pending")]),
    ([], "node1", [("node1", "unknown", "Proxmox reports no state")]),
    ([row("available")], "node1,node9", [("node1", "ok", None), ("node9", "unknown", "not a node of this cluster")]),
    ([row("error"), row("available")], "node1", [("node1", "error", "no carrier; missing vmbr7")]),
    ([{"type": "sdn", "sdn": "a", "node": "node1", "status": "ok"}], "node1", [("node1", "ok", None)]),  # up to 9.0
    ([row("ok", **{"network-type": "fabric"})], "node1", [("node1", "unknown", "Proxmox reports no state")]),
    ([row("ok"), row("ok", network="b", node="node2")], "node1", [("node1", "ok", None)]),
    ([row("ok")], "node2", [("node1", "ok", None), ("node2", "offline", None)]),  # it is there although it should not be
    ([row("ok")], {"odd": 1}, [("node1", "ok", None)])])
def test_the_state_on_each_node(rows, nodes, want):
    z = {"zone": "a", "type": "vlan", **({"nodes": nodes} if nodes else {})}
    reads = {"status": {"error": "timeout"}, "resources": resources(*rows), "zones": {"data": [z]}, "vnets": {"data": []}, "guests": {"data": []}, "subnets": {},
             **{k: {"data": 0} for k in sdnstate.OTHERS}}
    assert sdnstate.faulty(reads) == ([("a", "node1")] if want[0][1] == "error" else [])
    reads["content"] = {at: {"data": [{"vnet": "v", "status": "error", "statusmsg": "no carrier"}, {"vnet": "w", "status": "error", "statusmsg": "missing vmbr7\n"},
                                      {"vnet": "x", "status": "available"}, {"vnet": "y", "status": "error", "statusmsg": "no carrier"}]} for at in sdnstate.faulty(reads)}
    got = sdnstate.answer(reads, {"node1": {"error": "timeout"}})["zones"][0]
    assert [(n["node"], n["state"], n["reason"]) for n in got["nodes"]] == want


def test_a_new_zone_is_nowhere_yet_and_an_unknown_type_is_named():
    base = {"status": {"error": "timeout"}, "resources": resources(row("available")), "vnets": {"data": []}, "guests": {"data": []}, "subnets": {}, "content": {},
            **{k: {"data": 0} for k in sdnstate.OTHERS}}
    got = sdnstate.answer({**base, "zones": {"data": [{"zone": "a", "type": "newkind", "state": "new", "pending": {}}, {"type": "vlan"}]}}, {})
    assert [(z["zone"], z["type"], z["nodes"]) for z in got["zones"]][0] == ("a", "newkind", [])
    assert [z["zone"] for z in got["zones"]] == ["a", "unknown"]


# ---- what they ask ----

def test_only_documented_reads_with_the_read_token(make, upstream):
    acme(upstream)
    c = make()
    data(c.get(URL))
    assert "/cluster/sdn/dry-run" not in asked(upstream)  # never by itself
    data(c.get(f"{DRY}/node1"))
    calls = [r for r in upstream.calls if "/sdn/" in r.url.path]
    paths = [r.url.path[len("/api2/json"):] for r in calls]
    assert sorted(paths) == sorted(["/cluster/sdn/zones", "/cluster/sdn/vnets", "/cluster/sdn/controllers", "/cluster/sdn/fabrics/all", "/cluster/sdn/route-maps/entries",
                                    "/cluster/sdn/prefix-lists", "/cluster/sdn/dry-run", "/nodes/node4/sdn/zones/lab/content",
                                    *(f"/cluster/sdn/vnets/{v['vnet']}/subnets" for v in ACME_ANSWER["vnets"])])
    assert all(r.method == "GET" and OPS_TOKEN_ID not in r.headers["authorization"] for r in upstream.calls)
    for r, path in zip(calls, paths):
        assert apidoc.check_call("GET", path, dict(r.url.params)) == []
        assert r.url.params.get("pending") == "1" or path.endswith(("/content", "/dry-run"))
        # no new privilege: what PVEAuditor has
        rights = apidoc.index()[apidoc.template_of(path)]["info"]["GET"]["permissions"]
        assert rights.get("user") == "all" or set(rights["check"][2]) <= {"SDN.Audit", "Sys.Audit"}, path


def test_it_shares_the_reads_of_the_other_pages(make, upstream):
    acme(upstream)
    c = make()
    data(c.get("/api/v1/network"))
    before = len(upstream.calls)
    data(c.get(URL))
    assert all("/sdn/" in r.url.path and not r.url.path.endswith(("/sdn/zones", "/sdn/vnets")) for r in upstream.calls[before:])
    before = len(upstream.calls)
    data(c.get(URL))
    assert len(upstream.calls) == before


def test_who_may_read_and_nobody_can_write(make, upstream):
    acme(upstream)
    assert make(role=None).get(URL).status_code == 401
    viewer, admin = make(role="viewer"), make(role="admin")
    for url in (URL, f"{DRY}/node1"):
        assert data(viewer.get(url)) == data(admin.get(url))
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            assert admin.request(method, url, headers=WRITE_HEADERS).status_code == 405
    routes = {(r.path, *sorted(r.methods)) for r in admin.app.state.clusters["acme-lab"].app.routes if "sdn" in getattr(r, "path", "")}
    base = "/api/v1/network/sdn"
    # Those of phase 2 are in tests/test_sdn02_write.py: off without the key, admins only
    assert routes == {(URL, "GET"), (f"{DRY}/{{node}}", "GET"), (f"{base}/staged", "GET"), (f"{base}/staged", "DELETE"), *((f"{base}/{x}", "POST") for x in ("check", "zones", "vnets", "vnets/{vnet}/subnets", "apply")),
                      *((f"{base}/{x}", m) for x in ("zones/{id}", "vnets/{id}", "vnets/{vnet}/subnets/{id}") for m in ("PUT", "DELETE"))}


def test_the_client_reads_these_paths_only():
    for good in ("/cluster/sdn/dry-run", "/cluster/sdn/vnets/staff/subnets", "/nodes/node1/sdn/zones/office/content", "/cluster/sdn/fabrics/all"):
        assert SDN_PATH.fullmatch(good)
    for bad in ("/cluster/sdn", "/cluster/sdn/lock", "/cluster/sdn/rollback", "/cluster/sdn/zones/office", "/cluster/sdn/vnets/../subnets", "/cluster/sdn/dry-run\n",
                "/cluster/sdn/vnets/staff/firewall/rules", "/nodes/node1/sdn/zones/a/b/content", "/cluster/sdn/ipams"):
        assert not SDN_PATH.fullmatch(bad)


@pytest.mark.parametrize("node", ["node9", "%2E%2E", "node1%20", "node1%0A", "NODE1", "node1,node2"])
def test_the_dry_run_takes_a_node_of_the_cluster_only(make, upstream, node):
    acme(upstream)
    c = make()
    c.get("/api/v1/cluster/resources")
    assert c.get(f"{DRY}/{node}").status_code in (400, 404)
    assert "/cluster/sdn/dry-run" not in asked(upstream)


def test_strange_names_never_become_a_path(sdn2):  # noqa: F811
    paths = {**SDN, "/cluster/sdn/vnets": [{"vnet": "../../access", "zone": "office", "type": "vnet"}, {"zone": "office", "type": "vnet"}],
             "/cluster/sdn/zones": [{"zone": "a/../b", "type": "vlan"}]}
    d = data(sdn2(paths, [{**UP[0], "network": "a/../b", "status": "error"}]))
    assert [(v["vnet"], v["subnets"]) for v in d["vnets"]] == [("../../access", None), ("unknown", None)]
    assert d["zones"][0]["nodes"][0] == {"node": "lab-a", "state": "error", "reason": None}
    assert "sdn.subnets/../../access" in [e["scope"] for e in d["errors"]]


# ---- reads that fail or hang ----

@pytest.mark.parametrize("status", [500, 501, 595, 596])
def test_a_failure_of_one_part_never_marks_an_endpoint_bad(make, upstream, status):
    paths = acme(upstream)
    for p in paths:
        if SDN_PATH.fullmatch(p):
            paths[p] = (status, {"data": None})
    c = make()
    d = data(c.get(URL))
    assert c.app.state.client.bad_endpoints() == {} and all(v["subnets"] is None for v in d["vnets"])
    assert {e["error"] for e in d["errors"] if e["scope"].startswith("sdn.subnets")} == {"unreachable" if status > 590 else "pve_error"}
    waiting = {e["scope"] for e in d["errors"]} & {f"sdn.{k}" for k in sdnstate.OTHERS}
    assert waiting == (set() if status == 501 else {f"sdn.{k}" for k in sdnstate.OTHERS}) and d["other_pending"] == []


def test_reads_that_hang_cost_only_themselves(make, upstream, monkeypatch):
    monkeypatch.setattr(sdnview, "TOGETHER", 0.3)
    acme(upstream)
    real = upstream.handler

    async def slow(request):
        if request.url.path.endswith("/subnets"):
            await asyncio.sleep(5)
        return real(request)
    route(upstream, slow)
    c = make()
    started = time.monotonic()
    d = data(c.get(URL))
    assert time.monotonic() - started < 3 and c.app.state.client.bad_endpoints() == {}
    assert {v["subnets"] is None for v in d["vnets"]} == {True} and {e["error"] for e in d["errors"] if "subnets" in e["scope"]} == {"timeout"}
    assert [z["zone"] for z in d["zones"]] == [z["zone"] for z in ACME_ANSWER["zones"]]


def test_without_the_nodes_there_is_no_answer(make, upstream):
    paths = acme(upstream)
    paths["/cluster/status"] = paths["/cluster/resources"] = (403, {"data": None})
    assert make().get(URL).status_code == 502


def test_the_cluster_goes_away_and_the_last_answer_stays_a_while(make, upstream, clock):
    acme(upstream)
    c = make()
    first = c.get(URL).json()
    upstream.broken = {e: "connect" for e in c.app.state.client.endpoints}
    clock.t += 31
    second = c.get(URL).json()
    assert second["stale"] is True and second["data"]["zones"] == first["data"]["zones"] and second["fetched_at"] == first["fetched_at"]


@pytest.mark.parametrize("answer, status", [(403, 502), (500, 502), (595, 502), ("text", 502), ([], 502), ({"interfaces-diff": 5}, 502), ({"frr-diff": ["x"]}, 502), (None, 502)])
def test_a_dry_run_that_fails_is_never_no_change(make, upstream, answer, status):
    acme(upstream)
    usual = upstream.override
    body = (answer, {"data": None}) if isinstance(answer, int) else (200, {"data": answer})
    upstream.override = lambda path, params: body if path == "/cluster/sdn/dry-run" else usual(path, params)
    c = make()
    assert c.get(f"{DRY}/node1").status_code == status and c.app.state.client.bad_endpoints() == {}


def test_a_dry_run_that_hangs(make, upstream, monkeypatch):
    from app import netview
    monkeypatch.setattr(netview, "TIMEOUT", 0.1)
    acme(upstream)
    real = upstream.handler

    async def slow(request):
        if request.url.path.endswith("/dry-run"):
            await asyncio.sleep(5)
        return real(request)
    route(upstream, slow)
    got = make().get(f"{DRY}/node1")
    assert got.status_code == 504 and "node1" in got.json()["detail"]


def test_a_node_name_as_long_as_a_name_may_be(make, upstream):
    """Longer than the 32 characters of other parameters."""
    from app.pve import NODE_PARAM
    assert NODE_PARAM.fullmatch("n" * 63) and not NODE_PARAM.fullmatch("n" * 64) and not NODE_PARAM.fullmatch("a&b")
    c = make()
    upstream.override = lambda path, params: (200, {"data": {"frr-diff": params["node"]}}) if path.endswith("/dry-run") else None
    assert asyncio.run(_ask(c.app.state.client, "n" * 63)) == {"frr-diff": "n" * 63}


async def _ask(client, node):
    return await client.sdn_get("/cluster/sdn/dry-run", {"node": node})


def test_a_dry_run_through_the_endpoint_that_reaches_the_node(make, upstream):
    acme(upstream)
    real = upstream.handler

    def handler(request):
        if request.url.path.endswith("/dry-run") and request.url.host == "10.20.0.22":
            return httpx.Response(595, json={"data": None})
        return real(request)
    upstream.router.routes.clear()
    upstream.router.route(host__regex=HOSTS, port=8006).mock(side_effect=handler)
    assert data(make().get(f"{DRY}/node1"))["interfaces"]


# ---- secrets ----

@pytest.mark.parametrize("line, want", [
    ("+ neighbor 10.20.0.21 password hunter2", "+ neighbor 10.20.0.21 password <redacted>"), ("-password zebra2", "-password <redacted>"),
    ("+enable password 8 hunter2", "+enable password <redacted>"), (" ip ospf authentication-key hunter2", " ip ospf authentication-key <redacted>"),
    ("+ ip ospf message-digest-key 1 md5 hunter2", "+ ip ospf message-digest-key <redacted>"), ("+ isis password clear hunter2", "+ isis password <redacted>"),
    ("+ area-password md5 hunter2", "+ area-password <redacted>"), ("+  key-string hunter2", "+  key-string <redacted>"),
    ("+ ip nhrp authentication hunter2", "+ ip nhrp authentication <redacted>"), ("+ ip rip authentication string hunter2", "+ ip rip authentication <redacted>"),
    # commented out it is still a secret
    ("+# ip ospf message-digest-key 1 md5 hunter2", "+# ip ospf message-digest-key <redacted>"), ("+! ip nhrp authentication hunter2", "+! ip nhrp authentication <redacted>"),
    ("# neighbor 10.20.0.21 password hunter2", "# neighbor 10.20.0.21 password <redacted>"),
    # and what is none stays
    (" area 0 authentication message-digest", " area 0 authentication message-digest"), ("+ ip rip authentication mode md5", "+ ip rip authentication mode md5"),
    ("+router bgp 65000", "+router bgp 65000"), ("+ neighbor VTEP peer-group", "+ neighbor VTEP peer-group"), ("+ address-family l2vpn evpn", "+ address-family l2vpn evpn"),
    ("# default to using syslog. /etc/rsyslog.d/45-frr.conf", "# default to using syslog. /etc/rsyslog.d/45-frr.conf"), ("@@ -1,2 +1,2 @@", "@@ -1,2 +1,2 @@"),
    ("+  match community 65000:1", "+  match community 65000:1"), ("", "")])
def test_secrets_are_cut_out_of_frr(line, want):
    assert sdnstate.frr_text(line) == want


def test_no_secret_in_the_dry_run_or_the_cache_and_what_is_hidden_is_marked(make, upstream):
    acme(upstream)
    usual = upstream.override
    raw = {"interfaces-diff": "--- a\n+++ b\n@@ -1,2 +1,2 @@\n iface staff\n-\tpost-up /usr/bin/tunnel --token=hunter2a\n+\tpost-up /usr/bin/tunnel --token=hunter2b\n",
           "frr-diff": "@@ -1 +1 @@\n- neighbor 10.20.0.21 password hunter2a\n+ neighbor 10.20.0.21 password hunter2b\n+ neighbor 10.20.0.22 password hunter2c\n"}
    upstream.override = lambda path, params: (200, {"data": raw}) if path == "/cluster/sdn/dry-run" else usual(path, params)
    c = make()
    got = c.get(f"{DRY}/node1")
    assert "hunter2" not in got.text and data(got)["hidden"] == {"interfaces": [4, 5], "frr": [1, 2]}
    kept = c.app.state.clusters["acme-lab"].app.state.cache.peek("network:dry-run:node1").value
    assert "hunter2" not in repr(kept) and kept["interfaces"].count("\n") == raw["interfaces-diff"].count("\n")


def test_what_the_other_parts_say_is_counted_and_not_kept(make, upstream):
    paths = acme(upstream)
    paths["/cluster/sdn/fabrics/all"] = (200, {"data": {"fabrics": [{"id": "wg", "state": "new", "pending": {"comment": "hunter2"}}], "nodes": []}})
    c = make()
    assert "hunter2" not in c.get(URL).text
    kept = c.app.state.clusters["acme-lab"].app.state.cache.peek("network:sdn:fabrics").value
    assert kept["waits"] == 1 and set(kept) == {"waits", "mark"} and re.fullmatch(r"[0-9a-f]{64}", kept["mark"]) and "hunter2" not in str(kept)
