# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 1: `GET /api/v1/network` against the mocked cluster: what it asks, reads that fail or hang, the cache, who may read, and what is shown while
something is staged. Whole answers: test_net01_contract.py. What an interface carries: test_net01_carry.py. The diff: test_net01_diff.py."""
import asyncio
import copy
import json
import random
import time

import httpx
import pytest

from app import netdiff, netstate, netview
from app.redact import redact_text
from tests import apidoc, test_net01_diff as d1
from tests.conftest import OPS_TOKEN_ID, SECRET, WRITE_HEADERS
from tests.pvemock import load
from tests.test_net01_carry import NODE, V4, nic, reads, where
from tests.test_net01_contract import network_paths

URL = "/api/v1/network"
HOSTS = r"^10\.20\.0\.2[1-5]$"
RAW = load("network")


@pytest.fixture
def net(upstream):
    """path → (status, body): the network part of acme-lab, to be changed by a test."""
    paths = network_paths(RAW)
    upstream.override = lambda path, params: copy.deepcopy(paths.get(path))
    return paths


def data(resp):
    assert resp.status_code == 200, resp.text
    return resp.json()["data"]


def nodes(d):
    return {n["node"]: n for n in d["nodes"]}


def ifaces(n):
    return {i["iface"]: i for i in n["interfaces"]}


def asked(upstream):
    return [c.url.path[len("/api2/json"):] for c in upstream.calls]


# ---- what it asks ----

def test_only_documented_reads_with_the_read_token(make, net, upstream):
    data(make().get(URL))
    own = {p for p in asked(upstream) if "/qemu/" not in p and "/lxc/" not in p}
    assert own == {"/cluster/status", "/cluster/resources", "/cluster/config/nodes", "/cluster/options", "/storage", "/cluster/sdn/zones", "/cluster/sdn/vnets",
                   *(f"/nodes/node{i}/network" for i in range(1, 5))}  # one read per node, none of the one that is offline
    assert all(c.method == "GET" and OPS_TOKEN_ID not in c.headers["authorization"] for c in upstream.calls)
    params = {c.url.path[len("/api2/json"):]: dict(c.url.params) for c in upstream.calls}
    for path in own:
        call = apidoc.index()[apidoc.template_of(path)]["info"]["GET"]
        assert set(params[path]) <= set(call["parameters"].get("properties", {}))
        # no new privilege: any user, or Sys.Audit on / as cluster/status, which the read token has
        assert call["permissions"].get("user") == "all" or call["permissions"]["check"] == ["perm", "/", ["Sys.Audit"]], path
    kind = apidoc.index()["/nodes/{node}/network"]["info"]["GET"]["parameters"]["properties"]["type"]
    assert params["/nodes/node1/network"]["type"] in kind["enum"]


def test_the_guests_are_the_reads_of_the_firewall_page(make, net, upstream):
    c = make()
    data(c.get("/api/v1/firewall/guests"))
    before = [p for p in asked(upstream) if "/qemu/" in p or "/lxc/" in p]
    data(c.get(URL))
    assert before and [p for p in asked(upstream) if "/qemu/" in p or "/lxc/" in p] == before


def test_who_may_read_and_nobody_can_write(make, net):
    assert make(role=None).get(URL).status_code == 401
    viewer, admin = make(role="viewer"), make(role="admin")
    seen = [data(c.get(URL)) for c in (viewer, admin)]
    digests = [[n["edit"].pop("digest") for n in d["nodes"]] for d in seen]  # phase 2: with a key of the process, and here are two
    assert seen[0] == seen[1] and [list(map(bool, d)) for d in digests][0] == [list(map(bool, d)) for d in digests][1]
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        assert admin.request(method, URL, headers=WRITE_HEADERS).status_code == 405
    app = admin.app.state.clusters["acme-lab"].app
    mine = [(r.path, r.methods) for r in app.routes if "/network" in getattr(r, "path", "")]
    assert {(p, *sorted(m)) for p, m in mine} >= {(URL, "GET")}
    # phase 2: what changes something has its own paths (the exact list: test_static.py), and is off without node_config
    assert all(m == {"GET"} for p, m in mine if not p.startswith(f"{URL}/"))
    for method, path in (("POST", "interfaces"), ("PUT", "interfaces/vmbr0"), ("DELETE", "interfaces/vmbr0"), ("DELETE", "staged"), ("POST", "apply"), ("POST", "check")):
        r = admin.request(method, f"{URL}/node1/{path}", headers=WRITE_HEADERS, json={})
        assert (r.status_code, r.json()["error"]) in ((403, "node_config_off"), (503, "writes_disabled")), r.text


def test_the_client_reads_one_path_only():
    from app.pve import NETWORK_PATH
    assert NETWORK_PATH.fullmatch("/nodes/node1/network")
    for bad in ("/nodes/node1/network/vmbr0", "/nodes/../network", "/nodes/node1/network\n", "/nodes/node1/status", "/cluster/network"):
        assert not NETWORK_PATH.fullmatch(bad)


def test_a_strange_node_name_never_becomes_a_path(make, net, upstream):
    net["/cluster/status"][1]["data"].append({"type": "node", "name": "../../access", "ip": "10.20.0.29", "online": 1})
    d = data(make().get(URL))
    assert "../../access" not in nodes(d) and not [p for p in asked(upstream) if "access" in p]


# ---- reads that fail ----

def route(upstream, handler):
    upstream.router.routes.clear()
    upstream.router.route(host__regex=HOSTS, port=8006).mock(side_effect=handler)


def test_a_node_that_hangs_costs_its_own_row_only(make, net, upstream, monkeypatch):
    monkeypatch.setattr(netview, "TIMEOUT", 0.1)
    real = upstream.handler

    async def slow(request):
        if request.url.path.endswith("/nodes/node2/network"):
            await asyncio.sleep(5)
        return real(request)
    route(upstream, slow)
    c = make()
    started = time.monotonic()
    got = nodes(data(c.get(URL)))
    assert time.monotonic() - started < 3
    assert (got["node2"]["state"], got["node2"]["error"], got["node2"]["interfaces"]) == ("unread", "timeout", [])
    assert got["node1"]["state"] == "ok" and c.app.state.client.bad_endpoints() == {}


def test_a_cut_off_node_is_tried_through_the_other_endpoints_and_harms_none(make, net, upstream):
    net["/nodes/node3/network"] = (595, {"data": None})
    c = make()
    got = nodes(data(c.get(URL)))["node3"]
    assert (got["state"], got["error"]) == ("unread", "unreachable") and c.app.state.client.bad_endpoints() == {}
    assert asked(upstream).count("/nodes/node3/network") == 4


def test_one_endpoint_that_does_not_reach_the_node_is_not_the_end(make, net, upstream):
    real = upstream.handler

    def handler(request):
        if request.url.path.endswith("/nodes/node3/network") and request.url.host == "10.20.0.22":
            return httpx.Response(595, json={"data": None})
        return real(request)
    route(upstream, handler)
    assert nodes(data(make().get(URL)))["node3"]["state"] == "ok"


def test_without_the_nodes_there_is_no_answer(make, net, upstream):
    for how, status in ((403, 502), ({"data": []}, 502)):
        body = (how, {"data": None}) if isinstance(how, int) else (200, how)
        net["/cluster/status"] = net["/cluster/resources"] = body
        assert make().get(URL).status_code == status
    upstream.broken = {e: "connect" for e in make().app.state.client.endpoints}
    assert make().get(URL).status_code == 503


def test_without_cluster_status_the_resources_name_the_nodes(make, net):
    net["/cluster/status"] = (403, {"data": None})
    d = data(make().get(URL))
    assert set(nodes(d)) == {f"node{i}" for i in range(1, 6)} and [e["scope"] for e in d["errors"]] == ["cluster.status"]


def test_the_cluster_goes_away_and_the_last_answer_stays_a_while(make, net, upstream, clock):
    c = make()
    first = c.get(URL).json()
    upstream.broken = {e: "connect" for e in c.app.state.client.endpoints}
    clock.t += 31
    second = c.get(URL).json()
    assert second["stale"] is True and first["stale"] is False and second["fetched_at"] == first["fetched_at"]
    assert {n["state"] for n in second["data"]["nodes"]} == {"ok", "offline"}


def test_it_is_kept_for_30_seconds(make, net, upstream, clock):
    c = make()
    c.get(URL)
    clock.t += 29
    c.get(URL)
    assert asked(upstream).count("/nodes/node1/network") == 1
    clock.t += 2
    c.get(URL)
    assert asked(upstream).count("/nodes/node1/network") == 2


@pytest.mark.parametrize("answer", ["text", {"iface": "vmbr0"}, None, [5], [{"iface": ""}], [{"iface": 5}]])
def test_an_answer_that_makes_no_sense_was_not_read(make, net, answer):
    net["/nodes/node1/network"] = (200, {"data": answer})
    got = nodes(data(make().get(URL)))["node1"]
    assert (got["state"], got["error"]) == ("unread", "pve_error")


@pytest.mark.parametrize("path", ["/cluster/status", "/cluster/config/nodes", "/cluster/options", "/storage", "/cluster/sdn/zones", "/cluster/sdn/vnets", "/cluster/resources"])
@pytest.mark.parametrize("answer", ["text", [None], 7])
def test_a_cluster_read_that_makes_no_sense_is_unknown_never_empty(make, net, path, answer):
    net[path] = (200, {"data": answer})
    d = data(make().get(URL))
    assert d["errors"] and where(chips_of(nodes(d)["node1"]), "unknown") >= {"vmbr0", "bond0"}


# ---- values ----

def chips_of(n):
    return {i["iface"]: i["carries"] for i in n["interfaces"]}


def one(rows, endpoints=(), changes=None, **over):
    """The answer for one node out of its rows."""
    got = netstate.answer({"resources": {"data": []}, **reads(**over)}, {NODE: {"data": rows, "changes": changes}}, endpoints)
    return got["nodes"][0]


def test_values_in_other_spellings():
    got = ifaces(one([
        {"iface": "eno1", "type": "eth", "address": "10.20.1.5", "netmask": "255.255.255.0", "address6": "fd00::5", "netmask6": 64, "gateway6": "fd00::1", "mtu": 9000,
         "comments": "one\ntwo\n", "comments6": "three\n"},
        {"iface": "vlan40", "type": "vlan", "vlan-raw-device": "eno1"}, {"iface": "lo", "type": "loopback"},
        {"iface": "tun0", "type": "OVSIntPort", "ovs_tag": 7, "ovs_bridge": "vmbr2"}, {"iface": "x", "active": "perhaps"},
        {"iface": "bond1", "type": "bond", "slaves": "eno1", "bond_mode": "active-backup", "bond-primary": "eno1"}]))
    assert got["eno1"]["addresses"] == ["10.20.1.5/24", "fd00::5/64"] and got["eno1"]["gateway6"] == "fd00::1" and got["eno1"]["mtu"] == 9000
    assert got["eno1"]["comment"] == "one\ntwo\nthree" and got["eno1"]["on"] == ["bond1"]
    assert got["vlan40"]["vlan"] == {"id": 40, "raw_device": "eno1"} and got["tun0"]["vlan"] == {"id": 7, "raw_device": None}
    assert got["bond1"]["bond"] == {"mode": "active-backup", "hash": None, "primary": "eno1"}
    assert got["x"]["active"] is None and got["x"]["type"] == "unknown" and "lo" not in got


def test_an_address_that_makes_no_sense_makes_the_interface_uncertain():
    got = one([{"iface": "eno1", "type": "eth", "cidr": "10.20.0/99"}, {"iface": "eno2", "type": "eth"}], storage=[{"storage": "s", "type": "nfs", "server": "10.20.5.5"}])
    assert ifaces(got)["eno1"]["addresses"] == ["10.20.0/99"] and where(chips_of(got), "unknown", "storage s") == {"eno1"}


# ---- Overvisor's own way in ----

LAN = {"iface": "vmbr0", "type": "bridge", "bridge_ports": "eno1", "cidr": f"{V4}/24", "gateway": "10.20.0.1", "active": 1}


@pytest.mark.parametrize("endpoint, there, unknown", [
    (f"https://{V4}:8006", True, False), ("https://10.20.0.99:8006", False, True), ("https://pve.acme.example:8006", False, True),
    (f"https://{NODE}.acme.example:8006", False, True), ("https://node2.acme.example:8006", False, False), ("https://10.20.0.22:8006", False, False),
    ("https://[fd00::9]:8006", False, True)])
def test_the_endpoint(endpoint, there, unknown):
    status = [{"type": "node", "name": NODE, "ip": V4, "online": 1}, {"type": "node", "name": "node2", "ip": "10.20.0.22", "online": 0}]
    got = chips_of(one([LAN, {"iface": "eno1", "type": "eth"}], [endpoint], status=status))
    assert any(c["how"] == "endpoint" for c in got["eno1"]) is there
    assert bool(where(got, "unknown", "management: Overvisor's endpoint")) is unknown


# ---- something is staged ----

def text(*lines):
    return d1.hunk(*lines)


def test_a_card_that_is_staged_out_of_its_bridge_still_carries_it():
    """The change that cut a node off. `data` shows the bridge without the card; what runs is what counts."""
    rows = [{**LAN, "bridge_ports": ""}, {"iface": "eno1", "type": "eth", "exists": 1, "active": 1}]
    got = one(rows, changes=text(" iface vmbr0 inet static", f" \taddress {V4}/24", " \tgateway 10.20.0.1", "-\tbridge-ports eno1", "+\tbridge-ports none", " \tbridge-stp off", " \tbridge-fd 0"))
    i = ifaces(got)
    assert [c["how"] for c in i["eno1"]["carries"] if c["what"] == "management"] == ["address", "gateway"]
    assert i["vmbr0"]["members"] == [] and i["vmbr0"]["running"] == {"members": ["eno1"]}
    assert i["eno1"]["on"] == [] and i["eno1"]["running"] == {"on": ["vmbr0"]} and i["eno1"]["staged"] == "changed"
    assert got["pending"]["interfaces"] == ["eno1", "vmbr0"] and got["pending"]["complete"] is True


def test_what_only_the_staged_state_carries_says_so():
    rows = [{**LAN, "bridge_ports": "eno1 eno2"}, {"iface": "eno1", "type": "eth"}, {"iface": "eno2", "type": "eth"}]
    got = one(rows, changes=text(" iface vmbr0 inet static", "-\tbridge-ports eno1", "+\tbridge-ports eno1 eno2", " \tbridge-stp off", " \tbridge-fd 0", " "))
    assert {c["how"] for c in ifaces(got)["eno2"]["carries"]} == {"staged"} and "staged" not in {c["how"] for c in ifaces(got)["eno1"]["carries"]}


@pytest.mark.parametrize("changes", ["not a diff", 5, {"a": 1}, text(" \tbridge-stp off", "-\tmtu 1500", " ")])
def test_a_change_that_cannot_be_read_makes_every_interface_unknown(changes):
    got = one([LAN, {"iface": "eno1", "type": "eth"}], changes=changes)
    assert got["pending"]["complete"] is False and got["pending"]["text"] == (changes if isinstance(changes, str) else None)
    assert where(chips_of(got), "unknown", "staged change of this node") == {"vmbr0", "eno1"}
    assert ifaces(got)["vmbr0"]["running"]["mtu"] == "unknown"


@pytest.mark.parametrize("seed", range(10))
def test_random_staged_changes_in_the_whole_answer(seed, tmp_path):
    """No value of the answer differs from what runs without saying so, and nothing that is carried now goes without its chip."""
    r = random.Random(f"net01 answer {seed}")
    for _ in range(25):
        old = {k: d1.sorted_options(v) for k, v in d1.some_net(r).items()}
        new = d1.change(r, old)
        changes = d1.changes(old, new, tmp_path)
        if not changes:
            continue
        over = dict(storage=[{"storage": "s1", "type": "nfs", "server": f"10.20.{r.randint(0, 40)}.9"}], guests=[nic(101, "virtio=A,bridge=vmbr0")],
                    status=[{"type": "node", "name": NODE, "ip": V4, "online": 1}])
        runs, got = ifaces(one(d1.answer(old), **over)), one(d1.answer(new, old), changes=changes, **over)
        shown, complete = ifaces(got), got["pending"]["complete"]
        for name, now in runs.items():
            i = shown.get(name)
            if i is None:
                assert not complete
                continue
            for f in netstate.FIELDS:
                value = i[f] if f not in (i["running"] or {}) else i["running"][f]
                assert value in (now[f], "unknown"), (name, f, changes)
                assert i[f] == now[f] or i["staged"], (name, f, changes)
            have = [{k: c[k] for k in ("what", "detail", "how")} for c in i["carries"]]
            for gone in (n for n, x in shown.items() if x["staged"] == "removed"):  # `data` does not have it, so whether it is up is not told
                have = [{**c, "detail": c["detail"].replace(f"{gone} may be up, but", f"{gone} is up, but")} for c in have]
            for c in now["carries"]:
                assert {k: c[k] for k in ("what", "detail", "how")} in have or not complete and any(h["what"] == "unknown" for h in have), (name, c, changes)


# ---- secrets ----

@pytest.mark.parametrize("line, want", [
    ("+\twpa-psk hunter2", "+\twpa-psk <redacted>"), ("-\tpost-up /usr/bin/tunnel --token=abc --port 5", "-\tpost-up /usr/bin/tunnel <redacted>"),
    (" \twireless-key s:abc", " \twireless-key <redacted>"), ("+\tpost-up curl https://bob:hunter2@10.20.0.5/x", "+\tpost-up curl <redacted>"),
    ("+\tpost-up wg set wg0 private-key /etc/wg.key", "+\tpost-up wg <redacted>"), ("+#Password: hunter2", "+#Password: <redacted>"),
    ("+#Key uplink to the core", "+#Key uplink to the core"), (" iface keybr0 inet static", " iface keybr0 inet static"), ("+\tbridge-ports keybr0", "+\tbridge-ports keybr0"),
    ("-\taddress 10.20.0.21/24", "-\taddress 10.20.0.21/24"), ("+\tovs_options secret=abc", "+\tovs_options secret=<redacted>"), ("@@ -1,2 +1,2 @@", "@@ -1,2 +1,2 @@")])
def test_secrets_are_cut_out_of_the_diff(line, want):
    assert redact_text(line) == want


def test_no_secret_in_the_answer_or_the_cache(make, net):
    row = net["/nodes/node1/network"]
    row[1]["data"][0] |= {"options": ["post-up tunnel --token=hunter2"], "comments": "password: hunter2\n"}
    row[1]["changes"] = text(" iface eno1 inet static", "+\tpost-up tunnel --token=hunter2", "+#password: hunter2", " ")
    c = make()
    body = c.get(URL).text
    assert "hunter2" not in body and SECRET not in body and "<redacted>" in body
    pending = nodes(json.loads(body)["data"])["node1"]["pending"]
    assert "hunter2" not in repr(c.app.state.clusters["acme-lab"].app.state.cache.peek("network:node:node1").value)  # the rows of the node too
    assert pending["interfaces"] == ["eno1"] and pending["complete"] is True


def test_what_the_diff_reader_calls_unknown_is_the_word_in_the_answer():
    assert netdiff.UNKNOWN == "unknown"
