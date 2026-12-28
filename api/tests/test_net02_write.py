# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2: the routes of app/netwrite.py, against a stand-in that stages and applies as Proxmox does."""
import asyncio
import copy
import dataclasses
import json
import re
import time
from pathlib import Path
from urllib.parse import parse_qsl

import httpx
import pytest
from fastapi.testclient import TestClient

from app import fwguard, fwwrite, netdiff, netguard
from app.clusters import FirewallGuard, from_settings
from app.config import tls_context
from app.main import create_app
from app.pve import PveClient
from app.pve_ops import PveOpsClient
from tests import apidoc
from tests.conftest import APP_IP, OPS_SECRET, WRITE_HEADERS

from .net02lab import changed, changes, device, reads, rows_of

ENDPOINTS = tuple(f"https://10.20.0.2{i}:8006" for i in (1, 2, 3))
URL = "/api/v1/network"
UPID = "UPID:node3:000A1B2C:0012D687:6952A3F0:srvreload:networking:overvisor-ops@pve!console:"
VLAN = {"type": "vlan", "values": {"raw_device": "eno5", "id": 40, "autostart": True, "cidr": "10.20.40.23/24"}}


class Proxmox:
    """Three nodes, each with a file that is in force and one that is staged."""

    def __init__(self, clock):
        self.clock = clock
        self.reads = reads()
        self.running = {f"node{i}": rows_of(i) for i in (1, 2, 3)}
        self.staged = dict(self.running)
        self.writes = []
        self.gone: set[str] = set()  # nodes that nobody reaches
        self.cuts_off = False  # the apply cuts the node off
        self.exit = "OK"
        self.other = {"/cluster/ha/status/current": [], "/cluster/config/qdevice": {}, "/cluster/tasks": [], "/cluster/sdn/controllers": [], "/cluster/sdn/fabrics/all": {"fabrics": [], "nodes": []},
                      "/cluster/sdn/route-maps/entries": [], "/cluster/sdn/prefix-lists": []}
        self.status_of: dict[str, int] = {}  # path → HTTP status
        self.lose = None  # method: the answer to it gets lost, after it was done ("done") or before ("before")
        self.between = None  # called before a write is carried out: somebody else is quicker
        self.after = None  # called after it

    def answer(self, status, data=None, **more):
        return httpx.Response(status, json={"data": data, **more})

    def __call__(self, request):
        path = request.url.path[len("/api2/json"):]
        host = "node" + request.url.host[-1]
        if host in self.gone:
            raise httpx.ConnectTimeout("gone", request=request)
        node = m[1] if (m := re.match(r"/nodes/(node\d)", path)) else None
        if node in self.gone:
            return self.answer(595)
        if path in self.status_of:
            return self.answer(self.status_of[path])
        if request.method != "GET":
            return self.write(request, node, path)
        if m := re.fullmatch(r"/nodes/(node\d)/network", path):
            rows, text = self.staged[node], changes(self.running[node], self.staged[node])
            return self.answer(200, [{**r, "priority": i} for i, r in enumerate(rows, 3)], **({"changes": text} if text else {}))
        if m := re.fullmatch(r"/nodes/(node\d)/(?:qemu|lxc)/(\d+)/config", path):
            g = next(g for g in self.reads["guests"]["data"] if g["vmid"] == int(m[2]))
            return self.answer(200, {"name": g["name"], **g["nets"]["data"], **({} if request.url.params.get("current") else g.get("waits", {}))})
        if re.fullmatch(r"/nodes/node\d/status", path):
            return self.answer(200, {"uptime": 1})
        if path.endswith("/status") and "/tasks/" in path:
            return self.answer(200, {"status": "stopped", "exitstatus": self.exit})
        if path.endswith("/log"):
            return self.answer(200, [{"n": 1, "t": "eno5 : error: it failed"}])
        known = {"/cluster/status": "status", "/cluster/resources": "resources", "/cluster/config/nodes": "corosync", "/cluster/options": "options", "/storage": "storage",
                 "/cluster/sdn/zones": "zones", "/cluster/sdn/vnets": "vnets"}
        if path in known:
            return self.answer(200, self.reads[known[path]]["data"])
        if path in self.other:
            return self.answer(200, self.other[path])
        return self.answer(200, [] if path.startswith("/cluster") else {})

    def write(self, request, node, path):
        form = dict(parse_qsl(request.content.decode(), keep_blank_values=True)) if request.method in ("POST", "PUT") else dict(request.url.params)
        assert apidoc.check_call(request.method, path, form) == [], (path, form)
        self.writes.append((request.method, path, form))
        if self.between:
            self.between()
        if self.lose == "before":
            raise httpx.ReadTimeout("lost", request=request)
        name = path.split("/network")[1].strip("/")
        rows = [dict(r) for r in self.staged[node]]
        old = next((r for r in rows if r["iface"] == (name or form.get("iface"))), None)
        data = None
        if request.method == "POST":
            if old:
                return httpx.Response(400, json={"data": None, "message": "Parameter verification failed.", "errors": {"iface": "interface already exists"}})
            self.staged[node] = self.put([*rows, {"iface": form["iface"]}], form["iface"], form)
        elif request.method == "PUT" and name:
            self.staged[node] = self.put(rows, name, form)
        elif request.method == "DELETE":
            self.staged[node] = [r for r in rows if r["iface"] != name] if name else self.running[node]
        else:
            self.running[node] = [{**r, "active": 1} if r.get("autostart") else r for r in rows]
            self.staged[node] = self.running[node]
            data = UPID.replace("node3", node)
            if self.cuts_off:
                self.gone.add(node)
        if self.after:
            self.after()
        if self.lose == "done":
            raise httpx.ReadTimeout("lost", request=request)
        return self.answer(200, data)

    @staticmethod
    def put(rows, name, form):
        """As Network.pm does it: what is not sent stays, `delete` takes out, and without `address` the method becomes manual."""
        r = next(r for r in rows if r["iface"] == name)
        for k in filter(None, form.get("delete", "").split(",")):
            r.pop(k, None)
            if k.startswith("cidr"):
                r.pop("address" + k[4:], None), r.pop("netmask" + k[4:], None)
        r |= {k: v for k, v in form.items() if k not in ("delete", "iface")}
        for tail in ("", "6"):
            cidr = form.get("cidr" + tail)
            r["method" + tail] = "static" if cidr else "manual"
            if cidr:
                r["address" + tail], _, r["netmask" + tail] = cidr.partition("/")
        r["families"] = [f for f, t in (("inet", ""), ("inet6", "6")) if form.get("cidr" + t)] or ["inet"]
        if "comments" in form:
            r["comments"] += "\n"
        if r.get("autostart") in ("0", 0):
            r.pop("autostart")
        if r["type"] == "bridge":
            r.setdefault("bridge_ports", "")
            r |= {"bridge_stp": "off", "bridge_fd": "0"}
            if "bridge_vlan_aware" in r:  # whatever its value is
                r["bridge_vlan_aware"] = 1
                r.setdefault("bridge_vids", "2-4094")
        if r["type"] == "bond":
            r.setdefault("bond_miimon", "100")
            for x in rows:
                if x["iface"] in r["slaves"].split():
                    x["autostart"] = 1
        return rows


class Lab:
    def __init__(self, client, px, clock, audit_dir, sign_in):
        self.c, self.px, self.clock, self.audit_dir, self.sign_in = client, px, clock, audit_dir, sign_in
        self.app = client.app.state.clusters["acme-lab"].app
        self.watch = self.app.state.net_watch

    def page(self):
        self.clock.t += 100
        r = self.c.get(URL)
        assert r.status_code == 200, r.text
        return {n["node"]: n for n in r.json()["data"]["nodes"]}

    def digest(self, node="node3"):
        return self.page()[node]["edit"]["digest"]

    def send(self, method, path, body=None, **more):
        return self.c.request(method, f"{URL}{path}", json=body, **more)

    def create(self, node="node3", **body):
        return self.send("POST", f"/{node}/interfaces", {"digest": self.digest(node), **VLAN, **body})

    def staged(self, node="node3"):
        r = self.send("GET", f"/{node}/staged")
        assert r.status_code == 200, r.text
        return r.json()

    def apply(self, node="node3", **more):
        w = self.staged(node)  # as the page does: it sends back which ways it showed as silent
        return self.send("POST", f"/{node}/apply", {"digest": w["digest"], "confirm": node, "silent_ways": w["silent_ways"], **more})

    def until(self, *states):
        for _ in range(500):
            w = self.send("GET", "/watch").json()["watch"]
            if w and w["state"] in states:
                return w
            time.sleep(0.01)
        raise AssertionError(w)

    def audit(self):
        return [json.loads(x) for p in sorted(self.audit_dir.iterdir()) for x in p.read_text().splitlines()]


@pytest.fixture
def make_lab(settings, clock, upstream, jwks, audit_dir, monkeypatch):
    made = []
    monkeypatch.setattr(fwwrite, "own_addresses", lambda endpoints: {fwguard.ipaddress.ip_address("10.20.0.50")})
    px = Proxmox(clock)
    upstream.hook = px

    def _make(role="admin", on=True, writes=True, guard=True, endpoints=ENDPOINTS, held=False):
        s = dataclasses.replace(settings, endpoints=endpoints, writes_per_minute=1000)
        told = FirewallGuard(console_sources=(fwguard.network("10.20.0.50"),), admin_sources=(fwguard.network("10.20.9.0/24"),)) if guard else None
        entry = dataclasses.replace(from_settings(s), node_config=on, firewall_guard=told)
        pve = PveClient(endpoints, s.token_id, Path(s.token_file).read_text(), tls_context(s.ca_file), clock=clock, penalty_seconds=0)
        ops = PveOpsClient(endpoints, s.ops_token_id, OPS_SECRET, tls_context(s.ca_file), clock=clock) if writes else None
        app = create_app(s, client=pve, ops=ops, clusters=[entry], jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
        inner = app.state.clusters["acme-lab"].app
        inner.state.known_nodes.update(px.running)

        async def sleep(seconds):
            while lab.held:
                await asyncio.sleep(0.005)
            clock.t += seconds
            await asyncio.sleep(0.001)
        inner.state.net_watch.k.sleep = sleep
        c = TestClient(app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000", headers=WRITE_HEADERS)

        def sign_in():
            c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), role=role)}"
        sign_in()
        lab = Lab(c, px, clock, audit_dir, sign_in)
        lab.held = held
        c.__enter__()
        made.append(c)
        return lab
    _make.px = px
    yield _make
    for c in made:
        c.__exit__(None, None, None)


@pytest.fixture
def lab(make_lab):
    return make_lab()


def codes(r):
    assert r.status_code == 409 and r.json()["error"] == "refused", r.text
    return {x["code"] for x in r.json()["refused"]}


# ---- who, and the switch ----

def every(digest="0" * 64):
    d = {"digest": digest}
    return [("POST", "/node3/check", {**d, "op": "delete", "iface": "vmbr2"}), ("POST", "/node3/interfaces", {**d, **VLAN}), ("PUT", "/node3/interfaces/eno5", {**d, "values": {}}),
            ("DELETE", "/node3/interfaces/vmbr2", d), ("DELETE", "/node3/staged", {**d, "confirm": "node3"}), ("POST", "/node3/apply", {**d, "confirm": "node3"})]


def test_without_the_key_everything_is_off(make_lab):
    lab = make_lab(on=False)
    for method, path, body in every():
        r = lab.send(method, path, body)
        assert (r.status_code, r.json()["error"]) == (403, "node_config_off"), path
    page = lab.page()
    assert all(n["edit"]["can"] is False and "node_config" in n["edit"]["why"] for n in page.values())
    assert all(i["edit"] == {"can": False, "code": n["edit"]["code"], "why": n["edit"]["why"], "delete": False, "delete_code": n["edit"]["code"], "delete_why": n["edit"]["why"]} for n in page.values() for i in n["interfaces"])
    assert lab.px.writes == []


def test_a_viewer_sees_the_watch_and_nothing_else(make_lab):
    lab = make_lab(role="viewer")
    assert lab.send("GET", "/watch").json() == {"watch": None}
    for method, path, body in [*every(), ("GET", "/node3/staged", None)]:
        assert lab.send(method, path, body).status_code == 403, path
    assert lab.px.writes == []


def test_another_site_cannot_ask(lab):
    for method, path, body in every():
        assert lab.send(method, path, body, headers={"Origin": "https://evil.example"}).json()["error"] == "csrf"
        assert lab.send(method, path, body, headers={"X-Overvisor-Intent": "0"}).json()["error"] == "csrf"


def test_without_an_ops_token(make_lab):
    lab = make_lab(writes=False)
    for method, path, body in every():
        assert lab.send(method, path, body).status_code == 503, path


def test_the_missing_privilege_is_named(lab):
    lab.px.status_of["/nodes/node3/network"] = 200
    d = lab.digest()
    del lab.px.status_of["/nodes/node3/network"]
    d = lab.digest()
    real = lab.px.write
    lab.px.write = lambda *a: lab.px.answer(403)
    r = lab.send("POST", "/node3/interfaces", {"digest": d, **VLAN})
    lab.px.write = real
    assert (r.status_code, r.json()["error"]) == (403, "node_privilege") and "may not change nodes" in r.json()["detail"] and "--node-config" in r.json()["command"]


# ---- values ----

COMMON = {"mtu": None, "autostart": True, "comment": None, "cidr": None, "cidr6": None}
BRIDGE = {**COMMON, "ports": ["eno5"], "vlan_aware": True, "vids": None}
BOND = {**COMMON, "slaves": ["eno5", "eno6"], "mode": "802.3ad", "hash": "layer2+3", "primary": None}
VL = {**COMMON, "raw_device": "eno5", "id": 40}


@pytest.mark.parametrize("kind, iface, values, field", [
    *[("vlan", None, {**VL, "comment": c}, "comment") for c in ("a\nb", "a\rb", "<% x %>", "${x}", "#x", "x" * 201, "a\u2028b", "a\x00b", "a\u200bb", " a", "a\\", "", "password: x", 5)],
    *[("vlan", None, {**VL, "cidr": c}, "cidr") for c in ("10.20.40.0/24", "10.20.40.255/24", "127.0.0.1/8", "169.254.1.1/16", "224.0.0.1/24", "0.1.2.3/24", "10.20.40.5", "10.20.40.5/33", "x/24",
                                                          "2001:db8::5/64", "10.20.40.5/24\n", "255.255.255.255/32", "10.20.40.5/255.255.255.0")],
    *[("vlan", None, {**VL, "cidr6": c}, "cidr6") for c in ("2001:db8::/64", "fe80::1/64", "::1/128", "ff02::1/64", "10.20.40.5/24", "::ffff:10.20.40.5/120", "::/0")],
    *[("vlan", None, {**VL, "mtu": m}, "mtu") for m in (1279, 65521, "1500", True, 1500.5)],
    *[("vlan", None, {**VL, "id": i}, "id") for i in (0, 4095, "40", None)],
    ("vlan", None, {**VL, "autostart": 1}, "autostart"), ("vlan", None, {**VL, "raw_device": "eno5;x"}, "raw_device"), ("vlan", None, {**VL, "raw_device": "eno5.7"}, "raw_device"),
    ("vlan", None, {**VL, "raw_device": "enxaabbccddee"}, "id"), ("vlan", "eno5.41", VL, "iface"), ("vlan", None, {**VL, "gateway": "10.20.40.1"}, "gateway"),
    ("vlan", None, {k: v for k, v in VL.items() if k != "autostart"}, "autostart"),
    *[("bridge", n, BRIDGE, "iface") for n in ("vmbr4095", "vmbr01", "br0", "vmbr1\n", None, "vmbr-1", "vmbr0/../x", "VMBR1")],
    *[("bridge", "vmbr7", {**BRIDGE, "vids": v}, "vids") for v in ("0", "4095", "5-2", "1;2", "2-5 4", "a", "2\n3", "2 2", "")],
    ("bridge", "vmbr7", {**BRIDGE, "vlan_aware": False, "vids": "2"}, "vids"), ("bridge", "vmbr7", {**BRIDGE, "ports": ["eno5", "eno5"]}, "ports"),
    ("bridge", "vmbr7", {**BRIDGE, "ports": "eno5"}, "ports"), ("bridge", "vmbr7", {**BRIDGE, "ports": ["eno5 eno1"]}, "ports"),
    ("bond", "bond100", BOND, "iface"), ("bond", "bond7", {**BOND, "slaves": []}, "slaves"), ("bond", "bond7", {**BOND, "mode": "balance-slb"}, "mode"),
    ("bond", "bond7", {**BOND, "mode": "active-backup"}, "hash"), ("bond", "bond7", {**BOND, "primary": "eno5"}, "primary"),
    ("bond", "bond7", {**BOND, "mode": "active-backup", "hash": None, "primary": "eno7"}, "primary"), ("bond", "bond7", {**BOND, "hash": "vlan+srcmac"}, "hash"),
    ("eth", "eno9", {"mtu": None, "autostart": True, "comment": None}, "type"), ("OVSBridge", "vmbr7", {}, "type")])
def test_values_that_are_refused(lab, kind, iface, values, field):
    r = lab.create(type=kind, values=values, **({"iface": iface} if iface else {}))
    assert (r.status_code, r.json()["error"]) == (422, "invalid") and field in r.json()["errors"], r.text
    assert lab.px.writes == []
    if kind != "OVSBridge":
        c = lab.send("POST", "/node3/check", {"digest": lab.digest(), "op": "create", "type": kind, "values": values, **({"iface": iface} if iface else {})})
        assert c.status_code == 422 and field in c.json()["errors"], c.text


def test_bodies_that_are_refused(lab):
    for body in (None, [], "x", {}, {"digest": "x", **VLAN}, {"digest": "0" * 64, **VLAN, "node": "node1"}):
        assert lab.send("POST", "/node3/interfaces", body).status_code == 422, body
    assert lab.c.post(f"{URL}/node3/interfaces", content=b"{").status_code == 422
    assert lab.send("PUT", "/node3/interfaces/eno5%20x", {"digest": "0" * 64, "values": {}}).status_code == 422
    assert lab.send("DELETE", "/node9/interfaces/eno5", {"digest": "0" * 64}).status_code == 400
    assert lab.px.writes == []


# ---- staging ----

@pytest.mark.parametrize("body, form", [
    (VLAN, {"iface": "eno5.40", "type": "vlan", "autostart": "1", "cidr": "10.20.40.23/24", "vlan-raw-device": "eno5", "vlan-id": "40"}),
    ({"type": "vlan", "values": {**VL, "cidr6": "2001:DB8::5/64", "comment": "Büro, 2. Stock", "mtu": 1400}},
     {"iface": "eno5.40", "type": "vlan", "autostart": "1", "cidr6": "2001:db8::5/64", "comments": "Büro, 2. Stock", "mtu": "1400", "vlan-raw-device": "eno5", "vlan-id": "40"}),
    ({"type": "bridge", "iface": "vmbr7", "values": {**BRIDGE, "vids": "200,2-100"}},
     {"iface": "vmbr7", "type": "bridge", "autostart": "1", "bridge_ports": "eno5", "bridge_vlan_aware": "1", "bridge_vids": "2-100 200"}),
    ({"type": "bridge", "iface": "vmbr7", "values": {**BRIDGE, "ports": [], "vlan_aware": False, "autostart": False}}, {"iface": "vmbr7", "type": "bridge", "autostart": "0"}),
    ({"type": "bond", "iface": "bond7", "values": BOND},
     {"iface": "bond7", "type": "bond", "autostart": "1", "slaves": "eno5 eno6", "bond_mode": "802.3ad", "bond_xmit_hash_policy": "layer2+3"})])
def test_something_new_is_staged_exactly(lab, body, form):
    check = lab.send("POST", "/node3/check", {"digest": lab.digest(), "op": "create", **body}).json()
    assert check["ok"] and check["name"] == form["iface"] and check["before"] == {} and check["refused"] == []
    r = lab.create(**body)
    assert r.status_code == 200, r.text
    assert lab.px.writes == [("POST", "/nodes/node3/network", form)]
    assert r.json()["digest"] == lab.digest() == lab.staged()["digest"] and form["iface"] in r.json()["staged"]
    now = next(x for x in lab.px.staged["node3"] if x["iface"] == form["iface"])
    assert netguard.values_of(netdiff.plain(now)) == check["after"]
    lines = lab.audit()
    assert [x["phase"] for x in lines[-2:]] == ["attempt", "result"] and lines[-1]["result"]["guard"] == "passes"
    st = lab.staged()
    assert st["refused"] == [] and not st["nothing"] and st["recovery"][0]["command"].startswith("cp ") and "+" in st["text"]


def test_a_change_is_sent_whole_with_delete_for_what_goes(lab):
    lab.px.running["node3"] = lab.px.staged["node3"] = [*rows_of(3), device("vmbr7", "bridge", active=0, bridge_ports="eno5", mtu="1400", comments="old\n", cidr="10.20.40.23/24")]
    values = {**BRIDGE, "vlan_aware": False, "ports": [], "comment": "new"}
    c = lab.send("POST", "/node3/check", {"digest": lab.digest(), "op": "change", "iface": "vmbr7", "type": "bridge", "values": values}).json()
    assert c["ok"] and c["before"]["mtu"] == 1400 and c["after"]["mtu"] is None and c["after"]["comment"] == "new"
    r = lab.send("PUT", "/node3/interfaces/vmbr7", {"digest": lab.digest(), "values": values})
    assert r.status_code == 200 and r.json()["staged"] == ["eno5", "vmbr7"], r.text  # eno5 is no port any more
    assert lab.px.writes == [("PUT", "/nodes/node3/network/vmbr7", {"type": "bridge", "autostart": "1", "comments": "new", "delete": "bridge_ports,cidr,mtu"})]


def test_a_change_must_name_every_value(lab):
    r = lab.send("PUT", "/node3/interfaces/eno5", {"digest": lab.digest(), "values": {"mtu": 9000, "autostart": False}})
    assert r.status_code == 422 and r.json()["errors"] == {"comment": "is required"}  # else a comment would silently go
    assert lab.send("PUT", "/node3/interfaces/eno5", {"digest": lab.digest(), "values": {"mtu": 9000, "autostart": False, "comment": None}}).status_code == 200


def test_the_name_and_the_type_stay(lab):
    lab.px.running["node3"] = lab.px.staged["node3"] = [*rows_of(3), device("eno5.9", "vlan", active=0), device("vlan8", "vlan", active=0, **{"vlan-raw-device": "eno5", "vlan-id": "8"})]
    put = lambda name, v: lab.send("PUT", f"/node3/interfaces/{name}", {"digest": lab.digest(), "values": {**VL, **v}})  # noqa: E731
    assert "id" in put("eno5.9", {"id": 8}).json()["errors"] and "raw_device" in put("eno5.9", {"id": 9, "raw_device": "eno6"}).json()["errors"]
    assert "id" in put("vlan8", {"id": 9}).json()["errors"]
    assert put("vlan8", {"id": 8, "raw_device": "eno6"}).status_code == 200
    assert lab.send("POST", "/node3/check", {"digest": lab.digest(), "op": "change", "iface": "vlan8", "type": "bridge", "values": BRIDGE}).status_code == 422
    assert lab.send("PUT", "/node3/interfaces/eno99", {"digest": lab.digest(), "values": VL}).status_code == 404


def test_a_deletion(lab):
    r = lab.send("DELETE", "/node3/interfaces/vmbr2", {"digest": lab.digest()})
    assert r.status_code == 200 and r.json()["staged"] == ["vmbr2"] and lab.px.writes == [("DELETE", "/nodes/node3/network/vmbr2", {})]
    page = lab.page()["node3"]
    assert next(i for i in page["interfaces"] if i["iface"] == "vmbr2")["edit"]["can"] is False


def test_the_guard_refuses_and_nothing_is_sent(lab):
    assert "carries" in codes(lab.create(values={**VL, "raw_device": "bond0"}))
    assert codes(lab.create(type="bridge", iface="vmbr1", values=BRIDGE)) == {"exists"}
    assert "in_use" not in codes(lab.send("DELETE", "/node3/interfaces/eno5", {"digest": lab.digest()}))
    assert {"address_taken"} <= codes(lab.create(values={**VL, "cidr": "10.20.0.22/32"}))
    assert "address_taken" in codes(lab.create(values={**VL, "cidr": "10.20.9.5/24"}))  # where the admins are
    assert "address_pulls" in codes(lab.create(values={**VL, "cidr": "10.20.8.5/21"}))
    assert "address_taken" in codes(lab.create(values={**VL, "cidr": "10.20.0.50/32"}))  # Overvisor
    assert lab.px.writes == [] and lab.audit()[-1]["result"]["guard"] == ["address_pulls", "address_taken"]


def test_a_new_address_needs_the_guards_addresses(make_lab):
    lab = make_lab(guard=False)
    assert codes(lab.create()) == {"address_pulls"}
    assert lab.create(values=VL).status_code == 200


def test_the_guests_that_wait_for_a_bridge_count(lab):
    lab.px.reads["guests"]["data"][0] |= {"node": "node3", "waits": {"net0": "virtio=X,bridge=vmbr2"}}
    lab.px.reads["resources"]["data"][-1]["node"] = "node3"
    assert codes(lab.send("DELETE", "/node3/interfaces/vmbr2", {"digest": lab.digest()})) == {"in_use"}


@pytest.mark.parametrize("path", ["/cluster/config/nodes", "/cluster/options", "/storage", "/cluster/sdn/zones", "/cluster/sdn/vnets", "/nodes/node1/network", "/nodes/node1/qemu/101/config",
                                  "/cluster/status"])
def test_a_read_that_fails_refuses(lab, path):
    d = lab.digest()
    lab.px.status_of[path] = 500
    r = lab.send("POST", "/node3/interfaces", {"digest": d, **VLAN})
    assert "partial" in codes(r) and lab.px.writes == []


def test_a_node_that_is_offline_refuses(lab):
    d = lab.digest()
    next(r for r in lab.px.reads["status"]["data"] if r["name"] == "node2")["online"] = 0
    assert "node_offline" in codes(lab.send("POST", "/node3/interfaces", {"digest": d, **VLAN}))


# ---- two people, and what is lost ----

def test_two_people(lab):
    d = lab.digest()
    assert lab.create(node="node3").status_code == 200
    r = lab.send("POST", "/node3/interfaces", {"digest": d, "type": "bridge", "iface": "vmbr7", "values": {**BRIDGE, "ports": []}})
    assert (r.status_code, r.json()["error"]) == (409, "changed") and len(lab.px.writes) == 1
    for method, path, body in every(d):
        if path.endswith(("check", "staged", "apply", "vmbr2")):
            assert lab.send(method, path, body).json()["error"] == "changed", path


def test_somebody_is_quicker_during_the_reads(lab):
    """The network of the node is read twice: once for the guard, once right before the call."""
    d, n = lab.digest(), 0
    real = lab.px.__class__.__call__

    def quicker(self, request):
        nonlocal n
        if request.url.path.endswith("/node3/network") and request.method == "GET":
            n += 1
            if n == 2:
                self.staged["node3"] = changed(self.staged["node3"], "vmbr1", mtu=1400)
        return real(self, request)
    lab.px.__class__.__call__ = quicker
    try:
        r = lab.send("POST", "/node3/interfaces", {"digest": d, **VLAN})
    finally:
        lab.px.__class__.__call__ = real
    assert r.json()["error"] == "changed" and lab.px.writes == []


def test_somebody_is_quicker_during_the_reads_of_an_apply(lab, monkeypatch):
    """What they staged was not judged, so it must not go along."""
    staged_by_hand(lab)
    body, n, real = {"digest": lab.digest(), "confirm": "node3"}, 0, Proxmox.__call__

    def quicker(self, request):
        nonlocal n
        if request.url.path.endswith("/node3/network") and request.method == "GET":
            n += 1
            if n == 2:
                self.staged["node3"] = changed(self.staged["node3"], "vmbr0", mtu=1400)
        return real(self, request)
    monkeypatch.setattr(Proxmox, "__call__", quicker)
    r = lab.send("POST", "/node3/apply", body)
    assert (r.status_code, r.json()["error"]) == (409, "changed") and n == 2 and lab.px.writes == [] and not lab.watch.busy


def test_somebody_else_stages_at_the_same_moment(lab):
    """Between the last read and the call nothing can be seen: the answer says it, and takes nothing back."""
    lab.px.between = lambda: lab.px.staged.update(node3=changed(lab.px.staged["node3"], "vmbr1", mtu=1400))
    r = lab.create()
    assert (r.status_code, r.json()["error"]) == (502, "staged_differs") and r.json()["differs"] == ["vmbr1: mtu"] and len(lab.px.writes) == 1


def test_proxmox_stages_something_else(lab):
    lab.px.after = lambda: lab.px.staged.update(node3=changed(lab.px.staged["node3"], "eno5.40", mtu=1400))
    assert lab.create().json()["differs"] == ["eno5.40: mtu"]


@pytest.mark.parametrize("lose", ["before", "done"])
def test_a_lost_answer_is_not_sent_again(lab, lose):
    lab.px.lose = lose
    r = lab.create()
    assert (r.status_code, r.json()["error"]) == (504, "write_uncertain") and "not sent again" in r.json()["detail"] and len(lab.px.writes) == 1


def test_proxmox_refuses(lab):
    real = lab.px.write
    lab.px.write = lambda *a: httpx.Response(500, json={"data": None, "message": "bridge 'x' - unable to find bridge port 'y'\n"})
    r = lab.create()
    lab.px.write = real
    assert r.status_code == 502 and "unable to find bridge port" in r.text


# ---- throwing away ----

def test_throw_away(lab):
    assert codes(lab.send("DELETE", "/node3/staged", {"digest": lab.digest(), "confirm": "node3"})) == {"nothing"}
    lab.create()
    d = lab.digest()
    assert lab.send("DELETE", "/node3/staged", {"digest": d, "confirm": "node2"}).json()["error"] == "confirm_mismatch"
    r = lab.send("DELETE", "/node3/staged", {"digest": d, "confirm": "node3"})
    assert r.json() == {"ok": True} and lab.px.writes[-1] == ("DELETE", "/nodes/node3/network", {}) and lab.staged()["nothing"]


# ---- applying ----

def test_apply_and_the_node_answers(lab):
    lab.create()
    r = lab.apply()
    assert r.status_code == 200 and r.json()["watch"]["state"] == "running" and r.json()["watch"]["node"] == "node3", r.text
    assert lab.px.writes[-1] == ("PUT", "/nodes/node3/network", {})
    w = lab.until("applied")
    assert w["by"] and w["recovery"][1]["lines"] and lab.staged()["nothing"]
    assert set(w) == {"kind", "node", "nodes", "silent", "state", "started", "since", "by", "detail", "recovery"}  # SDN-01 phase 2: one watch for both
    assert (w["kind"], w["node"], w["nodes"], w["silent"]) == ("node", "node3", ["node3"], [])


def test_it_is_sent_through_another_node(lab, upstream):
    lab.create()
    lab.apply()
    lab.until("applied")
    assert [c.url.host for c in upstream.calls if c.method == "PUT"] == ["10.20.0.21"]


def test_a_node_that_is_cut_off_blocks_the_others(lab):
    """The task is lost, or says OK, and the node is gone."""
    lab.create()
    d1 = lab.digest("node1")
    lab.px.cuts_off = True
    assert lab.apply().status_code == 200
    w = lab.until("no_answer")
    assert "own console" in w["detail"]
    for r in (lab.send("POST", "/node1/interfaces", {"digest": d1, **VLAN}), lab.send("DELETE", "/node1/staged", {"digest": d1, "confirm": "node1"})):
        assert (r.status_code, r.json()["error"]) == (409, "busy")
    page = lab.page()
    assert page["node1"]["edit"]["can"] is False and "node3" in page["node1"]["edit"]["why"]
    n = len(lab.px.writes)
    lab.px.gone.clear()  # somebody has repaired it at its console
    lab.until("applied")
    lab.sign_in()
    assert len(lab.px.writes) == n and lab.create("node1", values=VL).status_code == 200


def test_while_it_runs_nothing_else_is_written(make_lab):
    lab = make_lab(held=True)
    lab.create()
    d1 = lab.digest("node1")
    lab.apply()
    assert lab.send("POST", "/node1/interfaces", {"digest": d1, **VLAN}).json()["error"] == "busy"
    c = lab.send("POST", "/node1/check", {"digest": d1, "op": "create", **VLAN}).json()
    assert not c["ok"] and c["refused"][0]["code"] == "busy"
    lab.held = False
    lab.until("applied")


def test_the_file_is_there_before_the_call(lab, state_dir):
    lab.create()
    seen = []
    lab.px.between = lambda: seen.append((json.loads((state_dir / "net-watch-acme-lab.json").read_text())["state"], lab.audit()[-1]["phase"]))
    lab.apply()
    assert seen == [("armed", "attempt")]
    lab.until("applied")


def test_a_lost_answer_to_the_apply_is_watched(lab):
    lab.create()
    lab.px.lose = "done"
    r = lab.apply()
    assert r.status_code == 504 and len(lab.px.writes) == 2
    lab.until("applied")
    assert len(lab.px.writes) == 2


def test_an_apply_that_never_arrived(lab):
    lab.create()
    lab.px.lose = "before"
    lab.apply()
    assert "still staged" in lab.until("failed")["detail"] and len(lab.px.writes) == 2


def test_an_apply_that_proxmox_refuses_leaves_no_watch(lab):
    lab.create()
    real = lab.px.write
    lab.px.write = lambda *a: httpx.Response(500, json={"data": None, "message": "you need ifupdown2\n"})
    assert lab.apply().status_code == 502 and lab.send("GET", "/watch").json() == {"watch": None}
    lab.px.write = lambda *a: lab.px.answer(403)
    assert lab.apply().json()["error"] == "node_privilege" and not lab.watch.busy
    lab.px.write = real


def test_a_restart_during_the_watch(make_lab):
    lab = make_lab(held=True)
    lab.create()
    lab.px.cuts_off = True
    lab.apply()
    lab.c.__exit__(None, None, None)
    again = make_lab()
    try:
        assert again.send("GET", "/watch").json()["watch"]["node"] == "node3" and again.watch.busy
        again.until("no_answer")
        again.px.gone.clear()
        again.until("applied")
    finally:
        lab.c.__enter__()


def staged_by_hand(lab, rows=None):
    lab.px.staged["node3"] = rows or [*rows_of(3), device("eno5.40", "vlan", active=0)]


@pytest.mark.parametrize("path, data, code", [
    ("/cluster/ha/status/current", [{"type": "service", "sid": "vm:101", "node": "node3", "state": "started"}], "ha"),
    ("/cluster/ha/status/current", [{"type": "service", "sid": "vm:101", "node": "node1", "state": "migrate"}], "ha"),
    ("/cluster/ha/status/current", "x", "partial"), ("/cluster/tasks", [{"type": "qmigrate", "node": "node1", "id": "101"}], "moving"), ("/cluster/tasks", None, "partial"),
    ("/cluster/sdn/controllers", [{"controller": "a", "state": "new"}], "sdn_waits"), ("/cluster/sdn/controllers", [3], "partial")])
def test_what_must_rest_during_an_apply(lab, path, data, code):
    staged_by_hand(lab)
    lab.px.other[path] = data
    assert code in codes(lab.apply()) and code in {r["code"] for r in lab.staged()["refused"]} and lab.px.writes == []


@pytest.mark.parametrize("path, data", [
    ("/cluster/ha/status/current", [{"type": "service", "sid": "vm:101", "node": "node1", "state": "started"}, {"type": "service", "sid": "vm:102", "node": "node3", "state": "stopped"}]),
    ("/cluster/tasks", [{"type": "qmigrate", "node": "node1", "id": "101", "endtime": 5, "status": "OK"}, {"type": "vzdump", "node": "node3"}])])
def test_what_does_not_disturb(lab, path, data):
    staged_by_hand(lab)
    lab.px.other[path] = data
    assert lab.apply().status_code == 200
    lab.until("applied")


def test_sdn_that_waits(lab):
    staged_by_hand(lab)
    lab.px.reads["zones"] = {"data": [{"zone": "z", "type": "simple", "state": "new", "pending": {"type": "simple"}}]}
    assert "sdn_waits" in codes(lab.apply())


def test_what_somebody_else_staged_is_judged(lab):
    staged_by_hand(lab, changed(rows_of(3), "vmbr0", mtu=1400))
    st = lab.staged()
    assert st["interfaces"] == ["vmbr0"] and "carries" in {r["code"] for r in st["refused"]}
    assert "carries" in codes(lab.apply()) and lab.px.writes == []
    staged_by_hand(lab, changed(rows_of(3), "eno5", options=["post-up true"]))
    assert "read_only" in codes(lab.apply())
    # and it can be thrown away
    assert lab.send("DELETE", "/node3/staged", {"digest": lab.digest(), "confirm": "node3"}).status_code == 200


def test_an_apply_needs_the_name_and_something_staged(lab):
    assert codes(lab.apply()) == {"nothing"}
    staged_by_hand(lab)
    assert lab.apply(confirm="node1").json()["error"] == "confirm_mismatch" and lab.px.writes == []


def test_the_firewall_is_being_checked(lab, monkeypatch):
    staged_by_hand(lab)
    lab.app.state.fw_watch.r = {"state": "running"}
    assert "busy" in codes(lab.apply())
    lab.app.state.fw_watch.r = None


def test_nobody_could_be_asked_afterwards(make_lab):
    lab = make_lab(endpoints=("https://10.20.0.24:8006",))
    lab.px.reads["status"]["data"][1]["ip"] = "10.20.0.21"
    staged_by_hand(lab)
    lab.px.gone.discard("node4")
    assert "partial" in codes(lab.apply())


def test_the_audit_never_has_a_secret_and_every_write_has_its_line(lab):
    lab.create(values={**VL, "comment": "Second floor"})
    lab.apply()
    lab.until("applied")
    lines = [x for x in lab.audit() if x["route"].startswith(URL)]
    assert [x["phase"] for x in lines] == ["attempt", "result"] * 2 and lines[0]["params"]["values"]["comment"] == "Second floor"


# ---- the page ----

def test_edit_on_the_page(lab):
    page = lab.page()
    n = page["node3"]
    assert n["edit"]["can"] and re.fullmatch(r"[0-9a-f]{64}", n["edit"]["digest"])
    by = {i["iface"]: i["edit"] for i in n["interfaces"]}
    assert by["eno5"]["can"] and not by["eno5"]["delete"] and not by["bond0"]["can"] and "management" in by["bond0"]["why"] and by["vmbr2"]["delete"]
    lab.px.gone.add("node2")
    next(r for r in lab.px.reads["status"]["data"] if r["name"] == "node2")["online"] = 0
    page = lab.page()
    assert page["node2"]["edit"] == {"can": False, "code": "node_offline", "why": "node2 is offline.", "digest": None} and page["node3"]["edit"]["can"] is False


def test_the_digest_is_of_this_process(make_lab):
    """A viewer sees it, and could try out what was cut out of the text."""
    from app import netstate
    lab = make_lab()
    raw = [{**r, "priority": i} for i, r in enumerate(lab.px.running["node3"], 3)]
    assert lab.digest() != netstate.digest(raw, None)


def test_the_lab_does_as_the_real_one():
    px = Proxmox(None)
    rows = px.put(copy.deepcopy(rows_of(1)), "vmbr1", {"type": "bridge", "bridge_vlan_aware": "0"})
    assert next(r for r in rows if r["iface"] == "vmbr1")["bridge_vlan_aware"] == 1


def test_a_way_that_was_silent_before_is_left_out(lab, upstream):
    """node3 is fine, only its own address in clusters.json does not answer. It must not be said to be cut off."""
    real = lab.px.__call__

    def hook(request):
        if request.url.host == "10.20.0.23":
            raise httpx.ConnectError("refused", request=request)
        return real(request)
    upstream.hook = hook
    assert lab.create().status_code == 200
    warn = [r["text"] for r in lab.staged()["warnings"] if r["code"] == "way_silent"]
    assert len(warn) == 1 and "the address of node3," in warn[0]
    assert lab.apply().status_code == 200
    w = lab.until("applied", "failed", "no_answer")
    assert w["state"] == "applied" and warn[0] in w["detail"] and "has no address" not in w["detail"]
