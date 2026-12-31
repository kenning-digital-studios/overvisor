# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: the routes of app/sdnwrite.py, against a stand-in that locks, stages, throws away and applies as Proxmox does."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import re

import httpx
import pytest

from app.state import StateError
from tests import apidoc

from .net02lab import device, rows_of
from .sdn02lab import Config, dry_run, pending, subnet, vnet, zone
from .test_net02_write import Lab, Proxmox, codes, make_lab as _make_net_lab  # noqa: F401

NODES = ("node1", "node2", "node3")
TOKEN = "0f8fad5b-d9cb-469f-a165-70867728950e"
STAFF = {"zone": "office", "tag": 10, "alias": None, "vlanaware": False, "isolate_ports": False}
VOICE = {"id": "voice", "values": {"zone": "office", "tag": 20}}


def config():
    return Config([zone("office"), zone("lab", "simple")], [vnet("staff", "office", 10), vnet("apps", "lab")], [subnet("lab", "apps", "10.20.50.0/24", "10.20.50.1")])


def upid(type_, node="node1", n=1):
    return f"UPID:{node}:000A1B2C:0012D68{n}:6952A3F0:{type_}::overvisor-ops@pve!console:"


class Pve(Proxmox):
    def __init__(self, clock):
        super().__init__(clock)
        self.now = config()
        self.then = self.now
        self.lock = None  # the token of whoever has it
        self.locks = 0
        self.fail: dict[tuple[str, str], list] = {}  # (method, end of the path) → what happens the next times: "lose", "done" (done, and the answer is lost), a status, or None for as always
        self.reload = dict.fromkeys(NODES, "OK")
        self.cuts: set[str] = set()  # nodes that are gone after the apply
        self.bad: dict[tuple[str, str], str] = {}  # (zone, node) → an error
        self.on_lock = None

    def __call__(self, request):
        path, host = request.url.path[len("/api2/json"):], "node" + request.url.host[-1]
        if host in self.gone or path in self.status_of or request.method != "GET":
            return super().__call__(request)
        if m := re.fullmatch(r"/cluster/sdn/(zones|vnets)", path):
            name = m[1][:-1]
            if request.url.params.get("pending"):
                rows = pending(getattr(self.now, m[1]), getattr(self.then, m[1]), name)
            else:
                rows = list(getattr(self.then, m[1]).values())
            return self.answer(200, [{**r, "digest": self.digest(m[1])} for r in rows])
        if m := re.fullmatch(r"/cluster/sdn/vnets/(\w+)/subnets", path):
            rows = pending(self.now.subnets, self.then.subnets, "subnet") if request.url.params.get("pending") else list((self.now if request.url.params.get("running") else self.then).subnets.values())
            return self.answer(200, [{**r, "digest": self.digest("subnets")} for r in rows if r["vnet"] == m[1]])
        if path == "/cluster/sdn/dry-run":
            node = request.url.params["node"]
            return self.answer(200, {"interfaces-diff": dry_run(self.now, self.then, node, self.running[node]), "frr-diff": None})
        if m := re.fullmatch(r"/nodes/(node\d)/sdn/zones/(\w+)/content", path):
            if m[1] in self.gone:
                return self.answer(595)
            why = self.bad.get((m[2], m[1]))
            return self.answer(200, [{"vnet": v["vnet"], **({"status": "error", "statusmsg": why} if why else {"status": "available"})} for v in self.now.vnets.values() if v["zone"] == m[2]])
        if path == "/cluster/resources":
            rows = [{"type": "network", "network-type": "zone", "network": z["zone"], "zone-type": z["type"], "node": n, "status": "error" if (z["zone"], n) in self.bad else "available"}
                    for z in self.now.zones.values() for n in NODES if n in (z.get("nodes") or n).split(",")]
            return self.answer(200, [*self.reads["resources"]["data"], *rows])
        if path.startswith("/cluster/firewall") or "/firewall" in path or path.endswith("/versions"):
            return self.answer(200, {} if path.endswith("/options") else [])
        return super().__call__(request)

    def digest(self, what):
        return hashlib.sha1(json.dumps(getattr(self.then, what), sort_keys=True).encode()).hexdigest()

    def write(self, request, node, path):
        if not path.startswith("/cluster/sdn"):
            return super().write(request, node, path)
        form = dict(httpx.QueryParams(request.content.decode())) if request.method in ("POST", "PUT") else dict(request.url.params)
        assert apidoc.check_call(request.method, path, form) == [], (path, form)
        self.writes.append((request.method, path, form))
        todo = next((v for (m, end), v in self.fail.items() if m == request.method and path.endswith(end) and v), [None])
        what = todo.pop(0)
        if what == "lose":
            raise httpx.ReadTimeout("lost", request=request)
        if isinstance(what, int):
            return httpx.Response(what, json={"data": None, "message": "it does not work"})
        if self.between and not path.endswith("/lock"):
            self.between()
        got = self.sdn(request.method, path[len("/cluster/sdn"):], form)
        if what == "done":
            raise httpx.ReadTimeout("lost", request=request)
        return got if isinstance(got, httpx.Response) else self.answer(200, got)

    def die(self, message, status=500):
        return httpx.Response(status, json={"data": None, "message": message})

    def sdn(self, method, path, form):
        if path == "/lock" and method == "POST":
            if self.on_lock:
                self.on_lock()
            if self.lock:
                return self.die("sdn configuration is already locked")
            if self.now != self.then and form.get("allow-pending") != "1":
                return self.die("configuration has pending changes")
            self.locks += 1
            self.lock = TOKEN[:-1] + str(self.locks % 10)
            return self.lock
        assert "force" not in form
        if self.lock is not None and form.get("lock-token") != self.lock:
            return self.die("invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 438..")
        if path == "/lock":
            self.lock = None
            return None
        assert self.lock is not None, "a write without the lock"
        assert form.pop("lock-token") == self.lock
        if path in ("", "/rollback"):
            self.now, self.then = (self.then, self.then) if path == "" else (self.now, self.now)
            if form.pop("release-lock") == "1":
                self.lock = None
            if path == "":
                self.gone |= self.cuts
                self.other["/cluster/tasks"] = [{"upid": upid("reloadnetworkall"), "type": "reloadnetworkall", "node": "node1", "starttime": 1, "endtime": 2, "status": "OK"}] + [
                    {"upid": upid("srvreload", n), "type": "srvreload", "node": n, "starttime": 1, "endtime": 3, "status": s} for n, s in self.reload.items()]
                return upid("reloadnetworkall")
            return None
        *_, what, name = ("", *path.strip("/").split("/")) if method == "POST" else path.strip("/").split("/")
        if method == "POST":
            what, name = name, form.get(name[:-1])
        kind, key = what, what[:-1]
        then = self.then.copy()
        rows = getattr(then, kind)
        if method == "POST":
            if kind == "subnets":
                v = path.split("/")[2]
                z, (net, _, bits) = then.vnets[v]["zone"], name.partition("/")
                name = f"{z}-{net}-{bits}"
                form = subnet(z, v, form.pop("subnet"), **{k: x for k, x in form.items() if k != "type"})
            if name in rows:
                return self.die("already defined")
            rows[name] = {key: name, **{k: int(x) if x.isdigit() else x for k, x in form.items()}}
        elif method == "PUT":
            if form.pop("digest") != self.digest(kind):
                return self.die("detected modified configuration - file changed by other user? Try again.")
            for x in filter(None, form.pop("delete", "").split(",")):
                rows[name].pop(x, None)
            rows[name] |= {k: int(x) if x.isdigit() else x for k, x in form.items()}
        else:
            del rows[name]
        self.then = then if then != self.now else self.now
        return None


class SdnLab(Lab):
    def page(self):
        self.clock.t += 100
        r = self.c.get("/api/v1/network/sdn")
        assert r.status_code == 200, r.text
        return r.json()["data"]

    def digest(self):
        return self.page()["edit"]["digest"]

    def go(self, method, path, body=None, **more):
        return self.c.request(method, f"/api/v1/network/sdn{path}", json=body, **more)

    def new(self, path="/vnets", digest=None, **body):
        return self.go("POST", path, {"digest": digest or self.digest(), **(body or VOICE)})

    def waits(self):
        r = self.go("GET", "/staged")
        assert r.status_code == 200, r.text
        return r.json()

    def put_in_force(self, **more):
        w = self.waits()
        return self.go("POST", "/apply", {"digest": w["digest"], "confirm": "acme-lab", "silent_ways": w["silent_ways"], **more})

    @property
    def store(self):
        return self.app.state.net_watch.k.store

    @property
    def lock(self):
        return self.store.sdn_lock("acme-lab")


@pytest.fixture
def make_lab(_make_net_lab, upstream, clock, monkeypatch):  # noqa: F811
    from app import main as app_main
    px = Pve(clock)
    upstream.hook = px
    _make_net_lab.px = px
    real = app_main.create_app

    def make(sdn=True, **more):
        import tests.test_net02_write as base
        monkeypatch.setattr(base, "create_app", lambda s, clusters, **kw: real(s, clusters=[dataclasses.replace(c, sdn_config=sdn) for c in clusters], **kw))
        lab = _make_net_lab(on=False, **more)
        lab.__class__, lab.px = SdnLab, px

        async def sleep(_s):
            return None
        lab.app.state.sdn_lock.k.sleep = sleep
        return lab
    make.px = px
    return make


@pytest.fixture
def lab(make_lab):
    return make_lab()


def every(d="0" * 64):
    d = {"digest": d}
    z = {"nodes": None, "mtu": None, "bridge": "vmbr1"}
    return [("POST", "/check", {**d, "op": "delete", "kind": "vnet", "id": "staff"}), ("POST", "/zones", {**d, "id": "more", "type": "vlan", "values": z}), ("POST", "/vnets", {**d, **VOICE}),
            ("POST", "/vnets/apps/subnets", {**d, "values": {"cidr": "10.20.61.0/24"}}), ("PUT", "/zones/office", {**d, "values": z}), ("PUT", "/vnets/staff", {**d, "values": STAFF}),
            ("PUT", "/vnets/apps/subnets/lab-10.20.50.0-24", {**d, "values": {"cidr": "10.20.50.0/24", "gateway": None, "snat": False}}), ("DELETE", "/zones/office", d), ("DELETE", "/vnets/staff", d),
            ("DELETE", "/vnets/apps/subnets/lab-10.20.50.0-24", d), ("DELETE", "/staged", {**d, "confirm": "acme-lab"}), ("POST", "/apply", {**d, "confirm": "acme-lab"})]


# ---- who, and the switch ----

def test_without_the_key_everything_is_off(make_lab):
    lab = make_lab(sdn=False)
    for method, path, body in every():
        assert (r := lab.go(method, path, body)).status_code == 403 and r.json()["error"] == "sdn_config_off", path
    page = lab.page()
    assert page["edit"]["can"] is False and "sdn_config" in page["edit"]["why"] and lab.px.writes == []


def test_only_admins_of_this_site(make_lab):
    lab = make_lab(role="viewer")
    for method, path, body in [*every(), ("GET", "/staged", None)]:
        assert lab.go(method, path, body).status_code == 403, path
    assert lab.px.writes == []


def test_another_site_cannot_ask(lab):
    for method, path, body in every():
        assert lab.go(method, path, body, headers={"Origin": "https://evil.example"}).json()["error"] == "csrf"
        assert lab.go(method, path, body, headers={"X-Overvisor-Intent": "0"}).json()["error"] == "csrf"


def test_the_missing_role_is_named(lab):
    lab.px.fail["POST", "/lock"] = [403]
    r = lab.new()
    assert (r.status_code, r.json()["error"]) == (403, "sdn_privilege") and "--sdn-config" in r.json()["command"] and lab.lock is None


def test_node_config_is_not_needed_and_not_given(lab):
    assert lab.page()["edit"]["can"] is True
    assert lab.send("POST", "/node3/check", {}).json()["error"] == "node_config_off"


# ---- values ----

@pytest.mark.parametrize("path,body,field", [
    ("/vnets", {"id": "voice", "values": {"zone": "office", "tag": 5000}}, "tag"), ("/vnets", {"id": "voice", "values": {"zone": "office"}}, "tag"), ("/vnets", {"id": "voice", "values": {"zone": "lab", "tag": 5}}, "tag"),
    ("/vnets", {"id": "voice", "values": {"zone": "nowhere", "tag": 5}}, "zone"), ("/vnets", {"id": "far-away", "values": {"zone": "office", "tag": 5}}, "id"),
    ("/vnets", {"id": "voice", "values": {"zone": "office", "tag": 5, "alias": "x\ny"}}, "alias"), ("/vnets", {"id": "voice", "values": {"zone": "office", "tag": 5, "alias": "password=hunter2"}}, "alias"),
    ("/vnets", {"id": "voice", "values": {"zone": "office", "tag": 5, "mac": "x"}}, "mac"), ("/vnets", {"id": "voice", "force": 1, "values": {"zone": "office", "tag": 5}}, "force"),
    ("/zones", {"id": "more", "type": "evpn", "values": {}}, "type"), ("/zones", {"id": "more", "type": "vlan", "values": {}}, "bridge"), ("/zones", {"id": "more", "type": "vlan", "values": {"bridge": "vmbr1", "nodes": []}}, "nodes"),
    ("/zones", {"id": "more", "type": "vlan", "values": {"bridge": "vmbr1", "nodes": ["node9"]}}, "nodes"), ("/zones", {"id": "more", "type": "qinq", "values": {"bridge": "vmbr1"}}, "tag"),
    ("/zones", {"id": "more", "type": "qinq", "values": {"bridge": "vmbr1", "tag": 1}}, "tag"), ("/zones", {"id": "more", "type": "vxlan", "values": {"peers": ["10.20.0.21"]}}, "peers"),
    ("/zones", {"id": "more", "type": "simple", "values": {"mtu": 100}}, "mtu"), ("/vnets/apps/subnets", {"values": {"cidr": "10.20.61.5/24"}}, "cidr"), ("/vnets/apps/subnets", {"values": {"cidr": "10.20.61.0/31"}}, "cidr"),
    ("/vnets/apps/subnets", {"values": {"cidr": "10.20.61.0/24", "gateway": "10.20.62.1"}}, "gateway"), ("/vnets/apps/subnets", {"values": {"cidr": "10.20.61.0/24", "gateway": "10.20.61.255"}}, "gateway"),
    ("/vnets/apps/subnets", {"values": {"cidr": "10.20.61.0/24", "snat": True}}, "snat"), ("/vnets/staff/subnets", {"values": {"cidr": "10.20.61.0/24", "gateway": "10.20.61.1", "snat": True}}, "snat")])
def test_wrong_values(lab, path, body, field):
    r = lab.new(path, **body)
    assert r.status_code == 422 and list(r.json()["errors"]) == [field], r.text
    assert not any(not p.endswith("/lock") for _, p, _ in lab.px.writes) and lab.px.lock is None and "hunter2" not in r.text + json.dumps(lab.audit())


@pytest.mark.parametrize("path,values,field", [
    ("/vnets/staff", {**STAFF, "zone": "lab", "tag": None}, "zone"), ("/vnets/staff", {k: v for k, v in STAFF.items() if k != "alias"}, "alias"),
    ("/vnets/apps/subnets/lab-10.20.50.0-24", {"cidr": "10.20.51.0/24", "gateway": None, "snat": False}, "cidr")])
def test_what_never_changes(lab, path, values, field):
    r = lab.go("PUT", path, {"digest": lab.digest(), "values": values})
    assert r.status_code == 422 and list(r.json()["errors"]) == [field] and lab.px.lock is None


# ---- check ----

def test_check_changes_nothing(lab):
    d = lab.digest()
    r = lab.go("POST", "/check", {"digest": d, "op": "create", "kind": "subnet", "vnet": "apps", "values": {"cidr": "10.20.61.0/24", "gateway": "10.20.61.1"}}).json()
    assert r["ok"] and r["id"] == "lab-10.20.61.0-24" and r["before"] == {} and r["after"] == {"cidr": "10.20.61.0/24", "gateway": "10.20.61.1", "snat": False} and [w["code"] for w in r["warnings"]] == ["forwarding"]
    r = lab.go("POST", "/check", {"digest": d, "op": "change", "kind": "vnet", "id": "staff", "values": {**STAFF, "tag": 11}}).json()
    assert r["ok"] and r["before"] == STAFF and r["after"] == {**STAFF, "tag": 11} and r["keeps"] == []
    r = lab.go("POST", "/check", {"digest": d, "op": "create", "kind": "vnet", "id": "staff", "values": {"zone": "office", "tag": 11}}).json()
    assert not r["ok"] and [x["code"] for x in r["refused"]] == ["exists"] and r["before"] == r["after"] == {}
    assert lab.go("POST", "/check", {"digest": d, "op": "delete", "kind": "vnet", "id": "nothing"}).status_code == 404
    assert lab.go("POST", "/check", {"digest": "0" * 64, "op": "delete", "kind": "vnet", "id": "staff"}).json()["error"] == "changed"
    assert lab.px.writes == []


# ---- staging ----

def test_a_new_vnet_is_locked_staged_and_released(lab):
    r = lab.new()
    assert r.status_code == 200 and set(r.json()) == {"ok", "digest"}, r.text
    methods = [(m, p) for m, p, _ in lab.px.writes]
    assert methods == [("POST", "/cluster/sdn/lock"), ("POST", "/cluster/sdn/vnets"), ("DELETE", "/cluster/sdn/lock")]
    sent = lab.px.writes[1][2]
    assert {k: v for k, v in sent.items() if k != "lock-token"} == {"vnet": "voice", "type": "vnet", "zone": "office", "tag": "20"}
    assert lab.px.lock is None and lab.lock is None and lab.digest() == r.json()["digest"]
    line = lab.audit()[-1]
    assert line["result"]["guard"] == "passes" and line["target"]["sdn"] == "acme-lab" and lab.px.then.vnets["voice"]["tag"] == 20
    assert "lock-token" not in json.dumps(lab.audit()) and TOKEN[:-1] not in json.dumps(lab.audit())


def test_each_kind_and_each_step(lab):
    def ok(r):
        assert r.status_code == 200, r.text
    ok(lab.new("/zones", id="tun", type="vxlan", values={"peers": ["10.20.0.23", "10.20.0.21", "10.20.0.22"]}))
    ok(lab.new("/zones", id="outer", type="qinq", values={"bridge": "vmbr1", "tag": 300, "nodes": ["node2", "node1"]}))
    ok(lab.new("/vnets", id="blue", values={"zone": "tun", "tag": 70000, "alias": "Blue (lab)", "vlanaware": True}))
    ok(lab.new("/vnets/apps/subnets", values={"cidr": "2001:db8:50::/64", "gateway": "2001:db8:50::1"}))
    ok(lab.go("PUT", "/vnets/staff", {"digest": lab.digest(), "values": {**STAFF, "alias": "Staff"}}))
    ok(lab.go("PUT", "/vnets/staff", {"digest": lab.digest(), "values": STAFF}))
    ok(lab.go("PUT", "/vnets/apps/subnets/lab-10.20.50.0-24", {"digest": lab.digest(), "values": {"cidr": "10.20.50.0/24", "gateway": None, "snat": False}}))
    ok(lab.go("PUT", "/zones/office", {"digest": lab.digest(), "values": {"nodes": ["node1"], "mtu": 1400, "bridge": "vmbr1"}}))
    ok(lab.go("DELETE", "/vnets/apps/subnets/lab-10.20.50.0-24", {"digest": lab.digest()}))
    ok(lab.go("DELETE", "/vnets/blue", {"digest": lab.digest()}))
    assert lab.px.then.zones["office"] == zone("office", nodes="node1", mtu=1400) and lab.px.then.zones["outer"]["nodes"] == "node1,node2" and "alias" not in lab.px.then.vnets["staff"]
    assert "lab-2001:db8:50::-64" in lab.px.then.subnets and "blue" not in lab.px.then.vnets and lab.px.lock is None
    assert next(f for m, p, f in lab.px.writes if m == "POST" and p.endswith("/lock") and f)["allow-pending"] == "1"


def test_the_guard_says_no_and_the_lock_is_released(lab):
    r = lab.new(id="voice", values={"zone": "office", "tag": 10})
    assert codes(r) >= {"tag_taken"} and lab.px.lock is None and len(lab.px.writes) == 2 and lab.audit()[-1]["result"]["guard"]


def test_somebody_else_was_quicker(lab):
    d = lab.digest()
    then = lab.px.then.copy()
    then.vnets["other"] = vnet("other", "office", 40)
    lab.px.then = then
    assert lab.new(digest=d).json()["error"] == "changed" and lab.px.writes == []


def test_somebody_else_stages_between_the_read_and_the_lock(lab):
    d = lab.digest()

    def quick():
        then = lab.px.then.copy()
        then.vnets["other"] = vnet("other", "office", 40)
        lab.px.then = then
    lab.px.on_lock = quick
    r = lab.new(digest=d)  # without allow-pending Proxmox refuses the lock
    assert r.json()["error"] == "changed" and lab.px.lock is None and "voice" not in lab.px.then.vnets and lab.lock is None


def test_proxmox_refuses_the_write(lab):
    lab.px.fail["POST", "/vnets"] = [400]
    r = lab.new()
    assert r.status_code == 502 and lab.px.lock is None and lab.lock is None


def test_what_is_staged_differs(lab):
    d = lab.digest()

    def other():
        then = lab.px.then.copy()
        then.vnets["staff"]["alias"] = "x"
        lab.px.then = then
    lab.px.between = other
    r = lab.new(digest=d)
    assert r.status_code == 502 and r.json()["error"] == "staged_differs" and r.json()["differs"] == ["VNet staff: alias"] and lab.px.lock is None


@pytest.mark.parametrize("how", ["lose", "done", 595, 504])
def test_the_answer_to_a_write_is_lost(lab, how):
    lab.px.fail["POST", "/vnets"] = [how]
    r = lab.new()
    assert r.status_code == 504 and r.json()["error"] == "write_uncertain", r.text
    assert sum(p.endswith("/vnets") for _, p, _ in lab.px.writes) == 1 and lab.px.lock is None and lab.lock is None


# ---- the lock ----

def test_somebody_else_has_the_lock(lab):
    lab.px.lock = "somebody"
    r = lab.new()
    assert r.status_code == 409 and r.json()["error"] == "locked" and "already locked" in r.json()["detail"] and "command" not in r.json()
    assert lab.px.lock == "somebody" and lab.lock is None and len(lab.px.writes) == 1


@pytest.mark.parametrize("how", ["done", 599])
def test_the_answer_to_the_lock_is_lost(lab, how):
    lab.px.fail["POST", "/lock"] = [how]
    r = lab.new()
    assert r.status_code == 504 and r.json()["error"] == "lock_unknown" and "--force" in r.json()["command"]
    assert lab.lock["token"] is None and not any(p.endswith("/vnets") for _, p, _ in lab.px.writes)
    if how == "done":  # the lock is held, and nobody knows its token
        r = lab.new()
        assert r.json()["error"] == "locked" and "--force" in r.json()["command"] and lab.lock["token"] is None
        lab.px.lock = None
    assert lab.new().status_code == 200 and lab.lock is None


def test_the_lock_cannot_be_released_at_first(lab):
    lab.px.fail["DELETE", "/lock"] = ["lose", 500]
    r = lab.new()
    assert r.status_code == 200 and "lock_left" not in r.json() and lab.px.lock is None


def test_a_lock_that_stays_is_released_before_the_next_write(lab):
    lab.px.fail["DELETE", "/lock"] = [500, 500, 500]
    r = lab.new()
    assert r.status_code == 200 and "--force" in r.json()["lock_left"] and lab.lock["token"] == lab.px.lock and lab.audit()[-1]["result"]["lock_left"] is True
    r = lab.new(id="more", values={"zone": "office", "tag": 21})
    assert r.status_code == 200 and lab.px.lock is None and lab.lock is None


def test_a_lock_that_stays_is_released_at_the_start(make_lab):
    make_lab.px.lock = TOKEN
    lab = make_lab()
    lab.store.save_sdn_lock("acme-lab", {"token": TOKEN, "since": 1})
    lab.c.portal.call(lab.app.state.sdn_lock.resume)
    assert make_lab.px.lock is None and lab.lock is None
    assert [(x["user"], x["route"], x["result"]["status"]) for x in lab.audit() if x["phase"] == "result"] == [("overvisor", "sdn_unlock", 200)]


def test_the_lock_of_another_one_is_never_released(lab):
    lab.store.save_sdn_lock("acme-lab", {"token": TOKEN, "since": 1})
    lab.px.lock = "somebody"
    r = lab.new()
    assert r.json()["error"] == "locked" and lab.px.lock == "somebody" and lab.lock is None and all("force" not in f for _, _, f in lab.px.writes)


def test_the_state_cannot_be_written(lab, monkeypatch):
    real, calls = lab.store.__class__.save_sdn_lock, []

    def full(self, cluster, record):
        calls.append(record)
        if len(calls) == fails:
            raise StateError("full")
        return real(self, cluster, record)
    monkeypatch.setattr(lab.store.__class__, "save_sdn_lock", full)
    fails = 1
    assert lab.new().json()["error"] == "state_failed" and lab.px.writes == []
    calls.clear()
    fails = 2
    assert lab.new().json()["error"] == "state_failed" and lab.px.lock is None and [p for _, p, _ in lab.px.writes] == ["/cluster/sdn/lock"] * 2


# ---- what waits ----

def test_nothing_waits(lab):
    w = lab.waits()
    assert w == {"digest": lab.digest(), "objects": [], "nodes": [], "refused": [], "warnings": [], "recovery": [], "silent_ways": [], "nothing": True}
    for method, path in (("DELETE", "/staged"), ("POST", "/apply")):
        assert codes(lab.go(method, path, {"digest": w["digest"], "confirm": "acme-lab"})) == {"nothing"}
    assert lab.px.writes == []


def test_what_waits(lab):
    assert lab.new().status_code == 200
    assert lab.new("/vnets/apps/subnets", values={"cidr": "10.20.61.0/24", "gateway": "10.20.61.1"}).status_code == 200
    w = lab.waits()
    assert w["objects"][0] == {"kind": "vnet", "id": "voice", "vnet": None, "state": "new", "before": {}, "after": {**STAFF, "tag": 20}, "also": []}
    assert w["objects"][1]["vnet"] == "apps" and [n["node"] for n in w["nodes"]] == list(NODES) and all(n["changes"] and "+iface voice" in n["interfaces"] and n["not_shown"] for n in w["nodes"])
    assert w["refused"] == [] and {x["code"] for x in w["warnings"]} == {"forwarding", "not_in_dry_run"} and [r["node"] for r in w["recovery"]] == list(NODES) and w["nothing"] is False


def test_throw_away(lab):
    assert lab.new().status_code == 200
    d = lab.waits()["digest"]
    assert lab.go("DELETE", "/staged", {"digest": d, "confirm": "acme"}).json()["error"] == "confirm_mismatch"
    r = lab.go("DELETE", "/staged", {"digest": d, "confirm": "acme-lab"})
    assert r.status_code == 200 and r.json() == {"ok": True}, r.text
    assert lab.waits()["nothing"] and lab.px.lock is None and lab.lock is None and lab.px.writes[-1][1] == "/cluster/sdn/rollback"


def test_throw_away_is_refused_when_something_else_waits(lab):
    assert lab.new().status_code == 200
    lab.px.other["/cluster/sdn/controllers"] = [{"controller": "evpn1", "state": "new", "pending": {"asn": 65000}}]
    assert codes(lab.go("DELETE", "/staged", {"digest": lab.waits()["digest"], "confirm": "acme-lab"})) == {"not_offered"} and lab.px.lock is None and "voice" in lab.px.then.vnets


# ---- applying ----

def test_apply(lab):
    assert lab.new().status_code == 200
    r = lab.put_in_force()
    assert r.status_code == 200 and set(r.json()) == {"ok", "watch"}, r.text
    assert {k: v for k, v in r.json()["watch"].items() if k in ("kind", "node", "nodes", "silent", "state")} == {"kind": "sdn", "node": None, "nodes": list(NODES), "silent": [], "state": "running"}
    w = lab.until("applied", "failed")
    assert w["state"] == "applied", w
    assert "voice" in lab.px.now.vnets and lab.px.lock is None and lab.lock is None and lab.waits()["nothing"] and [x["node"] for x in w["recovery"]] == list(NODES)
    assert lab.audit()[-1]["result"]["objects"] == ["create vnet voice"]


def test_while_it_is_checked_nothing_else_is_changed(make_lab):
    lab = make_lab(held=True)
    assert lab.new().status_code == 200
    assert lab.put_in_force().status_code == 200
    assert lab.new(id="more", values={"zone": "office", "tag": 21}).json()["error"] == "busy"
    assert lab.page()["edit"]["can"] is False and "being applied" in lab.page()["edit"]["why"]
    r = lab.go("POST", "/check", {"digest": lab.digest(), "op": "delete", "kind": "vnet", "id": "staff"}).json()
    assert [x["code"] for x in r["refused"]] == ["busy"]
    lab.held = False
    lab.until("applied")
    assert lab.new(id="more", values={"zone": "office", "tag": 21}).status_code == 200


def test_a_node_that_is_cut_off(lab):
    assert lab.new().status_code == 200
    lab.px.cuts = {"node2"}
    assert lab.put_in_force().status_code == 200
    w = lab.until("no_answer", "failed", "applied")
    assert w["state"] == "no_answer" and w["silent"] == ["node2"] and "node2" in w["detail"]
    assert lab.send("POST", "/watch/end", {"confirm": "node2"}).json()["error"] == "confirm_mismatch"
    assert lab.send("POST", "/watch/end", {"confirm": "acme-lab"}).json()["watch"]["state"] == "ended"


def test_the_answer_to_the_apply_is_lost(lab):
    assert lab.new().status_code == 200
    d = lab.waits()["digest"]
    lab.px.fail["PUT", "/sdn"] = ["done"]
    r = lab.go("POST", "/apply", {"digest": d, "confirm": "acme-lab"})
    assert r.status_code == 504 and lab.until("applied")["state"] == "applied" and sum(m == "PUT" and p == "/cluster/sdn" for m, p, _ in lab.px.writes) == 1 and lab.lock is None and lab.px.lock is None


def test_proxmox_refuses_the_apply(lab):
    assert lab.new().status_code == 200
    d = lab.waits()["digest"]
    lab.px.fail["PUT", "/sdn"] = [500]
    r = lab.go("POST", "/apply", {"digest": d, "confirm": "acme-lab"})
    assert r.status_code == 502 and lab.send("GET", "/watch").json()["watch"] is None and lab.px.lock is None and lab.waits()["digest"] == d


def test_the_apply_is_judged(lab):
    then = lab.px.then.copy()
    then.vnets["bad"] = vnet("bad", "office", 10)
    lab.px.then = then
    assert "tag_taken" in codes(lab.put_in_force()) and lab.px.lock is None and lab.px.now != lab.px.then and lab.lock is None
    lab.px.other["/cluster/ha/status/current"] = [{"type": "service", "sid": "vm:101", "node": "node1", "state": "started"}]
    lab.px.other["/cluster/tasks"] = [{"type": "qmigrate", "id": "101", "node": "node2", "upid": "x"}]
    assert {"ha", "moving", "tag_taken"} <= {x["code"] for x in lab.waits()["refused"]}


def test_a_nodes_network_changes_during_the_apply(lab, upstream):
    assert lab.new().status_code == 200
    d = lab.waits()["digest"]
    asked = []

    def quick(request, real=lab.px.__class__.__call__):
        path = request.url.path
        if path.endswith("/cluster/tasks"):
            asked.append(path)
            if len(asked) == 2:  # the read right before the last look at the nodes
                lab.px.staged["node3"] = [*rows_of(3), device("eno5.77", "vlan", active=0)]
        return real(lab.px, request)
    upstream.hook = quick
    r = lab.go("POST", "/apply", {"digest": d, "confirm": "acme-lab"})
    assert r.json()["error"] == "changed" and "node3" in r.json()["detail"] and not any(m == "PUT" for m, _, _ in lab.px.writes) and lab.px.lock is None



def test_a_zone_that_nothing_uses_is_deleted(lab):
    assert lab.new("/zones", id="more", type="vlan", values={"nodes": None, "mtu": None, "bridge": "vmbr1"}).status_code == 200
    r = lab.go("DELETE", "/zones/more", {"digest": lab.digest()})
    assert r.status_code == 200, r.text
    assert "more" not in lab.px.then.zones
