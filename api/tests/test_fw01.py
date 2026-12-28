# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 1: the three firewall routes against the mocked cluster, on synthetic configs in the shapes of apidoc and of
a real cluster's answers. What a rule's status means: test_fw01_state.py."""
import asyncio
import json
import time

import pytest

from app import fwview
from tests import apidoc, pvemock
from tests.conftest import OPS_TOKEN_ID, SECRET

CLUSTER = "/cluster/firewall"


def r(type="in", action="ACCEPT", enable=1, **kw):
    return {"type": type, "action": action, "enable": enable, "digest": "d" * 40, **{k.replace("_", "-"): v for k, v in kw.items()}}


def listed(*rows):
    return [{**row, "pos": i} for i, row in enumerate(rows)]


class Fw:
    """The firewall part of the mocked cluster: path → answer. An int is an HTTP status with no data, a callable is called.
    `<path>?current=1` is what a config answers with current=1 when changes are pending: the values that are applied."""

    def __init__(self):
        self.paths = {
            f"{CLUSTER}/options": {"enable": 1, "digest": "c" * 40},
            f"{CLUSTER}/rules": listed(r(macro="SSH", source="+management"), r("group", "web")),
            f"{CLUSTER}/groups": [{"group": "keycloak", "digest": "g" * 40}, {"group": "web", "comment": "Web servers", "digest": "g" * 40}],
            f"{CLUSTER}/groups/web": listed(r(proto="tcp", dport="443")),
            f"{CLUSTER}/groups/keycloak": listed(r(proto="tcp", dport="8080")),
            f"{CLUSTER}/aliases": [{"name": "office", "cidr": "10.20.9.0/24", "ipversion": 4, "digest": "a" * 40}],
            f"{CLUSTER}/ipset": [{"name": "management", "comment": "Admins", "digest": "s" * 40}],
            "/cluster/sdn/vnets": [],
            f"{CLUSTER}/ipset/management": [{"cidr": "10.20.0.0/24", "digest": "e" * 40}, {"cidr": "10.20.0.99", "nomatch": 1, "digest": "e" * 40}],
        }
        for n in pvemock.NODES:
            self.paths |= {f"/nodes/{n}/firewall/options": {"digest": "n" * 40}, f"/nodes/{n}/firewall/rules": [],
                           f"/nodes/{n}/services/pve-firewall/state": {"name": "pve-firewall", "state": "running", "unit-state": "enabled"},
                           f"/nodes/{n}/services/proxmox-firewall/state": {"name": "proxmox-firewall", "state": "running", "unit-state": "enabled"}}
        self.guest(218, "node2", enable=1, rules=listed(r("group", "web"), r(enable=0)))

    def guest(self, vmid, node, enable=0, rules=(), nets=None):
        base = f"/nodes/{node}/qemu/{vmid}"
        self.paths |= {f"{base}/firewall/options": {"enable": enable, "digest": "v" * 40}, f"{base}/firewall/rules": list(rules),
                       f"{base}/firewall/aliases": [], f"{base}/firewall/ipset": [],
                       f"{base}/config": {"name": f"g{vmid}", "net0": nets or "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1", "cipassword": "s3cret"}}

    def vnet(self, name, *rules):
        self.paths["/cluster/sdn/vnets"] = self.paths["/cluster/sdn/vnets"] + [{"vnet": name, "zone": "zone1", "type": "vnet", "digest": "z" * 40}]
        self.paths[f"/cluster/sdn/vnets/{name}/firewall/rules"] = listed(*rules)

    def __call__(self, path, params):
        got = self.paths.get(f"{path}?current=1") if params.get("current") == "1" else None
        got = self.paths.get(path) if got is None else got
        if got is None and "/firewall/" in path and "/qemu/" in path:
            got = {"digest": "0" * 40} if path.endswith("/options") else []  # Proxmox's answer for a guest without a .fw file
        if got is None:
            return None
        if callable(got):
            got = got()
        return (got, {"data": None}) if isinstance(got, int) else (200, {"data": got})


@pytest.fixture
def fw(upstream):
    upstream.override = Fw()
    return upstream.override


def data(resp):
    assert resp.status_code == 200, resp.text
    return resp.json()["data"]


def paths(upstream):
    return [c.url.path[len("/api2/json"):] for c in upstream.calls]


ROUTES = ("/api/v1/firewall", "/api/v1/firewall/guests", "/api/v1/vms/node2/218/firewall")


# ---- the answers ----

def test_firewall(make, fw):
    d = data(make().get("/api/v1/firewall"))
    assert set(d) == {"cluster", "nodes", "groups", "aliases", "ipsets", "errors"} and d["errors"] == []
    assert set(d["cluster"]) == {"options", "enabled", "rules"} and d["cluster"]["enabled"] is True
    assert d["cluster"]["options"]["values"]["policy_in"] == "DROP" and d["cluster"]["options"]["set"] == ["enable"]
    ssh, group = d["cluster"]["rules"]
    assert ssh["macro"] == "SSH" and ssh["active"] and [a["node"] for a in ssh["applies"]] == pvemock.NODES
    assert [n["node"] for n in d["nodes"]] == pvemock.NODES and {n["state"] for n in d["nodes"]} == {"active"}
    assert set(d["nodes"][0]) == {"node", "online", "options", "host_enabled", "backend", "services", "state", "rules"}
    assert d["nodes"][0]["services"] == {"pve_firewall": "running", "proxmox_firewall": "running"}
    keycloak, web = d["groups"]  # a name with "key" in it survives the redaction
    assert keycloak["group"] == "keycloak" and keycloak["rules"][0]["why"] == ["group_unused"]
    assert web["comment"] == "Web servers" and web["rules"][0]["active"] and web["used_by"] == [
        {"level": "cluster", "node": None, "vmid": None, "vnet": None, "pos": 1, "active": True},
        {"level": "guest", "node": "node2", "vmid": 218, "vnet": None, "pos": 0, "active": True}]
    assert set(web) == {"group", "comment", "digest", "rules", "used_by", "used_by_partial"} and web["used_by_partial"] is False
    assert d["aliases"] == [{"name": "office", "cidr": "10.20.9.0/24", "comment": None, "ipversion": 4, "digest": "a" * 40}]
    assert d["ipsets"] == [{"name": "management", "comment": "Admins", "digest": "s" * 40, "entries": [
        {"cidr": "10.20.0.0/24", "nomatch": False, "comment": None, "errors": None},
        {"cidr": "10.20.0.99", "nomatch": True, "comment": None, "errors": None}]}]


def test_an_ip_set_entry_with_errors_is_shown_with_them(make, fw):
    """Proxmox skips such an entry: whoever reads the set must see that it does nothing."""
    bad = {"cidr": "dc/gone", "digest": "e", "errors": {"cidr": "no such alias 'dc/gone'\n"}}
    want = {"cidr": "dc/gone", "nomatch": False, "comment": None, "errors": {"cidr": "no such alias 'dc/gone'"}}
    fw.paths[f"{CLUSTER}/ipset/management"] = [{"cidr": "10.20.0.0/24", "digest": "e"}, bad]
    base = "/nodes/node2/qemu/218/firewall/ipset"
    fw.paths |= {base: [{"name": "s1", "digest": "s"}], f"{base}/s1": [bad]}
    c = make()
    entries = data(c.get("/api/v1/firewall"))["ipsets"][0]["entries"]
    assert entries[0]["errors"] is None and entries[1] == want
    d = data(c.get("/api/v1/vms/node2/218/firewall"))
    assert d["ipsets"][0]["entries"] == [want] and d["errors"] == []  # nothing went unread


def test_a_rule_that_names_a_missing_group(make, fw):
    fw.paths[f"{CLUSTER}/rules"] = listed(r("group", "gone"), r("group", "web"))
    fw.paths["/nodes/node1/firewall/rules"] = listed(r("group", "gone"))
    fw.guest(218, "node2", enable=1, rules=listed(r("group", "gone")))
    c = make()
    d = data(c.get("/api/v1/firewall"))
    gone, web = d["cluster"]["rules"]
    assert (gone["active"], gone["why"]) == (False, ["group_missing"]) and web["active"]
    assert {tuple(a["why"]) for a in gone["applies"]} == {("group_missing",)}
    assert d["nodes"][0]["rules"][0]["why"] == ["group_missing"]
    d = data(c.get("/api/v1/vms/node2/218/firewall"))
    assert (d["rules"][0]["active"], d["rules"][0]["why"], d["groups"], d["errors"]) == (False, ["group_missing"], ["gone"], [])
    fw.paths[f"{CLUSTER}/groups"] = 403  # whether it exists cannot be told
    d = data(make().get("/api/v1/vms/node2/218/firewall"))
    assert d["rules"][0]["why"] == ["unknown"]


def test_guests(make, fw):
    fw.guest(214, "node4", enable=1, nets="virtio=BC:24:11:00:00:02,bridge=vmbr0")
    d = data(make().get("/api/v1/firewall/guests"))
    assert d["errors"] == []
    assert [g["vmid"] for g in d["guests"]] == sorted(x["vmid"] for x in pvemock.RESOURCES if x["type"] in ("qemu", "lxc"))
    by = {g["vmid"]: g for g in d["guests"]}
    assert by[218] == {"vmid": 218, "name": "shop1", "node": "node2", "type": "qemu", "status": "running", "template": False, "enabled": True,
                       "nics": [{"key": "net0", "bridge": "vmbr0", "firewall": True}], "rules": 2, "rules_on": 1, "state": "active", "verified": True}
    assert by[214]["state"] == "nic_off" and by[205]["state"] == "off" and by[901]["template"] is True


def test_one_guest(make, fw):
    base = "/nodes/node2/qemu/218/firewall"
    fw.paths |= {f"{base}/aliases": [{"name": "shop", "cidr": "10.20.0.68", "ipversion": 4, "digest": "a"}],
                 f"{base}/ipset": [{"name": "ipfilter-net0", "digest": "s"}], f"{base}/ipset/ipfilter-net0": [{"cidr": "10.20.0.68", "digest": "e"}]}
    d = data(make().get("/api/v1/vms/node2/218/firewall"))
    assert set(d) == {"kind", "options", "enabled", "nics", "rules", "aliases", "ipsets", "groups", "state", "verified", "cluster_enabled",
                      "node_backend", "errors", "writable", "write_blocked"}
    assert (d["writable"], d["write_blocked"]["check"]) == (False, "guard_not_set")
    assert (d["kind"], d["enabled"], d["state"], d["verified"], d["cluster_enabled"], d["node_backend"], d["groups"]) == (
        "qemu", True, "active", True, True, "iptables", ["web"])
    assert [x["why"] for x in d["rules"]] == [[], ["rule_off"]] and d["errors"] == []
    assert d["aliases"][0]["name"] == "shop" and d["ipsets"][0]["entries"][0]["cidr"] == "10.20.0.68"


def test_a_container_uses_its_own_paths(make, fw, upstream):
    ct = {"id": "lxc/250", "type": "lxc", "vmid": 250, "node": "node5", "name": "ct250", "status": "running"}
    base = "/nodes/node5/lxc/250"
    fw.paths |= {"/cluster/resources": pvemock.RESOURCES + [ct], f"{base}/config": {"net0": "name=eth0,bridge=vmbr0,firewall=1,type=veth"},
                 f"{base}/firewall/options": {"enable": 1, "digest": "x"}, f"{base}/firewall/rules": listed(r()), f"{base}/firewall/aliases": [],
                 f"{base}/firewall/ipset": []}
    d = data(make().get("/api/v1/vms/node5/250/firewall"))
    assert d["kind"] == "lxc" and d["state"] == "active" and d["rules"][0]["active"]
    assert all("/lxc/" in p for p in paths(upstream) if "/250/" in p)


def test_guest_input_checks(make, fw, upstream):
    c = make()
    assert c.get("/api/v1/vms/nodeX/218/firewall").status_code == 400
    assert c.get("/api/v1/vms/node2/21x/firewall").status_code == 400
    assert c.get("/api/v1/vms/node1/218/firewall").status_code == 404  # on node2
    assert not [p for p in paths(upstream) if "firewall" in p]


# ---- what is sent ----

def test_only_get_with_the_read_token_and_only_paths_of_the_reference(make, fw, upstream):
    c = make()
    fw.paths["/nodes/node2/qemu/218/firewall/ipset"] = [{"name": "s1", "digest": "x"}]
    fw.paths["/nodes/node2/qemu/218/firewall/ipset/s1"] = []
    fw.vnet("vnet1")
    for route in ROUTES:
        data(c.get(route))
    assert upstream.calls and upstream.writes == []
    for call in upstream.calls:
        path = call.url.path[len("/api2/json"):]
        assert call.method == "GET" and OPS_TOKEN_ID not in call.headers["authorization"]
        assert apidoc.check_call("GET", path, dict(call.url.params)) == []
    sent = {apidoc.template_of(p) for p in paths(upstream)}
    q = "/nodes/{node}/qemu/{vmid}"
    assert sent == {"/cluster/resources", "/cluster/sdn/vnets", "/cluster/sdn/vnets/{vnet}/firewall/rules", *(CLUSTER + p for p in ("/options", "/rules", "/groups", "/groups/{group}", "/aliases", "/ipset", "/ipset/{name}")),
                    "/nodes/{node}/firewall/options", "/nodes/{node}/firewall/rules", "/nodes/{node}/services/{service}/state",
                    *(q + p for p in ("/config", "/firewall/options", "/firewall/rules", "/firewall/aliases", "/firewall/ipset", "/firewall/ipset/{name}")),
                    # the example data's containers (LXC-01), in the list of guests
                    *("/nodes/{node}/lxc/{vmid}" + p for p in ("/config", "/firewall/options", "/firewall/rules"))}


def test_the_read_routes_do_not_write(make, fw):
    """Until phase 2 this said that no other route existed, and until phase 3 that none changed something of the cluster; every route is in test_static.py."""
    app = make().app.state.clusters["acme-lab"].app
    mine = [(x.path, x.methods) for x in app.routes if "firewall" in getattr(x, "path", "")]
    assert sorted(p for p, m in mine if m == {"GET"}) == ["/api/v1/firewall", "/api/v1/firewall/choices", "/api/v1/firewall/doors", "/api/v1/firewall/guests", "/api/v1/firewall/objects",
                                                          "/api/v1/firewall/watch",
                                                          "/api/v1/vms/{node}/{vmid}/firewall", "/api/v1/vms/{node}/{vmid}/firewall/choices"]
    # no rule and no option of a node; those of the cluster since phase 4
    assert all(p.startswith(("/api/v1/vms/{node}/{vmid}/firewall/", "/api/v1/firewall/groups", "/api/v1/firewall/aliases", "/api/v1/firewall/ipsets", "/api/v1/firewall/rules"))
               or p in ("/api/v1/firewall/check", "/api/v1/firewall/options", "/api/v1/firewall/enable")
               for p, m in mine if m != {"GET"})
    admin = make(role="admin")
    for route in ROUTES:
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            assert admin.request(method, route).status_code == 405


def test_who_may_read(make, fw):
    for route in ROUTES:
        assert make(role=None).get(route).status_code == 401
        assert make(role="viewer").get(route).status_code == 200


def test_a_strange_name_never_becomes_a_path(make, fw, upstream):
    fw.paths[f"{CLUSTER}/groups"] = [{"group": "../../access", "digest": "x"}]
    fw.paths[f"{CLUSTER}/ipset"] = [{"name": "a/b", "digest": "x"}]
    d = data(make().get("/api/v1/firewall"))
    assert d["groups"] is None and d["ipsets"] is None
    assert [(e["scope"], e["error"]) for e in d["errors"]] == [("cluster.groups", "pve_error"), ("cluster.ipsets", "pve_error")]
    assert not [p for p in paths(upstream) if ".." in p or "a/b" in p]


def test_a_list_row_without_a_name_is_no_answer(make, fw, upstream):
    fw.paths[f"{CLUSTER}/groups"] = [{"digest": "x"}]
    fw.paths[f"{CLUSTER}/ipset"] = [{"name": None, "digest": "x"}]
    d = data(make().get("/api/v1/firewall"))
    assert d["groups"] is None and d["ipsets"] is None and {e["error"] for e in d["errors"]} == {"pve_error"}
    assert not [p for p in paths(upstream) if p.endswith("/None")]


# ---- what cannot be read ----

@pytest.mark.parametrize("status, http, body", [
    (403, 502, "pve_unauthorized"), (401, 502, "pve_unauthorized"), (400, 502, "pve_error"), (500, 503, "cluster_unreachable")])
def test_without_the_cluster_options_there_is_no_answer(make, fw, status, http, body):
    fw.paths[f"{CLUSTER}/options"] = status
    c = make()
    for route in ROUTES:
        resp = c.get(route)
        assert (resp.status_code, resp.json()["error"]) == (http, body)


@pytest.mark.parametrize("bad", [[], "off", {"enable": "perhaps"}])
def test_cluster_options_that_make_no_sense_are_not_off(make, fw, bad):
    fw.paths[f"{CLUSTER}/options"] = bad
    c = make()
    for route in ROUTES:
        assert c.get(route).status_code == 502


@pytest.mark.parametrize("status, word", [(403, "not_permitted"), (400, "pve_error"), (500, "unreachable")])
def test_every_part_that_fails_is_null_with_a_row(make, fw, status, word):
    c = None
    for path, scope, pick in (
            ("rules", "cluster.rules", lambda d: d["cluster"]["rules"]), ("groups", "cluster.groups", lambda d: d["groups"]),
            ("groups/web", "cluster.groups/web", lambda d: d["groups"][1]["rules"]), ("aliases", "cluster.aliases", lambda d: d["aliases"]),
            ("ipset", "cluster.ipsets", lambda d: d["ipsets"]), ("ipset/management", "cluster.ipsets/management", lambda d: d["ipsets"][0]["entries"])):
        before = fw.paths[f"{CLUSTER}/{path}"]
        fw.paths[f"{CLUSTER}/{path}"] = status
        c = make()
        d = data(c.get("/api/v1/firewall"))
        assert pick(d) is None, path
        assert {"scope": scope, "node": None, "vmid": None, "error": word} in d["errors"]
        fw.paths[f"{CLUSTER}/{path}"] = before


@pytest.mark.parametrize("status, word", [(403, "not_permitted"), (400, "pve_error"), (500, "unreachable")])
def test_a_node_that_cannot_be_read_is_unknown_never_off(make, fw, status, word):
    for part in ("firewall/options", "firewall/rules", "services/pve-firewall/state"):
        path = f"/nodes/node3/{part}"
        before, fw.paths[path] = fw.paths[path], status
        d = data(make().get("/api/v1/firewall"))
        n = d["nodes"][2]
        assert n["node"] == "node3" and n["state"] == "unknown"
        assert [e["error"] for e in d["errors"] if e["node"] == "node3"] == [word]
        assert d["nodes"][0]["state"] == "active"
        fw.paths[path] = before


@pytest.mark.parametrize("part", ["config", "firewall/options", "firewall/rules"])
@pytest.mark.parametrize("status, word", [(403, "not_permitted"), (400, "pve_error"), (500, "unreachable")])
def test_a_guest_that_cannot_be_read_is_unknown_never_off(make, fw, part, status, word):
    fw.paths[f"/nodes/node2/qemu/218/{part}"] = status
    c = make()
    d = data(c.get("/api/v1/firewall/guests"))
    g = next(g for g in d["guests"] if g["vmid"] == 218)
    state = "active" if part == "firewall/rules" else "unknown"  # the rules do not decide it
    assert g["state"] == state and [(e["vmid"], e["error"]) for e in d["errors"]] == [(218, word)]
    assert g["rules"] == (None if part == "firewall/rules" else 2)
    d = data(c.get("/api/v1/vms/node2/218/firewall"))
    assert d["state"] == state and [(e["vmid"], e["error"]) for e in d["errors"]] == [(218, word)]
    assert d[{"config": "nics", "firewall/options": "options", "firewall/rules": "rules"}[part]] is None
    # and the cluster page does not call the group unused, or used, by that guest without knowing
    d = data(c.get("/api/v1/firewall"))
    assert d["groups"][0]["rules"][0]["why"] == (["unknown"] if part == "firewall/rules" else ["group_unused"])


def test_an_offline_node_is_not_asked(make, fw, upstream):
    fw.paths["/cluster/resources"] = [{**x, "status": "offline"} if x["id"] == "node/node2" else x for x in pvemock.RESOURCES]
    c = make()
    d = data(c.get("/api/v1/firewall"))
    assert d["nodes"][1]["state"] == "unknown" and not d["nodes"][1]["online"]
    assert {"scope": "node", "node": "node2", "vmid": None, "error": "unreachable"} in d["errors"]
    d = data(c.get("/api/v1/firewall/guests"))
    assert {g["state"] for g in d["guests"] if g["node"] == "node2"} == {"unknown"}
    assert data(c.get("/api/v1/vms/node2/218/firewall"))["state"] == "unknown"
    assert not [p for p in paths(upstream) if p.startswith("/nodes/node2/")]


def test_the_guest_list_that_cannot_be_read(make, fw):
    fw.paths["/cluster/resources"] = 403
    c = make()
    d = data(c.get("/api/v1/firewall/guests"))
    assert d["guests"] is None and [(e["scope"], e["error"]) for e in d["errors"]] == [("nodes", "not_permitted"), ("guests", "not_permitted")]
    d = data(c.get("/api/v1/firewall"))
    assert d["nodes"] is None and d["cluster"]["rules"][0]["why"] == ["unknown"]


def test_a_guest_that_hangs_is_a_timeout_and_the_endpoint_stays_good(make, fw, upstream, monkeypatch):
    monkeypatch.setattr(fwview, "TIMEOUT", 0.05)
    real = upstream.handler

    async def slow(request):
        if request.url.path.endswith("/qemu/218/firewall/rules"):
            await asyncio.sleep(5)
        return real(request)
    upstream.router.routes.clear()
    upstream.router.route(host__regex=r"^10\.20\.0\.2[1-5]$", port=8006).mock(side_effect=slow)
    c = make()
    started = time.monotonic()
    d = data(c.get("/api/v1/firewall/guests"))
    assert time.monotonic() - started < 3
    g = next(g for g in d["guests"] if g["vmid"] == 218)
    assert g["state"] == "active" and g["enabled"] is True and g["rules"] is None
    assert d["errors"] == [{"scope": "guest.rules", "node": "node2", "vmid": 218, "error": "timeout"}]
    assert c.app.state.client.bad_endpoints() == {}


def test_at_most_six_guest_reads_at_a_time(make, fw, upstream):
    now = most = 0
    real = upstream.handler

    async def counted(request):
        nonlocal now, most
        guest = "/qemu/" in request.url.path
        now += guest
        most = max(most, now)
        await asyncio.sleep(0.002)
        now -= guest
        return real(request)
    upstream.router.routes.clear()
    upstream.router.route(host__regex=r"^10\.20\.0\.2[1-5]$", port=8006).mock(side_effect=counted)
    data(make().get("/api/v1/firewall/guests"))
    assert most == 6


def hangs(upstream, which):
    """The mocked cluster, where every path `which` says yes to does not answer."""
    real = upstream.handler

    async def handler(request):
        if which(request.url.path):
            await asyncio.sleep(30)
        return real(request)
    upstream.router.routes.clear()
    upstream.router.route(host__regex=r"^10\.20\.0\.2[1-5]$", port=8006).mock(side_effect=handler)


def test_the_limits():
    """25 s for all guests, 8 s for one; nginx gives up after 45 s."""
    assert (fwview.GUESTS_TIMEOUT, fwview.TIMEOUT, fwview.GUEST_CONCURRENCY) == (25.0, 8.0, 6)


def test_the_guest_read_ends_at_its_limit_and_the_rest_says_timeout(make, fw, upstream, monkeypatch):
    """node3 hangs: the guests that were read are there, those that were not even asked say `timeout`, none says off."""
    monkeypatch.setattr(fwview, "TIMEOUT", 0.2)
    monkeypatch.setattr(fwview, "GUESTS_TIMEOUT", 0.5)
    fw.paths["/cluster/resources"] = [x for x in pvemock.RESOURCES if x["type"] == "node" or x.get("vmid") == 218] + [
        {"id": f"qemu/{v}", "type": "qemu", "vmid": v, "name": f"g{v}", "node": "node3", "status": "running"} for v in range(1000, 1060)]
    hangs(upstream, lambda p: "/nodes/node3/qemu/" in p)
    c = make()
    started = time.monotonic()
    d = data(c.get("/api/v1/firewall/guests"))
    assert time.monotonic() - started < 1.5
    first, *rest = d["guests"]
    assert (first["vmid"], first["state"], first["rules"]) == (218, "active", 2)
    assert len(rest) == 60 and {g["state"] for g in rest} == {"unknown"} and {g["enabled"] for g in rest} == {None}
    assert {(e["vmid"], e["scope"], e["error"]) for e in d["errors"]} == {
        (g["vmid"], f"guest.{part}", "timeout") for g in rest for part in ("config", "options", "rules")}
    assert len({p for p in paths(upstream) if "/nodes/node3/qemu/" in p}) < 60  # the rest was never asked
    assert c.app.state.client.bad_endpoints() == {}
    d = data(c.get("/api/v1/firewall"))  # the same read
    assert d["groups"][0]["used_by_partial"] is True and d["groups"][0]["rules"][0]["why"] == ["unknown"]


# ---- VNets: only for who uses a group ----

def test_a_vnet_that_names_a_group_uses_it(make, fw, upstream):
    fw.vnet("vnet1", r(), r("group", "keycloak"))
    fw.vnet("vnet2", r("group", "web", enable=0))
    d = data(make().get("/api/v1/firewall"))
    keycloak, web = d["groups"]
    assert keycloak["used_by"] == [{"level": "vnet", "node": None, "vmid": None, "vnet": "vnet1", "pos": 1, "active": None}]
    assert (keycloak["used_by_partial"], keycloak["rules"][0]["why"]) == (False, ["unknown"])
    assert [(u["level"], u["vnet"]) for u in web["used_by"]] == [("cluster", None), ("guest", None), ("vnet", "vnet2")]
    assert web["rules"][0]["active"] and d["errors"] == [] and "vnets" not in d and "vnets" not in d["cluster"]


@pytest.mark.parametrize("status, word", [(403, "not_permitted"), (400, "pve_error"), (500, "unreachable")])
@pytest.mark.parametrize("path, scope", [("/cluster/sdn/vnets", "cluster.vnets"), ("/cluster/sdn/vnets/vnet1/firewall/rules", "cluster.vnets/vnet1")])
def test_vnets_that_cannot_be_read(make, fw, status, word, path, scope):
    fw.vnet("vnet1", r("group", "keycloak"))
    fw.paths[path] = status
    c = make()
    d = data(c.get("/api/v1/firewall"))
    assert d["errors"] == [{"scope": scope, "node": None, "vmid": None, "error": word}]
    assert [g["used_by_partial"] for g in d["groups"]] == [True, True]
    assert d["groups"][0]["used_by"] == [] and d["groups"][0]["rules"][0]["why"] == ["unknown"]
    # the guests' answers do not depend on it
    assert data(c.get("/api/v1/firewall/guests"))["errors"] == [] and data(c.get("/api/v1/vms/node2/218/firewall"))["errors"] == []


@pytest.mark.parametrize("name", ["../x", "a/b", "a-b", "vnet_1", "x", "toolongname", None])
def test_a_strange_vnet_name_never_becomes_a_path(make, fw, upstream, name):
    """apidoc: 2 to 8 letters and digits, first a letter."""
    fw.paths["/cluster/sdn/vnets"] = [{"vnet": name, "type": "vnet"}]
    d = data(make().get("/api/v1/firewall"))
    assert [(e["scope"], e["error"]) for e in d["errors"]] == [("cluster.vnets", "pve_error")]
    assert not [p for p in paths(upstream) if p.startswith("/cluster/sdn/vnets/")]


# ---- cache ----

def test_cache_times(make, fw, upstream, clock):
    from app.main import TTL
    assert (TTL["firewall"], TTL["firewall_guests"]) == (30, 60)
    c = make()
    first = c.get("/api/v1/firewall").json()
    n = len(upstream.calls)
    c.get("/api/v1/firewall/guests")
    assert len(upstream.calls) == n  # the same reads
    clock.t += 31
    second = c.get("/api/v1/firewall").json()
    again = paths(upstream)[n:]
    assert f"{CLUSTER}/options" in again and not [p for p in again if "/qemu/" in p]
    assert second["fetched_at"] == first["fetched_at"] and not second["stale"]  # as old as its oldest part, the guests
    clock.t += 30
    c.get("/api/v1/firewall/guests")
    assert [p for p in paths(upstream)[n:] if "/qemu/218/firewall/rules" in p]


def test_the_last_answer_is_served_while_the_cluster_is_away(make, fw, upstream, clock):
    from tests.conftest import ENDPOINTS
    c = make()
    first = {route: c.get(route).json() for route in ROUTES}
    assert not any(b["stale"] for b in first.values())
    clock.t += 61
    upstream.broken = {e: "connect" for e in ENDPOINTS}
    for route in ROUTES:
        body = c.get(route).json()
        assert body["stale"] is True and body["data"] == first[route]["data"], route
        assert body["fetched_at"] == first[route]["fetched_at"]
    clock.t += 200
    for route in ROUTES:
        assert c.get(route).status_code == 503


def test_a_node_and_its_guest_that_no_endpoint_answers_for(make, fw):
    """The cluster options are there, everything of node2 is not, and there is no earlier answer: unknown."""
    for path in list(fw.paths):
        if path.startswith("/nodes/node2/"):
            fw.paths[path] = 500
    c = make()
    n = data(c.get("/api/v1/firewall"))["nodes"][1]
    assert (n["state"], n["online"], n["options"], n["rules"]) == ("unknown", True, None, None)
    d = data(c.get("/api/v1/vms/node2/218/firewall"))
    assert d["state"] == "unknown" and d["aliases"] is None
    assert {e["error"] for e in d["errors"]} == {"unreachable"}
    assert "guest.options" in {e["scope"] for e in d["errors"]}


@pytest.mark.parametrize("applied, state", [(1, "active"), (0, "nic_off")])
def test_a_pending_change_of_the_firewall_flag_does_not_count(make, fw, upstream, applied, state):
    """Without current=1 Proxmox answers the pending values; the firewall uses the applied ones. Another page that has just read
    the config with its pending values changes nothing either."""
    def nets(flag):
        return f"virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall={flag}"
    config = "/nodes/node2/qemu/218/config"
    fw.guest(218, "node2", enable=1, rules=listed(r()), nets=nets(1 - applied))
    fw.paths[f"{config}?current=1"] = {**fw.paths[config], "net0": nets(applied)}
    c = make()
    c.get("/api/v1/vms/node2/218")  # the guest page: caches the config with the pending values
    n = len(upstream.calls)
    g = next(g for g in data(c.get("/api/v1/firewall/guests"))["guests"] if g["vmid"] == 218)
    assert (g["nics"][0]["firewall"], g["state"]) == (bool(applied), state)
    d = data(c.get("/api/v1/vms/node2/218/firewall"))
    assert (d["nics"][0]["firewall"], d["state"], d["rules"][0]["active"]) == (bool(applied), state, bool(applied))
    read = [call for call in upstream.calls[n:] if call.url.path.endswith("/config")]
    assert read and all(dict(call.url.params) == {"current": "1"} for call in read)
    assert len([call for call in read if "/218/" in call.url.path]) == 2  # one in the guest read, one for the guest's own route


def test_nothing_secret_leaves(make, fw):
    fw.paths[f"{CLUSTER}/rules"] = [{**r(comment="hello"), "pos": 0, "password": "hunter2-a"}]
    fw.paths[f"{CLUSTER}/options"] = {"enable": 1, "digest": "c", "api_token": "hunter2-b"}
    fw.paths["/nodes/node1/firewall/options"] = {"digest": "n", "secret": "hunter2-c"}
    c = make()
    for route in ROUTES:
        out = c.get(route).text
        assert "hunter2" not in out and "s3cret" not in out and SECRET not in out
    assert json.loads(c.get(ROUTES[0]).text)["data"]["cluster"]["rules"][0]["comment"] == "hello"
