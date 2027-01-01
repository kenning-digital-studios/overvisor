# SPDX-License-Identifier: AGPL-3.0-or-later
"""Roles per cluster (`access` in clusters.json). A person without a role on a cluster must not learn that it exists, and must not read or change anything there."""
import dataclasses
import json
import re

import certifi
import httpx
import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocketDisconnect

from app.auth import Identity, Person
from app.clusters import ClusterEntry, ConfigError, Roles, checked_access, parse_registry
from app.main import ClusterRoute, create_app
from app.site import BackupServer
from tests import entra, lab2mock, movelab, pbsmock, pvemock
from tests.conftest import APP_IP, ENDPOINTS, OPS_TOKEN_ID, ORIGIN, TOKEN_ID, WRITE_HEADERS
from tests.lab2mock import LAB2_ENDPOINTS, LAB2_HOST_RE, LAB2_OPS_SECRET, LAB2_OPS_TOKEN_ID, LAB2_SECRET, LAB2_TOKEN_ID
from tests.movelab import MOVE, PLAN, lab  # noqa: F401  the fixture

HOME_VIEW, HOME_ADMIN, LAB_VIEW, LAB_ADMIN = (f"00000000-0000-4000-8000-0000000000{n}" for n in ("a1", "a2", "b1", "b2"))
OID2 = "00000000-0000-4000-8000-0000000000f2"
UNKNOWN = {"error": "not_found", "detail": "unknown cluster"}
AM_URL = "http://10.20.0.70:9093/api/v2/alerts"
HOME, LAB = {"view": [HOME_VIEW], "admin": [HOME_ADMIN]}, {"view": [LAB_VIEW], "admin": [LAB_ADMIN]}


def access(v):
    raw = {"id": "lab2", "endpoints": list(LAB2_ENDPOINTS), "ca": "/x/ca.pem", "read_token_id": LAB2_TOKEN_ID, "read_token_file": "/x/token"}
    return parse_registry(json.dumps([{**raw, "access": v}]))[0].access if v is not None else None


class Two:
    """acme-lab (the default) and lab2 on mocks. `open` gives a client; `as_` changes who asks."""

    def __init__(self, settings, tmp, clock, jwks, upstream):
        self.settings, self.tmp, self.clock, self.jwks, self.upstream = settings, tmp, clock, jwks, upstream
        self.lab, self.made = lab2mock.Lab2(), []
        upstream.router.route(host__regex=LAB2_HOST_RE, port=8006).mock(side_effect=self.lab.handler)
        (tmp / "lab2-token").write_text(LAB2_SECRET)
        (tmp / "lab2-ops").write_text(LAB2_OPS_SECRET)

    def entries(self, home=HOME, lab=LAB, lab_token="lab2-token"):
        s = self.settings
        return [ClusterEntry(id="acme-lab", name="acme-lab", site="Head office", endpoints=s.endpoints, ca=certifi.where(), read_token_id=TOKEN_ID, read_token_file=s.token_file,
                             ops_token_id=OPS_TOKEN_ID, ops_token_file=s.ops_token_file, access=access(home)),
                ClusterEntry(id="lab2", name="lab2", site="Lab", endpoints=LAB2_ENDPOINTS, ca=certifi.where(), read_token_id=LAB2_TOKEN_ID, read_token_file=str(self.tmp / lab_token),
                             ops_token_id=LAB2_OPS_TOKEN_ID, ops_token_file=str(self.tmp / "lab2-ops"), access=access(lab))]

    def open(self, *groups, entries=None, settings=None, **claims):
        app = create_app(settings or self.settings, clusters=entries or self.entries(), jwks_fetch=self.jwks.fetch, clock=self.clock, wall=self.clock.wall)
        tc = TestClient(app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000", follow_redirects=False)
        tc.headers.update(WRITE_HEADERS)
        self.as_(tc, *groups, **claims)
        tc.__enter__()
        self.made.append(tc)
        self.forget()
        return tc

    def as_(self, tc, *groups, **claims):
        tc.headers["Authorization"] = f"Bearer {self.jwks.token(self.clock.wall(), **{'groups': list(groups), **claims})}"
        return tc

    def forget(self):
        self.upstream.calls.clear()
        self.upstream.writes.clear()
        self.lab.calls.clear()

    def asked(self, cid):
        return self.upstream.calls if cid == "acme-lab" else self.lab.calls


@pytest.fixture
def two(settings, tmp_path, clock, jwks, upstream):
    t = Two(settings, tmp_path, clock, jwks, upstream)
    yield t
    for tc in t.made:
        tc.__exit__(None, None, None)


def filled(path: str, cid: str) -> str:
    values = {"node": "node4", "vmid": "214"} if cid == "acme-lab" else {"node": "lab-a", "vmid": "201"}
    return re.sub(r"\{(\w+)(?::\w+)?\}", lambda m: values.get(m[1], "x1"), path)


def cases(app, cid) -> tuple[list, list]:
    """Every (method, path of the table, path) of the cluster's app as it runs, and every websocket. A kind of route that this does not know is a failure, not a gap."""
    http, sockets = [], []
    for r in app.state.clusters[cid].app.routes:
        if isinstance(r, WebSocketRoute) or type(r).__name__ == "APIWebSocketRoute":
            sockets.append((r.path, filled(r.path, cid)))
        else:
            assert isinstance(r, (Route, APIRoute)) and r.methods, f"the sweep does not know this kind of route: {r!r}"
            http += [(m, r.path, filled(r.path, cid)) for m in sorted(r.methods)]
    assert len(http) > 150 and len(sockets) == 2
    assert all(p.startswith("/api/v1/") for _, p, _ in http)
    return http, sockets


def under(cid, path):
    return f"/api/v1/clusters/{cid}{path.removeprefix('/api/v1')}"


def said(r):
    return r.status_code, r.content, sorted((k, v) for k, v in r.headers.items())


def socket(tc, path):
    """The code with which a websocket is closed before it is accepted."""
    with pytest.raises(WebSocketDisconnect) as e:
        with tc.websocket_connect(path, headers={"Origin": ORIGIN, "Authorization": tc.headers["Authorization"]}):
            pass
    return e.value.code, e.value.reason


# ---- every route ----

def test_the_root_app_has_no_route_that_the_sweep_does_not_know(two):
    """What is not a cluster's: each of these is tested by name below. A new one needs a test of its own."""
    routes = two.open(entra.ADMIN).app.routes
    assert isinstance(routes[-1], ClusterRoute) and {r.path for r in routes[:-1]} == {"/healthz", "/api/v1/sign-out", "/api/v1/site", "/api/v1/clusters", "/api/v1/attention", "/api/v1/pve-signin/callback",
                                                                                     "/api/v1/fresh-signin", "/api/v1/fresh-signin/callback"}


@pytest.mark.parametrize("hidden,groups", [("lab2", [entra.VIEW, HOME_ADMIN]), ("acme-lab", [entra.VIEW, LAB_ADMIN])])
def test_no_role_here_but_admin_elsewhere(two, hidden, groups, access_lines, audit_dir):
    tc = two.open(*groups)
    http, sockets = cases(tc.app, hidden)
    bases = [lambda p: under(hidden, p)] + ([lambda p: p] if hidden == "acme-lab" else [])  # the old routes go to the default cluster
    for base in bases:
        for method, _, path in http:
            r = tc.request(method, base(path), json={} if method not in ("GET", "HEAD") else None)
            none = tc.request(method, under("no-such", path), json={} if method not in ("GET", "HEAD") else None)
            assert said(r) == said(none) and r.status_code == 404, (method, path, r.text)
            assert method == "HEAD" or r.json() == UNKNOWN, (method, path)
        for _, path in sockets:
            query = "?port=5901&ticket=" + "a" * 43
            assert socket(tc, base(path) + query) == socket(tc, under("no-such", path) + query) == (4404, "")
    assert two.upstream.calls == [] and two.lab.calls == [] and list(audit_dir.iterdir()) == []
    assert not any("role_from" in json.loads(x) for x in access_lines)
    assert tc.get(under("lab2" if hidden == "acme-lab" else "acme-lab", "/me")).json()["roles"] == ["admin"]


@pytest.mark.parametrize("here,groups", [("lab2", [entra.VIEW, LAB_VIEW, HOME_ADMIN]), ("acme-lab", [entra.VIEW, HOME_VIEW, LAB_ADMIN])])
def test_viewer_here_and_admin_elsewhere(two, here, groups, access_lines, audit_dir):
    tc = two.open(*groups)
    two.clock.t += 30  # both clusters are identified
    http, sockets = cases(tc.app, here)
    # a person's own sign-in to Proxmox is for every role (tests/test_personpve.py)
    writes = [c for c in http if c[0] not in ("GET", "HEAD") and c[1] != "/api/v1/pve-signin"]
    assert len(writes) > 80 and len([c for c in http if c[1] == "/api/v1/pve-signin"]) == 3
    for base in [lambda p: under(here, p)] + ([lambda p: p] if here == "acme-lab" else []):
        for method, route, path in writes:
            r = tc.request(method, base(path), json={})
            assert r.status_code == 403 and r.json() == {"error": "forbidden", "detail": f"Needs admin on {here}"}, (method, route, r.text)
            line = json.loads(access_lines[-1])
            assert (line["cluster"], line["role_from"]) == (here, "access") and line["route"] == route, (route, line)
        for _, path in sockets:
            assert socket(tc, base(path) + "?port=5901&ticket=" + "a" * 43)[0] == 1008
            assert json.loads(access_lines[-1])["auth"] == "not admin"
    assert not [c for c in two.asked(here) if c.method != "GET"] and list(audit_dir.iterdir()) == []


def test_a_role_on_the_default_cluster_only_for_the_others_routes(two):
    """The reads of a viewer are answered here and hidden there."""
    tc = two.open(HOME_VIEW)
    for path in ("/cluster/resources", "/live", "/cluster/overview", "/alerts", "/activity"):
        assert tc.get(f"/api/v1{path}").status_code == tc.get(f"/api/v1/clusters/acme-lab{path}").status_code == 200, path
        assert tc.get(f"/api/v1/clusters/lab2{path}").json() == UNKNOWN
    assert two.lab.calls == []


# ---- the console ----

@pytest.mark.parametrize("kind,path", [("qemu", "/vms/lab-a/201/console/ws"), ("lxc", "/cts/lab-a/201/console/ws")])
def test_a_ticket_does_not_help(two, kind, path, access_lines):
    tc = two.open(HOME_ADMIN)
    tickets = {cid: rt.app.state.ops01.extra["console_tickets"] for cid, rt in tc.app.state.clusters.items()}

    def ticket(cid, oid=entra.OID):
        return tickets[cid].issue(oid=oid, user="x", node="lab-a", vmid=201, port=5901, vncticket="x", password="x", endpoint=LAB2_ENDPOINTS[0], kind=kind)
    t = ticket("lab2")
    assert socket(tc, f"/api/v1/clusters/lab2{path}?port=5901&ticket={t}") == (4404, "") and t in tickets["lab2"]._pending
    two.as_(tc, LAB_VIEW)
    assert socket(tc, f"/api/v1/clusters/lab2{path}?port=5901&ticket={t}")[0] == 1008 and json.loads(access_lines[-1])["auth"] == "not admin"
    two.as_(tc, LAB_ADMIN)
    for bad in (ticket("acme-lab"), ticket("lab2", OID2)):  # another cluster's, another person's
        assert socket(tc, f"/api/v1/clusters/lab2{path}?port=5901&ticket={bad}")[0] == 1008
        line = json.loads(access_lines[-1])
        assert (line["auth"], line["role_from"]) == ("ticket", "access")
    assert two.lab.calls == []


def test_a_websocket_without_a_valid_token_is_told_nothing(two, access_lines):
    tc = two.open(HOME_ADMIN)
    tc.headers["Authorization"] = "Bearer x"
    ways = [socket(tc, f"/api/v1/clusters/{c}/vms/lab-a/201/console/ws?port=5901&ticket=x") for c in ("lab2", "acme-lab", "no-such")]
    assert ways == [(4404, "")] * 3 and two.lab.calls == two.upstream.calls == []


# ---- what is said about other clusters ----

def rows(tc):
    r = tc.get("/api/v1/clusters")
    assert r.status_code == 200
    return r.json(), r.text


def test_a_fresh_sign_in_belongs_to_a_cluster_that_is_seen(two, tmp_path):
    """Its line in the audit log and the page it goes back to: never those of a cluster on which the person has no role."""
    (tmp_path / "secret").write_text("x")
    for groups, back, cid in (([entra.ADMIN], "/c/lab2/signed-in", "lab2"), ([HOME_ADMIN], "/", "acme-lab")):
        tc = two.open(*groups, settings=dataclasses.replace(two.settings, step_up="fresh", step_up_secret_file=str(tmp_path / "secret")))
        assert tc.post("/api/v1/fresh-signin", json={"back": "/c/lab2/signed-in"}).status_code == 200
        (b,) = tc.app.state.fresh._begun.values()
        assert (b.back, b.cid) == (back, cid)
        assert tc.get("/api/v1/fresh-signin").json() == {"mode": "fresh", "until": None, "problem": None}
    assert two.open(entra.OTHER, settings=two.settings).get("/api/v1/fresh-signin").status_code == 403


def test_clusters_and_site_name_only_what_is_seen(two):
    tc = two.open(LAB_VIEW)
    body, text = rows(tc)
    assert [(r["id"], r["role"], r["default"]) for r in body["data"]] == [("lab2", "viewer", True)]
    assert (body["default"], body["order"], body["attention"]) == ("lab2", ["lab2"], ["lab2"])
    site = tc.get("/api/v1/site")
    assert site.json()["default_cluster"] == "lab2" and "acme-lab" not in text + site.text
    assert "access" not in body["data"][0] and "limited" not in text
    two.as_(tc, HOME_ADMIN, LAB_VIEW)
    body, _ = rows(tc)
    assert [(r["id"], r["role"], r["default"]) for r in body["data"]] == [("acme-lab", "admin", True), ("lab2", "viewer", False)]
    assert not any("access" in r for r in body["data"])  # admin on one cluster is not enough to read who may use the others


def test_a_global_admin_is_admin_everywhere_and_reads_the_groups(two):
    tc = two.open(entra.ADMIN, entries=two.entries(home=None, lab={"view": [LAB_VIEW.upper()], "admin": []}))
    body, _ = rows(tc)
    assert [(r["id"], r["role"], r["access"]) for r in body["data"]] == [("acme-lab", "admin", None), ("lab2", "admin", {"view": [LAB_VIEW.upper()], "admin": []})]
    assert tc.get("/api/v1/clusters/lab2/me").json()["roles"] == ["admin"]


@pytest.mark.parametrize("case", ["duplicate", "duplicate, later", "misconfigured", "slow"])
def test_a_hidden_clusters_name_is_in_no_text(two, case):
    if case.startswith("duplicate"):
        home_id = next(r["cluster-id"] for r in pvemock.load("cluster_status") if r["type"] == "cluster")
        two.lab.cluster_id = home_id
    if case in ("slow", "duplicate, later"):
        for e in ENDPOINTS:
            two.upstream.broken[e] = "connect"
    tc = two.open(LAB_VIEW)
    if case == "duplicate, later":  # the first entry did not answer at the start
        assert tc.get("/api/v1/clusters/lab2/meta").status_code == 503
        two.upstream.broken.clear()
        two.clock.t += 31
        tc.get("/api/v1/clusters/lab2/meta")  # starts the check of the first entry in the background
    r = tc.get("/api/v1/clusters/lab2/meta")
    _, text = rows(tc)
    assert "acme-lab" not in r.text + text
    if case.startswith("duplicate"):
        assert (r.status_code, r.json()["error"]) == (409, "duplicate_cluster") and "same Proxmox cluster as another cluster" in r.text
        assert "same Proxmox cluster as another cluster" in text
        two.as_(tc, LAB_VIEW, HOME_VIEW)
        assert "same Proxmox cluster as acme-lab" in tc.get("/api/v1/clusters/lab2/meta").text
    if case == "slow":
        assert (r.status_code, r.json()["error"]) == (503, "identity_not_checked") and "another cluster (earlier in clusters.json)" in r.text
        two.clock.t += 60
        assert "another cluster (earlier" in rows(tc)[1]


@pytest.mark.parametrize("state", ["misconfigured", "duplicate", "not identified"])
def test_a_hidden_cluster_says_nothing_of_its_state(two, state):
    two.lab.broken = state == "not identified"
    tc = two.open(HOME_ADMIN, entries=two.entries(lab_token="missing" if state == "misconfigured" else "lab2-token"))
    if state == "duplicate":
        tc.app.state.clusters["lab2"].duplicate_of = "acme-lab"
    two.forget()
    for path in ("", "/", "/me", "/cluster/resources", "/vms/lab-a/201"):
        assert said(tc.get(f"/api/v1/clusters/lab2{path}")) == said(tc.get(f"/api/v1/clusters/no-such{path}"))
        assert tc.get(f"/api/v1/clusters/lab2{path}").json() == UNKNOWN
    assert two.lab.calls == [] and "lab2" not in rows(tc)[1]
    two.as_(tc, LAB_VIEW)
    assert tc.get("/api/v1/clusters/lab2/meta").status_code in (503, 409)


# ---- nobody anywhere ----

@pytest.mark.parametrize("claims,why", [({"groups": [entra.VIEW]}, "none of the groups"), ({"groups": [entra.OTHER]}, "none of the groups"),
                                        ({"groups": ...}, "did not say which groups"), ({"groups": ..., "_claim_names": {"groups": "src1"}}, "too many groups")])
def test_a_person_without_any_role(two, claims, why):
    tc = two.open(**claims)
    for path in ("/api/v1/clusters", "/api/v1/site", "/api/v1/meta", "/api/v1/clusters/lab2/meta", "/api/v1/clusters/acme-lab/meta", "/api/v1/clusters/no-such/meta", "/api/v1/me/sshkeys"):
        r = tc.get(path)
        assert (r.status_code, r.json()) == (403, {"error": "forbidden", "detail": "Needs overvisor-users"}), path
    for cid in ("lab2", "acme-lab", "no-such"):
        assert tc.get(f"/api/v1/clusters/{cid}/me").json() == UNKNOWN
    me = tc.get("/api/v1/me")
    assert me.status_code == 200 and set(me.json()) == {"user", "name", "roles", "writes", "groups_claim", "no_role"}
    assert me.json()["roles"] == [] and why in me.json()["no_role"] and "acme-lab" not in me.text
    assert tc.get("/api/v1/sign-out").status_code == 302
    assert two.upstream.calls == two.lab.calls == []


def test_the_host_header_does_not_choose_the_path(two):
    """The address that a framework builds from the Host header must not decide who may pass."""
    tc = two.open(entra.OTHER)
    for host in ("x/healthz?", "x/api/v1/me?", "x/api/v1/me#"):
        assert tc.get("/api/v1/clusters", headers={"Host": host}).status_code == 403, host
        assert tc.get("/api/v1/clusters", headers={"Host": host, "Authorization": ""}).status_code == 401, host


# ---- alerts ----

def test_alerts_without_a_target_are_for_who_sees_every_cluster(two):
    def alert(name, summary, **labels):
        return {"status": {"state": "active"}, "labels": {"alertname": name, "severity": "warning", **labels}, "annotations": {"summary": summary}, "startsAt": "2026-10-05T08:00:00Z"}
    fired = [alert("HostDown", "ours", instance="node2:9100"), alert("HostDown", "runner1 is down", instance="runner1:9100"), alert("Watch", "lab2 backup late"),
             alert("Cve", "image of lab2", alertgroup="vulns"), alert("ClusterNPlusOneNotMet", "lab2 (tier 1, 4 GiB)", failed_node="lab-a", guest="runner1", vmid="201")]
    two.upstream.router.get(AM_URL).mock(side_effect=lambda _r: httpx.Response(200, json=fired))
    tc = two.open(HOME_VIEW, settings=dataclasses.replace(two.settings, alerts_url=AM_URL))
    base = "/api/v1/clusters/acme-lab"
    for _ in range(2):  # what is kept for the one must not be given to the other
        two.as_(tc, HOME_VIEW)
        a, o, c = (tc.get(p) for p in (f"{base}/alerts", f"{base}/cluster/overview", "/api/v1/clusters"))
        assert a.json()["hidden"] is True and [x["summary"] for x in a.json()["data"]] == ["ours"]
        d = o.json()["data"]
        assert (d["alerts"]["count"], d["alerts"]["vuln"], d["alerts"]["hidden"], d["n1_alerts"]["count"]) == (1, 0, True, 0)
        assert (c.json()["data"][0]["summary"]["alerts"], c.json()["data"][0]["summary"]["n1_alerts"]["count"]) == (1, 0)
        assert c.json()["data"][0]["alerts_hidden"] is True
        for r in (a, o, c, tc.get("/api/v1/alerts")):
            assert "lab2" not in r.text and "runner1" not in r.text and "limited" not in r.text
        two.as_(tc, HOME_VIEW, LAB_VIEW)
        a, o, c = (tc.get(p).json() for p in (f"{base}/alerts", f"{base}/cluster/overview", "/api/v1/clusters"))
        assert "hidden" not in a and len(a["data"]) == 5
        assert (o["data"]["alerts"]["count"], o["data"]["alerts"]["vuln"], o["data"]["n1_alerts"]["count"]) == (4, 1, 1) and "hidden" not in o["data"]["alerts"]
        assert not any("alerts_hidden" in r for r in c["data"]) and c["data"][0]["summary"]["alerts"] == 4 and "limited" not in o["data"]


# ---- a backup server that clusters share ----

def test_one_datastore_with_a_namespace_for_each_cluster(two, tmp_path, clock):
    """acme-lab writes into vault/home, the hidden one into vault/annex: jobs of the datastore can be about either, or both."""
    pbs = pbsmock.Pbs()
    clock.t = pbsmock.NOW - 1_791_187_200.0
    pbs.sync = [pbsmock.sync("home-copy", store="copy-s3", ns="home", **{"remote-store": "vault", "remote-ns": "home"}),
                pbsmock.sync("annex-copy", store="copy-s3", ns="annex", **{"remote-store": "vault", "remote-ns": "annex"})]
    pbs.prune = [{"id": f"prune-{x}", "store": "vault", "schedule": "03:15", **ns} for x, ns in (("all", {}), ("home", {"ns": "home"}), ("annex", {"ns": "annex"}))]
    pbs.snapshots = {("vault", "home"): [pbsmock.snap(214, pbsmock.NOW - 7200)], ("copy-s3", "home"): []}
    (tmp_path / "pbs-token").write_text(pbsmock.SECRET)
    server = BackupServer(id="pbs-a", name="Backup server A", endpoint="https://10.20.0.44:8007", host="10.20.0.44", port=8007, tls_name="pbs-a.acme.example", cert=certifi.where(),
                          token_id=pbsmock.TOKEN_ID, token_file=str(tmp_path / "pbs-token"), addresses=(), labels={})
    storages = [{"storage": "pbs-main", "type": "pbs", "server": "10.20.0.44", "datastore": "vault", "namespace": "home", "content": "backup"}]
    two.upstream.override = lambda path, _q: (200, {"data": storages}) if path.endswith("/storage") and "/nodes/" not in path else None
    two.upstream.router.route(host="10.20.0.44", port=8007).mock(side_effect=pbs.handler)
    tc = two.open(HOME_VIEW, settings=dataclasses.replace(two.settings, site=dataclasses.replace(two.settings.site, backup_servers=(server,))))

    def seen(*groups):
        two.as_(tc, *groups)
        r = tc.get("/api/v1/clusters/acme-lab/cluster/backup-copies")
        d = r.json()["data"]
        vault = next(x for x in d["servers"][0]["datastores"] if x["store"] == "vault")
        assert all(set(j) == {"id", "schedule", "next_run", "last"} for j in vault["prune"])
        return r.text, d, {j["id"] for j in vault["prune"]}, {j["id"] for j in d["servers"][0]["syncs"]}
    text, less, prune, syncs = seen(HOME_VIEW)
    assert "annex" not in text and (prune, syncs) == ({"prune-all", "prune-home"}, {"home-copy"})
    _, full, prune, syncs = seen(HOME_VIEW, LAB_VIEW)
    assert (prune, syncs) == ({"prune-all", "prune-home", "prune-annex"}, {"home-copy", "annex-copy"})
    assert less["locations"] == full["locations"]

    def states(d):
        return [(g["vmid"], [(c["location"], c["state"], c["count"]) for c in g["copies"]]) for g in d["guests"]]
    assert states(less) == states(full) and any(c for _, c in states(full))


# ---- moving a VM ----

BODY = {"cluster": "lab2", "node": "lab-a", "vmid": 200, "storages": {"san-vm": "local-lvm"}, "bridges": {"vmbr0": "vmbr0"}, "online": True, "digest": movelab.DIGEST, "after": "keep"}
MOVED = "/api/v1/clusters/acme-lab/vms/node1/200/moved"


def open_move(lab, jwks, *groups):  # noqa: F811
    home, there = lab.entries()
    tc = lab.open(entries=[dataclasses.replace(home, access=access(HOME)), dataclasses.replace(there, access=access(LAB))])
    tc.headers["Authorization"] = f"Bearer {jwks.token(lab.clock.wall(), groups=list(groups))}"
    lab.dst.calls.clear()
    return tc


@pytest.mark.parametrize("groups", [[HOME_ADMIN], [HOME_ADMIN, LAB_VIEW]])
def test_a_target_needs_admin_there(lab, jwks, groups):  # noqa: F811
    tc = open_move(lab, jwks, *groups)
    tc.app.state.clusters["acme-lab"].app.state.moves.peers.moving.add(("lab2", 200))  # "busy" would tell that it exists
    assert tc.get(MOVE + "/targets").json() == {"data": {"clusters": []}}
    for url, body in ((PLAN, {"cluster": "lab2", "node": "lab-a"}), (MOVE, BODY)):
        r, none = tc.post(url, json=body), tc.post(url, json={**body, "cluster": "no-such"})
        assert said(r) == said(none) and (r.status_code, r.json()) == (400, {"error": "bad_request", "detail": "cluster: another cluster of clusters.json"})
    assert lab.dst.calls == [] and lab.src.writes() == []


def test_admin_on_both_may_move_and_the_lines_say_by_what(lab, jwks, audit_dir):  # noqa: F811
    tc = open_move(lab, jwks, HOME_ADMIN, LAB_ADMIN)
    assert [c["id"] for c in tc.get(MOVE + "/targets").json()["data"]["clusters"]] == ["lab2"]
    assert lab.plan(tc)["target"]["cluster"] == "lab2"
    tc.post(MOVE, json=BODY)
    lines = [json.loads(x) for p in audit_dir.iterdir() for x in p.read_text().splitlines()]
    assert lines and all(x["role_from"] == "access" for x in lines)


def test_the_role_on_the_target_is_asked_again_right_before_the_write(lab, jwks, monkeypatch):  # noqa: F811
    tc = open_move(lab, jwks, HOME_ADMIN, LAB_ADMIN)
    m = tc.app.state.clusters["acme-lab"].app.state.moves
    plan = m.plan

    async def then_taken_away(*a, **kw):
        got = await plan(*a, **kw)
        monkeypatch.setattr(m.ctx.roles, "is_admin", lambda *_: False)
        return got
    monkeypatch.setattr(m, "plan", then_taken_away)
    r = tc.post(MOVE, json=BODY)
    assert (r.status_code, r.json()["error"]) == (400, "bad_request") and lab.src.writes() == [] and not m.peers.moving


@pytest.mark.parametrize("limited", [True, False])
def test_the_log_of_a_refused_move_has_the_ids_of_the_checks(lab, jwks, audit_dir, limited):  # noqa: F811
    lab.src.data[f"{movelab.VM}/snapshot"] = [{"name": "before"}]
    tc = open_move(lab, jwks, HOME_ADMIN, LAB_ADMIN) if limited else lab.open()
    r = tc.post(MOVE, json={**BODY, "bridges": {"vmbr0": "vmbr7"}})
    assert (r.status_code, r.json()["error"]) == (409, "move_blocked") and "before" in r.json()["detail"] and "logged" not in r.json()
    lines = [json.loads(x) for p in audit_dir.iterdir() for x in p.read_text().splitlines()]
    assert lines[-1]["result"]["error"] == ("move_blocked: snapshots, bridges" if limited else f"move_blocked: {r.json()['detail']}")


def test_the_duplicate_that_is_no_target_names_nobody(lab, jwks):  # noqa: F811
    tc = open_move(lab, jwks, HOME_ADMIN, LAB_ADMIN)
    tc.app.state.clusters["lab2"].duplicate_of = "hidden-lab"
    assert tc.get(MOVE + "/targets").json()["data"]["clusters"][0]["reason"] == "The same Proxmox cluster as another cluster"


def test_moved_says_how_it_is_there_only_with_a_role_there(lab, jwks):  # noqa: F811
    lab.src.data[f"{movelab.VM}/config"]["lock"] = "migrate"
    lab.src.data[f"{movelab.VM}/status/current"] = {"status": "stopped", "qmpstatus": "stopped"}
    lab.src.data["/cluster/resources"] = [{**r, "status": "stopped"} if r.get("vmid") == 200 else r for r in lab.src.data["/cluster/resources"]]
    lab.dst.data["/cluster/resources"].append({"type": "qemu", "vmid": 200, "name": "web1", "node": "lab-b", "status": "running"})
    lab.dst.data["/nodes/lab-b/qemu/200/config"] = dict(movelab.CONFIG)
    lab.dst.data["/nodes/lab-b/qemu/200/status/current"] = {"status": "running", "qmpstatus": "running"}
    tc = open_move(lab, jwks, HOME_VIEW)
    to = {"cluster": "lab2", "name": "lab2", "node": "lab-a", "vmid": 200}
    tc.app.state.clusters["acme-lab"].app.state.moves.store.save_moves("acme-lab", [
        {"node": "node1", "vmid": 200, "uid": movelab.UID, "to": to, "time": 1, "user": "x", "digest": movelab.DIGEST}])
    got = tc.get(MOVED).json()["data"]
    assert (got["to"], got["there"], got["remove"]) == (to, None, None) and lab.dst.calls == []
    tc.headers["Authorization"] = f"Bearer {jwks.token(lab.clock.wall(), groups=[HOME_VIEW, LAB_VIEW])}"
    got = tc.get(MOVED).json()["data"]
    assert got["there"] is True and got["to"]["node"] == "lab-b" and got["remove"]


def test_the_later_steps_of_a_job_say_what_the_role_came_from():
    from app.jobs import Job, job_from_dict
    j = Job(id="1", kind="deploy", title="x", user="x", oid="x", node="n", created=1.0, chains=[], role_from="access")
    assert "role_from" not in j.saved() and "role_from" not in j.public() and job_from_dict(j.saved()).role_from == ""


# ---- the person, and the roles on one cluster ----

def test_a_person_has_no_role():
    """Code that asks a Person for a role, because the step for the cluster was forgotten, must fail and not pass."""
    p = Person(oid="x", user="x", name="x", groups=frozenset(), everywhere=("viewer", "admin"))
    for name in ("roles", "is_admin", "is_viewer"):
        assert not hasattr(p, name)
    assert not isinstance(p, Identity) and Identity(oid="x", user="x", name="x", groups=frozenset(), everywhere=("viewer", "admin")).is_viewer is False


@pytest.mark.parametrize("groups,want", [
    ([entra.VIEW], (None, "viewer")), ([entra.ADMIN], ("admin", "admin")), ([entra.VIEW, entra.ADMIN], ("admin", "admin")), ([LAB_VIEW], ("viewer", None)),
    ([LAB_ADMIN], ("admin", None)), ([LAB_VIEW, LAB_ADMIN], ("admin", None)), ([LAB_VIEW.upper()], ("viewer", None)), ([], (None, None)), ([entra.OTHER], (None, None))])
def test_the_table_of_roles(two, groups, want):
    """lab2 has groups of its own, acme-lab has none."""
    tc = two.open(*groups, entries=two.entries(home=None))
    if want == (None, None):
        assert tc.get("/api/v1/clusters").status_code == 403
        return
    have = {r["id"]: r["role"] for r in rows(tc)[0]["data"]}
    assert (have.get("lab2"), have.get("acme-lab")) == want


def test_the_sign_in_group_in_view_means_everybody(two):
    tc = two.open(entra.VIEW, entries=two.entries(lab={"view": [entra.VIEW], "admin": [LAB_ADMIN]}))
    assert [r["id"] for r in rows(tc)[0]["data"]] == ["lab2"]


def test_where_a_role_comes_from_is_in_both_logs(two, access_lines, audit_dir):
    tc = two.open(entra.ADMIN)
    for groups, source in (([entra.ADMIN], "global"), ([HOME_ADMIN], "access")):
        two.as_(tc, *groups)
        assert tc.post("/api/v1/clusters/acme-lab/vms/node2/214/power", json={"action": "reboot"}).status_code < 500
        assert json.loads(access_lines[-1])["role_from"] == source
        lines = [json.loads(x) for p in audit_dir.iterdir() for x in p.read_text().splitlines()]
        assert [x["role_from"] for x in lines[-2:]] == [source] * 2


def test_another_providers_groups_are_compared_exactly(settings):
    s = dataclasses.replace(settings, signin="oidc", view_group="Users", admin_group="Admins")
    e = checked_access(dataclasses.replace(ENTRY, access=access({"view": ["Lab"], "admin": ["Lab/Admins"]})), s)
    roles = Roles([e])
    for group, want in (("Lab", ("viewer",)), ("lab", None), ("Lab ", None), ("Lab/Admins", ("admin",)), ("lab/admins", None), ("Users", None), ("Admins", ("viewer",))):
        everywhere = ("viewer",) if group == "Admins" else ()
        who = roles.on(Person(oid="x", user="x", name="x", groups=frozenset({group} if group != "Admins" else {"Lab"}), everywhere=everywhere), "lab2")
        assert (who and who.roles) == want, group


ENTRY = ClusterEntry(id="lab2", name="lab2", site="", endpoints=LAB2_ENDPOINTS, ca="/x", read_token_id=LAB2_TOKEN_ID, read_token_file="/x")


@pytest.mark.parametrize("v", [None, [], "x", {}, {"view": [LAB_VIEW]}, {"admin": [LAB_ADMIN]}, {"view": [], "admin": []}, {"view": [LAB_VIEW], "admin": [], "operator": []},
                               {"view": LAB_VIEW, "admin": []}, {"view": None, "admin": [LAB_ADMIN]}, {"view": [LAB_VIEW, LAB_VIEW], "admin": []}, {"view": [7], "admin": []},
                               {"view": [["x"]], "admin": []}, {"view": [f"g{i}" for i in range(21)], "admin": []}])
def test_refusals_to_start(v):
    raw = {"id": "lab2", "endpoints": list(LAB2_ENDPOINTS), "ca": "/x/ca.pem", "read_token_id": LAB2_TOKEN_ID, "read_token_file": "/x/token", "access": v}
    with pytest.raises(ConfigError, match="lab2: access"):
        parse_registry(json.dumps([raw]))


@pytest.mark.parametrize("v,change", [
    ({"view": ["lab-viewers"], "admin": []}, {}), ({"view": [LAB_VIEW + " "], "admin": []}, {}), ({"view": [LAB_VIEW], "admin": [""]}, {}),
    ({"view": ["aaaaaaaa-0000-4000-8000-000000000001", "AAAAAAAA-0000-4000-8000-000000000001"], "admin": []}, {}),
    ({"view": [""], "admin": ["x"]}, {"signin": "oidc"}), ({"view": ["a,b"], "admin": []}, {"signin": "oidc"}), ({"view": [" a"], "admin": []}, {"signin": "oidc"}),
    ({"view": ["a"], "admin": []}, {"signin": "oidc", "signin_emails_file": "/x/emails.csv"})])
def test_refusals_to_start_that_depend_on_the_sign_in(settings, v, change):
    with pytest.raises(ConfigError, match="lab2: access"):
        create_app(dataclasses.replace(settings, **change), clusters=[dataclasses.replace(ENTRY, access=access(v))])


# ---- without `access` ----

def test_without_access_nothing_is_added(two, access_lines, audit_dir):
    tc = two.open(entra.VIEW, entries=two.entries(home=None, lab=None))
    body, text = rows(tc)
    assert [r["id"] for r in body["data"]] == ["acme-lab", "lab2"] and body["default"] == "acme-lab"
    assert not any({"role", "access", "alerts_hidden"} & set(r) for r in body["data"])
    r = tc.post("/api/v1/clusters/lab2/vms/lab-a/201/power", json={"action": "start"})
    assert (r.status_code, r.json()) == (403, {"error": "forbidden", "detail": "Needs overvisor-admins"})
    assert "hidden" not in tc.get("/api/v1/alerts").json() and "limited" not in text + tc.get("/api/v1/cluster/overview").text
    two.as_(tc, entra.VIEW, entra.ADMIN)
    assert tc.post("/api/v1/clusters/lab2/vms/lab-a/201/power", json={"action": "start"}).status_code == 202
    two.as_(tc, entra.OTHER)
    me = tc.get("/api/v1/clusters/lab2/me").json()
    assert me["roles"] == [] and "neither of the two groups" in me["no_role"]
    assert socket(tc, "/api/v1/clusters/lab2/vms/lab-a/201/console/ws?port=5901&ticket=x")[0] == 1008
    assert "role_from" not in "".join(access_lines) + "".join(p.read_text() for p in audit_dir.iterdir())
