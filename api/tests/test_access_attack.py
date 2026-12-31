# SPDX-License-Identifier: AGPL-3.0-or-later
"""Roles per cluster, seen from outside by somebody who wants more than he has: a signed-in person tries to reach, to change or to learn of a cluster on which he has no
role, and to change something where he may only look.

Three invented clusters behind one API, each with groups of its own in `access`. Written from the contract, not from the code: the clusters come from a clusters.json, the
routes from the running app, and each request goes to the ASGI app as the web server hands it on, so that no client library tidies up an odd path first."""
from __future__ import annotations

import dataclasses
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import unquote

import certifi
import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import moves, pve_ops
from app.clusters import ConfigError, parse_registry
from app.main import create_app
from tests import entra, movelab
from tests.conftest import APP_IP, OPS_SECRET, OPS_TOKEN_ID, ORIGIN, SECRET, TOKEN_ID, WRITE_HEADERS
from tests.movelab import GIB, INCOMING_ID, INCOMING_SECRET, Fail, Side, node_status
from tests.pvemock import VNC_TICKET

ALERTS_URL = "http://alerts.acme.example:9093/api/v2/alerts"
CLUSTERS = ("acme-lab", "lab2", "lab3")
NAMES = {"acme-lab": ("Acme Main", "North hall"), "lab2": ("Second Place", "South hall"), "lab3": ("Third Place", "Cellar")}
NOWHERE = {"acme-lab": "acme-lax", "lab2": "lab8", "lab3": "lab9"}  # of the same length, and in no clusters.json


def group(n: int) -> str:
    return f"00000000-0000-4000-8000-0000000a{n:04x}"


SEES = {cid: group(i) for i, cid in enumerate(CLUSTERS, 0xa1)}
RUNS = {cid: group(i) for i, cid in enumerate(CLUSTERS, 0xb1)}
# Every word by which one can know a cluster from an answer
MARKS = {
    "acme-lab": ("acme-lab", "acme main", "north hall", "node1", "node2", "10.20.0.2", "web1", "proxy1"),
    "lab2": ("lab2", "second place", "south hall", "lab-a", "lab-b", "10.20.0.3", "runner1"),
    "lab3": ("lab3", "third place", "cellar", "vault-a", "vault-b", "10.20.0.4", "safe1", "strongroom"),
}
NODES = {"acme-lab": "node1", "lab2": "lab-a", "lab3": "vault-a"}
VMS = {"acme-lab": 200, "lab2": 201, "lab3": 200}  # the same number in two clusters, on purpose
ALIAS = "alias"  # the old routes, without a cluster: the first cluster's


@dataclasses.dataclass
class Answer:
    status: int
    headers: dict[str, str]
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.body)

    def whole(self) -> tuple:
        return self.status, tuple(sorted(self.headers.items())), self.body


def knows(text: str, cid: str) -> list[str]:
    """What in `text` tells of that cluster."""
    return [w for w in MARKS[cid] if w in text.lower()]


def third() -> Side:
    s = Side("lab3", {"vault-a": "10.20.0.41", "vault-b": "10.20.0.42"})
    s.data = {
        "/cluster/resources": [{"type": "node", "node": n, "status": "online", "maxcpu": 4, "cpu": 0.1, "mem": GIB, "maxmem": 8 * GIB} for n in s.nodes] + [
            {"type": "qemu", "vmid": 200, "name": "safe1", "node": "vault-a", "status": "running"}],
        "/nodes/vault-a/qemu/200/config": {"name": "safe1", "digest": "b" * 40, "description": "strongroom"}, "/nodes/vault-a/qemu/200/status/current": {"status": "running"},
        "/nodes/vault-a/qemu/200/snapshot": [{"name": "current"}], "/storage": [{"storage": "strongroom", "type": "nfs", "content": "images"}],
        "/cluster/ha/resources": [], "/cluster/ha/rules": [], "/cluster/ha/status/current": [{"type": "quorum", "id": "quorum", "status": "OK", "quorate": 1}], "/cluster/ha/status/manager_status": {"manager_status": {}},
        "/nodes/vault-a/status": node_status(), "/cluster/nextid": "300", "/access/permissions": movelab.all_rights,
    }
    return s


def alert(name: str, **labels) -> dict:
    return {"annotations": {"summary": f"{name} on {labels.get('instance', 'no host')}"}, "startsAt": "2026-10-05T07:00:00Z", "endsAt": "2026-10-05T09:00:00Z",
            "labels": {"alertname": name, "severity": "critical", **labels}, "status": {"state": "active", "silencedBy": [], "inhibitedBy": []}}


class Estate:
    """The three clusters and the people. `calls(cid)`: what has reached that cluster's Proxmox."""

    def __init__(self, settings, tmp, clock, jwks):
        self.tmp, self.clock, self.jwks, self.made = tmp, clock, jwks, []
        self.settings = dataclasses.replace(settings, writes_per_minute=100_000, alerts_url=ALERTS_URL)
        a, b = movelab.sides()
        self.sides = {"acme-lab": a, "lab2": b, "lab3": third()}
        self.sides["acme-lab"].data["POST /nodes/node1/qemu/200/vncproxy"] = {"port": 5900, "ticket": VNC_TICKET, "password": "abcdefgh"}
        self.sides["lab3"].data["POST /nodes/vault-a/qemu/200/vncproxy"] = {"port": 5900, "ticket": VNC_TICKET, "password": "abcdefgh"}
        self.alerts = [alert("DiskFull", instance="web1:9100"), alert("DoorOpen", instance="strongroom:9100"),
                       alert("ClusterNPlusOneNotMet", failed_node="vault-a", guest="safe1", vmid="200", tier="1", reason="no room"),
                       alert("OldImage", alertgroup="vulns", unit="image strongroom/app")]

    def rows(self, access: dict | None = None, **changes) -> list[dict]:
        """clusters.json. access: {cluster: its `access`, or None for none}; changes: {cluster_with_underscore: more keys}."""
        out = []
        for cid, side in self.sides.items():
            for what, secret in (("token", SECRET), ("ops", OPS_SECRET), ("incoming", INCOMING_SECRET)):
                (self.tmp / f"{cid}-{what}").write_text(secret)
            row = {"id": cid, "name": NAMES[cid][0], "site": NAMES[cid][1], "endpoints": [f"https://{ip}:8006" for ip in side.nodes.values()], "ca": certifi.where(),
                   "read_token_id": TOKEN_ID, "read_token_file": f"{self.tmp}/{cid}-token", "ops_token_id": OPS_TOKEN_ID, "ops_token_file": f"{self.tmp}/{cid}-ops",
                   "incoming_token_id": INCOMING_ID, "incoming_token_file": f"{self.tmp}/{cid}-incoming", "access": {"view": [SEES[cid]], "admin": [RUNS[cid]]}}
            if access is not None and cid in access:
                row.pop("access")
                if access[cid] is not None:
                    row["access"] = access[cid]
            out.append({**row, **changes.get(cid.replace("-", "_"), {})})
        return out

    def open(self, rows: list[dict] | None = None, settings=None, clear: bool = True) -> TestClient:
        path = self.tmp / "clusters.json"
        path.write_text(json.dumps(rows or self.rows()))
        app = create_app(settings or self.settings, jwks_fetch=self.jwks.fetch, clock=self.clock, wall=self.clock.wall, env={"OVERVISOR_CLUSTERS_FILE": str(path)})
        c = TestClient(app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000")
        c.__enter__()
        self.made.append(c)
        if clear:
            self.forget()
        return c

    def forget(self) -> None:
        for s in self.sides.values():
            s.calls.clear()
            s.raw.clear()

    def calls(self, cid: str) -> list[tuple]:
        return [x[:3] for x in self.sides[cid].calls]

    def person(self, sees=(), runs=(), *, signs_in=True, everywhere=False, n=1, **claims) -> dict[str, str]:
        """The headers of a person: viewer of the clusters in `sees`, admin of those in `runs`."""
        groups = [entra.VIEW] * signs_in + [entra.ADMIN] * everywhere + [SEES[c] for c in sees] + [RUNS[c] for c in runs]
        token = self.jwks.token(self.clock.wall(), **{"groups": groups, "oid": f"00000000-0000-4000-8000-00000000f{n:03x}", "preferred_username": f"person{n}@example.invalid", **claims})
        return {"authorization": f"Bearer {token}", **{k.lower(): v for k, v in WRITE_HEADERS.items()}}


@pytest.fixture
def estate(settings, tmp_path, clock, jwks, monkeypatch):
    e = Estate(settings, tmp_path, clock, jwks)

    async def certificate(endpoint, ca):
        return movelab.FINGERPRINT
    monkeypatch.setattr(moves, "certificate", certificate)
    with respx.mock(assert_all_called=False, assert_all_mocked=True) as router:
        for digit, cid in ((2, "acme-lab"), (3, "lab2"), (4, "lab3")):
            router.route(host__regex=rf"^10\.20\.0\.{digit}[12]$", port=8006).mock(side_effect=e.sides[cid].handler)
        router.get(ALERTS_URL).mock(side_effect=lambda r: httpx.Response(200, json=e.alerts))
        e.router = router
        yield e
        for c in e.made:
            c.__exit__(None, None, None)


def ask(c: TestClient, method: str, target: str, headers: dict | None = None, body: bytes | dict | None = None) -> Answer:
    """One request as the web server hands it to the app: the path decoded once, nothing else changed."""
    body = json.dumps(body).encode() if isinstance(body, dict) else body or b""
    raw, _, query = target.partition("?")
    sent = [(b"host", b"overvisor-api:8000"), (b"content-length", str(len(body)).encode()), (b"content-type", b"application/json")]
    sent += [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1", "method": method, "scheme": "http", "path": unquote(raw), "raw_path": raw.encode(),
             "query_string": query.encode(), "root_path": "", "headers": sent, "client": (APP_IP, 50000), "server": ("overvisor-api", 8000), "state": {}}

    async def run() -> Answer:
        got, sent_body = [], [False]

        async def receive():
            if sent_body[0]:
                return {"type": "http.disconnect"}
            sent_body[0] = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            got.append(message)
        await c.app(scope, receive, send)
        start = next(m for m in got if m["type"] == "http.response.start")
        return Answer(start["status"], {k.decode().lower(): v.decode() for k, v in start["headers"]}, b"".join(m.get("body", b"") for m in got if m["type"] == "http.response.body"))
    return c.portal.call(run)


def routes(c: TestClient, cid: str) -> list[tuple[str, str]]:
    """(method, path below the cluster) of every HTTP route of the running app, with values that are real on that cluster."""
    fill = {"node": NODES[cid], "vmid": str(VMS[cid]), "storage": "local-lvm", "upid": f"UPID:{NODES[cid]}:00001234:00005678:6761A0B0:qmstart:200:root@pam:", "kind": "pci", "what": "cpu",
            "disk": "scsi0", "key": "rootfs", "pos": "0", "sid": "vm:200", "iface": "vmbr0", "name": "before", "job_id": "0" * 16}
    out = []
    for r in c.app.state.clusters[cid].app.routes:
        if methods := getattr(r, "methods", None):
            path = re.sub(r"{(\w+)(?::\w+)?}", lambda m: fill.get(m[1], "thing1"), r.path).removeprefix("/api/v1")
            out += [(m, path) for m in sorted(methods)]
    assert len(out) > 180 and any(m != "GET" for m, _ in out)
    return out


def where(cid: str) -> str:
    return "/api/v1" if cid == ALIAS else f"/api/v1/clusters/{cid}"


def assert_unknown(got: Answer) -> None:
    assert (got.status, got.json()) == (404, {"error": "not_found", "detail": "unknown cluster"})


# ---- every route ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("hidden", [*CLUSTERS, ALIAS])
def test_every_route_of_a_cluster_without_a_role_is_that_of_no_cluster(estate, hidden):
    """An admin of the two others. The answers are equal to those for an id that nobody has, byte for byte, and nothing is asked of Proxmox."""
    c, cid = estate.open(), "acme-lab" if hidden == ALIAS else hidden
    who = estate.person(runs=[x for x in CLUSTERS if x != cid])
    audit = estate.tmp / "audit"
    for method, path in routes(c, cid):
        for m in {method, "HEAD", "OPTIONS"}:
            got = ask(c, m, where(hidden) + path, who, {} if m not in ("GET", "HEAD", "OPTIONS") else None)
            assert got.whole() == ask(c, m, where(NOWHERE[cid]) + path, who, {} if m not in ("GET", "HEAD", "OPTIONS") else None).whole(), (m, path)
            assert got.status == 404, (m, path, got.text)
    assert not estate.calls(cid)
    assert not any(audit.iterdir()), "an attempt that nobody may make is no line in the audit log of that cluster"


@pytest.mark.parametrize("cid", CLUSTERS)
def test_a_viewer_changes_nothing_though_admin_elsewhere(estate, cid):
    c = estate.open()
    who = estate.person(sees=[cid], runs=[x for x in CLUSTERS if x != cid])
    for at in (cid, ALIAS) if cid == "acme-lab" else (cid,):
        for method, path in routes(c, cid):
            if method not in ("GET", "HEAD"):
                got = ask(c, method, where(at) + path, who, {})
                if path == "/pve-signin":  # a person's own sign-in to Proxmox, which any role may use; here no cluster has it, so nothing is asked
                    assert got.status in (403, 409) and got.json()["error"] in ("csrf", "off"), (method, path, got.text)
                    continue
                assert got.status == 403, (method, path, got.text)
                assert got.json()["error"] == "forbidden" and re.search(rf"Needs admin on ({cid}|{NAMES[cid][0]})", got.json()["detail"]), (path, got.text)
    assert not [x for s in estate.sides.values() for x in s.writes()]
    assert not any((estate.tmp / "audit").iterdir())


@pytest.mark.parametrize("cid", CLUSTERS)
def test_what_a_viewer_reads_sends_nothing_but_reads_and_names_no_hidden_cluster(estate, cid):
    c, hidden = estate.open(), [x for x in CLUSTERS if x != cid]
    who, reached = estate.person(sees=[cid]), 0
    for method, path in routes(c, cid):
        if method == "GET":
            got = ask(c, "GET", where(cid) + path, who)
            assert got.status != 404 or "unknown cluster" not in got.text, path
            reached += got.status == 200
            assert not {h: k for h in hidden if (k := knows(got.text + str(got.headers), h))}, (path, got.text[:600])
    assert reached > 10 and estate.calls(cid)
    assert not estate.sides[cid].writes()
    assert not [x for h in hidden for x in estate.calls(h)]


def test_a_role_does_open_the_cluster(estate):
    """The other tests mean nothing if nobody is let in."""
    c = estate.open()
    for cid in CLUSTERS:
        for who, roles in ((estate.person(sees=[cid]), ["viewer"]), (estate.person(runs=[cid]), ["admin"]), (estate.person(sees=[cid], runs=[cid]), ["admin"]), (estate.person(everywhere=True), ["admin"])):
            got = ask(c, "GET", f"/api/v1/clusters/{cid}/me", who)
            assert got.status == 200 and got.json()["roles"][-1:] == roles
            assert ask(c, "GET", f"/api/v1/clusters/{cid}/cluster/resources", who).status == 200


# ---- odd paths and methods ------------------------------------------------------------------------------------------

ODD = ["/api/v1/clusters/{0}", "/api/v1/clusters/{0}/", "/api/v1/clusters/{0}//cluster/resources", "/api/v1/clusters/{0}/cluster/resources/", "/api/v1/clusters//{0}/cluster/resources",
       "/api/v1//clusters/{0}/cluster/resources", "//api/v1/clusters/{0}/cluster/resources", "/api/v1/clusters/{0}%2Fcluster%2Fresources", "/api/v1/clusters%2F{0}/cluster/resources",
       "/api/v1/clusters/{0}%252Fcluster%252Fresources", "/api/v1/clusters/./{0}/cluster/resources", "/api/v1/./clusters/{0}/cluster/resources", "/api/v1/clusters/lab2/../{0}/cluster/resources",
       "/api/v1/clusters/lab2%2F..%2F{0}/cluster/resources", "/api/v1/clusters/lab2/%2e%2e/{0}/cluster/resources", "/api/v1/clusters/{0}/../{0}/cluster/resources", "/api/v1/Clusters/{0}/cluster/resources",
       "/API/v1/clusters/{0}/cluster/resources", "/api/V1/clusters/{0}/cluster/resources", "/api/v1/clusters/{0}%00/cluster/resources", "/api/v1/clusters/{0}%20/cluster/resources", "/api/v1/clusters/%20{0}/me",
       "/api/v1/clusters/{0}%0A/me", "/api/v1/clusters/{0};x=1/me", "/api/v1/clusters/{0}./me", "/api/v1/clusters/lab2/clusters/{0}/me", "/api/v1/clusters/{0}/clusters/lab2/me",
       "/api/v1/clusters/{0}/me%0A", "/api/v1/clusters/{0}/me/", "/api/v1/clusters/{0}/ME", "/api/v1/clusters/{0}/me/../cluster/resources", "/api/v1/clusters/{0}/me%2F..%2Fcluster%2Fresources",
       "/api/v1/clusters/{0}/sign-out", "/api/v1/clusters/{0}/site", "/api/v1/clusters/{0}/clusters", "/api/v1/clusters/{0}/healthz", "/healthz/../api/v1/clusters/{0}/me", "/healthz%2F..%2Fapi/v1/clusters/{0}/me",
       "/api/v1/clusters?cluster={0}", "/api/v1/me?cluster={0}", "/api/v1/clusters/lab2/me?cluster={0}", "/api/v1/{0}/cluster/resources", "/{0}/api/v1/cluster/resources", "/api/v1/clusters\\{0}\\me"]


@pytest.mark.parametrize("hidden", ["acme-lab", "lab3"])
def test_odd_paths_lead_to_no_hidden_cluster(estate, hidden):
    c, who = estate.open(), estate.person(runs=["lab2"])
    for path in ODD:
        for method in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE", "get", "PROPFIND"):
            got, other = (ask(c, method, path.format(x), who) for x in (hidden, NOWHERE[hidden]))
            plain = got.text.lower().replace(hidden, "?"), str(got.headers).replace(hidden, "?")
            assert (got.status, *plain) == (other.status, other.text.lower().replace(NOWHERE[hidden], "?"), str(other.headers).replace(NOWHERE[hidden], "?")) or "fetched_at" in got.text, (method, path)
            assert not [w for w in knows(plain[0], hidden) if w != hidden], (method, path, got.text[:300])
        assert not estate.calls(hidden), path


@pytest.mark.parametrize("path", ["/cluster/resources/", "/vms/lab-a/201/", "/me/", "/alerts/", "/vms/lab-a/201/power/"])
def test_a_redirect_leads_to_no_other_cluster(estate, path):
    """The framework answers a slash too many with a redirect, and it knows only the path inside the cluster's own app."""
    c, who = estate.open(), estate.person(runs=["lab2"])
    got = ask(c, "GET", f"/api/v1/clusters/lab2{path}", who)
    if to := got.headers.get("location"):
        assert "/api/v1/clusters/lab2/" in to, f"{got.status} to {to}: the first cluster's route, for a person who has no role there"


def test_the_letters_of_a_cluster_count(estate):
    c, who = estate.open(), estate.person(runs=["lab2"])
    for cid in ("LAB3", "Lab3", "lab3 ", "lab\u0663", "\uff4cab3"):
        encoded = "".join(f"%{b:02X}" for b in cid.encode())
        assert_unknown(ask(c, "GET", f"/api/v1/clusters/{encoded}/me", who))


# ---- who somebody is ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["X-Forwarded-Groups", "X-Forwarded-Email", "X-Forwarded-User", "X-Forwarded-Preferred-Username", "X-Auth-Request-Groups", "X-Auth-Request-User", "X-Auth-Request-Email",
                                  "X-Remote-Group", "X-Remote-User", "Remote-Groups", "Groups", "Roles", "X-Overvisor-Role", "X-Overvisor-Cluster", "X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Prefix",
                                  "X-Forwarded-Uri", "X-Http-Method-Override", "X-Forwarded-For", "X-Real-IP", "Forwarded", "Cookie", "X-Forwarded-Access-Token", "Proxy-Authorization"])
def test_no_header_gives_a_role(estate, name):
    c, who = estate.open(), estate.person(sees=["lab2"])
    good = estate.person(everywhere=True)["authorization"]
    for value in (RUNS["lab3"], entra.ADMIN, "admin", "lab2", "/api/v1/clusters/lab2/me", good):
        more = {**who, name: value}
        assert_unknown(ask(c, "GET", "/api/v1/clusters/lab3/cluster/resources", more))
        assert_unknown(ask(c, "GET", "/api/v1/cluster/resources", more))
        assert ask(c, "POST", "/api/v1/clusters/lab2/vms/lab-a/201/power", more, {"action": "start"}).status == 403
    assert not estate.calls("lab3") and not estate.calls("acme-lab") and not estate.sides["lab2"].writes()


def nobodies(estate) -> dict[str, dict]:
    every = [entra.ADMIN, *RUNS.values()]
    return {"in the sign-in group only": estate.person(), "in no group": estate.person(signs_in=False), "groups missing": estate.person(groups=...),
            "too many groups": estate.person(groups=..., _claim_names={"groups": "src1"}, _claim_sources={"src1": {"endpoint": "https://graph.example.invalid"}}),
            "too many groups, and some": estate.person(groups=every, _claim_names={"groups": "src1"}), "groups as one text": estate.person(groups=" ".join(every)),
            "a list with something else in it": estate.person(groups=[*every, 1]), "groups as an object": estate.person(groups=dict.fromkeys(every, True)),
            "in other claims": estate.person(roles=every, wids=every, hasgroups=True), "a part of a group": estate.person(groups=[g[:-1] for g in every]), "with a space": estate.person(groups=[f" {g}" for g in every])}


@pytest.mark.parametrize("case", ["in the sign-in group only", "in no group", "groups missing", "too many groups", "too many groups, and some", "groups as one text", "a list with something else in it",
                                  "groups as an object", "in other claims", "a part of a group", "with a space"])
def test_a_person_without_a_role_anywhere(estate, case):
    """403 as before, `/me` says why, and that does not tell which clusters there are either."""
    c, who = estate.open(), nobodies(estate)[case]
    for cid in CLUSTERS:
        for path in ("/me", "/cluster/resources", "/me/sshkeys", ""):
            got, other = (ask(c, "GET", f"/api/v1/clusters/{x}{path}", who) for x in (cid, NOWHERE[cid]))
            assert got.whole() == other.whole() and got.status in (403, 404), (cid, path, got.text, other.text)
    for path in ("/api/v1/clusters", "/api/v1/site", "/api/v1/cluster/resources", "/api/v1/alerts"):
        assert ask(c, "GET", path, who).status in (403, 404)
    me = ask(c, "GET", "/api/v1/me", who)
    assert me.status == 200 and me.json()["roles"] == [] and me.json()["no_role"]
    assert not {x: k for x in CLUSTERS if (k := knows(me.text, x))}, me.text
    assert not [x for cid in CLUSTERS for x in estate.calls(cid)]


def test_group_ids_of_entra_in_other_letters_are_the_same_group(estate):
    c = estate.open(estate.rows({"lab3": {"view": [], "admin": [RUNS["lab3"].upper()]}}))
    for g in (RUNS["lab3"], RUNS["lab3"].upper()):
        assert ask(c, "GET", "/api/v1/clusters/lab3/me", estate.person(groups=[g])).status == 200


def test_the_order_of_groups_and_both_lists(estate):
    c = estate.open()
    got = ask(c, "GET", "/api/v1/clusters/lab3/me", estate.person(groups=[RUNS["lab3"], SEES["lab3"], entra.VIEW])).json()
    assert "admin" in got["roles"]


@pytest.mark.parametrize("access", [None, {}, [], "", 0, False, "everybody", {"view": []}, {"admin": []}, {"view": [], "admin": []}, {"view": None, "admin": [RUNS["lab3"]]}, {"view": "x"}, {"view": SEES["lab3"]},
                                    {"view": [""]}, {"view": [" "]}, {"view": ["*"]}, {"view": [None]}, {"view": [1]}, {"view": [[SEES["lab3"]]]}, {"view": [SEES["lab3"]], "admins": [RUNS["lab3"]]},
                                    {"View": [SEES["lab3"]]}, {"view": [SEES["lab3"], SEES["lab3"].upper()]}, {"view": [SEES["lab3"] + "\n"]}, {"view": [group(i) for i in range(21)]}])
def test_an_access_that_is_not_understood_stops_the_start(estate, access):
    """Never "no access, so open to all": the key is there, and somebody meant to close the cluster with it."""
    rows = estate.rows()
    rows[2]["access"] = access
    with pytest.raises(ConfigError) as e:
        estate.open(rows)
    assert "lab3" in str(e.value) and "access" in str(e.value)


def test_the_key_in_other_letters_stops_the_start(estate):
    rows = estate.rows({"lab3": None})
    rows[2]["Access"] = {"view": [SEES["lab3"]]}
    with pytest.raises(ConfigError):
        parse_registry(json.dumps(rows))


# ---- the lists over all clusters ------------------------------------------------------------------------------------

def test_the_list_of_clusters_and_the_site(estate):
    c = estate.open()
    for seen in (["lab2"], ["lab3"], ["lab2", "lab3"], ["acme-lab", "lab3"]):
        for who, role in ((estate.person(sees=seen), "viewer"), (estate.person(runs=seen), "admin")):
            got, site = ask(c, "GET", "/api/v1/clusters", who), ask(c, "GET", "/api/v1/site", who)
            d = got.json()
            assert [(r["id"], r["role"]) for r in d["data"]] == [(x, role) for x in CLUSTERS if x in seen]
            assert set(d["order"]) == set(d["attention"]) == set(seen) and d["default"] in (seen[0], None)
            assert site.json()["default_cluster"] == seen[0]
            for h in set(CLUSTERS) - set(seen):
                assert not knows(got.text, h) and not knows(site.text, h), (seen, h, got.text)


def test_the_list_asks_no_hidden_cluster(estate):
    """Else a hidden cluster that is slow makes the list slow, and shows itself by that."""
    c, who = estate.open(), estate.person(sees=["lab2"])
    for _ in range(3):
        estate.clock.t += 100
        assert ask(c, "GET", "/api/v1/clusters", who).status == 200
    assert estate.calls("lab2") and not estate.calls("acme-lab") and not estate.calls("lab3")


@pytest.mark.parametrize("seen", ["lab2", "lab3"])
@pytest.mark.parametrize("trouble", ["down", "misconfigured", "duplicate"])
def test_trouble_of_a_hidden_cluster_is_not_told(estate, seen, trouble):
    """The first cluster is hidden, and the one that is seen depends on it: the check for two entries of one Proxmox cluster compares them."""
    hidden = [x for x in CLUSTERS if x != seen]
    rows = estate.rows()
    if trouble == "down":
        for h in hidden:
            estate.sides[h].data["/cluster/status"] = Fail(error=httpx.ConnectError)
    elif trouble == "misconfigured":
        rows[1 if seen == "lab3" else 2]["read_token_file"] = f"{estate.tmp}/third-place-is-missing"
    else:
        for cid in ("acme-lab", seen):  # an id that names neither: it is the seen cluster's own, too
            estate.sides[cid].data["/cluster/status"] = [{"type": "cluster", "name": "x", "cluster-id": "0123456789abcdef", "quorate": 1, "nodes": 1},
                                                         {"type": "node", "name": NODES[cid], "ip": next(iter(estate.sides[cid].nodes.values())), "online": 1, "local": 1}]
    c, who = estate.open(rows, clear=False), estate.person(sees=[seen])
    for path in ("/api/v1/clusters", "/api/v1/site", *(f"/api/v1/clusters/{seen}{p}" for p in ("/me", "/cluster/resources", "/cluster/overview", "/alerts", "/meta"))):
        got = ask(c, "GET", path, who)
        assert not {h: k for h in hidden if (k := knows(got.text, h))}, (path, got.text[:700])
        if trouble == "duplicate" and path == "/api/v1/clusters":
            assert "another cluster" in got.text
    for h in hidden:  # and whatever is wrong with it, it is not there
        for path in ("/me", "/cluster/resources", ""):
            assert ask(c, "GET", f"/api/v1/clusters/{h}{path}", who).whole() == ask(c, "GET", f"/api/v1/clusters/{NOWHERE[h]}{path}", who).whole()


# ---- alerts ---------------------------------------------------------------------------------------------------------

def everything(estate, c, who, cid="acme-lab") -> dict[str, str]:
    return {p: ask(c, "GET", p, who).text for p in ("/api/v1/alerts", "/api/v1/cluster/overview", "/api/v1/clusters", f"/api/v1/clusters/{cid}/alerts", f"/api/v1/clusters/{cid}/cluster/overview")}


@pytest.mark.parametrize("first", ["who sees all", "who sees one"])
def test_alerts_of_hidden_clusters_show_nowhere(estate, first):
    """Also not from an answer that was kept for a person who may see them, and not the other way round."""
    c = estate.open()
    one, every = estate.person(sees=["acme-lab"], n=1), estate.person(sees=CLUSTERS, n=2)
    if first == "who sees all":
        assert "DoorOpen" in ask(c, "GET", "/api/v1/alerts", every).text
        everything(estate, c, every)
    texts = everything(estate, c, one)
    for path, text in texts.items():
        assert not {h: k for h in ("lab2", "lab3") if (k := knows(text, h))} and "DoorOpen" not in text and "OldImage" not in text, (path, text[:900])
    d = json.loads(texts["/api/v1/alerts"])
    assert [a["name"] for a in d["data"]] == ["DiskFull"] and d["hidden"] is True
    overview = json.loads(texts["/api/v1/cluster/overview"])["data"]
    assert (overview["alerts"]["count"], overview["alerts"]["vuln"], overview["n1_alerts"]["count"]) == (1, 0, 0), "a number tells it too"
    row = json.loads(texts["/api/v1/clusters"])["data"][0]
    assert "2" not in re.findall(r'"count": ?(\d+)', json.dumps(row.get("summary", {}).get("alerts", {})))
    d = ask(c, "GET", "/api/v1/alerts", every).json()
    assert {"DiskFull", "DoorOpen", "OldImage"} <= {a["name"] for a in d["data"]} and not d.get("hidden")
    assert "DoorOpen" in ask(c, "GET", "/api/v1/cluster/overview", every).text


# ---- moving a VM ----------------------------------------------------------------------------------------------------

VM = "/api/v1/clusters/acme-lab/vms/node1/200"
MOVE = {"node": "lab-a", "vmid": 300, "storages": {"san-vm": "local-lvm"}, "bridges": {"vmbr0": "vmbr0"}, "online": True, "digest": movelab.DIGEST, "after": "keep"}


@pytest.mark.parametrize("target", ["lab2", "lab3"])
@pytest.mark.parametrize("role", ["none", "viewer"])
def test_a_vm_moves_only_where_the_person_is_admin(estate, target, role):
    c = estate.open()
    who = estate.person(sees=[target] if role == "viewer" else [], runs=["acme-lab"])
    got = ask(c, "GET", f"{VM}/move/targets", who)
    assert got.status == 200 and got.json()["data"]["clusters"] == []
    for path in ("/move/plan", "/move"):
        for node in (NODES[target], "nowhere1"):
            body = {**MOVE, "node": node} if path == "/move" else {"cluster": "", "node": node}
            a, b = (ask(c, "POST", VM + path, who, {**body, "cluster": x}) for x in (target, NOWHERE[target]))
            assert a.whole() == b.whole() and 400 <= a.status < 500, (path, a.text, b.text)
            assert not knows(a.text, target)
    assert not estate.calls(target), "asking the target takes time, and that tells that it is there"
    assert not estate.sides["acme-lab"].writes()


def test_the_list_of_targets_has_only_those_where_the_person_is_admin(estate):
    c = estate.open()
    got = ask(c, "GET", f"{VM}/move/targets", estate.person(runs=["acme-lab", "lab2"], sees=["lab3"]))
    assert [x["id"] for x in got.json()["data"]["clusters"]] == ["lab2"] and not knows(got.text, "lab3")
    assert not estate.calls("lab3")


def test_a_number_that_is_being_moved_in_a_hidden_cluster_is_not_told(estate):
    """`busy` is asked before the target is: it must not say that a cluster and a number are known."""
    c, who = estate.open(), estate.person(runs=["acme-lab"])
    c.app.state.clusters["acme-lab"].app.state.moves.peers.moving.add(("lab3", 300))
    a, b = (ask(c, "POST", f"{VM}/move", who, {**MOVE, "node": "vault-a", "cluster": x}) for x in ("lab3", "lab9"))
    assert a.whole() == b.whole(), (a.text, b.text)
    assert ("lab3", 300) in c.app.state.clusters["acme-lab"].app.state.moves.peers.moving, "and the refusal must not end what goes on"


def test_the_admin_of_the_target_alone_moves_nothing_out(estate):
    c, who = estate.open(), estate.person(sees=["acme-lab"], runs=["lab2"])
    assert ask(c, "GET", f"{VM}/move/targets", who).status == 403
    for path, body in (("/move/plan", {"cluster": "lab2", "node": "lab-a"}), ("/move", {**MOVE, "cluster": "lab2"})):
        assert ask(c, "POST", VM + path, who, body).status == 403
    assert not estate.sides["acme-lab"].writes() and not estate.calls("lab2")


@pytest.mark.parametrize("target", ["lab2", "lab3"])
def test_where_a_vm_went_says_no_more_than_the_record(estate, target):
    """The name of the target is known by the job and the log. How it is there now, and commands to delete the original, only with a role on the target."""
    side, cfg = estate.sides["acme-lab"], dict(movelab.CONFIG, lock="migrate")
    side.data[f"{movelab.VM}/config"], side.data[f"{movelab.VM}/status/current"] = cfg, {"status": "stopped"}
    c = estate.open()
    m = c.app.state.clusters["acme-lab"].app.state.moves
    m.store.save_moves("acme-lab", [{"node": "node1", "vmid": 200, "uid": movelab.UID, "to": {"cluster": target, "name": NAMES[target][0], "node": NODES[target], "vmid": 200}, "time": 1,
                                     "user": "person2", "digest": cfg["digest"]}])
    estate.sides[target].data["/cluster/resources"] = [{"type": "qemu", "vmid": 200, "name": "web1", "node": NODES[target], "status": "running"}]
    estate.sides[target].data[f"/nodes/{NODES[target]}/qemu/200/config"] = dict(movelab.CONFIG)
    estate.sides[target].data[f"/nodes/{NODES[target]}/qemu/200/status/current"] = {"status": "running", "qmpstatus": "running"}
    every = ask(c, "GET", f"{VM}/moved", estate.person(sees=["acme-lab", target], n=2)).json()["data"]
    assert every["there"] is True and every["remove"]
    estate.forget()
    got = ask(c, "GET", f"{VM}/moved", estate.person(sees=["acme-lab"])).json()["data"]
    assert got is None or not got.get("there") and not got.get("remove")
    assert not estate.calls(target)


# ---- jobs, tasks, audit, activity -----------------------------------------------------------------------------------

def test_jobs_tasks_and_logs_stay_with_their_cluster(estate):
    """An admin of lab3 starts a VM there. The admin of lab2 knows the task's and the job's ids and asks for them in his own cluster."""
    upid = f"UPID:vault-a:00001234:00005678:6761A0B0:qmstart:200:{OPS_TOKEN_ID}:"
    estate.sides["lab3"].data["POST /nodes/vault-a/qemu/200/status/start"] = upid
    c, boss, other = estate.open(), estate.person(runs=["lab3"], n=2), estate.person(runs=["lab2"], n=3)
    assert ask(c, "POST", "/api/v1/clusters/lab3/vms/vault-a/200/power", boss, {"action": "start"}).status == 202
    prov = c.app.state.clusters["lab3"].app.state.prov
    job = prov.jobs.new(kind="deploy", title="Deploy safe1", user="person2", shown="person2", oid="x", chains=[], source={"name": "safe1"})
    estate.forget()
    for path in ("/tasks", f"/tasks/vault-a/{upid}", f"/tasks/vault-a/{upid}/log", f"/tasks/lab-a/{upid}", "/jobs", f"/jobs/{job.id}", "/audit", "/audit?limit=500", "/activity", "/activity?limit=500&user=person2",
                 "/activity.csv", "/activity?node=vault-a"):
        got = ask(c, "GET", f"/api/v1/clusters/lab2{path}", other)
        assert not knows(got.text, "lab3") and "person2" not in got.text, (path, got.text[:500])
    assert ask(c, "GET", f"/api/v1/clusters/lab2/jobs/{job.id}", other).status == 404
    assert ask(c, "DELETE", f"/api/v1/clusters/lab2/tasks/lab-a/{upid}", other).status >= 400
    assert not estate.calls("lab3") and not estate.sides["lab2"].writes()
    assert "safe1" in ask(c, "GET", f"/api/v1/clusters/lab3/jobs/{job.id}", boss).text or "Deploy" in ask(c, "GET", "/api/v1/clusters/lab3/jobs", boss).text


def test_a_viewer_reads_no_parameters_of_changes(estate):
    estate.sides["lab3"].data["POST /nodes/vault-a/qemu/200/snapshot"] = f"UPID:vault-a:00001234:00005678:6761A0B0:qmsnapshot:200:{OPS_TOKEN_ID}:"
    c, boss = estate.open(), estate.person(runs=["lab3"], n=2)
    assert ask(c, "POST", "/api/v1/clusters/lab3/vms/vault-a/200/snapshots", boss, {"name": "before", "description": "onlyforadmins"}).status == 202
    viewer = estate.person(sees=["lab3"], runs=["lab2", "acme-lab"], n=3)
    assert "onlyforadmins" in ask(c, "GET", "/api/v1/clusters/lab3/audit", boss).text
    assert ask(c, "GET", "/api/v1/clusters/lab3/audit", viewer).status == 403
    for path in ("/activity", "/activity.csv", "/tasks", "/jobs"):
        assert "onlyforadmins" not in ask(c, "GET", f"/api/v1/clusters/lab3{path}", viewer).text
    assert ask(c, "GET", "/api/v1/clusters/lab3/activity", viewer).json()["audit"] is False


@pytest.mark.parametrize("by,who", [("global", {"everywhere": True}), ("access", {"runs": ["lab3"]})])
def test_the_lines_say_where_a_role_came_from(estate, access_lines, by, who):
    estate.sides["lab3"].data["POST /nodes/vault-a/qemu/200/status/start"] = f"UPID:vault-a:00001234:00005678:6761A0B0:qmstart:200:{OPS_TOKEN_ID}:"
    c = estate.open()
    assert ask(c, "POST", "/api/v1/clusters/lab3/vms/vault-a/200/power", estate.person(**who), {"action": "start"}).status == 202
    assert json.loads(access_lines[-1])["role_from"] == by
    lines = [json.loads(x) for f in (estate.tmp / "audit").iterdir() for x in f.read_text().splitlines()]
    assert lines and {x["role_from"] for x in lines} == {by}


def test_a_refused_person_is_in_the_access_log(estate, access_lines):
    """Who tries doors is seen by the one who reads the log, and the token is not in it."""
    c, who = estate.open(), estate.person(runs=["lab2"], n=7)
    access_lines.clear()
    ask(c, "GET", "/api/v1/clusters/lab3/me", who)
    line = json.loads(access_lines[-1])
    assert (line["user"], line["status"], line["cluster"]) == ("person7@example.invalid", 404, "lab3")
    assert who["authorization"][7:] not in "".join(access_lines) and RUNS["lab2"] not in "".join(access_lines)


def test_a_refused_move_leaves_nothing_of_the_target_in_the_log_of_the_source(estate):
    """Known and kept is where a VM went: cluster, node and number. The checks' texts name the target's guests, storages and rights as well."""
    c, both, one = estate.open(), estate.person(runs=["acme-lab", "lab2"], n=2), estate.person(runs=["acme-lab"], n=3)
    estate.sides["lab2"].data["/cluster/resources"].append({"type": "qemu", "vmid": 207, "name": "web1", "node": "lab-b", "status": "running"})
    estate.sides["lab2"].data["/nodes/lab-b/qemu/207/config"] = dict(movelab.CONFIG)
    estate.sides["lab2"].data["/access/permissions"] = {}
    got = ask(c, "POST", f"{VM}/move", both, {**MOVE, "cluster": "lab2"})
    assert got.status == 409 and got.json()["error"] == "move_blocked" and "207 (web1)" in got.text, got.text
    for path in ("/audit", "/activity", "/activity.csv", "/jobs"):
        text = ask(c, "GET", f"/api/v1/clusters/acme-lab{path}", one).text
        assert "207" not in text and "The incoming token lacks" not in text, (path, text[:1500])


@pytest.mark.parametrize("case", ["jobs", "filled from there too", "no right there"])
def test_a_shared_backup_server_names_no_datastore_or_job_of_a_hidden_cluster(estate, tmp_path, clock, case):
    """Two clusters keep their backups on one server, each in a datastore and a namespace of its own."""
    from app.site import BackupServer
    from tests import pbsmock
    pbs = pbsmock.Pbs()
    clock.t = pbsmock.NOW - 1_791_187_200.0
    pbs.usage += [{**pbs.usage[1], "store": "strongroom"}]
    pbs.sync += [pbsmock.sync("cellar-offsite", store="copy-s3", **{"remote-store": "strongroom", "remote-ns": "third-place", "ns": "third-place"})]
    pbs.prune += [{"id": "prune-cellar", "store": "strongroom", "schedule": "03:15", "keep-daily": 7}]
    pbs.snapshots[("strongroom", "third-place")] = [pbsmock.snap(777, pbsmock.NOW - 7200)]
    if case == "filled from there too":
        pbs.sync += [pbsmock.sync("cellar-too", store="copy-s3", **{"remote-store": "strongroom"})]
    elif case == "no right there":
        pbs.rights["/datastore/strongroom"] = []
    (tmp_path / "pbs-token").write_text(pbsmock.SECRET)
    server = BackupServer(id="pbs-a", name="Backup server A", endpoint="https://10.20.0.44:8007", host="10.20.0.44", port=8007, tls_name="pbs-a.acme.example", cert=certifi.where(),
                          token_id=pbsmock.TOKEN_ID, token_file=str(tmp_path / "pbs-token"), addresses=(), labels={})
    estate.sides["acme-lab"].data["/storage"] = [{"storage": "pbs-main", "type": "pbs", "server": "10.20.0.44", "datastore": "vault", "content": "backup"}]
    estate.router.route(host="10.20.0.44", port=8007).mock(side_effect=pbs.handler)
    c = estate.open(settings=dataclasses.replace(estate.settings, site=dataclasses.replace(estate.settings.site, backup_servers=(server,))))
    got = ask(c, "GET", "/api/v1/clusters/acme-lab/cluster/backup-copies", estate.person(sees=["acme-lab"]))
    assert got.status == 200 and got.json()["data"]["configured"] is True and "vault" in got.text, got.text[:600]
    assert not [w for w in ("strongroom", "third-place", "cellar", "777") if w in got.text]


def test_only_a_global_admin_reads_who_may_use_a_cluster(estate):
    c = estate.open()
    for who in (estate.person(runs=CLUSTERS), estate.person(sees=CLUSTERS)):
        text = ask(c, "GET", "/api/v1/clusters", who).text
        assert '"access"' not in text and not [g for g in (*SEES.values(), *RUNS.values()) if g in text]
    assert RUNS["lab3"] in ask(c, "GET", "/api/v1/clusters", estate.person(everywhere=True)).text


# ---- the console ----------------------------------------------------------------------------------------------------

@pytest.fixture
def consoles(monkeypatch):
    opened = []

    async def connect(url, **kw):
        opened.append(url)
        raise OSError("no console in this test")
    monkeypatch.setattr(pve_ops, "ws_connect", connect)
    return opened


def refused(c, path: str, who: dict) -> int:
    with pytest.raises(WebSocketDisconnect) as e, c.websocket_connect(path, headers={"Origin": ORIGIN, "Authorization": who["authorization"]}):
        pass
    return e.value.code


def test_a_ticket_opens_the_console_of_its_cluster_and_person_only(estate, consoles):
    """Two clusters have a VM 200. The tickets are taken from the one, and tried at the other and by others."""
    c = estate.open()
    boss, other = estate.person(runs=["lab3"], n=2), estate.person(runs=["acme-lab", "lab2"], sees=["lab3"], n=3)

    def ticket() -> str:
        got = ask(c, "POST", "/api/v1/clusters/lab3/vms/vault-a/200/console", boss, {})
        assert got.status == 200, got.text
        return f"port={got.json()['port']}&ticket={got.json()['ticket']}"
    for path, who in (("/api/v1/clusters/acme-lab/vms/node1/200", other), ("/api/v1/vms/node1/200", other), ("/api/v1/clusters/lab2/vms/lab-a/200", other), ("/api/v1/clusters/lab3/vms/vault-a/200", other),
                      ("/api/v1/clusters/acme-lab/vms/node1/200", boss), ("/api/v1/vms/node1/200", boss), ("/api/v1/clusters/lab3/vms/vault-b/200", boss), ("/api/v1/clusters/lab3/cts/vault-a/200", boss)):
        refused(c, f"{path}/console/ws?{ticket()}", who)
        assert not consoles, path
    # the same person, whose role is gone when the socket opens
    kept = ticket()
    refused(c, f"/api/v1/clusters/lab3/vms/vault-a/200/console/ws?{kept}", estate.person(sees=["lab3"], n=2))
    refused(c, f"/api/v1/clusters/lab3/vms/vault-a/200/console/ws?{kept}", estate.person(n=2))
    assert not consoles
    refused(c, f"/api/v1/clusters/lab3/vms/vault-a/200/console/ws?{ticket()}", boss)
    assert consoles, "the right person gets as far as Proxmox"


@pytest.mark.parametrize("hidden", ["acme-lab", "lab3"])
def test_the_socket_of_a_hidden_cluster_is_that_of_no_cluster(estate, consoles, access_lines, hidden):
    c, query = estate.open(), "port=5900&ticket=" + "a" * 43
    for who in (estate.person(runs=["lab2"]), estate.person(sees=["lab2"]), estate.person()):
        for path in (f"/vms/{NODES[hidden]}/200/console/ws", f"/cts/{NODES[hidden]}/200/console/ws", "/vms/x/200/console/ws", "/nothing", "/console/ws/", ""):
            assert refused(c, f"/api/v1/clusters/{hidden}{path}?{query}", who) == refused(c, f"/api/v1/clusters/{NOWHERE[hidden]}{path}?{query}", who), path
    refused(c, f"/api/v1/vms/node1/200/console/ws?{query}", estate.person(runs=["lab2"]))
    assert not consoles and not estate.calls(hidden) and not estate.calls("acme-lab")
    assert all(json.loads(x)["status"] in (403, 404) for x in access_lines if '"WEBSOCKET"' in x)


def test_who_tries_the_socket_of_a_hidden_cluster_is_in_the_access_log(estate, access_lines):
    c, who = estate.open(), estate.person(runs=["lab2"], n=7)
    access_lines.clear()
    refused(c, f"/api/v1/clusters/lab3/vms/vault-a/200/console/ws?port=5900&ticket={'a' * 43}", who)
    assert json.loads(access_lines[-1])["user"] == "person7@example.invalid"


def test_a_viewer_opens_no_console(estate, consoles):
    c, who = estate.open(), estate.person(sees=["lab3"], runs=["acme-lab", "lab2"])
    assert refused(c, f"/api/v1/clusters/lab3/vms/vault-a/200/console/ws?port=5900&ticket={'a' * 43}", who) == 1008
    assert not consoles and not estate.calls("lab3")


# ---- two at the same time -------------------------------------------------------------------------------------------

def test_two_people_on_two_clusters_at_the_same_time(estate):
    """The same routes, numbers and moments. Whatever the API keeps for all of them must not carry one person's role or cluster into another's answer."""
    c = estate.open()
    people = {cid: estate.person(runs=[cid], n=i) for i, cid in enumerate(CLUSTERS, 1)}
    paths = ["/api/v1/clusters", "/api/v1/site", *(f"/api/v1/clusters/{cid}{p}" for cid in CLUSTERS for p in ("/me", "/cluster/resources", "/cluster/overview", "/alerts", "/vms/vault-a/200", "/jobs", "/activity"))]

    def one(job) -> list:
        cid, path = job
        got = ask(c, "GET", path, people[cid])
        named = path.split("/")[4] if path.count("/") > 4 else cid
        wrong = [k for h in CLUSTERS if h != cid for k in knows(got.text, h)]
        return [(cid, path, got.status, wrong)] if wrong or (named != cid) != (got.status == 404 and "unknown cluster" in got.text) else []
    for _ in range(4):
        estate.clock.t += 100  # every cache is empty again
        with ThreadPoolExecutor(12) as pool:
            assert not [x for found in pool.map(one, [(cid, p) for p in paths for cid in CLUSTERS] * 2) for x in found]


def test_a_role_that_is_gone_is_gone_with_the_next_token(estate):
    c = estate.open()
    path = "/api/v1/clusters/lab3/cluster/resources"
    assert ask(c, "GET", path, estate.person(sees=["lab3"])).status == 200
    assert_unknown(ask(c, "GET", path, estate.person(sees=["lab2"])))  # the same person, a new token
    assert ask(c, "POST", "/api/v1/clusters/lab3/vms/vault-a/200/power", estate.person(sees=["lab3"], runs=["lab2"]), {"action": "start"}).status == 403


def test_the_time_of_an_answer_tells_nothing(estate):
    """A hidden cluster that takes long to answer: the answer about it comes as fast as that about none."""
    c, who = estate.open(), estate.person(runs=["lab2"])
    slow = estate.sides["lab3"].data

    def wait(params):
        time.sleep(0.5)
        return []
    slow["/cluster/resources"] = slow["/cluster/status"] = wait
    estate.clock.t += 1000
    for path in ("/api/v1/clusters/lab3/cluster/resources", "/api/v1/clusters/lab3/me", "/api/v1/clusters", "/api/v1/site"):
        began = time.perf_counter()
        ask(c, "GET", path, who)
        assert time.perf_counter() - began < 0.4, path


# ---- as before ------------------------------------------------------------------------------------------------------

def test_without_access_the_view_group_sees_and_only_it(estate):
    """One cluster is open, two are closed: the group for signing in is a role on the open one only."""
    c = estate.open(estate.rows({"lab2": None}))
    who = estate.person()
    assert [r["id"] for r in ask(c, "GET", "/api/v1/clusters", who).json()["data"]] == ["lab2"]
    assert ask(c, "GET", "/api/v1/clusters/lab2/me", who).json()["roles"] == ["viewer"]
    assert_unknown(ask(c, "GET", "/api/v1/clusters/lab3/me", who))
    assert_unknown(ask(c, "GET", "/api/v1/me", who))
    assert_unknown(ask(c, "GET", "/api/v1/clusters/lab2/me", estate.person(sees=["lab3"], signs_in=False)))


# ---- another provider than Entra ------------------------------------------------------------------------------------

def of_another_provider(estate, tmp_path, access, emails=False, **claims):
    from tests import test_oidc
    estate.jwks.keys = test_oidc.KEYS
    people = tmp_path / "people.csv"
    people.write_text("ann@acme.example,admin\n")
    who = {"signin_emails_file": str(people), "view_group": "", "admin_group": ""} if emails else {"view_group": "console users", "admin_group": "console admins"}
    settings = dataclasses.replace(estate.settings, signin="oidc", oidc_issuer=test_oidc.ISSUER, client_id=test_oidc.CLIENT, tenant_id="", **who)
    c = estate.open(estate.rows({"acme-lab": None, "lab2": None, "lab3": access}), settings=settings)
    now = int(estate.clock.wall())
    return c, {"authorization": f"Bearer {test_oidc.token(**{'iat': now, 'exp': now + 300, **claims})}"}


@pytest.mark.parametrize("groups", [["vault people"], ["Vault People "], ["VAULT PEOPLE"], ["/Vault People"], ["Vault People", 1], "Vault People", ["Vault", "People"], ["Vault Peop\u200ble"], [""], []])
def test_group_names_of_another_provider_are_compared_exactly(estate, tmp_path, groups):
    access = {"view": [], "admin": ["Vault People"]}
    c, who = of_another_provider(estate, tmp_path, access, groups=groups)
    assert ask(c, "GET", "/api/v1/clusters/lab3/me", who).status == 404 and ask(c, "GET", "/api/v1/clusters/lab3/cluster/resources", who).status in (403, 404)
    c, who = of_another_provider(estate, tmp_path, access, groups=["Vault People"])
    assert ask(c, "GET", "/api/v1/clusters/lab3/me", who).json()["roles"][-1] == "admin"
    assert_unknown(ask(c, "GET", "/api/v1/me", who))


def test_access_and_the_list_of_addresses_together_stop_the_start(estate, tmp_path):
    with pytest.raises(ConfigError):
        of_another_provider(estate, tmp_path, {"view": [], "admin": ["Vault People"]}, emails=True)
