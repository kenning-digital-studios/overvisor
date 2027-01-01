# SPDX-License-Identifier: AGPL-3.0-or-later
"""Changes with the person's own account in Proxmox (`person_signin`), end to end: the fake Proxmox looks at the ticket and at the CSRF header of each request, and
notes every request that came with the ops token. The rules are those of docs/SECURITY.md. tests/test_personpve_sweep.py goes over every changing route."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qsl, quote, quote_plus, unquote

import httpx
import pytest
import respx

from app import personpve, prov, pve_ops
from app.jobs import JobRunner
from tests.conftest import APP_IP, ENDPOINTS, OPS_SECRET, OPS_TOKEN_ID, ORIGIN, SECRET, WRITE_HEADERS, Upstream
from tests.pvemock import VNC_TICKET
from tests.test_console import browser_handshake, vnc  # noqa: F401
from tests.test_personpve import ADMIN, FakePve, Lab, Person

AT = "acme-lab"
OTHER = "eve@acme.example"
POWER = "/api/v1/vms/node4/214/power"
UPLOAD = "/api/v1/nodes/node4/storage/local/upload?content=iso&filename=debian-13.iso"
DEPLOY = {"count": 1, "name_pattern": "web-{n}", "target_node": "auto", "full": True, "cores": 2, "start_after": True}


class Pve(FakePve):
    """The sign-in of test_personpve.py in front of the cluster of pvemock.py."""

    def __init__(self, clock):
        super().__init__(AT, clock)
        self.states = {httpx.URL(e).host: set() for e in ENDPOINTS}
        self.up = Upstream()
        self.changes: list[tuple[str, str, str, dict]] = []  # who, method, path, form
        self.token: list[tuple[str, str]] = []
        self.deny: dict[str, str] = {}
        self.genids: dict[int, tuple] = {}
        self.before = None  # called with each change of a person before it is looked at

    async def __call__(self, request):
        path, h = request.url.path.removeprefix("/api2/json"), request.headers
        if path.startswith("/access/"):
            if h.get("authorization", "").startswith(f"PVEAPIToken={OPS_TOKEN_ID}="):
                self.token.append((request.method, path))
                if (got := self.up.handler(request)).status_code == 401:  # a test may say that the secret is dead
                    return got
            return await super().__call__(request)
        user = OPS_TOKEN_ID
        if "cookie" in h:
            assert "authorization" not in h and h["cookie"].count("PVEAuthCookie=") == 1
            if self.before:
                self.before(path)
            ticket = unquote(h["cookie"].removeprefix("PVEAuthCookie="))
            user = self.owner(ticket)
            if user is None or request.method != "GET" and h.get("csrfpreventiontoken") != self.tickets[ticket][1]:
                return httpx.Response(401, json={"data": None}, extensions={"reason_phrase": b"permission denied - invalid PVE ticket"})
            self.changes.append((user, request.method, path, dict(parse_qsl(request.content.decode("latin-1"))) if "multipart" not in h.get("content-type", "") else {}))
            if path in self.deny:
                return httpx.Response(403, json={"data": None, "message": self.deny[path]})
            if path.endswith("/upload"):
                return httpx.Response(200, json={"data": self.up.cluster.new_task(path.split("/")[2], "imgcopy", "", user=user)})
            made = self.changes[-1][3].get("newid" if path.endswith("/clone") else "vmid") if request.method == "POST" and re.fullmatch(r"/nodes/node\d/qemu(/\d+/clone)?", path) else None
            if made and int(made) in self.up.cluster.created:
                return httpx.Response(500, json={"data": None, "message": f"unable to create VM {made} - VM {made} already exists on node 'node4'\n"})
            request = httpx.Request(request.method, request.url, headers={"Authorization": f"PVEAPIToken={OPS_TOKEN_ID}=x", "Content-Type": h.get("content-type", "")}, content=request.content)
        elif h["authorization"].startswith(f"PVEAPIToken={OPS_TOKEN_ID}="):
            self.token.append((request.method, path))
        else:
            assert request.method == "GET", "the read token was used for a change"
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/config", path)
        if m and request.method == "GET" and (vm := self.up.cluster.created.get(int(m[2]))):
            if vm["node"] != m[1]:
                return httpx.Response(500, json={"data": None, "message": f"Configuration file 'nodes/{m[1]}/qemu-server/{m[2]}.conf' does not exist\n"})
            return httpx.Response(200, json={"data": {"name": vm["params"]["name"], "digest": "a" * 40, "vmgenid": self.genid(int(m[2])), **self.up.cluster.config_patch.get(int(m[2]), {})}})
        got = self.up.handler(request)
        for t in self.up.cluster.tasks.values():
            if t["user"] == OPS_TOKEN_ID:
                t["user"] = user  # who began it
        data = got.json().get("data")
        if isinstance(data, str) and data.startswith("UPID:") and user != OPS_TOKEN_ID:
            new = data.replace(OPS_TOKEN_ID, user)
            self.up.cluster.tasks[new] = {**self.up.cluster.tasks.pop(data), "upid": new}
            return httpx.Response(got.status_code, json={"data": new}, headers={"Set-Cookie": "PVEAuthCookie=leftover; path=/"})
        return got

    def genid(self, vmid: int) -> str:
        """As Proxmox: a new one for each VM that is made, also when it gets the number of another."""
        vm = self.up.cluster.created.get(vmid)
        if vmid not in self.genids or self.genids[vmid][0] is not vm:
            self.genids[vmid] = (vm, str(uuid.uuid4()))
        return self.genids[vmid][1]

    def made(self) -> list[tuple[str, str, str]]:
        return [c[:3] for c in self.changes if c[1] != "GET"]


class Changes(Lab):
    def __init__(self, settings, jwks, tmp_path, router):
        super().__init__(settings, jwks, tmp_path, router)
        router.clear()  # the two clusters of Lab have some of the same addresses
        self.pve = {AT: Pve(self.clock)}
        router.route(host__in=tuple(httpx.URL(e).host for e in ENDPOINTS)).mock(side_effect=self.pve[AT])

    def start(self, **more):
        self.open(self.entry(AT, endpoints=ENDPOINTS, ops_token_id=OPS_TOKEN_ID, ops_token_file=self.settings.ops_token_file, **more))
        self.runner: JobRunner = self.c.app.state.clusters[AT].app.state.prov.jobs
        return self

    @property
    def p(self) -> Pve:
        return self.pve[AT]

    def job(self, who: Person, id_: str, until=lambda j: j["status"] != "running") -> dict:
        end = time.monotonic() + 5
        while time.monotonic() < end:
            j = who.ask("GET", f"/api/v1/jobs/{id_}").json()["data"]
            if until(j):
                return j
            time.sleep(0.01)
        raise AssertionError(j)

    def deploy(self, who: Person, **more) -> str:
        r = who.ask("POST", "/api/v1/templates/node4/901/deploy", json={**DEPLOY, **more})
        assert r.status_code == 202, r.text
        return r.json()["job"]


def waits(j: dict) -> bool:
    return any(s["status"] == "waiting" for c in j["chains"] for s in c["steps"])


@pytest.fixture
def lab(settings, jwks, tmp_path):
    with respx.mock(assert_all_called=False, assert_all_mocked=True) as router:
        x = Changes(settings, jwks, tmp_path, router).start()
        yield x
        for c in x.opened:
            c.__exit__(None, None, None)
        assert not [t for t in x.p.token if t[0] != "GET"], "a change went with the ops token"


@pytest.fixture
def me(lab):
    p = lab.person()
    p.sign_in()
    lab.p.changes.clear()
    return p


# ---- rules 1 and 4: whose account, and what Proxmox says -----------------------------------------------------------

def test_rule_1_a_change_goes_with_the_persons_own_ticket(lab, me):
    r = me.ask("POST", POWER, json={"action": "shutdown"})
    assert r.status_code == 202 and lab.p.made() == [(f"{ADMIN}@entra", "POST", "/nodes/node4/qemu/214/status/shutdown")]
    assert lab.p.token == []


def test_rule_1_a_401_ends_it_also_when_the_token_file_has_changed(lab, me):
    lab.p.disabled.add(f"{ADMIN}@entra")
    lab.p.before = lambda path: Path(lab.settings.ops_token_file).write_text("0b5eC7e7-0000-4bad-beef-tEsTsEcReT0003")
    r = me.ask("POST", POWER, json={"action": "shutdown"})
    assert (r.status_code, r.json()["code"]) == (409, "pve_signin") and lab.p.made() == [] == lab.p.token
    assert lab.lines()[-1]["result"] == {"status": 409, "error": f"Sign in to Proxmox on {AT} first"}
    assert not me.state()["signed_in"] and "no longer accepts" in me.state()["problem"]


def test_rule_1_the_list_of_what_the_token_may_do(lab, me):
    ops, auditor = lab.c.app.state.ops, lab.c.app.state.clusters[AT].app.state.auditor
    mine = auditor.begin(user="x", oid=me.claims["oid"], route="x", method="x", target={}, params=None)
    itself = auditor.begin(user="overvisor", oid="overvisor", route="x", method="TASK", target={}, params=None, itself=True)
    lock, rules, content = "/cluster/sdn/lock", "/cluster/firewall/rules/0", "/nodes/node1/storage/tank/content"
    may = [(itself, "DELETE", lock), (itself, "PUT", "/cluster/firewall/options"),
           (itself, "DELETE", rules), (itself, "PUT", "/cluster/firewall/ipset/office/10.20.0.0%2F24"), (pve_ops.ABOUT_ITSELF, "GET", "/access/permissions")]
    not_ = [(None, "GET", content), (None, "GET", "/nodes/node1/qemu/100/migrate"), (None, "GET", "/nodes/node1/query-url-metadata"), (mine, "DELETE", lock), (mine, "GET", content), (None, "POST", lock), (None, "GET", "/nodes/node1/vzdump/extractconfig"), (itself, "POST", lock), (itself, "PUT", "/cluster/sdn"),
            (itself, "DELETE", "/nodes/node1/network"), (itself, "POST", "/cluster/sdn/rollback"), (itself, "PUT", "/nodes/node1/qemu/100/firewall/options"), (itself, "GET", content),
            (itself, "POST", "/nodes/node1/qemu/100/status/stop"),
            *((who, "GET", "/access/permissions") for who in (None, mine, itself)), (pve_ops.ABOUT_ITSELF, "GET", content), (pve_ops.ABOUT_ITSELF, "GET", "/access/acl"),
            (pve_ops.ABOUT_ITSELF, "PUT", "/access/permissions"), (pve_ops.ABOUT_ITSELF, "DELETE", lock)]
    assert [pve_ops.token_may(*x) for x in may] == [True] * len(may) and [pve_ops.token_may(*x) for x in not_] == [False] * len(not_)
    with pytest.raises(RuntimeError, match="may not"):
        asyncio.run(ops.call(itself, "POST", "/nodes/node4/qemu/214/status/stop"))
    assert lab.p.token == []


def test_rule_1_a_person_with_the_name_of_overvisor_itself_gets_no_token(lab):
    auditor = lab.c.app.state.clusters[AT].app.state.auditor
    rec = auditor.begin(user="overvisor", oid="overvisor", route="sdn_unlock", method="TASK", target={}, params=None)
    with pytest.raises(pve_ops.PersonRefused):
        asyncio.run(lab.c.app.state.ops.call(rec, "DELETE", "/cluster/sdn/lock", {"lock-token": "x" * 8}))
    assert lab.p.token == []


def test_rule_4_proxmox_decides_and_its_words_come_back(lab, me):
    path = "/nodes/node4/qemu/214/status/shutdown"
    lab.p.deny[path] = "Permission check failed (/vms/214, VM.PowerMgmt)\n"
    r = me.ask("POST", POWER, json={"action": "shutdown"})
    assert r.status_code == 403 and r.json() == {"error": "pve_forbidden", "upstream_status": 403, "detail": "Your Proxmox account may not do this: Permission check failed (/vms/214, VM.PowerMgmt)"}
    assert lab.lines()[-1]["result"]["status"] == 403 and lab.p.token == [] and me.state()["signed_in"]
    ticket = next(iter(lab.signins._tickets.values()))
    for said in ("no " * 95 + ticket.value, f"no {ticket.value} here", f"no {quote(ticket.value, safe='')} here", f"no {ticket.csrf} here", ""):
        lab.p.deny[path] = said
        r = me.ask("POST", POWER, json={"action": "shutdown"})
        assert not any(s[:12] in r.text for s in (ticket.value, ticket.csrf))
    assert not any(s[:12] in x for s in (ticket.value, ticket.csrf) for x in map(json.dumps, lab.lines()) if "/power" in x)


@pytest.mark.parametrize("form", [{"password": "s3cret+of the guest"}, {"target-endpoint": "host=192.0.2.7,port=8006,apitoken=PVEAPIToken=in@pve!x=s3cret-of-another,fingerprint=AA"}])
def test_rule_4_a_403_that_repeats_a_secret_of_the_request_has_no_text(lab, me, form):
    ticket, = lab.signins._tickets.values()
    secret = form.get("password") or "s3cret-of-another"
    for said in (secret, quote(secret), "x" * 295 + secret, f"a {quote_plus(secret)} b"):
        assert lab.c.app.state.ops._refused(ticket, 403, said, "Forbidden", form).detail == "Your Proxmox account may not do this: it gave no reason"


def test_rule_4_overvisors_own_role_stays_in_front(lab):
    viewer = lab.person(OTHER, 2, role="viewer")
    viewer.sign_in()
    r = viewer.ask("POST", POWER, json={"action": "shutdown"})
    assert (r.status_code, r.json()["error"]) == (403, "forbidden") and lab.p.changes == []


# ---- rule 3: asked first --------------------------------------------------------------------------------------------

def test_rule_3_asked_before_the_audit_line_and_any_call(lab):
    p = lab.person()
    p.ask("GET", "/api/v1/cluster/status")  # the nodes' names, which the first request of all reads
    before = len(lab.p.up.calls)
    r = p.ask("POST", POWER, json={"action": "nonsense"})
    assert (r.status_code, r.json()) == (409, {"error": "pve_signin", "code": "pve_signin", "detail": f"Sign in to Proxmox on {AT} first"})
    example = json.loads(Path(__file__).with_name("personpve.changes.example.json").read_text())
    assert example["refused_no_signin"] == {"status": r.status_code, "body": r.json()}
    assert lab.lines() == [] and len(lab.p.up.calls) == before and lab.p.changes == [] == lab.p.token


def test_rule_3_before_an_uploads_body_is_read(lab):
    token = lab.jwks.token(lab.clock.wall(), role="admin", **lab.person().claims)
    read, sent = [], []

    async def go():
        async def receive():
            read.append(1)
            return {"type": "http.request", "body": b"x" * 10, "more_body": True}

        async def send(m):
            sent.append(m)
        path, _, query = UPLOAD.partition("?")
        headers = {**WRITE_HEADERS, "Authorization": f"Bearer {token}", "Content-Length": "1000000", "Host": "overvisor-api:8000"}
        await lab.c.app({"type": "http", "method": "POST", "path": path, "raw_path": path.encode(), "query_string": query.encode(), "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
                         "client": (APP_IP, 50000), "server": ("overvisor-api", 8000), "scheme": "http", "http_version": "1.1", "root_path": ""}, receive, send)
    lab.c.portal.call(go)
    assert sent[0]["status"] == 409 and not read and lab.lines() == []


def test_rule_3_a_check_with_the_read_token_needs_none_and_the_one_before_a_migration_does(lab):
    p = lab.person()
    assert p.ask("POST", "/api/v1/templates/node4/901/deploy/plan", json=DEPLOY).status_code == 200
    r = p.ask("GET", "/api/v1/vms/node4/214/migrate?target=node2")
    assert (r.status_code, r.json()["code"]) == (409, "pve_signin") and lab.p.changes == []
    p.sign_in()
    assert p.ask("GET", "/api/v1/vms/node4/214/migrate?target=node2").status_code == 200
    assert lab.p.token == [] and lab.p.changes == [(f"{ADMIN}@entra", "GET", "/nodes/node4/qemu/214/migrate", {})]


# ---- rules 5 and 9: jobs --------------------------------------------------------------------------------------------

def held(lab, who, monkeypatch) -> tuple[str, threading.Event]:
    """A deploy whose clone runs until the event is set."""
    go, read = threading.Event(), lab.runner.read_status

    async def status(node, upid):
        return await read(node, upid) if go.is_set() else {"status": "running"}
    monkeypatch.setattr(lab.runner, "read_status", status)
    id_ = lab.deploy(who)
    lab.job(who, id_, lambda j: j["chains"][0]["steps"][0]["upid"])
    return id_, go


def paths(lab) -> list[str]:
    return [p.rpartition("/")[2] for _, _, p in lab.p.made()]


def test_rule_5_a_step_waits_for_the_same_person_and_goes_on_by_itself(lab, me, monkeypatch):
    id_, go = held(lab, me, monkeypatch)
    me.ask("DELETE", me.at(AT))  # signs out while the clone runs
    go.set()
    j = lab.job(me, id_, waits)
    step = j["chains"][0]["steps"][1]
    assert (j["status"], j["mine"], step["status"], step["detail"]) == ("running", True, "waiting", f"Waits until {ADMIN} signs in to Proxmox")
    example = json.loads(Path(__file__).with_name("personpve.changes.example.json").read_text())["job_waiting"]["data"]
    assert set(j) == set(example) and set(step) == set(example["chains"][0]["steps"][1]) and step["status"] == example["chains"][0]["steps"][1]["status"]
    assert "waiting" not in (Path(lab.settings.state_dir) / "jobs.json").read_text()  # an API from before does not know the word
    other = lab.person(OTHER, 2)
    other.sign_in()
    time.sleep(0.1)
    j = lab.job(other, id_, lambda j: True)
    assert waits(j) and not j["mine"] and paths(lab) == ["clone"]
    me.sign_in()
    j = lab.job(me, id_)
    assert j["status"] == "ok" and paths(lab) == ["clone", "config", "start"] and {c[0] for c in lab.p.made()} == {f"{ADMIN}@entra"}
    assert "groups" not in j and "oid" not in j


def test_rule_5_a_sign_out_of_overvisor_drops_it_for_a_job_too(lab, me, monkeypatch):
    id_, go = held(lab, me, monkeypatch)
    me.ask("GET", "/api/v1/sign-out")
    go.set()
    assert waits(lab.job(me, id_, waits)) and paths(lab) == ["clone"]


def test_rule_5_a_401_in_the_middle_makes_the_step_wait(lab, me, monkeypatch):
    id_, go = held(lab, me, monkeypatch)
    lab.p.disabled.add(f"{ADMIN}@entra")
    go.set()
    lab.job(me, id_, waits)
    lab.p.disabled.clear()
    me.sign_in()
    assert lab.job(me, id_)["status"] == "ok" and paths(lab) == ["clone", "config", "start"]
    configs = [x for x in lab.lines() if x["route"].endswith("#configure") and x["phase"] == "result"]
    assert [x["result"]["status"] for x in configs][0] == 409 and len(configs) == 2  # each try has its own line


def test_rule_5_after_the_hour_it_fails(lab, me, monkeypatch):
    assert prov.SIGN_IN_WITHIN == 3600
    monkeypatch.setattr(prov, "SIGN_IN_WITHIN", 0.05)
    id_, go = held(lab, me, monkeypatch)
    me.ask("DELETE", me.at(AT))
    go.set()
    j = lab.job(me, id_)
    assert j["status"] == "failed" and [s["status"] for s in j["chains"][0]["steps"]] == ["ok", "failed", "skipped"]
    assert j["chains"][0]["steps"][1]["detail"] == f"{ADMIN} did not sign in to Proxmox within an hour, so this step was not sent"
    me.sign_in()
    time.sleep(0.05)
    assert paths(lab) == ["clone"]


def test_rule_5_stop_works_while_it_waits_and_needs_no_sign_in(lab, me, monkeypatch):
    id_, go = held(lab, me, monkeypatch)
    me.ask("DELETE", me.at(AT))
    go.set()
    lab.job(me, id_, waits)
    r = me.ask("POST", f"/api/v1/imports/{id_}/stop")
    assert r.status_code == 200, r.text
    j = lab.job(me, id_)
    assert j["status"] == "stopped" and [s["status"] for s in j["chains"][0]["steps"]] == ["ok", "skipped", "skipped"]
    me.sign_in()
    time.sleep(0.05)
    assert paths(lab) == ["clone"]
    r = me.ask("POST", f"/api/v1/imports/{id_}/stop")
    assert r.status_code == 404  # a deploy that does not wait is not stopped here


def test_rule_5_other_groups_at_the_new_sign_in_fail_the_step(lab, me, monkeypatch):
    id_, go = held(lab, me, monkeypatch)
    me.ask("DELETE", me.at(AT))
    go.set()
    lab.job(me, id_, waits)
    me.claims["groups"] = [lab.settings.admin_group, "00000000-0000-4000-8000-0000000000aa"]
    me.sign_in()
    j = lab.job(me, id_)
    assert j["status"] == "failed" and j["chains"][0]["steps"][1]["detail"] == personpve.CHANGED and paths(lab) == ["clone"]


def test_rule_5_a_restart_ends_a_waiting_job_and_sends_nothing(lab, me, monkeypatch):
    id_, go = held(lab, me, monkeypatch)
    me.ask("DELETE", me.at(AT))
    go.set()
    lab.job(me, id_, waits)
    lab.opened.pop().__exit__(None, None, None)
    lab.start()
    j = lab.job(me, id_)
    assert j["status"] == "interrupted" and j["chains"][0]["steps"][1]["status"] == "interrupted"
    me.sign_in()
    time.sleep(0.05)
    assert paths(lab) == ["clone"]


def test_rule_9_a_job_keeps_the_ticket_alive_until_its_end_and_no_longer(lab, me, monkeypatch):
    id_, go = held(lab, me, monkeypatch)
    for _ in range(7):  # nobody asks anything for hours: Proxmox would end the ticket after two
        n = len(lab.p.asked(personpve.TICKET))
        lab.clock.t += 3601
        end = time.monotonic() + 5
        while len(lab.p.asked(personpve.TICKET)) == n and time.monotonic() < end:
            time.sleep(0.005)
    assert len(lab.p.asked(personpve.TICKET)) == 7
    lab.clock.t += 3601  # the 8 hours are over
    go.set()
    assert waits(lab.job(me, id_, waits)) and paths(lab) == ["clone"]


# ---- rule 6: consoles -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kind, at, base", [("qemu", "/api/v1/vms/node4/214", "/nodes/node4/qemu/214"), ("lxc", "/api/v1/cts/node2/950", "/nodes/node2/lxc/950")])
def test_rule_6_the_console_uses_the_same_account_and_outlives_the_sign_in(lab, me, vnc, kind, at, base):  # noqa: F811
    if kind == "lxc":
        lab.p.up.cluster.add_container(950, {"hostname": "ct950", "unprivileged": 1, "arch": "amd64", "ostype": "debian", "rootfs": "tank:subvol-950-disk-0,size=8G", "digest": "ab" * 20})
    r = me.ask("POST", f"{at}/console")
    assert r.status_code == 200, r.text
    assert lab.p.made() == [(f"{ADMIN}@entra", "POST", f"{base}/vncproxy")]
    headers = {"Origin": ORIGIN, "Authorization": f"Bearer {lab.jwks.token(lab.clock.wall(), role='admin', **me.claims)}"}
    with lab.c.websocket_connect(f"{at}/console/ws?port={r.json()['port']}&ticket={r.json()['ticket']}", headers=headers, subprotocols=["binary"]) as ws:
        browser_handshake(ws)
        me.ask("DELETE", me.at(AT))
        ws.send_bytes(b"\x03\x00\x00\x00\x00\x00\x00\x40\x00\x30")
        assert ws.receive_bytes()
    sent, = [c["additional_headers"] for c in vnc["calls"]]
    assert set(sent) == {"Cookie"} and unquote(sent["Cookie"]).startswith(f"PVEAuthCookie=PVE:{ADMIN}@entra:")
    # a websocket after the sign-out is not opened, and nothing says why but the access log
    n = len(lab.lines())
    with pytest.raises(Exception):
        with lab.c.websocket_connect(f"{at}/console/ws?port=5901&ticket={'x' * 43}", headers=headers):
            pass
    assert len(vnc["calls"]) == 1 and len(lab.lines()) == n


# ---- rule 7: what people see ----------------------------------------------------------------------------------------

def test_rule_7_the_audit_has_the_account_and_lists_show_the_task_once(lab, me):
    upid = me.ask("POST", POWER, json={"action": "shutdown"}).json()["upid"]
    assert upid.split(":")[7] == f"{ADMIN}@entra"
    assert [(x["phase"], x["user"], x["pve_user"]) for x in lab.lines() if x["route"].endswith("/power")] == [("attempt", ADMIN, f"{ADMIN}@entra"), ("result", ADMIN, f"{ADMIN}@entra")]
    row, = [t for t in me.ask("GET", "/api/v1/tasks").json()["data"] if t["upid"] == upid]
    assert (row["overvisor"], row["by"]) == (True, ADMIN)
    rows = [x for x in me.ask("GET", "/api/v1/activity").json()["data"] if x.get("upid") == upid]
    assert [(x["source"], x["user"]) for x in rows] == [("overvisor", ADMIN)]


def test_rule_7_a_task_begun_in_proxmox_itself_is_that_persons(lab, me):
    upid = lab.p.up.cluster.new_task("node4", "qmstart", 214, user=f"{OTHER}@entra")
    row, = [t for t in me.ask("GET", "/api/v1/tasks").json()["data"] if t["upid"] == upid]
    assert (row["overvisor"], row["by"]) == (False, OTHER)


def test_a_task_is_stopped_with_the_persons_own_account(lab, me):
    mine = me.ask("POST", POWER, json={"action": "shutdown"}).json()["upid"]
    foreign = lab.p.up.cluster.new_task("node4", "qmstart", 214, user=f"{OTHER}@entra")
    assert me.ask("DELETE", f"/api/v1/tasks/node4/{foreign}").json()["error"] == "forbidden"
    assert me.ask("DELETE", f"/api/v1/tasks/node4/{mine}").status_code == 200
    assert lab.p.made()[-1] == (f"{ADMIN}@entra", "DELETE", f"/nodes/node4/tasks/{mine}")


# ---- rule 8: one account, one person --------------------------------------------------------------------------------

def test_rule_8_an_account_stays_with_the_first_person_also_after_a_restart(lab, me):
    me.ask("DELETE", me.at(AT))
    lab.start()
    twin = lab.person(ADMIN, 7)
    n = len(lab.p.asked(personpve.LOGIN))
    twin.end(twin.begin())
    assert not twin.state()["signed_in"] and personpve.OWNED in twin.state()["problem"] and len(lab.p.asked(personpve.LOGIN)) == n
    assert me.sign_in()["as"] == f"{ADMIN}@entra"
    kept = json.loads((Path(lab.settings.state_dir) / "pve-accounts.json").read_text())
    assert kept == {AT: {f"{ADMIN}@entra": [lab.signins.issuer, me.claims["oid"]]}}


@pytest.mark.parametrize("text", ["", "[]", "{", '{"acme-lab": 5}', '{"acme-lab": {"a@entra": "x"}}', '{"acme-lab": {"a@entra": ["x"]}}'])
def test_rule_8_a_list_that_cannot_be_read_refuses_everybody(lab, me, text):
    me.ask("DELETE", me.at(AT))
    f = Path(lab.settings.state_dir) / "pve-accounts.json"
    f.write_text(text)
    for p in (me, lab.person(OTHER, 2)):
        p.end(p.begin())
        assert not p.state()["signed_in"] and "could not look up" in p.state()["problem"]
    assert f.read_text() == text


def test_rule_8_a_list_that_cannot_be_written_refuses_too(lab, monkeypatch):
    from app.state import StateError, StateStore

    def no(self, accounts):
        raise StateError("full")
    monkeypatch.setattr(StateStore, "save_pve_accounts", no)
    p = lab.person()
    p.end(p.begin())
    assert not p.state()["signed_in"] and not lab.signins._tickets


# ---- two people, an upload, and the secrets -------------------------------------------------------------------------

def test_two_people_at_the_same_time_never_share_an_account(lab, me):
    other = lab.person(OTHER, 2)
    other.sign_in()

    def one(i):
        who = (me, other)[i % 2]
        return who, who.ask("PUT", "/api/v1/vms/node4/214/options", json={"description": f"by {who.name}"}).status_code
    with ThreadPoolExecutor(8) as pool:
        assert {s for _, s in pool.map(one, range(24))} == {200}
    puts = [(who, form["description"]) for who, method, path, form in lab.p.changes if method == "PUT"]
    assert len(puts) == 24 and all(who == f"{text.removeprefix('by ')}@entra" for who, text in puts)
    assert all(x["pve_user"] == f"{x['user']}@entra" for x in lab.lines() if x["route"].endswith("/options"))


def test_a_sign_out_during_an_upload(lab, me):
    """It was let in at its start, so it ends; the next one is asked first."""
    lab.p.before = lambda path: lab.signins._tickets.clear()
    r = me.ask("POST", UPLOAD, content=b"x" * 5000, headers={"Content-Type": "application/octet-stream"})
    assert r.status_code == 202 and lab.p.made()[0][:2] == (f"{ADMIN}@entra", "POST")
    assert me.ask("POST", UPLOAD, content=b"x").json()["code"] == "pve_signin"


def test_rule_10_no_secret_in_any_answer_log_or_audit_line(lab, me, caplog, capfd, monkeypatch, vnc):  # noqa: F811
    caplog.set_level(logging.DEBUG)
    out = [me.ask("POST", POWER, json={"action": "shutdown"}), me.ask("POST", UPLOAD, content=b"x" * 5000)]
    t = me.ask("POST", "/api/v1/vms/node4/214/console")
    headers = {"Origin": ORIGIN, "Authorization": f"Bearer {lab.jwks.token(lab.clock.wall(), role='admin', **me.claims)}"}
    with lab.c.websocket_connect(f"/api/v1/vms/node4/214/console/ws?port={t.json()['port']}&ticket={t.json()['ticket']}", headers=headers, subprotocols=["binary"]) as ws:
        browser_handshake(ws)
    lab.p.deny["/nodes/node4/qemu/214/status/shutdown"] = "no " + next(iter(lab.signins._tickets.values())).value
    out.append(me.ask("POST", POWER, json={"action": "shutdown"}))
    lab.p.up.hook = lambda r: (_ for _ in ()).throw(httpx.ReadTimeout("slow")) if r.method == "POST" else None
    out.append(me.ask("POST", POWER, json={"action": "stop", "confirm": "x"}))
    lab.p.up.hook = None
    id_, go = held(lab, me, monkeypatch)
    lab.p.disabled.add(f"{ADMIN}@entra")
    go.set()
    lab.job(me, id_, waits)
    out += [me.ask("GET", x) for x in ("/api/v1/jobs", "/api/v1/tasks", "/api/v1/activity", "/api/v1/audit", me.at(AT))] + [t]
    files = "".join(f.read_text() for d in (lab.audit, Path(lab.settings.state_dir)) for f in d.iterdir())
    said = capfd.readouterr()
    everything = "\n".join([*(r.text + str(r.headers) for r in out), files, caplog.text, said.out, said.err])
    for secret in {*lab.p.secrets, *(quote(s, safe="") for s in lab.p.secrets), OPS_SECRET, SECRET, VNC_TICKET}:
        assert secret not in everything
