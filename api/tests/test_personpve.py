# SPDX-License-Identifier: AGPL-3.0-or-later
"""Each person's own sign-in to Proxmox (app/personpve.py), against a fake Proxmox: the state of a sign-in is a file on one node, a code works once, a disabled user gets 401
for everything, a ticket lasts two hours and gets its owner a new one, and a change with a ticket needs the CSRF header."""
from __future__ import annotations

import asyncio
import itertools
import json
import logging
import re
from dataclasses import replace
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit

import certifi
import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app import personpve
from app.clusters import ClusterEntry, parse_registry
from app.config import ConfigError
from app.main import create_app
from tests import entra
from tests.conftest import APP_IP, OPS_SECRET, OPS_TOKEN_ID, ORIGIN, SECRET, WRITE_HEADERS, Clock

HOSTS = {"acme-lab": ("10.20.0.21", "10.20.0.22"), "lab2": ("10.20.0.31", "10.20.0.32")}
ALL = {"/": 1, "/vms": 1, "/storage": 1, "/nodes": 1, "/sdn": 1}
EVERY = sorted({p for a in personpve.AREAS for p in a[2]})
ADMIN = "admin@acme.example"
CB = "/api/v1/pve-signin/callback"


class FakePve:
    def __init__(self, cid: str, clock: Clock):
        self.cid, self.clock, self.n = cid, clock, itertools.count(1)
        self.states: dict[str, set[str]] = {h: set() for h in HOSTS[cid]}  # a file on each node
        self.codes: dict[str, str] = {}  # what the provider would say to a code: the user name
        self.tickets: dict[str, tuple[str, str, float]] = {}
        self.disabled: set[str] = set()
        self.perms: dict[str, dict] = {p: dict.fromkeys(EVERY, 1) for p in ALL}
        self.entries = ["/", "/vms"]  # the paths of Proxmox's list of rights
        self.resources = [{"type": "qemu", "vmid": 104, "node": "node1"}, {"type": "lxc", "vmid": 105, "node": "node1"}, {"type": "storage", "storage": "nas", "node": "node1"}]
        self.own: dict | None = {"/": {"Sys.Modify": 1}, "/sdn": {"SDN.Allocate": 1}}  # what Overvisor's own token may do; None: it was deleted
        self.calls: list[tuple[str, str, str, dict, httpx.Headers]] = []
        self.broken: dict[tuple[str, str], object] = {}  # (host or "", path) -> httpx.Response | exception | seconds
        self.auth = f"https://login.microsoftonline.com/{entra.TENANT}/oauth2/v2.0/authorize?client_id=x&state="
        self.secrets: set[str] = set()

    def issue(self, user: str) -> dict:
        n = next(self.n)
        ticket, csrf = f"PVE:{user}:{n:08X}::Sig+{self.cid}/{n}secretTicket==", f"{n:08X}:secretCsrf{self.cid}{n}"
        self.tickets[ticket] = user, csrf, self.clock.wall()
        self.secrets |= {ticket, csrf, f"{n}secretTicket", f"secretCsrf{self.cid}{n}"}
        return {"username": user, "ticket": ticket, "CSRFPreventionToken": csrf, "cap": {}}

    def owner(self, ticket: str) -> str | None:
        user, _, at = self.tickets.get(ticket, ("", "", -1e9))
        return user if user and user not in self.disabled and self.clock.wall() < at + 7200 else None

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path.removeprefix("/api2/json")
        form = dict(parse_qsl(request.content.decode()))
        self.calls.append((request.method, host, path, form, request.headers))
        how = self.broken.get((host, path), self.broken.get(("", path)))
        if isinstance(how, (int, float)):
            await asyncio.sleep(how)
        elif callable(how):
            how = await how(request)
        if isinstance(how, Exception):
            raise how
        if isinstance(how, httpx.Response):
            return how

        def no(status=401, text="authentication failure"):
            return httpx.Response(status, json={"data": None}, extensions={"reason_phrase": text.encode()})

        def ok(data):
            return httpx.Response(200, json={"data": data}, headers={"Set-Cookie": "PVEAuthCookie=leftover; path=/"})
        if path == "/cluster/status":
            return ok([{"type": "cluster", "name": self.cid, "cluster-id": self.cid}, {"type": "node", "name": "node1", "online": 1}])
        if path == "/cluster/resources":
            return ok(self.resources)
        if path == "/access/acl" and "authorization" in request.headers:
            return httpx.Response(200, json={"data": [{"path": p, "roleid": "PVEAdmin", "type": "group", "ugid": "x-entra", "propagate": 1} for p in self.entries]})
        if path == "/access/permissions" and request.headers.get("authorization") == f"PVEAPIToken={OPS_TOKEN_ID}={OPS_SECRET}":  # Overvisor's own token asks about itself
            assert dict(request.url.params) in ({"path": "/"}, {"path": "/sdn"})
            at = request.url.params["path"]
            return httpx.Response(200, json={"data": {at: self.own[at]}}) if self.own is not None else no(text="no such token 'console' for user 'overvisor-ops@pve'")
        if not path.startswith("/access/"):  # what the rest of the API reads, with the read token
            return ok([])
        assert "authorization" not in request.headers, "a shared token was used"
        if path == "/access/openid/auth-url":
            assert form == {"realm": "entra", "redirect-url": ORIGIN + CB}
            state = f"secretState{self.cid}{next(self.n)}:entra"
            self.states[host].add(state)
            self.secrets.add(state)
            return ok(self.auth + state.replace(":", "%3A"))
        if path == "/access/openid/login":
            if form["state"] not in self.states[host]:
                return no()
            self.states[host].remove(form["state"])
            name = self.codes.pop(form["code"], None)
            return ok(self.issue(f"{name}@entra")) if name and f"{name}@entra" not in self.disabled else no()
        if path == "/access/ticket":
            return ok(self.issue(form["username"])) if self.owner(form["password"]) == form["username"] else no()
        cookie = unquote(request.headers.get("cookie", "").removeprefix("PVEAuthCookie="))
        if self.owner(cookie) is None:
            return no(text="permission denied - invalid PVE ticket")
        if request.method != "GET" and request.headers.get("csrfpreventiontoken") != self.tickets[cookie][1]:
            return no(text="Permission denied - invalid csrf token")
        assert (request.method, path) == ("GET", "/access/permissions")
        if (at := request.url.params.get("path")) is None:  # as the real one: a path where nothing is allowed is left out
            return ok({p: given for p, given in self.perms.items() if given})
        up = at
        while up not in self.perms and up != "/":
            up = up.rpartition("/")[0] or "/"
        return ok({at: {x: v for x, v in self.perms.get(up, {}).items() if v or up == at}})

    def asked(self, path: str) -> list[tuple]:
        return [c for c in self.calls if c[2] == path]


class Person:
    """One browser."""

    def __init__(self, lab: "Lab", name: str, n: int, role: str = "admin", **claims):
        self.lab, self.name = lab, name
        self.claims = {"oid": f"00000000-0000-4000-8000-0000000001{n:02d}", "preferred_username": name, **claims}
        self.role = role

    def ask(self, method: str, path: str, headers: dict | None = None, **kw) -> httpx.Response:
        token = self.lab.jwks.token(self.lab.clock.wall(), role=self.role, **self.claims)
        return self.lab.c.request(method, path, headers={"Authorization": f"Bearer {token}", **(WRITE_HEADERS if method != "GET" else {}), **(headers or {})}, follow_redirects=False, **kw)

    def at(self, cid: str) -> str:
        return f"/api/v1/clusters/{cid}/pve-signin"

    def state(self, cid: str = "acme-lab") -> dict:
        r = self.ask("GET", self.at(cid))
        assert r.status_code == 200, r.text
        assert set(r.json()) == {"data", "fetched_at", "stale"}
        return r.json()["data"]

    def begin(self, cid: str = "acme-lab", back: object = "/c/acme-lab/network") -> str:
        r = self.ask("POST", self.at(cid), json={"back": back})
        assert r.status_code == 200, r.text
        return parse_qs(urlsplit(r.json()["go"]).query)["state"][0]

    def end(self, state: str, name: str | None = None, cid: str = "acme-lab") -> str:
        code = f"secretCode{next(self.lab.n)}"
        self.lab.pve[cid].codes[code] = name or self.name
        self.lab.pve[cid].secrets.add(code)
        r = self.ask("GET", CB, params={"code": code, "state": state})
        assert r.status_code == 303, r.text
        return r.headers["location"]

    def sign_in(self, cid: str = "acme-lab") -> dict:
        assert self.end(self.begin(cid, f"/c/{cid}"), cid=cid) == f"/c/{cid}"
        got = self.state(cid)
        assert got["signed_in"] and got["problem"] is None, got
        return got


class Lab:
    def __init__(self, settings, jwks, tmp_path, router):
        self.settings, self.jwks, self.clock, self.n, self.audit = settings, jwks, Clock(), itertools.count(1), Path(settings.audit_dir)
        self.token = tmp_path / "read"
        self.token.write_text(SECRET)
        self.pve = {cid: FakePve(cid, self.clock) for cid in HOSTS}
        self.routes = {cid: router.route(host__in=HOSTS[cid]).mock(side_effect=self.pve[cid]) for cid in HOSTS}
        self.opened: list[TestClient] = []

    def entry(self, cid: str, **more) -> ClusterEntry:
        return ClusterEntry(**{"id": cid, "name": cid, "site": "", "endpoints": tuple(f"https://{h}:8006" for h in HOSTS[cid]), "ca": certifi.where(), "read_token_id": "overvisor@pve!console",
                               "read_token_file": str(self.token), "person_signin": "entra", **more})

    def open(self, *entries: ClusterEntry) -> TestClient:
        """Also a restart: the memory is empty."""
        app = create_app(replace(self.settings, balance_sample_seconds=0), jwks_fetch=self.jwks.fetch, clock=self.clock, wall=self.clock.wall,
                         clusters=list(entries) or [self.entry(c) for c in HOSTS])
        self.c = TestClient(app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000")
        self.c.__enter__()
        self.opened.append(self.c)
        self.signins = app.state.signins
        return self.c

    def person(self, name: str = ADMIN, n: int = 1, **kw) -> Person:
        return Person(self, name, n, **kw)

    def lines(self) -> list[dict]:
        return [json.loads(x) for f in self.audit.glob("*.jsonl") for x in f.read_text().splitlines()]


@pytest.fixture
def lab(settings, jwks, tmp_path):
    with respx.mock(assert_all_called=False) as router:
        x = Lab(settings, jwks, tmp_path, router)
        x.open()
        yield x
        for c in x.opened:
            c.__exit__(None, None, None)


# ---- the setting ----------------------------------------------------------------------------------------------------

def registry(**more) -> str:
    return json.dumps([{"id": "acme-lab", "endpoints": ["https://10.20.0.21:8006"], "ca": "/x/ca.pem", "read_token_id": "overvisor@pve!console", "read_token_file": "/x/token", **more}])


def test_the_setting_is_a_realm_and_1_to_12_hours():
    assert (parse_registry(registry())[0].person_signin, parse_registry(registry(person_signin="entra"))[0].person_signin_hours) == (None, 8)
    assert parse_registry(registry(person_signin="entra", person_signin_hours=12))[0].person_signin_hours == 12
    for bad in ({"person_signin": x} for x in ("", "a", "pam", "pve", "en tra", "entra\n", "a/b", "x" * 33, True, None, 5)):
        with pytest.raises(ConfigError, match="person_signin must"):
            parse_registry(registry(**bad))
    for hours in (0, 13, "8", True, 1.5, None):
        with pytest.raises(ConfigError, match="person_signin_hours must"):
            parse_registry(registry(person_signin="entra", person_signin_hours=hours))
    with pytest.raises(ConfigError, match="needs person_signin"):
        parse_registry(registry(person_signin_hours=8))


def test_without_the_setting_every_route_says_off_and_nothing_is_asked(lab):
    lab.open(lab.entry("acme-lab", person_signin=None))
    p = lab.person()
    assert p.state() == {"mode": "off", "realm": None, "signed_in": False, "as": None, "since": None, "until": None, "problem": None, "rights": None, "changes": None}
    for method in ("POST", "DELETE"):
        r = p.ask(method, p.at("acme-lab"), json={})
        assert (r.status_code, r.json()["error"]) == (409, "off")
    assert "sign_out" not in p.ask("GET", "/api/v1/me").json()
    assert not [c for c in lab.pve["acme-lab"].calls if c[2].startswith("/access")] and not lab.lines()


# ---- the way there and back -----------------------------------------------------------------------------------------

def test_a_sign_in_from_begin_to_rights(lab):
    p = lab.person(role="viewer")  # any role on the cluster
    assert p.state()["signed_in"] is False
    assert not [c for c in lab.pve["acme-lab"].calls if c[2].startswith("/access")]  # nothing is asked without the person's own ticket
    go = p.ask("POST", p.at("acme-lab"), json={"back": "/c/acme-lab/network?tab=sdn#x"}).json()["go"]
    assert go.startswith(lab.pve["acme-lab"].auth) and parse_qs(urlsplit(go).query)["login_hint"] == [ADMIN]
    assert p.end(parse_qs(urlsplit(go).query)["state"][0]) == "/c/acme-lab/network?tab=sdn#x"
    got, t0 = p.state(), lab.clock.wall()
    assert {k: got[k] for k in ("mode", "realm", "signed_in", "as", "since", "until", "problem")} == {
        "mode": "on", "realm": "entra", "signed_in": True, "as": f"{ADMIN}@entra", "since": t0, "until": t0 + 8 * 3600, "problem": None}
    assert {r["state"] for r in got["rights"]} == {"all"}


def test_the_example_for_the_page_has_the_form_of_the_real_answers(lab):
    example = json.loads(Path(__file__).with_name("personpve.example.json").read_text())
    lab.open(lab.entry("acme-lab", ops_token_id="a@pve!b", ops_token_file=str(lab.token), node_config=True, sdn_config=True))
    p = lab.person()
    out = p.ask("GET", p.at("acme-lab")).json()
    assert out["data"] == example["not_signed_in"]["data"] and set(out) == set(example["off"])
    assert p.sign_in()["rights"] == example["signed_in_all"]["data"]["rights"]
    lab.pve["acme-lab"].perms = {}
    assert p.state()["rights"] == example["signed_in_none"]["data"]["rights"]
    lab.pve["acme-lab"].broken["", personpve.PERMISSIONS] = httpx.ReadTimeout("slow")
    assert p.state()["problem"] == example["problem_rights"]["data"]["problem"]
    p.ask("DELETE", p.at("acme-lab"))
    lab.pve["acme-lab"].disabled.add(f"{ADMIN}@entra")
    p.end(p.begin())
    assert p.state() == example["problem_sign_in"]["data"]
    for x in example.values():
        assert "go" in x or set(x["data"]) == set(out["data"])


def test_rule_1_only_overvisors_own_provider(lab):
    p, pve = lab.person(), lab.pve["acme-lab"]
    host, tenant = "login.microsoftonline.com", entra.TENANT
    for bad in (f"http://{host}/{tenant}/a?state=", f"https://x@{host}/{tenant}/a?state=", f"https://{host}.evil.example/{tenant}/a?state=", f"https://{host}:444/{tenant}/a?state=",
                f"https://evil.example/{tenant}/a?state=", f"//{host}/{tenant}/a?state=", f"https://{host}\\@evil.example/{tenant}/?state=", f"https://{host}/{entra.OTHER}/a?state=", "javascript:1?state="):
        pve.auth = bad
        r = p.ask("POST", p.at("acme-lab"), json={})
        assert (r.status_code, r.json()["detail"]) == (502, "The realm entra of acme-lab uses another sign-in provider than Overvisor"), bad
        assert "go" not in r.json()
    pve.auth = f"https://{host}/{tenant}/a?x="  # no state
    assert p.ask("POST", p.at("acme-lab"), json={}).status_code == 502
    assert not lab.signins._begun


BAD_BACK = ["//evil.example", "/\\evil.example", "https://evil.example", "https:evil.example", "/c/acme-lab//evil.example", "/c/acme-lab/\\evil", "/c/acme-lab/%5cevil", "/c/acme-lab/%2f%2fevil", "/%2f/evil.example",
            "/c/acme-lab/..", "/c/acme-lab/../../api/v1/sign-out", "/c/acme-lab/%2e%2e/%2E%2e/api/v1/sign-out", "/c/acme-lab/.%2e/x", "/c/acme-lab/./x", "/c/acme-lab2", "/c/lab2", "/c/acme-lab.evil", "/", "", "c/acme-lab",
            " /c/acme-lab", "/c/acme-lab/ x", "/c/acme-lab/%0d%0aSet-Cookie:x", "/c/acme-lab/%00", "/c/acme-lab/é", "javascript:alert(1)", "/c/acme-lab/" + "x" * 1100, None, 5, ["/c/acme-lab/x"], {"a": 1}, "/c/acme-lab/\t", "/c/acme-lab\n"]


def test_rule_2_the_way_back_is_a_page_of_this_cluster(lab):
    for bad in BAD_BACK:
        assert personpve.safe_back(bad, "acme-lab") == "/c/acme-lab", bad
    for good in ("/c/acme-lab", "/c/acme-lab/", "/c/acme-lab/vms/node1/200?tab=a%20b#c", "/c/acme-lab?x=1.."):
        assert personpve.safe_back(good, "acme-lab") == good
    p = lab.person()
    for bad in BAD_BACK[:3] + [None, 5]:
        lab.clock.t += 61
        assert p.end(p.begin(back=bad)) == "/c/acme-lab"
    r = p.ask("GET", CB, params={"state": p.begin(), "code": "x", "back": "https://evil.example", "rd": "//evil.example"})
    assert r.headers["location"] == "/c/acme-lab/network"


def test_rule_2_a_state_works_once_within_five_minutes_and_only_known_ones(lab):
    p, pve = lab.person(), lab.pve["acme-lab"]
    state = p.begin()
    assert p.end(state) == "/c/acme-lab/network" and p.state()["signed_in"]
    logins = len(pve.asked(personpve.LOGIN))
    assert p.end(state) == "/"  # twice
    late = p.begin()
    lab.clock.t += 300
    assert p.end(late) == "/c/acme-lab/network" and "five minutes" in p.state()["problem"]
    for query in ({}, {"state": "nonsense", "code": "x"}, {"code": "x"}, {"state": "x" * 5000}, {"state": "\r\n", "code": "x"}):
        r = p.ask("GET", CB, params=query)
        assert (r.status_code, r.headers["location"]) == (303, "/")
    twice = p.begin()
    assert p.ask("GET", f"{CB}?state={twice}&state={twice}&code=x").headers["location"] == "/"
    refused = p.begin()  # the provider came back with an error
    assert p.ask("GET", CB, params={"state": refused, "error": "access_denied", "error_description": "<b>"}).headers["location"] == "/c/acme-lab/network"
    assert "did not finish" in p.state()["problem"] and "<b>" not in p.state()["problem"]
    assert len(pve.asked(personpve.LOGIN)) == logins


def test_rule_2_it_ends_on_the_node_that_began_it(lab):
    p, pve = lab.person(), lab.pve["acme-lab"]
    first, second = HOSTS["acme-lab"]
    pve.broken[first, personpve.AUTH_URL] = httpx.ConnectError("refused")
    state = p.begin()
    pve.broken.clear()
    assert p.end(state) == "/c/acme-lab/network" and p.state()["signed_in"]
    assert [c[1] for c in pve.asked(personpve.LOGIN)] == [second]
    # and never on another one when that node is away: the code is sent once
    lab.clock.t += 61
    state = p.begin()
    host = pve.asked(personpve.AUTH_URL)[-1][1]
    pve.broken[host, personpve.LOGIN] = httpx.ReadTimeout("slow")
    p.end(state)
    assert [c[1] for c in pve.asked(personpve.LOGIN)] == [second, host]
    assert lab.lines()[-1]["result"] == {"status": 504, "error": "sent, no answer"}


def test_rule_2_five_a_person_and_two_hundred_in_all(lab, monkeypatch):
    p, other = lab.person(), lab.person("eve@acme.example", 2)
    theirs = other.begin()
    states = [p.begin() for _ in range(6)]
    assert p.end(states[0]) == "/" and p.end(states[1]) == "/c/acme-lab/network"
    monkeypatch.setattr(personpve, "BEGUN_ALL", len(lab.signins._begun))
    r = lab.person("bob@acme.example", 3).ask("POST", p.at("acme-lab"), json={})
    assert (r.status_code, r.json()["error"]) == (503, "too_many_signins")
    assert other.end(theirs) == "/c/acme-lab/network"


def test_rule_2_another_persons_callback(lab):
    """A link with somebody else's state, whoever sends it to whom: nothing is asked of Proxmox and nobody is signed in."""
    a, b = lab.person(), lab.person("eve@acme.example", 2)
    state = a.begin()
    assert b.end(state) == "/"
    assert not lab.pve["acme-lab"].asked(personpve.LOGIN) and not lab.lines()
    assert not a.state()["signed_in"] and not b.state()["signed_in"]
    assert a.end(state) == "/"  # it was seen elsewhere, so it is worth nothing now


def test_rule_3_another_name_in_the_answer(lab, caplog):
    p = lab.person()
    logging.getLogger("overvisor.pve").addHandler(caplog.handler)
    try:
        for name in ("eve@acme.example", "Admin@acme.example", ADMIN + " ", "", f"{ADMIN}@entra"):
            assert p.end(p.begin(), name=name or "x") == "/c/acme-lab/network"
            got = p.state()
            assert not got["signed_in"] and "another account" in got["problem"], name
        assert not lab.signins._tickets
        assert "signed in another user" in caplog.text and lab.lines()[-1]["result"]["status"] == 403
    finally:
        logging.getLogger("overvisor.pve").removeHandler(caplog.handler)
    nameless = lab.person(n=4, preferred_username=...)
    assert nameless.ask("POST", p.at("acme-lab"), json={}).json()["error"] == "no_user_name"


@pytest.mark.parametrize("change", [{"ticket": ""}, {"ticket": f"PVE:!tfa!{ADMIN}@entra:1::x"}, {"ticket": "PVE:eve@acme.example@entra:1::x"}, {"ticket": None}, {"CSRFPreventionToken": None}, {"ticket": f"PVE:{ADMIN}@entra:1::x\r\nX: y"}])
def test_rule_3_an_answer_without_a_whole_ticket(lab, change):
    p, pve = lab.person(), lab.pve["acme-lab"]
    state = p.begin()
    pve.broken["", personpve.LOGIN] = httpx.Response(200, json={"data": {**pve.issue(f"{ADMIN}@entra"), **change}})
    p.end(state)
    assert not lab.signins._tickets and "could not be used" in p.state()["problem"]


# ---- the ticket -----------------------------------------------------------------------------------------------------

def test_rule_4_no_secret_in_any_answer_log_audit_line_or_repr(lab, caplog, capfd):
    """Everything that comes out, on good ways and bad ones, searched for every ticket, CSRF token, code and state."""
    caplog.set_level(logging.DEBUG)
    names = ("overvisor.access", "overvisor.pve", "overvisor.audit", "overvisor.clusters")
    for n in names:
        logging.getLogger(n).addHandler(caplog.handler)
    p, pve, out = lab.person(), lab.pve["acme-lab"], []

    def keep(r):
        out.append(f"{r.text} {r.headers}")

    def reprs():
        s = lab.signins
        out.append(repr([s, vars(s), s._tickets, s._begun, s._problems, s._places, [(k, t, t.entry, t.lock) for k, t in s._tickets.items()], list(s._begun.values())]))
    try:
        p.sign_in()
        reprs()
        for path in ("", personpve.PERMISSIONS):  # Proxmox says back what was sent
            async def echo(request):
                sent = request.content.decode() + unquote(request.content.decode()) + unquote(request.headers.get("cookie", "")) + request.headers.get("cookie", "")
                return httpx.Response(400, json={"message": sent + "\nPVE", "errors": {"code": sent}})
            for where in (personpve.LOGIN, personpve.TICKET, personpve.PERMISSIONS):
                pve.broken["", where] = echo
            state = p.begin()
            reprs()
            pve.codes["secretCodeEcho"] = ADMIN
            keep(p.ask("GET", CB, params={"code": "secretCodeEcho", "state": state}))
            keep(p.ask("GET", p.at("acme-lab")))
            pve.broken.clear()
            p.sign_in()
            lab.clock.t += 3700
            pve.broken["", personpve.TICKET] = httpx.ReadError("x")
            keep(p.ask("GET", p.at("acme-lab")))
            pve.broken["", personpve.TICKET] = echo
            lab.clock.t += 100
            keep(p.ask("GET", p.at("acme-lab")))
            pve.broken.clear()
            p.sign_in()
        for path in ("/api/v1/me", "/api/v1/audit", "/api/v1/clusters", "/api/v1/activity"):
            keep(p.ask("GET", path))
        keep(p.ask("DELETE", p.at("acme-lab")))
        keep(p.ask("GET", "/api/v1/sign-out"))
        reprs()
    finally:
        for n in names:
            logging.getLogger(n).removeHandler(caplog.handler)
    text = "\n".join(out) + caplog.text + "".join(str(vars(r)) for r in caplog.records) + "".join(capfd.readouterr()) + json.dumps(lab.lines())
    assert "pve-signin" in text and len(lab.lines()) > 8 and len(pve.secrets) > 20
    for secret in pve.secrets | {"secretCodeEcho", "secretTicket", "secretCsrf", "secretCode", "secretState"}:
        assert secret not in text, secret
    assert not [f for f in Path(lab.settings.state_dir).rglob("*") if f.is_file() and "secret" in f.read_text()]


def test_rule_5_what_drops_the_ticket(lab):
    p, pve = lab.person(), lab.pve["acme-lab"]

    def gone(problem: str | None) -> None:
        assert not lab.signins._tickets
        got = p.state()
        assert got["signed_in"] is False and got["rights"] is None and (problem in got["problem"] if problem else got["problem"] is None), got
        assert not lab.signins._tickets
    p.sign_in()
    assert p.ask("DELETE", p.at("acme-lab")).json()["data"]["signed_in"] is False
    gone(None)
    p.sign_in()
    r = p.ask("GET", "/api/v1/sign-out")
    assert (r.status_code, r.headers["location"]) == (302, "/oauth2/sign_out")
    gone(None)
    assert p.ask("GET", "/api/v1/me").json()["sign_out"] == "/api/v1/sign-out"  # so that the page signs out by the API
    p.sign_in()
    p.claims["groups"] = [entra.VIEW, entra.ADMIN, entra.OTHER]  # another group, the same role; at any request
    p.ask("GET", "/api/v1/site")
    gone("groups have changed")
    p.sign_in()
    p.claims["groups"] = [entra.VIEW]
    p.ask("GET", "/api/v1/site")
    gone("groups have changed")
    lab.clock.t += 61
    p.sign_in()
    pve.disabled.add(f"{ADMIN}@entra")
    assert "no longer accepts" in p.state()["problem"]
    gone("invalid PVE ticket")
    assert p.end(p.begin()) == "/c/acme-lab/network" and '"authentication failure"' in p.state()["problem"]
    pve.disabled.clear()
    p.sign_in()
    lab.signins._roles.entries["acme-lab"] = replace(lab.signins._roles.entries["acme-lab"], person_signin="other")
    lab.person("eve@acme.example", 2).ask("GET", "/api/v1/site")  # the cluster's settings: whoever asks
    assert not lab.signins._tickets


def test_rule_5_it_ends_after_the_hours_of_the_setting_however_often_it_is_renewed(lab):
    lab.open(lab.entry("acme-lab", person_signin_hours=3))
    p, pve = lab.person(), lab.pve["acme-lab"]
    until = p.sign_in()["until"]
    for _ in range(5):
        lab.clock.t += 2100
        assert p.state()["until"] == until
    assert len(pve.asked(personpve.TICKET)) == 2
    lab.clock.t += 299
    assert p.state()["signed_in"]
    lab.clock.t += 1
    assert not p.state()["signed_in"] and not lab.signins._tickets


def test_rule_5_a_failed_renewal(lab):
    p, pve = lab.person(), lab.pve["acme-lab"]
    p.sign_in()
    pve.broken["", personpve.TICKET] = httpx.ConnectError("away")
    lab.clock.t += 3600
    assert p.state()["signed_in"] and p.state()["rights"]
    asked = len(pve.asked(personpve.TICKET))
    assert p.state()["signed_in"] and len(pve.asked(personpve.TICKET)) == asked  # not at every request
    lab.clock.t += 3600
    got = p.state()
    assert not got["signed_in"] and "two hours" in got["problem"] and not lab.signins._tickets
    pve.broken.clear()
    p.sign_in()
    lab.clock.t += 3600
    pve.broken["", personpve.TICKET] = httpx.Response(200, json={"data": pve.issue("eve@acme.example@entra")})
    assert not p.state()["signed_in"]  # never another person's
    pve.broken.clear()
    p.sign_in()
    pve.disabled.add(f"{ADMIN}@entra")
    lab.clock.t += 3600
    assert "did not renew" in p.state()["problem"]


def test_rule_5_one_renewal_at_a_time_and_none_brings_a_dropped_ticket_back(lab):
    p, pve = lab.person(), lab.pve["acme-lab"]
    p.sign_in()
    who = _person(lab, p)
    lab.clock.t += 3600
    pve.broken["", personpve.TICKET] = 0.05

    async def many():
        return await asyncio.gather(*(lab.signins.ticket(who, "acme-lab") for _ in range(20)))
    got = lab.c.portal.call(many)
    assert len({t.value for t, _ in got}) == 1 and len(pve.asked(personpve.TICKET)) == 1
    lab.clock.t += 3600

    async def out_meanwhile():
        ask = asyncio.create_task(lab.signins.ticket(who, "acme-lab"))
        await asyncio.sleep(0.02)
        lab.signins.forget(who, route="/api/v1/sign-out", method="GET")
        return await ask
    assert lab.c.portal.call(out_meanwhile) == (None, "Sign in to Proxmox")
    assert not lab.signins._tickets


def _person(lab, p):
    from app.auth import Person as AuthPerson
    groups = frozenset({entra.VIEW, entra.ADMIN})
    return AuthPerson(oid=p.claims["oid"], user=p.name, name="", groups=groups, everywhere=("viewer", "admin"), token_user=p.name)


def test_rule_5_an_older_session_with_other_groups_neither_ends_nor_has_the_sign_in(lab):
    """Another browser can have an ID token from before the groups changed: it stays good for up to an hour."""
    p, now = lab.person(), int(lab.clock.wall())
    older = lab.person(iat=now - 1800, groups=[entra.ADMIN, entra.OTHER])
    state = p.begin()
    older.state()
    assert p.end(state) == "/c/acme-lab/network" and p.state()["signed_in"]
    assert older.state()["signed_in"] is False and p.state()["signed_in"]
    older.claims["iat"] = now + 1  # a newer one that says so ends it
    assert older.state()["signed_in"] is False and p.state()["signed_in"] is False


@pytest.mark.parametrize("how", ["sign-out", "delete", "groups"])
def test_rule_5_a_sign_out_while_proxmox_still_answers_the_sign_in(lab, how):
    p, pve = lab.person(), lab.pve["acme-lab"]
    state, who = p.begin(), _person(lab, p)
    pve.codes["secretCodeX"] = ADMIN
    pve.broken["", personpve.LOGIN] = 0.05

    async def both():
        end = asyncio.create_task(lab.signins.end(who, state, "secretCodeX"))
        await asyncio.sleep(0.02)
        if how == "groups":
            lab.signins.look(replace(who, groups=frozenset({entra.VIEW}), everywhere=("viewer",)))
        else:
            lab.signins.forget(who, cid="acme-lab" if how == "delete" else None, route="/x", method="GET")
        return await end
    assert lab.c.portal.call(both) == "/c/acme-lab/network"
    assert not lab.signins._tickets and not lab.signins._ending
    assert [x.get("result", {}).get("status") for x in lab.lines()] == [None, 409]


def test_rule_6_two_people_and_two_clusters_never_share(lab):
    a, b = lab.person(), lab.person("eve@acme.example", 2)
    sa, sb = a.begin(), b.begin()
    s2 = a.begin("lab2", "/c/lab2/x")
    assert (b.end(sb), a.end(s2, cid="lab2"), a.end(sa)) == ("/c/acme-lab/network", "/c/lab2/x", "/c/acme-lab/network")
    assert (a.state()["as"], b.state()["as"], a.state("lab2")["as"]) == (f"{ADMIN}@entra", "eve@acme.example@entra", f"{ADMIN}@entra")
    assert b.state("lab2")["signed_in"] is False
    for cid, pve in lab.pve.items():
        for method, host, path, form, headers in pve.asked(personpve.PERMISSIONS):
            assert "authorization" not in headers and unquote(headers["cookie"]).count("PVE:") == 1 and "leftover" not in headers["cookie"] and f"Sig+{cid}" in unquote(headers["cookie"])
    a.ask("DELETE", a.at("acme-lab"))
    assert not a.state()["signed_in"] and a.state("lab2")["signed_in"] and b.state()["signed_in"]
    a.ask("GET", "/api/v1/sign-out")
    assert not a.state("lab2")["signed_in"] and b.state()["signed_in"]


def test_rule_6_the_same_id_of_two_people_is_told_apart_by_the_issuer(lab):
    p = lab.person()
    p.sign_in()
    assert {k[0] for k in lab.signins._tickets} == {entra.ISSUER}


def test_a_state_that_is_already_known_from_another_cluster_is_refused(lab):
    """A cluster that gives out another one's state must not take over that sign-in."""
    p = lab.person()
    state = p.begin()
    lab.pve["lab2"].broken["", personpve.AUTH_URL] = httpx.Response(200, json={"data": lab.pve["lab2"].auth + state.replace(":", "%3A")})
    assert p.ask("POST", p.at("lab2"), json={}).status_code == 502
    assert p.end(state) == "/c/acme-lab/network" and not lab.pve["lab2"].asked(personpve.LOGIN)


def test_rule_7_the_audit_line_comes_before_the_call(lab):
    p, pve, seen = lab.person(), lab.pve["acme-lab"], []

    async def look(request):
        seen.extend(lab.lines())
    pve.broken["", personpve.LOGIN] = look
    p.sign_in()
    p.ask("DELETE", p.at("acme-lab"))
    assert [(x["phase"], x["route"], x["params"]) for x in seen] == [("attempt", CB, {"as": f"{ADMIN}@entra"})]
    assert [(x["method"], x["route"], x["phase"], x["cluster"], x["user"]) for x in lab.lines()] == [
        (m, r, phase, "acme-lab", ADMIN) for m, r in (("GET", CB), ("DELETE", "/api/v1/pve-signin")) for phase in ("attempt", "result")]
    p.sign_in()
    p.ask("GET", "/api/v1/sign-out")
    assert lab.lines()[-1]["route"] == "/api/v1/sign-out"


def test_rule_7_no_audit_line_no_sign_in_but_always_a_sign_out(lab):
    p, pve = lab.person(), lab.pve["acme-lab"]
    p.sign_in()
    state, logins = p.begin(), len(pve.asked(personpve.LOGIN))
    for f in lab.audit.glob("*"):
        f.unlink()
    lab.audit.rmdir()
    assert p.end(state) == "/c/acme-lab/network" and "audit log" in p.state()["problem"]
    assert len(pve.asked(personpve.LOGIN)) == logins
    assert p.ask("GET", "/api/v1/sign-out").status_code == 302 and not lab.signins._tickets


def test_rule_8_a_role_lost_on_the_way(lab):
    """As for a cluster that is not there: nothing is asked, nothing is written, nothing is said."""
    mine = [replace(lab.entry(c), access=personpve_access(c)) for c in HOSTS]
    lab.open(*mine)
    groups = {"acme-lab": entra.OTHER, "lab2": "00000000-0000-4000-8000-00000000ffff"}
    p = lab.person(groups=list(groups.values()))
    p.sign_in("lab2")
    state = p.begin()
    p.claims["groups"] = [groups["lab2"]]
    before = len(lab.lines()), len(lab.pve["acme-lab"].calls)
    r, unknown = (p.ask("GET", CB, params={"code": "x", "state": s}) for s in (state, "nobody-knows"))
    assert (r.status_code, r.text, dict(r.headers)) == (unknown.status_code, unknown.text, dict(unknown.headers)) and r.headers["location"] == "/"
    assert (len(lab.lines()), len(lab.pve["acme-lab"].calls)) == before
    for method in ("GET", "POST", "DELETE"):
        a, b = (p.ask(method, p.at(cid), json={}) for cid in ("acme-lab", "nowhere"))
        assert (a.status_code, a.text) == (b.status_code, b.text) == (404, '{"error":"not_found","detail":"unknown cluster"}')


def personpve_access(cid: str):
    from app.auth import Access
    return Access(frozenset({entra.OTHER if cid == "acme-lab" else "00000000-0000-4000-8000-00000000ffff"}), frozenset(), {})


def test_rule_8_groups_that_changed_on_the_way(lab):
    p = lab.person()
    state = p.begin()
    p.claims["groups"] = [entra.VIEW]
    assert p.end(state) == "/c/acme-lab/network" and "changed during the sign-in" in p.state()["problem"]
    assert not lab.pve["acme-lab"].asked(personpve.LOGIN)


def test_rule_9_a_cluster_that_hangs_delays_nobody_else(lab, monkeypatch):
    monkeypatch.setattr(personpve, "CALL_SECONDS", 0.3)
    a, b = lab.person(), lab.person("eve@acme.example", 2)
    a.sign_in(), b.sign_in(), a.sign_in("lab2")
    pve, pa, pb = lab.pve["acme-lab"], _person(lab, a), _person(lab, b)
    first = HOSTS["acme-lab"][0]
    pve.broken[first, personpve.PERMISSIONS] = 30

    async def run():
        loop = asyncio.get_running_loop()
        t0, slow = loop.time(), asyncio.create_task(lab.signins.rights(pa, "acme-lab"))
        await asyncio.sleep(0.02)
        quick = await lab.signins.rights(pa, "lab2")
        t1 = loop.time()
        await slow
        t2 = loop.time()
        return quick, t1 - t0, t2 - t0, await lab.signins.rights(pb, "acme-lab")
    quick, soon, all_, then = lab.c.portal.call(run)
    assert quick[1] and soon < 0.25 and all_ < 2
    assert then[1] and pve.asked(personpve.PERMISSIONS)[-1][1] != first  # the silent node is asked last for a while
    pve.broken["", personpve.PERMISSIONS] = httpx.ReadTimeout("slow")
    pve.broken.pop((first, personpve.PERMISSIONS))
    got = a.state()
    assert got["signed_in"] and got["rights"] is None and "did not answer" in got["problem"]


def test_rule_9_the_client_checks_the_clusters_certificate():
    source = Path(personpve.__file__).read_text()
    assert source.count("httpx.AsyncClient(") == 1 and "verify=self._tls" in source and "tls_context(entry.ca)" in source and "token_file" not in source


def test_a_restart_forgets_everything(lab):
    p = lab.person()
    p.sign_in()
    state = p.begin()
    lab.open()
    assert not p.state()["signed_in"] and p.end(state) == "/"
    assert p.sign_in()


def test_the_gate_of_the_two_that_change_something(lab):
    p = lab.person()
    p.sign_in()
    for method in ("POST", "DELETE"):
        assert p.ask(method, p.at("acme-lab"), headers={"X-Overvisor-Intent": "0"}, json={}).json()["error"] == "csrf"
        assert p.ask(method, p.at("acme-lab"), headers={"Origin": "https://evil.example"}, json={}).json()["error"] == "csrf"
    assert p.ask("POST", p.at("acme-lab"), json={"back": "/c/acme-lab", "more": 1}).status_code == 400
    assert p.state()["signed_in"]
    assert p.ask("POST", CB).status_code == 405 and p.ask("GET", "/api/v1/clusters/acme-lab/pve-signin/callback").status_code == 404


def test_what_proxmox_says_when_it_does_not_begin(lab):
    p, pve = lab.person(), lab.pve["acme-lab"]
    pve.broken["", personpve.AUTH_URL] = httpx.Response(500, json={"message": "realm 'entra' does not exist\n"})
    r = p.ask("POST", p.at("acme-lab"), json={})
    assert r.status_code == 502 and "realm 'entra' does not exist" in r.json()["detail"]
    pve.broken["", personpve.AUTH_URL] = httpx.ConnectError("x")
    assert p.ask("POST", p.at("acme-lab"), json={}).status_code == 503


# ---- rights ---------------------------------------------------------------------------------------------------------

def test_the_areas_are_those_of_the_script_for_the_ops_token():
    text = (Path(__file__).resolve().parents[2] / "scripts/Set-OvervisorOpsToken.ps1").read_text()
    block = text[text.index("$script:Roles = [ordered]@{"):text.index("# Only with -NodeConfig")]
    roles = {m[1]: set(re.findall(r"'([\w.]+)'", m[2])) for m in re.finditer(r"(Overvisor\w+)\s*= @\((.*?)\)", block, re.S)}
    here = {a[0]: set(a[2]) for a in personpve.AREAS}
    assert here["Cluster"] == roles["OvervisorCluster"] and here["ISO images and templates"] == roles["OvervisorIsoAdmin"]
    by_ops = set().union(*(here[a] for a in ("Guests", "Storage", "Networks of guests", "Mapped devices", "Nodes")))
    assert roles["OvervisorOps"] - by_ops == {"Pool.Audit"} and by_ops <= roles["OvervisorOps"]  # no path of the script's own is for pools


def test_rights_by_area(lab):
    e = lab.entry("acme-lab")

    def of(perms):
        return {(r["area"], r["path"]): (r["state"], r["missing"]) for r in personpve.rights(perms, e)}
    guests, disk = dict.fromkeys(personpve.AREAS[0][2], 1), dict.fromkeys(personpve.AREAS[1][2], 1)
    got = of({"/vms": {**guests, "VM.Clone": 0}, "/storage/local": {**disk, "Datastore.Allocate": 1}, "/storage/tank-vm": {"Datastore.Audit": 1}, "/": {"Sys.Audit": 0, "Sys.Console": 0, "Sys.Modify": 0},
              "/nodes/node1": {"Sys.Audit": 1}})
    assert got["Guests", "/vms"] == ("some", ["VM.Clone"])  # it does not hold for the guests below
    assert got["Storage", "/storage/local"] == ("all", []) and got["Storage", "/storage/tank-vm"][0] == "some"
    assert got["ISO images and templates", "/storage/local"] == ("all", []) and ("ISO images and templates", "/storage/tank-vm") not in got
    assert got["Cluster", "/"] == ("all", [])  # there it needs to hold on "/" only
    assert got["Nodes", "/nodes"][0] == "some" and len(got["Nodes", "/nodes"][1]) == 3
    assert got["Mapped devices", "/mapping"] == ("none", ["Mapping.Use"]) and got["Networks of guests", "/sdn/zones/localnetwork"][0] == "none"
    assert not {a for a, _ in got} & {"SDN", "Network of the nodes"}  # Overvisor changes neither there
    assert of({"/vms/200": guests})["Guests", "/vms"][0] == "some"
    # below the area: named with the path, once, and only what holds at the area's own path
    got = of({"/vms": {k: v for k, v in guests.items() if k != "VM.Clone"}, "/vms/200": {k: 0 for k in guests if k not in ("VM.Allocate", "VM.Clone")}})
    assert got["Guests", "/vms"] == ("some", ["VM.Clone", "VM.Allocate on /vms/200"])
    assert of({"/mapping": {"Mapping.Use": 1}, "/mapping/pci": {"Mapping.Use": 0}, "/mapping/pci/gpu": {"Mapping.Use": 0}})["Mapped devices", "/mapping"] == ("some", ["Mapping.Use on /mapping/pci"])
    six = {f"/mapping/pci/d{n}": {"Mapping.Audit": 1} for n in range(6)}
    assert of({"/mapping": {"Mapping.Use": 1}, **six})["Mapped devices", "/mapping"][1] == [f"Mapping.Use on {p}" for p in six]
    assert of({"/mapping": {"Mapping.Use": 1}, **six, "/mapping/pci/d6": {"x": 1}, "/mapping/pci/d7": {"x": 1}})["Mapped devices", "/mapping"][1][5:] == ["Mapping.Use on /mapping/pci/d5", "and 2 more"]


def test_the_rights_of_an_area_that_is_not_in_proxmoxs_list_are_asked_for(lab):
    p, pve = lab.person(), lab.pve["acme-lab"]
    p.sign_in()

    def of(area):
        return next((r["state"], r["missing"]) for r in p.state()["rights"] if r["area"] == area)
    pve.perms["/"] = {"Mapping.Use": 1}
    assert of("Mapped devices") == ("all", [])  # inherited
    pve.perms["/mapping"] = pve.perms["/sdn/zones/localnetwork"] = pve.perms["/vms"] = {}  # NoAccess
    assert of("Mapped devices") == ("none", ["Mapping.Use"]) and of("Networks of guests") == ("none", ["SDN.Use"]) and of("Guests")[0] == "none"

    async def slow_for_one_path(request):
        if "path" in request.url.params:
            raise httpx.ReadTimeout("slow")
    pve.broken["", personpve.PERMISSIONS] = slow_for_one_path
    got = p.state()
    assert got["signed_in"] and got["rights"] is None and "did not answer" in got["problem"]
