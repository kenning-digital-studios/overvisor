# SPDX-License-Identifier: AGPL-3.0-or-later
"""A fresh sign-in before risky changes (app/freshsignin.py), by the rules of docs/SECURITY.md, against a fake provider with real keys, as Entra and as any other OpenID Connect
provider. The provider looks at what a real one looks at: a code works once, with its PKCE proof, its return address and the client's secret."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import itertools
import json
import logging
import threading
from dataclasses import replace
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, unquote_plus, urlsplit

import httpx
import pytest

from fastapi.testclient import TestClient

from app import freshsignin
from app.config import load_settings, tls_context
from app.main import create_app
from app.pve import PveClient, PveUnreachable
from app.pve_ops import PveOpsClient
from tests import entra, pvemock
from tests.conftest import APP_IP, OPS_SECRET, ORIGIN, SECRET, WRITE_HEADERS

EXAMPLE = json.loads(Path(__file__).with_name("freshsignin.example.json").read_text())
ROUTE, CB = "/api/v1/fresh-signin", "/api/v1/fresh-signin/callback"
RISKY, PLAIN = "/api/v1/vms/node4/214/snapshots/before", "/api/v1/vms/node4/214/power"
OIDC = "https://id.acme.example/realms/home"
CLIENT_SECRET = "s3cret+of/the=app~and.more"
BACK = "/c/acme-lab/signed-in"
SAYS = {k: v["problem"] for k, v in EXAMPLE["callback"]["failures"].items()}


class Provider:
    def __init__(self, kind: str, clock, router):
        self.kind, self.clock, self.n = kind, clock, itertools.count(1)
        self.codes: dict[str, dict] = {}
        self.claims: dict = {}  # what the next ID token says otherwise; `...` leaves a claim out
        self.key, self.broken, self.asked = entra.KEY_A, None, []
        self.secrets = {CLIENT_SECRET}
        base = f"https://login.microsoftonline.com/{entra.TENANT}/oauth2/v2.0" if kind == "entra" else f"{OIDC}/protocol"
        self.authorize, self.methods = f"{base}/authorize", ["client_secret_basic"]
        self.doc = {"issuer": OIDC, "jwks_uri": f"{OIDC}/keys", "authorization_endpoint": self.authorize, "token_endpoint": f"{base}/token",
                    "token_endpoint_auth_methods_supported": self.methods}
        router.post(f"{base}/token").mock(side_effect=self.token)
        self.discovery = router.get(f"{OIDC}/.well-known/openid-configuration").mock(side_effect=lambda r: httpx.Response(200, json=self.doc))
        router.get(f"{OIDC}/keys").mock(return_value=httpx.Response(200, json={"keys": [entra.jwk(entra.KEY_A, "kid-a")]}))

    def who(self, n: int) -> dict:
        oid = f"00000000-0000-4000-8000-0000000001{n:02d}"
        return {"oid": oid} if self.kind == "entra" else {"iss": OIDC, "sub": f"sub-{n}", "oid": ..., "tid": ...}

    def sign_in(self, go: str, n: int, at: int | None = None, keep: bool = True) -> dict:
        """What the browser brings back after the person has signed in there."""
        assert go.startswith(self.authorize + "?")
        q = dict(parse_qsl(urlsplit(go).query))
        assert q["redirect_uri"] == ORIGIN + CB and q["response_type"] == "code" and q["code_challenge_method"] == "S256" and q["client_id"] == entra.CLIENT
        code = f"secretCode{next(self.n)}"
        now = int(self.clock.wall())
        self.codes[code] = {"q": q, "claims": {**self.who(n), "nonce": q["nonce"], "auth_time": now if at is None else at}}
        self.secrets |= {code, q["state"], q["nonce"]} if keep else set()
        return {"code": code, "state": q["state"]}

    async def token(self, request: httpx.Request) -> httpx.Response:
        form = dict(parse_qsl(request.content.decode()))
        self.asked.append(form)
        self.secrets.add(form["code_verifier"])
        if self.broken is not None:
            how = self.broken(request) if callable(self.broken) else self.broken
            if isinstance(how, Exception):
                raise how
            return how
        if self.kind == "entra" or "client_secret_post" in self.methods:
            assert "authorization" not in request.headers
            client = form.get("client_id"), form.get("client_secret")
        else:
            assert "client_secret" not in form
            client = tuple(unquote_plus(x) for x in base64.b64decode(request.headers["authorization"].removeprefix("Basic ")).decode().split(":"))
        known = self.codes.pop(form["code"], None)
        if client != (entra.CLIENT, CLIENT_SECRET):
            return httpx.Response(401, json={"error": "invalid_client"})
        proof = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=").decode()
        if known is None or form["grant_type"] != "authorization_code" or proof != known["q"]["code_challenge"] or form["redirect_uri"] != known["q"]["redirect_uri"]:
            return httpx.Response(400, json={"error": "invalid_grant"})
        token = entra.Jwks().token(self.clock.wall(), "admin", key=self.key, **{**known["claims"], **self.claims})
        access = f"secretAccess{next(self.n)}"
        self.secrets |= {token, token.split(".")[2], access}
        return httpx.Response(200, json={"token_type": "Bearer", "access_token": access, "refresh_token": access + "R", "id_token": token})


class Browser:
    """A browser with a person's session: it keeps cookies as the attributes say."""

    def __init__(self, lab: "Lab", n: int = 1, role: str = "admin"):
        self.lab, self.n, self.role, self.jar = lab, n, role, {}

    def ask(self, method: str, path: str, *, headers: dict | None = None, **kw) -> httpx.Response:
        token = self.lab.jwks.token(self.lab.clock.wall(), role=self.role, **self.lab.provider.who(self.n))
        cookie = "; ".join(f"{k}={v}" for k, v in self.jar.items())
        r = self.lab.c.request(method, path, follow_redirects=False, headers={"Authorization": f"Bearer {token}", **(WRITE_HEADERS if method != "GET" else {}), **({"Cookie": cookie} if cookie else {}), **(headers or {})}, **kw)
        self.lab.c.cookies.clear()
        for line in r.headers.get_list("set-cookie"):
            (name, m), = SimpleCookie(line).items()
            assert name.startswith("__Host-") and m["secure"] and m["httponly"] and m["path"] == "/" and not m["domain"]
            assert m["samesite"].lower() == ("lax" if name == freshsignin.FLOW_COOKIE else "strict") and m["max-age"].isdigit()
            self.age = int(m["max-age"])
            self.jar.pop(name, None)
            if self.age:
                self.jar[name] = m.value
                self.lab.provider.secrets.add(m.value)
        return r

    def begin(self, back: object = BACK) -> str:
        r = self.ask("POST", ROUTE, json={"back": back})
        assert r.status_code == 200 and set(r.json()) == {"go"}, r.text
        return r.json()["go"]

    def end(self, got: dict) -> str:
        r = self.ask("GET", CB, params=got)
        assert r.status_code == 303 and not r.content
        return r.headers["location"]

    def state(self) -> dict:
        r = self.ask("GET", ROUTE)
        assert r.status_code == 200
        return r.json()

    def sign_in(self, at: int | None = None, n: int | None = None) -> dict:
        assert self.end(self.lab.provider.sign_in(self.begin(), n or self.n, at)) == BACK
        return self.state()

    def change(self, path: str = RISKY, **kw) -> httpx.Response:
        return self.ask("DELETE", path, **kw) if path == RISKY else self.ask("POST", path, json={"action": "start"}, **kw)


class Lab:
    def __init__(self, kind, mode, settings, jwks, clock, upstream, tmp_path, router):
        self.jwks, self.clock, self.up, self.audit = jwks, clock, upstream, Path(settings.audit_dir)
        self.provider = Provider(kind, clock, router)
        self.secret = tmp_path / "client_secret"
        self.secret.write_text(CLIENT_SECRET + "\n")
        self.settings = replace(settings, step_up=mode, step_up_context="c7" if mode == "acrs" else "", step_up_secret_file=str(self.secret),
                                **({} if kind == "entra" else {"signin": "oidc", "oidc_issuer": OIDC, "oidc_name": "Acme ID"}))
        if mode == "acrs":
            self.provider.claims["acrs"] = ["c1", "c7"]
        self.opened = []

    def open(self, **more) -> "Lab":
        s = replace(self.settings, **more)
        pve = PveClient(s.endpoints, s.token_id, SECRET, tls_context(s.ca_file), clock=self.clock)
        ops = PveOpsClient(s.endpoints, s.ops_token_id, OPS_SECRET, tls_context(s.ca_file), clock=self.clock)
        self.app = create_app(s, client=pve, ops=ops, jwks_fetch=self.jwks.fetch, clock=self.clock, wall=self.clock.wall)
        self.app.state.clusters["acme-lab"].app.state.known_nodes.update(pvemock.NODES)
        self.c = TestClient(self.app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000")
        self.c.__enter__()
        self.opened.append(self.c)
        return self

    def lines(self) -> list[dict]:
        return [json.loads(x) for f in self.audit.glob("*.jsonl") for x in f.read_text().splitlines()]


@pytest.fixture
def build(settings, jwks, clock, upstream, tmp_path, caplog):
    labs = []

    def _build(kind="entra", mode="fresh", **more) -> Lab:
        labs.append(Lab(kind, mode, settings, jwks, clock, upstream, tmp_path, upstream.router))
        return labs[-1].open(**more)
    with caplog.at_level(logging.DEBUG):
        for name in ("overvisor.pve", "overvisor.access", "overvisor.audit"):
            logging.getLogger(name).addHandler(caplog.handler)
        yield _build
        for name in ("overvisor.pve", "overvisor.access", "overvisor.audit"):
            logging.getLogger(name).removeHandler(caplog.handler)
    for x in labs:
        for c in x.opened:
            c.__exit__(None, None, None)
        said = caplog.text + json.dumps(x.lines()) + repr(vars(x.app.state)) + repr(x.app.state.fresh) + repr(x.app.state.fresh._begun)
        for secret in x.provider.secrets:
            assert secret not in said, "a secret was written down"


@pytest.fixture(params=["entra", "oidc"])
def lab(build, request):
    return build(request.param)


def refused(r) -> bool:
    return (r.status_code, r.json()) == (409, EXAMPLE["change_refused"]["sign_in_again"]["body"])


def passed(r) -> bool:
    return r.status_code == 202 and "upid" in r.json()


# ---- the settings ---------------------------------------------------------------------------------------------------

def test_off_is_as_before(build):
    lab = build(mode="off")
    b = Browser(lab)
    assert b.state() == EXAMPLE["get"]["off"] and passed(b.change()) and "fresh_at" not in json.dumps(lab.lines())
    r = b.ask("POST", ROUTE, json={})
    assert (r.status_code, r.json()) == (EXAMPLE["post"]["off"]["status"], EXAMPLE["post"]["off"]["body"])
    assert "sign_out" not in b.ask("GET", "/api/v1/me").json() and "set-cookie" not in b.ask("GET", "/api/v1/sign-out").headers
    assert b.end({"code": "x", "state": "y"}) == "/" and not lab.provider.asked


@pytest.mark.parametrize("more,why", [
    ({"step_up": "yes"}, "must be off, fresh or acrs"), ({"step_up": "Fresh"}, "must be off, fresh or acrs"), ({"step_up": "acrs"}, "must be c1 to c99"),
    ({"step_up": "acrs", "step_up_context": "c0"}, "must be c1 to c99"), ({"step_up": "acrs", "step_up_context": "c100"}, "must be c1 to c99"),
    ({"step_up": "acrs", "step_up_context": "c7\n"}, "must be c1 to c99"), ({"step_up_context": "c7"}, "only for OVERVISOR_STEP_UP=acrs"),
    ({"step_up_secret_file": "/dev/null"}, "missing or unusable"), ({"step_up_secret_file": "/nowhere"}, "missing or unusable")])
def test_a_mistake_in_the_settings_refuses_the_risky_changes_only(build, caplog, more, why):
    lab = build(**more)
    b = Browser(lab)
    r, begun, state = b.change(), b.ask("POST", ROUTE, json={}), b.state()
    assert r.status_code == begun.status_code == 503 and r.json() == begun.json() and why in r.json()["detail"] and set(r.json()) == {"error", "detail"}
    assert r.json()["error"] == EXAMPLE["change_refused"]["unusable"]["body"]["error"]
    assert state["mode"] == "unusable" and why in state["problem"] and state["until"] is None
    assert why in caplog.text and lab.lines() == []
    assert b.change(PLAIN).status_code == 202 and b.ask("GET", "/api/v1/cluster/status").status_code == 200


def test_the_settings_from_the_environment():
    site = str(Path(__file__).with_name("site_minimal.json"))
    env = {"OVERVISOR_SITE_FILE": site, "PVE_TOKEN_ID": "overvisor@pve!console", "PVE_ENDPOINTS": "https://10.20.0.21:8006", "OVERVISOR_TENANT_ID": entra.TENANT, "OVERVISOR_CLIENT_ID": entra.CLIENT,
           "OVERVISOR_VIEW_GROUP": entra.VIEW, "OVERVISOR_ADMIN_GROUP": entra.ADMIN, "OVERVISOR_ORIGIN": ORIGIN}
    s = load_settings(env)
    assert (s.step_up, s.step_up_context, s.step_up_secret_file) == ("off", "", "/run/secrets/signin_client_secret")
    s = load_settings({**env, "OVERVISOR_STEP_UP": "nonsense", "OVERVISOR_STEP_UP_CONTEXT": " c5 "})  # does not stop the API
    assert (s.step_up, s.step_up_context) == ("nonsense", "c5")


# ---- rules 1 and 2: the flow ----------------------------------------------------------------------------------------

def test_rule_1_from_a_refused_change_to_the_change(lab):
    b = Browser(lab)
    assert refused(b.change()) and lab.lines() == []
    assert b.state() == EXAMPLE["get"]["not_signed_in_again"]
    go = b.begin()
    q = dict(parse_qsl(urlsplit(go).query))
    assert (q["prompt"], q["max_age"], q["login_hint"]) == ("login", "0", entra.USER) and "claims" not in q
    assert q["scope"] == ("openid profile" if lab.provider.kind == "entra" else "openid") and "offline" not in go
    assert b.age == 300 and set(b.jar) == {freshsignin.FLOW_COOKIE}
    now = int(lab.clock.wall())
    assert b.end(lab.provider.sign_in(go, 1, now - 5)) == BACK
    assert set(b.jar) == {freshsignin.GOOD_COOKIE} and b.age == 595
    assert b.state() == {**EXAMPLE["get"]["good"], "until": now + 595}
    assert passed(b.change())
    begun, ended, attempt = lab.lines()[:3]
    assert (begun["phase"], begun["route"], begun["params"], begun["cluster"]) == ("attempt", CB, {"mode": "fresh"}, "acme-lab")
    assert ended["result"] == {"status": 200, "fresh_at": now - 5} and attempt["fresh_at"] == now - 5
    assert b.change(PLAIN).status_code == 202 and "fresh_at" not in lab.lines()[-1]


def test_rule_1_a_provider_that_takes_the_secret_in_the_form(build):
    lab = build("oidc")
    lab.provider.methods.append("client_secret_post")
    assert Browser(lab).sign_in()["until"]


def test_rule_1_csrf_and_the_limit(lab):
    b = Browser(lab)
    for headers in ({"X-Overvisor-Intent": "0"}, {"Origin": "https://evil.example"}):
        assert b.ask("POST", ROUTE, json={}, headers=headers).status_code == 403
    for _ in range(lab.settings.writes_per_minute):
        b.begin()
    assert b.ask("POST", ROUTE, json={}).json() == EXAMPLE["post"]["too_many"]["body"]
    assert len(lab.app.state.fresh._begun) == 1, "one under way per person"


def test_rule_1_the_way_back_is_a_page_of_this_console(lab):
    b = Browser(lab)
    for back in ("https://evil.example", "//evil.example", "/c/acme-lab//evil", "/c/acme-lab/%2e%2e/x", "/c/lab2/signed-in", None, 5, {"a": 1}):
        where = b.end(lab.provider.sign_in(b.begin(back), 1))
        assert where in ("/", "/c/acme-lab"), back
        lab.clock.t += 61


def test_rule_1_a_state_works_once_and_only_in_time(lab):
    b = Browser(lab)
    got = lab.provider.sign_in(b.begin(), 1)
    assert b.end({**got, "state": "other"}) == "/" and b.end({"code": got["code"]}) == "/"
    flow = dict(b.jar)
    assert b.end(got) == BACK and b.state()["until"]
    b.jar = flow
    assert b.end(got) == "/" and b.state()["until"] is None and len(lab.provider.asked) == 1
    got = lab.provider.sign_in(b.begin(), 1)
    lab.clock.t += 300
    assert b.end(got) == BACK and b.state() == {"mode": "fresh", "until": None, "problem": SAYS["took_too_long"]}
    assert len(lab.provider.asked) == 1, "the code was not sent"


def test_rule_1_of_two_windows_the_newer_one_counts(lab):
    b = Browser(lab)
    old, new = (lab.provider.sign_in(b.begin(), 1) for _ in range(2))
    assert b.end(old) == "/" and b.end(new) == BACK and b.state()["until"]


@pytest.mark.parametrize("how,says,status", [
    (httpx.ConnectError("no"), "provider_down", 504), (httpx.ReadTimeout("no"), "provider_down", 504),
    (httpx.Response(302, headers={"Location": "https://evil.example"}), "provider_refused_code", 502), (httpx.Response(500, text="x"), "provider_refused_code", 502),
    (httpx.Response(200, text="not json"), "provider_refused_code", 502), (httpx.Response(200, json={"access_token": "x"}), "provider_refused_code", 502),
    (httpx.Response(200, content=b"x" * 300_000), "provider_refused_code", 502)])
def test_rule_1_a_provider_that_fails(lab, how, says, status):
    b = Browser(lab)
    lab.provider.broken = how
    assert b.sign_in() == {"mode": "fresh", "until": None, "problem": SAYS[says]}
    assert refused(b.change()) and lab.lines()[-1]["result"]["status"] == status
    lab.provider.broken = None
    assert b.sign_in()["problem"] is None


def test_rule_1_a_wrong_secret_and_a_sign_in_that_was_broken_off(lab):
    b = Browser(lab)
    lab.app.state.fresh._secret = "another"
    assert b.sign_in()["problem"] == SAYS["provider_refused_code"] and "HTTP 401" in lab.lines()[-1]["result"]["error"]
    state = parse_qs(urlsplit(b.begin()).query)["state"][0]
    assert b.end({"error": "access_denied", "state": state}) == BACK and b.state()["problem"] == SAYS["provider_error"]


def test_rule_1_a_provider_that_is_down_or_names_no_addresses(build):
    lab = build("oidc")
    b, doc = Browser(lab), dict(lab.provider.doc)
    for bad in ({"token_endpoint": "http://id.acme.example/t"}, {"authorization_endpoint": "javascript:1"}, {"issuer": "https://evil.example"}):
        lab.provider.doc.update(bad)
        r = b.ask("POST", ROUTE, json={})
        assert (r.status_code, r.json()) == (503, EXAMPLE["post"]["provider_down"]["body"])
        lab.provider.doc.update(doc)
    lab.provider.discovery.mock(side_effect=httpx.ConnectError("no"))
    assert b.ask("POST", ROUTE, json={}).status_code == 503


@pytest.mark.parametrize("kind", ["entra", "oidc"])
def test_rule_2_acrs(build, kind):
    lab = build(kind, "acrs")
    b = Browser(lab)
    assert b.state() == EXAMPLE["get"]["not_signed_in_again_acrs"]
    q = dict(parse_qsl(urlsplit(b.begin()).query))
    assert json.loads(q["claims"]) == {"id_token": {"acrs": {"essential": True, "value": "c7"}}} and q["login_hint"] and "prompt" not in q and "max_age" not in q
    for acrs in ("c7", ["c7"], ["c1", "c7"]):
        lab.provider.claims["acrs"] = acrs
        assert b.sign_in()["until"], acrs
        lab.clock.t += 700
    for acrs in (..., "c1", "c70", "c1 c7", ["c70"], [], [["c7"]], {"c7": 1}, None):
        lab.provider.claims["acrs"] = acrs
        assert b.sign_in() == {"mode": "acrs", "until": None, "problem": SAYS["other_context"]}, acrs


# ---- rule 3: what counts is the signed token ------------------------------------------------------------------------

def test_rule_3_an_old_sign_in_does_not_count_though_the_page_struck_the_parameters(lab):
    """Single sign-on answers at once when `prompt` and `max_age` are taken out of the address, with the time of the old sign-in."""
    b, now = Browser(lab), int(lab.clock.wall())
    for at, good in ((now - 601, False), (now - 600, False), (now - 599, True), (now - 86400, False)):
        got = b.sign_in(at)
        assert (got["until"], got["problem"]) == ((at + 600, None) if good else (None, SAYS["too_old"])), at - now
        b.jar.clear()
    assert refused(b.change())


@pytest.mark.parametrize("claims,says", [
    ({"auth_time": ...}, "no_auth_time"), ({"auth_time": None}, "no_auth_time"), ({"nonce": "another"}, "token_not_good"), ({"nonce": ...}, "token_not_good"), ({"nonce": 5}, "token_not_good"),
    ({"nonce": "é"}, "token_not_good"), ({"auth_time": True}, "token_not_good"), ({"auth_time": "1791188200"}, "token_not_good"), ({"auth_time": 1.5}, "token_not_good"),
    ({"auth_time": 99_999_999_999}, "token_not_good"), ({"aud": "another-app"}, "token_not_good"), ({"iss": "https://evil.example"}, "token_not_good"),
    ({"aud": [entra.CLIENT, "x"], "azp": "x"}, "token_not_good"), ({"exp": 5}, "token_not_good")])
def test_rule_3_a_token_that_does_not_count(lab, claims, says):
    b = Browser(lab)
    lab.provider.claims = claims
    assert b.sign_in() == {"mode": "fresh", "until": None, "problem": SAYS[says]}
    assert refused(b.change()) and lab.lines()[-1]["result"]["status"] == 403 and freshsignin.GOOD_COOKIE not in b.jar


def test_rule_3_the_signature_and_the_slack_of_a_clock(lab):
    b, now = Browser(lab), int(lab.clock.wall())
    lab.provider.key = entra.KEY_EVIL
    assert b.sign_in()["problem"] == SAYS["token_not_good"]
    lab.provider.key = entra.KEY_A
    assert b.sign_in(now + 61)["problem"] == SAYS["token_not_good"] and b.sign_in(now + 60)["until"]


def test_rule_3_another_person(lab):
    b = Browser(lab)
    assert b.sign_in(n=2) == EXAMPLE["get"]["problem"]
    other = Browser(lab, 2)
    got = lab.provider.sign_in(b.begin(), 1)
    other.jar = dict(b.jar)
    assert other.end(got) == "/" and other.state()["until"] is None, "somebody else's session with this person's code"
    assert refused(other.change()) and b.end(got) == BACK and b.state()["until"]


# ---- rule 4: until when, and in which browser -----------------------------------------------------------------------

def test_rule_4_ten_minutes_from_auth_time_in_this_browser(lab):
    b, twin, thief = Browser(lab), Browser(lab), Browser(lab, 2)
    until = b.sign_in(int(lab.clock.wall()) - 100)["until"]
    assert until == int(lab.clock.wall()) + 500 and passed(b.change())
    assert twin.state()["until"] is None and refused(twin.change()), "another browser with the same session"
    thief.jar = dict(b.jar)
    assert refused(thief.change()), "the cookie with another person's session"
    lab.clock.t += 499
    assert passed(b.change())
    lab.clock.t += 1
    assert refused(b.change()) and b.state()["until"] is None and not lab.app.state.fresh._good


def test_rule_4_a_callback_in_another_browser(lab):
    b, other = Browser(lab), Browser(lab)
    got = lab.provider.sign_in(b.begin(), 1)
    assert other.end(got) == "/" and not lab.provider.asked and not other.jar
    assert b.end(got) == "/", "and it is used up"


def test_rule_4_sign_out_ends_it_everywhere(lab):
    b, twin = Browser(lab), Browser(lab)
    assert b.ask("GET", "/api/v1/me").json()["sign_out"] == "/api/v1/sign-out"
    b.sign_in()
    twin.sign_in()
    kept = dict(twin.jar)
    b.ask("GET", "/api/v1/sign-out")
    assert freshsignin.GOOD_COOKIE not in b.jar
    twin.jar = kept
    assert refused(twin.change())
    b.sign_in()
    kept = dict(b.jar)
    b.lab.c.get("/api/v1/sign-out", headers={"Cookie": "; ".join(f"{k}={v}" for k, v in kept.items())}, follow_redirects=False)  # the session's token is no longer good
    lab.c.cookies.clear()
    assert refused(b.change())


@pytest.mark.parametrize("meanwhile", ["sign-out", "begun again", "other groups"])
def test_rule_4_what_happens_while_the_provider_is_asked(lab, meanwhile):
    b, reached, go_on = Browser(lab), threading.Event(), threading.Event()
    got = lab.provider.sign_in(b.begin(), 1)
    token = lab.provider.token

    async def slow(request):
        reached.set()
        await asyncio.to_thread(go_on.wait, 5)
        return await token(request)
    for r in lab.up.router.routes:
        if r.side_effect == lab.provider.token:
            r.mock(side_effect=slow)
    out = []
    t = threading.Thread(target=lambda: out.append(b.end(got)))
    t.start()
    assert reached.wait(5)
    twin = Browser(lab, role="viewer" if meanwhile == "other groups" else "admin")
    {"sign-out": lambda: twin.ask("GET", "/api/v1/sign-out"), "begun again": twin.begin, "other groups": twin.state}[meanwhile]()
    go_on.set()
    t.join(5)
    assert out == [BACK] and freshsignin.GOOD_COOKIE not in b.jar and not lab.app.state.fresh._good
    assert lab.lines()[-1]["result"]["status"] == 409 and refused(b.change())


def test_rule_4_other_groups_or_a_restart(lab):
    b = Browser(lab)
    b.sign_in()
    Browser(lab, role="admin-only").state()
    assert refused(b.change())
    got = lab.provider.sign_in(b.begin(), 1)
    Browser(lab, role="admin-only").state()
    asked = len(lab.provider.asked)
    assert b.end(got) == BACK and b.state()["problem"] == SAYS["changed"] and len(lab.provider.asked) == asked
    b.sign_in()
    lab.open()
    assert refused(b.change())


def older_session(lab, role: str) -> None:
    """Another browser of the same person, with an ID token from before the groups changed: it stays good for up to an hour."""
    now = lab.clock.wall()
    token = lab.jwks.token(now, role=role, **{**lab.provider.who(1), "iat": int(now) - 1800, "nbf": int(now) - 1800, "exp": int(now) + 1800})
    assert lab.c.get(ROUTE, headers={"Authorization": f"Bearer {token}"}).json()["until"] is None


def test_rule_4_an_older_session_with_other_groups_does_not_end_a_newer_sign_in(lab):
    b = Browser(lab)
    assert b.sign_in()["until"]
    older_session(lab, "admin-only")
    assert passed(b.change())


def test_rule_4_nor_one_under_way(lab):
    b = Browser(lab)
    got = lab.provider.sign_in(b.begin(), 1)
    older_session(lab, "admin-only")
    assert b.end(got) == BACK and b.state()["problem"] is None and passed(b.change())


def test_rule_4_an_older_session_has_nothing_of_the_newer_one(lab):
    """Not even with the newer one's cookie: its groups are not the ones that signed in."""
    b = Browser(lab)
    b.sign_in()
    now = int(lab.clock.wall())
    token = lab.jwks.token(now, role="admin-only", **{**lab.provider.who(1), "iat": now - 1800})
    assert refused(b.change(headers={"Authorization": f"Bearer {token}"})) and passed(b.change())


# ---- rule 5: a guest's network cards --------------------------------------------------------------------------------

VM, CT = "/api/v1/vms/node2/218", "/api/v1/cts/node1/313"
VM_CARD, CT_CARD = {"model": "virtio", "bridge": "vmbr0", "tag": 20, "firewall": True}, {"name": "eth0", "bridge": "vmbr0", "tag": 20, "firewall": True}
MAC = "02:00:00:00:00:01"


def cards(lab) -> None:
    """Each guest has net0 with a firewall."""
    lab.up.cluster.config_patch[218] = {"net0": f"virtio={MAC},bridge=vmbr0,firewall=1,tag=20"}
    ct = lab.up.cluster.containers[313]
    ct["pending"] = {"set": {}, "delete": []}
    ct["config"]["net0"] = f"name=eth0,bridge=vmbr0,firewall=1,hwaddr={MAC},tag=20,trunks=5;6,type=veth"


def put(lab, b: Browser, guest: str, **body) -> httpx.Response:
    digest = b.ask("GET", guest.replace("/cts/", "/vms/")).json()["data"]["config"]["digest"]
    return b.ask("PUT", f"{guest}/{'hardware' if guest == VM else 'resources'}", json={"digest": digest, **body})


def sent(lab) -> list:
    return [c for c in lab.up.router.calls if c.request.method in ("POST", "PUT") and c.request.url.path.endswith(("/qemu/218/config", "/lxc/313/config"))]


ASKS = [{"changes": {"net0": {"firewall": False}}}, {"changes": {"net0": {"firewall": None}}}, {"changes": {"net0": {"bridge": "vmbr1"}}}, {"changes": {"net0": {"tag": 30}}},
        {"changes": {"net0": {"tag": None}}}, {"changes": {"net1": {}}}, {"delete": ["net0"]}, {"changes": {"memory": 1024, "net0": {"firewall": False}}},
        {"delete": ["net0"], "changes": {"net1": {"firewall": False}}}]
ASKS_NOT = [{"changes": {"memory": 73728}}, {"changes": {"cores": 1}}, {"changes": {"net0": {}}}, {"changes": {"net0": {"rate": 5}}}, {"changes": {"net0": {"link_down": True}}}]


def body_of(guest: str, body: dict) -> dict:
    card = VM_CARD if guest == VM else CT_CARD
    return {**body, "changes": {k: {**card, **({"name": "eth1"} if guest == CT and k == "net1" else {}), **v} if isinstance(v, dict) else v for k, v in body.get("changes", {}).items()}}


@pytest.mark.parametrize("guest", [VM, CT])
@pytest.mark.parametrize("body", ASKS)
def test_rule_5_a_card_that_comes_goes_or_gets_another_network_asks(build, guest, body):
    lab = build()
    cards(lab)
    b = Browser(lab)
    assert refused(put(lab, b, guest, **body_of(guest, body))) and lab.lines() == [] and not sent(lab)
    b.sign_in()
    r = put(lab, b, guest, **body_of(guest, body))
    assert r.json().get("code") != "fresh_signin"
    assert [x["fresh_at"] for x in lab.lines() if x["phase"] == "attempt" and x["route"] != CB] == [int(lab.clock.wall())]


@pytest.mark.parametrize("guest", [VM, CT])
@pytest.mark.parametrize("body", ASKS_NOT + [{"changes": {"net0": {"mac": "02:00:00:00:00:02"}}}])
def test_rule_5_the_rest_of_a_guests_hardware_does_not_ask(build, guest, body):
    lab = build()
    cards(lab)
    body = json.loads(json.dumps(body).replace('"mac"', '"macaddr"' if guest == VM else '"hwaddr"'))
    r = put(lab, Browser(lab), guest, **body_of(guest, body))
    assert r.status_code in (200, 202) and len(sent(lab)) == 1, r.text
    assert "fresh_at" not in json.dumps(lab.lines())


def test_rule_5_trunks(build):
    lab = build()
    cards(lab)
    assert refused(put(lab, Browser(lab), VM, changes={"net0": {**VM_CARD, "trunks": "30"}})) and not sent(lab)


@pytest.mark.parametrize("guest,path", [(VM, "/api2/json/nodes/node2/qemu/218/config"), (CT, "/api2/json/nodes/node1/lxc/313/config")])
def test_rule_5_a_card_that_cannot_be_compared_asks(build, guest, path):
    lab = build()
    cards(lab)
    b, same = Browser(lab), body_of(guest, {"changes": {"net0": {}}})
    assert refused(put(lab, b, guest, digest="0" * 40, **same)), "made for another config than the one that is there"
    digest = b.ask("GET", guest.replace("/cts/", "/vms/")).json()["data"]["config"]["digest"]
    get = lab.app.state.clusters["acme-lab"].app.state.client.get

    async def no(p, *a, **k):
        if f"/api2/json{p}" == path:
            raise PveUnreachable("no")
        return await get(p, *a, **k)
    lab.app.state.clusters["acme-lab"].app.state.client.get = no
    assert refused(b.ask("PUT", f"{guest}/{'hardware' if guest == VM else 'resources'}", json={"digest": digest, **same})) and lab.lines() == []


@pytest.mark.parametrize("guest", [VM, CT])
def test_rule_5_throwing_away_a_waiting_card_asks(build, guest):
    """`firewall=1` waits for the restart of a running guest: without it, the guest starts without its firewall."""
    lab = build()
    lab.up.cluster.pending[218] = [{"key": "net0", "value": f"virtio={MAC},bridge=vmbr0", "pending": f"virtio={MAC},bridge=vmbr0,firewall=1"}, {"key": "cores", "value": 2, "pending": 4}]
    lab.up.cluster.containers[313]["pending"] = {"set": {"net0": f"name=eth0,bridge=vmbr0,firewall=1,hwaddr={MAC},type=veth", "cores": 4}, "delete": []}
    b = Browser(lab)
    for keys in (["net0"], ["cores", "net0"]):
        assert refused(b.ask("POST", f"{guest}/pending/revert", json={"keys": keys})) and not sent(lab) and lab.lines() == []
    assert b.ask("POST", f"{guest}/pending/revert", json={"keys": ["cores"]}).status_code in (200, 202) and len(sent(lab)) == 1


def test_rule_5_a_card_with_the_setting_off_or_wrong(build):
    for more, status in (({"step_up": "off"}, 202), ({"step_up": "yes"}, 503)):
        lab = build(**more)
        cards(lab)
        r = put(lab, Browser(lab), VM, changes={"net0": {**VM_CARD, "firewall": False}})
        assert r.status_code == status, r.text


# ---- rules 6 and 7 --------------------------------------------------------------------------------------------------

def test_rule_6_after_role_and_csrf_and_before_everything_else(lab):
    b = Browser(lab)
    assert b.change(headers={"X-Overvisor-Intent": "0"}).json()["error"] == "csrf"
    assert Browser(lab, role="viewer").change().json()["error"] == "forbidden"
    assert refused(b.ask("POST", "/api/v1/vms/node4/restore", json={"nonsense": 1})) and lab.lines() == []


def test_rule_7_without_an_audit_line_it_does_not_count(lab, monkeypatch):
    from app.audit import AuditError, Auditor
    b, write = Browser(lab), Auditor._write
    for phase, asked in (("attempt", 0), ("result", 1)):
        def fail(self, entry):
            if entry["phase"] == phase:
                raise AuditError("disk full")
            write(self, entry)
        monkeypatch.setattr(Auditor, "_write", fail)
        assert b.sign_in() == {"mode": "fresh", "until": None, "problem": SAYS["audit_failed"]}
        assert len(lab.provider.asked) == asked and refused(b.change())


def test_rule_7_activity_names_it(lab):
    b = Browser(lab)
    b.sign_in()
    assert "fresh sign-in" in {r["action"] for r in b.ask("GET", "/api/v1/activity").json()["data"]}


def test_the_texts_are_the_ones_the_page_was_given():
    texts = {v for k, v in vars(freshsignin).items() if k.isupper() and isinstance(v, str) and v.endswith(".")}
    assert texts == {v for v in SAYS.values() if v}
