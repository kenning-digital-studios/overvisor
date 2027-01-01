# SPDX-License-Identifier: AGPL-3.0-or-later
"""A fresh sign-in before risky changes (`OVERVISOR_STEP_UP`), so that a stolen session or an unlocked screen cannot delete, restore or change networks and firewalls.

    GET  /api/v1/fresh-signin            (root) the mode, until when this browser's sign-in is good, and what went wrong
    POST /api/v1/fresh-signin            (root) begins: the provider's address, for the browser to go to
    GET  /api/v1/fresh-signin/callback   (root) the provider sends the browser back here

An authorization code flow of the API's own, with the application that people sign in to Overvisor with. What counts is the provider's signed ID token, looked at by the
same code as every request's (app/auth.py), and its `auth_time`: a person can take `prompt=login` out of an address, but cannot forge that. Kept in this process's memory
only, as hashes: what the browser holds. No token is kept, and no token, code or secret is in an answer, log or audit line.

`need` is asked by app/writes.py's `gate_write`, which every changing route passes: before the sign-in to Proxmox, the audit line and the body. A route that is on neither
list below is asked for the sign-in, and tests/test_freshsignin_sweep.py fails. Four routes that are not asked there can change a guest's network card: app/hardware.py's
`ask_for_cards` looks at their body and calls `ask`.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote_plus, urlencode

import httpx
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from .audit import AuditError, Auditor
from .auth import FETCH_SECONDS, LEEWAY, AuthError, Person, ProviderError, Verifier, provider_client, provider_json
from .clusters import Roles
from .config import Settings
from .personpve import BeginBody, SignIns, _word, intended, safe_back
from .writes import RateLimit, WriteRefused

ROUTE, CALLBACK = "/api/v1/fresh-signin", "/api/v1/fresh-signin/callback"
GOOD_COOKIE, FLOW_COOKIE = "__Host-overvisor-fresh", "__Host-overvisor-fresh-flow"  # deploy/nginx-container.conf passes on these two by name
GOOD_SECONDS = 600
BEGUN_SECONDS = 300
PROBLEM_SECONDS = 3600
CONTEXT_RE = re.compile(r"c[1-9][0-9]?\Z")
CLUSTER_PAGE_RE = re.compile(r"/c/([a-z][a-z0-9-]{1,30})(?:[/?#]|\Z)")

log = logging.getLogger("overvisor.pve")
_hash = SignIns._hash


def _same(a: Person, b: Person) -> bool:
    return (a.oid, a.groups, a.everywhere) == (b.oid, b.groups, b.everywhere)


def _routes(text: str) -> frozenset[str]:
    return frozenset(f"{methods} /api/v1{path}" for line in text.split("\n") if line.strip() for all_, path in [line.split()] for methods in all_.split(","))


RISKY = _routes("""
    DELETE /vms/{node}/{vmid}
    DELETE /cts/{node}/{vmid}
    DELETE /vms/{node}/{vmid}/disks/{disk}
    DELETE /cts/{node}/{vmid}/volumes/{key}
    DELETE /vms/{node}/{vmid}/snapshots/{name}
    DELETE /cts/{node}/{vmid}/snapshots/{name}
    DELETE /nodes/{node}/storage/{storage}/content
    POST /vms/{node}/restore
    POST /cts/{node}/restore
    POST /vms/{node}/{vmid}/snapshots/{name}/rollback
    POST /cts/{node}/{vmid}/snapshots/{name}/rollback
    POST /vms/{node}/{vmid}/move
    PUT /vms/{node}/{vmid}/firewall/options
    POST /vms/{node}/{vmid}/firewall/rules
    PUT,DELETE /vms/{node}/{vmid}/firewall/rules/{pos}
    POST /vms/{node}/{vmid}/firewall/rules/{pos}/move
    POST /vms/{node}/{vmid}/firewall/aliases
    PUT,DELETE /vms/{node}/{vmid}/firewall/aliases/{name}
    POST /vms/{node}/{vmid}/firewall/ipsets
    PUT,DELETE /vms/{node}/{vmid}/firewall/ipsets/{name}
    POST,PUT,DELETE /vms/{node}/{vmid}/firewall/ipsets/{name}/entries
    PUT /firewall/options
    POST /firewall/enable
    POST /firewall/rules
    PUT,DELETE /firewall/rules/{pos}
    POST /firewall/rules/{pos}/move
    POST /firewall/groups
    PUT,DELETE /firewall/groups/{group}
    POST /firewall/groups/{group}/rules
    PUT,DELETE /firewall/groups/{group}/rules/{pos}
    POST /firewall/groups/{group}/rules/{pos}/move
    POST /firewall/aliases
    PUT,DELETE /firewall/aliases/{name}
    POST /firewall/ipsets
    PUT,DELETE /firewall/ipsets/{name}
    POST,PUT,DELETE /firewall/ipsets/{name}/entries
    POST /network/{node}/interfaces
    PUT,DELETE /network/{node}/interfaces/{iface}
    POST /network/{node}/apply
    POST /network/sdn/zones
    PUT,DELETE /network/sdn/zones/{id}
    POST /network/sdn/vnets
    PUT,DELETE /network/sdn/vnets/{id}
    POST /network/sdn/vnets/{vnet}/subnets
    PUT,DELETE /network/sdn/vnets/{vnet}/subnets/{id}
    POST /network/sdn/apply
""")
# The first three end or take back what is staged or watched: a time-out while somebody signs in must not turn into a lost node.
NOT_ASKED = _routes("""
    DELETE /network/{node}/staged
    DELETE /network/sdn/staged
    POST /network/watch/end
    POST /vms
    POST /cts
    POST /imports
    POST /imports/batch
    POST /imports/{job_id}/stop
    POST /templates/{node}/{vmid}/deploy
    POST /vms/{node}/{vmid}/power
    POST /cts/{node}/{vmid}/power
    POST /vms/{node}/{vmid}/snapshots
    POST /cts/{node}/{vmid}/snapshots
    POST /vms/{node}/{vmid}/backup
    POST /cts/{node}/{vmid}/backup
    POST /vms/{node}/{vmid}/migrate
    POST /cts/{node}/{vmid}/migrate
    POST /vms/{node}/{vmid}/console
    POST /cts/{node}/{vmid}/console
    POST /vms/{node}/{vmid}/template
    POST /cts/{node}/{vmid}/template
    POST /vms/{node}/{vmid}/convert-to-vm
    POST /cts/{node}/{vmid}/clone
    PUT /vms/{node}/{vmid}/options
    PUT /cts/{node}/{vmid}/options
    PUT /vms/{node}/{vmid}/hardware
    PUT /cts/{node}/{vmid}/resources
    POST /vms/{node}/{vmid}/cloudinit/regenerate
    POST /vms/{node}/{vmid}/pending/revert
    POST /cts/{node}/{vmid}/pending/revert
    PUT /vms/{node}/{vmid}/disks/{disk}/resize
    PUT /cts/{node}/{vmid}/volumes/{key}/resize
    POST /vms/{node}/{vmid}/disks/{disk}/move
    POST /cts/{node}/{vmid}/volumes/{key}/move
    POST /vms/{node}/{vmid}/disks/{disk}/detach
    POST /cts/{node}/{vmid}/volumes/{key}/detach
    POST /cts/{node}/{vmid}/volumes/{key}/attach
    POST /nodes/{node}/power
    PUT /nodes/{node}/maintenance
    POST /nodes/{node}/storage/{storage}/upload
    POST /nodes/{node}/storage/{storage}/download-url
    POST /nodes/{node}/storage/{storage}/appliances
    DELETE /tasks/{node}/{upid}
    POST /cluster/ha/arm
    POST /cluster/ha/disarm
    POST /cluster/ha/resources
    PUT,DELETE /cluster/ha/resources/{sid}
    POST /cluster/ha/resources/{sid}/migrate
    POST /cluster/ha/resources/{sid}/relocate
    POST /cluster/ha/rules
    PUT,DELETE /cluster/ha/rules/{rule}
    PUT /cluster/balance/crs
    POST /me/sshkeys
    DELETE /me/sshkeys/{key_id}
""")

OTHER_PERSON = "The sign-in provider signed in another person than the one who uses Overvisor here. Sign in with your own account."
NOT_FINISHED = "The sign-in provider did not finish the sign-in. Try again; if it fails again, tell an admin."
CODE_REFUSED = "The sign-in provider refused to finish the sign-in. Tell an admin: the API's log says more."
NO_ANSWER = "The sign-in provider did not answer. Sign in again."
NOT_USABLE = "The sign-in provider's answer could not be used. Sign in again; if it fails again, tell an admin: the API's log says why."
TOO_OLD = "The sign-in provider did not ask you again: your last sign-in there is more than 10 minutes old. Sign in again and give your password or key there."
NO_TIME = "The sign-in provider does not say when you signed in, so it cannot count. An admin has to switch on the claim auth_time in the ID token there."
OTHER_CONTEXT = "The sign-in provider did not confirm the stronger sign-in that your organisation asks for. Tell an admin: the ID token needs the claim acrs."
TOO_LONG = "The sign-in took longer than five minutes. Sign in again."
CHANGED = "Your groups or your role changed during the sign-in. Sign in again."
NO_AUDIT = "The audit log could not be written, so the sign-in does not count."


class NotGood(Exception):
    """The ID token does not count. `why`: for the log and the audit line, without any value of the token; `text`: for the person."""

    def __init__(self, text: str, why: str):
        super().__init__(why)
        self.text, self.why = text, why


@dataclass(eq=False)
class Begun:
    """A person's one sign-in under way. Of the state and of what the browser holds only the hashes are kept."""
    state: str = field(repr=False)
    flow: str = field(repr=False)
    nonce: str = field(repr=False)
    proof: str = field(repr=False)  # PKCE's code_verifier
    person: Person = field(repr=False)
    cid: str
    back: str
    at: float
    used: bool = False
    dropped: bool = False


@dataclass(eq=False, frozen=True)
class Good:
    """One browser's sign-in that counts."""
    person: Person
    fresh_at: int
    until: int
    ends: float  # the same end by the clock that nobody can set back


def _setup(s: Settings) -> tuple[str, str]:
    """(why the settings cannot be used, the client secret). Neither names a value."""
    if s.step_up == "off":
        return "", ""
    if s.step_up not in ("fresh", "acrs"):
        return "OVERVISOR_STEP_UP must be off, fresh or acrs", ""
    if s.step_up == "acrs" and not CONTEXT_RE.match(s.step_up_context):
        return "OVERVISOR_STEP_UP is acrs, so OVERVISOR_STEP_UP_CONTEXT must be c1 to c99", ""
    if s.step_up == "fresh" and s.step_up_context:
        return "OVERVISOR_STEP_UP_CONTEXT is set, but it is only for OVERVISOR_STEP_UP=acrs", ""
    try:
        secret = Path(s.step_up_secret_file).read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        secret = ""
    if not 0 < len(secret) <= 1024 or not secret.isprintable():
        return f"OVERVISOR_STEP_UP is {s.step_up}, but the client secret's file (OVERVISOR_STEP_UP_SECRET_FILE) is missing or unusable", ""
    return "", secret


class FreshSignIns:
    def __init__(self, settings: Settings, roles: Roles, verifier: Verifier, auditor: Callable[[str], Auditor], wall: Callable[[], float], clock: Callable[[], float]):
        self.why, self._secret = _setup(settings)
        self.mode = "unusable" if self.why else settings.step_up
        self.on = self.mode != "off"
        self.origin = settings.origin
        self._context = settings.step_up_context
        self._roles, self._verifier, self._auditor, self._wall, self._clock = roles, verifier, auditor, wall, clock
        self._begun: dict[str, Begun] = {}  # by the person's id: there is one provider
        self._good: dict[str, Good] = {}  # by the hash of the cookie
        self._problems: dict[str, tuple[str, float]] = {}
        self.limit = RateLimit(settings.writes_per_minute, clock=clock)
        if self.why:
            log.error("risky changes are refused until this is corrected: %s", self.why)

    def _refuse_unusable(self) -> None:
        if self.why:
            raise WriteRefused(503, "fresh_signin_unusable", f"A fresh sign-in is needed for this, but it is not set up rightly: {self.why}")

    # ---- before a change ----

    def need(self, request: Request, who: Person) -> int | None:
        """When this person signed in, for the audit's line; None: this change needs no fresh sign-in. Refused without a good one."""
        route = f"{request.method} {getattr(request.scope.get('route'), 'path', '')}"
        if not self.on or route in NOT_ASKED and route not in RISKY:
            return None
        return self.ask(request, who)

    def ask(self, request: Request, who: Person) -> int:
        self._refuse_unusable()
        good = self.good(request, who)
        if good is None:
            raise WriteRefused(409, "fresh_signin", "Sign in again to go on", code="fresh_signin")
        return good.fresh_at

    def good(self, request: Request, who: Person) -> Good | None:
        g = self._good.get(_hash(request.cookies.get(GOOD_COOKIE, "")))
        return g if g is not None and _same(g.person, who) and self._wall() < g.until and self._clock() < g.ends else None

    def state(self, request: Request) -> dict:
        who = request.state.person
        good = self.good(request, who)
        return {"mode": self.mode, "until": good.until if good else None, "problem": self.why or self._problems.get(who.oid, (None, 0))[0]}

    # ---- what ends a sign-in ----

    def look(self, person: Person) -> None:
        """At every request: what is over goes, and what this person's token now contradicts."""
        def same(p: Person) -> bool:
            return p.oid != person.oid or _same(p, person) or person.outdated(p)
        now = self._wall()
        self._good = {k: g for k, g in self._good.items() if now < g.until and self._clock() < g.ends and same(g.person)}
        self._begun = {k: b for k, b in self._begun.items() if now < b.at + 2 * BEGUN_SECONDS}  # kept a little longer, to say that it was too late
        self._problems = {k: p for k, p in self._problems.items() if now < p[1] + PROBLEM_SECONDS}
        for b in self._begun.values():
            b.dropped = b.dropped or not same(b.person)

    def leave(self, request: Request, response: Response, person: Person | None) -> Response:
        """Sign-out. person None: their token is no longer good, so only this browser's sign-in is known."""
        if self.on:
            self._good.pop(_hash(request.cookies.get(GOOD_COOKIE, "")), None)
            if person is not None:
                self._good = {k: g for k, g in self._good.items() if g.person.oid != person.oid}
                self._begun.pop(person.oid, None)
                self._problems.pop(person.oid, None)
            _cookie(response, GOOD_COOKIE, "", 0, "strict")
        return response

    # ---- signing in ----

    async def _provider(self) -> tuple[str, str, bool]:
        """(where a person signs in, where a code is redeemed, whether the secret goes into the form)."""
        discovery = getattr(self._verifier, "discovery", None)
        if discovery is None:
            base = f"{self._verifier.issuer.removesuffix('/v2.0')}/oauth2/v2.0"
            return f"{base}/authorize", f"{base}/token", True
        if discovery.sign_in is None:
            await discovery.fetch()
        if discovery.sign_in is None:
            raise ProviderError("the discovery document has no https addresses for a sign-in")
        return discovery.sign_in

    async def begin(self, person: Person, back: Any) -> tuple[str, str]:
        """(the provider's address, what this browser must show at the end)."""
        try:
            url = (await self._provider())[0]
        except (TimeoutError, httpx.HTTPError, ProviderError) as e:
            log.warning("a fresh sign-in did not begin: %s", e if isinstance(e, ProviderError) else type(e).__name__)
            raise WriteRefused(503, "provider_unreachable", "The sign-in provider did not answer, so the sign-in did not begin. Try again in a minute") from None
        seen = self._roles.seen(person)
        m = CLUSTER_PAGE_RE.match(back) if isinstance(back, str) else None
        known = m is not None and m[1] in seen
        cid = m[1] if known else next(iter(seen))
        state, flow, nonce, proof = (secrets.token_urlsafe(32) for _ in range(4))
        self._problems.pop(person.oid, None)
        self._begun[person.oid] = Begun(_hash(state), _hash(flow), nonce, proof, person, cid, safe_back(back, cid) if known else "/", self._wall())
        ask = {"response_type": "code", "client_id": self._verifier.client_id, "redirect_uri": self.origin + CALLBACK,
               "scope": "openid" if person.issuer else "openid profile",  # Entra gives the `oid` only with `profile`
               "state": state, "nonce": nonce, "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(proof.encode()).digest()).rstrip(b"=").decode(), "code_challenge_method": "S256",
               **({"login_hint": person.token_user} if person.token_user else {}),
               **({"prompt": "login", "max_age": "0"} if self.mode == "fresh" else
                  {"claims": json.dumps({"id_token": {"acrs": {"essential": True, "value": self._context}}}, separators=(",", ":"))})}
        return f"{url}{'&' if '?' in url else '?'}{urlencode(ask)}", flow

    async def end(self, person: Person, state: Any, code: Any, flow: Any) -> tuple[str, str, int]:
        """The provider sent the browser back. (where it goes now, what it must show from now on, for how many seconds); "": nothing counts."""
        b = self._begun.get(person.oid)
        if b is None or b.used or not _word(state, 1024) or _hash(state) != b.state:
            return "/", "", 0
        b.used = True
        value, seconds = "", 0
        try:
            if not _word(flow, 1024) or _hash(flow) != b.flow:
                log.warning("a fresh sign-in came back in another browser than the one that began it: refused")
                return "/", "", 0
            if self._wall() >= b.at + BEGUN_SECONDS:
                problem = TOO_LONG
            elif b.dropped or not _same(b.person, person):
                problem = CHANGED
            elif not _word(code):
                problem = NOT_FINISHED
            else:
                problem, value, seconds = await self._finish(person, b, code)
            if problem and self._begun.get(person.oid) is b:  # not after a sign-out
                self._problems[person.oid] = problem, self._wall()
            return b.back, value, seconds
        finally:
            if self._begun.get(person.oid) is b:
                del self._begun[person.oid]

    async def _finish(self, person: Person, b: Begun, code: str) -> tuple[str, str, int]:
        """(the problem, or what `end` gives)."""
        try:
            record = self._auditor(b.cid).begin(user=person.user, oid=person.oid, route=CALLBACK, method="GET", target={}, params={"mode": self.mode})
        except AuditError:
            return NO_AUDIT, "", 0
        try:
            fresh_at = await self._checked(await self._redeem(b, code), person, b)
        except (TimeoutError, httpx.HTTPError):
            record.finish(504, error="the provider did not answer")
            return NO_ANSWER, "", 0
        except ProviderError as e:
            log.warning("a fresh sign-in was not finished: %s", e)
            record.finish(502, error=str(e))
            return CODE_REFUSED, "", 0
        except NotGood as e:
            log.warning("a fresh sign-in does not count: %s", e.why)
            record.finish(403, error=e.why)
            return e.text, "", 0
        except BaseException:  # cancelled, too: the line of the result is always written
            record.finish(500, error="not finished")
            raise
        if b.dropped or self._begun.get(person.oid) is not b:
            record.finish(409, error="signed out, begun again, or other groups in the meantime")
            return CHANGED, "", 0
        if not record.finish(200, extra={"fresh_at": fresh_at}):
            return NO_AUDIT, "", 0
        value, until = secrets.token_urlsafe(32), fresh_at + GOOD_SECONDS
        seconds = until - int(self._wall())
        self._good[_hash(value)] = Good(person, fresh_at, until, self._clock() + seconds)
        self._problems.pop(person.oid, None)
        return "", value, seconds

    async def _redeem(self, b: Begun, code: str) -> str:
        """The code, once, for the ID token. Whatever else the provider gives is dropped here."""
        _, url, in_form = await self._provider()
        client_id = self._verifier.client_id
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.origin + CALLBACK, "code_verifier": b.proof}
        discovery = getattr(self._verifier, "discovery", None)
        async with asyncio.timeout(FETCH_SECONDS), provider_client(discovery.tls if discovery else True, discovery.transport if discovery else None) as c:
            send = {"data": {**form, "client_id": client_id, "client_secret": self._secret}} if in_form else \
                {"data": form, "auth": httpx.BasicAuth(quote_plus(client_id), quote_plus(self._secret))}
            async with c.stream("POST", url, **send) as r:
                doc = await provider_json(r, "answer to the code")
        token = doc.get("id_token")
        if not isinstance(token, str):
            raise ProviderError("the answer to the code has no ID token")
        return token

    async def _checked(self, token: str, person: Person, b: Begun) -> int:
        """When the person signed in, if this token proves it."""
        try:
            claims = await self._verifier.claims(f"Bearer {token}")
            other = self._verifier.person(claims)
        except AuthError as e:
            raise NotGood(NOT_USABLE, f"the ID token: {e.reason}") from None
        nonce, at, acrs = claims.get("nonce"), claims.get("auth_time"), claims.get("acrs")
        if not isinstance(nonce, str) or not hmac.compare_digest(nonce.encode(), b.nonce.encode()):
            raise NotGood(NOT_USABLE, "the ID token: another nonce")
        if other.oid != person.oid:  # of the same issuer: `claims` has seen to that
            raise NotGood(OTHER_PERSON, "another person signed in")
        if at is None:
            raise NotGood(NO_TIME, "the ID token has no auth_time")
        if type(at) is not int or at > self._wall() + LEEWAY:
            raise NotGood(NOT_USABLE, "the ID token: auth_time is no time, or in the future")
        if self._wall() >= at + GOOD_SECONDS:
            raise NotGood(TOO_OLD, "auth_time is more than 10 minutes ago")
        if self.mode == "acrs" and self._context not in (acrs if isinstance(acrs, list) else [acrs]):
            raise NotGood(OTHER_CONTEXT, "the ID token does not have the authentication context in acrs")
        return at


def _cookie(response: Response, name: str, value: str, seconds: int, same_site: str) -> None:
    response.set_cookie(name, value, max_age=seconds, path="/", secure=True, httponly=True, samesite=same_site)


def register_root(app: FastAPI, fresh: FreshSignIns) -> None:
    @app.exception_handler(WriteRefused)
    async def _refused(_r, e: WriteRefused):
        return JSONResponse({"error": e.error, "detail": e.detail, **e.extra}, status_code=e.status)

    async def begin_gate(request: Request) -> Person:
        intended(request, fresh.origin)
        who = request.state.person
        if not fresh.on:
            raise WriteRefused(409, "off", "Overvisor asks for no fresh sign-in here")
        fresh._refuse_unusable()
        if not fresh.limit.allow(who.oid):
            raise WriteRefused(429, "rate_limited", "Too many sign-ins in a minute; wait a moment")
        return who

    @app.get(ROUTE)
    async def fresh_signin(request: Request):
        return fresh.state(request)

    @app.post(ROUTE)
    async def fresh_signin_begin(response: Response, body: BeginBody, who: Person = Depends(begin_gate)):
        go, flow = await fresh.begin(who, body.back)
        _cookie(response, FLOW_COOKIE, flow, BEGUN_SECONDS, "lax")  # lax: the callback comes from the provider's site
        return {"go": go}

    @app.get(CALLBACK)
    async def fresh_signin_callback(request: Request):
        q = request.query_params
        state, code = (q[k] if len(q.getlist(k)) == 1 else None for k in ("state", "code"))
        back, value, seconds = await fresh.end(request.state.person, state, code, request.cookies.get(FLOW_COOKIE))
        response = RedirectResponse(back, status_code=303)
        if back != "/" or value:  # "/" may be the older of two windows, and the cookie the newer one's
            _cookie(response, FLOW_COOKIE, "", 0, "lax")
        if value:
            _cookie(response, GOOD_COOKIE, value, seconds, "strict")
        return response
