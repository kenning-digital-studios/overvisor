# SPDX-License-Identifier: AGPL-3.0-or-later
"""Each person's own sign-in to Proxmox, through an OpenID realm of the cluster (`person_signin` in clusters.json).

    GET    /api/v1/clusters/{cid}/pve-signin     is this person signed in there, as whom, until when, with which rights
    POST   /api/v1/clusters/{cid}/pve-signin     begins: the provider's address, for the browser to go to
    DELETE /api/v1/clusters/{cid}/pve-signin     forgets the ticket
    GET    /api/v1/clusters/{cid}/pve-signin/may which privileges that person has on one guest, storage or node, or on the cluster
    GET    /api/v1/pve-signin/callback           (root) the provider sends the browser back here

Proxmox's ticket and its CSRF token stay in this process's memory, by issuer, person and cluster: in no answer, log or audit line, error or file.
A restart forgets them. Nothing here uses, or falls back to, the read token or the ops token.

Every change on such a cluster is made with the ticket of the person whose audit record it is: app/pve_ops.py asks `SignIns.of` for it right before each
request, and `SignIns.asked` for a read that needs more than the read token. `SignIns.need` is asked before a changing route does anything. Whose a Proxmox account is stays in the state directory (`pve-accounts.json`): the first
person who signs in with it.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import secrets
import ssl
import time
from dataclasses import dataclass, field
from functools import partial
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qs, quote, unquote, urlsplit

import httpx
from fastapi import Depends, FastAPI, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict

from .audit import AuditError, AuditRecord, Auditor
from .auth import Identity, Person, https_url
from .cache import Cache, Result
from .clusters import ClusterEntry, Roles
from .config import Settings, tls_context
from .pve import current_stats
from .pve_ops import Asking, PersonRefused
from .state import StateError, StateStore
from .writes import RateLimit, WriteRefused

CALLBACK = "/api/v1/pve-signin/callback"
AUTH_URL, LOGIN, TICKET, PERMISSIONS = "/access/openid/auth-url", "/access/openid/login", "/access/ticket", "/access/permissions"
CALL_SECONDS = 10.0
ANSWER_BYTES = 1 << 20
LOGIN_SAYS = {"authentication failure"}  # any other text of Proxmox about a sign-in could hold a part of the state or the code
MISSING_MOST = 6
SKIP_SECONDS = 60.0  # an endpoint that did not answer is asked last for so long
BEGUN_SECONDS = 300
BEGUN_EACH, BEGUN_ALL = 5, 200
RENEW_AFTER = 3600
TICKET_LIFE = 7200 - 60  # Proxmox's 2 hours, less a minute for clocks that differ
MAY_SECONDS = 60  # what a person may do on one path is kept so long, for that sign-in
MAY_KEPT = 200  # answers of one cluster, for all its persons
RENEW_AGAIN = 60  # after a renewal that got no answer
PROBLEM_SECONDS = 3600
CHANGED = "The groups or the role of this account have changed since this was started, so nothing more was sent"
OWNED = "This Proxmox account belongs to another sign-in"

log = logging.getLogger("overvisor.pve")

# What Overvisor's own actions need, by the paths and roles that scripts/Set-OvervisorOpsToken.ps1 gives the ops token (tests/test_personpve.py compares the two).
# (area, path, privileges, the setting of the cluster without which Overvisor has no such action)
AREAS: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    ("Guests", "/vms", (
        "VM.Audit", "VM.PowerMgmt", "VM.Snapshot", "VM.Snapshot.Rollback", "VM.Backup", "VM.Migrate", "VM.Allocate", "VM.Clone", "VM.Config.CPU", "VM.Config.Memory",
        "VM.Config.Disk", "VM.Config.Network", "VM.Config.CDROM", "VM.Config.HWType", "VM.Config.Options", "VM.Config.Cloudinit", "VM.Console"), ""),
    ("Storage", "/storage", ("Datastore.Audit", "Datastore.AllocateSpace", "Datastore.AllocateTemplate"), ""),
    ("ISO images and templates", "/storage", ("Datastore.Allocate",), ""),
    ("Networks of guests", "/sdn/zones/localnetwork", ("SDN.Use",), ""),
    ("Mapped devices", "/mapping", ("Mapping.Use",), ""),
    ("Nodes", "/nodes", ("Sys.Audit", "Sys.PowerMgmt", "Sys.AccessNetwork"), ""),
    ("Network of the nodes", "/nodes", ("Sys.Modify",), "node_config"),
    ("SDN", "/sdn", ("SDN.Allocate",), "sdn_config"),
    ("Cluster", "/", ("Sys.Audit", "Sys.Console", "Sys.Modify"), ""),
)
# Nothing has rights of its own below these, so a right that holds only there is enough.
LAST = re.compile(r"/(?:vms|storage|nodes)/[^/]+|/mapping/[^/]+/[^/]+")


def areas(entry: ClusterEntry) -> list[tuple[str, str, tuple[str, ...]]]:
    return [(area, path, privs) for area, path, privs, setting in AREAS if not setting or getattr(entry, setting)]


def _has(perms: dict[str, dict], path: str, priv: str, here: bool) -> bool:
    given = perms.get(path)
    return isinstance(given, dict) and priv in given and (here or bool(given[priv]))


def all_backups(perms: dict[str, dict], entries: set[str], storage: str) -> bool:
    """Whether Proxmox shows every backup on this storage to somebody with `perms`. It leaves out the others without a word, and `perms` leaves out a path where
    nothing is allowed. `entries`: every path that has an entry of its own in the cluster's list of rights, so that such a path is noticed.
    None at all is no proof: the read token has an entry itself, so Proxmox does not show them to it."""
    has, own = partial(_has, perms), f"/storage/{storage}"
    space = has(own, "Datastore.AllocateSpace", True) if own in perms or own in entries else has("/storage", "Datastore.AllocateSpace", False)
    below = {p for p in perms.keys() | entries if p.startswith("/vms/")}
    return bool(entries) and space and has("/vms", "VM.Backup", False) and all(has(p, "VM.Backup", bool(LAST.fullmatch(p))) for p in below) \
        and all(p in perms for p in entries if p.startswith("/pool/"))


def rights(perms: dict[str, dict], entry: ClusterEntry) -> list[dict]:
    """Proxmox's answer ({path: {privilege: does it hold below too}}) by area; it needs each area's own path, and one that is not there has no rights.
    A storage has its own line where the rights are given storage by storage."""
    has = partial(_has, perms)
    out = []
    for area, path, privs in areas(entry):
        listed = sorted(p for p in perms if path != "/" and p.startswith(path + "/"))
        below = [p for p in listed if any(has(p, x, True) for x in privs)]
        paths = [path]
        if path == "/storage" and below and not any(has(path, p, False) for p in privs):
            paths, listed, below = below, [], []
        for at in paths:
            missing = [p for p in privs if not has(at, p, at != path or path == "/")]
            some = below or len(missing) < len(privs)
            missing += [f"{x} on {p}" for p in listed for x in privs if x not in missing and not has(p, x, bool(LAST.fullmatch(p)))]
            if len(missing) > MISSING_MOST:
                missing[MISSING_MOST:] = [f"and {len(missing) - MISSING_MOST} more"]
            out.append({"area": area, "path": at, "state": "some" if missing and some else "none" if missing else "all", "missing": missing})
    return out


def safe_back(v: Any, cid: str) -> str:
    """The page to come back to: a path of this cluster's pages, else its first page. Read as a browser reads it: "%2e%2e" is ".." there."""
    home = f"/c/{cid}"
    if not isinstance(v, str) or len(v) > 1024 or not v.isascii() or " " in v or not re.match(rf"{re.escape(home)}(?:[/?#]|\Z)", v):
        return home
    for s in (v, unquote(v)):
        if not s.isprintable() or "\\" in s or "//" in s or {".", ".."} & set(re.split(r"[?#]", s)[0].split("/")):
            return home
    return v


def _origin(url: str) -> tuple[str | None, int]:
    u = urlsplit(url)
    return u.hostname, u.port or 443


def _word(v: Any, most: int = 4096) -> bool:
    """A value that can stand in a header or a form as it is."""
    return isinstance(v, str) and 0 < len(v) <= most and all("!" <= ch <= "~" and ch != ";" for ch in v)


class Refused(Exception):
    """Proxmox said no. `text`: its own words, without any value that was sent."""

    def __init__(self, status: int, text: str):
        super().__init__(f"Proxmox answered {status}")
        self.status, self.text = status, text

    def __str__(self) -> str:
        return f'"{self.text}"' if self.text else f"HTTP {self.status}"


class NoAnswer(Exception):
    """No usable answer: a connection that failed, a time-out, or a node that cannot serve."""


@dataclass(eq=False, repr=False)
class Ticket:
    """One person's sign-in to one cluster."""
    value: str
    csrf: str  # a request with a ticket that changes something needs it as a header
    user: str  # name@realm
    entry: ClusterEntry
    groups: frozenset[str]
    roles: tuple[str, ...]
    since: float
    until: float
    ends: float  # the same end by the clock that nobody can set back
    got: float  # when this value was asked for: Proxmox takes it for 2 hours
    renew_at: float
    iat: float | None = None  # of the ID token that `groups` is from
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    id: str = field(default_factory=lambda: secrets.token_hex(8))  # of this sign-in, no secret: what was read with it is kept under it

    def __repr__(self) -> str:
        return f"Ticket(user={self.user!r}, cluster={self.entry.id!r})"

    def unsaid(self, text: str) -> str:
        """The text, or nothing when a secret of this sign-in is in it."""
        return "" if any(x in text for v in (self.value, self.csrf) for x in (v, quote(v, safe=""))) else text


@dataclass(eq=False)
class Begun:
    """One sign-in under way. The state itself is not kept, only its hash, as the key."""
    who: tuple[str, str, str]
    entry: ClusterEntry = field(repr=False)
    endpoint: str
    groups: frozenset[str] = field(repr=False)
    roles: tuple[str, ...]
    back: str
    at: float
    iat: float | None = None  # of the ID token that `groups` is from
    dropped: bool = False


class PersonClient:
    """Calls to one cluster for one person. It has no token and keeps no ticket and no connection: each call opens its own, so no cookie of one person's
    answer can go out with another person's call."""

    def __init__(self, endpoints: tuple[str, ...], tls: ssl.SSLContext, connect_timeout: float, clock: Callable[[], float] = time.monotonic):
        self.endpoints = endpoints
        self._tls = tls
        self._timeout = httpx.Timeout(CALL_SECONDS, connect=connect_timeout)
        self._clock = clock
        self._skip: dict[str, float] = {}

    async def call(self, method: str, path: str, form: dict[str, str] | None = None, *, ticket: str = "", endpoint: str = "") -> tuple[Any, str]:
        """(`data`, the endpoint that answered). With `endpoint` only that one is asked, once. Otherwise the next one after one that gives no answer, while there is time."""
        ends = self._clock() + CALL_SECONDS
        for e in [endpoint] if endpoint else sorted(self.endpoints, key=lambda x: max(self._skip.get(x, 0.0), self._clock())):
            try:
                return await self._one(method, e, path, form or {}, ticket), e
            except NoAnswer as err:
                self._skip[e] = self._clock() + SKIP_SECONDS
                log.warning("Proxmox %s: a person's %s got no answer: %s", e, path, err)
                if self._clock() >= ends:
                    break
        raise NoAnswer("no node answered")

    async def _one(self, method: str, endpoint: str, path: str, form: dict[str, str], ticket: str) -> Any:
        stats, started = current_stats.get(), time.perf_counter()
        try:
            async with asyncio.timeout(CALL_SECONDS), httpx.AsyncClient(verify=self._tls, timeout=self._timeout, follow_redirects=False, trust_env=False, headers={
                    "Accept": "application/json", "Accept-Encoding": "identity", "User-Agent": "overvisor-api", **({"Cookie": f"PVEAuthCookie={quote(ticket, safe='')}"} if ticket else {})}) as c:
                async with c.stream(method, f"{endpoint}/api2/json{path}", **({"params" if method == "GET" else "data": form} if form else {})) as r:
                    if r.headers.get("content-encoding", "identity").lower() != "identity":
                        raise NoAnswer("the answer is compressed")  # not asked for; its real size would be unknown
                    raw = bytearray()
                    async for chunk in r.aiter_bytes():
                        raw += chunk
                        if len(raw) > ANSWER_BYTES:
                            raise NoAnswer("the answer is too large")
        except (TimeoutError, httpx.HTTPError) as e:
            raise NoAnswer(type(e).__name__) from None
        finally:
            if stats is not None:
                stats.upstream_ms += (time.perf_counter() - started) * 1000
                stats.calls += 1
                stats.endpoint = endpoint
        try:
            body = json.loads(bytes(raw))
        except (ValueError, RecursionError):
            body = None
        if r.status_code != 200:
            if r.status_code > 501:
                raise NoAnswer(f"HTTP {r.status_code}")
            said = self._said(r, body, [ticket, *form.values()] if path != AUTH_URL else [])
            raise Refused(r.status_code, said if path != LOGIN or said in LOGIN_SAYS else "")
        if not isinstance(body, dict):
            raise NoAnswer("the answer is not JSON")
        return body.get("data")

    @staticmethod
    def _said(r: httpx.Response, body: Any, sent: list[str]) -> str:
        text = body.get("message") if isinstance(body, dict) else None
        text = "".join(ch if ch.isprintable() else " " for ch in (text if isinstance(text, str) and text.strip() else r.reason_phrase)).strip()
        return "" if any(v and x in text for v in sent for x in (v, quote(v, safe=""))) else text[:200]


@dataclass
class Place:
    """One cluster with `person_signin`."""
    client: PersonClient
    auditor: Auditor


class SignIns:
    """Every person's tickets, and the sign-ins under way. In memory only."""

    def __init__(self, settings: Settings, roles: Roles, issuer: str, wall: Callable[[], float], clock: Callable[[], float]):
        self.issuer = issuer
        # Entra serves every tenant from one address, so there the tenant is a part of who the provider is.
        self._provider = issuer.removesuffix("v2.0") if settings.signin != "oidc" else ""
        self._redirect = settings.origin + CALLBACK
        self._dial_timeout = settings.connect_timeout
        self._roles, self._wall, self._clock = roles, wall, clock
        self._places: dict[str, Place] = {}
        self._tickets: dict[tuple[str, str, str], Ticket] = {}
        self._begun: dict[str, Begun] = {}
        self._ending: set[Begun] = set()  # taken out of `_begun`, and Proxmox has not answered yet
        self._problems: dict[tuple[str, str, str], tuple[str, float]] = {}
        self._store = StateStore(settings.state_dir, wall)
        self.limit = RateLimit(settings.writes_per_minute, clock=clock)
        self._allowed = Cache(stale_seconds=0, clock=clock, wall=wall)  # by cluster, sign-in and path

    def add(self, entry: ClusterEntry, auditor: Auditor) -> None:
        if entry.person_signin:
            self._places[entry.id] = Place(PersonClient(entry.endpoints, tls_context(entry.ca), self._dial_timeout, self._clock), auditor)

    def _key(self, person: Person, cid: str) -> tuple[str, str, str]:
        return self.issuer, person.oid, cid

    def _may(self, person: Person, cid: str) -> Identity | None:
        who = self._roles.on(person, cid)
        return who if who is not None and who.is_viewer else None

    def _note(self, key: tuple[str, str, str], problem: str) -> None:
        self._problems[key] = problem, self._wall()

    def problem(self, person: Person, cid: str) -> str | None:
        return self._problems.get(self._key(person, cid), (None, 0))[0]

    # ---- what ends a sign-in ----

    def look(self, person: Person | None) -> None:
        """At every request: what is over goes, and what this person's token now contradicts. None: a job asks, for which nobody's token is here."""
        now = self._wall()
        for key, t in list(self._tickets.items()):
            if now >= t.until or self._clock() >= t.ends or self._roles.entries.get(key[2]) != t.entry:
                del self._tickets[key]
            elif now >= t.got + TICKET_LIFE:
                self._drop(key, t, "Proxmox ends a sign-in that is not used for two hours. Sign in again.")
            elif person is not None and key[:2] == (self.issuer, person.oid) and not self._same(person, t, key[2]) and not person.outdated(t):
                self._drop(key, t, "Your groups have changed since you signed in to Proxmox. Sign in again.")
        for b in self._ending:
            if person is not None and b.who[:2] == (self.issuer, person.oid) and not self._same(person, b, b.who[2]) and not person.outdated(b):
                b.dropped = True
        self._problems = {k: v for k, v in self._problems.items() if now < v[1] + PROBLEM_SECONDS}
        self._begun = {k: b for k, b in self._begun.items() if now < b.at + 2 * BEGUN_SECONDS}  # kept a little longer, to say that it was too late

    def _same(self, person: Person, x: Ticket | Begun, cid: str) -> bool:
        who = self._may(person, cid)
        return who is not None and who.groups == x.groups and who.roles == x.roles

    def _drop(self, key: tuple[str, str, str], t: Ticket, problem: str) -> None:
        if self._tickets.get(key) is t:
            del self._tickets[key]
            self._note(key, problem)

    def forget(self, who: Person, *, cid: str | None = None, route: str, method: str) -> None:
        """Sign-out: of one cluster, or of all. The tickets go first; then the lines of the audit log, which cannot keep one alive."""
        def mine(key: tuple[str, str, str]) -> bool:
            return key[:2] == (self.issuer, who.oid) and cid in (None, key[2])
        gone = {k: t for k, t in self._tickets.items() if mine(k)}
        self._tickets = {k: t for k, t in self._tickets.items() if k not in gone}
        self._begun = {k: b for k, b in self._begun.items() if not mine(b.who)}
        self._problems = {k: v for k, v in self._problems.items() if not mine(k)}
        for b in self._ending:
            b.dropped = b.dropped or mine(b.who)
        for key, t in gone.items():
            try:
                self._places[key[2]].auditor.begin(user=who.user, oid=who.oid, route=route, method=method, target={"realm": t.entry.person_signin},
                                                   params={"as": t.user}).finish(200)
            except AuditError:
                log.error("audit: a sign-out from Proxmox on %s could not be written (the ticket is gone)", key[2])

    # ---- the ticket ----

    async def ticket(self, person: Person, cid: str) -> tuple[Ticket | None, str]:
        """This person's ticket for this cluster, renewed when it is more than an hour old; or None, and why."""
        t = await self._good_now(self._key(person, cid), person)
        return (t, "") if t is not None else (None, self.problem(person, cid) or "Sign in to Proxmox")

    async def _good_now(self, key: tuple[str, str, str], person: Person | None) -> Ticket | None:
        self.look(person)
        t = self._tickets.get(key)
        if t is not None and self._wall() >= t.renew_at:
            async with t.lock:
                if self._tickets.get(key) is t and self._wall() >= t.renew_at:
                    await self._renew(key, t)
            self.look(person)
        if t is None or self._tickets.get(key) is not t or person is not None and not self._same(person, t, key[2]):  # the last: an older session with other groups
            return None
        return t

    # ---- a change with the person's own account ----

    def _sign_in(self, cid: str) -> PersonRefused:
        entry = self._roles.entries.get(cid)
        return PersonRefused(401, f"Sign in to Proxmox on {entry.name if entry else cid} first")

    async def need(self, person: Person, cid: str) -> None:
        """Before a change does anything: refused without a good sign-in."""
        if await self._good_now(self._key(person, cid), person) is None:
            raise self._sign_in(cid)

    async def usable(self, oid: str, cid: str, groups: frozenset[str] | None) -> Ticket:
        """The ticket of exactly this person. groups: theirs when they asked for the change; a sign-in with others does not go on with it."""
        t = await self._good_now((self.issuer, oid, cid), None)
        if t is None:
            raise self._sign_in(cid)
        if groups != t.groups or "admin" not in t.roles:
            raise PersonRefused(403, CHANGED)
        return t

    async def of(self, record: AuditRecord) -> Ticket:
        if record.itself or record.base.get("iss", "") != self.issuer:
            raise RuntimeError("not the record of a person who can sign in here")
        return await self.usable(record.base["oid"], record.base["cluster"], record.groups)

    async def asking(self, person: Person, cid: str) -> Asking | None:
        """For the reads that need this person's own account; None: there is no good sign-in."""
        t = await self._good_now(self._key(person, cid), person)
        return Asking(person.oid, cid, t.id) if t is not None else None

    async def reader(self, person: Person, cid: str) -> Asking:
        """The same for a read without which there is no answer."""
        if (asking := await self.asking(person, cid)) is None:
            raise self._sign_in(cid)
        return asking

    async def asked(self, a: Asking) -> Ticket:
        t = await self._good_now((self.issuer, a.oid, a.cluster), None)
        if t is None or t.id != a.signin:
            raise self._sign_in(a.cluster)
        return t

    async def permissions(self, a: Asking) -> dict[str, dict] | None:
        """What this person may do, by path; None: it could not be read."""
        t = await self.asked(a)
        try:
            return await self._permissions(t)
        except Refused as e:
            if e.status == 401:
                raise self.ended(t) from None
        except NoAnswer:
            pass
        return None

    async def allowed(self, a: Asking, path: str) -> Result | None:
        """The privileges that this person has on one path, for the page's buttons; None: not known. Proxmox's value of a privilege says only whether it holds
        below the path too, so one with 0 is there as well. Nothing is decided by this: Proxmox judges every change itself."""
        async def read() -> list[str]:
            t = await self.asked(a)
            try:
                data, _ = await self._places[a.cluster].client.call("GET", PERMISSIONS, {"path": path}, ticket=t.value)
            except Refused as e:
                raise (self.ended(t) if e.status == 401 else NoAnswer("refused")) from None
            given = data.get(path, {}) if isinstance(data, dict) else None
            if not isinstance(given, dict):
                raise NoAnswer("the answer is not a list of rights")
            return sorted(p for p, below in given.items() if below is not None)
        self._allowed.drop_expired()
        try:
            return await self._allowed.get(f"{a.cluster} {a.signin} {path}", MAY_SECONDS, read)
        except (NoAnswer, PersonRefused):
            return None
        finally:
            self._allowed.keep_newest(MAY_KEPT, f"{a.cluster} ")

    def ended(self, t: Ticket) -> PersonRefused:
        """Proxmox answered 401 to it."""
        for key, x in list(self._tickets.items()):
            if x is t:
                self._drop(key, t, f"Proxmox no longer accepts the sign-in. Sign in again; if that fails, look at whether the account {t.user} is enabled in Proxmox.")
        return self._sign_in(t.entry.id)

    def user(self, oid: str, cid: str) -> str:
        """name@realm, for the audit's line; empty when there is no sign-in."""
        t = self._tickets.get((self.issuer, oid, cid))
        return t.user if t is not None else ""

    async def keep(self, oid: str, cid: str) -> None:
        """While a job of this person runs: the ticket is renewed though nobody uses it, until its end."""
        await self._good_now((self.issuer, oid, cid), None)

    async def _renew(self, key: tuple[str, str, str], t: Ticket) -> None:
        asked = self._wall()
        try:
            data, _ = await self._places[key[2]].client.call("POST", TICKET, {"username": t.user, "password": t.value})
        except Refused as e:
            if e.status < 500:
                self._drop(key, t, f"Proxmox did not renew the sign-in: {e}. Sign in again.")
                return
            data = None
        except NoAnswer:
            data = None
        if data is None:  # the ticket is still good for its own two hours
            t.renew_at = self._wall() + RENEW_AGAIN
        elif not self._good(data, t.user):
            self._drop(key, t, "Proxmox did not renew the sign-in. Sign in again.")
        else:
            t.value, t.csrf, t.got, t.renew_at = data["ticket"], data["CSRFPreventionToken"], asked, asked + RENEW_AFTER

    @staticmethod
    def _good(data: Any, user: str) -> bool:
        """A whole ticket of exactly this user (one that waits for a second factor begins with "PVE:!tfa!")."""
        return isinstance(data, dict) and data.get("username") == user and _word(data.get("ticket")) and data["ticket"].startswith(f"PVE:{user}:") \
            and _word(data.get("CSRFPreventionToken"))

    async def rights(self, person: Person, cid: str) -> tuple[Ticket | None, list[dict] | None, str | None]:
        """(the ticket, what its owner may do, the problem)."""
        t, _ = await self.ticket(person, cid)
        if t is None:
            return None, None, self.problem(person, cid)
        key, got, problem = self._key(person, cid), None, None
        try:
            data = await self._permissions(t)
            if data is not None:
                got = rights(data, t.entry)
            else:
                problem = "Proxmox's answer about your rights could not be read."
        except Refused as e:
            if e.status == 401:
                self._drop(key, t, f"Proxmox no longer accepts the sign-in: {e}. Sign in again; if that fails, look at whether the account {t.user} is enabled in Proxmox.")
            problem = f"Proxmox did not give your rights: {e}."
        except NoAnswer:
            problem = "Proxmox did not answer in time, so your rights could not be read."
        self.look(person)
        if self._tickets.get(key) is not t:  # signed out, or dropped, while Proxmox was asked
            return None, None, self.problem(person, cid)
        return t, got, problem or self.problem(person, cid)

    async def _permissions(self, t: Ticket) -> dict[str, dict] | None:
        """Proxmox's list, and each area's own path. The list has the paths with an entry of their own, but leaves out one where nothing is allowed. So a path that is
        not in it is asked for by itself: the path above does not tell. None: not readable."""
        client, ends = self._places[t.entry.id].client, asyncio.get_running_loop().time() + CALL_SECONDS
        data, endpoint = await client.call("GET", PERMISSIONS, ticket=t.value)
        if not isinstance(data, dict):
            return None
        more = sorted({path for _, path, _ in areas(t.entry)} - data.keys())
        try:
            async with asyncio.timeout_at(ends):
                answers = await asyncio.gather(*(client.call("GET", PERMISSIONS, {"path": p}, ticket=t.value, endpoint=endpoint) for p in more),
                                               return_exceptions=True)
        except TimeoutError:
            raise NoAnswer("no time left") from None
        for path, answer in zip(more, answers):
            if isinstance(answer, BaseException):
                raise answer
            if not isinstance(answer[0], dict):
                return None
            data[path] = answer[0].get(path)
        return data

    # ---- signing in ----

    def _room(self, key: tuple[str, str, str]) -> None:
        now = self._wall()
        live = {k: b for k, b in self._begun.items() if now < b.at + BEGUN_SECONDS}
        mine = [k for k, b in live.items() if b.who[:2] == key[:2]]
        for k in mine[:len(mine) - BEGUN_EACH + 1] if len(mine) >= BEGUN_EACH else []:  # the oldest of this person's own
            del self._begun[k], live[k]
        if len(live) >= BEGUN_ALL:
            raise WriteRefused(503, "too_many_signins", "Too many sign-ins to Proxmox are under way. Try again in a few minutes")

    async def begin(self, who: Identity, entry: ClusterEntry, back: Any) -> str:
        key, realm = self._key(who, entry.id), entry.person_signin
        if not who.token_user:
            raise WriteRefused(409, "no_user_name", "The sign-in to Overvisor gave no user name (preferred_username), so Proxmox's answer could not be compared with it")
        self._room(key)
        try:
            url, endpoint = await self._places[entry.id].client.call("POST", AUTH_URL, {"realm": realm, "redirect-url": self._redirect})
        except Refused as e:
            raise WriteRefused(502, "pve_refused", f"Proxmox did not begin the sign-in: {e}. Look at the realm {realm} in Proxmox") from None
        except NoAnswer:
            raise WriteRefused(503, "cluster_unreachable", "Proxmox did not answer, so the sign-in did not begin") from None
        if https_url(url) is None or _origin(url) != _origin(self.issuer) or not url.startswith(self._provider):
            raise WriteRefused(502, "other_provider", f"The realm {realm} of {entry.name} uses another sign-in provider than Overvisor")
        asked = parse_qs(urlsplit(url).query, keep_blank_values=True)
        state = asked.get("state", [])
        if len(state) != 1 or not _word(state[0], 1024) or self._hash(state[0]) in self._begun:
            raise WriteRefused(502, "pve_refused", "Proxmox's answer has no usable state, so the sign-in did not begin")
        self._room(key)
        self._problems.pop(key, None)
        self._begun[self._hash(state[0])] = Begun(key, entry, endpoint, who.groups, who.roles, safe_back(back, entry.id), self._wall(), who.iat)
        return url if "login_hint" in asked else f"{url}{'&' if '?' in url else '?'}login_hint={quote(who.token_user, safe='')}"

    @staticmethod
    def _hash(state: str) -> str:
        return hashlib.sha256(state.encode()).hexdigest()

    async def end(self, person: Person, state: Any, code: Any) -> str:
        """The provider sent the browser back. Returns where it goes now: the page that was kept, or the first page when this is nothing that this person began."""
        b = self._begun.pop(self._hash(state), None) if _word(state, 1024) else None
        if b is None:
            return "/"
        cid = b.who[2]
        if b.who != self._key(person, cid):
            log.warning("a sign-in to Proxmox on %s came back with another person than the one who began it: refused", cid)
            return "/"
        who = self._may(person, cid)
        if who is None:
            return "/"
        problem = None
        if self._wall() >= b.at + BEGUN_SECONDS:
            problem = "The sign-in to Proxmox took longer than five minutes. Sign in again."
        elif self._roles.entries.get(cid) != b.entry or not self._same(person, b, cid):
            problem = "Your groups or the settings of the cluster changed during the sign-in to Proxmox. Sign in again."
        elif not _word(code):
            problem = "The sign-in provider did not finish the sign-in to Proxmox. Look at whether your account may use the application of Proxmox there."
        if problem is None:
            self._ending.add(b)
            try:
                problem = await self._login(who, b, state, code)
            finally:
                self._ending.discard(b)
        if problem and not b.dropped:
            self._note(b.who, problem)
        return b.back

    def _taken(self, key: tuple[str, str, str], user: str) -> bool:
        """Another person holds a ticket for this user of this cluster: a provider may give two people one name."""
        return any(k[2] == key[2] and k[:2] != key[:2] and t.user == user for k, t in self._tickets.items())

    def _not_theirs(self, key: tuple[str, str, str], user: str, keep: bool = False) -> str | None:
        """Why this person may not have this account: it is kept for the first one who signs in with it. A list that cannot be read or written refuses everybody."""
        try:
            accounts = self._store.pve_accounts()
            mine = accounts.setdefault(key[2], {})
            owner = mine.setdefault(user, list(key[:2]))
            if owner != list(key[:2]):
                log.warning("Proxmox on %s: %s belongs to another person's sign-in: refused", key[2], user)
                return f"{OWNED}: {user} was first used here by somebody else. Tell an admin."
            if keep:
                self._store.save_pve_accounts(accounts)
        except StateError as e:
            log.error("whose an account of Proxmox is cannot be looked up, so nobody can sign in to Proxmox: %s", e)
            return "Overvisor could not look up whose this Proxmox account is, so nobody can sign in to Proxmox now. Tell an admin: the API's log says why."
        return None

    async def _login(self, who: Identity, b: Begun, state: str, code: str) -> str | None:
        """Ends the sign-in on the node that began it, once. Proxmox may create the user then, so the audit log has its line first."""
        place, realm, user = self._places[b.entry.id], b.entry.person_signin, f"{who.token_user}@{b.entry.person_signin}"
        try:
            record = place.auditor.begin(user=who.user, oid=who.oid, role_from=who.role_from, route=CALLBACK, method="GET", target={"realm": realm}, params={"as": user})
        except AuditError:
            return "The audit log could not be written, so the sign-in to Proxmox was not finished."
        taken = f"Another person is signed in to Proxmox as {user} here, so the sign-in was refused. Tell an admin: two people have the same user name at the sign-in provider."
        if self._taken(b.who, user):  # before the call: it could set the account's groups
            record.finish(409, error="not sent: another person holds a ticket for this user")
            return taken
        if why := self._not_theirs(b.who, user):
            record.finish(409, error=f"not sent: {why}")
            return why
        asked, asked_clock = self._wall(), self._clock()
        try:
            data, _ = await place.client.call("POST", LOGIN, {"state": state, "code": code, "redirect-url": self._redirect}, endpoint=b.endpoint)
            if isinstance(data, dict) and data.get("username") != user:
                record.finish(403, error="Proxmox signed in another user: the ticket was dropped")
                log.warning("Proxmox on %s signed in another user than the person who asked (%s): the ticket was dropped", b.entry.id, who.user)
                return f"Proxmox signed in another account than {user}, so the sign-in was dropped. Sign in with the account that you use for Overvisor."
            if not self._good(data, user):
                record.finish(502, error="Proxmox's answer has no usable ticket")
                return "Proxmox's answer to the sign-in could not be used."
        except Refused as e:
            record.finish(502, error=f"Proxmox {e.status}: {e.text}")
            return f"Proxmox refused the sign-in: {e}. It says no more than this. Look at whether the account {user} is enabled in Proxmox, and at the realm {realm}."
        except NoAnswer:
            record.finish(504, error="sent, no answer")
            return "Proxmox did not answer the sign-in. Sign in again."
        except BaseException:  # cancelled, too: the line of the result is always written
            record.finish(500, error="not finished")
            raise
        if b.dropped:
            record.finish(409, error="signed out, or other groups, in the meantime: the ticket was dropped")
            return None
        if self._taken(b.who, user):  # both were under way
            record.finish(409, error="another person holds a ticket for this user: the new one was dropped")
            return taken
        if why := self._not_theirs(b.who, user, keep=True):
            record.finish(409, error=f"the ticket was dropped: {why}")
            return why
        seconds = b.entry.person_signin_hours * 3600
        self._tickets[b.who] = Ticket(data["ticket"], data["CSRFPreventionToken"], user, b.entry, b.groups, b.roles, asked, asked + seconds, asked_clock + seconds, asked, asked + RENEW_AFTER, who.iat)
        self._problems.pop(b.who, None)
        record.finish(200)
        return None


def intended(request: Request, origin: str) -> None:
    """Refused when another site could have sent it."""
    if request.headers.get("x-overvisor-intent") != "1":
        raise WriteRefused(403, "csrf", "Missing X-Overvisor-Intent header")
    if request.headers.get("origin") not in (None, origin):
        raise WriteRefused(403, "csrf", "Cross-origin write refused")


class BeginBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    back: Any = None  # anything but a page of this cluster is its first page


def register(app: FastAPI, signins: SignIns, entry: ClusterEntry, origin: str, wall: Callable[[], float], path_of: Callable[[str], Awaitable[str]]) -> None:
    """The routes of one cluster. `path_of`: the checked path in Proxmox's rights for what `may` is asked about. Whoever has a role on it has them; app/main.py's ClusterRoute has seen to that."""

    async def signin_gate(request: Request) -> Identity:
        who = request.state.identity
        intended(request, origin)
        if not entry.person_signin:
            raise WriteRefused(409, "off", "This cluster has no sign-in to Proxmox for each person")
        if request.method == "POST" and not signins.limit.allow(who.oid):  # a sign-out asks Proxmox nothing
            raise WriteRefused(429, "rate_limited", "Too many sign-ins to Proxmox in a minute; wait a moment")
        return who

    async def state(who: Identity) -> dict:
        t, may, problem = await signins.rights(who, entry.id) if entry.person_signin else (None, None, None)
        return {"data": {"mode": "on" if entry.person_signin else "off", "realm": entry.person_signin, "signed_in": t is not None, "as": t.user if t else None,
                         "since": int(t.since) if t else None, "until": int(t.until) if t else None, "problem": problem, "rights": may,
                         "changes": "person" if entry.person_signin else None},
                "fetched_at": wall(), "stale": False}

    @app.get("/api/v1/pve-signin")
    async def pve_signin(request: Request):
        return await state(request.state.identity)

    @app.get("/api/v1/pve-signin/may")
    async def pve_signin_may(request: Request, on: str):
        path = await path_of(on)
        asking = await signins.asking(request.state.identity, entry.id) if entry.person_signin and path else None
        got = await signins.allowed(asking, path) if asking is not None else None
        return {"data": None if got is None else {"path": path, "privileges": got.value}, "fetched_at": wall() if got is None else got.fetched_at, "stale": False}

    @app.post("/api/v1/pve-signin")
    async def pve_signin_begin(body: BeginBody, who: Identity = Depends(signin_gate)):
        return {"go": await signins.begin(who, entry, body.back)}

    @app.delete("/api/v1/pve-signin")
    async def pve_signin_forget(who: Identity = Depends(signin_gate)):
        signins.forget(who, cid=entry.id, route="/api/v1/pve-signin", method="DELETE")
        return await state(who)


def register_root(app: FastAPI, signins: SignIns) -> None:
    @app.get(CALLBACK)
    async def pve_signin_callback(request: Request):
        q = request.query_params
        state, code = (q[k] if len(q.getlist(k)) == 1 else None for k in ("state", "code"))
        return RedirectResponse(await signins.end(request.state.person, state, code), status_code=303)
