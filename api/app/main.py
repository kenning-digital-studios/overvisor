# SPDX-License-Identifier: AGPL-3.0-or-later
"""overvisor-api: the fixed read routes (LIVE-01) and write routes (ACT-01, app/writes.py). Run with
    uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8000 --no-proxy-headers --no-server-header --no-access-log

Every route maps to one FleetReader method of the front end (src/data/types.js). There is no generic pass-through:
paths sent to Proxmox are built here from fixed templates and validated values, and no client query string or path
is forwarded. Every response is `{"data": ..., "fetched_at": <epoch s>, "stale": <bool>}` except /meta and /healthz.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import secrets
import sys
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse

from starlette.datastructures import Headers
from starlette.routing import BaseRoute, Match

from . import backupcopies, backuplists, balsettings, clusterview, freshsignin, fwcluster, fwview, fwwatch, fwwrite, imports, ips, moves, netview, netwatch, netreads, netwrite, ops01, personpve, prov, sdnview, sdnwatch, sdnwrite, writes
from .audit import Auditor, legacy_cluster
from .state import StateStore, entry_fingerprint, read_cluster_ids, write_cluster_ids
from .clusters import ClusterEntry, Roles, checked_access, from_settings, load_registry
from .auth import AuthError, Discovery, KeyCache, OidcVerifier, Person, Verifier, end_session_url, fetch_jwks_from, oidc_key
from .cache import Cache, Result
from .config import ConfigError, EmailList, Settings, load_settings, read_ops_token, read_token, tls_context
from .ctstate import CtStates
from .pve import CallStats, PveClient, PveError, PveHttpError, PveNoAnswer, PveUnauthorized, PveUnreachable, current_stats, single
from .pve_ops import PveOpsClient
from .hardware import BRIDGE_RE, ISO_VOLID_RE, sanitize_pending
from .redact import redact
from . import lxc, lxcview

MAX_BODY = 64 * 1024  # ACT-01: 64 KB per request (uploads come in OPS-01 on their own location)
# OPS-01: the one route whose body is a file (upload of an ISO, a template or an import file), streamed through, 16 GiB at most.
UPLOAD_PATH_RE = re.compile(r"^/api/v1/(?:clusters/[a-z][a-z0-9-]{1,30}/)?nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/storage/[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]/upload\Z")
UPLOAD_MAX = 16 * 2**30
ME_PATH_RE = re.compile(r"^/api/v1/(?:clusters/[a-z][a-z0-9-]{1,30}/)?me\Z")  # needs a valid token, no role
SIGN_OUT = "/api/v1/sign-out"  # the same
# oauth2-proxy's session cookie (cookie_name in deploy/oauth2-proxy.cfg), which it splits when it is larger than 4 KB
SESSION_COOKIES = ("_overvisor_oauth2", *(f"_overvisor_oauth2_{i}" for i in range(10)))

NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}\Z")  # for node names that come from Proxmox itself
VMID_RE = re.compile(r"^[0-9]{3,9}\Z")
TIMEFRAMES = ("hour", "day", "week")

# Cache TTLs in seconds (LIVE-01).
TTL = {
    "resources": 5, "status": 5, "ha_status": 5, "ha_rules": 5, "nodes": 5,
    "storage": 15, "rrd_hour": 30, "rrd_day": 300, "rrd_week": 300,
    "live": 30,  # 30 s (a miss is ~59 Proxmox calls); the work order had 10
    "vm": 10,  # not in the work order: config/status/snapshots of one guest, fetched when its page opens
    "version": 60,  # not in the work order: /version for /meta
    # VM-01: the hardware forms' choice lists
    "isos": 30, "capabilities": 300, "bridges": 60, "mappings": 60,
    # FW-01: the cluster's and the nodes' firewall; every guest's
    "firewall": 30, "firewall_guests": 60, "firewall_choices": 60, "firewall_versions": 600,
    "network": 30,  # NET-01: every node's interfaces, and what the cluster says that uses them
    "sdn_dry_run": 5,  # SDN-01: asked for by a click, so nearly always read now
}
# VM-01: apidoc pve-storage-content values a storage list can be filtered by.
STORAGE_CONTENT = ("images", "rootdir", "iso", "vztmpl", "backup", "snippets", "import")
STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]\Z")  # pve-storage-id
LIVE_CONCURRENCY = 8
# Large per-guest counters and flag lists the console never reads (the same fields the fixture build drops).
LIVE_DROP_GUEST = ("blockstat", "nics", "proxmox-support")

access_log = logging.getLogger("overvisor.access")
log_pve = logging.getLogger("overvisor.pve")


class BadRequest(Exception):
    pass


class NotFound(Exception):
    pass


def _setup_logging() -> None:
    if not access_log.handlers:
        h = logging.StreamHandler(sys.stdout)
        h.setFormatter(logging.Formatter("%(message)s"))
        access_log.addHandler(h)
        access_log.setLevel(logging.INFO)
        access_log.propagate = False
    for name in ("overvisor.pve", "overvisor.clusters"):  # CLU-01: the registry check logs on its own logger
        pve_log = logging.getLogger(name)
        if not pve_log.handlers:
            h = logging.StreamHandler(sys.stderr)
            h.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
            pve_log.addHandler(h)
            pve_log.setLevel(logging.INFO)
            pve_log.propagate = False
    # httpx/httpcore log request lines at INFO/DEBUG; keep them quiet: nothing is gained. websockets logs the address and every header at DEBUG,
    # which are the console's ticket and the person's.
    for name in ("httpx", "httpcore", "websockets"):
        logging.getLogger(name).setLevel(logging.WARNING)


def _user(request: Request) -> str:
    """The caller for the access log: from the verified ID token only (ACT-01), never from X-Forwarded-Email."""
    who = getattr(request.state, "person", None)
    return who.user if who is not None else "-"


class ClusterRuntime:
    """One cluster as the API serves it: its own FastAPI app (every pre-CLU-01 route, with its own read and ops
    client, cache, single-flight, rate limits, IP cache, node list and jobs) and what the registry check found."""

    def __init__(self, entry: ClusterEntry, app: FastAPI | None, client: PveClient | None, ops: PveOpsClient | None,
                 problem: str | None = None):
        self.entry = entry
        self.app = app
        self.client = client
        self.ops = ops
        self.problem = problem  # "misconfigured: …" when its files could not be read; the others go on
        self.pve_cluster_id: str | None = None  # Proxmox's cluster-id from /cluster/status, once read
        self.pve_name: str | None = None
        self.duplicate_of: str | None = None
        self.identity_checked = False  # /cluster/status read at least once (a standalone node has no cluster-id)
        self.identify_after = 0.0  # monotonic: no identity re-check before this (after a failure)
        self.down_until = 0.0  # monotonic: /clusters answers "unreachable" without waiting until then (review L2)
        self.identifying: asyncio.Task | None = None  # the one identity check in flight (re-review R4)
        self.persisted_cluster_id: str | None = None  # last read in an earlier run (<state dir>/cluster-ids.json, V1)
        self.duplicate_basis: str | None = None  # "live" or "persisted": what duplicate_of was decided on
        self.summarizing: asyncio.Task | None = None  # the one /clusters summary in flight (re-review R5)

    @property
    def state(self) -> str:
        if self.problem:
            return "misconfigured"
        if self.duplicate_of:
            return "duplicate"
        return "ok"


@dataclass(frozen=True)
class IdentityChecks:
    """What ClusterRoute and /api/v1/clusters need of the identity checks (built in create_app)."""
    ensure: Callable  # (rt, *, force=False) -> asyncio.Task | None
    waits_for: Callable  # (cid) -> [ids not yet identified that cid must wait for]
    pending_text: Callable  # (cid, waits, named) -> str; named: Roles.named for the person who reads it
    wait: float  # how long a request waits for those checks before it answers 503
    unconfirmed: Callable = lambda cid: []  # (cid) -> earlier ids not yet read in this run (they never block it)
    status: Callable = lambda cid, named: {}  # (cid, named) -> the duplicate_check fields for /api/v1/clusters


CLUSTER_PATH_RE = re.compile(r"^/api/v1/clusters/([^/]*)(/.*)?\Z")
IDENTIFY_RETRY = 30.0  # seconds between identity re-checks of a cluster that could not be read (review H2, L2)
STARTUP_IDENTIFY_WAIT = 3.0  # start-up waits this long for the identity checks; the rest go on in the background
# Verification V1: a later entry waits for an earlier entry that is unreachable AND was never read (no persisted
# cluster-id) at most this long after start-up; then it is served and /clusters says the duplicate check is pending.
IDENTITY_DEADLINE = 20.0


def ws_access(scope, status: int, note: str, person: Person | None) -> None:
    """An access line for a websocket the cluster router refuses (unknown, misconfigured or duplicate cluster): the
    HTTP middleware does not run for websockets (review M1)."""
    client = scope.get("client")
    access_log.info(json.dumps({
        "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "user": person.user if person else "-", "oid": person.oid if person else None, "auth": note,
        "client": client[0] if client else None, "method": "WEBSOCKET",
        "cluster": (scope.get("overvisor.cluster") or "")[:40] or None, "route": "unmatched",
        "path": str(scope.get("path", ""))[:200], "status": status, "ms": 0.0}, separators=(",", ":")))


class ClusterRoute(BaseRoute):
    """CLU-01: `/api/v1/clusters/{cid}/<route>` → that cluster's app at `/api/v1/<route>`; any other `/api/v1/…` path
    (the pre-CLU-01 routes, deprecated) → the default cluster's app unchanged. The cluster's app sees the request
    exactly as before CLU-01, so every handler, guard rail and audit line is the same code for every cluster.

    The role is decided here too, for the cluster whose app is then called, and before anything is said about that cluster or
    asked of it: one on which the person has no role is answered like one that does not exist."""

    def __init__(self, runtimes: dict[str, ClusterRuntime], default: str, *, roles: Roles, verifier: Verifier, identity=None, clock=time.monotonic):
        self.runtimes = runtimes
        self.roles = roles
        self.verifier = verifier  # for websockets, which the middleware does not see
        self.default = default
        self.identity = identity  # IdentityChecks: single-flight /cluster/status reads and what is still unchecked
        self.clock = clock

    def matches(self, scope):
        if scope["type"] not in ("http", "websocket"):
            return Match.NONE, {}
        path = scope["path"]
        m = CLUSTER_PATH_RE.fullmatch(path)
        if m:
            return Match.FULL, {"overvisor.cluster": m[1], "overvisor.rest": m[2] or "", "overvisor.alias": False}
        if path.startswith("/api/v1/") and path not in ("/api/v1/clusters", "/api/v1/attention", "/api/v1/site", personpve.CALLBACK, freshsignin.ROUTE, freshsignin.CALLBACK):
            return Match.FULL, {"overvisor.cluster": self.default, "overvisor.rest": path[len("/api/v1"):],
                                "overvisor.alias": True}
        return Match.NONE, {}

    @staticmethod
    def _duplicate(cid: str, rt: ClusterRuntime, named: Callable) -> tuple[int, dict]:
        first = named([rt.duplicate_of])
        basis = f"; {first} is unreachable, compared with its last-read cluster-id" if rt.duplicate_basis == "persisted" else ""
        return (409, {"error": "duplicate_cluster", "detail": f"{cid} is the same Proxmox cluster as "
                      f"{first} (cluster-id {rt.pve_cluster_id}{basis}); only {first} is served"})

    async def _person(self, scope) -> tuple[Person | None, str | None]:
        """Who asks, and why nobody. The middleware has checked a request's token; a websocket's is checked here only where clusters have
        groups of their own (else the console alone does, app/console.py)."""
        if scope["type"] == "http":
            return Request(scope).state.person, None
        if not self.roles.limited:
            return None, None
        try:
            return await self.verifier.verify(Headers(scope=scope).get("authorization")), None
        except AuthError as e:
            return None, e.reason

    async def handle(self, scope, receive, send):
        cid = scope["overvisor.cluster"]
        rt = self.runtimes.get(cid)
        rest = scope["overvisor.rest"]
        refusal = None
        person, no_token = await self._person(scope)
        who = self.roles.on(person, cid) if person is not None else None
        if who is None and (scope["type"] == "http" or self.roles.limited):
            rt = None
        if rt is None and person is not None and scope["overvisor.alias"] and rest == "/me" and scope.get("method") == "GET" and not self.roles.seen(person):
            await JSONResponse(writes.me_answer(person, [], False, self.roles.why_none(person), self.roles.own_sign_out))(scope, receive, send)  # no role anywhere: the one place that says why
            return

        def named(cids):
            return ", ".join(cids) if person is None else self.roles.named(person, cids)  # None: a websocket, whose refusals say nothing
        if rt is None:
            refusal = (404, {"error": "not_found", "detail": "unknown cluster"})
        elif rt.state == "misconfigured":
            refusal = (503, {"error": "cluster_misconfigured", "detail": f"{cid}: {rt.problem}"})
        elif rt.state == "duplicate":
            refusal = self._duplicate(cid, rt, named)
        elif not rest:
            refusal = (404, {"error": "not_found", "detail": "no route"})
        if refusal is None and cid != self.default and self.identity is not None:
            # Review H2, re-review R3, verification V1: a non-default cluster is served only once its own cluster-id
            # has been read and compared with the earlier entries': live, or, for an earlier entry that has not
            # answered in this run, its cluster-id persisted from an earlier run. An earlier entry that has never
            # been read is waited for only until IDENTITY_DEADLINE after start-up (then: served, check pending). Its
            # own check is always tried now (single-flight, R4), even inside identify_after: it replaces this
            # request's own upstream call (R5). Earlier entries are re-checked at most every IDENTIFY_RETRY seconds.
            for w in self.identity.unconfirmed(cid):
                self.identity.ensure(self.runtimes[w])  # in the background; never waited for here unless in `waits`
            waits = self.identity.waits_for(cid)
            if waits:
                tasks = [t for w in waits if (t := self.identity.ensure(self.runtimes[w], force=(w == cid)))]
                if tasks:
                    await asyncio.wait(tasks, timeout=self.identity.wait)
                waits = self.identity.waits_for(cid)
            if rt.state == "duplicate":
                refusal = self._duplicate(cid, rt, named)
            elif waits:
                refusal = (503, {"error": "identity_not_checked", "detail": self.identity.pending_text(cid, waits, named)})
        if refusal is not None:
            if scope["type"] == "websocket":
                ws_access(scope, refusal[0], no_token or refusal[1]["error"], person)
                await send({"type": "websocket.close", "code": 4404})
                return
            await JSONResponse(refusal[1], status_code=refusal[0])(scope, receive, send)
            return
        if scope["type"] == "http":
            Request(scope).state.identity = who
        child = dict(scope)
        child["path"] = "/api/v1" + rest
        child["raw_path"] = child["path"].encode()
        child["overvisor.path"] = scope["path"]  # the path as called, for the console's own access line
        child["root_path"] = ""
        for k in ("route", "endpoint", "path_params", "app"):
            child.pop(k, None)
        scope["overvisor.child"] = child  # the access log reads the cluster app's matched route from here
        # GEN-01: node names are never guessed. A non-default cluster's come from the same /cluster/status read as its
        # identity (above); the default cluster's are read here, before the first request that names a node.
        if not rt.app.state.known_nodes and any(
                r.matches(child)[0] == Match.FULL and ("{node}" in r.path or r.path == "/api/v1/ips" or scope.get("method") != "GET" or b"node=" in
                                                       scope.get("query_string", b"")) for r in rt.app.routes):
            try:
                await rt.app.state.read_nodes()
            except PveError:
                pass  # check_node then answers cluster_unreachable: without the list no name can be checked
        await rt.app(child, receive, send)


def _open_client(s: Settings, clock) -> PveClient:
    return PveClient(s.endpoints, s.token_id, read_token(s.token_file), tls_context(s.ca_file),
                     connect_timeout=s.connect_timeout, read_timeout=s.read_timeout,
                     penalty_seconds=s.penalty_seconds, clock=clock)


def _open_ops(entry: ClusterEntry, s: Settings, clock) -> tuple[PveOpsClient | None, str | None]:
    if entry.person_signin:  # changes are made with each person's own account: a token that is not there or not usable stops none of them
        try:
            secret = read_ops_token(s.ops_token_file) if entry.has_ops else None
        except ConfigError:
            secret = None
        if secret is None and entry.has_ops:
            logging.getLogger("overvisor.pve").warning("%s: the ops token file %s is missing or unusable: no firewall change that may need an undo, and no change of SDN", entry.id, s.ops_token_file)
        return _ops_client(s, secret, clock), None
    if not entry.has_ops:
        return None, f"Read-only: no ops token for {entry.id} in clusters.json"
    secret = read_ops_token(s.ops_token_file)
    if secret is None:
        reason = f"the ops token file {s.ops_token_file} is missing or unusable"
        logging.getLogger("overvisor.pve").warning("%s: writes not configured: %s; reads go on", entry.id, reason)
        return None, reason
    return _ops_client(s, secret, clock), None


def _ops_client(s: Settings, secret: str | None, clock) -> PveOpsClient:
    return PveOpsClient(s.endpoints, s.ops_token_id, secret, tls_context(s.ca_file),
                        connect_timeout=s.connect_timeout, penalty_seconds=s.penalty_seconds,
                        clock=clock, token_file=s.ops_token_file or None)


def _verifier(s: Settings, jwks_fetch, clock, wall) -> Verifier:
    """Who may call: Entra's tokens, or another OpenID Connect provider's (OIDC-01)."""
    if s.signin != "oidc":
        return Verifier(s.tenant_id, s.client_id, s.view_group, s.admin_group,
                        KeyCache(jwks_fetch or fetch_jwks_from(
                            f"https://login.microsoftonline.com/{s.tenant_id}/discovery/v2.0/keys"), clock=clock),
                        wall=wall)
    discovery = Discovery(s.oidc_issuer, tls_context(s.oidc_ca_file, "OVERVISOR_OIDC_CA_FILE: ") if s.oidc_ca_file else True)
    return OidcVerifier(s.oidc_issuer, s.client_id,
                        KeyCache(jwks_fetch or discovery.fetch, clock=clock, provider=s.oidc_name, read_key=oidc_key),
                        view_group=s.view_group, admin_group=s.admin_group, groups_claim=s.oidc_groups_claim,
                        emails=EmailList(s.signin_emails_file) if s.signin_emails_file else None,
                        accept_missing_email_verified=s.accept_missing_email_verified,
                        discovery=discovery, wall=wall)


def create_app(
    settings: Settings | None = None,
    *,
    client: PveClient | None = None,
    ops: PveOpsClient | None | bool = True,
    jwks_fetch: Callable[[], Awaitable[dict]] | None = None,
    clock: Callable[[], float] = time.monotonic,
    wall: Callable[[], float] = time.time,
    clusters: list[ClusterEntry] | None = None,
    env: dict | None = None,
) -> FastAPI:
    """`ops`: True builds the write client from settings (None when the ops token file is missing); tests pass a
    client or None. `jwks_fetch`: the provider's keys (tests pass their own).

    CLU-01: `clusters` is the registry (tests pass one; otherwise app/clusters.py reads clusters.json, or builds the
    one pre-CLU-01 cluster from the environment). `client` and `ops`, when given, are the first (default) cluster's
    clients; every other cluster's are built from its entry."""
    settings = settings or load_settings()
    _setup_logging()
    if clusters is None:
        if client is not None:
            clusters, source = [from_settings(settings)], "test"
        else:
            clusters, source = load_registry(settings, os.environ if env is None else env)
    else:
        source = "given"
    clusters = [checked_access(e, settings) for e in clusters]
    roles = Roles(clusters)
    default_id = clusters[0].id
    verifier = _verifier(settings, jwks_fetch, clock, wall)
    root_auditor = Auditor(settings.audit_dir, wall=wall, issuer=verifier.issuer)
    legacy_id = legacy_cluster(settings.state_dir, default_id, {c.id for c in clusters})  # review L4: old lines stay with their cluster
    backup_servers = backupcopies.open_readers(settings, clock, wall)  # BKP-02: shared by all clusters
    runtimes: dict[str, ClusterRuntime] = {}
    signins = personpve.SignIns(settings, roles, verifier.issuer, wall, clock)  # each person's own tickets of Proxmox
    fresh = freshsignin.FreshSignIns(settings, roles, verifier, lambda cid: root_auditor.for_cluster(cid, legacy_id), wall, clock)
    roles.own_sign_out = roles.own_sign_out or fresh.on
    peers = moves.Peers()  # each cluster's app sees the others through it, for moving a VM there
    for i, entry in enumerate(clusters):
        cs = entry.settings(settings)
        is_default = i == 0
        try:
            c = client if (is_default and client is not None) else _open_client(cs, clock)
        except ConfigError as e:
            if is_default:
                raise  # as before CLU-01: the default cluster's read token or CA missing stops the process
            logging.getLogger("overvisor.clusters").error("cluster %s: %s; the other clusters go on", entry.id, e)
            runtimes[entry.id] = ClusterRuntime(entry, None, None, None, problem=str(e))
            continue
        if is_default and ops is not True:
            o, reason = (None if ops is False else ops), None
            if o is None and not entry.has_ops:
                reason = f"Read-only: no ops token for {entry.id} in clusters.json"
        else:
            try:
                o, reason = _open_ops(entry, cs, clock)
            except ConfigError as e:
                o, reason = None, str(e)
        auditor = root_auditor.for_cluster(entry.id, legacy_id)  # every audit line carries its cluster
        app_c = _cluster_app(entry, cs, c, o, reason, verifier, auditor, clock, wall, is_default, backup_servers, peers, roles, signins, fresh)
        runtimes[entry.id] = ClusterRuntime(entry, app_c, c, o)
    logging.getLogger("overvisor.clusters").info("clusters (%s): %s", source, ", ".join(f"{k}={r.state}" for k, r in runtimes.items()))
    default_rt = runtimes[default_id]

    clusters_log = logging.getLogger("overvisor.clusters")
    background: set[asyncio.Task] = set()  # re-review R4: every task the API starts, cancelled and awaited at shutdown

    def _reap(t: asyncio.Task) -> None:
        background.discard(t)
        if not t.cancelled() and t.exception() is not None:  # retrieved, so never "Task exception was never retrieved"
            clusters_log.warning("background task failed: %s", type(t.exception()).__name__)

    def spawn(coro) -> asyncio.Task:
        t = asyncio.create_task(coro)
        background.add(t)
        t.add_done_callback(_reap)
        return t

    for rt in runtimes.values():
        if rt.app is not None:
            rt.app.state.fw_watch.k.spawn = spawn
            rt.app.state.net_watch.k.spawn = spawn
            rt.app.state.sdn_lock.k.spawn = spawn

    async def identify(rt: ClusterRuntime) -> None:
        """Read Proxmox's cluster-id (cluster/status) and mark a second entry for the same cluster as duplicate.
        Never raises (re-review R4): any failure is logged by type and holds the next try for IDENTIFY_RETRY s."""
        if rt.client is None:
            return
        try:
            rows = await asyncio.wait_for(rt.client.get("/cluster/status"), timeout=settings.read_timeout + 1)
            note_identity(rt, rows)
            if rt.app is not None and isinstance(rows, list):  # the cluster's node names, from the same read
                rt.app.state.known_nodes.update(e["name"] for e in rows if isinstance(e, dict)
                                                and e.get("type") == "node" and isinstance(e.get("name"), str))
        except (PveError, asyncio.TimeoutError, OSError):
            rt.identify_after = clock() + IDENTIFY_RETRY  # unreachable: listed as such, never blocks the others
        except Exception as e:  # noqa: BLE001 — anything else: log the type only (never a body or a header)
            clusters_log.warning("cluster %s: identity check failed: %s", rt.entry.id, type(e).__name__)
            rt.identify_after = clock() + IDENTIFY_RETRY

    def ensure_identity(rt: ClusterRuntime, *, force: bool = False) -> asyncio.Task | None:
        """The one identity check of `rt` in flight (re-review R4: routes, /clusters and start-up share
        rt.identifying), started if needed. Without `force`, not before rt.identify_after."""
        if rt.client is None or rt.identity_checked:
            return None
        if rt.identifying is not None and not rt.identifying.done():
            return rt.identifying
        if not force and clock() < rt.identify_after:
            return None
        rt.identifying = spawn(identify(rt))
        return rt.identifying

    started = clock()
    # W2: a persisted id counts only while its entry still has the endpoints and CA it was read through.
    fingerprints = {rid: entry_fingerprint(r.entry.endpoints, r.entry.ca) for rid, r in runtimes.items()}
    persisted = read_cluster_ids(settings.state_dir, fingerprints)
    for rid, val in persisted.items():
        runtimes[rid].persisted_cluster_id = val

    def identity_unconfirmed(cid: str) -> list[str]:
        """Earlier entries (with a client) whose cluster-id has not been read in this run."""
        out = []
        for rid, r in runtimes.items():
            if rid == cid:
                break
            if r.client is not None and not r.identity_checked:
                out.append(rid)
        return out

    def identity_waits_for(cid: str) -> list[str]:
        """What `cid` must wait for before it is served (re-review R3, verification V1): its own first read, and an
        earlier entry only while it has never been read (no persisted cluster-id either) and start-up was less than
        IDENTITY_DEADLINE ago. The default cluster waits for nothing; a healthy, unique cluster is never blocked for
        longer than the deadline by another one."""
        if cid == default_id:
            return []
        out = []
        early = clock() - started < IDENTITY_DEADLINE
        for rid in identity_unconfirmed(cid):
            if runtimes[rid].persisted_cluster_id is None and early:
                out.append(rid)
        rt = runtimes.get(cid)
        if rt is not None and rt.client is not None and not rt.identity_checked:
            out.append(cid)
        return out

    def identity_pending_text(cid: str, waits: list[str], named: Callable) -> str:
        others = [w for w in waits if w != cid]
        parts = []
        if cid in waits:
            parts.append(f"{cid}'s cluster-id has not been read yet")
        if others:
            parts.append(f"{named(others)} (earlier in clusters.json) not yet identified")
        return f"{cid}: identity not yet checked ({'; '.join(parts)}); the duplicate check is pending, try again shortly"

    def identity_status(cid: str, named: Callable) -> dict:
        """The duplicate_check fields of a /api/v1/clusters row."""
        if cid == default_id:
            return {"duplicate_check": "n/a"}
        rt = runtimes[cid]
        waits = identity_waits_for(cid)
        if waits:
            return {"duplicate_check": "pending", "duplicate_check_blocks": True,
                    "duplicate_check_detail": identity_pending_text(cid, waits, named)}
        unread = identity_unconfirmed(cid)
        never = [w for w in unread if runtimes[w].persisted_cluster_id is None]
        stored = [w for w in unread if runtimes[w].persisted_cluster_id is not None]
        if rt.duplicate_of is None and never:
            return {"duplicate_check": "pending", "duplicate_check_blocks": False,
                    "duplicate_check_detail": f"{cid} is served, but {named(never)} (earlier in clusters.json) has "
                    f"not been read since start-up and has no recorded cluster-id: the duplicate check runs when it answers"}
        out = {"duplicate_check": "done", "duplicate_check_blocks": False}
        if stored and rt.duplicate_of is None:
            out["duplicate_check_detail"] = (f"compared with the last-read cluster-id of {named(stored)} "
                                             f"(not read since start-up)")
        return out

    identity = IdentityChecks(ensure=ensure_identity, waits_for=identity_waits_for, pending_text=identity_pending_text,
                              wait=settings.read_timeout + 1.5, unconfirmed=identity_unconfirmed, status=identity_status)

    peers.connect(runtimes, identity)

    def note_identity(rt: ClusterRuntime, rows) -> None:
        if not isinstance(rows, list):
            return
        rt.identity_checked = True
        row = next((r for r in rows if isinstance(r, dict) and r.get("type") == "cluster"), None)
        if row is None:
            return  # a standalone node: no cluster-id to compare
        cid = row.get("cluster-id")
        rt.pve_name = str(row.get("name") or "") or None
        if not isinstance(cid, str) or not cid or rt.pve_cluster_id == cid:
            return
        rt.pve_cluster_id = cid
        persist()
        mark_duplicates()

    def persist() -> None:
        """Verification V1: each entry's last-read cluster-id, kept across restarts (an entry not read in this run
        keeps its earlier value)."""
        ids = {rid: r.pve_cluster_id or r.persisted_cluster_id for rid, r in runtimes.items()}
        ids = {k: v for k, v in ids.items() if v}
        if ids != persisted:
            if write_cluster_ids(settings.state_dir, ids, fingerprints):
                persisted.clear()
                persisted.update(ids)

    def mark_duplicates() -> None:
        """Registry order decides, whichever entry was read first (review H2): every entry whose LIVE cluster-id an
        EARLIER entry has is a duplicate of the first one with it. An earlier entry not read in this run claims its
        persisted cluster-id (verification V1). Recomputed every time, so a decision made on a persisted id that turns
        out stale is undone when that entry is read."""
        log = logging.getLogger("overvisor.clusters")
        first: dict[str, tuple[str, str]] = {}
        for rid, r in runtimes.items():
            live = r.pve_cluster_id
            owner = first.get(live) if live else None
            if owner is not None and owner[0] != rid:
                if r.duplicate_of != owner[0]:
                    log.error("clusters.json: %s is the same Proxmox cluster as %s (cluster-id %s%s): %s is marked "
                              "duplicate and not served", rid, owner[0], live,
                              ", its last-read one" if owner[1] == "persisted" else "", rid)
                r.duplicate_of, r.duplicate_basis = owner[0], owner[1]
                continue
            if r.duplicate_of is not None:
                log.warning("clusters.json: %s is no longer a duplicate of %s (cluster-ids re-read)", rid, r.duplicate_of)
                r.duplicate_of = r.duplicate_basis = None
            claim = live or (r.persisted_cluster_id if not r.identity_checked else None)
            if claim:
                first.setdefault(claim, (rid, "live" if live else "persisted"))

    async def sample_loop(view, every: float) -> None:
        """Never ends until shutdown; a failed sample is recorded as a gap by view.sample itself."""
        while True:
            try:
                await view.sample()
            except Exception as e:  # noqa: BLE001  never let one bad answer stop the sampler
                clusters_log.warning("balance sampler: %s", type(e).__name__)
            await asyncio.sleep(every)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if len(runtimes) > 1:
            # Review L2: start-up waits a few seconds at most; an unreachable cluster is identified in the background
            # (and before its first request is served, by ClusterRoute).
            tasks = [t for rt in runtimes.values() if (t := ensure_identity(rt, force=True))]
            if tasks:
                await asyncio.wait(tasks, timeout=STARTUP_IDENTIFY_WAIT)
        # N1-01 §D: each cluster's imbalance sampler (one read of manager_status per HA round, in memory only)
        if settings.balance_sample_seconds > 0:
            for rt in runtimes.values():
                view = getattr(getattr(rt.app, "state", None), "view", None) if rt.app is not None else None
                if view is not None and view.sample is not None:
                    spawn(sample_loop(view, settings.balance_sample_seconds))
        for rt in runtimes.values():  # FW-01: the check after a change of the firewall that was going on when the API stopped
            if rt.app is not None and rt.ops is not None:
                rt.app.state.fw_watch.resume()
                rt.app.state.net_watch.resume()  # NET-01: the same for a node whose network was applied
                spawn(rt.app.state.sdn_lock.resume())  # SDN-01: a lock of Proxmox that could not be released
        yield
        # Re-review R4: every background task (identity checks, slow summaries) is cancelled and awaited before the
        # clients it may be using are closed.
        left = list(background)
        for t in left:
            t.cancel()
        if left:
            await asyncio.gather(*left, return_exceptions=True)
        for reader in backup_servers:
            await reader.client.aclose()
        for rt in runtimes.values():
            if rt.client is not None:
                await rt.client.aclose()
            if rt.ops is not None:
                await rt.ops.aclose()
            if rt.app is not None:
                for probe in rt.app.state.fw_probes.values():
                    await probe.aclose()
                http = getattr(rt.app.state.ops01, "extra", {}).get("alerts_http")
                if http is not None:
                    await http.aclose()

    app = FastAPI(title="overvisor-api", redirect_slashes=False, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    # The default cluster's objects, where tests and the pre-CLU-01 code look for them.
    app.state.client = default_rt.client
    app.state.cache = default_rt.app.state.cache
    app.state.settings = settings
    app.state.ops = default_rt.ops
    app.state.auditor = default_rt.app.state.auditor
    app.state.prov = default_rt.app.state.prov
    app.state.ops01 = default_rt.app.state.ops01
    app.state.clusters = runtimes
    app.state.roles = roles
    app.state.default_cluster = default_id
    app.state.identify = identify
    app.state.identity = identity
    app.state.background = background
    app.state.signins = signins
    app.state.fresh = fresh
    app.state.note_identity = note_identity

    # ---- who may call, and the access log ----

    @app.middleware("http")
    async def gate_and_log(request: Request, call_next):
        started = time.perf_counter()
        stats = CallStats()
        token = current_stats.set(stats)
        peer = request.client.host if request.client else None
        path = request.scope["path"]  # what the routes are chosen by; request.url also depends on the Host header
        allowed = peer == settings.app_ip or (path == "/healthz" and peer in settings.health_ips)
        auth_note = None
        try:
            if not allowed:
                response = JSONResponse({"error": "forbidden"}, status_code=403)
            elif path == "/healthz":
                response = await call_next(request)
            else:
                response = None
                # Body size and framing before anything else (nginx sends Content-Length; a chunked body is refused).
                if "transfer-encoding" in request.headers:
                    response = JSONResponse({"error": "length_required"}, status_code=411)
                else:
                    try:
                        length = int(request.headers.get("content-length") or 0)
                    except ValueError:
                        length = -1
                    upload = request.method == "POST" and UPLOAD_PATH_RE.fullmatch(path) is not None
                    if length < 0 or length > (UPLOAD_MAX if upload else MAX_BODY):
                        response = JSONResponse({"error": "too_large", "detail": "16 GiB at most" if upload else
                                                 "64 KB at most"}, status_code=413)
                if response is None:
                    try:
                        person = await verifier.verify(request.headers.get("authorization"))
                    except AuthError as e:
                        auth_note = e.reason
                        # Signing out must work without a valid token too: oauth2-proxy's own sign-out ends our session.
                        response = (fresh.leave(request, RedirectResponse("/oauth2/sign_out", status_code=302), None) if request.method == "GET" and path == SIGN_OUT
                                    else JSONResponse({"error": "unauthenticated", "detail": e.reason}, status_code=401))
                    else:
                        # The roles come with the cluster: ClusterRoute sets state.identity. Here only: is there any cluster for this person?
                        request.state.person = person
                        fresh.look(person)
                        signins.look(person)  # before the roles: a role that is gone takes the ticket with it
                        if not roles.seen(person) and not ME_PATH_RE.fullmatch(path) and path != SIGN_OUT:
                            auth_note = "no role"
                            response = JSONResponse({"error": "forbidden", "detail": "Needs overvisor-users"},
                                                    status_code=403)
                        else:
                            response = await call_next(request)
        finally:
            current_stats.reset(token)
        child = request.scope.get("overvisor.child")
        route = (child or {}).get("route") or request.scope.get("route")
        if path != "/healthz":
            who = getattr(request.state, "person", None)
            role_from = getattr(getattr(request.state, "identity", None), "role_from", "")
            m = CLUSTER_PATH_RE.fullmatch(path)
            access_log.info(json.dumps({
                "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "user": _user(request),
                "oid": who.oid if who is not None else None,
                "auth": auth_note,
                **({"role_from": role_from} if role_from else {}),
                "client": peer,
                "method": request.method,
                "cluster": request.scope.get("overvisor.cluster") or (m[1][:40] if m else None),
                "route": getattr(route, "path", None) or "unmatched",
                "path": path[:200],
                "status": response.status_code,
                "ms": round((time.perf_counter() - started) * 1000, 1),
                "upstream_ms": round(stats.upstream_ms, 1),
                "upstream_calls": stats.calls,
                "endpoint": stats.endpoint,
                "cache": "hit" if stats.cache and all(c == "hit" for c in stats.cache) else
                         "stale" if "stale" in stats.cache else "miss" if stats.cache else None,
            }, separators=(",", ":")))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/healthz")
    async def healthz():
        return {"ok": True}

    @app.get(SIGN_OUT)
    async def sign_out(request: Request):
        """OIDC-01: ends our session and the provider's. oauth2-proxy could do it (`/oauth2/sign_out?rd=…{id_token}`), but only
        by allowing the provider's whole host in links that anybody can write; here the address is the provider's own
        (review, finding 2). oauth2-proxy keeps the session in its cookies only, so deleting them ends it."""
        signins.forget(request.state.person, route=SIGN_OUT, method="GET")
        end = request.state.person.sign_out
        if not end:
            return fresh.leave(request, RedirectResponse("/oauth2/sign_out", status_code=302), request.state.person)
        response = RedirectResponse(end_session_url(end, request.headers["authorization"].partition(" ")[2]), status_code=302)
        host = urlsplit(settings.origin).hostname
        for name in SESSION_COOKIES:
            response.delete_cookie(name, path="/", domain=host, secure=True, httponly=True, samesite="lax")
        return fresh.leave(request, response, request.state.person)

    @app.get("/api/v1/site")
    async def site(request: Request):
        """GEN-01: the deployment's policy the browser needs (site.json): display name, time zone, tags, …"""
        return {**settings.site.public(settings.version, settings.ref), "default_cluster": next(iter(roles.seen(request.state.person)), None)}

    personpve.register_root(app, signins)
    freshsignin.register_root(app, fresh)
    # CLU-01: the registry and a live summary of every cluster (app/clusterview.py).
    clusterview.register_root(app, runtimes, default_id, roles=roles, wall=wall, note_identity=note_identity, clock=clock,
                              identity=identity, spawn=spawn, group_name=settings.site.group_name)

    app.router.routes.append(ClusterRoute(runtimes, default_id, roles=roles, verifier=verifier, identity=identity, clock=clock))
    return app


def _cluster_app(entry: ClusterEntry, settings: Settings, client: PveClient, ops: PveOpsClient | None,
                 ops_reason: str | None, verifier: Verifier, auditor: Auditor, clock, wall, is_default: bool,
                 backup_servers: list, peers: moves.Peers, roles: Roles, signins: personpve.SignIns, fresh: freshsignin.FreshSignIns) -> FastAPI:
    """Every pre-CLU-01 route for one cluster, unchanged, on its own app (mounted by ClusterRoute). No middleware:
    the root app's gate (peer, body size, ID token, role) has already run for every request that reaches it."""
    cache = Cache(stale_seconds=settings.stale_seconds, clock=clock, wall=wall)
    ct_states = CtStates(client, cache, clock)
    known_nodes: set[str] = set()
    # No redirect for a slash too many: this app knows only the path without its cluster, which is the first cluster's.
    app = FastAPI(title=f"overvisor-api:{entry.id}", redirect_slashes=False, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.client = client
    app.state.cache = cache
    app.state.ct_states = ct_states
    app.state.settings = settings
    app.state.ops = ops
    app.state.auditor = auditor
    app.state.entry = entry

    # ---- errors: fixed bodies, never an upstream body, URL or header ----

    @app.exception_handler(RequestValidationError)
    async def _invalid(_r, e: RequestValidationError):
        # The field and the reason, never the submitted value (it could be anything).
        detail = [{"field": ".".join(str(x) for x in err.get("loc", ()) if x != "body"), "msg": err.get("msg", "")}
                  for err in e.errors()][:20]
        return JSONResponse({"error": "bad_request", "detail": detail}, status_code=400)

    @app.exception_handler(BadRequest)
    async def _bad(_r, e: BadRequest):
        return JSONResponse({"error": "bad_request", "detail": str(e)}, status_code=400)

    @app.exception_handler(NotFound)
    async def _nf(_r, e: NotFound):
        return JSONResponse({"error": "not_found", "detail": str(e)}, status_code=404)

    @app.exception_handler(PveUnreachable)
    async def _unreach(_r, _e):
        return JSONResponse({"error": "cluster_unreachable", **_e.more}, status_code=503)

    @app.exception_handler(PveNoAnswer)
    async def _no_answer(_r, e: PveNoAnswer):  # LXC-01: 504, because the UI shows every 503 as the whole cluster
        return JSONResponse({"error": "container_no_answer", "detail": str(e)}, status_code=504)

    @app.exception_handler(PveUnauthorized)
    async def _unauth(_r, e: PveUnauthorized):
        return JSONResponse({"error": "pve_unauthorized", "upstream_status": e.status, **e.more}, status_code=502)

    @app.exception_handler(PveHttpError)
    async def _pveerr(_r, e: PveHttpError):
        return JSONResponse({"error": "pve_error", "upstream_status": e.status, **e.more}, status_code=502)

    # ---- helpers ----

    def envelope(r: Result) -> dict:
        return {"data": r.value, "fetched_at": r.fetched_at, "stale": r.stale}

    async def cached(key: str, ttl_key: str, fetch: Callable[[], Awaitable[Any]], patience: float | None = None) -> Result:
        async def redacted():
            if key.startswith("vm:pending:"):
                # Rows {key, value, pending, delete}: a config key is a value here, so redact() (by dict key) would
                # drop every row's `key` field and miss cipassword. sanitize_pending applies the same rule per row.
                return sanitize_pending(await fetch())
            raw = await fetch()
            out = redact(raw)
            if key.startswith("vm:") and isinstance(raw, dict) and isinstance(raw.get("config"), dict) \
                    and isinstance(out.get("config"), dict) and raw["config"].get("cipassword") not in (None, ""):
                # VM-01 review L1: the value is redacted above; the UI still needs to know that one is set (to say so
                # and offer "Remove"). Only this boolean is added, after redaction, never the value.
                out["config"]["cipassword_set"] = True
            return out
        return await cache.get(key, TTL[ttl_key], redacted, patience=patience)

    async def resources(patience: float | None = None) -> Result:
        return await cached("resources", "resources", lambda: client.get("/cluster/resources"), patience)

    def check_node(node: str) -> str:
        if not NODE_NAME_RE.fullmatch(node) or (known_nodes and node not in known_nodes):
            raise BadRequest("unknown node")
        if not known_nodes:
            raise PveUnreachable("the cluster's node names have not been read yet")
        return node

    def check_vmid(vmid: str) -> int:
        if not VMID_RE.fullmatch(vmid) or not 100 <= int(vmid) <= 999_999_999:
            raise BadRequest("vmid must be an integer from 100 to 999999999")
        return int(vmid)

    async def guest_row(node: str, vmid: int, patience: float | None = None) -> dict:
        """The guest in the cluster's own resource list. One that is not on that node is 404, never forwarded."""
        for r in (await resources(patience)).value or []:
            if r.get("vmid") == vmid and r.get("type") in ("qemu", "lxc"):
                if r.get("node") != node:
                    raise NotFound("guest is not on that node")
                return r
        raise NotFound("no such guest")

    async def guest_kind(node: str, vmid: int) -> str:
        """qemu or lxc."""
        return (await guest_row(node, vmid))["type"]

    # ---- routes ----

    @app.get("/api/v1/cluster/resources")
    async def cluster_resources():
        return envelope(await resources())

    async def read_nodes() -> Result:
        """/cluster/status, and from it the names check_node accepts."""
        r = await cached("status", "status", lambda: client.get("/cluster/status"))
        names = {e.get("name") for e in r.value or [] if e.get("type") == "node" and isinstance(e.get("name"), str)}
        if names:
            known_nodes.clear()
            known_nodes.update(names)
        return r
    app.state.read_nodes = read_nodes

    @app.get("/api/v1/cluster/status")
    async def cluster_status():
        return envelope(await read_nodes())

    @app.get("/api/v1/cluster/ha/status")
    async def ha_status():
        return envelope(await cached("ha_status", "ha_status", lambda: client.get("/cluster/ha/status/current")))

    @app.get("/api/v1/cluster/ha/rules")
    async def ha_rules():
        return envelope(await cached("ha_rules", "ha_rules", lambda: client.get("/cluster/ha/rules")))

    @app.get("/api/v1/nodes")
    async def nodes():
        async def fetch():
            rows = await client.get("/nodes") or []
            keep = ("node", "status", "cpu", "maxcpu", "mem", "maxmem", "uptime")
            return sorted(({k: n[k] for k in keep if k in n} for n in rows), key=lambda n: str(n.get("node", "")))
        return envelope(await cached("nodes", "nodes", fetch))

    @app.get("/api/v1/storage/config")
    async def storage_config():
        async def read():  # without the user name that Proxmox signs in with to a file server, a backup server or an ESXi host
            return [{k: v for k, v in x.items() if k != "username"} if isinstance(x, dict) else x for x in await client.get("/storage") or []]
        return envelope(await cached("storage_cfg", "storage", read))

    @app.get("/api/v1/nodes/{node}/storage")
    async def node_storage(node: str, content: str | None = None):
        node = check_node(node)
        if content is None:
            return envelope(await cached(f"storage:{node}", "storage", lambda: client.get(f"/nodes/{node}/storage")))
        if content not in STORAGE_CONTENT:
            raise BadRequest(f"content is one of {', '.join(STORAGE_CONTENT)}")
        return envelope(await cached(f"storage:{node}:{content}", "storage",
                                     lambda: client.get(f"/nodes/{node}/storage", {"content": content})))

    # ---- VM-01: the live lists the hardware forms choose from (read token; apidoc permissions in
    # docs/PVE-PRIVILEGES.md) ----

    def check_storage(storage: str) -> str:
        if not STORAGE_RE.fullmatch(storage):
            raise BadRequest("not a storage ID")
        return storage

    @app.get("/api/v1/nodes/{node}/storage/{storage}/isos")
    async def node_isos(node: str, storage: str):
        node, storage = check_node(node), check_storage(storage)

        async def fetch():
            rows = await client.get(f"/nodes/{node}/storage/{storage}/content", {"content": "iso"}) or []
            # PROV-01 L2: only well-formed ISO volumes of this storage (PROV-01's dropped route filtered so too)
            return [{k: r[k] for k in ("volid", "size", "ctime", "format") if k in r} for r in rows
                    if isinstance(r, dict) and isinstance(r.get("volid"), str) and (m := ISO_VOLID_RE.fullmatch(r["volid"]))
                    and m[1] == storage]
        return envelope(await cached(f"isos:{node}:{storage}", "isos", fetch))

    @app.get("/api/v1/nodes/{node}/capabilities/{what}")
    async def capabilities(node: str, what: str):
        node = check_node(node)
        if what not in ("cpu", "cpu-flags", "machines"):
            raise NotFound("no such capability list")
        return envelope(await cached(f"caps:{node}:{what}", "capabilities",
                                     lambda: client.get(f"/nodes/{node}/capabilities/qemu/{what}")))

    @app.get("/api/v1/nodes/{node}/bridges")
    async def bridges(node: str):
        node = check_node(node)
        keep = ("iface", "type", "active", "bridge_vlan_aware", "bridge_vids", "comments", "cidr")

        async def fetch():
            rows = await client.get(f"/nodes/{node}/network", {"type": "any_bridge"}) or []
            # PROV-01 L2: only bridges with a valid name (PROV-01's dropped route filtered so too)
            return sorted(({k: r[k] for k in keep if k in r} for r in rows
                           if isinstance(r, dict) and r.get("type") in ("bridge", "OVSBridge")
                           and isinstance(r.get("iface"), str) and BRIDGE_RE.fullmatch(r["iface"])),
                          key=lambda r: r["iface"])
        return envelope(await cached(f"bridges:{node}", "bridges", fetch))

    @app.get("/api/v1/mappings/{kind}")
    async def mappings(kind: str, node: str | None = None):
        if kind not in ("pci", "usb"):
            raise NotFound("no such mapping kind")
        params = None
        if node is not None:
            params = {"check-node": check_node(node)}
        return envelope(await cached(f"mappings:{kind}:{node or ''}", "mappings",
                                     lambda: client.get(f"/cluster/mapping/{kind}", params)))

    @app.get("/api/v1/vms/{node}/{vmid}/pending")
    async def vm_pending(node: str, vmid: str):
        node, id_ = check_node(node), check_vmid(vmid)
        if await guest_kind(node, id_) == "lxc":
            async def read():  # LXC-01: not through cached(), whose per-row rule does not know a container's secret keys
                raw = await client.get(f"/nodes/{node}/lxc/{id_}/pending")
                return {"data": lxcview.pending_rows(raw), "digest": lxcview.pending_digest(raw)}
            # one entry for both: the page compares this digest with the config's, so it must be the one of these rows
            # and a key of its own: a VM's entry has another form, and an ID can change its kind while the entry is kept
            got = await cache.get(f"vm:pending:ct:{node}:{id_}", TTL["vm"], read)
            return {**envelope(got), **got.value}
        return envelope(await cached(f"vm:pending:{node}:{id_}", "vm",
                                     lambda: client.get(f"/nodes/{node}/qemu/{id_}/pending")))

    @app.get("/api/v1/vms/{node}/{vmid}")
    async def vm(node: str, vmid: str):
        node, id_ = check_node(node), check_vmid(vmid)
        row = await guest_row(node, id_, client.list_timeout)  # one silent endpoint must not hold the page for its 10 s
        kind = row["type"]
        base = f"/nodes/{node}/{kind}/{id_}"
        if kind == "lxc":
            async def container():
                # LXC-01: current=1 is the running config; without it Proxmox applies the pending changes (section 1b of the order).
                # lxcview redacts, and takes the values of env and lxc.* out, before anything is cached. While a task holds a container,
                # Proxmox leaves its state and its snapshot list open, mostly without a lock in the config: every read gets the short limit,
                # and only the two configs, without which nobody can say what the container is, are needed. The state is asked through
                # ct_states, which does not send that read again while the container is held.
                def ask(what: str, params: dict | None = None):
                    return client.get(f"{base}/{what}", params, within=client.status_timeout)

                async def unless_silent(read: Awaitable[Any]):
                    try:
                        return await read or []
                    except PveUnreachable:  # also a 5xx everywhere: the config has just shown that the cluster is there
                        return None

                try:
                    config, pending = await asyncio.gather(ask("config", {"current": "1"}), ask("config"))
                except PveNoAnswer:
                    raise PveNoAnswer(f"Proxmox does not answer for {row.get('name') or f'CT{id_}'} at the moment. A task may hold it: try again "
                                      "when the task has ended") from None
                lock = (config or {}).get("lock")
                snapshots, status = await asyncio.gather(unless_silent(ask("snapshot")),
                                                         ct_states.look() if lock else unless_silent(ct_states.status(node, id_)))
                return lxcview.answer(config, pending, status or lxcview.status_without(row, lock), snapshots, status_read=status is not None,
                                      held_by=ct_states.holder(id_))
            return envelope(await cache.get(f"vm:{node}:{id_}", TTL["vm"], container))

        async def fetch():
            config, status, snapshots = await asyncio.gather(
                client.get(f"{base}/config"), client.get(f"{base}/status/current"), client.get(f"{base}/snapshot"))
            return {"config": config or {}, "status": status or {}, "snapshots": snapshots or []}
        return envelope(await cached(f"vm:{node}:{id_}", "vm", fetch))

    @app.get("/api/v1/vms/{node}/{vmid}/rrd")
    async def vm_rrd(node: str, vmid: str, timeframe: str = "hour"):
        node, id_ = check_node(node), check_vmid(vmid)
        if timeframe not in TIMEFRAMES:
            raise BadRequest("timeframe must be hour, day or week")
        kind = await guest_kind(node, id_)
        return envelope(await cached(
            f"rrd:{node}:{id_}:{timeframe}", f"rrd_{timeframe}",
            lambda: client.get(f"/nodes/{node}/{kind}/{id_}/rrddata", {"timeframe": timeframe, "cf": "AVERAGE"})))

    # UI-02: the guest agent's IP addresses (app/ips.py), read token only.
    ips.register(app, ips.Kit(client=client, cache=cache, check_node=check_node, check_vmid=check_vmid,
                              guest_kind=guest_kind, resources=resources, envelope=envelope, wall=wall,
                              bad_request=BadRequest, ct_states=ct_states))
    # FW-01: the firewall as configured, and whether it filters (app/fwview.py), read token only. The guard says which guests
    # Overvisor may change (app/fwguard.py); the changes themselves are registered below, after the write path.
    fw_guard = fwwrite.Guard(client=client, endpoints=settings.endpoints,
                             sources=entry.firewall_guard.console_sources if entry.firewall_guard else (),
                             console_guest=entry.firewall_guard.console_guest if entry.firewall_guard else None,
                             admins=entry.firewall_guard.admin_sources if entry.firewall_guard else (), ct_states=ct_states,
                             no_writes=None if ops is not None else ops_reason or "Writes not configured: the ops token is not installed")
    fw_view = fwview.register(app, fwview.Kit(client=client, cached=cached, check_node=check_node, check_vmid=check_vmid,
                                              guest_kind=guest_kind, resources=resources, guard=fw_guard, clock=clock,
                                              status=lambda: cached("status", "status", lambda: client.get("/cluster/status"))))
    # NET-01: every node's interfaces and what each carries (app/netview.py), read token only.
    # The digests that a change is compared by are of this process: a page from before a restart is told that it is old.
    net_key = secrets.token_bytes(32)

    def no_change(off: str, on: bool) -> tuple[str, str] | None:
        """(code, text): why neither a node's network nor SDN can be changed in this cluster now. off: what to say when the setting `on` is not set."""
        return ("off", off) if not on else ("writes_not_configured", ops_reason or "Writes not configured: the ops token is not installed") if ops is None else \
            ("busy", app.state.net_watch.why()) if app.state.net_watch.busy else None

    def net_off() -> tuple[str, str] | None:
        return no_change(netwrite.OFF, entry.node_config)
    net_view = netview.register(app, netview.Kit(off=net_off, key=net_key, client=client, cached=cached, resources=resources, guests=fw_view.guests, endpoints=entry.endpoints,
                                                 status=lambda: cached("status", "status", lambda: client.get("/cluster/status")),
                                                 storage=lambda fetch: cached("storage_cfg", "storage", fetch)))
    # SDN-01: zones, VNets and subnets, what waits, and the dry run (app/sdnview.py), read token only.
    def sdn_off() -> tuple[str, str] | None:
        if entry.sdn_config and ops is not None and not ops.has_token:
            return "no_own_token", f"{writes.NEEDS_LOCK}, and this cluster has none."
        return no_change(sdnwrite.OFF, entry.sdn_config)
    sdnview.register(app, sdnview.Kit(client=client, cached=cached, check_node=check_node, net=net_view, key=net_key, off=sdn_off, lock=lambda: app.state.sdn_lock.edit(), held=lambda: app.state.sdn_lock.stands()))

    @app.get("/api/v1/live")
    async def live():
        async def fetch():
            res = (await resources()).value or []
            sem = asyncio.Semaphore(LIVE_CONCURRENCY)
            outcomes = {"ok": 0, "unreachable": 0}

            async def one(path: str, params: dict | None = None):
                return await counted(lambda: client.get(path, params))

            async def counted(read: Callable[[], Awaitable[Any]]):
                async with sem:
                    try:
                        data = await read()
                        outcomes["ok"] += 1
                        return data
                    except PveNoAnswer:
                        pass  # LXC-01: a container that a task holds: left out like the ones below
                    except PveUnreachable:
                        outcomes["unreachable"] += 1
                    except PveHttpError:
                        pass  # one guest that vanished or a node that is down: leave it out, the UI falls back
                    return None

            running = [r for r in res if r.get("type") in ("qemu", "lxc") and r.get("status") == "running"
                       and not r.get("template") and isinstance(r.get("vmid"), int) and 100 <= r["vmid"] <= 999_999_999
                       and NODE_NAME_RE.fullmatch(str(r.get("node", ""))) and not (r["type"] == "lxc" and r.get("lock"))]
            online = [r for r in res if r.get("type") == "node" and r.get("status") == "online"
                      and NODE_NAME_RE.fullmatch(str(r.get("node", "")))]
            hour = {"timeframe": "hour", "cf": "AVERAGE"}
            g_calls = [asyncio.gather(
                counted(lambda g=g: ct_states.status(g["node"], g["vmid"])) if g["type"] == "lxc" else
                one(f"/nodes/{g['node']}/qemu/{g['vmid']}/status/current"),
                one(f"/nodes/{g['node']}/{g['type']}/{g['vmid']}/rrddata", hour)) for g in running]
            n_calls = [asyncio.gather(one(f"/nodes/{n['node']}/status"), one(f"/nodes/{n['node']}/rrddata", hour))
                       for n in online]
            g_out = await asyncio.gather(*g_calls)
            n_out = await asyncio.gather(*n_calls)
            if outcomes["unreachable"] and not outcomes["ok"]:
                raise PveUnreachable("no Proxmox endpoint answered")

            guests = {}
            for g, (status, rrd) in zip(running, g_out):
                if status is None:
                    continue
                for k in LIVE_DROP_GUEST:
                    status.pop(k, None)
                guests[str(g["vmid"])] = {"name": g.get("name"), "node": g["node"], "type": g["type"],
                                          "status": status, "rrd_hour": rrd or []}
            nodes_out = {}
            for n, (status, rrd) in zip(online, n_out):
                if status is None:
                    continue
                if isinstance(status.get("cpuinfo"), dict):
                    status["cpuinfo"].pop("flags", None)
                nodes_out[n["node"]] = {"status": status, "rrd_hour": rrd or []}
            return {"source": "overvisor-api", "cluster_resources": res, "guests": guests, "nodes": nodes_out}
        return envelope(await cached("live", "live", fetch))

    @app.get("/api/v1/remotes")
    async def remotes():
        return {"data": [], "fetched_at": wall(), "stale": False}  # PDM comes later

    @app.get("/api/v1/meta")
    async def meta():
        res = await resources()
        try:
            ver = (await cached("version", "version", lambda: client.get("/version"))).value or {}
        except PveUnreachable:
            ver = {}
        return {
            "version": settings.version or None,
            "ref": settings.ref or None,
            "source_url": settings.site.source(settings.version, settings.ref) or None,  # AGPL-3.0 section 13
            "endpoint_in_use": client.endpoint_in_use,
            "pve_version": ver.get("version"),
            "fetched_at": res.fetched_at,
            "stale": res.stale,
        }

    wctx = writes.WriteContext(
        settings=settings, client=client, ops=ops, ops_reason=ops_reason, cache=cache, auditor=auditor,
        check_node=check_node, check_vmid=check_vmid, wall=wall, clock=clock, upid_users=auditor.users_by_upid(),
        cluster_id=entry.id, backup_servers=backup_servers, ct_states=ct_states, roles=roles, fresh=fresh, signins=signins if entry.person_signin and ops is not None else None, realm=entry.person_signin or "", jobs_file="jobs.json" if is_default else f"jobs-{entry.id}.json")
    if wctx.signins is not None:
        ops.signins = signins  # from here on every change of a person is sent with their own ticket
        wctx.lists = backuplists.BackupLists(entry.id, signins, ops, client, backup_servers, clock, wall)
    helpers = writes.register(app, wctx)
    # FW-01 phase 2: changing a guest's firewall (app/fwwrite.py)
    fw_kit = fwwrite.Kit(client=client, helpers=helpers, guard=fw_guard, view=fw_view)
    fw_shared = fwwrite.register(app, fw_kit)
    # phase 3: the cluster's security groups, aliases and IP sets (app/fwcluster.py)
    # and phase 4: what reaches the nodes. After such a change every address in clusters.json is asked by itself, not the first one that answers
    app.state.fw_probes = {e: single(client, e) for e in client.endpoints} if ops is not None else {}
    app.state.fw_watch = fwwatch.Watch(fwwatch.Kit(
        cluster=entry.id, probes=app.state.fw_probes, ops=ops, auditor=auditor, store=StateStore(settings.state_dir, wall=wall), wall=wall, turn=lambda: fw_shared.turns.take(None),
        changed=lambda: cache.invalidate(lambda key: key.startswith(("fw:", "vm:fw:", "vm:fwchoices:")))))
    fwcluster.register(app, fw_kit, fw_shared, app.state.fw_watch, lambda: app.state.net_watch.why() if app.state.net_watch.busy else None)
    # NET-01 phase 2: changing the network of a node (app/netwrite.py), and asking afterwards whether it still answers (app/netwatch.py), over the same connections
    app.state.net_watch = netwatch.Watch(netwatch.Kit(
        cluster=entry.id, probes=app.state.fw_probes, store=StateStore(settings.state_dir, wall=wall), wall=wall, changed=lambda: cache.invalidate(lambda key: key.startswith("network:")),
        file=f"{settings.state_dir}/net-watch-{entry.id}.json", sdn=sdnwatch.run))
    guard_ = entry.firewall_guard
    net_reader = netreads.Reader(
        client=client, endpoints=entry.endpoints, sources=guard_.console_sources if guard_ else (), admins=guard_.admin_sources if guard_ else (),
        console_guest=guard_.console_guest if guard_ else None, own=lambda: fwwrite.own_addresses(entry.endpoints), probes=app.state.fw_probes, firewall_busy=lambda: app.state.fw_watch.busy, key=net_key)
    look_gate = netreads.look_gate(helpers)
    # SDN-01 phase 2: changing zones, VNets and subnets (app/sdnwrite.py). Before the routes of a node, which would take "sdn" for a node's name
    app.state.sdn_lock = sdnwrite.register(app, sdnwrite.Kit(
        net=net_reader, helpers=helpers, on=entry.sdn_config, watch=app.state.net_watch, look_gate=look_gate, store=StateStore(settings.state_dir, wall=wall), auditor=auditor, cluster=entry.id,
        firewall=fw_view.everything))
    app.state.net_watch.k.free = app.state.sdn_lock.again
    netwrite.register(app, netwrite.Kit(net=net_reader, helpers=helpers, on=entry.node_config, watch=app.state.net_watch, look_gate=look_gate, sdn_on=entry.sdn_config))
    app.state.prov = prov.register(app, wctx, helpers)  # PROV-01: create, template, deploy, jobs, saved SSH keys

    # OPS-01: console, nodes, HA, storage content, restore, activity, alerts (app/ops01.py)
    app.state.ops01 = ops01.register(app, helpers, verifier=verifier, check_node=check_node, known_nodes=known_nodes)
    lxc.register(app, app.state.ops01, app.state.prov)  # LXC-01: the actions for containers (/cts/…)
    imports.register(app, app.state.ops01, app.state.prov)  # a VM from an OVA, a disk image or an ESXi host
    app.state.moves = moves.register(app, helpers, peers, app.state.prov)  # moving a VM to another cluster

    app.state.ops01.extra["only_matched"] = not is_default  # CLU-01: unmatched alerts belong to the default cluster
    # CLU-01: the cluster view and (N1-01) Proxmox's balance state (app/clusterview.py): the read token, plus this
    # cluster's ops token for the backup listing only (as UI-02b's backups route), or app/backuplists.py.
    app.state.view = clusterview.register(app, clusterview.Kit(
        entry=entry, client=client, cache=cache, wall=wall, writes=ops is not None, writes_reason=ops_reason,
        envelope=envelope, alerts=app.state.ops01, is_default=is_default, ops=ops, lists=wctx.lists,
        sample_s=settings.balance_sample_seconds, site=settings.site))
    # BKP-02: which copies of the backups exist, from Proxmox Backup Server (app/backupcopies.py)
    backupcopies.register(app, backupcopies.Kit(
        readers=backup_servers, resources=resources, wall=wall, envelope=envelope, sees_all=lambda request: roles.sees_all(request.state.identity),
        storage_cfg=lambda: cached("storage_cfg", "storage", lambda: client.get("/storage"))))
    # BAL-01: Proxmox CRS settings (app/balsettings.py)
    app.state.balsettings = balsettings.register(app, balsettings.Kit(
        cid=entry.id, client=client, helpers=helpers, settings=settings,
        clock=clock, cache=cache))
    signins.add(entry, auditor)

    async def rights_path(on: str) -> str | None:
        """Proxmox's path; None for a guest or storage that the cluster's list does not have."""
        async def listed(key: str, value: Any) -> str | None:
            return f"/{kind}/{value}" if any(r.get(key) == value for r in (await resources()).value or []) else None
        kind, _, name = on.partition("/")
        if on == "cluster":
            return "/"
        if kind == "vms":
            return await listed("vmid", check_vmid(name))
        if kind == "storage":
            return await listed("storage", check_storage(name))
        if kind == "nodes":
            if not known_nodes:
                await read_nodes()
            return f"/nodes/{check_node(name)}"
        raise BadRequest("on is vms/<id>, storage/<id>, nodes/<name> or cluster")
    personpve.register(app, signins, entry, settings.origin, wall, rights_path)
    app.state.cache = cache
    app.state.client = client
    app.state.ops = ops
    app.state.known_nodes = known_nodes
    return app
