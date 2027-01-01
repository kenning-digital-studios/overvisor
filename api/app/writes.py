# SPDX-License-Identifier: AGPL-3.0-or-later
"""The write routes and the task routes (ACT-01).

Every write route is fixed, admin only, and takes a pydantic model whose fields, ranges and enums come from the
Proxmox VE 9.3.1 API schema (docs/reference/pve-9.3.1-apidoc.js.gz). Unknown keys are refused (400): nothing is
passed through. Order of checks for a write:

    token (401, middleware) → X-Overvisor-Intent and Origin (403) → admin role (403) → writes configured (503)
    → rate limit (429) → a fresh sign-in (409, app/freshsignin.py) → body model (400) → audit "attempt" line (500 if it cannot be written)
    → guard rails from fresh cluster data (404/409) → Proxmox (write token) → audit "result" line

The checks up to the rate limit are a FastAPI dependency (`write_gate`), which FastAPI resolves before it parses the
body, so a viewer or a request without the intent header gets 403 whatever the body holds. Every string in a body is
checked for control characters, and every format check matches the whole value (fullmatch: `$` would let a trailing
newline through).

Routes that start a Proxmox task answer 202 {upid, node}. Formats that the schema names but does not define
(pve-configid, dns-name, pve-tag, pve-storage-id, pve-startup-order) follow pve-common's PVE::JSONSchema; see
api/README.md.
"""

from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Literal

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .audit import AuditError, AuditRecord, Auditor
from .auth import Identity, Person
from .cache import Cache
from .config import Settings
from .ctstate import TASKS_TTL, CtStates
from .pve import UPID_RE, PveClient, PveError, PveHttpError, PveUnauthorized, PveUnreachable
from .inputs import CONTROL_BUT_LINES_RE, CONTROL_RE, DNS_LABEL, DNS_NAME_RE, text_problem  # noqa: F401 (re-exported)
from .pve_ops import PersonRefused, PveOpsClient, PveWriteRefused, PveWriteUncertain

# pve-common PVE::JSONSchema formats (not defined in apidoc, which only names them).
CONFIGID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]+\Z")  # pve-configid: snapshot names
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_+.-]*\Z")  # pve-tag
STORAGE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]\Z")  # pve-storage-id
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}\Z")  # pve-node
DIGEST_RE = re.compile(r"^[0-9a-f]{1,40}\Z")
RESERVED_SNAPSHOTS = frozenset({"current"})  # Proxmox refuses it: it names the running state

POWER_TIMEOUT = frozenset({"start", "shutdown", "reboot", "stop"})  # the actions whose apidoc has `timeout`
CONFIRM_POWER = frozenset({"stop", "reset"})
TEMPLATE_OPTIONS = frozenset({"name", "tags", "description", "protection", "digest"})  # VM-01 (+ protection: review L2)


class WriteRefused(Exception):
    """A guard rail said no. Fixed `error` code, a plain sentence, optional extra fields."""

    def __init__(self, status: int, error: str, detail: str, *, logged: str | None = None, **extra: Any):
        """`logged`: what the audit log gets instead of `detail`, when not everybody who reads the log may know that."""
        super().__init__(detail)
        self.status, self.error, self.detail, self.extra = status, error, detail, extra
        self.logged = detail if logged is None else logged


# ---- request models (fields from apidoc) ----

MULTILINE_FIELDS = frozenset({"description"})  # the VM's notes and a snapshot's description are multi-line by design


def _no_control(v: Any, field: str = "") -> None:
    """Refuse control, format and separator characters (app/inputs.py) in every string of a request body, keys and
    nested values included. Only the multi-line description fields may hold tab, newline and carriage return."""
    if isinstance(v, str):
        p = text_problem(v, multiline=field in MULTILINE_FIELDS)
        if p:
            raise ValueError(f"{field or 'a value'}: {p}")
    elif isinstance(v, dict):
        for k, x in v.items():
            _no_control(k, field)
            _no_control(x, k if isinstance(k, str) and not field else field)
    elif isinstance(v, list):
        for x in v:
            _no_control(x, field)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)  # strict: "yes" is not a boolean, "10" not an int

    @model_validator(mode="before")
    @classmethod
    def _control_characters(cls, data: Any) -> Any:
        _no_control(data)
        return data


def _confirm() -> Any:
    return Field(default=None, min_length=1, max_length=128)


class PowerBody(Strict):
    """POST qemu/{vmid}/status/{action}. timeout: apidoc integer 0-N (upper bound 3600 is ours); force_stop →
    shutdown's forceStop. `restart` is ours and not sent, here and in the delete: the restart of the running containers that HA moves by this
    was accepted."""
    action: Literal["start", "shutdown", "reboot", "stop", "reset", "suspend", "resume"]
    timeout: int | None = Field(default=None, ge=0, le=3600)
    force_stop: bool | None = None
    confirm: str | None = _confirm()
    restart: bool | None = None

    @model_validator(mode="after")
    def _per_action(self):
        if self.timeout is not None and self.action not in POWER_TIMEOUT:
            raise ValueError(f"timeout is not a parameter of {self.action}")
        if self.force_stop is not None and self.action != "shutdown":
            raise ValueError("force_stop applies to shutdown only")
        return self


def _snapname(v: str) -> str:
    if not CONFIGID_RE.fullmatch(v):
        raise ValueError("a snapshot name starts with a letter and has only letters, digits, - and _ (at least 2)")
    if v.lower() in RESERVED_SNAPSHOTS:
        raise ValueError(f"'{v}' is reserved by Proxmox")
    return v


class SnapshotBody(Strict):
    """POST qemu/{vmid}/snapshot: snapname pve-configid maxLength 40, description string, vmstate boolean."""
    name: str = Field(min_length=2, max_length=40)
    description: str | None = Field(default=None, max_length=8192)
    vmstate: bool | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return _snapname(v)


class RollbackBody(Strict):
    """POST …/snapshot/{snapname}/rollback: start boolean (default 0). `restart` is ours and not sent, as for the power route."""
    start: bool | None = None
    confirm: str | None = _confirm()
    restart: bool | None = None


class BackupBody(Strict):
    """POST nodes/{node}/vzdump with vmid: storage pve-storage-id, mode enum, notes → notes-template (maxLength
    1024, one line), protected boolean. Never tmpdir, dumpdir, script or job-id (root@pam only). mode "stop" shuts a
    running VM down for the backup, so it needs the typed name, like stop (SCOPE decision 5)."""
    storage: str = Field(min_length=2, max_length=64)
    mode: Literal["snapshot", "suspend", "stop"] = "snapshot"
    notes: str | None = Field(default=None, max_length=1024)
    protected: bool | None = None
    confirm: str | None = _confirm()

    @field_validator("storage")
    @classmethod
    def _storage(cls, v: str) -> str:
        if not STORAGE_ID_RE.fullmatch(v):
            raise ValueError("not a storage ID")
        return v

    @field_validator("notes")
    @classmethod
    def _notes(cls, v: str | None) -> str | None:
        if v is not None and ("\n" in v or "\r" in v):
            raise ValueError("notes must be one line")
        return v


class MigrateBody(Strict):
    """POST qemu/{vmid}/migrate: target pve-node, online, with-local-disks, targetstorage storage-pair-list. `restart` is ours and not
    sent: the restart of the running containers that HA moves along with the VM was accepted."""
    target: str = Field(min_length=1, max_length=63)
    online: bool | None = None
    with_local_disks: bool | None = None
    targetstorage: str | dict[str, str] | None = None
    restart: bool | None = None

    @field_validator("target")
    @classmethod
    def _target(cls, v: str) -> str:
        if not NODE_RE.fullmatch(v):
            raise ValueError("not a node name")
        return v

    @field_validator("targetstorage")
    @classmethod
    def _ts(cls, v):
        if v is None:
            return v
        if isinstance(v, str):
            if v != "1" and not STORAGE_ID_RE.fullmatch(v):
                raise ValueError("targetstorage is a storage ID, '1', or a map of source → target storage")
            return v
        if not v or len(v) > 32 or not all(STORAGE_ID_RE.fullmatch(a) and STORAGE_ID_RE.fullmatch(b) for a, b in v.items()):
            raise ValueError("targetstorage map: storage IDs only")
        return v

    def targetstorage_param(self) -> str | None:
        ts = self.targetstorage
        return ts if isinstance(ts, str) or ts is None else ",".join(f"{a}:{b}" for a, b in sorted(ts.items()))


class Startup(Strict):
    """pve-startup-order: [[order=]\\d+] [,up=\\d+] [,down=\\d+]"""
    order: int | None = Field(default=None, ge=0, le=999_999)
    up: int | None = Field(default=None, ge=0, le=86_400)
    down: int | None = Field(default=None, ge=0, le=86_400)

    def value(self) -> str | None:
        parts = [f"{k}={getattr(self, k)}" for k in ("order", "up", "down") if getattr(self, k) is not None]
        return ",".join(parts) or None


TIER_TAG_RE = re.compile(r"tier-\d+")


def check_tags(v: list[str] | None) -> list[str] | None:
    if v is None:
        return v
    for t in v:
        if not isinstance(t, str) or not 1 <= len(t) <= 64 or not TAG_RE.fullmatch(t):
            raise ValueError(f"tag {t!r}: letters, digits, _ + . - only, not starting with + . -")
    if len({t.lower() for t in v}) != len(v):
        raise ValueError("a tag is listed twice")
    # TIER-01: the failover tier is one tag, tier-0 … tier-3 (tierguard; an HA guest without one is tier 1)
    tiers = [t for t in v if TIER_TAG_RE.fullmatch(t.lower())]
    if any(t.lower() not in ("tier-0", "tier-1", "tier-2", "tier-3") for t in tiers):
        raise ValueError("a failover tier is tier-0, tier-1, tier-2 or tier-3")
    if len(tiers) > 1:
        raise ValueError("only one failover tier tag at a time")
    return v


def options_params(body: Any, name: str) -> dict[str, Any]:
    """The parameters of PUT …/config for the options in `body` (OptionsBody, or a container's); `name`: the option that names the guest."""
    setf = body.model_fields_set
    params: dict[str, Any] = {}
    delete: list[str] = []
    if name in setf:
        params[name] = getattr(body, name)
    if "tags" in setf:
        if body.tags:
            params["tags"] = ";".join(body.tags)
        else:
            delete.append("tags")
    if "description" in setf:
        if body.description:
            params["description"] = body.description
        else:
            delete.append("description")
    if "startup" in setf:
        v = body.startup.value() if body.startup else None
        if v:
            params["startup"] = v
        else:
            delete.append("startup")
    for k in ("onboot", "protection"):
        if k in setf and getattr(body, k) is not None:
            params[k] = getattr(body, k)
    if delete:
        params["delete"] = ",".join(delete)
    return params


class OptionsBody(Strict):
    """PUT qemu/{vmid}/config, these keys only: name dns-name, tags pve-tag-list, description maxLength 8192, onboot,
    startup pve-startup-order, protection; digest (maxLength 40) guards against a concurrent change. An empty tags
    list, an empty description and a null startup delete the key."""
    name: str | None = Field(default=None, min_length=1, max_length=63)
    tags: list[str] | None = Field(default=None, max_length=32)
    description: str | None = Field(default=None, max_length=8192)
    onboot: bool | None = None
    startup: Startup | None = None
    protection: bool | None = None
    digest: str | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, v):
        if v is not None and not DNS_NAME_RE.fullmatch(v):
            raise ValueError("a VM name is a DNS name: letters, digits, - and dots")
        return v

    @field_validator("tags")
    @classmethod
    def _tags(cls, v):
        return check_tags(v)

    @field_validator("digest")
    @classmethod
    def _digest(cls, v):
        if v is not None and not DIGEST_RE.fullmatch(v):
            raise ValueError("digest is the config's SHA1 (hex)")
        return v

    @model_validator(mode="after")
    def _something(self):
        if not (self.model_fields_set - {"digest"}):
            raise ValueError("nothing to change")
        if "name" in self.model_fields_set and self.name is None:
            raise ValueError("the name cannot be removed")
        return self


class DeleteVmBody(Strict):
    """DELETE qemu/{vmid}: purge, destroy-unreferenced-disks. Both must be stated."""
    purge: bool
    destroy_unreferenced_disks: bool
    confirm: str | None = _confirm()
    restart: bool | None = None


# ---- per-user rate limit ----

@dataclass
class RateLimit:
    per_minute: int
    clock: Callable[[], float] = time.monotonic
    _hits: dict[str, deque] = field(default_factory=lambda: defaultdict(deque))

    def allow(self, who: str) -> bool:
        now = self.clock()
        q = self._hits[who]
        while q and now - q[0] >= 60:
            q.popleft()
        if len(q) >= self.per_minute:
            return False
        q.append(now)
        return True


NEEDS_UNDO = "This needs Overvisor's own token for the undo"
NEEDS_LOCK = "A change of SDN needs Overvisor's own token to release the lock on SDN"


@dataclass
class WriteContext:
    settings: Settings
    client: PveClient
    ops: PveOpsClient | None
    ops_reason: str | None
    cache: Cache
    auditor: Auditor
    check_node: Callable[[str], str]
    check_vmid: Callable[[str], int]
    wall: Callable[[], float]
    clock: Callable[[], float]
    upid_users: dict[str, str] = field(default_factory=dict)
    done_upids: set[str] = field(default_factory=set)
    backup_servers: list = field(default_factory=list)  # pbs.PbsReader: their lists are old too when a backup has ended
    download_to: dict[str, str] = field(default_factory=dict)  # LXC-01: the storage of each download started here since the start, until its end was seen
    downloads_starting: set[tuple[str, str]] = field(default_factory=set)  # LXC-01: (node, template) of each request that is starting an appliance's download now
    cluster_id: str = ""  # CLU-01: the registry id; app/main.py always passes it
    jobs_file: str = "jobs.json"  # CLU-01: the default cluster's; others jobs-<cid>.json
    ct_states: CtStates | None = None  # LXC-01: the one reader of a container's state; app/main.py always passes it
    containers: Any = None  # LXC-01: app/lxc.py's Containers, set by its register(): what HA moves along with a VM
    ha_moves: Any = None  # LXC-01: app/hamoves.py's HaMoves, set by app/ha.py's register(): what HA moves when a guest starts, stops or goes
    roles: Any = None  # app/clusters.py's Roles, for what one cluster's answer says about another; app/main.py always passes it
    ha_add: Any = None  # LXC-01: app/ha.py's checks and call that put a guest into HA, set by its register()
    signins: Any = None  # app/personpve.py's SignIns, only where changes are made with each person's own account in Proxmox
    realm: str = ""  # of those accounts
    fresh: Any = None  # app/freshsignin.py's FreshSignIns; app/main.py always passes it
    lists: Any = None  # app/backuplists.py's BackupLists, on such a cluster

    async def reader(self, who: Person) -> Any:
        """With whose sign-in to Proxmox a read goes out that needs more than the read token; None: with the ops token. Refused where a sign-in is needed and there is none."""
        return await self.signins.reader(who, self.cluster_id) if self.signins is not None else None

    def no_token(self, needs: str = NEEDS_UNDO) -> str | None:
        """Where each person signs in to Proxmox: why nothing could be taken back there, when Overvisor has no token of its own. Asks nobody."""
        return f"{needs}, and this cluster has none." if self.signins is not None and not self.ops.has_token else None

    async def undo_problem(self, path: str, privilege: str, needs: str = NEEDS_UNDO) -> str | None:
        """Where each person signs in to Proxmox: why Overvisor's own token could not take a change back by itself. Proxmox is asked with that token, directly
        before each change: nothing else uses it there, so nobody would notice that it is gone, or that its secret is an old one."""
        if self.signins is None:
            return None
        if why := self.no_token(needs):
            return why
        try:
            got = await self.ops.own_rights(path)
            ready = privilege in (got.get(path) or {})
        except (PveError, AttributeError, TypeError):
            ready = False
        return None if ready else (f"{needs}, and Proxmox does not say that it has {privilege} on {path}: the token or its right is gone, "
                                   "its secret is not the one in Overvisor's file, or no node answered.")

    def pve_user(self, oid: str) -> str:
        """The person's own account in Proxmox, for the audit's line; empty where the ops token makes the changes."""
        return self.signins.user(oid, self.cluster_id) if self.signins is not None else ""

    def person_of(self, task: dict) -> str | None:
        """Whose a task of Proxmox is that a person's own account runs."""
        user = task.get("user")
        return user.removesuffix(f"@{self.realm}") if self.realm and isinstance(user, str) and user.endswith(f"@{self.realm}") else None

    def by_overvisor(self, user: Any, upid: Any) -> bool:
        """Was it started here? With the ops token always; with a person's own account when the audit log names the task."""
        return user == self.settings.ops_token_id or self.signins is not None and upid in self.upid_users


@dataclass
class WriteHelpers:
    """What register() hands to the routes of later orders (PROV-01: app/prov.py; OPS-01: app/ops01.py), so they use
    the same gates, guard rails and audited path instead of their own."""
    write_gate: Callable[[Request], Awaitable[Identity]]
    own_gate: Callable[[Request], Awaitable[Identity]]  # the same for a route that changes only what is Overvisor's own: it needs no sign-in to Proxmox
    check_gate: Callable[[Request], Awaitable[Identity]]
    audited: Callable[..., Awaitable[JSONResponse]]
    guest: Callable[[str, int], Awaitable[dict]]
    fresh_resources: Callable[[], Awaitable[list[dict]]]
    config: Callable[[str, int], Awaitable[dict]]
    confirm_name: Callable[[str, int, str | None], Awaitable[dict]]
    task_answer: Callable[[Any, str], tuple[int, dict]]
    invalidate_guest: Callable[[int | None], None]
    path_vm: Callable[[str, str], tuple[str, int]]
    identity: Callable[[Request], Identity]
    writes_reason: Callable[[], str]
    ctx: WriteContext  # OPS-01 reads the settings, clients, cache, auditor and clocks through this


def me_answer(who: Person, roles: list[str], writes: bool, no_role: str, own_sign_out: bool = False) -> dict:
    return {"user": who.user, "name": who.name or who.user, "roles": roles, "writes": writes,
            **({"email_claim": who.email_claim} if who.email_claim else {"groups_claim": who.groups_claim}),
            **({"sign_out": "/api/v1/sign-out"} if who.sign_out or own_sign_out else {}), **({"no_role": no_role} if no_role else {})}


def register(app: FastAPI, ctx: WriteContext) -> WriteHelpers:
    s = ctx.settings
    limiter = RateLimit(s.writes_per_minute, clock=ctx.clock)
    check_limiter = RateLimit(s.writes_per_minute, clock=ctx.clock)  # migrate checks: their own budget, same size

    @app.exception_handler(WriteRefused)
    async def _refused(_r, e: WriteRefused):
        return JSONResponse({"error": e.error, "detail": e.detail, **e.extra}, status_code=e.status)

    @app.exception_handler(PveWriteRefused)
    async def _pve_refused(_r, e: PveWriteRefused):
        body = {"error": "pve_refused", "upstream_status": e.status, "detail": e.message, **e.more}
        if e.errors:
            body["errors"] = e.errors
        return JSONResponse(body, status_code=502)

    @app.exception_handler(PersonRefused)
    async def _person_refused(_r, e: PersonRefused):
        if e.status == 403:
            return JSONResponse({"error": "pve_forbidden", "upstream_status": 403, "detail": e.detail, **e.more}, status_code=403)
        return JSONResponse({"error": "pve_signin", "code": "pve_signin", "detail": e.detail, **e.more}, status_code=409)

    @app.exception_handler(PveWriteUncertain)
    async def _uncertain(_r, e: PveWriteUncertain):
        detail = e.detail or "The request reached Proxmox but no answer came back. It was not sent again: check the task list before retrying."
        return JSONResponse({"error": "write_uncertain", **({} if e.status is None else {"upstream_status": e.status}),
                             "detail": detail + (f" {e.note}" if e.note else ""), **e.more}, status_code=504)

    @app.exception_handler(AuditError)
    async def _audit(_r, _e):
        return JSONResponse({"error": "audit_failed", "detail": "The audit log could not be written, so nothing was "
                             "sent to Proxmox."}, status_code=500)

    # ---- helpers ----

    def writes_reason() -> str:
        """Why this cluster takes no changes (CLU-01: a registry entry without an ops token says so)."""
        if ctx.ops_reason and ctx.ops_reason.startswith("Read-only"):
            return ctx.ops_reason
        return "Writes not configured: the ops token is not installed"

    def identity(request: Request) -> Identity:
        """The caller with the roles on this cluster (app/main.py: ClusterRoute)."""
        return request.state.identity

    def gate_write(request: Request) -> Identity:
        who = identity(request)
        if request.headers.get("x-overvisor-intent") != "1":
            raise WriteRefused(403, "csrf", "Missing X-Overvisor-Intent header")
        origin = request.headers.get("origin")
        if origin is not None and origin != s.origin:
            raise WriteRefused(403, "csrf", "Cross-origin write refused")
        if not who.is_admin:
            raise WriteRefused(403, "forbidden", who.needs_admin)
        if ctx.ops is None:
            raise WriteRefused(503, "writes_not_configured", writes_reason())
        if not limiter.allow(who.oid):
            raise WriteRefused(429, "rate_limited", f"More than {s.writes_per_minute} changes in a minute; wait a moment")
        if ctx.fresh is not None:
            request.state.fresh_at = ctx.fresh.need(request, who)
        return who

    async def write_gate(request: Request) -> Identity:
        """The dependency every write route declares: runs before FastAPI parses the body (L3 of the review)."""
        who = gate_write(request)
        if ctx.signins is not None:
            await ctx.signins.need(who, ctx.cluster_id)
        return who

    async def own_gate(request: Request) -> Identity:
        return gate_write(request)

    async def check_gate(request: Request) -> Identity:
        """The migrate check (a GET, read only): an Origin other than ours is refused, admin only, writes configured,
        rate limited on its own budget. No intent header: a GET cannot carry one from a plain navigation either way,
        and the check changes nothing."""
        who = identity(request)
        origin = request.headers.get("origin")
        if origin is not None and origin != s.origin:
            raise WriteRefused(403, "csrf", "Cross-origin request refused")
        if not who.is_admin:
            raise WriteRefused(403, "forbidden", who.needs_admin)
        if ctx.ops is None:
            raise WriteRefused(503, "writes_not_configured", writes_reason())
        if not check_limiter.allow(who.oid):
            raise WriteRefused(429, "rate_limited", f"More than {s.writes_per_minute} migrate checks in a minute; wait a moment")
        return who

    def invalidate_guest(vmid: int | None) -> None:
        tail = f":{vmid}" if vmid is not None else None
        ctx.cache.invalidate(lambda k: k in ("resources", "live", "nodes", "ha_status", "tasks")
                             or (tail is not None and k.startswith("vm:") and k.endswith(tail)))

    async def fresh_resources() -> list[dict]:
        ctx.cache.invalidate(lambda k: k == "resources")
        return await ctx.client.get("/cluster/resources") or []

    async def guest(node: str, vmid: int) -> dict:
        """The guest from fresh cluster data: a QEMU VM on that node, or 404/400/409."""
        for r in await fresh_resources():
            if r.get("vmid") == vmid and r.get("type") in ("qemu", "lxc"):
                if r.get("type") != "qemu":
                    raise WriteRefused(400, "bad_request", "This is a container: use its own actions")
                if r.get("node") != node:
                    actual = str(r.get("node"))
                    raise WriteRefused(409, "moved", f"VM {vmid} moved to {actual}", node=actual)
                return r
        raise WriteRefused(404, "not_found", f"No VM {vmid} in the cluster")

    async def config(node: str, vmid: int) -> dict:
        return await ctx.client.get(f"/nodes/{node}/qemu/{vmid}/config") or {}

    async def confirm_name(node: str, vmid: int, given: str | None) -> dict:
        cfg = await config(node, vmid)
        name = cfg.get("name") or f"VM {vmid}"
        if given != name:
            raise WriteRefused(409, "confirm_mismatch", f"Type the VM's current name ({name}) to confirm")
        return cfg

    async def audited(request: Request, who: Identity, target: dict, params: dict | None,
                      run: Callable[[AuditRecord], Awaitable[tuple[int, dict]]], *, vmid: int | None = None,
                      extra: dict | None = None):
        """extra: more for the result line, whatever its status; `run` may fill it (FW-01: the lockout guard's verdict)."""
        route = getattr(request.scope.get("route"), "path", request.url.path)
        record = ctx.auditor.begin(user=who.user, oid=who.oid, role_from=who.role_from, route=route, method=request.method, target=target,
                                   params=params, pve_user=ctx.pve_user(who.oid), fresh_at=getattr(request.state, "fresh_at", None))  # raises AuditError → 500, before anything reaches Proxmox
        record.groups = who.groups
        try:
            status, body = await run(record)
        except WriteRefused as e:
            record.finish(e.status, error=f"{e.error}: {e.logged}", extra=extra)
            # LXC-01: a conflict says that what the page showed is old, so what it reads next must be fresh. Only this one: another refusal
            # says nothing about the guest's entries, and clearing also drops the lists that everyone's pages share.
            if e.error == "conflict" and request.method != "GET":
                invalidate_guest(vmid)
            raise
        except PveWriteRefused as e:
            record.finish(502, error=f"Proxmox {e.status}: {e.message}", extra=extra)
            raise
        except PveWriteUncertain as e:
            record.finish(504, error="sent, no answer" if e.status is None else f"Proxmox {e.status}: outcome not known", extra=extra)
            raise
        except PersonRefused as e:
            record.finish(409 if e.status == 401 else 403, error=e.detail, extra=extra)
            raise
        except PveUnauthorized as e:
            record.finish(502, error=f"Proxmox {e.status}: token refused", extra=extra)
            raise
        except (PveUnreachable, PveHttpError) as e:
            record.finish(503 if isinstance(e, PveUnreachable) else 502, error=type(e).__name__, extra=extra)
            raise
        except Exception as e:
            record.finish(500, error=type(e).__name__, extra=extra)
            raise
        upid = body.get("upid") if isinstance(body, dict) else None
        if upid:
            ctx.upid_users[upid] = who.shown
            if "storage" in target and upid.split(":")[5] == "download":
                ctx.download_to[upid] = target["storage"]
        record.finish(status, upid=upid, extra=extra)
        if request.method != "GET":
            invalidate_guest(vmid)
        return JSONResponse(body, status_code=status)

    def task_answer(upid: Any, node: str) -> tuple[int, dict]:
        if not isinstance(upid, str) or not UPID_RE.fullmatch(upid):
            raise PveWriteRefused(502, "Proxmox did not return a task ID")
        return 202, {"upid": upid, "node": node}

    def target_of(node: str, vmid: int) -> dict:
        return {"node": node, "vmid": vmid}

    def path_vm(node: str, vmid: str) -> tuple[str, int]:
        return ctx.check_node(node), ctx.check_vmid(vmid)

    # ---- /me ----

    @app.get("/api/v1/me")
    async def me(request: Request):
        who = identity(request)
        out = me_answer(who, list(who.roles), ctx.ops is not None, who.no_role, ctx.roles is not None and ctx.roles.own_sign_out)
        if ctx.ops is None:
            out["writes_reason"] = writes_reason()
        return out

    # ---- guests ----

    @app.post("/api/v1/vms/{node}/{vmid}/power")
    async def power(request: Request, node: str, vmid: str, body: PowerBody, who: Identity = Depends(write_gate)):
        node, id_ = path_vm(node, vmid)

        async def run(rec):
            await guest(node, id_)
            if body.action in CONFIRM_POWER:
                await confirm_name(node, id_, body.confirm)
            await ctx.ha_moves.power(f"vm:{id_}", body.action, body.restart)
            params: dict[str, Any] = {}
            if body.timeout is not None:
                params["timeout"] = body.timeout
            if body.force_stop is not None:
                params["forceStop"] = body.force_stop
            return task_answer(await ctx.ops.call(rec, "POST", f"/nodes/{node}/qemu/{id_}/status/{body.action}", params), node)
        return await audited(request, who, target_of(node, id_), body.model_dump(exclude_none=True), run, vmid=id_)

    @app.post("/api/v1/vms/{node}/{vmid}/snapshots")
    async def snapshot(request: Request, node: str, vmid: str, body: SnapshotBody, who: Identity = Depends(write_gate)):
        node, id_ = path_vm(node, vmid)

        async def run(rec):
            await guest(node, id_)
            params = {"snapname": body.name, "description": body.description, "vmstate": body.vmstate}
            return task_answer(await ctx.ops.call(rec, "POST", f"/nodes/{node}/qemu/{id_}/snapshot", params), node)
        return await audited(request, who, target_of(node, id_), body.model_dump(exclude_none=True), run, vmid=id_)

    def snap(name: str) -> str:
        try:
            _no_control(name, "snapshot name")
            if len(name) > 40:
                raise ValueError("a snapshot name has at most 40 characters")
            return _snapname(name)
        except ValueError as e:
            raise WriteRefused(400, "bad_request", str(e)) from None

    @app.post("/api/v1/vms/{node}/{vmid}/snapshots/{name}/rollback")
    async def rollback(request: Request, node: str, vmid: str, name: str, body: RollbackBody, who: Identity = Depends(write_gate)):
        node, id_ = path_vm(node, vmid)
        name = snap(name)

        async def run(rec):
            await guest(node, id_)
            await confirm_name(node, id_, body.confirm)
            if body.start:
                await ctx.ha_moves.power(f"vm:{id_}", "start", body.restart)
            params = {"start": body.start}
            return task_answer(await ctx.ops.call(rec, "POST", f"/nodes/{node}/qemu/{id_}/snapshot/{name}/rollback", params), node)
        return await audited(request, who, {**target_of(node, id_), "snapshot": name}, body.model_dump(exclude_none=True), run, vmid=id_)

    @app.delete("/api/v1/vms/{node}/{vmid}/snapshots/{name}")
    async def delete_snapshot(request: Request, node: str, vmid: str, name: str, who: Identity = Depends(write_gate)):
        node, id_ = path_vm(node, vmid)
        name = snap(name)

        async def run(rec):
            await guest(node, id_)
            return task_answer(await ctx.ops.call(rec, "DELETE", f"/nodes/{node}/qemu/{id_}/snapshot/{name}"), node)
        return await audited(request, who, {**target_of(node, id_), "snapshot": name}, {}, run, vmid=id_)

    @app.post("/api/v1/vms/{node}/{vmid}/backup")
    async def backup(request: Request, node: str, vmid: str, body: BackupBody, who: Identity = Depends(write_gate)):
        node, id_ = path_vm(node, vmid)

        async def run(rec):
            g = await guest(node, id_)
            if body.mode == "stop" and g.get("status") == "running":
                await confirm_name(node, id_, body.confirm)  # vzdump mode=stop shuts the VM down: typed name, like stop
            storages = await ctx.client.get("/storage") or []
            st = next((x for x in storages if x.get("storage") == body.storage), None)
            if st is None:
                raise WriteRefused(400, "bad_request", f"No storage {body.storage}")
            if "backup" not in str(st.get("content", "")).split(",") or st.get("disable"):
                raise WriteRefused(400, "bad_request", f"{body.storage} does not take backups")
            if st.get("nodes") and node not in str(st["nodes"]).split(","):
                raise WriteRefused(400, "bad_request", f"{body.storage} is not available on {node}")
            params: dict[str, Any] = {"vmid": id_, "storage": body.storage, "mode": body.mode,
                                      "protected": body.protected, "remove": False}
            if body.notes:
                params["notes-template"] = body.notes.replace("\\", "\\\\")
            return task_answer(await ctx.ops.call(rec, "POST", f"/nodes/{node}/vzdump", params), node)
        return await audited(request, who, target_of(node, id_), body.model_dump(exclude_none=True), run, vmid=id_)

    def precondition(raw: Any) -> dict:
        """Proxmox's GET …/migrate answer → what the dialog and the blockers need."""
        raw = raw if isinstance(raw, dict) else {}
        not_allowed = raw.get("not_allowed_nodes") if isinstance(raw.get("not_allowed_nodes"), dict) else {}
        allowed = [n for n in raw["allowed_nodes"] if isinstance(n, str)] if isinstance(raw.get("allowed_nodes"), list) else []
        info = raw.get("mapped-resource-info") if isinstance(raw.get("mapped-resource-info"), dict) else {}
        return {
            "running": bool(raw.get("running")),
            "allowed_nodes": allowed,
            # Proxmox 9.3.1 lists every other node here, an allowed one with an empty entry: that is no refusal.
            "not_allowed_nodes": {n: why for n, v in not_allowed.items() if (why := reasons_text(v)) or n not in allowed},
            "local_disks": [{k: d.get(k) for k in ("volid", "size", "cdrom", "is_unused") if k in d}
                            for d in raw.get("local_disks") or [] if isinstance(d, dict)],
            "local_resources": [str(x) for x in raw.get("local_resources") or []],
            "mapped_resources": [str(x) for x in raw.get("mapped-resources") or []],
            "mapped_not_live": sorted(k for k, v in info.items() if isinstance(v, dict) and not v.get("live-migration")),
            "dependent_ha_resources": [str(x) for x in raw.get("dependent-ha-resources") or []],
        }

    def blockers(pre: dict, target: str, online: bool, with_local_disks: bool) -> list[str]:
        out = []
        if target in pre["not_allowed_nodes"]:
            out.append(f"{target}: {'; '.join(pre['not_allowed_nodes'][target]) or 'not allowed'}")
        if pre["local_resources"]:
            out.append(f"Local devices bind it to this node: {', '.join(pre['local_resources'])}")
        cd = [d["volid"] for d in pre["local_disks"] if d.get("cdrom") and not d.get("is_unused")]
        if cd:
            out.append(f"Local ISO mounted: {', '.join(map(str, cd))} (eject it first)")
        disks = [d for d in pre["local_disks"] if not d.get("cdrom")]
        if disks and not with_local_disks:
            out.append(f"Local disks need copying (with_local_disks): {', '.join(str(d.get('volid')) for d in disks)}")
        if online and pre["mapped_not_live"]:
            out.append(f"Mapped devices cannot live-migrate: {', '.join(pre['mapped_not_live'])}")
        return out

    @app.get("/api/v1/vms/{node}/{vmid}/migrate")
    async def migrate_check(node: str, vmid: str, target: str | None = None, who: Identity = Depends(check_gate)):
        # Read only: not audited (the access log has it). Proxmox needs VM.Migrate for this GET, so it goes out with
        # the ops token, or the person's own sign-in, through PveOpsClient.migrate_precondition, which can send nothing else.
        node, id_ = path_vm(node, vmid)
        if target is not None and not NODE_RE.fullmatch(target):
            raise WriteRefused(400, "bad_request", "target is not a node name")
        own = await ctx.reader(who)
        await guest(node, id_)
        pre = precondition(await ctx.ops.migrate_precondition(node, id_, target, who=own))
        pre["along"], beside = await ctx.containers.along(pre["dependent_ha_resources"], target)
        if target:
            pre["blockers"] = blockers(pre, target, pre["running"], True) + beside
        return {"data": pre}

    @app.post("/api/v1/vms/{node}/{vmid}/migrate")
    async def migrate(request: Request, node: str, vmid: str, body: MigrateBody, who: Identity = Depends(write_gate)):
        node, id_ = path_vm(node, vmid)
        if body.target == node:
            raise WriteRefused(400, "bad_request", "The target is the node the VM is on")
        target = ctx.check_node(body.target)

        async def run(rec):
            await guest(node, id_)
            pre = precondition(await ctx.ops.call(rec, "GET", f"/nodes/{node}/qemu/{id_}/migrate", {"target": target}))
            online = bool(body.online) and pre["running"]
            found = blockers(pre, target, online, bool(body.with_local_disks))
            if found:
                raise WriteRefused(409, "migrate_blocked", "; ".join(found), blockers=found)
            await ctx.containers.accept_along(pre["dependent_ha_resources"], target, body.restart)
            params = {"target": target, "online": body.online, "with-local-disks": body.with_local_disks,
                      "targetstorage": body.targetstorage_param()}
            return task_answer(await ctx.ops.call(rec, "POST", f"/nodes/{node}/qemu/{id_}/migrate", params), node)
        return await audited(request, who, target_of(node, id_), body.model_dump(exclude_none=True), run, vmid=id_)

    @app.put("/api/v1/vms/{node}/{vmid}/options")
    async def options(request: Request, node: str, vmid: str, body: OptionsBody, who: Identity = Depends(write_gate)):
        node, id_ = path_vm(node, vmid)

        async def run(rec):
            g = await guest(node, id_)
            setf = body.model_fields_set
            if g.get("template") and setf - TEMPLATE_OPTIONS:
                # VM-01: a template's settings are read-only except its name, notes and tags.
                raise WriteRefused(409, "template", "This is a template: only its name, notes, tags and protection can change")
            params = options_params(body, "name")
            if body.digest:
                params["digest"] = body.digest
            await ctx.ops.call(rec, "PUT", f"/nodes/{node}/qemu/{id_}/config", params)
            return 200, {"ok": True}
        return await audited(request, who, target_of(node, id_), body.model_dump(exclude_unset=True), run, vmid=id_)

    @app.delete("/api/v1/vms/{node}/{vmid}")
    async def delete_vm(request: Request, node: str, vmid: str, body: DeleteVmBody, who: Identity = Depends(write_gate)):
        node, id_ = path_vm(node, vmid)

        async def run(rec):
            await guest(node, id_)
            cfg = await confirm_name(node, id_, body.confirm)
            if str(cfg.get("protection", "0")) == "1":
                raise WriteRefused(409, "protected", "Protection is on: turn it off in Options first")
            await ctx.ha_moves.remove(f"vm:{id_}", body.purge, body.restart)
            params = {"purge": body.purge, "destroy-unreferenced-disks": body.destroy_unreferenced_disks}
            return task_answer(await ctx.ops.call(rec, "DELETE", f"/nodes/{node}/qemu/{id_}", params), node)
        return await audited(request, who, target_of(node, id_), body.model_dump(exclude_none=True), run, vmid=id_)

    # ---- VM-01: hardware, disks, cloud-init, pending (app/hardware.py) ----

    from . import hardware  # imports this module's models; loaded here to keep the import one-way at start-up
    hardware.register(app, ctx, hardware.Helpers(
        write_gate=write_gate, audited=audited, guest=guest, config=config, path_vm=path_vm,
        task_answer=task_answer, target_of=target_of))

    # ---- tasks (read token, except stopping one) ----

    def check_upid(node: str, upid: str) -> str:
        node = ctx.check_node(node)
        if not UPID_RE.fullmatch(upid) or upid.split(":")[1] != node:
            raise WriteRefused(400, "bad_request", "not a task of that node")
        return node

    def shape(t: dict) -> dict:
        upid = t.get("upid")
        out = {k: t.get(k) for k in ("upid", "node", "type", "id", "user", "starttime", "endtime", "status") if k in t}
        out["overvisor"] = ctx.by_overvisor(t.get("user"), upid)
        if isinstance(upid, str) and upid in ctx.upid_users:
            out["by"] = ctx.upid_users[upid]
        elif person := ctx.person_of(t):
            out["by"] = person
        return out

    def note_done(t: dict) -> None:
        upid = t.get("upid")
        if t.get("status") == "stopped" and isinstance(upid, str) and upid not in ctx.done_upids:
            ctx.done_upids.add(upid)
            vmid = t.get("id")
            if t.get("type") == "vzdump":  # BKP-01: a new backup: the guest's list, the Backups page and the cluster tile
                ctx.cache.invalidate(lambda k: k.startswith(("backups:", "view:backups", "view:vzdumps:")) or k == "view:overview")
                if ctx.lists is not None:
                    ctx.lists.forget()
                for server in ctx.backup_servers:
                    server.forget_snapshots()
            if t.get("type") == "download":  # LXC-01: a new file. The task does not name its storage: not one of ours, then any storage may have it.
                # On every node: a shared storage is read through any of them.
                to = ctx.download_to.pop(upid, None)
                ctx.cache.invalidate(lambda k: k.startswith("content:") and to in (None, k.split(":")[2]))
            invalidate_guest(int(vmid) if isinstance(vmid, str) and vmid.isdigit() else None)

    @app.get("/api/v1/tasks")
    async def tasks(since: int | None = None):
        now = ctx.wall()
        since = int(now - 3600) if since is None else since
        if not now - 7 * 86400 <= since <= now + 60:
            raise WriteRefused(400, "bad_request", "since must be within the last 7 days (epoch seconds)")
        r = await ctx.cache.get("tasks", TASKS_TTL, lambda: ctx.client.get("/cluster/tasks"))
        for t in r.value or []:  # a backup of ours whose end nobody saw on its own (the page was closed); a list has the result as its `status`
            if isinstance(t, dict) and t.get("type") == "vzdump" and t.get("endtime") and ctx.by_overvisor(t.get("user"), t.get("upid")):
                note_done({**t, "status": "stopped"})
        rows = [shape(t) for t in r.value or [] if isinstance(t, dict) and (t.get("starttime") or 0) >= since]
        rows.sort(key=lambda t: (not t["overvisor"], -(t.get("starttime") or 0)))
        return {"data": rows, "fetched_at": r.fetched_at, "stale": r.stale}

    @app.get("/api/v1/tasks/{node}/{upid}")
    async def task_status(node: str, upid: str):
        node = check_upid(node, upid)
        st = await ctx.client.get(f"/nodes/{node}/tasks/{upid}/status") or {}
        note_done(st)
        out = shape({**st, "upid": upid})
        if "exitstatus" in st:
            out["exitstatus"] = st["exitstatus"]
        out["status"] = st.get("status")
        return {"data": out, "fetched_at": ctx.wall(), "stale": False}

    @app.get("/api/v1/tasks/{node}/{upid}/log")
    async def task_log(node: str, upid: str, start: int = 0):
        node = check_upid(node, upid)
        if not 0 <= start <= 10_000_000:
            raise WriteRefused(400, "bad_request", "start must be 0 or more")
        lines = await ctx.client.get(f"/nodes/{node}/tasks/{upid}/log", {"start": str(start), "limit": "500"}) or []
        from .lxcview import log_line  # LXC-01, rule 10. Here and not at the top: lxcview imports hardware, which imports this module
        return {"data": [{"n": x.get("n"), "t": log_line(x.get("t"))} for x in lines if isinstance(x, dict)],
                "fetched_at": ctx.wall(), "stale": False}

    @app.delete("/api/v1/tasks/{node}/{upid}")
    async def task_stop(request: Request, node: str, upid: str, who: Identity = Depends(write_gate)):
        node = check_upid(node, upid)
        if not ctx.by_overvisor(upid.split(":")[7], upid) and upid.split(":")[7] != (ctx.pve_user(who.oid) or None):
            raise WriteRefused(403, "forbidden", "Only tasks that Overvisor started can be stopped here")

        async def run(rec):
            await ctx.ops.call(rec, "DELETE", f"/nodes/{node}/tasks/{upid}")
            return 200, {"ok": True}
        return await audited(request, who, {"node": node, "upid": upid}, {}, run)

    # ---- audit (admin only, for OPS-01's activity page) ----

    @app.get("/api/v1/audit")
    async def audit(request: Request, limit: int = 100, before: str | None = None):
        who = identity(request)
        if not who.is_admin:
            raise WriteRefused(403, "forbidden", who.needs_admin)
        if not 1 <= limit <= 500:
            raise WriteRefused(400, "bad_request", "limit is 1 to 500")
        if before is not None and not re.fullmatch(r"\d{4}-\d{2}-\d{2}T[0-9:.]{8,12}\+00:00", before):
            raise WriteRefused(400, "bad_request", "before is an ISO time as in the log's `time` field")
        rows = ctx.auditor.read(limit=limit, before=before)
        return {"data": rows, "next_before": rows[-1]["time"] if len(rows) == limit else None}

    return WriteHelpers(write_gate=write_gate, own_gate=own_gate, check_gate=check_gate, audited=audited, guest=guest,
                        fresh_resources=fresh_resources, config=config, confirm_name=confirm_name,
                        task_answer=task_answer, invalidate_guest=invalidate_guest, path_vm=path_vm, identity=identity, writes_reason=writes_reason, ctx=ctx)


def reasons_text(v: Any) -> list[str]:
    """Proxmox's not_allowed_nodes entry → short sentences."""
    if not isinstance(v, dict):
        return [str(v)[:200]] if v else []
    out = []
    for k, val in v.items():
        if k == "unavailable_storages" and isinstance(val, list):
            out.append(f"storage not available there: {', '.join(map(str, val))}")
        elif k == "blocking-ha-resources" and isinstance(val, list):
            out.append("blocked by HA rules: " + ", ".join(f"{x.get('sid')} ({x.get('cause')})" for x in val if isinstance(x, dict)))
        elif isinstance(val, dict):
            out.append(f"{k}: {', '.join(f'{a}={b}' for a, b in val.items())}")
        else:
            out.append(f"{k}: {val}")
    return out
