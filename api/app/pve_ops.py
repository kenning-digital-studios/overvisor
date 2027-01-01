# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Proxmox write client (ACT-01). The only module in the API that can send POST, PUT or DELETE.

- Its own token (`overvisor-ops@pve!console`, PVE_OPS_TOKEN_FILE), separate from the read token in app/pve.py.
- Same CA and endpoint list as the read client. Failover differs: an endpoint is skipped only when the connection
  could not be made (connect error or connect timeout), so nothing was sent. Once the request may have reached
  Proxmox, it is never sent again to another endpoint: a read timeout or a dropped connection after sending raises
  PveWriteUncertain ("sent, outcome unknown") instead of risking the same write twice.
- Never cached.
- Every write goes through `call`, which needs an open AuditRecord: the "attempt" line is already on disk, so there
  is no way to change anything from here without an audit trail (tests/test_static.py checks the source).
- One exception, read only: `migrate_precondition` sends `GET /nodes/{node}/{qemu|lxc}/{vmid}/migrate` (the migrate dialog's
  check). apidoc requires VM.Migrate on /vms/{vmid} for it, which the read token (PVEAuditor) does not have, so it
  uses this token; it is GET only, on that one path, and not audited (it changes nothing).
- `reach` is a second one: does a node reach an address of another cluster in clusters.json?
- `remote_migrate` is a `call` whose body holds the token of another cluster (app/moves.py).
- OPS-01 adds two more ways out, both needing an open AuditRecord like `call`: `upload` (an ISO, template or import file streamed
  as multipart to `storage/{s}/upload`, never held in memory) and `console` (the websocket to `vncwebsocket`, wrapped
  in ConsoleSocket so nothing outside this module touches the connection). vncproxy, vncwebsocket and upload have no
  `proxyto` in apidoc, so they go to the node's own endpoint (`only=` / `prefer=`).
- The secret is read from the token file before every request, so a remint by scripts/Set-OvervisorOpsToken.ps1
  is picked up without a restart. If Proxmox answers 401 (authentication failed, so nothing was done), the file is
  read once more and the request is sent again only if the secret in it changed.
- On a cluster with `person_signin` a person's audit record goes out with that person's own ticket (app/personpve.py) and never with the token, whatever
  Proxmox answers; so do the reads above, for the person who asks (`Asking`). The token is left for what TOKEN_MAY lists: what Overvisor itself takes back.
  Such a cluster may have no token at all. `_auth` is the one place that decides.
"""

from __future__ import annotations

import logging
import os
import re
import ssl
import time
from dataclasses import dataclass
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any, AsyncIterator, Callable
from urllib.parse import quote, unquote, unquote_plus, urlsplit

import httpx
import websockets
from websockets.asyncio.client import connect as ws_connect

from .audit import AuditRecord
from .config import ConfigError, read_token
from .inputs import text_problem
from .lxcpolicy import check_call
from .pve import SAFE_PARAM, SAFE_PATH, TASK_PATH, PveHttpError, PveUnauthorized, PveUnreachable, current_stats
from .redact import is_sensitive

log = logging.getLogger("overvisor.pve")
METHODS = ("GET", "POST", "PUT", "DELETE")
# The last check before sending: the length and the Cc + Zl + Zp core here (VM-01 review M2), then the whole rule of
# app/inputs.py (PROV-01 review M1: also format characters and every space but U+0020).
SAFE_VALUE = re.compile("^[^\x00-\x1f\x7f-\x9f\u2028\u2029]{0,8192}\\Z")  # one line: no control characters at all
SAFE_TEXT = re.compile("^[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]{0,8192}\\Z")  # multi-line text: \t \n \r allowed
MULTILINE_KEYS = frozenset({"description", "ssh-public-keys"})  # `description` of a guest and a snapshot; one key per line (LXC-01: lxcpolicy reads each)
# UI-02b: GET storage/{s}/content?content=backup, the one other read made with the ops token (below).
BACKUP_CONTENT_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/storage/[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]/content\Z")
REACH_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/query-url-metadata\Z")
MIGRATE_CHECK_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/(?:qemu|lxc)/[0-9]{3,9}/migrate\Z")
UPLOAD_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/storage/[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]/upload\Z")
CONSOLE_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/(?:qemu|lxc)/[0-9]{3,9}/vncwebsocket\Z")
UPLOAD_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+=-]{0,250}\Z")  # what may go into the multipart header
VNC_TICKET = re.compile(r"^[!-~]{1,512}\Z")  # printable ASCII, no space (apidoc: maxLength 512)
# FW-01: …/firewall/ipset/{name}/{cidr}: the address, network or alias percent-encoded into one path segment. Never `.` or
# `..`: httpx takes those out of the path, and the call would name the set.
FW_ENTRY_PATH = re.compile(r"^/(?:nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/(?:qemu|lxc)/[0-9]{3,9}|cluster)/firewall/ipset/[A-Za-z][A-Za-z0-9_-]{1,63}/"
                           r"(?!\.{1,2}\Z)(?:[A-Za-z0-9._-]|%2F|%3A){1,200}\Z")
# cluster/ha/resources/vm:<vmid>[/migrate|/relocate]: the one HA path with a colon (OPS-01). A container (ct:<vmid>, LXC-01) cannot
# move live: relocate only.
HA_SID_PATH = re.compile(r"^/cluster/ha/resources/(?:vm:[0-9]{3,9}(/migrate|/relocate)?|ct:[0-9]{3,9}(/relocate)?)\Z")
# cluster/sdn/vnets/<vnet>/subnets/<zone>-<net>-<prefix>: the net may be an IPv6 one, with colons (SDN-01).
SDN_SUBNET_PATH = re.compile(r"^/cluster/sdn/vnets/[A-Za-z][A-Za-z0-9]{1,7}/subnets/[A-Za-z][A-Za-z0-9]{1,7}-[0-9a-f.:]{2,39}-[0-9]{1,3}\Z")
# DELETE storage/{s}/content/{volume}: the volume ID percent-encoded into one path segment (OPS-01).
VOLUME_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/storage/[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]/content/"
                         r"[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]%3A(?:(iso|vztmpl)%2F[A-Za-z0-9][A-Za-z0-9._+-]{0,250}"
                         r"|import%2F(?:[A-Za-z0-9._-]|%2B|%3D){1,250}\.(?:ova|qcow2|raw|vmdk))\Z")


# What the ops token may still do on a cluster where each person signs in to Proxmox, and only with a record of Overvisor itself: the way back of a firewall
# change that cut a node off, and the release of SDN's lock. Its one read is `own_rights`.
TOKEN_MAY = (
    (frozenset({"POST", "PUT", "DELETE"}), re.compile(r"^/cluster/firewall/(?:options|(?:rules|groups|aliases|ipset)(?:/[^/]+){0,2})\Z")),
    (frozenset({"DELETE"}), re.compile(r"^/cluster/sdn/lock\Z")),
)
OWN_RIGHTS = "/access/permissions"
ABOUT_ITSELF = object()  # in place of a record, only in `own_rights`: the token asks what it may do itself


def token_may(record: Any, method: str, path: str) -> bool:
    if record is ABOUT_ITSELF:
        return (method, path) == ("GET", OWN_RIGHTS)
    return record is not None and record.itself and any(method in methods and p.fullmatch(path) for methods, p in TOKEN_MAY)


@dataclass(frozen=True)
class Asking:
    """A person who reads something with their own sign-in to Proxmox: it goes out with exactly this one, and changes nothing."""
    oid: str
    cluster: str
    signin: str  # app/personpve.py's Ticket.id: the lists read with it are kept under it


# Proxmox's proxy passed the request on and got no answer from the node. Not 595: it could not connect, so nothing was passed on
PROXY_LOST = frozenset({502, 503, 504, 596, 597, 598, 599})


class PveWriteUncertain(PveUnreachable):
    """The request was (or may have been) sent and no answer came back. It is not retried anywhere.
    status: the HTTP status, when something did answer but not whether the write was made (app/fwwrite.py). detail: the words for the
    answer where the general ones do not fit."""
    note = ""  # what the caller adds to the answer, such as which guest it asked for (LXC-01 phase 4)

    def __init__(self, message: str = "", status: int | None = None, detail: str | None = None):
        super().__init__(message)
        self.status = status
        self.detail = detail


class UploadIncomplete(PveWriteUncertain):
    """The browser's upload ended before Content-Length bytes (or went past it). The multipart body to Proxmox is cut
    off with it, so Proxmox stores nothing."""


class PveWriteRefused(PveHttpError):
    """Proxmox answered the write with an error (4xx/5xx). Carries Proxmox's own short message for the UI."""

    def __init__(self, status: int, message: str, errors: dict[str, str] | None = None):
        super().__init__(status)
        self.message = message
        self.errors = errors or {}


class PersonRefused(PveUnauthorized):
    """A person's own change that their account in Proxmox does not make. Nothing was done, and the token is not tried instead.
    401: there is no good sign-in (answered as 409 `pve_signin`). 403: Proxmox does not allow it. detail: for the person."""

    def __init__(self, status: int, detail: str):
        super().__init__(status)
        self.detail = detail


PLACE = re.compile(r" at /usr/(?:share|lib)/[\w./+-]+ line \d+\.*")


def without_place(v: Any) -> Any:
    """Proxmox's words without where in its code they come from: "it failed at /usr/share/perl5/PVE/X.pm line 438.." """
    return PLACE.sub("", v) if isinstance(v, str) else v


def _clip(v: Any, n: int = 300) -> str:
    s = without_place(v) if isinstance(v, str) else ""
    s = re.sub(r"PVEAPIToken=\S+", "PVEAPIToken=…", s)
    return "".join(ch for ch in s if ch.isprintable())[:n].strip()


@dataclass(frozen=True)
class MoveTo:
    """Where a VM goes: an address of clusters.json, the certificate it showed after it was verified, and the token of that cluster, by the name of its file."""
    endpoint: str
    fingerprint: str
    token_id: str
    token_file: str


FINGERPRINT_RE = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){31}\Z")
MAP_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}\Z")


def _pairs(m: dict[str, str]) -> str:
    """Always source:target for each one. A single name, or `1`, would be Proxmox's "everything"."""
    if not m or not all(MAP_ID_RE.fullmatch(x) for pair in m.items() for x in pair):
        raise ValueError("not a map of storages or bridges")
    return ",".join(f"{a}:{b}" for a, b in sorted(m.items()))


class PveOpsClient:
    def __init__(
        self,
        endpoints: tuple[str, ...],
        token_id: str,
        token_secret: str | None,
        tls: ssl.SSLContext,
        *,
        connect_timeout: float = 3.0,
        read_timeout: float = 30.0,
        penalty_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        token_file: str | None = None,
    ):
        if not isinstance(tls, ssl.SSLContext) or tls.verify_mode != ssl.CERT_REQUIRED or not tls.check_hostname:
            raise ValueError("PveOpsClient needs a verifying TLS context")
        self.endpoints = tuple(endpoints)
        self.token_id = token_id
        self.penalty_seconds = penalty_seconds
        self._clock = clock
        self._bad_until: dict[str, float] = {}
        self._token_file = token_file
        self._tls = tls
        self.__secret = token_secret
        self._file_warned = False
        self.signins: Any = None  # app/personpve.py's SignIns, on a cluster where each person signs in to Proxmox (app/main.py)
        self.move_targets: frozenset[str] = frozenset()  # the addresses of the other clusters in clusters.json (app/moves.py): no other is ever named to a node
        self._http = httpx.AsyncClient(
            verify=tls,
            timeout=httpx.Timeout(connect=connect_timeout, read=read_timeout, write=read_timeout, pool=connect_timeout),
            follow_redirects=False,
            trust_env=False,
            headers={"Accept": "application/json", "User-Agent": "overvisor-api"},
        )
        self._http.cookies.jar = CookieJar(DefaultCookiePolicy(allowed_domains=[]))  # keeps none: one person's cookie never goes out with another's call

    @property
    def has_token(self) -> bool:
        """False only on a cluster where each person signs in to Proxmox."""
        return self.__secret is not None

    def __repr__(self) -> str:
        return f"PveOpsClient(endpoints={self.endpoints!r})"

    async def aclose(self) -> None:
        await self._http.aclose()

    def __auth(self) -> dict[str, str]:
        return {"Authorization": f"PVEAPIToken={self.token_id}={self.__secret}"}

    async def _auth(self, record: Any, method: str, path: str) -> tuple[dict[str, str], Any]:
        """(the headers that say who asks, the person's ticket if it is one). Raises PersonRefused when the person has none."""
        if self.signins is None:
            return self.__auth(), None
        if isinstance(record, Asking):
            if method != "GET":
                raise RuntimeError("a change needs an audit record")
            t = await self.signins.asked(record)
        elif record is None or record is ABOUT_ITSELF or record.itself:
            if not token_may(record, method, path):
                raise RuntimeError("the ops token may not do this on a cluster where each person signs in")
            if not self.has_token:
                raise PveUnauthorized(401)  # as if Proxmox had refused it
            return self.__auth(), None
        else:
            t = await self.signins.of(record)
        return {"Cookie": f"PVEAuthCookie={quote(t.value, safe='')}", **({"CSRFPreventionToken": t.csrf} if method != "GET" else {})}, t

    def _reload_secret(self) -> bool:
        """Read the token file again; True when it holds a different secret than the one in use. A missing or
        unusable file keeps the current secret (the script rewrites the file in place, so it can be briefly empty)."""
        if self._token_file is None:
            return False
        try:
            secret = read_token(self._token_file)
        except ConfigError as e:
            if not self._file_warned:
                log.warning("ops token file unreadable, keeping the token in use: %s", e)
                self._file_warned = True
            return False
        self._file_warned = False
        if secret == self.__secret:
            return False
        self.__secret = secret
        log.warning("ops token file changed: using the new token from now on")
        return True

    async def _send_authed(self, method: str, path: str, form: dict[str, str], only: str | None = None, record: Any = None) -> Any:
        self._reload_secret()
        try:
            return await self._send(method, path, form, only, record=record)
        except PersonRefused:
            raise
        except PveUnauthorized as e:
            # 401: Proxmox did not accept the token, so it did nothing. Safe to send once more, with a new secret only.
            if e.status == 401 and self._reload_secret():
                return await self._send(method, path, form, only, record=record)
            raise

    async def migrate_precondition(self, node: str, vmid: int, target: str | None, kind: str = "qemu", who: Asking | None = None) -> Any:
        """GET …/{qemu|lxc}/{vmid}/migrate: read only, not audited (see the module docstring)."""
        path = f"/nodes/{node}/{kind}/{vmid}/migrate"
        if not MIGRATE_CHECK_PATH.fullmatch(path):
            raise ValueError("unsafe path")
        form = {}
        if target is not None:
            if not SAFE_PARAM.fullmatch(target):
                raise ValueError("unsafe parameter")
            form["target"] = target
        return await self._send_authed("GET", path, form, record=who)

    async def reach(self, node: str, endpoint: str, who: Asking | None = None) -> str:
        """What `node` says when it opens `endpoint`, an address of another cluster in clusters.json: Proxmox's own words. Read only, not audited.
        GET …/query-url-metadata (Sys.AccessNetwork, which the read token does not have), only this path and only such an address. It sends no token there."""
        path = f"/nodes/{node}/query-url-metadata"
        if not REACH_PATH.fullmatch(path) or endpoint not in self.move_targets:
            raise ValueError("unsafe request")
        try:
            await self._send_authed("GET", path, {"url": f"{endpoint}/", "verify-certificates": "0"}, record=who)
        except PveWriteRefused as e:
            return e.message
        return ""

    async def backup_content(self, node: str, storage: str, vmid: int | None = None, who: AuditRecord | Asking | None = None) -> Any:
        """UI-02b: GET …/storage/{storage}/content?content=backup[&vmid=]: read only, not audited (as the migrate check).

        Proxmox lists a backup volume only to a token with VM.Backup on its guest and Datastore.AllocateSpace on the
        storage (or Datastore.Allocate); PVEAuditor, the read token's role, has neither, so the read token sees none.
        The ops token has both. Only this path and only content=backup: nothing else is read with it. `who`: a person, where each signs
        in to Proxmox; what their account may not see is left out without a word (app/backuplists.py)."""
        path = f"/nodes/{node}/storage/{storage}/content"
        if not BACKUP_CONTENT_PATH.fullmatch(path) or ".." in path:
            raise ValueError("unsafe path")
        form = {"content": "backup"}
        if vmid is not None:
            if not isinstance(vmid, int) or not 100 <= vmid <= 999_999_999:
                raise ValueError("unsafe parameter")
            form["vmid"] = str(vmid)
        return await self._send_authed("GET", path, form, record=who)

    async def own_rights(self, path: str) -> Any:
        """GET /access/permissions?path= with the token itself, which needs no privilege: the answer proves its secret and its rights together. Read only, not audited.
        Only for WriteContext.undo_problem, directly before a change that may have to be taken back without the person. Never kept."""
        if path not in ("/", "/sdn"):
            raise ValueError("unsafe parameter")
        return await self._send_authed("GET", OWN_RIGHTS, {"path": path}, record=ABOUT_ITSELF)

    def _order(self, only: str | None = None, prefer: str | None = None) -> list[str]:
        if only is not None:
            if only not in self.endpoints:
                raise ValueError("not a configured endpoint")
            return [only]
        now = self._clock()
        healthy = [e for e in self.endpoints if self._bad_until.get(e, 0.0) <= now]
        order = healthy + sorted((e for e in self.endpoints if e not in healthy), key=lambda e: self._bad_until[e])
        if prefer in order:
            order.remove(prefer)
            order.insert(0, prefer)
        return order

    @staticmethod
    def _check_record(record: Any) -> None:
        if not isinstance(record, AuditRecord) or record.finished:
            raise RuntimeError("Proxmox writes need an open audit record")

    async def call(self, record: AuditRecord, method: str, path: str, params: dict[str, Any] | None = None,
                   *, only: str | None = None) -> Any:
        """Send one request on behalf of an audited write and return Proxmox's `data`.

        `record` must be an AuditRecord that is still open: its "attempt" line is on disk. Everything else is refused.
        `only`: send to this endpoint and no other (the node-local routes: vncproxy).
        """
        if not isinstance(record, AuditRecord) or record.finished:
            raise RuntimeError("Proxmox writes need an open audit record")
        if method not in METHODS:
            raise ValueError("unsupported method")
        if not (SAFE_PATH.fullmatch(path) or TASK_PATH.fullmatch(path) or VOLUME_PATH.fullmatch(path)
                or HA_SID_PATH.fullmatch(path) or FW_ENTRY_PATH.fullmatch(path) or SDN_SUBNET_PATH.fullmatch(path)) or ".." in path:
            raise ValueError("unsafe path")
        form = form_of(params)
        check_call(method, path, form)  # LXC-01, rule 4: the calls about containers are a fixed list
        return await self._send_authed(method, path, form, only, record)

    async def remote_migrate(self, record: AuditRecord, node: str, vmid: int, to: MoveTo, target_vmid: int, *, storages: dict[str, str], bridges: dict[str, str],
                             online: bool, delete: bool, only: str | None = None) -> Any:
        """POST …/qemu/{vmid}/remote_migrate: Proxmox copies the VM to another cluster. The one request that carries another cluster's token: its secret is read
        from the file now, goes into this body and nowhere else, and an answer that repeats it is cut. `only`: the node's own address, when it is known."""
        self._check_record(record)
        if to.endpoint not in self.move_targets or not FINGERPRINT_RE.fullmatch(to.fingerprint):
            raise ValueError("unsafe request")
        u = urlsplit(to.endpoint)
        secret = read_token(to.token_file)
        try:
            return await self.call(record, "POST", f"/nodes/{node}/qemu/{vmid}/remote_migrate", {
                "target-endpoint": f"host={u.hostname},port={u.port},apitoken=PVEAPIToken={to.token_id}={secret},fingerprint={to.fingerprint}", "target-vmid": target_vmid,
                "target-storage": _pairs(storages), "target-bridge": _pairs(bridges), "online": online, "delete": delete}, only=only)
        except PveWriteRefused as e:
            if e.status in PROXY_LOST:
                raise PveWriteUncertain("Proxmox's proxy lost the VM's node: the move may have begun", e.status) from None
            errors = {k: "not accepted" if k == "target-endpoint" else v.replace(secret, "…") for k, v in e.errors.items()}
            raise PveWriteRefused(e.status, e.message.replace(secret, "…"), errors) from None
        except PersonRefused as e:
            raise PersonRefused(e.status, e.detail.replace(secret, "…")) from None

    async def _send(self, method: str, path: str, form: dict[str, str], only: str | None = None,
                    upload: tuple[str, int, AsyncIterator[bytes]] | None = None, prefer: str | None = None, record: Any = None) -> Any:
        stats = current_stats.get()
        for endpoint in self._order(only, prefer):
            auth, ticket = await self._auth(record, method, path)
            url = f"{endpoint}/api2/json{path}"
            started = time.perf_counter()
            try:
                if upload is not None:
                    ctype, length, body = upload
                    resp = await self._http.request(method, url, content=body, headers={
                        **auth, "Content-Type": ctype, "Content-Length": str(length)},
                        timeout=httpx.Timeout(connect=3.0, read=600.0, write=120.0, pool=3.0))
                elif method in ("POST", "PUT"):
                    resp = await self._http.request(method, url, data=form, headers=auth)
                else:
                    resp = await self._http.request(method, url, params=form, headers=auth)
            except (httpx.ConnectError, httpx.ConnectTimeout) as e:
                # Not connected: nothing was sent. Safe to try the next endpoint.
                self._bad_until[endpoint] = self._clock() + self.penalty_seconds
                log.warning("Proxmox %s skipped for a write (not connected): %s: %s", endpoint, type(e).__name__, str(e)[:200])
                continue
            except (httpx.TimeoutException, httpx.TransportError) as e:
                log.warning("Proxmox %s: write sent, no answer (%s); not retried", endpoint, type(e).__name__)
                raise PveWriteUncertain("the request was sent, but Proxmox did not answer") from None
            finally:
                if stats is not None:
                    stats.upstream_ms += (time.perf_counter() - started) * 1000
                    stats.calls += 1
                    stats.endpoint = endpoint
            self._bad_until.pop(endpoint, None)
            body: Any = None
            try:
                body = resp.json()
            except ValueError:
                body = None
            if ticket is not None and resp.status_code in (401, 403):
                log.warning("Proxmox %s answered %s to a person's own account", endpoint, resp.status_code)
                raise self._refused(ticket, resp.status_code, body.get("message") if isinstance(body, dict) else None, resp.reason_phrase, form)
            if resp.status_code in (401, 403):
                log.warning("Proxmox %s answered %s to a write: the ops token is wrong, revoked or lacks a privilege",
                            endpoint, resp.status_code)
                raise PveUnauthorized(resp.status_code)
            if resp.status_code != 200:
                # LXC-01, rule 10: this text becomes the audit line's error, the activity page's detail and a job step's detail.
                # log_line before _clip: _clip takes out the line breaks and colour codes that show it where a word begins.
                from .lxcview import log_line  # not at the top: lxcview imports hardware, which imports this module

                def said(v: Any) -> Any:  # before _clip, which could leave the half of a secret
                    return ticket.unsaid(v) if ticket is not None and isinstance(v, str) else v
                msg = _clip(log_line(said(body.get("message")) if isinstance(body, dict) else "")) or _clip(log_line(said(resp.reason_phrase)))
                errs = body.get("errors") if isinstance(body, dict) else None
                errors = {_clip(said(k), 40): _clip(log_line(said(v)), 200) for k, v in errs.items()} if isinstance(errs, dict) else {}
                raise PveWriteRefused(resp.status_code, msg or f"Proxmox answered {resp.status_code}", errors)
            return body.get("data") if isinstance(body, dict) else None
        raise PveUnreachable("no Proxmox endpoint could be connected for the write")

    def _refused(self, ticket: Any, status: int, message: Any, reason: str, form: dict[str, str]) -> PersonRefused:
        """401: the ticket is over, and goes. 403: Proxmox's own words, without a value that nobody may read."""
        if status == 401:
            return self.signins.ended(ticket)
        from .lxcview import log_line  # as in `_send`
        text = message if isinstance(message, str) and message.strip() else reason
        secrets = [v for k, v in form.items() if is_sensitive(k)] + re.findall(r"apitoken=[^,]*=([^,=]+)", form.get("target-endpoint", ""))
        if any(v and v in t for v in secrets for t in (text, unquote(text), unquote_plus(text))):
            text = ""
        return PersonRefused(403, f"Your Proxmox account may not do this: {_clip(log_line(ticket.unsaid(text))) or 'it gave no reason'}")

    # ---- OPS-01: upload and console ----

    async def upload(self, record: AuditRecord, path: str, fields: dict[str, str], filename: str, length: int,
                     source: AsyncIterator[bytes], *, prefer: str | None = None) -> Any:
        """POST a file to `storage/{s}/upload` as multipart/form-data, streamed: the parts are generated around
        `source` (the browser's request body, `length` bytes) chunk by chunk, so the API never holds the file. The
        form mirrors Proxmox's own upload dialog: the text fields first, then the file part named `filename`.

        Not resent on another endpoint once anything was sent (the body is gone); a connect error before that moves on
        to the next endpoint like any write. `prefer`: the storage's node, so a node-local storage needs no scp hop.
        """
        self._check_record(record)
        if not UPLOAD_PATH.fullmatch(path) or ".." in path:
            raise ValueError("unsafe path")
        if not UPLOAD_FILENAME.fullmatch(filename) or not 0 < length <= 16 * 2**30:
            raise ValueError("unsafe upload")
        for k, v in fields.items():
            value_ok = SAFE_PARAM.fullmatch(v) or re.fullmatch(r"[0-9a-fA-F]{32,128}", v)  # names, or a hex checksum
            if not SAFE_PARAM.fullmatch(k) or not value_ok:
                raise ValueError("unsafe parameter")
        boundary = "----overvisor" + os.urandom(12).hex()
        head = b"".join(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in fields.items())
        head += (f'--{boundary}\r\nContent-Disposition: form-data; name="filename"; filename="{filename}"\r\n'
                 f"Content-Type: application/octet-stream\r\n\r\n").encode()
        tail = f"\r\n--{boundary}--\r\n".encode()
        total = len(head) + length + len(tail)
        sent = {"started": False}

        async def body() -> AsyncIterator[bytes]:
            sent["started"] = True
            yield head
            got = 0
            async for chunk in source:
                got += len(chunk)
                if got > length:
                    raise ValueError("the upload is longer than its Content-Length")
                yield chunk
            if got != length:
                raise ValueError("the upload ended early")
            yield tail

        self._reload_secret()
        try:
            return await self._send("POST", path, {}, upload=(f"multipart/form-data; boundary={boundary}", total, body()),
                                    prefer=prefer, record=record)
        except ValueError:
            raise UploadIncomplete("the upload was cut off") from None

    async def console(self, record: AuditRecord, node: str, vmid: int, port: int, vncticket: str,
                      endpoint: str, kind: str = "qemu") -> "ConsoleSocket":
        """Open the websocket to `…/{qemu|lxc}/{vmid}/vncwebsocket` on the node's own endpoint, as whoever asked for its port. The
        vncticket comes from this API's own vncproxy call and goes only into this URL, never to the browser."""
        self._check_record(record)
        path = f"/nodes/{node}/{kind}/{vmid}/vncwebsocket"
        if not CONSOLE_PATH.fullmatch(path) or not 5900 <= port <= 5999 or not VNC_TICKET.fullmatch(vncticket):
            raise ValueError("unsafe console request")
        if endpoint not in self.endpoints:
            raise ValueError("not a configured endpoint")
        self._reload_secret()
        auth, ticket = await self._auth(record, "GET", path)
        url = "wss" + endpoint[len("https"):] + f"/api2/json{path}?port={port}&vncticket={quote(vncticket, safe='')}"
        try:
            conn = await ws_connect(url, ssl=self._tls, additional_headers=auth, subprotocols=["binary"],
                                    open_timeout=10, max_size=2**24, compression=None, user_agent_header="overvisor-api",
                                    proxy=None)
        except websockets.exceptions.InvalidStatus as e:
            status = e.response.status_code
            if ticket is not None and status in (401, 403):
                raise self._refused(ticket, status, None, e.response.reason_phrase, {}) from None
            if status in (401, 403):
                raise PveUnauthorized(status) from None
            raise PveWriteRefused(status, f"Proxmox refused the console websocket ({status})") from None
        except (OSError, TimeoutError, websockets.exceptions.WebSocketException) as e:
            log.warning("console websocket to %s failed: %s", endpoint, type(e).__name__)
            raise PveUnreachable("the console websocket could not be opened") from None
        return ConsoleSocket(conn)


def form_of(params: dict[str, Any] | None) -> dict[str, str]:
    """The parameters as they are sent; ValueError for one that is not."""
    form: dict[str, str] = {}
    for k, v in (params or {}).items():
        if v is None:
            continue
        if isinstance(v, bool):
            v = "1" if v else "0"
        v = str(v)
        multiline = k in MULTILINE_KEYS
        if (not SAFE_PARAM.fullmatch(k) or not (SAFE_TEXT if multiline else SAFE_VALUE).fullmatch(v)
                or text_problem(v, multiline=multiline) is not None):
            raise ValueError("unsafe parameter")
        form[k] = v
    return form


class ConsoleSocket:
    """The open websocket to Proxmox's vncwebsocket. Bytes in, bytes out; nothing else is exposed."""

    def __init__(self, conn):
        self._conn = conn

    async def read(self) -> bytes:
        msg = await self._conn.recv()
        return msg if isinstance(msg, bytes) else msg.encode("latin-1")

    async def write(self, data: bytes) -> None:
        await self._conn.send(data)

    async def close(self) -> None:
        await self._conn.close()


# ---- FW-01: a guest's firewall (phase 2), and the security groups, aliases and IP sets of the cluster (phase 3). One function per Proxmox call, each
# with the parameters it may send and no other: never `force`, `pos`, `log_ratelimit` or `icmp-type`, and never a new name for a group. `at` is
# (node, qemu|lxc, vmid) or an FwCluster. No path here is that of the cluster's or a node's own rules or options. app/fwwrite.py and
# app/fwcluster.py have checked every value. ----

FW_OPTIONS = ("enable", "policy_in", "policy_out", "dhcp", "macfilter", "ndp", "radv")  # not `ipfilter`: shown only
FW_RULE_OPTIONAL = ("macro", "proto", "source", "dest", "sport", "dport", "iface", "log", "comment")
FW_RULE = ("type", "action", "enable", *FW_RULE_OPTIONAL)
FW_GROUP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,17}\Z")


@dataclass(frozen=True)
class FwCluster:
    """The cluster's own objects; for a rule, the security group it is in."""
    group: str | None = None


@dataclass(frozen=True)
class FwDatacenter:
    """Phase 4: the cluster's own rules, and `enable` and `policy_in` of its options. Everything that is sent here was judged by app/fweval.py."""


FW_DATACENTER_OPTIONS = ("enable", "policy_in")
At = tuple[str, str, int] | FwCluster | FwDatacenter


def _fw(at: At, tail: str) -> str:
    if isinstance(at, FwDatacenter):
        if tail not in ("rules", "options"):
            raise ValueError("not the cluster's rules or options")
        return f"/cluster/firewall/{tail}"
    if isinstance(at, FwCluster):
        if tail.split("/")[0] not in ("groups", "aliases", "ipset"):
            raise ValueError("not an object of the cluster")
        return f"/cluster/firewall/{tail}"
    node, kind, vmid = at
    if kind not in ("qemu", "lxc"):
        raise ValueError("not a guest")
    return f"/nodes/{node}/{kind}/{vmid}/firewall/{tail}"


def _fw_group(name: str | None) -> str:
    if name is None or not FW_GROUP_RE.fullmatch(name):
        raise ValueError("not a security group")
    return f"groups/{name}"


def _fw_rules(at: At) -> str:
    """The rules of a guest or of a security group."""
    return _fw(at, _fw_group(at.group) if isinstance(at, FwCluster) else "rules")


def _known(values: dict[str, Any], unset: list[str], names: tuple[str, ...]) -> None:
    if (set(values) | set(unset)) - set(names) or set(values) & set(unset):
        raise ValueError("unsafe parameter")


async def fw_options_set(ops: PveOpsClient, record: AuditRecord, at: At, values: dict[str, Any], unset: list[str], digest: str) -> None:
    _known(values, unset, FW_DATACENTER_OPTIONS if isinstance(at, FwDatacenter) else FW_OPTIONS)
    await ops.call(record, "PUT", _fw(at, "options"), {**values, "delete": ",".join(unset) or None, "digest": digest})


async def fw_rule_add(ops: PveOpsClient, record: AuditRecord, at: At, rule: dict[str, Any]) -> None:
    """Proxmox makes it rule 0. Without `enable` it would be off, so that is always sent."""
    _known(rule, [], FW_RULE)
    await ops.call(record, "POST", _fw_rules(at), {**rule, "enable": bool(rule["enable"])})


async def fw_rule_restore(ops: PveOpsClient, record: AuditRecord, at: FwCluster | FwDatacenter, rule: dict[str, Any]) -> None:
    """The way back of a deletion (app/fwwatch.py): the rule as Proxmox had it, so also with the ICMP type that Overvisor sets nowhere else."""
    _known(rule, [], (*FW_RULE, "icmp-type"))
    await ops.call(record, "POST", _fw_rules(at), {**rule, "enable": bool(rule["enable"])})


async def fw_rule_edit(ops: PveOpsClient, record: AuditRecord, at: At, pos: int, rule: dict[str, Any], digest: str) -> None:
    """The whole rule: what it leaves out is deleted, except an ICMP type."""
    _known(rule, [], FW_RULE)
    unset = [k for k in FW_RULE_OPTIONAL if k not in rule]
    await ops.call(record, "PUT", f"{_fw_rules(at)}/{pos:d}", {**rule, "enable": bool(rule["enable"]), "delete": ",".join(unset) or None, "digest": digest})


async def fw_rule_move(ops: PveOpsClient, record: AuditRecord, at: At, pos: int, moveto: int, digest: str) -> None:
    """Proxmox puts the rule before the one that is at `moveto` now."""
    await ops.call(record, "PUT", f"{_fw_rules(at)}/{pos:d}", {"moveto": int(moveto), "digest": digest})


async def fw_rule_delete(ops: PveOpsClient, record: AuditRecord, at: At, pos: int, digest: str) -> None:
    await ops.call(record, "DELETE", f"{_fw_rules(at)}/{pos:d}", {"digest": digest})


async def fw_alias_add(ops: PveOpsClient, record: AuditRecord, at: At, name: str, cidr: str, comment: str | None) -> None:
    await ops.call(record, "POST", _fw(at, "aliases"), {"name": name, "cidr": cidr, "comment": comment})


async def fw_alias_edit(ops: PveOpsClient, record: AuditRecord, at: At, name: str, cidr: str, comment: str | None, rename: str | None, digest: str) -> None:
    """A comment that is not sent stays: an empty one removes it."""
    await ops.call(record, "PUT", _fw(at, f"aliases/{name}"), {"cidr": cidr, "comment": comment or "", "rename": rename, "digest": digest})


async def fw_alias_delete(ops: PveOpsClient, record: AuditRecord, at: At, name: str, digest: str) -> None:
    await ops.call(record, "DELETE", _fw(at, f"aliases/{name}"), {"digest": digest})


async def fw_ipset_add(ops: PveOpsClient, record: AuditRecord, at: At, name: str, comment: str | None) -> None:
    await ops.call(record, "POST", _fw(at, "ipset"), {"name": name, "comment": comment})


async def fw_ipset_edit(ops: PveOpsClient, record: AuditRecord, at: At, name: str, new: str, comment: str | None, digest: str) -> None:
    """Name and comment are one call, the one that creates a set, with `rename`: the name it has now."""
    await ops.call(record, "POST", _fw(at, "ipset"), {"rename": name, "name": new, "comment": comment or "", "digest": digest})


async def fw_ipset_delete(ops: PveOpsClient, record: AuditRecord, at: At, name: str) -> None:
    """Proxmox takes no digest here and refuses a set that is not empty."""
    await ops.call(record, "DELETE", _fw(at, f"ipset/{name}"))


async def fw_entry_add(ops: PveOpsClient, record: AuditRecord, at: At, name: str, cidr: str, nomatch: bool, comment: str | None) -> None:
    await ops.call(record, "POST", _fw(at, f"ipset/{name}"), {"cidr": cidr, "nomatch": bool(nomatch), "comment": comment})


async def fw_entry_edit(ops: PveOpsClient, record: AuditRecord, at: At, name: str, cidr: str, nomatch: bool, comment: str | None, digest: str) -> None:
    await ops.call(record, "PUT", _fw(at, f"ipset/{name}/{quote(cidr, safe='')}"), {"nomatch": bool(nomatch), "comment": comment or "", "digest": digest})


async def fw_entry_delete(ops: PveOpsClient, record: AuditRecord, at: At, name: str, cidr: str, digest: str) -> None:
    await ops.call(record, "DELETE", _fw(at, f"ipset/{name}/{quote(cidr, safe='')}"), {"digest": digest})


async def fw_group_add(ops: PveOpsClient, record: AuditRecord, name: str, comment: str | None) -> None:
    _fw_group(name)
    await ops.call(record, "POST", _fw(FwCluster(), "groups"), {"group": name, "comment": comment})


async def fw_group_comment(ops: PveOpsClient, record: AuditRecord, name: str, comment: str | None, digest: str) -> None:
    """The call that creates a group, with `rename`: the name it has. Never another one: Proxmox would write the files of every node and guest."""
    _fw_group(name)
    await ops.call(record, "POST", _fw(FwCluster(), "groups"), {"group": name, "rename": name, "comment": comment or "", "digest": digest})


async def fw_group_delete(ops: PveOpsClient, record: AuditRecord, name: str) -> None:
    """Proxmox takes no digest here and refuses a group that has rules."""
    await ops.call(record, "DELETE", _fw(FwCluster(), _fw_group(name)))


# ---- NET-01 phase 2: the network of a node (app/netwrite.py). Sys.Modify on /nodes/{node}, the role OvervisorNode ----

NET_IFACE = re.compile(r"[a-z][a-z0-9_]{1,20}(?:[:.][0-9]{1,5})?")
NET_NODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}")
NET_TYPES = ("vlan", "bridge", "bond", "eth")
# Everything that is ever sent: no gateway, no method, no option line
NET_PARAMS = frozenset({"mtu", "autostart", "comments", "cidr", "cidr6", "vlan-raw-device", "vlan-id", "bridge_ports", "bridge_vlan_aware", "bridge_vids", "slaves", "bond_mode",
                        "bond_xmit_hash_policy", "bond-primary"})


def _net(node: str, iface: str | None = None) -> str:
    if not NET_NODE.fullmatch(node) or iface is not None and not NET_IFACE.fullmatch(iface):
        raise ValueError("unsafe path")
    return f"/nodes/{node}/network" + (f"/{iface}" if iface is not None else "")


def _net_values(type_: str, values: dict[str, Any], unset: list[str]) -> dict[str, Any]:
    if type_ not in NET_TYPES or not NET_PARAMS.issuperset(values) or not NET_PARAMS.issuperset(unset) or set(values) & set(unset):
        raise ValueError("not a value that Overvisor sets for an interface")
    if any(isinstance(v, str) and ("<%" in v or "${" in v) for v in values.values()):
        raise ValueError("ifupdown2 would run this as a program")  # the file is a template for it
    if values.get("bridge_vlan_aware", True) is not True:
        raise ValueError("Proxmox takes any value of this one as yes")
    return {"type": type_, **values}


async def net_create(ops: PveOpsClient, record: AuditRecord, node: str, iface: str, type_: str, values: dict[str, Any]) -> None:
    """Staged only: Proxmox writes /etc/network/interfaces.new."""
    _net(node, iface)
    await ops.call(record, "POST", _net(node), {"iface": iface, **_net_values(type_, values, [])})


async def net_change(ops: PveOpsClient, record: AuditRecord, node: str, iface: str, type_: str, values: dict[str, Any], unset: list[str]) -> None:
    await ops.call(record, "PUT", _net(node, iface), {**_net_values(type_, values, unset), "delete": ",".join(unset) or None})


async def net_delete(ops: PveOpsClient, record: AuditRecord, node: str, iface: str) -> None:
    await ops.call(record, "DELETE", _net(node, iface))


async def net_revert(ops: PveOpsClient, record: AuditRecord, node: str) -> None:
    """Throws away everything that is staged on this node."""
    await ops.call(record, "DELETE", _net(node))


async def net_apply(ops: PveOpsClient, record: AuditRecord, node: str) -> Any:
    """Puts what is staged in force (`ifreload -a`). Returns the task's ID."""
    return await ops.call(record, "PUT", _net(node))


# ---- SDN-01 phase 2: zones, VNets and subnets (app/sdnwrite.py). SDN.Allocate on /sdn, the role OvervisorSdn ----

SDN_ID = re.compile(r"[A-Za-z][A-Za-z0-9]{1,7}")
SDN_SUBNET = re.compile(r"[A-Za-z][A-Za-z0-9]{1,7}-[0-9a-f.:]{2,39}-[0-9]{1,3}")
SDN_TOKEN = re.compile(r"[A-Za-z0-9-]{8,64}")
SDN_ZONES = ("simple", "vlan", "qinq", "vxlan")
# Everything that is ever sent for a change. A new object also gets its type, a new zone `ipam`, a new VNet its zone. Never `force`
SDN_PARAMS = {"zone": frozenset({"nodes", "mtu", "bridge", "tag", "vlan-protocol", "peers"}), "vnet": frozenset({"tag", "alias", "vlanaware", "isolate-ports"}), "subnet": frozenset({"gateway", "snat"})}


def _sdn(kind: str, vnet: str | None, name: str | None = None) -> str:
    if kind not in SDN_PARAMS or (vnet is not None) is not (kind == "subnet") or vnet is not None and not SDN_ID.fullmatch(vnet) \
            or name is not None and not (SDN_SUBNET if kind == "subnet" else SDN_ID).fullmatch(name):
        raise ValueError("unsafe path")
    base = f"/cluster/sdn/vnets/{vnet}/subnets" if kind == "subnet" else f"/cluster/sdn/{kind}s"
    return base + (f"/{name}" if name is not None else "")


def _sdn_values(kind: str, values: dict[str, Any], unset: list[str]) -> dict[str, Any]:
    if not SDN_PARAMS[kind].issuperset(values) or not SDN_PARAMS[kind].issuperset(unset) or set(values) & set(unset):
        raise ValueError("not a value that Overvisor sets in SDN")
    if any(v in (None, "", False) or isinstance(v, str) and ("<%" in v or "${" in v or "\n" in v) for v in values.values()):
        raise ValueError("a value that is taken away goes into `delete`; and no program for ifupdown2")
    return dict(values)


def _sdn_token(token: str) -> dict[str, str]:
    """Never a write without the lock: Proxmox would take it when nobody holds one."""
    if not isinstance(token, str) or not SDN_TOKEN.fullmatch(token):
        raise ValueError("a write in SDN needs the lock's token")
    return {"lock-token": token}


async def sdn_lock(ops: PveOpsClient, record: AuditRecord, waits: bool) -> Any:
    """Returns the token. waits: something waits to be applied, and that was shown; else Proxmox refuses the lock when something does."""
    return await ops.call(record, "POST", "/cluster/sdn/lock", {"allow-pending": True} if waits else {})


async def sdn_unlock(ops: PveOpsClient, record: AuditRecord, token: str) -> None:
    await ops.call(record, "DELETE", "/cluster/sdn/lock", _sdn_token(token))


async def sdn_create(ops: PveOpsClient, record: AuditRecord, token: str, kind: str, name: str, values: dict[str, Any], *, vnet: str | None = None, type_: str | None = None,
                     zone: str | None = None) -> None:
    """Staged only. name: the id; of a subnet its network, "10.20.50.0/24"."""
    more: dict[str, Any] = {"type": kind}
    if kind == "zone":
        if type_ not in SDN_ZONES:
            raise ValueError("not a type of zone that Overvisor makes")
        more = {"type": type_, "ipam": "pve"}
    elif kind == "vnet":
        _sdn("zone", None, zone or "-")
        more["zone"] = zone
    if kind == "subnet":
        if not re.fullmatch(r"[0-9a-f.:]{2,39}/[0-9]{1,3}", name):
            raise ValueError("not a network")
    else:
        _sdn(kind, vnet, name)
    await ops.call(record, "POST", _sdn(kind, vnet), {kind: name, **more, **_sdn_values(kind, values, []), **_sdn_token(token)})


async def sdn_change(ops: PveOpsClient, record: AuditRecord, token: str, kind: str, name: str, values: dict[str, Any], unset: list[str], digest: str, *, vnet: str | None = None) -> None:
    if not re.fullmatch(r"[0-9a-f]{40,64}", digest):
        raise ValueError("a change needs Proxmox's digest")
    await ops.call(record, "PUT", _sdn(kind, vnet, name), {**_sdn_values(kind, values, unset), "delete": ",".join(unset) or None, "digest": digest, **_sdn_token(token)})


async def sdn_delete(ops: PveOpsClient, record: AuditRecord, token: str, kind: str, name: str, *, vnet: str | None = None) -> None:
    await ops.call(record, "DELETE", _sdn(kind, vnet, name), _sdn_token(token))


async def sdn_rollback(ops: PveOpsClient, record: AuditRecord, token: str) -> None:
    """Throws away everything that waits in SDN, and releases the lock."""
    await ops.call(record, "POST", "/cluster/sdn/rollback", {**_sdn_token(token), "release-lock": True})


async def sdn_apply(ops: PveOpsClient, record: AuditRecord, token: str) -> Any:
    """Puts everything that waits in force, on every node at once, and releases the lock. Returns the task's ID, which does not wait for the nodes."""
    return await ops.call(record, "PUT", "/cluster/sdn", {**_sdn_token(token), "release-lock": True})
