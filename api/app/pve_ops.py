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
- OPS-01 adds two more ways out, both needing an open AuditRecord like `call`: `upload` (an ISO or template streamed
  as multipart to `storage/{s}/upload`, never held in memory) and `console` (the websocket to `vncwebsocket`, wrapped
  in ConsoleSocket so nothing outside this module touches the connection). vncproxy, vncwebsocket and upload have no
  `proxyto` in apidoc, so they go to the node's own endpoint (`only=` / `prefer=`).
- The secret is read from the token file before every request, so a remint by scripts/Set-OvervisorOpsToken.ps1
  is picked up without a restart. If Proxmox answers 401 (authentication failed, so nothing was done), the file is
  read once more and the request is sent again only if the secret in it changed.
"""

from __future__ import annotations

import logging
import os
import re
import ssl
import time
from typing import Any, AsyncIterator, Callable
from urllib.parse import quote

import httpx
import websockets
from websockets.asyncio.client import connect as ws_connect

from .audit import AuditRecord
from .config import ConfigError, read_token
from .inputs import text_problem
from .lxcpolicy import check_call
from .pve import SAFE_PARAM, SAFE_PATH, TASK_PATH, PveHttpError, PveUnauthorized, PveUnreachable, current_stats

log = logging.getLogger("overvisor.pve")
METHODS = ("GET", "POST", "PUT", "DELETE")
# The last check before sending: the length and the Cc + Zl + Zp core here (VM-01 review M2), then the whole rule of
# app/inputs.py (PROV-01 review M1: also format characters and every space but U+0020).
SAFE_VALUE = re.compile("^[^\x00-\x1f\x7f-\x9f\u2028\u2029]{0,8192}\\Z")  # one line: no control characters at all
SAFE_TEXT = re.compile("^[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]{0,8192}\\Z")  # multi-line text: \t \n \r allowed
MULTILINE_KEYS = frozenset({"description", "ssh-public-keys"})  # `description` of a guest and a snapshot; one key per line (LXC-01: lxcpolicy reads each)
# UI-02b: GET storage/{s}/content?content=backup, the one other read made with the ops token (below).
BACKUP_CONTENT_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/storage/[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]/content\Z")
MIGRATE_CHECK_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/(?:qemu|lxc)/[0-9]{3,9}/migrate\Z")
UPLOAD_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/storage/[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]/upload\Z")
CONSOLE_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/(?:qemu|lxc)/[0-9]{3,9}/vncwebsocket\Z")
UPLOAD_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,250}\Z")  # what may go into the multipart header
VNC_TICKET = re.compile(r"^[!-~]{1,512}\Z")  # printable ASCII, no space (apidoc: maxLength 512)
# cluster/ha/resources/vm:<vmid>[/migrate|/relocate]: the one HA path with a colon (OPS-01). A container (ct:<vmid>, LXC-01) cannot
# move live: relocate only.
HA_SID_PATH = re.compile(r"^/cluster/ha/resources/(?:vm:[0-9]{3,9}(/migrate|/relocate)?|ct:[0-9]{3,9}(/relocate)?)\Z")
# DELETE storage/{s}/content/{volume}: the volume ID percent-encoded into one path segment (OPS-01).
VOLUME_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/storage/[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]/content/"
                         r"[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]%3A(iso|vztmpl)%2F[A-Za-z0-9][A-Za-z0-9._+-]{0,250}\Z")


class PveWriteUncertain(PveUnreachable):
    """The request was (or may have been) sent and no answer came back. It is not retried anywhere."""
    note = ""  # what the caller adds to the answer, such as which guest it asked for (LXC-01 phase 4)


class UploadIncomplete(PveWriteUncertain):
    """The browser's upload ended before Content-Length bytes (or went past it). The multipart body to Proxmox is cut
    off with it, so Proxmox stores nothing."""


class PveWriteRefused(PveHttpError):
    """Proxmox answered the write with an error (4xx/5xx). Carries Proxmox's own short message for the UI."""

    def __init__(self, status: int, message: str, errors: dict[str, str] | None = None):
        super().__init__(status)
        self.message = message
        self.errors = errors or {}


def _clip(v: Any, n: int = 300) -> str:
    s = v if isinstance(v, str) else ""
    s = re.sub(r"PVEAPIToken=\S+", "PVEAPIToken=…", s)
    return "".join(ch for ch in s if ch.isprintable())[:n].strip()


class PveOpsClient:
    def __init__(
        self,
        endpoints: tuple[str, ...],
        token_id: str,
        token_secret: str,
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
        self._http = httpx.AsyncClient(
            verify=tls,
            timeout=httpx.Timeout(connect=connect_timeout, read=read_timeout, write=read_timeout, pool=connect_timeout),
            follow_redirects=False,
            trust_env=False,
            headers={"Accept": "application/json", "User-Agent": "overvisor-api"},
        )

    def __repr__(self) -> str:
        return f"PveOpsClient(endpoints={self.endpoints!r})"

    async def aclose(self) -> None:
        await self._http.aclose()

    def __auth(self) -> dict[str, str]:
        return {"Authorization": f"PVEAPIToken={self.token_id}={self.__secret}"}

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

    async def _send_authed(self, method: str, path: str, form: dict[str, str], only: str | None = None) -> Any:
        self._reload_secret()
        try:
            return await self._send(method, path, form, only)
        except PveUnauthorized as e:
            # 401: Proxmox did not accept the token, so it did nothing. Safe to send once more, with a new secret only.
            if e.status == 401 and self._reload_secret():
                return await self._send(method, path, form, only)
            raise

    async def migrate_precondition(self, node: str, vmid: int, target: str | None, kind: str = "qemu") -> Any:
        """GET …/{qemu|lxc}/{vmid}/migrate: read only, not audited (see the module docstring)."""
        path = f"/nodes/{node}/{kind}/{vmid}/migrate"
        if not MIGRATE_CHECK_PATH.fullmatch(path):
            raise ValueError("unsafe path")
        form = {}
        if target is not None:
            if not SAFE_PARAM.fullmatch(target):
                raise ValueError("unsafe parameter")
            form["target"] = target
        return await self._send_authed("GET", path, form)

    async def backup_content(self, node: str, storage: str, vmid: int | None = None) -> Any:
        """UI-02b: GET …/storage/{storage}/content?content=backup[&vmid=]: read only, not audited (as the migrate check).

        Proxmox lists a backup volume only to a token with VM.Backup on its guest and Datastore.AllocateSpace on the
        storage (or Datastore.Allocate); PVEAuditor, the read token's role, has neither, so the read token sees none.
        The ops token has both. Only this path and only content=backup: nothing else is read with it."""
        path = f"/nodes/{node}/storage/{storage}/content"
        if not BACKUP_CONTENT_PATH.fullmatch(path) or ".." in path:
            raise ValueError("unsafe path")
        form = {"content": "backup"}
        if vmid is not None:
            if not isinstance(vmid, int) or not 100 <= vmid <= 999_999_999:
                raise ValueError("unsafe parameter")
            form["vmid"] = str(vmid)
        return await self._send_authed("GET", path, form)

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
                or HA_SID_PATH.fullmatch(path)) or ".." in path:
            raise ValueError("unsafe path")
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
        check_call(method, path, form)  # LXC-01, rule 4: the calls about containers are a fixed list
        return await self._send_authed(method, path, form, only)

    async def _send(self, method: str, path: str, form: dict[str, str], only: str | None = None,
                    upload: tuple[str, int, AsyncIterator[bytes]] | None = None, prefer: str | None = None) -> Any:
        stats = current_stats.get()
        for endpoint in self._order(only, prefer):
            url = f"{endpoint}/api2/json{path}"
            started = time.perf_counter()
            try:
                if upload is not None:
                    ctype, length, body = upload
                    resp = await self._http.request(method, url, content=body, headers={
                        **self.__auth(), "Content-Type": ctype, "Content-Length": str(length)},
                        timeout=httpx.Timeout(connect=3.0, read=600.0, write=120.0, pool=3.0))
                elif method in ("POST", "PUT"):
                    resp = await self._http.request(method, url, data=form, headers=self.__auth())
                else:
                    resp = await self._http.request(method, url, params=form, headers=self.__auth())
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
            if resp.status_code in (401, 403):
                log.warning("Proxmox %s answered %s to a write: the ops token is wrong, revoked or lacks a privilege",
                            endpoint, resp.status_code)
                raise PveUnauthorized(resp.status_code)
            if resp.status_code != 200:
                # LXC-01, rule 10: this text becomes the audit line's error, the activity page's detail and a job step's detail.
                # log_line before _clip: _clip takes out the line breaks and colour codes that show it where a word begins.
                from .lxcview import log_line  # not at the top: lxcview imports hardware, which imports this module
                msg = _clip(log_line(body.get("message") if isinstance(body, dict) else "")) or _clip(log_line(resp.reason_phrase))
                errs = body.get("errors") if isinstance(body, dict) else None
                errors = {_clip(k, 40): _clip(log_line(v), 200) for k, v in errs.items()} if isinstance(errs, dict) else {}
                raise PveWriteRefused(resp.status_code, msg or f"Proxmox answered {resp.status_code}", errors)
            return body.get("data") if isinstance(body, dict) else None
        raise PveUnreachable("no Proxmox endpoint could be connected for the write")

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
                                    prefer=prefer)
        except ValueError:
            raise UploadIncomplete("the upload was cut off") from None

    async def console(self, record: AuditRecord, node: str, vmid: int, port: int, vncticket: str,
                      endpoint: str, kind: str = "qemu") -> "ConsoleSocket":
        """Open the websocket to `…/{qemu|lxc}/{vmid}/vncwebsocket` on the node's own endpoint with the ops token. The
        vncticket comes from this API's own vncproxy call and goes only into this URL, never to the browser."""
        self._check_record(record)
        path = f"/nodes/{node}/{kind}/{vmid}/vncwebsocket"
        if not CONSOLE_PATH.fullmatch(path) or not 5900 <= port <= 5999 or not VNC_TICKET.fullmatch(vncticket):
            raise ValueError("unsafe console request")
        if endpoint not in self.endpoints:
            raise ValueError("not a configured endpoint")
        self._reload_secret()
        url = "wss" + endpoint[len("https"):] + f"/api2/json{path}?port={port}&vncticket={quote(vncticket, safe='')}"
        try:
            conn = await ws_connect(url, ssl=self._tls, additional_headers=self.__auth(), subprotocols=["binary"],
                                    open_timeout=10, max_size=2**24, compression=None, user_agent_header="overvisor-api",
                                    proxy=None)
        except websockets.exceptions.InvalidStatus as e:
            status = e.response.status_code
            if status in (401, 403):
                raise PveUnauthorized(status) from None
            raise PveWriteRefused(status, f"Proxmox refused the console websocket ({status})") from None
        except (OSError, TimeoutError, websockets.exceptions.WebSocketException) as e:
            log.warning("console websocket to %s failed: %s", endpoint, type(e).__name__)
            raise PveUnreachable("the console websocket could not be opened") from None
        return ConsoleSocket(conn)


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
