# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPS-01 §1: the VM console (noVNC in the browser, VNC over a websocket the API proxies).

    browser (noVNC) ──ws──▶ app nginx ──▶ overvisor-api ──wss + ops token──▶ Proxmox vncwebsocket ──▶ QEMU VNC
                                            opaque ticket            vncticket (server-side only)

1. `POST /api/v1/vms/{node}/{vmid}/console` (admin, audited) calls `qemu/{vmid}/vncproxy` (websocket=1) on the VM's
   node and keeps Proxmox's answer (port, vncticket, VNC password) here. The browser gets the port and an opaque
   Overvisor ticket: random, single use, valid 30 s, bound to the caller's Entra object id, the node, the VM and
   the port.
2. `WS /api/v1/vms/{node}/{vmid}/console/ws?port=&ticket=` checks the caller again (the app's address, Origin, the
   Entra ID token, admin) and takes the ticket. It then opens Proxmox's vncwebsocket with the ops token and the
   vncticket, and does the VNC authentication with Proxmox itself. qemu-server sets the VM's VNC password to the
   ticket, so a browser doing that step would need the ticket. The browser instead gets "no authentication" from
   the API, and after that bytes are passed through unchanged.
3. Audit: one "attempt" line when the console opens, and one "result" line when it closes, with the duration and
   who closed it. The session is closed after 30 minutes without keyboard or mouse input.

LXC-01: a container's console is the same thing on `…/cts/{node}/{vmid}/console[/ws]` and Proxmox's `lxc/…` calls, for a container that
app/lxc.py's guard lets through. A ticket is for one kind of guest: a VM's does not open a container's console, nor the reverse.

The HTTP middleware in app/main.py does not run for websockets, so every check is made here, before the socket is
accepted (a refusal is a plain 403).
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import struct
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from fastapi import Depends, FastAPI, Request, WebSocket
from starlette.websockets import WebSocketDisconnect, WebSocketState

from .audit import AuditError
from .auth import AuthError, Identity
from .lxc import Containers
from .pve import PveError
from .pve_ops import VNC_TICKET, PersonRefused
from .writes import WriteRefused

TICKET_TTL = 30.0
IDLE_SECONDS = 30 * 60
HANDSHAKE_TIMEOUT = 15.0
TICKET_RE = re.compile(r"^[A-Za-z0-9_-]{43}\Z")  # secrets.token_urlsafe(32)
PORT_RE = re.compile(r"^59[0-9]{2}\Z")
RFB_VERSION_RE = re.compile(rb"^RFB ([0-9]{3})\.([0-9]{3})\n\Z")
MAX_TICKETS = 256

access_log = logging.getLogger("overvisor.access")
log = logging.getLogger("overvisor.pve")


class ConsoleError(Exception):
    """The VNC handshake failed. A short fixed reason for the audit line and the close frame."""


# ---- tickets ----

@dataclass
class Pending:
    oid: str
    user: str
    node: str
    vmid: int
    port: int
    vncticket: str
    password: str
    endpoint: str
    expires: float
    kind: str = "qemu"


@dataclass
class ConsoleTickets:
    clock: Callable[[], float] = time.monotonic
    ttl: float = TICKET_TTL
    _pending: dict[str, Pending] = field(default_factory=dict)

    def issue(self, **kw: Any) -> str:
        now = self.clock()
        for k in [k for k, p in self._pending.items() if p.expires <= now]:
            del self._pending[k]
        if len(self._pending) >= MAX_TICKETS:
            raise WriteRefused(429, "rate_limited", "Too many consoles waiting to open; wait a moment")
        token = secrets.token_urlsafe(32)
        self._pending[token] = Pending(expires=now + self.ttl, **kw)
        return token

    def take(self, token: str, oid: str, node: str, vmid: int, port: int, kind: str = "qemu") -> Pending | None:
        """The ticket's Proxmox details if it is valid for exactly this caller, VM and port. Used up either way: a
        ticket presented once (right or wrong) cannot be presented again."""
        if not TICKET_RE.fullmatch(token):
            return None
        p = self._pending.pop(token, None)
        if p is None or p.expires <= self.clock():
            return None
        if (p.oid, p.node, p.vmid, p.port, p.kind) != (oid, node, vmid, port, kind):
            return None
        return p


# ---- VNC (RFB 3.8) ----

def vnc_auth_response(challenge: bytes, password: str) -> bytes:
    """RFB "VNC authentication": DES-encrypt the 16-byte challenge with the password (first 8 bytes, zero padded,
    each byte's bits reversed, as every VNC server expects). Single DES = 3DES with the same key three times."""
    key = (password.encode("latin-1", "replace") + b"\0" * 8)[:8]
    key = bytes(int(f"{b:08b}"[::-1], 2) for b in key)
    enc = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
    return enc.update(challenge) + enc.finalize()


class Buffered:
    """Exact-length reads over a message stream (websocket frames split RFB messages anywhere)."""

    def __init__(self, recv: Callable[[], Any]):
        self._recv = recv
        self.buf = bytearray()

    async def exactly(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = await self._recv()
            if not chunk:
                raise ConsoleError("connection closed during the handshake")
            self.buf += chunk
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def rest(self) -> bytes:
        out = bytes(self.buf)
        self.buf.clear()
        return out


async def handshake_upstream(up: Buffered, write: Callable[[bytes], Any], password: str) -> None:
    """Proxmox/QEMU side: agree on RFB 3.8 and authenticate with the VNC password (or None if that is all it offers)."""
    m = RFB_VERSION_RE.fullmatch(await up.exactly(12))
    if not m or (int(m[1]), int(m[2])) < (3, 8):
        raise ConsoleError("the VM's VNC server does not speak RFB 3.8")
    await write(b"RFB 003.008\n")
    n = (await up.exactly(1))[0]
    if n == 0:
        raise ConsoleError("the VM's VNC server refused the connection")
    types = await up.exactly(n)
    if 2 in types:
        await write(bytes([2]))
        challenge = await up.exactly(16)
        await write(vnc_auth_response(challenge, password))
    elif 1 in types:
        await write(bytes([1]))
    else:
        raise ConsoleError("no VNC security type Overvisor can use")
    if struct.unpack(">I", await up.exactly(4))[0] != 0:
        raise ConsoleError("VNC authentication with Proxmox failed")


async def handshake_browser(br: Buffered, write: Callable[[bytes], Any]) -> None:
    """Browser side: offer RFB 3.8 with security type None only (the API has authenticated already)."""
    await write(b"RFB 003.008\n")
    m = RFB_VERSION_RE.fullmatch(await br.exactly(12))
    if not m or (int(m[1]), int(m[2])) not in ((3, 7), (3, 8)):
        raise ConsoleError("the browser's VNC client does not speak RFB 3.7 or 3.8")
    await write(bytes([1, 1]))
    if (await br.exactly(1)) != b"\x01":
        raise ConsoleError("the browser chose a security type that was not offered")
    if int(m[2]) == 8:
        await write(struct.pack(">I", 0))


class InputWatch:
    """Follows the browser's RFB messages (after ClientInit) and says when one is keyboard or mouse input, for the idle
    timeout. noVNC asks for screen updates all the time, so plain traffic is not activity.

    An unknown message type (noVNC 1.7.0 sends none) sets `unknown` to it and stops the parsing; feed() then answers
    False for good, and the route closes the console without passing the message on (review L2: before, the watch went
    "blind" and counted everything as input, which turned the idle timeout off for the rest of the session)."""

    def __init__(self):
        self.buf = bytearray()
        self.init_done = False
        self.unknown: int | None = None

    def feed(self, data: bytes) -> bool:
        if self.unknown is not None:
            return False
        self.buf += data
        seen = False
        if not self.init_done:
            if not self.buf:
                return False
            del self.buf[:1]  # ClientInit (shared flag)
            self.init_done = True
        b = self.buf
        while b:
            t, is_input = b[0], False
            if t == 0:
                n = 20  # SetPixelFormat
            elif t == 2:
                if len(b) < 4:
                    break
                n = 4 + 4 * struct.unpack(">H", b[2:4])[0]  # SetEncodings
            elif t == 3:
                n = 10  # FramebufferUpdateRequest
            elif t in (4, 5):
                n, is_input = (8 if t == 4 else 6), True  # KeyEvent, PointerEvent
            elif t == 6:
                if len(b) < 8:
                    break
                n, is_input = 8 + abs(struct.unpack(">i", b[4:8])[0]), True  # ClientCutText (negative: extended)
            elif t == 150:
                n = 10  # EnableContinuousUpdates
            elif t == 248:
                if len(b) < 9:
                    break
                n = 9 + b[8]  # ClientFence
            elif t == 250:
                n = 4  # xvp
            elif t == 251:
                if len(b) < 8:
                    break
                n, is_input = 8 + 16 * b[6], True  # SetDesktopSize
            elif t == 255:
                if len(b) < 4:
                    break
                sub, op = b[1], struct.unpack(">H", b[2:4])[0]
                if sub == 0:
                    n, is_input = 12, True  # QEMU extended key event
                elif sub == 1:
                    n = 10 if op == 2 else 4  # QEMU audio
                else:
                    self.unknown = t
                    return False
            else:
                self.unknown = t
                return False
            if len(b) < n:
                break  # wait for the rest of the message
            del b[:n]
            seen = seen or is_input
        return seen


# ---- routes ----

def register(app: FastAPI, o) -> None:
    kit = o.kit
    s = o.settings
    tickets = ConsoleTickets(clock=kit.ctx.clock)
    o.extra["console_tickets"] = tickets
    wall = kit.ctx.wall
    clock = kit.ctx.clock

    cts = Containers(o)

    async def proxied(rec, who: Identity, node: str, id_: int, kind: str, call: Callable) -> dict:
        """Proxmox's vncproxy of a VM or a container, kept here behind a ticket of ours."""
        endpoint = await o.node_endpoint(node, required=True)
        data = await call(rec, "POST", f"/nodes/{node}/{kind}/{id_}/vncproxy", {"websocket": True}, only=endpoint)
        data = data if isinstance(data, dict) else {}
        port, vncticket = data.get("port"), data.get("ticket")
        try:
            port = int(port)
        except (TypeError, ValueError):
            port = -1
        if not 5900 <= port <= 5999 or not isinstance(vncticket, str) or not VNC_TICKET.fullmatch(vncticket):
            raise WriteRefused(502, "pve_error", "Proxmox did not return a console port and ticket")
        password = data.get("password") if isinstance(data.get("password"), str) else vncticket
        token = tickets.issue(oid=who.oid, user=who.user, node=node, vmid=id_, port=port, vncticket=vncticket,
                              password=password, endpoint=endpoint, kind=kind)
        # Only the port and the opaque ticket leave the API; the audit line gets neither ticket.
        return {"port": port, "ticket": token, "expires_in": int(tickets.ttl)}

    @app.post("/api/v1/vms/{node}/{vmid}/console")
    async def console_open(request: Request, node: str, vmid: str, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)

        async def run(rec):
            g = await kit.guest(node, id_)
            if g.get("status") != "running":
                raise WriteRefused(409, "not_running", f"VM {id_} is not running: there is no screen to show")
            return 200, await proxied(rec, who, node, id_, "qemu", o.ops.call)
        return await kit.audited(request, who, {"node": node, "vmid": id_}, {}, run)

    @app.post("/api/v1/cts/{node}/{vmid}/console")
    async def ct_console_open(request: Request, node: str, vmid: str, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)

        async def run(rec):
            c = await cts.guard(node, id_)
            if not (c.listed if c.state is None else c.state):  # a task such as a backup may hold it: the cluster's list knows
                raise WriteRefused(409, "wrong_state", f"Container {id_} is not running: there is no console to show")
            return 200, {**await proxied(rec, who, node, id_, "lxc", cts.call), "cmode": c.config.get("cmode") or "tty"}
        return await kit.audited(request, who, {"node": node, "vmid": id_}, {}, run)

    ROUTES = {"qemu": "/api/v1/vms/{node}/{vmid}/console/ws", "lxc": "/api/v1/cts/{node}/{vmid}/console/ws"}

    def access(ws: WebSocket, who: Identity | None, status: int, note: str | None, started: float, kind: str) -> None:
        access_log.info(json.dumps({
            "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "user": who.user if who else "-", "oid": who.oid if who else None, "auth": note,
            **({"role_from": who.role_from} if who and who.role_from else {}), "client": ws.client.host if ws.client else None, "method": "WEBSOCKET",
            # CLU-01 review M1: the cluster, and the path as called (/api/v1/clusters/<cid>/vms/…), like HTTP lines
            "cluster": ws.scope.get("overvisor.cluster") or kit.ctx.cluster_id,
            "route": ROUTES[kind], "path": str(ws.scope.get("overvisor.path") or ws.url.path)[:200],
            "status": status,
            "ms": round((time.perf_counter() - started) * 1000, 1)}, separators=(",", ":")))

    @app.websocket("/api/v1/vms/{node}/{vmid}/console/ws")
    async def console_ws(ws: WebSocket, node: str, vmid: str):
        await bridge(ws, node, vmid, "qemu")

    @app.websocket("/api/v1/cts/{node}/{vmid}/console/ws")
    async def ct_console_ws(ws: WebSocket, node: str, vmid: str):
        await bridge(ws, node, vmid, "lxc")

    async def bridge(ws: WebSocket, node: str, vmid: str, kind: str) -> None:
        started = time.perf_counter()
        who: Identity | None = None

        async def deny(status: int, note: str):
            access(ws, who, status, note, started, kind)
            await ws.close(code=1008)  # before accept: the client gets HTTP 403

        peer = ws.client.host if ws.client else None
        if peer != s.app_ip:
            return await deny(403, "peer")
        if ws.headers.get("origin") != s.origin:
            return await deny(403, "origin")
        try:
            person = await o.verifier.verify(ws.headers.get("authorization"))
        except AuthError as e:
            return await deny(401, e.reason)
        who = kit.ctx.roles.on(person, kit.ctx.cluster_id)
        if who is None or not who.is_admin:
            return await deny(403, "not admin")
        if kit.ctx.ops is None:
            return await deny(503, "writes not configured")
        try:
            node_, id_ = kit.path_vm(node, vmid)
        except Exception:
            return await deny(400, "bad path")
        port_s, ticket = ws.query_params.get("port", ""), ws.query_params.get("ticket", "")
        if not PORT_RE.fullmatch(port_s) or len(ws.query_params) != 2:
            return await deny(400, "bad query")
        if kit.ctx.signins is not None:
            try:
                await kit.ctx.signins.need(who, kit.ctx.cluster_id)
            except PveError:
                return await deny(409, "pve_signin")
        pending = tickets.take(ticket, who.oid, node_, id_, int(port_s), kind)
        if pending is None:
            return await deny(403, "ticket")
        try:
            record = kit.ctx.auditor.begin(user=who.user, oid=who.oid, role_from=who.role_from, route=ROUTES[kind],
                                           method="WEBSOCKET", target={"node": node_, "vmid": id_},
                                           params={"port": pending.port, "action": "console opened"}, pve_user=kit.ctx.pve_user(who.oid))
            record.groups = who.groups
        except AuditError:
            return await deny(500, "audit")
        opened = clock()
        reason = "error"
        upstream = None
        try:
            try:
                upstream = await o.ops.console(record, node_, id_, pending.port, pending.vncticket, pending.endpoint, kind=kind)
                up = Buffered(upstream.read)
                await asyncio.wait_for(handshake_upstream(up, upstream.write, pending.password), HANDSHAKE_TIMEOUT)
            except (PveError, ConsoleError, asyncio.TimeoutError, OSError) as e:
                msg = str(e) if isinstance(e, ConsoleError) else e.detail if isinstance(e, PersonRefused) else type(e).__name__
                if kind == "lxc":
                    msg = msg.replace("the VM's", "the container's")
                record.finish(502, error=f"console: {msg}")
                access(ws, who, 502, msg, started, kind)
                await ws.close(code=1008)
                return
            offered = ws.scope.get("subprotocols") or []
            await ws.accept(subprotocol="binary" if "binary" in offered else None)
            access(ws, who, 101, None, started, kind)

            async def browser_recv() -> bytes:
                msg = await ws.receive()
                if msg["type"] == "websocket.disconnect":
                    raise WebSocketDisconnect(msg.get("code", 1000))
                return msg.get("bytes") or (msg.get("text") or "").encode("latin-1", "replace")

            br = Buffered(browser_recv)
            await asyncio.wait_for(handshake_browser(br, ws.send_bytes), HANDSHAKE_TIMEOUT)
            if up.buf:
                await ws.send_bytes(up.rest())
            watch = InputWatch()
            last_input = [clock()]

            async def forward(data: bytes) -> bool:
                """Pass the browser's bytes on; False (and nothing sent) when they hold an unknown message type."""
                if watch.feed(data):
                    last_input[0] = clock()
                if watch.unknown is not None:
                    return False
                await upstream.write(data)
                return True

            async def to_proxmox():
                first = br.rest()
                if first and not await forward(first):
                    return
                while await forward(await browser_recv()):
                    pass

            async def to_browser():
                while True:
                    await ws.send_bytes(await upstream.read())

            idle_seconds = o.extra.get("console_idle", IDLE_SECONDS)  # tests shorten it

            async def idle():
                while True:
                    left = idle_seconds - (clock() - last_input[0])
                    if left <= 0:
                        return
                    await asyncio.sleep(min(left, o.extra.get("console_idle_tick", 30.0)))

            tasks = {asyncio.create_task(to_proxmox(), name="browser"), asyncio.create_task(to_browser(), name="proxmox"),
                     asyncio.create_task(idle(), name="idle")}
            done, rest = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in rest:
                t.cancel()
            first = next(iter(done))
            reason = {"browser": "closed by the browser", "proxmox": "closed by Proxmox",
                      "idle": f"idle for {idle_seconds // 60} minutes"}[first.get_name()]
            if watch.unknown is not None:
                reason = f"unknown RFB message type {watch.unknown} from the browser"
            if not first.cancelled() and first.exception() is not None and not isinstance(
                    first.exception(), (WebSocketDisconnect, ConsoleError)) and first.get_name() == "proxmox":
                log.info("console %s/%s: Proxmox side ended (%s)", node_, id_, type(first.exception()).__name__)
        except (WebSocketDisconnect, ConsoleError, asyncio.TimeoutError) as e:
            reason = f"handshake: {e}" if isinstance(e, ConsoleError) else "closed by the browser"
        finally:
            if upstream is not None:
                try:
                    await upstream.close()
                except Exception:  # noqa: BLE001 - closing a dead socket
                    pass
            if ws.client_state == WebSocketState.CONNECTED:
                try:
                    code = 4000 if reason.startswith("idle") else 4001 if reason.startswith("unknown RFB") else 1000
                    await ws.close(code=code, reason=reason[:100])
                except Exception:  # noqa: BLE001
                    pass
            if not record.finished:
                record.finish(200, extra={"action": "console closed", "duration_s": round(clock() - opened, 1),
                                          "closed": reason})
