# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPS-01 §1: the console. Ticket binding and expiry, that no Proxmox ticket reaches the browser, the server-side VNC
authentication, the audit open/close lines and the idle timeout. Proxmox's vncwebsocket is a fake VNC server behind a
patched `ws_connect` (app/pve_ops.py), so the real bridge code runs end to end."""
import asyncio
import json
import os
import struct
import threading
import time

import pytest
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from starlette.websockets import WebSocketDisconnect

from app import pve_ops
from app.console import InputWatch, vnc_auth_response
from tests.conftest import ORIGIN, OPS_SECRET, OPS_TOKEN_ID, WRITE_HEADERS
from tests.pvemock import VNC_TICKET

H = WRITE_HEADERS
NAME = b"crm1"


def des_reference(challenge: bytes, password: bytes) -> bytes:
    """An independent VNC-auth computation for the fake server (bit reversal by table, not by string formatting)."""
    rev = bytes(sum(((b >> i) & 1) << (7 - i) for i in range(8)) for b in range(256))
    key = bytes(rev[b] for b in (password + b"\0" * 8)[:8])
    e = Cipher(TripleDES(key + key + key), modes.ECB()).encryptor()
    return e.update(challenge) + e.finalize()


class FakeVnc:
    """QEMU's VNC server as seen through Proxmox's vncwebsocket: RFB 3.8, VNC auth with password = the vncticket
    (QEMU uses its first 8 bytes), then ServerInit and an echo of every message as a tiny framebuffer update."""

    def __init__(self, password: bytes, split: bool = True):
        self.password = password
        self.out: asyncio.Queue | None = None
        self.state = 0
        self.received = bytearray()
        self.closed = False
        self.split = split
        self.challenge = os.urandom(16)
        self.auth_ok = None

    async def _push(self, data: bytes):
        if self.split and len(data) > 3:  # websocket frames split RFB messages anywhere
            await self.out.put(data[:2])
            await self.out.put(data[2:])
        else:
            await self.out.put(data)

    async def start(self):
        self.out = asyncio.Queue()
        await self._push(b"RFB 003.008\n")

    async def recv(self):
        item = await self.out.get()
        if item is None:
            raise ConnectionError("closed")
        return item

    async def send(self, data: bytes):
        self.received += data
        if self.state == 0 and len(self.received) >= 12:
            assert bytes(self.received[:12]) == b"RFB 003.008\n"
            del self.received[:12]
            self.state = 1
            await self._push(bytes([2, 1, 2]))  # None and VNC auth offered
        elif self.state == 1 and len(self.received) >= 1:
            assert self.received[:1] == b"\x02"
            del self.received[:1]
            self.state = 2
            await self._push(self.challenge)
        elif self.state == 2 and len(self.received) >= 16:
            resp = bytes(self.received[:16])
            del self.received[:16]
            self.auth_ok = resp == des_reference(self.challenge, self.password)
            if not self.auth_ok:
                await self._push(struct.pack(">I", 1) + struct.pack(">I", 14) + b"auth failed!!!")
                await self.out.put(None)
                return
            self.state = 3
            await self._push(struct.pack(">I", 0))
        elif self.state == 3 and len(self.received) >= 1:
            del self.received[:1]  # ClientInit
            self.state = 4
            pf = bytes([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0])
            await self._push(struct.pack(">HH", 64, 48) + pf + struct.pack(">I", len(NAME)) + NAME)
        elif self.state == 4:
            data = bytes(self.received)
            self.received.clear()
            await self._push(b"\x00\x00\x00\x00ECHO:" + data)

    async def close(self):
        self.closed = True
        if self.out is not None:
            await self.out.put(None)


@pytest.fixture
def vnc(monkeypatch):
    """Patch the one websocket opener in app/pve_ops.py; record what it was asked to open."""
    seen = {"servers": [], "calls": []}

    async def fake_connect(url, **kw):
        seen["calls"].append({"url": url, **kw})
        srv = FakeVnc(seen.get("password", VNC_TICKET.encode()[:8]))
        await srv.start()
        seen["servers"].append(srv)
        return srv
    monkeypatch.setattr(pve_ops, "ws_connect", fake_connect)
    return seen


@pytest.fixture
def admin(make):
    return make(role="admin")


def ws_headers(client, origin=ORIGIN):
    return {"Origin": origin, "Authorization": client.headers["Authorization"]}


def open_ticket(client, node="node4", vmid=214):
    r = client.post(f"/api/v1/vms/{node}/{vmid}/console", headers=H)
    assert r.status_code == 200, r.text
    return r.json()


def browser_handshake(ws):
    assert ws.receive_bytes() == b"RFB 003.008\n"
    ws.send_bytes(b"RFB 003.008\n")
    assert ws.receive_bytes() == bytes([1, 1])  # one security type: None
    ws.send_bytes(b"\x01")
    assert ws.receive_bytes() == struct.pack(">I", 0)
    ws.send_bytes(b"\x01")  # ClientInit (shared)
    init = b""
    while len(init) < 24 + len(NAME):
        init += ws.receive_bytes()
    assert init.endswith(NAME)
    return init


def audit_lines(audit_dir):
    return [json.loads(x) for p in sorted(audit_dir.iterdir()) for x in p.read_text().splitlines()]


def test_open_returns_port_and_an_opaque_ticket_only(admin, upstream, audit_dir):
    t = open_ticket(admin)
    assert set(t) == {"port", "ticket", "expires_in"} and t["port"] == 5901 and t["expires_in"] == 30
    assert len(t["ticket"]) == 43 and "PVEVNC" not in t["ticket"]
    # vncproxy went to node4's own endpoint with the ops token, websocket=1, and is valid per apidoc
    calls = [c for c in upstream.ops_calls() if c[0] == "POST"]
    assert calls == [("POST", "/nodes/node4/qemu/214/vncproxy", {"websocket": "1"})]
    assert [w.url.host for w in upstream.writes] == ["10.20.0.24"]
    from tests import apidoc
    assert apidoc.check_call(*calls[0]) == []
    # neither ticket is in the audit log
    text = "".join(p.read_text() for p in audit_dir.iterdir())
    assert VNC_TICKET not in text and t["ticket"] not in text


def test_open_refuses_a_stopped_vm_and_viewers(make, upstream):
    admin = make(role="admin")
    r = admin.post("/api/v1/vms/node4/901/console", headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "not_running")
    r = make(role="viewer").post("/api/v1/vms/node4/214/console", headers=H)
    assert r.status_code == 403
    r = admin.post("/api/v1/vms/node4/214/console", headers={"Origin": ORIGIN})
    assert r.json()["error"] == "csrf"


def test_full_session_no_proxmox_ticket_reaches_the_browser(admin, upstream, vnc, audit_dir, clock):
    t = open_ticket(admin)
    got = bytearray()
    with admin.websocket_connect(f"/api/v1/vms/node4/214/console/ws?port={t['port']}&ticket={t['ticket']}",
                                 headers=ws_headers(admin), subprotocols=["binary"]) as ws:
        assert ws.accepted_subprotocol == "binary"
        got += browser_handshake(ws)
        ws.send_bytes(b"\x03\x00\x00\x00\x00\x00\x00\x40\x00\x30")  # FramebufferUpdateRequest
        echo = ws.receive_bytes()
        while b"ECHO:" not in echo or len(echo) < 9 + 10:
            echo += ws.receive_bytes()
        got += echo
        assert echo.endswith(b"\x03\x00\x00\x00\x00\x00\x00\x40\x00\x30")  # passed through unchanged
        clock.t += 42
    srv = vnc["servers"][0]
    assert srv.auth_ok is True  # the API authenticated with the VM's VNC password (= the vncticket)
    # what Proxmox was asked: node4's own endpoint, wss, the ops token, the vncticket in the URL only
    call = vnc["calls"][0]
    assert call["url"].startswith("wss://10.20.0.24:8006/api2/json/nodes/node4/qemu/214/vncwebsocket?port=5901&vncticket=")
    assert "PVEVNC%3A6763F1A0%3A%3AtEsTvNcTiCkEt0000aaaa%2Bbbbb%2Fcccc%3D%3D" in call["url"]
    assert call["additional_headers"] == {"Authorization": f"PVEAPIToken={OPS_TOKEN_ID}={OPS_SECRET}"}
    assert call["ssl"].verify_mode.name == "CERT_REQUIRED" and call["subprotocols"] == ["binary"]
    # nothing the browser received holds the vncticket, any 8-byte piece of it, or the token
    for piece in {VNC_TICKET[i:i + 8] for i in range(len(VNC_TICKET) - 7)}:
        assert piece.encode() not in got
    assert OPS_SECRET.encode() not in got
    # audit: opened, then closed with the duration and who closed it
    lines = [x for x in audit_lines(audit_dir) if x["route"].endswith("/console/ws")]
    assert [x["phase"] for x in lines] == ["attempt", "result"]
    assert lines[0]["method"] == "WEBSOCKET" and lines[0]["params"]["action"] == "console opened"
    res = lines[1]["result"]
    assert res["action"] == "console closed" and res["duration_s"] == 42.0 and res["closed"] == "closed by the browser"
    assert srv.closed
    assert VNC_TICKET not in "".join(p.read_text() for p in audit_dir.iterdir())


def connect_refused(client, url, headers=None):
    with pytest.raises(WebSocketDisconnect) as e:
        with client.websocket_connect(url, headers=headers or ws_headers(client)):
            pass
    return e.value.code


def test_the_ticket_is_single_use(admin, upstream, vnc):
    t = open_ticket(admin)
    url = f"/api/v1/vms/node4/214/console/ws?port={t['port']}&ticket={t['ticket']}"
    with admin.websocket_connect(url, headers=ws_headers(admin)) as ws:
        browser_handshake(ws)
    assert connect_refused(admin, url) == 1008


def test_the_ticket_expires_after_30_s(admin, upstream, vnc, clock):
    t = open_ticket(admin)
    clock.t += 30.5
    assert connect_refused(admin, f"/api/v1/vms/node4/214/console/ws?port={t['port']}&ticket={t['ticket']}") == 1008
    assert vnc["calls"] == []


def test_the_ticket_is_bound_to_the_user_the_vm_and_the_port(make, upstream, vnc, jwks, clock):
    admin = make(role="admin")
    for wrong in ("/api/v1/vms/node2/245/console/ws?port=5901&ticket={t}",  # another VM on the same node
                  "/api/v1/vms/node4/214/console/ws?port=5902&ticket={t}",  # another port
                  "/api/v1/vms/node4/214/console/ws?port=5901&ticket={t}x"):  # not the ticket
        t = open_ticket(admin)["ticket"]
        assert connect_refused(admin, wrong.format(t=t)) == 1008
    # another admin (different Entra object id) cannot use my ticket
    t = open_ticket(admin)["ticket"]
    other = jwks.token(clock.wall(), role="admin", oid="00000000-0000-4000-8000-0000000000ff")
    assert connect_refused(admin, f"/api/v1/vms/node4/214/console/ws?port=5901&ticket={t}",
                           headers={"Origin": ORIGIN, "Authorization": f"Bearer {other}"}) == 1008
    # and after a refused try the ticket is gone even for its owner
    assert connect_refused(admin, f"/api/v1/vms/node4/214/console/ws?port=5901&ticket={t}") == 1008
    assert vnc["calls"] == []


def test_the_socket_checks_peer_origin_token_and_role(make, upstream, vnc, jwks, clock):
    admin = make(role="admin")
    t = open_ticket(admin)
    url = f"/api/v1/vms/node4/214/console/ws?port=5901&ticket={t['ticket']}"
    assert connect_refused(admin, url, headers={"Authorization": admin.headers["Authorization"]}) == 1008  # no Origin
    assert connect_refused(admin, url, headers=ws_headers(admin, "https://evil.example")) == 1008
    assert connect_refused(make(role=None), url, headers={"Origin": ORIGIN}) == 1008  # no token
    viewer = jwks.token(clock.wall(), role="viewer")
    assert connect_refused(admin, url, headers={"Origin": ORIGIN, "Authorization": f"Bearer {viewer}"}) == 1008
    lan = make(role="admin", client_ip="10.20.0.80")
    assert connect_refused(lan, url, headers=ws_headers(lan)) == 1008
    assert connect_refused(admin, url + "&extra=1") == 1008
    assert connect_refused(admin, url.replace("port=5901", "port=5901%0A")) == 1008
    assert vnc["calls"] == []


def test_wrong_vnc_password_closes_and_is_audited(admin, upstream, vnc, audit_dir):
    vnc["password"] = b"wrongpw!"
    t = open_ticket(admin)
    assert connect_refused(admin, f"/api/v1/vms/node4/214/console/ws?port=5901&ticket={t['ticket']}") == 1008
    res = [x for x in audit_lines(audit_dir) if x["route"].endswith("/console/ws") and x["phase"] == "result"][0]
    assert res["result"]["status"] == 502 and "VNC authentication" in res["result"]["error"]


def test_proxmox_refusing_the_websocket_is_a_clean_close(admin, upstream, monkeypatch, audit_dir):
    import websockets

    async def refuse(url, **kw):
        class R:
            status_code = 401
        raise websockets.exceptions.InvalidStatus(R())
    monkeypatch.setattr(pve_ops, "ws_connect", refuse)
    t = open_ticket(admin)
    assert connect_refused(admin, f"/api/v1/vms/node4/214/console/ws?port=5901&ticket={t['ticket']}") == 1008
    res = [x for x in audit_lines(audit_dir) if x["route"].endswith("/console/ws") and x["phase"] == "result"][0]
    assert res["result"]["status"] == 502


def test_idle_timeout_closes_after_30_minutes_without_input(admin, upstream, vnc, audit_dir, clock):
    admin.app.state.ops01.extra.update(console_idle_tick=0.02)
    t = open_ticket(admin)
    with admin.websocket_connect(f"/api/v1/vms/node4/214/console/ws?port=5901&ticket={t['ticket']}",
                                 headers=ws_headers(admin)) as ws:
        browser_handshake(ws)
        clock.t += 29 * 60
        ws.send_bytes(b"\x05\x00\x00\x10\x00\x10")  # a mouse move: input, the timer starts again
        ws.receive_bytes()
        clock.t += 29 * 60  # 29 min after the input: still open
        ws.send_bytes(b"\x03\x00\x00\x00\x00\x00\x00\x40\x00\x30")  # an update request is not input
        ws.receive_bytes()
        time.sleep(0.1)
        clock.t += 61  # now 30 min since the mouse move
        with pytest.raises(WebSocketDisconnect) as e:
            for _ in range(50):
                ws.receive_bytes()
        assert e.value.code == 4000
    res = [x for x in audit_lines(audit_dir) if x["route"].endswith("/console/ws") and x["phase"] == "result"][0]
    assert res["result"]["closed"] == "idle for 30 minutes"


def test_input_watch_counts_keyboard_and_mouse_only():
    w = InputWatch()
    assert w.feed(b"\x01") is False  # ClientInit
    assert w.feed(b"\x02\x00\x00\x02" + b"\x00" * 8) is False  # SetEncodings (2)
    assert w.feed(b"\x03" + b"\x00" * 9) is False
    assert w.feed(b"\x00" + b"\x00" * 19) is False  # SetPixelFormat
    assert w.feed(b"\x05\x00\x00\x01") is False and w.feed(b"\x00\x01") is True  # a split PointerEvent
    assert w.feed(b"\x04\x01\x00\x00\x00\x00\xff\x0d") is True  # KeyEvent
    assert w.feed(b"\xff\x00\x00\x01" + b"\x00" * 8) is True  # QEMU extended key event
    assert w.feed(b"\xf8\x00\x00\x00\x00\x00\x00\x00\x02ab") is False  # ClientFence with 2 bytes
    assert w.feed(b"\x06\x00\x00\x00\x00\x00\x00\x03abc") is True  # ClientCutText
    # unknown (review L2): parsing stops, nothing counts as input any more; the route closes the console
    assert w.feed(b"\x99garbage") is False and w.unknown == 0x99
    assert w.feed(b"\x05\x00\x00\x10\x00\x10") is False


def test_unknown_message_type_closes_the_console_unforwarded(admin, upstream, vnc, audit_dir):
    t = open_ticket(admin)
    with admin.websocket_connect(f"/api/v1/vms/node4/214/console/ws?port=5901&ticket={t['ticket']}",
                                 headers=ws_headers(admin)) as ws:
        browser_handshake(ws)
        srv = vnc["servers"][0]
        before = len(srv.received)
        ws.send_bytes(b"\xc8\x00\x00\x00")
        with pytest.raises(WebSocketDisconnect) as e:
            for _ in range(50):
                ws.receive_bytes()
        assert e.value.code == 4001
    assert b"\xc8" not in bytes(srv.received[before:])
    res = [x for x in audit_lines(audit_dir) if x["route"].endswith("/console/ws") and x["phase"] == "result"][0]
    assert res["result"]["closed"] == "unknown RFB message type 200 from the browser"


def test_vnc_auth_matches_the_reference():
    ch = bytes(range(16))
    assert vnc_auth_response(ch, "PVEVNC:6763F1A0") == des_reference(ch, b"PVEVNC:6")
    assert vnc_auth_response(ch, "ab") == des_reference(ch, b"ab")
    # the classic RFB test vector: password "password", challenge of zeros
    assert vnc_auth_response(b"\0" * 16, "password").hex()[:16] == des_reference(b"\0" * 16, b"password").hex()[:16]
