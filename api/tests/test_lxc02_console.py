# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 2: the console of a container. The bridge itself is the VM console's (tests/test_console.py)."""
import pytest
from starlette.websockets import WebSocketDisconnect

from tests import apidoc
from tests.conftest import ORIGIN, WRITE_HEADERS as H
from tests.pvemock import VNC_TICKET
from tests.test_console import audit_lines, browser_handshake, vnc, ws_headers  # noqa: F401 (vnc: a fixture)
from tests.test_lxc02_actions import CTS, admin, refused, sent  # noqa: F401 (admin: a fixture)

URL = f"{CTS}/node4/311/console"


def open_ct(client):
    r = client.post(URL, headers=H)
    assert r.status_code == 200, r.text
    return r.json()


def test_open_sends_vncproxy_and_answers_with_the_console_mode(admin, upstream, audit_dir):
    t = open_ct(admin)
    assert set(t) == {"port", "ticket", "expires_in", "cmode"} and (t["port"], t["cmode"]) == (5902, "tty")
    assert sent(upstream) == [("POST", "/nodes/node4/lxc/311/vncproxy", {"websocket": "1"})] and apidoc.check_call(*sent(upstream)[0]) == []
    assert [w.url.host for w in upstream.writes] == ["10.20.0.24"]
    text = str(audit_lines(audit_dir))
    assert VNC_TICKET not in text and t["ticket"] not in text and "PVEVNC" not in str(t)
    upstream.cluster.set_container(311, cmode="shell")
    assert open_ct(admin)["cmode"] == "shell"


def test_a_stopped_container_has_no_console(admin, upstream):
    refused(admin.post(f"{CTS}/node1/313/console", headers=H), 409, "wrong_state")
    assert upstream.ops_calls() == []


def test_a_session_goes_to_the_container(admin, upstream, vnc, audit_dir, access_lines):  # noqa: F811
    t = open_ct(admin)
    with admin.websocket_connect(f"{URL}/ws?port={t['port']}&ticket={t['ticket']}", headers=ws_headers(admin), subprotocols=["binary"]) as ws:
        browser_handshake(ws)
    assert vnc["calls"][0]["url"].startswith("wss://10.20.0.24:8006/api2/json/nodes/node4/lxc/311/vncwebsocket?port=5902&vncticket=")
    routes = [(x["route"], x["phase"]) for x in audit_lines(audit_dir)]
    assert routes == [("/api/v1/cts/{node}/{vmid}/console", "attempt"), ("/api/v1/cts/{node}/{vmid}/console", "result"),
                      ("/api/v1/cts/{node}/{vmid}/console/ws", "attempt"), ("/api/v1/cts/{node}/{vmid}/console/ws", "result")]
    assert any("/api/v1/cts/{node}/{vmid}/console/ws" in x for x in access_lines)


def denied(client, url, headers):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(url, headers=headers):
            pass


def test_a_ticket_opens_only_its_own_kind_of_guest(admin, vnc):  # noqa: F811
    ct = open_ct(admin)
    denied(admin, f"/api/v1/vms/node4/311/console/ws?port={ct['port']}&ticket={ct['ticket']}", ws_headers(admin))
    vm = admin.post("/api/v1/vms/node4/214/console", headers=H).json()
    denied(admin, f"{CTS}/node4/214/console/ws?port={vm['port']}&ticket={vm['ticket']}", ws_headers(admin))
    assert vnc["calls"] == []


def test_the_socket_has_the_vm_consoles_checks(make, vnc):  # noqa: F811
    admin, viewer = make(role="admin"), make(role="viewer")
    def url(t):
        return f"{URL}/ws?port={t['port']}&ticket={t['ticket']}"
    denied(viewer, url(open_ct(admin)), ws_headers(viewer))
    denied(admin, url(open_ct(admin)), ws_headers(admin, "https://evil.example"))
    denied(admin, url(open_ct(admin)), {"Origin": ORIGIN, "Authorization": "Bearer x"})
    denied(admin, f"{URL}/ws?port=5902&ticket={'a' * 43}", ws_headers(admin))
    denied(admin, url(open_ct(admin)) + "&x=1", ws_headers(admin))
    used = open_ct(admin)
    with admin.websocket_connect(url(used), headers=ws_headers(admin)) as ws:
        browser_handshake(ws)
    denied(admin, url(used), ws_headers(admin))
    assert len(vnc["calls"]) == 1


def test_only_an_admin_opens_one(make, upstream):
    assert make(role="viewer").post(URL, headers=H).status_code == 403
    assert make(role="admin").post(URL).status_code == 403
    assert upstream.ops_calls() == []


def test_the_console_does_not_repeat_what_proxmox_says_about_a_value(admin, upstream, audit_dir):
    upstream.override = lambda path, params: (400, {"data": None, "message": "no\n", "errors": {"websocket": "c4nary"}}) if path.endswith("/vncproxy") else None
    r = admin.post(f"{CTS}/node4/311/console", headers=H)
    assert r.status_code == 502 and "c4nary" not in r.text + "".join(p.read_text() for p in audit_dir.iterdir())
