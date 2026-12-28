# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2: the real overvisor-api and the built page (dist-pve) behind one address on 127.0.0.1, for e2e/network-real.spec.js. Proxmox is the simulated one of the API's own
tests (api/tests/test_net02_write.py, class Proxmox): three invented nodes that stage and apply as Proxmox does. Every request to a node ends there; nothing leaves this process.

    python e2e/net02_real.py <dist-pve> [seconds]     prints the port, and runs until its standard input is closed. seconds: how long a node may be silent (app/netwatch.py, WATCH_FOR)

What oauth2-proxy and nginx do is done here in a few lines: the sign-in of an admin, or of a viewer with the cookie `role=viewer`. /__real/… is for the test:
    /__real/writes   what reached Proxmox with another method than GET      /__real/set?cuts_off=1   the next apply cuts the node off      /__real/set?back=1   it answers again
    /__real/set?lose=done   the answer to every change is lost after it was carried out (none: no more)      /__real/set?quicker=node3   somebody else stages something there now
    /__real/set?exit=<text>   how the task of an apply ends      /__real/set?after=node3   somebody else stages something there right after the next write
    /__real/set?broken=1   the API starts with a record of the last apply that cannot be read"""
import dataclasses
import os
import socket
import sys
import tempfile
import threading
import time
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qsl

# PW_API_DIR: another checkout's api/, to try the page with an API that is not merged yet
API = Path(os.environ.get("PW_API_DIR") or Path(__file__).resolve().parents[1] / "api")
sys.path.insert(0, str(API))

import certifi  # noqa: E402
import respx  # noqa: E402
import uvicorn  # noqa: E402
from starlette.responses import FileResponse, JSONResponse  # noqa: E402

from app import fwguard, fwwrite, netwatch  # noqa: E402
from app.clusters import FirewallGuard, from_settings  # noqa: E402
from app.config import Settings, tls_context  # noqa: E402
from app.main import create_app  # noqa: E402
from app.pve import PveClient  # noqa: E402
from app.pve_ops import PveOpsClient  # noqa: E402
from app.site import load_site  # noqa: E402
from tests import entra  # noqa: E402
from tests.conftest import OPS_SECRET, OPS_TOKEN_ID, SECRET, SITE_FILE, TOKEN_ID  # noqa: E402
from tests.net02lab import changed  # noqa: E402
from tests.test_net02_write import ENDPOINTS, Proxmox  # noqa: E402


def build(origin: str, place: Path, px=None, **on):
    """px, on: another simulated Proxmox and the keys of clusters.json that are on (e2e/sdn02_real.py)."""
    for name, text in (("read", SECRET), ("ops", OPS_SECRET)):
        (place / name).write_text(text)
    for name in ("audit", "state"):
        (place / name).mkdir()
    s = Settings(endpoints=ENDPOINTS, token_id=TOKEN_ID, token_file=str(place / "read"), ca_file=certifi.where(), app_ip="127.0.0.1", version="test", ref="0" * 40, tenant_id=entra.TENANT,
                 client_id=entra.CLIENT, view_group=entra.VIEW, admin_group=entra.ADMIN, ops_token_id=OPS_TOKEN_ID, ops_token_file=str(place / "ops"), audit_dir=str(place / "audit"),
                 state_dir=str(place / "state"), origin=origin, site=load_site(SITE_FILE), cluster_id="acme-lab", cluster_site="Head office", writes_per_minute=1000)
    told = FirewallGuard(console_sources=(fwguard.network("10.20.0.50"),), admin_sources=(fwguard.network("10.20.9.0/24"),), console_guest=fwguard.OUTSIDE)
    entry = dataclasses.replace(from_settings(s), firewall_guard=told, **(on or {"node_config": True}))
    tls, jwks, px = tls_context(s.ca_file), entra.Jwks(), px or Proxmox(None)
    router = respx.mock(assert_all_called=False, assert_all_mocked=True)
    router.start()
    router.route(host__regex=r"^10\.20\.0\.2[1-3]$", port=8006).mock(side_effect=px)
    fwwrite.own_addresses = lambda _endpoints: {fwguard.ipaddress.ip_address("10.20.0.50")}
    app = create_app(s, client=PveClient(ENDPOINTS, TOKEN_ID, SECRET, tls, penalty_seconds=0), ops=PveOpsClient(ENDPOINTS, OPS_TOKEN_ID, OPS_SECRET, tls), clusters=[entry], jwks_fetch=jwks.fetch)
    app.state.clusters["acme-lab"].app.state.known_nodes.update(px.running)
    return app, jwks, px


def front(app, jwks, px, dist: Path, more=lambda q: None):
    """The page's files, the test's own requests, and the API with the header that oauth2-proxy sends. more: what else /__real/set can do."""
    def somebody(node: str) -> None:
        px.staged[node] = changed(px.staged[node], "eno8", comments="somebody else\n")

    def told(q: dict) -> None:
        if "cuts_off" in q:
            px.cuts_off = q["cuts_off"] == "1"
        if "back" in q:
            px.gone.clear()
        if "lose" in q:
            px.lose = None if q["lose"] == "none" else q["lose"]
        if "quicker" in q:
            somebody(q["quicker"])
        if "exit" in q:
            px.exit = q["exit"]
        if "after" in q:
            def once() -> None:
                px.after = None
                somebody(q["after"])
            px.after = once
        if "broken" in q:
            watch = app.state.clusters["acme-lab"].app.state.net_watch
            (Path(watch.k.store.dir) / "net-watch-acme-lab.json").write_text("{")
            watch.resume()

    async def serve(scope, receive, send):
        if scope["type"] != "http":
            return await app(scope, receive, send)
        path, headers = scope["path"], dict(scope["headers"])
        if path.startswith("/__real/"):
            q = dict(parse_qsl(scope["query_string"].decode()))
            told(q)
            more(q)
            return await JSONResponse([[m, p, form] for m, p, form in px.writes])(scope, receive, send)
        if path.startswith("/api/"):
            cookie = SimpleCookie(headers.get(b"cookie", b"").decode()).get("role")
            token = jwks.token(time.time(), role="viewer" if cookie and cookie.value == "viewer" else "admin")
            return await app({**scope, "headers": [*((k, v) for k, v in scope["headers"] if k != b"authorization"), (b"authorization", f"Bearer {token}".encode())]}, receive, send)
        file = (dist / path.lstrip("/")).resolve()
        return await FileResponse(file if file.is_relative_to(dist) and file.is_file() else dist / "index.html")(scope, receive, send)
    return serve


def main(px=None, more=lambda _app, _q: None, **on) -> None:
    dist = Path(sys.argv[1]).resolve()
    if len(sys.argv) > 2:
        netwatch.WATCH_FOR = float(sys.argv[2])
        netwatch.SLOWLY = 2.0
    with tempfile.TemporaryDirectory() as place, socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        app, jwks, px = build(f"http://127.0.0.1:{port}", Path(place), px, **on)
        server = uvicorn.Server(uvicorn.Config(front(app, jwks, px, dist, lambda q: more(app, q)), log_level="error", access_log=False, proxy_headers=False))

        def until_closed() -> None:
            """When the test ends, however it ends, its end of the pipe is closed."""
            sys.stdin.buffer.read()
            server.should_exit = True
            time.sleep(5)
            os._exit(0)
        threading.Thread(target=until_closed, daemon=True).start()
        sock.listen(128)
        print(port, flush=True)
        server.run(sockets=[sock])


if __name__ == "__main__":
    main()
