# SPDX-License-Identifier: AGPL-3.0-or-later
"""DEPLOY-01: does every API path the built UI calls exist in this API's route table?

The app image carries `api-calls.json` (written at build time by scripts/api-calls.mjs from the UI's two API clients,
src/data/pve.js and src/data/ops.js): the path families the bundle calls, relative to the cluster base
(`/vms/{}/{}/power`, `/nodes/{}/storage/{}/upload`, …; `{}` is a value filled in at run time).

    docker exec overvisor cat /usr/share/nginx/html/api-calls.json | docker exec -i overvisor-api python -m app.routecheck

prints one JSON object ({"ok", "routes", "calls", "unmatched"}) and exits 1 when a family has no route: the path the UI
would call would get 404 "unmatched" (scripts/smoke.sh). The route table is built from this image's own code with a
made-up configuration: nothing is read from the host, no token, no network.
"""

from __future__ import annotations

import json
import logging
import ssl
import sys
import tempfile
from pathlib import Path

PREFIX = "/api/v1"
PARAM = "{}"


def offline_app(tmp: str | None = None):
    """create_app with a throwaway configuration (audit and state directories under `tmp`, default a new temporary
    directory the caller owns; a client that is never called). The routes are the same code as the running API's."""
    from .config import Settings
    from .main import create_app
    from .pve import PveClient

    tmp = tmp or tempfile.mkdtemp(prefix="routecheck-")
    for sub in ("audit", "state"):
        Path(tmp, sub).mkdir()
    guid = "00000000-0000-4000-8000-000000000000"
    s = Settings(endpoints=("https://127.0.0.1:8006",), token_id="routecheck@pve!offline", client_id=guid,
                 view_group=guid, admin_group=guid, audit_dir=f"{tmp}/audit", state_dir=f"{tmp}/state", alerts_url="",
                 tenant_id=guid, origin="https://routecheck.invalid", cluster_id="offline")
    client = PveClient(s.endpoints, s.token_id, "not-a-token", ssl.create_default_context())

    async def no_keys():
        return {"keys": []}

    # quiet while it builds (the start-up lines are not this command's output); logging as it was afterwards
    before = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        return create_app(s, client=client, ops=None, jwks_fetch=no_keys, env={})
    finally:
        logging.disable(before)


def route_table(app=None) -> list[str]:
    """Every HTTP and websocket path, relative to /api/v1: the root app's own routes and the default cluster's app
    (served both at /api/v1/clusters/{cid}/… and, for the old URLs, at /api/v1/…)."""
    app = app or offline_app()
    paths: set[str] = set()
    apps = [app] + [rt.app for rt in app.state.clusters.values() if rt.app is not None][:1]
    for a in apps:
        for r in a.router.routes:
            p = getattr(r, "path", None)
            if isinstance(p, str) and p.startswith(PREFIX + "/"):
                paths.add(p[len(PREFIX):])
    return sorted(paths)


def _segments(path: str) -> list[str]:
    return [s for s in path.split("/") if s != ""]


def matches(call: str, route: str) -> bool:
    """A UI family matches a route when every segment is equal, or one side is a value ({} in the call, {name} in
    the route). A {name:path} route segment takes the rest."""
    c, r = _segments(call), _segments(route)
    for i, rs in enumerate(r):
        if rs.startswith("{") and rs.endswith(":path}"):
            return len(c) > i
        if i >= len(c):
            return False
        cs = c[i]
        if cs == PARAM or (rs.startswith("{") and rs.endswith("}")) or cs == rs:
            continue
        return False
    return len(c) == len(r)


def check(calls: list[str], routes: list[str]) -> dict:
    unmatched = sorted({c for c in calls if not any(matches(c, r) for r in routes)})
    return {"ok": not unmatched and bool(calls), "routes": len(routes), "calls": len(calls), "unmatched": unmatched}


def main(argv: list[str] | None = None) -> int:
    raw = sys.stdin.read()
    try:
        doc = json.loads(raw)
        calls = doc["calls"] if isinstance(doc, dict) else doc
        if not isinstance(calls, list) or not all(isinstance(c, str) and c.startswith("/") for c in calls):
            raise ValueError("calls must be a list of paths")
    except (ValueError, KeyError, TypeError) as e:
        print(json.dumps({"ok": False, "error": f"api-calls.json unreadable: {e}"}))
        return 2
    # removed afterwards: in the API container /tmp is a small tmpfs (review L5)
    with tempfile.TemporaryDirectory(prefix="routecheck-") as tmp:
        result = check(calls, route_table(offline_app(tmp)))
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
