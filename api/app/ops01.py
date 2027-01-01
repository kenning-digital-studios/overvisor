# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPS-01: console, nodes, HA, storage content, restore, activity and alerts.

One `register(app, kit, ...)` call from app/main.py adds every OPS-01 route. The routes live in their own modules
(console, nodes, ha, content, activity, alerts); this one holds what they share. Writes use ACT-01's WriteHelpers
(app/writes.py) unchanged: the same `write_gate` dependency (CSRF, admin, writes configured, rate limit) runs before
FastAPI reads the body, every write opens an audit record before anything is sent, and every Proxmox write goes
through PveOpsClient (app/pve_ops.py) with the ops token. Reads use the read token through the same cache as LIVE-01.

Every string a route accepts is matched with re.fullmatch against a pattern ending in \\Z, and the Strict model base
refuses control characters in every body string (ACT-01 review M1).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

from fastapi import FastAPI

from .auth import Verifier
from .cache import Result
from .pve import PveUnreachable
from .redact import redact
from .writes import STORAGE_ID_RE, WriteHelpers, WriteRefused

RULE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,127}\Z")  # pve-configid


@dataclass
class Ops01:
    kit: WriteHelpers
    verifier: Verifier
    check_node: Callable[[str], str]
    known_nodes: set[str]
    extra: dict[str, Any] = field(default_factory=dict)

    # ---- shortcuts ----

    @property
    def ctx(self):
        return self.kit.ctx

    @property
    def client(self):
        return self.kit.ctx.client

    @property
    def ops(self):
        return self.kit.ctx.ops

    @property
    def settings(self):
        return self.kit.ctx.settings

    @property
    def cache(self):
        return self.kit.ctx.cache

    async def cached(self, key: str, ttl: float, fetch: Callable[[], Awaitable[Any]]) -> Result:
        async def redacted():
            return redact(await fetch())
        return await self.cache.get(key, ttl, redacted)

    @staticmethod
    def envelope(r: Result) -> dict:
        return {"data": r.value, "fetched_at": r.fetched_at, "stale": r.stale}

    def node(self, node: str) -> str:
        """A known node name (from /cluster/status), else 400. Refreshes the list when it is empty."""
        try:
            return self.check_node(node)
        except PveUnreachable:
            raise  # the node list could not be read: not the caller's mistake
        except Exception:
            raise WriteRefused(400, "bad_request", "unknown node") from None

    async def ensure_nodes(self) -> None:
        if not self.known_nodes:
            rows = await self.client.get("/cluster/status") or []
            self.known_nodes.update(e["name"] for e in rows if e.get("type") == "node" and isinstance(e.get("name"), str))

    async def cluster_status(self) -> list[dict]:
        rows = await self.client.get("/cluster/status") or []
        names = {e.get("name") for e in rows if e.get("type") == "node" and isinstance(e.get("name"), str)}
        if names:
            self.known_nodes.clear()
            self.known_nodes.update(names)
        return rows

    async def node_endpoint(self, node: str, *, required: bool) -> str | None:
        """The configured endpoint (https://ip:port) of a node, from the `ip` in /cluster/status. The node-local routes
        (vncproxy, vncwebsocket) need it; uploads prefer it. None (or 503 when required) if it is not configured."""
        for e in await self.cluster_status():
            if e.get("type") == "node" and e.get("name") == node:
                ip = e.get("ip")
                for ep in self.settings.endpoints:
                    if urlsplit(ep).hostname == ip:
                        return ep
        if required:
            raise WriteRefused(503, "no_endpoint", f"{node}'s own address is not in PVE_ENDPOINTS, and this call has to "
                                                   "go to the node itself")
        return None

    async def storages(self) -> list[dict]:
        return await self.client.get("/storage") or []

    async def storage_on(self, node: str, storage: str, content: str | None = None) -> dict:
        """The storage's config if it exists, is enabled, is available on `node` and (if given) takes `content`."""
        if not STORAGE_ID_RE.fullmatch(storage) or len(storage) > 64:
            raise WriteRefused(400, "bad_request", "not a storage ID")
        st = next((x for x in await self.storages() if x.get("storage") == storage), None)
        if st is None:
            raise WriteRefused(404, "not_found", f"No storage {storage}")
        if st.get("disable"):
            raise WriteRefused(409, "disabled", f"{storage} is disabled")
        if st.get("nodes") and node not in str(st["nodes"]).split(","):
            raise WriteRefused(400, "bad_request", f"{storage} is not available on {node}")
        if content is not None and content not in str(st.get("content", "")).split(","):
            raise WriteRefused(400, "bad_request", f"{storage} does not hold {content}")
        return st

    def invalidate(self, *prefixes: str) -> None:
        self.cache.invalidate(lambda k: any(k == p or k.startswith(p + ":") for p in prefixes))
        if "backups" in prefixes and self.ctx.lists is not None:
            self.ctx.lists.forget()


def register(app: FastAPI, kit: WriteHelpers, *, verifier: Verifier, check_node: Callable[[str], str],
             known_nodes: set[str]) -> Ops01:
    from . import activity, alerts, console, content, ha, nodes, updates

    o = Ops01(kit=kit, verifier=verifier, check_node=check_node, known_nodes=known_nodes)
    console.register(app, o)
    updates.register(app, o)  # before the routes with {node}: "updates" is no node
    nodes.register(app, o)
    ha.register(app, o)
    content.register(app, o)
    activity.register(app, o)
    alerts.register(app, o)
    return o
