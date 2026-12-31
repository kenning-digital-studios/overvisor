# SPDX-License-Identifier: AGPL-3.0-or-later
"""The updates that wait on every node, for one page. Reads only, with the read token.

    GET /api/v1/nodes/updates    per node: the Proxmox VE version, the pending updates, the running and the newest
                                 installed kernel, and when the package lists were last refreshed

Every part is read on its own, so a fault costs its own cell. What was not read or not understood is an error, null or
"unknown", never 0 updates or a current kernel. Proxmox does not tell whether a restart is needed (a pinned kernel,
microcode, libraries), only which kernels there are, so this does not say it either.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

from fastapi import FastAPI

from . import fwguard
from .cache import Result
from .nodes import in_maintenance
from .pve import PveError, PveNoAnswer, PveUnauthorized, PveUnreachable

log = logging.getLogger("overvisor.pve")
TTL = 300
PACKAGES_MAX = 200  # as the node page
UPDATE_KEYS = ("Package", "OldVersion", "Version", "Origin")
_RELEASE = r"([0-9]{1,9}(?:\.[0-9]{1,9}){1,3})-([0-9]{1,9})-pve"
RELEASE_RE = re.compile(rf"{_RELEASE}\Z")
KERNEL_RE = re.compile(rf"(?:pve|proxmox)-kernel-({_RELEASE})(?:-signed)?\Z")
# Of the same name, but no kernel: the package that pulls in the newest one of a series, the helper, the headers for libc
NO_KERNEL_RE = re.compile(r"(?:pve|proxmox)-kernel-(?:[0-9]+\.[0-9]+|helper|libc-dev)\Z")
UNKNOWN_KERNEL = {"running": None, "newest_installed": None, "state": "unknown"}


def _rows(v: Any) -> list[dict]:
    """A list of objects, else TypeError. One row that is something else makes the whole answer unreadable: leaving it out would count too few."""
    if not isinstance(v, list) or not all(isinstance(x, dict) for x in v):
        raise TypeError("expected a list of objects")
    return v


def release_key(release: Any) -> tuple | None:
    """`7.0.14-37-pve` as numbers, to compare; None when it is no such release."""
    m = RELEASE_RE.fullmatch(release) if isinstance(release, str) else None
    return (tuple(int(x) for x in m[1].split(".")), int(m[2])) if m else None


def pending(answer: Any) -> dict:
    """GET nodes/{node}/apt/update."""
    rows = _rows(answer)
    if not all(isinstance(r.get("Package"), str) and r["Package"] for r in rows):
        raise TypeError("an update without a package")
    return {"count": len(rows),
            "packages": [{k: r[k] if isinstance(r.get(k), str) else None for k in UPDATE_KEYS} for r in rows[:PACKAGES_MAX]]}


def kernels(answer: Any) -> dict:
    """The running and the newest installed kernel in GET nodes/{node}/apt/versions. "current" only when both are known and every kernel package was understood."""
    rows = _rows(answer)
    said = [r.get("RunningKernel") for r in rows if r.get("Package") == "proxmox-ve"]
    running = said[0] if len(said) == 1 and release_key(said[0]) else None
    installed, odd = [], False
    for r in rows:
        name = r.get("Package")
        if not isinstance(name, str):
            odd = True
        elif name.startswith(("pve-kernel-", "proxmox-kernel-")) and not NO_KERNEL_RE.fullmatch(name):
            state, m = r.get("CurrentState"), KERNEL_RE.fullmatch(name)
            if state in ("NotInstalled", "ConfigFiles"):
                continue
            if m and state == "Installed":
                installed.append(m[1])
            else:
                odd = True
    newest = max(installed, key=release_key, default=None)
    if running and newest and release_key(newest) > release_key(running):
        return {"running": running, "newest_installed": newest, "state": "newer_installed"}
    if odd:
        newest = None
    return {"running": running, "newest_installed": newest, "state": "current" if running and newest and release_key(newest) == release_key(running) else "unknown"}


def versions(answer: Any) -> dict:
    return {"pve": fwguard.installed(_rows(answer), "pve-manager") or None, "kernel": kernels(answer)}


def refreshed(answer: Any) -> dict:
    """The last ended refresh in GET nodes/{node}/tasks. `ok` is None for an end that is neither OK nor an error (warnings)."""
    rows = _rows(answer)
    if not rows:
        return {"at": None, "ok": None}
    at, status = rows[0].get("endtime"), rows[0].get("status")
    if rows[0].get("type") != "aptupdate" or type(at) is not int or at <= 0 or not isinstance(status, str) or not status:
        raise TypeError("not an ended refresh")
    return {"at": at, "ok": True if status == "OK" else None if status.startswith("WARNINGS") else False}


def register(app: FastAPI, o) -> None:
    client = o.client

    async def part(key: str, path: str, shape, params: dict[str, str] | None = None, *, raw: bool = False) -> tuple[Any, Result | None]:
        """(the shaped answer, the read) or ({"error"}, None). `raw`: the cache keeps Proxmox's own answer, because the node page shares the key."""
        async def fetch():
            answer = await client.node_get(path, params)
            return answer if raw else shape(answer)
        try:
            # The time limit is here too: the read may be one that the node page began, which asks one endpoint after the other.
            r = await asyncio.wait_for(o.cache.get(key, TTL, fetch), o.settings.read_timeout)
            return (shape(r.value) if raw else r.value), r
        except TimeoutError:
            return {"error": PveNoAnswer.__name__}, None
        except PveError as e:
            return {"error": "PveForbidden" if isinstance(e, PveUnauthorized) and e.status == 403 else type(e).__name__}, None
        except Exception:  # noqa: BLE001 — an answer that cannot be read costs its cell, not the page
            log.exception("node updates: could not read one part of the answer")
            return {"error": "Unreadable"}, None

    async def ha() -> tuple[list[dict] | None, Result | None]:
        try:
            r = await o.cached("ha_status", 5, lambda: client.get("/cluster/ha/status/current"))
            return _rows(r.value), r
        except (PveError, TypeError):
            return None, None

    async def one(node: str, online: bool, ha_rows: list[dict] | None) -> tuple[dict, list[Result | None]]:
        row = {"node": node, "online": online, "maintenance": None if ha_rows is None else in_maintenance(ha_rows, node),
               "pve": None, "updates": {"error": "Offline"}, "kernel": UNKNOWN_KERNEL, "refreshed": {"at": None, "ok": None}}
        if not online:
            return row, []
        (up, r1), (ver, r2), (ref, r3) = await asyncio.gather(
            part(f"node_updates:{node}", f"/nodes/{node}/apt/update", pending, raw=True),
            part(f"node_versions:{node}", f"/nodes/{node}/apt/versions", versions),
            part(f"node_refreshed:{node}", f"/nodes/{node}/tasks", refreshed, {"typefilter": "aptupdate", "limit": "1"}))
        row["updates"] = up
        if r2:
            row.update(ver)
        if r3:
            row["refreshed"] = ref
        return row, [r1, r2, r3]

    @app.get("/api/v1/nodes/updates")
    async def node_updates():  # also for app/attention.py, below
        status, (ha_rows, ha_read) = await asyncio.gather(o.cached("status", 5, lambda: client.get("/cluster/status")), ha())
        try:
            members = {r["name"]: r.get("online") in (1, "1") for r in _rows(status.value) if r.get("type") == "node" and isinstance(r.get("name"), str)}
        except TypeError:
            members = {}
        if not members:
            raise PveUnreachable("the list of nodes could not be read")
        got = await asyncio.gather(*(one(n, members[n], ha_rows) for n in sorted(members)))
        nodes = [row for row, _ in got]
        reads = [r for r in (status, ha_read, *(r for _, rs in got for r in rs)) if r is not None]
        return {"data": {"nodes": nodes, "mixed": len({n["pve"] for n in nodes if n["pve"]}) > 1},
                "fetched_at": min(r.fetched_at for r in reads), "stale": any(r.stale for r in reads)}
    o.extra["node_updates"] = node_updates
