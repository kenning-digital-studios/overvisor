# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01: the network of every node, and what each interface carries. Reads only, read token only.

    GET /api/v1/network      every node: its interfaces, what is staged in Proxmox and not applied, and what each interface carries; and in `edit`, for the menus of the page,
                             whether Overvisor may change it (app/netguard.py). A change itself reads everything again (app/netwrite.py)

This module reads; app/netstate.py puts the answer together (pure). api/tests/test_net01_contract.py describes the answer and holds whole examples.

A node that is offline or does not answer is a row without interfaces. Whatever else could not be read has a row in `errors`, and the interfaces that it may
be about have a chip `unknown`. Only when neither cluster/status nor cluster/resources names the nodes there is no answer (5xx).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from fastapi import FastAPI

from .cache import Result
from .fwview import error_word, shaped
from .netguard import Facts, with_edit
from .netstate import answer, node_states, understand
from .pve import PveError, PveHttpError, PveUnreachable

CONCURRENCY = 8
TIMEOUT = 8.0  # per read; below the read client's own 10 s, as in app/fwview.py: a node that hangs must not mark the endpoint bad


@dataclass
class Kit:
    client: Any                      # the read-token PveClient
    cached: Callable[[str, str, Callable[[], Awaitable[Any]]], Awaitable[Result]]  # (key, TTL key, fetch), redacted
    resources: Callable[[], Awaitable[Result]]
    status: Callable[[], Awaitable[Result]]  # cluster/status
    storage: Callable[[Callable[[], Awaitable[Any]]], Awaitable[Result]]  # /storage, in the cache entry of its own route
    guests: Callable[[], Awaitable[tuple[dict, list[Result]]]]  # app/fwview.py: every guest with its NICs
    endpoints: tuple[str, ...]
    off: Callable[[], tuple[str, str] | None] = lambda: None  # (code, text): why no node of this cluster can be changed now (phase 2); None: nothing stands against it
    key: bytes = b""  # of the digests (app/netstate.py, `digest`)


@dataclass
class View:
    """The reads of this module that app/sdnview.py uses too, so that both pages ask Proxmox once. Each appends what it got to `results`."""
    limited: Callable[[Callable[[], Awaitable[Any]]], Awaitable[Any]]  # one read: at most CONCURRENCY at a time, TIMEOUT each
    part: Callable[[Callable[[], Awaitable[Result]], type, list[Result]], Awaitable[dict]]
    own: Callable[..., Callable[[], Awaitable[Result]]]  # (key, path, params) → a read for `part`
    cluster: Callable[[list[Result]], Awaitable[tuple[dict, dict[str, bool]]]]  # cluster/status and cluster/resources, and which node is online
    node: Callable[[str, list[Result]], Awaitable[dict]]  # one node's network, as app/netstate.py understands it
    guests: Callable[[list[Result]], Awaitable[dict]]


def register(app: FastAPI, k: Kit) -> View:
    sem = asyncio.Semaphore(CONCURRENCY)

    async def limited(call: Callable[[], Awaitable[Any]]) -> Any:
        async with sem:
            return await asyncio.wait_for(call(), TIMEOUT)

    async def part(get: Callable[[], Awaitable[Result]], shape_: type, results: list[Result]) -> dict:
        """One read as {"data"} or {"error"}. A failed one is not kept, so the next request asks again."""
        try:
            r = await get()
        except (PveError, asyncio.TimeoutError) as e:
            return {"error": error_word(e)}
        results.append(r)
        return shaped(r.value, shape_)

    def own(key: str, path: str, params: dict | None = None) -> Callable[[], Awaitable[Result]]:
        return lambda: k.cached(f"network:{key}", "network", lambda: limited(lambda: k.client.get(path, params)))

    async def one_node(node: str, results: list[Result]) -> dict:
        async def fetch():
            try:
                data, changes = await limited(lambda: k.client.network_get(f"/nodes/{node}/network"))
            except PveUnreachable:
                raise  # no endpoint answered: the cache may still have the last answer
            except PveHttpError as e:
                return {"error": "unreachable" if e.status >= 590 else "pve_error"}
            except (PveError, asyncio.TimeoutError) as e:
                return {"error": error_word(e)}
            got = shaped(data, list)
            if "data" not in got or not all(isinstance(r.get("iface"), str) and r["iface"] for r in data):
                return {"error": "pve_error"}
            read = understand({**got, "changes": changes}, k.key)
            return {"read": read, "changes": read.changes}  # what is kept has no secret in it, neither from the diff nor from the options
        try:
            r = await k.cached(f"network:node:{node}", "network", fetch)
        except PveUnreachable:
            return {"error": "unreachable"}
        results.append(r)
        return r.value

    async def guests(results: list[Result]) -> dict:
        try:
            got, parts = await k.guests()
        except PveError as e:
            return {"error": error_word(e)}
        results += parts
        return got

    async def cluster(results: list[Result]) -> tuple[dict, dict[str, bool]]:
        failed: PveError | None = None
        reads: dict[str, dict] = {}
        for name, get in (("status", k.status), ("resources", k.resources)):
            try:
                r = await get()
                reads[name] = shaped(r.value, list)
                results.append(r)
            except PveError as e:
                failed, reads[name] = failed or e, {"error": error_word(e)}
        states = node_states(reads["status"], reads["resources"])
        if not states:
            raise failed or PveHttpError(200)  # an answer, but no node in it
        return reads, states

    @app.get("/api/v1/network")
    async def network():
        results: list[Result] = []
        reads, states = await cluster(results)
        online = [n for n, up in states.items() if up]

        async def rest() -> list[dict]:
            return await asyncio.gather(
                part(own("corosync", "/cluster/config/nodes"), list, results), part(own("options", "/cluster/options"), dict, results),
                part(lambda: k.storage(lambda: limited(lambda: k.client.get("/storage"))), list, results),
                part(own("zones", "/cluster/sdn/zones", {"pending": "1"}), list, results),
                part(own("vnets", "/cluster/sdn/vnets", {"pending": "1"}), list, results), guests(results))
        got, *rows = await asyncio.gather(rest(), *(one_node(n, results) for n in online))
        reads |= zip(("corosync", "options", "storage", "zones", "vnets", "guests"), got)
        nodes = dict(zip(online, rows))
        data = answer(reads, nodes, k.endpoints)
        got_ = {n: r["read"] if "read" in r else r["error"] for n, r in nodes.items()}
        data = with_edit(data, lambda n: Facts(node=n, reads=reads, nodes=got_, endpoints=k.endpoints) if "read" in nodes.get(n, {}) else None, k.off())
        return {"data": data, "fetched_at": min(r.fetched_at for r in results), "stale": any(r.stale for r in results)}

    return View(limited=limited, part=part, own=own, cluster=cluster, node=one_node, guests=guests)
