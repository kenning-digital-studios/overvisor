# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01: the cluster's software-defined network. Reads only, read token only.

    GET /api/v1/network/sdn                  zones with their state on each node, VNets with their subnets and guests, and what waits to be applied
    GET /api/v1/network/sdn/dry-run/{node}   what an apply would change in this node's files; read only when somebody asks for it

This module reads; app/sdnstate.py puts the answers together (pure). api/tests/test_sdn01_contract.py describes them. The nodes, the guests, the lists of
zones and VNets and the staged changes of the nodes are the reads of app/netview.py, from the same cache.

A part that cannot be read is null and has a row in `errors`. Only when nothing names the nodes there is no answer (5xx).
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from fastapi import FastAPI

from . import netview, sdnguard, sdnstate
from .cache import Result
from .fwview import VNET_RE, error_word, shaped
from .netview import View
from .pve import PveError, PveHttpError, PveNoAnswer

# For all VNets' subnets and all reasons together; what has not answered by then says "timeout". nginx gives up after 45 s, and lists come before.
TOGETHER = 20.0
# These reads at a time. Not the places of app/netview.py: one that hangs goes on after its page has its answer, and Network, Nodes would wait for it.
BELOW = 8


@dataclass
class Kit:
    client: Any                      # the read-token PveClient
    cached: Callable[[str, str, Callable[[], Awaitable[Any]]], Awaitable[Result]]  # (key, TTL key, fetch), redacted
    check_node: Callable[[str], str]
    net: View
    key: bytes                       # of the digest that a change is compared by
    off: Callable[[], tuple[str, str] | None]    # (code, text): why nothing can be changed in this cluster now
    lock: Callable[[], dict]         # `lock_left` and `lock_command` (sdnwrite.Lock.edit)
    held: Callable[[], str | None]   # what to say while Overvisor still holds Proxmox's lock (sdnwrite.Lock.stands)


def register(app: FastAPI, k: Kit) -> None:
    sem = asyncio.Semaphore(BELOW)

    async def limited(call: Callable[[], Awaitable[Any]]) -> Any:
        async with sem:
            return await asyncio.wait_for(call(), netview.TIMEOUT)

    async def kept(key: str, fetch: Callable[[], Awaitable[Any]], results: list[Result]) -> dict:
        """One read as {"data"} or {"error"}. A failed one is not kept, so the next request asks again."""
        try:
            r = await k.cached(f"network:sdn:{key}", "network", fetch)
        except PveHttpError as e:  # 59x: the endpoint does not reach that node
            return {"error": "unreachable" if e.status >= 590 else error_word(e)}
        except (PveError, asyncio.TimeoutError) as e:
            return {"error": error_word(e)}
        results.append(r)
        return {"data": r.value}

    async def below(key: str, path: str, params: dict | None, results: list[Result]) -> dict:
        async def fetch():
            got = shaped(await limited(lambda: k.client.sdn_get(path, params)), list)
            if "error" in got:
                raise PveHttpError(200)  # an answer that makes no sense
            return got["data"]
        return await kept(key, fetch, results)

    async def other(kind: str, results: list[Result]) -> dict:
        """How many objects of a kind wait, and a mark of the whole answer for the digest. Only these two are kept."""
        path, params = sdnstate.OTHERS[kind]

        async def fetch():
            try:
                got = await k.net.limited(lambda: k.client.sdn_get(path, params))
                return {"waits": sdnstate.count_waiting(kind, got), "mark": sdnguard.mark(got, k.key)}
            except PveHttpError as e:
                if e.status == 501:  # this Proxmox has no such thing, so none waits
                    return {"waits": 0, "mark": sdnguard.NONE}
                raise
            except ValueError:
                raise PveHttpError(200) from None
        got = await kept(kind, fetch, results)
        return got if "error" in got else {"data": got["data"]["waits"], "mark": got["data"]["mark"]}

    async def together(jobs: dict[Any, Awaitable[dict]], until: float) -> dict[Any, dict]:
        """All of them at once, until that moment. A read that is late goes on in the cache, for the next request."""
        tasks = {key: asyncio.ensure_future(job) for key, job in jobs.items()}
        if tasks:
            await asyncio.wait(tasks.values(), timeout=max(0.0, until - time.monotonic()))
        out = {}
        for key, t in tasks.items():
            out[key] = t.result() if t.done() else {"error": "timeout"}
            t.cancel()
        return out

    async def lists(reads: dict, results: list[Result]) -> dict:
        zones, vnets = await asyncio.gather(*(k.net.part(k.net.own(n, f"/cluster/sdn/{n}", {"pending": "1"}), list, results) for n in ("zones", "vnets")))
        reads = {**reads, "zones": zones, "vnets": vnets}
        until = time.monotonic() + TOGETHER
        got = await together({
            **{("subnets", v): below(f"subnets:{v}", f"/cluster/sdn/vnets/{v}/subnets", {"pending": "1"}, results)
               for v in sdnstate.names(vnets) if VNET_RE.fullmatch(v)},
            **{("content", at): below(f"content:{at[0]}:{at[1]}", f"/nodes/{at[1]}/sdn/zones/{at[0]}/content", None, results)
               for at in sdnstate.faulty(reads) if VNET_RE.fullmatch(at[0])}},  # a zone's name has the same form as a VNet's
            until)
        parts = {part: {key: r for (p, key), r in got.items() if p == part} for part in ("subnets", "content")}
        again = [v for v in sdnstate.asked_again(vnets, parts["subnets"]) if VNET_RE.fullmatch(v)]
        runs = await together({v: below(f"runs:{v}", f"/cluster/sdn/vnets/{v}/subnets", {"running": "1"}, results) for v in again}, until)
        return {**reads, **parts, "runs": runs}

    @app.get("/api/v1/network/sdn")
    async def sdn():
        results: list[Result] = []
        reads, states = await k.net.cluster(results)
        online = [n for n, up in states.items() if up]
        listed, guests, others, nodes = await asyncio.gather(
            lists(reads, results), k.net.guests(results), asyncio.gather(*(other(kind, results) for kind in sdnstate.OTHERS)),
            asyncio.gather(*(k.net.node(n, results) for n in online)))
        reads = {**listed, "guests": guests, **dict(zip(sdnstate.OTHERS, others))}
        data = sdnguard.with_edit(sdnstate.answer(reads, dict(zip(online, nodes))), sdnguard.world(reads, states, {}, guests=guests.get("data", [])), sdnguard.digest(reads, k.key), k.off(), k.held())
        data["edit"] |= k.lock()
        return {"data": data, "fetched_at": min(r.fetched_at for r in results), "stale": any(r.stale for r in results)}

    @app.get("/api/v1/network/sdn/dry-run/{node}")
    async def dry_run(node: str):
        node = k.check_node(node)

        async def fetch():
            try:
                return sdnstate.dry_run(await k.net.limited(lambda: k.client.sdn_get("/cluster/sdn/dry-run", {"node": node})))
            except asyncio.TimeoutError:
                raise PveNoAnswer(f"Proxmox did not answer the dry run for {node} in time") from None
            except ValueError:
                raise PveHttpError(200) from None  # an answer, but not a dry run
        r = await k.cached(f"network:dry-run:{node}", "sdn_dry_run", fetch)  # what is kept has no secret in it
        return {"data": r.value, "fetched_at": r.fetched_at, "stale": r.stale}
