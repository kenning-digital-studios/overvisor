# SPDX-License-Identifier: AGPL-3.0-or-later
"""Per-key TTL cache with single-flight and a bounded stale window (LIVE-01).

- Fresh entry: returned without touching Proxmox.
- Expired or missing: one fetch per key at a time; concurrent callers await the same fetch.
- Fetch fails because the cluster is unreachable: the last value is served with `stale=True` for up to
  `stale_seconds` after it expired, then the error is raised (the route answers 503).
- 401/403 and other Proxmox errors are raised at once, never hidden behind stale data.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from .pve import PveUnreachable, current_stats


@dataclass
class Entry:
    value: Any
    fetched_at: float  # wall clock (epoch seconds), for the UI's "updated N s ago"
    expires: float  # monotonic


@dataclass(frozen=True)
class Result:
    value: Any
    fetched_at: float
    stale: bool
    hit: bool


class Cache:
    def __init__(
        self,
        stale_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
    ):
        self.stale_seconds = stale_seconds
        self._clock = clock
        self._wall = wall
        self._entries: dict[str, Entry] = {}
        self._inflight: dict[str, asyncio.Task] = {}

    def invalidate(self, match: Callable[[str], bool]) -> None:
        """Forget every entry whose key matches (ACT-01: after a write or a finished task, so the next read is fresh).
        A fetch already in flight is left alone; its result is stored as usual."""
        for k in [k for k in self._entries if match(k)]:
            del self._entries[k]

    def peek(self, key: str) -> Entry | None:
        return self._entries.get(key)

    def _note(self, what: str) -> None:
        stats = current_stats.get()
        if stats is not None:
            stats.cache.append(what)

    async def get(self, key: str, ttl: float, fetch: Callable[[], Awaitable[Any]], *, patience: float | None = None) -> Result:
        """`patience`: with an expired value that is still within `stale_seconds`, wait that many seconds for the new one and else take the old
        one (LXC-01). The fetch goes on and is there for the next read. Without such a value: as long as the fetch takes."""
        entry = self._entries.get(key)
        if entry is not None and self._clock() < entry.expires:
            self._note("hit")
            return Result(entry.value, entry.fetched_at, stale=False, hit=True)

        task = self._inflight.get(key)
        if task is None:
            task = asyncio.ensure_future(self._fetch(key, ttl, fetch))
            self._inflight[key] = task
            task.add_done_callback(lambda t, k=key: self._done(k, t))
        usable = entry is not None and self._clock() - entry.expires <= self.stale_seconds
        try:
            # shield: a client that disconnects does not cancel the fetch other callers are waiting for
            fresh = await asyncio.wait_for(asyncio.shield(task), patience if usable else None)
        except TimeoutError:
            if not usable:
                raise
            self._note("stale")
            return Result(entry.value, entry.fetched_at, stale=True, hit=True)
        except PveUnreachable:
            entry = self._entries.get(key)
            if entry is not None and self._clock() - entry.expires <= self.stale_seconds:
                self._note("stale")
                return Result(entry.value, entry.fetched_at, stale=True, hit=True)
            self._note("miss")
            raise
        self._note("miss")
        return Result(fresh.value, fresh.fetched_at, stale=False, hit=False)

    def _done(self, key: str, task: asyncio.Task) -> None:
        self._inflight.pop(key, None)
        if not task.cancelled():
            task.exception()  # retrieved here, so a fetch whose callers all left never logs "never retrieved"

    async def _fetch(self, key: str, ttl: float, fetch: Callable[[], Awaitable[Any]]) -> Entry:
        value = await fetch()
        entry = Entry(value=value, fetched_at=self._wall(), expires=self._clock() + ttl)
        self._entries[key] = entry
        return entry
