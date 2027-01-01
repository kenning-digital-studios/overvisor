# SPDX-License-Identifier: AGPL-3.0-or-later
"""Per-key TTL cache with single-flight and a bounded stale window (LIVE-01).

- Fresh entry: returned without touching Proxmox.
- Expired or missing: one fetch per key at a time; concurrent callers await the same fetch.
- Fetch fails because the cluster is unreachable: the last value is served with `stale=True` for up to
  `stale_seconds` after it expired, then the error is raised (the route answers 503).
- `invalidate` forgets what is stored and what is being fetched: what a fetch read before it is neither stored nor given to who asks later.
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


@dataclass(eq=False)
class Flight:
    """One fetch that callers share. Only the one in `Cache._inflight` may be joined and may store its value."""
    task: asyncio.Task | None = None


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
        self._inflight: dict[str, Flight] = {}

    def invalidate(self, match: Callable[[str], bool]) -> None:
        """Forget every entry whose key matches (ACT-01: after a write or a finished task, so the next read is fresh).
        So is a fetch in flight, which may have read the state from before: it ends for those who wait for it already, its
        value is not stored, and who asks from now on starts a new one."""
        for k in [k for k in self._entries if match(k)]:
            del self._entries[k]
        for k in [k for k in self._inflight if match(k)]:
            del self._inflight[k]

    def drop_expired(self) -> None:
        """Forget what is too old, to save memory (BKP-02). Nothing has changed, so a fetch in flight goes on and is stored."""
        for k in [k for k, e in self._entries.items() if e.expires <= self._clock()]:
            del self._entries[k]

    def keep_newest(self, n: int, prefix: str) -> None:
        """Of the keys with this prefix at most n stay; those that were stored first go."""
        for k in [k for k in self._entries if k.startswith(prefix)][:-n]:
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

        flight = self._inflight.get(key)
        if flight is None:
            flight = self._inflight[key] = Flight()
            flight.task = asyncio.ensure_future(self._fetch(key, ttl, fetch, flight))
            flight.task.add_done_callback(lambda t, k=key, f=flight: self._done(k, f, t))
        usable = entry is not None and self._clock() - entry.expires <= self.stale_seconds
        try:
            # shield: a client that disconnects does not cancel the fetch other callers are waiting for
            fresh = await asyncio.wait_for(asyncio.shield(flight.task), patience if usable else None)
        except TimeoutError:
            if not usable:
                raise
            if self._entries.get(key) is not entry:  # forgotten while this waited (a write), or the new one has just come
                return await self.get(key, ttl, fetch)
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

    def _done(self, key: str, flight: Flight, task: asyncio.Task) -> None:
        if self._inflight.get(key) is flight:
            del self._inflight[key]
        if not task.cancelled():
            task.exception()  # retrieved here, so a fetch whose callers all left never logs "never retrieved"

    async def _fetch(self, key: str, ttl: float, fetch: Callable[[], Awaitable[Any]], flight: Flight) -> Entry:
        value = await fetch()
        entry = Entry(value=value, fetched_at=self._wall(), expires=self._clock() + ttl)
        if self._inflight.get(key) is flight:  # else it was forgotten while it read
            self._entries[key] = entry
        return entry
