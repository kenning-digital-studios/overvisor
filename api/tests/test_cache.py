# SPDX-License-Identifier: AGPL-3.0-or-later
"""Single-flight, and stale-then-503."""
import asyncio

import pytest

from app.cache import Cache
from app.pve import PveUnauthorized, PveUnreachable
from tests.conftest import ENDPOINTS


def test_single_flight_one_fetch_for_concurrent_callers():
    async def run():
        cache = Cache()
        calls = 0
        gate = asyncio.Event()

        async def fetch():
            nonlocal calls
            calls += 1
            await gate.wait()
            return {"n": calls}

        waiters = [asyncio.create_task(cache.get("k", 5, fetch)) for _ in range(20)]
        await asyncio.sleep(0)
        gate.set()
        results = await asyncio.gather(*waiters)
        assert calls == 1
        assert all(r.value == {"n": 1} for r in results)
    asyncio.run(run())


def test_a_slow_key_does_not_block_another():
    async def run():
        cache = Cache()
        never = asyncio.Event()

        async def slow():
            await never.wait()

        async def quick():
            return 1

        slow_task = asyncio.create_task(cache.get("slow", 5, slow))
        assert (await asyncio.wait_for(cache.get("quick", 5, quick), 1)).value == 1
        slow_task.cancel()
    asyncio.run(run())


def test_a_caller_leaving_does_not_cancel_the_shared_fetch():
    async def run():
        cache = Cache()
        gate = asyncio.Event()

        async def fetch():
            await gate.wait()
            return "v"

        first = asyncio.create_task(cache.get("k", 5, fetch))
        await asyncio.sleep(0)
        second = asyncio.create_task(cache.get("k", 5, fetch))
        await asyncio.sleep(0)
        first.cancel()
        gate.set()
        assert (await second).value == "v"
    asyncio.run(run())


def test_unauthorized_is_never_hidden_behind_stale_data():
    async def run():
        t = [0.0]
        cache = Cache(clock=lambda: t[0])

        async def ok():
            return 1

        async def denied():
            raise PveUnauthorized(401)

        await cache.get("k", 5, ok)
        t[0] = 6
        with pytest.raises(PveUnauthorized):
            await cache.get("k", 5, denied)
    asyncio.run(run())


def test_stale_for_60_s_then_503(make, upstream, clock):
    c = make()
    first = c.get("/api/v1/cluster/resources").json()
    upstream.broken.update({e: "connect" for e in ENDPOINTS})
    clock.t += 5 + 30  # expired 30 s ago
    r = c.get("/api/v1/cluster/resources")
    assert r.status_code == 200
    assert r.json()["stale"] is True
    assert r.json()["data"] == first["data"] and r.json()["fetched_at"] == first["fetched_at"]
    m = c.get("/api/v1/meta").json()
    assert m["stale"] is True and m["fetched_at"] == first["fetched_at"]
    clock.t += 30.01  # 60 s past expiry
    r = c.get("/api/v1/cluster/resources")
    assert (r.status_code, r.json()) == (503, {"error": "cluster_unreachable"})
    assert c.get("/api/v1/meta").status_code == 503


def test_back_to_fresh_when_the_cluster_returns(make, upstream, clock):
    c = make()
    c.get("/api/v1/cluster/resources")
    upstream.broken.update({e: "connect" for e in ENDPOINTS})
    clock.t += 10
    assert c.get("/api/v1/cluster/resources").json()["stale"] is True
    upstream.broken.clear()
    clock.t += 1
    assert c.get("/api/v1/cluster/resources").json()["stale"] is False


def test_live_goes_stale_when_only_resources_are_cached(make, upstream, clock):
    c = make()
    c.get("/api/v1/live")
    upstream.broken.update({e: "connect" for e in ENDPOINTS})
    from app.main import TTL
    clock.t += TTL["live"] + 1  # just past the /live TTL, well inside the 60 s stale window
    r = c.get("/api/v1/live")
    assert r.status_code == 200 and r.json()["stale"] is True and r.json()["data"]["guests"]


# ---- invalidate, and a fetch that is under way ----

class Source:
    """Something to read: every fetch sees the value of the moment it began, and ends when it is let go."""

    def __init__(self):
        self.value, self.gates = "old", []

    async def fetch(self):
        seen, gate = self.value, asyncio.Event()
        self.gates.append(gate)
        await gate.wait()
        if isinstance(seen, Exception):
            raise seen
        return seen

    def ask(self, cache, key="k"):
        return asyncio.create_task(cache.get(key, 5, self.fetch))


async def turn():
    for _ in range(5):
        await asyncio.sleep(0)


def test_a_fetch_under_way_is_forgotten_with_the_entry():
    async def run():
        cache, src = Cache(), Source()
        before = src.ask(cache)
        await turn()
        src.value = "new"
        cache.invalidate(lambda k: k == "k")
        after = src.ask(cache)
        await turn()
        assert len(src.gates) == 2  # it asked for itself
        src.gates[0].set()
        assert (await before).value == "old"  # it asked before the change
        await turn()
        assert cache.peek("k") is None and not after.done()
        joins = src.ask(cache)  # the forgotten fetch has ended: the new one is still the one to join
        await turn()
        src.gates[1].set()
        assert (await after).value == (await joins).value == "new" and len(src.gates) == 2
        assert cache.peek("k").value == "new" and (await cache.get("k", 5, src.fetch)).hit
    asyncio.run(run())


def test_a_forgotten_fetch_that_ends_last_does_not_replace_the_new_value():
    async def run():
        cache, src = Cache(), Source()
        before = src.ask(cache)
        await turn()
        src.value = "new"
        cache.invalidate(lambda k: True)
        after = src.ask(cache)
        await turn()
        src.gates[1].set()
        await after
        src.gates[0].set()
        assert (await before).value == "old"
        await turn()
        assert cache.peek("k").value == "new"
    asyncio.run(run())


def test_two_invalidations_and_only_the_last_fetch_counts():
    async def run():
        cache, src, tasks = Cache(), Source(), []
        for v in ("a", "b", "c"):
            src.value = v
            cache.invalidate(lambda k: True)
            tasks.append(src.ask(cache))
            await turn()
        for i in (2, 0, 1):
            src.gates[i].set()
            await turn()
        assert [(await t).value for t in tasks] == ["a", "b", "c"] and cache.peek("k").value == "c"
    asyncio.run(run())


def test_the_fetch_of_another_key_is_left_alone():
    async def run():
        cache, src = Cache(), Source()
        first = src.ask(cache, "other")
        await turn()
        cache.invalidate(lambda k: k == "k")
        second = src.ask(cache, "other")
        await turn()
        assert len(src.gates) == 1  # still shared
        src.gates[0].set()
        assert (await first).value == (await second).value == "old" and cache.peek("other").value == "old"
    asyncio.run(run())


def test_a_forgotten_fetch_that_fails_hurts_nobody_else():
    async def run():
        cache, src = Cache(), Source()
        src.value = PveUnreachable("x")
        before = src.ask(cache)
        await turn()
        src.value = "new"
        cache.invalidate(lambda k: True)
        after = src.ask(cache)
        await turn()
        src.gates[0].set()
        with pytest.raises(PveUnreachable):
            await before
        src.gates[1].set()
        assert (await after).value == "new" and cache.peek("k").value == "new"
    asyncio.run(run())


def test_nobody_waits_for_a_forgotten_fetch_and_it_is_not_cancelled():
    """Its callers may all have left; it ends by itself and leaves nothing behind."""
    async def run():
        cache, src, ended = Cache(), Source(), []

        async def fetch():
            try:
                return await src.fetch()
            finally:
                ended.append(True)
        t = asyncio.create_task(cache.get("k", 5, fetch))
        await turn()
        t.cancel()
        cache.invalidate(lambda k: True)
        await turn()
        assert ended == []
        src.gates[0].set()
        await turn()
        assert ended == [True] and cache.peek("k") is None
    asyncio.run(run())
