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
