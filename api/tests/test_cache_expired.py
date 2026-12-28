# SPDX-License-Identifier: AGPL-3.0-or-later
"""The cache where FW-01 and BKP-02 meet: a change forgets fetches in flight too, tidying up old answers does not."""
import asyncio

import pytest

from app.cache import Cache


@pytest.mark.parametrize("held", [False, True])
@pytest.mark.parametrize("tidy", [True, False])
def test_tidying_up_leaves_a_fetch_in_flight_alone_and_a_change_does_not(tidy, held):
    async def run():
        now = [0.0]
        cache, go, asked = Cache(clock=lambda: now[0]), asyncio.Event(), []

        async def old():
            return "old"

        async def slow():
            asked.append(1)
            await go.wait()
            return "new"
        if held:  # an expired answer of the same key, or none at all
            await cache.get("a", 5, old)
        await cache.get("fresh", 100, old)
        now[0] = 6
        first = asyncio.ensure_future(cache.get("a", 5, slow))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        if tidy:
            cache.drop_expired()
        else:
            cache.invalidate(lambda k: k == "a")
        assert cache.peek("a") is None and cache.peek("fresh") is not None
        second = asyncio.ensure_future(cache.get("a", 5, slow))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        go.set()
        assert [(await f).value for f in (first, second)] == ["new", "new"]
        assert len(asked) == (1 if tidy else 2) and cache.peek("a").value == "new"
    asyncio.run(run())
