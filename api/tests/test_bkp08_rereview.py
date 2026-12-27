# SPDX-License-Identifier: AGPL-3.0-or-later
"""Second look at BKP-08, fix round 1: what the API's answer is made of, and that nothing but its making has changed."""
from __future__ import annotations

import asyncio

import httpx
import pytest

from app import backupcopies as bc
from tests.pbsmock import Pbs, snap, sync
from tests.test_bkp02 import COPY, MAIN, URL, P, world  # noqa: F401  (world is a fixture)
from tests.test_bkp08 import bare, put, said  # noqa: F401  (bare is a fixture)


def test_a_copy_of_a_copy_without_a_storage_is_only_named_in_the_jobs(bare):
    """No storage of the cluster is on copy-s3, so its own copy `third` is not followed. The answer says nothing of what is in it, and no error:
    only the sync job shows that there is one. A page that says "Only here" of copy-s3 has to look at the jobs."""
    bare.pbs.sync.append(sync("third", store="third", **{"remote-store": "copy-s3"}))
    put(bare, "copy-s3", snap(300, P))
    put(bare, "third", snap(300, P))
    d = bare()
    assert said(d, "vm/300") == {MAIN: (0, None, None, None), COPY: (1, "not_in_source", None, None)}
    assert not d["errors"] and [x["key"] for x in d["locations"]] == [MAIN, COPY]
    assert ["copy-s3", "third"] in [[s["from"]["store"], s["to"]["store"]] for s in d["servers"][0]["syncs"]]


def second_down(w):
    b = Pbs()
    b.broken[""] = "connect"
    w.add_server(b)


def forbidden(w):
    w.pbs.broken["/admin/datastore/copy-s3/snapshots"] = 403


def down(w):
    w.pbs.broken[""] = "connect"


def no_server(w):
    w.servers = []


def labels(w):
    w.servers[0].labels["copy-s3"] = 'Außen "\u2028" 雪'


@pytest.mark.parametrize("change", [lambda w: None, second_down, forbidden, down, no_server, labels])
def test_the_answer_is_byte_for_byte_what_fastapi_made_of_it(world, monkeypatch, change):
    change(world)
    now = world.get()
    monkeypatch.setattr(bc, "JSONResponse", lambda data: data)  # as before: FastAPI turns the plain values into the answer
    before = world.get()
    assert now.status_code == before.status_code == 200
    assert now.content == before.content and now.headers.multi_items() == before.headers.multi_items()


@pytest.mark.parametrize("path", ["/storage", "/cluster/resources"])
def test_an_error_is_the_same_answer_too(world, upstream, monkeypatch, path):
    usual = upstream.override
    upstream.override = lambda p, params: (500, {"data": None}) if p == path else usual(p, params)
    now = world.get()
    monkeypatch.setattr(bc, "JSONResponse", lambda data: data)
    before = world.get()
    assert (now.status_code, now.content, now.headers.multi_items()) == (before.status_code, before.content, before.headers.multi_items())
    assert now.status_code >= 500


def test_requests_at_the_same_time_keep_their_results_apart(bare, monkeypatch):
    put(bare, "vault", *(snap(n, P) for n in range(300, 330)))
    bare.pbs.sync[0]["group-filter"] = ["regex:^vm/.*"]
    alone = bare.get()
    seen, entry = [], bc.guest_copies

    def watched(*args, **kw):
        seen.append((asyncio.current_task(), id(bc.ANSWER.get())))
        return entry(*args, **kw)
    monkeypatch.setattr(bc, "guest_copies", watched)

    async def both():
        client = bare.client
        transport = httpx.ASGITransport(client.app, client=("testclient", 1) if not hasattr(client, "_transport") else client._transport.client)
        async with httpx.AsyncClient(transport=transport, base_url=str(client.base_url), headers=client.headers) as c:
            return await asyncio.gather(*(c.get(URL) for _ in range(4)))
    answers = asyncio.run(both())
    assert [r.content for r in answers] == [alone.content] * 4
    of = {}
    for task, kept in seen:
        of.setdefault(task, set()).add(kept)
    assert len(of) == 4 and all(len(k) == 1 for k in of.values()) and len(set.union(*of.values())) == 4
    order = [task for task, _ in seen]
    assert sum(a is not b for a, b in zip(order, order[1:])) > 50  # they really took turns
    with pytest.raises(LookupError):
        bc.ANSWER.get()  # nothing of it is left outside
