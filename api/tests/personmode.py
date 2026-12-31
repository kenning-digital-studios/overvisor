# SPDX-License-Identifier: AGPL-3.0-or-later
"""A pytest plugin for tests/test_personpve_sweep.py: it runs existing tests again and writes down each request that leaves for Proxmox with the ops token, with a
person's ticket, or to change something. PERSONMODE=ticket: each cluster has `person_signin`, and everybody is signed in. PERSONMODE=off: as they are."""
import json
import os
import re
import sys
from contextvars import ContextVar
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

ROUTE: ContextVar[str | None] = ContextVar("route", default=None)
NOW = {"test": ""}
# random in each run: the boundary of an upload, the salt of a password's hash
RANDOM = ((re.compile(rb"overvisor[0-9a-f]{24}"), b"overvisor-"), (re.compile(rb"%246%24[^&]*"), b"hash"))


def note(**what) -> None:
    with open(os.environ["PERSONMODE_OUT"], "a") as f:
        f.write(json.dumps({"test": NOW["test"], **what}) + "\n")


def steady(data: bytes) -> str:
    for pattern, to in RANDOM:
        data = pattern.sub(to, data)
    return data.decode("latin-1")


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item):
    NOW["test"] = item.nodeid


def pytest_configure(config):
    from tests.conftest import OPS_SECRET, OPS_TOKEN_ID
    ticket_mode, send = os.environ["PERSONMODE"] == "ticket", httpx.AsyncClient.send
    token = f"PVEAPIToken={OPS_TOKEN_ID}={OPS_SECRET}"

    async def noted(self, request, **kw):
        h = request.headers
        if request.url.path.startswith("/api2/json/") and (request.method != "GET" or "cookie" in h or h.get("authorization", "").startswith(f"PVEAPIToken={OPS_TOKEN_ID}=")):
            how = "both" if "cookie" in h and "authorization" in h else "ticket" if "cookie" in h and (request.method == "GET" or "csrfpreventiontoken" in h) else "token"
            body = {} if ticket_mode else {"headers": sorted([k.decode().lower(), steady(v)] for k, v in h.raw), "query": request.url.query.decode(),
                                           "body": steady(request.content) if isinstance(request.stream, httpx.ByteStream) else "a stream"}
            note(how=how, method=request.method, path=request.url.path.removeprefix("/api2/json"), route=ROUTE.get(), **body)
            if how == "ticket":  # the mocks know only the token
                del h["cookie"]
                h.pop("csrfpreventiontoken", None)
                h["authorization"] = token
        return await send(self, request, **kw)
    httpx.AsyncClient.send = noted
    if ticket_mode:
        everybody_signed_in()


def everybody_signed_in() -> None:
    from app import main, personpve, pve_ops
    checked, auth = main.checked_access, pve_ops.PveOpsClient._auth

    def with_the_setting(entry, settings):
        entry = checked(entry, settings)
        return replace(entry, person_signin="entra") if entry.has_ops else entry

    async def ticket(self, key, person):
        if person is not None and key not in self._tickets and (who := self._may(person, key[2])) is not None:
            now, clock = self._wall(), self._clock()
            self._tickets[key] = personpve.Ticket(f"PVE:{person.user}@entra:0::x", "0:x", f"{person.user}@entra", self._roles.entries[key[2]], who.groups, who.roles, now, now + 1e9, clock + 1e9, now, now + 1e9)
        return self._tickets.get(key)

    async def with_route(self, record, method, path):
        if record is not None:
            route, _, step = record.base["route"].partition("#")
            ROUTE.set(f"{'POST' if step else record.base['method']} {route}")  # a job begins with a POST
        return await auth(self, record, method, path)
    main.checked_access = with_the_setting
    personpve.SignIns._good_now, personpve.SignIns.look = ticket, lambda self, person: None
    pve_ops.PveOpsClient._auth = with_route
