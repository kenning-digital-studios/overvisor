# SPDX-License-Identifier: AGPL-3.0-or-later
"""Every changing route of the API is either asked for a fresh sign-in or is on the list of those that are not (app/freshsignin.py). The routes come from the app itself."""
from __future__ import annotations

import asyncio
import re
from dataclasses import replace

from app.freshsignin import GOOD_COOKIE, NOT_ASKED, RISKY, Good, _hash
from tests.test_personpve_changes import AT, lab  # noqa: F401
from tests.test_personpve_sweep import CHECKS, SAMPLE, changing

SIGN_INS = {"POST /api/v1/pve-signin", "DELETE /api/v1/pve-signin"}
NEVER = {"DELETE /api/v1/network/{node}/staged", "DELETE /api/v1/network/sdn/staged", "POST /api/v1/network/watch/end"}


def start(lab, tmp_path):  # noqa: F811
    secret = tmp_path / "client_secret"
    secret.write_text("x")
    lab.settings = replace(lab.settings, step_up="fresh", step_up_secret_file=str(secret))
    lab.start(node_config=True, sdn_config=True)
    p = lab.person()
    p.ask("GET", "/api/v1/cluster/status")
    return p


def test_every_changing_route_is_decided(lab, tmp_path):  # noqa: F811
    start(lab, tmp_path)
    routes = changing(lab)
    passes = {r for r, g in routes.items() if g in (["write_gate"], ["own_gate"])}
    assert not RISKY & NOT_ASKED and RISKY | NOT_ASKED == passes, "a new changing route: put it on one of the two lists in app/freshsignin.py"
    assert set(routes) - passes == set(CHECKS) | SIGN_INS
    assert NEVER <= NOT_ASKED and {r for r in passes if re.search(r"/firewall/|/network/|/rollback|/restore|\{vmid\}/move$", r)} - NEVER <= RISKY
    assert {r for r in routes if r.startswith("DELETE")} - RISKY - NEVER == {
        "DELETE /api/v1/tasks/{node}/{upid}", "DELETE /api/v1/me/sshkeys/{key_id}", "DELETE /api/v1/cluster/ha/resources/{sid}", "DELETE /api/v1/cluster/ha/rules/{rule}", "DELETE /api/v1/pve-signin"}


def test_every_route_in_both_directions(lab, tmp_path):  # noqa: F811
    """Asked before the sign-in to Proxmox, before the body is looked at, and before any line or request; the others never; and all go on after a fresh sign-in."""
    p = start(lab, tmp_path)
    fresh, routes = lab.c.app.state.fresh, changing(lab)

    def ask(route: str, **kw):
        method, path = route.split(" ")
        lab.clock.t += 61  # the limit of changes in a minute
        return p.ask(method, re.sub(r"\{(\w+)\}", lambda m: SAMPLE.get(m[1], "x1"), path), json={}, **kw)
    for route in routes:
        if route not in SIGN_INS:
            assert (ask(route).json().get("code") == "fresh_signin") == (route in RISKY), route
    assert lab.p.changes == [] == lab.p.token and not [x for x in lab.lines() if "sshkeys" not in x["route"] and x["route"] != "/api/v1/network/watch/end" and "imports" not in x["route"]]
    for route in RISKY:
        person = asyncio.run(fresh._verifier.verify(f"Bearer {lab.jwks.token(lab.clock.wall(), role=p.role, **p.claims)}"))
        now = int(lab.clock.wall())
        fresh._good[_hash("v")] = Good(person, now, now + 600, lab.clock() + 600)
        assert ask(route, headers={"Cookie": f"{GOOD_COOKIE}=v"}).json()["code"] == "pve_signin", route


def test_a_route_on_neither_list_is_asked(lab, tmp_path, monkeypatch):  # noqa: F811
    p = start(lab, tmp_path)
    monkeypatch.setattr("app.freshsignin.NOT_ASKED", NOT_ASKED - {"POST /api/v1/vms/{node}/{vmid}/power"})
    assert p.ask("POST", "/api/v1/vms/node4/214/power", json={"action": "start"}).json()["code"] == "fresh_signin"
