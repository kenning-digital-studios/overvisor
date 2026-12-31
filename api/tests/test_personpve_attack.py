# SPDX-License-Identifier: AGPL-3.0-or-later
"""Attacks on each person's own sign-in to Proxmox (app/personpve.py). The fake Proxmox is the one of test_personpve.py."""
from __future__ import annotations

import asyncio
import json
import logging
import ssl
import time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from app import personpve
from app.clusters import Access
from tests.test_personpve import ADMIN, ALL, CB, EVERY, lab  # noqa: F401 (lab is the fixture)

AT = "acme-lab"


HIDDEN = Access(view=frozenset({"00000000-0000-4000-8000-0000000000c1"}), admin=frozenset({"00000000-0000-4000-8000-0000000000c2"}))


def row(got: list[dict], area: str) -> dict:
    return next(r for r in got if r["area"] == area)


# ---- 1. another person's ticket --------------------------------------------------------------------------------------

def test_two_people_with_the_same_user_name_do_not_share_an_account(lab):
    first, second = lab.person(ADMIN, 1), lab.person(ADMIN, 2, role="viewer")
    first.sign_in()
    second.end(second.begin())
    assert second.state()["as"] != first.state()["as"]
    assert "Another person is signed in" in second.state()["problem"] and first.state()["signed_in"]
    assert len(lab.pve[AT].asked(personpve.LOGIN)) == 1 and lab.lines()[-1]["result"]["status"] == 409
    first.ask("DELETE", first.at(AT))
    second.end(second.begin())  # the account stays the first one's, also when they are not signed in
    assert not second.state()["signed_in"] and personpve.OWNED in second.state()["problem"] and len(lab.pve[AT].asked(personpve.LOGIN)) == 1
    (Path(lab.settings.state_dir) / "pve-accounts.json").unlink()  # by hand, as SECURITY.md says
    assert second.sign_in()["as"] == f"{ADMIN}@entra"


def test_two_people_with_the_same_user_name_at_the_same_time(lab):
    first, second = lab.person(ADMIN, 1), lab.person(ADMIN, 2)
    states = first.begin(), second.begin()
    lab.pve[AT].broken["", personpve.LOGIN] = 0.2
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda x: x[0].end(x[1]), zip((first, second), states)))
    assert len(lab.pve[AT].asked(personpve.LOGIN)) == 2 and len(lab.signins._tickets) == 1


@pytest.mark.parametrize("answer", ["Admin@acme.example", "admin@acme.example ", "admin@acme.example\n", "\uff41dmin@acme.example", "admin@acme.example@entra", "admin", "root@pam", ""])
def test_a_name_that_is_only_alike_is_dropped(lab, answer):
    p, pve = lab.person(), lab.pve[AT]

    async def lie(request):
        return httpx.Response(200, json={"data": pve.issue(f"{answer}@entra")})
    pve.broken["", personpve.LOGIN] = lie
    p.end(p.begin())
    assert not p.state()["signed_in"] and not lab.signins._tickets and not pve.asked(personpve.PERMISSIONS)


def test_a_right_name_with_the_ticket_of_another_is_dropped(lab):
    p, pve = lab.person(), lab.pve[AT]
    for other in ("eve@acme.example@entra", f"{ADMIN}@entra2", "root@pam", f"!tfa!{ADMIN}@entra"):
        async def lie(request):
            return httpx.Response(200, json={"data": {**pve.issue(other), "username": f"{ADMIN}@entra"}})
        pve.broken["", personpve.LOGIN] = lie
        lab.clock.t += 61
        p.end(p.begin())
        assert not lab.signins._tickets, other


def test_a_state_raced_by_many_and_by_a_thief_is_sent_once(lab):
    p, thief, pve = lab.person(), lab.person("eve@acme.example", 2), lab.pve[AT]
    state = p.begin()
    pve.codes["c"] = ADMIN
    with ThreadPoolExecutor(8) as pool:
        got = [f.result().headers["location"] for f in [pool.submit(p.ask, "GET", CB, params={"code": "c", "state": state}) for _ in range(8)]]
    assert sorted(set(got)) == ["/", "/c/acme-lab/network"] and got.count("/") == 7 and len(pve.asked(personpve.LOGIN)) == 1
    stolen = p.begin()
    assert thief.end(stolen) == "/" and not thief.state()["signed_in"] and len(pve.asked(personpve.LOGIN)) == 1


def test_a_state_and_a_code_of_two_clusters_or_two_people_do_not_mix(lab):
    p, eve = lab.person(), lab.person("eve@acme.example", 2)
    a, b = p.begin(AT, "/c/acme-lab"), p.begin("lab2", "/c/lab2")
    lab.pve[AT].codes["forA"] = ADMIN
    p.ask("GET", CB, params={"code": "forA", "state": b})
    assert not p.state("lab2")["signed_in"] and "forA" in lab.pve[AT].codes
    p.end(a, name=eve.name)  # the code of another person with the own state
    assert not p.state()["signed_in"] and not eve.state()["signed_in"]


# ---- 1, 5. answers of another form ----------------------------------------------------------------------------------

DEEP = b'{"data":' + b"[" * 200_000 + b"]" * 200_000 + b"}"


@pytest.mark.parametrize("path", [personpve.AUTH_URL, personpve.LOGIN, personpve.TICKET, personpve.PERMISSIONS])
def test_deeply_nested_json_is_an_answer_that_cannot_be_used(lab, path):
    p, pve = lab.person(), lab.pve[AT]
    if path == personpve.AUTH_URL:
        pve.broken["", path] = httpx.Response(200, content=DEEP)
        assert p.ask("POST", p.at(AT), json={}).status_code in (502, 503)
        return
    if path == personpve.LOGIN:
        state = p.begin()
        pve.broken["", path] = httpx.Response(200, content=DEEP)
        assert p.end(state).startswith("/c/acme-lab")
        return
    p.sign_in()
    lab.clock.t += 3700 if path == personpve.TICKET else 0
    pve.broken["", path] = httpx.Response(200, content=DEEP)
    p.state()


def test_a_huge_answer_is_not_read_to_its_end(lab):
    p, pve = lab.person(), lab.pve[AT]
    p.sign_in()
    read = []

    class Endless(httpx.AsyncByteStream):
        async def __aiter__(self):
            for _ in range(64):
                read.append(1)
                yield b" " * (1 << 20)
            yield b'{"data":{}}'

    async def huge(request):
        return httpx.Response(200, stream=Endless())
    pve.broken["", personpve.PERMISSIONS] = huge
    p.state()
    assert len(read) <= 4  # MiB: each of the two nodes is left at the piece that is over the limit


@pytest.mark.parametrize("data", [None, [], "x", 5, True, {"/": []}, {"/vms": None, "/storage/x": 7}, {"": {"VM.Audit": 1}}, {"/vms": {"VM.Audit": {"a": 1}}}])
def test_rights_of_another_form_are_no_error_and_never_full(lab, data):
    p, pve = lab.person(), lab.pve[AT]
    p.sign_in()
    pve.broken["", personpve.PERMISSIONS] = httpx.Response(200, json={"data": data})
    assert not [r for r in p.state()["rights"] or [] if r["state"] == "all"]


# ---- 2. secrets -----------------------------------------------------------------------------------------------------

def test_no_secret_in_the_log_lines_of_the_http_client_against_a_real_connection(caplog):
    """respx answers before httpcore is reached, so this one goes over a socket. The application keeps both loggers at WARNING (app/main.py)."""
    body = json.dumps({"data": {"ticket": "PVE:secretBody"}}).encode()

    async def run():
        async def serve(r, w):
            await r.readuntil(b"\r\n\r\n")
            w.write(b"HTTP/1.1 200 OK\r\nSet-Cookie: PVEAuthCookie=secretSetCookie\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            await w.drain()
            w.close()
        async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
            e = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
            await personpve.PersonClient((e,), ssl.create_default_context(), 1.0).call(
                "POST", personpve.LOGIN, {"state": "secretState", "code": "secretCode"}, ticket="secretTicket")
    levels = {n: logging.getLogger(n).level for n in ("httpx", "httpcore")}
    text = {}
    try:
        for level in (logging.WARNING, logging.DEBUG):
            caplog.clear()
            caplog.set_level(logging.DEBUG)
            for n in levels:
                logging.getLogger(n).setLevel(level)
            asyncio.run(run())
            text[level] = "".join(r.getMessage() for r in caplog.records if r.name.startswith("http"))
    finally:
        for n, v in levels.items():
            logging.getLogger(n).setLevel(v)
    assert text[logging.WARNING] == ""
    assert "receive_response_headers" in text[logging.DEBUG]
    for secret in ("secretState", "secretCode", "secretTicket", "secretBody"):
        assert secret not in text[logging.DEBUG]


def test_the_application_keeps_the_http_client_quiet(lab):
    assert all(logging.getLogger(n).getEffectiveLevel() >= logging.WARNING for n in ("httpx", "httpcore", "httpcore.http11", "httpcore.connection"))


def test_a_part_of_the_state_or_code_in_proxmoxs_text_does_not_get_out(lab):
    p, pve = lab.person(), lab.pve[AT]
    state = p.begin()
    pve.broken["", personpve.LOGIN] = httpx.Response(400, json={"message": f"no such state {state.partition(':')[0]}"})
    p.end(state)
    assert "secretState" not in json.dumps(p.state()) + json.dumps(lab.lines())


# ---- 3. the callback ------------------------------------------------------------------------------------------------

def test_the_callback_changes_nothing_for_a_person_who_did_not_begin(lab):
    p, victim = lab.person(), lab.person("eve@acme.example", 2)
    victim.sign_in()
    before, lines = victim.state(), len(lab.lines())
    for q in ({"state": p.begin(), "code": "x"}, {}, {"state": "x\r\nSet-Cookie: a=b", "code": "y"}, {"state": "a", "code": "b", "back": "//evil.example"}):
        r = victim.ask("GET", CB, params=q)
        assert (r.status_code, r.headers["location"], r.content) == (303, "/", b"") and "set-cookie" not in r.headers and r.headers["cache-control"] == "no-store"
    assert victim.state() == before and len(lab.lines()) == lines


def test_a_cluster_without_a_role_answers_as_one_that_is_not_there(lab):
    lab.open(lab.entry(AT), lab.entry("lab2", access=HIDDEN))
    p = lab.person(role="viewer")
    for method in ("GET", "POST", "DELETE"):
        for kw in ({"json": {"back": "/c/lab2"}}, {"json": {"wrong": 1}}, {"content": b"{"}) if method == "POST" else ({},):
            real, none = (p.ask(method, p.at(c), **kw) for c in ("lab2", "nothere"))
            assert (real.status_code, real.text.replace("lab2", "nothere"), dict(real.headers).keys()) == (none.status_code, none.text, dict(none.headers).keys())
            assert real.status_code == 404
    assert not lab.pve["lab2"].asked(personpve.AUTH_URL)


def test_me_tells_no_more_than_that_some_cluster_has_the_setting(lab):
    """Accepted, and said in docs/SECURITY.md."""
    seen = []
    for realm in (None, "entra"):
        lab.open(lab.entry(AT, person_signin=None), lab.entry("lab2", person_signin=realm, access=HIDDEN))
        seen.append(lab.person(role="viewer").ask("GET", "/api/v1/me").json())
    assert seen[1] == {**seen[0], "sign_out": "/api/v1/sign-out"} and "lab2" not in json.dumps(seen)


# ---- 4. how long a ticket lives -------------------------------------------------------------------------------------

def test_a_clock_that_is_set_back_does_not_make_the_hours_longer(lab, monkeypatch):
    lab.open(lab.entry(AT, person_signin_hours=1))
    p = lab.person()
    p.sign_in()
    monkeypatch.setattr(lab.pve[AT], "owner", lambda ticket: f"{ADMIN}@entra")
    lab.clock.t += 1800
    monkeypatch.setattr(lab.signins, "_wall", lambda: lab.clock.wall() - 3000)  # the clock is put right by 50 minutes; the monotonic one goes on
    lab.clock.t += 1900  # 3700 s after the sign-in
    assert not p.state()["signed_in"]


def test_a_clock_that_jumps_forward_ends_it(lab):
    p = lab.person()
    p.sign_in()
    lab.clock.t += 9 * 3600
    assert not p.state()["signed_in"] and not lab.signins._tickets


@pytest.mark.parametrize("answer", [httpx.Response(500, json={"message": "x"}), httpx.Response(596), httpx.Response(200, content=b"<html>"), httpx.Response(200, json={"data": None}), httpx.ReadTimeout("x")])
def test_a_renewal_that_goes_wrong_keeps_the_good_ticket_and_the_old_end(lab, answer):
    p, pve = lab.person(), lab.pve[AT]
    until = p.sign_in()["until"]
    lab.clock.t += 3700
    pve.broken["", personpve.TICKET] = answer
    got = p.state()
    assert got["signed_in"] and got["until"] == until and got["rights"]
    pve.broken.clear()
    lab.clock.t += 61
    assert p.state()["until"] == until and len(pve.tickets) == 2


def test_sign_out_of_proxmox_works_after_many_sign_ins(lab):
    p = lab.person()
    p.sign_in()
    while p.ask("POST", p.at(AT), json={}).status_code == 200:
        pass
    assert p.ask("DELETE", p.at(AT)).status_code == 200


# ---- 5. load --------------------------------------------------------------------------------------------------------

def test_two_hundred_under_way_then_no_more_and_nothing_is_left(lab):
    people = [lab.person(f"p{n}@acme.example", 0, oid=f"00000000-0000-4000-8000-{n:012d}") for n in range(41)]
    for p in people[:40]:
        for _ in range(5):
            p.begin()
    assert people[40].ask("POST", people[40].at(AT), json={}).status_code == 503
    assert people[0].ask("GET", CB, params={"state": "x", "code": "y"}).status_code == 303
    lab.clock.t += 2 * personpve.BEGUN_SECONDS
    people[40].begin()
    assert len(lab.signins._begun) == 1 and not lab.signins._ending


def test_a_hanging_proxmox_ends_in_time_and_leaves_no_task(lab, monkeypatch):
    monkeypatch.setattr(personpve, "CALL_SECONDS", 0.3)
    p, pve = lab.person(), lab.pve[AT]
    p.sign_in()
    lab.clock.t += 3700
    pve.broken["", personpve.TICKET] = pve.broken["", personpve.PERMISSIONS] = 30
    started = time.monotonic()
    got = p.state()
    assert got["signed_in"] and got["rights"] is None and time.monotonic() - started < 3
    left = lab.c.portal.call(lambda: [t for t in asyncio.all_tasks() if "personpve" in repr(t.get_coro())])
    assert not left


# ---- 6. rights ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("area,path", [("Guests", "/vms/200"), ("Nodes", "/nodes/node1"), ("Networks of guests", "/sdn/zones/localnetwork/vmbr0"), ("Mapped devices", "/mapping/pci/gpu")])
def test_full_is_not_said_when_a_path_below_has_fewer_rights(lab, area, path):
    p, pve = lab.person(), lab.pve[AT]
    p.sign_in()
    pve.perms = {**{x: dict.fromkeys(EVERY, 1) for x in ALL}, path: {"Sys.Audit" if area != "Nodes" else "Sys.PowerMgmt": 1}}
    assert row(p.state()["rights"], area)["state"] != "all"


@pytest.mark.parametrize("area,path,privs", [(a, p, x) for a, p, x, s in personpve.AREAS if not s])
def test_each_privilege_that_is_missing_is_named(lab, area, path, privs):
    for priv in privs:
        perms = {x: dict.fromkeys(EVERY, 1) for x in {*ALL, path}}
        del perms[path][priv]
        got = [r for r in personpve.rights(perms, lab.entry(AT)) if r["area"] == area]
        assert got and all(r["state"] != "all" and priv in r["missing"] for r in got), priv


def test_rights_that_do_not_reach_below_or_only_a_pool_are_not_full(lab):
    e = lab.entry(AT)
    flat = personpve.rights({p: dict.fromkeys(EVERY, 0) for p in ALL}, e)
    assert [r["area"] for r in flat if r["state"] == "all"] == ["Cluster"]
    assert not [r for r in personpve.rights({"/pool/acme": dict.fromkeys(EVERY, 1), "/vms/200": dict.fromkeys(EVERY, 1)}, e) if r["state"] == "all"]


def test_only_the_persons_ticket_is_used_and_only_for_the_named_calls(lab):
    p, pve = lab.person(), lab.pve[AT]
    p.sign_in()
    lab.clock.t += 3700
    p.state()
    mine = [c for c in pve.calls if c[2].startswith("/access")]
    assert {c[2] for c in mine} == {personpve.AUTH_URL, personpve.LOGIN, personpve.TICKET, personpve.PERMISSIONS}
    assert not [c for c in mine if "authorization" in c[4]] and all("cookie" in c[4] for c in mine if c[2] == personpve.PERMISSIONS)
    assert not [c for c in pve.calls if "cookie" in c[4] and c[2] != personpve.PERMISSIONS]
