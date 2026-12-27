# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 4: a container's root password. Proxmox gets its hash; the password and the hash are nowhere else, whatever happens. Each case
looks at every place at once: the audit files, everything the API logs and prints, the cache, the state files, the jobs and the answers."""
import gc
import inspect
import logging
import re
import secrets
import types

import httpx
import pytest
from starlette.requests import Request

from app import lxccreate
from tests.conftest import WRITE_HEADERS as H
from tests.lxc04 import CTS, body, job_of, writes
from tests.test_lxc02_actions import audit_lines, refused
from tests.test_lxc04_shacrypt import PROXMOX

CANARY = "c4nary-Pa55 wörd/9e2b"
WIDE = "\U0001f600"  # four bytes in UTF-8
HASH = re.compile(r"\$6\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{86}")


class Everything:
    """What left the API or stayed in it."""

    def __init__(self, client, upstream, audit_dir, state_dir, capfd, caplog):
        self.client, self.upstream, self.dirs, self.capfd, self.caplog = client, upstream, (audit_dir, state_dir), capfd, caplog
        self.answers: list[str] = []

    def post(self, path=CTS, **more):
        r = self.client.post(path, json=body(**{"password": CANARY, **more}), headers=H)
        self.answers.append(r.text + repr(r.headers))
        return r

    def places(self) -> dict[str, str]:
        app = self.client.app.state.clusters[self.client.app.state.default_cluster].app
        jobs = self.client.get("/api/v1/jobs")
        out, err = self.capfd.readouterr()
        return {"answers": "\n".join(self.answers), "jobs": jobs.text + repr(app.state.prov.jobs.jobs), "out": out, "err": err,
                "log": "\n".join([f"{r.getMessage()} {r.args!r} {r.exc_info!r} {r.exc_text}" for r in self.caplog.records] + [self.caplog.text]),
                "cache": repr({k: repr(vars(v)) if hasattr(v, "__dict__") else repr(v) for k, v in vars(app.state.cache).items()}),
                "tasks": self.client.get("/api/v1/activity").text + self.client.get("/api/v1/audit").text,
                **{f"{d.name}/{p.name}": p.read_text() for d in self.dirs for p in d.rglob("*") if p.is_file()}}

    def check(self) -> None:
        for where, text in self.places().items():
            for secret in (CANARY, CANARY.encode().decode("latin-1"), ascii(CANARY)[1:-1], "c4nary"):
                assert secret not in text, where
            assert not HASH.search(text) and "$6$" not in text, where


@pytest.fixture
def seen(make, upstream, audit_dir, state_dir, capfd, caplog):
    caplog.set_level(logging.DEBUG)
    return Everything(make(role="admin"), upstream, audit_dir, state_dir, capfd, caplog)


def echo(params: dict) -> str:
    return " ".join(f"{k}={v}" for k, v in params.items())


def test_proxmox_gets_the_hash_and_nobody_the_password(seen, upstream, audit_dir):
    r = seen.post(ha=True, start=True)
    assert job_of(seen.client, r)["status"] == "ok"
    params = writes(upstream)[0][2]
    assert HASH.fullmatch(params["password"]) and PROXMOX.fullmatch(params["password"])
    from app.shacrypt import sha512_crypt
    assert sha512_crypt(CANARY, params["password"].split("$")[2]) == params["password"]
    assert all(CANARY not in c.content.decode() and CANARY not in str(c.url) for c in upstream.calls)
    assert sum("password" in c.content.decode() for c in upstream.calls) == 1  # one call has it, the create
    assert {x["params"].get("sign_in") for x in audit_lines(audit_dir) if x["route"] == CTS} == {"password: set"}
    assert {"answers", "jobs", "cache", "state/jobs.json"} <= set(seen.places())
    seen.check()


def test_the_plan_knows_only_that_there_is_one(seen, upstream):
    r = seen.post(f"{CTS}/plan")
    assert r.json()["data"]["sign_in"] == {"keys": 1, "password": True} and "password" not in r.json()["data"]["params"]
    assert seen.post(f"{CTS}/plan", sshkeys=None).json()["data"]["warnings"] == [] and upstream.writes == []
    seen.check()


@pytest.mark.parametrize("status", [400, 401, 403, 500, 501, 596])
def test_proxmox_echoes_every_parameter_in_its_refusal(seen, upstream, status):
    real = upstream.cluster.write

    def write(method, path, params):
        if path.endswith("/lxc"):
            return status, {"data": None, "message": f"Parameter verification failed. {echo(params)}\n",
                            "errors": {"password": f"bad value {params['password']}", params["password"]: echo(params), echo(params): "x"}}
        return real(method, path, params)
    upstream.cluster.write = write
    r = seen.post()
    assert r.status_code == 502
    if status not in (401, 403):
        assert r.json()["detail"] == "Proxmox refused to create the container (container 100 on node2)"
        assert "bad value" not in r.text and list(r.json().get("errors") or {}) in ([], ["password"])
    seen.check()


def test_proxmox_echoes_it_where_the_task_ends(seen, upstream):
    """The exit status of the task becomes a step's detail, and the job is written to a file."""
    real, seen_hash = upstream.cluster.read, []

    def read(path, params):
        status, answer = real(path, params) or (None, None)
        if status and "vzcreate" in path and path.endswith("/status") and answer["data"]["status"] == "stopped":
            seen_hash.append(writes(upstream)[0][2]["password"])
            answer["data"]["exitstatus"] = f"unable to create CT 100 - bad password {seen_hash[-1]} {CANARY}"
        return (status, answer) if status else None
    upstream.cluster.read = read
    job = job_of(seen.client, seen.post(start=True))
    assert job["status"] == "failed" and seen_hash
    assert job["chains"][0]["steps"][0]["detail"] == "Proxmox could not create the container. Its task log says why"
    upstream.cluster.read = real
    seen.check()


@pytest.mark.parametrize("error,status", [(httpx.ReadTimeout, 504), (httpx.ConnectError, 503), (httpx.RemoteProtocolError, 504)])
def test_no_answer(seen, upstream, error, status):
    def hook(request):
        if request.method == "POST":
            raise error("failed", request=request)  # as httpx: the body is in `request`, not in the text
    upstream.hook = hook
    assert seen.post().status_code == status
    seen.check()


def test_an_answer_that_is_no_task(seen, upstream):
    real = upstream.cluster.write
    upstream.cluster.write = lambda m, path, params: (200, {"data": echo(params)}) if path.endswith("/lxc") else real(m, path, params)
    assert seen.post().status_code == 502
    seen.check()


@pytest.mark.parametrize("more,status", [
    ({"vmid": 218}, 409), ({"hostname": "shop1"}, 409), ({"node": "node9"}, 400), ({"pool": "nope"}, 400), ({"cores": 0}, 400), ({"unprivileged": False}, 400),
    ({"ostemplate": "local:vztmpl/none.tar.zst"}, 400), ({"rootfs": None}, 400), ({"net0": {"name": CANARY, "bridge": "vmbr0"}}, 400),
    ({"sshkeys": [CANARY]}, 400), ({"tags": 5}, 400)])
def test_every_refusal_of_ours(seen, upstream, more, status):
    for path in (CTS, f"{CTS}/plan"):
        assert seen.post(path, **more).status_code == status
    assert writes(upstream) == []
    seen.check()


@pytest.mark.parametrize("password", ["", "c4nary7", "c4nary" + "x" * 123, "c4nary-with\nline", "c4nary-with\u202ebidi", "c4nary-\u00a0nbsp", 12345678, ["c4nary-list"],
                                      {"c4nary-key": 1}, True])
def test_a_password_that_is_refused_is_not_repeated_or_described(seen, upstream, password):
    for path in (CTS, f"{CTS}/plan"):
        out = refused(seen.post(path, password=password), 400, "bad_request")
        assert len(out["detail"]) == 1 and "U+" not in str(out["detail"]) and str(len(str(password))) not in str(out["detail"]).replace("128", "")
    assert upstream.calls == []
    seen.check()


@pytest.mark.parametrize("password", ["c4nary78", "c4nary" + "x" * 122])
def test_the_shortest_and_the_longest(seen, upstream, password):
    job_of(seen.client, seen.post(password=password))
    assert HASH.fullmatch(writes(upstream)[0][2]["password"])
    seen.check()


@pytest.mark.parametrize("password,ok", [("é" * 128, True), (WIDE * 64, True), (WIDE * 64 + "x", False), ("密" * 86, False), ("x" + "é" * 127, True)])
def test_at_most_256_bytes(seen, upstream, password, ok):
    """All have 8 to 128 characters. libxcrypt takes 511 bytes, and musl is said to stop at 256."""
    if ok:
        job_of(seen.client, seen.post(password=password))
        assert HASH.fullmatch(writes(upstream)[0][2]["password"])
        return
    for path in (CTS, f"{CTS}/plan"):
        said, = refused(seen.post(path, password=password), 400, "bad_request")["detail"]
        assert said["field"] == "password" and "at most 256 bytes" in said["msg"] and password[0] not in said["msg"]
    assert upstream.calls == []


def test_a_password_that_looks_like_a_hash_is_hashed(seen, upstream):
    """Proxmox would take it as it is, and it would be the hash of something else."""
    given = "$6$c4nary$" + "a" * 86
    job_of(seen.client, seen.post(password=given))
    assert writes(upstream)[0][2]["password"] != given and HASH.fullmatch(writes(upstream)[0][2]["password"])


def test_an_error_in_our_own_code(seen, upstream, monkeypatch):
    from app import lxccreate

    def broken(*_a, **_k):
        raise RuntimeError("a bug")
    monkeypatch.setattr(lxccreate, "create_params", broken)
    seen.client._transport.raise_server_exceptions = False
    assert seen.post().status_code == 500
    seen.check()


def test_the_model_never_shows_it():
    from app.lxccreate import CtCreateBody
    b = CtCreateBody.model_validate(body(password=CANARY))
    assert "c4nary" not in repr(b) + str(b) + repr(b.model_dump()) + b.model_dump_json() + repr(b.audit_params(True))
    assert "password" not in b.model_dump()


def test_each_hash_has_its_own_salt(seen, upstream):
    for n in (1, 2):
        job_of(seen.client, seen.post(hostname=f"board{n}"))
    a, b = (c[2]["password"] for c in writes(upstream))
    assert a.split("$")[2] != b.split("$")[2]


# ---- from the review of the API half ----

@pytest.fixture
def admin(make):
    return make(role="admin")


def create(admin, **more):
    return admin.post(CTS, json=body(**more), headers=H)


def test_a_password_that_nobody_could_sign_in_with_makes_no_container(admin, upstream):
    """128 characters can be 512 bytes. libxcrypt, which checks the password in Debian, Ubuntu and Rocky, takes at most 511."""
    r = create(admin, password=WIDE * 128, sshkeys=None)
    assert writes(upstream) == [], "a container was made whose password can never be right"
    refused(r, 400, "bad_request")


def test_the_module_does_not_claim_that_the_request_forgets_the_plain_text(admin, upstream):
    """Starlette keeps the raw and the decoded body in the request, and the handler hands that request on: app/lxccreate.py must not say that
    the plain text is in no object after the parsed body."""
    plain, held = f"pw-{secrets.token_hex(8)}", []

    def hook(request):
        if request.method == "POST":
            held.extend(plain in repr(vars(o)) for o in gc.get_objects() if type(o) is Request)
    upstream.hook = hook
    job_of(admin, create(admin, password=plain))
    claimed = "in no object after it" in " ".join(inspect.getdoc(lxccreate).split())
    assert not (claimed and any(held)), "the claim is not true"


def test_the_body_is_emptied_before_the_plan_and_the_hash_is_not_in_the_plan(admin, upstream, monkeypatch):
    """Each alone leaks nothing: two locks on one door."""
    bodies, plans = [], []
    real = lxccreate.create_params

    def watched(b, vmid):
        bodies.append((b, b.password))
        plans.append(real(b, vmid))
        return plans[-1]
    monkeypatch.setattr(lxccreate, "create_params", watched)
    job_of(admin, create(admin, password="c4nary-Pa55"))
    assert admin.post(f"{CTS}/plan", json=body(hostname="board2", password="c4nary-Pa55"), headers=H).status_code == 200
    assert "password" in writes(upstream)[0][2] and len(bodies) == 2
    assert all(then is None and b.password is None for b, then in bodies)
    assert all("password" not in p and "$6$" not in repr(p) for p in plans)


def test_nothing_keeps_the_password_or_the_hash_while_the_job_runs(admin, upstream):
    real, plain = upstream.cluster.read, f"pw-{secrets.token_hex(8)}"
    upstream.cluster.read = lambda path, params: (
        (200, {"data": {"status": "running"}}) if "vzcreate" in path and path.endswith("/status") else real(path, params))
    r = create(admin, password=plain)
    hashed = writes(upstream)[0][2]["password"]
    upstream.calls.clear(), upstream.writes.clear()
    assert admin.get(f"/api/v1/jobs/{r.json()['job']}").json()["data"]["status"] == "running"
    gc.collect()
    held = []
    for o in gc.get_objects():
        if o is held or isinstance(o, types.FrameType):
            continue
        if isinstance(o, dict):
            values = list(o.values())
        elif isinstance(o, (list, tuple)):
            values = list(o)
        elif isinstance(o, types.CellType):
            try:
                values = [o.cell_contents]
            except ValueError:
                continue
        else:
            values = [getattr(o, "_secret_value", None)] if type(o).__name__ == "SecretStr" else []
        held += [type(o).__name__ for v in values if (isinstance(v, str) and (plain in v or hashed in v))
                 or (isinstance(v, bytes) and (plain.encode() in v or hashed.encode() in v))]
    upstream.cluster.read = real
    assert held == []


def test_the_exit_status_of_a_task_with_warnings_is_not_passed_on(admin, upstream):
    upstream.cluster.exitstatus = "WARNINGS: 1 $6$c4nary"
    step = job_of(admin, create(admin))["chains"][0]["steps"][0]
    assert step["status"] == "warnings" and "c4nary" not in step["detail"]


def test_vmid_taken_has_our_words(admin, upstream):
    real = upstream.cluster.write
    upstream.cluster.write = lambda m, path, params: (
        (500, {"data": None, "message": f"CT 330 already exists on node 'node4' {params['password']}\n"}) if path.endswith("/lxc") else real(m, path, params))
    assert refused(create(admin, vmid=330, password="c4nary-Pa55"), 409, "vmid_taken")["detail"] == "VM ID 330 is already in use"
