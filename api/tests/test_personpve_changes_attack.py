# SPDX-License-Identifier: AGPL-3.0-or-later
"""Attacks on changes under the person's own Proxmox account. The fake Proxmox is the one of test_personpve_changes.py; its fixture also fails when a change went with
the ops token."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve

from app import personpve, pve_ops
from app.clusters import Access
from tests.conftest import WRITE_HEADERS
from tests.test_personpve import ADMIN, Person
from tests.test_personpve_changes import AT, DEPLOY, OTHER, POWER, held, lab, me, paths, waits  # noqa: F401 (lab and me are fixtures)
from tests.lxc04 import CTS, body, job_of
from tests.test_prov import VM

DOCS = Path(__file__).parents[2] / "docs"


def somebody_elses(lab, vmid: int) -> None:  # noqa: F811
    """While the job waits, its half-made VM is deleted and another person makes one of their own, which gets the free number."""
    lab.p.up.cluster.created[vmid] = {"node": "node4", "params": {"name": "payroll", "vmid": str(vmid)}, "template": False}
    lab.p.up.cluster.config_patch[vmid] = {"name": "payroll", "digest": "f" * 40}


# ---- jobs that wait -------------------------------------------------------------------------------------------------

def test_a_deploy_does_not_go_on_with_another_vm_of_the_same_number(lab, me, monkeypatch):  # noqa: F811
    id_, go = held(lab, me, monkeypatch)
    me.ask("DELETE", me.at(AT))
    go.set()
    vmid = lab.job(me, id_, waits)["chains"][0]["vmid"]
    somebody_elses(lab, vmid)
    lab.clock.t += 3000
    me.sign_in()
    lab.job(me, id_)
    assert paths(lab) == ["clone"], "the other VM was configured and started"


def test_a_template_job_does_not_convert_another_vm_of_the_same_number(lab, me, monkeypatch):  # noqa: F811
    go, read = threading.Event(), lab.runner.read_status

    async def status(node, upid):
        return await read(node, upid) if go.is_set() else {"status": "running"}
    monkeypatch.setattr(lab.runner, "read_status", status)
    r = me.ask("POST", "/api/v1/vms", json={**VM, "as_template": True, "convert_now": True, "iso": None})
    assert r.status_code == 202, r.text
    id_, vmid = r.json()["job"], r.json()["vmid"]
    lab.job(me, id_, lambda j: j["chains"][0]["steps"][0]["upid"])
    me.ask("DELETE", me.at(AT))
    go.set()
    lab.job(me, id_, waits)
    somebody_elses(lab, vmid)
    me.sign_in()
    lab.job(me, id_)
    assert not lab.p.up.cluster.created[vmid]["template"], "the other VM is a template now, which has no way back in Proxmox"


def not_the_one(vmid: int, how: str = "made", what: str = "VM") -> str:
    return f"{what} {vmid} is not the one this job {how} any more: nothing was changed"


def step_of(j: dict, status: str) -> dict:
    return next(s for s in j["chains"][0]["steps"] if s["status"] == status)


def refuse_once(lab, tail: str) -> None:  # noqa: F811
    """Proxmox no longer takes the ticket at the first change whose address ends so."""
    def before(path):
        if path.endswith(tail):
            lab.p.before = None
            lab.p.disabled.add(f"{ADMIN}@entra")
    lab.p.before = before


def sign_in_again(lab, me) -> None:  # noqa: F811
    lab.p.disabled.clear()
    me.sign_in()


@pytest.mark.parametrize("now", ["another", "another on another node", "gone", "without an id"])
def test_after_a_wait_a_deploy_goes_on_only_with_the_vm_it_made(lab, me, monkeypatch, now):  # noqa: F811
    id_, go = held(lab, me, monkeypatch)
    me.ask("DELETE", me.at(AT))
    go.set()
    j = lab.job(me, id_, waits)
    vmid = j["chains"][0]["vmid"]
    if now.startswith("another"):
        somebody_elses(lab, vmid)
        lab.p.up.cluster.created[vmid]["node"] = "node4" if "node" in now else j["chains"][0]["node"]
        assert j["chains"][0]["node"] != "node4"
    elif now == "gone":
        del lab.p.up.cluster.created[vmid]
    else:
        lab.p.up.cluster.config_patch[vmid] = {"vmgenid": None, "smbios1": None}
    me.sign_in()
    j = lab.job(me, id_)
    assert [s["status"] for s in j["chains"][0]["steps"]] == ["ok", "failed", "skipped"] and paths(lab) == ["clone"]
    assert step_of(j, "failed")["detail"] == not_the_one(vmid)


def test_after_a_401_at_the_start_step_the_vm_is_looked_at_again(lab, me):  # noqa: F811
    refuse_once(lab, "/status/start")
    id_ = lab.deploy(me)
    vmid = lab.job(me, id_, waits)["chains"][0]["vmid"]
    somebody_elses(lab, vmid)
    sign_in_again(lab, me)
    j = lab.job(me, id_)
    assert step_of(j, "failed")["detail"] == not_the_one(vmid) and paths(lab) == ["clone", "config"]


@pytest.mark.parametrize("same", [True, False])
def test_a_deploy_that_waits_before_the_clone_does_not_clone_another_template(lab, me, same):  # noqa: F811
    refuse_once(lab, "/clone")
    id_ = lab.deploy(me)
    lab.job(me, id_, waits)
    if not same:
        lab.p.up.cluster.config_patch[901] = {"vmgenid": "another"}
    sign_in_again(lab, me)
    j = lab.job(me, id_)
    assert paths(lab) == (["clone", "config", "start"] if same else [])
    assert same or step_of(j, "failed")["detail"] == not_the_one(901, "started with")


@pytest.mark.parametrize("same", [True, False])
def test_a_conversion_that_waits_tags_only_the_vm_it_converted(lab, me, same):  # noqa: F811
    row = next(r for r in lab.p.up.cluster.resources if r.get("vmid") == 214)
    row["status"] = "stopped"
    lab.p.up.cluster.config_patch[214] = {"name": "crm1", "tags": "template-build", "digest": "a" * 40}
    refuse_once(lab, "/214/config")
    r = me.ask("POST", "/api/v1/vms/node4/214/template", json={"confirm": "crm1"})
    assert r.status_code == 202, r.text
    id_ = r.json()["job"]
    lab.job(me, id_, waits)
    if not same:
        lab.p.up.cluster.config_patch[214]["vmgenid"] = "another"
    sign_in_again(lab, me)
    j = lab.job(me, id_)
    assert paths(lab) == (["template", "config"] if same else ["template"])
    assert same or step_of(j, "failed")["detail"] == not_the_one(214, "started with")


@pytest.mark.parametrize("first", [{"meta": "ctime=1791000000,uid=abcdefghijkmnopqrstu"}, {"meta": "ctime=1791000000"}])
@pytest.mark.parametrize("same", [True, False])
@pytest.mark.parametrize("ha", [None, {}])
def test_a_container_that_was_made_is_the_one_that_is_started(lab, me, first, same, ha):  # noqa: F811
    """With the id that Proxmox VE 9.3 gives it, and with an older one's digest."""
    cts = lab.p.up.cluster
    cts.ct_made_with = first
    refuse_once(lab, "/cluster/ha/resources" if ha is not None else "/status/start")
    r = me.ask("POST", CTS, json=body(start=True, **({"ha": True} if ha is not None else {})))
    assert r.status_code == 202, r.text
    id_, vmid = r.json()["job"], r.json()["vmid"]
    lab.job(me, id_, waits)
    if not same:
        cts.set_container(vmid, digest="f" * 40, meta="ctime=1791000009" + (",uid=zzzzzzzzzzzzzzzzzzzz" if "uid" in first["meta"] else ""))
    sign_in_again(lab, me)
    j = lab.job(me, id_, lambda j: j["status"] != "running" or ha is not None and same and len(lab.p.made()) == 2)
    assert len(lab.p.made()) == (2 if same else 1)
    assert same or step_of(j, "failed")["detail"] == not_the_one(vmid, what="Container")


@pytest.mark.parametrize("job", ["deploy", "new template"])
def test_a_first_call_that_waited_does_not_take_over_a_number_that_is_taken(lab, me, monkeypatch, job):  # noqa: F811
    """There is no VM to look at yet: Proxmox itself refuses the number, and the job ends. Between the look for a free number and the call is no wait."""
    refuse_once(lab, "/clone" if job == "deploy" else "/qemu")
    if job == "deploy":
        id_ = lab.deploy(me)
    else:
        id_ = me.ask("POST", "/api/v1/vms", json={**VM, "as_template": True, "convert_now": True, "iso": None}).json()["job"]
    vmid = lab.job(me, id_, waits)["chains"][0]["vmid"]
    somebody_elses(lab, vmid)
    sign_in_again(lab, me)
    j = lab.job(me, id_)
    assert "already exists" in step_of(j, "failed")["detail"] and {s["status"] for s in j["chains"][0]["steps"][1:]} == {"skipped"}
    assert len(lab.p.made()) == 1 and not lab.p.up.cluster.created[vmid]["template"]


def test_without_the_setting_no_guest_is_read_for_it(make, upstream):
    client = make(role="admin")
    j = job_of(client, client.post("/api/v1/templates/node4/901/deploy", json=DEPLOY, headers=WRITE_HEADERS))
    path = f"/nodes/{j['chains'][0]['node']}/qemu/{j['chains'][0]['vmid']}/config"
    assert j["status"] == "ok" and not [c for c in upstream.calls if c.method == "GET" and c.url.path.endswith(path)]


def test_a_stop_while_the_first_of_two_waits_ends_both(lab, me, monkeypatch):  # noqa: F811
    go, read = threading.Event(), lab.runner.read_status

    async def status(node, upid):
        return await read(node, upid) if go.is_set() else {"status": "running"}
    monkeypatch.setattr(lab.runner, "read_status", status)
    id_ = lab.deploy(me, count=2)
    lab.job(me, id_, lambda j: j["chains"][0]["steps"][0]["upid"])
    me.ask("DELETE", me.at(AT))
    go.set()
    lab.job(me, id_, waits)
    assert me.ask("POST", f"/api/v1/imports/{id_}/stop").json()["skipped"] == 2
    j = lab.job(me, id_)
    me.sign_in()
    time.sleep(0.1)
    assert j["status"] == "stopped" and paths(lab) == ["clone"]


def test_a_401_again_and_again_sends_each_step_once_a_sign_in(lab, me, monkeypatch):  # noqa: F811
    """Proxmox takes the sign-in and refuses its ticket: no loop."""
    id_, go = held(lab, me, monkeypatch)
    tries = []
    lab.p.before = lambda path: (tries.append(path), lab.p.disabled.add(f"{ADMIN}@entra"))
    go.set()
    for n in (1, 2, 3):
        end = time.monotonic() + 5
        while len(tries) < n and time.monotonic() < end:
            time.sleep(0.01)
        lab.job(me, id_, waits)
        time.sleep(0.05)
        assert len(tries) == n
        lab.p.disabled.clear()
        me.end(me.begin())
    assert me.ask("POST", f"/api/v1/imports/{id_}/stop").status_code in (200, 404)


def test_a_waiting_job_is_hidden_from_a_person_without_a_role(lab, me, monkeypatch):  # noqa: F811
    lab.start(access=Access(view=frozenset({"00000000-0000-4000-8000-0000000000c1"}), admin=frozenset({lab.settings.admin_group})))
    me.sign_in()
    id_, go = held(lab, me, monkeypatch)
    me.ask("DELETE", me.at(AT))
    go.set()
    lab.job(me, id_, waits)
    stranger = lab.person(OTHER, 2, role="viewer")
    at = f"/api/v1/clusters/{AT}/jobs"
    for method, path in (("GET", at), ("GET", f"{at}/{id_}"), ("POST", f"/api/v1/clusters/{AT}/imports/{id_}/stop")):
        r = stranger.ask(method, path)
        assert r.status_code in (403, 404) and ADMIN not in r.text and "Waits" not in r.text
    assert waits(lab.job(me, id_, waits))


def test_a_viewer_cannot_stop_a_waiting_job(lab, me, monkeypatch):  # noqa: F811
    id_, go = held(lab, me, monkeypatch)
    me.ask("DELETE", me.at(AT))
    go.set()
    lab.job(me, id_, waits)
    viewer = lab.person(OTHER, 2, role="viewer")
    j = viewer.ask("GET", f"/api/v1/jobs/{id_}").json()["data"]
    assert not j["mine"] and not {"oid", "groups", "role_from"} & set(j)
    assert viewer.ask("POST", f"/api/v1/imports/{id_}/stop").status_code == 403


# ---- another person's ticket, and the token -------------------------------------------------------------------------

def test_a_namesake_does_not_go_on_with_the_job(lab, me, monkeypatch):  # noqa: F811
    """The same user name with another id, also after the account was cleared by hand."""
    id_, go = held(lab, me, monkeypatch)
    me.ask("DELETE", me.at(AT))
    go.set()
    lab.job(me, id_, waits)
    (Path(lab.settings.state_dir) / "pve-accounts.json").unlink()
    twin = lab.person(ADMIN, 9)
    twin.sign_in()
    time.sleep(0.1)
    j = lab.job(twin, id_, lambda j: True)
    assert waits(j) and not j["mine"] and paths(lab) == ["clone"]


@pytest.mark.parametrize("change", [{"iss": "https://login.other.example/v2.0"}, {"iss": ""}, {"oid": "00000000-0000-4000-8000-00000000dead"}, {"cluster": "other"}])
def test_a_record_of_another_issuer_person_or_cluster_gets_neither_ticket_nor_token(lab, me, change):  # noqa: F811
    rec = lab.c.app.state.clusters[AT].app.state.auditor.begin(user=ADMIN, oid=me.claims["oid"], route="x", method="POST", target={}, params=None)
    rec.groups = next(iter(lab.signins._tickets.values())).groups
    rec.base.update(change)
    with pytest.raises((RuntimeError, pve_ops.PersonRefused)):
        asyncio.run(lab.c.app.state.ops.call(rec, "POST", "/nodes/node4/qemu/214/status/stop"))
    assert lab.p.made() == [] == lab.p.token


def test_many_first_sign_ins_for_one_account_have_one_owner(lab):  # noqa: F811
    people = [lab.person(ADMIN, n) for n in range(20, 28)]
    states = [p.begin() for p in people]
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda x: x[0].end(x[1]), zip(people, states)))
    signed = [p for p in people if p.state()["signed_in"]]
    kept = json.loads((Path(lab.settings.state_dir) / "pve-accounts.json").read_text())
    assert len(signed) == 1 and kept[AT][f"{ADMIN}@entra"][1] == signed[0].claims["oid"]


def test_no_cookie_of_an_answer_is_kept(lab, me):  # noqa: F811
    for _ in range(2):  # the fake answers each task with a Set-Cookie
        assert me.ask("POST", POWER, json={"action": "shutdown"}).status_code == 202
    assert len(list(lab.c.app.state.ops._http.cookies.jar)) == 0


def test_a_sign_out_while_proxmox_is_slow_with_the_renewal_sends_nothing(lab, me, monkeypatch):  # noqa: F811
    real, client = personpve.PersonClient.call, lab.signins._places[AT].client

    async def call(self, method, path, form=None, **kw):
        got = await real(self, method, path, form, **kw)
        if path == personpve.TICKET:
            lab.signins._tickets.clear()  # the sign-out arrives now
        return got
    monkeypatch.setattr(type(client), "call", call)
    lab.clock.t += 3700
    r = me.ask("POST", POWER, json={"action": "shutdown"})
    assert (r.status_code, r.json()["code"]) == (409, "pve_signin") and lab.p.made() == [] == lab.p.token


def test_a_401_is_answered_as_asked_first_only_when_nothing_was_done(lab, me):  # noqa: F811
    """The page says "Nothing was changed" to this answer."""
    lab.p.disabled.add(f"{ADMIN}@entra")
    r = me.ask("PUT", "/api/v1/vms/node4/214/options", json={"description": "x"})
    assert r.json()["code"] == "pve_signin" and lab.p.made() == []


# ---- secrets --------------------------------------------------------------------------------------------------------

def test_no_secret_of_a_console_in_the_log_of_websockets(lab, me, caplog, monkeypatch):  # noqa: F811
    """With the real library, which the other tests replace: at debug it logs the address and each header."""
    ticket, = lab.signins._tickets.values()
    rec = lab.c.app.state.clusters[AT].app.state.auditor.begin(user=ADMIN, oid=me.claims["oid"], route="x", method="WEBSOCKET", target={}, params=None)
    rec.groups = ticket.groups
    monkeypatch.setattr(lab.signins, "of", lambda record: asyncio.sleep(0, ticket))
    caplog.set_level(logging.DEBUG)
    seen = []

    async def go():
        async def hello(ws):
            seen.append(ws.request.headers["Cookie"])

        async with serve(hello, "127.0.0.1", 0, subprotocols=["binary"], logger=logging.getLogger("the.server")) as server:
            port = server.sockets[0].getsockname()[1]

            def plain(url, ssl, **kw):
                return connect(re.sub(r"^wss://[^/]+", f"ws://127.0.0.1:{port}", url), **kw)
            monkeypatch.setattr(pve_ops, "ws_connect", plain)
            sock = await lab.c.app.state.ops.console(rec, "node4", 214, 5901, "PVEVNC:abcdefgh::sig", lab.c.app.state.ops.endpoints[0])
            await sock.close()
    asyncio.run(go())
    assert seen, "not connected"
    text = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("websockets"))
    assert not any(s in text for s in (ticket.value, quote(ticket.value, safe=""), "PVEVNC"))


def test_a_traceback_does_not_show_the_ticket(lab, me, caplog, monkeypatch):  # noqa: F811
    async def broken(self, *a, **kw):
        raise RuntimeError("a bug")
    monkeypatch.setattr(httpx.AsyncClient, "request", broken)
    ticket, = lab.signins._tickets.values()
    caplog.set_level(logging.DEBUG)
    try:
        text = me.ask("POST", POWER, json={"action": "shutdown"}).text
    except RuntimeError as e:
        text = repr(e)
    said = text + caplog.text + repr(ticket) + json.dumps(lab.lines())
    assert not any(s in said for s in (ticket.value, quote(ticket.value, safe=""), ticket.csrf))


# ---- what the documents say -----------------------------------------------------------------------------------------

def test_what_the_documents_say_overvisor_takes_back_it_may_take_back(lab):  # noqa: F811
    itself = lab.c.app.state.clusters[AT].app.state.auditor.begin(user="overvisor", oid="overvisor", route="x", method="TASK", target={}, params=None, itself=True)
    row = next(x for x in (DOCS / "SECURITY.md").read_text().splitlines() if x.startswith("| taking back a change that locked a node out"))
    assert pve_ops.token_may(itself, "DELETE", "/nodes/node1/network") or "the network of a node" not in row
    assert pve_ops.token_may(itself, "POST", "/cluster/sdn/rollback") or ", SDN;" not in row


def test_the_configuration_inside_a_backup_is_read_as_the_documents_say(lab):  # noqa: F811
    text = (DOCS / "SECURITY.md").read_text()
    told, = [p for p in text.split("\n\n") if "the configuration inside a backup" in p]  # in one place only, and there as a read of the person
    assert not pve_ops.token_may(None, "GET", "/nodes/node1/vzdump/extractconfig") and "go with the person's ticket" in " ".join(told.split())


def test_the_documents_agree_on_the_target_of_a_move():
    assert not ("and on the target too when the target has `person_signin`" in (DOCS / "INSTALL.md").read_text()
                and "needs the sign-in on the source only" in " ".join((DOCS / "SECURITY.md").read_text().split()))
