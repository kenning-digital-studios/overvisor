# SPDX-License-Identifier: AGPL-3.0-or-later
"""Moving a VM to another cluster: the one request, what is refused, the job, what both clusters say afterwards, and where the token's secret is."""
import json
import logging
import time
from dataclasses import replace

import httpx
import pytest

from app import moves
from app.moves import Side, Where, verdict
from app.pve_ops import MoveTo
from tests.movelab import (CONFIG, DIGEST, FINGERPRINT, GIB, INCOMING_ID, INCOMING_SECRET, MOVE, PLAN, THERE, UID, VM, Fail, all_rights, lab)  # noqa: F401

UPID = "UPID:node1:00001234:00005678:6761A0B0:qmigrate:200:overvisor-ops@pve!console:"
POST = f"POST {VM}/remote_migrate"
BODY = {"cluster": "lab2", "node": "lab-a", "vmid": 200, "storages": {"san-vm": "local-lvm"}, "bridges": {"vmbr0": "vmbr0"}, "online": True, "digest": DIGEST, "after": "keep"}
MOVED = "/api/v1/clusters/acme-lab/vms/node1/200/moved"
KEPT = {"status": "stopped", "lock": "migrate"}
RUNS = {"status": "running", "qmpstatus": "running"}


def put(side, base, node, status, cfg=None):
    """What a cluster says about VM 200; status None: it is not there."""
    rows = [r for r in side.data["/cluster/resources"] if r.get("vmid") != 200]
    side.data["/cluster/resources"] = rows + ([{"type": "qemu", "vmid": 200, "name": "web1", "node": node, "status": status["status"]}] if status else [])
    if status:
        lock = {"lock": status["lock"]} if "lock" in status else {}
        side.data |= {f"{base}/config": {**(CONFIG if cfg is None else cfg), **lock}, f"{base}/status/current": {"ha": {"managed": 0}, **status}}


def ends(lab, src, dst, exit_="OK", dst_cfg=None):
    """The move starts, and its task has ended with this on both sides."""
    def start(params):
        put(lab.src, VM, "node1", src)
        put(lab.dst, THERE, "lab-a", dst, dst_cfg)
        lab.src.data[f"/nodes/node1/tasks/{UPID}/status"] = {"status": "stopped", "exitstatus": exit_}
        return UPID
    lab.src.data[POST] = start


def job_of(tc, r):
    assert r.status_code == 202, r.text
    path = f"/api/v1/clusters/acme-lab/jobs/{r.json()['job']}"
    end = time.monotonic() + 5
    while (job := tc.get(path).json()["data"])["status"] == "running":
        assert time.monotonic() < end, job
        time.sleep(0.01)
    return job


def audit(lab):
    return [json.loads(x) for f in lab.tmp.joinpath("audit").iterdir() for x in f.read_text().splitlines()]


# ---- the request ----

def test_a_live_move_that_keeps_the_original(lab):
    ends(lab, KEPT, RUNS)
    tc = lab.open()
    r = tc.post(MOVE, json=BODY)
    assert {k: r.json()[k] for k in ("upid", "node")} == {"upid": UPID, "node": "node1"}
    job = job_of(tc, r)
    assert (job["kind"], job["status"], job["title"]) == ("move-cluster", "ok", "Move web1 to lab2")
    assert [(s["key"], s["status"]) for s in job["chains"][0]["steps"]] == [("check", "ok"), ("move", "ok"), ("confirm", "ok")]
    assert job["source"]["outcome"] == {"state": "moved", "text": "Moved. VM 200 on node1 in acme-lab: stopped, locked (migrate). VM 200 on lab-a in lab2: runs.", "commands": []}
    assert job["source"]["target"] == {"cluster": "lab2", "name": "lab2", "node": "lab-a", "vmid": 200}
    (method, path, form, auth, host), = lab.src.writes()
    assert (method, path, host) == ("POST", f"{VM}/remote_migrate", "10.20.0.21") and "overvisor-ops@pve!console" in auth  # the VM's own node, though it is second in clusters.json
    assert form == {"target-endpoint": f"host=10.20.0.31,port=8006,apitoken=PVEAPIToken={INCOMING_ID}={INCOMING_SECRET},fingerprint={FINGERPRINT}", "target-vmid": "200",
                    "target-storage": "san-vm:local-lvm", "target-bridge": "vmbr0:vmbr0", "online": "1", "delete": "0"}
    assert not lab.dst.writes()
    first, last = audit(lab)
    assert (first["phase"], first["cluster"]) == ("attempt", "acme-lab") and first["target"]["to"] == {"cluster": "lab2", "node": "lab-a", "vmid": 200}
    assert first["params"]["after"] == "keep" and first["params"]["storages"] == {"san-vm": "local-lvm"}
    assert last["result"] == {"status": 202, "upid": UPID} and last["target"]["job"] == job["id"]
    assert "move to another cluster" in tc.get("/api/v1/clusters/acme-lab/activity").text


@pytest.mark.parametrize("answer", [UPID, Fail(500, f"bad apitoken=PVEAPIToken={INCOMING_ID}={INCOMING_SECRET}, sorry"), Fail(400, f"no {INCOMING_SECRET}", errors={
    "target-endpoint": f"invalid format - {INCOMING_SECRET[:20]}", "target-vmid": f"x {INCOMING_SECRET}"}), Fail(error=httpx.ReadTimeout), Fail(error=httpx.ConnectError), Fail(401), 7])
def test_the_secret_is_in_the_one_request_and_nowhere_else(lab, caplog, capfd, answer):
    caplog.set_level(logging.DEBUG)
    ends(lab, KEPT, RUNS)
    if answer != UPID:
        lab.src.data[POST] = answer
    for name in ("overvisor.access", "overvisor.pve", "overvisor.clusters", "overvisor.audit"):
        logging.getLogger(name).addHandler(caplog.handler)
    try:
        tc = lab.open()
        r = tc.post(MOVE, json=BODY)
        seen = r.text
        if answer == UPID:
            job_of(tc, r)
        else:
            assert r.status_code in (502, 503, 504)
        for path in ("jobs", "audit", "activity", "tasks", "vms/node1/200/moved", "vms/node1/200/move/targets"):
            seen += tc.get(f"/api/v1/clusters/acme-lab/{path}").text
        seen += tc.get("/api/v1/clusters").text
    finally:
        for name in ("overvisor.access", "overvisor.pve", "overvisor.clusters", "overvisor.audit"):
            logging.getLogger(name).removeHandler(caplog.handler)
    files = "".join(p.read_text() for d in ("audit", "state") for p in lab.tmp.joinpath(d).iterdir())
    out, err = capfd.readouterr()
    for part in (INCOMING_SECRET, INCOMING_SECRET[:20]):
        assert part not in seen + files + caplog.text + out + err
    assert FINGERPRINT not in seen + files
    holders = [c for c in lab.src.calls + lab.dst.calls if INCOMING_SECRET in repr(c)]
    assert {(c[0], c[1]) for c in holders} <= {("POST", f"{VM}/remote_migrate")}
    assert not [q for q in lab.dst.raw if INCOMING_SECRET.encode() in q.content + str(q.headers).encode()]


def test_the_secret_is_read_for_each_move(lab):
    tc = lab.open()
    lab.incoming.write_text("another-secret-0001")
    ends(lab, KEPT, RUNS)
    job_of(tc, tc.post(MOVE, json=BODY))
    assert "=another-secret-0001," in lab.src.writes()[0][2]["target-endpoint"]
    assert "another-secret" not in repr(MoveTo("https://10.20.0.31:8006", FINGERPRINT, INCOMING_ID, str(lab.incoming)))


def test_without_a_disk_or_a_card_the_map_names_one_of_the_target(lab):
    for k in ("scsi0", "net0"):
        lab.src.data[f"{VM}/config"].pop(k)
    ends(lab, KEPT, RUNS)
    tc = lab.open()
    job_of(tc, tc.post(MOVE, json={**BODY, "storages": {}, "bridges": {}}))
    form = lab.src.writes()[0][2]
    assert (form["target-storage"], form["target-bridge"]) == ("local-lvm:local-lvm", "vmbr0:vmbr0")


# ---- what is refused, and then nothing is sent ----

def refused(lab, status, error, tc=None, **more):
    r = (tc or lab.open()).post(MOVE, json={**BODY, **more})
    assert (r.status_code, r.json()["error"]) == (status, error), r.text
    assert not lab.src.writes() and not lab.dst.writes()
    return r.json()


def test_the_checks_are_made_again_at_the_write(lab):
    tc = lab.open()
    plan = tc.post(PLAN, json={k: BODY[k] for k in ("cluster", "node", "storages")}).json()["data"]
    assert plan["ready"]
    lab.src.data[f"{VM}/snapshot"] = [{"name": "before"}]
    got = refused(lab, 409, "move_blocked", tc)
    assert [c["id"] for c in got["checks"] if c["state"] == "blocked"] == ["snapshots"] and "before" in got["detail"]
    lab.src.data[f"{VM}/snapshot"] = Fail(403)
    assert "could not be read" in refused(lab, 409, "move_blocked", tc)["detail"]
    assert [x["result"]["status"] for x in audit(lab) if x["phase"] == "result"] == [409, 409]


@pytest.mark.parametrize("gone", ["certificate", "storage", "bridge", "rights", "reach"])
def test_what_is_not_there_any_more(lab, monkeypatch, gone):
    if gone == "certificate":
        async def certificate(endpoint, ca):
            raise moves.ssl.SSLCertVerificationError("no")
        monkeypatch.setattr(moves, "certificate", certificate)
    if gone == "rights":
        lab.dst.data["/access/permissions"] = {}
    if gone == "reach":
        lab.src.data["/nodes/node1/query-url-metadata"] = Fail(500, "Can't connect to 10.20.0.31:8006 (Connection refused)")
    more = {"storage": {"storages": {"san-vm": "gone1"}}, "bridge": {"bridges": {"vmbr0": "vmbr7"}}}.get(gone, {})
    got = refused(lab, 409, "move_blocked", **more)
    assert got["unmapped"] == {"storages": ["san-vm"] if gone == "storage" else [], "bridges": ["vmbr0"] if gone == "bridge" else []} and got["detail"]


def test_a_config_that_changed_or_a_vm_that_was_stopped(lab):
    tc = lab.open()
    refused(lab, 409, "conflict", tc, digest="b" * 40)
    refused(lab, 409, "move_blocked", tc, online=False)
    lab.src.data[f"{VM}/status/current"] = {"status": "stopped", "ha": {"managed": 0}}
    refused(lab, 409, "conflict", tc)


def test_every_disk_and_card_must_have_a_place(lab):
    tc = lab.open()
    assert "san-vm" in refused(lab, 400, "bad_request", tc, storages={})["detail"]
    lab.dst.data["/nodes/lab-a/storage"].append({"storage": "san-vm", "type": "lvm", "content": "images", "active": 1, "enabled": 1, "avail": 100 * GIB})
    refused(lab, 400, "bad_request", tc, storages={})  # not filled in, although the plan would choose the same name
    refused(lab, 400, "bad_request", tc, storages={"san-vm": "local-lvm", "other": "local-lvm"})


@pytest.mark.parametrize("gone", ["vmid", "storages", "bridges", "online", "digest", "after"])
def test_a_body_without_a_field(lab, gone):
    r = lab.open().post(MOVE, json={k: v for k, v in BODY.items() if k != gone})
    assert r.status_code == 400 and not lab.src.calls[4:]


@pytest.mark.parametrize("more", [{"host": "10.20.0.99"}, {"target-endpoint": "x"}, {"token": "x"}, {"fingerprint": FINGERPRINT}, {"after": "destroy"}, {"storages": {"san-vm": "1"}}, {"digest": "x"}])
def test_a_body_with_something_else(lab, more):
    refused(lab, 400, "bad_request", **more)


def test_delete_needs_the_name_and_no_protection(lab):
    tc = lab.open()
    refused(lab, 409, "confirm_mismatch", tc, after="delete")
    refused(lab, 409, "confirm_mismatch", tc, after="delete", confirm="web2")
    lab.src.data[f"{VM}/config"]["protection"] = 1
    refused(lab, 409, "protected", tc, after="delete", confirm="web1")
    lab.src.data[f"{VM}/config"].pop("protection")
    ends(lab, None, RUNS)
    job = job_of(tc, tc.post(MOVE, json={**BODY, "after": "delete", "confirm": "web1"}))
    assert lab.src.writes()[0][2]["delete"] == "1" and job["source"]["outcome"]["state"] == "moved"
    assert not lab.tmp.joinpath("state", "moves-acme-lab.json").exists()


def test_who_may_not(lab):
    assert lab.open("viewer").post(MOVE, json=BODY).status_code == 403
    tc = lab.open()
    del tc.headers["X-Overvisor-Intent"]
    refused(lab, 403, "csrf", tc)
    refused(lab, 409, "target_not_ready", lab.open(incoming=False))
    entries = lab.entries()
    refused(lab, 503, "writes_not_configured", lab.open(entries=[replace(entries[0], ops_token_id=None, ops_token_file=None), entries[1]]))


def test_without_an_audit_line_nothing_is_sent(lab):
    tc = lab.open()
    lab.tmp.joinpath("audit").rmdir()
    before = len(lab.src.calls)
    refused(lab, 500, "audit_failed", tc)
    assert len(lab.src.calls) == before


def test_one_move_at_a_time(lab):
    lab.src.data[POST] = UPID
    lab.src.data[f"/nodes/node1/tasks/{UPID}/status"] = {"status": "running"}
    tc = lab.open()
    r = tc.post(MOVE, json=BODY)
    assert r.status_code == 202
    assert tc.post(MOVE, json=BODY).json()["error"] == "busy"
    lab.src.data["/cluster/resources"].append({"type": "qemu", "vmid": 210, "name": "db1", "node": "node1", "status": "stopped"})
    assert tc.post(MOVE.replace("200", "210"), json=BODY).json()["error"] == "busy"  # another VM to the same number
    assert len(lab.src.writes()) == 1
    put(lab.src, VM, "node1", RUNS)
    lab.src.data[f"/nodes/node1/tasks/{UPID}/status"] = {"status": "stopped", "exitstatus": "unexpected status"}
    assert job_of(tc, r)["source"]["outcome"]["state"] == "original"
    lab.src.data[f"{VM}/status/current"]["running-machine"] = "pc-i440fx-10.1+pve0"
    ends(lab, KEPT, RUNS)
    assert job_of(tc, tc.post(MOVE, json=BODY))["status"] == "ok"


def test_what_another_move_has_still_to_copy_is_not_free(lab):
    """VM 200 (32 GiB) goes to a storage with 100 GiB; VM 210 (70 GiB) wants to go there too."""
    lab.src.data[POST] = UPID
    lab.src.data[f"/nodes/node1/tasks/{UPID}/status"] = {"status": "running"}
    other = VM.replace("200", "210")
    lab.src.data |= {k.replace(VM, other): v for k, v in lab.src.data.items() if k.startswith(VM)}
    lab.src.data[f"{other}/config"] = {**CONFIG, "name": "db1", "meta": "uid=" + "y" * 20, "scsi0": "san-vm:vm-210-disk-0,size=70G"}
    lab.src.data["/cluster/resources"].append({"type": "qemu", "vmid": 210, "name": "db1", "node": "node1", "status": "running"})
    tc = lab.open()
    body = {**BODY, "vmid": 210}

    def space():
        return next(c for c in tc.post(PLAN.replace("200", "210"), json={k: v for k, v in body.items() if k not in ("digest", "after")}).json()["data"]["checks"] if c["id"] == "space")
    assert space()["state"] == "ok"
    r = tc.post(MOVE, json=BODY)
    assert r.status_code == 202
    assert (space()["state"], space()["text"]) == ("blocked", "local-lvm: 70.0 GiB needed, 100.0 GiB free, of which other moves still need 32.0 GiB")
    assert tc.post(MOVE.replace("200", "210"), json=body).json()["error"] == "move_blocked" and len(lab.src.writes()) == 1
    lab.dst.data["/nodes/lab-a/storage"][0]["avail"] = 90 * GIB  # 10 GiB are copied
    assert "still need 22.0 GiB" in space()["text"]
    lab.dst.data["/nodes/lab-a/storage"][0]["avail"] = 71 * GIB  # nearly all
    lab.src.data[f"/nodes/node1/tasks/{UPID}/status"] = {"status": "stopped", "exitstatus": "unexpected status"}
    job_of(tc, r)
    assert space()["state"] == "ok"


def test_what_the_moves_have_still_to_copy():
    p, here, there = moves.Peers(), ("nas", ""), ("local-lvm", "lab-a")
    p.copying += [moves.Copying(("lab2", 200), here, 100, 500), moves.Copying(("lab2", 201), here, 50, 440 - 40)]  # the second one began when 60 were copied
    assert p.still_to_copy("lab2", here, 440) == 40 + 50 and p.still_to_copy("lab2", here, 400) == 50 and p.still_to_copy("lab2", here, 350) == 0
    assert p.still_to_copy("lab2", here, 900) == 150  # more room than before: never more than they need
    assert p.still_to_copy("lab2", there, 440) == p.still_to_copy("lab3", here, 440) == 0
    p.release({("acme-lab", 201), ("lab2", 201)})  # the second one ends first, 50 are gone: they are not the first one's
    assert p.still_to_copy("lab2", here, 390) == 40
    p.release({("acme-lab", 200), ("lab2", 200)})
    assert not p.copying


def test_a_refusal_lets_the_next_one_go(lab):
    tc = lab.open()
    lab.src.data[POST] = Fail(500, "no")
    assert tc.post(MOVE, json=BODY).json()["error"] == "pve_refused"
    ends(lab, KEPT, RUNS)
    assert job_of(tc, tc.post(MOVE, json=BODY))["status"] == "ok"


# ---- what both sides say ----

def test_cancelled_halfway(lab):
    ends(lab, RUNS, {"status": "running", "qmpstatus": "inmigrate", "lock": "migrate"}, "migration problems", dst_cfg={"digest": "c" * 40})
    tc = lab.open()
    job = job_of(tc, tc.post(MOVE, json=BODY))
    assert job["status"] == "failed" and [s["status"] for s in job["chains"][0]["steps"]] == ["ok", "failed", "failed"]
    out = job["source"]["outcome"]
    assert out["state"] == "leftover" and out["commands"] == [{"cluster": "lab2", "node": "lab-a", "lines": ["qm unlock 200", "qm stop 200", "qm destroy 200 --purge"]}]
    assert job["chains"][0]["steps"][2]["detail"] == out["text"] and "A part was left in lab2" in out["text"]
    assert tc.get(MOVED).json() == {"data": None}


@pytest.mark.parametrize("side", ["src", "dst"])
def test_a_side_that_cannot_be_read(lab, side):
    ends(lab, KEPT, RUNS)
    start = lab.src.data[POST]

    def then_silent(params):
        start(params)
        getattr(lab, side).data["/cluster/resources"] = Fail(error=httpx.ConnectError)
        return UPID
    lab.src.data[POST] = then_silent
    tc = lab.open()
    job = job_of(tc, tc.post(MOVE, json=BODY))
    assert job["status"] == "failed" and job["source"]["outcome"]["state"] == "unknown" and job["source"]["outcome"]["commands"] == []
    assert "Moved." not in json.dumps(job)


def test_the_error_of_the_task_does_not_show_the_config(lab):
    ends(lab, RUNS, None, "error - tunnel command '{\"conf\":\"cipassword: $5$hash\",\"cmd\":\"config\"}' failed - 403")
    tc = lab.open()
    job = job_of(tc, tc.post(MOVE, json=BODY))
    assert job["chains"][0]["steps"][1]["detail"] == "error - tunnel command '{…}' failed - 403" and "hash" not in lab.tmp.joinpath("state", "jobs.json").read_text()


HERE, TO = Where("acme-lab", "acme-lab", "node1", 200), Where("lab2", "lab2", "lab-a", 200)
NONE = Side()


def at(status="stopped", qmp=None, lock=None, same=True):
    return Side(there=True, same=same, status=status, qmp=qmp, lock=lock, node="x")


RUN, OFF, HELD, SHELL = at("running", "running"), at(), at(lock="migrate"), at("running", "inmigrate", "migrate", None)
UNREAD = Side(why="no answer in time")
SOURCES = {"runs": RUN, "off": OFF, "held": HELD, "gone": NONE, "unread": UNREAD, "other": at(same=False), "asleep": at("running", "postmigrate", "migrate")}
TARGETS = {"runs": RUN, "off": OFF, "held": HELD, "shell": SHELL, "none": NONE, "unread": UNREAD, "other": at("running", "running", same=False), "runs-held": at("running", "running", "migrate"),
           "paused": at("running", "paused"), "nobody-knows": at("running", "running", same=None)}


@pytest.mark.parametrize("online", [True, False])
@pytest.mark.parametrize("delete", [True, False])
def test_every_combination(online, delete):
    """All of them, by the rules that matter: "moved" only for one, no command that could delete the last or the newer copy."""
    for sn, s in SOURCES.items():
        for tn, t in TARGETS.items():
            state, text, commands = verdict(HERE, TO, s, t, online=online, delete=delete, ended=True)
            case = (sn, tn, online, delete, state, text, commands)
            arrived = tn == ("runs" if online else "off")
            assert (state == "moved") is (arrived and sn == ("gone" if delete else "held")), case
            assert (state == "not_deleted") is (arrived and sn == "held" and delete), case
            assert (state == "both") is (sn == "runs" and tn in ("runs", "runs-held", "paused", "nobody-knows")), case
            assert ("BOTH COPIES RUN" == text[:15]) is (state == "both") and ("Moved" in text) is (state in ("moved", "not_deleted")), case
            if "unread" in (sn, tn):
                assert state == "unknown" and not commands, case
            for c in commands:
                if any("destroy" in x for x in c["lines"]):
                    if c["cluster"] == "lab2":  # it never ran, it is not somebody else's, and the original is there
                        assert state == "leftover" and tn in ("shell", "held") and sn in ("runs", "off", "held", "asleep"), case
                        assert not (online and tn == "held" and sn != "runs"), case
                    else:
                        assert state == "not_deleted", case
                elif c["cluster"] == "acme-lab":  # the original can be started again only when nothing on the target ran
                    assert sn == "held" and state in ("original", "leftover"), case
            assert verdict(HERE, TO, s, t, online=online, delete=delete, ended=False)[0] in ("unknown", "both"), case
            assert not verdict(HERE, TO, s, t, online=online, delete=delete, ended=False)[2], case


@pytest.mark.parametrize("s,t,state,lines", [
    (HELD, NONE, "original", [["qm unlock 200"]]), (RUN, NONE, "original", []), (HELD, SHELL, "leftover", [["qm unlock 200", "qm stop 200", "qm destroy 200 --purge"], ["qm unlock 200"]]),
    (HELD, HELD, "unclear", []), (HELD, TARGETS["runs-held"], "unclear", [["qm unlock 200"]]), (NONE, NONE, "unclear", []), (NONE, SHELL, "unclear", []), (HELD, OFF, "unclear", []),
    (HELD, TARGETS["nobody-knows"], "unclear", [])])
def test_some_of_them(s, t, state, lines):
    got = verdict(HERE, TO, s, t, online=True, delete=False, ended=True)
    assert (got[0], [c["lines"] for c in got[2]]) == (state, lines)


# ---- a restart, and the chip of a kept original ----

def test_after_a_restart_nothing_says_that_it_moved(lab):
    lab.src.data[POST] = UPID
    lab.src.data[f"/nodes/node1/tasks/{UPID}/status"] = {"status": "running"}
    tc = lab.open()
    r = tc.post(MOVE, json=BODY)
    tc.__exit__(None, None, None)
    job = lab.open().get(f"/api/v1/clusters/acme-lab/jobs/{r.json()['job']}").json()["data"]
    assert job["status"] == "interrupted" and job["source"]["outcome"] is None
    assert all("VM 200 on lab-a in lab2" in s["detail"] and "VM 200 on node1 in acme-lab" in s["detail"] for s in job["chains"][0]["steps"][1:])


def test_the_kept_original(lab):
    tc = lab.open()
    assert tc.get(MOVED).json() == {"data": None}
    ends(lab, KEPT, RUNS)
    job_of(tc, tc.post(MOVE, json=BODY))
    viewer = lab.open("viewer")
    got = viewer.get(MOVED).json()["data"]
    assert got == {"node": "node1", "vmid": 200, "uid": UID, "to": {"cluster": "lab2", "name": "lab2", "node": "lab-a", "vmid": 200}, "time": got["time"], "user": got["user"], "there": True,
                   "remove": ["qm unlock 200", "qm destroy 200 --purge"]}
    put(lab.dst, THERE, "lab-a", None)  # it was deleted there: the original may be the last copy
    got = viewer.get(MOVED).json()["data"]
    assert (got["there"], got["remove"]) == (False, None)
    lab.dst.data["/cluster/resources"] = Fail(error=httpx.ConnectError)
    got = viewer.get(MOVED).json()["data"]
    assert (got["there"], got["remove"]) == (None, None)
    put(lab.src, VM, "node1", KEPT, {**CONFIG, "meta": "uid=" + "z" * 20})  # another VM with this number
    assert viewer.get(MOVED).json() == {"data": None}
    put(lab.src, VM, "node1", RUNS)
    assert viewer.get(MOVED).json() == {"data": None}
    put(lab.src, VM, "node1", None)
    assert viewer.get(MOVED).json() == {"data": None}


def test_an_original_is_known_by_its_config_as_the_move_left_it(lab):
    tc = lab.open()
    ends(lab, KEPT, RUNS)
    job_of(tc, tc.post(MOVE, json=BODY))
    assert tc.get(MOVED).json()["data"]["there"]
    put(lab.src, VM, "node1", KEPT, {**CONFIG, "digest": "b" * 40})  # it came back by another way, and an ordinary migration locks it
    assert tc.get(MOVED).json() == {"data": None}
    put(lab.src, VM, "node1", KEPT)
    file = lab.tmp / "state" / "moves-acme-lab.json"
    assert f'"{DIGEST}"' in file.read_text()
    assert tc.get(MOVED).json()["data"]
    lab.src.data[f"{VM}/status/current"] = Fail(403)
    assert tc.get(MOVED).json() == {"data": None}


def test_a_record_without_a_digest_answers_nothing(lab):
    from app.state import StateStore
    row = {"node": "node1", "vmid": 200, "uid": UID, "to": {"cluster": "lab2", "name": "lab2", "node": "lab-a", "vmid": 200}, "time": 1, "user": "x"}
    put(lab.src, VM, "node1", KEPT)
    put(lab.dst, THERE, "lab-a", RUNS)
    for digest, known in ((None, False), (DIGEST, True)):
        StateStore(str(lab.tmp / "state"), wall=lambda: 0).save_moves("acme-lab", [{**row, **({"digest": digest} if digest else {})}])
        assert bool(lab.open().get(MOVED).json()["data"]) is known


def test_the_newest_200_records(lab):
    from app.state import StateStore
    store = StateStore(str(lab.tmp / "state"), wall=lambda: 0)
    store.save_moves("acme-lab", [{"vmid": i} for i in range(250)])
    assert [r["vmid"] for r in store.moves("acme-lab")] == list(range(50, 250))
