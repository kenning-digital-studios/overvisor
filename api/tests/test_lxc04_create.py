# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 4: POST /cts/plan and POST /cts: what is sent, where to, what is refused, and the job after it."""
from dataclasses import replace

import httpx
import pytest

from tests import apidoc
from tests.conftest import WRITE_HEADERS as H
from tests.lxc04 import CTS, DEBIAN, KEY, body, job_of, step_states, writes
from tests.test_lxc02_actions import audit_lines, refused

NET = {"name": "eth0", "bridge": "vmbr0", "ip": "10.20.0.90/24", "gw": "10.20.0.1", "tag": 30, "firewall": True}
FULL = {"vmid": 330, "net0": NET, "nameserver": ["10.20.0.60", "10.20.0.61"], "searchdomain": ["acme.example"], "nesting": True, "onboot": True,
        "tags": ["prod", "web"]}
SENT = {"vmid": "330", "hostname": "board1", "ostemplate": DEBIAN, "rootfs": "san-vm:8", "cores": "2", "memory": "1024", "swap": "512", "unprivileged": "1",
        "start": "0", "net0": "name=eth0,bridge=vmbr0,ip=10.20.0.90/24,gw=10.20.0.1,tag=30,firewall=1,type=veth", "nameserver": "10.20.0.60 10.20.0.61",
        "searchdomain": "acme.example", "ssh-public-keys": KEY, "features": "nesting=1", "onboot": "1", "tags": "prod;web"}


@pytest.fixture
def admin(make):
    return make(role="admin")


def create(admin, **more):
    return admin.post(CTS, json=body(**more), headers=H)


# ---- what is sent ----

def test_the_whole_body_becomes_one_call(admin, upstream, audit_dir):
    r = create(admin, **FULL)
    job = job_of(admin, r)
    assert writes(upstream) == [("POST", "/nodes/node2/lxc", SENT)]
    assert apidoc.check_call("POST", "/nodes/node2/lxc", {k.replace("net0", "net[n]"): v for k, v in SENT.items()}) == []
    assert r.json()["upid"].split(":")[5] == "vzcreate" and (r.json()["node"], r.json()["vmid"]) == ("node2", 330)
    assert set(r.json()) == {"upid", "node", "vmid", "job", "placement", "warnings"} and r.json()["warnings"] == []
    assert job["status"] == "ok" and step_states(job) == {"create": "ok", "check": "ok"} and job["kind"] == "create-container"
    assert job["chains"][0]["steps"][0]["upid"] == r.json()["upid"]
    attempt, result = audit_lines(audit_dir)
    assert (attempt["phase"], attempt["route"], attempt["target"]) == ("attempt", CTS, {"node": "node2", "vmid": 330, "name": "board1"})
    assert attempt["params"]["sign_in"] == "password: not set" and attempt["params"]["sshkeys"] == [KEY]
    assert result["result"]["upid"] == r.json()["upid"] and result["target"]["job"] == r.json()["job"]


def test_the_smallest_body_sends_nothing_that_was_not_asked_for(admin, upstream):
    job_of(admin, create(admin, sshkeys=None))
    (_, _, params), = writes(upstream)
    assert params == {k: SENT[k] for k in ("hostname", "ostemplate", "rootfs", "cores", "memory", "swap", "unprivileged", "start")} | {"vmid": params["vmid"]}


def test_two_keys_are_two_lines(admin, upstream):
    other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgEA sam@acme.example"
    job_of(admin, create(admin, sshkeys=[KEY, other]))
    assert writes(upstream)[0][2]["ssh-public-keys"] == f"{KEY}\n{other}"


def test_a_pool_that_exists_is_sent(admin, upstream):
    upstream.cluster.pools = [{"poolid": "web"}]
    job_of(admin, create(admin, pool="web"))
    assert writes(upstream)[0][2]["pool"] == "web"


def test_the_plan_is_what_the_create_sends_and_sends_nothing(admin, upstream, audit_dir):
    r = admin.post(f"{CTS}/plan", json=body(**FULL, ha=True, start=True), headers=H)
    assert r.status_code == 200, r.text
    plan = r.json()["data"]
    assert upstream.writes == [] and list(audit_dir.iterdir()) == []
    assert plan["steps"] == ["create", "check", "ha", "start"] and plan["sign_in"] == {"keys": 1, "password": False}
    assert plan["call"] == {"method": "POST", "path": "/nodes/node2/lxc", "params": plan["params"]}
    as_sent = {k: str(int(v)) if isinstance(v, bool) else str(v) for k, v in plan["params"].items()}
    job_of(admin, create(admin, **FULL))
    assert writes(upstream)[0] == ("POST", plan["call"]["path"], as_sent)


@pytest.mark.parametrize("more,warning", [
    ({"sshkeys": None}, "nobody can sign in"), ({"memory": 120 * 1024}, "more than node2's free memory"),
    ({"ha": True, "rootfs": {"storage": "local-lvm", "size_gb": 4}}, "local-lvm is not shared")])
def test_the_plans_warnings(admin, more, warning):
    text, = admin.post(f"{CTS}/plan", json=body(**more), headers=H).json()["data"]["warnings"]
    assert warning in text


# ---- where to ----

def test_automatic_placement_and_the_next_free_id(admin, upstream):
    r = create(admin, node="auto", net0=NET)
    vm = admin.post("/api/v1/vms/plan", headers=H, json={
        "node": "auto", "name": "same1", "ostype": "l26", "cores": 2, "sockets": 1, "cpu": "host", "memory": 1024, "nets": [], "bios": "seabios", "machine": "q35",
        "disks": [{"bus": "scsi", "storage": "san-vm", "size_gb": 8}], "scsihw": "virtio-scsi-single", "agent": True, "start_after": False, "as_template": False})
    assert vm.status_code == 200, vm.text
    assert (r.json()["node"], r.json()["placement"]["auto"]) == (vm.json()["data"]["node"], True) and r.json()["vmid"] == 100
    assert writes(upstream)[0][1] == f"/nodes/{r.json()['node']}/lxc"


def test_a_template_on_one_node_only_decides_the_node(admin, upstream):
    def on_node3(path, params):
        if path.endswith("/storage/local/content") and "/node3/" not in path and params.get("content") == "vztmpl":
            return 200, {"data": []}
    upstream.override = on_node3
    plan = admin.post(f"{CTS}/plan", json=body(node="auto"), headers=H).json()["data"]
    assert plan["node"] == "node3" and "local of node3 only" in plan["placement"]["why"]
    out = refused(create(admin, node="node2"), 400, "no_node")
    assert "local of node3 only" in out["detail"] and writes(upstream) == []


def test_the_template_must_be_there_now(admin, upstream):
    """The list is read for each request: a cached one would still have it."""
    assert admin.get("/api/v1/nodes/node2/storage/local/content?content=vztmpl").status_code == 200
    upstream.cluster.content["local"] = [r for r in upstream.cluster.content["local"] if r["volid"] != DEBIAN]
    assert "is not on local of any online node" in refused(create(admin), 400, "bad_request")["detail"]
    assert writes(upstream) == []


def test_a_template_on_a_shared_storage_is_looked_for_too(admin, upstream):
    volid = DEBIAN.replace("local:", "files-smb:")
    for r in upstream.cluster.resources:
        if r.get("storage") == "files-smb":
            r["content"] = "images,vztmpl"
    assert "is not on files-smb on node2" in refused(create(admin, ostemplate=volid), 400, "bad_request")["detail"]
    upstream.cluster.content["files-smb"] = [{"volid": volid, "content": "vztmpl"}]
    job_of(admin, create(admin, ostemplate=volid))
    assert writes(upstream)[0][2]["ostemplate"] == volid


@pytest.mark.parametrize("more,status,code", [
    ({"vmid": 218}, 409, "vmid_taken"), ({"vmid": 311}, 409, "vmid_taken"), ({"hostname": "shop1"}, 409, "name_taken"), ({"hostname": "WIKI1"}, 409, "name_taken"),
    ({"pool": "nope"}, 400, "bad_request"), ({"node": "node9"}, 400, "bad_request"), ({"rootfs": {"storage": "files-smb", "size_gb": 8}}, 400, "no_node"),
    ({"rootfs": {"storage": "local", "size_gb": 8}}, 400, "no_node"), ({"ostemplate": DEBIAN.replace("local:", "san-vm:")}, 400, "bad_request"),
    ({"net0": {**NET, "bridge": "vmbr77"}}, 400, "no_node"), ({"memory": 512 * 1024}, 400, "no_node")])
def test_what_the_cluster_does_not_allow(admin, upstream, more, status, code):
    for path in (CTS, f"{CTS}/plan"):
        refused(admin.post(path, json=body(**more), headers=H), status, code)
    assert writes(upstream) == []


# ---- the body ----

@pytest.mark.parametrize("more", [
    # Proxmox would take the first group from our token (7a)
    {"unprivileged": True}, {"unprivileged": False}, {"entrypoint": "/bin/sh"}, {"env": "A=b"}, {"ostype": "unmanaged"}, {"cmode": "shell"}, {"lock": "backup"},
    {"debug": True}, {"arch": "arm64"}, {"template": True}, {"force": True}, {"bwlimit": 0}, {"restore": True}, {"unique": True}, {"features": "keyctl=1"},
    {"hookscript": "local:snippets/x.sh"}, {"dev0": "/dev/kvm"}, {"mp0": "/etc,mp=/etc"}, {"storage": "san-vm"}, {"ha-managed": True}, {"description": "x"},
    {"console": False}, {"tty": 1}, {"timezone": "host"}, {"cpulimit": 1}, {"cpuunits": 1}, {"protection": True}, {"startup": "order=1"}, {"net1": NET},
    {"rootfs": {"storage": "san-vm", "size_gb": 8, "quota": True}}, {"rootfs": {"storage": "san-vm", "size_gb": 8, "acl": True}}, {"rootfs": "san-vm:8"},
    {"rootfs": {"storage": "san-vm", "size_gb": 0}}, {"rootfs": {"storage": "san-vm,quota=1", "size_gb": 8}}, {"rootfs": {"storage": "/etc", "size_gb": 8}},
    {"ostemplate": "backup-a:backup/ct/312/2026-10-04T20:01:49Z"}, {"ostemplate": "local:iso/debian-13.2.0-amd64-netinst.iso"}, {"ostemplate": "/etc/passwd"},
    {"ostemplate": "https://images.acme.example/x.tar.zst"}, {"ostemplate": "local:vztmpl/../x.tar.zst"}, {"ostemplate": "local:vztmpl/x.tar"}, {"ostemplate": "-"},
    {"hostname": "a.b"}, {"hostname": "-a"}, {"hostname": "a,b"}, {"cores": 0}, {"cores": "2"}, {"memory": 8}, {"swap": -1}, {"vmid": 99}, {"nesting": 1},
    {"net0": {**NET, "bridge": "vmbr0,type=phys"}}, {"net0": {**NET, "type": "phys"}}, {"net0": {**NET, "ip": "10.20.0.90"}}, {"net0": {"name": "eth0"}},
    {"nameserver": []}, {"nameserver": ["ns1"]}, {"searchdomain": ["a b"]}, {"sshkeys": ["not a key"]}, {"sshkeys": [KEY, KEY]}, {"sshkeys": [f"{KEY}\n{KEY}"]},
    {"tags": ["a;b"]}, {"tags": ["tier-9"]}, {"pool": "a/b"}, {"node": "node2/qemu"}, {"ha": {"state": "started"}}, {"start": "yes"}])
def test_a_body_that_is_refused_before_anything_happens(admin, upstream, audit_dir, more):
    for path in (CTS, f"{CTS}/plan"):
        refused(admin.post(path, json=body(**more), headers=H), 400, "bad_request")
    assert upstream.calls == [] and list(audit_dir.iterdir()) == []


@pytest.mark.parametrize("path", ["", "/plan"])
def test_the_gate_comes_first(make, upstream, path):
    refused(make(role="viewer").post(CTS + path, json={"x": 1}, headers=H), 403, "forbidden")
    refused(make(role="admin").post(CTS + path, json={"x": 1}), 403, "csrf")
    assert upstream.calls == []


def test_without_an_audit_line_nothing_is_sent(admin, upstream, monkeypatch):
    from app.audit import AuditError, Auditor

    def full(*_):
        raise AuditError("disk full")
    monkeypatch.setattr(Auditor, "_write", full)
    assert create(admin).status_code == 500 and upstream.writes == []


# ---- the job ----

def test_ha_and_the_start_are_steps_after_the_check(admin, upstream, audit_dir):
    job = job_of(admin, create(admin, vmid=330, ha=True, start=True))
    assert step_states(job) == dict.fromkeys(("create", "check", "ha", "start"), "ok"), job
    assert [c[:2] for c in writes(upstream)] == [("POST", "/nodes/node2/lxc"), ("POST", "/cluster/ha/resources")]
    assert writes(upstream)[1][2] == {"sid": "ct:330", "state": "started"}
    start = job["chains"][0]["steps"][3]
    assert start["upid"].split(":")[5] == "vzstart" and start["detail"] == "HA placed it on node2"
    ha = [x for x in audit_lines(audit_dir) if x["route"] == f"{CTS}#ha"]
    assert [x["phase"] for x in ha] == ["attempt", "result"] and ha[0]["target"] == {"node": "node2", "vmid": 330, "job": job["id"]}
    # the config was read between the create and the HA call
    seen = [(r.method, r.url.path.removeprefix("/api2/json")) for r in upstream.calls]
    assert seen.index(("POST", "/nodes/node2/lxc")) < seen.index(("GET", "/nodes/node2/lxc/330/config")) < seen.index(("POST", "/cluster/ha/resources"))


def test_ha_without_a_start_asks_for_stopped(admin, upstream):
    job = job_of(admin, create(admin, vmid=330, ha=True))
    assert step_states(job) == {"create": "ok", "check": "ok", "ha": "ok"}
    assert writes(upstream)[1][2] == {"sid": "ct:330", "state": "stopped"}


def test_a_start_without_ha_is_the_power_route(admin, upstream, audit_dir):
    job = job_of(admin, create(admin, vmid=330, start=True))
    assert step_states(job) == {"create": "ok", "check": "ok", "start": "ok"}
    assert writes(upstream)[1] == ("POST", "/nodes/node2/lxc/330/status/start", {})
    assert [x["phase"] for x in audit_lines(audit_dir) if x["route"] == f"{CTS}#start"] == ["attempt", "result"]


@pytest.mark.parametrize("made,word", [
    ({"unprivileged": 0}, "privileged"), ({"features": "nesting=1,keyctl=1"}, "keyctl"), ({"hookscript": "local:snippets/x.sh"}, "hook script"),
    ({"mp0": "/etc,mp=/etc"}, "directory /etc"), ({"dev0": "/dev/kvm"}, "/dev/kvm"), ({"lxc": [["lxc.apparmor.profile", "unconfined"]]}, "lxc.apparmor.profile")])
def test_the_job_stops_when_overvisor_would_not_manage_what_was_made(admin, upstream, made, word):
    upstream.cluster.ct_made_with = made
    job = job_of(admin, create(admin, ha=True, start=True))
    assert job["status"] == "failed" and step_states(job) == {"create": "ok", "check": "failed", "ha": "skipped", "start": "skipped"}
    assert word in job["chains"][0]["steps"][1]["detail"] and "does not manage" in job["chains"][0]["steps"][1]["detail"]
    assert len(writes(upstream)) == 1


def test_the_job_stops_when_the_config_cannot_be_read(admin, upstream):
    upstream.override = lambda path, params: (500, {"data": None}) if path == "/nodes/node2/lxc/330/config" else None
    job = job_of(admin, create(admin, vmid=330, start=True))
    assert step_states(job) == {"create": "ok", "check": "failed", "start": "skipped"} and len(writes(upstream)) == 1


def test_a_failed_create_ends_the_job(admin, upstream):
    upstream.cluster.fail_types = {"vzcreate"}
    job = job_of(admin, create(admin, start=True))
    assert step_states(job) == {"create": "failed", "check": "skipped", "start": "skipped"}
    assert job["chains"][0]["steps"][0]["detail"] == "The storage does not have enough free space. Its task log says why"


def test_a_create_with_warnings_goes_on(admin, upstream):
    upstream.cluster.exitstatus = "WARNINGS: 2"
    job = job_of(admin, create(admin))
    assert job["status"] == "warnings" and step_states(job) == {"create": "warnings", "check": "ok"}
    assert job["chains"][0]["steps"][0]["detail"].startswith("WARNINGS: 2.")


def test_a_question_that_nobody_can_answer_fails_the_step(admin, upstream):
    """HA would move a running container by this start: the job does not accept that for the person."""
    from app.lxc import restart_required
    ctx = admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.kit.ctx

    async def asks(*_a, **_k):
        raise restart_required("This can make HA move assets1")
    ctx.ha_moves.check = asks
    job = job_of(admin, create(admin, ha=True, start=True))
    ha = job["chains"][0]["steps"][2]
    assert step_states(job) == {"create": "ok", "check": "ok", "ha": "failed", "start": "skipped"}
    assert ha["detail"] == "This can make HA move assets1. Do it on its page, where that can be accepted" and len(writes(upstream)) == 1


@pytest.mark.parametrize("message,status,code,detail", [
    ("CT 330 already exists on node 'node4'", 409, "vmid_taken", "VM ID 330 is already in use"),
    ("lvcreate error: insufficient free space (12 extents)", 502, "pve_refused", "The storage does not have enough free space"),
    ("can't lock file '/run/lock/x' - got timeout", 502, "pve_refused", "Another task keeps Proxmox busy: try again in a moment"),
    ("strange things happened", 502, "pve_refused", "Proxmox refused to create the container")])
def test_a_refused_create_has_our_words_and_no_job(admin, upstream, message, status, code, detail):
    real = upstream.cluster.write
    upstream.cluster.write = lambda m, path, params: (500, {"data": None, "message": message + "\n"}) if path == "/nodes/node2/lxc" else real(m, path, params)
    out = refused(create(admin, vmid=330), status, code)
    assert out["detail"] == detail + (" (container 330 on node2)" if status == 502 else "") and admin.get("/api/v1/jobs").json()["data"] == []


# ---- what was asked for, when Proxmox refuses or does not answer ----

@pytest.mark.parametrize("node", ["auto", "node2"])
@pytest.mark.parametrize("how,status", [("no answer", 504), ("refused", 502)])
def test_the_audit_log_says_which_container_was_asked_for(admin, upstream, audit_dir, node, how, status):
    """The call may have made a container, or left a part of one. Which ID, and on which node, is known here and said nowhere."""
    def hook(request):
        if request.method == "POST":
            if how == "refused":
                return httpx.Response(500, json={"data": None, "message": "odd words\n"})
            raise httpx.ReadTimeout("timed out", request=request)
    upstream.hook = hook
    assert create(admin, node=node).status_code == status
    (_, path, params), = writes(upstream)
    target = audit_lines(audit_dir)[-1]["target"]
    assert (target["node"], target["vmid"]) == (path.split("/")[2], int(params["vmid"]))


@pytest.mark.parametrize("node", ["auto", "node2"])
@pytest.mark.parametrize("how,status,code", [("timeout", 504, "write_uncertain"), (500, 502, "pve_refused"), (403, 502, "pve_unauthorized"), ("no task", 502, "pve_refused")])
def test_the_answer_names_the_container_that_was_asked_for(admin, upstream, audit_dir, node, how, status, code):
    def hook(request):
        if request.method == "POST":
            if how == "timeout":
                raise httpx.ReadTimeout("timed out", request=request)
            return httpx.Response(200, json={"data": None}) if how == "no task" else httpx.Response(how, json={"data": None, "message": "odd words\n"})
    upstream.hook = hook
    out = refused(create(admin, node=node), status, code)
    (_, path, params), = writes(upstream)
    assert f"container {params['vmid']} on {path.split('/')[2]}" in out["detail"] and "odd words" not in out["detail"]
    target = audit_lines(audit_dir)[-1]["target"]
    assert target == {"node": path.split("/")[2], "vmid": int(params["vmid"]), "name": "board1"} and admin.get("/api/v1/jobs").json()["data"] == []


def test_another_write_without_an_answer_says_what_it_said(admin, upstream):
    def hook(request):
        if request.method == "POST":
            raise httpx.ReadTimeout("timed out", request=request)
    upstream.hook = hook
    r = admin.post(f"{CTS}/node1/313/power", json={"action": "start"}, headers=H)
    assert (r.status_code, r.json()) == (504, {"error": "write_uncertain", "detail": "The request reached Proxmox but no answer came back. It was not sent again: "
                                                                                     "check the task list before retrying."})


# ---- the caches ----

@pytest.mark.parametrize("end", ["OK", "unable to create CT 330"])
def test_the_caches_are_dropped_when_the_create_task_has_ended(admin, upstream, end):
    """What was read while the task ran is old when it ends. The clock stands still, so nothing expires by itself."""
    real, running, there = upstream.cluster.read, [True], [False]

    def read(path, params):
        if "vzcreate" in path and path.endswith("/status"):
            return 200, {"data": {"status": "running"} if running else {"status": "stopped", "exitstatus": end}}
        answer = real(path, params)
        if path == "/cluster/resources" and not there[0]:
            return 200, {"data": [r for r in answer[1]["data"] if r.get("vmid") != 330]}
        return answer
    upstream.cluster.read = read

    def guests():
        return {r.get("vmid") for r in admin.get("/api/v1/cluster/resources").json()["data"]}
    r = create(admin, vmid=330)
    assert 330 not in guests()  # cached from here on
    there[0] = True
    assert 330 not in guests() and admin.get(f"/api/v1/jobs/{r.json()['job']}").json()["data"]["status"] == "running"
    running.clear()
    assert step_states(job_of(admin, r))["create"] == ("ok" if end == "OK" else "failed")
    assert 330 in guests()


# ---- the job stops, and the keys ----

@pytest.mark.parametrize("config", [None, {}, {"hostname": "board1"}])
def test_the_job_stops_when_the_config_that_is_read_back_is_empty(admin, upstream, config):
    upstream.override = lambda path, params: (200, {"data": config}) if path == "/nodes/node2/lxc/330/config" else None
    job = job_of(admin, create(admin, vmid=330, ha=True, start=True))
    assert step_states(job) == {"create": "ok", "check": "failed", "ha": "skipped", "start": "skipped"} and len(writes(upstream)) == 1


def test_the_job_stops_for_a_reason_that_only_the_pending_config_has(admin, upstream):
    def pending(path, params):
        if path == "/nodes/node2/lxc/330/config" and "current" not in params:
            return 200, {"data": {**upstream.cluster.containers[330]["config"], "hookscript": "local:snippets/x.sh"}}
    upstream.override = pending
    job = job_of(admin, create(admin, vmid=330, start=True))
    assert step_states(job) == {"create": "ok", "check": "failed", "start": "skipped"} and len(writes(upstream)) == 1


def test_a_container_that_is_gone_when_it_is_checked(admin, upstream):
    def gone(path, params):
        if path == "/nodes/node2/lxc/330/config":
            return 500, {"data": None, "message": "Configuration file 'nodes/node2/lxc/330.conf' does not exist\n"}
    upstream.override = gone
    job = job_of(admin, create(admin, vmid=330, ha=True, start=True))
    assert step_states(job) == {"create": "ok", "check": "failed", "ha": "skipped", "start": "skipped"} and len(writes(upstream)) == 1
    assert "could not be read" in job["chains"][0]["steps"][1]["detail"]


def test_a_create_task_that_does_not_end_stops_the_job(make, settings, upstream):
    real = upstream.cluster.read
    upstream.cluster.read = lambda path, params: (
        (200, {"data": {"status": "running"}}) if "vzcreate" in path and path.endswith("/status") else real(path, params))
    admin = make(role="admin", with_settings=replace(settings, job_task_timeout=0.05))
    job = job_of(admin, create(admin, ha=True, start=True))
    assert step_states(job) == {"create": "failed", "check": "skipped", "ha": "skipped", "start": "skipped"} and len(writes(upstream)) == 1
    assert "left alone" in job["chains"][0]["steps"][0]["detail"]


def test_the_keys_together_fit_in_one_value(admin, upstream):
    blob = (11).to_bytes(4, "big") + b"ssh-ed25519"
    import base64
    keys = [f"ssh-ed25519 {base64.b64encode(blob + bytes([n]) * 1500).decode()}" for n in range(6)]
    for path in (CTS, f"{CTS}/plan"):
        out = refused(admin.post(path, json=body(sshkeys=keys), headers=H), 400, "bad_request")
        assert out["detail"][0]["field"] == "sshkeys"
    assert upstream.calls == []
