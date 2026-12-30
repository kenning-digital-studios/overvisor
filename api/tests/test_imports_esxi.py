# SPDX-License-Identifier: AGPL-3.0-or-later
"""VMs of an ESXi host (app/imports.py): one by one, and several in one job that can be stopped. With attacks on both."""
import json
import re

import httpx
import pytest

from tests.conftest import WRITE_HEADERS as H
from tests.importlab import ESX, GIB, LOCAL, Lab, real_esxi
from tests.test_cluster_roles import HOME_ADMIN, LAB_ADMIN, UNKNOWN
from tests.test_cluster_roles import two  # noqa: F401  the fixture
from tests.test_imports_write import NEVER, ONE, body_for, known_to_proxmox, plan, send
from tests.test_prov import audit_lines, wait_job, writes_sent

BATCH = "/api/v1/imports/batch"
NAMES = ("shop web", "wiki", "mail")


def vmx(name):
    return f"{ESX}{name}/{name}.vmx"


WEB, WIKI, MAIL = map(vmx, NAMES)


@pytest.fixture
def lab(upstream):
    upstream.override = lab = Lab()
    for n in NAMES:
        lab.things[vmx(n)] = (0, real_esxi(n))
    return lab


@pytest.fixture
def admin(make, lab):
    return make(role="admin")


@pytest.fixture
def gate(upstream):
    """Tasks do not end until the test says so."""
    upstream.cluster.polls_until_done = 10**9
    return lambda: setattr(upstream.cluster, "polls_until_done", 1)


def look(c, volume):
    return c.get(f"/api/v1/nodes/node2/storage/{volume.split(':')[0]}/import", params={"volume": volume}).json()["data"]


def bodies(c, *volumes, **changes):
    return [body_for(c, v, **changes) for v in volumes or (WEB, WIKI, MAIL)]


def batch(c, items, status=202):
    r = c.post(BATCH, json={"items": items}, headers=H)
    assert r.status_code == status, r.text
    return r.json()


def stop(c, job, status=200):
    r = c.post(f"/api/v1/imports/{job}/stop", headers=H)
    assert r.status_code == status, r.text
    return r.json()


def states(job):
    return [x["status"] for x in job["chains"]]


def details(job):
    return [x["steps"][0]["detail"] for x in job["chains"]]


def wait_writes(c, upstream, n):
    for _ in range(400):
        if len(writes_sent(upstream)) >= n:
            return
        c.get("/api/v1/jobs")
    raise AssertionError(f"only {len(writes_sent(upstream))} calls")


# ---- what is shown ----

def test_the_answer_of_a_real_host(admin):
    d = look(admin, WEB)
    assert (d["kind"], d["needs_working"], d["working"], d["size"]) == ("esxi", False, [], None)
    assert d["vm"] == {"name": "shop-web", "ostype": "l26", "cores": 1, "sockets": 2, "memory": 512, "bios": "ovmf", "scsihw": "pvscsi"}
    assert d["disks"] == [{"key": "scsi0", "file": "shop web.vmdk", "size": 3 * GIB}]
    assert [p["code"] for p in d["problems"]] == ["efi_state_lost"] and "uuid" not in json.dumps(d)


def test_neither_sockets_nor_cores(admin, lab):
    del lab.things[WEB][1]["create-args"]["sockets"]
    d = look(admin, WEB)
    assert (d["vm"]["cores"], d["vm"]["sockets"]) == (1, 1) and [p["code"] for p in d["problems"]] == ["efi_state_lost"]


@pytest.mark.parametrize("value, unchecked", [(None, False), (0, False), ("0", False), (1, True), ("1", True), (True, True), ("junk", True)])
def test_the_host_and_its_certificate(admin, lab, value, unchecked):
    if value is not None:
        lab.esxi_cfg["skip-cert-verification"] = value
    d = look(admin, WEB)
    assert d["host"] == {"server": "10.20.0.90", "unchecked_certificate": unchecked} and "importer" not in json.dumps(d)
    assert "host" not in look(admin, ONE)


def test_the_hosts_settings_are_no_change_of_the_vm(admin, lab):
    body = body_for(admin, WEB)
    lab.esxi_cfg.update({"skip-cert-verification": 1, "server": "10.20.0.91\u202e\n" + "x" * 500})
    server = look(admin, WEB)["host"]["server"]
    assert len(server) == 200 and not re.search("[\u202e\n]", server)
    plan(admin, body)


def test_a_vmx_on_another_kind_of_storage(admin, lab, upstream):
    body = body_for(admin, WEB)
    lab.esxi_cfg["type"] = "dir"
    assert plan(admin, body, 404)["error"] == "not_found" and batch(admin, [body], 400)["error"] == "bad_request" and writes_sent(upstream) == []


# ---- one VM ----

def test_the_exact_call(admin, upstream):
    body = body_for(admin, WEB)
    params = {"vmid": 100, "name": "shop-web", "ostype": "l26", "bios": "ovmf", "machine": "q35", "scsihw": "virtio-scsi-single", "cores": 1, "sockets": 2, "cpu": "x86-64-v2-AES",
              "memory": "512", "agent": "enabled=1", "efidisk0": "san-vm:1,efitype=4m,pre-enrolled-keys=0", "net0": "virtio,bridge=vmbr0",
              "scsi0": f"san-vm:0,import-from={ESX}shop web/shop web.vmdk", "boot": "order=scsi0"}
    got = plan(admin, body)
    assert (got["params"], got["bytes"], got["working_bytes"]) == (params, 3 * GIB, 0) and known_to_proxmox(params) == []
    out = send(admin, body)
    assert writes_sent(upstream) == [("POST", "/nodes/node2/qemu", {k: str(v) for k, v in params.items()})]
    assert wait_job(admin, out["job"])["status"] == "ok"


def test_no_working_storage_is_needed_or_taken(admin, lab):
    assert "OVA" in plan(admin, body_for(admin, WEB, working="files-smb"), 400)["detail"]
    lab.images = lab.images[:1]
    plan(admin, body_for(admin, WEB))


def test_a_vm_that_was_started_since(admin, lab, upstream):
    body = body_for(admin, WEB)
    lab.things[WEB][1]["warnings"].append({"type": "guest-is-running"})
    got = send(admin, body, 409)
    assert (got["error"], got["code"]) == ("not_importable", "guest_running") and "Shut it down on ESXi first" in got["detail"] and writes_sent(upstream) == []


@pytest.mark.parametrize("answer", [(403, {"message": "Permission check failed"}), (500, {"message": "missing privileges to access esx-lab:x"}),
                                    (400, {"message": "Parameter verification failed.", "errors": {"scsi0": "missing privileges to access esx-lab:x"}})])
def test_the_grant_that_is_missing_is_named(admin, upstream, answer):
    upstream.hook = lambda request: httpx.Response(answer[0], json={"data": None, **answer[1]}) if request.method == "POST" else None
    got = send(admin, body_for(admin, WEB), 502)
    assert got["error"] == "pve_unauthorized" and "Datastore.Allocate on esx-lab" in got["detail"] and "PVE-PRIVILEGES.md" in got["detail"]
    job = wait_job(admin, batch(admin, bodies(admin, WEB, WIKI))["job"])
    assert states(job) == ["failed", "failed"] and all("Datastore.Allocate on esx-lab" in d for d in details(job))


def test_another_refusal_is_not_called_a_missing_grant(admin, upstream):
    upstream.hook = lambda request: httpx.Response(500, json={"data": None, "message": "out of space"}) if request.method == "POST" else None
    assert send(admin, body_for(admin, WEB), 502)["error"] == "pve_refused"


@pytest.mark.parametrize("volid", [
    "esx-two:lab-dc/fast-ds/shop web/shop web.vmdk", LOCAL + "disk.vmdk", "san-vm:vm-214-disk-0", "/etc/shadow", f"{ESX}shop web/../payroll/payroll.vmdk", f"{ESX}shop web/a.vmdk,format=raw",
    f"{ESX}shop web/a\n.vmdk", f"{ESX}shop web//a.vmdk", f"{ESX}shop web/a.vmdk\u202e", f"{ESX}shop web/./a.vmdk", f"{ESX}shop web/a.vmx", "esx-lab:a.vmdk", "ESX-LAB:lab-dc/fast-ds/a.vmdk",
    f"{ESX}{'x' * 1100}.vmdk", ["x"], {"volid": WEB}, None, 5])
def test_a_disk_that_is_not_on_this_host(admin, lab, upstream, volid):
    lab.things[WEB][1]["disks"]["scsi1"] = {"volid": volid, "size": 1}
    d = look(admin, WEB)
    assert [x["key"] for x in d["disks"]] == ["scsi0"] and "disk_unsupported" in [p["code"] for p in d["problems"]]
    send(admin, body_for(admin, WEB))
    assert "scsi1" not in writes_sent(upstream)[0][2]


@pytest.mark.parametrize("path, told", [("lab-dc/fast-ds/payroll/payroll.vmdk", True), ("lab-dc/slow-ds/shop web/data.vmdk", False), ("lab-dc/fast-ds/shop web/sub/data.vmdk", True)])
def test_a_disk_out_of_another_vms_folder_is_told(admin, lab, path, told):
    """The .vmx file names its disks itself, so it can name one of another VM."""
    lab.things[WEB][1]["disks"]["scsi1"] = {"volid": f"esx-lab:{path}", "size": 1}
    d = look(admin, WEB)
    assert len(d["disks"]) == 2 and any("another folder" in p["text"] and "scsi1" in p["text"] for p in d["problems"]) == told


@pytest.mark.parametrize("name", ["a = b;c", "100% done", "a&b#c?d", "Büro (alt)", "it's"])
def test_a_name_with_signs_is_sent_as_it_is(admin, lab, upstream, name):
    v = vmx(name)
    lab.things[v] = (0, real_esxi(name))
    send(admin, body_for(admin, v))
    p = writes_sent(upstream)[0][2]
    assert p["scsi0"] == f"san-vm:0,import-from={ESX}{name}/{name}.vmdk" and not NEVER & set(p)


# ---- several: refused as a whole ----

def test_nobody_but_an_admin(make, lab, upstream, audit_dir):
    viewer = make(role="viewer")
    items = bodies(viewer)
    lab.asked.clear()
    for path, sent in ((BATCH, {"items": items}), (BATCH, {"junk": 1}), ("/api/v1/imports/" + "a" * 16 + "/stop", None)):
        assert viewer.post(path, json=sent, headers=H).json()["error"] == "forbidden"
        assert make(role=None).post(path, json=sent, headers=H).status_code == 401
        assert make(role="admin").post(path, json=sent).json()["error"] == "csrf"
        assert make(role="admin", writes=False).post(path, json=sent, headers=H).json()["error"] == "writes_not_configured"
    assert lab.asked == [] and writes_sent(upstream) == [] and not list(audit_dir.iterdir())


@pytest.mark.parametrize("path", ["/imports/batch", "/imports/" + "a" * 16 + "/stop"])
def test_a_cluster_without_a_role(two, path):  # noqa: F811
    tc = two.open(LAB_ADMIN)
    ways = [tc.post(f"/api/v1/clusters/{cid}{path}", json={}, headers=H) for cid in ("acme-lab", "no-such")]
    assert [(r.status_code, r.json()) for r in ways] == [(404, UNKNOWN)] * 2 and two.upstream.calls == [] and two.lab.calls == []


@pytest.mark.parametrize("sent", [{}, {"items": []}, {"items": None}, {"items": [{}]}, {"items": "x"}, [], {"items": [5]}])
def test_a_request_of_another_form(admin, upstream, sent):
    assert admin.post(BATCH, json=sent, headers=H).status_code == 400 and writes_sent(upstream) == []


def test_unknown_fields_and_too_many(admin, upstream):
    item = body_for(admin, WEB)
    for sent in ({"items": [item], "start": True}, {"items": [{**item, "args": "-S"}]}, {"items": [item] * 21}):
        assert admin.post(BATCH, json=sent, headers=H).status_code == 400
    r = admin.post(BATCH, json={"items": [item, {**item, "cores": 0}]}, headers=H).json()
    assert r["detail"][0]["field"] == "items.1.cores" and writes_sent(upstream) == []


@pytest.mark.parametrize("index, change, error", [
    (1, {"volume": WEB}, "bad_request"), (2, {"name": "SHOP-WEB"}, "bad_request"), (1, {"node": "node1"}, "bad_request"), (2, {"storage": "local", "volume": ONE}, "bad_request"),
    (2, {"seen": "a" * 64}, "import_changed"), (1, {"vmid": 218}, "vmid_taken"), (0, {"target": "nowhere"}, "bad_request"), (2, {"volume": ESX + "busy/busy.vmx"}, "not_importable"),
    (1, {"volume": ESX + "gone/gone.vmx"}, "not_found"), (0, {"volume": ESX + "../x.vmx"}, "not_found"), (1, {"volume": ONE}, "not_found"), (2, {"memory": 4194304}, "no_node"),
    (1, {"pool": "no-such"}, "bad_request"), (2, {"working": "files-smb"}, "bad_request"), (1, {"disks": [{"key": "scsi9"}]}, "bad_request")])
def test_one_that_is_refused_stops_all(admin, upstream, audit_dir, index, change, error):
    items = bodies(admin)
    items[index].update(change)
    r = admin.post(BATCH, json={"items": items}, headers=H)
    got = r.json()
    assert (got["error"], got["index"]) == (error, index) and got["detail"].startswith(items[index]["name"]), got
    assert r.status_code in (400, 404, 409) and writes_sent(upstream) == [] and admin.get("/api/v1/jobs").json()["data"] == []
    assert audit_lines(audit_dir)[-1]["result"]["status"] == r.status_code


@pytest.mark.parametrize("volumes, title", [((WEB,), "Import 1 VM from esx-lab"), ((WEB, WIKI), "Import 2 VMs from esx-lab")])
def test_the_title_counts_the_vms(admin, volumes, title):
    assert wait_job(admin, batch(admin, bodies(admin, *volumes))["job"])["title"] == title


def test_the_space_is_what_proxmox_calls_available(admin, lab, upstream):
    """Not total minus used: a file system keeps some back."""
    lab.images[0].update(total=100 * GIB, used=90 * GIB, avail=2 * GIB)
    assert batch(admin, bodies(admin, WEB, target="san-vm"), 409)["avail"] == 2 * GIB
    lab.images[0].update(avail=3 * GIB)
    batch(admin, bodies(admin, WEB, target="san-vm"))


def test_uefi_with_lsi_has_a_code_of_its_own(admin, lab):
    lab.things[WEB][1]["warnings"].append({"type": "ovmf-with-lsi-unsupported"})
    assert [(p["code"], p["level"]) for p in look(admin, WEB)["problems"]] == [("efi_state_lost", "warn"), ("lsi_uefi", "warn")]


def test_a_batch_of_one_has_an_index_too(admin):
    assert batch(admin, [body_for(admin, WEB, target="nowhere")], 400)["index"] == 0


def test_the_same_vm_id_twice(admin):
    items = bodies(admin)
    items[0]["vmid"] = items[2]["vmid"] = 700
    assert batch(admin, items, 400)["index"] == 2


def test_files_are_not_imported_together(admin, upstream):
    assert "no ESXi host" in batch(admin, [body_for(admin, ONE)], 400)["detail"] and writes_sent(upstream) == []


def test_the_same_mac_in_two_vms(admin, lab, upstream):
    """Each of them alone would be right."""
    for v in (WEB, MAIL):
        lab.things[v][1]["net"]["net0"]["macaddr"] = "00:50:56:01:02:03"
    items = bodies(admin)
    batch_ok = [{**x, "nets": [{**n, "keep_mac": i == 0} for n in x["nets"]]} for i, x in enumerate(items)]
    both = [{**x, "nets": [{**n, "keep_mac": i != 1} for n in x["nets"]]} for i, x in enumerate(items)]
    got = batch(admin, both, 400)
    assert got["index"] == 2 and "net0 of shop-web" in got["detail"] and writes_sent(upstream) == []
    batch(admin, batch_ok)


def test_the_space_for_all_together(admin, lab, upstream):
    """9 GiB in all: each one fits by itself."""
    lab.images[0]["avail"] = 9 * GIB - 1
    items = bodies(admin)
    for x in items:
        plan(admin, x)
    got = batch(admin, items, 409)
    assert (got["error"], got["index"], got["storage"], got["needed"], got["avail"]) == ("no_space", 2, "san-vm", 9 * GIB, 9 * GIB - 1) and writes_sent(upstream) == []
    items[1]["target"] = "files-smb"
    batch(admin, items)


def test_a_host_that_does_not_answer(admin, lab, upstream):
    items = bodies(admin)
    real = lab.__call__

    def override(path, params):
        if path.endswith("/import-metadata"):
            raise httpx.ReadTimeout("timed out")
        return real(path, params)
    upstream.override = override
    assert batch(admin, items, 502)["error"] == "pve_error"
    assert admin.app.state.client._bad_until == {} and writes_sent(upstream) == []


# ---- several: the job ----

def test_one_after_another(admin, upstream, audit_dir):
    items = bodies(admin)
    items[1]["vmid"] = 101
    out = batch(admin, items)
    assert [(v["vmid"], v["name"], v["node"]) for v in out["vms"]] == [(100, "shop-web", "node2"), (101, "wiki", "node2"), (102, "mail", "node2")]
    job = wait_job(admin, out["job"])
    assert (job["kind"], job["title"], job["status"], states(job)) == ("import", "Import 3 VMs from esx-lab", "ok", ["ok"] * 3)
    sent = writes_sent(upstream)
    assert [(p["vmid"], p["name"], p["scsi0"]) for _, _, p in sent] == [
        (str(100 + i), n.replace(" ", "-"), f"san-vm:0,import-from={ESX}{n}/{n}.vmdk") for i, n in enumerate(NAMES)]
    assert not any(NEVER & set(p) for _, _, p in sent)
    lines = audit_lines(audit_dir)
    [asked] = [x for x in lines if x["route"] == BATCH and x["phase"] == "attempt"]
    [done] = [x for x in lines if x["route"] == BATCH and x["phase"] == "result"]
    assert asked["target"]["names"] == ["shop-web", "wiki", "mail"] and (done["target"]["job"], done["target"]["vmids"]) == (out["job"], [100, 101, 102])
    calls = [x for x in lines if x["route"] == BATCH + "#import"]
    assert [(x["phase"], x["target"]["vmid"]) for x in calls] == [(ph, v) for v in (100, 101, 102) for ph in ("attempt", "result")]
    words = {r["action"] for r in admin.get("/api/v1/activity").json()["data"] if r["source"] == "overvisor"}
    assert words == {"import VMs", "import VM"}


def test_the_next_begins_when_the_one_before_has_ended(admin, upstream, gate):
    out = batch(admin, bodies(admin))
    wait_writes(admin, upstream, 1)
    for _ in range(20):
        job = admin.get(f"/api/v1/jobs/{out['job']}").json()["data"]
    assert states(job) == ["running", "pending", "pending"] and len(writes_sent(upstream)) == 1
    gate()
    assert wait_job(admin, out["job"])["status"] == "ok" and len(writes_sent(upstream)) == 3


def test_vm_ids_skip_what_is_taken_or_kept(admin, upstream, gate):
    """101 is taken by a VM that the read token does not see; 100 and 102 are kept for the job that runs."""
    upstream.cluster.taken.add(101)
    first = batch(admin, bodies(admin, WEB, WIKI))
    assert [v["vmid"] for v in first["vms"]] == [100, 102]
    lone = body_for(admin, MAIL)
    assert plan(admin, lone)["vmid"] == 103
    assert batch(admin, [lone])["vms"][0]["vmid"] == 103
    gate()


@pytest.mark.parametrize("change, detail", [("starts", "Shut it down on ESXi first"), ("disk", "is not what it was"), ("gone", "no such file or VM"), ("id", "101 is already in use"),
                                            ("space", "free some space"), ("name", "already exists")])
def test_what_changes_while_the_first_one_runs(admin, lab, upstream, gate, change, detail):
    """Each is looked at again just before it: the second is refused, the third is imported."""
    out = batch(admin, bodies(admin))
    wait_writes(admin, upstream, 1)
    if change == "starts":
        lab.things[WIKI][1]["warnings"].append({"type": "guest-is-running"})
    elif change == "disk":
        lab.things[WIKI][1]["disks"]["scsi0"]["volid"] = MAIL.replace(".vmx", ".vmdk")
    elif change == "gone":
        del lab.things[WIKI]
    elif change == "id":
        upstream.cluster.taken.add(101)
    elif change == "name":
        upstream.cluster.resources = [*upstream.cluster.resources, {"type": "qemu", "vmid": 990, "node": "node1", "name": "Wiki", "status": "running"}]
    else:
        lab.images[0]["avail"] = GIB
    gate()
    job = wait_job(admin, out["job"])
    assert states(job) == (["ok", "failed", "failed"] if change == "space" else ["ok", "failed", "ok"]) and detail in details(job)[1], details(job)
    assert [p["vmid"] for _, _, p in writes_sent(upstream)] == (["100"] if change == "space" else ["100", "102"])


def test_a_task_that_fails_does_not_stop_the_next(admin, upstream):
    upstream.cluster.fail_types = {"qmcreate"}
    job = wait_job(admin, batch(admin, bodies(admin))["job"])
    assert states(job) == ["failed"] * 3 and len(writes_sent(upstream)) == 3 and all("No VM 10" in d for d in details(job))


@pytest.mark.parametrize("kind", ["timeout", 596])
def test_nothing_is_begun_beside_an_import_that_may_still_run(admin, upstream, kind):
    def hook(request):
        if request.method == "POST":
            if kind == "timeout":
                raise httpx.ReadTimeout("timed out", request=request)
            return httpx.Response(kind)
    items = bodies(admin)
    upstream.hook = hook
    job = wait_job(admin, batch(admin, items)["job"])
    assert states(job) == ["failed", "skipped", "skipped"] and len(writes_sent(upstream)) == 1
    assert "may be running" in details(job)[0] or "did not answer" in details(job)[0]
    assert "not known" in details(job)[1]


def test_no_audit_line_no_import(admin, upstream, audit_dir):
    items = bodies(admin)
    audit_dir.rmdir()
    audit_dir.write_text("")
    assert batch(admin, items, 500)["error"] == "audit_failed" and writes_sent(upstream) == []


# ---- stop ----

def test_stop_lets_the_running_one_end(admin, upstream, audit_dir, gate):
    out = batch(admin, bodies(admin))
    wait_writes(admin, upstream, 1)
    assert stop(admin, out["job"]) == {"job": out["job"], "skipped": 2}
    assert stop(admin, out["job"], 409)["error"] == "nothing_to_stop"
    gate()
    job = wait_job(admin, out["job"])
    assert states(job) == ["ok", "skipped", "skipped"] and len(writes_sent(upstream)) == 1
    assert job["status"] == "stopped" and job["source"]["outcome"]["text"] == f"Stopped by {job['user']}: 1 of 3 VMs imported"
    assert all("stopped by" in d and job["user"] in d for d in details(job)[1:])
    [line] = [x for x in audit_lines(audit_dir) if x["route"].endswith("/stop") and x["phase"] == "result" and x["result"]["status"] == 200]
    assert line["target"] == {"job": out["job"], "names": ["wiki", "mail"]}
    assert "stop import" in {r["action"] for r in admin.get("/api/v1/activity").json()["data"]}


def test_a_stopped_job_in_which_a_vm_failed_is_failed(admin, upstream, gate):
    upstream.cluster.exitstatus = "import failed"
    out = batch(admin, bodies(admin))
    wait_writes(admin, upstream, 1)
    stop(admin, out["job"])
    gate()
    job = wait_job(admin, out["job"])
    assert states(job) == ["failed", "skipped", "skipped"] and job["status"] == "failed" and "outcome" not in job["source"]


def test_a_stopped_job_after_a_restart_and_for_an_older_api(admin, upstream, gate):
    from app.jobs import JobRunner
    out = batch(admin, bodies(admin))
    wait_writes(admin, upstream, 1)
    stop(admin, out["job"])
    gate()
    before = wait_job(admin, out["job"])
    runner = admin.app.state.prov.jobs
    [row] = [x for x in runner.store.load_jobs() if x["id"] == out["job"]]
    # what an older API knows: the fields of a job from before, and no word that is new to its page
    assert row["status"] == "failed" and set(row) == {"id", "kind", "title", "user", "oid", "node", "created", "chains", "status", "ended", "source"}
    again = JobRunner(runner.store, lambda: 1.0, poll_seconds=1, task_timeout=1, read_status=None)
    assert again.get(out["job"]).public() == before


def test_there_is_nothing_to_stop(admin, upstream, gate):
    one = send(admin, body_for(admin, WEB))["job"]
    assert stop(admin, one, 409)["error"] == "nothing_to_stop"
    gate()
    assert wait_job(admin, one)["status"] == "ok"
    assert stop(admin, one, 409)["error"] == "nothing_to_stop"


def test_a_job_of_another_kind_or_none(admin):
    runner = admin.app.state.prov.jobs
    from app.jobs import Chain, Step
    job = runner.new(kind="deploy", title="Deploy", user="x", oid="y", chains=[Chain(vmid=100, name="a", node="node2", steps=[Step("clone", "Clone")])])
    assert stop(admin, job.id, 404)["error"] == stop(admin, "a" * 16, 404)["error"] == "not_found" and job.chains[0].status == "pending"
    for bad in ("x", "A" * 16, "..%2Fbatch", "a" * 17):
        assert admin.post(f"/api/v1/imports/{bad}/stop", headers=H).status_code in (400, 404)


def test_a_job_of_another_cluster(two):  # noqa: F811
    tc = two.open(HOME_ADMIN, LAB_ADMIN)
    lab = two.upstream.override = Lab()
    for n in NAMES:
        lab.things[vmx(n)] = (0, real_esxi(n))
    two.upstream.cluster.polls_until_done = 10**9
    job = batch(tc, bodies(tc))["job"]
    assert tc.post(f"/api/v1/clusters/lab2/imports/{job}/stop", headers=H).status_code in (404, 503)
    assert states(tc.get(f"/api/v1/jobs/{job}").json()["data"])[1:] == ["pending", "pending"]
    two.upstream.cluster.polls_until_done = 1
