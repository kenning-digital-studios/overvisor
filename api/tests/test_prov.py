# SPDX-License-Identifier: AGPL-3.0-or-later
"""PROV-01: create VMs and templates, convert to template, deploy from template; jobs; saved SSH keys.

Proxmox is the mock in tests/pvemock.py, with the template configs in fixtures/synthetic/ (made
up): both templates are entirely on san-vm (LVM thick): full clones only, to
any node. A template on node-local thin storage (linked possible, its node only) is a per-test override."""
import dataclasses
import base64
import json
import os
import struct
import time
from pathlib import Path
from urllib.parse import unquote

import pytest

from tests.conftest import OPS_SECRET, OPS_TOKEN_ID, WRITE_HEADERS

H = WRITE_HEADERS
ROOT = Path(__file__).resolve().parents[2]
CASES = json.loads((ROOT / "src" / "lib" / "prov.cases.json").read_text())


def fake_key(seed: int, kind: str = "ssh-ed25519", comment: str = "test@example.invalid") -> str:
    """A syntactically valid, made-up OpenSSH public key (no private half exists)."""
    blob = struct.pack(">I", len(kind)) + kind.encode() + struct.pack(">I", 32) + bytes([seed]) * 32
    return f"{kind} {base64.b64encode(blob).decode()} {comment}".rstrip()


KEY1, KEY2 = fake_key(1), fake_key(2, comment="")


@pytest.fixture
def admin(make):
    return make(role="admin")


def audit_lines(audit_dir):
    out = []
    for p in sorted(audit_dir.iterdir()):
        out += [json.loads(x) for x in p.read_text().splitlines()]
    return out


def wait_job(client, job_id, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        j = client.get(f"/api/v1/jobs/{job_id}").json()["data"]
        if j["status"] != "running":
            return j
        time.sleep(0.01)
    raise AssertionError(f"job {job_id} still running: {json.dumps(j)[:500]}")


def writes_sent(upstream):
    return [c for c in upstream.ops_calls() if c[0] != "GET"]


VM = {
    "node": "auto", "name": "lab-web1", "ostype": "l26", "iso": "local:iso/ubuntu-26.04-live-server-amd64.iso",
    "cores": 2, "sockets": 1, "cpu": "x86-64-v2-AES", "memory": 4096,
    "disks": [{"bus": "scsi", "storage": "san-vm", "size_gb": 32, "iothread": True}],
    "nets": [{"model": "virtio", "bridge": "vmbr0"}], "bios": "seabios", "machine": "q35",
    "scsihw": "virtio-scsi-single", "agent": True, "start_after": False, "as_template": False,
}


# ---- the shared cases (src/lib/prov.cases.json): the same answers as src/lib/prov.js ----

@pytest.mark.parametrize("case", CASES["create_params"], ids=lambda c: c["name"])
def test_create_params_cases(case):
    from app.prov import create_params
    assert create_params(case["body"], case["vmid"], "template") == case["params"]


@pytest.mark.parametrize("case", CASES["choose_node"], ids=lambda c: c["name"])
def test_choose_node_cases(case):
    from app.prov import choose_node
    a = case["args"]
    if "error" in case:
        with pytest.raises(ValueError) as e:
            choose_node(a["nodes"], a["storages"], a["bridges"], a["memory"], a.get("fixed"), a.get("only"))
        assert str(e.value) == case["error"]
    else:
        got = choose_node(a["nodes"], a["storages"], a["bridges"], a["memory"], a.get("fixed"), a.get("only"))
        assert {k: got[k] for k in ("chosen", "auto", "why")} == case["result"]


@pytest.mark.parametrize("case", CASES["linked"], ids=lambda c: c["name"])
def test_linked_clone_cases(case):
    from app.prov import linked_clone_blockers
    assert linked_clone_blockers(case["volumes"], case["types"]) == case["blockers"]


# ---- reads ----

def test_nextid_and_pools(make):
    c = make(role="viewer")
    assert c.get("/api/v1/nextid").json()["data"] == 100
    assert c.get("/api/v1/pools").json()["data"] == []  # the cluster has no pools


def test_templates_list_summarises_each_config(make):
    t = {x["vmid"]: x for x in make(role="viewer").get("/api/v1/templates").json()["data"]}
    assert sorted(t) == [901, 902]
    u, w = t[901], t[902]
    assert (u["name"], u["node"], u["os"], u["cloudinit"], u["cloudinit_drive"], u["ciuser"]) == (
        "debian-13-cloud", "node4", "debian", True, "ide2", "deploy")
    assert u["disks"] == [{"slot": "scsi0", "storage": "san-vm", "volume": "vm-901-disk-0", "size": 8 * 2**30}]
    assert (u["memory"], u["cores"], u["created"], u["ci_pass_set"], u["ci_ssh_set"]) == (2048, 1, 1787529600, False, False)
    assert u["nets"] == [{"slot": "net0", "model": "virtio", "bridge": "vmbr0", "tag": None}]
    assert (w["os"], w["cloudinit"], w["bios"], w["disk_size"]) == ("windows", False, "ovmf", 75 * 2**30)
    assert [(v["slot"], v["kind"], v["storage"]) for v in w["volumes"]] == [
        ("efidisk0", "efi", "san-vm"), ("virtio0", "disk", "san-vm")]
    assert w["disks"] == [{"slot": "virtio0", "storage": "san-vm", "volume": "vm-902-disk-1", "size": 75 * 2**30}]


def test_templates_say_when_a_cloudinit_password_is_set_but_never_what(make, upstream):
    def override(path, params):
        if path == "/nodes/node4/qemu/901/config":
            cfg = json.loads((ROOT / "fixtures/synthetic/vm901_config.json").read_text())
            return 200, {"data": {**cfg, "cipassword": "**********", "sshkeys": "ssh-ed25519%20AAAA"}}
        return None
    upstream.override = override
    r = make(role="viewer").get("/api/v1/templates")
    u = next(x for x in r.json()["data"] if x["vmid"] == 901)
    assert (u["ci_pass_set"], u["ci_ssh_set"]) == (True, True)
    assert "**********" not in r.text and "cipassword" not in r.text


# PROV-01's own network and ISO-content routes were dropped for VM-01's (review L2). Its filtering was stricter, so
# VM-01's routes now drop what PROV-01's dropped: these tests check that on them.

def test_bridges_route_keeps_only_well_formed_bridges(make, upstream):
    rows = [{"iface": "vmbr0", "type": "bridge", "active": 1, "cidr": "10.20.0.22/24", "bridge_vlan_aware": 1,
             "bridge_vids": "10 20 32 33"},
            {"iface": "eno1", "type": "eth", "active": 1},                         # not a bridge
            {"iface": "vmbr1,tag=5", "type": "bridge", "active": 1},               # not a bridge name
            {"iface": "vmbr\u20282", "type": "OVSBridge", "active": 1}, "junk"]
    upstream.override = lambda path, params: (200, {"data": rows}) if path == "/nodes/node1/network" else None
    b = make(role="viewer").get("/api/v1/nodes/node1/bridges").json()["data"]
    assert [x["iface"] for x in b] == ["vmbr0"]
    assert (b[0]["cidr"], b[0]["bridge_vlan_aware"], b[0]["bridge_vids"]) == ("10.20.0.22/24", 1, "10 20 32 33")


def test_isos_route_keeps_only_iso_volumes(make, upstream):
    rows = [{"volid": "local:iso/ubuntu-26.04-live-server-amd64.iso", "size": 1, "ctime": 2, "format": "iso"},
            {"volid": "local:iso/../../etc/passwd", "size": 1}, {"volid": "local:iso/x.iso,media=disk"},
            {"volid": "local:vztmpl/debian.tar.zst"}, {"size": 3}, "junk"]
    upstream.override = lambda path, params: (200, {"data": rows}) if path == "/nodes/node4/storage/local/content" else None
    c = make(role="viewer")
    isos = c.get("/api/v1/nodes/node4/storage/local/isos").json()["data"]
    assert [x["volid"] for x in isos] == ["local:iso/ubuntu-26.04-live-server-amd64.iso"]
    assert c.get("/api/v1/nodes/node4/storage/..%2Fetc/isos").status_code in (400, 404)
    assert c.get("/api/v1/nodes/node4/storage/local%0A/isos").status_code == 400


def test_prov01s_duplicate_read_routes_are_gone(make):
    c = make(role="viewer")
    assert c.get("/api/v1/nodes/node1/network").status_code == 404
    # After the merge with OPS-01 this path exists again, as OPS-01's storage browser (app/content.py: ISOs, container
    # templates and backups for the Storage page): one route, not PROV-01's dropped duplicate.
    routes = [r for r in c.app.state.clusters["acme-lab"].app.routes if getattr(r, "path", "") == "/api/v1/nodes/{node}/storage/{storage}/content"
              and "GET" in getattr(r, "methods", ())]
    assert [r.endpoint.__module__ for r in routes] == ["app.content"]


# ---- gates: before the body ----

WRITE_ROUTES = [
    ("POST", "/api/v1/vms"), ("POST", "/api/v1/vms/node4/214/template"),
    ("POST", "/api/v1/templates/node4/901/deploy"), ("POST", "/api/v1/me/sshkeys"),
    ("DELETE", "/api/v1/me/sshkeys/0123456789ab"),
]
PLAN_ROUTES = [("POST", "/api/v1/vms/plan"), ("POST", "/api/v1/templates/node4/901/deploy/plan")]


@pytest.mark.parametrize("method,path", WRITE_ROUTES + PLAN_ROUTES)
def test_viewer_and_csrf_are_refused_before_the_body(make, upstream, audit_dir, method, path):
    viewer = make(role="viewer")
    r = viewer.request(method, path, json={"not": "even valid"}, headers=H)
    assert (r.status_code, r.json()["detail"]) == (403, "Needs overvisor-admins")
    admin = make(role="admin")
    r = admin.request(method, path, json={"not": "even valid"})
    assert (r.status_code, r.json()["error"]) == (403, "csrf")
    r = admin.request(method, path, json={"not": "even valid"}, headers={**H, "Origin": "https://evil.example"})
    assert (r.status_code, r.json()["error"]) == (403, "csrf")
    assert writes_sent(upstream) == [] and audit_lines(audit_dir) == []


@pytest.mark.parametrize("method,path", WRITE_ROUTES)
def test_writes_not_configured(make, method, path):
    r = make(role="admin", writes=False).request(method, path, json={}, headers=H)
    assert r.status_code == 503


# ---- create ----

def test_create_sends_exactly_the_planned_params(admin, upstream, audit_dir):
    plan = admin.post("/api/v1/vms/plan", json=VM, headers=H).json()["data"]
    assert plan["vmid"] == 100 and plan["steps"] == ["create"]
    r = admin.post("/api/v1/vms", json=VM, headers=H)
    assert r.status_code == 202, r.text
    out = r.json()
    assert out["vmid"] == 100 and out["upid"].startswith(f"UPID:{out['node']}:") and out["node"] == plan["node"]
    sent = writes_sent(upstream)
    assert len(sent) == 1
    method, path, params = sent[0]
    assert (method, path) == ("POST", f"/nodes/{out['node']}/qemu")
    assert params == {k: str(v) for k, v in plan["params"].items()}
    assert params == {
        "vmid": "100", "name": "lab-web1", "ostype": "l26", "ide2": "local:iso/ubuntu-26.04-live-server-amd64.iso,media=cdrom",
        "bios": "seabios", "machine": "q35", "scsihw": "virtio-scsi-single", "scsi0": "san-vm:32,iothread=1",
        "cores": "2", "sockets": "1", "cpu": "x86-64-v2-AES", "memory": "4096", "net0": "virtio,bridge=vmbr0",
        "boot": "order=scsi0;ide2;net0", "agent": "enabled=1"}
    lines = audit_lines(audit_dir)
    assert [x["phase"] for x in lines] == ["attempt", "result"]
    assert lines[1]["result"] == {"status": 202, "upid": out["upid"]}


def test_auto_placement_picks_the_most_free_memory_and_says_why(admin):
    plan = admin.post("/api/v1/vms/plan", json=VM, headers=H).json()["data"]
    pl = plan["placement"]
    assert pl["auto"] is True
    free = {c["node"]: c["free_mem"] for c in pl["candidates"] if c["ok"]}
    assert pl["chosen"] == max(free, key=lambda n: (free[n], n))
    assert pl["why"].startswith(f"{pl['chosen']} has the most free memory (") and "san-vm" in pl["why"] and "vmbr0" in pl["why"]


def test_auto_placement_respects_storages(admin):
    body = {**VM, "disks": [{"bus": "scsi", "storage": "scratch", "size_gb": 8}]}
    pl = admin.post("/api/v1/vms/plan", json=body, headers=H).json()["data"]["placement"]
    assert pl["chosen"] == "node1" and pl["why"].startswith("node1 is the only node with local, scratch and vmbr0")
    assert {c["node"]: c["missing"] for c in pl["candidates"]}["node2"] == ["no storage scratch"]


def test_fixed_node_without_the_storage_is_400(admin, upstream):
    r = admin.post("/api/v1/vms", json={**VM, "node": "node2", "disks": [{"bus": "scsi", "storage": "scratch", "size_gb": 8}]}, headers=H)
    assert r.status_code == 400 and r.json()["detail"] == "node2 cannot take it: no storage scratch"
    assert writes_sent(upstream) == []


def test_unknown_bridge_is_400(admin):
    r = admin.post("/api/v1/vms/plan", json={**VM, "nets": [{"model": "virtio", "bridge": "vmbr9"}]}, headers=H)
    assert r.status_code == 400 and "no bridge vmbr9" in r.json()["detail"]


def test_vmid_taken_and_name_taken(admin, upstream):
    r = admin.post("/api/v1/vms", json={**VM, "vmid": 218}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "vmid_taken")
    r = admin.post("/api/v1/vms", json={**VM, "name": "SHOP1"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "name_taken")
    assert writes_sent(upstream) == []


def test_an_iso_on_local_storage_limits_auto_placement(admin, upstream):
    def override(path, params):
        if path.endswith("/storage/local/content") and "/node5/" not in path:
            return 200, {"data": []}
        return None
    upstream.override = override
    pl = admin.post("/api/v1/vms/plan", json=VM, headers=H).json()["data"]["placement"]
    assert pl["chosen"] == "node5" and pl["why"].startswith("node5 is the only node it can go to: the ISO is on local of node5 only (")
    assert {c["node"]: c["missing"] for c in pl["candidates"]}["node2"] == ["the ISO is on local of node5 only"]


def test_iso_must_exist_on_the_chosen_node(admin):
    r = admin.post("/api/v1/vms/plan", json={**VM, "iso": "local:iso/nothere.iso"}, headers=H)
    assert r.status_code == 400 and r.json()["detail"] == "local:iso/nothere.iso is not on local of any online node"


def test_memory_above_the_node_is_refused(admin):
    r = admin.post("/api/v1/vms/plan", json={**VM, "node": "node5", "memory": 4 * 1024 * 1024}, headers=H)
    assert r.status_code == 400 and "of memory" in r.json()["detail"]


def test_windows_defaults_shape(admin, upstream):
    body = {**VM, "name": "win-test", "ostype": "win11", "iso": "local:iso/Win2025_STD_EN.iso",
            "bios": "ovmf", "efidisk": {"storage": "san-vm", "pre_enrolled_keys": True}, "tpm": {"storage": "san-vm"},
            "disks": [{"bus": "scsi", "storage": "local-lvm", "size_gb": 80, "discard": "on", "iothread": True}]}
    p = admin.post("/api/v1/vms/plan", json=body, headers=H).json()["data"]["params"]
    assert p["efidisk0"] == "san-vm:1,efitype=4m,pre-enrolled-keys=1"
    assert p["tpmstate0"] == "san-vm:1,version=v2.0"
    assert p["scsi0"] == "local-lvm:80,discard=on,iothread=1"


# UI-03: the body the New template page builds for what was filled in (ostype win11, an ISO, as a
# template, VM ID 903; src/components/ui03.test.js builds the same from the form defaults). The plan takes it with no
# refusal, and the create runs as the two-step template job.
WIN11_TEMPLATE = {
    "node": "auto", "name": "win11-tpl", "ostype": "win11", "cores": 2, "sockets": 1, "cpu": "x86-64-v2-AES", "memory": 8192,
    "disks": [{"bus": "scsi", "storage": "local-lvm", "size_gb": 80, "discard": "on", "iothread": True}],
    "nets": [{"model": "virtio", "bridge": "vmbr0"}], "bios": "ovmf", "machine": "q35", "scsihw": "virtio-scsi-single",
    "agent": True, "start_after": False, "as_template": True, "vmid": 903, "iso": "local:iso/Win2025_STD_EN.iso",
    "efidisk": {"storage": "local-lvm", "efitype": "4m", "pre_enrolled_keys": True}, "tpm": {"storage": "local-lvm", "version": "v2.0"},
    "tags": ["template"],
}
# PROV-02 merge: New template without convert_now makes a build VM (one create step, no job). UI-03's two tests below
# are about the convert-now create, so they send it as the form does for Windows then: convert_now and the virtio-win
# drivers CD. Their warnings gain PROV-02's convert-now note; nothing about firmware, TPM or the storage.
WIN11_TEMPLATE_NOW = {**WIN11_TEMPLATE, "convert_now": True, "virtio_iso": "local:iso/virtio-win-0.1.285.iso"}
CONVERT_NOW_NOTE = ("Convert immediately: a template never runs, so nothing can be installed on its disks afterwards. "
                    "New disks are blank: only for a disk that is already prepared")


def test_ui03_win11_template_903_plans_and_creates(admin, upstream, audit_dir):
    r = admin.post("/api/v1/vms/plan", json=WIN11_TEMPLATE_NOW, headers=H)
    assert r.status_code == 200, r.text
    plan = r.json()["data"]
    assert plan["vmid"] == 903 and plan["steps"] == ["create", "template"]
    p = plan["params"]
    assert (p["ostype"], p["bios"], p["machine"]) == ("win11", "ovmf", "q35")
    assert p["efidisk0"] == "local-lvm:1,efitype=4m,pre-enrolled-keys=1" and p["tpmstate0"] == "local-lvm:1,version=v2.0"
    assert p["scsi0"] == "local-lvm:80,discard=on,iothread=1" and p["ide2"] == "local:iso/Win2025_STD_EN.iso,media=cdrom"
    # only the ISO-stays-attached note; nothing about firmware or TPM
    assert plan["warnings"] == [CONVERT_NOW_NOTE, "The ISO stays attached to the template and to every clone of it"]
    r = admin.post("/api/v1/vms", json=WIN11_TEMPLATE_NOW, headers=H)
    assert r.status_code == 202, r.text
    job = wait_job(admin, r.json()["job"])
    assert job["status"] == "ok" and job["kind"] == "create-template"
    node = r.json()["node"]
    assert [(m, path) for m, path, _ in writes_sent(upstream)] == [("POST", f"/nodes/{node}/qemu"), ("POST", f"/nodes/{node}/qemu/903/template")]


def test_ui03_win11_template_on_cifs_plans(admin):
    # Suspected: the CIFS storage files-smb (content images, shared, node2-4 in the example data): disk,
    # EFI disk and TPM state on it plan with no refusal and no warning about the storage.
    body = {**WIN11_TEMPLATE_NOW, "disks": [{**WIN11_TEMPLATE["disks"][0], "storage": "files-smb"}],
            "efidisk": {**WIN11_TEMPLATE["efidisk"], "storage": "files-smb"}, "tpm": {**WIN11_TEMPLATE["tpm"], "storage": "files-smb"}}
    r = admin.post("/api/v1/vms/plan", json=body, headers=H)
    assert r.status_code == 200, r.text
    plan = r.json()["data"]
    p = plan["params"]
    assert p["scsi0"] == "files-smb:80,discard=on,iothread=1"
    assert p["efidisk0"] == "files-smb:1,efitype=4m,pre-enrolled-keys=1" and p["tpmstate0"] == "files-smb:1,version=v2.0"
    assert plan["warnings"] == [CONVERT_NOW_NOTE, "The ISO stays attached to the template and to every clone of it"]


def test_create_as_template_is_one_job_of_two_chained_tasks(admin, upstream, audit_dir):
    # PROV-02: one job of create + convert only with convert_now ("Convert immediately (disk already prepared)")
    r = admin.post("/api/v1/vms", json={**VM, "as_template": True, "convert_now": True, "iso": None}, headers=H)
    assert r.status_code == 202, r.text
    job = wait_job(admin, r.json()["job"])
    assert job["status"] == "ok" and job["kind"] == "create-template"
    steps = job["chains"][0]["steps"]
    assert [(s["key"], s["status"]) for s in steps] == [("create", "ok"), ("template", "ok")]
    node = r.json()["node"]
    sent = writes_sent(upstream)
    assert [(m, p) for m, p, _ in sent] == [("POST", f"/nodes/{node}/qemu"), ("POST", f"/nodes/{node}/qemu/100/template")]
    # The template task was sent only after the create task had ended.
    create_upid = steps[0]["upid"]
    t = upstream.cluster.tasks[create_upid]
    assert t["status"] == "stopped"
    idx_status = [i for i, c in enumerate(upstream.calls) if c.url.path.endswith(f"{create_upid}/status")]
    idx_template = next(i for i, c in enumerate(upstream.calls) if c.url.path.endswith("/qemu/100/template"))
    assert idx_status and max(idx_status) < idx_template
    # Audit: the request, then each Proxmox call with its own attempt and result, all naming the job.
    lines = audit_lines(audit_dir)
    routes = [(x["route"], x["phase"]) for x in lines]
    assert routes == [("/api/v1/vms", "attempt"), ("/api/v1/vms", "result"),
                      ("/api/v1/vms#create", "attempt"), ("/api/v1/vms#create", "result"),
                      ("/api/v1/vms#template", "attempt"), ("/api/v1/vms#template", "result")]
    assert {x["target"].get("job") for x in lines[1:]} == {job["id"]}


def test_create_template_stops_when_create_fails(admin, upstream):
    upstream.cluster.fail_types = {"qmcreate"}
    r = admin.post("/api/v1/vms", json={**VM, "as_template": True, "convert_now": True}, headers=H)
    job = wait_job(admin, r.json()["job"])
    assert job["status"] == "failed"
    assert [(s["key"], s["status"]) for s in job["chains"][0]["steps"]] == [("create", "failed"), ("template", "skipped")]
    assert "no space left" in job["chains"][0]["steps"][0]["detail"]
    assert not any(p.endswith("/template") for _, p, _ in writes_sent(upstream))


BAD_CREATE = [
    {**VM, "cipassword": "hunter2"},
    {**VM, "args": "-device evil"},
    {**VM, "name": "has.dot"},
    {**VM, "name": "lab-web1\n"},
    {**VM, "name": "-lead"},
    {**VM, "ostype": "macos"},
    {**VM, "machine": "virt"},
    {**VM, "machine": "q35\n"},
    {**VM, "cpu": "host,flags=+aes"},
    {**VM, "iso": "local:iso/../../etc/passwd"},
    {**VM, "iso": "local:../x.iso"},
    {**VM, "memory": 8},
    {**VM, "memory": "4096"},
    {**VM, "balloon": 8192},
    {**VM, "efidisk": {"storage": "local-lvm"}},
    {**VM, "bios": "ovmf", "efidisk": {"storage": "local-lvm", "efitype": "2m", "pre_enrolled_keys": True}},
    {**VM, "nets": [{"model": "e1000", "bridge": "vmbr0", "mtu": 1500}]},
    {**VM, "as_template": True, "start_after": True},
    {**VM, "disks": [{"bus": "virtio", "storage": "local-lvm", "size_gb": 8, "ssd": True}]},
    {**VM, "disks": [{"bus": "sata", "storage": "local-lvm", "size_gb": 8, "iothread": True}]},
    {**VM, "disks": [{"bus": "scsi", "storage": "local-lvm", "size_gb": 8, "import-from": "/dev/sda"}]},
    {**VM, "disks": [{"bus": "scsi", "storage": "local-lvm:x", "size_gb": 8}]},
    {**VM, "disks": [{"bus": "sata", "storage": "local-lvm", "size_gb": 8}] * 7},
    {**VM, "nets": [{"bridge": "vmbr0;rm"}]},
    {**VM, "nets": [{"bridge": "vmbr0", "tag": 4095}]},
    {**VM, "nets": [{"bridge": "vmbr0", "macaddr": "BC:24:11:00:00:01"}]},
    {**VM, "tags": ["ok", "OK"]},
    {**VM, "description": "nul\x00"},
    {**VM, "node": "node2\n"},
    {**VM, "pool": "lab pool"},
    {**{k: v for k, v in VM.items() if k != "agent"}},
]


@pytest.mark.parametrize("body", BAD_CREATE, ids=range(len(BAD_CREATE)))
def test_bad_create_bodies_are_400_and_never_reach_proxmox(admin, upstream, audit_dir, body):
    r = admin.post("/api/v1/vms", json=body, headers=H)
    assert r.status_code == 400, r.text
    assert writes_sent(upstream) == [] and audit_lines(audit_dir) == []


def test_unknown_pool_is_400(admin, upstream):
    # the cluster has no pools; one made up here to test the accepted path
    upstream.override = lambda path, params: (200, {"data": [{"poolid": "lab"}]}) if path == "/pools" else None
    r = admin.post("/api/v1/vms/plan", json={**VM, "pool": "prod"}, headers=H)
    assert r.status_code == 400 and r.json()["detail"] == "No pool prod"
    assert admin.post("/api/v1/vms/plan", json={**VM, "pool": "lab"}, headers=H).json()["data"]["params"]["pool"] == "lab"


# ---- convert to template ----

def test_convert_needs_a_stopped_vm_and_the_typed_name(admin, upstream):
    r = admin.post("/api/v1/vms/node4/214/template", json={"confirm": "crm1"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "running")
    from tests.pvemock import RESOURCES
    stopped = [{**r, "status": "stopped"} if r.get("vmid") == 266 else r for r in RESOURCES]
    upstream.override = lambda path, params: (200, {"data": stopped}) if path == "/cluster/resources" else None
    r = admin.post("/api/v1/vms/node4/266/template", json={"confirm": "QUEUE2"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "confirm_mismatch")
    r = admin.post("/api/v1/vms/node4/901/template", json={"confirm": "debian-13-cloud"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "already_template")
    assert writes_sent(upstream) == []
    r = admin.post("/api/v1/vms/node4/266/template", json={"confirm": "queue2"}, headers=H)
    assert r.status_code == 202, r.text
    assert writes_sent(upstream) == [("POST", "/nodes/node4/qemu/266/template", {})]


def test_convert_refuses_extra_keys(admin):
    assert admin.post("/api/v1/vms/node4/266/template", json={"confirm": "queue2", "disk": "scsi0"}, headers=H).status_code == 400


# ---- deploy ----

CI = {"user": "alex", "sshkeys": [KEY1, KEY2],
      "ipconfig0": {"mode": "static", "ip": "10.20.0.200/24", "gw": "10.20.0.1"},
      "nameserver": "10.20.0.60 10.20.0.61", "searchdomain": "acme.example"}
DEPLOY = {"count": 3, "name_pattern": "lab-k8s-{n}", "target_node": "auto", "full": True, "cloudinit": CI,
          "cores": 4, "memory": 8192, "start_after": True}


def test_deploy_plan_lists_each_vm_and_spreads_by_free_memory(admin):
    plan = admin.post("/api/v1/templates/node4/901/deploy/plan", json=DEPLOY, headers=H).json()["data"]
    assert [(v["vmid"], v["name"]) for v in plan["vms"]] == [(100, "lab-k8s-1"), (101, "lab-k8s-2"), (102, "lab-k8s-3")]
    assert [v["ipconfig0"] for v in plan["vms"]] == ["ip=10.20.0.200/24,gw=10.20.0.1", "ip=10.20.0.201/24,gw=10.20.0.1",
                                                      "ip=10.20.0.202/24,gw=10.20.0.1"]
    assert plan["steps"] == ["clone", "configure", "start"]
    assert plan["linked_possible"] is False and plan["template_local"] == []
    # Each VM takes 8 GiB off the node it lands on before the next is placed.
    for v in plan["vms"]:
        assert v["placement"]["auto"] is True
    assert plan["vms"][0]["placement"]["why"].startswith(f"{plan['vms'][0]['node']} has the most free memory")


def test_deploy_three_with_cloudinit_runs_one_chain_after_another(admin, upstream, audit_dir):
    plan = admin.post("/api/v1/templates/node4/901/deploy/plan", json=DEPLOY, headers=H).json()["data"]
    r = admin.post("/api/v1/templates/node4/901/deploy", json=DEPLOY, headers=H)
    assert r.status_code == 202, r.text
    assert [v["name"] for v in r.json()["vms"]] == ["lab-k8s-1", "lab-k8s-2", "lab-k8s-3"]
    job = wait_job(admin, r.json()["job"])
    assert job["status"] == "ok", json.dumps(job)[:800]
    assert job["title"] == "Deploy 3 from debian-13-cloud"
    for ch in job["chains"]:
        assert [(s["key"], s["status"]) for s in ch["steps"]] == [("clone", "ok"), ("configure", "ok"), ("start", "ok")]
        assert all(s["upid"] for s in ch["steps"])
    sent = writes_sent(upstream)
    order = [(m, p.split("/qemu/")[-1] if "/qemu/" in p else p) for m, p, _ in sent]
    assert order == [("POST", "901/clone"), ("POST", "100/config"), ("POST", "100/status/start"),
                     ("POST", "901/clone"), ("POST", "101/config"), ("POST", "101/status/start"),
                     ("POST", "901/clone"), ("POST", "102/config"), ("POST", "102/status/start")]
    for (m, p, params), vm in zip(sent[0::3], plan["vms"]):
        expect = {"newid": str(vm["vmid"]), "name": vm["name"], "full": "1"}
        if vm["node"] != "node4":
            expect["target"] = vm["node"]
        assert (p, params) == ("/nodes/node4/qemu/901/clone", expect)
    m, p, conf = sent[1]
    assert p == f"/nodes/{plan['vms'][0]['node']}/qemu/100/config"
    assert {k: v for k, v in conf.items() if k != "sshkeys"} == {
        "ciuser": "alex", "ipconfig0": "ip=10.20.0.200/24,gw=10.20.0.1",
        "nameserver": "10.20.0.60 10.20.0.61", "searchdomain": "acme.example", "cores": "4", "memory": "8192",
        "tags": "debian"}  # UI-02: 901's "template;debian" without "template"
    assert unquote(conf["sshkeys"]) == f"{KEY1}\n{KEY2}" and "\n" not in conf["sshkeys"]
    # No clone began before the previous VM's chain had ended (the template is locked while it is cloned).
    clones = [i for i, c in enumerate(upstream.calls) if c.method == "POST" and c.url.path.endswith("/901/clone")]
    starts = [i for i, c in enumerate(upstream.calls) if c.method == "POST" and c.url.path.endswith("/status/start")]
    assert clones[1] > starts[0] and clones[2] > starts[1]
    # Every Proxmox call was audited, with the job id; the tray shows who.
    lines = [x for x in audit_lines(audit_dir) if x["route"].startswith("/api/v1/templates/{node}/{vmid}/deploy#")]
    assert len(lines) == 18 and {x["target"]["job"] for x in lines} == {job["id"]}
    tasks = admin.get("/api/v1/tasks").json()["data"]
    assert [(t["type"], t.get("by")) for t in tasks if t["overvisor"] and t.get("by") != "tester@example.invalid"] == []


def test_deploy_drops_the_template_tag_keeps_the_others_and_adds_the_forms(admin, upstream):
    # A VM deployed from 901 once kept 901's tags "template;debian".
    body = {"count": 1, "names": ["tag-test"], "target_node": "node4", "full": True, "start_after": False}
    r = admin.post("/api/v1/templates/node4/901/deploy", json={**body, "tags": ["lab", "Debian", "k8s"]}, headers=H)
    assert r.status_code == 202, r.text
    job = wait_job(admin, r.json()["job"])
    assert job["status"] == "ok", json.dumps(job)[:800]
    assert [s["key"] for s in job["chains"][0]["steps"]] == ["clone", "configure"]
    (_, p1, clone), (_, p2, conf) = writes_sent(upstream)
    assert p1 == "/nodes/node4/qemu/901/clone" and "tags" not in clone
    # "template" gone; debian kept once (the form's "Debian" is the same tag); the form's new ones added
    assert (p2, conf) == ("/nodes/node4/qemu/100/config", {"tags": "debian;lab;k8s"})


def test_deploy_tags_plan_and_edge_cases(admin, upstream):
    from app.prov import deploy_tags
    assert deploy_tags("template;debian", None, "template") == ["debian"]
    assert deploy_tags("Template;windows", ["win"], "template") == ["windows", "win"]
    assert deploy_tags("template", None, "template") == []           # nothing left: the configure call deletes tags
    assert deploy_tags("ubuntu", None, "template") is None           # nothing to change: no configure call for tags
    assert deploy_tags(None, None, "template") is None
    assert deploy_tags("ubuntu", ["ubuntu"], "template") is None
    plan = admin.post("/api/v1/templates/node4/901/deploy/plan", json={
        "count": 1, "names": ["tag-plan"], "target_node": "node4", "full": True, "start_after": False}, headers=H).json()["data"]
    assert plan["steps"] == ["clone", "configure"] and plan["vms"][0]["tags"] == ["debian"]
    assert plan["calls"][0][1]["params"] == {"tags": "debian"}
    # only "template": the clone's tags are deleted, not set to ""
    from tests import pvemock
    upstream.override = lambda path, params: (200, {"data": {**pvemock.load("vm901_config"), "tags": "template"}}) \
        if path == "/nodes/node4/qemu/901/config" else None
    plan = admin.post("/api/v1/templates/node4/901/deploy/plan", json={
        "count": 1, "names": ["tag-plan"], "target_node": "node4", "full": True, "start_after": False}, headers=H).json()["data"]
    assert plan["calls"][0][1]["params"] == {"delete": "tags"}


@pytest.mark.parametrize("tags", [["bad tag"], ["+x"], ["a", "A"], ["x" * 65]])
def test_deploy_tags_are_validated_like_new_vm(admin, upstream, tags):
    body = {"count": 1, "names": ["tag-bad"], "target_node": "node4", "full": True, "start_after": False, "tags": tags}
    assert admin.post("/api/v1/templates/node4/901/deploy", json=body, headers=H).status_code == 400
    assert writes_sent(upstream) == []


def test_never_a_cipassword(admin, upstream, audit_dir):
    for body in ({**DEPLOY, "cloudinit": {**CI, "password": "x"}}, {**DEPLOY, "cloudinit": {**CI, "cipassword": "x"}},
                 {**DEPLOY, "cipassword": "x"}):
        assert admin.post("/api/v1/templates/node4/901/deploy", json=body, headers=H).status_code == 400
    r = admin.post("/api/v1/templates/node4/901/deploy", json=DEPLOY, headers=H)
    wait_job(admin, r.json()["job"])
    assert not any("cipassword" in params or "password" in json.dumps(params) for _, _, params in upstream.ops_calls())
    assert "cipassword" not in json.dumps(audit_lines(audit_dir))


def test_linked_clone_refused_with_the_reason(admin, upstream):
    r = admin.post("/api/v1/templates/node4/901/deploy", json={**DEPLOY, "full": False}, headers=H)
    assert r.status_code == 400
    assert r.json()["error"] == "linked_impossible"
    assert r.json()["reasons"] == ["scsi0 is on san-vm (lvm), which cannot hold linked clones"]
    assert writes_sent(upstream) == []


def test_the_windows_template_is_full_clone_only_but_any_node(admin):
    body = {"count": 1, "names": ["win-app1"], "target_node": "auto", "full": False, "start_after": False}
    r = admin.post("/api/v1/templates/node4/902/deploy/plan", json=body, headers=H)
    assert r.status_code == 400 and r.json()["error"] == "linked_impossible"
    assert r.json()["reasons"] == ["efidisk0 is on san-vm (lvm), which cannot hold linked clones",
                                   "virtio0 is on san-vm (lvm), which cannot hold linked clones"]
    plan = admin.post("/api/v1/templates/node4/902/deploy/plan", json={**body, "full": True, "target_node": "node2"}, headers=H).json()["data"]
    assert plan["template_local"] == [] and plan["vms"][0]["node"] == "node2"


def local_902(path, params):
    """A template on node4's local-lvm (thin): not on the cluster today, kept to test the linked path."""
    if path == "/nodes/node4/qemu/902/config":
        cfg = json.loads((ROOT / "fixtures/synthetic/vm902_config.json").read_text())
        return 200, {"data": {**cfg, "efidisk0": cfg["efidisk0"].replace("san-vm:", "local-lvm:"),
                              "virtio0": cfg["virtio0"].replace("san-vm:", "local-lvm:")}}
    return None


def test_linked_clone_of_a_local_template_stays_on_its_node(admin, upstream):
    upstream.override = local_902
    body = {"count": 1, "names": ["win-app1"], "target_node": "auto", "full": False, "start_after": False}
    plan = admin.post("/api/v1/templates/node4/902/deploy/plan", json=body, headers=H).json()["data"]
    assert plan["linked_possible"] is True and plan["template_local"] == ["local-lvm"]
    pl = plan["vms"][0]["placement"]
    assert pl["chosen"] == "node4" and pl["why"].startswith("node4 is the only node it can go to: the template's disks are on local-lvm")
    assert {c["node"]: c["missing"] for c in pl["candidates"]}["node2"] == ["the template's disks are on local-lvm, local to node4"]
    r = admin.post("/api/v1/templates/node4/902/deploy", json={**body, "target_node": "node2"}, headers=H)
    assert r.status_code == 400 and "local to node4" in r.json()["detail"]
    r = admin.post("/api/v1/templates/node4/902/deploy", json=body, headers=H)
    job = wait_job(admin, r.json()["job"])
    assert job["status"] == "ok"
    assert writes_sent(upstream) == [("POST", "/nodes/node4/qemu/902/clone", {"newid": "100", "name": "win-app1", "full": "0"}),
                                     ("POST", "/nodes/node4/qemu/100/config", {"tags": "windows"})]  # "template" dropped (UI-02)


def test_linked_clone_takes_no_storage(admin, upstream):
    upstream.override = local_902
    r = admin.post("/api/v1/templates/node4/902/deploy/plan", json={"count": 1, "names": ["w1"], "target_node": "auto",
                                                                    "full": False, "storage": "local-lvm", "start_after": False}, headers=H)
    assert r.status_code == 400 and "linked clone stays on the template's storage" in r.text


def test_cloudinit_only_for_templates_with_a_cloudinit_drive(admin):
    r = admin.post("/api/v1/templates/node4/902/deploy/plan", json={**DEPLOY, "count": 1, "name_pattern": "w-{n}"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (400, "no_cloudinit")


def test_static_ip_outside_the_bridge_subnet_is_400(admin):
    ci = {**CI, "ipconfig0": {"mode": "static", "ip": "10.9.8.7/24", "gw": "10.9.8.1"}}
    r = admin.post("/api/v1/templates/node4/901/deploy/plan", json={**DEPLOY, "cloudinit": ci}, headers=H)
    assert r.status_code == 400 and "not in the bridge's subnet 10.20.0.0/24" in r.json()["detail"]


def test_static_ip_running_past_the_subnet_is_400(admin):
    ci = {**CI, "ipconfig0": {"mode": "static", "ip": "10.20.0.253/24", "gw": "10.20.0.1"}}
    r = admin.post("/api/v1/templates/node4/901/deploy/plan", json={**DEPLOY, "cloudinit": ci}, headers=H)
    assert r.status_code == 400 and "10.20.0.255 is not a host address" in r.json()["detail"]


def test_static_ip_with_unknown_subnet_is_a_warning(admin, upstream):
    def override(path, params):
        if path == "/nodes/node4/qemu/901/config":
            cfg = json.loads((ROOT / "fixtures/synthetic/vm901_config.json").read_text())
            return 200, {"data": {**cfg, "net0": "virtio=BC:24:11:00:90:01,bridge=vmbr0,tag=30"}}
        return None
    upstream.override = override
    ci = {**CI, "ipconfig0": {"mode": "static", "ip": "10.30.0.10/24", "gw": "10.30.0.1"}}
    plan = admin.post("/api/v1/templates/node4/901/deploy/plan", json={**DEPLOY, "cloudinit": ci}, headers=H).json()["data"]
    assert any("subnet is not known" in w for w in plan["warnings"])


def test_dhcp(admin):
    ci = {"ipconfig0": {"mode": "dhcp"}}
    plan = admin.post("/api/v1/templates/node4/901/deploy/plan", json={**DEPLOY, "cloudinit": ci}, headers=H).json()["data"]
    assert {v["ipconfig0"] for v in plan["vms"]} == {"ip=dhcp"}


def test_resize_ha_and_rule(admin, upstream):
    body = {"count": 1, "names": ["lab-db1"], "target_node": "node5", "full": True, "resize": {"disk": "scsi0", "grow_gb": 20},
            "start_after": True, "ha": {"rule": "san-nodes"}}
    r = admin.post("/api/v1/templates/node4/901/deploy", json=body, headers=H)
    job = wait_job(admin, r.json()["job"])
    assert job["status"] == "ok", json.dumps(job)[:600]
    assert [(s["key"], s["status"]) for s in job["chains"][0]["steps"]] == [
        ("clone", "ok"), ("configure", "ok"), ("resize", "ok"), ("ha", "ok"), ("start", "ok")]  # configure: tags (UI-02)
    start = job["chains"][0]["steps"][4]
    assert start["detail"] == "HA placed it on node5"  # the LRM's qmstart (review L1), not Overvisor's call
    assert start["upid"].split(":")[5:8] == ["qmstart", "100", "root@pam"]
    sent = writes_sent(upstream)
    assert [(m, p) for m, p, _ in sent] == [("POST", "/nodes/node4/qemu/901/clone"), ("POST", "/nodes/node5/qemu/100/config"),
                                            ("PUT", "/nodes/node5/qemu/100/resize"),
                                            ("POST", "/cluster/ha/resources"), ("PUT", "/cluster/ha/rules/san-nodes")]
    assert sent[0][2] == {"newid": "100", "name": "lab-db1", "full": "1", "target": "node5"}
    assert sent[1][2] == {"tags": "debian"}  # 901's "template;debian" without "template"
    assert sent[2][2] == {"disk": "scsi0", "size": "+20G"}
    assert sent[3][2] == {"sid": "vm:100", "state": "started"}
    rule = sent[4][2]
    assert rule["type"] == "node-affinity" and rule["resources"].endswith(",vm:281,vm:100") and rule["digest"]


@pytest.mark.parametrize("body,msg", [
    ({**DEPLOY, "start_after": False, "ha": {"state": "started"}}, "HA state started starts the VM"),
    ({**DEPLOY, "ha": {"state": "stopped"}}, "with HA, starting means"),
    ({**DEPLOY, "ha": {"rule": "nope"}}, "No HA rule nope"),
    ({**DEPLOY, "resize": {"disk": "scsi5", "grow_gb": 1}}, "has no disk scsi5"),
    ({**DEPLOY, "resize": {"disk": "ide2", "grow_gb": 1}}, "has no disk ide2"),
])
def test_deploy_guard_rails(admin, upstream, body, msg):
    r = admin.post("/api/v1/templates/node4/901/deploy/plan", json=body, headers=H)
    assert r.status_code == 400 and msg in r.text
    assert writes_sent(upstream) == []


BAD_DEPLOY = [
    {**DEPLOY, "count": 0}, {**DEPLOY, "count": 11},
    {**DEPLOY, "names": ["a", "b", "c"]},  # both names and name_pattern
    {**{k: v for k, v in DEPLOY.items() if k != "name_pattern"}, "names": ["a", "b"]},  # count mismatch
    {**{k: v for k, v in DEPLOY.items() if k != "name_pattern"}, "names": ["a", "A", "b"]},  # duplicate
    {**{k: v for k, v in DEPLOY.items() if k != "name_pattern"}, "names": ["a", "b.c", "d"]},  # not a label
    {**DEPLOY, "name_pattern": "web"}, {**DEPLOY, "name_pattern": "web-{n}-{n}"}, {**DEPLOY, "name_pattern": "web_{n}"},
    {**DEPLOY, "target_node": "node2;x"},
    {**DEPLOY, "cloudinit": {**CI, "sshkeys": ["ssh-ed25519 notbase64!"]}},
    {**DEPLOY, "cloudinit": {**CI, "sshkeys": ["-----BEGIN OPENSSH PRIVATE KEY-----"]}},
    {**DEPLOY, "cloudinit": {**CI, "sshkeys": [KEY1 + "\n" + KEY2]}},
    {**DEPLOY, "cloudinit": {**CI, "sshkeys": [KEY1, KEY1]}},
    {**DEPLOY, "cloudinit": {**CI, "sshkeys": [fake_key(1, kind="ssh-dss")]}},
    {**DEPLOY, "cloudinit": {**CI, "user": "Root"}},
    {**DEPLOY, "cloudinit": {**CI, "ipconfig0": {"mode": "static", "ip": "10.20.0.200", "gw": "10.20.0.1"}}},
    {**DEPLOY, "cloudinit": {**CI, "ipconfig0": {"mode": "static", "ip": "10.20.0.200/24", "gw": "10.0.0.1"}}},
    {**DEPLOY, "cloudinit": {**CI, "ipconfig0": {"mode": "static", "ip": "10.20.0.200/24\n", "gw": "10.20.0.1"}}},
    {**DEPLOY, "cloudinit": {**CI, "ipconfig0": "ip=dhcp"}},
    {**DEPLOY, "cloudinit": {**CI, "nameserver": "8.8.8.8,1.1.1.1"}},
    {**DEPLOY, "cloudinit": {**CI, "searchdomain": "bad_domain"}},
    {**DEPLOY, "cloudinit": {**CI, "hostname": "x"}},
    {**DEPLOY, "memory": "8192"}, {**DEPLOY, "full": "yes"},
    {**DEPLOY, "storage": "local-lvm\n"},
    {**DEPLOY, "skiplock": True},
]


@pytest.mark.parametrize("body", BAD_DEPLOY, ids=range(len(BAD_DEPLOY)))
def test_bad_deploy_bodies_are_400(admin, upstream, audit_dir, body):
    r = admin.post("/api/v1/templates/node4/901/deploy", json=body, headers=H)
    assert r.status_code == 400, r.text
    assert writes_sent(upstream) == [] and audit_lines(audit_dir) == []


def test_deploy_names_taken(admin, upstream):
    r = admin.post("/api/v1/templates/node4/901/deploy", json={**DEPLOY, "name_pattern": "queue{n}"}, headers=H)
    assert (r.status_code, r.json()["detail"]) == (409, "Already in use: queue1, queue2")
    assert writes_sent(upstream) == []


def test_deploy_from_a_non_template_or_moved(admin):
    assert admin.post("/api/v1/templates/node4/214/deploy/plan", json=DEPLOY, headers=H).json()["error"] == "not_template"
    r = admin.post("/api/v1/templates/node2/901/deploy/plan", json=DEPLOY, headers=H)
    assert (r.status_code, r.json()["node"]) == (409, "node4")


def test_a_failed_clone_skips_the_rest(admin, upstream):
    upstream.cluster.fail_types = {"qmclone"}
    r = admin.post("/api/v1/templates/node4/901/deploy", json=DEPLOY, headers=H)
    job = wait_job(admin, r.json()["job"])
    assert job["status"] == "failed"
    c1, c2, c3 = job["chains"]
    assert [s["status"] for s in c1["steps"]] == ["failed", "skipped", "skipped"]
    assert (c2["status"], c3["status"]) == ("skipped", "skipped")
    assert c2["steps"][0]["detail"] == "Not run: an earlier VM failed"
    assert [p for _, p, _ in writes_sent(upstream)] == ["/nodes/node4/qemu/901/clone"]


def test_an_id_taken_meanwhile_moves_on_to_the_next_free_one(admin, upstream):
    def hook(req):
        # Someone takes 100 between the plan and the job's check just before the clone.
        if req.url.path.endswith("/cluster/nextid") and req.url.params.get("vmid") == "100":
            upstream.cluster.taken.add(100)
        return None
    upstream.hook = hook
    r = admin.post("/api/v1/templates/node4/901/deploy", json={**DEPLOY, "count": 1, "name_pattern": "z-{n}"}, headers=H)
    assert r.json()["vms"][0]["vmid"] == 100
    job = wait_job(admin, r.json()["job"])
    assert job["chains"][0]["vmid"] == 101 and job["chains"][0]["steps"][0]["detail"] == "VM ID 100 was taken meanwhile; using 101"
    assert writes_sent(upstream)[0][2]["newid"] == "101"


def test_a_write_without_answer_is_not_resent(admin, upstream):
    import httpx

    def hook(req):
        if req.method == "POST" and req.url.path.endswith("/config"):
            raise httpx.ReadTimeout("timed out", request=req)
        return None
    upstream.hook = hook
    r = admin.post("/api/v1/templates/node4/901/deploy", json={**DEPLOY, "count": 1, "name_pattern": "t-{n}"}, headers=H)
    job = wait_job(admin, r.json()["job"])
    st = job["chains"][0]["steps"]
    assert [s["status"] for s in st] == ["ok", "failed", "skipped"]
    assert "not sent again" in st[1]["detail"]
    assert sum(1 for c in upstream.calls if c.url.path.endswith("/config") and c.method == "POST") == 1


def test_audit_failure_mid_job_sends_nothing_more(admin, upstream, audit_dir):
    r = admin.post("/api/v1/templates/node4/901/deploy", json={**DEPLOY, "count": 1, "name_pattern": "a-{n}"}, headers=H)
    job_id = r.json()["job"]
    os.chmod(audit_dir, 0o500)
    try:
        job = wait_job(admin, job_id)
    finally:
        os.chmod(audit_dir, 0o750)
    # Depending on timing the clone may have been audited already; what matters: no unaudited call went out.
    lines = audit_lines(audit_dir)
    attempts = [x for x in lines if x["phase"] == "attempt" and "#" in x["route"]]
    assert len(writes_sent(upstream)) == len(attempts)
    assert job["status"] in ("failed", "ok")


def test_jobs_survive_a_restart_as_interrupted(make, settings, admin, upstream, state_dir):
    from app.jobs import Chain, Job, Step
    from dataclasses import asdict
    j = Job(id="0123456789abcdef", kind="deploy", title="Deploy x", user="u", oid="o", node="node4", created=1.0,
            chains=[Chain(vmid=100, name="x", node="node4", steps=[Step("clone", "Clone", status="running")], status="running")])
    (state_dir / "jobs.json").write_text(json.dumps([asdict(j)]))
    c = make(role="viewer")
    got = c.get("/api/v1/jobs/0123456789abcdef").json()["data"]
    assert got["status"] == "interrupted" and got["chains"][0]["steps"][0]["status"] == "interrupted"
    assert "oid" not in got
    assert c.get("/api/v1/jobs/not-a-job").status_code == 400
    assert c.get("/api/v1/jobs/0123456789abcdee").status_code == 404


def test_jobs_list(admin):
    r = admin.post("/api/v1/templates/node4/901/deploy", json={**DEPLOY, "count": 1, "name_pattern": "l-{n}"}, headers=H)
    wait_job(admin, r.json()["job"])
    rows = admin.get("/api/v1/jobs").json()["data"]
    assert [x["id"] for x in rows] == [r.json()["job"]]
    assert admin.get("/api/v1/jobs?since=1").status_code == 400


# ---- saved SSH keys ----

def test_ssh_keys_per_user(make, audit_dir, state_dir, jwks, clock):
    a = make(role="admin")
    assert a.get("/api/v1/me/sshkeys").json()["data"] == []
    r = a.post("/api/v1/me/sshkeys", json={"label": "laptop", "sshkey": KEY1}, headers=H)
    assert r.status_code == 201, r.text
    e = r.json()
    assert e["sha256"].startswith("SHA256:") and e["sshkey"] == KEY1 and e["type"] == "ssh-ed25519"
    assert a.post("/api/v1/me/sshkeys", json={"label": "again", "sshkey": KEY1}, headers=H).json()["detail"] == "this key is already saved"
    assert [x["label"] for x in a.get("/api/v1/me/sshkeys").json()["data"]] == ["laptop"]
    # Another person sees their own list only.
    other = make(role="admin", token=jwks.token(clock.wall(), role="admin", oid="11111111-2222-3333-4444-555555555555"))
    assert other.get("/api/v1/me/sshkeys").json()["data"] == []
    assert other.delete(f"/api/v1/me/sshkeys/{e['id']}", headers=H).status_code == 404
    assert a.delete(f"/api/v1/me/sshkeys/{e['id']}", headers=H).json() == {"ok": True}
    assert a.get("/api/v1/me/sshkeys").json()["data"] == []
    files = sorted(p.name for p in state_dir.iterdir() if p.name not in ("legacy-cluster", "cluster-ids.json"))  # CLU-01 review L4, V1
    assert all(f.startswith("sshkeys-") or f == "jobs.json" for f in files)
    assert oct(os.stat(state_dir / files[0]).st_mode & 0o777) == "0o640"
    lines = audit_lines(audit_dir)
    # add, the refused duplicate, the other person's refused delete, the delete
    assert [x["route"] for x in lines if x["phase"] == "attempt"] == ["/api/v1/me/sshkeys"] * 2 + ["/api/v1/me/sshkeys/{key_id}"] * 2
    assert KEY1.split()[1] not in json.dumps(lines)  # the audit names the fingerprint, not the key


@pytest.mark.parametrize("key", [
    "ssh-ed25519 AAAA", KEY1 + "\n", KEY1 + "\n" + KEY2, "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END",
    fake_key(3, kind="ssh-dss"), KEY1.replace("ssh-ed25519 ", "ssh-rsa "), "x" * 50,
])
def test_bad_ssh_keys(admin, key):
    r = admin.post("/api/v1/me/sshkeys", json={"label": "x", "sshkey": key}, headers=H)
    assert r.status_code == 400


def test_state_volume_unwritable(admin, state_dir):
    os.chmod(state_dir, 0o500)
    try:
        r = admin.post("/api/v1/me/sshkeys", json={"label": "laptop", "sshkey": KEY1}, headers=H)
    finally:
        os.chmod(state_dir, 0o750)
    assert (r.status_code, r.json()["error"]) == (500, "state_failed")


def test_ops_token_only_for_writes(admin, upstream):
    r = admin.post("/api/v1/templates/node4/901/deploy", json={**DEPLOY, "count": 1, "name_pattern": "o-{n}"}, headers=H)
    wait_job(admin, r.json()["job"])
    assert {w.headers["authorization"] for w in upstream.writes} == {f"PVEAPIToken={OPS_TOKEN_ID}={OPS_SECRET}"}
    assert {c.method for c in upstream.writes} <= {"POST", "PUT"}


# ---- HA start (PROV-01 review L1): the step follows the LRM's qmstart, on any node ----

HA_BODY = {**DEPLOY, "count": 1, "name_pattern": "lab-ha-{n}", "ha": {"state": "started"}}


def _ha_start(admin):
    r = admin.post("/api/v1/templates/node4/901/deploy", json=HA_BODY, headers=H)
    assert r.status_code == 202, r.text
    job = wait_job(admin, r.json()["job"])
    return job, job["chains"][0], next(x for x in job["chains"][0]["steps"] if x["key"] == "start")


def test_ha_start_follows_the_lrm_to_the_node_ha_chose(admin, upstream):
    upstream.cluster.ha_start_node = "node1"
    job, chain, start = _ha_start(admin)
    assert (job["status"], start["status"], start["detail"]) == ("ok", "ok", "HA placed it on node1")
    assert start["upid"].startswith("UPID:node1:") and chain["node"] == "node1"
    assert not any(p.endswith("/status/start") for _, p, _ in writes_sent(upstream))  # no second start


def test_ha_start_that_fails_fails_the_step(admin, upstream):
    upstream.cluster.fail_types = {"qmstart"}
    job, _, start = _ha_start(admin)
    assert (job["status"], start["status"]) == ("failed", "failed")
    assert start["detail"].startswith("HA placed it on node")
    assert "the start failed" in start["detail"]


def test_ha_error_state_fails_the_step(admin, upstream):
    upstream.cluster.ha_starts, upstream.cluster.ha_state = False, "error"
    job, _, start = _ha_start(admin)
    assert (job["status"], start["status"]) == ("failed", "failed")
    assert start["detail"].startswith("HA reports vm:100 in state error")


def test_ha_start_never_seen_is_a_warning_not_ok(make, settings, upstream):
    upstream.cluster.ha_starts = False
    admin = make(role="admin", with_settings=dataclasses.replace(settings, ha_start_timeout=0.05))
    job, chain, start = _ha_start(admin)
    assert (start["status"], start["upid"]) == ("warnings", None)
    assert start["detail"].startswith("Requested state started, not confirmed")
    assert job["status"] != "ok" and chain["status"] == "warnings"
