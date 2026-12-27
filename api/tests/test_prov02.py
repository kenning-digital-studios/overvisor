# SPDX-License-Identifier: AGPL-3.0-or-later
"""PROV-02: convert a template back to a VM; "New template" builds a VM to install first; the virtio-win drivers CD.

The template is VM 903 win11-template in the shape PROV-01 made it (fixtures/synthetic/vm903_config.json: on
san-vm, LVM thick, so its disks stayed vm-903-disk-N). The lvmthin, zfspool and dir variants (disks renamed
base-903-disk-N by `template_create`) and the linked clones are built from it here. Proxmox is tests/pvemock.py plus
a small stateful layer (`Rig`) for 903's config, the extra guests and the storages, which answers PUT …/config with
Proxmox's digest check."""
from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import parse_qsl

import httpx
import pytest

from tests import apidoc
from tests.conftest import WRITE_HEADERS
from tests.pvemock import RESOURCES, load

H = WRITE_HEADERS
ROOT = Path(__file__).resolve().parents[2]
GIB = 1024 ** 3
T903 = load("vm903_config")
NAME = "win11-template"
TO_VM = "/api/v1/vms/node4/903/convert-to-vm"
# Storages the cluster does not have, for the base-volume variants (types as in pve-storage's plugins).
EXTRA_STORAGE = [
    {"storage": "tank", "type": "zfspool", "content": "images,rootdir", "pool": "tank/vm"},
    {"storage": "vmdir", "type": "dir", "content": "images", "path": "/srv/vmdir"},
    {"storage": "ceph-vm", "type": "rbd", "content": "images", "shared": 1},
]


def resource(vmid: int, name: str, cfg: dict, node: str = "node4", status: str = "stopped") -> dict:
    return {"id": f"qemu/{vmid}", "type": "qemu", "vmid": vmid, "name": name, "node": node, "status": status,
            "template": int(bool(cfg.get("template"))), "tags": cfg.get("tags", ""), "maxcpu": int(cfg.get("cores", 1)),
            "maxmem": int(cfg.get("memory", 512)) * 1024 ** 2, "mem": 0, "cpu": 0, "uptime": 0, "maxdisk": 0, "disk": 0}


class Rig:
    """903 (and any extra guest) as Proxmox would hold it: GET config answers the current config with its digest,
    PUT config checks `digest` like PVE::QemuConfig (refuses "detected modified configuration") and applies `delete`
    and `tags`."""

    def __init__(self, upstream, cfg: dict | None = None, status: str = "stopped"):
        self.cfgs: dict[int, dict] = {903: copy.deepcopy(cfg or T903)}
        self.res: dict[int, dict] = {903: resource(903, NAME, self.cfgs[903], status=status)}
        self.unreadable: set[int] = set()
        self.puts: list[dict] = []
        upstream.hook = self.hook

    def add(self, vmid: int, name: str, cfg: dict, node: str = "node4") -> None:
        self.cfgs[vmid] = {"name": name, "digest": "%040x" % vmid, **cfg}
        self.res[vmid] = resource(vmid, name, self.cfgs[vmid], node=node)

    def touch(self, vmid: int = 903) -> None:
        """Someone else changes the config: a new digest."""
        self.cfgs[vmid]["digest"] = hashlib.sha1(json.dumps(self.cfgs[vmid], sort_keys=True).encode()).hexdigest()

    def hook(self, request: httpx.Request):
        path = request.url.path[len("/api2/json"):]
        ok = lambda data: httpx.Response(200, json={"data": data})  # noqa: E731
        if path == "/cluster/resources" and request.method == "GET":
            return ok([r for r in RESOURCES if r.get("vmid") not in self.res] + list(self.res.values()))
        if path == "/storage" and request.method == "GET":
            return ok((load("storage_cfg") or []) + EXTRA_STORAGE)
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/config", path)
        if m and int(m[2]) in self.cfgs:
            vmid = int(m[2])
            if request.method == "GET":
                if vmid in self.unreadable:
                    return httpx.Response(595, json={"data": None, "message": "no route to host"})
                return ok(copy.deepcopy(self.cfgs[vmid]))
            if request.method == "PUT":
                p = dict(parse_qsl(request.content.decode(), keep_blank_values=True))
                self.puts.append(p)
                cfg = self.cfgs[vmid]
                if p.get("digest") and p["digest"] != cfg.get("digest"):
                    return httpx.Response(500, json={"data": None, "message": "detected modified configuration - file changed by other user? Try again.\n"})
                for k in filter(None, p.get("delete", "").split(",")):
                    cfg.pop(k, None)
                if "tags" in p:
                    cfg["tags"] = p["tags"]
                self.touch(vmid)
                self.res[vmid].update(template=int(bool(cfg.get("template"))), tags=cfg.get("tags", ""))
                return ok(None)
        return None


@pytest.fixture
def admin(make):
    return make(role="admin")


def check(method, path, params):
    """apidoc's check, with indexed keys (ide2, net0, efidisk0 …) under their apidoc names (ide[n], net[n] …)."""
    named = {}
    for k, v in params.items():
        m = re.fullmatch(r"(ide|sata|scsi|virtio|net|unused|ipconfig)\d+", k)
        named[f"{m[1]}[n]" if m else k] = v
    return apidoc.check_call(method, path, named)


def writes_sent(upstream):
    return [c for c in upstream.ops_calls() if c[0] != "GET"]


def audit_lines(audit_dir):
    out = []
    for p in sorted(audit_dir.iterdir()):
        out += [json.loads(x) for x in p.read_text().splitlines()]
    return out


def based(cfg: dict, storage: str, *, file: bool = False, vmid: int = 903) -> dict:
    """903 as `template_create` leaves it on a storage with base images: every disk on `storage`, renamed
    base-<vmid>-disk-N (dir: <vmid>/base-<vmid>-disk-N.qcow2)."""
    out = dict(cfg)
    for k in ("efidisk0", "scsi0", "tpmstate0"):
        vol, *opts = out[k].split(",")
        n = re.search(r"disk-(\d+)", vol)[1]
        name = f"{vmid}/base-{vmid}-disk-{n}.qcow2" if file else f"base-{vmid}-disk-{n}"
        out[k] = ",".join([f"{storage}:{name}", *opts])
    return out


# ---- the pure functions ----

def test_the_903_fixture_has_only_its_own_volumes():
    from app.prov import base_volume_blockers, own_volumes
    assert [v["slot"] for v in own_volumes(T903)] == ["efidisk0", "scsi0", "tpmstate0"]  # the ISO (ide2) is not a disk
    assert base_volume_blockers(903, T903, {"san-vm": "lvm"}) == []


@pytest.mark.parametrize("storage,stype,file", [
    ("local-lvm", "lvmthin", False), ("tank", "zfspool", False), ("vmdir", "dir", True), ("ceph-vm", "rbd", False),
    ("files-smb", "cifs", True)])
def test_a_base_volume_on_each_storage_type_is_a_blocker(storage, stype, file):
    from app.prov import base_volume_blockers
    got = base_volume_blockers(903, based(T903, storage, file=file), {storage: stype})
    assert len(got) == 3  # efidisk0, scsi0 and tpmstate0 each
    assert all(f", {stype})" in x and "base image" in x for x in got)


def test_one_base_volume_among_own_ones_is_enough_and_unused_disks_count():
    from app.prov import base_volume_blockers
    cfg = {**T903, "tpmstate0": "local-lvm:base-903-disk-2,size=4M,version=v2.0"}
    assert [x.split(" ")[0] for x in base_volume_blockers(903, cfg, {})] == ["tpmstate0"]
    cfg = {**T903, "unused0": "local-lvm:base-903-disk-3"}
    assert [x.split(" ")[0] for x in base_volume_blockers(903, cfg, {})] == ["unused0"]
    # A template that was itself a linked clone: its disk lives on another template's base image.
    cfg = {**T903, "scsi0": "local-lvm:base-9000-disk-0/base-903-disk-1,size=80G"}
    assert "base image" in base_volume_blockers(903, cfg, {"local-lvm": "lvmthin"})[0]
    # Another VM's volume (not vm-903-…) is refused too.
    cfg = {**T903, "scsi1": "san-vm:vm-266-disk-0,size=8G"}
    assert base_volume_blockers(903, cfg, {})[0].endswith("is not a volume of VM 903")


def test_cdroms_paths_and_none_are_not_volumes():
    from app.prov import own_volumes
    cfg = {"ide0": "local:iso/virtio-win-0.1.285.iso,media=cdrom", "ide2": "none,media=cdrom",
           "ide3": "local-lvm:base-903-cloudinit,media=cdrom", "scsi1": "/dev/disk/by-id/ata-X,size=1T",
           "scsi0": "local-lvm:vm-903-disk-0,size=8G", "net0": "virtio,bridge=vmbr0"}
    assert own_volumes(cfg) == [{"slot": "scsi0", "storage": "local-lvm", "volume": "vm-903-disk-0"}]


def test_linked_clone_refs():
    from app.prov import linked_clone_refs
    cfgs = {
        200: {"scsi0": "local-lvm:base-903-disk-1/vm-200-disk-0,size=80G"},
        201: {"scsi0": "local-lvm:vm-201-disk-0,size=80G", "description": "cloned from base-903-disk-1 once"},
        202: {"unused0": "vmdir:903/base-903-disk-1.qcow2/202/vm-202-disk-0.qcow2"},
        203: {"scsi0": "local-lvm:base-91010-disk-0/vm-203-disk-0"},  # a different template (91010)
        903: {"scsi0": "local-lvm:base-903-disk-1"},
    }
    assert linked_clone_refs(903, cfgs) == [200, 202]


@pytest.mark.parametrize("tags,want", [
    ("template;windows", {"tags": "windows", "delete": "template"}),
    ("Template", {"delete": "template,tags"}),
    ("windows", {"delete": "template"}),
    (None, {"delete": "template"}),
])
def test_convert_to_vm_params(tags, want):
    from app.prov import convert_to_vm_params
    cfg = {"template": 1, "digest": "ab" * 20, **({"tags": tags} if tags else {})}
    assert convert_to_vm_params(cfg, "template") == {**want, "digest": "ab" * 20}


def test_template_tags_after_build():
    from app.prov import template_tags_after_build
    assert template_tags_after_build(["windows", "template-build"], "template") == ["windows", "template"]
    assert template_tags_after_build(["template", "Template-Build"], "template") == ["template"]
    assert template_tags_after_build(["windows"], "template") is None


# ---- convert to VM: refusals ----

def test_the_plan_of_903_shows_the_exact_call(admin, upstream):
    rig = Rig(upstream)
    r = admin.post(f"{TO_VM}/plan", headers=H)
    assert r.status_code == 200, r.text
    p = r.json()["data"]
    assert p["possible"] is True and p["blockers"] == [] and p["advice"] is None and p["name"] == NAME
    assert p["call"] == {"method": "PUT", "path": "/nodes/node4/qemu/903/config",
                         "params": {"tags": "windows", "delete": "template", "digest": T903["digest"]}}
    assert p["checked"] == sum(1 for r in RESOURCES if r["type"] in ("qemu", "lxc") and r["vmid"] != 903)
    assert writes_sent(upstream) == [] and rig.puts == []  # planning sends nothing


def test_the_plan_is_behind_the_plan_gate(make, upstream):
    Rig(upstream)
    assert make(role="admin").post(f"{TO_VM}/plan").status_code == 403  # no intent header
    assert make(role="viewer").post(f"{TO_VM}/plan", headers=H).status_code == 403


@pytest.mark.parametrize("storage,file", [("local-lvm", False), ("tank", False), ("vmdir", True)])
def test_refused_with_base_volumes(admin, upstream, audit_dir, storage, file):
    Rig(upstream, based(T903, storage, file=file))
    p = admin.post(f"{TO_VM}/plan", headers=H).json()["data"]
    assert p["possible"] is False and len(p["blockers"]) == 3
    assert p["advice"] == "To get an editable VM from it, use Deploy from template with a full clone"
    r = admin.post(TO_VM, json={"confirm": NAME}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "not_convertible")
    assert "Deploy from template with a full clone" in r.json()["detail"] and len(r.json()["reasons"]) == 3
    assert writes_sent(upstream) == []
    lines = audit_lines(audit_dir)
    assert [(x["phase"], x.get("result", {}).get("status")) for x in lines] == [("attempt", None), ("result", 409)]


def test_refused_with_a_linked_clone(admin, upstream):
    rig = Rig(upstream)
    # 903's own disks are vm-903-… (LVM), yet some guest uses a base-903-… volume: refused all the same.
    rig.add(300, "lab-linked", {"scsi0": "local-lvm:base-903-disk-1/vm-300-disk-0,size=80G"}, node="node5")
    p = admin.post(f"{TO_VM}/plan", headers=H).json()["data"]
    assert p["blockers"] == ["Linked clones use its base images: VM 300 (lab-linked)"]
    r = admin.post(TO_VM, json={"confirm": NAME}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "not_convertible")
    assert writes_sent(upstream) == []


def test_refused_when_a_config_cannot_be_read(admin, upstream):
    rig = Rig(upstream)
    rig.add(301, "lab-x", {"scsi0": "local-lvm:vm-301-disk-0"})
    rig.unreadable.add(301)
    p = admin.post(f"{TO_VM}/plan", headers=H).json()["data"]
    assert p["blockers"] == ["The configs of VM 301 could not be read, so linked clones of it cannot be ruled out"]
    assert admin.post(TO_VM, json={"confirm": NAME}, headers=H).status_code == 409
    assert writes_sent(upstream) == []


def test_refused_when_running(admin, upstream):
    Rig(upstream, status="running")
    for path, body in ((f"{TO_VM}/plan", None), (TO_VM, {"confirm": NAME})):
        r = admin.post(path, json=body, headers=H)
        assert (r.status_code, r.json()["error"]) == (409, "running"), r.text
    assert writes_sent(upstream) == []


def test_refused_when_not_a_template(admin, upstream):
    # VM 266 (queue2) is an ordinary VM in the example data
    r = admin.post("/api/v1/vms/node4/266/convert-to-vm", json={"confirm": "queue2"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "not_template")
    assert admin.post("/api/v1/vms/node4/266/convert-to-vm/plan", headers=H).json()["error"] == "not_template"
    assert writes_sent(upstream) == []


def test_refused_without_the_typed_name_and_on_the_wrong_node(admin, upstream):
    Rig(upstream)
    r = admin.post(TO_VM, json={"confirm": "win11-26h2-TEMPLATE"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "confirm_mismatch")
    r = admin.post(TO_VM, json={}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "confirm_mismatch")
    r = admin.post("/api/v1/vms/node2/903/convert-to-vm", json={"confirm": NAME}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "moved")
    assert admin.post(TO_VM, json={"confirm": NAME, "force": True}, headers=H).status_code == 400
    assert writes_sent(upstream) == []


def test_refused_on_digest_mismatch(admin, upstream, audit_dir):
    rig = Rig(upstream)
    real = rig.hook

    def racing(request):  # someone changes 903 between our read and our PUT
        if request.method == "PUT":
            rig.touch()
        return real(request)
    upstream.hook = racing
    r = admin.post(TO_VM, json={"confirm": NAME}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "conflict"), r.text
    assert "nothing was changed" in r.json()["detail"]
    assert rig.cfgs[903]["template"] == 1  # still a template
    assert [m for m, _, _ in writes_sent(upstream)] == ["PUT"]
    assert audit_lines(audit_dir)[-1]["result"]["status"] == 409


def test_writes_need_the_gate(make, upstream):
    Rig(upstream)
    assert make(role="viewer").post(TO_VM, json={"confirm": NAME}, headers=H).status_code == 403
    assert make(role="admin").post(TO_VM, json={"confirm": NAME}).status_code == 403
    assert make(role="admin", writes=False).post(TO_VM, json={"confirm": NAME}, headers=H).status_code == 503
    assert writes_sent(upstream) == []


# ---- convert to VM: success ----

def test_903_becomes_a_vm_with_one_compare_and_set_call(admin, upstream, audit_dir):
    rig = Rig(upstream)
    r = admin.post(TO_VM, json={"confirm": NAME}, headers=H)
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True and r.json()["vmid"] == 903
    sent = writes_sent(upstream)
    assert sent == [("PUT", "/nodes/node4/qemu/903/config", {"tags": "windows", "delete": "template", "digest": T903["digest"]})]
    assert check(*sent[0]) == []
    assert "template" not in rig.cfgs[903] and rig.cfgs[903]["tags"] == "windows"
    # The disks are untouched (no rename, no move) and the template's other settings stay.
    for k in ("efidisk0", "scsi0", "tpmstate0", "ide2", "boot"):
        assert rig.cfgs[903][k] == T903[k]
    lines = audit_lines(audit_dir)
    assert [(x["route"], x["phase"], x.get("result", {}).get("status")) for x in lines] == [
        ("/api/v1/vms/{node}/{vmid}/convert-to-vm", "attempt", None), ("/api/v1/vms/{node}/{vmid}/convert-to-vm", "result", 200)]
    assert lines[0]["target"] == {"node": "node4", "vmid": 903}
    # Now a VM: the plan says so, and converting it to a template is possible again.
    assert admin.post(f"{TO_VM}/plan", headers=H).json()["error"] == "not_template"


def test_only_the_template_tag_is_dropped(admin, upstream):
    rig = Rig(upstream, {**T903, "tags": "template"})
    assert admin.post(TO_VM, json={"confirm": NAME}, headers=H).status_code == 200
    assert writes_sent(upstream)[0][2] == {"delete": "template,tags", "digest": T903["digest"]}
    assert "tags" not in rig.cfgs[903]


def test_over_the_cluster_prefix(admin, upstream):
    Rig(upstream)
    r = admin.post("/api/v1/clusters/acme-lab/vms/node4/903/convert-to-vm", json={"confirm": NAME}, headers=H)
    assert r.status_code == 200, r.text


# ---- New template: a VM to install first (template-build) ----

BUILD = {
    "node": "auto", "name": "win11-build", "ostype": "win11", "iso": "local:iso/Win2025_STD_EN.iso",
    "cores": 4, "sockets": 1, "cpu": "x86-64-v2-AES", "memory": 8192,
    "disks": [{"bus": "scsi", "storage": "san-vm", "size_gb": 80, "iothread": True}],
    "nets": [{"model": "virtio", "bridge": "vmbr0"}], "bios": "ovmf", "machine": "q35",
    "efidisk": {"storage": "san-vm", "efitype": "4m", "pre_enrolled_keys": True},
    "tpm": {"storage": "san-vm", "version": "v2.0"},
    "scsihw": "virtio-scsi-single", "agent": True, "start_after": False, "as_template": True,
    "tags": ["template", "windows"],
}


def test_new_template_with_an_iso_creates_a_template_build_vm_and_does_not_convert(admin, upstream):
    plan = admin.post("/api/v1/vms/plan", json=BUILD, headers=H).json()["data"]
    assert plan["steps"] == ["create"] and plan["template_build"] is True
    assert plan["params"]["tags"] == "windows;template-build"
    r = admin.post("/api/v1/vms", json=BUILD, headers=H)
    assert r.status_code == 202, r.text
    assert "upid" in r.json() and "job" not in r.json() and r.json()["template_build"] is True
    sent = writes_sent(upstream)
    assert [(m, p) for m, p, _ in sent] == [("POST", f"/nodes/{r.json()['node']}/qemu")]
    assert sent[0][2]["tags"] == "windows;template-build" and "template" not in sent[0][2]
    assert check(*sent[0]) == []


def test_convert_now_keeps_the_one_step_job_with_a_warning(admin, upstream):
    plan = admin.post("/api/v1/vms/plan", json={**BUILD, "convert_now": True}, headers=H).json()["data"]
    assert plan["steps"] == ["create", "template"] and plan["template_build"] is False
    assert plan["params"]["tags"] == "template;windows"
    assert any(w.startswith("Convert immediately: a template never runs") for w in plan["warnings"])
    r = admin.post("/api/v1/vms", json={**BUILD, "convert_now": True}, headers=H)
    assert "job" in r.json()


def test_convert_now_needs_as_template(admin):
    r = admin.post("/api/v1/vms/plan", json={**BUILD, "as_template": False, "convert_now": True}, headers=H)
    assert r.status_code == 400


def test_convert_to_template_turns_template_build_into_template(admin, upstream, audit_dir):
    """Review R4: the template call first; the tag (template-build -> template) only after its task ended well, as
    the job's second step, with the digest of the config read then."""
    from tests.test_prov import wait_job
    rig = Rig(upstream, {**T903, "tags": "windows;template-build", "template": 0})
    del rig.cfgs[903]["template"]
    rig.res[903]["template"] = 0
    r = admin.post("/api/v1/vms/node4/903/template", json={"confirm": NAME}, headers=H)
    assert r.status_code == 202, r.text
    assert r.json()["upid"] and r.json()["job"]
    j = wait_job(admin, r.json()["job"])
    assert j["status"] == "ok", j
    assert [s["key"] for s in j["chains"][0]["steps"]] == ["template", "tags"]
    sent = writes_sent(upstream)
    assert [(m, p) for m, p, _ in sent] == [("POST", "/nodes/node4/qemu/903/template"), ("PUT", "/nodes/node4/qemu/903/config")]
    assert sent[1][2] == {"tags": "windows;template", "digest": T903["digest"]}
    assert check(*sent[1]) == []
    assert rig.cfgs[903]["tags"] == "windows;template"
    lines = audit_lines(audit_dir)
    assert [x["phase"] for x in lines] == ["attempt", "result", "attempt", "result"]
    assert lines[1]["result"]["upid"] and lines[2]["route"].endswith("#tags")


def test_convert_to_template_keeps_the_build_tag_when_the_task_fails(admin, upstream):
    """Review R4: the template task ends in an error: no tag change; the VM stays template-build."""
    from tests.test_prov import wait_job
    rig = Rig(upstream, {**T903, "tags": "windows;template-build"})
    del rig.cfgs[903]["template"]
    rig.res[903]["template"] = 0
    upstream.cluster.exitstatus = "VM is locked (backup)"
    r = admin.post("/api/v1/vms/node4/903/template", json={"confirm": NAME}, headers=H)
    assert r.status_code == 202, r.text
    j = wait_job(admin, r.json()["job"])
    assert j["status"] == "failed"
    assert [s["status"] for s in j["chains"][0]["steps"]] == ["failed", "skipped"]
    assert [(m, p) for m, p, _ in writes_sent(upstream)] == [("POST", "/nodes/node4/qemu/903/template")]
    assert rig.cfgs[903]["tags"] == "windows;template-build"


def test_convert_to_template_without_the_build_tag_sends_only_the_template_call(admin, upstream):
    rig = Rig(upstream, {**T903, "tags": "windows"})
    del rig.cfgs[903]["template"]
    rig.res[903]["template"] = 0
    assert admin.post("/api/v1/vms/node4/903/template", json={"confirm": NAME}, headers=H).status_code == 202
    assert [(m, p) for m, p, _ in writes_sent(upstream)] == [("POST", "/nodes/node4/qemu/903/template")]


def test_convert_to_template_tag_step_is_a_compare_and_set(admin, upstream):
    """The tag PUT carries the digest of the config read after the task: a change in between makes Proxmox refuse
    it, the step fails, and the tag stays (nothing is overwritten)."""
    from tests.test_prov import wait_job
    rig = Rig(upstream, {**T903, "tags": "template-build"})
    del rig.cfgs[903]["template"]
    rig.res[903]["template"] = 0
    real = rig.hook

    def racing(request):
        if request.method == "PUT":
            rig.touch()
        return real(request)
    upstream.hook = racing
    r = admin.post("/api/v1/vms/node4/903/template", json={"confirm": NAME}, headers=H)
    assert r.status_code == 202, r.text
    j = wait_job(admin, r.json()["job"])
    assert j["status"] == "failed"
    steps = j["chains"][0]["steps"]
    assert steps[0]["status"] == "ok" and steps[1]["status"] == "failed" and "modified" in steps[1]["detail"]
    # Re-review RR3: the failed step says how to retry (the Template banner's Tag as template).
    assert "still tagged template-build" in steps[1]["detail"] and "Tag as template" in steps[1]["detail"]
    assert rig.cfgs[903]["tags"] == "template-build"


def test_retag_of_a_template_left_with_the_build_tag(admin, upstream):
    """Re-review RR3: the one-click retry (TemplateView's RetagBuild) is the Options route on the template: tags only,
    with the config's digest, so a change in between is refused rather than overwritten."""
    rig = Rig(upstream, {**T903, "tags": "windows;template-build"})
    digest = rig.cfgs[903]["digest"]
    r = admin.put("/api/v1/vms/node4/903/options", json={"tags": ["windows", "template"], "digest": digest}, headers=H)
    assert r.status_code == 200, r.text
    sent = writes_sent(upstream)
    assert [(m, p) for m, p, _ in sent] == [("PUT", "/nodes/node4/qemu/903/config")]
    assert sent[0][2] == {"tags": "windows;template", "digest": digest}
    assert rig.cfgs[903]["tags"] == "windows;template"


# ---- the virtio-win drivers CD ----

def test_windows_on_virtio_without_the_drivers_cd_warns_and_names_the_iso(admin):
    plan = admin.post("/api/v1/vms/plan", json=BUILD, headers=H).json()["data"]
    w = next(x for x in plan["warnings"] if x.startswith("Windows setup has no driver"))
    assert "VirtIO SCSI disk or the VirtIO network card" in w
    assert f"virtio-win-0.1.285.iso is on local on {plan['node']}" in w


def test_the_drivers_cd_is_ide0_and_not_in_the_boot_order(admin, upstream):
    body = {**BUILD, "virtio_iso": "local:iso/virtio-win-0.1.285.iso"}
    plan = admin.post("/api/v1/vms/plan", json=body, headers=H).json()["data"]
    assert plan["params"]["ide0"] == "local:iso/virtio-win-0.1.285.iso,media=cdrom"
    assert plan["params"]["ide2"] == "local:iso/Win2025_STD_EN.iso,media=cdrom"
    assert plan["params"]["boot"] == "order=scsi0;ide2;net0"
    assert not any(x.startswith("Windows setup has no driver") for x in plan["warnings"])
    r = admin.post("/api/v1/vms", json=body, headers=H)
    assert r.status_code == 202
    assert check(*writes_sent(upstream)[0]) == []


def test_linux_and_non_virtio_windows_do_not_warn(admin):
    lin = {**BUILD, "ostype": "l26", "bios": "seabios", "efidisk": None, "tpm": None}
    assert not any("virtio-win" in w for w in admin.post("/api/v1/vms/plan", json=lin, headers=H).json()["data"]["warnings"])
    sata = {**BUILD, "disks": [{"bus": "sata", "storage": "san-vm", "size_gb": 80}], "nets": [{"model": "e1000e", "bridge": "vmbr0"}]}
    assert not any("virtio-win" in w for w in admin.post("/api/v1/vms/plan", json=sata, headers=H).json()["data"]["warnings"])


@pytest.mark.parametrize("bad", [
    "local:iso/Win2025_STD_EN.iso",          # not a virtio-win ISO
    "local:iso/../virtio-win.iso",
    "local:iso/virtio-win-0.1.285.iso\n",
    "local:vztmpl/virtio-win.iso",
])
def test_bad_drivers_cd_values_are_400(admin, upstream, bad):
    assert admin.post("/api/v1/vms/plan", json={**BUILD, "virtio_iso": bad}, headers=H).status_code == 400


def test_the_drivers_cd_must_be_on_the_node(admin, upstream):
    r = admin.post("/api/v1/vms/plan", json={**BUILD, "virtio_iso": "local:iso/virtio-win-0.1.999.iso"}, headers=H)
    assert r.status_code == 400 and "virtio-win-0.1.999.iso is not on local of any online node" in r.json()["detail"]


def test_the_drivers_cd_counts_as_an_ide_device(admin):
    disks = [{"bus": "ide", "storage": "san-vm", "size_gb": 8}] * 3
    r = admin.post("/api/v1/vms/plan", json={**BUILD, "disks": disks, "virtio_iso": "local:iso/virtio-win-0.1.285.iso"}, headers=H)
    assert r.status_code == 400 and "at most 4 ide devices" in r.text


# ---- PROV-02 review fixes (R1-R4, L1, the EFI ms-cert follow-up); the review's own tests are test_prov02_review.py ----

def test_the_write_scans_again_right_before_the_put(admin, upstream):
    """Review L1: a linked clone made after the plan's scan (the template's digest does not change) is caught by the
    scan the write runs just before the PUT."""
    rig = Rig(upstream)
    rig.add(303, "lab-late-clone", {"scsi0": "local-lvm:vm-303-disk-0"})
    reads = {"n": 0}
    real = rig.hook

    def hook(request: httpx.Request):
        if request.method == "GET" and request.url.path.endswith("/nodes/node4/qemu/303/config"):
            reads["n"] += 1
            if reads["n"] > 2:  # the plan's two reads (current, pending) see no clone; later ones do
                return httpx.Response(200, json={"data": {**rig.cfgs[303], "scsi0": "local-lvm:base-903-disk-1/vm-303-disk-0"}})
        return real(request)
    upstream.hook = hook
    r = admin.post(TO_VM, json={"confirm": NAME}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "not_convertible"), r.text
    assert any("VM 303" in x for x in r.json()["reasons"])
    assert writes_sent(upstream) == []


def test_the_scan_reads_current_and_pending_of_containers_too(admin, upstream):
    """Review R2 + R3: a container's current config (current=1) is read as well as its pending view."""
    rig = Rig(upstream)
    rig.res[401] = {**resource(401, "ct-pending", {}, node="node2"), "id": "lxc/401", "type": "lxc"}
    seen = []
    real = rig.hook

    def hook(request: httpx.Request):
        if request.method == "GET" and request.url.path.endswith("/nodes/node2/lxc/401/config"):
            cur = request.url.params.get("current") == "1"
            seen.append(cur)
            cfg = {"hostname": "ct-pending", "rootfs": "local-lvm:vm-401-disk-0,size=8G"}
            if cur:
                cfg["mp1"] = "local-lvm:base-903-disk-1/vm-401-disk-1,mp=/x"
            return httpx.Response(200, json={"data": cfg})
        return real(request)
    upstream.hook = hook
    p = admin.post(f"{TO_VM}/plan", headers=H).json()["data"]
    assert sorted(seen) == [False, True]
    assert "Linked clones use its base images: CT 401 (ct-pending)" in p["blockers"]


def test_a_locked_template_says_why_and_what_to_do(admin, upstream):
    Rig(upstream, {**T903, "lock": "backup"})
    p = admin.post(f"{TO_VM}/plan", headers=H).json()["data"]
    assert p["blockers"][0].startswith("It is locked (backup)") and "Wait until that task ends" in p["blockers"][0]
    r = admin.post(TO_VM, json={"confirm": NAME}, headers=H)
    assert r.json()["error"] == "not_convertible" and r.json()["reasons"] == p["blockers"]


def test_linked_clone_refs_takes_several_views_and_container_keys():
    from app.prov import linked_clone_refs
    cfgs = {200: [{"scsi0": "a:vm-200-disk-0"}, {"scsi0": "a:base-903-disk-0/vm-200-disk-0"}],
            400: {"rootfs": "a:base-903-disk-0/vm-400-disk-0"}, 401: {"mp3": "a:base-903-disk-1/vm-401-disk-3,mp=/d"},
            402: {"unused0": "a:base-903-disk-2/vm-402-disk-1"}, 403: [{"mp0": "/srv/data,mp=/d"}, {}],
            404: {"hostname": "base-903-disk-0"}}
    assert linked_clone_refs(903, cfgs) == [200, 400, 401, 402]


EFI_WIN = {**BUILD, "efidisk": {"storage": "san-vm", "efitype": "4m", "pre_enrolled_keys": True}}


def test_new_vm_efi_disk_sends_no_ms_cert(admin, upstream):
    """Re-review RR1: efidisk0's ms-cert is an "informational marker" Proxmox sets itself (apidoc 9.3.1; VM 903 was
    created without it and stored ms-cert=2023k). The create sends efitype and pre-enrolled-keys only, and every
    option inside the property string is one the apidoc's efidisk0 format knows."""
    plan = admin.post("/api/v1/vms/plan", json=EFI_WIN, headers=H).json()["data"]
    assert plan["params"]["efidisk0"] == "san-vm:1,efitype=4m,pre-enrolled-keys=1"
    r = admin.post("/api/v1/vms", json=EFI_WIN, headers=H)
    assert r.status_code == 202, r.text
    sent = writes_sent(upstream)
    assert sent[0][2]["efidisk0"] == "san-vm:1,efitype=4m,pre-enrolled-keys=1"
    assert "ms-cert" not in str(sent)
    assert check("POST", "/nodes/{node}/qemu", {k: str(v) for k, v in plan["params"].items()}) == []
    # apidoc.check_call does not look inside a property string: check efidisk0's options against its format here.
    fmt = apidoc.properties("/nodes/{node}/qemu", "POST")[0]["efidisk0"]["format"]
    for opt in plan["params"]["efidisk0"].split(",")[1:]:
        k, v = opt.split("=")
        assert k in fmt, k
        if "enum" in fmt[k]:
            assert v in fmt[k]["enum"], (k, v)
    assert "informational" in fmt["ms-cert"]["description"].lower()


@pytest.mark.parametrize("cert", ["2023k", "2011", "2023w"])
def test_ms_cert_in_the_body_is_refused(admin, upstream, cert):
    """Re-review RR1: there is no ms_cert field: a body with one is refused (400) and nothing is sent."""
    efi = {**EFI_WIN["efidisk"], "ms_cert": cert}
    assert admin.post("/api/v1/vms/plan", json={**BUILD, "efidisk": efi}, headers=H).status_code == 400
    assert admin.post("/api/v1/vms", json={**BUILD, "efidisk": efi}, headers=H).status_code == 400
    assert writes_sent(upstream) == []
