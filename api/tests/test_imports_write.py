# SPDX-License-Identifier: AGPL-3.0-or-later
"""Importing an OVA or a disk image (app/imports.py): POST /imports/plan and POST /imports."""
import json
import re

import httpx
import pytest

from tests import apidoc
from tests.conftest import WRITE_HEADERS as H
from tests.importlab import EFI_LOST, ESX, GIB, LOCAL, MIB, Lab
from tests.test_prov import audit_lines, wait_job, writes_sent

ONE, TWO, EFI = LOCAL + "one-disk.ova", LOCAL + "two-disks.ova", LOCAL + "efi.ova"
NEVER = {"start", "live-restore", "args", "hookscript", "archive", "hostpci0", "force", "unique"}


@pytest.fixture
def lab(upstream):
    upstream.override = lab = Lab()
    return lab


@pytest.fixture
def admin(make, lab):
    return make(role="admin")


def body_for(c, volume, **changes):
    """What the dialog sends when nothing is changed in it."""
    d = c.get(f"/api/v1/nodes/node2/storage/{volume.split(':')[0]}/import", params={"volume": volume}).json()["data"]
    vm = d["vm"] or {"name": "from-disk", "ostype": "l26", "cores": 1, "sockets": 1, "memory": 1024, "bios": "seabios"}
    return {"node": "node2", "storage": volume.split(":")[0], "volume": volume, "seen": d["seen"], **{k: vm[k] for k in ("name", "ostype", "cores", "sockets", "memory", "bios")},
            "controller": "virtio-scsi", "target": "san-vm", "disks": [{"key": x["key"]} for x in d["disks"]],
            "nets": [{"key": x["key"], "bridge": "vmbr0", "model": "virtio"} for x in d["nets"]], "agent": True, **changes}


def plan(c, body, status=200):
    r = c.post("/api/v1/imports/plan", json=body, headers=H)
    assert r.status_code == status, r.text
    return r.json()["data"] if status == 200 else r.json()


def send(c, body, status=202):
    r = c.post("/api/v1/imports", json=body, headers=H)
    assert r.status_code == status, r.text
    return r.json()


def known_to_proxmox(params):
    return apidoc.check_call("POST", "/nodes/node2/qemu", {re.sub(r"^(scsi|sata|net)\d+$", r"\1[n]", k): str(v) for k, v in params.items()})


# ---- what is sent ----

def test_the_exact_call_for_an_ova(admin, upstream):
    body = body_for(admin, ONE)
    params = {"vmid": 100, "name": "shop-app", "ostype": "l26", "bios": "seabios", "machine": "pc", "scsihw": "virtio-scsi-single", "cores": 2, "sockets": 1,
              "cpu": "x86-64-v2-AES", "memory": "2048", "agent": "enabled=1", "net0": "virtio,bridge=vmbr0",
              "scsi0": f"san-vm:0,import-from={ONE}/one-disk-disk1.vmdk", "boot": "order=scsi0", "import-working-storage": "files-smb"}
    got = plan(admin, body)
    assert got == {"node": "node2", "vmid": 100, "bytes": 16 * GIB, "working_bytes": 16 * GIB, "warnings": [], "params": params,
                   "call": {"method": "POST", "path": "/nodes/node2/qemu", "params": params}}
    assert writes_sent(upstream) == []
    out = send(admin, body)
    assert (out["node"], out["vmid"], out["warnings"]) == ("node2", 100, []) and out["upid"].startswith("UPID:node2:")
    assert writes_sent(upstream) == [("POST", "/nodes/node2/qemu", {k: str(v) for k, v in params.items()})]
    assert known_to_proxmox(params) == []


def test_two_disks_two_cards_and_every_choice(admin):
    body = body_for(admin, TWO, controller="sata", vmid=700, name="erp-old", ostype="win10", cores=6, sockets=2, memory=4096, working="files-smb", tags=["old", "erp"], agent=False,
                    disks=[{"key": "scsi1", "storage": "files-smb"}, {"key": "scsi0"}],
                    nets=[{"key": "net0", "bridge": "vmbr0", "model": "e1000e", "keep_mac": True, "vlan": 20}, {"key": "net5", "bridge": "vmbr0", "model": "vmxnet3"}])
    got = plan(admin, body)
    p = got["params"]
    assert (p["sata0"], p["sata1"]) == (f"san-vm:0,import-from={TWO}/system.vmdk", f"files-smb:0,import-from={TWO}/data disk 2.vmdk")
    assert (p["net0"], p["net5"], p["boot"]) == ("e1000e=00:50:56:01:02:03,bridge=vmbr0,tag=20", "vmxnet3,bridge=vmbr0", "order=sata0")
    assert (p["vmid"], p["tags"], "agent" in p, "net1" in p) == (700, "old;erp", False, False)
    assert (got["bytes"], got["working_bytes"]) == (60 * GIB, 40 * GIB) and len(got["warnings"]) == 1 and "MAC" in got["warnings"][0]
    assert known_to_proxmox(p) == []


def test_a_disk_that_is_left_out(admin):
    got = plan(admin, body_for(admin, TWO, disks=[{"key": "scsi0", "take": False}, {"key": "scsi1"}]))
    assert got["params"]["scsi0"].endswith("/data disk 2.vmdk") and "scsi1" not in got["params"] and got["bytes"] == 40 * GIB


def test_uefi_and_windows_11(admin):
    got = plan(admin, body_for(admin, EFI, controller="sata", nets=[]))
    p = got["params"]
    assert (p["bios"], p["machine"], p["efidisk0"], p["tpmstate0"]) == ("ovmf", "q35", "san-vm:1,efitype=4m,pre-enrolled-keys=0", "san-vm:1,version=v2.0")
    assert got["warnings"] == [] and known_to_proxmox(p) == []
    assert "tpmstate0" not in plan(admin, body_for(admin, EFI, ostype="l26"))["params"]


@pytest.mark.parametrize("controller, scsihw, key", [("virtio-scsi", "virtio-scsi-single", "scsi0"), ("sata", "virtio-scsi-single", "sata0"), ("pvscsi", "pvscsi", "scsi0"), ("lsi", "lsi", "scsi0")])
def test_the_controllers(admin, controller, scsihw, key):
    p = plan(admin, body_for(admin, ONE, controller=controller))["params"]
    assert p["scsihw"] == scsihw and key in p


def test_a_plain_disk_image(admin, upstream):
    v = LOCAL + "disk.vmdk"
    got = plan(admin, body_for(admin, v))
    assert got["params"]["scsi0"] == f"san-vm:0,import-from={v}" and "import-working-storage" not in got["params"]
    assert (got["bytes"], got["working_bytes"]) == (300 * MIB, 0) and "not known" in got["warnings"][0]
    assert plan(admin, body_for(admin, LOCAL + "disk.raw"))["bytes"] == 4 * GIB
    send(admin, body_for(admin, v))


def test_what_is_never_sent(admin, upstream):
    """Not from the file either: this one has args, a hook script and a PCI device in its description."""
    v = LOCAL + "hostile.ova"
    body = body_for(admin, v)
    send(admin, body)
    [(_, _, p)] = writes_sent(upstream)
    assert not NEVER & set(p)
    assert set(p) == {"vmid", "name", "ostype", "bios", "machine", "scsihw", "cores", "sockets", "cpu", "memory", "agent", "net0", "net1", "scsi0", "scsi1", "boot", "import-working-storage"}
    assert [p["scsi0"], p["scsi1"]] == [f"san-vm:0,import-from={v}/ok.vmdk", f"san-vm:0,import-from={v}/big.vmdk"]


def test_windows_on_virtio_is_told(admin):
    got = plan(admin, body_for(admin, ONE, ostype="win10"))
    assert len(got["warnings"]) == 1 and "VirtIO SCSI disk" in got["warnings"][0]


def test_the_other_firmware_is_told(admin):
    assert "UEFI" in " ".join(plan(admin, body_for(admin, EFI, bios="seabios", ostype="l26"))["warnings"])


# ---- nobody but an admin ----

@pytest.mark.parametrize("route", ["/api/v1/imports/plan", "/api/v1/imports"])
def test_only_an_admin_gets_an_answer(make, lab, upstream, route):
    viewer = make(role="viewer")
    body = body_for(viewer, ONE)
    lab.asked.clear()
    for sent in (body, {"junk": 1}):  # before the body is read
        r = viewer.post(route, json=sent, headers=H)
        assert (r.status_code, r.json()["error"]) == (403, "forbidden") and "one-disk" not in r.text
    assert make(role=None).post(route, json=body, headers=H).status_code == 401
    admin = make(role="admin")
    assert admin.post(route, json=body).json()["error"] == "csrf"
    assert admin.post(route, json=body, headers={**H, "Origin": "https://elsewhere.example"}).json()["error"] == "csrf"
    assert lab.asked == [] and writes_sent(upstream) == []


def test_without_an_ops_token_nothing_is_imported(make, lab):
    c = make(role="admin", writes=False)
    assert send(c, body_for(c, ONE), 503)["error"] == "writes_not_configured"


# ---- refused ----

@pytest.mark.parametrize("change", [
    {"start": True}, {"args": "-S"}, {"import-from": ONE}, {"path": "/etc/shadow"}, {"hookscript": "local:snippets/x"}, {"name": "a b"}, {"name": "a,b"}, {"name": "x\n"},
    {"cores": "2"}, {"cores": 0}, {"cores": 129}, {"sockets": 5}, {"memory": 8}, {"vmid": 99}, {"ostype": "l27"}, {"bios": "uefi"}, {"controller": "ide"},
    {"target": "san-vm:vm-1"}, {"target": "san-vm,x=1"}, {"working": "../x"}, {"storage": "a/b"}, {"node": "node2/../node1"}, {"node": "auto"}, {"seen": "x" * 64}, {"seen": "a" * 63},
    {"disks": []}, {"disks": [{"key": "scsi0", "take": False}]}, {"disks": [{"key": "scsi0"}, {"key": "scsi0"}]}, {"disks": [{"key": "scsi0", "file": "x"}]},
    {"disks": [{"key": "scsi0", "volid": "san-vm:vm-214-disk-0"}]}, {"disks": [{"key": "scsi0", "storage": "a,b"}]},
    {"nets": [{"key": "net8", "bridge": "vmbr0", "model": "virtio"}]}, {"nets": [{"key": "net0", "bridge": "vmbr0,tag=1", "model": "virtio"}]},
    {"nets": [{"key": "net0", "bridge": "vmbr0", "model": "rtl8139"}]}, {"nets": [{"key": "net0", "bridge": "vmbr0", "model": "virtio", "vlan": 4095}]},
    {"nets": [{"key": "net0", "bridge": "vmbr0", "model": "virtio"}] * 2}, {"nets": [{"key": "net0", "bridge": "vmbr0", "model": "virtio", "macaddr": "00:50:56:01:02:03"}]},
    {"pool": "a b"}, {"tags": ["a;b"]}, {"tags": ["x", "X"]}, {"controller": "lsi", "bios": "ovmf"},
    # the right form, and not there
    {"target": "nowhere"}, {"target": "local"}, {"working": "san-vm"}, {"working": "nowhere"}, {"disks": [{"key": "scsi7"}]}, {"disks": [{"key": "scsi0"}, {"key": "scsi1"}]},
    {"disks": [{"key": "scsi0", "storage": "backup-a"}]}, {"nets": [{"key": "net0", "bridge": "vmbr99", "model": "virtio"}]},
    {"nets": [{"key": "net0", "bridge": "vmbr0", "model": "virtio", "keep_mac": True}]}, {"pool": "no-such"}, {"node": "node9"}, {"storage": "san-vm"}, {"memory": 4194304}],
    ids=lambda c: json.dumps(c)[:60])
def test_a_choice_that_is_refused(admin, upstream, change):
    body = body_for(admin, ONE, **change)
    for route in ("/api/v1/imports/plan", "/api/v1/imports"):
        r = admin.post(route, json=body, headers=H)
        assert (r.status_code, r.json()["error"]) in ((400, "bad_request"), (400, "no_node")), r.text
        assert r.json()["detail"]
    assert writes_sent(upstream) == []


def test_a_disk_that_is_not_mentioned(admin):
    assert "scsi0, scsi1" in plan(admin, body_for(admin, TWO, disks=[{"key": "scsi0"}]), 400)["detail"]


def test_sata_holds_six(admin, lab):
    v = LOCAL + "one-disk.ova"
    lab.things[v][1]["disks"] = {f"scsi{i}": {"volid": f"{v}/d{i}.vmdk", "size": "1024"} for i in range(7)}
    body = body_for(admin, v, controller="sata")
    assert "at most 6" in str(plan(admin, body, 400)["detail"])
    body["disks"][3]["take"] = False
    p = plan(admin, body)["params"]
    assert [p[f"sata{i}"].rsplit("/", 1)[1] for i in range(6)] == ["d0.vmdk", "d1.vmdk", "d2.vmdk", "d4.vmdk", "d5.vmdk", "d6.vmdk"]


@pytest.mark.parametrize("volume, code", [("no-disk.ova", "no_disk"), ("damaged.ova", "not_readable"), ("lonely.ovf", "not_readable"), (ESX + "busy/busy.vmx", "guest_running")])
def test_what_cannot_be_imported(admin, upstream, volume, code):
    v = volume if ":" in volume else LOCAL + volume
    got = send(admin, body_for(admin, v, disks=[{"key": "scsi0"}]), 409)
    assert (got["error"], got["code"]) == ("not_importable", code) and writes_sent(upstream) == []


def test_no_working_storage(admin, lab):
    lab.images = lab.images[:1]
    assert plan(admin, body_for(admin, ONE), 409)["code"] == "no_working_storage"
    assert plan(admin, body_for(admin, LOCAL + "disk.raw"))["vmid"] == 100  # which needs none


def test_the_working_storage_is_chosen_when_there_are_two(admin, lab):
    lab.images.append({**lab.images[1], "storage": "files-two"})
    assert "files-smb, files-two" in plan(admin, body_for(admin, ONE), 400)["detail"]
    assert plan(admin, body_for(admin, ONE, working="files-two"))["params"]["import-working-storage"] == "files-two"
    assert plan(admin, body_for(admin, LOCAL + "disk.raw", working="files-two"), 400)["error"] == "bad_request"


@pytest.mark.parametrize("storage, avail, target, needed", [("san-vm", 15, "san-vm", 16), ("files-smb", 15, "san-vm", 16), ("files-smb", 31, "files-smb", 32)])
def test_too_little_space(admin, lab, upstream, storage, avail, target, needed):
    """On the target, on the working storage, and on one that is both: the unpacked disk and the new one."""
    next(s for s in lab.images if s["storage"] == storage)["avail"] = avail * GIB
    got = send(admin, body_for(admin, ONE, target=target), 409)
    assert (got["error"], got["storage"], got["needed"], got["avail"]) == ("no_space", storage, needed * GIB, avail * GIB)
    assert f"{avail}.0 GiB" in got["detail"] and f"{needed}.0 GiB" in got["detail"] and writes_sent(upstream) == []
    next(s for s in lab.images if s["storage"] == storage)["avail"] = needed * GIB
    plan(admin, body_for(admin, ONE, target=target))


def test_a_vmid_and_a_name_that_are_taken(admin, upstream):
    assert plan(admin, body_for(admin, ONE, vmid=218), 409)["error"] == "vmid_taken"
    taken = next(r["name"] for r in upstream.cluster.resources if r.get("vmid") == 218)
    assert plan(admin, body_for(admin, ONE, name=taken.upper()), 409)["error"] == "name_taken"


def test_a_node_that_is_offline(admin, upstream):
    body = body_for(admin, ONE)
    next(r for r in upstream.cluster.resources if r.get("type") == "node" and r["node"] == "node2")["status"] = "offline"
    assert "offline" in plan(admin, body, 400)["detail"]


# ---- it changes between the plan and the import ----

@pytest.mark.parametrize("change", ["disk", "swap", "warning", "file"])
def test_a_description_that_changes(admin, lab, upstream, change):
    body = body_for(admin, ONE)
    plan(admin, body)
    size, meta = lab.things[ONE]
    if change == "disk":
        meta["disks"]["scsi0"]["volid"] = f"{ONE}/another.vmdk"
    elif change == "swap":
        lab.things[ONE] = (size, {**lab.things[TWO][1]})
    elif change == "warning":
        meta["warnings"].append(EFI_LOST)
    else:
        lab.things[ONE] = (size + 1, meta)
    got = send(admin, body, 409)
    assert got["error"] == "import_changed" and writes_sent(upstream) == []


def test_a_file_that_is_gone(admin, lab, upstream):
    body = body_for(admin, ONE)
    del lab.things[ONE]
    assert send(admin, body, 404)["error"] == "not_found" and writes_sent(upstream) == []


# ---- the audit log and the job ----

def test_the_audit_line_names_the_volume_the_node_and_the_vm(admin, audit_dir):
    out = send(admin, body_for(admin, TWO))
    attempt, result = [x for x in audit_lines(audit_dir) if x["route"] == "/api/v1/imports"]
    assert (attempt["phase"], attempt["target"]) == ("attempt", {"node": "node2", "volume": TWO, "vmid": None, "name": "shop-app"})
    assert (result["phase"], result["target"]) == ("result", {"node": "node2", "volume": TWO, "vmid": 100, "name": "shop-app", "job": out["job"]})
    assert result["result"] == {"status": 202, "upid": out["upid"]}
    assert [d["slot"] for d in attempt["params"]["disks"]] == ["scsi0", "scsi1"] and attempt["params"]["nets"][0]["slot"] == "net0"


def test_no_audit_line_no_import(admin, upstream, audit_dir):
    body = body_for(admin, ONE)
    audit_dir.rmdir()
    audit_dir.write_text("")
    assert send(admin, body, 500)["error"] == "audit_failed" and writes_sent(upstream) == []


def test_the_job_ends_with_the_task(admin):
    out = send(admin, body_for(admin, ONE))
    job = wait_job(admin, out["job"])
    assert (job["kind"], job["title"], job["status"]) == ("import", "Import shop-app", "ok")
    step = job["chains"][0]["steps"][0]
    assert (step["status"], step["upid"], step["node"], job["chains"][0]["vmid"]) == ("ok", out["upid"], "node2", 100)


def test_the_job_ends_with_warnings(admin, upstream):
    upstream.cluster.exitstatus = "WARNINGS: 1"
    job = wait_job(admin, send(admin, body_for(admin, ONE))["job"])
    assert job["status"] == "warnings" and "log" in job["chains"][0]["steps"][0]["detail"]


@pytest.mark.parametrize("left", [True, False])
def test_a_failed_import_says_what_is_left(admin, upstream, left):
    upstream.cluster.fail_types = {"qmcreate"}
    if left:
        upstream.cluster.polls_until_done = 3

        def hook(request):
            if request.method == "POST" and request.url.path.endswith("/nodes/node2/qemu"):
                upstream.cluster.resources = [*upstream.cluster.resources, {"type": "qemu", "vmid": 100, "node": "node2", "name": "shop-app", "status": "stopped"}]
        upstream.hook = hook
    job = wait_job(admin, send(admin, body_for(admin, ONE))["job"])
    detail = job["chains"][0]["steps"][0]["detail"]
    assert job["status"] == "failed" and "no space left" in detail
    assert (". VM 100 is left" in detail, ". No VM 100 is left" in detail) == (left, not left)
    assert [m for m, *_ in writes_sent(upstream)] == ["POST"]  # nothing is removed


@pytest.mark.parametrize("answer, status, error", [((400, "import-working-storage: no content"), 502, "pve_refused"), ((403, "Permission check failed"), 502, "pve_unauthorized"),
                                                   (None, 504, "write_uncertain")])
def test_proxmox_refuses_or_is_silent(admin, upstream, audit_dir, answer, status, error):
    def hook(request):
        if request.method == "POST":
            if answer is None:
                raise httpx.ReadTimeout("timed out", request=request)
            return httpx.Response(answer[0], json={"data": None, "message": answer[1]})
    upstream.hook = hook
    got = send(admin, body_for(admin, ONE), status)
    assert got["error"] == error and len(writes_sent(upstream)) == 1
    assert admin.get("/api/v1/jobs").json()["data"] == []
    assert audit_lines(audit_dir)[-1]["target"]["vmid"] == 100
    if error != "pve_refused":
        assert "VM 100" in got["detail"] or "AllocateSpace" in got["detail"]


# ---- the create form stays as it was ----

def test_the_create_form_still_takes_no_import(admin, upstream):
    from tests.test_prov import VM
    disk = VM["disks"][0]
    for bad in ({**VM, "disks": [{**disk, "import_from": ONE}]}, {**VM, "disks": [{**disk, "import-from": ONE}]}, {**VM, "disks": [{**disk, "storage": f"san-vm:0,import-from={ONE}"}]},
                {**VM, "import-working-storage": "files-smb"}):
        assert admin.post("/api/v1/vms", json=bad, headers=H).status_code == 400
    assert writes_sent(upstream) == []
