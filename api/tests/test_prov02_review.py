# SPDX-License-Identifier: AGPL-3.0-or-later
"""PROV-02: regression tests for its review. They reuse test_prov02's Rig (903 on LVM thick, digest-checked
PUT config); nothing here reaches a real system."""
from __future__ import annotations

import copy

import httpx
import pytest

from tests.conftest import WRITE_HEADERS as H
from tests.test_prov02 import NAME, T903, TO_VM, Rig, resource, writes_sent


@pytest.fixture
def admin(make):
    return make(role="admin")


@pytest.mark.parametrize("lock", ["backup", "clone", "migrate", "snapshot-delete"])
def test_regression_R1_a_locked_template_is_refused(admin, upstream, lock):
    """Regression test for review R1: a template with `lock: <x>` in its config (a backup or a
    linked clone being made from it right now) must be planned as not possible, with an inline reason, and the write
    must send no PUT config. (Before the fix it was planned as possible and Proxmox's own check_lock gave a raw 502.)"""
    Rig(upstream, {**T903, "lock": lock})
    p = admin.post(f"{TO_VM}/plan", headers=H).json()["data"]
    assert p["possible"] is False and any("lock" in b.lower() for b in p["blockers"]), p
    r = admin.post(TO_VM, json={"confirm": NAME}, headers=H)
    assert r.status_code == 409, r.text
    assert writes_sent(upstream) == []


def test_regression_R2_a_linked_clone_seen_only_in_the_current_config_is_found(admin, upstream):
    """Regression test for review R2: GET /nodes/{n}/qemu/{id}/config without `current=1`
    answers the config with pending changes applied. A running linked clone with a pending delete (or replacement) of
    its base-backed disk still runs on base-903-disk-1, though the pending view no longer lists it. The scan reads
    `current=1` as well, so it must find this clone and refuse. (Before the fix it read the pending view only.)"""
    rig = Rig(upstream)
    rig.add(302, "lab-linked-running", {})
    rig.res[302]["status"] = "running"
    current = {"name": "lab-linked-running", "digest": "%040x" % 302,
               "scsi0": "local-lvm:base-903-disk-1/vm-302-disk-0,size=80G"}
    pending_view = {"name": "lab-linked-running", "digest": "%040x" % 302}  # scsi0 has a pending delete
    real = rig.hook

    def hook(request: httpx.Request):
        if request.method == "GET" and request.url.path.endswith("/nodes/node4/qemu/302/config"):
            cur = request.url.params.get("current") in ("1", "true")
            return httpx.Response(200, json={"data": copy.deepcopy(current if cur else pending_view)})
        if request.method == "GET" and request.url.path.endswith("/nodes/node4/qemu/302/pending"):
            return httpx.Response(200, json={"data": [
                {"key": "scsi0", "value": current["scsi0"], "delete": 1}, {"key": "name", "value": current["name"]}]})
        return real(request)
    upstream.hook = hook
    p = admin.post(f"{TO_VM}/plan", headers=H).json()["data"]
    assert p["possible"] is False and any("302" in b for b in p["blockers"]), p
    assert admin.post(TO_VM, json={"confirm": NAME}, headers=H).status_code == 409
    assert writes_sent(upstream) == []


def test_regression_R3_containers_are_scanned_for_base_volumes(admin, upstream):
    """Regression test for review R3: the work order says "no guest config in the cluster
    references base-<vmid>-", so an LXC container (any node) with a mount point on a base-903- volume must be found
    and refuse the convert. (Before the fix the scan read QEMU configs only.) Proxmox does not make such a mount point
    itself (pct clones only CT templates), so this needs a hand-edited config; still, the check is cheap."""
    rig = Rig(upstream)
    ct = {"hostname": "ct-odd", "digest": "%040x" % 400, "rootfs": "local-lvm:vm-400-disk-0,size=8G",
          "mp0": "local-lvm:base-903-disk-1/vm-400-disk-1,mp=/data,size=80G"}
    rig.res[400] = {**resource(400, "ct-odd", {}, node="node5"), "id": "lxc/400", "type": "lxc"}
    real = rig.hook

    def hook(request: httpx.Request):
        if request.method == "GET" and request.url.path.endswith("/nodes/node5/lxc/400/config"):
            return httpx.Response(200, json={"data": ct})
        return real(request)
    upstream.hook = hook
    p = admin.post(f"{TO_VM}/plan", headers=H).json()["data"]
    assert p["possible"] is False and any("400" in b for b in p["blockers"]), p


# ---- these pin the parsing edge cases and kill mutants M10 and M33 ----

def test_review_a_vmid_that_is_a_prefix_of_another_is_not_confused():
    """91 vs 903: template 91 holding vm-903-disk-0 is not "its own" volume (kills M10); a clone of 903 is not a
    clone of 91 and vice versa (M11)."""
    from app.prov import base_volume_blockers, linked_clone_refs
    assert base_volume_blockers(91, {"scsi0": "local-lvm:vm-903-disk-0,size=8G"}, {"local-lvm": "lvmthin"}) != []
    assert base_volume_blockers(91, {"scsi0": "local-lvm:vm-91-disk-0,size=8G"}, {"local-lvm": "lvmthin"}) == []
    cfgs = {200: {"scsi0": "local-lvm:base-903-disk-0/vm-200-disk-0"}, 201: {"virtio0": "tank:base-91-disk-0/vm-201-disk-0"}}
    assert linked_clone_refs(91, cfgs) == [201]
    assert linked_clone_refs(903, cfgs) == [200]


@pytest.mark.parametrize("value", [
    "my-lvm-thin-2:base-903-disk-0,size=8G",                          # storage id with dashes
    "nfs-store:903/base-903-disk-0.qcow2,size=8G",                   # qcow2 on a file storage
    "nfs-store:903/base-903-disk-0.raw,size=8G",                     # raw
    "nfs-store:903/base-903-disk-0.vmdk,size=8G",                    # vmdk
    "ceph-vm:base-100-disk-0/base-903-disk-0,size=8G",                # template made from a linked clone
])
@pytest.mark.parametrize("slot", ["scsi0", "virtio3", "sata5", "ide1", "efidisk0", "tpmstate0", "unused0", "unused12"])
def test_review_base_volume_on_every_slot_and_name_shape(slot, value):
    from app.prov import base_volume_blockers
    assert base_volume_blockers(903, {slot: value}, {}) != []


@pytest.mark.parametrize("value", [
    "my-lvm-thin-2:base-903-disk-0/vm-200-disk-0,size=8G",
    "nfs-store:903/base-903-disk-0.qcow2/200/vm-200-disk-0.qcow2,size=8G",
    "nfs-store:903/base-903-disk-0.vmdk/200/vm-200-disk-0.vmdk",
])
@pytest.mark.parametrize("slot", ["scsi7", "virtio0", "sata0", "ide3", "efidisk0", "tpmstate0", "unused3"])
def test_review_linked_clone_on_every_slot_and_name_shape(slot, value):
    from app.prov import linked_clone_refs
    assert linked_clone_refs(903, {200: {slot: value}}) == [200]


def test_review_the_plan_warning_names_the_virtio_iso_of_the_chosen_node_only(admin, upstream):
    """The drivers-CD warning looks on the chosen node's ISO storages, not another node's `local` (kills M33)."""
    from tests.test_prov02 import BUILD
    win = {"volid": "local:iso/Win2025_STD_EN.iso", "size": 1, "ctime": 1, "content": "iso", "format": "iso"}
    vio = {"volid": "local:iso/virtio-win-0.1.999.iso", "size": 1, "ctime": 1, "content": "iso", "format": "iso"}

    def hook(request: httpx.Request):
        p = request.url.path
        if request.method == "GET" and "/storage/local/content" in p and request.url.params.get("content") == "iso":
            node = p.split("/nodes/")[1].split("/")[0]
            return httpx.Response(200, json={"data": [win] + ([vio] if node == "node2" else [])})
        return None
    upstream.hook = hook
    plan = admin.post("/api/v1/vms/plan", json={**BUILD, "node": "node4"}, headers=H).json()["data"]
    w = next(x for x in plan["warnings"] if x.startswith("Windows setup has no driver"))
    assert "no virtio-win*.iso is on an ISO storage of node4" in w and "0.1.999" not in w, w


def test_regression_R4_a_refused_template_call_keeps_the_build_tag(admin, upstream):
    """Regression test for review R4: when Proxmox refuses Convert to template on a
    template-build VM (here: locked), the VM stays an ordinary VM tagged "template-build", with its build banner and
    steps. The tag changes only in a job step after the template task ended well. (Before the fix the tags were PUT
    first, so a refused call left an ordinary VM tagged "template".)"""
    rig = Rig(upstream, {**T903, "tags": "windows;template-build"})
    del rig.cfgs[903]["template"]
    rig.res[903]["template"] = 0
    real = rig.hook

    def hook(request: httpx.Request):
        if request.method == "POST" and request.url.path.endswith("/nodes/node4/qemu/903/template"):
            return httpx.Response(500, json={"data": None, "message": "VM is locked (backup)\n"})
        return real(request)
    upstream.hook = hook
    r = admin.post("/api/v1/vms/node4/903/template", json={"confirm": NAME}, headers=H)
    assert r.status_code >= 400, r.text
    assert "template-build" in rig.cfgs[903]["tags"].split(";"), rig.cfgs[903]["tags"]
