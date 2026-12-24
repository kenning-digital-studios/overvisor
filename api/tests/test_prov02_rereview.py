# SPDX-License-Identifier: AGPL-3.0-or-later
"""PROV-02 re-review: tests that close the two gaps the mutation run found in the review
fixes. Both pass (the product code is right); each kills a mutant that every earlier test let survive. They reuse test_prov02's Rig; nothing here reaches a real system."""
from __future__ import annotations

import httpx
import pytest

from tests.conftest import WRITE_HEADERS as H
from tests.test_prov02 import NAME, T903, TO_VM, Rig, writes_sent


@pytest.fixture
def admin(make):
    return make(role="admin")


def test_rereview_a_guest_unreadable_only_at_the_rescan_refuses(admin, upstream):
    """Review L1's re-scan: a guest whose config can be read by the plan's scan but not by the re-scan right before
    the PUT must still refuse (a linked clone cannot be ruled out). Kills N11 (the re-scan honours only the
    "Linked clones" blocker and drops the "could not be read" one)."""
    rig = Rig(upstream)
    rig.add(303, "lab-flaky", {"scsi0": "local-lvm:vm-303-disk-0"})
    reads = {"n": 0}
    real = rig.hook

    def hook(request: httpx.Request):
        if request.method == "GET" and request.url.path.endswith("/nodes/node4/qemu/303/config"):
            reads["n"] += 1
            if reads["n"] > 2:  # the plan's two reads (current, pending) work; the re-scan's do not
                return httpx.Response(595, json={"data": None, "message": "no route to host"})
        return real(request)
    upstream.hook = hook
    r = admin.post(TO_VM, json={"confirm": NAME}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "not_convertible"), r.text
    assert any("VM 303" in x and "could not be read" in x for x in r.json()["reasons"]), r.json()
    assert writes_sent(upstream) == []


def test_rereview_the_tag_step_uses_the_digest_of_the_config_after_the_task(admin, upstream):
    """Review R4: on Proxmox, `template_create` writes the VM's config (template: 1, renamed disks), so its digest
    changes during the template task. The tag step must PUT with the digest of a config read after the task; the
    one read before the task is stale and Proxmox would refuse it. The Rig's template task did not change the
    digest, so N16 (tag PUT with the pre-task digest) survived every earlier test."""
    from tests.test_prov import wait_job
    rig = Rig(upstream, {**T903, "tags": "windows;template-build"})
    del rig.cfgs[903]["template"]
    rig.res[903]["template"] = 0
    before = rig.cfgs[903]["digest"]
    real = rig.hook

    def hook(request: httpx.Request):
        if request.method == "POST" and request.url.path.endswith("/nodes/node4/qemu/903/template"):
            rig.cfgs[903]["template"] = 1  # what template_create writes
            rig.touch()
        return real(request)
    upstream.hook = hook
    r = admin.post("/api/v1/vms/node4/903/template", json={"confirm": NAME}, headers=H)
    assert r.status_code == 202, r.text
    j = wait_job(admin, r.json()["job"])
    assert j["status"] == "ok", j
    sent = writes_sent(upstream)
    assert [(m, p) for m, p, _ in sent] == [("POST", "/nodes/node4/qemu/903/template"), ("PUT", "/nodes/node4/qemu/903/config")]
    assert sent[1][2]["digest"] != before
    assert rig.cfgs[903]["tags"] == "windows;template"
