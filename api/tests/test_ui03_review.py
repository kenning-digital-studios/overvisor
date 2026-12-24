# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-03: regression test for its review.

F6: plan_create counts the ISO's storage as one of the
disk storages. `have` lists the image storages a node has plus the ISO storage, and choose_node checks the union of
names, so a disk (or EFI disk, or TPM state) on `local` (content iso,backup,vztmpl,import: no images) plans 200 when the
ISO is also on `local`. Proxmox refuses that at create ("does not support content-type 'images'").
"""
import pytest

from tests.test_prov import H, WIN11_TEMPLATE, admin  # noqa: F401 (admin is a fixture)


def _on(st):
    return {**WIN11_TEMPLATE, "disks": [{**WIN11_TEMPLATE["disks"][0], "storage": st}],
            "efidisk": {**WIN11_TEMPLATE["efidisk"], "storage": st}, "tpm": {**WIN11_TEMPLATE["tpm"], "storage": st}}


def test_review_cifs_images_storage_plans(admin):  # noqa: F811
    # The worker's CIFS test, plus what the report says and the test did not assert: the placement names files-smb
    # and every node qualifies.
    r = admin.post("/api/v1/vms/plan", json=_on("files-smb"), headers=H)
    assert r.status_code == 200, r.text
    pl = r.json()["data"]["placement"]
    assert "files-smb" in pl["why"] and all(c["ok"] for c in pl["candidates"]) and len(pl["candidates"]) == 5


def test_review_unknown_storage_is_refused(admin):  # noqa: F811
    r = admin.post("/api/v1/vms/plan", json=_on("no-such-storage"), headers=H)
    assert r.status_code == 400 and r.json()["error"] == "no_node"


@pytest.mark.parametrize("iso", [WIN11_TEMPLATE["iso"], None], ids=["iso-on-local", "no-iso"])
def test_regression_F6_disk_on_a_storage_without_images_is_refused(admin, iso):  # noqa: F811
    r = admin.post("/api/v1/vms/plan", json={**_on("local"), "iso": iso}, headers=H)
    assert r.status_code == 400, f"disk, EFI disk and TPM on local (no images content) planned: {r.status_code} {r.text[:200]}"
