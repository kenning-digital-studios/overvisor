# SPDX-License-Identifier: AGPL-3.0-or-later
"""VM-01: regression tests for its review, and tests of what was found right.
Proxmox is tests/pvemock.py."""
import json

import pytest

from tests.conftest import WRITE_HEADERS
from tests.test_hardware import D218, D290, HW218, HW290, audit_lines, sent

H = WRITE_HEADERS
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFake0001"


@pytest.fixture
def admin(make):
    return make(role="admin")


# ---- M1: an IPv6 scope ID carries a comma (and so a second option) into ipconfig[n] ----

@pytest.mark.parametrize("ipc", [
    {"ip6": "2001:db8::5%z,ip=dhcp/64"},
    {"ip6": "2001:db8::5/64", "gw6": "fe80::1%z,ip=dhcp"},
    {"ip6": "fe80::1%x,gw=1.2.3.4/64"},
])
def test_review_m1_ipconfig_scope_id_cannot_add_an_option(admin, upstream, ipc):
    r = admin.put(HW218, headers=H, json={"changes": {"ipconfig0": ipc}, "digest": D218})
    got = [c[2].get("ipconfig0") for c in sent(upstream)]
    assert r.status_code == 400 and got == [], f"{r.status_code}: Proxmox got ipconfig0={got}"


# ---- M2: Unicode line breaks (NEL, LS, PS) in an SSH key comment reach Proxmox, which writes the keys unquoted into
# the cloud-init user-data YAML (YAML 1.1 / PyYAML treats \x85,  ,   as line breaks) ----

@pytest.mark.parametrize("sep", [" ", " ", "\x85"])
def test_review_m2_sshkey_comment_line_separators_are_refused(admin, upstream, sep):
    key = f"{KEY} x{sep}runcmd:{sep}  - touch /tmp/pwned"
    r = admin.put(HW218, headers=H, json={"changes": {"sshkeys": [key]}, "digest": D218})
    got = [c[2].get("sshkeys") for c in sent(upstream)]
    assert r.status_code == 400 and got == [], f"{r.status_code}: Proxmox got sshkeys={got}"


# ---- L1: the VM page cannot know whether a cloud-init password is set, so the Cloud-Init form always says
# "No password set" and never offers "Remove the password" ----

def test_review_l1_vm_page_says_whether_a_cipassword_is_set(admin):
    cfg = admin.get("/api/v1/vms/node1/290").json()["data"]["config"]  # render1: the example data has cipassword set
    flags = {k: v for k, v in cfg.items() if "cipassword" in k}
    assert flags, ("GET /vms/node1/290 drops every cipassword key (redact), so src/lib/hw.js:524 "
                   "`passwordSet: config.cipassword !== undefined` is always false")


# ---- L2: a template's protection can no longer be changed, so a protected template cannot be deleted and a
# template cannot be protected from Overvisor ----

def test_review_l2_template_protection_can_be_changed(admin, upstream):
    r = admin.put("/api/v1/vms/node4/901/options", headers=H, json={"protection": True})
    assert r.status_code == 200, f"{r.status_code} {r.text}"


# ---- checked and found fine ----

def test_fine_viewer_is_refused_before_the_hardware_body(make, upstream):
    viewer = make(role="viewer")
    r = viewer.put(HW218, headers=H, json={"changes": {"bogus": 1}, "digest": "x"})
    assert r.status_code == 403
    r = make(role="admin").put(HW218, headers={"Origin": H["Origin"]}, json={"changes": {"bogus": 1}})
    assert r.status_code == 403
    assert sent(upstream) == []


@pytest.mark.parametrize("change", [
    {"args": "-device vfio-pci,host=41:00.0"}, {"hookscript": "local:snippets/x.sh"},
    {"cicustom": "user=local:snippets/u.yaml"}, {"hostpci1": {"host": "0000:02:00"}},
    {"hostpci1": {"mapping": "gpu-render", "romfile": "/etc/shadow"}}, {"usb1": {"host": "1-2"}},
    {"serial0": "/dev/ttyS0"}, {"scsi5": {"media": "disk", "file": "/dev/sda"}},
    {"scsi5": {"media": "cdrom", "iso": "local:iso/../../etc/passwd.iso"}},
    {"net1": {"model": "virtio", "bridge": "vmbr0,tag=5"}}, {"vmstatestorage": "local"}, {"smbios1": "uuid=x"},
    {"ipconfig0": {"ip": "10.0.0.5/24,gw=10.0.0.1"}}, {"affinity": "0-3\n"}, {"lock": "backup"},
])
def test_fine_keys_and_values_outside_the_spec_never_reach_proxmox(admin, upstream, change):
    r = admin.put(HW218, headers=H, json={"changes": change, "digest": D218})
    assert r.status_code == 400 and sent(upstream) == [], r.text


def test_fine_raw_hostpci_cannot_be_deleted_or_replaced(admin, upstream):
    for body in ({"delete": ["hostpci0"]}, {"changes": {"hostpci0": {"mapping": "gpu-render"}}}):
        r = admin.put(HW290, headers=H, json={**body, "digest": D290})
        assert (r.status_code, r.json()["error"]) == (409, "raw_device")
    assert sent(upstream) == []


def test_fine_destroy_unused_needs_the_typed_name_server_side(admin, upstream, audit_dir):
    r = admin.request("DELETE", "/api/v1/vms/node2/218/disks/unused0", headers=H, json={"confirm": "shop1 "})
    assert r.status_code in (404, 409) and sent(upstream) == []
    assert audit_lines(audit_dir)[0]["phase"] == "attempt"


def test_fine_destroy_only_unused(admin, upstream):
    r = admin.request("DELETE", "/api/v1/vms/node2/218/disks/scsi0", headers=H, json={"confirm": "shop1"})
    assert r.status_code == 400 and sent(upstream) == []
