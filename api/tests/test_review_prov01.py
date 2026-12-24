# SPDX-License-Identifier: AGPL-3.0-or-later
"""PROV-01: regression tests for its review, and tests of what was found right.
Proxmox is tests/pvemock.py."""
import json

import pytest

from tests.conftest import WRITE_HEADERS
from tests.test_prov import CI, DEPLOY, KEY1, VM, audit_lines, fake_key, wait_job, writes_sent

H = WRITE_HEADERS


@pytest.fixture
def admin(make):
    return make(role="admin")


# ---- M1: Unicode line breaks in an SSH key comment go into the clones' cloud-init user-data ----

@pytest.mark.parametrize("sep", [" ", " ", "\x85"])
def test_review_m1_deploy_sshkey_line_separators_are_refused(admin, upstream, sep):
    key = fake_key(7, comment=f"x{sep}runcmd:{sep}  - touch /tmp/pwned")
    body = {**DEPLOY, "count": 1, "name_pattern": "lab-r-{n}", "cloudinit": {**CI, "sshkeys": [key]}}
    r = admin.post("/api/v1/templates/node4/901/deploy/plan", json=body, headers=H)
    assert r.status_code == 400, f"{r.status_code}: the deploy accepts the key; plan calls: " + json.dumps(
        [c["params"].get("sshkeys") for calls in r.json().get("data", {}).get("calls", []) for c in calls
         if c["step"] == "configure"])


@pytest.mark.parametrize("sep", [" ", "\x85"])
def test_review_m1_saved_sshkey_line_separators_are_refused(admin, sep):
    r = admin.post("/api/v1/me/sshkeys", headers=H,
                   json={"label": "laptop", "sshkey": fake_key(8, comment=f"x{sep}runcmd:")})
    assert r.status_code == 400, f"{r.status_code} {r.text[:200]}"


# ---- L1: with HA, the job marks "Start (through HA)" OK at once, before anything has started ----

def test_review_l1_ha_start_step_is_not_ok_before_the_vm_runs(admin, upstream):
    body = {**DEPLOY, "count": 1, "name_pattern": "lab-ha-{n}", "ha": {"state": "started"}}
    r = admin.post("/api/v1/templates/node4/901/deploy", json=body, headers=H)
    assert r.status_code == 202, r.text
    job = wait_job(admin, r.json()["job"])
    start = next(s for s in job["chains"][0]["steps"] if s["key"] == "start")
    assert not (start["status"] == "ok" and start["upid"] is None), (
        f"start step {start['status']} with no task: {start['detail']!r}; no qmstart was ever seen")


# ---- checked and found fine ----

@pytest.mark.parametrize("path,body", [
    ("/api/v1/vms", {"bogus": 1}), ("/api/v1/vms/plan", {"bogus": 1}),
    ("/api/v1/templates/node4/901/deploy", {"bogus": 1}), ("/api/v1/templates/node4/901/deploy/plan", {"bogus": 1}),
    ("/api/v1/vms/node4/266/template", {"bogus": 1}), ("/api/v1/me/sshkeys", {"bogus": 1}),
])
def test_fine_viewer_gets_403_before_the_body(make, upstream, path, body):
    r = make(role="viewer").post(path, json=body, headers=H)
    assert r.status_code == 403, r.text
    r = make(role="admin").post(path, json=body, headers={"Origin": H["Origin"]})
    assert r.status_code == 403, r.text
    assert writes_sent(upstream) == []


@pytest.mark.parametrize("extra", [
    {"args": "-x"}, {"hostpci0": "0000:41:00"}, {"cicustom": "user=local:snippets/x"}, {"cipassword": "x"},
    {"hookscript": "local:snippets/x"}, {"archive": "pbs:backup/vm/1/x"}, {"import-from": "local:x"},
])
def test_fine_create_refuses_keys_outside_the_spec(admin, upstream, extra):
    assert admin.post("/api/v1/vms", json={**VM, **extra}, headers=H).status_code == 400
    assert writes_sent(upstream) == []


@pytest.mark.parametrize("patch", [
    {"name": "web\n"}, {"name": "web,1"}, {"iso": "local:iso/../../etc/x.iso"}, {"cpu": "host,flags=+aes"},
    {"disks": [{"bus": "scsi", "storage": "san-vm,x", "size_gb": 1}]},
    {"nets": [{"model": "virtio", "bridge": "vmbr0,tag=5"}]}, {"tags": ["a;b"]}, {"machine": "q35\n"},
])
def test_fine_create_values_are_fullmatched(admin, upstream, patch):
    assert admin.post("/api/v1/vms", json={**VM, **patch}, headers=H).status_code == 400
    assert writes_sent(upstream) == []


def test_fine_convert_needs_the_typed_name_and_is_audited_first(admin, upstream, audit_dir):
    for body in ({}, {"confirm": "QUEUE2"}, {"confirm": "queue2 "}):
        r = admin.post("/api/v1/vms/node4/266/template", json=body, headers=H)
        assert r.status_code == 409, r.text
    assert writes_sent(upstream) == []
    assert [x["phase"] for x in audit_lines(audit_dir)][:2] == ["attempt", "result"]


@pytest.mark.parametrize("ci", [{"hostname": "x"}, {"password": "x"}, {"user": "root\n"},
                                {"ipconfig0": {"mode": "static", "ip": "10.0.0.5/24,gw=1.1.1.1", "gw": "10.0.0.1"}},
                                {"nameserver": "1.1.1.1,ip=dhcp"}, {"searchdomain": "a.b\n"}])
def test_fine_deploy_cloudinit_is_validated(admin, upstream, ci):
    r = admin.post("/api/v1/templates/node4/901/deploy", json={**DEPLOY, "cloudinit": {**CI, **ci}}, headers=H)
    assert r.status_code == 400 and writes_sent(upstream) == [], r.text


def test_fine_deploy_never_sends_a_password_even_with_keys(admin, upstream):
    r = admin.post("/api/v1/templates/node4/901/deploy", json={**DEPLOY, "count": 1, "name_pattern": "lab-p-{n}",
                                                               "cloudinit": {**CI, "sshkeys": [KEY1]}}, headers=H)
    wait_job(admin, r.json()["job"])
    assert all("cipassword" not in p for _, _, p in writes_sent(upstream))
