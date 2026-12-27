# SPDX-License-Identifier: AGPL-3.0-or-later
"""VM-01: hardware, disks, cloud-init and pending changes. Every key family with values from apidoc (valid and
invalid), the guard rails against the node's live lists, the digest conflict, cipassword never echoed or logged,
hostpci by mapping only. Proxmox is the mock in tests/pvemock.py; the choice lists are fixtures/vm-01-synthetic."""
import json
import logging
from urllib.parse import unquote

import pytest

from tests.conftest import WRITE_HEADERS

H = WRITE_HEADERS
D218 = "6ad52e34751c3b1d2355955701633622a38c97c6"  # fixtures/acme-lab/vm218_config.json (shop1, node2)
D214 = "22e54bcbf3cf450d7ab8bcfd6071843c4cb8b14a"  # vm214 (crm1, node4)
D290 = "7fa4d8e37bda8131bf44dfcb5728e6c101ff48a8"  # vm290 (render1, node1)
HW218, HW214, HW290 = "/api/v1/vms/node2/218/hardware", "/api/v1/vms/node4/214/hardware", "/api/v1/vms/node1/290/hardware"
# Made up for these tests; distinctive so it can be searched for everywhere afterwards. Not a real password.
CIPASS = "Fake-CiPass-7Q2x!vm01"
SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEZha2VGYWtlRmFrZUZha2VGYWtlRmFrZUZha2UwMDAx test@vm01"


@pytest.fixture
def admin(make):
    return make(role="admin")


def audit_lines(audit_dir):
    out = []
    for p in sorted(audit_dir.iterdir()):
        out += [json.loads(x) for x in p.read_text().splitlines()]
    return out


def sent(upstream):
    return [c for c in upstream.ops_calls() if c[0] != "GET"]


def config_post(upstream):
    calls = sent(upstream)
    assert len(calls) == 1, calls
    method, path, params = calls[0]
    assert method == "POST" and path.endswith("/config"), calls
    return params


# ---- every key family: the exact value Proxmox gets ----

GOOD = [
    # Processor
    (HW218, D218, {"cores": 6, "sockets": 2, "numa": True, "vcpus": 8, "cpulimit": 2.5, "cpuunits": 200, "affinity": "0-3,8"},
     {"cores": "6", "sockets": "2", "numa": "1", "vcpus": "8", "cpulimit": "2.5", "cpuunits": "200", "affinity": "0-3,8"}),
    (HW218, D218, {"cpu": {"type": "host", "flags": ["+aes", "-pcid"]}}, {"cpu": "host,flags=+aes;-pcid"}),
    (HW218, D218, {"cpu": {"type": "x86-64-v3"}}, {"cpu": "x86-64-v3"}),
    # Memory
    (HW218, D218, {"memory": 16384, "balloon": 8192, "shares": 500}, {"memory": "16384", "balloon": "8192", "shares": "500"}),
    (HW218, D218, {"balloon": 0}, {"balloon": "0"}),
    # Disks: options of an existing disk; the volume and size are kept from the config
    (HW218, D218, {"scsi0": {"media": "disk", "cache": "writeback", "discard": "on", "iothread": True, "ssd": True}},
     {"scsi0": "san-vm:vm-218-disk-0,size=200G,cache=writeback,discard=on,iothread=1,ssd=1"}),
    (HW290, D290, {"scsi3": {"media": "disk", "discard": None, "backup": True}},
     {"scsi3": "local-lvm:vm-290-disk-0,backup=1,iothread=1,size=500G,ssd=1"}),
    # Network: the MAC stays
    (HW218, D218, {"net0": {"model": "virtio", "bridge": "vmbr0", "tag": 20, "firewall": True}},
     {"net0": "virtio=BC:24:11:A0:D7:A9,bridge=vmbr0,firewall=1,tag=20"}),
    (HW218, D218, {"net0": {"model": "e1000", "bridge": "vmbr0", "link_down": True, "rate": 12.5, "trunks": "30;32-33"}},
     {"net0": "e1000=BC:24:11:A0:D7:A9,bridge=vmbr0,link_down=1,rate=12.5,trunks=30;32-33"}),
    (HW218, D218, {"net1": {"model": "virtio", "bridge": "vmbr0", "mtu": 1, "queues": 4}}, {"net1": "virtio,bridge=vmbr0,mtu=1,queues=4"}),
    (HW218, D218, {"net1": {"model": "virtio", "bridge": "vmbr0", "macaddr": "bc:24:11:00:00:01"}}, {"net1": "virtio=BC:24:11:00:00:01,bridge=vmbr0"}),
    # CD/DVD
    (HW218, D218, {"sata0": {"media": "cdrom", "iso": "local:iso/ubuntu-26.04-live-server-amd64.iso"}},
     {"sata0": "local:iso/ubuntu-26.04-live-server-amd64.iso,media=cdrom"}),
    (HW218, D218, {"sata0": {"media": "cdrom", "iso": None}}, {"sata0": "none,media=cdrom"}),
    # Boot
    (HW218, D218, {"boot": {"order": ["scsi0", "ide2", "net0"]}}, {"boot": "order=scsi0;ide2;net0"}),
    # Firmware / machine
    (HW218, D218, {"bios": "ovmf", "machine": {"type": "q35", "viommu": "intel"}, "ostype": "l26", "scsihw": "virtio-scsi-pci"},
     {"bios": "ovmf", "machine": "q35,viommu=intel", "ostype": "l26", "scsihw": "virtio-scsi-pci"}),
    (HW218, D218, {"machine": {"type": "pc-q35-10.1+pve0"}}, {"machine": "pc-q35-10.1+pve0"}),
    (HW218, D218, {"efidisk0": {"storage": "local-lvm", "efitype": "4m", "pre_enrolled_keys": True}},
     {"efidisk0": "local-lvm:1,efitype=4m,pre-enrolled-keys=1"}),
    (HW218, D218, {"tpmstate0": {"storage": "san-vm"}}, {"tpmstate0": "san-vm:1,version=v2.0"}),
    # Display / serial / agent / devices
    (HW218, D218, {"vga": {"type": "std", "memory": 32}, "serial1": "socket", "tablet": False},
     {"vga": "std,memory=32", "serial1": "socket", "tablet": "0"}),
    (HW218, D218, {"agent": {"enabled": True, "fstrim_cloned_disks": True, "freeze_fs": False, "type": "virtio"}},
     {"agent": "1,freeze-fs=0,fstrim_cloned_disks=1,type=virtio"}),
    (HW218, D218, {"hotplug": ["network", "disk", "usb"]}, {"hotplug": "network,disk,usb"}),
    (HW218, D218, {"hotplug": []}, {"hotplug": "0"}),
    (HW290, D290, {"hostpci1": {"mapping": "gpu-render", "pcie": True, "rombar": False}}, {"hostpci1": "mapping=gpu-render,pcie=1,rombar=0"}),
    (HW214, D214, {"usb0": {"mapping": "zigbee", "usb3": True}, "usb1": {"spice": True}}, {"usb0": "mapping=zigbee,usb3=1", "usb1": "spice"}),
    # Cloud-init
    (HW218, D218, {"ciuser": "deploy", "citype": "nocloud", "ciupgrade": True,
                   "ipconfig0": {"ip": "10.20.0.87/24", "gw": "10.20.0.1"}, "ipconfig1": {"ip": "dhcp", "ip6": "auto"},
                   "nameserver": ["10.20.0.60", "2001:db8::53"], "searchdomain": ["acme.example", "lab.acme.example"]},
     {"ciuser": "deploy", "citype": "nocloud", "ciupgrade": "1", "ipconfig0": "ip=10.20.0.87/24,gw=10.20.0.1",
      "ipconfig1": "ip=dhcp,ip6=auto", "nameserver": "10.20.0.60 2001:db8::53", "searchdomain": "acme.example lab.acme.example"}),
    (HW218, D218, {"ipconfig0": {"ip6": "2001:db8::10/64", "gw6": "2001:db8::1"}}, {"ipconfig0": "ip6=2001:db8::10/64,gw6=2001:db8::1"}),
]


@pytest.mark.parametrize("path,digest,changes,expect", GOOD, ids=[f"{list(c[2])[0]}-{i}" for i, c in enumerate(GOOD)])
def test_each_key_family_builds_exactly_its_proxmox_value(admin, upstream, path, digest, changes, expect):
    r = admin.put(path, headers=H, json={"changes": changes, "digest": digest})
    assert r.status_code == 202, r.text
    out = r.json()
    assert set(out) == {"upid", "node", "added"} and out["upid"].startswith(f"UPID:{out['node']}:")
    assert config_post(upstream) == {**expect, "digest": digest}


def test_sshkeys_are_sent_urlencoded(admin, upstream):
    other = "ssh-rsa AAAAB3NzaC1yc2EAAAAjAQABRmFrZUZha2VGYWtlRmFrZUZha2VGYWtlRmFrZTAwMDI="
    r = admin.put(HW218, headers=H, json={"changes": {"sshkeys": [SSH_KEY, other]}, "digest": D218})
    assert r.status_code == 202, r.text
    p = config_post(upstream)
    assert "\n" not in p["sshkeys"] and " " not in p["sshkeys"]
    assert unquote(p["sshkeys"]) == f"{SSH_KEY}\n{other}"


def test_add_disks_take_the_lowest_free_slot(admin, upstream):
    r = admin.put(HW218, headers=H, json={"add_disks": [
        {"bus": "scsi", "storage": "local-lvm", "size_gb": 32, "discard": "on", "iothread": True, "ssd": True},
        {"bus": "scsi", "storage": "san-vm", "size_gb": 8, "format": "raw"},
        {"bus": "virtio", "storage": "local-lvm", "size_gb": 1, "cache": "none", "backup": False}], "digest": D218})
    assert r.status_code == 202, r.text
    assert r.json()["added"] == {"scsi1": "scsi", "scsi2": "scsi", "virtio0": "virtio"}
    assert config_post(upstream) == {
        "scsi1": "local-lvm:32,discard=on,iothread=1,ssd=1", "scsi2": "san-vm:8,format=raw",
        "virtio0": "local-lvm:1,cache=none,backup=0", "digest": D218}


def test_delete_keys_and_a_change_together(admin, upstream):
    r = admin.put(HW218, headers=H, json={"changes": {"cores": 2}, "delete": ["balloon", "serial0", "ciupgrade"], "digest": D218})
    assert r.status_code == 202, r.text
    assert config_post(upstream) == {"cores": "2", "delete": "balloon,serial0,ciupgrade", "digest": D218}


def test_a_cdrom_slot_can_be_emptied_by_delete(admin, upstream, upstream_patch=None):
    upstream.cluster.config_patch[218] = {"sata0": "local:iso/debian-13.2.0-amd64-netinst.iso,media=cdrom", "digest": D218}
    r = admin.put(HW218, headers=H, json={"delete": ["sata0"], "digest": D218})
    assert r.status_code == 202, r.text
    assert config_post(upstream) == {"delete": "sata0", "digest": D218}


def test_cloudinit_drive_on_a_free_slot(admin, upstream):
    upstream.cluster.config_patch[218] = {"ide2": "none,media=cdrom", "digest": D218}
    r = admin.put(HW218, headers=H, json={"changes": {"ide0": {"media": "cloudinit", "storage": "local-lvm"}}, "digest": D218})
    assert r.status_code == 202, r.text
    assert config_post(upstream)["ide0"] == "local-lvm:cloudinit,media=cdrom"


def test_post_config_that_finishes_at_once_answers_200(admin, upstream):
    upstream.cluster.config_post_sync = True
    r = admin.put(HW218, headers=H, json={"changes": {"cores": 2}, "digest": D218})
    assert (r.status_code, r.json()) == (200, {"ok": True, "added": {}})


# ---- invalid values (from apidoc's types, enums, ranges and formats): 400, nothing reaches Proxmox ----

BAD_CHANGES = [
    {"cores": 0}, {"cores": "4"}, {"cores": True}, {"sockets": 0}, {"vcpus": 0}, {"numa": "yes"}, {"numa": 1},
    {"cpulimit": 129}, {"cpulimit": -1}, {"cpuunits": 0}, {"cpuunits": 262145}, {"affinity": "0-3;8"}, {"affinity": "all"},
    {"cpu": "host"}, {"cpu": {"type": "host,flags=+aes"}}, {"cpu": {"type": "host", "flags": ["aes"]}},
    {"cpu": {"type": "host", "flags": ["+aes;-pcid"]}}, {"cpu": {"type": "host", "flags": ["+aes", "-aes"]}},
    {"cpu": {"type": "host", "hidden": True}},
    {"memory": 15}, {"memory": "8192"}, {"balloon": -1}, {"shares": 50001},
    {"scsi0": {"media": "disk", "cache": "fast"}}, {"scsi0": {"media": "disk", "discard": "off"}},
    {"scsi0": {"media": "disk", "file": "local-lvm:vm-200-disk-0"}}, {"scsi0": {"media": "disk", "size": "200G"}},
    {"scsi0": {"media": "disk", "aio": "posix"}}, {"scsi0": {"cache": "none"}}, {"scsi0": "san-vm:vm-218-disk-0"},
    {"sata0": {"media": "disk", "iothread": True}}, {"virtio0": {"media": "disk", "ssd": True}},
    {"virtio1": {"media": "cdrom", "iso": None}}, {"scsi31": {"media": "cdrom", "iso": None}}, {"ide4": {"media": "cdrom", "iso": None}},
    {"sata0": {"media": "cdrom", "iso": "local:iso/x.iso,media=disk"}}, {"sata0": {"media": "cdrom", "iso": "/etc/passwd"}},
    {"sata0": {"media": "cdrom", "iso": "local:images/x.iso"}}, {"ide0": {"media": "cloudinit", "storage": "../x"}},
    {"net0": {"model": "virtio-net", "bridge": "vmbr0"}}, {"net0": {"model": "virtio", "bridge": "vmbr0,tag=5"}},
    {"net0": {"model": "virtio", "bridge": "vmbr0", "tag": 4095}}, {"net0": {"model": "virtio", "bridge": "vmbr0", "tag": 0}},
    {"net0": {"model": "e1000", "bridge": "vmbr0", "mtu": 9000}}, {"net0": {"model": "virtio", "bridge": "vmbr0", "mtu": 65521}},
    {"net0": {"model": "virtio", "bridge": "vmbr0", "queues": 65}}, {"net0": {"model": "virtio", "bridge": "vmbr0", "macaddr": "01:00:5E:00:00:01"}},
    {"net0": {"model": "virtio", "bridge": "vmbr0", "macaddr": "BC:24:11:00:01"}}, {"net0": {"model": "virtio", "bridge": "vmbr0", "trunks": "1;5000"}},
    {"net0": {"model": "virtio"}}, {"net32": {"model": "virtio", "bridge": "vmbr0"}}, {"net0": {"model": "virtio", "bridge": "vmbr0", "host-tunnel": True}},
    {"boot": {"order": ["scsi0", "scsi0"]}}, {"boot": {"order": ["hostpci0"]}}, {"boot": "order=scsi0"}, {"boot": {"order": []}},
    {"bios": "uefi"}, {"machine": {"type": "q35,viommu=intel"}}, {"machine": {"type": "pc-q35-x"}}, {"machine": "q35"},
    {"machine": {"type": "pc", "viommu": "intel"}}, {"ostype": "linux"}, {"scsihw": "virtio"},
    {"efidisk0": {"storage": "local-lvm", "efitype": "8m"}}, {"tpmstate0": {"storage": "local-lvm", "version": "v3.0"}},
    {"vga": {"type": "foo"}}, {"vga": {"type": "std", "memory": 3}}, {"vga": {"type": "std", "memory": 513}}, {"vga": "std"},
    {"serial0": "/dev/ttyS0"}, {"serial4": "socket"}, {"tablet": 0}, {"hotplug": ["network", "gpu"]}, {"hotplug": "1"},
    {"hotplug": ["disk", "disk"]}, {"agent": {"enabled": True, "type": "pci"}}, {"agent": {"freeze_fs": True}},
    {"hostpci0": {"host": "0000:41:00"}}, {"hostpci0": "0000:41:00,pcie=1"}, {"hostpci0": {"mapping": "gpu-render", "host": "0000:41:00"}},
    {"hostpci0": {"mapping": "gpu-render", "romfile": "vbios.bin"}}, {"hostpci0": {"mapping": "gpu-render", "mdev": "nvidia-1"}},
    {"hostpci0": {"mapping": "gpu render"}}, {"hostpci16": {"mapping": "gpu-render"}},
    {"usb0": {"host": "1-2"}}, {"usb0": {"host": "10c4:ea60"}}, {"usb0": {"mapping": "zigbee", "spice": True}}, {"usb0": {}}, {"usb15": {"spice": True}},
    {"ipconfig0": {"ip": "10.0.0.5"}}, {"ipconfig0": {"ip": "dhcp", "gw": "10.0.0.1"}}, {"ipconfig0": {"ip6": "10.0.0.5/24"}},
    {"ipconfig0": {"ip": "10.0.0.5/24", "gw": "2001:db8::1"}}, {"ipconfig0": {}}, {"ipconfig0": "ip=dhcp"},
    {"nameserver": ["dns.google"]}, {"nameserver": "10.20.0.60"}, {"searchdomain": ["bad domain"]},
    {"sshkeys": ["not a key"]}, {"sshkeys": [SSH_KEY + "\nssh-ed25519 AAAA"]}, {"sshkeys": SSH_KEY},
    {"ciuser": "root;rm -rf"}, {"ciuser": ""}, {"citype": "cloudinit"}, {"ciupgrade": "1"},
    {"cipassword": ""}, {"cipassword": "x" * 257},
    {"args": "-device foo"}, {"hookscript": "local:snippets/x.pl"}, {"unused0": "local-lvm:vm-218-disk-9"},
    {"template": True}, {"lock": "backup"}, {"cores\n": 2}, {"name": "x"}, {"cores": None},
]


@pytest.mark.parametrize("changes", BAD_CHANGES, ids=[json.dumps(c)[:60] for c in BAD_CHANGES])
def test_invalid_values_are_400_and_never_reach_proxmox(admin, upstream, audit_dir, changes):
    r = admin.put(HW218, headers=H, json={"changes": changes, "digest": D218})
    assert r.status_code == 400, r.text
    assert sent(upstream) == []
    assert audit_lines(audit_dir) == []  # refused before the attempt line


BAD_BODIES = [
    {"changes": {}, "digest": D218},                                    # nothing to change
    {"changes": {"cores": 2}},                                          # digest is required
    {"changes": {"cores": 2}, "digest": "xyz"},
    {"changes": {"cores": 2}, "digest": D218 + "\n"},
    {"changes": {"cores": 2}, "digest": D218, "extra": 1},
    {"changes": {"balloon": 0}, "delete": ["balloon"], "digest": D218},  # changed and deleted at once
    {"delete": ["args"], "digest": D218}, {"delete": ["cores"], "digest": D218}, {"delete": ["unused0"], "digest": D218},
    {"delete": ["net0", "net0"], "digest": D218}, {"delete": "balloon", "digest": D218},
    {"add_disks": [{"bus": "scsi", "storage": "local-lvm", "size_gb": 0}], "digest": D218},
    {"add_disks": [{"bus": "scsi", "storage": "local-lvm", "size_gb": 65537}], "digest": D218},
    {"add_disks": [{"bus": "scsi", "storage": "local-lvm", "size_gb": "32"}], "digest": D218},
    {"add_disks": [{"bus": "nvme", "storage": "local-lvm", "size_gb": 8}], "digest": D218},
    {"add_disks": [{"bus": "scsi", "storage": "../x", "size_gb": 8}], "digest": D218},
    {"add_disks": [{"bus": "scsi", "storage": "local-lvm", "size_gb": 8, "format": "iso"}], "digest": D218},
    {"add_disks": [{"bus": "sata", "storage": "local-lvm", "size_gb": 8, "iothread": True}], "digest": D218},
    {"add_disks": [{"bus": "scsi", "storage": "local-lvm", "size_gb": 8, "import-from": "local:import/x.qcow2"}], "digest": D218},
    {"add_disks": [{"bus": "scsi", "storage": "local-lvm\n", "size_gb": 8}], "digest": D218},
    {"changes": {"cores": 2}, "digest": D218, "confirm": ""},
]


@pytest.mark.parametrize("body", BAD_BODIES, ids=[json.dumps(b)[:70] for b in BAD_BODIES])
def test_invalid_bodies_are_400(admin, upstream, body):
    r = admin.put(HW218, headers=H, json=body)
    assert r.status_code == 400, r.text
    assert sent(upstream) == []


# ---- gates before the body (ACT-01 L3): viewer, CSRF; then the guard rails ----

def test_viewer_and_missing_intent_are_refused_before_the_body(make, upstream, audit_dir):
    viewer = make(role="viewer")
    assert viewer.put(HW218, headers=H, json={"garbage": True}).status_code == 403
    admin = make(role="admin")
    assert admin.put(HW218, json={"changes": {"cores": 2}, "digest": D218}, headers={"Origin": H["Origin"]}).status_code == 403
    assert admin.put(HW218, json={"changes": {"cores": 2}, "digest": D218},
                     headers={"X-Overvisor-Intent": "1", "Origin": "https://evil.example"}).status_code == 403
    for path in ("/api/v1/vms/node2/218/disks/scsi0/resize", "/api/v1/vms/node2/218/disks/scsi0/move",
                 "/api/v1/vms/node2/218/disks/scsi0/detach", "/api/v1/vms/node2/218/disks/unused0",
                 "/api/v1/vms/node2/218/cloudinit/regenerate", "/api/v1/vms/node2/218/pending/revert"):
        method = "DELETE" if path.endswith("unused0") else "PUT" if path.endswith("resize") else "POST"
        assert viewer.request(method, path, headers=H, json={"x": 1}).status_code == 403, path
    assert sent(upstream) == [] and audit_lines(audit_dir) == []


def test_writes_not_configured(make):
    admin = make(role="admin", writes=False)
    assert admin.put(HW218, headers=H, json={"changes": {"cores": 2}, "digest": D218}).status_code == 503


def test_template_hardware_is_read_only(admin, upstream, audit_dir):
    r = admin.put("/api/v1/vms/node4/901/hardware", headers=H, json={"changes": {"cores": 2}, "digest": D218})
    assert (r.status_code, r.json()["error"]) == (409, "template")
    assert "Deploy" in r.json()["detail"]
    assert sent(upstream) == []
    assert [e["phase"] for e in audit_lines(audit_dir)] == ["attempt", "result"]
    # Options: a template's name, notes and tags may change, nothing else.
    assert admin.put("/api/v1/vms/node4/901/options", headers=H, json={"onboot": True}).status_code == 409
    assert admin.put("/api/v1/vms/node4/901/options", headers=H, json={"name": "debian-13-tmpl", "tags": ["template"]}).status_code == 200


def test_digest_conflict_before_sending(admin, upstream):
    r = admin.put(HW218, headers=H, json={"changes": {"cores": 2}, "digest": "0" * 40})
    assert r.status_code == 409
    assert r.json()["error"] == "conflict" and r.json()["digest"] == D218 and "reload" in r.json()["detail"]
    assert sent(upstream) == []


def test_digest_conflict_reported_by_proxmox(admin, upstream):
    # The config changed between our read and Proxmox's lock: Proxmox refuses, we answer 409, nothing retried.
    def refuse(path, params):
        if path == "/nodes/node2/qemu/218/config" and "digest" in params:
            return 500, {"data": None, "message": "detected modified configuration - file changed by other user? Try again.\n"}
        return None
    upstream.override = refuse
    r = admin.put(HW218, headers=H, json={"changes": {"cores": 2}, "digest": D218})
    assert (r.status_code, r.json()["error"]) == (409, "conflict")
    assert len(sent(upstream)) == 1


def page(client, upstream):
    """What the VM's page reads: [cores in the config, cores in the pending list], and how many reads of the two reached Proxmox."""
    n = len(upstream.calls)
    cores = client.get("/api/v1/vms/node2/218").json()["data"]["config"]["cores"]
    rows = client.get("/api/v1/vms/node2/218/pending").json()["data"]
    return [cores, next(r["value"] for r in rows if r["key"] == "cores")], len([c for c in upstream.calls[n:] if c.url.path.endswith(("218/config", "218/pending"))])


@pytest.mark.parametrize("by_proxmox", [False, True], ids=["our check", "Proxmox"])
def test_the_page_is_read_again_after_a_conflict(admin, upstream, by_proxmox):
    """LXC-01 (S4): the config and the pending list are kept for 10 seconds; after a conflict the next read is a fresh one all the same."""
    before, _ = page(admin, upstream)
    upstream.cluster.config_patch[218] = {"cores": 7, **({} if by_proxmox else {"digest": "e" * 40})}  # somebody else's change
    assert page(admin, upstream) == (before, 0) and before != [7, 7]
    if by_proxmox:
        upstream.override = lambda path, p: (500, {"data": None, "message": "detected modified configuration - file changed by other user?\n"}) if "digest" in p else None
    r = admin.put(HW218, headers=H, json={"changes": {"cores": 2}, "digest": D218})
    assert (r.status_code, r.json()["error"]) == (409, "conflict") and len(sent(upstream)) == by_proxmox
    assert page(admin, upstream) == ([7, 7], 2)


def test_another_refusal_leaves_what_was_read(admin, upstream):
    before, _ = page(admin, upstream)
    r = admin.put(HW218, headers=H, json={"changes": {"net0": {"model": "virtio", "bridge": "vmbr9"}}, "digest": D218})
    assert (r.status_code, r.json()["error"]) == (400, "bad_request")
    assert page(admin, upstream) == (before, 0)


GUARD = [
    ({"net0": {"model": "virtio", "bridge": "vmbr9"}}, 400, "no bridge vmbr9"),
    ({"cpu": {"type": "Pentium"}}, 400, "not a CPU model"),
    ({"cpu": {"type": "host", "flags": ["+avx512f"]}}, 400, "flags not offered"),
    ({"machine": {"type": "pc-q35-8.0"}}, 400, "not available"),
    ({"hostpci0": {"mapping": "no-such-gpu"}}, 400, "no PCI mapping"),
    ({"hostpci0": {"mapping": "gpu-render"}}, 400, "no device on node2"),  # gpu-render is mapped on node1 only
    ({"usb0": {"mapping": "zigbee"}}, 400, "no device on node2"),
    ({"sata0": {"media": "cdrom", "iso": "local:iso/missing.iso"}}, 400, "is not on local"),
    ({"sata0": {"media": "cdrom", "iso": "san-vm:iso/x.iso"}}, 400, "holds no ISOs"),
    ({"efidisk0": {"storage": "local"}}, 400, "does not hold VM disks"),
    ({"tpmstate0": {"storage": "scratch"}}, 400, "not available on node2"),
    ({"cores": 33}, 409, "more than node2 has (32 CPUs)"),
    ({"sockets": 2, "cores": 20}, 409, "40 vCPUs"),
    ({"vcpus": 9}, 400, "cannot exceed sockets × cores (8)"),
    ({"memory": 170000}, 409, "more than node2's memory"),
    ({"balloon": 80000}, 400, "balloon (minimum memory) cannot exceed memory"),
    ({"ide2": {"media": "disk", "cache": "none"}}, 409, "holds no disk"),        # ide2 is the cloud-init drive
    ({"scsi0": {"media": "cdrom", "iso": None}}, 409, "holds a disk"),
    ({"scsi5": {"media": "disk", "cache": "none"}}, 409, "holds no disk"),
    ({"ide0": {"media": "cloudinit", "storage": "local-lvm"}}, 409, "already has a cloud-init drive"),
    ({"boot": {"order": ["scsi0", "scsi5"]}}, 400, "scsi5 not in the config"),
]


@pytest.mark.parametrize("changes,status,text", GUARD, ids=[g[2] for g in GUARD])
def test_guard_rails_from_live_lists(admin, upstream, changes, status, text):
    r = admin.put(HW218, headers=H, json={"changes": changes, "digest": D218})
    assert r.status_code == status, r.text
    assert text in r.json()["detail"]
    assert sent(upstream) == []


def test_guard_rails_for_added_disks(admin, upstream):
    for st, text in (("local", "does not hold VM disks"), ("scratch", "not available on node2"), ("nope", "No storage nope")):
        r = admin.put(HW218, headers=H, json={"add_disks": [{"bus": "scsi", "storage": st, "size_gb": 8}], "digest": D218})
        assert r.status_code == 400 and text in r.json()["detail"], r.text
    assert sent(upstream) == []


def test_existing_efidisk_is_not_overwritten(admin, upstream):
    r = admin.put(HW290, headers=H, json={"changes": {"efidisk0": {"storage": "local-lvm"}}, "digest": D290})
    assert (r.status_code, r.json()["error"]) == (409, "slot_in_use")


def test_data_disks_are_detached_not_deleted(admin, upstream):
    r = admin.put(HW290, headers=H, json={"delete": ["scsi3"], "digest": D290})
    assert r.status_code == 400 and "detach it" in r.json()["detail"]
    assert sent(upstream) == []


def test_removing_the_last_nic_needs_the_typed_name(admin, upstream):
    r = admin.put(HW218, headers=H, json={"delete": ["net0"], "digest": D218})
    assert (r.status_code, r.json()["error"]) == (409, "confirm_mismatch")
    assert "last network device" in r.json()["detail"] and "shop1" in r.json()["detail"]
    assert admin.put(HW218, headers=H, json={"delete": ["net0"], "digest": D218, "confirm": "Apps04"}).status_code == 409
    assert sent(upstream) == []
    r = admin.put(HW218, headers=H, json={"delete": ["net0"], "digest": D218, "confirm": "shop1"})
    assert r.status_code == 202, r.text
    assert config_post(upstream) == {"delete": "net0", "digest": D218}


def test_removing_one_of_two_nics_needs_no_confirm(admin, upstream):
    upstream.cluster.config_patch[218] = {"net1": "virtio=BC:24:11:00:00:09,bridge=vmbr0", "digest": D218}
    assert admin.put(HW218, headers=H, json={"delete": ["net1"], "digest": D218}).status_code == 202


def test_moving_a_vm_between_nodes_is_caught(admin, upstream):
    r = admin.put("/api/v1/vms/node4/218/hardware", headers=H, json={"changes": {"cores": 2}, "digest": D218})
    assert (r.status_code, r.json()["error"]) == (409, "moved")


def test_hardware_is_audited_with_the_task(admin, upstream, audit_dir):
    r = admin.put(HW218, headers=H, json={"changes": {"cores": 2, "net0": {"model": "virtio", "bridge": "vmbr0"}}, "digest": D218})
    assert r.status_code == 202
    att, res = audit_lines(audit_dir)
    assert att["route"] == "/api/v1/vms/{node}/{vmid}/hardware" and att["target"] == {"node": "node2", "vmid": 218}
    assert att["params"]["changes"] == {"cores": 2, "net0": {"model": "virtio", "bridge": "vmbr0"}}
    assert res["result"] == {"status": 202, "upid": r.json()["upid"]}


# ---- cipassword: write-only ----

@pytest.fixture
def all_logs():
    lines: list[str] = []

    class Hd(logging.Handler):
        def emit(self, record):
            lines.append(record.getMessage())
    h = Hd()
    names = ("overvisor.access", "overvisor.audit", "overvisor.pve", "httpx", "httpcore", "uvicorn", "fastapi")
    for n in names:
        logging.getLogger(n).addHandler(h)
    yield lines
    for n in names:
        logging.getLogger(n).removeHandler(h)


def test_cipassword_reaches_proxmox_and_nothing_else(admin, upstream, audit_dir, all_logs, capsys):
    r = admin.put(HW218, headers=H, json={"changes": {"cipassword": CIPASS, "ciuser": "deploy"}, "digest": D218})
    assert r.status_code == 202, r.text
    assert config_post(upstream)["cipassword"] == CIPASS  # Proxmox gets it
    assert CIPASS not in r.text
    audit_text = "".join(p.read_text() for p in audit_dir.iterdir())
    assert CIPASS not in audit_text
    att = audit_lines(audit_dir)[0]
    assert att["params"]["write_only_set"] == ["cipassword"] and "cipassword" not in att["params"]["changes"]
    assert att["params"]["changes"] == {"ciuser": "deploy"}
    out = capsys.readouterr()
    assert CIPASS not in out.out + out.err
    assert not [x for x in all_logs if CIPASS in x]
    # The task tray and the VM page never show it either.
    assert CIPASS not in admin.get("/api/v1/tasks").text
    assert "cipassword" not in admin.get("/api/v1/vms/node1/290").json()["data"]["config"]


def test_cipassword_is_scrubbed_from_a_proxmox_refusal(admin, upstream, audit_dir):
    def refuse(path, params):
        if path.endswith("/config") and params.get("cipassword"):
            return 400, {"data": None, "message": f"invalid format - {params['cipassword']}\n",
                         "errors": {"cipassword": f"value '{params['cipassword']}' rejected"}}
        return None
    upstream.override = refuse
    r = admin.put(HW218, headers=H, json={"changes": {"cipassword": CIPASS}, "digest": D218})
    assert r.status_code == 502
    assert CIPASS not in r.text
    assert CIPASS not in "".join(p.read_text() for p in audit_dir.iterdir())


@pytest.mark.parametrize("value", [CIPASS + "\n", "\x00" + CIPASS, CIPASS + "\t"])
def test_cipassword_with_control_characters_is_refused_without_echo(admin, upstream, value):
    r = admin.put(HW218, headers=H, json={"changes": {"cipassword": value}, "digest": D218})
    assert r.status_code == 400
    assert CIPASS not in r.text
    assert sent(upstream) == []


def test_pending_never_shows_cipassword(make, upstream):
    upstream.cluster.pending[218] = [
        {"key": "cores", "value": "4", "pending": "6"},
        {"key": "cipassword", "value": "$5$fakehash$current", "pending": "$5$fakehash$new"},
        {"key": "memory", "value": "12288"},
        {"key": "serial0", "value": "socket", "delete": 1},
    ]
    viewer = make(role="viewer")
    r = viewer.get("/api/v1/vms/node2/218/pending")
    assert r.status_code == 200
    rows = r.json()["data"]
    assert "fakehash" not in r.text
    assert rows == [{"key": "cores", "value": "4", "pending": "6"}, {"key": "cipassword", "set": True, "pending_set": True},
                    {"key": "memory", "value": "12288"}, {"key": "serial0", "value": "socket", "delete": 1}]


def test_the_pending_answer_of_a_vm_has_no_digest_field(make, upstream):
    """LXC-01: only a container's has one. A row `digest`, should Proxmox list it, stays a row as before."""
    upstream.cluster.pending[218] = [{"key": "cores", "value": "4"}, {"key": "digest", "value": D218}]
    body = make(role="viewer").get("/api/v1/vms/node2/218/pending").json()
    assert set(body) == {"data", "fetched_at", "stale"} and body["data"] == upstream.cluster.pending[218]


# ---- hostpci: mapping only ----

@pytest.mark.parametrize("value", [
    {"host": "0000:41:00"}, {"host": "0000:41:00.0", "pcie": True}, {"mapping": "gpu-render", "host": "0000:41:00"},
    "0000:41:00", "mapping=gpu-render", {"mapping": "gpu-render,host=0000:41:00"}, {"vendor-id": "0x10de", "mapping": "gpu-render"},
])
def test_hostpci_raw_host_ids_are_refused(admin, upstream, value):
    r = admin.put(HW290, headers=H, json={"changes": {"hostpci1": value}, "digest": D290})
    assert r.status_code == 400, r.text
    assert sent(upstream) == []


# ---- disks: resize, move, detach, destroy ----

def test_resize_grows_only(admin, upstream):
    r = admin.put("/api/v1/vms/node2/218/disks/scsi0/resize", headers=H, json={"grow_gb": 20, "digest": D218})
    assert r.status_code == 202, r.text
    assert sent(upstream) == [("PUT", "/nodes/node2/qemu/218/resize", {"disk": "scsi0", "size": "+20G", "digest": D218})]


@pytest.mark.parametrize("body", [{"grow_gb": 0}, {"grow_gb": -10}, {"grow_gb": 65537}, {"grow_gb": "10"}, {"size": "50G"}, {"grow_gb": 1.5}])
def test_resize_invalid(admin, upstream, body):
    assert admin.put("/api/v1/vms/node2/218/disks/scsi0/resize", headers=H, json=body).status_code == 400
    assert sent(upstream) == []


@pytest.mark.parametrize("disk,status", [("ide2", 409), ("scsi9", 404), ("scsi0;x", 400), ("unused0", 400), ("net0", 400), ("scsi31", 400)])
def test_resize_wrong_disk(admin, upstream, disk, status):
    assert admin.put(f"/api/v1/vms/node2/218/disks/{disk}/resize", headers=H, json={"grow_gb": 1}).status_code == status
    assert sent(upstream) == []


def test_move_disk(admin, upstream):
    r = admin.post("/api/v1/vms/node1/290/disks/scsi3/move", headers=H, json={"storage": "scratch", "delete_source": True, "format": "raw"})
    assert r.status_code == 202, r.text
    assert sent(upstream) == [("POST", "/nodes/node1/qemu/290/move_disk", {"disk": "scsi3", "storage": "scratch", "delete": "1", "format": "raw"})]


@pytest.mark.parametrize("body,status", [
    ({"storage": "local-lvm", "delete_source": False}, 400),      # already there
    ({"storage": "local", "delete_source": False}, 400),          # no images content
    ({"storage": "scratch"}, 400),                             # delete_source must be stated
    ({"storage": "scratch", "delete_source": False, "format": "qed"}, 400),
    ({"storage": "scratch", "delete_source": False, "bwlimit": 0}, 400),
    ({"storage": "scratch", "delete_source": False, "target-vmid": 200}, 400),
])
def test_move_disk_invalid(admin, upstream, body, status):
    assert admin.post("/api/v1/vms/node1/290/disks/scsi3/move", headers=H, json=body).status_code == status
    assert sent(upstream) == []


def test_detach_makes_an_unused_disk(admin, upstream):
    r = admin.post("/api/v1/vms/node1/290/disks/scsi3/detach", headers=H, json={"digest": D290})
    assert r.status_code == 202, r.text
    assert sent(upstream) == [("POST", "/nodes/node1/qemu/290/config", {"delete": "scsi3", "digest": D290})]


def test_detaching_the_boot_disk_needs_the_typed_name(admin, upstream):
    r = admin.post("/api/v1/vms/node1/290/disks/scsi0/detach", headers=H, json={})
    assert (r.status_code, r.json()["error"]) == (409, "confirm_mismatch")
    assert "boot disk" in r.json()["detail"]
    assert sent(upstream) == []
    assert admin.post("/api/v1/vms/node1/290/disks/scsi0/detach", headers=H, json={"confirm": "render1"}).status_code == 202


def test_destroy_unused_disk_needs_the_typed_name(admin, upstream):
    upstream.cluster.config_patch[290] = {"unused0": "local-lvm:vm-290-disk-7"}
    url = "/api/v1/vms/node1/290/disks/unused0"
    assert admin.request("DELETE", url, headers=H, json={}).status_code == 400
    assert admin.request("DELETE", url, headers=H, json={"confirm": "Media1"}).status_code == 409
    assert sent(upstream) == []
    r = admin.request("DELETE", url, headers=H, json={"confirm": "render1"})
    assert (r.status_code, r.json()) == (200, {"ok": True})
    assert sent(upstream) == [("PUT", "/nodes/node1/qemu/290/unlink", {"idlist": "unused0", "force": "1"})]


def test_destroy_refuses_attached_disks_missing_ones_and_protection(admin, upstream):
    assert admin.request("DELETE", "/api/v1/vms/node1/290/disks/scsi3", headers=H, json={"confirm": "render1"}).status_code == 400
    assert admin.request("DELETE", "/api/v1/vms/node1/290/disks/unused4", headers=H, json={"confirm": "render1"}).status_code == 404
    upstream.cluster.config_patch[290] = {"unused0": "local-lvm:vm-290-disk-7", "protection": 1}
    r = admin.request("DELETE", "/api/v1/vms/node1/290/disks/unused0", headers=H, json={"confirm": "render1"})
    assert (r.status_code, r.json()["error"]) == (409, "protected")
    assert sent(upstream) == []


# ---- cloud-init regenerate, pending, revert ----

def test_regenerate_cloudinit(admin, upstream):
    r = admin.post("/api/v1/vms/node2/218/cloudinit/regenerate", headers=H)
    assert (r.status_code, r.json()) == (200, {"ok": True})
    assert sent(upstream) == [("PUT", "/nodes/node2/qemu/218/cloudinit", {})]


def test_regenerate_needs_a_cloudinit_drive(admin, upstream):
    upstream.cluster.config_patch[218] = {"ide2": "none,media=cdrom"}
    r = admin.post("/api/v1/vms/node2/218/cloudinit/regenerate", headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "no_cloudinit")


def test_revert_pending(admin, upstream):
    upstream.cluster.pending[218] = [{"key": "cores", "value": "4", "pending": "6"}, {"key": "serial0", "value": "socket", "delete": 1},
                                     {"key": "memory", "value": "12288"}]
    r = admin.post("/api/v1/vms/node2/218/pending/revert", headers=H, json={"keys": ["cores", "serial0"]})
    assert r.status_code == 202, r.text
    assert sent(upstream) == [("POST", "/nodes/node2/qemu/218/config", {"revert": "cores,serial0"})]


@pytest.mark.parametrize("body,status", [({"keys": ["memory"]}, 409), ({"keys": []}, 400), ({"keys": ["cores,memory"]}, 400),
                                         ({"keys": ["cores\n"]}, 400), ({"keys": "cores"}, 400), ({}, 400)])
def test_revert_invalid(admin, upstream, body, status):
    upstream.cluster.pending[218] = [{"key": "cores", "value": "4", "pending": "6"}, {"key": "memory", "value": "12288"}]
    assert admin.post("/api/v1/vms/node2/218/pending/revert", headers=H, json=body).status_code == status
    assert sent(upstream) == []


# ---- the read routes for the forms' choices (read token, viewers too) ----

def test_choice_lists(make, upstream):
    viewer = make(role="viewer")
    cpu = viewer.get("/api/v1/nodes/node2/capabilities/cpu").json()["data"]
    assert "x86-64-v2-AES" in {c["name"] for c in cpu}
    assert {f["name"] for f in viewer.get("/api/v1/nodes/node2/capabilities/cpu-flags").json()["data"]} >= {"aes", "pcid"}
    assert "pc-q35-10.1+pve0" in {m["id"] for m in viewer.get("/api/v1/nodes/node2/capabilities/machines").json()["data"]}
    br = viewer.get("/api/v1/nodes/node2/bridges").json()["data"]
    assert br == [{"iface": "vmbr0", "type": "bridge", "active": 1, "bridge_vlan_aware": 1, "bridge_vids": "10 20 32 33", "cidr": "10.20.0.22/24"}]
    assert [m["id"] for m in viewer.get("/api/v1/mappings/pci?node=node1").json()["data"]] == ["gpu-render", "nic-x710"]
    assert [m["id"] for m in viewer.get("/api/v1/mappings/usb").json()["data"]] == ["zigbee"]
    isos = viewer.get("/api/v1/nodes/node2/storage/local/isos").json()["data"]
    assert isos[0] == {"volid": "local:iso/ubuntu-26.04-live-server-amd64.iso", "size": 3221225472, "ctime": 1789074400, "format": "iso"}
    images = viewer.get("/api/v1/nodes/node2/storage?content=images").json()["data"]
    assert {s["storage"] for s in images} == {"local-lvm", "files-smb", "scratch", "san-vm"}
    reads = [c for c in upstream.calls if "/network" in c.url.path or "/mapping/" in c.url.path]
    assert {dict(c.url.params).get("type") for c in reads if "/network" in c.url.path} == {"any_bridge"}
    assert any(dict(c.url.params).get("check-node") == "node1" for c in reads)
    assert upstream.writes == []  # read token only


@pytest.mark.parametrize("path,status", [
    ("/api/v1/nodes/node2/capabilities/qemu", 404), ("/api/v1/nodes/node2/capabilities/cpu%0A", 404),
    ("/api/v1/mappings/dir", 404), ("/api/v1/mappings/pci?node=node2;x", 400), ("/api/v1/nodes/node2/storage?content=all", 400),
    ("/api/v1/nodes/node2/storage/..%2Fetc/isos", 404), ("/api/v1/nodes/node2/storage/local%0A/isos", 400),
    ("/api/v1/nodes/node2;x/bridges", 400), ("/api/v1/nodes/node2/storage/-x/isos", 400), ("/api/v1/vms/node2/218%0A/pending", 400), ("/api/v1/vms/node2/236/pending", 404), ("/api/v1/vms/node5/210/pending", 200),
])
def test_choice_routes_refuse_bad_input(make, upstream, path, status):
    assert make(role="viewer").get(path).status_code == status


# ---- raw host devices (render1 has `hostpci0: 0000:41:00,pcie=1`, not a mapping) ----

RAW_LINE = "0000:41:00,pcie=1"


def test_the_fixture_has_a_raw_hostpci_line():
    from tests import pvemock
    assert pvemock.load("vm290_config")["hostpci0"] == RAW_LINE


def test_saving_other_fields_never_touches_a_raw_hostpci(admin, upstream):
    r = admin.put(HW290, headers=H, json={"changes": {"cores": 6, "net0": {"model": "virtio", "bridge": "vmbr0"}}, "digest": D290})
    assert r.status_code == 202, r.text
    p = config_post(upstream)
    assert set(p) == {"cores", "net0", "digest"}  # only the changed keys plus the digest
    assert "hostpci0" not in p and "delete" not in p and RAW_LINE not in json.dumps(p)


@pytest.mark.parametrize("body", [
    {"changes": {"hostpci0": {"mapping": "gpu-render", "pcie": True}}},
    {"delete": ["hostpci0"]},
], ids=["replace", "delete"])
def test_a_raw_hostpci_cannot_be_rewritten_or_dropped(admin, upstream, audit_dir, body):
    r = admin.put(HW290, headers=H, json={**body, "digest": D290})
    assert (r.status_code, r.json()["error"]) == (409, "raw_device")
    assert "root@pam" in r.json()["detail"] and "0000:41:00" in r.json()["detail"]
    assert sent(upstream) == []


def test_a_raw_usb_device_is_left_alone_but_spice_is_not_raw(admin, upstream):
    upstream.cluster.config_patch[214] = {"usb0": "host=1-2,usb3=1", "usb1": "spice", "digest": D214}
    assert admin.put(HW214, headers=H, json={"delete": ["usb0"], "digest": D214}).json()["error"] == "raw_device"
    assert admin.put(HW214, headers=H, json={"delete": ["usb1"], "digest": D214}).status_code == 202


def test_a_passthrough_guest_stays_blocked_from_migrating(admin, upstream):
    upstream.cluster.migrate_pre = {"running": 1, "allowed_nodes": ["node2"], "not_allowed_nodes": {}, "local_disks": [],
                                    "local_resources": ["hostpci0"], "mapped-resources": [], "mapped-resource-info": {}}
    r = admin.post("/api/v1/vms/node1/290/migrate", headers=H, json={"target": "node2", "online": True})
    assert (r.status_code, r.json()["error"]) == (409, "migrate_blocked")
    assert "hostpci0" in r.json()["detail"]
