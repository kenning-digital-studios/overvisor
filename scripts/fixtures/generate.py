#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The fictional cluster `acme-lab` for the tests, the prototype build and the screenshots.

    python3 scripts/fixtures/generate.py [--check]

Writes fixtures/acme-lab/: what Proxmox VE 9.3.1 answers for a five-node cluster, in the API's own shapes. The lab was
designed for the tests: a web shop, a CRM and an ERP system, a small Kubernetes pool, build and render machines. The
script takes no input; every name, address, size and figure is invented, and every id (MAC, uuid, digest, fingerprint, …)
is a hash of its own label. The same script always writes the same bytes, so `--check` (run by
api/tests/test_fixtures_acme.py) fails when a file was edited by hand.

Guests that exist because a test needs the case:
  shop1      (218)  no other node has room for it when node2 fails; its memory is nearly full, without pressure
  crm1       (214)  an ordinary critical guest with a complete configuration
  erp1       (210)  Windows, allowed on three nodes only, never moved by the balancer
  render1    (290)  bound to node1: a passed-through GPU, raw devices and node-local disks; not HA-managed
  license1   (291)  pinned, not HA-managed, waits for its disk now and then
  web1/web2, queue1/queue2, kube1-3, db1/files1   kept on different nodes by HA rules
  phone1     (258)  an appliance: no known operating system, no guest agent
  containers (311-315)  one of each kind the container page shows (LXC-01), see CONTAINERS

Backups (BKP-01), the evening before: a nightly job for nearly all guests; a second one that starts in the same second and
fails on node1 (render1, whose last backup is three days old); a weekly one whose run is not in the nodes' task history; a
disabled one. No job covers license1. The last backup of helpdesk1 failed its verification. Two guests are deleted
and have kept backups: intranet1 (226), and one whose backups have no notes (239).

Two moments of one invented morning (UTC):
  08:00   resources, cluster and HA status, HA rules, storage, networks, node status, three VM configurations
  10:00   metrics.json: status and one hour of RRD for every running guest and every node
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "fixtures" / "acme-lab"

GIB = 1024 ** 3
T0800 = int(datetime(2026, 10, 5, 8, 0, tzinfo=timezone.utc).timestamp())
T1000 = int(datetime(2026, 10, 5, 10, 0, tzinfo=timezone.utc).timestamp())
CLUSTER = "acme-lab"
DAY = 86400

# ---- the lab ----

NODES = {
    # name: cores, threads, GiB memory, GiB root disk, model, cpu now, GiB used at 08:00 and at 10:00, GiB root used,
    #       GiB swap used, hours up, mean and highest cpu of the hour, mean load
    "node1": dict(cores=32, cpus=64, mem=128, root=120, model="AMD EPYC 7543P 32-Core Processor", cpu=0.031, used=88, used10=105.6,
                  rootused=30, swapused=0, up=212, mean=0.044, peak=0.13, load=3.1, efi=1, ksm=0),
    "node2": dict(cores=16, cpus=32, mem=160, root=120, model="AMD EPYC 7313P 16-Core Processor", cpu=0.055, used=91, used10=92,
                  rootused=14, swapused=0.25, up=260, mean=0.049, peak=0.07, load=1.9, efi=1, ksm=4),
    "node3": dict(cores=24, cpus=48, mem=128, root=120, model="AMD EPYC 7413 24-Core Processor", cpu=0.12, used=76, used10=78,
                  rootused=18, swapused=0, up=212, mean=0.11, peak=0.19, load=5.2, efi=0, ksm=0),
    "node4": dict(cores=12, cpus=24, mem=96, root=60, model="AMD EPYC 7272 12-Core Processor", cpu=0.041, used=33, used10=34,
                  rootused=9, swapused=0, up=98, mean=0.037, peak=0.052, load=0.9, efi=0, ksm=0),
    "node5": dict(cores=12, cpus=24, mem=96, root=60, model="AMD EPYC 7272 12-Core Processor", cpu=0.018, used=43, used10=44,
                  rootused=12, swapused=6.5, up=505, mean=0.016, peak=0.024, load=0.4, efi=0, ksm=2.5),
}

GUEST_COLUMNS = ("vmid", "name", "node", "cpus", "mem", "disk", "tags", "ha", "cpu", "mean", "peak", "memnow", "mem10", "memhost",
                 "balloon", "dr", "drmax", "dw", "dwmax", "ni", "nimax", "no", "nomax", "machine", "up")
# cpu: at 08:00 (fraction); mean, peak: of the hour to 10:00; mem*: fraction of the size; dr/dw/ni/no: bytes per second,
# mean and highest of the hour; up: hours.
GUESTS = [
    (205, 'db1', 3, 8, 32, 500, 'critical;database;ubuntu', 1, 0.11, 0.12, 0.18, 0.76, 0.77, 0.99, 0, 900000, 9000000, 1500000, 12000000, 60000, 140000, 190000, 420000, 'pc-q35-11.1+pve0', 210),
    (210, 'erp1', 5, 4, 16, 150, 'critical;erp;windows', 1, 0.03, 0.035, 0.07, 0.52, 0.52, 1.0, 1, 9000, 400000, 52000, 600000, 1500, 2600, 2900, 5200, 'pc-q35-11.0+pve0', 500),
    (214, 'crm1', 4, 6, 12, 90, 'critical;app;ubuntu', 1, 0.07, 0.066, 0.08, 0.89, 0.897, 0.99, 1, 90, 3000, 150000, 1800000, 6200, 8000, 9100, 12000, 'pc-i440fx-11.1+pve0', 96),
    (218, 'shop1', 2, 8, 72, 200, 'prod;shop;ubuntu', 1, 0.04, 0.047, 0.066, 0.91, 0.912, 0.99, 1, 18000, 700000, 70000, 2400000, 52000, 410000, 81000, 190000, 'pc-i440fx-11.1+pve0', 258),
    (224, 'files1', 1, 2, 8, 300, 'prod;files;ubuntu', 1, 0.012, 0.015, 0.05, 0.71, 0.72, 0.98, 1, 120000, 5000000, 260000, 2600000, 38000, 210000, 44000, 260000, 'pc-i440fx-11.1+pve0', 210),
    (227, 'cms1', 2, 2, 3, 25, 'prod;app;ubuntu', 1, 0.02, 0.021, 0.03, 0.55, 0.55, 0.6, 1, 80, 2400, 36000, 1700000, 900, 1500, 1300, 2100, 'pc-i440fx-11.1+pve0', 258),
    (231, 'demo1', 3, 1, 3, 20, 'lab;app;ubuntu', 1, 0.01, 0.011, 0.025, 0.62, 0.63, 0.8, 1, 12000, 800000, 30000, 1500000, 500, 700, 650, 1200, 'pc-i440fx-11.1+pve0', 70),
    (236, 'helpdesk1', 5, 2, 6, 30, 'prod;app;ubuntu', 1, 0.015, 0.016, 0.04, 0.66, 0.66, 0.8, 1, 70, 1000, 40000, 1600000, 820, 1500, 1900, 5200, 'pc-i440fx-11.1+pve0', 500),
    (242, 'jobs1', 5, 4, 8, 50, 'prod;batch;ubuntu', 1, 0.02, 0.036, 0.41, 0.58, 0.59, 0.97, 1, 3000, 60000, 520000, 24000000, 6300, 71000, 7200, 160000, 'pc-i440fx-11.1+pve0', 500),
    (245, 'mail1', 2, 2, 10, 250, 'critical;mail;ubuntu', 1, 0.03, 0.028, 0.05, 0.79, 0.79, 1.0, 1, 31000, 1500000, 380000, 2700000, 21000, 38000, 26000, 51000, 'pc-i440fx-11.1+pve0', 258),
    (248, 'stock1', 3, 3, 5, 45, 'prod;app;ubuntu', 1, 0.05, 0.044, 0.07, 0.88, 0.883, 0.99, 1, 190000, 6000000, 51000, 1800000, 900, 1900, 1700, 3300, 'pc-i440fx-11.1+pve0', 70),
    (251, 'web1', 1, 2, 4, 18, 'critical;web;ubuntu', 1, 0.014, 0.016, 0.03, 0.61, 0.61, 0.97, 1, 110, 6000, 33000, 1700000, 91000, 340000, 120000, 610000, 'pc-i440fx-11.1+pve0', 210),
    (252, 'web2', 5, 2, 4, 18, 'critical;web;ubuntu', 1, 0.016, 0.017, 0.031, 0.6, 0.6, 0.8, 1, 0, 0, 34000, 1700000, 88000, 330000, 118000, 600000, 'pc-i440fx-11.1+pve0', 500),
    (258, 'phone1', 2, 2, 2, 15, 'prod;voice;appliance', 1, 0.05, 0.051, 0.07, 0.74, 0.74, 0.79, 0, 2800, 3300, 700000, 1200000, 4100, 12000, 4300, 13000, 'pc-i440fx-11.1+pve0', 258),
    (261, 'cache1', 1, 1, 2, 10, 'prod;cache;ubuntu', 1, 0.006, 0.007, 0.015, 0.8, 0.81, 0.99, 1, 15000, 900000, 41000, 1500000, 1700, 3100, 2600, 5000, 'pc-i440fx-11.1+pve0', 210),
    (265, 'queue1', 1, 2, 3, 16, 'prod;queue;ubuntu', 1, 0.005, 0.006, 0.018, 0.69, 0.69, 1.0, 1, 28000, 900000, 39000, 1300000, 2100, 5200, 2300, 5600, 'pc-i440fx-11.1+pve0', 210),
    (266, 'queue2', 4, 2, 3, 16, 'prod;queue;ubuntu', 1, 0.006, 0.006, 0.02, 0.7, 0.7, 0.99, 1, 26000, 900000, 38000, 1400000, 2000, 5100, 2200, 5500, 'pc-i440fx-11.1+pve0', 96),
    (271, 'kube1', 4, 4, 14, 70, 'dev;kube;debian;zone-b', 1, 0.04, 0.041, 0.06, 0.57, 0.57, 0.7, 0, 900, 30000, 240000, 3100000, 17000, 42000, 19000, 44000, 'pc-i440fx-11.1+pve0', 96),
    (272, 'kube2', 1, 4, 14, 70, 'dev;kube;debian', 1, 0.05, 0.052, 0.08, 0.6, 0.6, 0.7, 0, 900, 31000, 250000, 3100000, 18000, 43000, 20000, 45000, 'pc-i440fx-11.1+pve0', 210),
    (273, 'kube3', 5, 4, 14, 70, 'dev;kube;debian', 1, 0.03, 0.031, 0.05, 0.55, 0.55, 0.7, 0, 900, 30000, 230000, 3000000, 16000, 41000, 18000, 43000, 'pc-i440fx-11.1+pve0', 500),
    (281, 'build1', 3, 16, 48, 400, 'prod;infra;ubuntu', 1, 0.09, 0.14, 0.55, 0.31, 0.58, 0.4, 0, 4100, 170000, 3300000, 61000000, 310000, 9000000, 15000, 170000, 'pc-i440fx-11.1+pve0', 70),
    (290, 'render1', 1, 12, 64, 250, 'prod;graphics;ubuntu;pinned;gpu', 0, 0.03, 0.04, 0.11, 0.84, 0.84, 1.0, 1, 90, 4100, 120000, 4200000, 900, 3000, 1400, 2600, 'pc-q35-11.1+pve0', 210),
    (291, 'license1', 1, 2, 6, 40, 'critical;license;windows;pinned', 0, 0.008, 0.009, 0.02, 0.5, 0.5, 1.0, 1, 2100, 40000, 33000, 80000, 1100, 3000, 2400, 17000, 'pc-q35-11.0+pve0', 210),
]
TEMPLATES = [
    (901, "debian-13-cloud", 4, 1, 2, 8, "template;debian"),
    (902, "windows-server", 4, 4, 8, 75, "template;windows"),
]

# LXC-01. Shapes: what real containers answered, and the API reference for what that does not cover.
CONTAINER_COLUMNS = GUEST_COLUMNS[:-2] + ("up", "swap", "diskused", "status", "template", "config", "pending", "snapshots")
# memnow, mem10, memhost: fraction of the size; diskused: GiB; config: what differs from the usual one; pending: changes that wait
# for the next start; snapshots: (name, description, days before). Those without HA are on node1, where render1 and license1 are too:
# node5 stays the node that maintenance can empty.
CONTAINERS = [
    # running, a static address, HA-managed
    (311, 'assets1', 4, 2, 1, 8, 'prod;web;debian', 1, 0.004, 0.005, 0.02, 0.18, 0.19, 0.25, 0, 0, 0, 9000, 300000, 24000, 90000, 61000, 240000, 96,
     512, 1.4, 'running', 0, {'description': 'Static files of the web shop.\n', 'startup': 'order=3'}, None, ()),
    # running, nesting, one mount point, two snapshots, backups, and changes that wait: only a running container has any
    (312, 'ci1', 1, 4, 2, 12, 'dev;ci;debian', 0, 0.03, 0.032, 0.2, 0.41, 0.43, 0.6, 0, 40000, 900000, 210000, 6000000, 52000, 700000, 21000, 90000, 210,
     1024, 5.2, 'running', 0, {'features': 'nesting=1', 'mp0': 'scratch:vm-312-disk-1,mp=/var/lib/ci,backup=1,size=40G'},
     {'set': {'features': 'nesting=0', 'searchdomain': 'lab.acme.example'}, 'delete': ['nameserver']},
     (('before-upgrade', 'Before the upgrade of the build tools', 12), ('clean', 'All jobs green', 3))),
    # stopped: a shutdown applies what was pending, and a change is applied at once
    (313, 'wiki1', 1, 1, 1, 10, 'lab;app;alpine', 0, *[0] * 15, 0, 512, 0, 'stopped', 0, {'ostype': 'alpine', 'onboot': 0, 'searchdomain': 'acme.example'},
     None, ()),
    # a template
    (314, 'debian-13-ct', 1, 1, 0.5, 4, 'template;debian', 0, *[0] * 15, 0, 512, 0, 'stopped', 1, {'onboot': 0}, None, ()),
    # not managed: privileged, and a directory of the node as a mount point
    (315, 'media1', 1, 2, 2, 16, 'lab;media;debian', 0, 0.01, 0.012, 0.09, 0.35, 0.35, 0.5, 0, 30000, 2000000, 12000, 500000, 9000, 60000, 310000,
     4100000, 210, 512, 6.1, 'running', 0, {'mp0': '/srv/media,mp=/media,ro=1', 'protection': 1}, None, ()),
]

SAN_TOTAL, SAN_USED = 24576 * GIB, 6656 * GIB
BACKUP_TOTAL, BACKUP_USED = 16384 * GIB, 5120 * GIB
SMB_TOTAL, SMB_USED = 20480 * GIB, 7680 * GIB
LOCAL_LVM = {"node1": (800, 500), "node2": (800, 0), "node3": (800, 0), "node4": (400, 0), "node5": (400, 0)}
SCRATCH = (3600, 900)  # node1 only

DNS = "10.20.0.60 10.20.0.61"
CRM1_NOTE = "Customer portal. HA-managed."
RENDER1_ARGS = ("-device virtio-scsi-pci,id=raw -drive file=/dev/sg4,if=none,format=raw,id=raw0 -device scsi-generic,bus=raw.0,drive=raw0 "
                "-drive file=/dev/sg5,if=none,format=raw,id=raw1 -device scsi-generic,bus=raw.0,drive=raw1")
CPU_FLAGS = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat clflush mmx fxsr sse sse2 ht syscall nx lm aes avx avx2 svm npt"
VERSION = dict(kernel="7.0.0-1-pve", built="#1 SMP PREEMPT_DYNAMIC PMX 7.0.0-1 (2026-08-15T12:00Z)", manager="pve-manager/9.3.1/0123456789abcdef",
               qemu="11.1.0")

guests = [dict(zip(GUEST_COLUMNS, g, strict=True)) for g in GUESTS]
containers = [dict(zip(CONTAINER_COLUMNS, c, strict=True)) for c in CONTAINERS]
for g in guests + containers:
    g["node"] = f"node{g['node']}"


# ---- made-up ids and numbers, always the same ----

def digest(label: str) -> str:
    return hashlib.sha1(f"acme-lab {label}".encode()).hexdigest()


def uid(label: str) -> str:
    """Proxmox's 20-character base32-like ids."""
    abc = "abcdefghijkmnopqrstuvwxyz1234567"
    return "".join(abc[b % 32] for b in hashlib.sha256(f"acme-lab uid {label}".encode()).digest()[:20])


def mac(label: str) -> str:
    h = digest(f"mac {label}").upper()
    return f"BC:24:11:{h[0:2]}:{h[2:4]}:{h[4:6]}"


def guid(label: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{label}.acme.example"))


def rng(label: str) -> random.Random:
    return random.Random(f"acme-lab {label}")


def page(n: float) -> int:
    """Bytes, a whole number of 4 KiB pages."""
    return int(n) // 4096 * 4096


def series(label: str, mean: float, peak: float, n: int = 60) -> list[float]:
    """n points around `mean` whose highest is `peak`: steady with noise, or quiet with one burst when the peak is far off."""
    r = rng(label)
    if peak <= 0:
        return [0] * n
    top = r.randrange(5, n - 5)
    rest = max(0.0, (mean * n - peak) / (n - 1))
    wobble = min(0.25, (peak / rest - 1) * 0.9) if rest else 0
    out = [rest * (1 + wobble * r.uniform(-1, 1)) for _ in range(n)]
    out[top] = peak
    return [float(f"{x:.15g}") for x in out]


def stamp(t: int) -> str:
    d = datetime.fromtimestamp(t, timezone.utc)
    return f"{d:%a %b} {d.day:2d} {d:%H:%M:%S %Y}"


# ---- the answers ----

def io_totals(g: dict, up: int) -> dict:
    r = rng(f"io {g['vmid']}")
    return {"diskread": int(g["dr"] * up * 0.4 + r.uniform(4e8, 4e9)), "diskwrite": int(g["dw"] * up + r.uniform(1e8, 1e9)),
            "netin": int(g["ni"] * up + r.uniform(1e6, 1e8)), "netout": int(g["no"] * up + r.uniform(1e6, 1e8))}


def uptime(g: dict, at: int) -> int:
    return int(g["up"] * 3600) + g["vmid"] % 700 + (at - T0800)


def guest_row(g: dict, at: int) -> dict:
    size = int(g["mem"] * GIB)
    r = rng(f"now {g['vmid']} {at}")
    cpu = g["cpu"] if at == T0800 else g["mean"] * r.uniform(0.8, 1.3)
    row = {"cpu": float(f"{cpu:.15g}"), "disk": 0, **io_totals(g, uptime(g, at)), "id": f"qemu/{g['vmid']}", "maxcpu": g["cpus"],
           "maxdisk": int(g["disk"] * GIB), "maxmem": size, "mem": page(size * (g["memnow"] if at == T0800 else g["mem10"])),
           "memhost": page(size * g["memhost"]), "name": g["name"], "node": g["node"], "rtime": 1791000000000 + g["vmid"] * 131,
           "status": "running", "tags": g["tags"], "template": 0, "type": "qemu", "uid": uid(g["vmid"]), "uptime": uptime(g, at), "vmid": g["vmid"]}
    if g["ha"]:
        row["hastate"] = "started"
    return row


def template_row(t: tuple) -> dict:
    vmid, name, node, cpus, mem, disk, tags = t
    return {"cpu": 0, "disk": 0, "diskread": 0, "diskwrite": 0, "id": f"qemu/{vmid}", "maxcpu": cpus, "maxdisk": disk * GIB, "maxmem": mem * GIB,
            "mem": 0, "memhost": 0, "name": name, "netin": 0, "netout": 0, "node": f"node{node}", "status": "stopped", "tags": tags, "template": 1,
            "type": "qemu", "uptime": 0, "vmid": vmid}


def container_row(c: dict, at: int) -> dict:
    """A container's line in cluster/resources: a VM's, but with the root disk's use."""
    if c["status"] != "running":
        off = ("cpu", "disk", "diskread", "diskwrite", "mem", "memhost", "netin", "netout", "uptime")
        row = {**guest_row(c, at), **dict.fromkeys(off, 0), "status": "stopped"}
    else:
        row = {**guest_row(c, at), "disk": page(c["diskused"] * GIB)}
    return {**row, "id": f"lxc/{c['vmid']}", "type": "lxc", "template": c["template"]}


def storages(node: str) -> list[dict]:
    """One node's storages: name, type, content, shared, total, used (bytes), enabled here."""
    lvm = [round(x * GIB) for x in LOCAL_LVM[node]]
    nvme = [round(x * GIB) for x in SCRATCH] if node == "node1" else [0, 0]
    root = [round(NODES[node][k] * GIB) for k in ("root", "rootused")]
    rows = [("san-vm", "lvm", "rootdir,images", 1, SAN_TOTAL, SAN_USED), ("backup-a-enc", "pbs", "backup", 1, BACKUP_TOTAL, BACKUP_USED),
            ("files-smb", "cifs", "images", 1, SMB_TOTAL, SMB_USED), ("backup-b-enc", "pbs", "backup", 1, BACKUP_TOTAL, BACKUP_USED),
            ("san-iscsi", "iscsi", "none", 1, 0, 0), ("backup-a", "pbs", "backup", 1, BACKUP_TOTAL, BACKUP_USED),
            ("scratch", "lvmthin", "rootdir,images", 0, *nvme), ("local", "dir", "iso,backup,vztmpl,import", 0, *root),
            ("local-lvm", "lvmthin", "rootdir,images", 0, *lvm)]
    return [dict(zip(("storage", "type", "content", "shared", "total", "used"), r, strict=True)) for r in rows]


def cluster_resources(at: int) -> list[dict]:
    order = sorted(guests, key=lambda g: str(g["vmid"]))
    rows = [guest_row(g, at) for g in order] + [template_row(t) for t in TEMPLATES] + [container_row(c, at) for c in containers]
    if at != T0800:
        return rows
    for n, d in NODES.items():
        rows.append({"cgroup-mode": 2, "cpu": d["cpu"], "disk": page(d["rootused"] * GIB), "hastate": "online", "id": f"node/{n}", "level": "",
                     "maxcpu": d["cpus"], "maxdisk": int(d["root"] * GIB), "maxmem": page(d["mem"] * GIB), "mem": page(d["used"] * GIB), "node": n,
                     "status": "online", "type": "node", "uptime": int(d["up"] * 3600)})
    for name in [s["storage"] for s in storages("node1")]:
        for n in NODES:
            s = next(s for s in storages(n) if s["storage"] == name)
            if name == "scratch" and n != "node1":
                continue
            rows.append({"content": s["content"], "disk": s["used"], "id": f"storage/{n}/{name}", "maxdisk": s["total"], "node": n,
                         "plugintype": s["type"], "shared": s["shared"], "status": "available", "storage": name, "type": "storage"})
    rows += [{"id": f"network/{n}/zone/localnetwork", "network": "localnetwork", "network-type": "zone", "node": n, "status": "ok", "type": "network"}
             for n in NODES]
    return rows


def node_storage(node: str) -> list[dict]:
    out = []
    for s in storages(node):
        here = not (s["storage"] == "scratch" and node != "node1")
        row = {"active": int(here), "avail": s["total"] - s["used"], "content": s["content"], "enabled": int(here), "shared": s["shared"],
               "storage": s["storage"], "total": s["total"], "type": s["type"], "used": s["used"]}
        if s["total"]:
            row["used_fraction"] = float(f"{s['used'] / s['total']:.15g}")
        out.append(row)
    return out


def ip(node: str, net: str = "0") -> str:
    return f"10.20.{net}.{ 20 + int(node[-1]) }"


def cluster_status() -> list[dict]:
    return [{"cluster-id": uid("cluster"), "id": "cluster", "name": CLUSTER, "nodes": 5, "quorate": 1, "type": "cluster", "version": 7}] + [
        {"id": f"node/{n}", "ip": ip(n), "level": "", "local": int(n == "node2"), "name": n, "nodeid": int(n[-1]), "online": 1, "type": "node"}
        for n in reversed(NODES)]


def ha_rules() -> list[dict]:
    shared = ",".join(f"vm:{g['vmid']}" for g in guests if g["ha"] and g["vmid"] != 210)
    d = digest("ha rules")
    rules = [
        dict(affinity="positive", comment="These guests have their disks on san-vm: only nodes that see the SAN.",
             nodes="node1,node2,node3,node4,node5", resources=shared, rule="san-nodes", strict=1, type="node-affinity"),
        dict(affinity="negative", comment="One web server must survive a node failure.", resources="vm:251,vm:252", rule="web-apart",
             type="resource-affinity"),
        dict(affinity="negative", comment="files1 holds the dumps of db1.", resources="vm:205,vm:224", rule="db-files-apart",
             type="resource-affinity"),
        dict(affinity="negative", comment="", resources="vm:265,vm:266", rule="queue-apart", type="resource-affinity"),
        dict(affinity="negative", comment="", resources="vm:271,vm:272,vm:273", rule="kube-apart", type="resource-affinity"),
        dict(affinity="positive", comment="erp1 is licensed for three nodes.", nodes="node3,node4,node5", resources="vm:210", rule="erp1-nodes",
             strict=1, type="node-affinity"),
    ]
    return [dict(sorted({**r, "digest": d, "order": i}.items())) for i, r in enumerate(rules, 1)]


def ha_status() -> list[dict]:
    rows = [{"id": "quorum", "node": "node2", "quorate": 1, "status": "OK", "type": "quorum"},
            {"id": "master", "node": "node2", "status": f"node2 (active, {stamp(T0800 - 3)}) - dynamic load CRS (load imbalance: 6.0%)",
             "timestamp": T0800 - 3, "type": "master"},
            {"armed-state": "armed", "id": "fencing", "node": "node2", "status": "armed (CRM watchdog active)", "type": "fencing"}]
    for n, late in zip(NODES, (2, 0, -2, -5, -6), strict=True):
        rows.append({"id": f"lrm:{n}", "maintenance-request-queued": 0, "maintenance-requested": 0, "node": n,
                     "status": f"{n} (active, watchdog active, {stamp(T0800 + late)})", "timestamp": T0800 + late, "type": "lrm"})
    for g in guests + containers:
        if not g["ha"]:
            continue
        sid, free = f"{'ct' if g in containers else 'vm'}:{g['vmid']}", int(g["vmid"] != 210)
        row = {"auto-rebalance": free, "crm_state": "started", "failback": free, "id": f"service:{sid}", "max_relocate": 2, "max_restart": 2,
               "node": g["node"], "request_state": "started", "sid": sid, "state": "started", "status": f"{sid} ({g['node']}, started)", "type": "service"}
        if g["vmid"] == 245:
            row["comment"] = "mail server"
        rows.append(dict(sorted(row.items())))
    return rows


def storage_cfg() -> list[dict]:
    d = digest("storage.cfg")
    fp = ":".join(hashlib.sha256(b"acme-lab pbs").hexdigest()[i:i + 2] for i in range(0, 64, 2))
    pbs = dict(content="backup", datastore="store1", fingerprint=fp, server="10.20.30.34", shared=1, type="pbs", username="backup@pbs!acme-lab")
    rows = [
        dict(pbs, storage="backup-a"),
        dict(content="import,iso,backup,vztmpl", path="/var/lib/vz", storage="local", type="dir"),
        dict(content="none", portal="10.20.30.32", shared=1, storage="san-iscsi", target="iqn.2020-01.example.acme:san", type="iscsi"),
        dict(pbs, storage="backup-a-enc", **{"encryption-key": "<redacted>"}),
        dict(content="rootdir,images", nodes="node1", storage="scratch", thinpool="data", type="lvmthin", vgname="scratch"),
        dict(pbs, storage="backup-b-enc", **{"encryption-key": "<redacted>"}),
        dict(base=f"san-iscsi:0.0.2.scsi-3{digest('lun')[:32]}", content="rootdir,images", saferemove=0, shared=1, storage="san-vm", type="lvm",
             vgname="vg_vm", **{"snapshot-as-volume-chain": 1}),
        dict(content="images", path="/mnt/pve/files-smb", server="10.20.0.38", share="images", shared=1, storage="files-smb", type="cifs",
             username="proxmox", **{"prune-backups": "keep-all=1"}),
        dict(content="rootdir,images", storage="local-lvm", thinpool="data", type="lvmthin", vgname="pve"),
    ]
    return [dict(sorted({**r, "digest": d}.items())) for r in rows]


def network(node: str) -> list[dict]:
    def nic(i: int) -> str:
        return "enx" + mac(f"{node} nic {i}").replace(":", "").lower()
    manual = {"families": ["inet"], "method": "manual", "method6": "manual"}

    def vlan(tag: int, prio: int) -> dict:
        a = ip(node, str(tag))
        return {"active": 1, "address": a, "autostart": 1, "cidr": f"{a}/24", "exists": None, "families": ["inet"], "iface": f"bond0.{tag}",
                "method": "static", "method6": "manual", "mtu": "9000", "netmask": "24", "priority": prio, "type": "vlan", "vlan-id": str(tag),
                "vlan-raw-device": "bond0"}
    rows = [
        {"active": 1, "altnames": [nic(1)], "autostart": 1, "exists": 1, "iface": "ens1f0", "mtu": "9000", "options": ["bond-master bond0"],
         "priority": 5, "type": "eth", **manual},
        vlan(30, 8),
        {"active": 1, "altnames": [nic(0)], "exists": 1, "iface": "eno1", "priority": 3, "type": "eth", **manual},
        {"active": 1, "address": ip(node), "autostart": 1, "bridge_fd": "0", "bridge_ports": "eno1", "bridge_stp": "off", "bridge_vids": "10 20 32 33",
         "bridge_vlan_aware": 1, "cidr": f"{ip(node)}/24", "families": ["inet"], "gateway": "10.20.0.1", "iface": "vmbr0", "method": "static",
         "method6": "manual", "netmask": "24", "priority": 4, "type": "bridge"},
        {"active": 1, "autostart": 1, "bond_miimon": "100", "bond_mode": "802.3ad", "bond_xmit_hash_policy": "layer3+4", "iface": "bond0", "mtu": "9000",
         "priority": 7, "slaves": "ens1f0 ens1f1", "type": "bond", **manual},
        {"active": 1, "altnames": [nic(2)], "autostart": 1, "exists": 1, "iface": "ens1f1", "mtu": "9000", "options": ["bond-master bond0"],
         "priority": 6, "type": "eth", **manual},
        vlan(31, 9),
    ]
    return [dict(sorted(r.items())) for r in rows]


def node_status(node: str, at: int) -> dict:
    d, r = NODES[node], rng(f"status {node} {at}")
    total, used = page(d["mem"] * GIB), page((d["used"] if at == T0800 else d["used10"]) * GIB)
    swap, root, rootused = 16 * GIB - 4096, int(d["root"] * GIB), page(d["rootused"] * GIB)
    up = int(d["up"] * 3600) + at - T0800
    return {
        "boot-info": {"mode": "efi", "secureboot": d["efi"]}, "cpu": 0,
        "cpuinfo": {"cores": d["cores"], "cpus": d["cpus"], "family": "25", "flags": CPU_FLAGS, "hvm": "1", "mhz": "2800.000", "model": d["model"],
                    "sockets": 1, "user_hz": 100, "vendor": "AuthenticAMD"},
        "current-kernel": {"machine": "x86_64", "release": VERSION["kernel"], "sysname": "Linux", "version": VERSION["built"]},
        "idle": int(up * d["cpus"] * (1 - d["mean"])), "ksm": {"shared": page(d["ksm"] * GIB)},
        "kversion": f"Linux {VERSION['kernel']} {VERSION['built']}",
        "loadavg": [f"{d['load'] * r.uniform(0.8, 1.2):.2f}", f"{d['load']:.2f}", f"{d['load'] * 0.95:.2f}"],
        "memory": {"available": total - used, "free": page((total - used) * 0.94), "total": total, "used": used},
        "pveversion": VERSION["manager"],
        "rootfs": {"avail": page((root - rootused) * 0.94), "free": root - rootused, "total": root, "used": rootused},
        "swap": {"free": swap - page(d["swapused"] * GIB), "total": swap, "used": page(d["swapused"] * GIB)}, "uptime": up, "wait": 0,
    }


def node_rrd(node: str) -> list[dict]:
    d = NODES[node]
    total, root = page(d["mem"] * GIB), int(d["root"] * GIB)
    cpu, load = series(f"{node} cpu", d["mean"], d["peak"]), series(f"{node} load", d["load"], d["load"] * 1.8)
    io = series(f"{node} io", 0.15, 1.6) if node == "node1" else series(f"{node} io", 0.07, 1.1) if node == "node5" else [0] * 60
    ni, no = series(f"{node} netin", 4.9e5, 7.8e6), series(f"{node} netout", 1.9e6, 7.2e6)
    used0, used1 = d["used10"] * GIB * (0.94 if node == "node1" else 0.997), d["used10"] * GIB
    out = []
    for i in range(60):
        used = used0 + (used1 - used0) * (0 if i < 50 else (i - 49) / 10)
        out.append({"arcsize": 4800, "cpu": cpu[i], "iowait": round(0.0004 + io[i] / 400, 8), "loadavg": load[i], "maxcpu": d["cpus"],
                    "memavailable": total - used, "memtotal": total, "memused": used, "netin": ni[i], "netout": no[i], "pressurecpusome": 0,
                    "pressureiofull": io[i], "pressureiosome": io[i], "pressurememoryfull": 0, "pressurememorysome": 0, "roottotal": root,
                    "rootused": page(d["rootused"] * GIB), "swaptotal": 16 * GIB - 4096, "swapused": page(d["swapused"] * GIB),
                    "time": T1000 - 3540 + 60 * i})
    return out


def guest_rrd(g: dict, end: int) -> list[dict]:
    size, label = int(g["mem"] * GIB), f"{g['vmid']} {end}"
    cpu = series(f"{label} cpu", g["mean"], g["peak"])
    dr, dw = series(f"{label} dr", g["dr"], g["drmax"]), series(f"{label} dw", g["dw"], g["dwmax"])
    ni, no = series(f"{label} ni", g["ni"], g["nimax"]), series(f"{label} no", g["no"], g["nomax"])
    io = series(f"{label} io", 0.3, 2.1) if g["vmid"] == 291 else [0] * 60
    r = rng(f"{label} mem")
    a, b = g["memnow"], g["mem10"] if end == T1000 else g["memnow"]
    out = []
    for i in range(60):
        mem = size * (a + (b - a) * i / 59 + r.uniform(-0.002, 0.002))
        out.append({"cpu": cpu[i], "disk": 0, "diskread": dr[i], "diskwrite": dw[i], "maxcpu": g["cpus"], "maxdisk": int(g["disk"] * GIB),
                    "maxmem": size, "mem": mem, "memhost": size * g["memhost"], "netin": ni[i], "netout": no[i], "pressurecpufull": 0,
                    "pressurecpusome": 0, "pressureiofull": io[i], "pressureiosome": io[i], "pressurememoryfull": 0, "pressurememorysome": 0,
                    "time": end - 3600 + 60 * i})
    return out


def blockstat(g: dict, row: dict) -> dict:
    def disk(rd: int, wr: int, top: int) -> dict:
        return {"account_failed": True, "account_invalid": True, "failed_rd_operations": 0, "failed_wr_operations": 0, "flush_operations": wr // 1500000,
                "idle_time_ns": 4000000000, "rd_bytes": rd, "rd_operations": rd // 34000, "rd_total_time_ns": rd * 3, "timed_stats": [],
                "wr_bytes": wr, "wr_highest_offset": top, "wr_operations": wr // 35000, "wr_total_time_ns": wr * 80}
    return {"ide2": disk(460104, 0, 0), "scsi0": disk(row["diskread"], row["diskwrite"], page(g["disk"] * GIB * 0.4))}


def guest_status(g: dict, at: int) -> dict:
    row, r = guest_row(g, at), rng(f"status {g['vmid']} {at}")
    size = row["maxmem"]
    io = 0.9 if g["vmid"] == 291 and at == T1000 else 0
    s = {"agent": 1, "blockstat": blockstat(g, row), "clipboard": None, "cpu": 0, "cpus": g["cpus"], "disk": 0,
         "diskread": row["diskread"], "diskwrite": row["diskwrite"], "ha": {"managed": 1, "state": "started"} if g["ha"] else {"managed": 0},
         "maxdisk": row["maxdisk"], "maxmem": size, "mem": row["mem"], "memhost": row["memhost"], "name": g["name"], "netin": row["netin"],
         "netout": row["netout"], "nics": {f"tap{g['vmid']}i0": {"netin": row["netin"], "netout": row["netout"]}}, "pid": r.randrange(2000, 12000),
         "pressurecpufull": 0, "pressurecpusome": 0, "pressureiofull": io, "pressureiosome": io, "pressurememoryfull": 0, "pressurememorysome": 0,
         "proxmox-support": {"backup-fleecing": True, "backup-max-workers": True, "pbs-dirty-bitmap": True, "pbs-masterkey": True, "query-bitmap-info": True},
         "qmpstatus": "running", "running-machine": g["machine"], "running-qemu": VERSION["qemu"], "status": "running", "tags": g["tags"],
         "uid": row["uid"], "uptime": row["uptime"], "vmid": g["vmid"]}
    if "windows" not in g["tags"] and "appliance" not in g["tags"]:
        s["serial"] = 1
    if g["balloon"]:
        seen = page(size * 0.97)
        free = seen - row["mem"] if seen > row["mem"] else page(size * 0.03)
        s |= {"balloon": size, "freemem": free,
              "ballooninfo": {"actual": size, "free_mem": free, "last_update": at - 4 + r.randrange(4), "major_page_faults": r.randrange(3000, 9000),
                              "max_mem": size, "mem_swapped_in": 0, "mem_swapped_out": 0, "minor_page_faults": r.randrange(10 ** 8, 10 ** 9),
                              "total_mem": seen}}
    if g["vmid"] == 218:  # memory 73728 with balloon 73728: Proxmox then answers its shares and minimum too
        s |= {"balloon_min": size, "shares": 1000}
    return dict(sorted(s.items()))


def vm_config(vmid: int) -> dict:
    g = next(g for g in guests if g["vmid"] == vmid)
    store = "scratch" if vmid == 290 else "san-vm"
    c = {
        "agent": "enabled=1", "boot": "c", "bootdisk": "scsi0", "ciupgrade": 0, "ciuser": "deploy", "cores": g["cpus"], "cpu": "x86-64-v2-AES",
        "digest": digest(f"config {vmid}"), "ide2": f"{store}:vm-{vmid}-cloudinit,media=cdrom",
        "ipconfig0": f"ip=10.20.0.{ {218: 68, 214: 64, 290: 75}[vmid] }/24,gw=10.20.0.1", "memory": str(int(g["mem"] * 1024)),
        "meta": f"rtime={1791000000000 + vmid * 131},uid={uid(vmid)}", "name": g["name"], "nameserver": DNS, "net0": f"virtio={mac(str(vmid))},bridge=vmbr0",
        "onboot": 1, "scsi0": f"{store}:vm-{vmid}-disk-0,size={int(g['disk'])}G", "scsihw": "virtio-scsi-single", "searchdomain": "acme.example",
        "serial0": "socket", "smbios1": f"uuid={guid(f'smbios {vmid}')}", "sshkeys": "<redacted>", "tags": g["tags"], "vga": "serial0",
        "vmgenid": guid(f"vmgenid {vmid}"),
    }
    if vmid == 218:
        c |= {"agent": "enabled=1,fstrim_cloned_disks=1", "balloon": 73728, "ciuser": "sam", "ide2": f"{store}:vm-218-cloudinit,media=cdrom,size=4M"}
    if vmid == 214:
        c["description"] = CRM1_NOTE
    if vmid == 290:  # everything that binds a VM to one node: a passed-through GPU, two raw devices, node-local disks
        c |= {"args": RENDER1_ARGS, "bios": "ovmf", "cipassword": "<redacted>", "cpu": "host", "efidisk0": "scratch:vm-290-disk-1,efitype=4m,size=4M",
              "hostpci0": "0000:41:00,pcie=1", "machine": "q35", "scsi3": "local-lvm:vm-290-disk-0,backup=0,discard=on,iothread=1,size=500G,ssd=1"}
    return dict(sorted(c.items()))


# ---- containers ----

CT_ADDRESS = {311: 81, 312: 82, 313: 83, 315: 85}  # 10.20.0.x; the template has none


def ct_config(c: dict) -> dict:
    """GET lxc/{vmid}/config?current=1."""
    vmid = c["vmid"]
    store = "scratch" if vmid in (312, 314) else "san-vm"  # snapshots and templates need a storage that has them
    address = f"gw=10.20.0.1,hwaddr={mac(str(vmid))},ip=10.20.0.{CT_ADDRESS[vmid]}/24" if vmid in CT_ADDRESS else f"hwaddr={mac(str(vmid))},ip=dhcp"
    out = {"arch": "amd64", "cores": c["cpus"], "digest": digest(f"config {vmid}"), "hostname": c["name"], "memory": int(c["mem"] * 1024),
           "meta": f"ctime={T0800 - 40 * DAY - vmid},rtime={1791000000000 + vmid * 131},uid={uid(vmid)}", "nameserver": DNS,
           "net0": f"name=eth0,bridge=vmbr0,{address},type=veth", "onboot": 1, "ostype": "debian",
           "rootfs": f"{store}:{'base' if c['template'] else 'vm'}-{vmid}-disk-0,size={c['disk']}G", "searchdomain": "acme.example", "swap": c["swap"],
           "tags": c["tags"], "tty": 2, "unprivileged": 1, **c["config"]}
    if c["snapshots"]:
        out["parent"] = c["snapshots"][-1][0]
    if c["template"]:
        out["template"] = 1
    if vmid == 315:  # Proxmox writes the line for unprivileged containers only
        del out["unprivileged"]
    return dict(sorted(out.items()))


def ct_status(c: dict, at: int) -> dict:
    """GET lxc/{vmid}/status/current. The pressure figures are strings, as Proxmox answers them for a container."""
    row, r = container_row(c, at), rng(f"status {c['vmid']} {at}")
    out = {k: row[k] for k in ("cpu", "disk", "maxdisk", "diskread", "diskwrite", "maxmem", "mem", "name", "netin", "netout", "status", "tags", "type",
                               "uid", "uptime", "vmid")}
    out |= {"cpus": c["cpus"], "ha": {"managed": 1, "state": "started"} if c["ha"] else {"managed": 0}, "maxswap": c["swap"] * 2 ** 20, "swap": 0}
    if c["status"] == "running":
        out |= {"pid": r.randrange(2000, 12000), "swap": page(c["swap"] * 2 ** 20 * 0.02),
                **{f"pressure{k}": "0.00" for k in ("cpufull", "cpusome", "iofull", "iosome", "memoryfull", "memorysome")}}
    if c["template"]:
        out["template"] = 1
    return dict(sorted(out.items()))


def ct_rrd(c: dict, end: int) -> list[dict]:
    """GET lxc/{vmid}/rrddata. The first point has only a time, as Proxmox answers a minute without data; no memhost."""
    rows = [{k: v for k, v in p.items() if k != "memhost"} | {"disk": page(c["diskused"] * GIB)} for p in guest_rrd(c, end)]
    return [{"time": rows[0]["time"]}, *rows[1:]]


def ct_snapshots(c: dict) -> list[dict]:
    out = []
    for i, (name, text, days) in enumerate(c["snapshots"]):
        parent = {"parent": c["snapshots"][i - 1][0]} if i else {}
        out.append({"name": name, "description": text, "snaptime": T0800 - days * DAY - 1800, **parent})
    parent = {"parent": out[-1]["name"]} if out else {}
    return [*out, {"name": "current", "description": "You are here!", "digest": digest(f"config {c['vmid']}"),
                   "running": int(c["status"] == "running"), **parent}]


def ct_interfaces(c: dict) -> list[dict]:
    """GET lxc/{vmid}/interfaces. `prefix` is a string."""
    def nic(name: str, hw: str, v4: str, v6: str) -> dict:
        both = (("inet", v4), ("inet6", v6))
        return {"name": name, "hwaddr": hw, "hardware-address": hw, **dict(both),
                "ip-addresses": [{"ip-address": a.split("/")[0], "ip-address-type": k, "prefix": a.split("/")[1]} for k, a in both]}
    hw = mac(str(c["vmid"])).lower()
    h = hw.split(":")
    local = f"fe80::be24:11ff:fe{h[3]}:{int(h[4] + h[5], 16):x}/64"
    return [nic("lo", "00:00:00:00:00:00", "127.0.0.1/8", "::1/128"), nic("eth0", hw, f"10.20.0.{CT_ADDRESS[c['vmid']]}/24", local)]


# ---- backups ----

def job_id(label: str) -> str:
    h = digest(f"job {label}")
    return f"backup-{h[:8]}-{h[8:12]}"


NIGHTLY, CRITICAL, WEEKLY, UPGRADE = (job_id(x) for x in ("nightly", "critical", "weekly", "upgrade"))
T2000 = int(datetime(2026, 10, 4, 20, 0, tzinfo=timezone.utc).timestamp())


def backup_jobs() -> list[dict]:
    """GET /cluster/backup."""
    return [
        {"all": 1, "comment": "Every night", "enabled": 1, "exclude": "245,290,291", "id": NIGHTLY, "mode": "snapshot", "next-run": T2000 + DAY,
         "notes-template": "{{guestname}} nightly", "prune-backups": {"keep-daily": "7", "keep-weekly": "4"}, "schedule": "20:00",
         "storage": "backup-a", "type": "vzdump"},
        {"comment": "Mail and graphics, encrypted", "enabled": 1, "id": CRITICAL, "mode": "snapshot", "next-run": T2000 + DAY,
         "notes-template": "{{guestname}}", "schedule": "20:00", "storage": "backup-a-enc", "type": "vzdump", "vmid": "245,290"},
        {"comment": "Databases, weekly", "enabled": 1, "id": WEEKLY, "mode": "stop", "next-run": T2000 + 6 * DAY + 6 * 3600,
         "notes-template": "{{guestname}} weekly", "schedule": "sun 02:00", "storage": "backup-b-enc", "type": "vzdump", "vmid": "205,210"},
        {"comment": "Before the build tools are upgraded", "enabled": 0, "id": UPGRADE, "mode": "snapshot", "next-run": T2000 + DAY + 7200,
         "schedule": "22:00", "storage": "backup-a", "type": "vzdump", "vmid": "281"},
    ]


def not_backed_up() -> list[dict]:
    """GET /cluster/backup-info/not-backed-up."""
    return [{"name": "license1", "type": "qemu", "vmid": 291}]


# second of the minute 20:01, and size in GB, where fixtures/ops01-synthetic/mock.json has the same backups
SAME = {218: (49, 34), 214: (53, 21), 205: (51, 18), 231: (43, 40), 266: (60, 9)}


def backup_content() -> list[dict]:
    """GET /nodes/{node}/storage/backup-a/content?content=backup, with a token that may see them."""
    out = []

    def add(vmid: int, t: int, size: int, notes: str | None, verified: str, enc: bool = False, keep: int = 0, ct: bool = False) -> None:
        iso = f"{datetime.fromtimestamp(t, timezone.utc):%Y-%m-%dT%H:%M:%SZ}"
        kind = "ct" if ct else "vm"
        row = {"volid": f"backup-a:backup/{kind}/{vmid}/{iso}", "format": f"pbs-{kind}", "size": size, "ctime": t, "content": "backup", "vmid": vmid,
               "subtype": "lxc" if ct else "qemu", "protected": keep, "verification": {"state": verified, "upid": "UPID:pbs:0:0:0:verify::root@pam:"}}
        if notes:
            row["notes"] = notes
        if enc:
            row["encrypted"] = ":".join(hashlib.sha256(b"acme-lab backup key").hexdigest()[i:i + 2] for i in range(0, 64, 2))
        out.append(row)

    everyone = [(g["vmid"], g["name"], g["disk"]) for g in guests] + [(t[0], t[1], t[5]) for t in TEMPLATES]
    for vmid, name, disk in everyone:
        if vmid == 291:
            continue
        second, gb = SAME.get(vmid, (60 + vmid % 97, max(1, round(disk * 0.4))))
        own = vmid in (245, 290)  # the encrypted job
        for i, back in enumerate((0, 1, 2, 7)):
            if vmid == 290 and back < 2:
                continue
            verified = "none" if vmid in SAME and i == 0 else "failed" if vmid == 236 and i == 0 else "ok"
            add(vmid, T2000 + 60 + second - back * DAY, gb * 10 ** 9 + i * 10 ** 7, name if own else f"{name} nightly", verified, own,
                int(back == 7 and vmid in SAME))
    for c in containers:  # the nightly job is for all guests
        for i, back in enumerate((0, 1, 2, 7)):
            size = max(1, round((c["diskused"] or 2) * 0.5)) * 10 ** 9 + i * 10 ** 6
            add(c["vmid"], T2000 + 60 + c["vmid"] % 97 - back * DAY, size, f"{c['name']} nightly", "ok", ct=True)
    for back in (60, 61, 67):
        add(226, T2000 + 95 - back * DAY, 12 * 10 ** 9, "intranet1 nightly", "ok")
    add(239, T2000 + 100 - 122 * DAY, 5 * 10 ** 9, None, "ok", keep=1)
    return out


def backup_tasks() -> list[dict]:
    """The vzdump tasks of that evening as GET /nodes/{node}/tasks lists them, each with the first and last lines of its log
    (`log`, which Proxmox answers under nodes/{node}/tasks/{upid}/log). The two jobs start in the same second."""
    nightly = ("vzdump --notes-template '{{guestname}} nightly' --all 1 --exclude 245,290,291 --quiet 1 --storage backup-a --mode snapshot "
               "--prune-backups 'keep-daily=7,keep-weekly=4'")
    critical = "vzdump 245 290 --mode snapshot --storage backup-a-enc --quiet 1 --notes-template '{{guestname}}'"
    out = []

    def add(node: str, vmid: int | str, seconds: int, status: str, log: list[str]) -> None:
        pid = 0x6000 + len(out)
        out.append({"upid": f"UPID:{node}:{pid:08X}:{0xA00000 + pid:08X}:{T2000:08X}:vzdump:{vmid}:root@pam:", "node": node, "type": "vzdump",
                    "id": str(vmid), "user": "root@pam", "starttime": T2000, "endtime": T2000 + seconds, "status": status, "saved": "1",
                    "log": log})
    wait = ["INFO: trying to get global lock - waiting...", "INFO: got global lock"]
    good, bad = ["INFO: Backup job finished successfully", "TASK OK"], ["INFO: Backup job finished with errors", "TASK ERROR: job errors"]
    for i, n in enumerate(NODES):
        add(n, "", 420 + 60 * i, "OK", [f"INFO: starting new backup job: {nightly}", "INFO: skip external VMs: (others)", *good])
    add("node2", 245, 700, "OK", [*wait, f"INFO: starting new backup job: {critical}", "INFO: skip external VMs: 290",
                                  "INFO: Starting Backup of VM 245 (qemu)", *good])
    add("node1", 290, 560, "job errors", [*wait, f"INFO: starting new backup job: {critical}", "INFO: skip external VMs: 245",
                                          "INFO: Starting Backup of VM 290 (qemu)", "ERROR: Backup of VM 290 failed - job failed with err -5 - "
                                          "Input/output error", *bad])
    return out


def snapshots(vmid: int) -> list[dict]:
    return [{"description": "You are here!", "digest": digest(f"config {vmid}"), "name": "current", "running": 1}]


APT_REPOSITORIES = {'errors': [],
                     'files': [{'file-type': 'sources',
                                'path': '/etc/apt/sources.list.d/debian.sources',
                                'repositories': [{'Components': ['main', 'contrib', 'non-free-firmware'],
                                                  'Enabled': 1,
                                                  'FileType': 'sources',
                                                  'Options': [{'Key': 'Signed-By', 'Values': ['/usr/share/keyrings/debian-archive-keyring.gpg']}],
                                                  'Suites': ['trixie', 'trixie-updates'],
                                                  'Types': ['deb'],
                                                  'URIs': ['http://deb.debian.org/debian/']},
                                                 {'Components': ['main', 'contrib', 'non-free-firmware'],
                                                  'Enabled': 1,
                                                  'FileType': 'sources',
                                                  'Options': [{'Key': 'Signed-By', 'Values': ['/usr/share/keyrings/debian-archive-keyring.gpg']}],
                                                  'Suites': ['trixie-security'],
                                                  'Types': ['deb'],
                                                  'URIs': ['http://security.debian.org/debian-security/']}]},
                               {'file-type': 'list',
                                'path': '/etc/apt/sources.list.d/example.list',
                                'repositories': [{'Components': ['main'],
                                                  'Enabled': 1,
                                                  'FileType': 'list',
                                                  'Options': [{'Key': 'signed-by', 'Values': ['/usr/share/keyrings/example.gpg']}],
                                                  'Suites': ['stable'],
                                                  'Types': ['deb'],
                                                  'URIs': ['https://packages.example.com/apt/']}]},
                               {'file-type': 'sources',
                                'path': '/etc/apt/sources.list.d/pve-enterprise.sources',
                                'repositories': [{'Components': ['pve-enterprise'],
                                                  'Enabled': 0,
                                                  'FileType': 'sources',
                                                  'Options': [{'Key': 'Signed-By', 'Values': ['/usr/share/keyrings/proxmox-archive-keyring.gpg']},
                                                              {'Key': 'Enabled', 'Values': ['false']}],
                                                  'Suites': ['trixie'],
                                                  'Types': ['deb'],
                                                  'URIs': ['https://enterprise.proxmox.com/debian/pve']}]},
                               {'file-type': 'sources',
                                'path': '/etc/apt/sources.list.d/ceph.sources',
                                'repositories': [{'Components': ['enterprise'],
                                                  'Enabled': 0,
                                                  'FileType': 'sources',
                                                  'Options': [{'Key': 'Signed-By', 'Values': ['/usr/share/keyrings/proxmox-archive-keyring.gpg']},
                                                              {'Key': 'Enabled', 'Values': ['false']}],
                                                  'Suites': ['trixie'],
                                                  'Types': ['deb'],
                                                  'URIs': ['https://enterprise.proxmox.com/debian/ceph-squid']}]},
                               {'file-type': 'sources',
                                'path': '/etc/apt/sources.list.d/pve-no-subscription.sources',
                                'repositories': [{'Components': ['pve-no-subscription'],
                                                  'Enabled': 1,
                                                  'FileType': 'sources',
                                                  'Options': [{'Key': 'Signed-By', 'Values': ['/usr/share/keyrings/proxmox-archive-keyring.gpg']}],
                                                  'Suites': ['trixie'],
                                                  'Types': ['deb'],
                                                  'URIs': ['http://download.proxmox.com/debian/pve']}]},
                               {'file-type': 'list',
                                'path': '/etc/apt/sources.list.d/ceph-no-sub.list',
                                'repositories': [{'Components': ['no-subscription'],
                                                  'Enabled': 1,
                                                  'FileType': 'list',
                                                  'Suites': ['trixie'],
                                                  'Types': ['deb'],
                                                  'URIs': ['http://download.proxmox.com/debian/ceph-tentacle']}]}],
                     'infos': [{'index': 0, 'kind': 'origin', 'message': 'Debian', 'path': '/etc/apt/sources.list.d/debian.sources'},
                               {'index': 1, 'kind': 'origin', 'message': 'Debian', 'path': '/etc/apt/sources.list.d/debian.sources'},
                               {'index': 0,
                                'kind': 'warning',
                                'message': "use the name of the stable distribution instead of 'stable'!",
                                'path': '/etc/apt/sources.list.d/example.list',
                                'property': 'Suites'},
                               {'index': 0, 'kind': 'origin', 'message': 'Example stable', 'path': '/etc/apt/sources.list.d/example.list'},
                               {'index': 0, 'kind': 'origin', 'message': 'Proxmox', 'path': '/etc/apt/sources.list.d/pve-enterprise.sources'},
                               {'index': 0, 'kind': 'origin', 'message': 'Proxmox', 'path': '/etc/apt/sources.list.d/ceph.sources'},
                               {'index': 0, 'kind': 'origin', 'message': 'Proxmox', 'path': '/etc/apt/sources.list.d/pve-no-subscription.sources'},
                               {'index': 0, 'kind': 'origin', 'message': 'Proxmox', 'path': '/etc/apt/sources.list.d/ceph-no-sub.list'}],
                     'standard-repos': [{'description': 'This is the default, stable, and recommended repository, available for all Proxmox subscription users.',
                                         'handle': 'enterprise',
                                         'name': 'Enterprise',
                                         'status': 0},
                                        {'description': 'This is the recommended repository for testing and non-production use. Its packages are not as heavily tested '
                                                        "and validated as the production ready enterprise repository. You don't need a subscription key to access this "
                                                        'repository.',
                                         'handle': 'no-subscription',
                                         'name': 'No-Subscription',
                                         'status': 1},
                                        {'description': 'This repository contains the latest packages and is primarily used for test labs and by developers to test new '
                                                        'features.',
                                         'handle': 'test',
                                         'name': 'Test'},
                                        {'description': 'This repository holds the production-ready Proxmox Ceph Squid packages.',
                                         'handle': 'ceph-squid-enterprise',
                                         'name': 'Ceph Squid Enterprise',
                                         'status': 0},
                                        {'description': 'This repository holds the Proxmox Ceph Squid packages intended for non-production use.',
                                         'handle': 'ceph-squid-no-subscription',
                                         'name': 'Ceph Squid No-Subscription',
                                         'status': 1},
                                        {'description': 'This repository contains the Ceph Squid packages before they are moved to the main repository.',
                                         'handle': 'ceph-squid-test',
                                         'name': 'Ceph Squid Test'},
                                        {'description': 'This repository holds the production-ready Proxmox Ceph Tentacle packages.',
                                         'handle': 'ceph-tentacle-enterprise',
                                         'name': 'Ceph Tentacle Enterprise'},
                                        {'description': 'This repository holds the Proxmox Ceph Tentacle packages intended for non-production use.',
                                         'handle': 'ceph-tentacle-no-subscription',
                                         'name': 'Ceph Tentacle No-Subscription',
                                         'status': 1},
                                        {'description': 'This repository contains the Ceph Tentacle packages before they are moved to the main repository.',
                                         'handle': 'ceph-tentacle-test',
                                         'name': 'Ceph Tentacle Test'},
                                        {'description': 'This repository holds the production-ready Proxmox Ceph Umbrella packages.',
                                         'handle': 'ceph-umbrella-enterprise',
                                         'name': 'Ceph Umbrella Enterprise'},
                                        {'description': 'This repository holds the Proxmox Ceph Umbrella packages intended for non-production use.',
                                         'handle': 'ceph-umbrella-no-subscription',
                                         'name': 'Ceph Umbrella No-Subscription',
                                         'status': 1},
                                        {'description': 'This repository contains the Ceph Umbrella packages before they are moved to the main repository.',
                                         'handle': 'ceph-umbrella-test',
                                         'name': 'Ceph Umbrella Test'}]}


def apt_repositories() -> dict:
    """node1's apt/repositories: Debian's and Proxmox's own files, and one third-party list with a warning."""
    return APT_REPOSITORIES


# LXC-01 phase 4. What `GET nodes/{node}/aplinfo` answers: name, os, version, section, headline. Two of them are on `local` already (ops01-synthetic).
APPLIANCES = [
    ("alpine-3.24-default_20260612_amd64.tar.xz", "alpine", "20260612", "system", "LXC default image for alpine 3.24"),
    ("debian-12-standard_12.12-1_amd64.tar.zst", "debian-12", "12.12-1", "system", "Debian 12 Bookworm (standard)"),
    ("debian-13-standard_13.1-1_amd64.tar.zst", "debian-13", "13.1-1", "system", "Debian 13 Trixie (standard)"),
    ("rockylinux-10-default_20260301_amd64.tar.xz", "rockylinux", "20260301", "system", "LXC default image for rockylinux 10"),
    ("ubuntu-24.04-standard_24.04-2_amd64.tar.zst", "ubuntu-24.04", "24.04-2", "system", "Ubuntu 24.04 Noble (standard)"),
    ("ubuntu-26.04-standard_26.04-1_amd64.tar.zst", "ubuntu-26.04", "26.04-1", "system", "Ubuntu 26.04 (standard)"),
    ("proxmox-mail-gateway-9.0-standard_9.0-1_amd64.tar.zst", "debian-13", "9.0-1", "mail", "Proxmox Mail Gateway 9.0"),
    ("debian-12-turnkey-mediawiki_18.2-1_amd64.tar.gz", "debian-12", "18.2-1", "turnkeylinux", "TurnKey MediaWiki"),
    ("debian-12-turnkey-wordpress_18.2-1_amd64.tar.gz", "debian-12", "18.2-1", "turnkeylinux", "TurnKey WordPress"),
]


def appliances() -> list[dict]:
    """Proxmox's fifteen fields; the API hands seven of them on."""
    return [{"template": name, "headline": headline, "description": f"{headline}. Made up for the example cluster.", "os": os, "version": version,
             "section": section, "architecture": "amd64", "type": "lxc", "package": name.rsplit("_", 2)[0], "maintainer": "Acme <images@acme.example>",
             "infopage": f"https://images.acme.example/{name.split('_')[0]}", "location": f"{section}/{name}", "source": "https://images.acme.example",
             "md5sum": digest(f"md5 {name}")[:32], "sha512sum": hashlib.sha512(name.encode()).hexdigest()}
            for name, os, version, section, headline in APPLIANCES]


def metrics() -> dict:
    order = sorted(guests, key=lambda g: str(g["vmid"]))
    return {
        "captured_at": "2026-10-05 10:00 UTC", "source": "scripts/fixtures/generate.py (made up)",
        "guests": {str(g["vmid"]): {"name": g["name"], "node": g["node"], "type": "qemu", "status": guest_status(g, T1000), "rrd_hour": guest_rrd(g, T1000)}
                   for g in order} | {
                       str(c["vmid"]): {"name": c["name"], "node": c["node"], "type": "lxc", "status": ct_status(c, T1000), "rrd_hour": ct_rrd(c, T1000)}
                       for c in containers if c["status"] == "running"},
        "nodes": {n: {"status": node_status(n, T1000), "rrd_hour": node_rrd(n)} for n in NODES},
        "cluster_resources": cluster_resources(T1000),
    }


def files() -> dict[str, str]:
    def pretty(x) -> str:
        return json.dumps(x, indent=1, sort_keys=isinstance(x, list)) + "\n"
    out = {"cluster_resources": pretty(cluster_resources(T0800)), "cluster_status": pretty(cluster_status()), "ha_rules": pretty(ha_rules()),
           "ha_status": pretty(ha_status()), "storage_cfg": pretty(storage_cfg()),
           "backup_jobs": pretty(backup_jobs()), "not_backed_up": pretty(not_backed_up()), "backup_content": pretty(backup_content()),
           "backup_tasks": pretty(backup_tasks()), "appliances": pretty(appliances()),
           "apt-repositories-node1": json.dumps(apt_repositories(), separators=(",", ":")) + "\n",
           "metrics": json.dumps(metrics(), separators=(",", ":")) + "\n"}
    for n in NODES:
        out |= {f"network_{n}": pretty(network(n)), f"nodestatus_{n}": pretty(node_status(n, T0800)), f"storage_{n}": pretty(node_storage(n))}
    for vmid in (218, 214, 290):
        g = next(g for g in guests if g["vmid"] == vmid)
        out |= {f"vm{vmid}_config": pretty(vm_config(vmid)), f"vm{vmid}_status": pretty(guest_status(g, T0800)),
                f"vm{vmid}_rrd_hour": pretty(guest_rrd(g, T0800 + 60)), f"vm{vmid}_snapshots": pretty(snapshots(vmid))}
    for c in containers:
        name = f"vm{c['vmid']}"
        out |= {f"{name}_config": pretty(ct_config(c)), f"{name}_status": pretty(ct_status(c, T0800)), f"{name}_snapshots": pretty(ct_snapshots(c))}
        if c["status"] == "running":
            out |= {f"{name}_interfaces": pretty(ct_interfaces(c))}
        if c["pending"]:  # {"set": …, "delete": …}: the mocks make lxc/{vmid}/pending and the config without current=1 of it
            out |= {f"{name}_pending": pretty(c["pending"])}
    return {f"{k}.json": v for k, v in out.items()}


def main() -> int:
    want = files()
    if "--check" in sys.argv[1:]:
        have = {p.name: p.read_text() for p in OUT.glob("*.json")}
        wrong = sorted(n for n in want.keys() | have.keys() if want.get(n) != have.get(n))
        print(f"differs from the generator: {', '.join(wrong)}" if wrong else f"{len(want)} files are the generator's")
        return 1 if wrong else 0
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.json"):
        if old.name not in want:
            old.unlink()
    for name, text in want.items():
        (OUT / name).write_text(text)
    print(f"wrote {len(want)} files, {sum(map(len, want.values())) // 1024} KiB, to {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
