# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01: a second, invented cluster for the tests ("lab2": 2 nodes, 4 guests, no HA, no PBS). Made up, not a
capture. Every request it gets is recorded with the token id it carried, so tests can assert that no token ever
reaches another cluster's endpoint."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl

import httpx

LAB2_ENDPOINTS = ("https://10.20.0.31:8006", "https://10.20.0.32:8006")
LAB2_HOST_RE = r"^10\.20\.0\.3[12]$"
LAB2_TOKEN_ID = "overvisor@pve!lab2"
LAB2_SECRET = "1ab2aaaa-0000-4bad-beef-tEsTsEcReT0003"  # made up
LAB2_OPS_TOKEN_ID = "overvisor-ops@pve!lab2"
LAB2_OPS_SECRET = "1ab2bbbb-0000-4bad-beef-tEsTsEcReT0004"  # made up
GiB = 2**30

RESOURCES = [
    {"type": "node", "id": "node/lab-a", "node": "lab-a", "status": "online", "maxcpu": 8, "cpu": 0.5,
     "mem": 24 * GiB, "maxmem": 32 * GiB, "uptime": 86400},
    {"type": "node", "id": "node/lab-b", "node": "lab-b", "status": "online", "maxcpu": 8, "cpu": 0.1,
     "mem": 8 * GiB, "maxmem": 32 * GiB, "uptime": 86400},
    {"type": "qemu", "id": "qemu/201", "vmid": 201, "name": "runner1", "node": "lab-a", "status": "running",
     "maxmem": 8 * GiB, "mem": 7 * GiB, "cpu": 0.4, "maxcpu": 4, "tags": "lab"},
    {"type": "qemu", "id": "qemu/202", "vmid": 202, "name": "build2", "node": "lab-a", "status": "running",
     "maxmem": 8 * GiB, "mem": 7 * GiB, "cpu": 0.3, "maxcpu": 4, "tags": "lab"},
    {"type": "qemu", "id": "qemu/203", "vmid": 203, "name": "db1", "node": "lab-b", "status": "running",
     "maxmem": 4 * GiB, "mem": 3 * GiB, "cpu": 0.05, "maxcpu": 2, "tags": "lab;critical"},
    {"type": "qemu", "id": "qemu/204", "vmid": 204, "name": "old1", "node": "lab-b", "status": "stopped",
     "maxmem": 2 * GiB, "mem": 0, "cpu": 0, "maxcpu": 1, "tags": ""},
    {"type": "storage", "id": "storage/lab-a/local-lvm", "storage": "local-lvm", "node": "lab-a", "status": "available",
     "shared": 0, "plugintype": "lvmthin", "disk": 100 * GiB, "maxdisk": 400 * GiB},
    {"type": "storage", "id": "storage/lab-b/local-lvm", "storage": "local-lvm", "node": "lab-b", "status": "available",
     "shared": 0, "plugintype": "lvmthin", "disk": 50 * GiB, "maxdisk": 400 * GiB},
    {"type": "storage", "id": "storage/lab-a/nfs1", "storage": "nfs1", "node": "lab-a", "status": "available",
     "shared": 1, "plugintype": "nfs", "disk": 1000 * GiB, "maxdisk": 4000 * GiB},
    {"type": "storage", "id": "storage/lab-b/nfs1", "storage": "nfs1", "node": "lab-b", "status": "available",
     "shared": 1, "plugintype": "nfs", "disk": 1000 * GiB, "maxdisk": 4000 * GiB},
]
STATUS = [
    {"type": "cluster", "id": "cluster", "name": "lab2", "cluster-id": "lab2clusterid00000001", "nodes": 2, "quorate": 1,
     "version": 3},
    {"type": "node", "id": "node/lab-a", "name": "lab-a", "ip": "10.20.0.31", "online": 1, "nodeid": 1},
    {"type": "node", "id": "node/lab-b", "name": "lab-b", "ip": "10.20.0.32", "online": 1, "nodeid": 2},
]
STORAGE = [{"storage": "local-lvm", "type": "lvmthin", "content": "rootdir,images"},
           {"storage": "nfs1", "type": "nfs", "shared": 1, "content": "images,iso,backup"}]


def rrd(cpu: float, used: float, total: float) -> list[dict]:
    return [{"time": 1791190800 + 60 * i, "cpu": cpu, "maxcpu": 8, "memused": used, "memtotal": total, "loadavg": 1.0}
            for i in range(5)]


@dataclass
class Lab2:
    calls: list[httpx.Request] = field(default_factory=list)
    cluster_id: str = "lab2clusterid00000001"
    broken: bool = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if self.broken:
            raise httpx.ConnectError("connection refused", request=request)
        path = request.url.path[len("/api2/json"):]
        params = dict(request.url.params)
        if request.method != "GET":
            params = dict(parse_qsl(request.content.decode()))
            m = re.fullmatch(r"/nodes/(lab-[ab])/qemu/(\d+)/status/(\w+)", path)
            if m:
                upid = f"UPID:{m[1]}:00001234:00005678:6761A0B0:qm{m[3]}:{m[2]}:{LAB2_OPS_TOKEN_ID}:"
                return httpx.Response(200, json={"data": upid})
            return httpx.Response(501, json={"data": None})
        status = [dict(STATUS[0], **{"cluster-id": self.cluster_id})] + STATUS[1:]
        fixed = {
            "/cluster/resources": RESOURCES, "/cluster/status": status, "/cluster/ha/status/current": [],
            "/cluster/ha/rules": [], "/cluster/ha/resources": [], "/storage": STORAGE, "/version": {"version": "9.3.1"},
            "/cluster/options": {"crs": "ha=basic"},
            # BKP-01: no backup job at all, so no guest is covered
            "/cluster/backup": [], "/cluster/backup-info/not-backed-up": [
                {"vmid": r["vmid"], "name": r["name"], "type": r["type"]} for r in RESOURCES if r["type"] == "qemu"],
            "/nodes": [{k: r[k] for k in ("node", "status", "cpu", "maxcpu", "mem", "maxmem", "uptime")} | {"type": "node"}
                       for r in RESOURCES if r["type"] == "node"], "/cluster/ha/status/manager_status": {"manager_status": {}},
        }
        if path in fixed:
            return httpx.Response(200, json={"data": fixed[path]})
        m = re.fullmatch(r"/nodes/(lab-[ab])/(status|rrddata)", path)
        if m:
            a = m[1] == "lab-a"
            if m[2] == "status":
                return httpx.Response(200, json={"data": {"pveversion": "pve-manager/9.3.1/abc", "loadavg": ["1.0", "1", "1"]}})
            return httpx.Response(200, json={"data": rrd(0.5 if a else 0.1, (24 if a else 8) * GiB, 32 * GiB)})
        m = re.fullmatch(r"/nodes/(lab-[ab])/qemu/(\d+)/(status/current|snapshot|rrddata)", path)
        if m:
            r = next((x for x in RESOURCES if x.get("vmid") == int(m[2])), {})
            data = {"status/current": {"status": r.get("status"), "vmid": int(m[2]), "name": r.get("name")},
                    "snapshot": [{"name": "current", "running": 1}], "rrddata": []}[m[3]]
            return httpx.Response(200, json={"data": data})
        if path == "/cluster/tasks" or re.fullmatch(r"/nodes/lab-[ab]/tasks", path):
            return httpx.Response(200, json={"data": []})
        m = re.fullmatch(r"/nodes/(lab-[ab])/qemu/(\d+)/config", path)
        if m:
            return httpx.Response(200, json={"data": {"name": "x", "scsi0": "nfs1:vm-1-disk-0,size=8G"}})
        m = re.fullmatch(r"/nodes/(lab-[ab])/storage/nfs1/content", path)
        if m and token_id_of(request) != LAB2_OPS_TOKEN_ID:
            # as Proxmox (UI-02b): backup volumes are listed only to a token with VM.Backup and Datastore.AllocateSpace
            return httpx.Response(200, json={"data": []})
        if m:
            return httpx.Response(200, json={"data": [{"volid": "nfs1:backup/vzdump-qemu-201.vma.zst", "vmid": 201,
                                                        "ctime": 1791180000, "content": "backup"}]})
        return httpx.Response(501, json={"data": None})

    def token_ids(self) -> set[str]:
        return {token_id_of(r) for r in self.calls}


def token_id_of(r: httpx.Request) -> str:
    """`PVEAPIToken=<user@realm!name>=<secret>` → the token id (the secrets here hold no '=')."""
    return r.headers.get("authorization", "").removeprefix("PVEAPIToken=").rsplit("=", 1)[0]
