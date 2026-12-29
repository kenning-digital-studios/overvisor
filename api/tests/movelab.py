# SPDX-License-Identifier: AGPL-3.0-or-later
"""Two invented clusters for the tests of moving a VM: acme-lab (node1, node2) with the VM 200, and lab2 (lab-a, lab-b), where it goes. Every request is recorded."""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl

import certifi
import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app import moves
from app.clusters import ClusterEntry
from app.main import create_app
from tests.conftest import APP_IP, OPS_SECRET, OPS_TOKEN_ID, SECRET, TOKEN_ID, WRITE_HEADERS

GIB = 2**30
INCOMING_ID = "overvisor-incoming@pve!move"
INCOMING_SECRET = "1c0a1118-0000-4bad-beef-tEsTsEcReT0009"  # made up
FINGERPRINT = ":".join(["AB"] * 32)
UID = "abcdefghijkmnopqrst2"
DIGEST = "a" * 40
HEAD = "Can't get metadata: 501 method 'HEAD' not available"
VM = "/nodes/node1/qemu/200"
THERE = "/nodes/lab-a/qemu/200"
PLAN = "/api/v1/clusters/acme-lab/vms/node1/200/move/plan"
MOVE = "/api/v1/clusters/acme-lab/vms/node1/200/move"
CONFIG = {"name": "web1", "digest": DIGEST, "memory": "2048", "cores": 2, "cpu": "x86-64-v2-AES", "ostype": "l26", "boot": "order=scsi0", "scsihw": "virtio-scsi-single",
          "meta": f"creation-qemu=10.1.0,ctime=1790000000,uid={UID}", "smbios1": "uuid=0b8e7c1e-0000-4000-8000-000000000200", "vmgenid": "0b8e7c1e-0000-4000-8000-000000000201",
          "scsi0": "san-vm:vm-200-disk-0,size=32G", "ide2": "none,media=cdrom", "net0": "virtio=BC:24:11:00:02:00,bridge=vmbr0,tag=20,firewall=1", "agent": "1", "serial0": "socket"}


def status_rows(cid: str, nodes: dict[str, str], local: str) -> list[dict]:
    return [{"type": "cluster", "name": cid, "cluster-id": f"{cid}id", "quorate": 1, "nodes": len(nodes)}] + [
        {"type": "node", "name": n, "ip": ip, "online": 1, "local": int(n == local)} for n, ip in nodes.items()]


@dataclass
class Side:
    """One cluster: `data` is what Proxmox answers by path; a value may be a callable of (params), or a Fail."""
    cid: str
    nodes: dict[str, str]
    data: dict[str, Any] = field(default_factory=dict)
    calls: list[tuple] = field(default_factory=list)  # (method, path, params, authorization, host)
    raw: list[httpx.Request] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path[len("/api2/json"):]
        params = dict(request.url.params) if request.method == "GET" else dict(parse_qsl(request.content.decode()))
        self.raw.append(request)
        self.calls.append((request.method, path, params, request.headers["authorization"], request.url.host))
        key = path if request.method == "GET" else f"{request.method} {path}"
        if path == "/cluster/status" and path not in self.data:
            return httpx.Response(200, json={"data": status_rows(self.cid, self.nodes, next(n for n, ip in self.nodes.items() if ip == request.url.host))})
        got = self.data.get(key, Fail(501))
        got = got(params) if callable(got) else got
        if isinstance(got, Fail):
            if got.error:
                raise got.error("broken", request=request)
            return httpx.Response(got.status, json={"data": None, "message": got.message, **({"errors": got.errors} if got.errors else {})})
        return httpx.Response(200, json={"data": copy.deepcopy(got)})

    def writes(self) -> list[tuple]:
        return [c for c in self.calls if c[0] != "GET"]


@dataclass
class Fail:
    status: int = 500
    message: str = ""
    error: Any = None
    errors: dict | None = None


def node_status(version="9.3.1", model="Example CPU 1", free=16 * GIB) -> dict:
    return {"pveversion": f"pve-manager/{version}/0123456789abcdef", "cpuinfo": {"model": model}, "memory": {"free": free, "total": 32 * GIB}}


def all_rights(params: dict) -> dict:
    assert params["userid"] == INCOMING_ID
    path = params["path"]
    privs = moves.ON_ROOT if path == "/" else moves.ON_VM if path.startswith("/vms/") else ("Datastore.AllocateSpace",) if path.startswith("/storage/") else ("SDN.Use",)
    return {path: dict.fromkeys(privs, 1)}


def sides() -> tuple[Side, Side]:
    src = Side("acme-lab", {"node1": "10.20.0.21", "node2": "10.20.0.22"})
    dst = Side("lab2", {"lab-a": "10.20.0.31", "lab-b": "10.20.0.32"})
    src.data = {
        "/cluster/resources": [{"type": "node", "node": n, "status": "online"} for n in src.nodes] + [
            {"type": "qemu", "vmid": 200, "name": "web1", "node": "node1", "status": "running"}, {"type": "lxc", "vmid": 250, "name": "proxy1", "node": "node1", "status": "running"}],
        f"{VM}/config": dict(CONFIG), f"{VM}/status/current": {"status": "running", "qmpstatus": "running", "ha": {"managed": 0}, "running-machine": "pc-i440fx-10.1+pve0"},
        f"{VM}/snapshot": [{"name": "current"}], f"{VM}/pending": [{"key": "memory", "value": "2048"}],
        f"{VM}/firewall/rules": [], f"{VM}/firewall/aliases": [], f"{VM}/firewall/ipset": [],
        "/cluster/replication": [], "/nodes/node1/status": node_status(), "/nodes/node1/query-url-metadata": Fail(500, HEAD),
    }
    dst.data = {
        "/cluster/resources": [{"type": "node", "node": n, "status": "online"} for n in dst.nodes] + [{"type": "qemu", "vmid": 201, "name": "runner1", "node": "lab-b", "status": "running"}],
        "/cluster/nextid": lambda p: "202" if "vmid" not in p else Fail(400, "VM 201 already exists") if p["vmid"] == "201" else p["vmid"],
        "/nodes/lab-a/status": node_status(), "/access/permissions": all_rights,
        "/nodes/lab-a/storage": [{"storage": "local-lvm", "type": "lvmthin", "content": "images,rootdir", "active": 1, "enabled": 1, "avail": 100 * GIB},
                                 {"storage": "off1", "type": "dir", "content": "images", "active": 0, "enabled": 1, "avail": 0}],
        "/nodes/lab-a/network": [{"iface": "vmbr0", "type": "bridge"}, {"iface": "vnet1", "type": "vnet"}, {"iface": "eno1", "type": "eth"}],
        "/cluster/sdn/vnets": [{"vnet": "vnet1", "zone": "zone1"}],
        "/cluster/firewall/groups": [{"group": "web"}], "/cluster/firewall/aliases": [], "/cluster/firewall/ipset": [],
        "/nodes/lab-a/capabilities/qemu/machines": [{"id": "pc-i440fx-10.1+pve0"}, {"id": "pc-q35-10.0"}],
    }
    return src, dst


@pytest.fixture
def lab(settings, tmp_path, clock, jwks, monkeypatch):
    """lab.open(role, …) → a TestClient of an app with both clusters. lab.src, lab.dst: the two Sides."""
    made = []

    class Lab:
        src, dst = sides()
        incoming = tmp_path / "incoming-token"

        def entries(self, incoming=True):
            for name, secret in (("lab2-token", SECRET), ("lab2-ops", OPS_SECRET)):
                (tmp_path / name).write_text(secret)
            home = ClusterEntry(id="acme-lab", name="acme-lab", site="Head office", endpoints=("https://10.20.0.22:8006", "https://10.20.0.21:8006"), ca=certifi.where(),
                                read_token_id=TOKEN_ID, read_token_file=settings.token_file, ops_token_id=OPS_TOKEN_ID, ops_token_file=settings.ops_token_file)
            there = ClusterEntry(id="lab2", name="lab2", site="Lab", endpoints=("https://10.20.0.32:8006", "https://10.20.0.31:8006"), ca=certifi.where(),
                                 read_token_id=TOKEN_ID, read_token_file=str(tmp_path / "lab2-token"), ops_token_id=OPS_TOKEN_ID, ops_token_file=str(tmp_path / "lab2-ops"),
                                 incoming_token_id=INCOMING_ID if incoming else None, incoming_token_file=str(self.incoming) if incoming else None)
            return [home, there]

        def open(self, role="admin", entries=None, incoming=True):
            app = create_app(settings, clusters=entries or self.entries(incoming), jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
            tc = TestClient(app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000")
            tc.headers.update({"Authorization": f"Bearer {jwks.token(clock.wall(), role=role)}", **WRITE_HEADERS})
            tc.__enter__()
            made.append(tc)
            return tc

        def plan(self, tc=None, status=200, **body):
            r = (tc or self.open()).post(PLAN, json={"cluster": "lab2", "node": "lab-a", "storages": {"san-vm": "local-lvm"}, **body})
            assert r.status_code == status, r.text
            return r.json()["data"] if status == 200 else r.json()

    lab = Lab()
    lab.incoming.write_text(INCOMING_SECRET)
    lab.settings, lab.tmp, lab.clock = settings, tmp_path, clock

    async def certificate(endpoint, ca):
        return FINGERPRINT
    monkeypatch.setattr(moves, "certificate", certificate)
    with respx.mock(assert_all_called=False, assert_all_mocked=True) as router:
        router.route(host__regex=r"^10\.20\.0\.2[12]$", port=8006).mock(side_effect=lab.src.handler)
        router.route(host__regex=r"^10\.20\.0\.3[12]$", port=8006).mock(side_effect=lab.dst.handler)
        yield lab
        for tc in made:
            tc.__exit__(None, None, None)


def check_of(plan: dict, id_: str) -> dict:
    return next(c for c in plan["checks"] if c["id"] == id_)


def text_of(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value)
