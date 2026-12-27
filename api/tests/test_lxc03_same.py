# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 3: the VM routes whose code moved (options) or is used by app/lxcedit.py (hardware), and the container routes of phases 1 and 2,
answer as before, byte for byte, and send the same calls. AT_BASE was computed with this same file against the version before containers could be edited.
One sentence changed on purpose: NEW is put back to OLD before the hash is made. The other VM and HA routes are in test_lxc02_vm_same.py."""
import hashlib
import json

import pytest

from tests.conftest import WRITE_HEADERS as H
from tests.test_lxc02_copy import B313 as PBS, config_text

OLD, NEW = "Protection is on: turn it off in Proxmox first (Options)", "Protection is on: turn it off in Options first"
V, C = "/api/v1/vms/node2/218", "/api/v1/cts/node1/312"
W = "/api/v1/cts/node1/313"
D = "6ad52e34751c3b1d2355955701633622a38c97c6"  # of the VM's config
PROTECTED, GONE = {"protection": 1}, {"purge": True, "destroy_unreferenced_disks": True}
REQUESTS = [  # method, path, body, options set on the container first
    *[("PUT", f"{V}/options", b, None) for b in (
        {"name": "shop2"}, {"tags": ["a", "tier-1"]}, {"tags": []}, {"tags": ["a", "A"]}, {"tags": ["tier-9"]}, {"tags": ["tier-1", "tier-2"]}, {"tags": ["a b"]}, {"tags": None},
        {"description": "x\ny"}, {"description": ""}, {"startup": {"order": 1, "up": 2}}, {"startup": None}, {"startup": {}}, {"onboot": False, "protection": True}, {"onboot": None},
        {"name": "f", "tags": [], "description": None, "startup": None, "onboot": True, "protection": False, "digest": "ab12"}, {}, {"name": "a,b"}, {"cores": 2})],
    *[("PUT", f"{V}/hardware", {"digest": D, **b}, None) for b in (
        {"changes": {"cores": 4, "memory": 16384, "balloon": 0}}, {"changes": {"cores": 0}}, {"changes": {"net0": {"model": "virtio", "bridge": "vmbr0", "tag": 5}}}, {"changes": {"net0": {"model": "virtio", "bridge": "vmbr9"}}},
        {"changes": {"scsi0": {"media": "disk", "backup": False}}}, {"changes": {"hookscript": "x"}}, {"delete": ["net0"]}, {"delete": ["net0"], "confirm": "shop1"},
        {"add_disks": [{"bus": "scsi", "storage": "san-vm", "size_gb": 4}]}, {"changes": {"cores": 2}, "digest": "ab12"})],
    ("PUT", f"{V}/disks/scsi0/resize", {"grow_gb": 1}, None), ("PUT", f"{V}/disks/scsi0/resize", {"grow_gb": 0}, None),
    ("POST", f"{V}/disks/scsi0/move", {"storage": "local-lvm", "delete_source": True}, None), ("POST", f"{V}/disks/scsi0/detach", {"confirm": "shop1"}, None),
    ("DELETE", f"{V}/disks/unused0", {"confirm": "shop1"}, None), ("POST", f"{V}/pending/revert", {"keys": ["memory"]}, None), ("GET", f"{V}/pending", None, None), ("GET", V, None, None),
    # containers: phase 1
    *[("GET", f"/api/v1/vms/{p}", None, None) for p in ("node1/312", "node1/312/pending", "node1/313/pending", "node1/313", "node4/311", "node1/314", "node1/312/backups")],
    # and phase 2
    *[("POST", f"{C}/power", b, None) for b in ({"action": "shutdown"}, {"action": "stop"}, {"action": "stop", "confirm": "ci1"}, {"action": "start"})],
    ("POST", f"{C}/snapshots", {"name": "s1"}, None), ("POST", f"{C}/snapshots/clean/rollback", {"confirm": "ci1", "restart": True}, None), ("DELETE", f"{C}/snapshots/clean", None, None),
    ("POST", f"{C}/backup", {"storage": "backup-a", "mode": "snapshot"}, None), ("GET", f"{C}/migrate?target=node2", None, None), ("POST", f"{C}/migrate", {"target": "node2", "restart": True}, None),
    ("GET", f"{W}/migrate?target=node2", None, None), ("POST", f"{W}/migrate", {"target": "node2"}, None), ("POST", f"{W}/clone", {"newid": 9001, "hostname": "wiki2", "full": True}, None),
    ("DELETE", W, {**GONE, "confirm": "wiki1"}, None), ("DELETE", W, {**GONE, "confirm": "wiki1"}, PROTECTED), ("DELETE", C, {**GONE, "confirm": "ci1"}, None),
    ("POST", "/api/v1/cts/node1/restore", {"volid": PBS, "vmid": 313, "storage": "san-vm", "confirm": "wiki1"}, PROTECTED),
    ("POST", "/api/v1/cts/node1/restore", {"volid": PBS, "vmid": 9001, "storage": "san-vm"}, None),
    ("POST", f"{C}/console", {}, None), ("POST", f"{W}/console", {}, None), ("POST", f"{C}/power", {"action": "shutdown"}, {"hookscript": "local:snippets/x"}),
]
AT_BASE: dict[int, tuple[str, int]] = {
    0: ("bc7471e526628bed", 200), 1: ("aec6337f09493713", 200), 2: ("0f2b9e6e090a10e4", 200), 3: ("3b28b822875cc673", 400),
    4: ("7cdeb64918e2cf04", 400), 5: ("ceabbda2ec2283e6", 400), 6: ("633933f47536a7de", 400), 7: ("0f2b9e6e090a10e4", 200),
    8: ("ac859fd026f1d080", 200), 9: ("7f0fe37e48dcab8c", 200), 10: ("6410e4001eb1a687", 200), 11: ("89a07c872455207e", 200),
    12: ("89a07c872455207e", 200), 13: ("ddf9e6629b481069", 200), 14: ("4b4e614a8b27a2e3", 200), 15: ("e8485cfb03d9af55", 200),
    16: ("aa986e4e69202945", 400), 17: ("247e5221121a2a7e", 400), 18: ("a2bb6d7f9357739f", 400), 19: ("1260e285d8f8834f", 202),
    20: ("a48fd31fa6203224", 400), 21: ("54254d756365aa4a", 202), 22: ("c50c829fab39fcf7", 400), 23: ("e211cc7f05fb7b66", 202),
    24: ("df8ad04d8264a2c0", 400), 25: ("76d590d856f9e4b4", 409), 26: ("13db7e6e4618a665", 202), 27: ("8562d7ff8091f002", 202),
    28: ("f52651d6ab7b5452", 409), 29: ("c9fa8e6dedca65e3", 202), 30: ("6aafd02719ee6e87", 400), 31: ("775b033ae6aee10c", 202),
    32: ("2f01dad4e7aebef3", 202), 33: ("653ed01e7e369d17", 404), 34: ("df0ab57fee2d97db", 409), 35: ("c075f50572fbaf2f", 200),
    36: ("552095a7bf3da287", 200), 37: ("e05b35d1ba26f741", 200), 38: ("87e80192761bd389", 200), 39: ("e7d667611a833701", 200),
    40: ("830539222bcfecc9", 200), 41: ("afc441b3445ec866", 200), 42: ("8fe5324258c4a371", 200), 43: ("3f3d5537c724ae19", 200),
    44: ("7d351197b7175a54", 202), 45: ("1cc77528a586e423", 409), 46: ("22a884ef930d0900", 202), 47: ("62fa9a2b6b04294c", 409),
    48: ("06e27780fbc8ddf3", 202), 49: ("19a86e4c599adb47", 202), 50: ("b77b6e9cf095a53a", 202), 51: ("3784b004505f9b5d", 202),
    52: ("0bdb9f366e52dc7f", 200), 53: ("85cc51eb67da8100", 409), 54: ("47eb9444f8cda9ad", 200), 55: ("418cfe5b5b1bb0e0", 202),
    56: ("203c9f248b42bc08", 202), 57: ("8cee3c59b7b13e01", 202), 58: ("2357e1f273747516", 409), 59: ("0fe640d3e6d9ed0b", 409),
    60: ("41a26df794ed3a45", 409), 61: ("216516ad14e9fe6c", 202), 62: ("fb246f9fc655afb9", 200), 63: ("90892e16ced9c9b4", 409),
    64: ("3f7187bbea5f080d", 409),
}


def ran(client, upstream, method, url, body, options):
    """[status, answer without the time of the read and the random console ticket, the calls that were sent] as one hash."""
    if options:
        upstream.cluster.set_container(int(url.split("/")[5]) if "/cts/node1/3" in url else 313, **options)
    upstream.cluster.backup_configs[PBS] = config_text(upstream.cluster.containers[313]["config"])
    n = len(upstream.ops_calls())
    r = client.request(method, url, json=body, headers=H)
    answer = json.loads(r.text.replace(NEW, OLD))
    if isinstance(answer, dict):
        answer = {k: v for k, v in answer.items() if k not in ("fetched_at", "ticket")}
        if method == "GET" and url.endswith("/pending") and "/node1/31" in url:
            # LXC-01: a container's pending list has `digest` beside `data` since phase 3. The rest of the answer is the
            # old one, which these hashes prove; the field itself is tested in test_lxc03_resources and test_lxc01_api.
            # Only a container's: in a VM's answer the field would be a change.
            answer.pop("digest", None)
    return hashlib.sha256(json.dumps([r.status_code, answer, upstream.ops_calls()[n:]], sort_keys=True).encode()).hexdigest()[:16], r.status_code


@pytest.mark.parametrize("n", range(len(REQUESTS)), ids=lambda n: f"{n}-{REQUESTS[n][0]}-{REQUESTS[n][1].removeprefix('/api/v1/')}")
def test_the_routes_answer_as_before(make, upstream, n):
    assert ran(make(role="admin"), upstream, *REQUESTS[n]) == AT_BASE.get(n)
