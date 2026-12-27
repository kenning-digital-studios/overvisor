# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 2: the VM routes answer as before, byte for byte, and send the same calls. AT_BASE was computed with this same file
against the version before containers had actions (a run there with AT_BASE empty names each hash in its failure).

One sentence changed on purpose, for a container's id on a VM route: NEW is put back to OLD before the hash is made, so every other byte is the
old one; the migrate check's new `along` is taken out the same way. Two more answers changed and are not here: the text for a `sid` that is neither a VM nor a container, and the refusal
of a container backup in the VM restore (409 with the right route, in test_lxc02_copy.py)."""
import hashlib
import json

import pytest

from tests.conftest import WRITE_HEADERS as H

OLD, NEW = "Containers (LXC) are out of scope for changes", "This is a container: use its own actions"
WITH_NEW = {15, 20, 22, 27}  # the requests that a container's id is refused for
V, HA = "/api/v1/vms", "/api/v1/cluster/ha"
S = f"{HA}/resources/vm:224"
REQUESTS = [
    *[("POST", f"{V}/node1/224/power", b) for b in ({"action": "start"}, {"action": "shutdown", "timeout": 60}, {"action": "shutdown", "force_stop": True},
                                                    {"action": "reboot"}, {"action": "stop"}, {"action": "stop", "confirm": "files1"}, {"action": "suspend"})],
    ("POST", f"{V}/node1/224/snapshots", {"name": "s1", "description": "d", "vmstate": True}), ("POST", f"{V}/node1/224/snapshots", {"name": "current"}),
    ("POST", f"{V}/node1/224/snapshots/s1/rollback", {}), ("DELETE", f"{V}/node1/224/snapshots/s1", None),
    ("POST", f"{V}/node1/224/backup", {"storage": "backup-a", "mode": "snapshot", "notes": "n"}), ("POST", f"{V}/node1/224/backup", {"storage": "backup-a", "mode": "stop"}),
    ("GET", f"{V}/node1/224/migrate?target=node2", None), ("GET", f"{V}/node1/224/migrate", None), ("GET", f"{V}/node4/311/migrate?target=node2", None),
    ("POST", f"{V}/node1/224/migrate", {"target": "node2", "online": True}), ("POST", f"{V}/node1/224/migrate", {"target": "node1"}),
    ("DELETE", f"{V}/node1/224", {"purge": True, "destroy_unreferenced_disks": True}), ("PUT", f"{V}/node1/224/options", {"onboot": True}),
    # a container on a VM route, and a VM's id that does not exist
    ("POST", f"{V}/node4/311/power", {"action": "reboot"}), ("POST", f"{V}/node1/4242/power", {"action": "start"}),
    ("POST", f"{V}/node4/311/console", {}), ("POST", f"{V}/node1/224/console", {}),
    ("GET", f"{HA}/resources", None), ("GET", f"{HA}/manager", None),
    ("POST", f"{HA}/resources", {"sid": "vm:224"}), ("POST", f"{HA}/resources", {"sid": "vm:311"}), ("POST", f"{HA}/resources", {"sid": "vm:4242"}),
    ("PUT", S, {"max_restart": 2, "digest": "abc123"}), ("PUT", S, {"state": "stopped"}), ("PUT", S, {"state": "stopped", "digest": "abc123"}),
    ("POST", f"{S}/migrate", {"node": "node2"}), ("POST", f"{S}/migrate", {"node": "node2", "with_conntrack_state": True}), ("POST", f"{S}/migrate", {"node": "node1"}),
    ("POST", f"{S}/relocate", {"node": "node3"}), ("POST", f"{S}/relocate", {"node": "node3", "with_conntrack_state": True}),
    ("POST", f"{HA}/rules", {"rule": "r9", "type": "node-affinity", "resources": ["vm:224"], "nodes": [{"node": "node2", "priority": 5}]}),
    ("POST", f"{HA}/rules", {"rule": "r8", "type": "resource-affinity", "affinity": "negative", "resources": ["vm:224", "vm:261"]}),
    ("DELETE", S, {"purge": True}),
    *[("GET", f"/api/v1/nodes/{n}/maintenance", None) for n in ("node1", "node2", "node3", "node5")],
    ("PUT", "/api/v1/nodes/node1/maintenance", {"enable": True}), ("PUT", "/api/v1/nodes/node1/maintenance", {"enable": False}),
    ("GET", "/api/v1/cluster/overview", None),
    ("POST", f"{V}/node2/restore", {"archive": "backup-a:backup/vm/218/2026-10-04T20:01:49Z", "vmid": 9109, "storage": "san-vm"}),
    ("POST", f"{V}/node2/restore", {"archive": "backup-a:backup/vm/218/2020-01-01T00:00:00Z", "vmid": 9109}),
    ("POST", f"{V}/node2/restore", {"archive": "backup-a:backup/vm/218/2026-10-04T20:01:49Z", "vmid": 224}),
    ("DELETE", f"{V}/node1/224", {"purge": True, "destroy_unreferenced_disks": True, "confirm": "files1"}),
    ("POST", f"{HA}/resources", {"sid": "vm:290", "state": "started"}), ("POST", f"{HA}/resources", {"sid": "vm:290", "state": "stopped"}),
    # rules that name VMs only, and a rule that does not exist
    ("PUT", f"{HA}/rules/web-apart", {"type": "resource-affinity", "resources": ["vm:251", "vm:252", "vm:224"], "comment": ""}),
    ("PUT", f"{HA}/rules/san-nodes", {"type": "node-affinity", "nodes": [{"node": "node2"}], "strict": True, "digest": "ab12"}),
    ("PUT", f"{HA}/rules/web-apart", {"type": "node-affinity"}), ("PUT", f"{HA}/rules/nope", {"type": "node-affinity"}),
    ("DELETE", f"{HA}/rules/web-apart", None), ("DELETE", f"{HA}/rules/nope", None),
]
AT_BASE: dict[int, tuple[str, int]] = {
    0: ("b1192f79e3c3496a", 202), 1: ("67df650f6fe45ed6", 202), 2: ("4b01fd477c129e20", 202), 3: ("71f71e5b62b8b544", 202),
    4: ("177c47111b0f62b7", 409), 5: ("934d01f5ace8706c", 202), 6: ("0901649d0cf09641", 202), 7: ("f5018cb4e8fe8d2c", 202),
    8: ("9063ecfd7f314eff", 400), 9: ("177c47111b0f62b7", 409), 10: ("8ab5bbb999c9e428", 202), 11: ("09eea6ccfaa6e109", 202),
    12: ("177c47111b0f62b7", 409), 13: ("3b50ed57fa2a6397", 200), 14: ("29fd7c407fa06b4e", 200), 15: ("701573bf86e07f28", 400),
    16: ("ae7bf9bc71623aed", 202), 17: ("6a0488ba1c285f34", 400), 18: ("177c47111b0f62b7", 409), 19: ("4f47ebcb7aafff34", 200),
    20: ("701573bf86e07f28", 400), 21: ("be5aec1a14de5b42", 404), 22: ("701573bf86e07f28", 400), 23: ("aedda96e5b10d178", 200),
    24: ("422abdb263d79f35", 200), 25: ("7a34025d13fe311f", 200), 26: ("6ceac878203de12d", 409), 27: ("701573bf86e07f28", 400),
    28: ("be5aec1a14de5b42", 404), 29: ("5b8de2f9ceb69b1e", 200), 30: ("ae366db9e3d6a5bf", 400), 31: ("177c47111b0f62b7", 409),
    32: ("464eb83c87aa90b1", 200), 33: ("1e77bccefddcffa7", 200), 34: ("e2d7e631e3577099", 400), 35: ("bb88b813ffd39593", 200),
    36: ("27489d2572fd30e3", 400), 37: ("f8e869c2414f1799", 200), 38: ("497b091328544c03", 200), 39: ("6eaf14da2f0baf79", 200),
    40: ("90e7ce97b7515044", 200), 41: ("95c096cd10a72f1e", 200), 42: ("04fd2b28f3821d94", 200), 43: ("f02a326675f03f3a", 200),
    44: ("71a9fe280e784289", 200), 45: ("5ae93e799c99e4c6", 200), 46: ("91ebf004c18a4104", 200), 47: ("ff17989120bfb90d", 202),
    48: ("6bd4275b41f3bd62", 404), 49: ("aa6b322e47348000", 409), 50: ("7f502909cecbc9af", 202), 51: ("d8174b8926befe2b", 200),
    52: ("e49b48a764655878", 409), 53: ("c728853097778b75", 200), 54: ("271e67f5fbcba5bf", 200), 55: ("fe742be6d42667d2", 400),
    56: ("24f986f9b7b7924d", 404), 57: ("8cc553948ec7a03c", 200), 58: ("24f986f9b7b7924d", 404),
}


def ran(client, upstream, method, url, body):
    """[status, answer without the time of the read and the random console ticket, the calls that were sent] as one hash."""
    n = len(upstream.ops_calls())
    r = client.request(method, url, json=body, headers=H)
    assert (NEW in r.text) is (REQUESTS.index((method, url, body)) in WITH_NEW and OLD not in r.text)
    answer = json.loads(r.text.replace(NEW, OLD))
    if "/migrate" in url and method == "GET" and r.status_code == 200:
        assert answer["data"].pop("along") == []  # new, and empty for a VM that nothing moves along with
    if url.endswith("/maintenance") and method == "GET" and r.status_code == 200:
        assert answer["data"].pop("only_node") is False  # PWR-01, in main beside LXC-01: new, and false in this cluster of several nodes
    if isinstance(answer, dict):
        answer = {k: v for k, v in answer.items() if k not in ("fetched_at", "ticket")}
    return hashlib.sha256(json.dumps([r.status_code, answer, upstream.ops_calls()[n:]], sort_keys=True).encode()).hexdigest()[:16], r.status_code


@pytest.mark.parametrize("n", range(len(REQUESTS)), ids=lambda n: f"{n}-{REQUESTS[n][0]}-{REQUESTS[n][1].removeprefix('/api/v1/')}")
def test_the_vm_routes_answer_as_before(make, upstream, n):
    assert ran(make(role="admin"), upstream, *REQUESTS[n]) == AT_BASE.get(n)
