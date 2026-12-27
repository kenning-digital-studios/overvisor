# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPS-01: regression tests for its review, and tests of what was found right.
Proxmox is tests/pvemock.py."""
import json

import pytest

from tests.conftest import WRITE_HEADERS
from tests.test_ops01 import audit_lines, sent

H = WRITE_HEADERS
DL = "/api/v1/nodes/node2/storage/local/download-url"


@pytest.fixture
def admin(make):
    return make(role="admin")


def dl_body(url):
    return {"url": url, "filename": "u.iso", "content": "iso", "checksum": "a" * 64, "checksum_algorithm": "sha256"}


# ---- M1: IPv4 shorthand forms that the node's resolver (glibc inet_aton/getaddrinfo) reads as LAN or loopback
# addresses pass check_url and reach download-url ----

@pytest.mark.parametrize("url", [
    "https://127.1:8006/api2/json/version",       # 127.0.0.1
    "https://10.20.22/u.iso",                 # 10.20.0.22 (node2), three-part form
    "https://0x7f.0.0.1/u.iso",                   # 127.0.0.1, hex
    "https://10.024.0.026/u.iso",              # 10.20.0.22, octal parts
    "https://10.1/u.iso",                         # 10.0.0.1
])
def test_review_m1_download_url_numeric_shorthand_for_internal_addresses_is_refused(admin, upstream, url):
    r = admin.post(DL, json=dl_body(url), headers=H)
    got = [c[2].get("url") for c in sent(upstream)]
    assert r.status_code == 400 and got == [], f"{r.status_code}: Proxmox got url={got}"


# ---- L1: node power is allowed as soon as maintenance is *requested*, while started HA guests still run there ----

def test_review_l1_node_reboot_waits_until_the_ha_guests_have_left(admin, upstream):
    assert admin.put("/api/v1/nodes/node5/maintenance", json={"enable": True}, headers=H).status_code == 200
    plan = admin.get("/api/v1/nodes/node5/maintenance").json()["data"]
    assert plan["remaining"], "precondition: the mock still has started HA guests on node5"
    r = admin.post("/api/v1/nodes/node5/power", json={"command": "reboot", "confirm": "node5"}, headers=H)
    assert r.status_code == 409, (f"{r.status_code}: reboot of node5 sent while {plan['remaining']} are still on it; "
                                  f"Proxmox got {sent(upstream)[-1]}")


# ---- L2: the console idle timeout can be switched off by one unknown message type ----

def test_review_l2_unknown_message_does_not_make_screen_updates_count_as_input():
    from app.console import InputWatch
    w = InputWatch()
    w.feed(b"\x01")                         # ClientInit
    w.feed(bytes([3]) + b"\0" * 9)          # FramebufferUpdateRequest: not input
    w.feed(bytes([200, 0, 0, 0]))           # an unknown type: the watch goes blind
    fbur = bytes([3]) + b"\0" * 9
    assert w.feed(fbur) is False, "after one unknown byte every FramebufferUpdateRequest resets the 30 min idle timer"


# ---- L3: an HA requested state of stopped/disabled stops a running VM without the typed name ----

@pytest.mark.parametrize("state", ["stopped", "disabled"])
def test_review_l3_ha_stop_of_a_running_vm_needs_the_typed_name(admin, upstream, state):
    r = admin.put("/api/v1/cluster/ha/resources/vm:210", json={"state": state}, headers=H)
    assert r.status_code in (400, 409), f"{r.status_code}: Proxmox got {sent(upstream)}"


# ---- checked and found fine ----

@pytest.mark.parametrize("url", [
    "http://releases.ubuntu.com/u.iso", "https://10.20.0.22/u.iso", "https://[::1]/u.iso",
    "https://[::ffff:10.20.0.22]/u.iso", "https://user:pw@releases.ubuntu.com/u.iso", "https://node2/u.iso",
    "https://node2.lan/u.iso", "https://localhost/u.iso", "https://169082902/u.iso", "https://169.254.169.254/u.iso",
    "https://releases.ubuntu.com:22/u.iso", "file:///etc/passwd", "https://releases.ubuntu.com/u.iso\n",
])
def test_fine_download_url_refuses_plain_internal_targets(admin, upstream, url):
    assert admin.post(DL, json=dl_body(url), headers=H).status_code == 400
    assert sent(upstream) == []


def test_fine_console_ticket_is_single_use_bound_and_expires():
    from app.console import ConsoleTickets
    now = [0.0]
    t = ConsoleTickets(clock=lambda: now[0])
    kw = dict(user="u", node="node2", vmid=218, port=5900, vncticket="PVEVNC:x", password="p", endpoint="e")
    a = t.issue(oid="A", **kw)
    assert t.take(a, "B", "node2", 218, 5900) is None and t.take(a, "A", "node2", 218, 5900) is None  # wrong user burns it
    b = t.issue(oid="A", **kw)
    assert t.take(b, "A", "node2", 110, 5900) is None
    c = t.issue(oid="A", **kw)
    now[0] = 31
    assert t.take(c, "A", "node2", 218, 5900) is None
    d = t.issue(oid="A", **kw)
    assert t.take(d, "A", "node2", 218, 5900) is not None and t.take(d, "A", "node2", 218, 5900) is None


@pytest.mark.parametrize("archive", ["local:backup/../../etc/x", "local:images/vm-1-disk-0",
                                     "/var/lib/vz/dump/x.vma"])
def test_fine_restore_archive_shapes(admin, upstream, archive):
    r = admin.post("/api/v1/vms/node2/restore", json={"archive": archive, "vmid": 150}, headers=H)
    assert r.status_code == 400 and sent(upstream) == []


@pytest.mark.parametrize("archive", ["pbs:backup/ct/101/2026-10-04T10:00:00Z", "local:backup/vzdump-lxc-101-2026.tar.zst"])
def test_fine_restore_of_a_container_backup_names_its_route(admin, upstream, archive):
    r = admin.post("/api/v1/vms/node2/restore", json={"archive": archive, "vmid": 150}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "container_backup") and sent(upstream) == []


@pytest.mark.parametrize("extra", [{"bwlimit": 0}, {"live_restore": True}, {"pool": "x"}, {"force": True}])
def test_fine_restore_takes_no_other_parameter(admin, upstream, extra):
    r = admin.post("/api/v1/vms/node2/restore", json={"archive": "pbs:backup/vm/218/2026-10-04T10:00:00Z",
                                                      "vmid": 150, **extra}, headers=H)
    assert r.status_code == 400 and sent(upstream) == []


def test_fine_disarm_needs_the_cluster_name(admin, upstream, audit_dir):
    r = admin.post("/api/v1/cluster/ha/disarm", json={"resource_mode": "freeze", "confirm": "nope"}, headers=H)
    assert r.status_code == 409 and sent(upstream) == []
    assert [x["phase"] for x in audit_lines(audit_dir)] == ["attempt", "result"]
