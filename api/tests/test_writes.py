# SPDX-License-Identifier: AGPL-3.0-or-later
"""ACT-01: the write routes. CSRF, roles, validation from apidoc, guard rails, audit before write, no retry after
send, the ops token missing, rate limit and body size. Proxmox is the mock in tests/pvemock.py (Cluster)."""
import json
import os

import httpx
import pytest

from tests.conftest import ENDPOINTS, OPS_SECRET, OPS_TOKEN_ID, ORIGIN, SECRET, TOKEN_ID, WRITE_HEADERS

H = WRITE_HEADERS


@pytest.fixture
def admin(make):
    return make(role="admin")


def audit_lines(audit_dir):
    out = []
    for p in sorted(audit_dir.iterdir()):
        out += [json.loads(x) for x in p.read_text().splitlines()]
    return out


# ---- the happy path of every route: 202 {upid, node}, the exact Proxmox call, the ops token ----

CASES = [
    ("POST", "/api/v1/vms/node4/214/power", {"action": "start"}, ("POST", "/nodes/node4/qemu/214/status/start", {})),
    ("POST", "/api/v1/vms/node4/214/power", {"action": "shutdown", "timeout": 120, "force_stop": True},
     ("POST", "/nodes/node4/qemu/214/status/shutdown", {"timeout": "120", "forceStop": "1"})),
    ("POST", "/api/v1/vms/node4/214/power", {"action": "reboot", "timeout": 60}, ("POST", "/nodes/node4/qemu/214/status/reboot", {"timeout": "60"})),
    ("POST", "/api/v1/vms/node4/214/power", {"action": "stop", "confirm": "crm1"}, ("POST", "/nodes/node4/qemu/214/status/stop", {})),
    ("POST", "/api/v1/vms/node4/214/power", {"action": "reset", "confirm": "crm1"}, ("POST", "/nodes/node4/qemu/214/status/reset", {})),
    ("POST", "/api/v1/vms/node4/214/power", {"action": "suspend"}, ("POST", "/nodes/node4/qemu/214/status/suspend", {})),
    ("POST", "/api/v1/vms/node4/214/power", {"action": "resume"}, ("POST", "/nodes/node4/qemu/214/status/resume", {})),
    ("POST", "/api/v1/vms/node2/218/snapshots", {"name": "pre-upgrade_1", "description": "before 26.04.1", "vmstate": True},
     ("POST", "/nodes/node2/qemu/218/snapshot", {"snapname": "pre-upgrade_1", "description": "before 26.04.1", "vmstate": "1"})),
    ("POST", "/api/v1/vms/node2/218/snapshots/pre-upgrade/rollback", {"start": True, "confirm": "shop1"},
     ("POST", "/nodes/node2/qemu/218/snapshot/pre-upgrade/rollback", {"start": "1"})),
    ("DELETE", "/api/v1/vms/node2/218/snapshots/pre-upgrade", None, ("DELETE", "/nodes/node2/qemu/218/snapshot/pre-upgrade", {})),
    ("POST", "/api/v1/vms/node2/218/backup", {"storage": "backup-a", "mode": "snapshot", "notes": "{{guestname}} by hand \\o/", "protected": True},
     ("POST", "/nodes/node2/vzdump", {"vmid": "218", "storage": "backup-a", "mode": "snapshot", "protected": "1", "remove": "0",
                                     "notes-template": "{{guestname}} by hand \\\\o/"})),
    ("POST", "/api/v1/vms/node2/218/migrate", {"target": "node4", "online": True},
     ("POST", "/nodes/node2/qemu/218/migrate", {"target": "node4", "online": "1"})),
    ("POST", "/api/v1/vms/node1/291/migrate", {"target": "node2", "online": True, "with_local_disks": True,
                                               "targetstorage": {"scratch": "local-lvm"}},
     ("POST", "/nodes/node1/qemu/291/migrate", {"target": "node2", "online": "1", "with-local-disks": "1", "targetstorage": "scratch:local-lvm"})),
    ("DELETE", "/api/v1/vms/node4/266", {"purge": True, "destroy_unreferenced_disks": False, "confirm": "queue2"},
     ("DELETE", "/nodes/node4/qemu/266", {"purge": "1", "destroy-unreferenced-disks": "0"})),
]


@pytest.mark.parametrize("method,path,body,expect", CASES, ids=[f"{c[0]} {c[1]} {json.dumps(c[2])[:40]}" for c in CASES])
def test_each_write_route_sends_exactly_its_proxmox_call(admin, upstream, method, path, body, expect):
    r = admin.request(method, path, json=body, headers=H)
    assert r.status_code == 202, r.text
    out = r.json()
    assert set(out) == {"upid", "node"} and out["upid"].startswith(f"UPID:{out['node']}:")
    sent = [c for c in upstream.ops_calls() if c[0] != "GET"]
    assert sent == [expect]
    assert {w.headers["authorization"] for w in upstream.writes} == {f"PVEAPIToken={OPS_TOKEN_ID}={OPS_SECRET}"}
    # reads used for guard rails go with the read token, and only GET
    reads = [c for c in upstream.calls if c not in upstream.writes]
    assert {c.method for c in reads} == {"GET"}
    assert {c.headers["authorization"] for c in reads} == {f"PVEAPIToken={TOKEN_ID}={SECRET}"}


def test_options_put_only_the_allowed_keys(admin, upstream):
    r = admin.put("/api/v1/vms/node2/218/options", headers=H, json={
        "name": "shop1-new", "tags": ["app", "critical"], "description": "", "onboot": True,
        "startup": {"order": 3, "up": 30}, "protection": False, "digest": "0123abcd"})
    assert (r.status_code, r.json()) == (200, {"ok": True})
    assert upstream.ops_calls() == [("PUT", "/nodes/node2/qemu/218/config", {
        "name": "shop1-new", "tags": "app;critical", "onboot": "1", "startup": "order=3,up=30", "protection": "0",
        "delete": "description", "digest": "0123abcd"})]


def test_options_delete_keys(admin, upstream):
    assert admin.put("/api/v1/vms/node2/218/options", headers=H, json={"tags": [], "startup": None}).status_code == 200
    assert upstream.ops_calls() == [("PUT", "/nodes/node2/qemu/218/config", {"delete": "tags,startup"})]


# ---- validation: apidoc's fields, enums and ranges; nothing else gets through ----

BAD = [
    ("/api/v1/vms/node2/218/power", {"action": "destroy"}),
    ("/api/v1/vms/node2/218/power", {"action": "start", "skiplock": True}),  # root-only in apidoc, and not ours
    ("/api/v1/vms/node2/218/power", {"action": "start", "timeout": -1}),
    ("/api/v1/vms/node2/218/power", {"action": "start", "timeout": 3601}),
    ("/api/v1/vms/node2/218/power", {"action": "reset", "timeout": 10}),  # reset has no timeout in apidoc
    ("/api/v1/vms/node2/218/power", {"action": "reboot", "force_stop": True}),  # forceStop is shutdown's
    ("/api/v1/vms/node2/218/power", {"action": "start", "timeout": "10; rm"}),
    ("/api/v1/vms/node2/218/power", {}),
    ("/api/v1/vms/node2/218/snapshots", {"name": "1abc"}),  # pve-configid starts with a letter
    ("/api/v1/vms/node2/218/snapshots", {"name": "a"}),
    ("/api/v1/vms/node2/218/snapshots", {"name": "has space"}),
    ("/api/v1/vms/node2/218/snapshots", {"name": "x" * 41}),  # maxLength 40
    ("/api/v1/vms/node2/218/snapshots", {"name": "current"}),
    ("/api/v1/vms/node2/218/snapshots", {"name": "ok", "vmstate": "yes"}),
    ("/api/v1/vms/node2/218/backup", {"storage": "backup-a", "mode": "fast"}),
    ("/api/v1/vms/node2/218/backup", {"storage": "backup-a", "tmpdir": "/tmp"}),
    ("/api/v1/vms/node2/218/backup", {"storage": "backup-a", "script": "/root/x.sh"}),
    ("/api/v1/vms/node2/218/backup", {"storage": "backup-a", "dumpdir": "/x"}),
    ("/api/v1/vms/node2/218/backup", {"storage": "backup-a", "job-id": "x"}),
    ("/api/v1/vms/node2/218/backup", {"storage": "../etc"}),
    ("/api/v1/vms/node2/218/backup", {"storage": "backup-a", "notes": "two\nlines"}),
    ("/api/v1/vms/node2/218/backup", {"storage": "backup-a", "notes": "x" * 1025}),
    ("/api/v1/vms/node2/218/migrate", {"target": "node4;reboot"}),
    ("/api/v1/vms/node2/218/migrate", {"target": "node4", "targetstorage": "a:b,c"}),
    ("/api/v1/vms/node2/218/migrate", {"target": "node4", "bwlimit": 1}),
    ("/api/v1/vms/node2/218/migrate", {"target": "node4", "migration_type": "insecure"}),
]


@pytest.mark.parametrize("path,body", BAD, ids=[f"{p.rsplit('/', 1)[1]} {json.dumps(b)[:50]}" for p, b in BAD])
def test_bad_bodies_are_400_and_never_reach_proxmox(admin, upstream, audit_dir, path, body):
    r = admin.post(path, json=body, headers=H)
    assert r.status_code == 400, r.text
    assert r.json()["error"] == "bad_request"
    assert upstream.writes == []


BAD_OPTIONS = [
    {},
    {"digest": "abc"},
    {"name": "under_score"},  # dns-name
    {"name": "-lead"},
    {"name": None},
    {"tags": ["ok", "bad tag"]},
    {"tags": ["+plus"]},
    {"tags": ["dup", "DUP"]},
    {"tags": "a;b"},
    {"description": "x" * 8193},
    {"startup": {"order": -1}},
    {"startup": {"order": 1, "sideways": 2}},
    {"onboot": "maybe"},
    {"cores": 4},  # hardware is VM-01, not this route
    {"digest": "XYZ"},
    {"protection": True, "hookscript": "local:snippets/x.sh"},
]


@pytest.mark.parametrize("body", BAD_OPTIONS, ids=[json.dumps(b)[:50] for b in BAD_OPTIONS])
def test_bad_options_are_400(admin, upstream, body):
    r = admin.put("/api/v1/vms/node2/218/options", json=body, headers=H)
    assert r.status_code == 400, r.text
    assert upstream.writes == []


@pytest.mark.parametrize("path", ["/api/v1/vms/node2/218/snapshots/1bad/rollback", "/api/v1/vms/node2/218/snapshots/current/rollback",
                                  "/api/v1/vms/pve9x/218/power", "/api/v1/vms/node2/42/power", "/api/v1/vms/node2/218x/power"])
def test_bad_path_values_are_400(admin, upstream, path):
    body = {"confirm": "shop1"} if "rollback" in path else {"action": "start"}
    assert admin.post(path, json=body, headers=H).status_code == 400
    assert upstream.writes == []


def test_delete_vm_needs_both_flags(admin, upstream):
    for body in ({"purge": True, "confirm": "queue2"}, {"destroy_unreferenced_disks": True, "confirm": "queue2"}, None):
        assert admin.request("DELETE", "/api/v1/vms/node4/266", json=body, headers=H).status_code == 400
    assert upstream.writes == []


def test_validation_errors_name_the_field_not_the_value(admin):
    r = admin.post("/api/v1/vms/node2/218/snapshots", json={"name": "secret value!"}, headers=H)
    assert r.json()["detail"][0]["field"] == "name"
    assert "secret value" not in r.text


# ---- CSRF ----

def test_writes_need_the_intent_header(admin, upstream):
    r = admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers={"Origin": ORIGIN})
    assert (r.status_code, r.json()["error"]) == (403, "csrf")
    r = admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers={"X-Overvisor-Intent": "yes"})
    assert r.status_code == 403
    assert upstream.writes == []


@pytest.mark.parametrize("origin", ["https://evil.example", "http://overvisor.acme.example", "null",
                                    "https://overvisor.acme.example.evil.example"])
def test_a_foreign_origin_is_refused(admin, upstream, origin):
    r = admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers={"X-Overvisor-Intent": "1", "Origin": origin})
    assert (r.status_code, r.json()["error"]) == (403, "csrf")
    assert upstream.writes == []


def test_no_origin_header_is_fine(admin):
    r = admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers={"X-Overvisor-Intent": "1"})
    assert r.status_code == 202


def test_every_write_route_checks_csrf(admin, upstream):
    for method, path, body, _ in CASES:
        assert admin.request(method, path, json=body).status_code == 403, path
    assert admin.put("/api/v1/vms/node2/218/options", json={"onboot": True}).status_code == 403
    assert upstream.writes == []


# ---- roles ----

def test_a_viewer_cannot_write(make, upstream):
    c = make(role="viewer")
    for method, path, body, _ in CASES:
        r = c.request(method, path, json=body, headers=H)
        assert (r.status_code, r.json()["detail"]) == (403, "Needs overvisor-admins"), path
    assert c.put("/api/v1/vms/node2/218/options", json={"onboot": True}, headers=H).status_code == 403
    assert c.get("/api/v1/vms/node2/218/migrate?target=node4").status_code == 403
    assert c.get("/api/v1/audit").status_code == 403
    assert upstream.writes == []


def test_admin_only_member_can_write(make):
    c = make(role="admin-only")
    assert c.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H).status_code == 202


# ---- guard rails ----

def test_stop_reset_rollback_delete_need_the_current_name(admin, upstream):
    for method, path, body in [
        ("POST", "/api/v1/vms/node4/214/power", {"action": "stop"}),
        ("POST", "/api/v1/vms/node4/214/power", {"action": "reset", "confirm": "PORTAL1"}),
        ("POST", "/api/v1/vms/node2/218/snapshots/x1/rollback", {"confirm": "docker"}),
        ("DELETE", "/api/v1/vms/node4/266", {"purge": False, "destroy_unreferenced_disks": False, "confirm": "queue2 "}),
    ]:
        r = admin.request(method, path, json=body, headers=H)
        assert (r.status_code, r.json()["error"]) == (409, "confirm_mismatch"), path
    assert upstream.writes == []


def test_confirm_uses_the_name_proxmox_has_now(admin, upstream):
    upstream.cluster.config_patch[214] = {"name": "crm1-renamed"}
    assert admin.post("/api/v1/vms/node4/214/power", json={"action": "stop", "confirm": "crm1"}, headers=H).status_code == 409
    assert admin.post("/api/v1/vms/node4/214/power", json={"action": "stop", "confirm": "crm1-renamed"}, headers=H).status_code == 202


def test_delete_refused_while_protected(admin, upstream):
    upstream.cluster.config_patch[266] = {"protection": 1}
    r = admin.request("DELETE", "/api/v1/vms/node4/266", json={"purge": True, "destroy_unreferenced_disks": True, "confirm": "queue2"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "protected")
    assert upstream.writes == []


def test_a_vm_that_moved_is_409_with_its_node(admin, upstream):
    r = admin.post("/api/v1/vms/node2/214/power", json={"action": "start"}, headers=H)
    assert r.status_code == 409
    assert r.json() == {"error": "moved", "detail": "VM 214 moved to node4", "node": "node4"}
    assert upstream.writes == []


def test_unknown_vm_is_404(admin, upstream):
    assert admin.post("/api/v1/vms/node2/777/power", json={"action": "start"}, headers=H).status_code == 404
    assert upstream.writes == []


def test_guard_rails_read_fresh_resources_not_the_cache(admin, upstream):
    admin.get("/api/v1/cluster/resources")  # cached for 5 s
    n = len([c for c in upstream.calls if c.url.path.endswith("/cluster/resources")])
    admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H)
    assert len([c for c in upstream.calls if c.url.path.endswith("/cluster/resources")]) == n + 1


def test_backup_storage_must_take_backups_on_that_node(admin, upstream):
    for storage, why in [("local-lvm", "does not take backups"), ("nope", "No storage"), ("scratch", "does not take backups")]:
        r = admin.post("/api/v1/vms/node2/218/backup", json={"storage": storage}, headers=H)
        assert r.status_code == 400 and why in r.json()["detail"], storage
    assert upstream.writes == []


def test_migrate_blockers_from_the_precondition(admin, upstream):
    upstream.cluster.migrate_pre = {
        "running": 1, "allowed_nodes": ["node4"], "not_allowed_nodes": {"node5": {"unavailable_storages": ["scratch"]}},
        "local_disks": [{"volid": "scratch:vm-291-disk-0", "size": 1, "cdrom": 0, "is_unused": 0},
                        {"volid": "local:iso/x.iso", "cdrom": 1, "is_unused": 0}],
        "local_resources": ["hostpci0"], "mapped-resources": ["hostpci1"],
        "mapped-resource-info": {"hostpci1": {"live-migration": 0}}}
    r = admin.post("/api/v1/vms/node1/291/migrate", json={"target": "node5", "online": True}, headers=H)
    assert r.status_code == 409
    b = r.json()
    assert b["error"] == "migrate_blocked"
    text = " | ".join(b["blockers"])
    for part in ("node5: storage not available there: scratch", "hostpci0", "local:iso/x.iso", "with_local_disks",
                 "Mapped devices cannot live-migrate: hostpci1"):
        assert part in text
    assert [c[0] for c in upstream.ops_calls()] == ["GET"]  # the precondition, never the POST


def test_migrate_check_route(admin, upstream):
    r = admin.get("/api/v1/vms/node2/218/migrate?target=node4")
    assert r.status_code == 200
    d = r.json()["data"]
    assert d["allowed_nodes"] == ["node1", "node3", "node4", "node5"] and d["blockers"] == []
    assert upstream.ops_calls() == [("GET", "/nodes/node2/qemu/218/migrate", {"target": "node4"})]


# MIG-01: what Proxmox 9.3.1 answers. Every other node is in not_allowed_nodes, the allowed ones with an empty entry.
MIG01_ALL_ALLOWED = {"allowed_nodes": ["node2"], "has-dbus-vmstate": 1, "local_disks": [], "local_resources": [], "mapped-resource-info": {},
                     "mapped-resources": [], "not_allowed_nodes": {"node2": {}}, "running": 1}
MIG01_ONE_REFUSED = {**MIG01_ALL_ALLOWED, "allowed_nodes": ["node2", "node3"], "not_allowed_nodes": {
    "node2": {}, "node3": {}, "node4": {"blocking-ha-resources": [{"cause": "node-affinity", "sid": "vm:214"}]}}}
MIG01_HA = "blocked by HA rules: vm:214 (node-affinity)"
MIG01_URL = "/api/v1/vms/node1/291/migrate"


def mig01_check(admin, target=None):
    r = admin.get(MIG01_URL, params={"target": target} if target else None)
    assert r.status_code == 200
    return r.json()["data"]


def test_an_empty_not_allowed_entry_of_an_allowed_node_is_no_refusal(admin, upstream):
    upstream.cluster.migrate_pre = MIG01_ALL_ALLOWED
    d = mig01_check(admin)
    assert d["allowed_nodes"] == ["node2"] and d["not_allowed_nodes"] == {} and d["running"] is True
    assert mig01_check(admin, "node2")["blockers"] == []
    n = len(upstream.ops_calls())
    r = admin.post(MIG01_URL, json={"target": "node2", "online": True}, headers=H)
    assert r.status_code == 202
    assert upstream.ops_calls()[n:] == [("GET", "/nodes/node1/qemu/291/migrate", {"target": "node2"}),
                                        ("POST", "/nodes/node1/qemu/291/migrate", {"target": "node2", "online": "1"})]


def test_only_the_node_with_a_reason_is_refused(admin, upstream):
    upstream.cluster.migrate_pre = MIG01_ONE_REFUSED
    assert mig01_check(admin)["not_allowed_nodes"] == {"node4": [MIG01_HA]}
    assert [mig01_check(admin, t)["blockers"] for t in ("node2", "node3", "node4")] == [[], [], [f"node4: {MIG01_HA}"]]
    r = admin.post(MIG01_URL, json={"target": "node4", "online": True}, headers=H)
    assert (r.status_code, r.json()["error"], r.json()["blockers"]) == (409, "migrate_blocked", [f"node4: {MIG01_HA}"])
    assert [c for c in upstream.ops_calls() if c[0] != "GET"] == []  # only the checks were sent


@pytest.mark.parametrize("change, refused", [
    ({"allowed_nodes": ["node3"]}, {"node2": "not allowed", "node4": MIG01_HA}),
    ({"allowed_nodes": None}, {"node2": "not allowed", "node3": "not allowed", "node4": MIG01_HA}),
    ({"allowed_nodes": ["node2", "node3", "node4"]}, {"node4": MIG01_HA}),
], ids=["empty-and-not-in-allowed", "allowed-missing", "a-reason-counts-also-for-an-allowed-node"])
def test_a_node_proxmox_does_not_clearly_allow_stays_refused(admin, upstream, change, refused):
    upstream.cluster.migrate_pre = {k: v for k, v in {**MIG01_ONE_REFUSED, **change}.items() if v is not None}
    assert sorted(mig01_check(admin)["not_allowed_nodes"]) == sorted(refused)
    for target in ("node2", "node3", "node4"):
        want = [f"{target}: {refused[target]}"] if target in refused else []
        assert mig01_check(admin, target)["blockers"] == want
        r = admin.post(MIG01_URL, json={"target": target, "online": True}, headers=H)
        assert (r.status_code, r.json().get("blockers", [])) == (409 if want else 202, want)
    assert [c[2]["target"] for c in upstream.ops_calls() if c[0] == "POST"] == [n for n in ("node2", "node3", "node4") if n not in refused]


@pytest.mark.parametrize("allowed", [{"node2": {}}, 1, True, "node2"], ids=["object", "number", "true", "string"])
def test_allowed_nodes_that_is_no_list_counts_as_missing(admin, upstream, allowed):
    upstream.cluster.migrate_pre = {**MIG01_ALL_ALLOWED, "allowed_nodes": allowed}
    d = mig01_check(admin, "node2")
    assert (d["allowed_nodes"], d["not_allowed_nodes"], d["blockers"]) == ([], {"node2": []}, ["node2: not allowed"])
    r = admin.post(MIG01_URL, json={"target": "node2", "online": True}, headers=H)
    assert (r.status_code, r.json()["error"], r.json()["blockers"]) == (409, "migrate_blocked", ["node2: not allowed"])
    assert [c for c in upstream.ops_calls() if c[0] != "GET"] == []


def test_migrate_to_the_same_node_is_400(admin, upstream):
    assert admin.post("/api/v1/vms/node2/218/migrate", json={"target": "node2"}, headers=H).status_code == 400


def test_a_containers_id_is_refused(admin, upstream, monkeypatch):
    from tests import pvemock
    res = [dict(r) for r in pvemock.RESOURCES]
    next(r for r in res if r.get("vmid") == 266).update(type="lxc", id="lxc/266")
    upstream.override = lambda path, params: (200, {"data": res}) if path == "/cluster/resources" else None
    r = admin.post("/api/v1/vms/node4/266/power", json={"action": "start"}, headers=H)
    assert r.status_code == 400 and r.json()["detail"] == "This is a container: use its own actions"


# ---- Proxmox's own errors ----

def test_proxmox_refusal_is_502_with_its_message(admin, upstream):
    upstream.override = lambda path, params: (500, {"data": None, "message": "VM 214 is locked (backup)\n"}) \
        if path.endswith("/status/start") else None
    r = admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H)
    assert r.status_code == 502
    assert r.json() == {"error": "pve_refused", "upstream_status": 500, "detail": "VM 214 is locked (backup)"}


def test_proxmox_parameter_errors_are_passed_on(admin, upstream):
    upstream.override = lambda path, params: (400, {"data": None, "errors": {"snapname": "invalid format"}}) \
        if path.endswith("/snapshot") else None
    r = admin.post("/api/v1/vms/node2/218/snapshots", json={"name": "ok1"}, headers=H)
    assert r.status_code == 502 and r.json()["errors"] == {"snapname": "invalid format"}


def test_ops_token_refused_is_502(admin, upstream):
    upstream.override = lambda path, params: (403, {"data": None}) if path.endswith("/status/start") else None
    r = admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (502, "pve_unauthorized")


# ---- failover: never after sending ----

def test_a_write_is_retried_on_the_next_endpoint_only_when_nothing_was_sent(make, upstream):
    c = make(role="admin")
    calls = []

    def hook(request):
        endpoint = f"https://{request.url.host}:{request.url.port}"
        if request.method == "POST" and endpoint == ENDPOINTS[0]:
            calls.append(endpoint)
            raise httpx.ConnectError("refused", request=request)
        return None
    upstream.hook = hook
    r = c.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H)
    assert r.status_code == 202
    posts = [w for w in upstream.writes if w.method == "POST"]
    # the first endpoint refused the connection (nothing sent), the second one got the write, once
    assert [f"https://{w.url.host}:{w.url.port}" for w in posts] == [ENDPOINTS[0], ENDPOINTS[1]]
    assert calls == [ENDPOINTS[0]]


@pytest.mark.parametrize("failure", ["read-timeout", "dropped"])
def test_no_retry_after_the_request_was_sent(make, upstream, audit_dir, failure):
    c = make(role="admin")
    sent = []

    def hook(request):
        if request.method == "POST":
            sent.append(f"https://{request.url.host}:{request.url.port}")
            if failure == "read-timeout":
                raise httpx.ReadTimeout("timed out", request=request)
            raise httpx.RemoteProtocolError("server disconnected", request=request)
        return None
    upstream.hook = hook
    r = c.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (504, "write_uncertain")
    assert sent == [ENDPOINTS[0]]  # once, on one endpoint
    last = audit_lines(audit_dir)[-1]
    assert last["phase"] == "result" and last["result"]["status"] == 504


def test_writes_are_never_cached(admin, upstream):
    for _ in range(3):
        assert admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H).status_code == 202
    assert len([c for c in upstream.ops_calls() if c[0] == "POST"]) == 3


# ---- audit ----

def test_audit_lines_before_and_after(admin, upstream, audit_dir, clock):
    r = admin.post("/api/v1/vms/node4/214/power", json={"action": "reboot", "timeout": 30}, headers=H)
    upid = r.json()["upid"]
    files = list(audit_dir.iterdir())
    assert [f.name for f in files] == ["audit-2026-10.jsonl"]
    assert oct(files[0].stat().st_mode & 0o777) == "0o640"
    attempt, result = audit_lines(audit_dir)
    assert attempt["phase"] == "attempt" and result["phase"] == "result" and attempt["id"] == result["id"]
    from tests import entra
    for e in (attempt, result):
        assert (e["user"], e["oid"], e["method"], e["route"]) == (entra.USER, entra.OID, "POST", "/api/v1/vms/{node}/{vmid}/power")
        assert e["target"] == {"node": "node4", "vmid": 214}
        assert e["params"] == {"action": "reboot", "timeout": 30}
    assert result["result"] == {"status": 202, "upid": upid}


def test_the_attempt_is_on_disk_before_proxmox_is_called(admin, upstream, audit_dir):
    seen = []

    def check(path, params):
        if path.endswith("/status/start"):
            seen.append([e["phase"] for e in audit_lines(audit_dir)])
        return None
    upstream.override = check
    admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H)
    assert seen == [["attempt"]]


def test_audit_failure_means_no_write(admin, upstream, audit_dir):
    os.chmod(audit_dir, 0o500)
    try:
        r = admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H)
    finally:
        os.chmod(audit_dir, 0o700)
    assert (r.status_code, r.json()["error"]) == (500, "audit_failed")
    assert upstream.writes == []
    assert [c for c in upstream.calls] == []  # not even the guard-rail reads


def test_refusals_after_the_attempt_are_audited(admin, upstream, audit_dir):
    admin.post("/api/v1/vms/node4/214/power", json={"action": "stop", "confirm": "wrong"}, headers=H)
    attempt, result = audit_lines(audit_dir)
    assert result["result"]["status"] == 409 and "confirm_mismatch" in result["result"]["error"]
    assert attempt["params"]["confirm"] == "wrong"


def test_audit_params_are_redacted(admin, upstream, audit_dir):
    admin.post("/api/v1/vms/node2/218/snapshots", json={"name": "s1", "description": "token=abc"}, headers=H)
    # the description is a value, kept; keys named like credentials are dropped (app/redact.py)
    from app.audit import Auditor
    a = Auditor(str(audit_dir))
    rec = a.begin(user="u", oid="o", route="/x", method="POST", target={}, params={"password": "p", "sshkeys": "k", "x": 1})
    rec.finish(200)
    assert audit_lines(audit_dir)[-2]["params"] == {"sshkeys": "k", "x": 1}


def test_audit_route(admin, upstream, clock):
    for i in range(5):
        clock.t += 1
        admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H)
    r = admin.get("/api/v1/audit?limit=4")
    assert r.status_code == 200, r.text
    r = r.json()
    assert len(r["data"]) == 4 and r["data"][0]["phase"] == "result"
    times = [e["time"] for e in r["data"]]
    assert times == sorted(times, reverse=True)
    older = admin.get("/api/v1/audit", params={"limit": 100, "before": r["next_before"]}).json()["data"]
    assert len(older) == 6 and all(e["time"] < r["next_before"] for e in older)
    assert admin.get("/api/v1/audit?limit=0").status_code == 400
    assert admin.get("/api/v1/audit?before=yesterday").status_code == 400


# ---- the ops token missing ----

def test_without_the_ops_token_reads_work_and_writes_are_503(make, upstream):
    c = make(role="admin", writes=False)
    assert c.get("/api/v1/cluster/resources").status_code == 200
    me = c.get("/api/v1/me").json()
    assert me["writes"] is False and me["writes_reason"].startswith("Writes not configured")
    for method, path, body, _ in CASES:
        r = c.request(method, path, json=body, headers=H)
        assert (r.status_code, r.json()["error"]) == (503, "writes_not_configured"), path
    assert upstream.writes == []


def test_create_app_starts_without_the_ops_token_file(settings, tmp_path, upstream, jwks, clock):
    from dataclasses import replace

    from fastapi.testclient import TestClient

    from app.main import create_app
    s = replace(settings, ops_token_file=str(tmp_path / "missing"))
    app = create_app(s, jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
    assert app.state.ops is None
    with TestClient(app, client=("172.31.255.3", 1)) as c:
        c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), role='admin')}"
        assert c.get("/api/v1/me").json()["writes"] is False
        assert c.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H).status_code == 503
        assert c.get("/api/v1/cluster/resources").status_code == 200
    (tmp_path / "empty").write_text("")  # /dev/null bind: empty file, same answer
    assert create_app(replace(settings, ops_token_file=str(tmp_path / "empty")), jwks_fetch=jwks.fetch).state.ops is None


# ---- rate limit and body size ----

def test_30_writes_a_minute_per_user(admin, upstream, clock):
    codes = [admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H).status_code for _ in range(31)]
    assert codes[:30] == [202] * 30 and codes[30] == 429
    clock.t += 61
    assert admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H).status_code == 202


def test_bodies_over_64_kb_are_413(admin, upstream):
    r = admin.post("/api/v1/vms/node2/218/snapshots", content=b'{"name":"a1","description":"' + b"x" * 70000 + b'"}',
                   headers={**H, "Content-Type": "application/json"})
    assert r.status_code == 413
    assert upstream.calls == []


def test_chunked_bodies_are_refused(admin, upstream):
    def gen():
        yield b'{"action":"start"}'
    r = admin.post("/api/v1/vms/node4/214/power", content=gen(), headers={**H, "Content-Type": "application/json"})
    assert r.status_code == 411
    assert upstream.writes == []


# ---- review fixes ----

def test_migrate_check_is_not_audited_and_needs_no_intent_header(admin, upstream, audit_dir):
    # L1: read only, so not audited as a write; an Origin other than ours is refused.
    assert admin.get("/api/v1/vms/node2/218/migrate?target=node4").status_code == 200
    assert list(audit_dir.iterdir()) == [] or audit_lines(audit_dir) == []
    assert admin.get("/api/v1/vms/node2/218/migrate?target=node4", headers={"Origin": "https://evil.example"}).status_code == 403


def test_migrate_check_is_admin_only_and_its_budget_is_separate_from_writes(make, upstream):
    assert make(role="viewer").get("/api/v1/vms/node2/218/migrate?target=node4").status_code == 403
    admin = make(role="admin")
    codes = [admin.get("/api/v1/vms/node2/218/migrate?target=node4").status_code for _ in range(31)]
    assert codes[:30] == [200] * 30 and codes[30] == 429
    assert admin.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=H).status_code == 202


def test_backup_mode_stop_on_a_running_vm_needs_the_typed_name(admin, upstream):
    # L5: vzdump mode=stop shuts the VM down for the backup.
    r = admin.post("/api/v1/vms/node2/218/backup", json={"storage": "backup-a", "mode": "stop"}, headers=H)
    assert r.status_code == 409 and r.json()["error"] == "confirm_mismatch"
    r = admin.post("/api/v1/vms/node2/218/backup", json={"storage": "backup-a", "mode": "stop", "confirm": "Apps04"}, headers=H)
    assert r.status_code == 409
    assert [c for c in upstream.ops_calls() if c[0] == "POST"] == []
    r = admin.post("/api/v1/vms/node2/218/backup", json={"storage": "backup-a", "mode": "stop", "confirm": "shop1"}, headers=H)
    assert r.status_code == 202
    # snapshot mode needs no name
    assert admin.post("/api/v1/vms/node2/218/backup", json={"storage": "backup-a"}, headers=H).status_code == 202


def test_backup_mode_stop_on_a_stopped_vm_needs_no_name(admin, upstream):
    r = admin.post("/api/v1/vms/node4/902/backup", json={"storage": "backup-a", "mode": "stop"}, headers=H)
    assert r.status_code == 202, r.text


@pytest.mark.parametrize("path,body", [
    ("/api/v1/vms/node2/218/power", {"action": "stop", "confirm": "shop1\x00"}),
    ("/api/v1/vms/node2/218/power", {"action": "stop", "confirm": "shop1\n"}),
    ("/api/v1/vms/node2/218/snapshots", {"name": "pre-up", "description": "ok\x07"}),
    ("/api/v1/vms/node2/218/snapshots", {"name": "pre\tup"}),
    ("/api/v1/vms/node2/218/backup", {"storage": "backup-a", "notes": "a\tb"}),
    ("/api/v1/vms/node2/218/backup", {"storage": "backup-a\r"}),
    ("/api/v1/vms/node2/218/migrate", {"target": "node4", "targetstorage": {"local-lvm\n": "san-vm"}}),
    ("/api/v1/vms/node2/218/migrate", {"target": "node4", "targetstorage": {"local-lvm": "san-vm\n"}}),
], ids=["confirm-nul", "confirm-newline", "description-bell", "name-tab", "notes-tab", "storage-cr", "map-key", "map-value"])
def test_control_characters_are_refused_in_every_string(admin, upstream, path, body):
    r = admin.post(path, json=body, headers=H)
    assert r.status_code == 400, r.text
    assert [c for c in upstream.ops_calls() if c[0] != "GET"] == []


def test_control_characters_in_options_are_refused_but_description_may_have_lines(admin, upstream):
    for body in ({"tags": ["a\x1b"]}, {"name": "x\x7f"}, {"description": "a\x00b"}):
        assert admin.put("/api/v1/vms/node2/218/options", json=body, headers=H).status_code == 400, body
    r = admin.put("/api/v1/vms/node2/218/options", json={"description": "line one\nline two\r\n\tindented"}, headers=H)
    assert r.status_code == 200
    assert upstream.ops_calls()[-1][2]["description"] == "line one\nline two\r\n\tindented"


@pytest.mark.parametrize("path", [
    "/api/v1/vms/node2/218/migrate?target=node4%0A",
    "/api/v1/tasks/node2/UPID:node2:00001234:00005678:6740A000:qmstart:218:root@pam:%0A",
], ids=["check-target", "upid"])
def test_trailing_newlines_in_query_and_path_values_are_refused(admin, upstream, path):
    assert admin.get(path).status_code == 400
    assert upstream.ops_calls() == []


def test_pve_ops_refuses_newlines_except_in_description():
    import asyncio, ssl
    from app.audit import AuditRecord
    from app.pve_ops import PveOpsClient
    ops = PveOpsClient(("https://10.20.0.22:8006",), "a@pve!b", "s", ssl.create_default_context())
    rec = AuditRecord.__new__(AuditRecord)
    rec.finished = False
    for params in ({"name": "x\n"}, {"snapname": "x\r"}, {"tags": "a\tb"}):
        with pytest.raises(ValueError):
            asyncio.run(ops.call(rec, "PUT", "/nodes/node2/qemu/218/config", params))
    with pytest.raises(ValueError):
        asyncio.run(ops.call(rec, "GET", "/nodes/node2/qemu/218/config\n"))
