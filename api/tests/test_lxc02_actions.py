# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 2: power, snapshots, rollback, backup and delete of containers, and the guard that every write shares."""
import json

import pytest

from tests import apidoc
from tests.conftest import OPS_SECRET, OPS_TOKEN_ID, WRITE_HEADERS as H

CANARY = "c4nary-9e2b-value"
CTS = "/api/v1/cts"
HA = "/api/v1/cluster/ha"
# the example containers: 311 runs on node4 (HA), 312 runs on node1 (snapshots, local disks), 313 is stopped, 314 a template, 315 not managed


@pytest.fixture
def admin(make):
    return make(role="admin")


def sent(upstream):
    """What was sent with the ops token, without the reads."""
    return [c for c in upstream.ops_calls() if c[0] != "GET"]


def valid(upstream):
    """Every call about a container is in the API reference, with its parameters."""
    calls = [(r.method, r.url.path.removeprefix("/api2/json"), dict(r.url.params)) for r in upstream.calls if r.method == "GET"] + sent(upstream)
    calls = [c for c in calls if "/lxc" in c[1] or "/vzdump" in c[1] or "ct:" in c[1]]
    return calls and [x for m, p, params in calls for x in apidoc.check_call(m, p, params)] == []


def audit_text(audit_dir):
    return "".join(p.read_text() for p in sorted(audit_dir.iterdir()))


def audit_lines(audit_dir):
    return [json.loads(x) for x in audit_text(audit_dir).splitlines()]


def refused(r, status, code):
    assert (r.status_code, r.json().get("error")) == (status, code), r.text
    return r.json()


# ---- each route sends its one call ----

CALLS = [
    ("POST", "/node1/313/power", {"action": "start"}, ("POST", "/nodes/node1/lxc/313/status/start", {}), "vzstart"),
    ("POST", "/node4/311/power", {"action": "shutdown", "timeout": 90}, ("POST", "/nodes/node4/lxc/311/status/shutdown", {"timeout": "90"}), "vzshutdown"),
    ("POST", "/node4/311/power", {"action": "reboot"}, ("POST", "/nodes/node4/lxc/311/status/reboot", {}), "vzreboot"),
    ("POST", "/node4/311/power", {"action": "stop", "confirm": "assets1"}, ("POST", "/nodes/node4/lxc/311/status/stop", {}), "vzstop"),
    ("POST", "/node1/312/snapshots", {"name": "before-2", "description": "two\nlines"},
     ("POST", "/nodes/node1/lxc/312/snapshot", {"snapname": "before-2", "description": "two\nlines"}), "vzsnapshot"),
    ("POST", "/node1/312/snapshots/clean/rollback", {"confirm": "ci1", "restart": True}, ("POST", "/nodes/node1/lxc/312/snapshot/clean/rollback", {"start": "1"}), "vzrollback"),
    ("DELETE", "/node1/312/snapshots/clean", None, ("DELETE", "/nodes/node1/lxc/312/snapshot/clean", {}), "vzdelsnapshot"),
    ("POST", "/node1/312/backup", {"storage": "backup-a", "mode": "snapshot", "notes": "by hand", "protected": True},
     ("POST", "/nodes/node1/vzdump", {"vmid": "312", "storage": "backup-a", "mode": "snapshot", "protected": "1", "remove": "0", "notes-template": "by hand"}), "vzdump"),
    ("DELETE", "/node1/313", {"purge": True, "destroy_unreferenced_disks": False, "confirm": "wiki1"},
     ("DELETE", "/nodes/node1/lxc/313", {"purge": "1", "destroy-unreferenced-disks": "0"}), "vzdestroy"),
]


@pytest.mark.parametrize("method,path,body,call,task", CALLS, ids=[c[4] for c in CALLS])
def test_each_route_sends_exactly_its_call(admin, upstream, audit_dir, method, path, body, call, task):
    r = admin.request(method, CTS + path, json=body, headers=H)
    assert r.status_code == 202, r.text
    assert sent(upstream) == [call] and valid(upstream)
    assert r.json()["upid"].split(":")[5] == task and r.json()["node"] == path.split("/")[1]
    assert {w.headers["authorization"] for w in upstream.writes} == {f"PVEAPIToken={OPS_TOKEN_ID}={OPS_SECRET}"}
    lines = audit_lines(audit_dir)
    assert [x["phase"] for x in lines] == ["attempt", "result"] and lines[1]["result"]["upid"] == r.json()["upid"]
    assert lines[0]["route"].startswith("/api/v1/cts/") and lines[0]["target"]["vmid"] == int(path.split("/")[2])


# ---- the state a container must be in ----

@pytest.mark.parametrize("path,body,code", [
    ("/node1/313/power", {"action": "shutdown"}, "wrong_state"), ("/node1/313/power", {"action": "reboot"}, "wrong_state"),
    ("/node1/313/power", {"action": "stop", "confirm": "wiki1"}, "wrong_state"), ("/node4/311/power", {"action": "start"}, "wrong_state"),
    ("/node1/314/power", {"action": "start"}, "template"), ("/node1/314/power", {"action": "stop", "confirm": "debian-13-ct"}, "template"),
    ("/node4/311/power", {"action": "stop"}, "confirm_mismatch"), ("/node4/311/power", {"action": "stop", "confirm": "Assets1"}, "confirm_mismatch"),
    ("/node1/312/snapshots/clean/rollback", {}, "confirm_mismatch"),
    ("/node1/312/backup", {"storage": "backup-a", "mode": "stop"}, "confirm_mismatch"),
    ("/node2/311/power", {"action": "start"}, "moved")])
def test_a_wrong_state_or_name_is_refused(admin, upstream, path, body, code):
    refused(admin.post(CTS + path, json=body, headers=H), 409, code)
    assert upstream.ops_calls() == []


def test_the_state_is_the_containers_own_not_the_resource_lists(admin, upstream):
    """cluster/resources can be some seconds old: with it, this rollback would leave a running container stopped."""
    upstream.cluster.containers[312]["status"] = {"status": "stopped"}
    r = admin.post(f"{CTS}/node1/312/snapshots/clean/rollback", json={"confirm": "ci1"}, headers=H)
    assert r.json()["restarts"] is False and sent(upstream)[0][2] == {}
    upstream.cluster.containers[312].pop("status")
    refused(admin.post(f"{CTS}/node1/312/snapshots/clean/rollback", json={"confirm": "ci1"}, headers=H), 409, "restart_required")
    r = admin.post(f"{CTS}/node1/312/snapshots/clean/rollback", json={"confirm": "ci1", "restart": True}, headers=H)
    assert r.json()["restarts"] is True and sent(upstream)[1][2] == {"start": "1"} and len(sent(upstream)) == 2


@pytest.mark.parametrize("more", [{}, {"restart": False}, {"restart": None}])
def test_a_rollback_of_a_running_container_needs_the_restart_accepted(admin, upstream, more):
    url = f"{CTS}/node1/312/snapshots/clean/rollback"
    body = refused(admin.post(url, json={"confirm": "ci1", **more}, headers=H), 409, "restart_required")
    assert body["detail"] == "The container runs: it is stopped, rolled back to clean and started again. Send restart: true to accept that"
    refused(admin.post(url, json={"confirm": "wrong", **more}, headers=H), 409, "confirm_mismatch")
    assert upstream.ops_calls() == []


def test_an_unknown_state_counts_as_running(admin, upstream):
    upstream.cluster.containers[313]["status"] = {"status": "unknown"}
    body = {"purge": True, "destroy_unreferenced_disks": True, "confirm": "wiki1"}
    refused(admin.request("DELETE", f"{CTS}/node1/313", json=body, headers=H), 409, "wrong_state")
    refused(admin.post(f"{CTS}/node1/313/power", json={"action": "start"}, headers=H), 409, "wrong_state")
    assert sent(upstream) == []


def test_delete_needs_a_stopped_unprotected_container_and_its_name(admin, upstream):
    url, body = f"{CTS}/node1/313", {"purge": False, "destroy_unreferenced_disks": True, "confirm": "wiki1"}
    refused(admin.request("DELETE", f"{CTS}/node4/311", json={**body, "confirm": "assets1"}, headers=H), 409, "wrong_state")
    refused(admin.request("DELETE", url, json={**body, "confirm": "wiki"}, headers=H), 409, "confirm_mismatch")
    upstream.cluster.set_container(313, protection=1)
    refused(admin.request("DELETE", url, json=body, headers=H), 409, "protected")
    assert upstream.ops_calls() == []


def test_a_container_without_a_host_name_is_confirmed_as_proxmox_lists_it(admin, upstream):
    upstream.cluster.set_container(313, hostname=None)
    body = {"purge": False, "destroy_unreferenced_disks": False, "confirm": "CT313"}
    assert admin.request("DELETE", f"{CTS}/node1/313", json=body, headers=H).status_code == 202


def test_a_backup_goes_only_to_a_storage_that_takes_backups(admin, upstream):
    assert admin.post(f"{CTS}/node1/312/backup", json={"storage": "san-vm"}, headers=H).status_code == 400
    assert sent(upstream) == []


def test_no_such_container_a_vm_and_no_such_snapshot_are_404(admin, upstream):
    for path in ("/node1/4242/power", "/node2/218/power"):
        refused(admin.post(CTS + path, json={"action": "start"}, headers=H), 404, "not_found")
    refused(admin.post(f"{CTS}/node1/312/snapshots/nope/rollback", json={"confirm": "ci1"}, headers=H), 404, "not_found")
    assert upstream.ops_calls() == []


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/node1/313/power", {"action": "suspend"}), ("POST", "/node1/313/power", {"action": "resume"}),
    ("POST", "/node1/313/power", {"action": "start", "timeout": 5}), ("POST", "/node4/311/power", {"action": "shutdown", "timeout": 0}),
    ("POST", "/node4/311/power", {"action": "shutdown", "timeout": 3601}), ("POST", "/node4/311/power", {"action": "shutdown", "force_stop": True}),
    ("POST", "/node4/311/power", {"action": "stop", "confirm": "assets1", "skiplock": True}),
    ("POST", "/node1/312/snapshots", {"name": "current"}), ("POST", "/node1/312/snapshots", {"name": "1st"}), ("POST", "/node1/312/snapshots", {"name": "a"}),
    ("POST", "/node1/312/snapshots", {"name": "a" * 41}), ("POST", "/node1/312/snapshots", {"name": "ok", "vmstate": True}),
    ("POST", "/node1/312/snapshots", {"name": "ok", "description": "x" * 8193}), ("POST", "/node1/312/snapshots", {"name": "ok", "description": "\x07"}),
    ("POST", "/node1/312/snapshots/current/rollback", {"confirm": "ci1"}), ("POST", "/node1/312/snapshots/clean/rollback", {"confirm": "ci1", "start": True}),
    ("DELETE", "/node1/312/snapshots/a%0Ab", None), ("POST", "/node1/312/backup", {"storage": "local", "script": "/x"}),
    ("DELETE", "/node1/313", {"confirm": "wiki1"}), ("DELETE", "/node1/313", {"purge": True, "destroy_unreferenced_disks": True, "force": True, "confirm": "wiki1"}),
    ("POST", "/node9/313/power", {"action": "start"}), ("POST", "/node1/99/power", {"action": "start"})])
def test_a_value_outside_the_contract_is_400(admin, upstream, method, path, body):
    assert admin.request(method, CTS + path, json=body, headers=H).status_code == 400
    assert upstream.ops_calls() == []


# ---- the guard: nothing is sent for a container that is not managed ----

FORBIDDEN = {
    "privileged": ({"unprivileged": None}, "privileged"),
    "feature": ({"features": "nesting=1,keyctl=1"}, "feature"),
    "hookscript": ({"hookscript": "local:snippets/hook.pl"}, "hookscript"),
    "device": ({"dev0": "/dev/kvm"}, "device"),
    "raw_lxc": ({"lxc": [["lxc.environment", f"TOKEN={CANARY}"]]}, "raw_lxc"),
    "bind_mount": ({"mp5": "/srv/media,mp=/media"}, "bind_mount"),
    "device_mount": ({"mp5": "/dev/sdb1,mp=/disk"}, "device_mount"),
    "unknown": ({"newthing": CANARY}, "raw_lxc")}
# every write route on a container, with a body that a managed 312 accepts; the later steps add theirs
WRITES = [
    ("POST", "/node1/312/power", {"action": "shutdown"}), ("POST", "/node1/312/power", {"action": "start"}),
    ("POST", "/node1/312/power", {"action": "reboot"}), ("POST", "/node1/312/power", {"action": "stop", "confirm": "ci1"}),
    ("POST", "/node1/312/snapshots", {"name": "ok"}), ("POST", "/node1/312/snapshots/clean/rollback", {"confirm": "ci1"}),
    ("DELETE", "/node1/312/snapshots/clean", None), ("POST", "/node1/312/backup", {"storage": "backup-a"}),
    ("DELETE", "/node1/312", {"purge": True, "destroy_unreferenced_disks": True, "confirm": "ci1"}),
    ("POST", "/node1/312/migrate", {"target": "node2", "restart": True}),
    ("POST", "/node1/312/clone", {"newid": 990, "hostname": "ci2", "full": True, "snapname": "clean"}), ("POST", "/node1/312/console", None),
]


def leaks(client, upstream, audit_dir, access_lines, caplog, *answers):
    """Where the canary went: an answer, the audit log, a job, the cache or a log."""
    app = client.app.state.clusters[client.app.state.default_cluster].app
    places = {"answer": "".join(a.text for a in answers), "audit": audit_text(audit_dir), "cache": repr(app.state.cache._entries),
              "jobs": repr(app.state.prov.jobs.jobs) if hasattr(app.state.prov, "jobs") else "", "access": "".join(access_lines),
              "log": caplog.text, "audit route": client.get("/api/v1/audit").text, "activity": client.get("/api/v1/activity").text}
    return [k for k, v in places.items() if CANARY in v]


@pytest.mark.parametrize("pending", [False, True], ids=["running", "pending"])
@pytest.mark.parametrize("what", FORBIDDEN)
def test_no_write_route_touches_a_container_that_is_not_managed(admin, upstream, audit_dir, access_lines, caplog, what, pending):
    caplog.set_level("DEBUG")
    options, code = FORBIDDEN[what]
    ct = upstream.cluster.set_container(312, **({} if pending else options))
    ct["pending"] = {"set": {k: v for k, v in options.items() if v is not None}, "delete": [k for k, v in options.items() if v is None]} if pending else {}
    answers = [admin.request(m, CTS + p, json=b, headers=H) for m, p, b in WRITES]
    for r in answers:
        body = refused(r, 409, "not_managed")
        assert [(b["code"], b["pending"]) for b in body["blocks"]] == [(code, pending)] and body["blocks"][0]["text"] in body["detail"]
    assert upstream.ops_calls() == [] and leaks(admin, upstream, audit_dir, access_lines, caplog, *answers) == []
    lines = audit_lines(audit_dir)
    assert [x["phase"] for x in lines] == ["attempt", "result"] * len(WRITES)
    assert all(x["result"]["status"] == 409 for x in lines[1::2])


@pytest.mark.parametrize("what", FORBIDDEN)
def test_a_snapshot_brings_nothing_forbidden_back(admin, upstream, audit_dir, access_lines, caplog, what):
    caplog.set_level("DEBUG")
    options, code = FORBIDDEN[what]
    ct = upstream.cluster.containers[312]
    ct["snapshot_configs"] = {"clean": {k: v for k, v in {**ct["config"], **options}.items() if v is not None}}
    r = admin.post(f"{CTS}/node1/312/snapshots/clean/rollback", json={"confirm": "ci1"}, headers=H)
    body = refused(r, 409, "not_managed")
    assert [b["code"] for b in body["blocks"]] == [code] and "snapshot clean" in body["detail"]
    assert upstream.ops_calls() == [] and leaks(admin, upstream, audit_dir, access_lines, caplog, r) == []
    # the other snapshot is fine
    assert admin.post(f"{CTS}/node1/312/snapshots/before-upgrade/rollback", json={"confirm": "ci1", "restart": True}, headers=H).status_code == 202


# ---- the gate, the audit log, Proxmox's refusals ----

def test_every_write_needs_the_intent_header_the_origin_and_an_admin(make, upstream):
    admin, viewer = make(role="admin"), make(role="viewer")
    for m, p, b in WRITES:
        assert admin.request(m, CTS + p, json=b).status_code == 403
        assert admin.request(m, CTS + p, json=b, headers={**H, "Origin": "https://evil.example"}).status_code == 403
        refused(viewer.request(m, CTS + p, json={"nonsense": 1}, headers=H), 403, "forbidden")  # before the body is looked at
    refused(make(role="admin", writes=False).post(f"{CTS}/node1/313/power", json={"action": "start"}, headers=H), 503, "writes_not_configured")
    assert upstream.ops_calls() == []


def test_the_attempt_is_written_before_the_call_and_a_failed_audit_write_stops_it(admin, upstream, audit_dir):
    seen = []
    upstream.hook = lambda req: seen.append(audit_lines(audit_dir)[-1]["phase"]) if req.method != "GET" else None
    assert admin.post(f"{CTS}/node1/313/power", json={"action": "start"}, headers=H).status_code == 202
    assert seen == ["attempt"]
    for p in audit_dir.iterdir():
        p.unlink()
        p.mkdir()  # the log cannot be opened
    n = len(upstream.writes)
    for m, p, b in WRITES:
        refused(admin.request(m, CTS + p, json=b, headers=H), 500, "audit_failed")
    assert len(upstream.writes) == n


def test_proxmoxs_refusal_keeps_its_sentence_and_loses_the_echo_of_a_value(admin, upstream, audit_dir):
    answers = iter([(500, {"data": None, "message": "CT 313 already running\n"}),
                    (400, {"data": None, "message": "Parameter verification failed.\n", "errors": {"timeout": f"value {CANARY} is wrong"}})])
    upstream.override = lambda path, params: next(answers) if path.endswith("/status/start") else None
    r = [admin.post(f"{CTS}/node1/313/power", json={"action": "start"}, headers=H) for _ in range(2)]
    assert [x.status_code for x in r] == [502, 502] and r[0].json()["detail"] == "CT 313 already running"
    assert r[1].json()["errors"] == {"timeout": "Proxmox refused this value"} and CANARY not in r[1].text + audit_text(audit_dir)


# ---- the VM routes stay as they are ----

def test_vm_routes_still_refuse_containers(admin, upstream):
    for m, p, b in WRITES:
        if "/snapshots/" in p or m == "POST" or p.endswith("/312"):
            assert admin.request(m, "/api/v1/vms" + p, json=b, headers=H).status_code == (404 if p.endswith("/clone") else 400)  # no such VM route
    assert upstream.ops_calls() == []


def test_restart_must_be_exactly_true(admin, upstream):
    for value in ("true", 1, None, False):
        r = admin.post(f"{CTS}/node1/312/snapshots/clean/rollback", json={"confirm": "ci1", "restart": value}, headers=H)
        assert r.status_code in (400, 409)
        assert admin.post(f"{HA}/resources/ct:311/relocate", json={"node": "node2", "restart": value}, headers=H).status_code in (400, 409)
    assert sent(upstream) == []
