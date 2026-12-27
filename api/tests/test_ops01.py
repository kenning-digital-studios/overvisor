# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPS-01 routes: every Proxmox call checked against apidoc, the order of checks (CSRF/admin before the body), HA
validation, the maintenance flow, node power guard rails, storage content, download-url validation and restore guard
rails. Proxmox is tests/pvemock.py (Ops01Cluster)."""
import json

import pytest

from app.nodes import only_member
from tests import apidoc
from tests.conftest import OPS_SECRET, OPS_TOKEN_ID, ORIGIN, WRITE_HEADERS

H = WRITE_HEADERS


@pytest.fixture
def admin(make):
    return make(role="admin")


# BAL-01 re-review N1: a change to an HA resource needs the digest of the config it was made from
HA_DIGEST = "abc123"  # what tests/pvemock.py gives every HA resource

def audit_lines(audit_dir):
    out = []
    for p in sorted(audit_dir.iterdir()):
        out += [json.loads(x) for x in p.read_text().splitlines()]
    return out


def sent(upstream):
    """Every request with the ops token that is not a GET."""
    return [c for c in upstream.ops_calls() if c[0] != "GET"]


def instance_of(path, params):
    if path.startswith("/cluster/ha/rules"):
        return params.get("type")
    if path.startswith("/cluster/ha/resources/") and path.endswith(("/migrate", "/relocate")):
        return "vm"
    return None


# ---- every write route: the exact Proxmox call, valid per apidoc ----

CASES = [
    ("PUT", "/api/v1/nodes/node5/maintenance", {"enable": True}, 200, ("PUT", "/nodes/node5/maintenance", {"maintenance-mode": "enable"})),
    ("PUT", "/api/v1/nodes/node5/maintenance", {"enable": False}, 200, ("PUT", "/nodes/node5/maintenance", {"maintenance-mode": "disable"})),
    ("POST", "/api/v1/cluster/ha/resources", {"sid": "vm:290", "state": "started", "max_restart": 2, "max_relocate": 1,
                                              "failback": False, "auto_rebalance": True, "comment": "render1"}, 200,
     ("POST", "/cluster/ha/resources", {"sid": "vm:290", "state": "started", "max_restart": "2", "max_relocate": "1",
                                        "failback": "0", "auto-rebalance": "1", "comment": "render1"})),
    ("PUT", "/api/v1/cluster/ha/resources/vm:214", {"state": "stopped", "max_restart": 3, "comment": "", "confirm": "crm1", "digest": HA_DIGEST}, 200,
     ("PUT", "/cluster/ha/resources/vm:214", {"state": "stopped", "max_restart": "3", "delete": "comment", "digest": HA_DIGEST})),
    ("PUT", "/api/v1/cluster/ha/resources/vm:214", {"state": "ignored", "digest": HA_DIGEST}, 200, ("PUT", "/cluster/ha/resources/vm:214", {"state": "ignored", "digest": HA_DIGEST})),
    ("PUT", "/api/v1/cluster/ha/resources/vm:214", {"state": "disabled", "confirm": "crm1", "digest": HA_DIGEST}, 200, ("PUT", "/cluster/ha/resources/vm:214", {"state": "disabled", "digest": HA_DIGEST})),
    ("DELETE", "/api/v1/cluster/ha/resources/vm:214", {"purge": True}, 200, ("DELETE", "/cluster/ha/resources/vm:214", {"purge": "1"})),
    ("POST", "/api/v1/cluster/ha/resources/vm:214/migrate", {"node": "node5", "with_conntrack_state": True}, 200,
     ("POST", "/cluster/ha/resources/vm:214/migrate", {"node": "node5", "with-conntrack-state": "1"})),
    ("POST", "/api/v1/cluster/ha/resources/vm:214/relocate", {"node": "node2"}, 200,
     ("POST", "/cluster/ha/resources/vm:214/relocate", {"node": "node2"})),
    ("POST", "/api/v1/cluster/ha/rules", {"rule": "portal-on-fast", "type": "node-affinity", "resources": ["vm:214"],
                                          "nodes": [{"node": "node2", "priority": 2}, {"node": "node4"}], "strict": False,
                                          "comment": "prefer node2"}, 200,
     ("POST", "/cluster/ha/rules", {"rule": "portal-on-fast", "type": "node-affinity", "resources": "vm:214",
                                    "nodes": "node2:2,node4", "strict": "0", "comment": "prefer node2"})),
    ("POST", "/api/v1/cluster/ha/rules", {"rule": "dcs-apart", "type": "resource-affinity", "resources": ["vm:210", "vm:291"],
                                          "affinity": "negative"}, 200,
     ("POST", "/cluster/ha/rules", {"rule": "dcs-apart", "type": "resource-affinity", "resources": "vm:210,vm:291",
                                    "affinity": "negative"})),
    ("PUT", "/api/v1/cluster/ha/rules/web-apart", {"type": "resource-affinity", "disable": True, "comment": "",
                                                               "digest": "f6f66b13062e2593450972ec722ad7f800a55a56"}, 200,
     ("PUT", "/cluster/ha/rules/web-apart", {"type": "resource-affinity", "disable": "1", "delete": "comment",
                                                        "digest": "f6f66b13062e2593450972ec722ad7f800a55a56"})),
    ("DELETE", "/api/v1/cluster/ha/rules/queue-apart", None, 200, ("DELETE", "/cluster/ha/rules/queue-apart", {})),
    ("POST", "/api/v1/cluster/ha/arm", {}, 200, ("POST", "/cluster/ha/status/arm-ha", {})),
    ("POST", "/api/v1/cluster/ha/disarm", {"resource_mode": "freeze", "confirm": "acme-lab"}, 200,
     ("POST", "/cluster/ha/status/disarm-ha", {"resource-mode": "freeze"})),
    ("POST", "/api/v1/cluster/ha/disarm", {"resource_mode": "ignore", "confirm": "acme-lab"}, 200,
     ("POST", "/cluster/ha/status/disarm-ha", {"resource-mode": "ignore"})),
    ("POST", "/api/v1/nodes/node2/storage/local/download-url",
     {"url": "https://releases.ubuntu.com/26.04/ubuntu-26.04-desktop-amd64.iso", "filename": "ubuntu-26.04-desktop-amd64.iso",
      "content": "iso", "checksum": "A" * 64, "checksum_algorithm": "sha256"}, 202,
     ("POST", "/nodes/node2/storage/local/download-url", {"url": "https://releases.ubuntu.com/26.04/ubuntu-26.04-desktop-amd64.iso",
                                                         "filename": "ubuntu-26.04-desktop-amd64.iso", "content": "iso",
                                                         "checksum": "a" * 64, "checksum-algorithm": "sha256"})),
    ("DELETE", "/api/v1/nodes/node2/storage/local/content", {"volume": "local:iso/virtio-win-0.1.285.iso",
                                                            "confirm": "virtio-win-0.1.285.iso"}, 202,
     ("DELETE", "/nodes/node2/storage/local/content/local:iso/virtio-win-0.1.285.iso", {})),
    ("POST", "/api/v1/vms/node2/restore", {"archive": "backup-a:backup/vm/218/2026-10-04T18:00:00Z", "vmid": 9109,
                                          "storage": "san-vm", "start": True}, 202,
     ("POST", "/nodes/node2/qemu", {"vmid": "9109", "archive": "backup-a:backup/vm/218/2026-10-04T18:00:00Z",
                                   "storage": "san-vm", "unique": "1", "start": "1"})),
]


def _fix_archive(case):
    """The restore case names a backup that exists in the synthetic data (its timestamp comes from the data)."""
    from tests.pvemock import SYN
    vol = next(r["volid"] for r in SYN["content"]["backup-a"] if r.get("vmid") == 218)
    m, p, b, st, (em, ep, eb) = case
    if p.endswith("/restore"):
        b = {**b, "archive": vol}
        eb = {**eb, "archive": vol}
    return m, p, b, st, (em, ep, eb)


CASES = [_fix_archive(c) for c in CASES]


@pytest.mark.parametrize("method,path,body,status,expect", CASES, ids=[f"{c[0]} {c[1]} {json.dumps(c[2])[:30]}" for c in CASES])
def test_each_ops01_write_sends_exactly_its_proxmox_call_and_apidoc_accepts_it(admin, upstream, method, path, body, status, expect):
    r = admin.request(method, path, json=body, headers=H)
    assert r.status_code == status, r.text
    calls = sent(upstream)
    assert calls == [expect]
    m, p, params = calls[0]
    if "/content/" in p:  # the volume ID goes out percent-encoded, as one path segment
        assert upstream.writes[-1].url.raw_path.endswith(b"/content/local%3Aiso%2Fvirtio-win-0.1.285.iso")
        p = "/nodes/node2/storage/local/content/x"
    assert apidoc.check_call(m, p, params, instance_of(p, params)) == []
    assert {w.headers["authorization"] for w in upstream.writes} == {f"PVEAPIToken={OPS_TOKEN_ID}={OPS_SECRET}"}


def test_the_privileges_the_routes_rely_on_match_apidoc():
    """docs/PVE-PRIVILEGES.md's OPS-01 table, re-read from apidoc: the token holds each of these on that path."""
    idx = apidoc.index()
    perm = lambda p, m: idx[p]["info"][m]["permissions"]  # noqa: E731
    assert perm("/nodes/{node}/qemu/{vmid}/vncproxy", "POST")["check"] == ["perm", "/vms/{vmid}", ["VM.Console"]]
    assert perm("/nodes/{node}/maintenance", "PUT")["check"] == ["perm", "/", ["Sys.Modify"]]
    assert perm("/nodes/{node}/status", "POST")["check"] == ["perm", "/nodes/{node}", ["Sys.PowerMgmt"]]
    for p, m in [("/cluster/ha/resources", "POST"), ("/cluster/ha/resources/{sid}", "PUT"), ("/cluster/ha/resources/{sid}", "DELETE"),
                 ("/cluster/ha/resources/{sid}/migrate", "POST"), ("/cluster/ha/resources/{sid}/relocate", "POST"),
                 ("/cluster/ha/rules", "POST"), ("/cluster/ha/rules/{rule}", "PUT"), ("/cluster/ha/rules/{rule}", "DELETE"),
                 ("/cluster/ha/status/arm-ha", "POST"), ("/cluster/ha/status/disarm-ha", "POST")]:
        assert perm(p, m)["check"] == ["perm", "/", ["Sys.Console"]], p
    assert perm("/nodes/{node}/storage/{storage}/upload", "POST")["check"] == ["perm", "/storage/{storage}", ["Datastore.AllocateTemplate"]]


def test_ha_enums_and_ranges_are_apidocs():
    from app.ha import HA_STATES
    props, _ = apidoc.properties("/cluster/ha/resources", "POST")
    assert set(HA_STATES) <= set(props["state"]["enum"]) and set(props["state"]["enum"]) - set(HA_STATES) == {"enabled"}
    assert props["max_restart"]["minimum"] == 0 and props["max_relocate"]["minimum"] == 0
    dis, _ = apidoc.properties("/cluster/ha/status/disarm-ha", "POST")
    assert dis["resource-mode"]["enum"] == ["freeze", "ignore"]
    nr, req = apidoc.properties("/cluster/ha/rules", "POST", "node-affinity")
    assert {"rule", "resources", "nodes"} <= req and nr["affinity"]["enum"] == ["positive", "negative"]
    rr, req = apidoc.properties("/cluster/ha/rules", "POST", "resource-affinity")
    assert {"rule", "resources", "affinity"} <= req and "nodes" not in rr and "strict" not in rr


# ---- HA validation (400 before anything is sent) ----

BAD_HA = [
    ("POST", "/api/v1/cluster/ha/resources", {"sid": "ct:214"}),  # a VM
    ("POST", "/api/v1/cluster/ha/resources", {"sid": "218"}),
    ("POST", "/api/v1/cluster/ha/resources", {"sid": "vm:218\n"}),
    ("POST", "/api/v1/cluster/ha/resources", {"sid": "vm:218", "state": "enabled"}),
    ("POST", "/api/v1/cluster/ha/resources", {"sid": "vm:218", "max_restart": -1}),
    ("POST", "/api/v1/cluster/ha/resources", {"sid": "vm:218", "max_relocate": "1"}),
    ("POST", "/api/v1/cluster/ha/resources", {"sid": "vm:218", "comment": "two\nlines"}),
    ("POST", "/api/v1/cluster/ha/resources", {"sid": "vm:218", "group": "old"}),
    ("PUT", "/api/v1/cluster/ha/resources/vm:214", {}),
    ("PUT", "/api/v1/cluster/ha/resources/vm:214", {"digest": "zz", "state": "started"}),
    ("PUT", "/api/v1/cluster/ha/resources/vm%3A214%0A", {"state": "started"}),
    ("POST", "/api/v1/cluster/ha/resources/vm:214/migrate", {"node": "node5\n"}),
    ("POST", "/api/v1/cluster/ha/resources/vm:214/migrate", {"node": "node9"}),
    ("POST", "/api/v1/cluster/ha/resources/vm:214/relocate", {"node": "node5", "with_conntrack_state": True}),
    ("POST", "/api/v1/cluster/ha/rules", {"rule": "r1", "type": "node-affinity", "resources": ["vm:214"]}),
    ("POST", "/api/v1/cluster/ha/rules", {"rule": "r1", "type": "resource-affinity", "resources": ["vm:214", "vm:245"]}),
    ("POST", "/api/v1/cluster/ha/rules", {"rule": "r1", "type": "resource-affinity", "resources": ["vm:214"], "affinity": "negative"}),
    ("POST", "/api/v1/cluster/ha/rules", {"rule": "r1", "type": "resource-affinity", "resources": ["vm:214", "vm:245"],
                                          "affinity": "negative", "strict": True}),
    ("POST", "/api/v1/cluster/ha/rules", {"rule": "1bad", "type": "node-affinity", "resources": ["vm:214"], "nodes": [{"node": "node2"}]}),
    ("POST", "/api/v1/cluster/ha/rules", {"rule": "r1", "type": "node-affinity", "resources": ["vm:214", "vm:214"], "nodes": [{"node": "node2"}]}),
    ("POST", "/api/v1/cluster/ha/rules", {"rule": "r1", "type": "node-affinity", "resources": ["vm:214"], "nodes": [{"node": "node2", "priority": 1001}]}),
    ("POST", "/api/v1/cluster/ha/rules", {"rule": "r1", "type": "node-affinity", "resources": ["vm:214"], "nodes": [{"node": "node7"}]}),
    ("POST", "/api/v1/cluster/ha/rules", {"rule": "r1", "type": "colocation", "resources": ["vm:214"]}),
    ("PUT", "/api/v1/cluster/ha/rules/web-apart", {"rule": "other", "type": "resource-affinity", "disable": True}),
    ("DELETE", "/api/v1/cluster/ha/rules/bad%0A", None),
    ("POST", "/api/v1/cluster/ha/disarm", {"resource_mode": "pause", "confirm": "acme-lab"}),
    ("POST", "/api/v1/cluster/ha/arm", {"force": True}),
]


@pytest.mark.parametrize("method,path,body", BAD_HA, ids=[f"{b[0]} {b[1][-30:]} {json.dumps(b[2])[:40]}" for b in BAD_HA])
def test_ha_validation_refuses_before_sending(admin, upstream, method, path, body):
    r = admin.request(method, path, json=body, headers=H)
    assert r.status_code == 400, r.text
    assert sent(upstream) == []


def test_ha_guard_rails(admin, upstream):
    assert admin.post("/api/v1/cluster/ha/resources", json={"sid": "vm:214"}, headers=H).json()["error"] == "exists"
    r = admin.post("/api/v1/cluster/ha/resources", json={"sid": "vm:901"}, headers=H)
    assert r.status_code == 400 and "template" in r.json()["detail"]
    assert admin.post("/api/v1/cluster/ha/resources", json={"sid": "vm:4242"}, headers=H).status_code == 404
    assert admin.put("/api/v1/cluster/ha/resources/vm:290", json={"state": "stopped"}, headers=H).status_code == 404
    r = admin.post("/api/v1/cluster/ha/resources/vm:214/migrate", json={"node": "node4"}, headers=H)
    assert r.status_code == 400 and "already runs on node4" in r.json()["detail"]
    r = admin.put("/api/v1/cluster/ha/rules/web-apart", json={"type": "node-affinity", "disable": True}, headers=H)
    assert r.status_code == 400 and "type cannot change" in r.json()["detail"]
    assert admin.delete("/api/v1/cluster/ha/rules/no-such-rule", headers=H).status_code == 404
    r = admin.post("/api/v1/cluster/ha/disarm", json={"resource_mode": "freeze", "confirm": "Acme-Lab"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "confirm_mismatch")
    assert "acme-lab" in r.json()["detail"]
    assert sent(upstream) == []


def test_ha_migrate_blocked_by_rules_is_409_with_the_blockers(admin, upstream):
    upstream.override = lambda path, params: (200, {"data": {"sid": "vm:251", "requested-node": "node5", "blocking-resources": [
        {"sid": "vm:252", "cause": "resource-affinity"}]}}) if path.endswith("/migrate") else None
    r = admin.post("/api/v1/cluster/ha/resources/vm:251/migrate", json={"node": "node5"}, headers=H)
    assert r.status_code == 409 and r.json()["blocking"] == [{"sid": "vm:252", "cause": "resource-affinity"}]


@pytest.mark.parametrize("method,path,body", [c[:3] for c in CASES])
def test_viewer_and_missing_intent_are_refused_before_the_body_is_validated(make, upstream, method, path, body):
    """A body with wrong fields gets 403, not 400: the gate runs first. (Malformed JSON is the exception, as in
    ACT-01: FastAPI decodes JSON before it resolves dependencies, so `{not json` is a 400 for anyone. It reveals
    nothing and reaches no route code.)"""
    viewer = make(role="viewer")
    r = viewer.request(method, path, json={"bogus": 1}, headers=H)
    assert (r.status_code, r.json()["error"]) == (403, "forbidden")
    admin = make(role="admin")
    r = admin.request(method, path, json={"bogus": 1}, headers={"Origin": ORIGIN})
    assert (r.status_code, r.json()["error"]) == (403, "csrf")
    r = admin.request(method, path, json=body, headers={**H, "Origin": "https://evil.example"})
    assert (r.status_code, r.json()["error"]) == (403, "csrf")
    assert sent(upstream) == []


def test_writes_not_configured_is_503(make, upstream):
    c = make(role="admin", writes=False)
    r = c.put("/api/v1/nodes/node5/maintenance", json={"enable": True}, headers=H)
    assert (r.status_code, r.json()["error"]) == (503, "writes_not_configured")


def test_every_ops01_write_is_audited_before_and_after(admin, upstream, audit_dir):
    admin.put("/api/v1/cluster/ha/resources/vm:214", json={"state": "stopped", "confirm": "crm1", "digest": HA_DIGEST}, headers=H)
    lines = audit_lines(audit_dir)
    assert [x["phase"] for x in lines] == ["attempt", "result"]
    assert lines[0]["route"] == "/api/v1/cluster/ha/resources/{sid}" and lines[0]["target"] == {"sid": "vm:214", "vmid": 214}
    assert lines[1]["result"] == {"status": 200}


def test_an_audit_failure_means_no_proxmox_call(admin, upstream, audit_dir):
    audit_dir.chmod(0o500)
    try:
        r = admin.post("/api/v1/cluster/ha/arm", json={}, headers=H)
    finally:
        audit_dir.chmod(0o700)
    assert (r.status_code, r.json()["error"]) == (500, "audit_failed")
    assert sent(upstream) == []


# ---- nodes: reads, maintenance flow, power guard rails ----

def test_node_detail_has_every_part_and_no_secret(make, upstream):
    c = make(role="viewer")
    d = c.get("/api/v1/nodes/node4/detail").json()["data"]
    assert d["status"]["pveversion"].startswith("pve-manager/") and "flags" not in d["status"]["cpuinfo"]
    assert d["disks"][0]["health"] == "PASSED" and d["disks"][0]["wearout"] == 61
    assert d["updates"]["count"] == 2 and d["updates"]["packages"][0]["Package"] == "pve-manager"
    assert d["subscription"]["status"] == "notfound" and "key" not in d["subscription"] and "serverid" not in d["subscription"]
    assert len(d["repositories"]["entries"]) == 7 and "standard" not in d["repositories"]  # UI-05
    assert any(n["iface"] == "vmbr0" for n in d["network"]) or d["network"]
    assert all(c.method == "GET" for c in upstream.calls) and upstream.writes == []
    assert c.get("/api/v1/nodes/node9/detail").status_code == 400
    assert c.get("/api/v1/nodes/node4/rrd?timeframe=year").status_code == 400
    assert isinstance(c.get("/api/v1/nodes/node4/rrd?timeframe=hour").json()["data"], list)


def test_maintenance_flow_plan_enable_follow_until_empty_disable(admin, upstream):
    """node5's HA guests: the plan lists the nodes each may move to, respecting the rules (erp1 may go to node3 and node4 only; web2
    must not join web1 on node1), and predicts no target (UI-04); enabling sends the PUT; the CRM then moves them
    (simulated) and the follow-up shows the node emptying; disabling clears it."""
    cl = upstream.cluster
    plan = admin.get("/api/v1/nodes/node5/maintenance").json()["data"]
    assert plan["maintenance"] is False and plan["candidates"] == ["node1", "node2", "node3", "node4"]
    moves = {g["sid"]: g["on_maintenance"] for g in plan["guests"] if g["on_maintenance"]["kind"] == "moves"}
    assert set(moves) == {"vm:210", "vm:236", "vm:252", "vm:242", "vm:273"}
    assert moves["vm:210"]["targets"] == ["node3", "node4"]  # erp1-nodes
    assert moves["vm:252"]["targets"] == ["node2", "node3", "node4"]  # web1 (vm:251) runs on node1: negative resource-affinity
    assert all("target" not in m and "why" not in m for m in moves.values())
    assert [g for g in plan["guests"] if g["ha"] is None] == [] and plan["empty"] is False
    r = admin.put("/api/v1/nodes/node5/maintenance", json={"enable": True}, headers=H)
    assert r.status_code == 200 and sent(upstream) == [("PUT", "/nodes/node5/maintenance", {"maintenance-mode": "enable"})]
    follow = admin.get("/api/v1/nodes/node5/maintenance").json()["data"]
    assert follow["maintenance"] is True and len(follow["remaining"]) == 5
    # the CRM migrates them one by one
    for i, sid in enumerate(sorted(moves)):
        for e in cl.ha_status:
            if e.get("sid") == sid:
                e["node"] = moves[sid]["targets"][0]
        upstream.cluster.ha_status = cl.ha_status
        admin.app.state.cache.invalidate(lambda k: True)
        follow = admin.get("/api/v1/nodes/node5/maintenance").json()["data"]
        assert len(follow["remaining"]) == 4 - i
    assert follow["empty"] is True
    assert admin.put("/api/v1/nodes/node5/maintenance", json={"enable": False}, headers=H).status_code == 200
    admin.app.state.cache.invalidate(lambda k: True)
    assert admin.get("/api/v1/nodes/node5/maintenance").json()["data"]["maintenance"] is False


def test_maintenance_plan_lists_non_ha_guests_that_stay(admin, upstream):
    plan = admin.get("/api/v1/nodes/node1/maintenance").json()["data"]
    assert {g["vmid"] for g in plan["guests"] if g["ha"] is None} == {290, 291, 312, 313, 314, 315}
    # LXC-01: the containers on node1: 312 and 315 run, 313 is stopped, 314 is a template
    assert {g["vmid"]: g["on_maintenance"]["kind"] for g in plan["guests"] if g["ha"] is None} == {
        290: "stays_running", 291: "stays_running", 312: "stays_running", 315: "stays_running", 313: "stays_stopped", 314: "template"}


def test_maintenance_refused_when_no_node_could_take_the_guests(admin, upstream):
    for e in upstream.cluster.status:
        if e.get("type") == "node" and e["name"] != "node5":
            e["online"] = 0
    r = admin.put("/api/v1/nodes/node5/maintenance", json={"enable": True}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "no_target") and sent(upstream) == []


def test_node_power_guard_rails(admin, upstream):
    r = admin.post("/api/v1/nodes/node5/power", json={"command": "reboot", "confirm": "NODE3"}, headers=H)
    assert r.json()["error"] == "confirm_mismatch"
    r = admin.post("/api/v1/nodes/node5/power", json={"command": "reboot", "confirm": "node5"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "ha_guests_running") and "vm:210" in r.json()["sids"]
    assert sent(upstream) == []
    # maintenance requested is not enough (review L1): refused while HA guests are still there
    admin.put("/api/v1/nodes/node5/maintenance", json={"enable": True}, headers=H)
    r = admin.post("/api/v1/nodes/node5/power", json={"command": "reboot", "confirm": "node5"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "still_moving") and "vm:210" in r.json()["sids"]
    assert sent(upstream)[-1][1] == "/nodes/node5/maintenance"
    # once HA has moved them all, the reboot goes through
    for e in upstream.cluster.ha_status:
        if e.get("type") == "service" and e.get("node") == "node5":
            e["node"] = "node2"
    r = admin.post("/api/v1/nodes/node5/power", json={"command": "reboot", "confirm": "node5"}, headers=H)
    assert r.status_code == 200, r.text
    assert sent(upstream)[-1] == ("POST", "/nodes/node5/status", {"command": "reboot"})
    assert apidoc.check_call(*sent(upstream)[-1]) == []
    # ignore_ha is the explicit override
    r = admin.post("/api/v1/nodes/node4/power", json={"command": "shutdown", "confirm": "node4", "ignore_ha": True}, headers=H)
    assert r.status_code == 200


def test_node_power_refused_when_quorum_would_be_lost(admin, upstream):
    for e in upstream.cluster.status:
        if e.get("name") in ("node1", "node3"):
            e["online"] = 0
    r = admin.post("/api/v1/nodes/node2/power", json={"command": "reboot", "confirm": "node2", "ignore_ha": True}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "quorum") and "needs 3" in r.json()["detail"]
    r = admin.post("/api/v1/nodes/node1/power", json={"command": "reboot", "confirm": "node1", "ignore_ha": True}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "offline")
    assert sent(upstream) == []


# PWR-01: an only node. /cluster/status as Proxmox VE 9.3.1 answers it on a standalone node: one row, none of type cluster.
STANDALONE = [{"type": "node", "name": "node1", "id": "node/node1", "nodeid": 0, "online": 1, "local": 1, "level": "",
               "ip": "10.20.0.21", "cluster-id": "abcdefghijklmnopqrst"}]


# Its other two reads, in the real shapes: every row names the node itself. The HA rows are those of a node with one HA guest.
OWN_RESOURCES = [
    {"id": "node/node1", "type": "node", "node": "node1", "status": "online", "level": "", "maxcpu": 64},
    {"id": "qemu/290", "type": "qemu", "node": "node1", "vmid": 290, "name": "render1", "status": "running", "template": 0},
    {"id": "storage/node1/local", "type": "storage", "node": "node1", "storage": "local", "plugintype": "dir", "shared": 0},
    {"id": "network/node1/zone/localnetwork", "type": "network", "node": "node1", "network": "localnetwork", "status": "ok"}]
OWN_HA = [
    {"id": "quorum", "type": "quorum", "node": "node1", "quorate": 1, "status": "OK"},
    {"id": "master", "type": "master", "node": "node1", "status": "node1 (active, Mon Oct  5 07:59:57 2026)"},
    {"id": "fencing", "type": "fencing", "node": "node1", "armed-state": "armed"},
    {"id": "lrm:node1", "type": "lrm", "node": "node1", "status": "node1 (active, Mon Oct  5 08:00:02 2026)"},
    {"id": "service:vm:290", "type": "service", "sid": "vm:290", "node": "node1", "state": "started",
     "crm_state": "started", "request_state": "started"}]
# One row of another node in either read: the node that answers like a standalone one is a member of a larger cluster.
OTHER_RESOURCES = [
    {"id": "node/node2", "type": "node", "node": "node2", "status": "unknown"},
    {"id": "qemu/214", "type": "qemu", "node": "node2", "vmid": 214, "name": "crm1", "status": "unknown"},
    {"id": "storage/node2/local", "type": "storage", "node": "node2", "storage": "local", "status": "unknown"}]
OTHER_HA = [
    {"id": "service:vm:214", "type": "service", "sid": "vm:214", "node": "node2", "state": "started",
     "crm_state": "started", "request_state": "started"},
    {"id": "lrm:node2", "type": "lrm", "node": "node2", "status": "node2 (old timestamp - dead?)"}]


def test_only_member():
    def cluster(**kw):
        return [{"type": "cluster", "id": "cluster", "name": "acme-lab", "quorate": 1, "version": 1, **kw}]
    node2 = {**STANDALONE[0], "name": "node2", "id": "node/node2"}
    assert only_member(STANDALONE, "node1", OWN_RESOURCES, OWN_HA) is True
    assert only_member(cluster(nodes=1) + STANDALONE, "node1", OWN_RESOURCES, OWN_HA) is True
    assert only_member(STANDALONE, "node2", OWN_RESOURCES, OWN_HA) is False
    assert only_member(STANDALONE + [node2], "node1", OWN_RESOURCES, OWN_HA) is False
    assert only_member(cluster(nodes=3) + STANDALONE, "node1", OWN_RESOURCES, OWN_HA) is False
    assert only_member(cluster() + STANDALONE, "node1", OWN_RESOURCES, OWN_HA) is False
    for nodes in ("1", 1.0, True, None):  # not an integer
        assert only_member(cluster(nodes=nodes) + STANDALONE, "node1", OWN_RESOURCES, OWN_HA) is False, nodes
    assert only_member([], "node1", OWN_RESOURCES, OWN_HA) is False


@pytest.mark.parametrize("row", OTHER_RESOURCES, ids=lambda r: r["type"])
def test_a_resource_of_another_node_is_not_an_only_member(row):
    assert only_member(STANDALONE, "node1", [*OWN_RESOURCES, row], OWN_HA) is False
    assert only_member(STANDALONE, "node1", [row], []) is False


@pytest.mark.parametrize("row", OTHER_HA, ids=lambda r: r["type"])
def test_an_ha_row_of_another_node_is_not_an_only_member(row):
    assert only_member(STANDALONE, "node1", OWN_RESOURCES, [*OWN_HA, row]) is False
    assert only_member(STANDALONE, "node1", [], [row]) is False


def test_rows_without_a_node_and_rows_of_the_node_itself_change_nothing():
    unset = [{"id": "/pool/lab", "type": "pool", "pool": "lab"}, {"id": "x", "node": None}, {"id": "y", "node": ""}]
    assert only_member(STANDALONE, "node1", [], []) is True
    assert only_member(STANDALONE, "node1", unset, []) is True
    assert only_member(STANDALONE, "node1", [], unset) is True
    for row in OWN_RESOURCES:
        assert only_member(STANDALONE, "node1", [row], []) is True, row["id"]
    for row in OWN_HA:
        assert only_member(STANDALONE, "node1", [], [row]) is True, row["id"]
    assert only_member(STANDALONE, "node1", OWN_RESOURCES + unset, OWN_HA + unset) is True


@pytest.fixture
def one_node(upstream):
    """node1 alone, with its two guests that HA does not manage. HA status: the quorum and fencing rows only."""
    c = upstream.cluster
    c.status = [dict(e) for e in STANDALONE]
    c.resources = [r for r in c.resources if r.get("node") == "node1" and f"vm:{r.get('vmid')}" not in
                   {e["sid"] for e in c.services()}]
    c.ha_status = [{"id": "quorum", "type": "quorum", "node": "node1", "quorate": 1, "status": "OK"},
                   {"id": "fencing", "type": "fencing", "node": "node1", "armed-state": "standby"}]
    c.ha_resources, c.ha_rules = [], []
    upstream.override = lambda path, params: (200, {"data": c.resources}) if path == "/cluster/resources" else None
    return upstream


@pytest.mark.parametrize("command", ["reboot", "shutdown"])
def test_only_node_power_is_sent_after_the_audit_attempt(admin, one_node, audit_dir, command):
    before = []

    def hook(request):
        if request.method == "POST":
            before.extend(audit_lines(audit_dir))
    one_node.hook = hook
    r = admin.post("/api/v1/nodes/node1/power", json={"command": command, "confirm": "node1"}, headers=H)
    assert r.status_code == 200, r.text
    assert sent(one_node) == [("POST", "/nodes/node1/status", {"command": command})]
    assert apidoc.check_call(*sent(one_node)[0]) == []
    assert [(x["phase"], x["route"], x["target"]) for x in before] == [("attempt", "/api/v1/nodes/{node}/power", {"node": "node1"})]
    assert [x["phase"] for x in audit_lines(audit_dir)] == ["attempt", "result"]


def test_only_node_power_still_needs_the_name_and_an_online_node(admin, one_node):
    r = admin.post("/api/v1/nodes/node1/power", json={"command": "reboot", "confirm": "node2"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "confirm_mismatch")
    one_node.cluster.status[0]["online"] = 0
    r = admin.post("/api/v1/nodes/node1/power", json={"command": "reboot", "confirm": "node1"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "offline")
    assert sent(one_node) == []


def test_only_node_power_with_a_started_ha_guest(admin, one_node):
    one_node.cluster.ha_status.append({"id": "service:vm:290", "type": "service", "sid": "vm:290", "node": "node1",
                                       "state": "started", "crm_state": "started", "request_state": "started"})
    r = admin.post("/api/v1/nodes/node1/power", json={"command": "reboot", "confirm": "node1"}, headers=H)
    assert r.status_code == 200, r.text
    assert sent(one_node) == [("POST", "/nodes/node1/status", {"command": "reboot"})]


def test_maintenance_plan_says_only_node(admin, one_node):
    assert admin.get("/api/v1/nodes/node1/maintenance").json()["data"]["only_node"] is True


@pytest.mark.parametrize("read,row", [("resources", r) for r in OTHER_RESOURCES] + [("ha_status", r) for r in OTHER_HA],
                         ids=lambda x: x if isinstance(x, str) else x["type"])
def test_one_row_of_another_node_keeps_the_refusal_and_the_plan_says_so(admin, one_node, read, row):
    getattr(one_node.cluster, read).append(row)
    assert admin.get("/api/v1/nodes/node1/maintenance").json()["data"]["only_node"] is False
    r = admin.post("/api/v1/nodes/node1/power", json={"command": "reboot", "confirm": "node1", "ignore_ha": True}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "quorum")
    assert r.json()["detail"] == "Without node1 only 0 node(s) stay online and the cluster needs 1 for quorum: refused"
    assert sent(one_node) == []


def test_a_standalone_node_with_all_its_own_rows_is_sent(admin, one_node):
    one_node.cluster.resources[:], one_node.cluster.ha_status[:] = OWN_RESOURCES, OWN_HA
    assert admin.get("/api/v1/nodes/node1/maintenance").json()["data"]["only_node"] is True
    r = admin.post("/api/v1/nodes/node1/power", json={"command": "reboot", "confirm": "node1"}, headers=H)
    assert r.status_code == 200, r.text
    assert sent(one_node) == [("POST", "/nodes/node1/status", {"command": "reboot"})]


def test_maintenance_plan_of_the_example_cluster_is_not_an_only_node(admin, upstream):
    assert admin.get("/api/v1/nodes/node1/maintenance").json()["data"]["only_node"] is False


def test_two_node_cluster_with_the_other_node_offline_is_still_refused(admin, upstream):
    rows = [{**e, "nodes": 2} if e["type"] == "cluster" else {**e, "online": int(e["name"] == "node1")}
            for e in upstream.cluster.status if e["type"] == "cluster" or e["name"] in ("node1", "node2")]
    upstream.cluster.status = rows
    r = admin.post("/api/v1/nodes/node1/power", json={"command": "reboot", "confirm": "node1", "ignore_ha": True}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "quorum") and sent(upstream) == []


def test_node_power_body_validation(admin, upstream):
    for body in ({"command": "halt", "confirm": "node2"}, {"command": "reboot", "confirm": "node2\n"},
                 {"command": "reboot", "confirm": "node2", "force": True}, {"command": "reboot", "ignore_ha": "yes"}):
        assert admin.post("/api/v1/nodes/node2/power", json=body, headers=H).status_code == 400
    assert admin.put("/api/v1/nodes/node2%0A/maintenance", json={"enable": True}, headers=H).status_code == 400
    assert sent(upstream) == []


# ---- storage content ----

def test_content_lists_and_shapes(make, upstream):
    c = make(role="viewer")
    isos = c.get("/api/v1/nodes/node2/storage/local/content?content=iso").json()["data"]
    assert {r["volid"] for r in isos} >= {"local:iso/virtio-win-0.1.285.iso"} and all(r["content"] == "iso" for r in isos)
    backups = c.get("/api/v1/nodes/node2/storage/backup-a/content?content=backup").json()["data"]
    assert backups[0]["verification"] in ("ok", "none") and isinstance(backups[0]["protected"], int)
    assert c.get("/api/v1/nodes/node2/storage/backup-a/content?content=iso").status_code == 400  # pbs holds no ISOs
    assert c.get("/api/v1/nodes/node2/storage/local/content?content=images").status_code == 400
    assert c.get("/api/v1/nodes/node2/storage/scratch/content?content=iso").status_code == 400  # node1 only
    assert c.get("/api/v1/nodes/node2/storage/local%0A/content").status_code == 400
    vb = c.get("/api/v1/vms/node2/218/backups").json()["data"]
    assert len(vb["backups"]) == 5 and {b["storage"] for b in vb["backups"]} == {"backup-a", "local"}
    assert all(b["volid"].endswith(("Z", ".vma.zst")) for b in vb["backups"])


def test_delete_content_needs_the_file_name_and_only_isos_and_templates(admin, upstream):
    base = "/api/v1/nodes/node2/storage/local/content"
    r = admin.request("DELETE", base, json={"volume": "local:iso/virtio-win-0.1.285.iso", "confirm": "virtio-win"}, headers=H)
    assert r.json()["error"] == "confirm_mismatch"
    for vol in ("local:backup/vzdump-qemu-218-2026_10_02-08_01_49.vma.zst", "backup-a:iso/x.iso", "local:iso/../etc.iso",
                "local:images/vm-218-disk-0.raw", "local:iso/x.iso\n"):
        assert admin.request("DELETE", base, json={"volume": vol, "confirm": "x"}, headers=H).status_code == 400, vol
    r = admin.request("DELETE", base, json={"volume": "local:iso/nope.iso", "confirm": "nope.iso"}, headers=H)
    assert r.status_code == 404
    assert sent(upstream) == []


DOWNLOAD_BAD = [
    {"url": "http://releases.ubuntu.com/x.iso"},
    {"url": "https://user:pw@releases.ubuntu.com/x.iso"},
    {"url": "https://10.20.0.22/x.iso"},
    {"url": "https://10.0.0.5/x.iso"},
    {"url": "https://127.0.0.1/x.iso"},
    {"url": "https://[::1]/x.iso"},
    {"url": "https://localhost/x.iso"},
    {"url": "https://db1/x.iso"},
    {"url": "https://nas.home.arpa/x.iso"},
    {"url": "https://printer.local/x.iso"},
    {"url": "https://releases.ubuntu.com/x .iso"},
    {"url": "https://releases.ubuntu.com/x.iso\n"},
    {"url": "https://releases.ubuntu.com:22/x.iso"},
    {"url": "file:///etc/shadow"},
    {"checksum": None, "checksum_algorithm": None},  # an ISO needs its checksum
    {"checksum": "a" * 63},
    {"checksum_algorithm": "crc32"},
    {"checksum_algorithm": "md5"},  # 64 digits is not an md5
    {"filename": "x.exe"},
    {"filename": "../x.iso"},
    {"filename": "x.iso\n"},
    {"content": "import"},
    {"verify_certificates": False},
    {"compression": "zstd"},
]


@pytest.mark.parametrize("change", DOWNLOAD_BAD, ids=[json.dumps(c)[:50] for c in DOWNLOAD_BAD])
def test_download_url_validation(admin, upstream, change):
    body = {"url": "https://releases.ubuntu.com/26.04/u.iso", "filename": "u.iso", "content": "iso",
            "checksum": "a" * 64, "checksum_algorithm": "sha256", **change}
    body = {k: v for k, v in body.items() if v is not None}
    r = admin.post("/api/v1/nodes/node2/storage/local/download-url", json=body, headers=H)
    assert r.status_code == 400, r.text
    assert sent(upstream) == []


def test_download_url_template_without_checksum_and_storage_checks(admin, upstream):
    body = {"url": "https://images.example.org/debian-13-standard_13.2-1_amd64.tar.zst",
            "filename": "debian-13-standard_13.2-1_amd64.tar.zst", "content": "vztmpl"}
    assert admin.post("/api/v1/nodes/node4/storage/local/download-url", json=body, headers=H).status_code == 202
    r = admin.post("/api/v1/nodes/node4/storage/san-vm/download-url", json=body, headers=H)
    assert r.status_code == 400 and "does not hold vztmpl" in r.json()["detail"]
    dup = {**body, "url": "https://images.example.org/x.tar.zst", "filename": "debian-13-standard_13.1-1_amd64.tar.zst"}
    assert admin.post("/api/v1/nodes/node4/storage/local/download-url", json=dup, headers=H).json()["error"] == "exists"


# ---- restore guard rails ----

def _backup(vmid=218, storage="backup-a"):
    from tests.pvemock import SYN
    return next(r["volid"] for r in SYN["content"][storage] if r.get("vmid") == vmid)


def test_restore_to_a_new_id_refuses_a_taken_id(admin, upstream):
    r = admin.post("/api/v1/vms/node2/restore", json={"archive": _backup(), "vmid": 214}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "exists") and "crm1" in r.json()["detail"]
    assert sent(upstream) == []


def test_restore_over_an_existing_vm_guard_rails(admin, upstream):
    url = "/api/v1/vms/node2/restore"
    over = {"archive": _backup(), "vmid": 218, "overwrite": True, "confirm": "shop1"}
    r = admin.post(url, json=over, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "running")  # shop1 runs
    upstream.cluster.resources = [dict(x, status="stopped") if x.get("vmid") == 218 else x for x in upstream.cluster.resources]
    r = admin.post(url, json={**over, "confirm": "Apps04"}, headers=H)
    assert r.json()["error"] == "confirm_mismatch"
    upstream.cluster.config_patch[218] = {"protection": 1}
    assert admin.post(url, json=over, headers=H).json()["error"] == "protected"
    upstream.cluster.config_patch[218] = {"protection": 0}
    r = admin.post(url, json=over, headers=H)
    assert r.status_code == 202, r.text
    assert sent(upstream) == [("POST", "/nodes/node2/qemu", {"vmid": "218", "archive": _backup(), "unique": "1", "start": "0",
                                                           "force": "1"})]
    assert apidoc.check_call(*sent(upstream)[0]) == []
    # over a VM on another node: moved; over a VM that does not exist: 404
    assert admin.post("/api/v1/vms/node4/restore", json=over, headers=H).json()["error"] == "moved"
    assert admin.post(url, json={**over, "vmid": 4242}, headers=H).status_code == 404


def test_restore_validation(admin, upstream):
    url = "/api/v1/vms/node2/restore"
    for archive in ("backup-a:backup/ct/101/2026-10-04T10:00:00Z", "local:backup/vzdump-lxc-101-2026_12_12-00_00_00.tar.zst"):
        r = admin.post(url, json={"archive": archive, "vmid": 9000}, headers=H)  # LXC-01: a container's has its own route
        assert (r.status_code, r.json()["error"]) == (409, "container_backup") and sent(upstream) == []
    for body in ({"archive": "local:iso/x.iso", "vmid": 9000},
                 {"archive": "backup-a:backup/vm/218/../../x", "vmid": 9000},
                 {"archive": _backup() + "\n", "vmid": 9000},
                 {"archive": _backup(), "vmid": 99},
                 {"archive": _backup(), "vmid": "9000"},
                 {"archive": _backup(), "vmid": 9000, "pool": "lab"},
                 {"archive": _backup(), "vmid": 9000, "storage": "-bad"}):
        assert admin.post(url, json=body, headers=H).status_code == 400, body
    r = admin.post(url, json={"archive": "backup-a:backup/vm/218/2020-01-01T00:00:00Z", "vmid": 9000}, headers=H)
    assert r.status_code == 404  # not in the storage's list
    r = admin.post(url, json={"archive": _backup(), "vmid": 9000, "storage": "local"}, headers=H)
    assert r.status_code == 400 and "does not hold images" in r.json()["detail"]
    assert sent(upstream) == []


# ---- review L3: an HA stop of a running VM needs its typed name; a stopped VM or another state does not ----

@pytest.mark.parametrize("state", ["stopped", "disabled"])
def test_ha_stop_of_a_running_vm_needs_its_name(admin, upstream, state):
    r = admin.put("/api/v1/cluster/ha/resources/vm:214", json={"state": state, "confirm": "PORTAL1", "digest": HA_DIGEST}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "confirm_mismatch") and sent(upstream) == []
    r = admin.put("/api/v1/cluster/ha/resources/vm:214", json={"state": state, "confirm": "crm1", "digest": HA_DIGEST}, headers=H)
    assert r.status_code == 200 and sent(upstream)[-1] == ("PUT", "/cluster/ha/resources/vm:214", {"state": state, "digest": HA_DIGEST})


def test_ha_add_stopped_needs_the_name_only_when_running(admin, upstream):
    # 290 (render1) and 291 (license1) run and are not HA-managed in the mock
    r = admin.post("/api/v1/cluster/ha/resources", json={"sid": "vm:290", "state": "stopped"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "confirm_mismatch") and sent(upstream) == []
    r = admin.post("/api/v1/cluster/ha/resources", json={"sid": "vm:290", "state": "started"}, headers=H)
    assert r.status_code == 200, r.text
    for g in upstream.cluster.resources:
        if g.get("vmid") == 291:
            g["status"] = "stopped"
    r = admin.post("/api/v1/cluster/ha/resources", json={"sid": "vm:291", "state": "stopped"}, headers=H)
    assert r.status_code == 200, r.text
    assert sent(upstream)[-1] == ("POST", "/cluster/ha/resources", {"sid": "vm:291", "state": "stopped"})
