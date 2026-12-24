# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01: the cluster registry, per-cluster routes and clients, alias routes, /clusters, audit and access-log
`cluster`, unreachable and duplicate clusters, read-only clusters, and that no token ever reaches another cluster."""
import json
from pathlib import Path

import certifi
import pytest
from fastapi.testclient import TestClient

from app.clusters import ClusterEntry, ConfigError, load_registry, parse_registry
from app.main import create_app
from tests import lab2mock
from tests.conftest import APP_IP, ENDPOINTS, OPS_SECRET, OPS_TOKEN_ID, SECRET, TOKEN_ID, WRITE_HEADERS
from tests.lab2mock import (LAB2_ENDPOINTS, LAB2_HOST_RE, LAB2_OPS_SECRET, LAB2_OPS_TOKEN_ID, LAB2_SECRET,
                            LAB2_TOKEN_ID, token_id_of)

CA = certifi.where()


def entry(**kw) -> dict:
    base = {"id": "lab2", "name": "lab2", "site": "Lab", "endpoints": list(LAB2_ENDPOINTS), "ca": "/run/secrets/pve/lab2/ca.pem",
            "read_token_id": LAB2_TOKEN_ID, "read_token_file": "/run/secrets/pve/lab2/token"}
    base.update(kw)
    return base


# ---- registry parsing and validation ----

def test_registry_parses_a_valid_file():
    home = entry(id="acme-lab", name="acme-lab", site="Head office", endpoints=list(ENDPOINTS), read_token_id=TOKEN_ID,
                    ops_token_id=OPS_TOKEN_ID, ops_token_file="/run/secrets/pve_ops_token")
    got = parse_registry(json.dumps([home, entry()]))
    assert [c.id for c in got] == ["acme-lab", "lab2"]
    assert got[0].has_ops and not got[1].has_ops
    assert got[1].endpoints == LAB2_ENDPOINTS
    assert got[1].public() == {"id": "lab2", "name": "lab2", "site": "Lab"}


@pytest.mark.parametrize("bad,why", [
    ("not json", "not valid JSON"),
    ("{}", "non-empty JSON list"),
    ("[]", "non-empty JSON list"),
    (json.dumps([entry(id="Lab2")]), "id must match"),
    (json.dumps([entry(id="l")]), "id must match"),
    (json.dumps([entry(id="lab2;rm")]), "id must match"),
    (json.dumps([entry(id="a" * 32)]), "id must match"),
    (json.dumps([entry(), entry()]), "listed twice"),
    (json.dumps([entry(extra=1)]), "unknown key"),
    (json.dumps([{k: v for k, v in entry().items() if k != "ca"}]), "missing ca"),
    (json.dumps([entry(endpoints=["http://10.20.0.31:8006"])]), "not an https"),
    (json.dumps([entry(endpoints=[])]), "endpoints is empty"),
    (json.dumps([entry(read_token_id="nope")]), "read_token_id"),
    (json.dumps([entry(ops_token_id=LAB2_OPS_TOKEN_ID)]), "go together"),
    (json.dumps([entry(ops_token_id=LAB2_TOKEN_ID, ops_token_file="/run/x")]), "must not be the read token"),
    (json.dumps([entry(ca="relative/ca.pem")]), "absolute file path"),
    (json.dumps([entry(read_token_file="/run/../etc/shadow")]), "absolute file path"),
    (json.dumps([entry(name="bad\nname")]), "name"),
    (json.dumps([entry(id="acme-lab", endpoints=[ENDPOINTS[0]]), entry(endpoints=[ENDPOINTS[0]])]), "both list"),
    (json.dumps([entry(alerts_url="ftp://x")]), "lab2"),
])
def test_registry_refuses_bad_entries(bad, why):
    with pytest.raises(ConfigError) as e:
        parse_registry(bad)
    assert why in str(e.value)


def test_registry_errors_never_print_a_secret():
    with pytest.raises(ConfigError) as e:
        parse_registry(json.dumps([entry(read_token_id=LAB2_SECRET)]))
    assert LAB2_SECRET not in str(e.value)


@pytest.mark.parametrize("content", [None, "", "  \n"])
def test_no_registry_file_means_the_one_cluster_from_the_environment(settings, tmp_path, content):
    path = tmp_path / "clusters.json"
    if content is not None:
        path.write_text(content)
    got, source = load_registry(settings, {"OVERVISOR_CLUSTERS_FILE": str(path)})
    assert source == "environment"
    assert len(got) == 1
    c = got[0]
    assert (c.id, c.name, c.site) == ("acme-lab", "acme-lab", "Head office")
    assert (c.endpoints, c.read_token_id, c.read_token_file, c.ca) == (settings.endpoints, settings.token_id,
                                                                       settings.token_file, settings.ca_file)
    assert (c.ops_token_id, c.ops_token_file) == (settings.ops_token_id, settings.ops_token_file)


def test_the_default_deploy_mounts_dev_null_and_starts_as_before(settings):
    got, source = load_registry(settings, {"OVERVISOR_CLUSTERS_FILE": "/dev/null"})
    assert source == "environment" and [c.id for c in got] == ["acme-lab"]


# ---- two clusters on mocks ----

@pytest.fixture
def lab2(upstream):
    lab = lab2mock.Lab2()
    upstream.router.route(host__regex=LAB2_HOST_RE, port=8006).mock(side_effect=lab.handler)
    return lab


@pytest.fixture
def two(settings, tmp_path, clock, jwks, lab2, upstream):
    """make2(lab2_ops=True, lab2_token_file=…) → TestClient for an app with acme-lab (the conftest mock) and lab2."""
    made = []

    def _make(role="admin", lab2_ops=True, lab2_token=True, extra=()):
        tok = tmp_path / "lab2-token"
        if lab2_token:
            tok.write_text(LAB2_SECRET)
        ops = tmp_path / "lab2-ops"
        ops.write_text(LAB2_OPS_SECRET)
        home = ClusterEntry(id="acme-lab", name="acme-lab", site="Head office", endpoints=settings.endpoints, ca=CA,
                            read_token_id=TOKEN_ID, read_token_file=settings.token_file, ops_token_id=OPS_TOKEN_ID,
                            ops_token_file=settings.ops_token_file)
        lab = ClusterEntry(id="lab2", name="lab2", site="Lab", endpoints=LAB2_ENDPOINTS, ca=CA,
                           read_token_id=LAB2_TOKEN_ID, read_token_file=str(tok),
                           ops_token_id=LAB2_OPS_TOKEN_ID if lab2_ops else None,
                           ops_token_file=str(ops) if lab2_ops else None)
        app = create_app(settings, clusters=[home, lab, *extra], jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
        tc = TestClient(app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000")
        tc.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), role=role)}"
        tc.__enter__()
        made.append(tc)
        return tc

    yield _make
    for tc in made:
        tc.__exit__(None, None, None)


def assert_tokens_never_cross(upstream, lab2):
    """Every outgoing request: its endpoint belongs to the cluster whose token it carries."""
    home_tokens = {TOKEN_ID, OPS_TOKEN_ID}
    lab_tokens = {LAB2_TOKEN_ID, LAB2_OPS_TOKEN_ID}
    assert upstream.calls or lab2.calls
    for r in upstream.calls:
        assert f"https://{r.url.host}:{r.url.port}" in ENDPOINTS
        assert token_id_of(r) in home_tokens, (r.url, token_id_of(r))
        assert LAB2_SECRET not in r.headers.get("authorization", "") and LAB2_OPS_SECRET not in r.headers.get("authorization", "")
    for r in lab2.calls:
        assert f"https://{r.url.host}:{r.url.port}" in LAB2_ENDPOINTS
        assert token_id_of(r) in lab_tokens, (r.url, token_id_of(r))
        auth = r.headers.get("authorization", "")
        assert SECRET not in auth and OPS_SECRET not in auth


def test_prefixed_routes_reach_their_own_cluster_only(two, upstream, lab2):
    c = two()
    upstream.calls.clear()
    lab2.calls.clear()
    r = c.get("/api/v1/clusters/lab2/cluster/resources")
    assert r.status_code == 200
    assert {x.get("vmid") for x in r.json()["data"] if x.get("vmid")} == {201, 202, 203, 204}
    assert lab2.calls and not upstream.calls
    lab2.calls.clear()
    r = c.get("/api/v1/clusters/acme-lab/cluster/resources")
    assert r.status_code == 200 and any(x.get("vmid") == 214 for x in r.json()["data"])
    assert upstream.calls and not lab2.calls
    assert_tokens_never_cross(upstream, lab2)


def test_old_unprefixed_routes_are_aliases_for_the_default_cluster(two, upstream, lab2):
    c = two()
    a = c.get("/api/v1/cluster/resources").json()["data"]
    b = c.get("/api/v1/clusters/acme-lab/cluster/resources").json()["data"]
    assert a == b and any(x.get("vmid") == 214 for x in a)
    assert c.get("/api/v1/vms/node4/214").status_code == 200
    assert c.get("/api/v1/clusters/acme-lab/vms/node4/214").status_code == 200
    # a lab2 node is unknown to the default cluster's routes
    assert c.get("/api/v1/vms/lab-a/201").status_code == 400
    assert c.get("/api/v1/clusters/lab2/vms/lab-a/201").status_code == 200


def test_cluster_id_is_validated_against_the_registry(two):
    c = two()
    for cid in ("nope", "Lab2", "lab2%2F..", ""):
        r = c.get(f"/api/v1/clusters/{cid}/cluster/resources")
        assert r.status_code == 404, cid
    assert c.get("/api/v1/clusters/lab2").status_code == 404  # no route at the cluster's root


def test_node_names_are_per_cluster(two, upstream, lab2):
    c = two()
    c.get("/api/v1/clusters/lab2/cluster/status")
    c.get("/api/v1/clusters/acme-lab/cluster/status")
    assert c.get("/api/v1/clusters/lab2/nodes/node2/storage").status_code == 400
    assert c.get("/api/v1/clusters/acme-lab/nodes/lab-a/storage").status_code == 400
    assert c.get("/api/v1/clusters/lab2/nodes/lab-a/storage").status_code != 400


def test_writes_use_each_clusters_own_ops_token_and_never_cross(two, upstream, lab2, audit_dir):
    c = two()
    r = c.post("/api/v1/clusters/lab2/vms/lab-a/201/power", json={"action": "start"}, headers=WRITE_HEADERS)
    assert r.status_code == 202, r.text
    assert r.json()["upid"].endswith(f":{LAB2_OPS_TOKEN_ID}:")
    r = c.post("/api/v1/clusters/acme-lab/vms/node4/214/power", json={"action": "start"}, headers=WRITE_HEADERS)
    assert r.status_code == 202, r.text
    lab_writes = [x for x in lab2.calls if x.method != "GET"]
    assert len(lab_writes) == 1 and token_id_of(lab_writes[0]) == LAB2_OPS_TOKEN_ID
    assert [x for x in upstream.writes if x.method != "GET"]
    assert_tokens_never_cross(upstream, lab2)
    # a acme-lab VM through lab2's prefix is not found there (lab2's fresh resources do not list it)
    r = c.post("/api/v1/clusters/lab2/vms/node4/214/power", json={"action": "start"}, headers=WRITE_HEADERS)
    assert r.status_code in (400, 404)
    assert_tokens_never_cross(upstream, lab2)


def test_every_read_route_of_the_cluster_view_keeps_tokens_apart(two, upstream, lab2):
    c = two()
    for path in ("/api/v1/clusters", "/api/v1/clusters/lab2/cluster/overview", "/api/v1/clusters/acme-lab/cluster/overview",
                 "/api/v1/clusters/lab2/cluster/rrd?timeframe=hour", "/api/v1/clusters/acme-lab/cluster/rrd?timeframe=day",
                 "/api/v1/clusters/lab2/live", "/api/v1/clusters/lab2/tasks", "/api/v1/clusters/lab2/meta"):
        assert c.get(path).status_code == 200, path
    assert_tokens_never_cross(upstream, lab2)


def test_audit_lines_carry_the_cluster_and_each_cluster_reads_its_own(two, audit_dir):
    c = two()
    assert c.post("/api/v1/clusters/lab2/vms/lab-a/201/power", json={"action": "start"}, headers=WRITE_HEADERS).status_code == 202
    assert c.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=WRITE_HEADERS).status_code == 202
    lines = [json.loads(x) for f in sorted(audit_dir.glob("*.jsonl")) for x in f.read_text().splitlines()]
    assert {(e["cluster"], e["target"].get("vmid")) for e in lines} == {("lab2", 201), ("acme-lab", 214)}
    assert len({e["id"] for e in lines}) == 2  # ids unique across the clusters' auditors
    lab = c.get("/api/v1/clusters/lab2/audit").json()["data"]
    home = c.get("/api/v1/clusters/acme-lab/audit").json()["data"]
    assert {e["cluster"] for e in lab} == {"lab2"} and {e["cluster"] for e in home} == {"acme-lab"}
    acts = c.get("/api/v1/clusters/lab2/activity").json()["data"]
    assert {r["vmid"] for r in acts if r["source"] == "overvisor"} == {201}


def test_pre_clu01_audit_lines_belong_to_the_default_cluster(two, audit_dir, clock):
    old = {"id": "x-1", "user": "m@k", "oid": "o", "method": "POST", "route": "/api/v1/vms/{node}/{vmid}/power",
           "target": {"node": "node4", "vmid": 214}, "params": {}, "phase": "attempt", "time": "2026-09-23T10:00:00.000+00:00"}
    (audit_dir / "audit-2026-10.jsonl").write_text(json.dumps(old) + "\n")
    c = two()
    assert [e["id"] for e in c.get("/api/v1/clusters/acme-lab/audit").json()["data"]] == ["x-1"]
    assert c.get("/api/v1/clusters/lab2/audit").json()["data"] == []


def test_access_log_lines_carry_the_cluster(two, access_lines):
    c = two()
    c.get("/api/v1/clusters/lab2/cluster/resources")
    c.get("/api/v1/cluster/resources")
    c.get("/api/v1/clusters")
    got = [json.loads(x) for x in access_lines]
    assert [(g["cluster"], g["route"]) for g in got] == [
        ("lab2", "/api/v1/cluster/resources"), ("acme-lab", "/api/v1/cluster/resources"), (None, "/api/v1/clusters")]


def test_clusters_summary(two):
    c = two(role="viewer")
    body = c.get("/api/v1/clusters").json()
    assert body["default"] == "acme-lab" and body["order"] == ["acme-lab", "lab2"]
    rows = {r["id"]: r for r in body["data"]}
    assert set(rows) == {"acme-lab", "lab2"}
    lab = rows["lab2"]
    assert lab["reachable"] and lab["state"] == "ok" and lab["site"] == "Lab"
    s = lab["summary"]
    assert s["quorate"] is True
    assert s["nodes"] == {"online": 2, "total": 2}
    assert s["guests"]["running"] == 3 and s["guests"]["total"] == 4 and s["guests"]["ha"] == 0
    assert s["cpu"]["cores"] == 16 and s["cpu"]["used"] == pytest.approx(0.5 * 8 + 0.1 * 8)
    assert s["memory"] == {"used": 32 * 2**30, "total": 64 * 2**30}
    assert s["storage"]["shared"]["total"] == 4000 * 2**30  # counted once
    assert s["storage"]["local"]["total"] == 800 * 2**30
    # N1-01 §D: Proxmox's state, not a score. lab2's HA manager reports no imbalance (basic mode, no CRM master).
    assert s["balance"] == {"state": "Unknown", "colour": "neutral",
                            "detail": "The HA manager reports no imbalance (no CRM master, or its status could not be read)"}
    assert rows["acme-lab"]["reachable"] and rows["acme-lab"]["summary"]["nodes"] == {"online": 5, "total": 5}
    assert "token" not in json.dumps(body).lower()


def test_an_unreachable_cluster_never_blocks_the_others(two, lab2):
    lab2.broken = True
    c = two()
    rows = {r["id"]: r for r in c.get("/api/v1/clusters").json()["data"]}
    assert rows["lab2"]["reachable"] is False and rows["lab2"]["error"] == "unreachable"
    assert rows["acme-lab"]["reachable"] is True
    assert c.get("/api/v1/clusters/lab2/cluster/resources").status_code == 503
    assert c.get("/api/v1/clusters/acme-lab/cluster/resources").status_code == 200
    assert body_order(c)[0] == "lab2"  # attention first


def body_order(c):
    return c.get("/api/v1/clusters").json()["attention"]


def test_the_same_proxmox_cluster_twice_is_refused_as_duplicate(two, lab2, caplog):
    lab2.cluster_id = "bgsbcjzdkmhxuqz2phu6"  # acme-lab's cluster-id (fixtures/acme-lab/cluster_status.json)
    c = two()
    rows = {r["id"]: r for r in c.get("/api/v1/clusters").json()["data"]}
    assert rows["lab2"]["state"] == "duplicate" and rows["acme-lab"]["state"] == "ok"
    r = c.get("/api/v1/clusters/lab2/cluster/resources")
    assert r.status_code == 409 and r.json()["error"] == "duplicate_cluster"
    assert "lab2 is the same Proxmox cluster as acme-lab" in caplog.text


def test_a_cluster_without_an_ops_token_is_read_only_with_that_reason(two, upstream, lab2):
    c = two(lab2_ops=False)
    r = c.post("/api/v1/clusters/lab2/vms/lab-a/201/power", json={"action": "start"}, headers=WRITE_HEADERS)
    assert r.status_code == 503 and r.json()["detail"] == "Read-only: no ops token for lab2 in clusters.json"
    me = c.get("/api/v1/clusters/lab2/me").json()
    assert me["writes"] is False and me["writes_reason"] == "Read-only: no ops token for lab2 in clusters.json"
    assert c.get("/api/v1/clusters/acme-lab/me").json()["writes"] is True
    rows = {r["id"]: r for r in c.get("/api/v1/clusters").json()["data"]}
    assert rows["lab2"]["writes"] is False and rows["lab2"]["writes_reason"].startswith("Read-only")
    assert not [x for x in lab2.calls if x.method != "GET"]


def test_a_secondary_cluster_with_unreadable_files_is_listed_and_the_others_go_on(two):
    c = two(lab2_token=False)
    rows = {r["id"]: r for r in c.get("/api/v1/clusters").json()["data"]}
    assert rows["lab2"]["state"] == "misconfigured" and "lab2-token" in rows["lab2"]["error"]
    assert LAB2_SECRET not in json.dumps(rows)
    assert c.get("/api/v1/clusters/lab2/cluster/resources").status_code == 503
    assert c.get("/api/v1/cluster/resources").status_code == 200


def test_clusters_route_needs_a_role(two, jwks, clock):
    c = two()
    c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), role=None)}"
    assert c.get("/api/v1/clusters").status_code == 403
    assert c.get("/api/v1/clusters/lab2/me").status_code == 200  # /me needs only a valid token, prefixed too
    del c.headers["Authorization"]
    assert c.get("/api/v1/clusters").status_code == 401


def test_cluster_overview_and_rrd(two):
    c = two()
    o = c.get("/api/v1/clusters/lab2/cluster/overview").json()
    assert o["cluster"] == {"id": "lab2", "name": "lab2", "site": "Lab"}
    d = o["data"]
    assert d["versions"]["distinct"] == ["9.3.1"] and not d["versions"]["mixed"]
    assert d["crs"]["mode"] == "basic"
    assert [n["node"] for n in d["nodes_table"]] == ["lab-a", "lab-b"]
    assert d["nodes_table"][0]["guests_running"] == 2
    assert d["backups"]["known"] is True and {g["vmid"] for g in d["backups"]["stale"]} == {202, 203, 204}
    # N1-01 §D: the Balance panel's node table (balance data) and Proxmox's settings line; no suggestions
    assert [(n["node"], n["mem"], n["guests"]) for n in d["balance"]["nodes"]] == [("lab-a", 0.75, 2), ("lab-b", 0.25, 1)]
    assert d["balance"]["settings"] == "Auto-rebalance off · basic" and "suggestions" not in d["balance"]
    rrd = c.get("/api/v1/clusters/lab2/cluster/rrd?timeframe=hour").json()["data"]
    assert rrd["cluster"][0]["cores"] == 16
    assert rrd["cluster"][0]["cpu"] == pytest.approx((0.5 * 8 + 0.1 * 8) / 16)
    assert rrd["cluster"][0]["mem"] == pytest.approx(32 / 64)
    assert set(rrd["nodes"]) == {"lab-a", "lab-b"}
    assert c.get("/api/v1/clusters/lab2/cluster/rrd?timeframe=year").status_code == 400


def test_acme_lab_overview_shows_the_crs_figure_when_proxmox_has_it(make, upstream):
    def over(path, params):
        if path == "/cluster/ha/status/manager_status":
            return 200, {"data": {"manager_status": {"imbalance": 0.0604}}}
        if path == "/cluster/options":
            return 200, {"data": {"crs": "ha=dynamic,ha-auto-rebalance=1,ha-rebalance-on-start=1"}}
        return None
    upstream.override = over
    d = make().get("/api/v1/cluster/overview").json()["data"]
    assert d["crs"] == {"mode": "dynamic", "options": "ha=dynamic,ha-auto-rebalance=1,ha-rebalance-on-start=1",
                        "imbalance": pytest.approx(0.0604),
                        # TIER-01: the auto-rebalance settings, with the HA manager's defaults for the absent keys
                        "auto_rebalance": {"enabled": True, "threshold_pct": 30.0, "margin_pct": 10.0, "hold_rounds": 3.0,
                                           "method": "bruteforce"},
                        "rebalance_on_start": True, "set": ["ha", "ha-auto-rebalance", "ha-rebalance-on-start"]}
    assert d["ha_master"] == "node2" and d["quorate"] is True and d["pve_cluster_id"] == "bgsbcjzdkmhxuqz2phu6"
    assert d["balance"]["state"] == "Balanced" and d["balance"]["detail"] == "6.0 % · at or below 30 %"


BACKUP_READ = r"/nodes/([\w-]+)/storage/([\w.-]+)/content$"


def backup_reads(calls):
    import re
    out = []
    for r in calls:
        m = re.search(BACKUP_READ, r.url.path)
        if m and r.url.params.get("content") == "backup":
            out.append((m[1], m[2], token_id_of(r)))
    return out


def test_cluster_view_reads_backups_with_its_own_ops_token_once_per_location(two, upstream, lab2):
    """UI-02b: the read token sees no backup volumes; the cluster view's freshness reads them as the backups route does:
    with that cluster's ops token, and the three PBS storages of one datastore (backup-a, backup-a-enc, backup-b-enc)
    once, as one location."""
    c = two()
    upstream.calls.clear()
    lab2.calls.clear()
    d = c.get("/api/v1/clusters/acme-lab/cluster/overview").json()["data"]
    assert d["backups"]["known"] is True
    reads = backup_reads(upstream.calls)
    assert reads and {t for _, _, t in reads} == {OPS_TOKEN_ID}
    assert len([s for _, s, _ in reads if s.startswith("backup-")]) == 1  # one PBS location, read once
    assert not lab2.calls
    d = c.get("/api/v1/clusters/lab2/cluster/overview").json()["data"]
    reads = backup_reads(lab2.calls)
    assert reads and {t for _, _, t in reads} == {LAB2_OPS_TOKEN_ID}
    assert [s for _, s, _ in reads] == ["nfs1"]  # shared: one node
    assert d["backups"]["known"] is True and {g["vmid"] for g in d["backups"]["stale"]} == {202, 203, 204}
    assert_tokens_never_cross(upstream, lab2)


def test_without_an_ops_token_backup_freshness_is_unknown_with_the_reason(two, lab2):
    c = two(lab2_ops=False)
    lab2.calls.clear()
    b = c.get("/api/v1/clusters/lab2/cluster/overview").json()["data"]["backups"]
    assert b["known"] is False and b["count"] is None
    assert "ops token" in b["why"]
    assert backup_reads(lab2.calls) == []  # the read token would see none: not asked at all


def test_ui02b_backups_route_is_per_cluster(two, upstream, lab2):
    """UI-02b's backup listing (ops token, PBS dedupe) under each cluster's prefix: lab2's with lab2's ops token
    only, acme-lab's with acme-lab's, and never the other way round."""
    c = two()
    upstream.calls.clear()
    lab2.calls.clear()
    r = c.get("/api/v1/clusters/lab2/vms/lab-a/201/backups")
    assert r.status_code == 200, r.text
    assert not upstream.calls
    assert {t for _, _, t in backup_reads(lab2.calls)} == {LAB2_OPS_TOKEN_ID}
    lab2.calls.clear()
    r = c.get("/api/v1/clusters/acme-lab/vms/node2/218/backups")
    assert r.status_code == 200, r.text
    assert not lab2.calls
    reads = backup_reads(upstream.calls)
    assert reads and {t for _, _, t in reads} == {OPS_TOKEN_ID}
    assert_tokens_never_cross(upstream, lab2)


def test_jobs_are_kept_per_cluster(two, state_dir):
    c = two()
    rts = c.app.state.clusters
    assert rts["acme-lab"].app.state.prov.store.jobs_file == "jobs.json"
    assert rts["lab2"].app.state.prov.store.jobs_file == "jobs-lab2.json"
    assert c.get("/api/v1/clusters/lab2/jobs").status_code == 200
