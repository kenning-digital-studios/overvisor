# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01 review. Tests named FINDING_* each prove one problem that was found and is now fixed.
The others pin down behaviour that is right."""
import dataclasses
import json

import httpx
import pytest

from app import balance as bal
from app.clusters import ConfigError, parse_registry
from tests import pvemock
from tests.conftest import ENDPOINTS, OPS_SECRET, SECRET, WRITE_HEADERS
from tests.lab2mock import LAB2_ENDPOINTS, LAB2_OPS_SECRET, LAB2_SECRET, LAB2_TOKEN_ID
from tests.test_clu01 import assert_tokens_never_cross, entry, lab2, two  # noqa: F401  (fixtures)

GiB = 2**30
ACME_PVE_ID = "bgsbcjzdkmhxuqz2phu6"


# ---- credential isolation: checked and holding ----

def test_console_tickets_are_per_cluster(two, upstream, lab2):
    """A console ticket issued by one cluster's app is unknown to every other cluster's app (each app has its own
    ConsoleTickets), so a acme-lab ticket can never open a websocket with lab2's ops token or the reverse."""
    c = two()
    rts = c.app.state.clusters
    home, lab = rts["acme-lab"].app.state.ops01.extra["console_tickets"], rts["lab2"].app.state.ops01.extra["console_tickets"]
    assert home is not lab


def test_cross_cluster_paths_never_reach_the_other_cluster(two, upstream, lab2):
    """Nested or odd prefixes go to exactly one cluster's app (or 404) and never mix clients."""
    c = two()
    upstream.calls.clear()
    lab2.calls.clear()
    for p in ("/api/v1/clusters/lab2/clusters/acme-lab/cluster/resources",
              "/api/v1/clusters/acme-lab/vms/lab-a/201", "/api/v1/clusters/lab2/vms/node4/214",
              "/api/v1/clusters/lab2/tasks/node4/UPID:node4:0000A1B2:0000C3D4:6761A0B0:qmstart:214:overvisor-ops@pve!console:"):
        assert c.get(p).status_code in (400, 404), p
    if upstream.calls or lab2.calls:
        assert_tokens_never_cross(upstream, lab2)


def test_failover_stays_inside_the_cluster(two, upstream, lab2):
    """Every acme-lab endpoint down: the read fails over across acme-lab's endpoints only and answers 503; lab2's
    endpoints and tokens are never tried."""
    for ep in ENDPOINTS:
        upstream.broken[ep] = "connect"
    c = two()
    lab2.calls.clear()
    assert c.get("/api/v1/clusters/acme-lab/cluster/resources").status_code == 503
    assert not lab2.calls
    assert {f"https://{r.url.host}:{r.url.port}" for r in upstream.calls} <= set(ENDPOINTS)
    for r in upstream.calls:
        assert LAB2_SECRET not in r.headers.get("authorization", "") and LAB2_OPS_SECRET not in r.headers.get("authorization", "")


def test_ip_cache_is_per_cluster(two, upstream, lab2):
    c = two()
    rts = c.app.state.clusters
    assert rts["acme-lab"].app.state.cache is not rts["lab2"].app.state.cache
    assert rts["acme-lab"].client is not rts["lab2"].client and rts["acme-lab"].ops is not rts["lab2"].ops


def test_a_cluster_without_ops_never_inherits_the_default_ops_secret(two, upstream, lab2):
    c = two(lab2_ops=False)
    assert c.app.state.clusters["lab2"].ops is None
    lab2.calls.clear()
    c.get("/api/v1/clusters/lab2/cluster/overview")
    for r in lab2.calls:
        assert OPS_SECRET not in r.headers.get("authorization", "") and SECRET not in r.headers.get("authorization", "")


# ---- FINDING H2: duplicate detection depends on start-up order ----

def test_FINDING_duplicate_is_missed_when_the_first_entry_was_unreachable_at_start(two, upstream, lab2):
    """lab2's entry points at the same Proxmox cluster as acme-lab (same cluster-id). acme-lab is unreachable while the
    API starts; lab2 is reachable, so lab2's cluster-id is recorded first. When acme-lab comes back, note_identity()
    for acme-lab stops at the first entry (itself) and lab2's own re-check returns early (its id did not change), so
    the duplicate is never marked: both ids are served (reads and writes) for one Proxmox cluster."""
    lab2.cluster_id = ACME_PVE_ID
    for ep in ENDPOINTS:
        upstream.broken[ep] = "connect"
    c = two()
    upstream.broken.clear()
    for _ in range(2):
        rows = {r["id"]: r for r in c.get("/api/v1/clusters").json()["data"]}
    assert rows["acme-lab"]["reachable"]
    assert rows["lab2"]["state"] == "duplicate", "lab2 is the same Proxmox cluster as acme-lab but is still served"


# ---- FINDING M1: the console websocket's access-log line has no cluster ----

def test_FINDING_console_websocket_access_line_has_no_cluster(two, access_lines):
    """The HTTP middleware does not run for websockets; console.py writes its own access line, unchanged by CLU-01:
    no `cluster` field, and `path` is the rewritten child path (/api/v1/vms/…), so the line cannot tell lab2's
    console from acme-lab's."""
    c = two()
    access_lines.clear()
    with pytest.raises(Exception):
        with c.websocket_connect("/api/v1/clusters/lab2/vms/lab-a/201/console/ws?port=5901&ticket=x",
                                 headers={"Origin": "https://evil.example", "Authorization": c.headers["Authorization"]}):
            pass
    got = [json.loads(x) for x in access_lines if '"WEBSOCKET"' in x]
    assert got, access_lines
    assert got[-1].get("cluster") == "lab2", got[-1]


# ---- FINDING M2: nodes in HA maintenance are treated as targets ----

def _maint_node5(upstream):
    ha = pvemock.load("ha_status")
    for x in ha:
        if x.get("type") == "lrm" and x.get("node") == "node5":
            x["status"] = "node5 (maintenance mode, Sat Dec 12 15:05:56 2026)"

    def over(path, params):
        if path == "/cluster/ha/status/current":
            return 200, {"data": ha}
        return None
    upstream.override = over


# ---- FINDING M3: HA containers are left out ----

def test_FINDING_resource_affinity_rules_on_containers_are_ignored():
    """Proxmox HA resources are vm:<id> or ct:<id>. parse_rules() keeps only vm:, and clusterview.build() counts only
    vm: services as HA guests, so an HA container is never placed by N+1 and a ct apart rule is dropped."""
    rules = bal.parse_rules([{"type": "resource-affinity", "affinity": "negative", "rule": "dns-apart",
                              "resources": "ct:300,ct:301"}])
    assert frozenset({300, 301}) in rules.apart


# ---- FINDING M4: non-strict node affinity is modelled as "prefer, else anywhere with room" ----


# ---- FINDING H1: the view says N+1 holds while the monitoring's ClusterNPlusOneNotMet fires ----

AM_URL = "http://10.20.0.70:9093/api/v2/alerts"


def test_FINDING_nplus1_holds_while_the_monitoring_says_it_is_not_met(make, settings, upstream):
    """CLU-01.md: "ClusterNPlusOneNotMet is firing … The balance view must be able to show why." On the acme-lab
    cluster the view says "N+1 holds" (no penalty, score 85 Balanced) while that alert fires, and nothing on the
    balance panel mentions the alert or reconciles the two models (HA guests' configured memory onto free memory, vs
    the monitoring's rule). The operator gets two contradictory answers and no "why"."""
    def db1(_r):
        return httpx.Response(200, json=[{
            "annotations": {"summary": "cluster cannot absorb the loss of one node"}, "endsAt": "2026-10-08T10:00:00Z",
            "fingerprint": "f1", "generatorURL": "", "receivers": [{"name": "default"}],
            "startsAt": "2026-10-06T10:00:00Z", "updatedAt": "2026-10-06T10:00:00Z",
            "status": {"state": "active", "silencedBy": [], "inhibitedBy": []},
            "labels": {"alertname": "ClusterNPlusOneNotMet", "severity": "warning", "instance": "jobs1",
                       "job": "node-exporter"}}])
    upstream.router.route(host="10.20.0.70", port=9093).mock(side_effect=db1)
    s = dataclasses.replace(settings, alerts_url=AM_URL)
    d = make(role="viewer", with_settings=s).get("/api/v1/cluster/overview").json()["data"]
    assert any(a["name"] == "ClusterNPlusOneNotMet" for a in d["alerts"]["firing"])
    # N1-01: N+1 is not in the Balance panel any more; the monitoring's alert is shown as its own line (an older db1: the
    # alert has no per-guest labels, so its summary is shown as it is)
    assert "nplus1" not in d["balance"]
    assert [x["kind"] for x in d["n1_alerts"]["lines"]] == ["older"]


# ---- FINDING L: registry endpoint uniqueness is by spelling only ----

def test_FINDING_same_host_by_name_and_by_ip_in_two_clusters_is_accepted():
    """Two entries may list the same node, once by IP and once by DNS name (or with and without the default port
    folded differently); the "same endpoint in two clusters" check compares strings, so it does not refuse it. Only
    the start-up cluster-id check (FINDING H2) is left to catch it. Documented as low: the per-cluster CA still has to
    verify the other cluster's certificate for a token to be sent."""
    a = entry(id="acme-lab", endpoints=["https://10.20.0.22:8006"], read_token_id="overvisor@pve!console")
    b = entry(id="lab2", endpoints=["https://node2.home.arpa:8006"])
    with pytest.raises(ConfigError):
        parse_registry(json.dumps([a, b]))


# ---- balance: hand-computed cases the review checked ----


# ---- FINDING M5 (the "pinned guests do not fail N+1" deviation): sound for non-HA guests, not for HA ones ----

