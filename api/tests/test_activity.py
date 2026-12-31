# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPS-01 §6 and §7: the activity feed (audit log + task history, pagination, filters, CSV) and the alerts adapter."""
import csv
import io
import json
from datetime import datetime, timezone

import httpx
import pytest

from app.alerts import AlertsUnavailable, check_alerts_url, match, parse
from tests.conftest import SITE_FILE, WRITE_HEADERS
from tests.pvemock import RESOURCES, SYN

H = WRITE_HEADERS
T0 = 1791187200


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds")


def write_audit(audit_dir, rows):
    with open(audit_dir / "audit-2026-10.jsonl", "a") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")


def audit_pair(i, t, user="admin@acme.example", vmid=214, node="node4", status=202, upid=None, route=None,
               params=None, error=None):
    base = {"id": f"{int(t * 1000):x}-{i}", "user": user, "oid": "o", "method": "POST",
            "route": route or "/api/v1/vms/{node}/{vmid}/power", "target": {"node": node, "vmid": vmid},
            "params": params if params is not None else {"action": "start"}}
    res = {"status": status}
    if upid:
        res["upid"] = upid
    if error:
        res["error"] = error
    return [{**base, "phase": "attempt", "time": iso(t)}, {**base, "phase": "result", "time": iso(t + 0.2), "result": res}]


@pytest.fixture
def admin(make):
    return make(role="admin")


def all_pages(client, limit, **q):
    rows, cursor, pages = [], None, 0
    while True:
        params = {"limit": limit, **q, **({"cursor": cursor} if cursor else {})}
        body = client.get("/api/v1/activity", params=params).json()
        rows += body["data"]
        pages += 1
        cursor = body["next_cursor"]
        if not cursor:
            return rows, pages


def test_pagination_has_no_duplicates_and_no_gaps_with_identical_times(admin, audit_dir):
    # 25 audited writes, 10 of them in the same millisecond: a time-only cursor would drop or repeat some of them
    rows = []
    for i in range(25):
        rows += audit_pair(i, T0 - 100 if i < 10 else T0 - 100 - i * 7)
    write_audit(audit_dir, rows)
    one, _ = all_pages(admin, 500)
    paged, pages = all_pages(admin, 7)
    assert pages > 10
    assert [r["key"] for r in paged] == [r["key"] for r in one]
    assert len({r["key"] for r in paged}) == len(paged) == 25 + sum(len(v) for v in SYN["tasks"].values())
    keys = [(round(r["time"] * 1000), r["key"]) for r in paged]
    assert keys == sorted(keys, reverse=True)
    assert sum(1 for r in paged if r["source"] == "overvisor") == 25


def test_audit_rows_join_attempt_and_result_and_their_task(admin, upstream, audit_dir):
    upid = upstream.cluster.new_task("node4", "qmstart", 214, start=T0 - 50)
    t = upstream.cluster.tasks[upid]
    t.update(status="stopped", exitstatus="start failed: QEMU exited with code 1", endtime=T0 - 45)
    write_audit(audit_dir, audit_pair(1, T0 - 51, upid=upid) + [
        {"id": "pending-1", "user": "admin@acme.example", "oid": "o", "method": "PUT", "route": "/api/v1/nodes/{node}/maintenance",
         "target": {"node": "node5"}, "params": {"enable": True}, "phase": "attempt", "time": iso(T0 - 10)}])
    rows = admin.get("/api/v1/activity", params={"limit": 50}).json()["data"]
    a = next(r for r in rows if r["key"] == f"{int((T0 - 51) * 1000):x}-1")
    assert a["action"] == "power start" and a["status"] == "failed" and a["task_status"] == "failed"
    assert "QEMU exited" in a["detail"] and a["upid"] == upid and a["finished"] == pytest.approx(T0 - 50.8)
    assert not any(r["key"] == upid for r in rows)  # the task is shown once, as the audit row
    p = next(r for r in rows if r["key"] == "pending-1")
    assert p["status"] == "unknown" and p["action"] == "maintenance on"


def test_viewers_get_the_task_history_only(make, audit_dir):
    write_audit(audit_dir, audit_pair(1, T0 - 5))
    body = make(role="viewer").get("/api/v1/activity").json()
    assert body["audit"] is False and all(r["source"] == "cluster" for r in body["data"])
    assert make(role="viewer").get("/api/v1/audit").status_code == 403


def test_filters(admin, audit_dir):
    write_audit(audit_dir, audit_pair(1, T0 - 5, vmid=248, node="node4", user="alice@acme.example")
                + audit_pair(2, T0 - 6, vmid=214, status=409, error="confirm_mismatch: Type the VM's current name"))
    by_vm = admin.get("/api/v1/activity", params={"vmid": 248}).json()["data"]
    assert by_vm and all(r["vmid"] == 248 for r in by_vm) and {r["source"] for r in by_vm} == {"overvisor", "cluster"}
    by_node = admin.get("/api/v1/activity", params={"node": "node5", "limit": 500}).json()["data"]
    assert by_node and all(r["node"] == "node5" for r in by_node)
    alice = admin.get("/api/v1/activity", params={"user": "alice"}).json()["data"]
    assert [r["user"] for r in alice] == ["alice@acme.example"]
    failed = admin.get("/api/v1/activity", params={"failed": "1", "limit": 500}).json()["data"]
    assert failed and all(r["status"] == "failed" for r in failed)
    assert any(r["source"] == "overvisor" and "confirm_mismatch" in r["detail"] for r in failed)
    assert any(r["source"] == "cluster" and r["detail"] == "job errors" for r in failed)
    vz = admin.get("/api/v1/activity", params={"type": "vzdump", "limit": 500}).json()["data"]
    assert vz and all(r["action"] == "vzdump" for r in vz)
    for bad in ({"vmid": "12"}, {"node": "node9"}, {"user": "a b"}, {"user": "x\n"}, {"type": "a;b"}, {"failed": "yes"},
                {"cursor": "nope"}, {"cursor": "123~a b"}, {"limit": 0}, {"limit": 501}):
        assert admin.get("/api/v1/activity", params=bad).status_code == 400, bad


def test_csv_export_escapes_formulas(admin, audit_dir):
    write_audit(audit_dir, audit_pair(1, T0 - 5, user="=HYPERLINK(\"http://x\")", route="/api/v1/cluster/ha/rules",
                                      params={"comment": "+cmd|' /C calc'!A0"}))
    r = admin.get("/api/v1/activity.csv", params={"user": "hyperlink"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert r.headers["content-disposition"].startswith('attachment; filename="overvisor-activity-')
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0][:5] == ["time_utc", "source", "user", "by", "action"]
    assert rows[1][2].startswith("'=HYPERLINK") and rows[1][4] == "HA rule create"
    assert rows[1][11].startswith('{"comment":"+cmd')  # inside JSON, not at the start of a cell
    full = list(csv.reader(io.StringIO(admin.get("/api/v1/activity.csv").text)))
    assert len(full) == 2 + sum(len(v) for v in SYN["tasks"].values())


# ---- alerts ----

AM_URL = "http://10.20.0.70:9093/api/v2/alerts"
LIVE = SYN["alerts_alertmanager"]  # the shape of Alertmanager's answer, values invented


def am(labels, state="active", silenced=(), inhibited=()):
    return {"annotations": {}, "endsAt": "2026-10-06T10:00:00Z", "fingerprint": "f", "generatorURL": "", "labels": labels,
            "receivers": [], "startsAt": "2026-10-05T10:00:00Z", "updatedAt": "2026-10-05T10:00:00Z",
            "status": {"state": state, "silencedBy": list(silenced), "inhibitedBy": list(inhibited)}}


def test_fixture_is_the_live_shape():
    assert len(LIVE) == 40
    assert all(set(a) == {"annotations", "endsAt", "fingerprint", "generatorURL", "labels", "receivers", "startsAt", "status",
                          "updatedAt"} for a in LIVE)
    assert all({"alertgroup", "alertname", "severity"} <= set(a["labels"]) for a in LIVE)
    names = [a["labels"]["alertname"] for a in LIVE]
    assert sum(n in ("VulnInternetFacingNoFix", "VulnFixAvailable") for n in names) == 38
    assert names.count("Watchdog") == 1 and names.count("ClusterNPlusOneNotMet") == 1


def test_parse_drops_watchdog_and_flags_vulnerabilities():
    alerts = parse(LIVE)
    assert len(alerts) == 39 and "Watchdog" not in {a["name"] for a in alerts}
    vulns = [a for a in alerts if a["vuln"]]
    assert len(vulns) == 38 and all(a["severity"] == "info" and a["labels"]["unit"].startswith("image ") for a in vulns)
    assert any("fix_version" in a["labels"] for a in vulns) and any("tier" in a["labels"] for a in vulns)
    host = next(a for a in alerts if a["name"] == "ClusterNPlusOneNotMet")
    assert host["vuln"] is False and host["severity"] == "warning"
    # N1-01: the monitoring's per-guest shape
    assert host["labels"] == {"alertname": "ClusterNPlusOneNotMet", "alertgroup": "rightsize", "severity": "warning",
                              "instance": "jobs1", "job": "vm-rightsize", "failed_node": "node2", "guest": "shop1",
                              "vmid": "218", "tier": "1", "reason": "no room", "class": "capacity", "site": "acme-lab"}
    assert host["summary"] == "If node2 fails, shop1 (tier 1, 72 GiB) has nowhere to restart (no room)"
    assert host["since"] == "2026-10-06T04:02:00.000Z" and host["summary"]


def test_parse_keeps_active_unsilenced_only():
    body = [am({"alertname": "A", "alertgroup": "g", "severity": "warning"}),
            am({"alertname": "B", "alertgroup": "g", "severity": "warning"}, state="suppressed", silenced=["s1"]),
            am({"alertname": "C", "alertgroup": "g", "severity": "warning"}, inhibited=["i1"]),
            am({"alertname": "D", "alertgroup": "g", "severity": "warning"}, state="unprocessed")]
    assert [a["name"] for a in parse(body)] == ["A"]
    for junk in ([*body, "junk"], [*body, {"labels": "junk"}], {"status": "success"}, None):  # not "no alert": what it says is not known
        with pytest.raises(AlertsUnavailable, match="not understood"):
            parse(junk)
    assert parse([]) == []


def test_match_by_instance_only():
    alerts = match(parse(LIVE), RESOURCES)
    host = [a for a in alerts if not a["vuln"]]
    assert [(a["name"], a["target"]) for a in host] == [
        ("ClusterNPlusOneNotMet", {"kind": "guest", "vmid": 242, "node": "node5", "name": "jobs1"})]
    assert all(a["target"] is None for a in alerts if a["vuln"])
    assert alerts[0]["name"] == "ClusterNPlusOneNotMet"  # vulnerability alerts sort last

    more = match(parse([
        am({"alertname": "NodeDown", "alertgroup": "g", "severity": "critical", "instance": "node2.acme.example:9100"}),
        am({"alertname": "DiskFull", "alertgroup": "g", "severity": "warning", "instance": "http://SHOP1:9100/metrics"}),
        am({"alertname": "ProbeFailed", "alertgroup": "g", "severity": "warning", "instance": "nas9"}),
        am({"alertname": "NoInstance", "alertgroup": "g", "severity": "warning", "node": "node4", "vmid": "214"}),
        am({"alertname": "VulnFixAvailable", "alertgroup": "vulns", "severity": "info", "digest": "vuln", "instance": "jobs1"}),
    ]), RESOURCES)
    by = {a["name"]: a["target"] for a in more}
    assert by["NodeDown"] == {"kind": "node", "node": "node2"}
    assert by["DiskFull"] == {"kind": "guest", "vmid": 218, "node": "node2", "name": "shop1"}
    assert by["ProbeFailed"] is None  # neither a guest nor a node: cluster-level
    assert by["NoInstance"] is None  # only instance identifies a host
    assert by["VulnFixAvailable"] is None  # never a per-guest badge
    assert more[0]["name"] == "NodeDown"


@pytest.mark.parametrize("url", ["", AM_URL, "https://db1:9093/alertmanager/api/v2/alerts"])
def test_alerts_url_setting_accepts(url):
    assert check_alerts_url(url) == url


@pytest.mark.parametrize("url", ["http://db1/api/v1/alerts", "http://db1/api/v2/silences", "ftp://db1/api/v2/alerts",
                                 "http://u:p@db1/api/v2/alerts", "http://db1/api/v2/alerts?x=1", "http://db1/api/v2/alerts\n"])
def test_alerts_url_setting_refuses(url):
    with pytest.raises(ValueError):
        check_alerts_url(url)


def test_alerts_url_defaults_to_site_json_and_empty_turns_it_off(token_file, ops_token_file):
    from app.config import load_settings
    env = {"PVE_ENDPOINTS": "https://node2.example.invalid:8006", "PVE_TOKEN_ID": "overvisor@pve!console",
           "OVERVISOR_TENANT_ID": "00000000-0000-0000-0000-000000000000",
           "OVERVISOR_ORIGIN": "https://overvisor.acme.example", "OVERVISOR_SITE_FILE": SITE_FILE,
           "OVERVISOR_CLIENT_ID": "00000000-0000-0000-0000-000000000001",
           "OVERVISOR_VIEW_GROUP": "00000000-0000-0000-0000-000000000002",
           "OVERVISOR_ADMIN_GROUP": "00000000-0000-0000-0000-000000000003"}
    assert load_settings(env).alerts_url == "http://10.20.0.70:9093/api/v2/alerts"  # deploy/examples/site.json
    assert load_settings(env | {"OVERVISOR_ALERTS_URL": ""}).alerts_url == ""


@pytest.fixture
def alerts_client(make, settings, upstream):
    """A client whose app has OVERVISOR_ALERTS_URL set; db1 is a respx route on the same mock router."""
    import dataclasses
    s = dataclasses.replace(settings, alerts_url=AM_URL)

    def build(answer):
        upstream.router.route(host="10.20.0.70", port=9093).mock(side_effect=answer)
        return make(role="viewer", with_settings=s)
    return build


def test_alerts_route_end_to_end(alerts_client, upstream):
    seen = []

    def db1(request):
        seen.append(request)
        return httpx.Response(200, json=LIVE)
    c = alerts_client(db1)
    body = c.get("/api/v1/alerts").json()
    assert body["configured"] is True and len(body["data"]) == 39
    assert sum(a["vuln"] for a in body["data"]) == 38 and body["data"][0]["target"]["vmid"] == 242
    c.get("/api/v1/alerts")  # cached 15 s
    assert len(seen) == 1 and seen[0].method == "GET" and "authorization" not in seen[0].headers
    assert str(seen[0].url) == AM_URL


def test_alerts_unreachable_or_broken_is_an_empty_list_not_an_error(alerts_client):
    c = alerts_client(lambda r: httpx.Response(503))
    body = c.get("/api/v1/alerts").json()
    assert body["data"] == [] and body["error"] == "Alertmanager answered 503"


def test_alerts_not_configured(make, upstream):
    assert make(role="viewer").get("/api/v1/alerts").json() == {"data": [], "configured": False, "fetched_at": pytest.approx(T0 + 1000, abs=5), "stale": False}
