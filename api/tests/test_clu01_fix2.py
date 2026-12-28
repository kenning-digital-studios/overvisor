# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01 re-review fixes. Mocks only."""
import asyncio
import dataclasses
import json
import logging
import time

import httpx

from app import balance as bal
from app.audit import LEGACY_FILE, legacy_cluster
from app.clusterview import Handle
from app.main import _setup_logging
from tests.test_clu01 import lab2, two  # noqa: F401  (fixtures)

G = 2**30
ACME_PVE_ID = "bgsbcjzdkmhxuqz2phu6"


def node(name, total=32, used=0.0, cpu=0.1, maintenance=False):
    return bal.NodeLoad(name=name, online=True, mem_used=used * G, mem_total=total * G, cpu=cpu, cores=8,
                        maintenance=maintenance)


def vm(vmid, on, maxmem, used=None, ha=False, cpu=0.0, cores=1):
    return bal.Guest(vmid=vmid, name=f"g{vmid}", node=on, maxmem=maxmem * G,
                     mem_used=(maxmem if used is None else used) * G, ha=ha, cpu=cpu, cores=cores)


# ---- R1: suggestions admit a target by the N+1 model's free memory ----


# ---- R3: a non-default cluster is served only after the duplicate check ----

def test_a_cluster_waits_for_an_earlier_entry_that_is_not_yet_identified(two, upstream, lab2, clock):
    """acme-lab is unreachable at start, so its cluster-id is unknown: lab2 (a different cluster) answers 503
    identity_not_checked, and /clusters says the duplicate check is pending. acme-lab is re-checked at most every
    IDENTIFY_RETRY s; once it answers, lab2 is served."""
    from tests.conftest import ENDPOINTS
    for ep in ENDPOINTS:
        upstream.broken[ep] = "connect"
    c = two()
    rts = c.app.state.clusters
    assert not rts["acme-lab"].identity_checked and rts["lab2"].identity_checked
    r = c.get("/api/v1/clusters/lab2/cluster/resources")
    assert r.status_code == 503 and r.json()["error"] == "identity_not_checked"
    assert "acme-lab" in r.json()["detail"] and "duplicate check is pending" in r.json()["detail"]
    rows = {x["id"]: x for x in c.get("/api/v1/clusters").json()["data"]}
    assert rows["lab2"]["duplicate_check"] == "pending" and "acme-lab" in rows["lab2"]["duplicate_check_detail"]
    assert rows["acme-lab"]["duplicate_check"] == "n/a"
    upstream.broken.clear()
    clock.t += 31  # acme-lab's re-check is due
    r = c.get("/api/v1/clusters/lab2/cluster/resources")
    assert r.status_code == 200, r.text
    assert rts["acme-lab"].identity_checked
    rows = {x["id"]: x for x in c.get("/api/v1/clusters").json()["data"]}
    assert rows["lab2"]["duplicate_check"] == "done" and "duplicate_check_detail" not in rows["lab2"]


def test_the_default_cluster_is_never_refused_for_identity(two, upstream, lab2):
    from tests.conftest import ENDPOINTS
    lab2.broken = True
    c = two()
    assert not c.app.state.clusters["lab2"].identity_checked
    r = c.get("/api/v1/clusters/acme-lab/cluster/resources")
    assert r.status_code == 200
    for ep in ENDPOINTS:
        upstream.broken[ep] = "connect"
    r = c.get("/api/v1/clusters/acme-lab/cluster/resources")
    assert r.json().get("error") != "identity_not_checked"


def test_a_duplicate_is_refused_as_soon_as_it_answers(two, lab2):
    """The re-review's scenario through /clusters too: lab2 (acme-lab's cluster) unreachable at start, back 1 s later."""
    lab2.cluster_id = ACME_PVE_ID
    lab2.broken = True
    c = two()
    assert c.get("/api/v1/clusters/lab2/me").status_code == 503
    lab2.broken = False
    assert c.get("/api/v1/clusters/lab2/me").status_code == 409
    rows = {x["id"]: x for x in c.get("/api/v1/clusters").json()["data"]}
    assert rows["lab2"]["state"] == "duplicate"


# ---- R4: single-flight identity checks, no stray task exceptions, cancelled at shutdown ----

def test_identity_checks_are_single_flight(two, lab2):
    lab2.broken = True
    c = two()
    rt = c.app.state.clusters["lab2"]
    ensure = c.app.state.identity.ensure
    lab2.broken = False
    lab2.calls.clear()

    async def go():
        t1 = ensure(rt, force=True)
        t2 = ensure(rt, force=True)
        t3 = ensure(rt)
        assert t1 is t2 is t3 and t1 is rt.identifying
        await t1
        return ensure(rt, force=True)

    assert c.portal.call(go) is None  # identified: nothing left to check
    assert [r.url.path for r in lab2.calls] == ["/api2/json/cluster/status"]
    assert rt.identity_checked


def test_any_exception_in_identify_is_logged_and_held(two, lab2, clock, caplog):
    lab2.broken = True
    c = two()
    rt = c.app.state.clusters["lab2"]

    async def boom(*_a, **_k):
        raise RuntimeError("secret-looking detail")

    rt.client.get = boom
    rt.identify_after = 0.0
    with caplog.at_level(logging.WARNING, logger="overvisor.clusters"):
        c.portal.call(c.app.state.identify, rt)
    assert rt.identify_after == clock() + 30.0 and not rt.identity_checked
    assert "identity check failed: RuntimeError" in caplog.text and "secret-looking" not in caplog.text
    # through a request: 503, never a 500 or "Task exception was never retrieved"
    r = c.get("/api/v1/clusters/lab2/cluster/resources")
    assert r.status_code == 503 and r.json()["error"] == "identity_not_checked"
    assert "never retrieved" not in caplog.text


def test_background_checks_are_cancelled_and_awaited_at_shutdown(settings, tmp_path, clock, jwks, lab2, upstream):
    from fastapi.testclient import TestClient

    from app.clusters import ClusterEntry
    from app.main import create_app
    from tests.conftest import APP_IP, OPS_TOKEN_ID, TOKEN_ID
    from tests.test_clu01 import CA
    from tests.lab2mock import LAB2_ENDPOINTS, LAB2_SECRET, LAB2_TOKEN_ID
    tok = tmp_path / "lab2-token"
    tok.write_text(LAB2_SECRET)
    home = ClusterEntry(id="acme-lab", name="acme-lab", site="Head office", endpoints=settings.endpoints, ca=CA,
                        read_token_id=TOKEN_ID, read_token_file=settings.token_file, ops_token_id=OPS_TOKEN_ID,
                        ops_token_file=settings.ops_token_file)
    lab = ClusterEntry(id="lab2", name="lab2", site="Lab", endpoints=LAB2_ENDPOINTS, ca=CA,
                       read_token_id=LAB2_TOKEN_ID, read_token_file=str(tok))
    lab2.broken = True
    app = create_app(settings, clusters=[home, lab], jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
    tc = TestClient(app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000")
    tc.__enter__()
    rt = app.state.clusters["lab2"]
    hung = asyncio.Event()

    async def hang(*_a, **_k):
        hung.set()
        await asyncio.sleep(3600)

    rt.client.get = hang

    async def start():
        t = app.state.identity.ensure(rt, force=True)
        await hung.wait()
        return t

    task = tc.portal.call(start)
    assert task in app.state.background
    tc.__exit__(None, None, None)
    assert task.cancelled() and not app.state.background


# ---- R5: a slow cluster never holds /clusters; an unreachable one costs one identity wait ----

def _slow_handle(rt, seconds=5.0, keep_last=True):
    real = rt.app.state.view

    async def slow():
        await asyncio.sleep(seconds)
        return await real.summary()

    rt.app.state.view = Handle(summary=slow, kit=real.kit, last_summary=real.last_summary if keep_last else (lambda: None))


def test_clusters_waits_at_most_about_2_s_for_a_slow_cluster(two):
    c = two()
    rt = c.app.state.clusters["lab2"]
    _slow_handle(rt, keep_last=False)
    t0 = time.monotonic()
    body = c.get("/api/v1/clusters").json()
    took = time.monotonic() - t0
    rows = {x["id"]: x for x in body["data"]}
    assert took < 3.0, took
    assert rows["lab2"]["error"] == "slow" and rows["lab2"]["pending"] is True and rows["lab2"]["reachable"] is None
    assert rows["acme-lab"]["reachable"] is True  # the default cluster is answered in full


def test_a_slow_cluster_is_shown_from_its_last_summary(two):
    c = two()
    first = {x["id"]: x for x in c.get("/api/v1/clusters").json()["data"]}
    assert first["lab2"]["reachable"] and not first["lab2"].get("slow")
    _slow_handle(c.app.state.clusters["lab2"])
    t0 = time.monotonic()
    rows = {x["id"]: x for x in c.get("/api/v1/clusters").json()["data"]}
    assert time.monotonic() - t0 < 3.0
    lab = rows["lab2"]
    assert lab["reachable"] is True and lab["slow"] is True and lab["summary"]["stale"] is True
    assert lab["summary"]["nodes"] == first["lab2"]["summary"]["nodes"]


def test_the_first_request_to_an_unreachable_unchecked_cluster_costs_one_identity_wait(two, lab2):
    """lab2 unreachable: the request starts lab2's identity check (one /cluster/status read, both endpoints) and
    answers 503 when it fails; the route itself is never tried on top."""
    lab2.broken = True
    c = two()
    lab2.calls.clear()
    r = c.get("/api/v1/clusters/lab2/cluster/resources")
    assert r.status_code == 503 and r.json()["error"] == "identity_not_checked"
    assert lab2.calls and {x.url.path for x in lab2.calls} == {"/api2/json/cluster/status"}


# ---- R7: legacy-cluster ----

def test_legacy_cluster_naming_no_registry_entry_falls_back_with_a_warning(tmp_path, caplog):
    (tmp_path / LEGACY_FILE).write_text("gone\n")
    with caplog.at_level(logging.WARNING, logger="overvisor.clusters"):
        assert legacy_cluster(str(tmp_path), "acme-lab", {"acme-lab", "lab2"}) == "acme-lab"
    assert "not in the cluster registry" in caplog.text
    assert (tmp_path / LEGACY_FILE).read_text() == "gone\n"  # never rewritten
    caplog.clear()
    (tmp_path / LEGACY_FILE).write_text("lab2\n")
    with caplog.at_level(logging.WARNING, logger="overvisor.clusters"):
        assert legacy_cluster(str(tmp_path), "acme-lab", {"acme-lab", "lab2"}) == "lab2"
    assert caplog.text == ""


def test_legacy_cluster_that_cannot_be_written_logs_one_warning(tmp_path, caplog):
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        with caplog.at_level(logging.WARNING, logger="overvisor.clusters"):
            assert legacy_cluster(str(ro), "acme-lab", {"acme-lab"}) == "acme-lab"
        assert len([r for r in caplog.records if "cannot be written" in r.getMessage()]) == 1
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="overvisor.clusters"):
            assert legacy_cluster(str(tmp_path / "missing"), "acme-lab", {"acme-lab"}) == "acme-lab"
        assert len([r for r in caplog.records if "cannot be written" in r.getMessage()]) == 1
    finally:
        ro.chmod(0o700)


def test_the_api_checks_legacy_cluster_against_the_registry(two, state_dir, caplog, request):
    # The app's first start turns off `propagate` on its loggers. pytest listens only to those that had it off before the test, so
    # without these lines the warning was seen or not depending on whether an earlier test had started the app.
    _setup_logging()
    log = logging.getLogger("overvisor.clusters")
    log.addHandler(caplog.handler)
    request.addfinalizer(lambda: log.removeHandler(caplog.handler))
    (state_dir / LEGACY_FILE).write_text("nosuch\n")
    with caplog.at_level(logging.WARNING, logger="overvisor.clusters"):
        c = two()
    assert "'nosuch', which is not in the cluster registry" in caplog.text
    assert c.app.state.clusters["lab2"].app.state.auditor.default_cluster == "acme-lab"


# ---- R8: the monitoring's alert is looked up before the list is cut to 20 ----

def test_the_monitoring_alert_found_beyond_the_first_20(make, settings, upstream):
    def alert(name, severity, instance):
        return {"annotations": {"summary": name}, "endsAt": "2026-10-08T10:00:00Z", "fingerprint": name,
                "generatorURL": "", "receivers": [{"name": "default"}], "startsAt": "2026-10-06T10:00:00Z",
                "updatedAt": "2026-10-06T10:00:00Z", "status": {"state": "active", "silencedBy": [], "inhibitedBy": []},
                "labels": {"alertname": name, "severity": severity, "instance": instance, "job": "node-exporter"}}

    many = [alert(f"DiskFilling{i:02d}", "critical", "node2") for i in range(25)]
    body = many + [alert("ClusterNPlusOneNotMet", "warning", "jobs1")]
    upstream.router.route(host="10.20.0.70", port=9093).mock(side_effect=lambda _r: httpx.Response(200, json=body))
    s = dataclasses.replace(settings, alerts_url="http://10.20.0.70:9093/api/v2/alerts")
    d = make(role="viewer", with_settings=s).get("/api/v1/cluster/overview").json()["data"]
    assert d["alerts"]["count"] == 26 and len(d["alerts"]["firing"]) == 20
    assert not any(a["name"] == "ClusterNPlusOneNotMet" for a in d["alerts"]["firing"]), "test needs it past the cut"
    # N1-01: an alert without per-guest labels is an older the monitoring's: still found, listed as such
    al = d["n1_alerts"]
    assert al["count"] == 1 and al["lines"][0]["kind"] == "older" and al["lines"][0]["severity"] == "warning"
    assert json.dumps(d).count("secret") == 0


def test_the_overview_and_the_clusters_list_say_whether_alerts_are_set_up(make, settings, upstream):
    """No Alertmanager: 0 alerts is not "none firing", so both answers say that nothing is configured."""
    down = "http://10.20.0.70:9093/api/v2/alerts"
    upstream.router.route(host="10.20.0.70", port=9093).mock(side_effect=httpx.ConnectError("down"))
    for url, configured in (("", False), (down, True)):
        c = make(role="viewer", with_settings=dataclasses.replace(settings, alerts_url=url))
        alerts = c.get("/api/v1/cluster/overview").json()["data"]["alerts"]
        row = c.get("/api/v1/clusters").json()["data"][0]["summary"]
        assert alerts["configured"] is configured and row["alerts_configured"] is configured
        assert bool(alerts["error"]) is configured and bool(row["alerts_error"]) is configured


# ---- N2: the model sentence says a pinned HA guest fails N+1 ----

