# SPDX-License-Identifier: AGPL-3.0-or-later
"""DEPLOY-01 §3: scripts/smoke.sh against stubs (tests/deployharness.py).

Done means: a test reproduces the 08:28 failure (host nginx with the pre-CLU-01 regexes) and smoke.sh fails on it.
The route-family check runs the real `python -m app.routecheck` (this API's code) on the stubbed bundle list.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from app import main
from tests.deployharness import PRE_CLU01_CONTAINER, PRE_CLU01_SITE, Rig


@pytest.fixture
def rig(tmp_path):
    r = Rig(tmp_path)
    return r


def smoke(rig, *args):
    return rig.smoke("--version", "2026.12.14-1", "--ref", rig.running, *args)


def fails(res):
    return [l[5:] for l in res.out.splitlines() if l.startswith("FAIL ")]


def test_healthy_release_passes(rig):
    res = smoke(rig)
    assert res.rc == 0, res.out
    assert res.last == "SMOKE_OK 16 checks"
    assert fails(res) == []


def test_smoke_alone_reads_version_and_ref_from_env(rig):
    res = rig.smoke()
    assert res.rc == 0, res.out
    assert f"expecting version 2026.12.14-1 ref {rig.running}" in res.out


def test_the_0828_failure_host_nginx_with_pre_clu01_regexes(rig):
    """CLU-01 deployed, DEPLOY.md §18 step 1 skipped. Host nginx still had the OPS-01 regexes, so
    /api/v1/clusters/<cid>/vms/…/console/ws fell into `location /` (no Upgrade: the API saw a plain GET, 404) and a
    cluster-scoped upload over 1 MB got 413 from host nginx. The old checks (health, version, no session -> 401) all
    passed. smoke.sh must fail, and say where."""
    shutil.copy(PRE_CLU01_SITE, rig.site)
    # what the host answered then: the 2 MiB cluster-scoped upload hits the 1m server limit
    rig.set(public_upload_status={"old": 401, "cluster": 413})
    res = smoke(rig)
    assert res.rc == 1
    assert res.last.startswith("SMOKE_FAILED")
    f = fails(res)
    assert any(x.startswith("host nginx: a console or upload path is not routed as such") for x in f), f
    assert "FAIL host nginx console (cluster) /api/v1/clusters/acme-lab/vms/node1/224/console/ws -> location /" in res.out
    assert "FAIL host nginx upload (cluster) /api/v1/clusters/acme-lab/nodes/node1/storage/local/upload -> location /: client_max_body_size 1m" in res.out
    assert any("2 MiB upload (cluster form) -> 413" in x for x in f), f
    # the old-form paths are fine, as they were then: the failure is pinned to the cluster-scoped ones
    assert "ok   host nginx console (legacy)" in res.out
    # the checks the old routine ran still pass: that is why nothing caught it
    for ok in ("loopback /healthz", "no session: /api/v1/me -> 401", "no session: /api/v1/clusters -> 401"):
        assert any(l.startswith("ok   " + ok) for l in res.out.splitlines()), ok


def test_the_0828_failure_seen_from_the_api(rig):
    """The same failure one hop further: the upgrade reached the API as a plain GET and got 404 "unmatched"."""
    rig.set(gate_ws_routed={"old": True, "cluster": False})
    res = smoke(rig)
    assert res.rc == 1
    f = fails(res)
    assert any(x.startswith("API: websocket upgrade (cluster form)") and "route 'unmatched'" in x and "status 404" in x
               for x in f), f


def test_a_plain_get_refused_for_auth_is_not_enough(rig):
    """A dropped upgrade on a path that happens to be refused for auth (401) must still fail: the access line must
    come from the console websocket handler."""
    rig.set(gate_ws_routed={"cluster": False}, gate_ws_plain_401=True)
    res = smoke(rig)
    assert res.rc == 1
    assert any("websocket upgrade (cluster form)" in x and "route 'unmatched'" in x for x in fails(res))


def test_app_nginx_without_the_cluster_regexes_fails(rig):
    rig.set(container_conf=str(PRE_CLU01_CONTAINER), gate_upload_status={"cluster": 413})
    res = smoke(rig)
    assert res.rc == 1
    f = fails(res)
    assert any(x.startswith("app nginx") for x in f), f
    assert any("2 MiB upload (cluster form)" in x and "no access line" in x for x in f), f


def test_upload_413_before_auth_at_the_api_fails(rig):
    rig.set(gate_upload_status={"old": 413})
    res = smoke(rig)
    assert res.rc == 1
    assert any("2 MiB upload (old form)" in x for x in fails(res))


def test_bundle_calling_a_route_the_api_lacks_fails(rig):
    rig.set(api_calls=json.dumps({"calls": ["/me", "/vms/{}/{}/console/ws", "/vms/{}/{}/teleport"]}))
    res = smoke(rig)
    assert res.rc == 1
    f = fails(res)
    assert any(x.startswith("route families:") and "/vms/{}/{}/teleport" in x for x in f), f


def test_missing_api_calls_json_fails_unless_legacy_ok(rig):
    rig.set(api_calls=None)
    res = smoke(rig)
    assert res.rc == 1 and any("no /usr/share/nginx/html/api-calls.json" in x for x in fails(res))
    res = smoke(rig, "--legacy-ok")
    assert res.rc == 0, res.out
    assert "skip route families" in res.out


def test_wrong_version_or_ref_fails(rig):
    res = rig.smoke("--version", "2026.12.15-1", "--ref", rig.running)
    assert res.rc == 1
    assert any("loopback /healthz" in x and "expected '2026.12.15-1'" in x for x in fails(res))
    res = rig.smoke("--version", "2026.12.14-1", "--ref", "0" * 40)
    assert res.rc == 1


def test_no_session_answers_checked(rig):
    rig.set(public_api_status=302)  # oauth2-proxy without api_routes: a redirect to Microsoft instead of 401
    res = smoke(rig)
    assert res.rc == 1
    assert any("no session: /api/v1/me -> 302" in x for x in fails(res))


COPIES = "/cluster/backup-copies"


def connect_backup_server(rig, value="/etc/overvisor/pbs"):
    p = rig.opt / ".env"
    p.write_text(p.read_text() + f"OVERVISOR_PBS_SECRETS_DIR={value}\n")


def test_a_connected_backup_server_adds_a_check_and_a_route_family(rig):
    rig.set(routecheck="record")
    res = smoke(rig)
    assert res.last == "SMOKE_OK 16 checks" and COPIES not in res.out and COPIES not in rig.state()["routecheck_in"]["calls"]
    connect_backup_server(rig)
    res = smoke(rig)
    assert res.last == "SMOKE_OK 17 checks" and f"ok   no session: /api/v1{COPIES} -> 401" in res.out
    before = json.loads(rig.scenario["api_calls"])["calls"]
    assert rig.state()["routecheck_in"]["calls"] == sorted([*before, COPIES])
    rig.set(api_calls=json.dumps({"calls": [*before, COPIES]}))   # the bundle calls it itself: counted once
    smoke(rig)
    assert rig.state()["routecheck_in"]["calls"] == sorted([*before, COPIES])
    rig.set(public_api_status=200)
    assert f"no session: /api/v1{COPIES} -> 200, expected 401" in fails(smoke(rig))


def test_a_connected_backup_server_needs_the_route_in_the_api(rig):
    """Against this API's real route table: without the route the smoke test fails and names it."""
    from app.routecheck import route_table

    connect_backup_server(rig)
    res = smoke(rig)
    if COPIES in route_table():
        assert res.last == "SMOKE_OK 17 checks"
    else:
        assert any(f.startswith("route families:") and COPIES in f for f in fails(res)), res.out


def test_dev_null_is_no_backup_server(rig):
    connect_backup_server(rig, "/dev/null")
    assert smoke(rig).last == "SMOKE_OK 16 checks"


def test_public_site_down_fails(rig):
    rig.set(public_down=True)
    res = smoke(rig)
    assert res.rc == 1
    assert any("through host nginx: curl failed" in x for x in fails(res))


def test_smoke_reads_no_secret_and_changes_nothing(rig):
    res = smoke(rig)
    assert res.rc == 0
    assert res.mutations() == []
    # nginx -T is the only way it looks at host nginx; it never opens a file under /etc/overvisor
    assert ["-n", "nginx", "-T"] in res.cmds("sudo")
    assert not [c for c in res.calls if any("/etc/overvisor" in a for a in c["argv"])]


def test_a_cluster_with_access_says_nothing_to_a_websocket_without_a_sign_in(rig):
    """The router refuses it as if the cluster did not exist, before the console's handler. It came as a websocket: nothing was dropped."""
    rig.set(gate_ws_access="missing token")
    res = smoke(rig)
    assert res.rc == 0, res.out
    assert res.out.count("told nothing (404)") == 2


def test_an_unknown_cluster_is_still_a_failure(rig):
    rig.set(gate_ws_access="not_found")
    res = smoke(rig)
    assert res.rc == 1
    assert len([x for x in fails(res) if x.startswith("API: websocket upgrade") and "status 404" in x]) == 2


def test_the_router_writes_the_line_that_the_smoke_test_reads(monkeypatch):
    """The two are written apart: the router's real access line goes through the real reader."""
    path = "/api/v1/clusters/acme-lab/vms/smoke/1/console/ws"
    tool = Path(__file__).resolve().parents[2] / "scripts" / "deploytool.py"
    for note, rc in (("missing token", 0), ("not_found", 1)):
        lines: list[str] = []
        monkeypatch.setattr(main.access_log, "info", lines.append)
        main.ws_access({"path": path, "overvisor.cluster": "acme-lab"}, 404, note, None)
        assert len(lines) == 1
        r = subprocess.run([sys.executable, str(tool), "api-log", "--path", path, "--route", "/api/v1/vms/{node}/{vmid}/console/ws", "--status", "401"],
                           input=lines[0] + "\n", capture_output=True, text=True)
        assert r.returncode == rc, r.stdout + r.stderr
