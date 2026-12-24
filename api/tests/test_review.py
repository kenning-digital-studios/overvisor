# SPDX-License-Identifier: AGPL-3.0-or-later
"""ACT-01: regression tests for its review. The ones marked REVIEW-n each prove a problem that was found and is now fixed;
the others pin down behaviour that is right.
"""
import json

import pytest

from tests import entra
from tests.conftest import WRITE_HEADERS

H = WRITE_HEADERS


@pytest.fixture
def admin(make):
    return make(role="admin")


def audit_lines(audit_dir):
    out = []
    for p in sorted(audit_dir.iterdir()):
        out += [json.loads(x) for x in p.read_text().splitlines()]
    return out


def sent(upstream):
    return [c for c in upstream.ops_calls() if c[0] != "GET"]


# ---- REVIEW-1: `$` in Python regexes matches before a trailing newline -------------------------------------------
# Every format check in app/writes.py uses re.match with a `...$` pattern, so "value\n" passes. SAFE_VALUE in
# app/pve_ops.py allows \n, so the newline reaches Proxmox, whose own Perl checks (`m/^...$/`) have the same hole.

@pytest.mark.parametrize("body", [
    {"name": "pre-upgrade\n"},                      # snapshot name → snapname (a [section] header in the VM config)
], ids=["snapshot-name"])
def test_review1_snapshot_name_with_trailing_newline_is_refused(admin, upstream, body):
    r = admin.post("/api/v1/vms/node2/218/snapshots", headers=H, json=body)
    assert r.status_code == 400, f"{r.status_code}: Proxmox got {sent(upstream)}"
    assert sent(upstream) == []


@pytest.mark.parametrize("body", [
    {"name": "shop1\n"},
    {"tags": ["app\n"]},
], ids=["vm-name", "tag"])
def test_review1_options_with_trailing_newline_are_refused(admin, upstream, body):
    r = admin.put("/api/v1/vms/node2/218/options", headers=H, json=body)
    assert r.status_code == 400, f"{r.status_code}: Proxmox got {sent(upstream)}"
    assert sent(upstream) == []


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/api/v1/vms/node2/218/snapshots/pre-upgrade%0A/rollback", {"confirm": "shop1"}),
    ("DELETE", "/api/v1/vms/node2/218/snapshots/pre-upgrade%0A", None),
], ids=["rollback", "delete"])
def test_review1_snapshot_path_name_with_trailing_newline_is_a_clean_400(make, upstream, audit_dir, method, path, body):
    # snap() accepts "pre-upgrade\n". What stops it is luck further down: SAFE_PATH (mid-path newline, rollback) or
    # httpx refusing the URL (trailing newline, delete). Both surface as an unhandled exception (500) after the
    # attempt line was written, not as the route's own 400.
    from fastapi.testclient import TestClient
    admin = make(role="admin")
    quiet = TestClient(admin.app, raise_server_exceptions=False, client=("172.31.255.3", 50000),
                       base_url="http://overvisor-api:8000", headers=dict(admin.headers))
    r = quiet.request(method, path, headers=H, json=body)
    assert sent(upstream) == []
    assert r.status_code == 400, f"{r.status_code}; audit {[(e['phase'], e.get('result')) for e in audit_lines(audit_dir)]}"


def test_review1_migrate_target_with_trailing_newline_is_refused(admin, upstream):
    # Before anything has called /cluster/status, check_node falls back to ^pve[0-9]+$, which "node4\n" also matches.
    r = admin.post("/api/v1/vms/node2/218/migrate", headers=H, json={"target": "node4\n", "online": True})
    assert r.status_code == 400, f"{r.status_code}: Proxmox got {upstream.ops_calls()}"
    assert upstream.ops_calls() == []


# ---- REVIEW-2: the GET migrate check is a state-changing, ops-token route without the CSRF check ---------------------

def test_review2_migrate_check_without_intent_header_is_refused(admin, upstream, audit_dir):
    # A top-level cross-site navigation carries the SameSite=Lax session cookie, so oauth2-proxy adds the ID token.
    r = admin.get("/api/v1/vms/node2/218/migrate?target=node4", headers={"Origin": "https://evil.example"})
    assert r.status_code == 403, f"{r.status_code}; ops calls {upstream.ops_calls()}; audit lines {len(audit_lines(audit_dir))}"


def test_review2_migrate_check_is_rate_limited(admin, upstream, audit_dir):
    # Each check is two audit lines (fsync'd) and one ops-token call; nothing bounds how many.
    codes = [admin.get("/api/v1/vms/node2/218/migrate?target=node4").status_code for _ in range(40)]
    assert 429 in codes, f"40 checks: {set(codes)}; {len(audit_lines(audit_dir))} audit lines"


# ---- REVIEW-3: JWKS fetch failures are not rate limited ----------------------------------------------------------

def test_review3_keys_endpoint_down_is_not_asked_on_every_request(make, jwks, clock):
    c = make(role="viewer")
    assert c.get("/api/v1/meta").status_code == 200
    jwks.fail = True
    clock.t += 3601
    c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall())}"
    before = jwks.fetches
    for _ in range(10):
        assert c.get("/api/v1/meta").status_code == 200
    # Each of these waits for a fetch (up to 5 s in production, serialised by the lock) while Entra is unreachable.
    assert jwks.fetches - before <= 1, f"{jwks.fetches - before} fetches for 10 requests"


def test_review3_unknown_kid_while_keys_endpoint_down_is_not_a_fetch_per_request(make, jwks, clock):
    c = make(role="viewer")
    assert c.get("/api/v1/meta").status_code == 200
    jwks.fail = True
    clock.t += 31
    before = jwks.fetches
    for i in range(10):
        bad = jwks.token(clock.wall(), key=entra.KEY_EVIL, kid=f"nope-{i}")
        assert c.get("/api/v1/meta", headers={"Authorization": f"Bearer {bad}"}).status_code == 401
    assert jwks.fetches - before <= 1, f"{jwks.fetches - before} fetches for 10 requests"


# ---- REVIEW-4: body validation runs before the CSRF and role checks ----------------------------------------------

def test_review4_viewer_gets_403_not_400_for_a_bad_body(make, upstream):
    viewer = make(role="viewer")
    r = viewer.post("/api/v1/vms/node2/218/power", headers=H, json={"action": "explode"})
    assert r.status_code == 403, f"{r.status_code} {r.text}"


def test_review4_missing_intent_gets_403_not_400_for_a_bad_body(admin, upstream):
    r = admin.post("/api/v1/vms/node2/218/power", json={"action": "explode"})
    assert r.status_code == 403, f"{r.status_code} {r.text}"


# ---- checked and fine ---------------------------------------------------------------------------------------------

def test_fine_backup_never_sends_root_only_parameters(admin, upstream):
    for extra in ("tmpdir", "dumpdir", "script", "job-id", "job_id", "prune-backups", "bwlimit", "stop", "compress"):
        r = admin.post("/api/v1/vms/node2/218/backup", headers=H, json={"storage": "backup-a", extra: "x"})
        assert r.status_code == 400, extra
    assert sent(upstream) == []


def test_fine_storage_path_traversal_is_refused(admin, upstream):
    for storage in ("../../etc", "backup-a/..", "pbs main", "backup-a;x"):
        r = admin.post("/api/v1/vms/node2/218/backup", headers=H, json={"storage": storage})
        assert r.status_code == 400, storage
    assert sent(upstream) == []


def test_fine_token_in_query_or_cookie_is_not_accepted(make, jwks, clock):
    c = make(role=None)
    t = jwks.token(clock.wall(), role="admin")
    assert c.get(f"/api/v1/me?access_token={t}").status_code == 401
    assert c.get("/api/v1/me", headers={"Cookie": f"_overvisor_oauth2={t}"}).status_code == 401
    assert c.get("/api/v1/me", headers={"X-Forwarded-Access-Token": t, "X-Forwarded-Email": "x@y"}).status_code == 401


def test_fine_x_forwarded_for_does_not_open_the_gate(make):
    c = make(client_ip="172.31.255.2", role="admin")
    assert c.get("/api/v1/me", headers={"X-Forwarded-For": "172.31.255.3", "X-Real-IP": "172.31.255.3"}).status_code == 403


def test_fine_access_token_style_token_for_another_audience_is_refused(make, jwks, clock):
    t = jwks.token(clock.wall(), role="admin", aud="00000003-0000-0000-c000-000000000000")  # Graph
    assert make(role=None, token=t).get("/api/v1/me").status_code == 401


def test_fine_kid_injection_does_not_reach_the_fetcher(make, jwks, clock):
    c = make(role=None)
    for kid in ("../../keys", "kid-a\x00", "x" * 5000):
        t = jwks.token(clock.wall(), role="admin", kid=kid)
        assert c.get("/api/v1/me", headers={"Authorization": f"Bearer {t}"}).status_code == 401


# ---- REVIEW-5: the ops token is read once at start; a remint by the script is not picked up ----------------------

def test_review5_ops_token_file_change_is_picked_up_without_a_restart(settings, ops_token_file, upstream, jwks, clock):
    # Set-OvervisorOpsToken.ps1 remints (removes the old token, writes a new secret to the file) whenever the file
    # and the 1Password item differ or one is missing. The running API keeps sending the removed token.
    from fastapi.testclient import TestClient
    from app.main import create_app
    from app.pve import PveClient
    from app.config import tls_context
    from pathlib import Path
    pve = PveClient(settings.endpoints, settings.token_id, Path(settings.token_file).read_text(),
                    tls_context(settings.ca_file), clock=clock)
    app = create_app(settings, client=pve, ops=True, jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
    new = "11111111-2222-4333-8444-555555555555"
    ops_token_file.write_text(new)  # what the script's `install … /dev/stdin <path>` does on the Docker host
    with TestClient(app, client=("172.31.255.3", 50000), base_url="http://overvisor-api:8000") as c:
        c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), role='admin')}"
        r = c.post("/api/v1/vms/node4/214/power", headers=H, json={"action": "start"})
    assert r.status_code == 202
    used = {w.headers["authorization"] for w in upstream.writes}
    assert used == {f"PVEAPIToken={settings.ops_token_id}={new}"}, "the API still sends the secret it read at start"
