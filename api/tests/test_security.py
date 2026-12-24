# SPDX-License-Identifier: AGPL-3.0-or-later
"""Who may call, the token never leaking, GET only upstream, the access log."""
import json
import logging
from pathlib import Path

import pytest

from app.config import ConfigError, Settings, load_settings, read_token, tls_context
from app.main import create_app
from tests import entra
from tests.conftest import APP_IP, ENDPOINTS, OPS_SECRET, OPS_TOKEN_ID, ORIGIN, SECRET, TOKEN_ID

# load_settings needs a site.json; this one holds only what is required there, the rest is in the environment.
SITE_MINIMAL = Path(__file__).with_name("site_minimal.json")
GUIDS = {"OVERVISOR_SITE_FILE": str(SITE_MINIMAL),
         "OVERVISOR_TENANT_ID": entra.TENANT, "OVERVISOR_ORIGIN": ORIGIN, "OVERVISOR_CLIENT_ID": entra.CLIENT,
         "OVERVISOR_VIEW_GROUP": entra.VIEW, "OVERVISOR_ADMIN_GROUP": entra.ADMIN}

ROUTES = ["/api/v1/cluster/resources", "/api/v1/cluster/status", "/api/v1/cluster/ha/status", "/api/v1/cluster/ha/rules",
          "/api/v1/nodes", "/api/v1/storage/config", "/api/v1/nodes/node2/storage", "/api/v1/vms/node2/218",
          "/api/v1/vms/node2/218/rrd?timeframe=hour", "/api/v1/live", "/api/v1/remotes", "/api/v1/meta",
          "/api/v1/vms/node2/218/ips", "/api/v1/ips"]  # UI-02


@pytest.mark.parametrize("ip", ["172.31.255.2", "172.31.255.1", "127.0.0.1", "10.20.0.40", "172.31.255.33"])
def test_only_the_app_container_may_call(make, upstream, ip):
    c = make(client_ip=ip)
    for path in ROUTES:
        r = c.get(path)
        assert (r.status_code, r.json()) == (403, {"error": "forbidden"}), path
    assert upstream.calls == []


def test_healthz_from_loopback_for_the_container_healthcheck(make):
    assert make(client_ip="127.0.0.1").get("/healthz").status_code == 200
    assert make(client_ip="172.31.255.2").get("/healthz").status_code == 403


def test_every_upstream_request_is_a_get_with_the_token_header(make, upstream):
    c = make()
    for path in ROUTES:
        assert c.get(path).status_code == 200, path
    assert upstream.calls
    assert {r.method for r in upstream.calls} == {"GET"}
    assert {r.headers["authorization"] for r in upstream.calls} == {f"PVEAPIToken={TOKEN_ID}={SECRET}"}
    assert all(r.url.scheme == "https" for r in upstream.calls)


def _everything_said(make, upstream, caplog, capsys, access_lines):
    caplog.set_level(logging.DEBUG)  # httpx, httpcore, uvicorn, fastapi: everything, at every level
    c = make()
    out = []
    for path in ROUTES + ["/api/v1/vms/node2/1", "/api/v1/vms/node4/218", "/nope"]:
        r = c.get(path, headers={"X-Forwarded-Email": "admin@acme.example"})
        out += [r.text, json.dumps(dict(r.headers))]
    upstream.broken[ENDPOINTS[0]] = 401
    c2 = make()
    r = c2.get("/api/v1/cluster/resources")
    out += [r.text, json.dumps(dict(r.headers))]
    upstream.broken.update({e: "connect" for e in ENDPOINTS})
    r = make().get("/api/v1/meta")
    out += [r.text, repr(c.app.state.client), str(c.app.state.client.__dict__.get("endpoints"))]
    captured = capsys.readouterr()
    return "\n".join(out + [caplog.text, captured.out, captured.err] + access_lines)


@pytest.fixture
def pve_lines():
    lines: list[str] = []

    class H(logging.Handler):
        def emit(self, record):
            lines.append(record.getMessage())

    h = H()
    logging.getLogger("overvisor.pve").addHandler(h)
    yield lines
    logging.getLogger("overvisor.pve").removeHandler(h)


def test_failures_are_logged_with_the_reason(make, upstream, pve_lines):
    upstream.broken[ENDPOINTS[0]] = "connect"
    upstream.broken[ENDPOINTS[1]] = 503
    make().get("/api/v1/cluster/resources")
    assert pve_lines[0].startswith(f"Proxmox {ENDPOINTS[0]} skipped for 60 s: ConnectError")
    assert pve_lines[1] == f"Proxmox {ENDPOINTS[1]} skipped for 60 s: HTTP 503"


def test_the_secret_never_appears_in_logs_or_responses(make, upstream, caplog, capsys, access_lines, pve_lines):
    said = _everything_said(make, upstream, caplog, capsys, access_lines + pve_lines)
    assert pve_lines, "the failover log wrote nothing"
    assert access_lines, "the access log wrote nothing"
    assert SECRET not in said
    assert SECRET.lower() not in said.lower()
    assert "PVEAPIToken" not in said


def test_config_errors_do_not_print_the_secret(tmp_path):
    bad = tmp_path / "tok"
    bad.write_text(SECRET + " and more\n")
    with pytest.raises(ConfigError) as e:
        read_token(str(bad))
    assert SECRET not in str(e.value)
    with pytest.raises(ConfigError) as e:
        read_token(str(tmp_path / "missing"))
    assert "missing" in str(e.value)


def test_create_app_reads_the_read_token_once_and_keeps_the_ops_token_while_its_file_is_unusable(
        settings, token_file, ops_token_file, upstream, jwks, clock):
    # The read token is read once at start. The ops token file is read before every write (review M2), but an
    # empty or unusable file (the script rewrites it in place) keeps the secret in use.
    from fastapi.testclient import TestClient

    from tests.conftest import WRITE_HEADERS
    app = create_app(settings, jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
    token_file.write_text("changed-afterwards")
    ops_token_file.write_text("")
    with TestClient(app, client=(APP_IP, 1)) as c:
        c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), role='admin')}"
        c.get("/api/v1/cluster/status")
        assert c.post("/api/v1/vms/node2/218/power", json={"action": "reboot"}, headers=WRITE_HEADERS).status_code == 202
    assert upstream.calls[0].headers["authorization"] == f"PVEAPIToken={TOKEN_ID}={SECRET}"
    assert upstream.writes[-1].headers["authorization"] == f"PVEAPIToken={OPS_TOKEN_ID}={OPS_SECRET}"


def test_ops_token_401_rereads_the_file_once_and_resends_only_with_a_new_secret(
        settings, ops_token_file, upstream, jwks, clock):
    import httpx
    from fastapi.testclient import TestClient

    from tests.conftest import WRITE_HEADERS
    new = "11111111-2222-4333-8444-555555555555"
    app = create_app(settings, jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
    old_auth = f"PVEAPIToken={OPS_TOKEN_ID}={OPS_SECRET}"

    def hook(r):
        # Proxmox has the new token only; the file changes between the API's read and Proxmox's answer.
        if r.headers.get("authorization") == old_auth:
            ops_token_file.write_text(new)
            return httpx.Response(401, json={"data": None})
        return None
    upstream.hook = hook
    with TestClient(app, client=(APP_IP, 1)) as c:
        c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), role='admin')}"
        r = c.post("/api/v1/vms/node2/218/power", json={"action": "reboot"}, headers=WRITE_HEADERS)
        assert r.status_code == 202, r.text
        posts = [w for w in upstream.writes if w.method == "POST"]
        assert [w.headers["authorization"] for w in posts] == [old_auth, f"PVEAPIToken={OPS_TOKEN_ID}={new}"]
        # A 401 with no new secret in the file: not sent again, 502.
        upstream.hook = lambda r: httpx.Response(401, json={"data": None}) if r.method == "POST" else None
        n = len([w for w in upstream.writes if w.method == "POST"])
        r = c.post("/api/v1/vms/node2/218/power", json={"action": "reboot"}, headers=WRITE_HEADERS)
        assert r.status_code == 502
        assert len([w for w in upstream.writes if w.method == "POST"]) == n + 1


def test_access_log_is_one_json_line_per_request(make, upstream, access_lines):
    c = make()
    c.get("/api/v1/cluster/resources", headers={"X-Forwarded-Email": "admin@acme.example", "Cookie": "_overvisor_oauth2=abc"})
    c.get("/api/v1/cluster/resources", headers={"X-Forwarded-Email": "admin@acme.example"})
    make(client_ip="172.31.255.2").get("/api/v1/meta")
    a, b, denied = (json.loads(x) for x in access_lines)
    assert set(a) >= {"time", "user", "route", "status", "upstream_ms", "endpoint", "cache"}
    # ACT-01: the user comes from the verified ID token; X-Forwarded-Email is ignored.
    assert (a["user"], a["oid"], a["route"], a["status"], a["endpoint"], a["cache"]) == (
        entra.USER, entra.OID, "/api/v1/cluster/resources", 200, ENDPOINTS[0], "miss")
    assert a["upstream_ms"] >= 0 and b["cache"] == "hit" and b["upstream_calls"] == 0
    assert (denied["status"], denied["user"], denied["client"]) == (403, "-", "172.31.255.2")
    assert "abc" not in "\n".join(access_lines) and "_overvisor_oauth2" not in "\n".join(access_lines)  # never headers wholesale


def test_the_default_config_paths():
    """conftest.py moves both defaults out of the way for every test, so the shipped values are read from the source."""
    for module in ("clusters", "site"):
        text = (Path(__file__).parents[1] / "app" / f"{module}.py").read_text()
        assert f'\nDEFAULT_FILE = "/etc/overvisor/{module}.json"\n' in text


def test_settings_from_env():
    s = load_settings({"PVE_ENDPOINTS": ",".join(ENDPOINTS), "PVE_TOKEN_ID": TOKEN_ID, **GUIDS})
    assert s.endpoints == ENDPOINTS and s.token_file == "/run/secrets/pve_token" and s.ca_file == "/run/secrets/pve-root-ca.pem"
    assert s.app_ip == "172.31.255.3"
    # the tenant and the origin as set (GEN-01: neither has a default); ACT-01 defaults: ops token and paths
    assert s.tenant_id == entra.TENANT and s.origin == ORIGIN
    assert (s.ops_token_id, s.ops_token_file) == ("overvisor-ops@pve!console", "/run/secrets/pve_ops_token")
    assert s.audit_dir == "/var/lib/overvisor-api/audit" and s.writes_per_minute == 30
    assert (s.client_id, s.view_group, s.admin_group) == (entra.CLIENT, entra.VIEW, entra.ADMIN)


ONE = "https://10.20.0.22:8006"


# GEN-01: with the reason, so that a case cannot pass because something else in it is missing.
@pytest.mark.parametrize("env,why", [
    ({**GUIDS, "PVE_ENDPOINTS": "http://10.20.0.22:8006", "PVE_TOKEN_ID": TOKEN_ID}, "not an https://host:port"),
    ({**GUIDS, "PVE_ENDPOINTS": "https://10.20.0.22:8006/api2", "PVE_TOKEN_ID": TOKEN_ID}, "not an https://host:port"),
    ({**GUIDS, "PVE_ENDPOINTS": "", "PVE_TOKEN_ID": TOKEN_ID}, "PVE_ENDPOINTS is empty"),
    ({**GUIDS, "PVE_ENDPOINTS": ONE, "PVE_TOKEN_ID": "root@pam"}, "PVE_TOKEN_ID must look like"),
    ({**GUIDS, "PVE_ENDPOINTS": ONE, "PVE_TOKEN_ID": TOKEN_ID, "OVERVISOR_GATE_APP_IP": "0.0.0.0/0"}, "GATE_APP_IP"),
    # ACT-01
    ({**{k: v for k, v in GUIDS.items() if "GROUP" not in k and "CLIENT" not in k}, "PVE_ENDPOINTS": ONE,
      "PVE_TOKEN_ID": TOKEN_ID}, "OVERVISOR_CLIENT_ID is not set"),  # no client id / groups
    ({**GUIDS, "PVE_ENDPOINTS": ONE, "PVE_TOKEN_ID": TOKEN_ID, "OVERVISOR_ADMIN_GROUP": "admins"}, "a GUID"),
    ({**GUIDS, "PVE_ENDPOINTS": ONE, "PVE_TOKEN_ID": TOKEN_ID, "OVERVISOR_ADMIN_GROUP": entra.VIEW}, "must be different groups"),
    ({**GUIDS, "PVE_ENDPOINTS": ONE, "PVE_TOKEN_ID": TOKEN_ID, "OVERVISOR_ORIGIN": "http://x"}, "must look like https://host"),
    ({**GUIDS, "PVE_ENDPOINTS": ONE, "PVE_TOKEN_ID": TOKEN_ID, "PVE_OPS_TOKEN_ID": TOKEN_ID}, "must not be the read token"),
    ({**GUIDS, "PVE_ENDPOINTS": ONE, "PVE_TOKEN_ID": TOKEN_ID, "PVE_OPS_TOKEN_ID": "ops"}, "PVE_OPS_TOKEN_ID must look like"),
])
def test_bad_settings_stop_the_process(env, why):
    with pytest.raises(ConfigError) as e:
        load_settings(env)
    assert why in str(e.value)


def test_tls_always_verifies(tmp_path):
    import ssl

    import certifi
    ctx = tls_context(certifi.where())
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    with pytest.raises(ConfigError):
        tls_context(str(tmp_path / "no-such-ca.pem"))


def test_the_client_refuses_a_non_verifying_context(settings):
    import ssl

    from app.pve import PveClient
    weak = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    weak.check_hostname = False  # noqa: the point of this test
    with pytest.raises(ValueError):
        PveClient(settings.endpoints, TOKEN_ID, SECRET, weak)


def test_empty_tenant_from_compose_means_the_one_in_site_json(tmp_path):
    """GEN-01: there is no default tenant. Empty in the environment: site.json's; in neither: the process stops."""
    env = {"PVE_ENDPOINTS": ",".join(ENDPOINTS), "PVE_TOKEN_ID": TOKEN_ID, **GUIDS, "OVERVISOR_TENANT_ID": ""}
    with pytest.raises(ConfigError) as e:
        load_settings(env)
    assert "OVERVISOR_TENANT_ID is not set" in str(e.value)
    p = tmp_path / "site.json"
    p.write_text(json.dumps({**json.loads(SITE_MINIMAL.read_text()), "sign_in": {"tenant_id": entra.TENANT}}))
    assert load_settings({**env, "OVERVISOR_SITE_FILE": str(p)}).tenant_id == entra.TENANT
