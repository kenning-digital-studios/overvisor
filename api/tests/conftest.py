# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import logging
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import certifi
import httpx
import pytest
import respx
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import Settings, tls_context  # noqa: E402
from app.site import load_site  # noqa: E402
from app.main import _setup_logging, create_app  # noqa: E402
from app.pve import PveClient  # noqa: E402
from app.pve_ops import PveOpsClient  # noqa: E402
from tests import entra, pvemock  # noqa: E402

ENDPOINTS = ("https://10.20.0.22:8006", "https://10.20.0.24:8006", "https://10.20.0.25:8006", "https://10.20.0.21:8006")
TOKEN_ID = "overvisor@pve!console"
# A made-up secret, distinctive enough to find in any output. Not a real token.
SECRET = "5eC7e7aa-0000-4bad-beef-tEsTsEcReT0001"
APP_IP = "172.31.255.3"
OPS_TOKEN_ID = "overvisor-ops@pve!console"
# Made up, like SECRET. Not a real token.
OPS_SECRET = "0b5eC7e7-0000-4bad-beef-tEsTsEcReT0002"
ORIGIN = "https://overvisor.acme.example"
SITE_FILE = str(Path(__file__).resolve().parents[2] / "deploy/examples/site.json")  # the shipped example
WRITE_HEADERS = {"X-Overvisor-Intent": "1", "Origin": ORIGIN}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t

    def wall(self) -> float:
        return 1_791_187_200.0 + self.t  # 2026-10-05 08:00 UTC, moving with the monotonic clock


@dataclass
class Upstream:
    """Records every request that reaches the mocked cluster and lets a test break endpoints."""
    calls: list[httpx.Request] = field(default_factory=list)
    # endpoint (https://ip:port) -> "connect" | "timeout" | int status | callable(request) -> httpx.Response
    broken: dict[str, object] = field(default_factory=dict)
    override: Callable[[str, dict], tuple[int, object] | None] | None = None
    # ACT-01: every request made with the ops token or with a method other than GET, and the mocked task table.
    writes: list[httpx.Request] = field(default_factory=list)
    # hook(request) -> httpx.Response | None, called first; may raise httpx errors to simulate network failures.
    hook: Callable[[httpx.Request], httpx.Response | None] | None = None
    cluster: "pvemock.Cluster" = field(default_factory=lambda: pvemock.Ops01Cluster())

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if request.method != "GET" or request.headers.get("authorization", "").startswith(f"PVEAPIToken={OPS_TOKEN_ID}="):
            self.writes.append(request)
        if self.hook:
            got = self.hook(request)
            if got is not None:
                return got
        endpoint = f"{request.url.scheme}://{request.url.host}:{request.url.port}"
        how = self.broken.get(endpoint)
        if how == "connect":
            raise httpx.ConnectError("connection refused", request=request)
        if how == "timeout":
            raise httpx.ReadTimeout("timed out", request=request)
        if isinstance(how, int):
            return httpx.Response(how, json={"data": None})
        assert request.url.path.startswith("/api2/json/")
        path = request.url.path[len("/api2/json"):]
        params = dict(request.url.params)
        if request.method in ("POST", "PUT"):
            from urllib.parse import parse_qsl
            params = dict(parse_qsl(request.content.decode(), keep_blank_values=True))
        # which token asked (pvemock lists backup volumes to the ops token only, as Proxmox does)
        self.cluster.token = "ops" if request.headers.get("authorization", "").startswith(f"PVEAPIToken={OPS_TOKEN_ID}=") else "read"
        got = self.override(path, params) if self.override else None
        if not got and request.method != "GET":
            got = self.cluster.write(request.method, path, params)
        if not got:
            got = self.cluster.read(path, params)
        status, body = got if got else pvemock.answer(path, params)
        return httpx.Response(status, json=body)

    def ops_calls(self) -> list[tuple[str, str, dict]]:
        """(method, path, params) of every request sent with the ops token."""
        from urllib.parse import parse_qsl
        out = []
        for r in self.writes:
            params = dict(parse_qsl(r.content.decode())) if r.method in ("POST", "PUT") else dict(r.url.params)
            out.append((r.method, r.url.path[len("/api2/json"):], params))
        return out

    def endpoints_called(self) -> list[str]:
        return [f"https://{c.url.host}:{c.url.port}" for c in self.calls]


# No test may read the machine's own installation: a host that runs Overvisor has a real /etc/overvisor.
HOST_CONFIG = "/etc/overvisor"
_host_reads: list[str] = []


def _watch_host_config(event: str, args: tuple) -> None:
    if event == "open" and isinstance(args[0], str) and args[0].startswith(HOST_CONFIG):
        _host_reads.append(args[0])


sys.addaudithook(_watch_host_config)


@pytest.fixture(autouse=True)
def no_host_config(monkeypatch, tmp_path_factory):
    """The two default paths point into an empty directory, as on a machine without Overvisor; opening the real ones
    in this process fails the test. The defaults themselves: test_security.py::test_the_default_config_paths."""
    empty = tmp_path_factory.getbasetemp() / "no-etc-overvisor"
    monkeypatch.setattr("app.clusters.DEFAULT_FILE", str(empty / "clusters.json"))
    monkeypatch.setattr("app.config.SITE_FILE", str(empty / "site.json"))
    _host_reads.clear()
    yield
    assert not _host_reads, f"the test opened this machine's own configuration: {_host_reads}"


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def upstream():
    up = Upstream()
    # Every request must hit this mock; anything else (another method, another host) is an error.
    with respx.mock(assert_all_called=False, assert_all_mocked=True) as router:
        router.route(host__regex=r"^10\.20\.0\.2[1-5]$", port=8006).mock(side_effect=up.handler)
        up.router = router  # OPS-01: tests add routes (the monitoring's alerts API) to the same router
        yield up


@pytest.fixture
def token_file(tmp_path):
    p = tmp_path / "pve_token"
    p.write_text(SECRET)
    return p


@pytest.fixture
def ops_token_file(tmp_path):
    p = tmp_path / "pve_ops_token"
    p.write_text(OPS_SECRET)
    return p


@pytest.fixture
def audit_dir(tmp_path):
    d = tmp_path / "audit"
    d.mkdir()
    return d


@pytest.fixture
def state_dir(tmp_path):
    d = tmp_path / "state"
    d.mkdir()
    return d


@pytest.fixture
def settings(token_file, ops_token_file, audit_dir, state_dir):
    return Settings(endpoints=ENDPOINTS, token_id=TOKEN_ID, token_file=str(token_file), ca_file=certifi.where(),
                    app_ip=APP_IP, version="2026.10.05-1", ref="0" * 40, tenant_id=entra.TENANT,
                    client_id=entra.CLIENT, view_group=entra.VIEW, admin_group=entra.ADMIN,
                    ops_token_id=OPS_TOKEN_ID, ops_token_file=str(ops_token_file), audit_dir=str(audit_dir),
                    state_dir=str(state_dir), origin=ORIGIN, site=load_site(SITE_FILE),
                    cluster_id="acme-lab", cluster_site="Head office", job_poll_seconds=0.005, job_task_timeout=5.0)


@pytest.fixture
def jwks():
    """The fake tenant's published keys; tests can rotate or break them."""
    return entra.Jwks()


@pytest.fixture
def access_lines():
    lines: list[str] = []

    class H(logging.Handler):
        def emit(self, record):
            lines.append(record.getMessage())

    h = H()
    _setup_logging()  # it sets the level only while there is no handler: in a process whose first app comes after this, nothing was recorded
    logging.getLogger("overvisor.access").addHandler(h)
    yield lines
    logging.getLogger("overvisor.access").removeHandler(h)


@pytest.fixture
def make(settings, clock, upstream, jwks):
    """make(client_ip=APP_IP, role="admin"|"viewer"|None, writes=True) -> TestClient for a fresh app on the mocked
    cluster, sending a valid ID token for that role (None: no Authorization header)."""
    made = []

    def _make(client_ip: str = APP_IP, with_settings: Settings | None = None, role: str | None = "viewer",
              writes: bool = True, token: str | None = None, nodes_known: bool = True):
        s = with_settings or settings
        pve = PveClient(s.endpoints, s.token_id, s.token_file and Path(s.token_file).read_text(), tls_context(s.ca_file),
                        penalty_seconds=s.penalty_seconds, clock=clock)
        ops = PveOpsClient(s.endpoints, s.ops_token_id, OPS_SECRET, tls_context(s.ca_file), clock=clock) if writes else None
        app = create_app(s, client=pve, ops=ops, jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
        if nodes_known:  # as after the first request; tests/test_site.py covers the first one
            app.state.clusters[app.state.default_cluster].app.state.known_nodes.update(pvemock.NODES)
        tc = TestClient(app, client=(client_ip, 50000), base_url="http://overvisor-api:8000")
        if token is None and role is not None:
            token = jwks.token(clock.wall(), role=role)
        if token is not None:
            tc.headers["Authorization"] = f"Bearer {token}"
        tc.__enter__()
        made.append(tc)
        return tc

    yield _make
    for tc in made:
        tc.__exit__(None, None, None)
