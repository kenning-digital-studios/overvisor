# SPDX-License-Identifier: AGPL-3.0-or-later
"""deploy.sh: faults that were found and fixed.

--check from a separate clone:
  - three release checks read the clone's .env (there is none) instead of the live deployment's;
  - "host nginx: 2 MiB upload -> 502": oauth2-proxy answers 401 at once and closes, host nginx (still streaming the
    body, proxy_request_buffering off) logs a broken pipe and answers 502. Correct behaviour, not a routing fault;
  - "API: websocket upgrade … no access line": the probe's Sec-WebSocket-Key decoded to 17 bytes, not 16, so uvicorn's
    websockets handshake answered 400 before the app saw it. A probe fault, not a product fault (proven here against
    the real API under uvicorn).
"""

from __future__ import annotations

import base64
import io
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from tests.deployharness import PRE_CLU01_SITE, ROOT, Rig, git

pytestmark = pytest.mark.skipif(shutil.which("flock") is None, reason="deploy.sh needs flock (util-linux)")

SMOKE = (ROOT / "scripts/smoke.sh").read_text()
OLD_KEY = "c21va2UtdGVzdC1rZXktMDE="   # the key smoke.sh once sent (17 bytes)


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def smoke(rig, *args):
    return rig.smoke("--version", "2026.12.14-1", "--ref", rig.running, *args)


def fails(res):
    return [l[5:] for l in res.out.splitlines() if l.startswith("FAIL ")]


# ================================================================ --check from a separate clone

def separate_clone(rig: Rig) -> Path:
    """A clone of the branch, with no .env ."""
    clone = rig.tmp / "pm-check"
    git(rig.tmp, "clone", "-q", str(rig.origin), str(clone))
    git(clone, "checkout", "-q", "--detach", rig.target)
    assert not (clone / ".env").exists()
    return clone


def check_from(rig: Rig, clone: Path, **env):
    return rig._run(["bash", str(clone / "scripts/deploy.sh"), "--check"], **env)


def test_check_from_a_separate_clone_reads_the_live_deployment(rig):
    clone = separate_clone(rig)
    res = check_from(rig, clone)
    assert res.last.startswith("CHECK_OK"), res.out[-3000:]
    assert f"live deployment {rig.opt}" in res.out
    assert res.mutations() == [], res.mutations()
    assert not (clone / ".env").exists()


def test_check_from_a_clone_fails_when_pointed_at_the_clone(rig):
    """What that host saw: the env checks and checkout_writable looked at the clone (no .env)."""
    clone = separate_clone(rig)
    res = check_from(rig, clone, PM_DEPLOY_DIR=str(clone))
    # drift and smoke fail too: without .env there is no public host name to compare or to call (GEN-01)
    assert res.last == "CHECK_FAILED release drift smoke", res.out[-3000:]
    for step in ("dep01-env-oauth2-ids", "act01-env-admin-group", "deploy01-checkout-writable"):
        block = res.out.split(f"- {step} ")[1].split("\n- ")[0]
        assert "FAILED" in block, block
    assert f"there is no {clone}/.env" in res.out


def test_env_checks_say_when_the_live_env_is_unreadable(rig):
    env = rig.opt / ".env"
    env.chmod(0o200)
    try:
        if os.access(env, os.R_OK):
            pytest.skip("running as root")
        res = rig.deploy("--check")
        assert f"{env} is not readable by" in res.out
        assert "no OVERVISOR_ADMIN_GROUP" not in res.out
    finally:
        env.chmod(0o600)


def test_deploy_runs_only_in_the_live_checkout(rig):
    clone = separate_clone(rig)
    (clone / ".env").write_text((rig.opt / ".env").read_text())
    res = rig._run(["bash", str(clone / "scripts/deploy.sh"), "main"])
    assert res.last == "DEPLOY_FAILED preflight"
    assert f"runs in the live checkout {rig.opt}" in res.out
    assert not [c for c in res.cmds("git") if c[:1] in (["fetch"], ["checkout"])]


def test_root_owned_checkout_stops_before_any_git_command_with_the_chown(rig):
    rig.opt.chmod(0o555)
    try:
        if os.access(rig.opt, os.W_OK):
            pytest.skip("running as root")
        res = rig.deploy("main")
    finally:
        rig.opt.chmod(0o755)
    assert res.last == "DEPLOY_FAILED preflight"
    assert f"sudo chown -R" in res.out and "is not writable by" in res.out
    assert res.cmds("git") == []


# ================================================================ smoke: the upload race (502) and the websocket key

def test_upload_502_after_oauth2_proxys_early_401_passes(rig):
    """The client sees 502 (broken pipe at host nginx), oauth2-proxy's log has the 401 for that path."""
    rig.set(public_upload_broken_pipe=True)
    res = smoke(rig)
    assert res.rc == 0, res.out[-3000:]
    line = next(l for l in res.out.splitlines() if "2 MiB upload (cluster form) passed host nginx" in l)
    assert "oauth2-proxy answered 401" in line and "client saw 502" in line


def test_upload_that_never_reached_oauth2_proxy_fails(rig):
    rig.set(public_upload_status={"cluster": 502}, public_upload_not_proxied={"cluster": True})
    res = smoke(rig)
    assert res.rc == 1
    assert any("2 MiB upload (cluster form) -> 502: no request line" in f for f in fails(res)), res.out[-3000:]


def test_upload_413_at_host_nginx_still_fails(rig):
    rig.set(public_upload_status={"old": 413})
    res = smoke(rig)
    assert any("2 MiB upload (old form) -> 413: host nginx's upload location does not match" in f for f in fails(res))


def test_smoke_paths_are_unique_per_run(rig):
    a, b = smoke(rig), smoke(rig)
    paths = lambda r: {x for c in r.cmds("curl") for x in c if "/upload" in x}
    assert paths(a) and paths(a).isdisjoint(paths(b))


def smoke_ws_key() -> str:
    return re.search(r'^ws_key="([^"]+)"', SMOKE, re.MULTILINE)[1]


def test_smoke_sends_a_valid_websocket_key_everywhere():
    key = smoke_ws_key()
    assert len(base64.b64decode(key, validate=True)) == 16
    assert len(base64.b64decode(OLD_KEY)) == 17
    assert "Sec-WebSocket-Key: c21v" not in SMOKE
    assert SMOKE.count('Sec-WebSocket-Key: $ws_key') == 2


def test_a_bad_websocket_key_is_seen_in_the_stub(rig, monkeypatch):
    smoke_sh = rig.opt / "scripts/smoke.sh"
    smoke_sh.write_text(smoke_sh.read_text().replace(smoke_ws_key(), OLD_KEY))
    res = smoke(rig)
    assert [f for f in fails(res) if "websocket upgrade" in f and "no access line" in f], res.out[-3000:]


def test_the_probe_handshake_reaches_the_real_console_handler():
    """The API under uvicorn (the image's server, its websockets implementation): the old key gets 400 before
    the app runs (no access line: what that host saw); smoke.sh's key reaches the console websocket handler, which
    writes its access line (403 here: the peer is not the app container's address)."""
    pytest.importorskip("websockets")
    import uvicorn
    from app.routecheck import offline_app

    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    log = logging.getLogger("overvisor.access")
    log.addHandler(handler)
    old_level = log.level
    log.setLevel(logging.INFO)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = uvicorn.Server(uvicorn.Config(offline_app(), host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.02)
        assert server.started

        def probe(key: str) -> tuple[str, str]:
            buf.truncate(0)
            buf.seek(0)
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.sendall((f"GET /api/v1/vms/smoke/1/console/ws HTTP/1.1\r\nHost: overvisor-api\r\n"
                       f"Upgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Version: 13\r\n"
                       f"Sec-WebSocket-Key: {key}\r\nOrigin: https://overvisor.acme.example\r\n\r\n").encode())
            status = s.recv(4096).decode(errors="replace").splitlines()[0]
            s.close()
            time.sleep(0.1)
            return status, buf.getvalue()

        status, access = probe(OLD_KEY)
        assert " 400 " in status and access == ""
        status, access = probe(smoke_ws_key())
        assert '"route":"/api/v1/vms/{node}/{vmid}/console/ws"' in access, (status, access)
    finally:
        server.should_exit = True
        t.join(5)
        log.removeHandler(handler)
        log.setLevel(old_level)


# ================================================================ review fixes without a FINDING test

def test_host_paths_follow_env_overrides(rig):
    """M3: compose takes the secret and data dirs from .env; so does the stat check."""
    (rig.opt / ".env").write_text((rig.opt / ".env").read_text() + "OVERVISOR_PVE_SECRETS_DIR=/srv/pve\n")
    st = rig.scenario["stat"]
    st["/srv/pve/token"] = st.pop("/etc/overvisor/pve/token")
    st["/srv/pve/pve-root-ca.pem"] = "regular file|0:0|600"
    rig.save_scenario()
    res = rig.deploy("main")
    assert res.last == "DEPLOY_FAILED release", res.out[-3000:]
    assert "/srv/pve/pve-root-ca.pem (/etc/overvisor/pve/pve-root-ca.pem): mode 600" in res.out
    stats = [c[-1] for c in res.cmds("stat")]
    assert "/srv/pve/token" in stats and "/etc/overvisor/pve/token" not in stats


def test_rollback_refuses_previous_images_that_do_not_carry_prev_ref(rig):
    """H2: :previous must carry the ref /root/overvisor.prev_ref names."""
    assert rig.deploy("main").last.startswith("DEPLOY_OK")
    (rig.host / "root/overvisor.prev_ref").write_text(rig.target + "\n")
    res = rig.deploy("--rollback")
    assert res.last == "ROLLBACK_FAILED rollback"
    assert f"overvisor:previous carries ref {rig.running}, not {rig.target}" in res.out
    assert not [c for c in res.cmds("docker") if c[:2] == ["image", "tag"]]


def test_reload_failure_after_install_puts_the_old_file_back(rig):
    """M1: systemctl reload fails after nginx -t passed: the old file is back and the stop says so."""
    shutil.copy(PRE_CLU01_SITE, rig.site)
    rig.set(systemctl_rc=1)
    res = rig.deploy("main", "--install-host-files")
    assert res.last == "DEPLOY_FAILED drift", res.out[-3000:]
    assert "the old file is back" in res.out
    assert rig.site.read_text() == PRE_CLU01_SITE.read_text()
    # PESTER-01 (DEPLOY-01 review N1): the undone install is forgotten; before step 4 it was only ever in the run's own
    # list (prev_installed, the last deploy's rollback point, is never touched before step 4)
    assert not list((rig.host / "root").glob("overvisor.installed-*"))
    assert not (rig.host / "root/overvisor.prev_installed").exists()


def test_a_stop_after_an_install_says_how_to_undo_it(rig):
    shutil.copy(PRE_CLU01_SITE, rig.site)
    rig.set(loopback_down=True)   # step 4 cannot tell what runs: the stop comes after the install
    st = rig.state()
    st["store"]["sha256:app-old"]["labels"].pop("org.opencontainers.image.revision")
    (rig.stub / "state.json").write_text(json.dumps(st))
    res = rig.deploy("main", "--install-host-files")
    assert res.last == "DEPLOY_FAILED rollback-point", res.out[-3000:]
    assert "this run changed host files and did not finish" in res.out
    assert "undo: sudo cp -p /root/overvisor.bak-" in res.out
    rec = (rig.host / "var/lib/overvisor/deploys.jsonl").read_text()
    assert '"result":"failed"' in rec and '"host_files_installed":["/etc/nginx/sites-available/overvisor"]' in rec


def test_relative_log_path_is_made_absolute(rig):
    """L5: latest.log is a symlink that works from anywhere."""
    res = rig.deploy("--check", "--log", "my-check.log")
    assert res.last.startswith("CHECK_OK"), res.out[-2000:]
    target = os.readlink(rig.logs / "latest.log")
    assert os.path.isabs(target) and Path(target) == rig.opt / "my-check.log"
    (rig.opt / "my-check.log").unlink()


def test_two_runs_in_the_same_second_get_their_own_logs(rig):
    a = rig.deploy("--check")
    b = rig.deploy("--check")
    logs = sorted(p.name for p in rig.logs.glob("check-*.log"))
    assert len(logs) == 2, logs
    assert a.last.startswith("CHECK_OK") and b.last.startswith("CHECK_OK")


def test_help_prints_the_whole_header():
    out = subprocess.run(["bash", str(ROOT / "scripts/deploy.sh"), "--help"], capture_output=True, text=True).stdout
    assert "PM_DEPLOY_DIR" in out and "A deploy and a rollback run in PM_DEPLOY_DIR" in out
    assert "set -E" not in out
