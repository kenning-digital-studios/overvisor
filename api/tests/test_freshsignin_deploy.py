# SPDX-License-Identifier: AGPL-3.0-or-later
"""The settings of a fresh sign-in outside the API: the manual step, docker-compose.yml, and the cookies that the app's nginx passes on."""
import os
import re
import subprocess
from pathlib import Path

import pytest

from app import freshsignin

ROOT = Path(__file__).resolve().parents[2]
FILE = "OVERVISOR_STEP_UP_SECRET_FILE=/etc/overvisor/step-up/client_secret\n"


@pytest.mark.parametrize("env,stat,ok", [
    ("", "missing", True), ("OVERVISOR_STEP_UP=off\n", "missing", True),
    ("OVERVISOR_STEP_UP=fresh\n" + FILE, "regular file|10098:10098|400", True), ("OVERVISOR_STEP_UP=acrs\nOVERVISOR_STEP_UP_CONTEXT=c12\n" + FILE, "regular file|10098:10098|400", True),
    ("OVERVISOR_STEP_UP=fresh\n", "regular file|10098:10098|400", False), ("OVERVISOR_STEP_UP=fresh\n" + FILE, "missing", False), ("OVERVISOR_STEP_UP=fresh\n" + FILE, "regular file|10098:10098|444", False),
    ("OVERVISOR_STEP_UP=fresh\n" + FILE, "regular file|65532:65532|400", False), ("OVERVISOR_STEP_UP=fresh\nOVERVISOR_STEP_UP_CONTEXT=c1\n" + FILE, "regular file|10098:10098|400", False),
    ("OVERVISOR_STEP_UP=acrs\n" + FILE, "regular file|10098:10098|400", False), ("OVERVISOR_STEP_UP=acrs\nOVERVISOR_STEP_UP_CONTEXT=c100\n" + FILE, "regular file|10098:10098|400", False),
    ("OVERVISOR_STEP_UP=yes\n" + FILE, "regular file|10098:10098|400", False)])
def test_the_manual_step(tmp_path, env, stat, ok):
    (tmp_path / ".env").write_text("OVERVISOR_PUBLIC_HOST=overvisor.acme.example\n" + env)
    fake = tmp_path / "sudo"  # stands for "sudo -n": answers stat, and runs nothing
    fake.write_text(f"#!/bin/sh\necho '{stat}'\n")
    fake.chmod(0o755)
    r = subprocess.run(["bash", "-c", f". {ROOT}/scripts/deploy-lib.sh; step_up_ok"], capture_output=True, text=True, timeout=20,
                       env={**os.environ, "PM_SUDO": str(fake), "PM_DEPLOY_DIR": str(tmp_path), "PM_TOOL": str(ROOT / "scripts/deploytool.py"), "PM_MANIFEST": str(ROOT / "deploy/manual-steps.json")})
    assert (r.returncode == 0) is ok and (ok or r.stderr.strip()), r.stderr


def test_compose_gives_the_api_the_settings_and_the_file():
    text = (ROOT / "docker-compose.yml").read_text()
    for line in ("OVERVISOR_STEP_UP: ${OVERVISOR_STEP_UP:-off}", "OVERVISOR_STEP_UP_CONTEXT: ${OVERVISOR_STEP_UP_CONTEXT:-}", "OVERVISOR_STEP_UP_SECRET_FILE: /run/secrets/signin_client_secret"):
        assert text.count(line) == 1
    assert re.search(r"source: \$\{OVERVISOR_STEP_UP_SECRET_FILE:-/dev/null\}\n\s+target: /run/secrets/signin_client_secret\n\s+read_only: true", text)


def test_nginx_passes_on_only_the_two_cookies_and_logs_no_code():
    conf = (ROOT / "deploy/nginx-container.conf").read_text()
    assert set(re.findall(r"proxy_set_header Cookie (\S+);", conf)) == {"$overvisor_api_cookie"} and conf.count("proxy_set_header Cookie") == 3
    for name in (freshsignin.GOOD_COOKIE, freshsignin.FLOW_COOKIE):
        pattern = next(p for p in re.findall(r'"~(.+)" \$\w+;', conf) if f">{name}=" in p).replace("(?<", "(?P<")
        value = "a" * 43
        assert re.search(pattern, f"_overvisor_oauth2=s; {name}={value}; x=1")[1] == f"{name}={value}"
        assert not re.search(pattern, f"_overvisor_oauth2=s; x{name}={value}; {name}=short")
    assert f'{freshsignin.CALLBACK} "$request_method $uri $server_protocol";' in conf and f"{freshsignin.CALLBACK} $overvisor_fresh_flow;" in conf


def test_renewing_the_client_secret_reaches_the_api_too():
    """The API has a copy of its own; with the old one every fresh sign-in fails."""
    section = (ROOT / "docs/DEPLOY.md").read_text().split("\n## 4. ")[1].split("\n## 5. ")[0]
    renew = section.split("To replace the client secret later")[1]
    assert "/etc/overvisor/signin-client-secret" in renew and "--force-recreate oauth2-proxy overvisor-api" in renew
    assert "OVERVISOR_STEP_UP_SECRET_FILE" in (ROOT / ".env.example").read_text()
