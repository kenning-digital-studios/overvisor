# SPDX-License-Identifier: AGPL-3.0-or-later
"""GEN-01: regression tests for its review. No real system."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from app.config import ConfigError, load_settings

from tests.deployharness import Rig

ROOT = Path(__file__).resolve().parents[2]
G = "11111111-0000-0000-0000-00000000000"


def _env(tmp_path, **site) -> dict:
    f = tmp_path / "site.json"
    f.write_text(json.dumps({**json.loads((ROOT / "api/tests/site_minimal.json").read_text()), **site}))
    return {"OVERVISOR_SITE_FILE": str(f), "OVERVISOR_TENANT_ID": G + "1", "OVERVISOR_CLIENT_ID": G + "2",
            "OVERVISOR_VIEW_GROUP": G + "3", "OVERVISOR_ADMIN_GROUP": G + "4",
            "OVERVISOR_ORIGIN": "https://pm.acme.example", "OVERVISOR_CLUSTER_ID": "acme-lab",
            "PVE_ENDPOINTS": "https://10.20.0.21:8006", "PVE_TOKEN_ID": "overvisor@pve!console"}


def _check(tmp_path, old: str, new: str, extra: str = ""):
    rig = Rig(tmp_path)
    env = rig.opt / ".env"
    text = env.read_text()
    assert old in text
    env.write_text(text.replace(old, new) + extra)
    return rig.deploy("--check")


@pytest.mark.parametrize("value", ["*", "acme.example,*", '"  "'])
def test_f1_a_wildcard_or_blank_sign_in_domain_is_refused(tmp_path, value):
    """F1: oauth2-proxy reads "*" as "every address". Compose's `:?` stops only an empty value; nothing else looks."""
    r = _check(tmp_path, "OVERVISOR_SIGNIN_DOMAINS=acme.example", f"OVERVISOR_SIGNIN_DOMAINS={value}")
    assert r.rc != 0 and "OVERVISOR_SIGNIN_DOMAINS" in r.out, r.last


def test_f2_a_public_host_with_a_leading_dot_is_refused_by_the_api(tmp_path):
    """F2: compose makes the cookie domain and the write Origin of it."""
    with pytest.raises(ConfigError):
        load_settings({**_env(tmp_path), "OVERVISOR_ORIGIN": "https://.acme.example"})


def test_f2_a_public_host_with_a_leading_dot_is_refused_by_the_deploy_check(tmp_path):
    r = _check(tmp_path, "OVERVISOR_PUBLIC_HOST=overvisor.acme.example", "OVERVISOR_PUBLIC_HOST=.acme.example",
               "OVERVISOR_NGINX_SITE_FILE=none\n")
    assert r.rc != 0 and "OVERVISOR_PUBLIC_HOST" in r.out, r.last


def test_f3_the_examples_source_url_is_refused(tmp_path):
    """F3: the example's address does not exist. Left as it is, the footer's AGPL section 13 offer is a dead link."""
    example = "https://git.acme.example/it/overvisor/tree/{ref}"  # what the example had; it has the public address now
    with pytest.raises(ConfigError):
        load_settings(_env(tmp_path, source_url=example))


def test_f4_rename_refuses_a_name_the_code_already_uses(tmp_path):
    """F4: Overvisor → vault → Overvisor also renames every unrelated "vault" (the token scripts' --vault)."""
    (tmp_path / "package.json").write_text('{"name": "overvisor"}\n')
    script = tmp_path / "token.sh"
    script.write_text("overvisor-token.sh --vault Team\n")
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(tmp_path)]
    subprocess.run([*git, "init", "-q"], check=True)
    for new in ("vault", "overvisor"):
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "x"], check=True)
        subprocess.run([sys.executable, str(ROOT / "scripts/rename.py"), new, "--apply", "--root", str(tmp_path)],
                       capture_output=True, text=True)
    assert "--vault Team" in script.read_text()


def test_f5_deploy_md_makes_the_directories_before_the_token_script_needs_them():
    """F5: "First installation, in this order" runs the token script in step 2. It refuses without /etc/overvisor and
    /etc/overvisor/pve; §4 (step 4) makes the first, no section makes the second."""
    text = (ROOT / "docs/DEPLOY.md").read_text()
    made = [m.start() for m in re.finditer(r"install -d [^\n]*/etc/overvisor/pve\b(?!/)", text)]
    assert made, "no step creates /etc/overvisor/pve"


def test_f6_the_manual_way_makes_a_token_with_privilege_separation():
    """F6: both token scripts call a token without it wrong and remint it ("exists without privilege separation")."""
    assert "--privsep 0" not in (ROOT / "docs/DEPLOY.md").read_text()


def test_the_install_guide_gives_what_the_code_accepts():
    """BRAND-01: INSTALL.md against the scripts and the API, so a first-time reader does not meet the difference."""
    from app.clusters import parse_registry
    text = (ROOT / "docs/INSTALL.md").read_text()
    script = (ROOT / "scripts/overvisor-token.sh").read_text()
    # the directories come before the token script, which refuses without them
    assert text.index("/etc/overvisor /etc/overvisor/pve") < text.index("scripts/overvisor-token.sh read")
    for option in set(re.findall(r"overvisor-token\.sh [^\n`]*", text)):
        for flag in re.findall(r"--[a-z-]+", option):
            assert f"{flag})" in script or f"{flag}|" in script, flag
    # the example endpoints pass the registry's rules (addresses, not names)
    endpoints = re.search(r'OV_PVE_ENDPOINTS="([^"]+)"', text)[1].split()
    parse_registry(json.dumps([{"id": "acme-lab", "endpoints": endpoints, "ca": "/a", "read_token_id": "overvisor@pve!console",
                                "read_token_file": "/b"}]))
    # what "Removing it" leaves to delete by hand is every role the ops script creates
    roles = re.search(r"^ROLE_NAMES=\((.*)\)$", script, re.M)[1].split()
    assert roles and all(f"`{r}`" in text for r in roles)
    # every variable a step uses is collected in step 1
    asked = set(re.findall(r"^export (OV_[A-Z_]+)=", text, re.M))
    assert set(re.findall(r"OV_[A-Z_]+", text)) == asked
