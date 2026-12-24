# SPDX-License-Identifier: AGPL-3.0-or-later
"""OIDC-01: the shell blocks of docs/INSTALL.md are run here, with stubs instead of sudo and pveum: the .env and the list of
step 8 must be what the API accepts, and "Removing it" must take the permissions away before the users."""
import json
import re
import subprocess
from pathlib import Path

import pytest

from app.config import ConfigError, load_settings, read_emails
from tests import entra
from tests.conftest import ENDPOINTS, TOKEN_ID

ROOT = Path(__file__).resolve().parents[2]
GUIDE = (ROOT / "docs/INSTALL.md").read_text()
BLOCKS = re.findall(r"^```bash\n(.*?)^```$", GUIDE, re.M | re.S)
DEFAULTS = next(b for b in BLOCKS if "export OV_HOST=" in b)
ENV_BLOCK = next(b for b in BLOCKS if "} > .env)" in b)
SITE = str(Path(__file__).with_name("site_minimal.json"))

ENTRA = {"OV_SIGNIN": "entra", "OV_CLIENT_ID": entra.CLIENT, "OV_TENANT_ID": entra.TENANT, "OV_VIEW_GROUP": entra.VIEW,
         "OV_ADMIN_GROUP": entra.ADMIN}
KEYCLOAK = {"OV_SIGNIN": "oidc", "OV_CLIENT_ID": "overvisor", "OV_OIDC_ISSUER": "https://id.acme.example/realms/home",
            "OV_OIDC_NAME": "Acme ID", "OV_OIDC_REFRESH": "4m",
            "OV_VIEW_GROUP": "/Overvisor users", "OV_ADMIN_GROUP": "/overvisor-admins"}
GOOGLE = {"OV_SIGNIN": "oidc", "OV_CLIENT_ID": "1-a.apps.googleusercontent.com", "OV_OIDC_ISSUER": "https://accounts.google.com",
          "OV_OIDC_NAME": "Google", "OV_VIEWERS": "ann@acme.example cy@acme.example", "OV_ADMINS": "bob@acme.example"}


def step_8(tmp_path, values):
    """Runs step 8's .env block; the settings as docker-compose.yml hands them to the API."""
    (tmp_path / "inputs.sh").write_text(DEFAULTS + "".join(f'export {k}="{v}"\n' for k, v in values.items()))
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/build-env.sh").write_text("#!/bin/sh\n")
    (tmp_path / "scripts/build-env.sh").chmod(0o755)
    block = ENV_BLOCK.replace("~/overvisor-inputs.sh", "./inputs.sh").replace("/opt/overvisor", ".") \
        .replace("0755 /etc/overvisor/signin\n", "0755 ./signin\n").replace(" /etc/overvisor/signin/emails.csv", " ./signin/emails.csv")
    r = subprocess.run(["bash", "-c", 'sudo() { "$@"; }\n' + block], cwd=tmp_path, capture_output=True, text=True)
    assert r.returncode == 0 and not r.stderr, r.stderr
    env = dict(line.split("=", 1) for line in (tmp_path / ".env").read_text().splitlines())
    assert (tmp_path / ".env").stat().st_mode & 0o777 == 0o600
    env["OVERVISOR_CLIENT_ID"] = env["OVERVISOR_OAUTH2_CLIENT_ID"]
    env["OVERVISOR_VIEW_GROUP"] = env.get("OVERVISOR_OAUTH2_ALLOWED_GROUP", "")
    if "OVERVISOR_SIGNIN_EMAILS_DIR" in env:
        assert env["OVERVISOR_SIGNIN_EMAILS_DIR"] == "/etc/overvisor/signin"
        env["OVERVISOR_SIGNIN_EMAILS_FILE"] = str(tmp_path / "signin/emails.csv")
    env |= {"OVERVISOR_ORIGIN": "https://overvisor.acme.example", "OVERVISOR_SITE_FILE": SITE, "OVERVISOR_CLUSTERS_FILE": "/dev/null",
            "PVE_ENDPOINTS": ",".join(ENDPOINTS), "PVE_TOKEN_ID": TOKEN_ID, "OVERVISOR_CLUSTER_ID": "acme-lab"}
    return load_settings(env)


def test_step_8_for_each_kind_of_provider(tmp_path):
    dirs = [tmp_path / n for n in "abc"]
    for d in dirs:
        d.mkdir()
    s = step_8(dirs[0], ENTRA)
    assert (s.signin, s.view_group, s.admin_group) == ("entra", entra.VIEW, entra.ADMIN)
    s = step_8(dirs[1], KEYCLOAK)
    assert (s.signin, s.view_group, s.admin_group, s.oidc_name) == ("oidc", "/Overvisor users", "/overvisor-admins", "Acme ID")
    s = step_8(dirs[2], GOOGLE)
    viewers, admins = read_emails(s.signin_emails_file)
    assert len(viewers) == 3 and admins == {"bob@acme.example"}


@pytest.mark.parametrize("who", ["groups", "list"])
def test_block_b_of_the_env_example_works_as_it_is_shown(tmp_path, who):
    """Every line of the block uncommented, with one of the two ways to say who may do what."""
    text = (ROOT / ".env.example").read_text()
    lines = text[text.index("# b) any other OpenID Connect provider"):text.index("# This deployment's site.json")].splitlines()
    env = dict(x[1:].split("=", 1) for x in lines if re.match(r"#[A-Z][A-Z0-9_]*=", x))
    assert {"OVERVISOR_SIGNIN", "OVERVISOR_OIDC_ISSUER", "OVERVISOR_OAUTH2_ALLOWED_GROUP", "OVERVISOR_ADMIN_GROUP",
            "OVERVISOR_SIGNIN_EMAILS_DIR", "OVERVISOR_OIDC_SCOPES"} <= env.keys()
    for name in ["OVERVISOR_SIGNIN_EMAILS_DIR"] if who == "groups" else ["OVERVISOR_OAUTH2_ALLOWED_GROUP", "OVERVISOR_ADMIN_GROUP"]:
        del env[name]
    (tmp_path / "emails.csv").write_text("ann@acme.example,viewer\nbob@acme.example,admin\n")
    # as docker-compose.yml hands them to the API
    env |= {"OVERVISOR_CLIENT_ID": "overvisor", "OVERVISOR_VIEW_GROUP": env.get("OVERVISOR_OAUTH2_ALLOWED_GROUP", ""),
            "OVERVISOR_SIGNIN_EMAILS_FILE": str(tmp_path / "emails.csv") if "OVERVISOR_SIGNIN_EMAILS_DIR" in env else "",
            "OVERVISOR_ORIGIN": "https://overvisor.acme.example", "OVERVISOR_SITE_FILE": SITE, "OVERVISOR_CLUSTERS_FILE": "/dev/null",
            "PVE_ENDPOINTS": ",".join(ENDPOINTS), "PVE_TOKEN_ID": TOKEN_ID, "OVERVISOR_CLUSTER_ID": "acme-lab"}
    s = load_settings(env)
    assert s.signin == "oidc" and bool(s.view_group and s.admin_group) == (who == "groups") and bool(s.signin_emails_file) == (who == "list")


@pytest.mark.parametrize("values,why", [
    ({**GOOGLE, "OV_VIEWERS": "", "OV_ADMINS": ""}, "nobody is named"),
    ({**KEYCLOAK, "OV_ADMINS": "bob@acme.example"}, "not both"),
    ({**ENTRA, "OV_ADMINS": "bob@acme.example"}, "OVERVISOR_SIGNIN_EMAILS_DIR is set, but"),
])
def test_step_8_never_hides_a_contradiction(tmp_path, values, why):
    with pytest.raises(ConfigError, match=why):
        step_8(tmp_path, values)


def test_removing_it_takes_the_permissions_away_first(tmp_path):
    """Proxmox (pve-access-control, API2/User.pm and API2/ACL.pm): deleting a user keeps the permissions of its tokens, and
    `acl delete` refuses a token that no longer exists."""
    remove = next(b for b in BLOCKS if "pveum acl delete" in b)
    users = next(b for b in BLOCKS if "pveum user delete" in b)
    assert GUIDE.index(remove) < GUIDE.index(users) and "pveum user delete" not in remove
    rows = [("/", "PVEAuditor", "user", "overvisor@pve"), ("/", "PVEAuditor", "token", "overvisor@pve!console"),
            ("/vms", "OvervisorOps", "user", "overvisor-ops@pve"), ("/vms", "OvervisorOps", "token", "overvisor-ops@pve!console"),
            ("/", "PVEAdmin", "group", "overvisor@pvex"), ("/", "PVEAdmin", "user", "myovervisor@pve")]
    (tmp_path / "acl.json").write_text(json.dumps([dict(zip(("path", "roleid", "type", "ugid"), r)) for r in rows]))
    stub = 'pveum() { if [ "$1 $2" = "acl list" ]; then cat acl.json; else echo "$*" >> calls; fi; }\n'
    subprocess.run(["bash", "-c", stub + remove], cwd=tmp_path, check=True, capture_output=True)
    assert (tmp_path / "calls").read_text().splitlines() == [
        f"acl delete {path} --roles {role} --{kind}s {who}" for path, role, kind, who in rows[:4]]
