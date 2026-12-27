# SPDX-License-Identifier: AGPL-3.0-or-later
"""GEN-01 §3: scripts/deploy.sh and smoke.sh take this deployment's values from its .env, with nothing built in: the
host and user, the public host name, the cluster, and which reverse proxy (stubs only, tests/deployharness.py)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys

import pytest

from tests.deployharness import ROOT, Rig, git

pytestmark = pytest.mark.skipif(shutil.which("flock") is None, reason="deploy.sh needs flock (util-linux)")
SITE = "/etc/nginx/sites-available/overvisor"
TOOL = ROOT / "scripts/deploytool.py"
MANIFEST = ROOT / "deploy/manual-steps.json"


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def env(rig, **values):
    """Set (or with None remove) lines of the live .env."""
    p = rig.opt / ".env"
    keep = [l for l in p.read_text().splitlines() if l.partition("=")[0] not in values]
    p.write_text("\n".join(keep + [f"{k}={v}" for k, v in values.items() if v is not None]) + "\n")


def tool(*args, stdin=""):
    return subprocess.run([sys.executable, str(TOOL), *args], input=stdin, capture_output=True, text=True)


def test_without_a_host_and_user_any_host_and_any_user_but_root(rig):
    env(rig, OVERVISOR_DEPLOY_HOST=None, OVERVISOR_DEPLOY_USER=None)
    rig.set(host="anyhost", user="anyone")
    assert rig.deploy("--check").last.startswith("CHECK_OK")
    rig.set(user="root")
    res = rig.deploy("main")
    assert res.last == "DEPLOY_FAILED preflight" and "running as root" in res.out


def test_the_public_host_name_is_filled_into_the_example(rig):
    env(rig, OVERVISOR_PUBLIC_HOST="pm.example.net")
    res = rig.deploy("--check")
    assert "+    server_name pm.example.net;" in res.out and res.last == "CHECK_FAILED release drift smoke", res.out[-1500:]
    res = rig.deploy("main", "--install-host-files", "--confirm", "dep01-host-nginx-site-enabled")
    assert res.last.startswith("DEPLOY_OK"), res.out[-2500:]
    text = rig.site.read_text()
    assert "acme.example" not in text and "/etc/letsencrypt/live/pm.example.net/fullchain.pem" in text
    assert any("pm.example.net:443:127.0.0.1" in a for c in res.cmds("curl") for a in c)


@pytest.mark.parametrize("value", [None, "a b", "x;return 200", "$host", "-a/b"])
def test_a_bad_public_host_name_never_reaches_an_nginx_file(rig, value):
    before = rig.site.read_text()
    env(rig, OVERVISOR_PUBLIC_HOST=value)
    res = rig.deploy("main", "--install-host-files", "--confirm", "gen01-env-required", "--confirm", "dep01-host-nginx-site-enabled")
    assert res.last == "DEPLOY_FAILED drift" and "cannot fill in" in res.out, res.out[-1500:]
    assert rig.site.read_text() == before


def test_the_deployments_own_nginx_file_is_the_reference(rig):
    own = rig.tmp / "own-nginx.conf"
    own.write_text(rig.site.read_text() + "# ours\n")
    env(rig, OVERVISOR_NGINX_SITE_FILE=str(own))
    res = rig.deploy("main")
    assert res.last == "DEPLOY_FAILED drift" and f"{SITE} differs from {own}" in res.out
    assert rig.deploy("main", "--install-host-files").last.startswith("DEPLOY_OK")
    assert rig.site.read_text() == own.read_text()
    own.unlink()
    assert "cannot read" in rig.deploy("main").out


def test_another_reverse_proxy(rig):
    """none: no host nginx to look at; the live requests still go through the public name, at the proxy's address."""
    env(rig, OVERVISOR_NGINX_SITE_FILE="none", OVERVISOR_PROXY_ADDR="10.20.0.60")
    rig.site.unlink()
    rig.scenario["stat"]["/etc/nginx/sites-enabled/overvisor"] = None
    rig.save_scenario()
    res = rig.deploy("main")
    assert res.last.startswith("DEPLOY_OK"), res.out[-2500:]
    assert not [c for c in res.cmds("sudo") if "nginx" in c] and not res.cmds("nginx")
    assert "skip host nginx routes" in res.out and "SMOKE_OK 15 checks" in res.out
    assert any("overvisor.acme.example:443:10.20.0.60" in a for c in res.cmds("curl") for a in c)


def test_the_cluster_comes_from_env_or_the_clusters_file(rig):
    assert "(cluster acme-lab)" in rig.smoke().out
    f = rig.tmp / "clusters.json"
    f.write_text(json.dumps([{"id": "site-b"}, {"id": "site-c"}]))
    env(rig, OVERVISOR_CLUSTER_ID=None, OVERVISOR_CLUSTERS_FILE=str(f))
    res = rig.smoke()
    assert "(cluster site-b)" in res.out and res.rc == 0
    f.unlink()
    res = rig.smoke()
    assert res.rc == 1 and res.last == "SMOKE_FAILED 1 of 1" and "OVERVISOR_CLUSTER_ID" in res.out


def test_new_required_env_lines_stop_an_upgrade_before_anything_changes(rig):
    env(rig, OVERVISOR_TENANT_ID=None)
    res = rig.deploy("main")
    assert res.last == "DEPLOY_FAILED release" and "gen01-env-required is not done (DEPLOY.md §5)" in res.out
    assert not [c for c in res.cmds("docker") if c[:1] == ["compose"]]


OIDC = {"OVERVISOR_SIGNIN": "oidc", "OVERVISOR_OIDC_ISSUER": "https://id.acme.example", "OVERVISOR_TENANT_ID": None,
        "OVERVISOR_SIGNIN_DOMAINS": None}
NO_GROUPS = {"OVERVISOR_OAUTH2_ALLOWED_GROUP": None, "OVERVISOR_ADMIN_GROUP": None}


@pytest.mark.parametrize("change,missing", [
    (OIDC, None),
    ({**OIDC, **NO_GROUPS, "OVERVISOR_SIGNIN_EMAILS_DIR": "/etc/overvisor/signin"}, None),
    ({**OIDC, **NO_GROUPS}, "gen01-env-required"),  # nobody named
    ({**OIDC, "OVERVISOR_ADMIN_GROUP": None}, "gen01-env-required"),
    ({**OIDC, "OVERVISOR_OIDC_ISSUER": None}, "gen01-env-required"),
    ({"OVERVISOR_SIGNIN": "google"}, "gen01-env-required"),
    ({"OVERVISOR_SIGNIN": "entra"}, None),
    ({"OVERVISOR_ADMIN_GROUP": None}, "act01-env-admin-group"),  # Entra, as before OIDC-01
    ({"OVERVISOR_OAUTH2_ALLOWED_GROUP": None}, "dep01-env-oauth2-ids"),
    ({**OIDC, **NO_GROUPS, "OVERVISOR_SIGNIN_EMAILS_DIR": "/etc/overvisor/none"}, "oidc01-signin-files"),
])
def test_each_kind_of_sign_in_has_its_own_required_lines(rig, change, missing):
    env(rig, **change)
    rig.scenario["stat"]["/etc/overvisor/signin"] = "directory|0:0|755"
    rig.scenario["stat"]["/etc/overvisor/none"] = None
    rig.save_scenario()
    res = rig.deploy("--check")
    if missing is None:
        assert res.last.startswith("CHECK_OK"), res.out[-1500:]
    else:
        assert res.last.startswith("CHECK_FAILED") and missing in res.out, res.out[-1500:]


def test_an_older_deploy_sh_gets_no_host_files(rig):
    """It calls `host-files` without --env and would install the example with its placeholder host name."""
    r = tool("host-files", str(MANIFEST))
    assert r.returncode == 0 and r.stdout == "" and "older" in r.stderr
    r = tool("host-files", str(MANIFEST), "--env", str(rig.opt / ".env"))
    assert r.stdout.split("\t")[:2] == ["deploy/nginx-overvisor.conf", SITE] and r.stdout.endswith("\ttemplate\n")


def test_new_steps_against_a_release_without_a_manifest_go_by_date(rig):
    """The running release has no manual-steps.json: a step is new when introduced after that release's commit."""
    work = rig.tmp / "old"
    git(rig.tmp, "clone", "-q", str(rig.origin), str(work))
    git(work, "rm", "-q", "deploy/manual-steps.json")
    git(work, "commit", "-q", "-m", "old", env={"GIT_COMMITTER_DATE": "2026-12-14T12:00:00Z"})
    old = git(work, "rev-parse", "HEAD")
    git(work, "push", "-q", "origin", "HEAD:refs/heads/old")
    git(rig.opt, "fetch", "-q", "origin")
    st = rig.state()
    for i in ("sha256:app-old", "sha256:api-old"):
        st["store"][i]["labels"]["org.opencontainers.image.revision"] = old
    (rig.stub / "state.json").write_text(json.dumps(st))
    out = rig.deploy("--check").out
    assert "- NEW gen01-site-file" in out and "- dep01-env-oauth2-ids" in out


def test_build_env_time_zone(rig):
    """APP_TZ decides the version's date (default UTC), from the environment or .env, where the line is kept."""
    def version(**e):
        r = subprocess.run(["sh", "scripts/build-env.sh", "--print"], cwd=rig.opt, env=rig.env(**e), capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        return next(l for l in r.stdout.splitlines() if l.startswith("APP_VERSION=")), r.stdout
    (rig.opt / "src/app.txt").write_text("late\n")
    git(rig.opt, "commit", "-q", "-am", "late", env={"GIT_COMMITTER_DATE": "2026-12-16T03:00:00Z"})
    assert version()[0] == "APP_VERSION=2026.12.16-1"
    assert version(APP_TZ="America/New_York")[0].startswith("APP_VERSION=2026.12.15-")
    env(rig, APP_TZ="America/New_York")
    v, text = version()
    assert v.startswith("APP_VERSION=2026.12.15-") and "APP_TZ=America/New_York" in text


def test_a_cluster_must_be_configured(rig):
    step = "manual step gen01-env-cluster is not done"
    env(rig, PVE_ENDPOINTS=None)
    assert step in rig.deploy("main").out
    env(rig, PVE_ENDPOINTS="https://10.20.0.21:8006", OVERVISOR_CLUSTER_ID=None)
    assert step in rig.deploy("main").out
    env(rig, OVERVISOR_CLUSTERS_FILE="/etc/overvisor/clusters.json", PVE_ENDPOINTS=None)
    assert "- gen01-env-cluster" in (out := rig.deploy("main").out) and step not in out


def test_a_clusters_file_installation_needs_no_single_token_files(rig):
    """compose's OVERVISOR_PVE_READ_TOKEN / _CA / _OPS_TOKEN: /dev/null is "not used", another path is checked there."""
    st = rig.scenario["stat"]
    for f in ("token", "pve-root-ca.pem", "ops-token"):
        st[f"/etc/overvisor/pve/{f}"] = None
    st["/srv/t"] = "regular file|0:0|644"
    rig.save_scenario()
    assert "live01-pve-read-token-and-ca is not done" in rig.deploy("main").out
    env(rig, OVERVISOR_PVE_READ_TOKEN="/dev/null", OVERVISOR_PVE_CA="/dev/null", OVERVISOR_PVE_OPS_TOKEN="/dev/null")
    assert rig.deploy("--check").last.startswith("CHECK_OK")
    env(rig, OVERVISOR_PVE_READ_TOKEN="/srv/t")
    assert "/srv/t (/etc/overvisor/pve/token): owner 0:0" in rig.deploy("--check").out


@pytest.mark.parametrize("server,name", [("host", "nginx-overvisor.conf"), ("container", "nginx-container.conf")])
def test_both_nginx_files_route_a_containers_console(server, name):
    conf = (ROOT / "deploy" / name).read_text()
    args = ("nginx-routes", "--server", server, "--host-name", "overvisor.acme.example", "--forms", "legacy,cluster,ct")
    r = tool(*args, stdin=conf)
    assert r.returncode == 0 and r.stdout.count("console (ct)") == 2 and "FAIL" not in r.stdout, r.stdout
    r = tool(*args, stdin=conf.replace("(vms|cts)", "vms"))
    assert r.returncode == 1 and r.stdout.count("FAIL") == 2 and "/api/v1/cts/node1/312/console/ws" in r.stdout
    assert tool(*args[:-1], "legacy,cluster", stdin=conf.replace("(vms|cts)", "vms")).returncode == 0  # what smoke asks of an older release
