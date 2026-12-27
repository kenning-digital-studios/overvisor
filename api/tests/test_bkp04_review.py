# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent review of BKP-04. A test named test_regression_... failed until its
finding was fixed; the others are checks of the reviewer that passed."""
from __future__ import annotations

import json
import os
import subprocess

import pytest

from tests.deployharness import Rig
from tests.test_deploy_pbs import server, setup, step
from tests.test_pbs_token_scripts import SCRIPT, SECRETS, TOKEN, USER, World, make_cert, world  # noqa: F401  (world is a fixture)

FULL = {"name": "pbs-a", "endpoint": "https://10.20.0.44:8007", "tls_name": "pbs-a.acme.example", "token_id": TOKEN}


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


# ---- findings ----

@pytest.mark.parametrize("entry", [
    {**FULL, "addresses": ["<fill in>"]},                      # the entry as both scripts print it
    {**FULL, "endpoint": "https://<its IP address>:8007"},     # the same, when --pbs-host is a name
    {}], ids=["addresses", "endpoint", "keys missing"])
def test_regression_m1_an_entry_the_api_refuses_is_not_a_complete_connection(rig, entry):
    """BKP-02's API does not start with any of these (app/site.py, parse_backup_servers). The step says ok."""
    setup(rig, [server(**entry)])
    ok, res = step(rig)
    assert not ok, res.out[-600:]


def test_regression_l1_a_rotation_that_lost_the_old_token_says_so(world):
    """The old token is deleted, the new one is refused. Nothing is left to delete by hand; the message that matters, that
    overvisor cannot read this server until the script succeeds, is in the script and never shown."""
    world.run()
    world.set(fail="token add")
    out = world.run("--rotate", ok=False)
    assert world.pbs["tokens"] == []
    assert "cannot read pbs-a until" in out and "could NOT be removed" not in out


def test_regression_l2_an_expired_certificate_does_not_keep_the_identity_alive(world):
    """--remove needs no valid certificate: it is how access is taken away."""
    old = make_cert(days=(-20, -1))
    world.run()
    world.set_pbs(cert=old)
    (world.dir / "cert.pem").chmod(0o644)
    (world.dir / "cert.pem").write_text(old)
    (world.dir / "cert.pem").chmod(0o444)
    world.run("--remove")
    assert world.pbs["users"] == {}


def test_regression_l3_a_directory_the_api_cannot_enter_is_not_ok(world):
    """root 0700 (made by hand under umask 077): the API's uid cannot reach the files, and the deploy step wants 0755."""
    world.run()
    world.dir.parent.chmod(0o700)
    refused = False
    try:
        out = world.run()
    except AssertionError as e:
        refused, out = True, str(e)
    assert refused or world.dir.parent.stat().st_mode & 0o777 == 0o755, out[-400:]


# ---- checks that pass ----

def test_bash_minus_x_shows_no_secret(tmp_path):
    w = World(tmp_path, "sh")
    r = subprocess.run(["bash", "-x", str(SCRIPT), "pbs", "--server-id", "pbs-a", "--pbs-host", "root@10.20.0.44", "--app-host",
                        "admin@10.20.0.68", "--base-dir", str(w.base)], capture_output=True, text=True, timeout=120,
                       env=dict(os.environ, PM_FAKE=str(w.tmp), PATH=f"{w.tmp}/bin:{os.environ['PATH']}"))
    assert r.returncode == 0, r.stderr[-800:]
    assert (w.dir / "token").read_text() == SECRETS[0] and not [s for s in SECRETS if s in r.stdout + r.stderr]


def test_remove_takes_the_lines_of_a_user_that_is_already_gone(world):
    """The backup server keeps a deleted user's own lines."""
    world.run()
    h = world.pbs
    world.set_pbs(users={}, tokens=[], acls=[a for a in h["acls"] if a["ugid"] == USER] +
                  [{"path": "/", "roleid": "Admin", "ugid": "overvisor@pbs2", "ugid_type": "user", "propagate": True}])
    world.run("--remove")
    assert [a["ugid"] for a in world.pbs["acls"]] == ["overvisor@pbs2"]


def test_the_step_reads_no_secret(rig):
    """The token is a file whose content would show; only stat may touch it."""
    setup(rig, [server(**FULL)])
    ok, res = step(rig)
    assert ok
    touched = [c["argv"] for c in res.calls if any("pbs-a/token" in a for a in c["argv"])]
    assert touched and all("%F|%u:%g|%a" in a for a in touched), json.dumps(touched)
