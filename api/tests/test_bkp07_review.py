# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent review of BKP-07: more cases for the guard of scripts/deploy.sh --rollback. The tests named test_finding_... show a
defect and fail until it is fixed."""

from __future__ import annotations

import json
import shutil

import pytest

from tests.deployharness import Rig, git
from tests.test_deploy_pbs import full
from tests.test_deploy_rollback_guard import OLD, deployed, goes_back, stops

pytestmark = pytest.mark.skipif(shutil.which("flock") is None, reason="deploy.sh needs flock (util-linux)")


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def test_a_site_json_that_is_a_link_is_followed(rig):
    site = deployed(rig, OLD)
    real = site.with_name("site-real.json")
    real.write_text(json.dumps({"name": "x", "backup_servers": []}))
    site.unlink()
    site.symlink_to(real)
    stops(rig, str(site), "backup_servers")


def test_the_key_written_with_an_escape_is_the_same_key(rig):
    site = deployed(rig, OLD)
    site.write_text('{"name": "x", "backup\\u005fservers": []}')
    stops(rig, str(site), "backup_servers")


def test_finding_a_site_json_that_only_root_can_reach_does_not_let_the_rollback_go_on(rig):
    """/etc/overvisor is 0750 root:root, site.json in it 0644: the manual step looks with sudo and is content, Docker mounts the file
    and the API reads it, but the deploying user cannot. The key is there, and the rollback ends with an API that does not start."""
    site = deployed(rig, OLD)
    folder = rig.tmp / "etc-overvisor"
    folder.mkdir()
    hidden = folder / "site.json"
    hidden.write_text(json.dumps({"name": "x", "backup_servers": [full()]}))
    env = rig.opt / ".env"
    env.write_text(env.read_text().replace(f"OVERVISOR_SITE_FILE={site}", f"OVERVISOR_SITE_FILE={hidden}"))
    # the harness's sudo runs as this user: this one opens the folder for the command it runs, as root would see it
    sudo = rig.bin / "sudo"
    inner = rig.stub / "as-user"
    inner.mkdir()
    (inner / "sudo").symlink_to(sudo.resolve())
    sudo.unlink()
    sudo.write_text(f'#!/bin/bash\nchmod 0700 "{folder}"\n"{inner}/sudo" "$@"\nrc=$?\nchmod 0 "{folder}"\nexit $rc\n')
    sudo.chmod(0o755)
    folder.chmod(0)
    try:
        res = rig.deploy("--rollback")
        assert git(rig.opt, "rev-parse", "HEAD") == rig.target, "went back although the key is there:\n" + res.out[-2500:]
        assert res.rc != 0 and res.last == "ROLLBACK_FAILED rollback" and "backup_servers" in res.out
    finally:
        folder.chmod(0o700)


def test_goes_back_after_the_key_is_out_of_a_link(rig):
    site = deployed(rig, OLD)
    real = site.with_name("site-real.json")
    real.write_text('{"name": "x"}')
    site.unlink()
    site.symlink_to(real)
    goes_back(rig)
