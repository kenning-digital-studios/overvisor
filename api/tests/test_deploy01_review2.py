# SPDX-License-Identifier: AGPL-3.0-or-later
"""More tests of deploy.sh. test_FINDING2_*: a fault that was fixed must not come back.
"""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from tests.deployharness import PRE_CLU01_SITE, Rig, git
from tests.test_deploy01_review import edit_state, run_raw, tree_digest

pytestmark = pytest.mark.skipif(shutil.which("flock") is None, reason="deploy.sh needs flock (util-linux)")


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def test_review2_check_from_a_separate_clone_changes_neither_tree(rig):
    """The usual way: --check from a clone of the branch, the live deployment in
    PM_DEPLOY_DIR. Both checkouts (with .git), the host root and HOME are byte for byte the same afterwards, on a
    healthy and on a broken host; no secret path is named except by stat (the harness asserts that on every run)."""
    clone = rig.tmp / "pm-check"
    git(rig.tmp, "clone", "-q", str(rig.origin), str(clone))
    git(clone, "checkout", "-q", "--detach", rig.target)
    for broken in (False, True):
        if broken:
            shutil.copy(PRE_CLU01_SITE, rig.site)
            rig.scenario["stat"]["/var/lib/overvisor/audit"] = "directory|0:0|755"
            rig.set(public_upload_status={"cluster": 413})
        before = tree_digest(rig.opt, clone, rig.host, rig.home)
        res = rig._run(["bash", str(clone / "scripts/deploy.sh"), "--check"])
        assert res.last.startswith("CHECK_FAILED" if broken else "CHECK_OK"), res.out[-2500:]
        assert tree_digest(rig.opt, clone, rig.host, rig.home) == before
        assert res.mutations() == [], res.mutations()
        # the live facts came from the live checkout, not the clone
        assert f"live deployment {rig.opt}" in res.out


def test_FINDING2_stop_before_step4_then_the_suggested_rollback_rolls_back_a_release(rig):
    """LOW (new, from the M1 fix). An install now writes /root/overvisor.prev_installed at once, and a run that stops
    after an install says "--rollback restores them too". Before step 4, prev_ref and the :previous images still
    belong to the *previous* deploy: that --rollback also takes the site back one whole release (here from the
    deployed target to the release before it), not just this run's host file."""
    first = run_raw(rig, "main")                               # running -> target, prev_ref = running
    assert first.last.startswith("DEPLOY_OK"), first.out[-2000:]
    deployed = rig.target
    deployed_app = rig.state()["containers"]["overvisor"]["image"]
    rig.commit_target("src/app.txt", "v3\n", "next release")

    # the next deploy installs host nginx, then stops at step 4 (what runs cannot be told: site down, no label)
    shutil.copy(PRE_CLU01_SITE, rig.site)
    rig.set(loopback_down=True)
    saved = {}

    def drop_label(st):
        lab = st["store"][deployed_app]["labels"]
        saved["rev"] = lab.pop("org.opencontainers.image.revision")
    edit_state(rig, drop_label)
    res = run_raw(rig, "main", "--install-host-files")
    assert res.last == "DEPLOY_FAILED rollback-point", res.out[-2500:]
    # PESTER-01 (the fix): the stop no longer suggests --rollback; it prints the per-file undo and warns against it
    assert "--rollback restores them too" not in res.out
    assert "NOT with\n  scripts/deploy.sh --rollback" in res.out

    # the operator brings the site back and runs --rollback all the same (as the old advice said)
    rig.set(loopback_down=False)
    edit_state(rig, lambda st: st["store"][deployed_app]["labels"].__setitem__("org.opencontainers.image.revision", saved["rev"]))
    run_raw(rig, "--rollback")
    assert rig.state()["containers"]["overvisor"]["image"] == deployed_app, \
        f"--rollback replaced the running release {deployed[:7]} with the one before it"
