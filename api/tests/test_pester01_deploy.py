# SPDX-License-Identifier: AGPL-3.0-or-later
"""PESTER-01: the DEPLOY-01 second-round follow-ups (the verification of the review fixes): N1 (a stop before step 4 suggested a --rollback that rolls back a whole release), N2 (a run refused by the
lock left no trace in any log), N3 (the harness counted `git status` as read-only and matched "/logs/" anywhere).
Stubs only (tests/deployharness.py); no real system."""

from __future__ import annotations

import os
import shutil
import subprocess
import time

import pytest

from tests.deployharness import PRE_CLU01_SITE, Result, Rig, is_read_only
from tests.test_deploy01_review import edit_state, run_raw

pytestmark = pytest.mark.skipif(shutil.which("flock") is None, reason="deploy.sh needs flock (util-linux)")


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def stop_at_step4_after_an_install(rig: Rig) -> Result:
    """deploy OK (running -> target); then the next release's deploy installs host nginx and stops at step 4."""
    first = run_raw(rig, "main")
    assert first.last.startswith("DEPLOY_OK"), first.out[-2000:]
    rig.commit_target("src/app.txt", "v3\n", "next release")
    shutil.copy(PRE_CLU01_SITE, rig.site)
    rig.set(loopback_down=True)
    app = rig.state()["containers"]["overvisor"]["image"]
    saved = {}

    def drop_label(st):
        saved["rev"] = st["store"][app]["labels"].pop("org.opencontainers.image.revision")
    edit_state(rig, drop_label)
    res = run_raw(rig, "main", "--install-host-files")
    assert res.last == "DEPLOY_FAILED rollback-point", res.out[-2500:]
    rig.set(loopback_down=False)
    edit_state(rig, lambda st: st["store"][app]["labels"].__setitem__("org.opencontainers.image.revision", saved["rev"]))
    return res


def pending(rig: Rig) -> list:
    return sorted((rig.host / "root").glob("overvisor.installed-*"))


def test_n1_a_stop_before_step4_keeps_the_last_rollback_point_and_says_not_to_use_rollback(rig):
    prev_installed = rig.host / "root/overvisor.prev_installed"
    first = run_raw(rig, "main")
    assert first.last.startswith("DEPLOY_OK")
    before = prev_installed.read_bytes()            # the first deploy's rollback point (it installed nothing)
    rig.commit_target("src/app.txt", "v3\n", "next release")
    shutil.copy(PRE_CLU01_SITE, rig.site)
    rig.set(loopback_down=True)
    edit_state(rig, lambda st: st["store"][st["containers"]["overvisor"]["image"]]["labels"].pop("org.opencontainers.image.revision"))
    res = run_raw(rig, "main", "--install-host-files")
    assert res.last == "DEPLOY_FAILED rollback-point"
    assert prev_installed.read_bytes() == before, "the last deploy's rollback point was overwritten"
    [lst] = pending(rig)
    host, backup = lst.read_text().strip().split("\t")
    assert host == "/etc/nginx/sites-available/overvisor" and backup.startswith("/root/overvisor.bak-")
    assert f"undo: sudo cp -p {backup} {host}" in res.out
    assert "NOT with\n  scripts/deploy.sh --rollback" in res.out
    assert f"sudo rm /root/{lst.name}" in res.out
    assert "--rollback restores them too" not in res.out


def test_n1_rollback_refuses_while_a_run_that_stopped_before_step4_has_host_files_installed(rig):
    stop_at_step4_after_an_install(rig)
    deployed_app = rig.state()["containers"]["overvisor"]["image"]
    site = rig.site.read_text()
    res = run_raw(rig, "--rollback")
    assert res.last == "ROLLBACK_FAILED rollback", res.out[-2500:]
    assert "stopped before its rollback point" in res.out and "nothing has been changed" in res.out
    assert "undo: sudo cp -p /root/overvisor.bak-" in res.out
    assert rig.state()["containers"]["overvisor"]["image"] == deployed_app
    assert rig.site.read_text() == site
    assert not [c for c in res.cmds("docker") if c[:2] == ["image", "tag"] or c[:2] == ["compose", "up"]]
    assert not [c for c in res.cmds("git") if c[:1] == ["checkout"]]
    # once the operator has undone the file and removed the list, --rollback is the normal rollback again
    for p in pending(rig):
        p.unlink()
    res = run_raw(rig, "--rollback")
    assert res.last.startswith("ROLLBACK_OK"), res.out[-2500:]


def test_n1_a_later_deploy_takes_the_stopped_runs_host_files_into_its_rollback_point(rig):
    stop_at_step4_after_an_install(rig)
    [lst] = pending(rig)
    stopped_line = lst.read_text()
    res = run_raw(rig, "main")
    assert res.last.startswith("DEPLOY_OK"), res.out[-2500:]
    assert pending(rig) == []
    assert (rig.host / "root/overvisor.prev_installed").read_text() == stopped_line
    assert "is now part of this rollback point" in res.out
    # --rollback now goes back one release and puts host nginx back as it was under that release (here the pre-CLU-01
    # file, so the smoke test then fails, as DEPLOY.md §11 says: it restores exactly what was there)
    res = run_raw(rig, "--rollback")
    assert "ok   restored /etc/nginx/sites-available/overvisor from /root/overvisor.bak-" in res.out, res.out[-2500:]
    assert rig.site.read_text() == PRE_CLU01_SITE.read_text()
    assert res.last == "ROLLBACK_FAILED smoke", res.out[-1500:]


def test_n2_a_run_refused_by_the_lock_writes_its_own_log_and_leaves_latest_log_alone(rig):
    first_log = rig.logs / "deploy-20261215T150000Z-1.log"
    first_log.write_text("deploy.sh deploy main ...\n== build: ...\n")
    (rig.logs / "latest.log").symlink_to(first_log)
    holder = subprocess.Popen(["flock", str(rig.logs / ".lock"), "sleep", "30"])
    try:
        time.sleep(0.3)
        res = run_raw(rig, "main")
    finally:
        holder.kill()
        holder.wait()
    assert res.last == "DEPLOY_FAILED preflight"
    assert os.readlink(rig.logs / "latest.log") == str(first_log)
    [refused] = list(rig.logs.glob("refused-deploy-*.log"))
    text = refused.read_text().splitlines()
    assert text[0].startswith("deploy.sh deploy main at ") and str(refused) in text[0]
    assert "STOP (preflight): another deploy is running" in text[1]
    assert text[-1] == "DEPLOY_FAILED preflight"
    assert first_log.read_text() == "deploy.sh deploy main ...\n== build: ...\n"


def test_n3_git_status_is_not_read_only_but_no_optional_locks_status_is(rig):
    assert not is_read_only({"cmd": "git", "argv": ["status", "--porcelain"]})
    assert is_read_only({"cmd": "git", "argv": ["--no-optional-locks", "status", "--porcelain"]})
    res = rig.deploy("main")
    assert res.last.startswith("DEPLOY_OK"), res.out[-2000:]
    statuses = [a for a in res.cmds("git") if "status" in a[:2]]
    assert statuses and all(a[:2] == ["--no-optional-locks", "status"] for a in statuses)


def test_n3_scratch_is_this_rigs_log_and_temp_dirs_only(rig):
    scratch = [f"{rig.tmp}/overvisor-deploy.", f"{rig.logs}/"]
    mine = {"cmd": "tee", "argv": ["-a", f"{rig.logs}/deploy-x.log"], "scratch": scratch}
    elsewhere = {"cmd": "tee", "argv": ["-a", "/var/lib/overvisor/logs/x"], "scratch": scratch}
    temp = {"cmd": "cp", "argv": [f"{rig.tmp}/overvisor-deploy.ab12/x", f"{rig.tmp}/overvisor-deploy.ab12/y"], "scratch": scratch}
    assert is_read_only(mine) and is_read_only(temp)
    assert not is_read_only(elsewhere), "a write under any .../logs/ counted as scratch"
    assert not is_read_only({"cmd": "tee", "argv": ["/x/logs/y"]}), "a call without the rig's prefixes has no scratch"
    assert is_read_only({"cmd": "sudo", "argv": ["-n", "find", "/root", "-maxdepth", "1", "-name", "x"]})
    assert not is_read_only({"cmd": "sudo", "argv": ["-n", "find", "/root", "-name", "x", "-delete"]})


# ---- PESTER-01 review F5: the order of a rollback point that takes in earlier stopped runs ----------------------------

def _drop_label(rig: Rig) -> str:
    app = rig.state()["containers"]["overvisor"]["image"]
    saved = {}

    def drop(st):
        saved["rev"] = st["store"][app]["labels"].pop("org.opencontainers.image.revision")
    edit_state(rig, drop)
    return saved["rev"]


def _put_label(rig: Rig, rev: str) -> None:
    app = rig.state()["containers"]["overvisor"]["image"]
    edit_state(rig, lambda st: st["store"][app]["labels"].__setitem__("org.opencontainers.image.revision", rev))


def test_f5_two_stopped_runs_then_a_deploy_replay_newest_first_and_rollback_restores_the_running_releases_file(rig):
    """A and B each install a new host nginx file and stop before step 4; C installs a third and passes step 4. The
    rollback point must list C's line (backup = B's version), then B's (backup = A's version), then A's (backup = the
    file under the running release), because --rollback replays it top to bottom. Mutants D3 (pending lists oldest
    first) and D7 (this run's own line last) both leave the wrong file behind."""
    repo_site = (rig.opt / "deploy/nginx-overvisor.conf").read_text()
    first = run_raw(rig, "main")
    assert first.last.startswith("DEPLOY_OK"), first.out[-2000:]
    orig = repo_site + "# under the running release\n"
    rig.site.write_text(orig)
    versions = {"A": repo_site, "B": repo_site + "# release B\n", "C": repo_site + "# release C\n"}
    for run in ("A", "B"):
        if run == "A":   # A's nginx file is the repo's as it is; A changes the app only
            rig.commit_target("src/app.txt", "vA\n", "release A")
        else:
            rig.commit_target("deploy/nginx-overvisor.conf", versions[run], f"release {run}")
        rig.set(loopback_down=True)
        rev = _drop_label(rig)
        res = run_raw(rig, "main", "--install-host-files")
        assert res.last == "DEPLOY_FAILED rollback-point", res.out[-2500:]
        assert rig.site.read_text() == versions[run]
        rig.set(loopback_down=False)
        _put_label(rig, rev)
    assert len(pending(rig)) == 2
    rig.commit_target("deploy/nginx-overvisor.conf", versions["C"], "release C")
    res = run_raw(rig, "main", "--install-host-files")
    assert res.last.startswith("DEPLOY_OK"), res.out[-2500:]
    assert rig.site.read_text() == versions["C"] and pending(rig) == []
    lines = [l.split("\t") for l in (rig.host / "root/overvisor.prev_installed").read_text().splitlines()]
    assert [h for h, _ in lines] == ["/etc/nginx/sites-available/overvisor"] * 3
    backups = [(rig.host / b.lstrip("/")).read_text() for _, b in lines]
    assert backups == [versions["B"], versions["A"], orig], "replay order: this run's line, then the stopped runs newest first"
    res = run_raw(rig, "--rollback")
    assert res.last.startswith("ROLLBACK_OK"), res.out[-2500:]
    assert rig.site.read_text() == orig, "--rollback must leave host nginx as it was under the running release"
