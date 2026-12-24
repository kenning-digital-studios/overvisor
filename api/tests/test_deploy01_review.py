# SPDX-License-Identifier: AGPL-3.0-or-later
"""More tests of deploy.sh.

test_FINDING_*: a fault that was fixed must not come back. test_review_*: what must stay true (--check is read-only by a
whole-tree snapshot and an allow-list of recorded calls, not only by the harness's list of known mutations).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.deployharness import PRE_CLU01_SITE, Result, Rig, assert_no_secret_read, git
from tests.test_deploy_manifest import DEPLOY_MD, MANIFEST, uncovered

pytestmark = pytest.mark.skipif(shutil.which("flock") is None, reason="deploy.sh needs flock (util-linux)")

DEPLOY01_FILES = ["scripts/deploy.sh", "scripts/deploy-lib.sh", "scripts/deploytool.py", "scripts/smoke.sh",
                  "deploy/manual-steps.json"]


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def run_raw(rig: Rig, *args, **env) -> Result:
    """rig.deploy without the harness's own assertions (an 'unexpected failure' line is part of what a test shows)."""
    p = rig.stub / "calls.jsonl"
    if p.exists():
        p.unlink()
    r = subprocess.run(["bash", str(rig.opt / "scripts/deploy.sh"), *args], cwd=rig.opt, env=rig.env(**env),
                       capture_output=True, text=True, timeout=120)
    return Result(r.returncode, r.stdout + r.stderr, rig.calls())


def edit_state(rig: Rig, fn):
    st = rig.state()
    fn(st)
    (rig.stub / "state.json").write_text(json.dumps(st, indent=1))


def tree_digest(*roots: Path) -> dict[str, str]:
    out = {}
    for root in roots:
        for p in sorted(root.rglob("*")):
            if p.is_symlink():
                out[str(p)] = "link:" + os.readlink(p)
            elif p.is_file():
                out[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
            elif p.is_dir():
                out[str(p)] = "dir"
    return out


# ================================================================ proofs (pass)

def test_review_check_leaves_every_file_unchanged(rig):
    """--check on a healthy host and on a broken one: the checkout (with .git), the host root (/etc, /root,
    /var/lib) and HOME are byte for byte the same afterwards. Only the log directory changes."""
    for broken in (False, True):
        if broken:
            shutil.copy(PRE_CLU01_SITE, rig.site)
            rig.scenario["stat"]["/var/lib/overvisor/state"] = None
            rig.set(public_upload_status={"cluster": 413})
        before = tree_digest(rig.opt, rig.host, rig.home)
        res = rig.deploy("--check")
        assert res.last.startswith("CHECK_FAILED" if broken else "CHECK_OK"), res.out[-2000:]
        assert tree_digest(rig.opt, rig.host, rig.home) == before


def test_review_check_calls_only_read_only_commands(rig):
    """An allow-list of every recorded call (the harness's MUTATING list is a deny-list and misses e.g. docker rmi,
    git stash, sudo sed -i)."""
    shutil.copy(PRE_CLU01_SITE, rig.site)
    res = rig.deploy("--check")
    assert res.last.startswith("CHECK_FAILED")
    git_ok = {"rev-parse", "cat-file", "show", "merge-base"}
    for c in res.calls:
        a = c["argv"]
        if c["cmd"] == "git":
            assert a[0] in git_ok, a
        elif c["cmd"] == "docker":
            assert a[:1] in (["version"], ["inspect"], ["logs"], ["exec"]) or a[:2] == ["image", "inspect"], a
            if a[:1] == ["exec"]:
                inner = " ".join(x for x in a[1:] if x != "-i")
                assert inner.startswith(("overvisor nginx -T", "overvisor cat /usr/share/nginx/html/api-calls.json",
                                         "overvisor-api python -m app.routecheck", "overvisor-oauth2 wget")), a
        elif c["cmd"] == "sudo":
            inner = a[1:] if a[:1] == ["-n"] else a
            assert inner[:1] in (["true"], ["stat"]) or inner == ["nginx", "-T"], a
        elif c["cmd"] in ("cp", "tee", "mv", "rm", "install", "chmod", "systemctl", "dd"):
            # only inside the script's own temp dir (mktemp under TMPDIR) or the log dir
            for x in a:
                if x.startswith("/"):
                    assert x.startswith((str(rig.tmp / "overvisor-deploy."), str(rig.logs))), a


# ================================================================ faults that were fixed

def _pre_deploy01_world(rig: Rig) -> tuple[str, str]:
    """Then: what runs is a release from before DEPLOY-01 (no deploy.sh, deploytool.py, smoke.sh or
    manual-steps.json at that ref). §19: the operator checks out the DEPLOY-01 merge, then deploys it."""
    work = rig.tmp / "scratch-pre"
    git(rig.tmp, "clone", "-q", str(rig.origin), str(work))
    for f in DEPLOY01_FILES:
        (work / f).unlink()
    git(work, "commit", "-q", "-am", "CLU-01 (before DEPLOY-01)")
    pre = git(work, "rev-parse", "HEAD")
    for f in DEPLOY01_FILES:
        git(work, "checkout", rig.running, "--", f)
    git(work, "commit", "-q", "-m", "DEPLOY-01 merge")
    target = git(work, "rev-parse", "HEAD")
    git(work, "push", "-q", "origin", "main")
    git(rig.opt, "fetch", "-q", "origin")
    git(rig.opt, "checkout", "-q", "--detach", target)          # §19 step 2: bring the script in
    (rig.opt / ".env").write_text((rig.opt / ".env").read_text().replace(rig.running, pre))

    def relabel(st):
        for iid in ("sha256:app-old", "sha256:api-old"):
            st["store"][iid]["labels"]["org.opencontainers.image.revision"] = pre
    edit_state(rig, relabel)
    rig.running, rig.target = pre, target
    return pre, target


def test_FINDING_rollback_to_a_release_before_deploy01_crashes(rig):
    """HIGH. The first DEPLOY-01 deploy goes from CLU-01 (no deploytool.py, no smoke.sh) to DEPLOY-01. If it fails at
    `up` or smoke, deploy.sh prints `scripts/deploy.sh --rollback`. That rollback checks out the CLU-01 ref, then calls
    `python3 $here/deploytool.py` (gone with the checkout) and `scripts/smoke.sh` (gone too): it dies after retagging
    the images, before restoring host files or starting the previous containers."""
    pre, target = _pre_deploy01_world(rig)
    first = run_raw(rig, "main")
    assert first.last.startswith("DEPLOY_OK ") and first.last.endswith(target), first.out[-3000:]
    res = run_raw(rig, "--rollback")
    st = rig.state()
    assert "unexpected failure" not in res.out, res.out[-2500:]
    assert res.last == f"ROLLBACK_OK 2026.12.14-1 {pre}", res.out[-2500:]
    assert st["containers"]["overvisor"]["image"] == "sha256:app-old"


def test_FINDING_rollback_point_tags_latest_not_what_runs(rig):
    """HIGH. Step 4 tags `<img>:latest` as `:previous`, but prev_ref comes from /healthz (what runs). After a failed
    deploy that rebuilt one image (compose built the app, the API build failed), :latest is that half build while the
    old release still runs. The next deploy records prev_ref = the old release with :previous = the half build, and
    --rollback starts the half build: neither what ran before nor a matching ref."""
    rig.set(build="fail")
    assert run_raw(rig, "main").last == "DEPLOY_FAILED build"

    def half_build(st):  # what the failed build left: a new app image tagged :latest, the API image unchanged
        st["store"]["sha256:app-half"] = {"created": "2026-12-15T16:00:00Z", "labels": {
            "org.opencontainers.image.revision": rig.target, "org.opencontainers.image.version": "2026.12.15-1",
            "org.overvisor.deploy-run": "20261215T160000Z-1"}}
        st["tags"]["overvisor:latest"] = "sha256:app-half"
    edit_state(rig, half_build)
    assert rig.state()["containers"]["overvisor"]["image"] == "sha256:app-old"   # the old release still runs

    rig.set(build="ok")
    second = run_raw(rig, "main")
    assert second.last.startswith("DEPLOY_OK"), second.out[-3000:]
    res = run_raw(rig, "--rollback")
    assert rig.state()["containers"]["overvisor"]["image"] == "sha256:app-old", res.out[-2000:]


def test_FINDING_host_file_installed_then_stop_leaves_no_rollback_record(rig):
    """MEDIUM. --install-host-files installs and reloads host nginx in step 3, but the backup is recorded for
    --rollback only in step 4 (/root/overvisor.prev_installed), and the deploy record only from step 4 on. A stop
    between them (here step 4's own 'cannot tell which ref runs now') leaves host nginx changed and reloaded, with no
    prev_installed, no deploys.jsonl line, and a stop message that does not mention the change."""
    shutil.copy(PRE_CLU01_SITE, rig.site)
    rig.set(loopback_down=True)

    def no_label(st):
        st["store"]["sha256:app-old"]["labels"].pop("org.opencontainers.image.revision")
    edit_state(rig, no_label)
    res = run_raw(rig, "main", "--install-host-files")
    assert res.last == "DEPLOY_FAILED rollback-point", res.out[-3000:]
    assert ["reload", "nginx"] in res.cmds("systemctl")                       # host nginx was changed
    # PESTER-01 (DEPLOY-01 review N1): before step 4 the install is recorded in the run's own
    # /root/overvisor.installed-<run>; prev_installed still belongs to the last deploy's rollback point until then.
    assert list((rig.host / "root").glob("overvisor.installed-*")), "the install is not recorded in /root"
    assert (rig.host / "var/lib/overvisor/deploys.jsonl").exists(), "no deploy record of a run that changed nginx"


def test_FINDING_second_invocation_repoints_latest_log_and_fetches_before_the_lock(rig):
    """MEDIUM. The lock is taken at the end of preflight, after setup_log has re-pointed latest.log and after `git
    status` and `git fetch`. A second deploy (or --check) started while one runs re-points latest.log at its own log,
    whose last line is DEPLOY_FAILED preflight: someone polling latest.log (DEPLOY.md §10) reads a failure while
    the real deploy is still building, and the stop message's own 'tail -f latest.log' shows the wrong log."""
    first_log = rig.logs / "deploy-20261215T150000Z.log"
    first_log.write_text("deploy.sh deploy main ...\n== build: ...\n")
    (rig.logs / "latest.log").symlink_to(first_log)
    holder = subprocess.Popen(["flock", str(rig.logs / ".lock"), "sleep", "30"])
    try:
        import time
        time.sleep(0.3)
        res = run_raw(rig, "main")
        assert res.last == "DEPLOY_FAILED preflight" and "another deploy is running" in res.out
        assert os.readlink(rig.logs / "latest.log") == str(first_log), "latest.log now points at the refused run"
        assert not [a for a in res.cmds("git") if a[:1] == ["fetch"]], "git fetch ran while another deploy held the lock"
    finally:
        holder.kill()
        holder.wait()


def test_FINDING_ops_token_dev_null_can_never_deploy(rig):
    """MEDIUM. DEPLOY.md §13/compose document OVERVISOR_PVE_OPS_TOKEN=/dev/null (run without writes), and step
    act01-ops-token accepts it. But host_paths lists /etc/overvisor/pve/ops-token unconditionally, so step 3 stops
    on 'missing', and --confirm act01-ops-token cannot help: a confirm only counts for a step whose check failed."""
    (rig.opt / ".env").write_text((rig.opt / ".env").read_text() + "OVERVISOR_PVE_OPS_TOKEN=/dev/null\n")
    rig.scenario["stat"]["/etc/overvisor/pve/ops-token"] = None
    rig.save_scenario()
    res = run_raw(rig, "main", "--confirm", "act01-ops-token")
    assert res.last.startswith("DEPLOY_OK"), res.out[-2000:]


def test_FINDING_root_owned_checkout_reports_not_a_git_checkout(rig):
    """MEDIUM. DEPLOY.md §3 cloned /opt/overvisor with `sudo git clone`, so it is likely root's. git (>= 2.35.2) then
    refuses every command for the deploying user ('detected dubious ownership'). Preflight says '/opt/overvisor is not a git
    checkout', fix 'cd /opt/overvisor': wrong, and --check stops there, so the step written for exactly this case
    (deploy01-checkout-writable, fix: chown) is never reported."""
    wrap = rig.tmp / "dubious"
    wrap.mkdir()
    (wrap / "git").write_text("#!/bin/sh\necho \"fatal: detected dubious ownership in repository at '$PWD'\" >&2\nexit 128\n")
    (wrap / "git").chmod(0o755)
    res = run_raw(rig, "--check", PATH=f"{wrap}:{rig.bin}:{os.environ['PATH']}")
    assert "not a git checkout" not in res.out, res.out[-1500:]
    assert "chown" in res.out or "dubious ownership" in res.out or "safe.directory" in res.out


def test_FINDING_guard_misses_a_host_step_added_to_a_covered_section():
    """MEDIUM. The prose guard works per top-level section: once §18 has any entry, a later work order can add a host
    step to §18 (or a ### 18.x) in prose only, and the guard passes."""
    md = DEPLOY_MD.replace("## 19. One-command deploy",
                           "### 18.9 Widgets (WID-01)\n\n```bash\nsudo install -d -o 10098 -g 10098 -m 0750 "
                           "/var/lib/overvisor/widgets\n```\n\n## 19. One-command deploy")
    assert uncovered(md, MANIFEST) != []


def test_FINDING_guard_misses_an_unnumbered_section_and_env_steps():
    """LOW. A release section without a number ('## Widgets (WID-01)') is skipped, and a step that only adds an .env
    line (as ACT-01's OVERVISOR_ADMIN_GROUP did, which compose requires) does not match the host-side pattern."""
    md = DEPLOY_MD + "\n## Widgets (WID-01)\n\n```bash\nsudo install -d /var/lib/overvisor/widgets\n```\n"
    assert uncovered(md, MANIFEST) != [], "unnumbered section"
    md2 = DEPLOY_MD + "\n## 20. Gadgets (GAD-01)\n\nIn `/opt/overvisor/.env` add `OVERVISOR_GADGET_URL=…` (compose requires it).\n"
    assert uncovered(md2, MANIFEST) != [], ".env-only step"


def test_FINDING_harness_secret_and_mutation_checks_have_holes():
    """LOW. assert_no_secret_read skips every sudo call (it relies on the inner command being a stub too, which holds
    only for the 29 stubbed names), and MUTATING is a deny-list: neither sees these."""
    sneaky_read = Result(0, "", [{"cmd": "sudo", "argv": ["-n", "python3", "-c",
                                                          "print(open('/etc/overvisor/pve/token').read())"]}])
    with pytest.raises(AssertionError):
        assert_no_secret_read(sneaky_read)
    writes = Result(0, "", [{"cmd": "docker", "argv": ["rmi", "overvisor:previous"]},
                            {"cmd": "git", "argv": ["stash", "-u"]},
                            {"cmd": "sudo", "argv": ["-n", "sed", "-i", "s/x/y/", "/etc/nginx/sites-available/overvisor"]}])
    assert len(writes.mutations()) == 3
