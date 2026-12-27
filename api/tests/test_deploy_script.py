# SPDX-License-Identifier: AGPL-3.0-or-later
"""DEPLOY-01 §1, §5: scripts/deploy.sh driven with stub git/docker/sudo/nginx/curl/stat (tests/deployharness.py).

Every stop condition of §1, --check makes no change, --install-host-files backs up before it installs and stops on
`nginx -t`, rollback restores files and images, the deploy record, and "the build never ran" stops before `up`.
Every run also asserts that no secret file is read (only stat names one).
"""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from tests.deployharness import PRE_CLU01_SITE, Rig, git

pytestmark = pytest.mark.skipif(shutil.which("flock") is None, reason="deploy.sh needs flock (util-linux)")


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def built_or_started(res):
    return [c for c in res.calls if c["cmd"] == "docker" and c["argv"][:1] == ["compose"]
            and any(x in c["argv"] for x in ("build", "up"))]


def up_calls(res):
    return [c for c in res.calls if c["cmd"] == "docker" and c["argv"][:1] == ["compose"] and "up" in c["argv"]]


def assert_stopped(res, step, *phrases):
    assert res.rc != 0, res.out
    assert res.last == f"DEPLOY_FAILED {step}", res.out[-3000:]
    stop = [l for l in res.out.splitlines() if l.startswith(f"STOP ({step}):")]
    assert len(stop) == 1, res.out[-3000:]
    assert any(l.strip().startswith("fix:") for l in res.out.splitlines()), "every stop names the command that fixes it"
    for p in phrases:
        assert p in res.out, (p, res.out[-3000:])


# ---------------------------------------------------------------- the happy path

def test_deploy_ok_order_record_and_rollback_point(rig):
    old = rig.running
    res = rig.deploy("main")
    assert res.rc == 0, res.out[-4000:]
    assert res.last == f"DEPLOY_OK 2026.12.15-1 {rig.target}"
    # order: fetch, steps, rollback point, build in the foreground, up, smoke, record
    i_fetch = res.index("git", lambda a: a[:1] == ["fetch"])
    i_prev = res.index("tee", lambda a: a[-1].endswith("/root/overvisor.prev_ref"))
    i_tag = res.index("docker", lambda a: a[:2] == ["image", "tag"] and a[-1] == "overvisor:previous")
    i_build = res.index("docker", lambda a: a[:2] == ["compose", "build"])
    i_up = res.index("docker", lambda a: a[:2] == ["compose", "up"])
    i_smoke = res.index("curl", lambda a: any("/healthz" in x for x in a) and i_up >= 0)
    i_rec = res.index("tee", lambda a: a[-1].endswith("/var/lib/overvisor/deploys.jsonl"))
    assert 0 <= i_fetch < i_prev < i_tag < i_build < i_up < i_rec
    assert i_smoke >= 0
    assert (rig.host / "root/overvisor.prev_ref").read_text().strip() == old
    st = rig.state()
    assert st["tags"]["overvisor:previous"] == "sha256:app-old"
    assert st["tags"]["overvisor-api:previous"] == "sha256:api-old"
    assert st["containers"]["overvisor"]["image"] == st["tags"]["overvisor:latest"] != "sha256:app-old"
    # oauth2-proxy left alone: its cfg did not change
    assert not [a for a in res.cmds("docker") if "--force-recreate" in a]
    # the log file holds the whole run and ends with the same line (safe to poll)
    log = (rig.logs / "latest.log").read_text()
    assert log.strip().splitlines()[-1] == res.last


def test_deploy_record_line(rig):
    res = rig.deploy("main")
    assert res.rc == 0, res.out[-3000:]
    lines = (rig.host / "var/lib/overvisor/deploys.jsonl").read_text().splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["kind"] == "deploy" and rec["result"] == "ok"
    assert rec["ref"] == rig.target and rec["prev_ref"] == rig.running and rec["version"] == "2026.12.15-1"
    assert "act01-audit-dir" in rec["steps_auto_checked"] and rec["steps_confirmed"] == []
    assert rec["drift"] == ["/etc/nginx/sites-available/overvisor=same"]
    assert rec["smoke"]["result"].startswith("SMOKE_OK") and rec["smoke"]["failed"] == []
    assert rec["started"] <= rec["ended"]
    # the markdown summary for the notes
    assert "### overvisor deploy" in res.out and f"- Ref: `{rig.target}`" in res.out


def test_build_runs_in_the_foreground_with_this_runs_id(rig):
    res = rig.deploy("main")
    assert res.rc == 0, res.out[-3000:]
    run = res.out.split("(run ", 1)[1].split(",", 1)[0]
    st = rig.state()
    for img in ("overvisor:latest", "overvisor-api:latest"):
        labels = st["store"][st["tags"][img]]["labels"]
        assert labels["org.overvisor.deploy-run"] == run
        assert labels["org.opencontainers.image.revision"] == rig.target


def test_oauth2_recreated_only_when_its_cfg_changed(rig):
    cfg = (rig.opt / "deploy/oauth2-proxy.cfg").read_text()
    rig.commit_target("deploy/oauth2-proxy.cfg", cfg + "\n# changed\n")
    res = rig.deploy("main")
    assert res.rc == 0, res.out[-3000:]
    assert ["compose", "up", "-d", "--force-recreate", "oauth2-proxy"] in res.cmds("docker")


# ---------------------------------------------------------------- 1. preflight stop conditions

@pytest.mark.parametrize("scenario, phrase", [
    ({"host": "otherhost"}, "this is otherhost, not dockerhost"),
    ({"user": "root"}, "running as root, not deploy"),
    ({"sudo_ok": False}, "sudo -n does not work"),
    ({"fetch_fails": True}, "git fetch origin failed"),
    ({"docker_down": True}, "deploy cannot use docker"),
])
def test_preflight_stops(rig, scenario, phrase):
    rig.set(**scenario)
    res = rig.deploy("main")
    assert_stopped(res, "preflight", phrase)
    assert res.mutations() == [] or all(c["cmd"] == "git" and c["argv"][:1] == ["fetch"] for c in res.mutations())
    assert not built_or_started(res)


def test_dirty_tree_stops(rig):
    (rig.opt / "src/app.txt").write_text("edited on the host\n")
    res = rig.deploy("main")
    assert_stopped(res, "preflight", "working tree is not clean")
    assert res.cmds("docker") == [["version"]]


def test_unknown_ref_stops(rig):
    res = rig.deploy("no-such-ref")
    assert_stopped(res, "preflight", "ref no-such-ref does not resolve")


def test_ref_not_on_origin_main_stops_unless_allow_branch(rig):
    work = rig.tmp / "branch"
    git(rig.tmp, "clone", "-q", str(rig.origin), str(work))
    git(work, "checkout", "-q", "-b", "feature")
    (work / "src/app.txt").write_text("feature\n")
    git(work, "commit", "-q", "-am", "feature")
    git(work, "push", "-q", "origin", "feature")
    res = rig.deploy("feature")
    assert_stopped(res, "preflight", "is not on origin/main", "--allow-branch")
    assert not built_or_started(res)
    res = rig.deploy("feature", "--allow-branch")
    assert res.rc == 0, res.out[-3000:]
    assert "not on origin/main (--allow-branch)" in res.out


def test_second_deploy_while_one_runs_stops(rig):
    lock = rig.logs / ".lock"
    holder = subprocess.Popen(["flock", str(lock), "sleep", "30"])
    try:
        import time
        for _ in range(50):
            if lock.exists():
                break
            time.sleep(0.05)
        time.sleep(0.2)
        res = rig.deploy("main")
        assert_stopped(res, "preflight", "another deploy is running")
        assert not built_or_started(res)
    finally:
        holder.kill()
        holder.wait()


def test_bad_arguments(rig):
    assert rig.deploy().rc == 2
    assert rig.deploy("--check", "--install-host-files").rc == 2
    assert rig.deploy("main", "--rollback").rc == 2
    assert rig.deploy("--bogus").rc == 2


# ---------------------------------------------------------------- 2. manual steps

def test_failing_manual_step_stops_before_anything_changes(rig):
    rig.scenario["stat"]["/var/lib/overvisor/state"] = None  # PROV-01 §15.1 not done
    rig.save_scenario()
    res = rig.deploy("main")
    assert_stopped(res, "release", "manual step prov01-state-dir is not done (DEPLOY.md §15.1)", "--confirm prov01-state-dir")
    assert "/var/lib/overvisor/state: missing" in res.out
    assert res.mutations() == [c for c in res.mutations() if c["cmd"] == "git" and c["argv"][:1] == ["fetch"]]
    assert not (rig.host / "root/overvisor.prev_ref").exists()


def test_confirm_accepts_a_failing_step_and_is_recorded(rig):
    rig.scenario["stat"]["/var/lib/overvisor/audit"] = "directory|10098:10098|755"
    rig.save_scenario()
    res = rig.deploy("main", "--confirm", "act01-audit-dir")
    assert res.rc == 0, res.out[-3000:]
    assert "FAILED, accepted: --confirm act01-audit-dir" in res.out
    assert "accepted /var/lib/overvisor/audit" in res.out
    rec = json.loads((rig.host / "var/lib/overvisor/deploys.jsonl").read_text())
    assert rec["steps_confirmed"] == ["act01-audit-dir"]


def test_unknown_confirm_id_stops(rig):
    res = rig.deploy("main", "--confirm", "act01-audit-dri")
    assert_stopped(res, "preflight", "--confirm act01-audit-dri: no such step")


def test_new_steps_of_the_release_are_marked(rig):
    manifest = json.loads((rig.opt / "deploy/manual-steps.json").read_text())
    manifest["steps"].append({"id": "test01-new-dir", "work_order": "TEST-01", "introduced_in": rig.running,
                              "description": "a new host directory", "docs": "§18", "check": "path_ok /var/lib/overvisor/state"})
    rig.commit_target("deploy/manual-steps.json", json.dumps(manifest, indent=1))
    # the running release must have the manifest for the comparison: deploy once, then the new step's release
    res = rig.deploy("main")
    assert res.rc == 0, res.out[-3000:]
    assert "- NEW test01-new-dir (TEST-01" in res.out


def test_steps_already_in_the_running_release_are_not_new(rig):
    # the running checkout already carries this worktree's manual-steps.json; a release that adds nothing
    first = rig.deploy("main")
    assert first.rc == 0, first.out[-3000:]
    rig.commit_target("src/app.txt", "v3\n")
    res = rig.deploy("main")
    assert res.rc == 0, res.out[-3000:]
    assert "- NEW " not in res.out and "0 new since what runs now" in res.out


# ---------------------------------------------------------------- 3. drift, install, owners/modes

def test_drift_stops_with_a_unified_diff(rig):
    shutil.copy(PRE_CLU01_SITE, rig.site)
    res = rig.deploy("main", "--confirm", "clu01-host-nginx-cluster-paths", "--confirm", "lxc01-host-nginx-ct-console")
    assert_stopped(res, "drift", "has drifted from the repo's deploy/nginx-overvisor.conf", "--install-host-files")
    assert "-    location ~ ^/api/v1/vms/" in res.out and "+    location ~ ^/api/v1/(clusters/" in res.out
    assert not built_or_started(res)
    assert not res.cmds("systemctl")


def test_the_0828_failure_stops_at_the_release_step(rig):
    """Host nginx with the pre-CLU-01 regexes (DEPLOY.md §18 step 1 skipped): the deploy refuses to start."""
    shutil.copy(PRE_CLU01_SITE, rig.site)
    res = rig.deploy("main")
    assert_stopped(res, "release", "manual step clu01-host-nginx-cluster-paths is not done (DEPLOY.md §18)",
                   "--install-host-files")
    assert "FAIL host nginx console (cluster) /api/v1/clusters/acme-lab/vms/node1/224/console/ws -> location /" in res.out
    assert not built_or_started(res)


def test_a_host_nginx_from_before_the_container_console_stops_the_deploy(rig):
    """LXC-01: with (vms|cts) still vms. The older steps pass, so only the new one is named; the install puts it right."""
    old = rig.site.read_text().replace("(vms|cts)", "vms")
    assert old != rig.site.read_text()
    rig.site.write_text(old)
    res = rig.deploy("main")
    assert_stopped(res, "release", "manual step lxc01-host-nginx-ct-console is not done (DEPLOY.md §16)", "--install-host-files")
    assert "FAIL host nginx console (ct) /api/v1/cts/node1/312/console/ws -> location /" in res.out
    assert "FAIL host nginx console (ct) /api/v1/clusters/acme-lab/cts/node1/312/console/ws -> location /" in res.out
    assert "FAIL host nginx console (cluster)" not in res.out and "clu01-host-nginx-cluster-paths is not done" not in res.out
    assert not built_or_started(res)
    res = rig.deploy("main", "--install-host-files")
    assert res.rc == 0 and "ok   lxc01-host-nginx-ct-console passes after the install" in res.out


def test_install_host_files_backs_up_installs_and_reloads(rig):
    shutil.copy(PRE_CLU01_SITE, rig.site)
    res = rig.deploy("main", "--install-host-files")
    assert res.rc == 0, res.out[-4000:]
    i_backup = res.index("cp", lambda a: a[:1] == ["-p"] and a[1].endswith("/etc/nginx/sites-available/overvisor")
                         and "/root/overvisor.bak-" in a[2])
    i_install = res.index("cp", lambda a: a[-1].endswith("/etc/nginx/sites-available/overvisor") and a[0] != "-p")
    i_test = res.index("nginx", lambda a: a == ["-t"])
    i_reload = res.index("systemctl", lambda a: a == ["reload", "nginx"])
    assert 0 <= i_backup < i_install < i_test < i_reload
    assert rig.site.read_text() == (rig.opt / "deploy/nginx-overvisor.conf").read_text()
    backups = list((rig.host / "root").glob("overvisor.bak-*"))
    assert len(backups) == 1 and backups[0].read_text() == PRE_CLU01_SITE.read_text()
    assert "ok   clu01-host-nginx-cluster-paths passes after the install" in res.out
    installed = (rig.host / "root/overvisor.prev_installed").read_text().split("\t")
    assert installed[0] == "/etc/nginx/sites-available/overvisor" and installed[1].startswith("/root/overvisor.bak-")
    rec = json.loads((rig.host / "var/lib/overvisor/deploys.jsonl").read_text())
    assert rec["host_files_installed"] == ["/etc/nginx/sites-available/overvisor"]


def test_install_stops_and_restores_when_nginx_t_fails(rig):
    shutil.copy(PRE_CLU01_SITE, rig.site)
    rig.set(nginx_t_rc=1)
    res = rig.deploy("main", "--install-host-files")
    assert_stopped(res, "drift", "nginx -t failed with the new /etc/nginx/sites-available/overvisor; the old file is back")
    assert rig.site.read_text() == PRE_CLU01_SITE.read_text()
    assert not res.cmds("systemctl")
    assert not built_or_started(res)
    assert not (rig.host / "root/overvisor.prev_ref").exists()


def test_wrong_owner_or_mode_of_a_host_path_stops(rig):
    rig.scenario["stat"]["/etc/overvisor/pve/token"] = "regular file|10098:10098|440"
    rig.save_scenario()
    res = rig.deploy("main")
    assert_stopped(res, "release", "live01-pve-read-token-and-ca")
    assert "/etc/overvisor/pve/token: mode 440, should be 400" in res.out


def test_owner_mode_checked_in_drift_step_too(rig):
    """Step 3 stats every host_paths entry, also one no step's check names: a wrong mode stops with the fix."""
    manifest = json.loads((rig.opt / "deploy/manual-steps.json").read_text())
    manifest["host_paths"].append({"path": "/var/lib/overvisor/extra", "type": "directory", "owner": "10098:10098",
                                   "mode": "750", "docs": "§18"})
    rig.commit_target("deploy/manual-steps.json", json.dumps(manifest, indent=1))
    rig.scenario["stat"]["/var/lib/overvisor/extra"] = "directory|10098:10098|755"
    rig.save_scenario()
    res = rig.deploy("main")
    assert_stopped(res, "drift", "/var/lib/overvisor/extra: mode 755, should be 750",
                   "fix: sudo chown 10098:10098 /var/lib/overvisor/extra && sudo chmod 750 /var/lib/overvisor/extra")
    assert not built_or_started(res)


# ---------------------------------------------------------------- 4/5. rollback point and "the build never ran"

def test_no_running_ref_stops_before_build(rig):
    st = rig.state()
    st["containers"]["overvisor"]["image"] = "sha256:gone"
    st["tags"].pop("overvisor:latest")
    (rig.stub / "state.json").write_text(json.dumps(st))
    res = rig.deploy("main")
    assert_stopped(res, "rollback-point", "cannot tell which ref runs now")
    assert not built_or_started(res)


def test_compose_config_failure_stops(rig):
    rig.set(compose_config_rc=1)
    res = rig.deploy("main")
    assert_stopped(res, "build", "docker compose config failed")
    assert not up_calls(res)


def test_build_failure_stops_before_up(rig):
    rig.set(build="fail")
    res = rig.deploy("main")
    assert_stopped(res, "build", "docker compose build failed")
    assert not up_calls(res)
    rec = json.loads((rig.host / "var/lib/overvisor/deploys.jsonl").read_text())
    assert rec["result"] == "failed" and rec["failed_step"] == "build"


def test_build_never_ran_stops_before_up(rig):
    """Done means: "build never ran" (the 08:xx deploy: the backgrounded build was killed, `up -d` restarted the old
    images). The images are the old ones (old ref, an earlier run): deploy.sh stops before `up`."""
    rig.set(build="noop")
    res = rig.deploy("main")
    assert_stopped(res, "build", f"overvisor:latest carries ref {rig.running}, not {rig.target}: the build did not produce it")
    assert not up_calls(res)
    assert rig.state()["containers"]["overvisor"]["image"] == "sha256:app-old"


def test_images_with_the_old_ref_stop_before_up(rig):
    rig.set(build="stale")
    res = rig.deploy("main")
    assert_stopped(res, "build", f"carries ref {rig.running}, not {rig.target}")
    assert not up_calls(res)


def test_images_from_an_earlier_run_stop_before_up(rig):
    rig.set(build="old_run")
    res = rig.deploy("main")
    assert_stopped(res, "build", "was not built by this run (its deploy-run label is 20261201T000000Z-1")
    assert not up_calls(res)


# ---------------------------------------------------------------- 6. up and health

def test_unhealthy_after_up_stops(rig):
    rig.set(health="unhealthy")
    res = rig.deploy("main")
    assert_stopped(res, "up", "not healthy after 2s", "scripts/deploy.sh --rollback")


def test_up_restarting_the_old_images_stops(rig):
    rig.set(up_keeps_old=True)
    res = rig.deploy("main")
    assert_stopped(res, "up", "container overvisor runs image sha256:app-old, not sha256:overvisor-")


# ---------------------------------------------------------------- 7. smoke failure: no automatic rollback

def test_smoke_failure_prints_the_rollback_command_and_does_not_roll_back(rig):
    rig.set(public_upload_status={"cluster": 413})
    res = rig.deploy("main")
    assert res.rc != 0
    assert res.last == "DEPLOY_FAILED smoke"
    assert "scripts/deploy.sh --rollback" in res.out
    assert "SMOKE_FAILED" in res.out
    assert not [a for a in res.cmds("docker") if a[:2] == ["image", "tag"] and a[2].endswith(":previous")]
    rec = json.loads((rig.host / "var/lib/overvisor/deploys.jsonl").read_text())
    assert rec["result"] == "failed" and rec["failed_step"] == "smoke"
    assert any("413" in f for f in rec["smoke"]["failed"])


# ---------------------------------------------------------------- --check

def test_check_is_read_only_and_passes_on_a_healthy_host(rig):
    res = rig.deploy("--check")
    assert res.rc == 0, res.out[-4000:]
    assert res.last.startswith("CHECK_OK 2026.12.14-1 ")
    assert res.mutations() == [], res.mutations()
    assert not (rig.host / "var/lib/overvisor/deploys.jsonl").exists()


def test_check_reports_every_problem_without_changing_anything(rig):
    shutil.copy(PRE_CLU01_SITE, rig.site)
    rig.scenario["stat"]["/var/lib/overvisor/state"] = None
    rig.set(public_upload_status={"cluster": 413})
    res = rig.deploy("--check")
    assert res.rc != 0
    assert res.last == "CHECK_FAILED release drift smoke"
    assert res.mutations() == [], res.mutations()
    for phrase in ("prov01-state-dir", "DRIFT /etc/nginx/sites-available/overvisor", "SMOKE_FAILED"):
        assert phrase in res.out
    assert rig.site.read_text() == PRE_CLU01_SITE.read_text()


def test_check_against_a_build_from_before_deploy01(rig):
    rig.set(api_calls=None, routecheck="missing")
    res = rig.deploy("--check")
    assert res.rc == 0, res.out[-3000:]
    assert "skip route families: the running app image has no api-calls.json" in res.out


# ---------------------------------------------------------------- --rollback

def test_rollback_restores_host_files_and_images(rig):
    # the live file drifted (a hand edit) but works; the deploy installs the repo copy, the rollback puts it back
    hand_edited = (rig.opt / "deploy/nginx-overvisor.conf").read_text() + "\n# hand edit on the host\n"
    rig.site.write_text(hand_edited)
    first = rig.deploy("main", "--install-host-files")
    assert first.rc == 0, first.out[-3000:]
    assert rig.state()["containers"]["overvisor"]["image"] != "sha256:app-old"
    rig.set(nginx_t_rc=0)
    res = rig.deploy("--rollback")
    assert res.rc == 0, res.out[-4000:]
    assert res.last == f"ROLLBACK_OK 2026.12.14-1 {rig.running}"
    st = rig.state()
    assert st["tags"]["overvisor:latest"] == "sha256:app-old" and st["tags"]["overvisor-api:latest"] == "sha256:api-old"
    assert st["containers"]["overvisor"]["image"] == "sha256:app-old"
    assert st["containers"]["overvisor-api"]["image"] == "sha256:api-old"
    assert rig.site.read_text() == hand_edited
    assert ["reload", "nginx"] in res.cmds("systemctl")
    assert ["compose", "up", "-d", "--no-build", "--remove-orphans"] in res.cmds("docker")
    assert git(rig.opt, "rev-parse", "HEAD") == rig.running
    # the installed-files list is used once
    assert not (rig.host / "root/overvisor.prev_installed").exists()
    lines = (rig.host / "var/lib/overvisor/deploys.jsonl").read_text().splitlines()
    assert json.loads(lines[-1])["kind"] == "rollback"
    assert "SMOKE_OK" in res.out


def test_rollback_to_a_broken_host_file_says_so(rig):
    """Rolling back restores exactly what was there, even the pre-CLU-01 regexes: the smoke after the rollback
    reports it instead of pretending all is well."""
    shutil.copy(PRE_CLU01_SITE, rig.site)
    assert rig.deploy("main", "--install-host-files").rc == 0
    res = rig.deploy("--rollback")
    assert res.rc != 0 and res.last == "ROLLBACK_FAILED smoke"
    assert rig.site.read_text() == PRE_CLU01_SITE.read_text()
    assert "FAIL host nginx console (cluster)" in res.out


def test_rollback_without_a_rollback_point_stops(rig):
    res = rig.deploy("--rollback")
    assert res.rc != 0 and res.last == "ROLLBACK_FAILED rollback"
    assert "no /root/overvisor.prev_ref" in res.out
    assert not up_calls(res)
