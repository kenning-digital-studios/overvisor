# SPDX-License-Identifier: AGPL-3.0-or-later
"""`writer | grep -q x` under `set -o pipefail`: grep stops reading at its match, the writer can then end with SIGPIPE, and
the pipeline counts as "not found". It happens seldom with little text on a quiet machine, and always once the text does
not fit in the pipe: that is how these tests make it happen."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from tests.deployharness import Rig

ROOT = Path(__file__).resolve().parents[2]
LONG = "x" * 300_000   # a pipe holds 64 KiB
# a pipe (not ||) into a program that may stop before the end of its input
EARLY = re.compile(r"(?<!\|)\|&?\s*(?:e?grep\b[^|]*\s(?:-[a-zA-Z]*[qlLm]|--(?:quiet|silent|max-count|files))|(?:head|read)(?=\s|$)|"
                   r"sed\b[^|]*\bq\b|awk\b[^|]*\bexit\b)")


def shell_scripts():
    files = subprocess.run(["git", "ls-files", "scripts", "deploy", "tierguard", "api", "src"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split("\n")
    out = {f: (ROOT / f).read_text() for f in files if f.endswith(".sh")}
    return {f: t for f, t in out.items() if re.search(r"^\s*set -\S*o pipefail", t, re.M)}


def early_ends(text):
    text = re.sub(r"^\s*#.*$", "", text, flags=re.M).replace("\\\n", " ")
    return [line.strip() for line in text.splitlines() if EARLY.search(line)]


def test_no_script_ends_a_pipe_early_under_pipefail():
    scripts = shell_scripts()
    assert {"scripts/overvisor-token.sh", "scripts/deploy.sh", "scripts/smoke.sh", "tierguard/install.sh"} <= set(scripts)
    assert {f: early_ends(t) for f, t in scripts.items() if early_ends(t)} == {}


@pytest.mark.parametrize("line, found", [
    ('printf x | grep -qF -- "$a" && continue', 1), ("cut -f1 f | grep -x -q a", 1), ("a | head -3 | tr b c", 1), ("a | \\\n  grep -q b", 1),
    ("a | grep -m1 b", 1), ("a | sed -n '1p;q'", 1), ("a || grep -q b f", 0), ("a | grep -v b", 0), ("head -c 9 f | b", 0),
    ("a | sed -n 1p", 0), ("# a | grep -q b", 0), ("a|read:--x|b) c ;;", 0), ("a | read -r b", 1), ("printf '%s' a | head -3 | tr 'b' c", 1), ("grep -q b <<< c", 0)])
def test_the_search_itself(line, found):
    assert len(early_ends(line)) == found


def function(script, name):
    """One function of a script, as it is."""
    m = re.search(rf"^{name}\(\) \{{.*?^\}}$", (ROOT / "scripts" / script).read_text(), re.M | re.S)
    return m[0] if m else ""


def bash(code, *args):
    r = subprocess.run(["bash", "-s", *map(str, args)], input="set -Eeuo pipefail\n" + code, capture_output=True, text=True, timeout=30)
    return r.returncode, r.stdout, r.stderr[-500:]


@pytest.mark.parametrize("name, call", [("pbs_set_acls", "pbs_set_acls user u"), ("set_acls", "set_acls user u 1")])
def test_a_line_of_the_plan_is_never_removed(name, call):
    """What belongs to the plan stays, however long the rest of the plan is, and what does not belong to it goes."""
    code = "\n".join([function("overvisor-token.sh", "in_plan"), function("overvisor-token.sh", name), '''
        long="$(printf '%300000s' x | tr ' ' x)"
        PLAN=("/datastore/vault DatastoreAudit 1" "/$long DatastoreAudit 1")
        mine_now=$'/datastore/vault DatastoreAudit 1\\n/datastore/vau DatastoreAudit 1\\n/datastore/vault Admin 1'
        pbs_acl_lines() { printf '%s\\n' "$mine_now"; }
        js() { pbs_acl_lines; }; pve() { :; }; pbm() { :; }; die() { exit 9; }
        step() { echo "step: ${1:0:45}"; }''', call])
    rc, out, err = bash(code)
    assert rc == 0, err
    assert [l for l in out.splitlines() if "remove" in l] == [
        "step: " + s[:45] for s in ("remove ACL /datastore/vau DatastoreAudit for user u (not in the plan)", "remove ACL /datastore/vault Admin for user u (not in the plan)")]


def test_a_step_of_the_release_is_found_in_a_long_list(tmp_path):
    """deploy.sh: `--confirm <id>` of a step that exists, and "NEW" only for one that does not."""
    (tmp_path / "steps.tsv").write_text(f"first\tBKP-04\n{LONG}\tx\nlast\tx\n")
    (tmp_path / "running-steps.tsv").write_text((tmp_path / "steps.tsv").read_text())
    code = "\n".join([*(function("deploy.sh", f) for f in ("has_step", "is_new_step", "check_confirm_ids")), '''
        STAGE=$1 RUNNING=abc
        git() { :; }; stop() { echo "stop: ${1:0:40}"; exit 1; }
        for i in first last irst fir ""; do if is_new_step "$i" 2026-01-01; then echo "new:$i"; else echo "old:$i"; fi; done
        CONFIRMS=(first last drift:x); check_confirm_ids; echo confirmed
        CONFIRMS=(firs); check_confirm_ids; echo never'''])
    rc, out, err = bash(code, tmp_path)
    assert out.splitlines() == ["old:first", "old:last", "new:irst", "new:fir", "new:", "confirmed", "stop: --confirm firs: no such step in manual-s"], err
    assert rc == 1


def test_smoke_knows_an_old_api_image_by_a_long_answer(tmp_path):
    """--legacy-ok, after a rollback to a release without app.routecheck: skipped, not failed."""
    rig = Rig(tmp_path)
    rig.set(routecheck="missing-long")
    args = ("--version", "2026.12.14-1", "--ref", rig.running)
    res = rig.smoke(*args, "--legacy-ok")
    assert res.rc == 0 and "skip route families: the running API image has no app.routecheck" in res.out, res.out[-600:]
    assert rig.smoke(*args).rc == 1
