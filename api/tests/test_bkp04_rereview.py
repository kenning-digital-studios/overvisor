# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent re-review of BKP-04, fix round 1. A test named test_regression_... failed until its finding was fixed; the others
are checks of the re-reviewer that passed."""
from __future__ import annotations

import re

import pytest

from tests.deployharness import Rig
from tests.test_deploy_pbs import full, setup, step
from tests.test_pbs_token_scripts import SCRIPT, make_cert, world  # noqa: F401  (world is a fixture)


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


# ---- findings ----

def test_regression_r1_a_rotation_whose_deletion_lost_its_answer_says_what_is_gone(world):
    """The backup server deletes the old token, and the connection breaks before the answer. The scripts say only that the
    command failed: not that the token is gone, nor that overvisor cannot read this server any more."""
    world.run()
    ssh = world.tmp / "bin/ssh"
    text, done = ssh.read_text(), '    h["tokens"].remove(w[3])\n'
    assert text.count(done) == 1
    ssh.write_text(text.replace(done, done + '    save(); sys.exit("connection lost")\n'))
    out = world.run("--rotate", ok=False)
    assert world.pbs["tokens"] == []
    assert "cannot read pbs-a until" in out, out[-500:]


def test_regression_r2_a_renewed_certificate_that_expired_leaves_a_way_to_remove(world):
    """The certificate was renewed and has expired since. --remove says: run once without --remove first. That run stops at
    the expired certificate. Neither names the way out, which is to delete the saved cert.pem."""
    world.run()
    world.set_pbs(cert=make_cert(days=(-20, -1)))
    first = world.run("--remove", ok=False)
    assert "run this script once without" in first
    advised = world.run(ok=False)
    assert f"rm {world.dir}/cert.pem" in first + advised or f"remove {world.dir}/cert.pem" in first + advised, first[-400:] + advised[-400:]


@pytest.mark.parametrize("entry", [
    {"endpoint": "https://pbs-a.acme.example:8007"}, {"addresses": "10.30.0.44"}, {"addresses": ["10.30.0.44:8007"]}],
    ids=["name as endpoint", "addresses not a list", "address with a port"])
def test_regression_r3_what_people_fill_in_wrongly_is_not_a_complete_connection(rig, entry):
    """The two values that the operator writes by hand. The API does not start with any of these (app/site.py)."""
    setup(rig, [full(**entry)])
    ok, res = step(rig)
    assert not ok, res.out[-300:]


def test_regression_r0_a_match_is_never_taken_for_no_match():
    """`printf ... | grep -q` with pipefail: grep stops reading at its match, printf can then end with SIGPIPE, and the pipeline
    counts as "not found". In pbs_set_acls the script then removes an ACL line that belongs to the plan. Seen on a busy
    machine: test_token_sh.py::test_full_run_then_nothing_to_change failed once, and the bare pipeline 3 times in 6000."""
    text = SCRIPT.read_text()
    assert "set -euo pipefail" in text
    assert re.findall(r"^.*\|\s*grep -[a-zA-Z]*q.*$", text, re.M) == []


# ---- a check that passes ----

def test_a_base_directory_with_the_setgid_bit_gives_directories_that_the_deploy_step_accepts(world):
    world.base.chmod(0o2755)
    world.run()
    assert [oct(d.stat().st_mode & 0o7777) for d in (world.dir.parent, world.dir)] == ["0o755", "0o755"]
