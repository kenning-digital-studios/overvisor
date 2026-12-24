# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01: verification of the V1-V4 fixes.
Tests named FINDING_* each prove one problem that was found and is now fixed. The shell test runs the scripts' own record-write command
(extracted from the .ps1 files, sudo removed) with the local /bin/sh in a temp dir: no ssh, no real system."""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def record_write_command(script: str) -> str:
    """The remote `sh -c '…'` body of Set-ClusterRecord's write, with PowerShell's escaping undone."""
    text = (SCRIPTS / script).read_text(encoding="utf-8")
    m = re.search(r"-Command \"sudo -n sh -c '(cd \$dir && if \[ -L cluster-id \].*?mv -T \"\"`\$t\"\" cluster-id)'\"", text)
    assert m, f"record write command not found in {script}"
    return m.group(1).replace('""', '"').replace("`$", "$")


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs /bin/sh")
@pytest.mark.parametrize("script", ["Set-OvervisorOpsToken.ps1", "New-OvervisorReadToken.ps1"])
def test_FINDING_record_write_follows_a_planted_symlink_to_a_device(tmp_path, script):
    """V4's write: `set -C` and a temp name `.cluster-id.new.$$` in the cluster's directory, which is owned by 10098
    (the API's uid on shop1). noclobber (dash and bash alike) refuses a dangling symlink or one to a regular file,
    but OPENS AND WRITES through a symlink to an existing non-regular file (a block or character device, a FIFO), as
    root; then `mv -T` moves the symlink into place as `cluster-id`. Here the PID is pinned so the symlink can be
    planted at the temp name (on shop1, 10098 can plant one per likely PID); /dev/null stands in for a disk."""
    body = record_write_command(script)
    d = tmp_path / "lab2"
    d.mkdir()
    (d / ".cluster-id.new.4242").symlink_to("/dev/null")
    cmd = body.replace("$dir", str(d)).replace("$vals", "abcdef0123456789abcd").replace("$$", "4242")
    r = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
    assert r.returncode != 0, "the write went through a symlink to a device"
    assert not (d / "cluster-id").is_symlink(), "cluster-id is now a symlink to " + os.readlink(d / "cluster-id")


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs /bin/sh")
def test_record_write_refuses_a_cluster_id_symlink_and_a_dangling_temp_symlink(tmp_path):
    body = record_write_command("Set-OvervisorOpsToken.ps1")
    d = tmp_path / "lab2"
    d.mkdir()
    (d / "cluster-id").symlink_to(tmp_path / "elsewhere")
    cmd = body.replace("$dir", str(d)).replace("$vals", "abcdef0123456789abcd").replace("$$", "4242")
    assert subprocess.run(["sh", "-c", cmd], capture_output=True).returncode == 3
    (d / "cluster-id").unlink()
    (d / ".cluster-id.new.4242").symlink_to(tmp_path / "nowhere")
    assert subprocess.run(["sh", "-c", cmd], capture_output=True).returncode != 0
    assert not (tmp_path / "nowhere").exists()
    (d / ".cluster-id.new.4242").unlink()
    assert subprocess.run(["sh", "-c", cmd], capture_output=True).returncode == 0
    f = d / "cluster-id"
    assert f.read_text() == "abcdef0123456789abcd\n" and (f.stat().st_mode & 0o777) == 0o444 and not f.is_symlink()


# ---- V1: the persisted cluster-ids ----

import json  # noqa: E402

from tests.conftest import ENDPOINTS  # noqa: E402
from tests.test_clu01 import lab2, two  # noqa: E402,F401  (fixtures)


def test_a_wrong_persisted_id_for_an_earlier_down_entry_no_longer_blocks_a_healthy_later_cluster(
        two, upstream, lab2, settings, clock):
    """W2, fixed in clu-01-fix4 (this test asserted [409, 409, 409] before; the fix stores a fingerprint of the
    entry with each id, and a file without one, like this one, is ignored). Originally: documents the bound of
    the chosen behaviour (not a FINDING): `cluster-ids.json` says acme-lab's last-read id is
    lab2's (an entry that once pointed at lab2's nodes and was corrected, or a hand-edited/corrupted file). The file
    holds no fingerprint of the entry (endpoints, CA), so nothing tells that the persisted id belongs to an earlier
    configuration. While acme-lab is down, healthy lab2 is refused 409 duplicate_cluster with no time limit; once
    acme-lab answers, the decision is redone."""
    (__import__("pathlib").Path(settings.state_dir) / "cluster-ids.json").write_text(
        json.dumps({"acme-lab": "lab2clusterid00000001"}))
    for ep in ENDPOINTS:
        upstream.broken[ep] = "connect"
    c = two()
    codes = []
    for _ in range(3):
        clock.t += 600
        codes.append(c.get("/api/v1/clusters/lab2/cluster/resources").status_code)
    assert codes == [200, 200, 200]  # W2: was [409, 409, 409]
    upstream.broken.clear()
    clock.t += 61
    c.get("/api/v1/clusters").json()  # acme-lab answers: its live id replaces the persisted one
    assert c.get("/api/v1/clusters/lab2/cluster/resources").status_code == 200
    assert json.loads((__import__("pathlib").Path(settings.state_dir) / "cluster-ids.json").read_text())["acme-lab"]["id"] != \
        "lab2clusterid00000001"


def test_corrupt_or_hostile_cluster_ids_file_never_refuses_the_default_or_blocks_after_the_deadline(
        two, upstream, lab2, settings, clock):
    p = __import__("pathlib").Path(settings.state_dir) / "cluster-ids.json"
    for content in ("{not json", json.dumps(["x"]), json.dumps({"acme-lab": "a b;rm", "lab2": 7, "nope": "x"})):
        p.write_text(content)
        for ep in ENDPOINTS:
            upstream.broken[ep] = "connect"
        c = two()
        assert c.get("/api/v1/clusters/acme-lab/cluster/resources").status_code == 503  # down, not refused
        clock.t += 21  # past IDENTITY_DEADLINE: acme-lab never read, nothing usable persisted
        assert c.get("/api/v1/clusters/lab2/cluster/resources").status_code == 200
        upstream.broken.clear()
