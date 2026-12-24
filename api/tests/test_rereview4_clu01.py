# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01: verification of the W1-W2 fixes.
The shell tests run the scripts' own record commands, extracted from the .ps1 files, with the local dash and bash, in
a temp dir, as the current user: "root" in the commands' ownership checks becomes this uid (the commands compare with
`id -u` / a literal 0, replaced here). No ssh, no real system."""
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from tests.conftest import ENDPOINTS
from tests.test_clu01 import lab2, two  # noqa: F401  (fixtures)

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
SHELLS = [s for s in ("dash", "bash") if shutil.which(s)]
UID = str(os.getuid())


def ps_unescape(s: str) -> str:
    return s.replace('""', '"').replace("`$", "$")


def write_command(script: str) -> str:
    text = (SCRIPTS / script).read_text(encoding="utf-8")
    m = re.search(r"-Command \"sudo -n sh -c '(cd \$dir && if \[ -L cluster-id \].*?mv -T \"\"`\$t\"\" cluster-id)'\"", text)
    assert m
    return ps_unescape(m.group(1))


def read_command(script: str) -> str:
    text = (SCRIPTS / script).read_text(encoding="utf-8")
    # PESTER-01 (CLU-01 X1): the read is no longer a sh loop with `exec 3<"$f"` but python3 opening each record with
    # O_NOFOLLOW|O_NONBLOCK; the script sends it as `sudo -n timeout 30 python3 -I -c '<code>'`. The same command,
    # without sudo and timeout, is what dash and bash run below. Its ownership check compares with os.geteuid(), so
    # "root" is this uid without a replacement (the `[ "$2" != 0 ]` replace below no longer matches anything).
    m = re.search(r"\$script:RecordReadPy = @'\n(.*?)\n'@", text, re.S)
    assert m and "'" not in m.group(1)
    assert "$script:RecordReadCommand = \"sudo -n timeout 30 python3 -I -c '$($script:RecordReadPy)'\"" in text
    return "python3 -I -c '" + m.group(1) + "'"


def run(sh, cmd, **kw):
    return subprocess.run([sh, "-c", cmd], capture_output=True, text=True, timeout=20, **kw)


@pytest.mark.parametrize("script", ["Set-OvervisorOpsToken.ps1", "New-OvervisorReadToken.ps1"])
@pytest.mark.parametrize("sh", SHELLS)
def test_new_write_refuses_every_planted_name_and_writes_a_clean_record(tmp_path, script, sh):
    body = write_command(script)
    d = tmp_path / ".records" / "lab2"
    d.mkdir(parents=True)
    d.chmod(0o755)
    cmd = body.replace("$dir", str(d)).replace("$vals", "abcdef0123456789abcd")
    # a symlink to a device at a mktemp-like name: refused before anything is written (6), cluster-id not created
    (d / ".cluster-id.AbC123").symlink_to("/dev/null")
    r = run(sh, cmd)
    assert r.returncode == 6 and not os.path.lexists(d / "cluster-id"), (r.returncode, r.stderr)
    (d / ".cluster-id.AbC123").unlink()
    # cluster-id a symlink to a device: 3
    (d / "cluster-id").symlink_to("/dev/null")
    assert run(sh, cmd).returncode == 3
    (d / "cluster-id").unlink()
    # cluster-id a FIFO: 5 (no hang)
    os.mkfifo(d / "cluster-id")
    assert run(sh, cmd).returncode == 5
    (d / "cluster-id").unlink()
    # a directory others can write: 4
    d.chmod(0o777)
    assert run(sh, cmd).returncode == 4
    d.chmod(0o755)
    # the directory reached through a symlink: 4 (pwd -P differs)
    link = tmp_path / "via"
    link.symlink_to(d)
    assert run(sh, body.replace("$dir", str(link)).replace("$vals", "x1")).returncode == 4
    # clean: one regular 0444 file with one link, nothing else left behind
    r = run(sh, cmd)
    assert r.returncode == 0, r.stderr
    f = d / "cluster-id"
    st = os.lstat(f)
    assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o444 and st.st_nlink == 1
    assert f.read_text() == "abcdef0123456789abcd\n" and sorted(os.listdir(d)) == ["cluster-id"]
    # replaced in place by a second write
    assert run(sh, body.replace("$dir", str(d)).replace("$vals", "abcdef0123456789abcd ca-sha256:" + "a" * 64)).returncode == 0
    assert f.read_text() == "abcdef0123456789abcd\nca-sha256:" + "a" * 64 + "\n"


@pytest.mark.parametrize("sh", SHELLS)
def test_new_read_reports_kinds_never_content_and_reads_a_good_record(tmp_path, sh):
    root = tmp_path / "pve"
    (root / ".records" / "good").mkdir(parents=True)
    for n in ("sym", "fifo", "twolinks", "mode", "big", "lab9"):
        (root / n).mkdir()
    secret = tmp_path / "shadow"
    secret.write_text("root:$y$SECRETHASH:19000:0:99999:7:::\n")
    secret.chmod(0o444)
    good = root / ".records" / "good" / "cluster-id"
    good.write_text("abcdef0123456789abcd\n")
    good.chmod(0o444)
    (root / "sym" / "cluster-id").symlink_to(secret)
    os.mkfifo(root / "fifo" / "cluster-id")
    tl = root / "twolinks" / "cluster-id"
    tl.write_text("abcdef0123456789abcd\n")
    tl.chmod(0o444)
    os.link(tl, tmp_path / "second-link")
    m = root / "mode" / "cluster-id"
    m.write_text("abcdef0123456789abcd\n")
    m.chmod(0o644)
    b = root / "big" / "cluster-id"
    b.write_text("x" * 300)
    b.chmod(0o444)
    cmd = read_command("Set-OvervisorOpsToken.ps1").replace("/etc/overvisor/pve", str(root))
    cmd = cmd.replace('[ "$2" != 0 ]', f'[ "$2" != {UID} ]')  # "root" = this uid
    r = run(sh, cmd)
    out = {line.split(" ", 1)[0].replace(str(root), ""): line.split(" ", 1)[1] for line in r.stdout.splitlines()}
    assert out["/sym/cluster-id"] == "!symlink"
    assert out["/fifo/cluster-id"] == "!not-regular"
    assert out["/twolinks/cluster-id"] == "!not-root-0444"
    assert out["/mode/cluster-id"] == "!not-root-0444"
    assert out["/big/cluster-id"] == "!too-large"
    assert out["/.records/good/cluster-id"].strip() == "ok abcdef0123456789abcd"
    assert "SECRETHASH" not in r.stdout + r.stderr and "xxxx" not in r.stdout
    assert read_command("New-OvervisorReadToken.ps1") == read_command("Set-OvervisorOpsToken.ps1")


# ---- W2 ----

def _write_ids(settings, ids):
    (Path(settings.state_dir) / "cluster-ids.json").write_text(json.dumps(ids))


def _fp(endpoints, ca):
    from app.state import entry_fingerprint
    return entry_fingerprint(endpoints, ca)


def test_unchanged_entry_still_protects_while_it_is_down(two, upstream, lab2, settings, clock):
    """acme-lab's persisted id, with acme-lab's CURRENT fingerprint, equals lab2's live id (lab2 is a second entry for
    acme-lab's cluster): while acme-lab is down, lab2 is refused 409, minutes later too."""
    from tests.test_clu01 import CA  # the CA both test entries use
    lab2.cluster_id = "samecluster000000001"
    _write_ids(settings, {"acme-lab": {"id": "samecluster000000001", "entry": _fp(settings.endpoints, CA)}})
    for ep in ENDPOINTS:
        upstream.broken[ep] = "connect"
    c = two()
    codes = []
    for _ in range(3):
        clock.t += 600
        codes.append(c.get("/api/v1/clusters/lab2/cluster/resources").status_code)
    assert codes == [409, 409, 409]


def test_a_changed_entrys_stale_fingerprinted_id_is_ignored(two, upstream, lab2, settings, clock):
    """The same id persisted with the fingerprint of acme-lab's EARLIER endpoints (it once listed lab2's nodes): ignored,
    so healthy lab2 is served after the V1 deadline although acme-lab is down."""
    from tests.lab2mock import LAB2_ENDPOINTS
    from tests.test_clu01 import CA
    _write_ids(settings, {"acme-lab": {"id": "lab2clusterid00000001", "entry": _fp(LAB2_ENDPOINTS, CA)}})
    for ep in ENDPOINTS:
        upstream.broken[ep] = "connect"
    c = two()
    clock.t += 21
    assert c.get("/api/v1/clusters/lab2/cluster/resources").status_code == 200


def test_fingerprint_covers_endpoints_and_ca_bytes_not_order(tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("A")
    a = _fp(["https://10.0.0.1:8006", "https://10.0.0.2:8006"], str(ca))
    assert a == _fp(["https://10.0.0.2:8006", "https://10.0.0.1:8006"], str(ca))
    assert a != _fp(["https://10.0.0.1:8006"], str(ca))
    ca.write_text("B")
    assert a != _fp(["https://10.0.0.1:8006", "https://10.0.0.2:8006"], str(ca))
