# SPDX-License-Identifier: AGPL-3.0-or-later
"""Second independent look at BKP-07: the guard of scripts/deploy.sh --rollback copies site.json with sudo. Its copy is closed to others,
is gone when the script ends, and nothing from the file is in the output or the log."""

from __future__ import annotations

import json
import shutil

import pytest

from tests.deployharness import Rig
from tests.test_deploy_rollback_guard import OLD, deployed, goes_back, stops

pytestmark = pytest.mark.skipif(shutil.which("flock") is None, reason="deploy.sh needs flock (util-linux)")


@pytest.mark.parametrize("text, stopped", [
    (json.dumps({"name": "MARKER-7f3", "backup_servers": []}), True),
    ('{"name": "MARKER-7f3",\n}', True),
    (json.dumps({"name": "MARKER-7f3"}), False),
], ids=["key", "not json", "goes back"])
def test_the_copy_is_private_and_gone_afterwards_and_nothing_of_it_is_shown(tmp_path, text, stopped):
    rig = Rig(tmp_path)
    site = deployed(rig, OLD)
    site.write_text(text)
    seen = tmp_path / "seen"
    # a sudo that notes where the copy goes and who may enter that folder, then does what the harness's sudo does
    sudo, inner = rig.bin / "sudo", rig.stub / "noting"
    inner.mkdir()
    (inner / "sudo").symlink_to(sudo.resolve())
    sudo.unlink()
    sudo.write_text(f'''#!/bin/bash
if [ "$*" = "-n cat {site}" ]; then
  to="$(readlink /proc/$$/fd/1)"
  echo "$to $(/usr/bin/stat -c %a "$(dirname "$to")")" >> "{seen}"
fi
exec "{inner}/sudo" "$@"
''')
    sudo.chmod(0o755)
    res = stops(rig, str(site)) if stopped else goes_back(rig)
    (line,) = seen.read_text().splitlines()
    path, mode = line.rsplit(" ", 1)
    assert path.startswith(f"{rig.tmp}/overvisor-deploy.") and mode == "700", line
    assert list(rig.tmp.glob("overvisor-deploy.*")) == [], "a copy stayed behind"
    assert "MARKER-7f3" not in res.out
    logs = [p for p in tmp_path.rglob("*.log") if p.is_file()]
    assert logs and all("MARKER-7f3" not in p.read_text(errors="replace") for p in logs), logs
