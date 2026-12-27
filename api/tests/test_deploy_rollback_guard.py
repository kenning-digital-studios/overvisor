# SPDX-License-Identifier: AGPL-3.0-or-later
"""scripts/deploy.sh --rollback with a backup server in site.json (stubs only, tests/deployharness.py). A version from before
backup servers refuses the key `backup_servers` and does not start, so the rollback stops before it changes anything."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from tests.deployharness import Rig, git
from tests.test_deploy01_review import edit_state, tree_digest
from tests.test_deploy_pbs import full, setup

pytestmark = pytest.mark.skipif(shutil.which("flock") is None, reason="deploy.sh needs flock (util-linux)")
KNOWS = (Path(__file__).resolve().parents[1] / "app/site.py").read_text()
OLD = 'KEYS = {"name", "source_url", "timezone", "tags", "backup_locations", "primary_ip", "deploy"}\n'


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def deployed(rig, before: str | None):
    """The new version was deployed over one whose api/app/site.py is `before` (None: it has none); site.json has no key yet."""
    was, py = rig.running, rig.opt / "api/app/site.py"
    py.parent.mkdir(parents=True)
    py.write_text(before or "")
    if before is None:
        py.with_name("other.py").write_text("")
        py.unlink()
    git(rig.opt, "add", "-A")
    git(rig.opt, "commit", "-q", "-m", "running release", env={"GIT_COMMITTER_DATE": "2026-12-14T18:00:00Z"})
    rig.running = git(rig.opt, "rev-parse", "HEAD")
    py.write_text(KNOWS)
    git(rig.opt, "add", "-A")
    git(rig.opt, "commit", "-q", "--allow-empty", "-m", "backup servers", env={"GIT_COMMITTER_DATE": "2026-12-15T17:00:00Z"})
    rig.target = git(rig.opt, "rev-parse", "HEAD")
    git(rig.opt, "push", "-q", "-f", "origin", "HEAD:main")
    git(rig.opt, "checkout", "-q", "--detach", rig.running)
    (rig.opt / ".env").write_text((rig.opt / ".env").read_text().replace(was, rig.running))

    def relabel(st):
        for iid in ("sha256:app-old", "sha256:api-old"):
            st["store"][iid]["labels"]["org.opencontainers.image.revision"] = rig.running
    edit_state(rig, relabel)
    site = setup(rig, None, env=None, stat={})
    res = rig.deploy("main")
    assert res.last.startswith("DEPLOY_OK") and res.last.endswith(rig.target), res.out[-3000:]
    return site


def stops(rig, *phrases):
    before, state = tree_digest(rig.opt, rig.host, rig.home), rig.state()
    res = rig.deploy("--rollback")
    assert res.rc != 0 and res.last == "ROLLBACK_FAILED rollback", res.out[-3000:]
    assert len(re.findall(r"^STOP \(rollback\):.*nothing has been changed", res.out, re.M)) == 1, res.out[-3000:]
    for p in phrases:
        assert p in res.out, (p, res.out[-3000:])
    assert tree_digest(rig.opt, rig.host, rig.home) == before and rig.state() == state
    assert res.mutations() == []
    return res


def goes_back(rig):
    res = rig.deploy("--rollback")
    assert res.rc == 0 and res.last.startswith("ROLLBACK_OK ") and res.last.endswith(rig.running), res.out[-3000:]
    assert git(rig.opt, "rev-parse", "HEAD") == rig.running
    assert rig.state()["containers"]["overvisor-api"]["image"] == "sha256:api-old"
    return res


@pytest.mark.parametrize("servers", [[full()], [], None], ids=["entries", "empty list", "null"])
def test_the_key_stops_it_before_anything_changes_and_it_works_once_the_line_is_gone(rig, servers):
    site = deployed(rig, OLD)
    site.write_text(json.dumps({"name": "x", "backup_servers": servers}, indent=2))
    res = stops(rig, str(site), "backup_servers", "an empty list is refused too", "scripts/deploy.sh --rollback")
    assert "10.20.0.44" not in res.out and "overvisor@pbs" not in res.out, "shows what is in the file"
    assert not any("/pbs" in a for c in res.calls for a in c["argv"]), "looked at the backup server's files"
    site.write_text('{"name": "x"}')
    goes_back(rig)


def test_without_the_key_it_goes_on(rig):
    site = deployed(rig, OLD)
    site.write_text(json.dumps({"name": "backup_servers", "tags": {"backup_servers": 1}}))   # the word, but not the key
    assert "backup_servers" not in goes_back(rig).out


def test_an_older_version_that_knows_the_key_is_not_held_up(rig):
    site = deployed(rig, KNOWS)
    site.write_text(json.dumps({"name": "x", "backup_servers": [full()]}))
    res = goes_back(rig)
    assert "backup_servers" not in res.out and not any(a[-1] == str(site) for a in res.cmds("cat")), "nothing to look for in site.json"


def test_an_older_version_without_a_reader_does_not_know_the_key(rig):
    site = deployed(rig, None)
    site.write_text(json.dumps({"name": "x", "backup_servers": []}))
    stops(rig, str(site), "backup_servers")


@pytest.mark.parametrize("text", ['{"name": "x",\n}', '{"backup_servers": [', "[]", ""], ids=["comma left over", "cut off", "a list", "empty"])
def test_a_file_that_no_version_can_read_stops_it(rig, text):
    """Taking the last line out leaves a comma: the older version would not start with that either."""
    site = deployed(rig, OLD)
    site.write_text(text)
    stops(rig, str(site), "is not a JSON object")


@pytest.mark.parametrize("how", ["missing", "forbidden", "no line in .env"])
def test_a_file_that_cannot_be_opened_is_said_and_does_not_hold_it_up(rig, how):
    """Going back is the way out of a broken deploy. Nothing says that the key is there, so it goes on, with a warning."""
    site = deployed(rig, OLD)
    site.write_text(json.dumps({"backup_servers": []}))
    if how == "missing":
        site.unlink()
    elif how == "forbidden":
        site.chmod(0)
    else:
        env = rig.opt / ".env"
        env.write_text("".join(l for l in env.read_text().splitlines(True) if not l.startswith("OVERVISOR_SITE_FILE=")))
    res = goes_back(rig)
    assert "warning: cannot read" in res.out and "backup_servers" in res.out
