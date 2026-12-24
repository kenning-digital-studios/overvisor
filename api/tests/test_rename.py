# SPDX-License-Identifier: AGPL-3.0-or-later
"""GEN-01 §7.7: scripts/rename.py gives the product another name in contents and file names (invented names here)."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/rename.py"
FILES = {
    "package.json": '{"name": "oldone"}\n',
    "Set-OldoneToken.ps1": "OLDONE_X=oldone@pve X-Oldone-Intent\n",
    "docs/a.md": "# oldone\n\noldone's API; see `oldone` and [x](oldone.md), oldone-api.\n\n```sh\ncd oldone\n```\n",
    "src/a.jsx": "<p>Only oldone can</p> {s === 'oldone'}\nrun docker compose up oldone now\n{ oldone: true }\n",
    "src/lib/site.js": "name: 'oldone', id: 'oldone'\n",
    "scripts/x.sh": "start oldone now\n",
    "e2e/a.spec.js": "toHaveTitle('oldone') toHaveText(/^oldone 1/) goto('oldone')\n",
    "scripts/product-exclude.txt": "# x\ndocs/private/\n",
    "LICENSE": "oldone\n",
    "docs/private/h.md": "oldone\n",
}


@pytest.fixture
def repo(tmp_path):
    for name, text in FILES.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    (tmp_path / "pic.png").write_bytes(b"\xff\0oldone")

    def commit():
        for a in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "x"]):
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=tmp_path, check=True,
                           capture_output=True)
    commit()
    return tmp_path, commit


def run(root, *a):
    return subprocess.run([sys.executable, str(SCRIPT), "--root", str(root), *a], capture_output=True, text=True)


def test_lists_then_renames_and_can_be_repeated(repo):
    root, commit = repo
    r = run(root, "newone")
    assert r.returncode == 0 and "1 file names; nothing changed" in r.stdout
    assert (root / "Set-OldoneToken.ps1").exists()
    assert run(root, "newone", "--apply").returncode == 0
    want = {
        "package.json": '{"name": "newone"}\n',
        "Set-NewoneToken.ps1": "NEWONE_X=newone@pve X-Newone-Intent\n",
        "docs/a.md": "# Newone\n\nNewone's API; see `newone` and [x](newone.md), newone-api.\n\n```sh\ncd newone\n```\n",
        "src/a.jsx": "<p>Only Newone can</p> {s === 'newone'}\nrun docker compose up newone now\n{ newone: true }\n",
        "src/lib/site.js": "name: 'Newone', id: 'newone'\n",
        "scripts/x.sh": "start newone now\n",
        "e2e/a.spec.js": "toHaveTitle('Newone') toHaveText(/^Newone 1/) goto('newone')\n",
        "LICENSE": "oldone\n",
        "docs/private/h.md": "oldone\n",
    }
    assert {n: (root / n).read_text() for n in want} == want
    commit()
    assert run(root, "third", "--apply").returncode == 0   # from the name in package.json
    assert (root / "docs/a.md").read_text() == want["docs/a.md"].replace("Newone", "Third").replace("newone", "third")


@pytest.mark.parametrize("new, box", [("abc", "│ abc-api    │"), ("longername", "│ longername-api │")])
def test_a_drawing_keeps_its_width_when_there_is_room(repo, new, box):
    root, commit = repo
    (root / "docs/a.md").write_text("```\n│ oldone-api │\n```\n")
    commit()
    assert run(root, new, "--apply").returncode == 0
    assert box in (root / "docs/a.md").read_text()


def test_paths_limits_it(repo):
    root, _ = repo
    assert run(root, "newone", "--apply", "--paths", "docs", ":!docs/private").returncode == 0
    assert "Newone" in (root / "docs/a.md").read_text() and json.loads((root / "package.json").read_text())["name"] == "oldone"
    assert (root / "Set-OldoneToken.ps1").exists()


def test_refuses_a_name_that_is_in_use_unless_forced(repo):
    root, _ = repo
    r = run(root, "docker", "--apply")
    assert r.returncode == 1 and "already" in r.stderr and "src/a.jsx" in r.stderr
    assert json.loads((root / "package.json").read_text())["name"] == "oldone"
    assert run(root, "docker", "--apply", "--paths", "docs").returncode == 0   # not in use there
    subprocess.run(["git", "checkout", "-q", "."], cwd=root, check=True)
    assert run(root, "docker", "--apply", "--force").returncode == 0


def test_refuses_a_dirty_checkout_and_a_bad_name_and_reports_other_spellings(repo):
    root, _ = repo
    for bad in ("Fleet", "a", "fleet-deck", "1abc", "oldone"):
        assert run(root, bad).returncode == 2
    (root / "scripts/x.sh").write_text("OldOne\n")
    assert run(root, "newone", "--apply").returncode == 1
    r = run(root, "newone")
    assert r.returncode == 1 and "NOT renamed" in r.stdout
