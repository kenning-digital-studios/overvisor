# SPDX-License-Identifier: AGPL-3.0-or-later
"""GEN-01: licence headers (scripts/license_headers.py), LICENSE and NOTICE, and the sign-off check."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


lh, signoff = load("license_headers"), load("check_signoff")


def test_every_source_file_has_the_licence_header():
    assert lh.check(ROOT, json.loads((ROOT / lh.CONFIG).read_text())) == []


def test_license_is_the_unmodified_agpl_text():
    # https://www.gnu.org/licenses/agpl-3.0.txt, fetched 2026-12-24
    assert hashlib.sha256((ROOT / "LICENSE").read_bytes()).hexdigest() == \
        "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0"


def test_notice_names_every_derived_file():
    notice = (ROOT / "NOTICE").read_text()
    for path, text in json.loads((ROOT / lh.CONFIG).read_text())["derived"].items():
        assert path in notice
        assert "Proxmox Server Solutions GmbH" in text and text.split("\n")[-1].startswith("Modified: ")


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "scripts").mkdir()

    def write(files, **cfg):
        cfg = {"license": "AGPL-3.0-or-later", "derived": {}, "pending": [], **cfg}
        (tmp_path / lh.CONFIG).write_text(json.dumps(cfg))
        for n, t in files.items():
            (tmp_path / n).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / n).write_bytes(t.encode())
        return cfg
    write.root = tmp_path
    return write


def test_apply_puts_the_header_in_the_right_place_and_twice_changes_nothing(repo, capsys):
    repo({"a.py": '#!/usr/bin/env python3\n"""Doc."""\n', "b.css": "p {}\n", "c.js": "x()\n",
          "d.ps1": "#Requires -Version 7.2\n<#\n.SYNOPSIS\n  S\n#>\n", "e.sh": "#!/bin/sh\r\ntrue\r\n",
          "src/vendor/v.js": "v()\n"})
    args = ["--root", str(repo.root), "--apply"]
    assert lh.main(args) == 0
    read = lambda n: (repo.root / n).read_bytes().decode()  # noqa: E731
    spdx = "SPDX-License-Identifier: AGPL-3.0-or-later"
    assert read("a.py") == f'#!/usr/bin/env python3\n# {spdx}\n"""Doc."""\n'
    assert read("b.css") == f"/* {spdx} */\np {{}}\n"
    assert read("c.js") == f"// {spdx}\nx()\n"
    assert read("d.ps1") == f"#Requires -Version 7.2\n# {spdx}\n\n<#\n.SYNOPSIS\n  S\n#>\n"
    assert read("e.sh") == f"#!/bin/sh\r\n# {spdx}\r\ntrue\r\n"
    assert read("src/vendor/v.js") == "v()\n"
    assert lh.main(args) == 0
    assert capsys.readouterr().out.splitlines()[-1] == "license_headers: 0 file(s) changed"
    assert lh.main(args[:2]) == 0


def test_changing_the_setting_rewrites_headers_and_derived_notices(repo):
    d = {"a.py": "Derived from X 1.\nCopyright Y.\nModified: ported, 2026-01-01."}
    cfg = repo({"a.py": "pass\n", "b.ps1": "$x\n"}, derived=d)
    lh.main(["--root", str(repo.root), "--apply"])
    assert lh.check(repo.root, cfg) == []
    new = {**cfg, "license": "Apache-2.0", "derived": {"a.py": d["a.py"].replace("X 1", "X 2")}}
    (repo.root / lh.CONFIG).write_text(json.dumps(new))
    assert len(lh.check(repo.root, new)) == 2
    lh.main(["--root", str(repo.root), "--apply"])
    assert (repo.root / "a.py").read_text() == ("# SPDX-License-Identifier: Apache-2.0\n# Derived from X 2.\n"
                                                "# Copyright Y.\n# Modified: ported, 2026-01-01.\npass\n")
    assert (repo.root / "b.ps1").read_text() == "# SPDX-License-Identifier: Apache-2.0\n\n$x\n"


def test_check_finds_a_missing_a_wrong_and_a_stale_pending_entry(repo):
    cfg = repo({"a.py": "pass\n", "b.py": "# SPDX-License-Identifier: MIT\n", "old/c.py": "pass\n",
                "old/d.py": "# SPDX-License-Identifier: MIT\n"}, pending=["old", "done"], derived={"gone.py": "x"})
    problems = "\n".join(lh.check(repo.root, cfg))
    assert "a.py: no" in problems and "b.py: no" in problems
    assert "old/" not in problems
    assert "pending 'done' is no longer needed" in problems and "pending 'old'" not in problems
    assert "derived 'gone.py' does not exist" in problems


def test_signoff_check(tmp_path):
    def git(*a):
        subprocess.run(["git", "-c", "user.name=Ann", "-c", "user.email=ann@acme.example", *a], cwd=tmp_path, check=True,
                       capture_output=True)
    git("init", "-q", "-b", "main")
    git("commit", "-q", "--allow-empty", "-m", "start")
    git("commit", "-q", "--allow-empty", "-s", "-m", "signed")
    assert signoff.unsigned("HEAD~1..HEAD", tmp_path) == []
    git("commit", "-q", "--allow-empty", "-m", "bare")
    git("commit", "-q", "--allow-empty", "-m", "other\n\nSigned-off-by: Bob <bob@acme.example>")
    assert [x.split(" ", 1)[1] for x in signoff.unsigned("HEAD~3..HEAD", tmp_path)] == ["other", "bare"]
