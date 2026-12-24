# SPDX-License-Identifier: AGPL-3.0-or-later
"""GEN-01 §3: THIRD_PARTY_LICENSES.md and the SBOMs (scripts/third_party.py) match the lock files and the packages."""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("third_party", ROOT / "scripts" / "third_party.py")
tp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tp)


@pytest.mark.parametrize("expr, ok", [
    ("MIT", True), ("Apache-2.0 OR BSD-3-Clause", True), ("MIT AND ISC", True), ("(MIT OR SSPL-1.0) AND ISC", True),
    ("SSPL-1.0 OR MIT", True), ("MIT AND SSPL-1.0", False), ("GPL-2.0-only", False), ("Apache-2.0 WITH x", False),
    ("unknown", False), ("", False), (None, False),
])
def test_compatible(expr, ok):
    assert tp.compatible(expr) is ok


def test_files_are_up_to_date_and_every_licence_is_compatible():
    if not (ROOT / "node_modules").is_dir():
        pytest.fail("node_modules is missing: run npm ci (licence texts come from the installed packages)")
    docs, problems = tp.build(ROOT, sys.executable)
    assert problems == []
    stale = [n for n, text in docs.items() if (ROOT / n).read_text(encoding="utf-8") != text]
    assert stale == [], "run scripts/third_party.py"


def test_sboms_name_every_shipped_package():
    web, api = (json.loads((ROOT / "sbom" / f"{x}.cdx.json").read_text()) for x in ("web", "api"))
    names = lambda s: {(c["name"], c["version"]) for c in s["components"]}  # noqa: E731
    lock = json.loads((ROOT / "package-lock.json").read_text())["packages"]
    runtime = json.loads((ROOT / "package.json").read_text())["dependencies"]
    assert {(n, lock[f"node_modules/{n}"]["version"]) for n in runtime} <= names(web)
    assert ("@novnc/novnc", "1.7.0") in names(web)
    pins = re.findall(r"^([A-Za-z0-9._-]+)==(\S+)", (ROOT / "api" / "requirements.txt").read_text(), re.M)
    assert pins and set(pins) <= names(api)
    for s in (web, api):
        assert s["bomFormat"] == "CycloneDX"
        refs = [c["bom-ref"] for c in s["components"]]
        assert len(refs) == len(set(refs))
