# SPDX-License-Identifier: AGPL-3.0-or-later
"""DEPLOY-01 §3: every API path family the UI calls exists in the API's route table (app/routecheck.py).

The UI's list comes from scripts/api-calls.mjs (the same extractor the build uses for dist/api-calls.json)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from app.routecheck import check, matches, route_table

ROOT = Path(__file__).resolve().parents[2]
API = ROOT / "api"


def node() -> str | None:
    for p in (shutil.which("node"), str(Path.home() / ".local/opt/node-v22.24.0-linux-x64/bin/node")):
        if p and Path(p).exists():
            return p
    return None


def test_route_table_is_this_code_offline():
    t = route_table()
    for p in ("/vms/{node}/{vmid}/console/ws", "/nodes/{node}/storage/{storage}/upload", "/clusters", "/me",
              "/vms/{node}/{vmid}/power", "/live"):
        assert p in t, p
    assert "/healthz" not in t  # not under /api/v1


def test_matching_rules():
    assert matches("/vms/{}/{}/power", "/vms/{node}/{vmid}/power")
    assert matches("/nodes/{}/capabilities/cpu", "/nodes/{node}/capabilities/{what}")
    assert matches("/mappings/{}", "/mappings/{kind}")
    assert not matches("/vms/{}/{}/power", "/vms/{node}/{vmid}")
    assert not matches("/vms/{}/{}", "/vms/{node}/{vmid}/power")
    assert not matches("/vm/{}/{}/power", "/vms/{node}/{vmid}/power")
    assert matches("/files/a/b/c", "/files/{rest:path}")


def test_check_reports_unmatched():
    r = check(["/me", "/vms/{}/{}/teleport"], route_table())
    assert r["ok"] is False and r["unmatched"] == ["/vms/{}/{}/teleport"]
    assert check([], route_table())["ok"] is False  # an empty list proves nothing


def test_cli_reads_api_calls_json_on_stdin():
    run = lambda body: subprocess.run([sys.executable, "-m", "app.routecheck"], cwd=API, input=body,
                                      capture_output=True, text=True)
    r = run(json.dumps({"ref": "x", "calls": ["/me", "/clusters"]}))
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["ok"] is True
    r = run(json.dumps({"calls": ["/nope"]}))
    assert r.returncode == 1 and json.loads(r.stdout)["unmatched"] == ["/nope"]
    r = run("not json")
    assert r.returncode == 2


@pytest.mark.skipif(node() is None, reason="node is not installed (source scripts/pw-env.sh)")
def test_every_family_the_ui_calls_has_a_route():
    r = subprocess.run([node(), "scripts/api-calls.mjs"], cwd=ROOT, capture_output=True, text=True,
                       env={**os.environ, "PATH": f"{Path(node()).parent}:{os.environ['PATH']}"})
    assert r.returncode == 0, r.stderr
    calls = json.loads(r.stdout)["calls"]
    assert len(calls) > 50
    assert "/vms/{}/{}/console/ws" in calls and "/nodes/{}/storage/{}/upload" in calls
    result = check(calls, route_table())
    assert result["unmatched"] == [], result


def test_cli_leaves_nothing_in_tmp(tmp_path):
    """Review L5: the API container's /tmp is an 8 MB tmpfs; each smoke run used to leave a routecheck-* directory."""
    r = subprocess.run([sys.executable, "-m", "app.routecheck"], cwd=API, input='{"calls":["/me"]}',
                       capture_output=True, text=True, env={**os.environ, "TMPDIR": str(tmp_path)})
    assert r.returncode == 0, r.stderr
    assert list(tmp_path.iterdir()) == []
