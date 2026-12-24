# SPDX-License-Identifier: AGPL-3.0-or-later
"""GEN-01: fixtures/acme-lab/ is exactly what scripts/fixtures/generate.py writes (nothing edited by hand, nothing real)."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_the_acme_lab_files_are_the_generators():
    r = subprocess.run([sys.executable, str(ROOT / "scripts/fixtures/generate.py"), "--check"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
