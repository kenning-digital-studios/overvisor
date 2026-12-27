# SPDX-License-Identifier: AGPL-3.0-or-later
"""PESTER-01: the operator scripts' Pester suites run in every pytest run, and any failure fails pytest.

scripts/Set-OvervisorOpsToken.ps1, scripts/New-OvervisorReadToken.ps1 and scripts/New-OvervisorPbsToken.ps1 run with root
ssh to Proxmox (the last one: to a backup server) and sudo on the docker host. Their tests (scripts/*.Tests.ps1, Pester
5) are fakes only. Until PESTER-01 they had never run, and review
after review checked the scripts "by reading". Now:

- every scripts/*.Tests.ps1 runs under pwsh with Pester 5.x, and a failed, skipped or not-run test, or a file that
  fails to load, fails this test;
- a missing pwsh or Pester 5.x FAILS. It is skipped only when PM_SKIP_PESTER=1 is set explicitly, and the skip
  message says so;
- no test can reach a real host. The suites put `ssh`/`scp`/`op` guard functions in front of the real commands, and
  here, in addition, PATH starts with stubs of those three and of sudo (a CI host may have passwordless sudo; PESTER-01
  review round) that record any call and exit 97; the test fails if
  one was run.

To install: PowerShell 7 from Microsoft's apt repository; `Install-Module Pester
-RequiredVersion 5.7.1 -Scope CurrentUser` (PSGallery).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
FILES = sorted(p.name for p in SCRIPTS.glob("*.Tests.ps1"))
# How many tests each file had when PESTER-01 made them pass. Fewer means tests were lost (a file that stops loading,
# a Describe that discovers nothing); raise the floor when you add tests.
MIN_TESTS = {
    "New-OvervisorPbsToken.Tests.ps1": 59,
    "New-OvervisorReadToken.Tests.ps1": 95,
    "Set-OvervisorOpsToken.Tests.ps1": 128,
    "RecordCommands.Tests.ps1": 197,
}
SKIP_ENV = "PM_SKIP_PESTER"
HOW = (
    "Install PowerShell 7 (pwsh) and Pester 5 (Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser), "
    f"or set {SKIP_ENV}=1 to skip the token scripts' tests explicitly."
)


def _missing(what: str) -> None:
    if os.environ.get(SKIP_ENV) == "1":
        pytest.skip(f"{SKIP_ENV}=1: the token scripts' Pester tests are NOT run ({what}).")
    pytest.fail(f"{what}: the token scripts' Pester tests cannot run. {HOW}", pytrace=False)


@pytest.fixture(scope="module")
def pester():
    pwsh = shutil.which("pwsh")
    if not pwsh:
        _missing("pwsh is not on PATH")
    r = subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-Command",
         "Get-Module -ListAvailable Pester | Where-Object { $_.Version.Major -eq 5 } | "
         "Sort-Object Version -Descending | Select-Object -First 1 | ForEach-Object { $_.Version.ToString() }"],
        capture_output=True, text=True, timeout=120,
    )
    version = r.stdout.strip()
    if r.returncode != 0 or not version:
        _missing("Pester 5.x is not installed for pwsh")
    return pwsh, version


def test_every_pester_file_is_listed():
    # A new *.Tests.ps1 runs below automatically; this keeps the floors honest.
    assert FILES == sorted(MIN_TESTS), f"scripts/*.Tests.ps1 are {FILES}; update MIN_TESTS"


RUNNER = r"""
param([string]$File, [string]$Version, [string]$Out)
$ErrorActionPreference = 'Stop'
$PSStyle.OutputRendering = 'PlainText'
Import-Module Pester -RequiredVersion $Version
$c = New-PesterConfiguration
$c.Run.Path = $File
$c.Run.PassThru = $true
$c.Output.Verbosity = 'Detailed'
$r = Invoke-Pester -Configuration $c
$bad = @($r.Failed | ForEach-Object { $_.ExpandedPath + ' :: ' + (($_.ErrorRecord | ForEach-Object { $_.ToString() }) -join ' | ') })
$bad += @($r.FailedBlocks | ForEach-Object { 'BLOCK ' + $_.Path -join '.' })
$bad += @($r.FailedContainers | ForEach-Object { 'CONTAINER ' + $_.Item })
[ordered]@{
    Result = [string]$r.Result; Total = $r.TotalCount; Passed = $r.PassedCount; Failed = $r.FailedCount
    Skipped = $r.SkippedCount; NotRun = $r.NotRunCount; Inconclusive = $r.InconclusiveCount
    FailedBlocks = $r.FailedBlocksCount; FailedContainers = $r.FailedContainersCount; Bad = $bad
} | ConvertTo-Json -Depth 4 | Set-Content -Path $Out -Encoding utf8
"""

STUB = """#!/bin/sh
# PESTER-01: a test must never reach a real host. Record the call and fail.
echo "$0 $*" >> "{log}"
exit 97
"""


@pytest.mark.parametrize("name", FILES)
def test_pester_file_passes(name, pester, tmp_path):
    pwsh, version = pester
    stubs = tmp_path / "bin"
    stubs.mkdir()
    log = tmp_path / "reached-a-real-host.log"
    for cmd in ("ssh", "scp", "op", "sudo"):
        p = stubs / cmd
        p.write_text(STUB.replace("{log}", str(log)))
        p.chmod(0o755)
    runner = tmp_path / "run-pester.ps1"
    runner.write_text(RUNNER)
    summary = tmp_path / "summary.json"
    env = dict(os.environ, PATH=f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}", NO_COLOR="1")
    env.pop("OP_SERVICE_ACCOUNT_TOKEN", None)   # the suites set a fake one themselves
    r = subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-File", str(runner), "-File", str(SCRIPTS / name),
         "-Version", version, "-Out", str(summary)],
        capture_output=True, text=True, timeout=600, cwd=ROOT, env=env,
    )
    tail = "\n".join((r.stdout + r.stderr).splitlines()[-60:])
    assert not log.exists(), f"a test ran a real ssh/scp/op/sudo: {log.read_text()}"
    assert r.returncode == 0 and summary.exists(), f"pwsh failed (exit {r.returncode}):\n{tail}"
    s = json.loads(summary.read_text(encoding="utf-8-sig"))
    problems = [b for b in s["Bad"] if b]
    assert s["Failed"] == 0 and s["FailedBlocks"] == 0 and s["FailedContainers"] == 0, (
        f"{name}: Pester {version}: {s['Failed']} failed, {s['FailedBlocks']} failed blocks, "
        f"{s['FailedContainers']} failed files:\n" + "\n".join(problems) + f"\n--- output (tail) ---\n{tail}"
    )
    assert s["Skipped"] == 0 and s["NotRun"] == 0 and s["Inconclusive"] == 0, f"{name}: not every test ran: {s}"
    assert s["Result"] == "Passed", f"{name}: {s}"
    assert s["Passed"] == s["Total"] >= MIN_TESTS[name], (
        f"{name}: {s['Passed']} of {s['Total']} passed; at least {MIN_TESTS[name]} expected (tests lost?)"
    )
