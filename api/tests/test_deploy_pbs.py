# SPDX-License-Identifier: AGPL-3.0-or-later
"""The step bkp04-pbs-connection, through scripts/deploy.sh (stubs only, tests/deployharness.py): it passes when no backup
server is connected and when one is connected completely, and fails for everything between."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.deployharness import Rig
from tests.test_pbs_token_scripts import api_accepts

pytestmark = pytest.mark.skipif(shutil.which("flock") is None, reason="deploy.sh needs flock (util-linux)")
STEP = "bkp04-pbs-connection"
DIR = "/etc/overvisor/pbs"
GOOD = {DIR: "directory|0:0|755", f"{DIR}/pbs-a": "directory|0:0|755", f"{DIR}/pbs-a/cert.pem": "regular file|0:0|444",
        f"{DIR}/pbs-a/token": "regular file|10098:10098|400"}


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def server(sid="pbs-a", **kw):
    return {"id": sid, "cert": f"/run/secrets/pbs/{sid}/cert.pem", "token_file": f"/run/secrets/pbs/{sid}/token", **kw}


def full(sid="pbs-a", **kw):
    """An entry with which the API starts (app/site.py)."""
    return server(sid, **({"name": "Backup server A", "endpoint": "https://10.20.0.44:8007", "tls_name": "pbs-a.acme.example",
                           "token_id": "overvisor@pbs!console", "addresses": []} | kw))


def setup(rig, servers=None, env=DIR, stat=GOOD, text=None):
    site = rig.tmp / "site.json"
    site.write_text(json.dumps({"name": "x"} | ({} if servers is None else {"backup_servers": servers})) if text is None else text)
    lines = [l for l in (rig.opt / ".env").read_text().splitlines()
             if not l.startswith(("OVERVISOR_SITE_FILE=", "OVERVISOR_PBS_SECRETS_DIR="))]
    lines += [f"OVERVISOR_SITE_FILE={site}"] + ([] if env is None else [f"OVERVISOR_PBS_SECRETS_DIR={env}"])
    (rig.opt / ".env").write_text("\n".join(lines) + "\n")
    rig.scenario["stat"] |= {str(site): "regular file|0:0|644", **dict.fromkeys(GOOD), **stat}
    rig.set(routecheck="record")
    return site


def step(rig, *args):
    """(did the step pass?, the whole run)"""
    res = rig.deploy(*(args or ("--check",)))
    lines = res.out.splitlines()
    at = next(i for i, l in enumerate(lines) if l.lstrip("- ").removeprefix("NEW ").startswith(STEP + " "))
    after = next(l.strip() for l in lines[at + 2:] if l.strip() == "ok" or l.strip().startswith("FAILED"))
    return after == "ok", res


@pytest.mark.parametrize("env, servers", [(None, None), (None, []), ("", None), ("/dev/null", None)])
def test_off_passes_and_asks_for_nothing(rig, env, servers):
    setup(rig, servers, env, stat={})
    ok, res = step(rig)
    assert ok and res.last.startswith("CHECK_OK"), res.out[-1500:]
    assert not any(DIR in a for c in res.calls for a in c["argv"]), "looked for files that nobody wants"
    assert rig.deploy("main").last.startswith("DEPLOY_OK")


def test_complete_passes(rig):
    setup(rig, [full()])
    ok, res = step(rig)
    assert ok and res.last.startswith("CHECK_OK"), res.out[-1500:]
    assert {a[-1] for a in res.cmds("sudo") if a[-1].startswith(DIR)} == set(GOOD)
    assert res.mutations() == []


@pytest.mark.parametrize("more", [{}, {"addresses": ["10.30.0.44"], "labels": {"copy-s3": "Offsite"}}])
def test_what_the_step_calls_complete_the_api_accepts(rig, more):
    api_accepts([full(**more)])
    setup(rig, [full(**more)])
    assert step(rig)[0]


@pytest.mark.parametrize("key", ["id", "name", "endpoint", "tls_name", "cert", "token_id", "token_file"])
@pytest.mark.parametrize("value", [None, "", " ", 7])
def test_every_required_key_must_have_a_value(rig, key, value):
    entry = full()
    if value is None:
        del entry[key]
    else:
        entry[key] = value
    setup(rig, [full("pbs-b"), entry], stat=GOOD | {p.replace("pbs-a", "pbs-b"): s for p, s in GOOD.items()})
    ok, res = step(rig)
    assert not ok and (f"has no {key};" in res.out or f"{key} of backup server pbs-a is not a path" in res.out), res.out[-1500:]


@pytest.mark.parametrize("key, value", [("name", "<name>"), ("addresses", ["10.30.0.44", "<fill in>"]), ("labels", {"vault": "<fill in>"}),
                                        ("endpoint", "https://<its IP address>:8007")])
def test_a_place_still_to_fill_in_is_named(rig, key, value):
    setup(rig, [full(**{key: value})])
    ok, res = step(rig)
    assert not ok and f"{key} of backup server pbs-a still holds a < >" in res.out, res.out[-1500:]


IP = "https://10.20.0.44"
BY_HAND = (
    [("endpoint", v) for v in (
        f"{IP}:8007", f"{IP}:8007/", IP, "https://[fd00::44]:8007", f"{IP}:1", f"{IP}:65535", f"{IP}:0", f"{IP}:65536", f"{IP}:", f"{IP}:80a",
        "http://10.20.0.44:8007", "https://pbs-a.acme.example:8007", "https://fd00::44:8007", "https://10.20.0:8007", "https://10.20.0.444:8007",
        "10.20.0.44:8007", "10.20.0.44", f"{IP}:8007/api2", f"{IP}:8007\n", f" {IP}:8007", "https://u@10.20.0.44:8007", "https://[fd00::44:8007",
        "https://:8007", "https://face:8007")]
    + [("addresses", v) for v in (
        [], ["10.30.0.44"], ["fd00::44", "PBS-A.acme.example", "pbs-a"], ["10.30.0.44"] * 32, ["10.30.0.44"] * 33, None, "10.30.0.44", "", 0,
        {"10.30.0.44": 1}, ["10.30.0.44:8007"], ["[fd00::44]"], ["fe80::1%eth0"], ["https://10.30.0.44"], ["pbs_a"], ["-a"], ["a-"], ["a..b"],
        ["a."], ["a" * 63], ["a" * 64], [".".join(["a" * 60] * 5)], [""], [" 10.30.0.44"], ["10.30.0.44\n"], [7], [None], [["10.30.0.44"]],
        ["10.30.0.44", "10.30.0.45:8007"], ["10.30.0.0/24"])])


def test_endpoint_and_addresses_by_the_rules_of_the_api(rig):
    """What people write by hand: deploy-lib.sh and app/site.py say the same about each value, so the step neither passes what
    stops the API nor stops a good deploy. Asked directly: through deploy.sh each takes seconds."""
    from app.site import SiteError, parse_backup_servers
    lib = (Path(__file__).resolve().parents[2] / "scripts/deploy-lib.sh").read_text()
    code = re.search(r"^PBS_WANT_PY='\n(.*?)^'$", lib, re.M | re.S)[1]
    manifest, site = Path(__file__).resolve().parents[2] / "deploy/manual-steps.json", rig.tmp / "site.json"
    runner = "import sys, json, io, contextlib\ncode, cases = json.load(sys.stdin)\nfor argv in cases:\n    sys.argv[1:] = argv\n    b = io.StringIO()\n" \
             "    try:\n        with contextlib.redirect_stdout(b): exec(compile(code, 'lib', 'exec'), {})\n    except SystemExit: pass\n    print(json.dumps(b.getvalue()))\n"
    cases = []
    for i, (key, value) in enumerate(BY_HAND):
        p = site.with_name(f"site{i}.json")
        p.write_text(json.dumps({"backup_servers": [full(**{key: value})]}))
        cases.append([str(manifest), str(p), DIR])
    r = subprocess.run([sys.executable, "-c", runner], input=json.dumps([code, cases]), capture_output=True, text=True, check=True)
    said = [json.loads(l) for l in r.stdout.splitlines()]
    assert len(said) == len(BY_HAND)
    seen = set()
    for (key, value), out in zip(BY_HAND, said, strict=True):
        try:
            parse_backup_servers([full(**{key: value})])
            good = True
        except SiteError:
            good = False
        assert (not out.startswith("!")) is good, (key, value, good, out)
        assert good or f"{key} of backup server pbs-a is not" in out, (key, value, out)
        seen.add((key, good))
    assert len(seen) == 4


@pytest.mark.parametrize("change, why", [
    ({f"{DIR}/pbs-a/token": None}, "pbs-a/token: missing"),
    ({f"{DIR}/pbs-a/cert.pem": None}, "pbs-a/cert.pem: missing"),
    (dict.fromkeys(GOOD), f"{DIR}: missing"),
    ({f"{DIR}/pbs-a/token": "regular file|0:0|400"}, "should be regular file|10098:10098|400"),
    ({f"{DIR}/pbs-a/token": "regular file|10098:10098|444"}, "should be regular file|10098:10098|400"),
    ({f"{DIR}/pbs-a/token": "regular empty file|10098:10098|400"}, "regular empty file"),
    ({f"{DIR}/pbs-a/token": "symbolic link|0:0|777"}, "symbolic link"),
    ({f"{DIR}/pbs-a": "directory|10098:10098|750"}, "should be directory|0:0|755"),
    ({DIR: "directory|0:0|775"}, "should be directory|0:0|755"),
])
def test_half_a_file_is_missing_or_wrong(rig, change, why):
    setup(rig, [full()], stat=GOOD | change)
    ok, res = step(rig)
    assert not ok and why in res.out and res.last.startswith("CHECK_FAILED release"), res.out[-1500:]
    res = rig.deploy("main")
    assert res.last == "DEPLOY_FAILED release" and f"manual step {STEP} is not done (DEPLOY.md §21" in res.out
    assert not [c for c in res.cmds("docker") if c[:1] == ["compose"]]


@pytest.mark.parametrize("kw, why", [
    ({"servers": None}, "has no backup_servers"),
    ({"servers": [full()], "env": None}, "names backup servers, but .env has no OVERVISOR_PBS_SECRETS_DIR"),
    ({"servers": [full(), full("pbs-b")]}, "/pbs-b/token: missing"),
    ({"servers": [full(token_file="/etc/overvisor/pbs/pbs-a/token")]}, "is not a path under /run/secrets/pbs/"),
    ({"servers": [full(cert="/run/secrets/pbs/../pve_token")]}, "is not a path under /run/secrets/pbs/"),
    ({"servers": [{"id": "pbs-a"}]}, "cert of backup server pbs-a is not a path"),
    ({"servers": {"id": "pbs-a"}}, "not a list of objects"),
    ({"text": "{ not json"}, "cannot read"),
])
def test_half_the_settings_do_not_fit(rig, kw, why):
    setup(rig, **kw)
    ok, res = step(rig)
    assert not ok and why in res.out, res.out[-1500:]


def test_another_directory_in_env_is_the_one_that_is_checked(rig):
    setup(rig, [full()], env="/srv/pbs", stat={p.replace(DIR, "/srv/pbs"): s for p, s in GOOD.items()})
    ok, res = step(rig)
    assert ok, res.out[-1500:]


def test_the_line_survives_build_env(rig):
    setup(rig, [full()])
    r = subprocess.run(["sh", "scripts/build-env.sh", "--print"], cwd=rig.opt, env=rig.env(), capture_output=True, text=True)
    assert f"\nOVERVISOR_PBS_SECRETS_DIR={DIR}\n" in r.stdout
