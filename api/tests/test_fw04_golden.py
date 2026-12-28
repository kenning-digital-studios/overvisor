# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4, scripts/fwgolden.py: what it writes for the test cluster, how it reads the answers, and the fixture with Proxmox's own answers, once there is one.
Here the slow model stands in for Proxmox."""
import importlib.util
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests import fwevalmodel as model

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).with_name("fw04_golden.json")
spec = importlib.util.spec_from_file_location("fwgolden", ROOT / "scripts" / "fwgolden.py")
fwgolden = importlib.util.module_from_spec(spec)
__import__("sys").modules["fwgolden"] = fwgolden
spec.loader.exec_module(fwgolden)

NODES = ["--node", "alpha=172.16.5.11/20,172.16.99.1", "--node", "beta=172.16.5.12/20,172.16.99.2", "--node", "gamma=172.16.5.13/20,172.16.99.3"]
REAL = re.compile(r"172\.16\.|alpha|beta|gamma")


def world(config, hosts):
    return {**config, "guests": [], "vnets": {}, "links": [{"port": 5405 + i, "addresses": {h.name: h.links[i] for h in hosts}} for i in range(len(hosts[0].links))],
            "nodes": {h.name: {**config["nodes"][h.name], "addresses": [h.address], "local": h.net} for h in hosts}}


def answer(config, hosts, q):
    """The slow model as Proxmox."""
    source, dest, proto, port = q["ask"]
    return "ACCEPT" if model.passes(world(config, hosts), q["node"], "in", model.Packet(source, dest, proto, port, 40000, "vmbr0")) else "DROP"


@pytest.fixture
def run(tmp_path):
    """A run of 40 configurations, answered."""
    out = tmp_path / "run"
    assert fwgolden.main(["generate", "--seed", "7", "--count", "40", *NODES, "--out", str(out)]) == 0
    hosts = [fwgolden.host(n) for n in NODES[1::2]]
    made, lines = fwgolden.cases(7, 40, 10, hosts), {h.name: [] for h in hosts}
    number = 0
    for c in made:
        for q in c["questions"]:
            lines[q["node"]].append(f"{number}\t{answer(c['config'], hosts, q)}\t6.0.9")
            number += 1
    for name, rows in lines.items():
        (out / f"answers-{name}.tsv").write_text("\n".join(reversed(rows)) + "\n", encoding="utf-8")
    for name in lines:
        (out / f"loads-{name}.tsv").write_text("".join(f"{r['dir']} {name}\t{'REFUSED invalid' if model.ipt_fault(world(r['config'], hosts), name) else 'LOADS'}\t6.0.9\n"
                                                       for r in fwgolden.loads(7, 40, 10, hosts) if r["node"] == name), encoding="utf-8")
    return out


def answers(run):
    return [str(p) for p in sorted([*run.glob("answers-*.tsv"), *run.glob("loads-*.tsv")])]


def test_the_evaluator_never_passes_what_is_dropped(run, capsys):
    assert fwgolden.main(["compare", str(run), *answers(run)]) == 0
    said = capsys.readouterr().out
    assert "FAULT" not in said and "agree" in said.splitlines()[-1]


def test_a_wrong_pass_and_a_missing_answer_are_shown(run, capsys):
    asked = json.loads((run / "run.json").read_text())["asked"]
    number = next(i for i, r in enumerate(asked) if r["verdict"] == "pass")
    path = run / f"answers-{asked[number]['node']}.tsv"
    good = path.read_text()
    for new, word in ((f"{number}\tDROP", "FAULT"), (f"{number}\tERROR implement me", "NO ANSWER"), ("", "NO ANSWER")):
        path.write_text(good.replace(f"{number}\tACCEPT", new, 1) if f"\n{number}\t" in good or good.startswith(f"{number}\t") else good)
        assert fwgolden.main(["compare", str(run), *answers(run)]) == 1
        assert f"{word}" in capsys.readouterr().out


def test_the_fixture_has_invented_addresses_only(run, tmp_path):
    out = tmp_path / "fixture.json"
    assert REAL.search((run / "run.json").read_text())
    assert fwgolden.main(["fixture", str(run), *answers(run), "--out", str(out)]) == 0
    text = out.read_text()
    assert not REAL.search(text) and "10.20.0.1" in text and "node3" in text
    got = fwgolden.replay(text)
    assert not got["fault"] and not got["none"] and len(got["agree"]) > 1000


def test_the_fixture_needs_every_answer_and_the_same_generator(run, tmp_path, capsys):
    out = str(tmp_path / "fixture.json")
    assert fwgolden.main(["fixture", str(run), answers(run)[0], "--out", out]) == 2
    data = json.loads((run / "run.json").read_text())
    (run / "run.json").write_text(json.dumps({**data, "seed": 8}))
    assert fwgolden.main(["fixture", str(run), *answers(run), "--out", out]) == 2
    assert "run that again" in capsys.readouterr().err and not Path(out).exists()


def test_real_addresses_never_go_into_the_repository(tmp_path, capsys):
    for out in (ROOT, ROOT / "api" / "tests" / "golden-run"):
        assert fwgolden.main(["generate", "--seed", "1", "--count", "1", *NODES, "--out", str(out)]) == 2
    assert "inside this repository" in capsys.readouterr().err and not (ROOT / "api" / "tests" / "golden-run").exists()


@pytest.mark.parametrize("nodes", [NODES[:4], [*NODES[:4], "--node", "gamma=172.16.77.13/20"], [*NODES[:4], "--node", "gamma=172.16.5.12/20,172.16.99.3"],
                                   ["--node", "a=192.0.2.1/24", "--node", "b=192.0.2.2/24", "--node", "c=192.0.2.3/24"]])
def test_nodes_that_would_not_behave_as_acme_lab(tmp_path, nodes):
    assert fwgolden.main(["generate", "--seed", "1", "--count", "1", *nodes, "--out", str(tmp_path / "x")]) == 2


def test_what_simulate_cannot_do_is_not_written(run):
    text = "".join(p.read_text() for p in run.glob("cases/*/*.fw"))
    assert len(list(run.glob("cases/*"))) == 40 and "IN " in text and "GROUP " in text and "[IPSET management]" in text
    assert not re.search(r"-sport|nomatch|-log|^!|,|\d-\d", text, re.M)


def test_the_script_for_the_nodes(run):
    text = (run / "run.sh").read_text()
    assert "NODES=(alpha beta gamma)" in text and "@NODES@" not in text
    bash = shutil.which("bash")
    assert subprocess.run([bash, "-n", str(run / "run.sh")]).returncode == 0
    got = subprocess.run([bash, str(run / "run.sh")], capture_output=True, text=True)  # without the word it does nothing
    assert got.returncode == 1 and "throwaway" in got.stderr


def test_proxmoxs_own_answers():
    """The real comparison. It is recorded on a test cluster: scripts/fwgolden.py fixture … --out api/tests/fw04_golden.json"""
    if not GOLDEN.exists():
        pytest.skip("Proxmox's answers are not recorded yet")
    got = fwgolden.replay(GOLDEN.read_text(encoding="utf-8"))
    assert not got["fault"] and not got["none"] and got["agree"]
