# SPDX-License-Identifier: AGPL-3.0-or-later
"""Every changing route of the API on a cluster with `person_signin`: asked first, and never the ops token. And on a cluster without it: the requests to Proxmox are
those that left before the setting existed (personpve.before.json, made with `--record` from the code of that time).

The routes come from the app itself. A new one that changes Proxmox needs a line in personpve.cases.json: a test in which its request reaches Proxmox."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path



from tests.test_personpve_changes import AT, lab  # noqa: F401

HERE = Path(__file__).parent
CASES: dict[str, str] = json.loads((HERE / "personpve.cases.json").read_text())
# What changes nothing in Proxmox, and so asks for no sign-in: a new line here needs a reason
CHECKS = {"POST /api/v1/vms/{node}/{vmid}/firewall/check": "check_gate", "POST /api/v1/firewall/check": "check_gate", "POST /api/v1/network/sdn/check": "look_gate",
          "POST /api/v1/network/{node}/check": "look_gate", "POST /api/v1/vms/plan": "plan_gate", "POST /api/v1/vms/{node}/{vmid}/convert-to-vm/plan": "plan_gate",
          "POST /api/v1/templates/{node}/{vmid}/deploy/plan": "plan_gate", "POST /api/v1/cts/plan": "plan_gate", "POST /api/v1/imports/plan": "plan_gate",
          "POST /api/v1/vms/{node}/{vmid}/move/plan": "plan_gate"}
OWN = {"POST /api/v1/network/watch/end": "own_gate",  # Overvisor's own waiting; the node may be cut off, and Entra with it
       "POST /api/v1/me/sshkeys": "own_gate", "DELETE /api/v1/me/sshkeys/{key_id}": "own_gate",  # kept by Overvisor
       "POST /api/v1/imports/{job_id}/stop": "own_gate",  # what has not begun does not begin
       "POST /api/v1/pve-signin": "signin_gate", "DELETE /api/v1/pve-signin": "signin_gate"}
NEEDS_THE_TOKEN = re.compile(r" /api/v1/(firewall|network/sdn)/")
SAMPLE = {"node": "node4", "vmid": "214", "pos": "0", "upid": "UPID:node4:00001234:00005678:6763F1A0:qmstart:214:overvisor-ops@pve!console:"}


def changing(lab) -> dict[str, list[str]]:  # noqa: F811
    return {f"{m} {r.path}": [d.call.__name__ for d in r.dependant.dependencies] for r in lab.c.app.state.clusters[AT].app.routes
            for m in sorted(getattr(r, "methods", None) or ()) if m not in ("GET", "HEAD")}


def test_every_changing_route_asks_for_the_sign_in_first(lab):  # noqa: F811
    lab.start(node_config=True, sdn_config=True)
    p, routes = lab.person(), changing(lab)
    p.ask("GET", "/api/v1/cluster/status")
    assert {r: g for r, (g, *_) in routes.items() if g != "write_gate"} == {**CHECKS, **OWN} and all(len(g) == 1 for g in routes.values())
    asked = [r for r, g in routes.items() if g == ["write_gate"]]
    assert set(asked) == set(CASES), "a changing route without a case in personpve.cases.json, or a case without its route"
    for route in asked:
        method, path = route.split(" ")
        lab.clock.t += 61  # the limit of changes in a minute
        r = p.ask(method, re.sub(r"\{(\w+)\}", lambda m: SAMPLE.get(m[1], "x1"), path), json={})
        assert (r.status_code, r.json()["code"]) == (409, "pve_signin"), route
    assert lab.lines() == [] == lab.p.changes == lab.p.token


def run_again(mode: str, out: Path, may_fail: tuple[str, ...] = ()) -> list[dict]:
    """The cases, in a process of their own, because the plugin changes the app's modules."""
    env = {**os.environ, "PERSONMODE": mode, "PERSONMODE_OUT": str(out)}
    env.pop("PYTEST_XDIST_WORKER", None)
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "tests.personmode", "-p", "no:xdist", "-p", "no:cacheprovider", *sorted(set(CASES.values()))], cwd=HERE.parent, env=env,
                       capture_output=True, text=True, timeout=300)
    out.with_suffix(".txt").write_text(r.stdout)
    failed = set(re.findall(r"^FAILED (\S+)", r.stdout, re.M))
    assert r.returncode in ((0, 1) if may_fail else (0,)) and failed <= set(may_fail) and "error" not in r.stdout.splitlines()[-1], r.stdout[-3000:]
    return [json.loads(x) for x in out.read_text().splitlines()]


def test_no_changing_route_sends_with_the_token(tmp_path):
    sent = run_again("ticket", tmp_path / "sent")
    assert {x["how"] for x in sent} == {"ticket", "token"}
    # its one read: what it may do itself, before a change of the cluster's firewall or of SDN, and in no other test
    reads = [x for x in sent if x["how"] == "token" and x["method"] == "GET"]
    assert {x["path"] for x in reads} == {"/access/permissions"}
    assert {x["test"] for x in reads} <= {case for route, case in CASES.items() if NEEDS_THE_TOKEN.search(route)}
    before = {y["path"] if y["how"] == "token" else "something else" for x, y in zip(sent[1:], sent) if (x["method"], x["path"]) == ("POST", "/cluster/sdn/lock")}
    assert before == {"/access/permissions"}, "asked right before the lock is taken, each time"
    assert any("fw0" in x["test"] for x in reads)
    assert {(x["method"], x["path"]) for x in sent if x["how"] == "token" and x["method"] != "GET"} <= {("DELETE", "/cluster/sdn/lock")}
    assert {x["route"] for x in sent if x["how"] == "token" and x["method"] != "GET"} <= {"TASK sdn_unlock"}
    reached = {x["route"] for x in sent if x["how"] == "ticket" and x["method"] != "GET"}
    assert set(CASES) - reached == set(), "their case does not reach Proxmox with a change"


def test_without_any_token_all_works_but_what_needs_an_undo_or_the_lock(tmp_path):
    needs = {route: case for route, case in CASES.items() if NEEDS_THE_TOKEN.search(route)}
    sent = run_again("bare", tmp_path / "sent", tuple(needs.values()))
    assert {x["how"] for x in sent} == {"ticket"}
    reached = {x["route"] for x in sent if x["method"] != "GET"}
    assert set(CASES) - reached == set(needs), "exactly these are refused before anything is sent"
    said = (tmp_path / "sent.txt").read_text()
    assert "needs Overvisor's own token for the undo, and this cluster has none" in said and "own token to release the lock on SDN, and this cluster has none" in said


def marks(sent: list[dict]) -> dict[str, str]:
    """One mark for the requests of each test: the changes in their order, then the reads."""
    tests: dict[str, list] = {}
    for x in sent:
        tests.setdefault(x["test"], []).append([x["method"], x["path"], x["query"], x["headers"], x["body"]])
    return {t: hashlib.sha256(json.dumps([[r for r in rows if r[0] != "GET"], sorted(r for r in rows if r[0] == "GET")]).encode()).hexdigest() for t, rows in sorted(tests.items())}


def test_without_the_setting_every_request_is_as_before(tmp_path):
    before = json.loads((HERE / "personpve.before.json").read_text())
    assert set(before) == set(CASES.values())
    assert marks(run_again("off", tmp_path / "sent")) == before


if __name__ == "__main__" and sys.argv[1:2] == ["--record"]:  # python -m tests.test_personpve_sweep --record <file>
    print(json.dumps(marks([json.loads(x) for x in Path(sys.argv[2]).read_text().splitlines()]), indent=1))
