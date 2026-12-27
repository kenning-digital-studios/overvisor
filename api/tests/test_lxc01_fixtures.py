# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01: fixtures/lxc-01-synthetic/containers-acme-lab.json is what this API answers for the containers of acme-lab: the page, the
pending changes and the addresses. The UI's mock and the prototype build serve it, so that the `ct` block has one author.

    PM_WRITE_FIXTURES=1 .venv/bin/python -m pytest -q tests/test_lxc01_fixtures.py    # regenerate
    .venv/bin/python -m pytest -q tests/test_lxc01_fixtures.py                         # fails when it is stale
"""
import json
import os
from pathlib import Path

from tests import pvemock

OUT = Path(__file__).resolve().parents[2] / "fixtures" / "lxc-01-synthetic" / "containers-acme-lab.json"


def test_the_container_answers_are_current(make):
    c = make()
    want = {}
    for row in pvemock.RESOURCES:
        if row["type"] == "lxc":
            url = f"/api/v1/clusters/acme-lab/vms/{row['node']}/{row['vmid']}"
            answers = {name: c.get(url + tail) for name, tail in (("page", ""), ("pending", "/pending"), ("ips", "/ips"))}
            assert all(r.status_code == 200 for r in answers.values())
            want[str(row["vmid"])] = {"node": row["node"], **{name: r.json() for name, r in answers.items()}}
    assert set(want) == {"311", "312", "313", "314", "315"}
    if os.environ.get("PM_WRITE_FIXTURES"):
        OUT.parent.mkdir(exist_ok=True)
        OUT.write_text(json.dumps(want, indent=1) + "\n")
    assert json.loads(OUT.read_text()) == want, f"{OUT.name} is stale: PM_WRITE_FIXTURES=1 regenerates it"
