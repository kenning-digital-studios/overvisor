# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01: scripts/fixtures/network.py: its files have the shapes of apidoc and hold every case that the page shows, and what it prints is the
API's answer and the file for the UI (test_net01_contract.py compares that answer with the route)."""
import json
import subprocess
import sys

import pytest

from tests import apidoc
from tests.pvemock import ROOT, load
from tests.test_net01_contract import ACME_ANSWER, LAB2_ANSWER


@pytest.mark.parametrize("lab, want", [("acme-lab", ACME_ANSWER), ("lab2", LAB2_ANSWER)], ids=["acme-lab", "lab2"])
def test_the_script_prints_the_answer_and_the_file_for_the_ui(lab, want):
    # -S: without installed packages, as the UI's tests may run it
    r = subprocess.run([sys.executable, "-S", str(ROOT / "scripts" / "fixtures" / "network.py"), lab], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == want
    assert r.stdout == (ROOT / "fixtures" / "clu-01-synthetic" / f"network-{lab}.json").read_text()


@pytest.mark.parametrize("file", ["network", "network-lab2"])
def test_the_keys_and_types_are_apidocs(file):
    schema = apidoc.index()["/nodes/{node}/network"]["info"]["GET"]["returns"]["items"]["properties"]
    known = {*schema, "altnames", "bond_miimon", "bridge_fd", "bridge_stp"}  # these four a real node has too
    for path, rows in load(file)["paths"].items():
        if path.startswith("/nodes/"):
            for r in rows:
                assert set(r) <= known and r["type"] in schema["type"]["enum"]
                assert all(isinstance(r[k], str) for k in ("mtu", "vlan-id", "netmask", "bridge_fd") if k in r)
                assert all(r[k] in (0, 1) for k in ("active", "autostart") if k in r) and isinstance(r["priority"], int)


def test_the_node_pages_show_the_same_networks():
    raw = load("network")["paths"]
    for i in range(1, 5):
        assert raw[f"/nodes/node{i}/network"] == load(f"network_node{i}")


def test_every_case_is_there():
    nodes = {n["node"]: n for n in ACME_ANSWER["nodes"]}
    one = {i["iface"]: i for i in nodes["node1"]["interfaces"]}
    assert one["bond0"]["members"] == ["ens1f0", "ens1f1"] and one["vmbr0"]["members"] == ["bond0"] and one["vmbr0"]["vlan_aware"]
    assert one["bond0.30"]["addresses"] and {c["what"] for c in one["bond0.30"]["carries"]} == {"storage", "backup", "unknown"}
    assert [c["detail"] for c in one["eno1"]["carries"] if c["what"] == "corosync"] == ["link 1, 10.20.32.21"]
    assert {i["staged"] for i in nodes["node3"]["interfaces"]} == {None, "new", "changed", "removed"}
    assert nodes["node5"]["state"] == "offline"
    assert next(i for i in nodes["node4"]["interfaces"] if i["iface"] == "vmbr1")["members"] == []
    assert {c["what"] for i in nodes["node1"]["interfaces"] for c in i["carries"]} == {"management", "corosync", "storage", "migration", "backup", "guests", "unknown"}
    assert any(c["what"] == "unknown" for n in LAB2_ANSWER["nodes"] for i in n["interfaces"] for c in i["carries"])
