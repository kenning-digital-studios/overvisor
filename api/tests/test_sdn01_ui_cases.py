# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01, the page: fixtures/clu-01-synthetic/sdn-cases.json is what the two routes of lab2 answer in the cases that the browser tests need: {case: {sdn: the
answer of …/network/sdn, dry_run: {node: that of …/network/sdn/dry-run/{node}}}}. The UI's mock (e2e/mock-api.mjs) serves this file. Also here: what
scripts/fixtures/sdn.py prints is the file for the page.

    PM_WRITE_FIXTURES=1 .venv/bin/python -m pytest -q tests/test_sdn01_ui_cases.py    # regenerate
"""
import json
import os
import subprocess
import sys

import pytest

from tests.pvemock import ROOT
from tests.test_net01_contract import lab2  # noqa: F401  (a fixture)
from tests.test_net01_ui_cases import diff
from tests.test_sdn01_contract import CASES as READS, SDN, UP, VNETS, ZONES, data, sdn2, zone_row  # noqa: F401  (sdn2 is a fixture)

FILES = ROOT / "fixtures" / "clu-01-synthetic"
OUT = FILES / "sdn-cases.json"
DRY = "/cluster/sdn/dry-run"


def range_(first, last):
    return {"start-address": first, "end-address": last}


def by_side(pending, running):
    """The list of a VNet's subnets, which is another one with running=1."""
    return lambda params: running if params.get("running") else pending


NET60 = {"id": "office-10.20.60.0-24", "subnet": "office-10.20.60.0-24", "cidr": "10.20.60.0/24", "type": "subnet"}
BOTH = [zone_row("office", "lab-a"), zone_row("office", "lab-b")]
EVERYTHING = {"bridge": "vmbr1", "tag": 300, "vlan-protocol": "802.1ad", "peers": "10.20.0.31,10.20.0.32", "controller": "evpn1", "vrf-vxlan": 4000, "exitnodes": "lab-a,lab-b",
              "mtu": 1450, "nodes": "lab-b", "ipam": "pve", "dns": "ns1", "reversedns": "ns1", "dnszone": "acme.example", "dhcp": "dnsmasq", "vxlan-port": 4790}
FRR = "--- /etc/frr/frr.conf\n+++ /etc/frr/frr.conf.new\n@@ -1,2 +1,3 @@\n frr defaults datacenter\n+router bgp 65000\n- neighbor 10.20.0.32 password hunter2a\n+ neighbor 10.20.0.32 password hunter2b\n"
# case → (path → data or a status; the rows of zones in cluster/resources)
CASES = {**{name: (paths, rows) for name, (paths, rows, _) in READS.items()},
         "every setting of a zone changes": ({**SDN, ZONES: [{"zone": "office", "type": "evpn", "bridge": "vmbr0", "tag": 200, "nodes": "lab-a", "state": "changed", "pending": EVERYTHING}]}, UP),
         "every setting is taken away": ({**SDN, ZONES: [{"zone": "office", "type": "evpn", **EVERYTHING, "state": "changed", "pending": {k: "deleted" for k in EVERYTHING}}]},
                                         [zone_row("office", "lab-b")]),
         "a kind that is not known, and values that make no sense": ({**SDN, ZONES: [{"zone": "office", "type": "newkind", "mtu": [1], "fabric": "ring"}]}, BOTH),
         "a state that is not known": ({**SDN, ZONES: [{"zone": "office", "type": "vlan", "bridge": "vmbr0", "state": "moved", "pending": {"bridge": "vmbr1"}}]}, BOTH),
         "a VNet changes its zone": ({**SDN, VNETS: [{"vnet": "staff", "zone": "office", "type": "vnet", "tag": 10, "alias": "Staff", "vlanaware": 1, "state": "changed",
                                                      "pending": {"zone": "branch", "alias": "Everybody", "vlanaware": "deleted", "isolate-ports": 1}}],
                                      ZONES: [*SDN[ZONES], {"zone": "branch", "type": "qinq", "state": "new", "pending": {"bridge": "vmbr0", "tag": 5}}]}, UP),
         "subnets of every state": ({**SDN, "/cluster/sdn/vnets/staff/subnets": [
             {"id": "office-10.20.50.0-24", "subnet": "office-10.20.50.0-24", "cidr": "10.20.50.0/24", "type": "subnet", "vnet": "staff", "gateway": "10.20.50.1", "snat": 1, "dnszoneprefix": "lab",
              "dhcp-range": [range_("10.20.50.10", "10.20.50.19"), range_("10.20.50.30", "10.20.50.39")]},
             {"id": "office-10.20.51.0-24", "subnet": "office-10.20.51.0-24", "cidr": "10.20.51.0/24", "type": "subnet", "vnet": "staff", "gateway": "10.20.51.1", "state": "changed",
              "pending": {"gateway": "deleted", "dhcp-range": [range_("10.20.51.10", "10.20.51.19")]}},
             {"id": "office-10.20.52.0-24", "subnet": "office-10.20.52.0-24", "type": "subnet", "vnet": "staff", "state": "new", "pending": {"gateway": "10.20.52.1", "dhcp-dns-server": "10.20.0.1"}},
             {"id": "office-fd00:53::-64", "subnet": "office-fd00:53::-64", "cidr": "fd00:53::/64", "type": "subnet", "vnet": "staff", "gateway": "fd00:53::1", "state": "deleted", "pending": {}}]}, UP),
         "a node that is offline": ({**SDN, ZONES: [{"zone": "office", "type": "vlan", "bridge": "vmbr0"}], "/cluster/status": [
             {"type": "cluster", "id": "cluster", "name": "lab2", "nodes": 2, "quorate": 1, "version": 3},
             {"type": "node", "id": "node/lab-a", "name": "lab-a", "ip": "10.20.0.31", "online": 1, "nodeid": 1},
             {"type": "node", "id": "node/lab-b", "name": "lab-b", "ip": "10.20.0.32", "online": 0, "nodeid": 2}]}, BOTH),
         "many VNets and guests": ({**SDN, **{f"/cluster/sdn/vnets/net{i}/subnets": [] for i in range(1, 9)}, VNETS: [*SDN[VNETS], *(
             {"vnet": f"net{i}", "zone": "office", "type": "vnet", "tag": 100 + i, "alias": "A long name for a network that has one, with everything in it"} for i in range(1, 9))],
             "/nodes/lab-a/qemu/202/config": {"net0": "virtio=BC:24:11:00:02:02,bridge=staff,tag=5", "net1": "virtio=BC:24:11:00:02:03,bridge=staff"},
             "/nodes/lab-b/qemu/203/config": {"net0": "virtio=BC:24:11:00:02:04,bridge=staff"}, "/nodes/lab-b/qemu/204/config": {"net0": "virtio=BC:24:11:00:02:05,bridge=staff"}}, UP),
         "zone made again as another type, a node's network not read": ({**SDN, ZONES: [{"zone": "office", "type": "vxlan", "bridge": "vmbr0", "nodes": "lab-a", "state": "changed",
                                                                                        "pending": {"bridge": "deleted", "peers": "10.20.0.31,10.20.0.32"}}], "/nodes/lab-b/network": 595}, UP),
         "a subnet made again in another VNet, and an alias with a secret": ({**SDN, VNETS: [
             {"vnet": "staff", "zone": "office", "type": "vnet", "tag": 10, "alias": "Guests, password: hunter2a", "state": "changed", "pending": {"alias": "Guests, password: hunter2b"}},
             {"vnet": "voice", "zone": "office", "type": "vnet", "tag": 20}],
             "/cluster/sdn/vnets/staff/subnets": by_side([], [{**NET60, "vnet": "staff", "gateway": "10.20.60.1"}]),
             "/cluster/sdn/vnets/voice/subnets": by_side([{**NET60, "vnet": "voice", "gateway": "10.20.60.1", "state": "changed", "pending": {"gateway": "10.20.60.254"}}], [])}, UP),
         "a bridge that is not listed": ({**SDN, ZONES: [{**SDN[ZONES][0], "bridge": "vmbr9"}]}, UP),
         "a dry run with secrets": ({**SDN, ZONES: [{**SDN[ZONES][0], "state": "changed", "pending": {"mtu": 9000}}],
                                     DRY: {"interfaces-diff": diff("iface staff\nmtu 1500\n", "iface staff\nmtu 9000\n"), "frr-diff": FRR}}, UP)}
FRESH = {}


@pytest.mark.parametrize("case", CASES)
def test_the_case_is_what_the_routes_answer(case, sdn2):  # noqa: F811
    paths, rows = CASES[case]
    paths = {DRY: {"interfaces-diff": None, "frr-diff": None}, **paths}
    got = FRESH[case] = {"sdn": data(sdn2(paths, rows)), "dry_run": {n: data(sdn2(paths, rows, f"/sdn/dry-run/{n}")) for n in ("lab-a", "lab-b")}}
    if not os.environ.get("PM_WRITE_FIXTURES"):
        assert json.loads(OUT.read_text())[case] == got


def test_the_file_has_these_cases_and_no_secret():
    if os.environ.get("PM_WRITE_FIXTURES") and set(FRESH) == set(CASES):
        OUT.write_text(json.dumps({c: FRESH[c] for c in CASES}, indent=1) + "\n")
    text = OUT.read_text()
    assert list(json.loads(text)) == list(CASES) and "hunter2" not in text


@pytest.mark.parametrize("lab", ["acme-lab", "lab2"])
def test_the_script_prints_the_file_for_the_page(lab):
    r = subprocess.run([sys.executable, "-S", str(ROOT / "scripts" / "fixtures" / "sdn.py"), lab], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout == (FILES / f"sdn-{lab}.json").read_text()
