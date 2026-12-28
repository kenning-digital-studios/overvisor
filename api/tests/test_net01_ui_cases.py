# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01, the page: fixtures/clu-01-synthetic/network-cases.json is what the route of lab2 answers in the cases that the browser tests need: every read that
fails, SDN, and staged changes of each kind. The UI's mock (e2e/mock-api.mjs) serves this file, so the browser sees the API's own answers.

    PM_WRITE_FIXTURES=1 .venv/bin/python -m pytest -q tests/test_net01_ui_cases.py    # regenerate
    .venv/bin/python -m pytest -q tests/test_net01_ui_cases.py                         # fails when the file is stale
"""
import copy
import difflib
import json
import os

import pytest

from tests import lab2mock, test_net01_contract as contract
from tests.pvemock import ROOT
from tests.test_net01_contract import FAILED, SDN_PATHS, data, lab2  # noqa: F401  (lab2 is a fixture)

OUT = ROOT / "fixtures" / "clu-01-synthetic" / "network-cases.json"
NET = "/nodes/lab-a/network"
FILE = "/etc/network/interfaces"


def diff(old: str, new: str) -> str:
    """Two files, written here without tabs, as Proxmox's `changes`."""
    def lines(text):
        body = "".join(f"{'' if x.startswith(('auto', 'iface', '#')) or not x else chr(9)}{x}\n" for x in (y.strip() for y in text.strip().split("\n")))
        return f"auto lo\niface lo inet loopback\n\n{body}\nsource /etc/network/interfaces.d/*\n".splitlines(True)
    return "".join(difflib.unified_diff(lines(old), lines(new), FILE, f"{FILE}.new", "2026-10-04 16:12:09.000000000 +0000", "2026-10-05 07:41:30.000000000 +0000"))


def eth(name, **more):
    return {"iface": name, "type": "eth", "active": 1, "exists": 1, "families": ["inet"], "method": "manual", **more}


def bridge(name="vmbr0", ports="eno1", **more):
    return {"iface": name, "type": "bridge", "active": 1, "autostart": 1, "families": ["inet"], "method": "manual", "bridge_ports": ports, "bridge_stp": "off", "bridge_fd": "0", **more}


LAN = {"method": "static", "cidr": "10.20.0.31/24", "address": "10.20.0.31", "netmask": "24", "gateway": "10.20.0.1"}


def paragraph(name, *options, auto=True):
    return "\n".join([*([f"auto {name}"] if auto else []), f"iface {name} inet {'static' if any(o.startswith('address') for o in options) else 'manual'}", *options, ""]) + "\n"


def vmbr0(*more, address="10.20.0.31/24", ports="eno1"):
    return paragraph("vmbr0", f"address {address}", "gateway 10.20.0.1", f"bridge-ports {ports}", "bridge-stp off", "bridge-fd 0", *more)


NIC, NIC2 = paragraph("eno1", auto=False), paragraph("eno2", auto=False)
MANY = [{"storage": f"nfs{i}", "type": "nfs", "server": f"10.20.0.{40 + i}", "export": "/srv/vm", "content": "images"} for i in range(1, 6)]
NAMES = [{"storage": f"nas{i}", "type": "nfs", "server": f"nas{i}.acme.example", "export": "/srv/vm", "content": "images"} for i in range(1, 6)]
BOND = {"iface": "bond0", "type": "bond", "active": 1, "autostart": 1, "families": ["inet"], "method": "manual", "slaves": "eno1 eno2", "bond_miimon": "100"}


def zone_up(*nodes):
    """cluster/resources with the VLAN zone office, which runs on these nodes: there stands the type that runs."""
    return [*lab2mock.RESOURCES, *({"type": "network", "network-type": "zone", "network": "office", "zone-type": "vlan", "node": n, "status": "available"} for n in nodes)]


# case → (path → data, or a status code; Proxmox's `changes` of lab-a)
CASES = {**{f"failed: {name}": ({path: how}, None) for name, (path, how, _) in FAILED.items()},
         "sdn": (SDN_PATHS, None),
         # the change that cut a node off: the network card is taken out of the bridge with the management address
         "staged: a card out of its bridge": ({NET: [eth("eno1"), bridge(ports="", **LAN)]}, diff(NIC + vmbr0(), NIC + vmbr0(ports="none"))),
         "staged: another address": ({NET: [eth("eno1"), bridge(**{**LAN, "cidr": "10.20.0.61/24", "address": "10.20.0.61"}, mtu="9000")]},
                                     diff(NIC + vmbr0("mtu 1500"), NIC + vmbr0("mtu 9000", address="10.20.0.61/24"))),
         "staged: a value taken away": ({NET: [eth("eno1"), bridge(**LAN)]}, diff(NIC + vmbr0("mtu 9000", "#Office"), NIC + vmbr0())),
         "staged: starts with the node": ({NET: [eth("eno1"), eth("eno2", active=0, autostart=1), bridge(**LAN)]},
                                          diff(NIC + NIC2 + vmbr0(), NIC + paragraph("eno2") + vmbr0())),
         "staged: every value of a bond, a bridge and a VLAN": (
             {NET: [eth("eno1"), eth("eno2"), eth("eno3"), {**BOND, "bond_mode": "active-backup", "bond-primary": "eno1"},
                    bridge(ports="bond0", bridge_vlan_aware=1, bridge_vids="10 20", comments="Office and guests\n", **LAN),
                    {"iface": "vlan40", "type": "vlan", "active": 1, "autostart": 1, "families": ["inet"], "method": "manual", "vlan-id": "40", "vlan-raw-device": "bond0"}]},
             diff(NIC + NIC2 + paragraph("eno3", auto=False) + paragraph("bond0", "bond-slaves eno1 eno3", "bond-miimon 100", "bond-mode balance-xor", "bond-xmit-hash-policy layer2+3")
                  + vmbr0("#Office", ports="bond0") + paragraph("vlan40", "vlan-raw-device eno3"),
                  NIC + NIC2 + paragraph("eno3", auto=False) + paragraph("bond0", "bond-slaves eno1 eno2", "bond-miimon 100", "bond-mode active-backup", "bond-primary eno1")
                  + vmbr0("bridge-vlan-aware yes", "bridge-vids 10 20", "#Office and guests", ports="bond0") + paragraph("vlan40", "vlan-raw-device bond0"))),
         "staged: a new way to a storage": (
             {NET: [eth("eno1"), eth("eno2", method="static", cidr="10.20.50.31/24", address="10.20.50.31", netmask="24", autostart=1), bridge(**LAN)],
              "/storage": [{"storage": "san2", "type": "iscsi", "portal": "10.20.50.9", "target": "iqn.2026-01.example.acme:san2", "content": "images"}]},
             diff(NIC + NIC2 + vmbr0(), NIC + paragraph("eno2", "address 10.20.50.31/24") + vmbr0())),
         "staged: a bridge with the storage taken away": (
             {NET: [eth("eno1"), eth("eno2"), bridge(**LAN)], "/storage": MANY[:1] + [{"storage": "san2", "type": "iscsi", "portal": "10.20.50.9", "content": "images"}]},
             diff(NIC + NIC2 + vmbr0() + paragraph("vmbr5", "address 10.20.50.31/24", "bridge-ports eno2", "bridge-stp off", "bridge-fd 0"), NIC + NIC2 + vmbr0())),
         "staged: not a diff": ({}, "no newline at end of file"),
         "staged: no text": ({}, 5),
         "staged: a piece that fits two": ({NET: [eth("eno1", mtu="9000"), eth("eno2", mtu="9000"), bridge(**LAN)]},
                                           f"--- {FILE}\n+++ {FILE}.new\n@@ -9,3 +9,3 @@\n \tbond-master none\n-\tmtu 1500\n+\tmtu 9000\n \n"),
         "staged: only what the page does not show": ({}, diff(NIC + vmbr0(), NIC + vmbr0("post-up /usr/bin/tunnel --token=hunter2"))),
         "staged: a secret that is changed": ({NET: [eth("eno1"), bridge(**LAN)]}, diff(NIC + vmbr0("post-up /usr/bin/tunnel --token=hunter2a", "mtu 1500"),
                                                                                       NIC + vmbr0("post-up /usr/bin/tunnel --token=hunter2b"))),
         "a node that serves a storage": ({NET: [eth("eno1"), eth("eno2", method="static", cidr="10.20.50.31/24", address="10.20.50.31", netmask="24", autostart=1), bridge(**LAN)],
                                           "/storage": [{"storage": "files1", "type": "nfs", "server": "10.20.50.31", "export": "/srv/vm", "content": "images", "nodes": "lab-b"}]}, None),
         "an iSCSI storage": ({NET: [eth("eno1"), eth("eno2", method="static", cidr="10.20.50.31/24", address="10.20.50.31", netmask="24", autostart=1), eth("eno3", active=0), bridge(**LAN)],
                               "/storage": [{"storage": "san2", "type": "iscsi", "portal": "10.20.0.9", "target": "iqn.2026-01.example.acme:san2", "content": "images"}]}, None),
         "an address from DHCP": ({NET: [eth("eno1"), eth("eno2", method="dhcp", autostart=1), bridge(**LAN)], "/storage": []}, None),
         "staged: from DHCP to a fixed address": ({NET: [eth("eno1"), eth("eno2", method="static", cidr="10.20.50.31/24", address="10.20.50.31", netmask="24", autostart=1), bridge(**LAN)],
                                                   "/storage": []},
                                                  diff(NIC + "auto eno2\niface eno2 inet dhcp\n\n" + vmbr0(), NIC + paragraph("eno2", "address 10.20.50.31/24") + vmbr0())),
         "staged: a bridge of Open vSwitch in place of a Linux bridge": (  # as a real node answers it
             {NET: [eth("eno1"), eth("eno2", autostart=1), bridge(**LAN), {"iface": "vmbr1", "type": "OVSBridge", "active": 1, "autostart": 1, "families": ["inet"], "method": "manual", "ovs_ports": "eno2"}],
              "/storage": []},
             diff(NIC + paragraph("eno2") + vmbr0() + paragraph("vmbr1", "bridge-ports eno2", "bridge-stp off", "bridge-fd 0"),
                  NIC + paragraph("eno2") + vmbr0() + paragraph("vmbr1", "ovs_type OVSBridge", "ovs_ports eno2"))),
         "guests on a bridge that is not listed": ({NET: [eth("eno1"), eth("eno2", active=0), eth("eno3", active=0), eth("eno4", active=0), {**BOND, "slaves": "eno2 eno3", "active": 0}, bridge(**LAN)],
                                                    "/storage": [], "/nodes/lab-a/qemu/201/config": {"net0": "virtio=BC:24:11:00:02:01,bridge=vmbr9"}}, None),
         "a card that is up, and nobody says what for": ({NET: [eth("eno1"), eth("eno2"), eth("eno3", active=0), bridge(**LAN)], "/storage": []}, None),
         "a VLAN without its raw device": ({NET: [eth("eno1"), bridge(**LAN), {"iface": "vlan40", "type": "vlan", "active": 1, "autostart": 1, "families": ["inet"], "method": "static",
                                                                              "cidr": "10.20.40.31/24", "address": "10.20.40.31", "netmask": "24"}], "/storage": []}, None),
         "a name of a storage that is used elsewhere": ({NET: [eth("eno1"), eth("eno2", method="static", cidr="10.20.50.31/24", address="10.20.50.31", netmask="24", autostart=1), bridge(**LAN)],
                                                         "/storage": [{"storage": "files1", "type": "nfs", "server": "lab-a.acme.example", "export": "/srv/vm", "content": "images", "nodes": "lab-b"}]}, None),
         "sdn: and a staged change": (
             {NET: [eth("eno1"), eth("eno2"), eth("eno3", active=0), bridge(**LAN), bridge("vmbr1", "eno2 eno3")], "/storage": [],
              "/nodes/lab-a/qemu/201/config": {"net0": "virtio=BC:24:11:00:02:01,bridge=vmbr1"},
              "/cluster/sdn/zones": [{"zone": "office", "type": "vlan", "bridge": "vmbr0", "state": "changed", "pending": {"bridge": "vmbr1"}}], "/cluster/resources": zone_up("lab-a", "lab-b"),
              "/cluster/sdn/vnets": [{"vnet": "staff", "zone": "office", "type": "vnet", "tag": 10}]},
             diff(NIC + NIC2 + paragraph("eno3", auto=False) + vmbr0() + paragraph("vmbr1", "bridge-ports eno2", "bridge-stp off", "bridge-fd 0"),
                  NIC + NIC2 + paragraph("eno3", auto=False) + vmbr0() + paragraph("vmbr1", "bridge-ports eno2 eno3", "bridge-stp off", "bridge-fd 0"))),
         "sdn: a zone that will run on every node": (
             {NET: [eth("eno1"), eth("eno2"), bridge(**LAN), bridge("vmbr1", "eno2")], "/storage": [],
              "/cluster/sdn/zones": [{"zone": "office", "type": "vlan", "bridge": "vmbr1", "nodes": "lab-b", "state": "changed", "pending": {"nodes": "deleted"}}],
              "/cluster/resources": zone_up("lab-b"),
              "/cluster/sdn/vnets": [{"vnet": "staff", "zone": "office", "type": "vnet", "tag": 10}]}, None),
         "a second way to the other node": ({NET: [eth("eno1"), eth("eno2", method="static", cidr="10.20.0.41/24", address="10.20.0.41", netmask="24", autostart=1), bridge(**LAN)],
                                             "/storage": []}, None),
         "links that are down": ({NET: [eth("eno1", active=0), eth("eno2", active=0), eth("eno3", active="perhaps"), eth("eno4", active=0, autostart=1),
                                        bridge(**LAN), bridge("vmbr1", "", active=0)]}, None),
         "many storages": ({"/storage": MANY + [{"storage": "backup-c", "type": "pbs", "server": "10.20.0.50", "datastore": "main", "content": "backup"}]}, None),
         "many names": ({"/storage": NAMES, "/cluster/config/nodes": [{"node": "lab-a", "ring0_addr": "lab-a.acme.example", "ring1_addr": "10.20.0.31"},
                                                                     {"node": "lab-b", "ring0_addr": "10.20.0.32"}]}, None),
         "guests in VLANs": ({"/nodes/lab-a/qemu/201/config": {f"net{i}": f"virtio=BC:24:11:00:02:1{i},bridge=vmbr0,tag={10 * i}" for i in range(1, 6)}}, None),
         "another network for migrations, and one for replication": ({"/cluster/options": {"migration": "secure,network=10.20.0.0/24", "replication": "secure,network=10.20.0.0/24"}}, None),
         "IPv6 and two gateways": ({NET: [eth("eno1"), eth("eno2", method="static", cidr="10.20.60.31/24", address="10.20.60.31", netmask="24", gateway="10.20.60.1", cidr6="fd00::31/64",
                                                             address6="fd00::31", netmask6="64", gateway6="fd00::1", families=["inet", "inet6"], method6="static"), bridge(**LAN)]}, None),
         "Open vSwitch": ({NET: [eth("eno1"), {"iface": "vmbr0", "type": "OVSBridge", "active": 1, "autostart": 1, "ovs_ports": "eno1 mgmt0", "method": "manual"},
                                 {"iface": "mgmt0", "type": "OVSIntPort", "active": 1, "autostart": 1, "ovs_bridge": "vmbr0", "ovs_tag": "7", **LAN}, {"iface": "x0", "type": "new-kind"}]}, None),
         "a node without interfaces": ({NET: []}, None),
         "one node offline": ({"/cluster/status": [{"type": "cluster", "id": "cluster", "name": "lab2", "nodes": 2, "quorate": 1, "version": 3},
                                                   {"type": "node", "id": "node/lab-a", "name": "lab-a", "ip": "10.20.0.31", "online": 1, "nodeid": 1, "local": 1},
                                                   {"type": "node", "id": "node/lab-b", "name": "lab-b", "ip": "10.20.0.32", "online": 0, "nodeid": 2, "local": 0}]}, None)}
FRESH = {}


@pytest.mark.parametrize("case", CASES)
def test_the_case_is_what_the_route_answers(case, monkeypatch, request):
    paths, changes = CASES[case]
    raw = copy.deepcopy(contract.LAB2)
    if changes is not None:
        raw["paths"].update(copy.deepcopy(paths))
        raw["changes"]["lab-a"], paths = changes, {}
    monkeypatch.setattr(contract, "LAB2", raw)  # the fixture reads it when it starts
    got = FRESH[case] = data(request.getfixturevalue("lab2")(copy.deepcopy(paths)))
    if not os.environ.get("PM_WRITE_FIXTURES"):
        assert json.loads(OUT.read_text())[case] == got


def test_the_file_has_these_cases_and_no_secret():
    if os.environ.get("PM_WRITE_FIXTURES") and set(FRESH) == set(CASES):
        OUT.write_text(json.dumps({c: FRESH[c] for c in CASES}, indent=1) + "\n")
    text = OUT.read_text()
    assert list(json.loads(text)) == list(CASES) and "hunter2" not in text
