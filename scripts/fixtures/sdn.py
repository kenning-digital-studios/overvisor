#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01: the invented SDN of `acme-lab`, and of the second example cluster `lab2`, which has none. Written by generate.py.

    python3 scripts/fixtures/sdn.py acme-lab|lab2        print what overvisor-api answers from it

`sdn.json` and `sdn-lab2.json` hold what Proxmox answers for the page Network, SDN: {paths: {path: data}, resources: the rows that
cluster/resources has besides, nets: {vmid: the network cards of a guest that is on a VNet}, dry_run: {node: data}}. Everything else comes from
network.json (nodes, the staged change of node3, node5 offline). The command prints {sdn: the answer of GET /api/v1/network/sdn, dry_run: {node:
that of GET /api/v1/network/sdn/dry-run/{node}}}, made with api/app/sdnstate.py, the module the API itself uses. The cases of acme-lab:

    internal   simple, on every node, so also on node5, which is offline; VNet apps with one subnet that runs and one that waits
    office     VLAN zone, only on node1 and node2; VNets staff (runs), voice (changed: another tag, and its alias goes), print (new)
    dmz        VLAN zone, only on node3, and that limit waits to be taken away; VNet visitor waits to be deleted, with a guest on it
    lab        VLAN zone on node4 with an error: the bridge vmbr7 is missing; VNet bench
    tunnel     VXLAN zone, new

and one controller that waits. The other pages of the example cluster do not know these VNets: a guest's card there is an additional one here.
"""
from __future__ import annotations

import difflib
import json
import sys
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "fixtures" / "acme-lab"
sys.path.insert(0, str(ROOT / "api"))

NODES = [f"node{i}" for i in range(1, 6)]
NONE = {"/cluster/sdn/zones": [], "/cluster/sdn/vnets": [], "/cluster/sdn/controllers": [], "/cluster/sdn/fabrics/all": {"fabrics": [], "nodes": []},
        "/cluster/sdn/route-maps/entries": [], "/cluster/sdn/prefix-lists": []}
ON = {251: "apps", 261: "apps", 218: "staff", 245: "staff", 258: "voice", 231: "visitor", 271: "bench"}  # guest → the VNet of its second card


def subnet(vnet: str, zone: str, net: str, **more) -> dict:
    address, _, bits = net.partition("/")
    return {"cidr": net, "id": f"{zone}-{address}-{bits}", "mask": bits, "network": address, "subnet": f"{zone}-{address}-{bits}", "type": "subnet", "vnet": vnet, "zone": zone, **more}


def state(zone: str, node: str, status: str = "available", kind: str = "vlan") -> dict:
    return {"id": f"network/{node}/zone/{zone}", "network": zone, "network-type": "zone", "node": node, "status": status, "type": "network", "zone-type": kind}


def interfaces(vnets: list[tuple[str, int]], removed: tuple[str, ...] = ()) -> str:
    """/etc/network/interfaces.d/sdn of a node with VLAN zones."""
    out = "#version:12\n"
    for name, tag in vnets:
        if name not in removed:
            out += f"\nauto {name}\niface {name}\n\tbridge_ports ln_{name}\n\tbridge_stp off\n\tbridge_fd 0\n"
            out += f"\nauto ln_{name}\niface ln_{name}\n\tlink-type veth\n\tveth-peer-name pr_{name}\n\tbridge-access {tag}\n"
    return out


def diff(old: str, new: str, name: str) -> str | None:
    lines = difflib.unified_diff(old.splitlines(True), new.splitlines(True), name, f"{name}.new", "2026-10-04 16:12:09.000000000 +0000", "2026-10-05 07:41:30.000000000 +0000")
    return "".join(lines) or None


def dry_run() -> dict[str, dict]:
    file = "/etc/network/interfaces.d/sdn"
    office = [("staff", 10), ("voice", 20)]
    changed = diff(interfaces(office), interfaces([("print", 60), ("staff", 10), ("voice", 21)]), file)
    # what the FRR package brings against what Proxmox would write: there although nothing changes
    frr = diff("# default to using syslog. /etc/rsyslog.d/45-frr.conf places the log in\n# /var/log/frr/frr.log\nlog syslog informational\n",
               "frr version 10.4.1\nfrr defaults datacenter\nhostname node\nlog syslog informational\nservice integrated-vtysh-config\n!\n", "/etc/frr/frr.conf")
    return {n: {"frr-diff": frr, "interfaces-diff": {"node1": changed, "node2": changed, "node3": diff(interfaces([("visitor", 30)]), interfaces([]), file)}.get(n)}
            for n in NODES if n != "node5"}


def acme_lab(mac: Callable[[str], str], nets: dict[str, dict]) -> dict:
    zones = [
        {"dhcp": "dnsmasq", "ipam": "pve", "mtu": 1500, "type": "simple", "zone": "internal"},
        {"bridge": "vmbr0", "ipam": "pve", "nodes": "node1,node2", "type": "vlan", "zone": "office"},
        {"bridge": "vmbr0", "ipam": "pve", "nodes": "node3", "pending": {"nodes": "deleted"}, "state": "changed", "type": "vlan", "zone": "dmz"},
        {"bridge": "vmbr7", "ipam": "pve", "nodes": "node4", "type": "vlan", "zone": "lab"},
        {"pending": {"ipam": "pve", "mtu": 1450, "nodes": "node1,node2", "peers": "10.20.0.21,10.20.0.22"}, "state": "new", "type": "vxlan", "zone": "tunnel"}]
    vnets = [
        {"alias": "Application servers", "type": "vnet", "vnet": "apps", "zone": "internal"},
        {"alias": "Office", "tag": 10, "type": "vnet", "vnet": "staff", "zone": "office"},
        {"alias": "Phones", "pending": {"alias": "deleted", "tag": 21}, "state": "changed", "tag": 20, "type": "vnet", "vnet": "voice", "zone": "office"},
        {"pending": {"alias": "Printers", "isolate-ports": 1, "tag": 60, "zone": "office"}, "state": "new", "type": "vnet", "vnet": "print"},
        {"alias": "Visitors", "pending": {}, "state": "deleted", "tag": 30, "type": "vnet", "vnet": "visitor", "zone": "dmz"},
        {"tag": 40, "type": "vnet", "vlanaware": 1, "vnet": "bench", "zone": "lab"}]
    subnets = {"apps": [
        subnet("apps", "internal", "10.20.50.0/24", gateway="10.20.50.1", snat=1, **{"dhcp-range": [{"end-address": "10.20.50.199", "start-address": "10.20.50.100"}]}),
        subnet("apps", "internal", "10.20.51.0/24", state="new", pending={"gateway": "10.20.51.1"})]}
    return {
        "paths": {**NONE, "/cluster/sdn/zones": zones, "/cluster/sdn/vnets": vnets,
                  "/cluster/sdn/controllers": [{"controller": "evpn1", "pending": {"asn": 65000, "peers": "10.20.0.21,10.20.0.22"}, "state": "new", "type": "evpn"}],
                  **{f"/cluster/sdn/vnets/{v['vnet']}/subnets": subnets.get(v["vnet"], []) for v in vnets},
                  "/nodes/node4/sdn/zones/lab/content": [{"status": "error", "statusmsg": "missing vmbr7", "vnet": "bench"}]},
        "resources": [*(state("internal", n, kind="simple") for n in NODES), state("office", "node1"), state("office", "node2"), state("dmz", "node3"),
                      state("lab", "node4", "error")],
        "nets": {str(vmid): {**nets[str(vmid)], "net1": f"virtio={mac(f'{vmid} net1')},bridge={vnet}"} for vmid, vnet in ON.items()},
        "dry_run": dry_run()}


def files(mac: Callable[[str], str], nets: dict[str, dict]) -> dict[str, str]:
    """File name without .json → text."""
    lab2 = {"paths": NONE, "resources": [], "nets": {}, "dry_run": {n: {"frr-diff": None, "interfaces-diff": None} for n in ("lab-a", "lab-b")}}
    return {k: json.dumps(v, indent=1) + "\n" for k, v in (("sdn", acme_lab(mac, nets)), ("sdn-lab2", lab2))}


def lab_answers(name: str) -> dict:
    """What overvisor-api makes of one lab, from the files in fixtures/acme-lab/."""
    from app import netstate, sdnstate  # standard library only

    def load(file: str):
        return json.loads((OUT / f"{file}.json").read_text())
    tail = "" if name == "acme-lab" else "-lab2"
    raw, network, firewall = load(f"sdn{tail}"), load(f"network{tail}"), load(f"firewall{tail}")
    if name == "acme-lab":
        resources = load("cluster_resources")
    else:
        from firewall import LAB2 as resources
    resources = [*resources, *raw["resources"]]
    paths, status = raw["paths"], network["paths"]["/cluster/status"]
    up = netstate.node_states({"data": status}, {"data": resources})
    guests = [{**{k: r[k] for k in ("vmid", "name", "node", "type", "status")}, "online": up[r["node"]],
               **({"nets": {"data": raw["nets"].get(str(r["vmid"])) or firewall["nets"][str(r["vmid"])]}} if up[r["node"]] else {})}
              for r in resources if r["type"] in ("qemu", "lxc")]
    nodes = {p.split("/")[2]: {"read": netstate.understand({"data": rows, "changes": network["changes"].get(p.split("/")[2])})}
             for p, rows in network["paths"].items() if p.startswith("/nodes/")}
    reads = {"status": {"data": status}, "resources": {"data": resources}, "guests": {"data": guests}, "zones": {"data": paths["/cluster/sdn/zones"]},
             "vnets": {"data": paths["/cluster/sdn/vnets"]}, **{k: {"data": sdnstate.count_waiting(k, paths[p])} for k, (p, _) in sdnstate.OTHERS.items()}}
    below = {"subnets": {v: {"data": paths[f"/cluster/sdn/vnets/{v}/subnets"]} for v in sdnstate.names(reads["vnets"])},
             "content": {(z, n): {"data": paths[f"/nodes/{n}/sdn/zones/{z}/content"]} for z, n in sdnstate.faulty(reads)}}
    return {"sdn": sdnstate.answer(reads | below, nodes), "dry_run": {n: sdnstate.dry_run(d) for n, d in raw["dry_run"].items()}}


if __name__ == "__main__":
    if sys.argv[1:] not in (["acme-lab"], ["lab2"]):
        sys.exit("usage: sdn.py acme-lab|lab2")
    print(json.dumps(lab_answers(sys.argv[1]), indent=1))
