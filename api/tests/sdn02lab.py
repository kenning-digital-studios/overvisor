# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: SDN in the invented cluster of net02lab.py, and a small writer of a node's interfaces.d/sdn in Proxmox's form. The writer shares no code with app/sdnmodel.py: it was written from what
Proxmox VE 9.3 does, with the real spelling of its lines, so that the two can be compared."""
from __future__ import annotations

import copy
import difflib
import ipaddress
import itertools

from app import netdiff, netguard, netstate, sdnguard, sdnmodel

from .net02lab import NODES, changes, reads, rows_of

GUARDS = (ipaddress.ip_network("10.20.8.50/32"), ipaddress.ip_network("10.20.9.0/24"))
ENDPOINTS = ("https://10.20.0.21:8006", "https://10.20.0.22:8006")


def zone(id_, type_="vlan", **more):
    base = {"vlan": {"bridge": "vmbr1"}, "qinq": {"bridge": "vmbr1", "tag": 200}, "vxlan": {"peers": "10.20.0.21,10.20.0.22,10.20.0.23"}, "simple": {}, "evpn": {"controller": "evpn1"}}[type_]
    return {k: v for k, v in {"zone": id_, "type": type_, "ipam": "pve", **base, **more}.items() if v is not None}


def vnet(id_, zone_, tag=None, **more):
    return {k: v for k, v in {"vnet": id_, "type": "vnet", "zone": zone_, "tag": tag, **more}.items() if v is not None}


def subnet(zone_, vnet_, cidr, gateway=None, **more):
    net, _, bits = cidr.partition("/")
    return {k: v for k, v in {"subnet": f"{zone_}-{net}-{bits}", "id": f"{zone_}-{net}-{bits}", "type": "subnet", "vnet": vnet_, "zone": zone_, "cidr": cidr, "network": net, "mask": bits, "gateway": gateway,
                              **more}.items() if v is not None}


NAME = {"zones": "zone", "vnets": "vnet", "subnets": "subnet"}


class Config:
    """zones.cfg, vnets.cfg and subnets.cfg: name → its settings."""

    def __init__(self, zones=(), vnets=(), subnets=()):
        self.zones, self.vnets, self.subnets = ({r[k]: dict(r) for r in rows} for k, rows in (("zone", zones), ("vnet", vnets), ("subnet", subnets)))

    def copy(self):
        return copy.deepcopy(self)

    def __eq__(self, other):
        return vars(self) == vars(other)


ABOUT = {"zone", "type", "vnet", "subnet", "id", "cidr", "network", "mask"}


def pending(now: dict, then: dict, name: str) -> list[dict]:
    """The rows of a list with `pending=1`: the running values at the top, what waits below `pending`, "deleted" for a setting that goes. **The type at the top is the saved one**, and nothing says that another
    one runs (seen on a real cluster with a zone that was deleted and made again)."""
    about = ABOUT - {"zone"} if name == "vnet" else ABOUT
    out = []
    for id_ in sorted({*now, *then}):
        a, b = now.get(id_), then.get(id_)
        if a == b:
            out.append(dict(a))
        elif b is None:
            out.append({**a, "state": "deleted", "pending": {}})
        elif a is None:
            out.append({**{k: v for k, v in b.items() if k in about}, "state": "new", "pending": {k: v for k, v in b.items() if k not in about}})
        else:
            out.append({**a, "type": b["type"], "state": "changed", "pending": {**{k: "deleted" for k in a if k not in b}, **{k: v for k, v in b.items() if k != "type" and a.get(k) != v}}})
    return out


def lists(now: Config, then: Config) -> tuple[list, list, dict]:
    subnets = pending(now.subnets, then.subnets, "subnet")
    return pending(now.zones, then.zones, "zone"), pending(now.vnets, then.vnets, "vnet"), {v: [s for s in subnets if s["vnet"] == v] for v in {**now.vnets, **then.vnets}}


# ---- the file ----

def file_of(c: Config, node: str, rows: list[dict], version: int = 1, subnets: Config | None = None) -> str:
    """/etc/network/interfaces.d/sdn. rows: the node's own interfaces as they run. subnets: where the dry run takes them from."""
    by = {r["iface"]: r for r in rows}
    out: dict[str, list[str]] = {}
    for id_ in sorted(c.vnets):
        v = c.vnets[id_]
        z = c.zones.get(v["zone"])
        if z is None or z.get("nodes") and node not in z["nodes"].split(","):
            continue
        size, tag = [f"mtu {z['mtu']}"] if z.get("mtu") else [], v.get("tag")
        end = ["bridge_stp off", "bridge_fd 0"] + (["bridge-vlan-aware yes", "bridge-vids 2-4094"] if v.get("vlanaware") else [])
        label = [f"alias {v['alias']}"] if v.get("alias") else []
        if z["type"] in ("vlan", "qinq"):
            b = by.get(z["bridge"])
            if b is None:
                continue
            aware, cards = b.get("bridge_vlan_aware"), (b.get("bridge_ports") or "").split()
        if z["type"] == "simple":
            top, four, six = [], False, False
            for s in sorted((subnets or c).subnets.values(), key=lambda s: s["subnet"]):
                if s["vnet"] != id_ or not s.get("gateway"):
                    continue
                v6 = ":" in s["cidr"]
                top.append(f"address {s['gateway']}/{s['cidr'].split('/')[1]}")
                four, six = four or not v6, six or v6
                way = next(((r["iface"], r["cidr"].split("/")[0]) for r in rows if r.get("gateway")), None)
                if s.get("snat") and way and not v6:
                    top += [f"post-up iptables -t nat -A POSTROUTING -s {s['cidr']} -o {way[0]} -j SNAT --to-source {way[1]}",
                            f"post-down iptables -t nat -D POSTROUTING -s {s['cidr']} -o {way[0]} -j SNAT --to-source {way[1]}",
                            "post-up iptables -t raw -I PREROUTING -i fwbr+ -j CT --zone 1", "post-down iptables -t raw -D PREROUTING -i fwbr+ -j CT --zone 1"]
            out[id_] = [*top, "hwaddress BC:24:11:AA:BB:CC", "bridge_ports none", *end, *size, *label, *(["ip-forward on"] if four else []), *(["ip6-forward on"] if six else [])]
        elif z["type"] == "vlan" and aware:
            out[id_] = [f"bridge_ports {z['bridge']}.{tag}", *end, *size, *label]
        elif z["type"] == "vlan":
            out[f"ln_{id_}"] = ["link-type veth", f"veth-peer-name pr_{id_}", *size]
            out[f"pr_{id_}"] = ["link-type veth", f"veth-peer-name ln_{id_}", *size]
            out[f"{z['bridge']}v{tag}"] = [f"bridge_ports  {' '.join(f'{x}.{tag}' for x in cards)} pr_{id_}", "bridge_stp off", "bridge_fd 0", *size]
            out[id_] = [f"bridge_ports ln_{id_}", *end, *size, *label]
        elif z["type"] == "qinq":
            n, protocol = z["zone"], z.get("vlan-protocol")
            port = f"{z['bridge']}.{z['tag']}"
            if aware and protocol:
                out[z["bridge"]] = [f"bridge-vlan-protocol {protocol}"]
                out[port] = [f"vlan-protocol {protocol}"]
            if not aware:
                port = f"sv_{n}"
                out[port] = [f"vlan-raw-device {cards[0]}", f"vlan-id {z['tag']}", *([f"vlan-protocol {protocol}"] if protocol else [])]
            out[f"ln_{n}"] = ["link-type veth", f"veth-peer-name pr_{n}"]
            out[f"pr_{n}"] = ["link-type veth", f"veth-peer-name ln_{n}"]
            out[f"z_{n}"] = [*size, "bridge-stp off", f"bridge-ports {port} ln_{n}", "bridge-fd 0", "bridge-vlan-aware yes", "bridge-vids 2-4094"]
            out[id_] = [f"bridge_ports z_{n}.{tag}" if tag else f"bridge_ports pr_{n}", *end, *size, *label]
        elif z["type"] == "vxlan":
            peers = z["peers"].split(",")
            mine = next(((p, r) for p in peers for r in rows if (r.get("cidr") or "").split("/")[0] == p), None)
            if mine is None:  # no peer: the tunnel comes all the same, with the address by which the node reaches the peers (tried)
                far = ipaddress.ip_address(peers[0])
                mine = next(((r["cidr"].split("/")[0], r) for test in (lambda r: far in ipaddress.ip_interface(r["cidr"]).network, lambda r: r.get("gateway")) for r in rows if r.get("cidr") and test(r)), None)
            mtu = z.get("mtu") or (int(mine[1]["mtu"]) - 50 if mine and mine[1].get("mtu") else 1450)
            out[f"vxlan_{id_}"] = [f"vxlan-id {tag}", *([f"vxlan-local-tunnelip {mine[0]}"] if mine else []), *(f"vxlan_remoteip {p}" for p in sorted(peers) if not mine or p != mine[0]),
                                   *([f"vxlan-port {z['vxlan-port']}"] if z.get("vxlan-port") else []), f"mtu {mtu}"]
            out[id_] = [f"bridge_ports vxlan_{id_}", *end, f"mtu {mtu}", *label]
    return f"#version:{version}\n" + "".join(f"\nauto {n}\niface {n}\n" + "".join(f"\t{x}\n" for x in out[n]) for n in sorted(out))


READS = itertools.count(1015834)


def head() -> str:
    """Of the dry run, as a real node gave it: the file and the time are others with every read."""
    n = next(READS)
    return f"--- /etc/network/interfaces.d/sdn\t2026-12-27 11:56:02.000000000 +0100\n+++ /proc/{n}/fd/6\t2026-12-27 11:57:{n % 60:02}.{n % 1000:03}000000 +0100\n"


def diff(old: str, new: str) -> str | None:
    if old == new:
        return None
    return head() + "".join(list(difflib.unified_diff(old.splitlines(True), new.splitlines(True)))[2:])


def dry_run(now: Config, then: Config, node: str, rows: list[dict], complete: bool = False) -> str | None:
    """As Proxmox gives it: without the subnets that wait. complete: as a later version may do it."""
    return diff(file_of(now, node, rows), file_of(then, node, rows, subnets=None if complete else now))


# ---- the world for the guard ----

def world(now: Config | None = None, then: Config | None = None, rows=None, staged_rows=None, guards=GUARDS, guards_told=True, console_guest=None, waiting=None, firewall=None, states=None, **more) -> sdnguard.World:
    """rows: node → its interfaces, where they differ from net02lab.rows_of. more: reads that differ."""
    now = now or Config()
    then = then or now
    rows = {n: rows_of(int(n[-1])) for n in NODES} | (rows or {})
    after = rows | (staged_rows or {})
    z, v, s = lists(now, then)
    r = reads(**{"zones": {"data": z}, "vnets": {"data": v}, "qdevice": {"data": {}}, **more})
    r["resources"] = {"data": [*r["resources"]["data"], *({"type": "network", "network-type": "zone", "network": x["zone"], "zone-type": x["type"], "node": n, "status": "available"}
                                                         for x in now.zones.values() for n in rows if n in (x.get("nodes") or n).split(","))]}
    nodes = {n: netstate.understand({"data": after[n], "changes": changes(rows[n], after[n]) if n in (staged_rows or {}) else None}) for n in rows}
    facts = {n: netguard.Facts(node=n, reads=r, nodes=nodes, rows=[netdiff.plain(x) for x in after[n]], endpoints=ENDPOINTS, guards=tuple(guards), guards_told=guards_told, console_guest=console_guest) for n in rows}
    running, staged = sdnmodel.sides(z, v, s, r["resources"])
    from app import fwuse
    return sdnguard.World(facts, states or dict.fromkeys(rows, True), running, staged, waiting or dict.fromkeys(sdnguard.OTHERS, 0), firewall=firewall or fwuse.State())


VALUES = {"vlan": {"bridge": "vmbr1"}, "qinq": {"bridge": "vmbr1", "tag": 200, "vlan_protocol": None}, "vxlan": {"peers": ["10.20.0.21", "10.20.0.22", "10.20.0.23"]}, "simple": {}}


def ask(w, op, kind, id_, type_=None, vnet_=None, **more):
    """(codes, refused, warnings)"""
    old = w.staged.of(kind).get(id_)
    if op == "delete":
        values = None
    elif old:
        values = {**old.values, **more}
    else:
        values = {"zone": {"nodes": None, "mtu": None, **VALUES.get(type_, {})}, "vnet": {"tag": None, "alias": None, "vlanaware": False, "isolate_ports": False}, "subnet": {"gateway": None, "snat": False}}[kind] | more
    no, warn = sdnguard.change(w, op, kind, id_, sdnguard.after_side(w.staged, op, kind, id_, values, type_, vnet_))
    return sorted({r["code"] for r in no}), no, warn


def apply(w, now, then, complete=False, dry=None):
    """(codes, refused, warnings) of an apply. dry: node → another text of the dry run."""
    no, warn = sdnguard.staged(w, dries(w, now, then, complete, dry))
    return sorted({r["code"] for r in no}), no, warn


def dries(w, now, then, complete=False, dry=None):
    dry = dry or {}
    return {n: sdnmodel.understand(dry[n] if n in dry else dry_run(now, then, n, [r for r in _raw(w, n)], complete), f, w.running, w.staged) for n, f in w.nodes.items()}


def _raw(w, n):
    return w.raw[n] if hasattr(w, "raw") else rows_of(int(n[-1]))


def aware(rows, name="vmbr1"):
    return [{**r, "bridge_vlan_aware": 1, "bridge_vids": "2-4094"} if r["iface"] == name else r for r in rows]

