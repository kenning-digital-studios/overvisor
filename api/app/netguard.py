# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2: may Overvisor change this interface, and may what is staged on a node be applied? Pure: what was read in, `refused` and `warnings` out, no I/O
(app/netwrite.py reads).

**The risk is a node that nobody reaches any more, so an answer is "no" whenever it cannot be told.** Every question is asked of three states of the node: what runs, what is
staged, and what would be staged after the change. A refusal is {code, text}:

    carries        the interface, or one below or above it, carries management, corosync, storage, backup, SDN, or something that is not known, in one of the three states. A line
                   that nobody understands is something that is not known, also for the interface that it leads to; so is a storage that is off, for it may be mounted still. And
                   the way to Overvisor and to its admins: when clusters.json does not say where they are, every interface with an address. An apply asks this too for what nobody
                   changes and what only comes up with it
    console_guest  the guest that Overvisor runs on is on it, or loses its way out, or clusters.json names one that cannot be it
    member_busy    a card, bond or VLAN that is to be a port or slave has an address or a gateway, a VLAN on it, belongs to another interface, or carries anything, guests too
    address_taken  a new address is that of an interface of any node, of a storage, a node's DNS server, of the guard or of a gateway, or that cannot be told
    address_pulls  the subnet of a new address holds one of these, or overlaps the subnet of another interface of this node: traffic would go out here from then on
    in_use         something that is to be deleted has a bridge, bond or VLAN on it, or is named by a guest, a template or an SDN zone; or a zone names what is to be made
    tagged_guests  a bridge would become VLAN aware, or stop being it, while a running guest on it has a VLAN (tried: it stays where it was, or lands in the untagged network)
    mtu            larger than what it stands on, or smaller than what stands on it. No MTU counts as 1500
    exists         a VLAN of the same number is on the same card already, or a guest runs on a bridge of that name, which Proxmox does not list
    rewrites       Proxmox would change other interfaces too, because it writes the whole file anew
    read_only      the interface has a setting that Overvisor does not change (app/netstate.py, `locked`)
    partial, node_offline, no_quorum    not everything was read, or the cluster is not whole
    not_understood, hidden              of what is staged: a line that Overvisor does not know, or one with a secret in it

What an interface carries comes from app/netcarry.py, which hands it down: what a bridge carries, its ports carry. So what is above is asked too, and for that this module
knows what stands on what (`below`).

**Up and down are a hint.** Proxmox's web API gives what it saw when it last read the file. So nothing is allowed because an interface is said to be down: a card that
belongs to nothing may have an address that somebody set by hand, whether it is said to be up or not (`Guard.not_found`). The other way round it is not judged: an interface that is
said to be up and is not comes up with the apply, and neither `Guard.rising` nor the warning `comes_up` names it. To judge every interface that is up would refuse ordinary nodes."""

from __future__ import annotations

import ipaddress
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlsplit

from . import fwguard, netcarry, netdiff, netstate
from .fwguard import Address, Network
from .fwstate import flag
from .netcarry import Iface, natural
from .netstate import FIELDS, Read
from .redact import CUT

STOPS = ("management", "corosync", "storage", "backup", "sdn", "unknown")  # these refuse; guests and migration warn
NAMES = {"status": "the state of the cluster", "resources": "the list of nodes and guests", "corosync": "corosync's links", "options": "the datacenter options",
         "storage": "the list of storages", "zones": "the SDN zones", "vnets": "the VNets", "guests": "the guests"}
PLAIN_MTU = 1500
MADE = ("vlan", "bridge", "bond")  # what can be made and deleted
GUESTS_SHOWN = 20
LOST = ("uplink_id", "broadcast", "broadcast6")  # options of the file that Proxmox reads and does not write back
WORDS_OUTSIDE = ("source", "source-directory", "mapping", "no-auto-down", "no-scripts")  # lines of the file that belong to no interface


def row(code: str, text: str) -> dict:
    return {"code": code, "text": text}


def unique(rows: Iterable[dict]) -> list[dict]:
    return list({(r["code"], r["text"]): r for r in rows}.values())


# ---- what stands on what ----

def below(ifaces: Iterable[Iface]) -> dict[str, set[str]]:
    """Interface → the ones it is made of: ports, slaves, the raw device. A name like "eno1.20" that is not listed means eno1."""
    rows = list(ifaces)
    node = netcarry.Node("", rows)
    out: dict[str, set[str]] = {}
    for r in rows:
        names = list(r.members)
        if r.type == "alias":
            names.append(r.name.partition(":")[0])
        elif r.type == "vlan":
            names.append(r.raw or r.name.rpartition(".")[0])
        elif r.raw:
            names.append(r.raw)
        out[r.name] = {got[0] for n in names if n and (got := node.listed(n))} - {r.name}
    return out


def _reach(name: str, of: dict[str, set[str]]) -> set[str]:
    out, todo = set(), [name]
    while todo:
        for n in of.get(todo.pop(), ()):
            if n not in out:
                out.add(n)
                todo.append(n)
    return out - {name}


@dataclass
class State:
    """One of the three states of the node."""
    ifaces: dict[str, Iface]
    below: dict[str, set[str]]
    above: dict[str, set[str]]
    mtu: dict[str, int | None]
    shown: dict[str, dict]
    vlans: dict[str, tuple[str, int | None]]  # VLAN → (what it stands on, its number), also of a port "eno5.40" that has no paragraph of its own

    def around(self, name: str) -> set[str]:
        """The interface, everything it stands on, and everything that stands on it."""
        return {name} | _reach(name, self.below) | _reach(name, self.above)

    def named(self, name: str) -> str | None:
        """The interface that this name means: its own, or another name of a card."""
        return name if name in self.ifaces else next((i.name for i in self.ifaces.values() if name in i.altnames), None)


def state(shown: dict[str, dict], ifaces: Iterable[Iface]) -> State:
    rows = {i.name: i for i in ifaces}
    down = below(rows.values())
    up: dict[str, set[str]] = {}
    for n, them in down.items():
        for m in them:
            up.setdefault(m, set()).add(n)
    out = State(rows, down, up, {n: shown[n]["mtu"] for n in rows if n in shown}, shown, {})
    for n, p in shown.items():
        if n in rows and p["type"] == "vlan" and p["vlan"]:
            out.vlans[n] = (out.named(p["vlan"]["raw_device"]) or p["vlan"]["raw_device"], p["vlan"]["id"])
    for m in (m for r in rows.values() for m in r.members if m not in rows):
        base, _, tag = m.rpartition(".")
        if base and tag.isdigit() and out.named(m) is None:
            out.vlans[m] = (out.named(base) or base, int(tag))
    return out


# ---- what was read ----

@dataclass
class Facts:
    node: str
    reads: dict  # as netstate.answer takes them: status, resources, corosync, options, storage, zones, vnets, guests; and `qdevice` for the guard of a write
    nodes: dict[str, Read | str]  # every node that was asked; a word: it could not be read
    rows: list[dict] = field(default_factory=list)  # of `node`: Proxmox's `data` as it is staged, `plain` keys, without lo
    endpoints: tuple[str, ...] = ()  # Overvisor's own way to this cluster
    guards: tuple[Network, ...] = ()  # console_sources and admin_sources of clusters.json
    guards_told: bool = True  # False: clusters.json does not say both, so nobody can tell where Overvisor and its admins are
    guard_names: dict[Network, str] = field(default_factory=dict)  # which entry of clusters.json a network of `guards` is from
    console_guest: int | str | None = None  # the guest that Overvisor runs on, or fwguard.OUTSIDE; None: not stated
    places: dict[str, list[tuple[str, str]]] = field(default_factory=dict)  # node → where Overvisor's endpoints are, seen from it

    def __post_init__(self) -> None:
        good = {n: r for n, r in self.nodes.items() if isinstance(r, Read)}
        states = netstate.node_states(self.reads["status"], self.reads["resources"])
        self.places = netstate.endpoint_places(self.endpoints, states, good, self.reads["status"])

    @property
    def read(self) -> Read:
        return self.nodes[self.node]

    @property
    def carry_reads(self) -> dict:
        """The reads for app/netcarry.py, with every storage as if it were in use: one that was disabled, or taken from this node, stays mounted until somebody unmounts it."""
        rows = self.reads["storage"].get("data")
        return self.reads if rows is None else {**self.reads, "storage": {"data": [{k: v for k, v in s.items() if k not in ("disable", "nodes")} for s in rows]}}

    def entry(self, net: Network) -> str:
        return self.guard_names.get(net, "console_sources or admin_sources in clusters.json")


def whole(f: Facts) -> list[dict]:
    """Was everything read, and is every node there?"""
    out = [row("partial", f"{NAMES[k][0].upper()}{NAMES[k][1:]} could not be read ({netcarry.WORDS.get(r['error'], r['error'])}).")
           for k in NAMES if "error" in (r := f.reads.get(k) or {"error": "pve_error"})]
    if "error" in (r := f.reads.get("qdevice", {})):
        out.append(row("partial", f"The quorum device could not be read ({netcarry.WORDS.get(r['error'], r['error'])})."))
    if "data" in f.reads["status"] and "data" in f.reads["resources"]:
        no = fwguard.whole(f.reads["status"]["data"], f.reads["resources"]["data"], fwguard.IT)
        if no:
            states = netstate.node_states(f.reads["status"], f.reads["resources"])
            off = sorted((n for n, up in states.items() if not up), key=natural)
            lost = [r for r in f.reads["status"]["data"] if r.get("type") == "cluster" and flag(r.get("quorate")) is not True]
            out += [row("no_quorum", "The cluster is not quorate.")] if lost else []
            out += [row("node_offline", f"Offline: {', '.join(off)}. Every node must be online.")] if off else []
            if not lost and not off:
                out.append(row("partial", no["reason"]))
    for n in sorted(netstate.node_states(f.reads["status"], f.reads["resources"]), key=natural):
        got = f.nodes.get(n)
        if isinstance(got, Read):
            if got.difference is not None and not got.difference.complete:
                out.append(row("partial", f"The staged change of {n} could not be read completely, so what runs there is not certain."))
        elif not any(r["code"] == "node_offline" and n in r["text"] for r in out):
            out.append(row("partial", f"The network of {n} could not be read."))
    if f.node not in f.nodes:
        out.append(row("partial", f"The network of {f.node} could not be read."))
    unread = [g for g in f.reads["guests"].get("data", []) if not isinstance((g.get("nets") or {}).get("data"), dict)]
    if unread:
        out.append(row("partial", f"The network cards of {len(unread)} guest{'' if len(unread) == 1 else 's'} could not be read."))
    out += [row("partial", f"The DNS servers of {n} could not be read ({netcarry.WORDS.get(r['error'], r['error'])}).") for n, r in f.reads.get("dns", {}).items() if "error" in r]
    return unique(out)


# ---- the guard ----

Chips = dict[str, list[dict]]


def chips_of(f: Facts, after: Iterable[Iface] | None = None) -> Chips:
    """What each interface carries in what runs, in what is staged, and `after`."""
    r = f.read
    staged, reads, places = r.staged if r.difference is not None else None, f.carry_reads, f.places.get(f.node, [])
    sides = [netcarry.carries(f.node, r.ifaces, reads, places, staged)]
    if after is not None:
        sides.append(netcarry.carries(f.node, r.ifaces, reads, places, after))
    out: Chips = {}
    for side in sides:
        for n, chips in side.items():
            have = out.setdefault(n, [])
            have += [c for c in chips if c not in have]
    return out


def no_leg(chips: Chips) -> set[str]:
    """The chips that say only that no interface is in the migration network, and that before any change: then a change makes nothing worse, and may be the one that is missing.
    Something new has the same chip as one that is only true afterwards."""
    return {c["detail"] for them in chips.values() for c in them if c["what"] == "unknown" and c["detail"].startswith(netcarry.NO_LEG) and not c["after"]}


def not_found(f: Facts) -> list[str]:
    """What of management, corosync, storage and backup of this node is on no listed interface: the node's own addresses, and for a server the subnet that it is in, or a listed gateway. It may run over an
    address that somebody set by hand on a card that belongs to nothing. An address by hand that is a nearer way
    than the gateway is not looked for: else no card could be used wherever the backup server stands in another network."""
    node = netcarry.Node(f.node, f.read.ifaces)
    nets = [ipaddress.ip_interface(a).network for i in f.read.ifaces for a in i.addresses]
    out = []

    def own(ip: Address | None, what: str) -> None:
        if ip is None or not node.has(ip):
            out.append(f"{what} is on no interface that Proxmox lists")

    routed = {ip.version for i in f.read.ifaces for g in i.gateways if (ip := netcarry.address(g))}

    def server(host: str | None, what: str, near: bool = False) -> None:
        ip = netcarry.address(host)
        if ip is None:
            out.append(f"the address of {what} is {f'a name, {host}' if host else 'not told'}")
        elif not ip.is_loopback and not any(ip.version == n.version and ip in n for n in nets) and (near or ip.version not in routed):
            out.append(f"{what}, {ip}, is in the subnet of no interface that Proxmox lists{'' if near else ', and none has a gateway'}")
    if "data" in f.reads["status"]:
        own(node.node_address(f.reads["status"]), "the node's own address")
    for host, where in f.places.get(f.node, []):
        if where == "unknown":  # on no interface that was read, so it may be here
            server(host, "Overvisor's way to the cluster", near=True)
    for r in f.reads["corosync"].get("data", []):
        if f.node in (r.get("node"), r.get("name")):
            for k, v in r.items():
                if netcarry.RING_RE.match(str(k)):
                    own(netcarry.address(v), f"corosync's address {v}")
    if device := f.reads.get("qdevice", {}).get("data"):
        server(netcarry.quorum_host(device), "the quorum device")
    for s in f.carry_reads["storage"].get("data", []):
        what, hosts = f"the {'backup server' if s.get('type') == 'pbs' else 'storage'} {s.get('storage')}", netcarry.reached(s)
        if s.get("type") in ("iscsi", "iscsidirect") or s.get("portal"):
            out.append(f"{what} is iSCSI, which may use paths that Proxmox does not name")
        elif not hosts and (s.get("type") not in netcarry.LOCAL_STORAGE or flag(s.get("shared") or 0) is not False):
            out.append(f"Proxmox does not say over what {what} runs")
        for h in hosts:
            server(h, what)
    return list(dict.fromkeys(out))


@dataclass
class Guard:
    """The questions about one node. states: running, staged, and the one after the change when there is one."""
    f: Facts
    states: list[State]
    chips: Chips
    more: dict[str, dict[str, tuple[str, str]]] = field(default_factory=dict)  # interface → what else it carries, which is no chip: {why: (the text of the refusal, whose it is)}
    not_found: list[str] = field(default_factory=list)  # why a card that belongs to nothing may be in use after all
    loose: dict[str, str] = field(default_factory=dict)  # such a card → the text of the refusal

    def __post_init__(self) -> None:
        self.legless = no_leg(self.chips)
        r = self.f.read
        for s in self.states:
            for n in r.odd & s.ifaces.keys():
                why = f"{n} has a line that Overvisor does not know"
                for m in s.around(n):  # also what stands on it: its traffic may go another way than the addresses say
                    self.more.setdefault(m, {})[why] = f"What {m} carries is not known: {why}.", n
                for i in s.ifaces.values():
                    if i.name != n and self.led(r.hints.get(n, frozenset()), i):
                        way = f"{why}, and it names {i.name} or an address in its subnet"
                        for m in s.around(i.name):
                            self.more.setdefault(m, {})[way] = f"What {m} carries is not known: {way}.", i.name
        self.not_found = not_found(self.f)
        now = self.states[0]
        for i in now.ifaces.values() if self.not_found else ():
            if i.type == "eth" and not (now.above.get(i.name) or i.addresses or i.gateways or i.dynamic or i.lost):
                self.loose[i.name] = f"it belongs to nothing, {'; '.join(self.not_found[:3])}. That may run over an address on {i.name} that somebody set by hand, which cannot be seen here"
        for s in self.states[:2]:  # a new address has a refusal of its own (`addresses`)
            for i in s.ifaces.values():
                for a, net in self.reached(i):
                    why = f"the subnet {a} of {i.name} is a way to {fwguard.plain(net)}, from where Overvisor or its admins reach the nodes ({self.f.entry(net)})"
                    for m in {i.name} | _reach(i.name, s.below):
                        self.more.setdefault(m, {})[why] = f"{m} carries management: {why}.", i.name
                if near := self.peers(i):
                    why = f"the subnet of {i.name} holds {', '.join(near)}"
                    for m in {i.name} | _reach(i.name, s.below):
                        self.more.setdefault(m, {})[why] = f"{m} carries management: {why}.", i.name
                if i.addresses and not self.f.guards_told:
                    why = f"{i.name} has an address, and firewall_guard.console_sources and firewall_guard.admin_sources are not both set for this cluster in clusters.json"
                    for m in {i.name} | _reach(i.name, s.below):
                        self.more.setdefault(m, {})[why] = f"It cannot be told whether Overvisor or its admins reach the nodes over {m}: {why}.", i.name

    @staticmethod
    def led(hints: frozenset[str], i: Iface) -> bool:
        """Do these words of a line name the interface, or an address in its subnet?"""
        ips = [ip for h in hints if (ip := netcarry.address(h))]
        nets = [ipaddress.ip_interface(a).network for a in i.addresses]
        return bool(hints & {i.name, *i.altnames}) or any(ip.version == n.version and ip in n for ip in ips for n in nets)

    def peers(self, i: Iface) -> list[str]:
        """The other nodes and the gateway, when they are in a subnet of this interface: then the way to them is here, or would be once it is up."""
        nets = [ipaddress.ip_interface(a).network for a in i.addresses]
        them = [(f"the node {r.get('name')}", r.get("ip")) for r in self.f.reads["status"].get("data", []) if r.get("type") == "node" and r.get("name") != self.f.node]
        them += [("the gateway", g) for s in self.states[:2] for x in s.ifaces.values() for g in x.gateways]
        return list(dict.fromkeys(f"{what} ({ip})" for what, v in them if (ip := netcarry.address(v)) and any(ip.version == n.version and ip in n for n in nets)))

    def reached(self, i: Iface) -> list[tuple[Network, Network]]:
        """(its subnet, a network of Overvisor or its admins that overlaps it)"""
        nets = dict.fromkeys(ipaddress.ip_interface(a).network for a in i.addresses)
        return [(a, net) for a in nets for net in self.f.guards if net.version == a.version and net.overlaps(a)]

    def no_use(self, chip: dict) -> bool:
        """Is this only that something is up, and Proxmox knows no use of it? Of a card, `loose` says when that refuses, whether it is said to be up or not."""
        name = chip["detail"].partition(" ")[0]
        return chip["what"] == "unknown" and chip["detail"].endswith(netcarry.NO_USE) and any(name in s.ifaces and s.ifaces[name].type in (*MADE, "eth") for s in self.states)

    def stops(self, chip: dict) -> bool:
        return chip["what"] in STOPS and not self.no_use(chip) and chip["detail"] not in self.legless

    @property
    def after(self) -> State:
        return self.states[-1]

    def around(self, name: str) -> list[str]:
        """The interface first, then the others, in each of the states."""
        found = set().union(*(s.around(name) for s in self.states))
        return [name, *sorted(found - {name}, key=natural)]

    def carries(self, name: str) -> list[dict]:
        said: dict[tuple[str, str], tuple[int, str]] = {}
        for n in self.around(name):
            for c in self.chips.get(n, []):
                key = (c["what"], c["detail"])
                if self.stops(c) and (key not in said or len(c["via"]) < said[key][0]):
                    said[key] = (len(c["via"]), n)
        more: dict[str, str] = {}
        for n in self.around(name):
            for why, (text, _) in self.more.get(n, {}).items():
                more.setdefault(why, text)
            if n in self.loose:
                more.setdefault(n, f"What {n} carries is not known: {self.loose[n]}.")
        return [row("carries", f"What {n} carries is not known: {detail}." if what == "unknown" else f"{n} carries {what}: {detail}.") for (what, detail), (_, n) in said.items()] + [
            row("carries", text) for text in more.values()]

    def members(self, name: str, kind: str) -> list[dict]:
        """The ports or slaves that it does not have now."""
        def of(s: State) -> set[str]:
            return {m for x in (s.ifaces[name].members if name in s.ifaces else ()) if (m := s.named(x) or x)}
        out = []
        kept = set.intersection(*(of(s) for s in self.states[:2]))
        for m in sorted(of(self.after) - kept, key=natural):
            i = self.after.ifaces.get(m)
            word = "slave" if kind == "bond" else "port"
            if i is None:
                out.append(row("member_busy", f"{m} cannot be a {word} of {name}: this node does not list it."))
                continue
            if i.type not in (("eth",) if kind == "bond" else ("eth", "bond", "vlan")):
                out.append(row("member_busy", f"{m} cannot be a {word} of {name}: it is no {'network card' if kind == 'bond' else 'network card, bond or VLAN'}."))
                continue
            why = [f"it stands on {name} itself"] if name in _reach(m, self.after.below) else []
            for s in self.states:
                here = s.ifaces.get(m)
                if here is None:
                    continue
                if here.addresses or here.dynamic:
                    why.append("it has an address")
                if here.gateways:
                    why.append("it has a gateway")
                for up in sorted(s.above.get(m, set()) - {name}, key=natural):
                    why.append(f"{up} stands on it" if s.ifaces[up].type == "vlan" else f"it belongs to {up}")
                if here.lost:
                    why.append(f"it belongs to {here.lost[0]}")
            for c in self.chips.get(m, []):
                if name not in c["via"] and not self.no_use(c) and c["detail"] not in self.legless:
                    why.append(f"it carries {c['what']} ({c['detail']})" if c["what"] != "unknown" else f"what it carries is not known ({c['detail']})")
            why += [*self.more.get(m, {}), *([f"what it carries is not known: {self.loose[m]}"] if m in self.loose else [])]
            out += [row("member_busy", f"{m} cannot be a {word} of {name}: {w}.") for w in dict.fromkeys(why)]
        return out

    def idle(self, node: str, r: Read) -> set[str]:
        """The interfaces of another node that carry nothing, or only migrations. Their addresses may be in the subnet of a new one: else a new network between the nodes
        could be made on the first of them only."""
        chips = netcarry.carries(node, r.ifaces, self.f.carry_reads, self.f.places.get(node, []), r.staged if r.difference is not None else None)
        sides, legless = (state(r.running, r.ifaces), state(r.shown, r.staged)), no_leg(chips)
        return {n for n in {*r.running, *r.shown} if all(c["what"] == "migration" or c["detail"] in legless for c in chips.get(n, [])) and not any(s.around(n) & r.odd for s in sides)}

    def needed(self, name: str) -> list[tuple[Address | None, str, bool]]:
        """Every address that a new one must keep away from. None: it cannot be told which one it is. False at the end: only from the address itself, not from its subnet."""
        out: list[tuple[Address | None, str, bool]] = []

        def add(v: Any, what: str, needed: bool = True) -> None:
            ip = netcarry.address(v)
            out.append((ip, f"{what} ({ip})" if ip else f"{what} is {'not known' if v in (None, '', netdiff.UNKNOWN) else f'a name, {v}'}", needed))
        for n, r in self.f.nodes.items():
            if not isinstance(r, Read):
                continue
            sides = [list(s.ifaces.values()) for s in self.states] if n == self.f.node else [r.ifaces, r.staged]
            idle = set() if n == self.f.node else self.idle(n, r)
            for i in (i for side in sides for i in side if (n, i.name) != (self.f.node, name)):
                for a in i.addresses:
                    add(a.split("/")[0], f"{i.name} on {n}", i.name not in idle)
                for g in i.gateways:
                    add(g, f"the gateway of {i.name} on {n}")
                if i.dynamic:
                    add(None, f"the address of {i.name} on {n}")
        for r in self.f.reads["status"].get("data", []):
            if r.get("type") == "node":
                add(r.get("ip"), f"the node {r.get('name')}")
        for r in self.f.reads["corosync"].get("data", []):
            for k, v in r.items():
                if netcarry.RING_RE.match(str(k)):
                    add(v, f"corosync's link of {r.get('name') or r.get('node')}")
        if device := self.f.reads.get("qdevice", {}).get("data"):
            add(netcarry.quorum_host(device), "the quorum device")
        for s in self.f.reads["storage"].get("data", []):
            for h in netcarry.reached(s):
                add(h, f"the {'backup server' if s.get('type') == 'pbs' else 'storage'} {s.get('storage')}")
        resolvers: dict[str, list[str]] = {}
        for n, r in self.f.reads.get("dns", {}).items():
            for k, v in r.get("data", {}).items():
                if re.fullmatch(r"dns\d", str(k)) and v not in (None, "") and not ((ip := netcarry.address(v)) and ip.is_loopback):
                    resolvers.setdefault(str(v), []).append(n)
        near = [[ipaddress.ip_interface(a).network for a in s.ifaces[name].addresses] if name in s.ifaces and s.ifaces[name].active else [] for s in self.states[:2]]
        for v, them in resolvers.items():
            ip = netcarry.address(v)  # in a subnet that the interface has already, and is up: the way to it does not change
            add(v, f"the DNS server of {', '.join(sorted(them, key=natural))}", not (ip and all(any(ip.version == n.version and ip in n for n in nets) for nets in near)))
        for e in self.f.endpoints:
            try:
                add(urlsplit(e).hostname, "Overvisor's way to the cluster")
            except ValueError:
                add(None, "Overvisor's way to the cluster")
        return list(dict.fromkeys(out))

    def new_addresses(self, name: str) -> list[Any]:
        """The addresses that the interface does not have already in what runs and in what is staged."""
        i = self.after.ifaces.get(name)
        if i is None:
            return []
        kept = set.intersection(*(set(s.ifaces[name].addresses) if name in s.ifaces else set() for s in self.states[:2]))
        return [ipaddress.ip_interface(a) for a in i.addresses if a not in kept]

    def addresses(self, name: str) -> list[dict]:
        new, out = self.new_addresses(name), []
        if new and not self.f.guards_told:
            out.append(row("address_pulls", "It cannot be told whether a new address cuts Overvisor or its admins off: firewall_guard.console_sources and firewall_guard.admin_sources are not "
                                            "set for this cluster in clusters.json."))
        return unique([*out, *self.clashes(name, new)])

    def clashes(self, name: str, new: list[Any]) -> list[dict]:
        """What is wrong with these addresses on this interface."""
        out = []
        for a in new:
            out += [row("address_taken", f"{a.ip} is taken: the guest {title(g)}.") for g in self.f.reads["guests"].get("data", [])
                    if any(netcarry.address(n.get(k, "").split("/")[0]) == a.ip for n in nics(g) for k in ("ip", "ip6"))]  # a container's; that of a VM is not known
            for ip, what, needed in self.needed(name):
                if ip is None:
                    out.append(row("address_taken", f"It cannot be told whether {a} is free: {what}."))
                elif ip == a.ip:
                    out.append(row("address_taken", f"{a.ip} is taken: {what}."))
                elif needed and ip.version == a.version and ip in a.network:
                    out.append(row("address_pulls", f"The subnet {a.network} holds the address of {what}: traffic to it would go out here."))
            for net in self.f.guards:
                if net.version == a.version and net.overlaps(a.network):
                    code = "address_taken" if a.ip in net else "address_pulls"
                    out.append(row(code, f"{a.ip if code == 'address_taken' else a.network} is in, or holds, {fwguard.plain(net)}, from where Overvisor or its admins reach the nodes ({self.f.entry(net)})."))
            for s in self.states:
                for other in s.ifaces.values():
                    for b in other.addresses if other.name != name else ():
                        net = ipaddress.ip_interface(b).network
                        if net.version == a.version and net.overlaps(a.network):
                            out.append(row("address_pulls", f"The subnet {a.network} overlaps {net} of {other.name}."))
        return unique(out)

    def stands_on(self, name: str) -> list[str]:
        """The interfaces that are made of this one, in one of the states."""
        out = []
        for s in self.states:
            # `after` does not have it any more, so what stands on it is asked by name
            for i in s.ifaces.values():
                named = {*i.members, *([i.raw] if i.raw else [])}
                if i.name != name and (name in s.below.get(i.name, ()) or name in named or any(n.rpartition(".")[0] == name for n in named)):
                    out.append(i.name)
        return list(dict.fromkeys(out))

    def in_use(self, name: str) -> list[dict]:
        out = [row("in_use", f"{n} uses {name}.") for n in self.stands_on(name)]
        called = self.called([name])
        for g in self.here():
            if called & set(bridges(g)):
                out.append(row("in_use", f"{'The template' if g.get('template') else 'The guest'} {title(g)} uses {name}."))
        out += [row("in_use", f"The SDN zone {z} uses {name}.") for z in self.zones(called)]
        return unique(out)

    def zones(self, called: set[str]) -> list[str]:
        """The SDN zones on this node whose bridge has one of these names, in what runs or in what waits."""
        return list(dict.fromkeys(str(z.get("zone")) for later in (False, True) for z in netcarry.view(self.f.reads["zones"], later).get("data", [])
                                  if z.get("bridge") in called and netcarry.here(z, self.f.node)))

    def tagged(self, name: str) -> list[dict]:
        """Running guests with a VLAN on a bridge whose "VLAN aware" changes."""
        now, then = (s.shown.get(name) for s in (self.states[0], self.after))
        if now is None or then is None or (now["vlan_aware"] is True) == (then["vlan_aware"] is True):
            return []
        on = [g for g in self.here() if g.get("status") == "running" and any(
            self.states[0].named(n.get("bridge", "")) == name and (n.get("tag") or n.get("trunks")) for n in nics(g, False))]
        if not on:
            return []
        goes = "on" if then["vlan_aware"] is True else "off"
        what = "would stay in the helper bridge from before" if goes == "on" else "would land in the untagged network"
        return [row("tagged_guests", f"VLAN aware of {name} goes {goes} while {listed(on)} {'runs' if len(on) == 1 else 'run'} on it with a VLAN: such a guest {what}. Stop "
                                     f"{'it' if len(on) == 1 else 'them'} first, or change this in Proxmox.")]

    def mtu(self, name: str) -> list[dict]:
        s, out = self.after, []

        def pair(upper: str, lower: str) -> None:
            u, w = s.mtu.get(upper) or PLAIN_MTU, s.mtu.get(lower) or PLAIN_MTU
            if u > w:
                out.append(row("mtu", f"{upper} would have an MTU of {u}, but {lower}, on which it stands, has {w}."))
        for m in sorted(s.below.get(name, ()), key=natural):
            pair(name, m)
        for m in sorted(s.above.get(name, ()), key=natural):
            pair(m, name)
        return out

    def twins(self, name: str) -> list[dict]:
        """Another VLAN with the same number on the same card: Linux takes a number once, so one of the two would be missing."""
        mine = self.after.vlans.get(name)
        if mine is None or all(s.vlans.get(name) == mine for s in self.states[:2]):
            return []
        return [row("exists", f"{o} is VLAN {mine[1]} on {mine[0]} already.") for s in self.states for o, v in s.vlans.items() if o != name and v == mine]

    def called(self, names: Iterable[str]) -> set[str]:
        """Every name that a guest may have for one of these."""
        names = set(names)
        return names | {a for s in self.states for n in names if n in s.ifaces for a in s.ifaces[n].altnames}

    def here(self) -> list[dict]:
        return [g for g in self.f.reads["guests"].get("data", []) if g.get("node") == self.f.node]

    def hidden_bridge(self, name: str) -> list[dict]:
        """A guest runs on a bridge that Proxmox does not list: it stands in a file of interfaces.d, and would be there twice."""
        on = [g for g in self.here() if g.get("status") == "running" and name in bridges(g, False)]
        return [row("exists", f"The guest {title(g)} runs on {name} already, which Proxmox does not list: it is defined in another file.") for g in on]

    def console(self, names: Iterable[str]) -> list[dict]:
        """Is the guest that Overvisor runs on, as clusters.json says, on one of these?"""
        g = self.f.console_guest
        if g is None or g == fwguard.OUTSIDE:
            return []
        says = f"clusters.json says that Overvisor runs on guest {g}"
        it = next((x for x in self.f.reads["guests"].get("data", []) if x.get("vmid") == g), None)
        if it is None or it.get("template") or it.get("status") != "running":
            return [row("console_guest", f"{says}, but that guest {'is not on a node that is online' if it is None else 'is a template' if it.get('template') else 'does not run'}. So it cannot be "
                                         "told whether this change cuts Overvisor off. Correct firewall_guard.console_guest.")]
        if it.get("node") != self.f.node:
            return []
        near = {n for name in names for n in self.around(name)}
        hit = sorted(self.called(near) & set(bridges(it)), key=natural)
        if not hit and (cut := self.cut_off(it)):
            return [row("console_guest", f"Overvisor itself runs on {title(it)}, which {'loses' if cut == 'stay' else 'may lose'} its way out of the node: {CUTS[cut]}. It would cut itself off, and with "
                                         "it the check of the node.")]
        return [row("console_guest", f"Overvisor itself runs on {title(it)}, which is on {b}: it would cut itself off, and with it the check of the node.") for b in hit]

    def takes(self, i: Iface) -> list[dict]:
        """What the interface takes from others once it is up: a bridge or bond its cards, a VLAN the frames of another one with its number. These need not be near it (`around`)."""
        own, out = {i.name} | _reach(i.name, self.after.above), []
        taken = set(self.after.below.get(i.name, ())) if i.type in ("bridge", "bond") else set()
        if at := self.after.vlans.get(i.name):
            near = self.after.around(at[0])
            taken |= {n for s in self.states for n, v in s.vlans.items() if n not in own and v[1] == at[1] and v[0] in near}
        for m in sorted(taken, key=natural):
            for c in self.chips.get(m, []):
                if self.stops(c) and i.name not in c["via"]:
                    out.append(row("carries", f"{i.name} takes {m}, " + (f"and what that carries is not known: {c['detail']}." if c["what"] == "unknown" else f"which carries {c['what']}: {c['detail']}.")))
            out += [row("carries", f"{i.name} takes {m}. {text}") for text, whose in self.more.get(m, {}).values() if whose not in own]
            ups = {u for s in self.states for u in _reach(m, s.above)} - own
            for g in self.here():
                if g.get("vmid") == self.f.console_guest and self.called(ups) & set(bridges(g)):
                    out.append(row("console_guest", f"{i.name} takes {m}, over which {title(g)} reaches the network, and Overvisor itself runs on that guest."))
        return out

    def rising(self, names: Iterable[str]) -> list[dict]:
        """What an apply only brings up (`coming_up`) is no change of anybody's, and can take a way all the same: by an address or a gateway of its own, or by what it `takes`."""
        out = []
        for i in self.coming_up(names):
            got = [f"What {i.name} carries is not known: {c['detail']}." if c["what"] == "unknown" else f"It carries {c['what']} then: {c['detail']}."
                   for c in self.chips.get(i.name, []) if not c["via"] and self.stops(c)]
            got += [text for text, whose in self.more.get(i.name, {}).values() if whose == i.name]
            got += [r["text"] for r in self.clashes(i.name, [ipaddress.ip_interface(a) for a in i.addresses])]
            for r in [*(row("carries", text) for text in got), *self.takes(i)]:
                out.append(row(r["code"], f"Applying brings {i.name} up too, although nobody changes it. {r['text']}"))
        return unique(out)

    def new_port_below(self, name: str) -> list[dict]:
        """A VLAN on a card that becomes a port or slave with the same apply: the bridge or bond would be refused then, so say it now."""
        ups = {u for m in self.after.below.get(name, ()) for u in self.after.above.get(m, ()) if self.after.ifaces[u].type in ("bridge", "bond")}
        return [r for u in sorted(ups, key=natural) for r in self.members(u, self.after.ifaces[u].type)]

    def one(self, op: str, name: str) -> list[dict]:
        """Everything about one interface. op: create, change or delete."""
        kinds = [s.ifaces[name].type for s in reversed(self.states) if name in s.ifaces]
        kind = kinds[0] if kinds else "unknown"
        out = self.carries(name)
        if op == "delete":
            out += self.in_use(name)
            if kind not in MADE:
                out.append(row("read_only", f"{name} cannot be deleted here: only a VLAN, a bridge and a bond can."))
            return unique(out)
        if op == "create":
            out += [row("in_use", f"SDN zone {z} uses this name: applying would bring that zone up too.") for z in self.zones({name})]
        if kind == "bridge":
            out += self.tagged(name)
        out += [*self.twins(name), *self.new_port_below(name)] if kind == "vlan" else self.hidden_bridge(name) if op == "create" and kind == "bridge" else []
        out += self.takes(self.after.ifaces[name]) if name in self.after.ifaces else []
        return unique([*out, *(self.members(name, kind) if kind in ("bridge", "bond") else []), *self.addresses(name), *self.mtu(name)])

    # ---- what is said and does not refuse ----

    def cut_off(self, guest: dict) -> str | None:
        """Does the guest lose its way out of the node by this? "stay", "may", or None. What runs is compared with what would run: only that is what the guest has now."""
        now, then = self.states[0], self.after
        rises = {i.name for i in self.coming_up(())}
        worst = None
        for nic in nics(guest):
            b = now.named(nic.get("bridge", ""))
            if b is None or b not in then.ifaces:
                continue
            old, new = ({s.named(m) or m for m in s.ifaces[b].members} for s in (now, then))
            tags = netcarry.words(f"{nic.get('tag') or ''} {nic.get('trunks') or ''}")
            aware = then.shown[b]["vlan_aware"] is True
            # a VLAN that the bridge does not let through now either is not lost by a change of something else
            other = _lets(now.shown.get(b)) != _lets(then.shown[b])
            if old and not new or aware and other and not all(_within(t, then.shown[b]["vids"] or ALL_VIDS) for t in tags):
                return "stay"
            under = {b} | _reach(b, now.below) | _reach(b, then.below)
            taken = {v for n, v in then.vlans.items() if (n not in now.vlans or n in rises) and v[0] in under - {b}}  # a VLAN on the card takes the frames before the bridge gets them
            if old - new or any(n in then.vlans and n in now.vlans and then.vlans[n] != now.vlans[n] for n in under) or any(_within(str(i), t) for _, i in taken for t in tags):
                worst = "may"
        return worst

    def loop(self, name: str) -> list[dict]:
        """A second card, bond or VLAN goes into a bridge."""
        if self.after.ifaces.get(name) is None or self.after.ifaces[name].type != "bridge":
            return []
        ports = [{s.named(m) or m for m in s.ifaces[name].members} if name in s.ifaces else set() for s in self.states]
        cards = {m for m in ports[-1] if m in self.after.ifaces and self.after.ifaces[m].type in ("eth", "bond", "vlan")}
        if len(cards) < 2 or not cards - (ports[0] & ports[1]):
            return []
        return [row("loop", f"{name} then has the ports {', '.join(sorted(cards, key=natural))}. Two ways into the same network make a loop, which can take the whole network down. Overvisor cannot "
                            "see where a card is plugged in.")]

    def neighbours(self, name: str) -> list[dict]:
        """The addresses of other nodes in the subnet of a new address that are not needed: `addresses` says no to all others."""
        return [row("other_nodes", f"The subnet {a.network} also has the address of {what}: traffic to it goes out here from then on.") for a in self.new_addresses(name)
                for ip, what, needed in self.needed(name) if not needed and ip is not None and ip != a.ip and ip.version == a.version and ip in a.network]

    def coming_up(self, names: Iterable[str]) -> list[Iface]:
        """What is down now, and comes up with the next apply although nobody changes it."""
        return waiting(self.f.read, self.after.ifaces.values(), names)

    def not_started(self, name: str) -> list[dict]:
        """Autostart goes off for something that guests or other interfaces use."""
        then = self.after.shown.get(name)
        if then is None or flag(then["autostart"]) or not any(flag(s.shown[name]["autostart"]) for s in self.states[:2] if name in s.shown):
            return []
        called = self.called([name])
        by = [*sorted(self.after.above.get(name, ()), key=natural), *([listed(on)] if (on := [g for g in self.here() if called & set(bridges(g))]) else [])]
        return [row("autostart_off", f"{name} does not start with the node any more, and is in use by {', '.join(by)}. After the next restart of the node it is missing.")] if by else []

    def warnings(self, names: Iterable[str]) -> list[dict]:
        names = list(names)
        near = {n for name in names for n in self.around(name)}
        called = self.called(near)
        # a new VLAN on a card is felt by the bridge that the card is a port of
        beside = self.called({n for name in [*names, *(i.name for i in self.coming_up(names))] if self.after.vlans.get(name) for s in self.states for low in s.below.get(name, ()) for n in s.around(low)})
        on, off = [], []
        for g in self.here():
            mine = set(bridges(g))
            cut = self.cut_off(g) if mine & (called | beside) else None
            if cut:
                off.append((cut, g))
            elif mine & called:
                on.append(g)
        out = []
        if on:
            one = len(on) == 1
            out.append(row("guests", f"{len(on)} guest{' is' if one else 's are'} on it: {listed(on)}."))
        for cut, text in CUTS.items():
            if them := [g for c, g in off if c == cut]:
                one = len(them) == 1
                out.append(row("guests_cut_off", f"{len(them)} guest{'' if one else 's'} {'may lose' if cut == 'may' else 'loses' if one else 'lose'} the way out of the node for good: {text}. {listed(them)}."))
        if (on or off) and self.f.console_guest is None:
            out.append(row("console_guest_unknown", "It is not stated on which guest Overvisor runs (firewall_guard.console_guest in clusters.json). If it is one of these, this cuts Overvisor off."))
        for n in sorted(near, key=natural):
            for c in (c for c in self.chips.get(n, []) if not c["via"]):
                if c["what"] == "migration":
                    out.append(row("migration", f"{n} carries migrations: {c['detail']}."))
                elif c["detail"] in self.legless:
                    net = netcarry.address(c["detail"].rpartition(" ")[2].partition("/")[0]), c["detail"].removeprefix(netcarry.NO_LEG)
                    if not any(net[0] in ipaddress.ip_interface(a).network for i in self.after.ifaces.values() for a in i.addresses):
                        out.append(row("migration", f"No interface of this node has an address in the migration network yet: {net[1]}."))
                elif self.no_use(c) and n not in self.loose:
                    out.append(row("no_use", f"{n} is up, and Proxmox knows no use of it. An address that somebody set by hand cannot be seen here."))
        for name in names:
            out += [*self.loop(name), *self.neighbours(name), *self.not_started(name)]
        out += [row("comes_up", f"{i.name} starts with the node and is down now: applying brings it up too.") for i in self.coming_up(names)]
        return unique(out)


# how a guest loses its way out (`Guard.cut_off`)
CUTS = {"stay": "no port is left in their bridge, or their VLAN is no longer allowed on it",
        "may": "a port of their bridge goes, or what the bridge stands on changes, or another VLAN takes the number of theirs"}


def waiting(r: Read, ifaces: Iterable[Iface], names: Iterable[str]) -> list[Iface]:
    """Which of these are down now, and come up with the next apply although nobody changes them. names: the ones that somebody changes."""
    names = set(names)
    return [i for i in sorted(ifaces, key=lambda i: natural(i.name)) if i.name in r.shown and i.name not in names and flag(r.shown[i.name]["autostart"]) and not i.active]


def nics(guest: dict, waiting: bool = True) -> list[dict[str, str]]:
    """The network cards. waiting: also as they will be after its next start (app/netwrite.py marks these)."""
    nets = (guest.get("nets") or {}).get("data")
    return [dict(p.split("=", 1) for p in v.split(",") if "=" in p) for k, v in nets.items() if isinstance(v, str) and (waiting or not k.endswith("(waits)"))] if isinstance(nets, dict) else []


def bridges(guest: dict, waiting: bool = True) -> list[str]:
    return [n["bridge"] for n in nics(guest, waiting) if n.get("bridge")]


def _lets(shown: dict | None) -> tuple[bool, frozenset[str]] | None:
    """What decides which VLANs a bridge lets through: whether it is VLAN aware, and its list."""
    if shown is None:
        return None
    aware = shown["vlan_aware"] is True
    return aware, frozenset(netcarry.words(shown["vids"] or ALL_VIDS)) if aware else frozenset()


def _within(numbers: str, ranges: str) -> bool:
    """Is "20" or "20-30" one of "2-4094", "2 10-20"? What is no number is not."""
    a, _, b = numbers.partition("-")
    spans = [(int(x), int(y or x)) for x, _, y in (w.partition("-") for w in netcarry.words(ranges)) if x.isdigit() and (y or x).isdigit()]
    return a.isdigit() and (b or a).isdigit() and any(x <= int(a) and int(b or a) <= y for x, y in spans)


def listed(guests: list[dict]) -> str:
    more = len(guests) - GUESTS_SHOWN
    return ", ".join(title(g) for g in guests[:GUESTS_SHOWN]) + (f" and {more} more" if more > 0 else "")


def title(guest: dict) -> str:
    return f"{guest['name']} ({guest['vmid']})" if guest.get("name") else str(guest.get("vmid"))


def _states(f: Facts, after: tuple[dict[str, dict], list[Iface]] | None) -> list[State]:
    r = f.read
    return [state(r.running, r.ifaces), state(r.shown, r.staged), *([state(*after)] if after else [])]


def change(f: Facts, op: str, name: str, after: tuple[dict[str, dict], list[Iface]]) -> tuple[list[dict], list[dict]]:
    """(refused, warnings) for one change. after: netstate.view of the rows as they would be staged then."""
    out = whole(f)
    if not isinstance(f.nodes.get(f.node), Read):
        return out, []
    if op != "create" and name in f.read.locked:
        out.append(row("read_only", f"{name} is read only here: {f.read.locked[name]}."))
    g = Guard(f, _states(f, after), chips_of(f, after[1]))
    return unique([*out, *g.console([name]), *g.one(op, name)]), g.warnings([name])


def rewrites(rows: list[dict], name: str, values: dict | None) -> list[dict]:
    """What Proxmox changes in the rest of the file with every write (read in Interfaces.pm of 9.3.1): the slaves of each bond start with the node then, and some options are never
    written back. rows: what is staged now, `plain` keys. The slaves of the bond that is changed itself are part of the change."""
    named = {a: r["iface"] for r in rows for a in [r["iface"], *(r["altnames"] if isinstance(r.get("altnames"), list) else [])]}
    by, mine = {r["iface"]: r for r in rows}, set((values or {}).get("slaves", ()))
    out = {r["iface"] for r in rows if any(r.get(k) not in (None, "") for k in LOST) or r.get("type") == "bridge" and r.get("bridge_disable_mac_learning") not in (None, "")}
    for r in rows:
        if r.get("type") == "bond" and r["iface"] != name:
            out |= {n for m in netcarry.words(r.get("slaves")) if (n := named.get(m)) and m not in mine and not flag(by[n].get("autostart", 0))}
    out.discard(name)
    if not out:
        return []
    them = sorted(out, key=natural)
    return [row("rewrites", f"Proxmox would also change {', '.join(them)} when it writes the file. Save the network of the node once in Proxmox first.")]


# ---- what is staged, whoever staged it ----

def touched(r: Read) -> dict[str, str]:
    """Interface → create, change or delete: what applying would do to it."""
    if r.difference is None:
        return {}
    words = {"new": "create", "changed": "change", "removed": "delete"}
    out = {}
    for n in sorted({*r.shown, *r.running}, key=natural):
        now, then = r.running.get(n), r.shown.get(n)
        by = "delete" if then is None else "create" if now is None else "change" if any(now[k] != then[k] for k in FIELDS) else None
        got = by or words.get(r.difference.state.get(n, ""))
        if got:
            out[n] = got
    return out


def strange(changes: Any) -> list[dict]:
    """The lines of the difference that no change of an interface explains. A line that only moved is none."""
    if not isinstance(changes, str):
        return [row("not_understood", "Proxmox's difference is no text.")]
    sides: dict[str, int] = {}
    out, started = [], False
    for line in changes.split("\n"):
        started = started or bool(netdiff.HUNK_RE.match(line))
        if not started or line[:1] not in ("+", "-"):
            continue
        body = line[1:].strip()
        words = body.split()
        if CUT in line:
            out.append(row("hidden", "A line of the difference has something in it that Overvisor does not show, so nobody could check it here."))
        if line[0] == "+" and ("<%" in body or "${" in body or body.startswith("%") or body.endswith("\\")):
            out.append(row("not_understood", "A new line of the file has signs in it that ifupdown2 may run as a program."))
        if words and (words[0] in WORDS_OUTSIDE or words[0].startswith("allow-") and words[0] != "allow-auto"):
            sides[body] = sides.get(body, 0) + (1 if line[0] == "+" else -1)
    # Proxmox never lists lo, so only the lines say that it changes
    named, _, auto, _ = netdiff.parse(changes)
    if any(n == "lo" and (p.touched or p.cut) for (n, _), p in named.items()) or len(set(auto.get("lo", [False]))) == 2:
        out.append(row("not_understood", "The difference changes lo, the node's own loopback, which Overvisor does not judge."))
    for words in (words for words, n in sides.items() if n):
        first = words.split()[0]
        out.append(row("not_understood", f"The difference changes a line that belongs to no interface: {first}." + (
            " Proxmox writes auto instead of it whenever it writes the file: apply that once in Proxmox." if first == "allow-hotplug" else "")))
    return unique(out)


def staged(f: Facts, changes: Any) -> tuple[list[dict], list[dict]]:
    """(refused, warnings) for applying what is staged. changes: the difference as Proxmox gave it, with nothing cut out."""
    out = whole(f)
    if not isinstance(f.nodes.get(f.node), Read):
        return out, []
    r = f.read
    if r.difference is None:
        return out, []
    names = touched(r)
    out += strange(changes)
    if r.hidden:
        out.append(row("hidden", "A line of the difference has something in it that Overvisor does not show, so nobody could check it here."))
    if isinstance(changes, str):  # Proxmox does not list it, so it stands in another file
        out += [row("not_understood", f"The difference changes whether {n} starts with the node, and Proxmox does not list {n}.") for n, (was, then) in netdiff.parse(changes)[2].items()
                if was != then and n != "lo" and n not in names and n not in r.shown and n not in r.running]
    if not names:
        out.append(row("not_understood", "Something is staged, but no interface changes by it."))
    g = Guard(f, _states(f, (r.shown, r.staged)), chips_of(f))
    for n, op in names.items():
        if n in r.locked:
            out.append(row("read_only", f"{n} is changed, but it is not for Overvisor to apply: {r.locked[n]}."))
        out += g.one(op, n)
    out += [*g.console(names), *g.rising(names)]
    return unique(out), g.warnings(names)


# ---- for the menus of the page ----

def menu(no: dict | None, rest: dict | None) -> dict:
    """`edit` of one object. no: the row that stands against a change, rest: the one against its deletion."""
    return {"can": no is None, "code": no["code"] if no else None, "why": no["text"] if no else None, "delete": rest is None, "delete_code": rest["code"] if rest else None, "delete_why": rest["text"] if rest else None}


def menus(f: Facts, chips: Chips) -> dict[str, dict]:
    """Interface → its `menu`, from the reads of the page. chips: what the page shows. The guard of a write reads everything again."""
    r = f.read
    g = Guard(f, _states(f, None), chips)
    out = {}
    for n in {*r.shown, *r.running}:
        if n not in r.shown:
            why = delete = row("read_only", "It is taken away in what is staged.")
        else:
            no = [row("read_only", f"Read only: {r.locked[n]}.")] if n in r.locked else g.carries(n)
            why = no[0] if no else None
            rest = [] if no else g.one("delete", n)
            delete = why or (rest[0] if rest else None)
        out[n] = menu(why, delete)
    return out


def with_edit(data: dict, f_of: Any, off: tuple[str, str] | None) -> dict:
    """The answer of GET /network with `edit` in every node and interface. f_of: node → Facts, None for one that was not read. off: (code, text), why nothing can be changed at all."""
    for n in data["nodes"]:
        f = f_of(n["node"])
        no = whole(f) if f else []
        why = row(*off) if off else row("node_offline", f"{n['node']} is offline.") if n["state"] == "offline" else row("partial", "The network of this node could not be read.") if f is None else no[0] if no else None
        n["edit"] = {"can": why is None, "code": why["code"] if why else None, "why": why["text"] if why else None, "digest": f.read.digest if f else None}
        rows = menus(f, {i["iface"]: i["carries"] for i in n["interfaces"]}) if f and why is None else {}
        for i in n["interfaces"]:
            i["edit"] = rows.get(i["iface"]) or menu(why, why)
    return data


# ---- values, and the rows they make ----

def values_of(r: dict) -> dict:
    """A row (`plain` keys) in the form in which a change sends it."""
    kind = r.get("type")
    comment = r.get("comments")
    out = {"mtu": netstate.number(r.get("mtu")), "autostart": bool(flag(r.get("autostart", 0))), "comment": comment.strip() or None if isinstance(comment, str) else None}
    if kind != "eth":
        out |= {"cidr": r.get("cidr") or None, "cidr6": r.get("cidr6") or None}
    if kind == "vlan":
        name = r["iface"]
        out |= {"raw_device": r.get("vlan_raw_device") or name.rpartition(".")[0], "id": netstate.number(r.get("vlan_id")) or netstate.number(re.sub(r"^.*?([0-9]+)$", r"\1", name))}
    elif kind == "bridge":
        aware = "bridge_vlan_aware" in r and flag(r["bridge_vlan_aware"]) is not False
        out |= {"ports": sorted(netcarry.words(r.get("bridge_ports"))), "vlan_aware": aware, "vids": (" ".join(netcarry.words(r.get("bridge_vids"))) or ALL_VIDS) if aware else None}
    elif kind == "bond":
        mode = r.get("bond_mode") or "balance-rr"
        out |= {"slaves": sorted(netcarry.words(r.get("slaves"))), "mode": mode, "hash": (r.get("bond_xmit_hash_policy") or None) if mode in HASHED else None,
                "primary": (r.get("bond_primary") or None) if mode == "active-backup" else None}
    return out


ALL_VIDS = "2-4094"  # what Proxmox writes for a VLAN-aware bridge without a list
HASHED = ("balance-xor", "802.3ad")
# a value → the key of Proxmox's call; both forms of a key are the same in the rows
KEYS = {"mtu": "mtu", "autostart": "autostart", "comment": "comments", "cidr": "cidr", "cidr6": "cidr6", "raw_device": "vlan-raw-device", "id": "vlan-id", "ports": "bridge_ports",
        "vlan_aware": "bridge_vlan_aware", "vids": "bridge_vids", "slaves": "slaves", "mode": "bond_mode", "hash": "bond_xmit_hash_policy", "primary": "bond-primary"}


def params(values: dict) -> dict[str, Any]:
    """The values as Proxmox takes them. Without what is not set: `bridge_vlan_aware=0` would turn it on, because Proxmox asks only whether the key is there."""
    out: dict[str, Any] = {}
    for k, v in values.items():
        if k == "autostart":
            out[KEYS[k]] = v
        elif v not in (None, False, []):
            out[KEYS[k]] = " ".join(v) if isinstance(v, list) else v
    return out


def gone(before: dict, values: dict) -> list[str]:
    """The keys to be taken out: what is set now and is not in the new values."""
    return sorted(params(before).keys() - params(values).keys())


def after_rows(rows: list[dict], op: str, name: str, kind: str, values: dict | None) -> list[dict]:
    """The rows (`plain` keys) as Proxmox would stage them after the change."""
    old = next((r for r in rows if r["iface"] == name), {"iface": name, "type": kind})
    out = [dict(r) for r in rows if r["iface"] != name]
    if op == "delete":
        return out
    new = {k: v for k, v in old.items() if k not in {netdiff_key(x) for x in KEYS.values()} | {"address", "netmask", "address6", "netmask6", "method", "method6", "families"}}
    new |= {netdiff_key(k): 1 if v is True else 0 if v is False else v for k, v in params(values).items()}
    for tail, family in (("", "inet"), ("6", "inet6")):
        cidr = new.get("cidr" + tail)
        new["method" + tail] = "static" if cidr else "manual"
        if cidr:
            new["address" + tail], _, new["netmask" + tail] = cidr.partition("/")
            new.setdefault("families", []).append(family)
    new.setdefault("families", ["inet"])
    if values.get("vlan_aware") and not values.get("vids"):
        new["bridge_vids"] = ALL_VIDS
    out.append(new)
    if kind == "bond":
        for r in out:
            if r["iface"] in values["slaves"]:
                r["autostart"] = 1  # Proxmox does this to every slave
    return out


def netdiff_key(k: str) -> str:
    return k.replace("-", "_")


MOVES = {"priority", "active", "exists", "altnames", "families"}  # these change by themselves, or because Proxmox writes the file anew


def _same(r: dict) -> dict:
    """A row in the form in which two readings of the same interface are compared."""
    out = {k: v for k, v in r.items() if k not in MOVES and v not in (None, "", [])}
    out["autostart"] = bool(flag(r.get("autostart", 0)))
    if r.get("type") in netstate.CHANGED:
        out |= {f"={k}": v for k, v in values_of(r).items()}
        for k in {netdiff_key(x) for x in KEYS.values()} | {"address", "netmask", "address6", "netmask6"}:
            if k != "autostart":
                out.pop(k, None)
        for k, usual in (("bond_miimon", "100"), ("bridge_stp", "off"), ("bridge_fd", "0"), ("method", "manual"), ("method6", "manual")):
            if str(out.get(k)) == usual:
                out.pop(k)
    return out


def differs(expected: list[dict], got: list[dict]) -> list[str]:
    """After staging: what is not as it should be, in words. Empty: every interface but the one that was changed is as before, and that one is as it was sent."""
    want, have = ({r["iface"]: _same(r) for r in rows} for rows in (expected, got))
    out = []
    for n in sorted({*want, *have}, key=natural):
        if n not in have:
            out.append(f"{n} is not there")
        elif n not in want:
            out.append(f"{n} is there, and should not be")
        else:
            keys = sorted({k.lstrip("=") for k in want[n].keys() | have[n].keys() if want[n].get(k) != have[n].get(k)})
            if keys:
                out.append(f"{n}: {', '.join(keys)}")
    return out


# ---- the way back by hand ----

def lines_back(rows: list[dict], changes: str) -> list[str]:
    """The `+` and `-` lines of the difference, each below the paragraph that it belongs to."""
    out: list[str] = []
    for hunk in re.split(r"(?m)^(?=@@ )", changes)[1:]:
        lines = hunk.rstrip("\n").split("\n")
        _, nameless, _, _ = netdiff.parse(hunk.rstrip("\n"))  # a piece may begin in the middle of a paragraph
        fits = netdiff.places(rows, nameless[0]) if nameless else []
        # the paragraph we are in, as a line of the file, on each side: a paragraph that goes stands only in the old file
        heads = dict.fromkeys("+-", f"iface {fits[0]}" if len(fits) == 1 else None)
        told = None
        for line in lines[1:]:
            words, sides = line[1:].split(), line[0] if line[:1] in ("+", "-") else "+-"
            begins = words[:1] in (["iface"], ["auto"])
            if begins:
                heads |= dict.fromkeys(sides, line[1:].strip() if words[0] == "iface" else None)
            if len(sides) == 1:
                head = heads[sides]
                if head and not begins and told != head:
                    out.append(f"  {head}")
                told = head
                out.append(line)
            if not words and sides != "-":  # as netdiff.parse has it: in the file from before, an empty line may stand inside a paragraph
                heads |= dict.fromkeys(sides, None)
    return out


def recovery(f: Facts, changes: str) -> list[dict]:
    """The steps on the node's own console. changes: the difference before the apply, with its secrets cut out."""
    r = f.read
    gateway = next((g for i in r.ifaces for g in i.gateways if netcarry.address(g)), None)
    steps = [("Keep a copy of the new file.", "cp /etc/network/interfaces /root/interfaces.new-state", []),
             ("Edit the file: take out the lines with a + in front, and put back the lines with a - in front, without the sign, in the same place: "
              "in the paragraph that stands above them. The lines without a sign show the place.",
              "nano /etc/network/interfaces", lines_back(f.rows, changes)),
             ("Load the file.", "ifreload -a", [])]
    if up := [i.name for i in waiting(r, r.staged, touched(r))]:  # the file from before has it too, so loading that does not take it down
        steps.append((f"{', '.join(up)} came up too: take {'it' if len(up) == 1 else 'them'} down.", f"ifdown {' '.join(map(shlex.quote, up))}", []))
    if gateway:
        steps.append(("Does the gateway answer?", f"ping -c 3 {gateway}", []))
    steps.append(("Is the node back in the cluster?", "pvecm status", []))
    return [{"text": t, "command": c, "lines": lines} for t, c, lines in steps]
