# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: may Overvisor change this zone, VNet or subnet, and may what waits be applied? Pure: what was read in, `refused` and `warnings` out, no I/O
(app/sdnwrite.py reads, app/sdnmodel.py says what Proxmox writes on a node). The codes are in api/README.md.

**An apply loads the network of every node again, all at the same time, so the risk is that the whole cluster is cut off. An answer is "no" whenever it cannot be told.** Every node is judged, in what
runs, in what is staged and in what would be staged then. What a node's interfaces carry, whether an address is free and what else an apply brings up is asked of app/netguard.py, which gets the VNets with
the addresses that Proxmox does not list."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
from dataclasses import dataclass, field, replace
from typing import Any, Iterable

from . import fwuse, netcarry, netguard, sdnmodel, sdnstate
from .netcarry import Iface, natural
from .netguard import PLAIN_MTU, Facts, Guard, bridges, listed, nics, row, title, unique
from .redact import redact
from .sdnmodel import ON_BRIDGE, TYPES, VXLAN_MORE, WORDS, Obj, Side, on

LINUX_NAME = 15
# Names that Linux, ifupdown2 or Proxmox give to something else, or that a card may get
# (a VNet called vlan30 or br10 is fine: that no node has such an interface is asked too). A zone never becomes an interface of its name.
RESERVED = re.compile(r"(?:lo|all|default|none|any)|(?:vmbr|bond|eth|eno|ens|enp|tap|veth|fwbr|fwpr|fwln|docker|wg|tun|ib|wl|ww|sl)[0-9].*|enx[0-9a-f]+", re.IGNORECASE)
OTHERS = {"controllers": "controller", "fabrics": "part of a fabric", "route-maps": "route map", "prefix-lists": "prefix list"}


@dataclass
class World:
    """Everything that is judged. nodes: every node that was read → its Facts."""
    nodes: dict[str, Facts]
    states: dict[str, bool]  # node → online
    running: Side
    staged: Side
    waiting: dict[str, int | None]  # kind of sdnstate.OTHERS → how many wait; None: not read
    unread: list[str] = field(default_factory=list)  # in words: lists of SDN that could not be read
    firewall: fwuse.State | None = None  # read only when something is deleted; `unread` in it refuses
    faults: list[tuple[str, str]] = field(default_factory=list)  # (zone, node) with an error now
    guests: list[dict] | None = None  # for the page, which has no `nodes`

    def all_guests(self) -> list[dict]:
        return self.guests if self.guests is not None else self.any.reads["guests"].get("data", []) if self.any else []

    @property
    def any(self) -> Facts | None:
        return next(iter(self.nodes.values()), None)


NONE = "none"  # the mark of a kind of OTHERS that this Proxmox does not have


def mark(raw: Any, key: bytes) -> str:
    """Of one answer of Proxmox, without its secrets: the pages' cache does not have them either."""
    return hmac.new(key, json.dumps(redact(raw), sort_keys=True, separators=(",", ":")).encode(), hashlib.sha256).hexdigest()


def digest(reads: dict, key: bytes) -> str | None:
    """What a change is compared by: every list of SDN with what waits. None: one could not be read. reads: as for `world`, and each kind of OTHERS with its `mark`."""
    lists = [reads["zones"], reads["vnets"], *(reads[k] for k in OTHERS)]
    names = sorted(sdnstate.names(reads["vnets"]))
    below = [reads["subnets"].get(v, {"error": "pve_error"}) for v in names]
    if any("error" in r for r in (*lists, *below)):
        return None

    def rows(read: dict, name: str) -> list[dict]:
        return sorted(read["data"], key=lambda r: str(r.get(name)))
    return mark([rows(reads["zones"], "zone"), rows(reads["vnets"], "vnet"), [[v, rows(r, "subnet")] for v, r in zip(names, below)], [reads[k]["mark"] for k in OTHERS]], key)


def world(reads: dict, states: dict[str, bool], nodes: dict[str, Facts], firewall: fwuse.State | None = None, guests: list[dict] | None = None) -> World:
    """reads: zones, vnets, resources, each kind of OTHERS ({"data": how many wait}), subnets (VNet → read) and runs, each {"data"} or {"error"}, as app/sdnstate.py has them."""
    unread = [what for what, k in (("The SDN zones", "zones"), ("The VNets", "vnets"), ("The list of the cluster", "resources")) if "error" in reads[k]]
    below = sdnstate.placed({v: reads["subnets"].get(v, {"error": "pve_error"}) for v in sdnstate.names(reads["vnets"])}, reads["runs"])
    unread += [f"The subnets of {v}" for v, r in below.items() if "error" in r]
    if len(below) < len(reads["vnets"].get("data", [])):
        unread.append("The name of a VNet")
    running, staged_ = sdnmodel.sides(reads["zones"].get("data", []), reads["vnets"].get("data", []), {v: r["data"] for v, r in below.items() if "data" in r}, reads["resources"])
    faults = sorted(at for at, s in sdnstate.zone_states(reads["resources"]).items() if s == "error" and states.get(at[1]))
    return World(nodes, states, running, staged_, {k: reads[k].get("data") for k in OTHERS}, unread, firewall, faults, guests)


def whole(w: World) -> list[dict]:
    out = [row("partial", f"{x} could not be read.") for x in w.unread] + [row("partial", f"SDN's {k.replace('-', ' ')} could not be read.") for k, n in w.waiting.items() if n is None]
    if w.any is None:
        off = sorted((n for n, up in w.states.items() if not up), key=natural)
        return unique([*out, *([row("node_offline", f"Offline: {', '.join(off)}. Every node must be online.")] if off else []), row("partial", "No node's network could be read.")])
    return unique([*out, *netguard.whole(w.any)])


def whose(zone: Obj | None, w: World) -> list[str]:
    """The nodes that a zone is on."""
    return [n for n in sorted(w.nodes, key=natural) if on(zone, n)]


# ---- a node with the VNets as they are ----

def with_vnets(ifaces: Iterable[Iface], side: Side, f: Facts, known: set[str]) -> list[Iface]:
    """The interfaces of the node with its VNets as this side has them, with the addresses that Proxmox does not list. known: every VNet that is in the lists; another one stays as it is."""
    return [*(i for i in ifaces if i.type != "vnet" or i.name not in known), *(Iface(n, "vnet", addresses=a) for n, a in sdnmodel.gateways(side, f).items())]


NOTHING = netguard.netdiff.Staged([], {}, {}, True)
VNET = {"type": "vnet", "autostart": True, "mtu": None, "vlan": None, "vids": None}


@dataclass
class Node:
    """The questions about one node. staged: what waits now, after: what would be."""
    f: Facts  # as it was read
    running: Side
    staged: Side
    after: Side

    def __post_init__(self) -> None:
        self.sides = (self.running, self.staged, self.after)
        self.known = {v for s in self.sides for v in s.vnets}
        r = self.f.read
        rows = [with_vnets(ifaces, s, self.f, self.known) for ifaces, s in zip((r.ifaces, r.staged, r.staged), self.sides)]
        shown = [{**base, **{v: {**VNET, "vlan_aware": o.values["vlanaware"] is True} for v, o in s.vnets.items()}} for base, s in zip((r.running, r.shown, r.shown), self.sides)]
        # `difference`: as if the node had something staged, also when only SDN has: then app/netguard.py looks at both states
        seen = replace(self.f, nodes={**self.f.nodes, self.f.node: replace(r, ifaces=rows[0], staged=rows[1], running=shown[0], shown=shown[1], difference=r.difference or NOTHING)})
        chips: netguard.Chips = {}
        for ifaces, s in zip(rows, self.sides):
            for n, them in self.carries(ifaces, s).items():
                chips.setdefault(n, []).extend(c for c in them if c not in chips.get(n, []))
        self.guard = Guard(seen, [netguard.state(x, y) for x, y in zip(shown, rows)], chips)

    def carries(self, ifaces: list[Iface], side: Side) -> netguard.Chips:
        """The chips as they are when this side of SDN runs."""
        reads = {**self.f.carry_reads, "zones": {"data": _rows(side, "zone")}, "vnets": {"data": _rows(side, "vnet")}}
        return netcarry.carries(self.f.node, ifaces, reads, self.f.places.get(self.f.node, []))

    def names(self) -> dict[str, str]:
        """Every name in use on this node outside of SDN → how it is written."""
        out = {}
        for i in (*self.f.read.ifaces, *self.f.read.staged):
            if i.type not in netcarry.SDN_TYPES:
                out |= {n.lower(): n for n in (i.name, *i.altnames, *i.members)}
        return out

    def stack(self, bridge: str) -> set[str]:
        """The bridge and all that it stands on, in what runs and in what is staged."""
        return set().union(*({bridge} | netguard._reach(bridge, s.below) for s in self.guard.states[:2]))

    def ways(self) -> list[str]:
        """Which of the node's own ways would be over another interface than now."""
        def of(side: Side) -> set[tuple[str, str, str]]:
            got = self.carries(with_vnets(self.f.read.ifaces, side, self.f, self.known), side)
            return {(n, c["what"], c["detail"]) for n, them in got.items() for c in them if c["what"] in netguard.STOPS and c["what"] not in ("sdn", "unknown")}
        now, then = of(self.running), of(self.after)
        return [f"{what} ({detail}) would not go over {n} any more" for n, what, detail in sorted(now - then)] + [f"{what} ({detail}) would go over {n}" for n, what, detail in sorted(then - now)]


def _rows(side: Side, kind: str) -> list[dict]:
    """The list as Proxmox gives it when nothing waits."""
    return [{kind: o.id, **{k.replace("_", "-"): ",".join(v) if isinstance(v, list) else v for k, v in o.values.items() if v not in (None, False)}, "type": o.type if kind == "zone" else "vnet"}
            for o in side.of(kind).values()]


# ---- what a VNet or zone takes on a bridge ----

@dataclass(frozen=True)
class Takes:
    """A VLAN number on a bridge. `whose`: the object that has it."""
    whose: Obj
    bridge: str
    tag: int


def takes(side: Side, o: Obj) -> Takes | None:
    zone = side.zone_of(o)
    if zone is None or zone.odd or o.odd:
        return None
    if o.kind == "vnet" and zone.type == "vlan" and o.values["tag"]:
        return Takes(o, zone.values["bridge"], o.values["tag"])
    return Takes(o, zone.values["bridge"], zone.values["tag"]) if o.kind == "zone" and zone.type == "qinq" else None


def all_takes(side: Side, node: str) -> list[Takes]:
    return [t for o in (*side.zones.values(), *side.vnets.values()) if on(side.zone_of(o), node) and (t := takes(side, o))]


def tag_taken(n: Node, t: Takes) -> list[dict]:
    """Is the number, or a name that Proxmox makes with it, in use on this node?"""
    node, bridge, tag = n.f.node, t.bridge, t.tag
    out, names, cards = [], n.names(), sdnmodel.cards_of(n.f, bridge)
    aware = sdnmodel._aware(n.f, bridge)
    who = f"{t.whose.title} would use"
    made = {f"{bridge}.{tag}", f"{bridge}v{tag}", *(f"{c}.{tag}" for c in cards)}
    for name in sorted(made, key=natural):
        if name.lower() in names:
            out.append(row("tag_taken", f"{who} the name {name}, and {node} has an interface of this name: it would be taken into the VNet, with everything that runs over it."))
        elif len(name) > LINUX_NAME and (name.startswith(f"{bridge}.") if aware else not name.startswith(f"{bridge}.")):
            out.append(row("tag_taken", f"{who} the name {name} on {node}, and Linux takes at most {LINUX_NAME} characters."))
    stack = n.stack(bridge)
    for s in n.guard.states[:2]:
        for name, (raw, number_) in s.vlans.items():
            if number_ == tag and raw in stack and name.lower() not in {x.lower() for x in made}:
                out.append(row("tag_taken", f"{who} VLAN {tag} on {bridge}, and {node} has it already as {name} on {raw}."))
    if tag == 1 and aware:
        out.append(row("tag_taken", f"{who} VLAN 1 on {bridge}, which is the untagged network of a VLAN-aware bridge: what {node} itself sends on {bridge} is in it."))
    for other in (x for side in n.sides for x in all_takes(side, node)):
        if (other.whose.kind, other.whose.id) != (t.whose.kind, t.whose.id) and other.tag == tag and stack & n.stack(other.bridge):
            out.append(row("tag_taken", f"{who} VLAN {tag} on {bridge}, and {other.whose.title} has it on {node} already" + (" (it runs still, or waits)." if n.after.of(other.whose.kind).get(other.whose.id) != other.whose else ".")))
    guests = [g for g in n.guard.here() if g.get("status") == "running" and any(x.get("bridge") == bridge and str(tag) in netcarry.words(f"{x.get('tag') or ''} {(x.get('trunks') or '').replace(';', ' ')}")
                                                                              for x in nics(g, False))]
    if guests and not aware:
        out.append(row("tag_taken", f"{who} VLAN {tag} on {bridge}, which {listed(guests)} on {node} already {'uses' if len(guests) == 1 else 'use'} there."))
    for g in n.guard.here():
        if g.get("vmid") == n.f.console_guest and any(x.get("bridge") == bridge and (netguard._within(str(tag), f"{x.get('tag') or ''} {(x.get('trunks') or '').replace(';', ' ')}"))
                                                      for x in nics(g)):
            out.append(row("console_guest", f"Overvisor itself runs on {title(g)}, which has VLAN {tag} on {bridge}: it would cut itself off."))
    return out


# ---- one object ----

def after_side(side: Side, op: str, kind: str, id_: str, values: dict | None, type_: str | None = None, vnet: str | None = None) -> Side:
    """What is staged after the change."""
    old = side.of(kind).get(id_)
    if op == "delete":
        return side.without(kind, id_)
    return side.plus(replace(old, values=values) if old else Obj(kind, id_, values, type_, vnet))


def locked(side: Side, o: Obj) -> str | None:
    """Why Overvisor does not change this object."""
    if o.odd:
        return f"{o.title} is read only here: {o.odd}."
    if o.kind == "zone":
        return None
    vnet = o if o.kind == "vnet" else side.vnets.get(o.vnet or "")
    zone = side.zone_of(o)
    if vnet is None or zone is None:
        return f"{o.title} is read only here: its {'VNet' if vnet is None else 'zone'} is not listed."
    if vnet.odd:
        return f"{o.title} is read only here: of its VNet {vnet.id}, {vnet.odd}."
    if zone.odd:
        return f"{o.title} is read only here: of its zone {zone.id}, {zone.odd}."
    if o.kind == "vnet" and zone.type != "simple" and not o.values["tag"]:
        return f"{o.title} is read only here: it has no tag."
    if o.kind == "vnet" and zone.type == "simple" and o.values["tag"]:
        return f"{o.title} is read only here: it has a tag in a Simple zone."
    return None


def taken_names(w: World, op: str, kind: str, id_: str) -> list[dict]:
    """Is the name of something new free?"""
    if op != "create":
        return []
    if kind == "subnet":
        return [row("exists", f"The subnet {id_} is there already, in what runs or in what is staged. If it waits to be deleted, apply that first.")] if id_ in w.running.subnets or id_ in w.staged.subnets else []
    out = []
    if any(id_.lower() == x.lower() for s in (w.running, w.staged) for x in s.of(kind)):
        out.append(row("exists", f"There is a {WORDS[kind]} {id_} already, in what runs or in what is staged. If it waits to be deleted, apply that first."))
    if kind == "vnet" and RESERVED.fullmatch(id_):
        out.append(row("exists", f"{id_} is a name that a network card, a bridge or Linux itself uses."))
    for n, f in sorted(w.nodes.items(), key=lambda x: natural(x[0])):
        have = {x.lower() for i in (*f.read.ifaces, *f.read.staged) if kind == "vnet" and i.type not in netcarry.SDN_TYPES for x in (i.name, *i.altnames, *i.members)}
        if id_.lower() in have:
            out.append(row("exists", f"{n} has an interface called {id_}."))
        if kind == "vnet" and (them := [g for g in f.reads["guests"].get("data", []) if g.get("node") == n and id_ in bridges(g)]):
            out.append(row("exists", f"{listed(them)} on {n} {'has' if len(them) == 1 else 'have'} a network card on {id_} already, which is no VNet: it would start to work with this one."))
    return unique(out)


def named_in_firewall(state: fwuse.State, o: Obj) -> list[str]:
    """Where a rule or an IP set names a VNet or a subnet, in words."""
    sets = re.compile(rf"\+sdn/{re.escape(o.id if o.kind == 'vnet' else o.vnet or '')}-", re.IGNORECASE)
    net = None if o.kind == "vnet" else ipaddress.ip_network(o.values["cidr"], strict=False)

    def hit(v: Any) -> bool:
        for part in v.split(",") if isinstance(v, str) else ():
            part = part.strip()
            if sets.match(part.replace(" ", "")):
                return True
            if net is not None and not part.startswith("+"):
                try:
                    if ipaddress.ip_network(part.lstrip("!").strip(), strict=False) == net:
                        return True
                except ValueError:
                    pass
        return False

    def rule(r: dict) -> bool:
        return hit(r.get("source")) or hit(r.get("dest")) or o.kind == "vnet" and str(r.get("iface")) == o.id
    out = []
    lists = [("the cluster", state.cluster), *((f"the node {n}", r) for n, r in state.nodes.items()), *((f"the security group {g}", r) for g, r in state.groups.items()),
             *((f"the VNet {v}", r) for v, r in state.vnets.items() if (v, o.kind) != (o.id, "vnet")), *((fwuse.title(g.vmid, g.name), g.rules) for g in state.guests)]
    out += [f"a firewall rule of {what}" for what, rows in lists if any(map(rule, rows))]
    ipsets = [*((f"the IP set {s}", r) for s, r in state.ipsets.items()), *((f"the IP set {s} of {fwuse.title(g.vmid, g.name)}", r) for g in state.guests for s, r in g.ipsets.items())]
    out += [what for what, rows in ipsets if any(hit(e.get("cidr")) for e in rows)]
    aliases = [*((f"the alias {a.get('name')}", a) for a in state.aliases), *((f"the alias {a.get('name')} of {fwuse.title(g.vmid, g.name)}", a) for g in state.guests for a in g.aliases)]
    out += [what for what, a in aliases if hit(a.get("cidr"))]
    if o.kind == "vnet" and state.vnets.get(o.id):
        out.append("the VNet's own firewall rules")
    return out


def _guests_on(w: World, vnets: Iterable[str]) -> list[dict]:
    """The guests and templates of all nodes with a network card on one of these, now or after their next start."""
    vnets = set(vnets)
    return [g for g in w.all_guests() if vnets & set(bridges(g))]


@dataclass
class Judge:
    """One staged state against another. For a change `after` is what would be staged; for an apply it is what is staged."""
    w: World
    after: Side
    applying: bool = False
    looks: dict[str, Node] = field(default_factory=dict)

    def node(self, n: str) -> Node:
        if n not in self.looks:
            self.looks[n] = Node(self.w.nodes[n], self.w.running, self.w.staged, self.after)
        return self.looks[n]

    @property
    def before(self) -> tuple[Side, ...]:
        return (self.w.running,) if self.applying else (self.w.running, self.w.staged)

    def near(self, kind: str, o: Obj) -> dict[str, set[str]]:
        """Node → the VNets there that this object is, has, or is in, in one of the states."""
        out: dict[str, set[str]] = {}
        for side in (*self.before, self.after):
            for v in side.vnets.values():
                if (kind == "zone" and v.values["zone"] == o.id or kind == "vnet" and v.id == o.id or kind == "subnet" and v.id == o.vnet) and (zone := side.zone_of(v)):
                    for n in whose(zone, self.w):
                        out.setdefault(n, set()).add(v.id)
        return out

    def one(self, op: str, kind: str, id_: str) -> list[dict]:
        w = self.w
        old = [o for s in self.before if (o := s.of(kind).get(id_))]
        new = self.after.of(kind).get(id_)
        o = new or old[-1]
        out = taken_names(replace(w, running=Side(), staged=Side()) if self.applying else w, op, kind, id_)
        for side in (*self.before, self.after):
            for x in filter(None, (side.of(kind).get(id_),)):
                if why := locked(side, x):
                    out.append(row("read_only", why))
        if any(r["code"] == "read_only" for r in out):
            return unique(out)
        near, mends = self.near(kind, o), self.mends(op, kind, new, old)
        for n in sorted({*near, *(whose(self.after.zone_of(new), w) if new else ())}, key=natural):
            out += self.on_node(n, kind, new, near.get(n, set()), mends)
        out += self.users(op, kind, id_, new, old)
        if op == "delete":
            return unique(out)
        zone = self.after.zone_of(new)
        if zone.type in ON_BRIDGE and (missing := [n for n in zone.values["nodes"] or () if n not in w.states]):
            out.append(row("no_bridge", f"{', '.join(missing)}: no node of this cluster."))
        if kind != "zone":
            vnet = new if kind == "vnet" else self.after.vnets[new.vnet]
            if vnet.values["vlanaware"] and self.after.subnets_in(vnet.id):
                out.append(row("not_possible", f"VNet {vnet.id} cannot be VLAN aware and have subnets: Proxmox does not take it."))
        if zone.type == "vxlan" and kind != "subnet":
            out += self.vni(kind, new)
        if zone.type == "qinq" and kind != "subnet":
            out += self.inner(kind, new, zone)
        return unique(out)

    def inner(self, kind: str, new: Obj, zone: Obj) -> list[dict]:
        """Two VNets of a QinQ zone with one number: both would have the same port of the zone's bridge, and the one that came last takes it."""
        return [row("tag_taken", f"VNet {v.id} would use VLAN {v.values['tag']} in the zone {zone.id}, and VNet {x.id} has it there already.") for v in ([new] if kind == "vnet" else self.after.vnets_in(new.id))
                for side in (*self.before, self.after) for x in side.vnets_in(zone.id) if x.id != v.id and x.values["tag"] == v.values["tag"]]

    def vni(self, kind: str, new: Obj) -> list[dict]:
        """VXLAN's numbers are the same everywhere: another VNet with one would be in the same network."""
        out = []
        for v in [new] if kind == "vnet" else self.after.vnets_in(new.id):
            for side in (*self.before, self.after):
                out += [row("tag_taken", f"VNet {v.id} would use the number {v.values['tag']}, and VNet {x.id} has it already.") for x in side.vnets.values()
                        if x.id != v.id and x.values["tag"] == v.values["tag"] and (z := side.zone_of(x)) and z.type not in ("simple", *ON_BRIDGE)]
        return out

    def faulty(self, zone: str) -> bool:
        """Does the zone name a bridge that one of its nodes does not have, or has it an error now?"""
        return any(z == zone for z, _ in self.w.faults) or any(
            z.values["bridge"] not in side for s in (self.w.running, self.w.staged) if (z := s.zones.get(zone)) and z.type in ON_BRIDGE for n in whose(z, self.w)
            for side in (self.w.nodes[n].read.running, self.w.nodes[n].read.shown))

    def mends(self, op: str, kind: str, new: Obj | None, old: list[Obj]) -> bool:
        """Does this repair a zone with an error, or take it away, while nobody uses it? Then its unknown bridge is no reason to say no: it is just the fault."""
        if not old or op != "delete" and not (op == "change" and kind == "zone" and any(o.values.get(k) != new.values.get(k) for o in old for k in ("bridge", "nodes"))):
            return False
        sides = [s for s in self.before if old[0].id in s.of(kind)]
        zones = {z.id for s in sides if (z := s.zone_of(s.of(kind)[old[0].id]))}
        vnets = {v.id for s in sides for v in s.vnets_in(old[0].id)} if kind == "zone" else {old[0].id if kind == "vnet" else old[0].vnet or ""}
        where = set(self.w.states) | set(self.w.nodes) | {str(g.get("node")) for g in self.w.all_guests()}
        if new and all((o.type, o.rest, {**o.values, "nodes": None}) == (new.type, new.rest, {**new.values, "nodes": None}) for o in old):
            where -= set(whose(new, self.w))  # only its nodes change: on those that keep it everything stays as it is
        return bool(zones) and all(map(self.faulty, zones)) and not any(g.get("node") in where for g in _guests_on(self.w, vnets)) and not any(self.node(n).guard.stands_on(v) for n in self.w.nodes if n in where for v in vnets)

    def above(self, n: str, vnet: str) -> list[tuple[str, list[dict]]]:
        """What of the node's own network stands on the VNet, each with the guests on it. (A VLAN `staff.5`, a bridge with such a port.)"""
        g, out = self.node(n).guard, []
        for i in g.stands_on(vnet):
            up = {i}.union(*(netguard._reach(i, s.above) for s in g.states))
            out.append((i, [x for x in g.here() if g.called(up) & set(bridges(x))]))
        return out

    def left_alone(self, n: str, vnet: str) -> list[dict]:
        """The node loses the VNet: what of its own network stands on that?"""
        g, out = self.node(n).guard, []
        for i, them in self.above(n, vnet):
            out.append(row("in_use", f"On {n}: {i} uses VNet {vnet}{f'. It carries the network of {listed(them)}' if them else ''}."))
        return out + [row("in_use", f"On {n}: the SDN zone {z} uses VNet {vnet}.") for z in g.zones({vnet})]

    def on_node(self, n: str, kind: str, new: Obj | None, vnets: set[str], mends: bool = False) -> list[dict]:
        """What one node says to it. mends: as `Judge.mends` says."""
        at, out = self.node(n), []
        f = at.f
        for v in sorted(vnets, key=natural):
            for c in at.guard.chips.get(v, []):
                if c["what"] == "unknown" and (v not in self.w.running.vnets or (mends or kind != "zone" and self.always_simple(v)) and c["detail"].startswith(netcarry.ZONE) and c["detail"].endswith(netcarry.NOT_HERE)):
                    continue  # what does not run yet carries nothing that nobody knows of, and a Simple zone has no bridge
                if at.guard.stops(c) and c["what"] != "sdn":
                    out.append(row("carries", f"What {v} carries on {n} is not known: {c['detail']}." if c["what"] == "unknown" else f"{v} carries {c['what']} on {n}: {c['detail']}."))
            out += [row("carries", f"On {n}: {text}") for text, _ in at.guard.more.get(v, {}).values()]
        out += [row("carries", f"On {n}: {x}.") for x in at.ways()]
        out += at.guard.console(sorted(vnets))
        if kind != "subnet":
            out += self.protocol_goes(at, vnets)
        zone = self.after.zone_of(new)
        if not on(zone, n):
            return out
        z = zone.values
        if zone.type in ON_BRIDGE:
            bridge = z["bridge"]
            sides = [r.get(bridge) for r in (f.read.running, f.read.shown)]
            if None in sides:
                return [*out, row("no_bridge", f"{n} does not list the bridge {bridge}{'' if sides == [None, None] else ' in both what runs and what is staged there'}.")]
            if any(s["type"] != "bridge" for s in sides):
                return [*out, row("no_bridge", f"{bridge} on {n} is no Linux bridge.")]
            if zone.type == "qinq" and z["vlan_protocol"] and any(s["vlan_aware"] is not False for s in sides) and kind != "subnet":
                out.append(row("bridge_protocol", f"{bridge} on {n} is VLAN aware: with a VLAN protocol Proxmox changes that of the whole bridge, and every other VLAN on it stops working. Leave it empty."))
            low = min(s["mtu"] or PLAIN_MTU for s in sides)
            if (z["mtu"] or PLAIN_MTU) > low and kind != "subnet":
                out.append(row("mtu", f"The zone {zone.id} would have an MTU of {z['mtu'] or PLAIN_MTU}, but {bridge} on {n} has {low}."))
            of = {"zone": [new, *self.after.vnets_in(new.id)], "vnet": [new, zone], "subnet": []}[kind]  # an empty QinQ zone writes nothing on a node: its first VNet brings the zone's number there
            for t in filter(None, (takes(self.after, x) for x in of)):
                out += tag_taken(at, t)
        elif zone.type == "vxlan" and kind != "subnet":
            out += self.tunnel_mtu(at, zone)
        out += self.made_twice(at, kind, new)
        if zone.type == "simple":
            out += self.addresses(at, [new.vnet] if kind == "subnet" else [new.id] if kind == "vnet" else [v.id for v in self.after.vnets_in(new.id)])
        return out

    def always_simple(self, vnet: str) -> bool:
        """Is the VNet in a Simple zone in each of the states that have it?"""
        return all((z := s.zone_of(s.vnets[vnet])) is not None and z.type == "simple" and not z.odd for s in (self.w.running, self.w.staged, self.after) if vnet in s.vnets)

    def protocol_goes(self, at: Node, vnets: set[str]) -> list[dict]:
        """A QinQ zone with a VLAN protocol on a VLAN-aware bridge sets that of the whole bridge, for as long as it has a VNet. When it goes from the node, or comes back in another form, every other VLAN there changes
        with it. (That one with a protocol stays or comes is asked where the zone is judged.) 802.1q does not count: a bridge
        has it without the line too."""
        def of(side: Side) -> dict[str, set[str]]:
            out: dict[str, set[str]] = {}
            for v in side.vnets.values():
                z = side.zone_of(v)
                if z is not None and z.type == "qinq" and not z.odd and z.values["vlan_protocol"] not in (None, "802.1q") and on(z, at.f.node) and sdnmodel._aware(at.f, z.values["bridge"]):
                    out.setdefault(z.values["bridge"], set()).add(z.values["vlan_protocol"])
            return out
        now, then = of(self.w.running), of(self.after)
        mine = {z.values["bridge"] for s in (self.w.running, self.w.staged, self.after) for v in vnets if v in s.vnets and (z := s.zone_of(s.vnets[v])) and z.type == "qinq" and not z.odd}
        return [row("bridge_protocol", f"On {at.f.node}: {b} is VLAN aware and has the VLAN protocol {' and '.join(sorted(them))} from a QinQ zone. That would change for the whole bridge, and every other VLAN on it may stop "
                                       "working. Do this in Proxmox.") for b, them in now.items() if b in mine and then.get(b, set()) != them]

    @staticmethod
    def tunnel_mtu(at: Node, zone: Obj) -> list[dict]:
        f, size = at.f, sdnmodel.vxlan_mtu(at.f, zone)
        cards = {n: p["mtu"] or PLAIN_MTU for side in (f.read.running, f.read.shown) for n, p in side.items() if p["type"] == "eth"}
        if not zone.values["mtu"]:  # Proxmox takes the one of the interface with the node's own address: then only what that stands on counts
            mine = sdnmodel.tunnel_end(f, zone.values["peers"])
            cards = {n: m for n, m in cards.items() if mine and n in at.stack(mine[1])}
        if cards and size > min(cards.values()) - VXLAN_MORE:
            card = min(sorted(cards, key=natural), key=cards.get)
            return [row("mtu", f"The zone {zone.id} would have an MTU of {size} on {f.node}. VXLAN needs {VXLAN_MORE} bytes of its own, and {card} has an MTU of {cards[card]}: at most {cards[card] - VXLAN_MORE}.")]
        return []

    def made_twice(self, at: Node, kind: str, new: Obj) -> list[dict]:
        """Two objects for which Proxmox would make an interface of the same name: it would write only one of them, without a word."""
        def names(side: Side) -> dict[str, set[tuple[str, str]]]:
            out: dict[str, set[tuple[str, str]]] = {}
            for v in side.vnets.values():
                alone = Side({z.id: z for z in side.zones.values()}, {v.id: v}, side.subnets)
                for name, s in sdnmodel.generated(alone, at.f).items():
                    out.setdefault(name, set()).add(s.owner)
            return out
        all_, mine = names(self.after), (new.kind, new.id) if kind != "subnet" else ("vnet", new.vnet)
        outside, out = at.names(), []
        for name, owners in all_.items():
            ours = mine in owners or kind == "zone" and any(self.after.vnets[i].values["zone"] == new.id for k, i in owners if k == "vnet")
            if ours and len(owners) > 1:
                out.append(row("exists", f"Proxmox would make {name} on {at.f.node} for {' and for '.join(sorted(f'the {WORDS[k]} {i}' for k, i in owners))}."))
            if ours and name.lower() in outside and not re.search(r"[.v]\d+$", name):  # those with a number are `tag_taken`
                out.append(row("exists", f"Proxmox would make {name} on {at.f.node}, which has an interface of this name already."))
            if ours and len(name) > LINUX_NAME and not re.search(r"[.v]\d+$", name):
                out.append(row("exists", f"Proxmox would make {name} on {at.f.node}, and Linux takes at most {LINUX_NAME} characters."))
        return out

    def addresses(self, at: Node, vnets: list[str]) -> list[dict]:
        """The gateways of these VNets become addresses of the node: judged as app/netguard.py judges a new address."""
        now = [sdnmodel.gateways(s, at.f) for s in self.before]
        out = []
        for v in vnets:
            have = sdnmodel.gateways(self.after, at.f).get(v, [])
            new = [ipaddress.ip_interface(a) for a in have if not all(a in s.get(v, []) for s in now)]
            if new and not at.f.guards_told:
                out.append(row("address_pulls", "It cannot be told whether a new address cuts Overvisor or its admins off: firewall_guard.console_sources and firewall_guard.admin_sources are not set for this "
                                                "cluster in clusters.json."))
            out += [row(r["code"], f"On {at.f.node}: {r['text']}") for r in at.guard.clashes(v, new)]
            nets = [ipaddress.ip_interface(a).network for a in have]
            out += [row("address_pulls", f"The subnets {a} and {b} of VNet {v} overlap.") for i, a in enumerate(nets) for b in nets[i + 1:] if a.version == b.version and a.overlaps(b)]
        return out

    def users(self, op: str, kind: str, id_: str, new: Obj | None, old: list[Obj]) -> list[dict]:
        """Who uses it, and would lose it."""
        w, out = self.w, []
        if op == "delete":
            if kind == "zone":
                out += [row("in_use", f"The VNet {v.id} is in zone {id_}.") for s in ((self.after,) if self.applying else (w.staged,)) for v in s.vnets_in(id_)]
            if kind == "vnet":
                out += [row("in_use", f"VNet {id_} has the subnet {x.values['cidr']}.") for s in ((self.after,) if self.applying else (w.staged,)) for x in s.subnets_in(id_)]
                if on_it := _guests_on(w, [id_]):
                    out.append(row("in_use", f"VNet {id_} is in use by {listed(on_it)}."))
                out += [r for n in sorted({n for s in self.before if id_ in s.vnets for n in whose(s.zone_of(s.vnets[id_]), w)}, key=natural) for r in self.left_alone(n, id_)]
            if kind != "zone":
                if w.firewall is None or w.firewall.unread:
                    what = "" if w.firewall is None else f" Not read: {fwuse.listed(w.firewall.unread)}."
                    out.append(row("partial", f"It cannot be told whether the firewall names {old[-1].title}.{what}"))
                if w.firewall is not None:
                    out += [row("in_use", f"{x[0].upper()}{x[1:]} names {old[-1].title}." if "own firewall" not in x else f"VNet {id_} has firewall rules of its own.") for x in named_in_firewall(w.firewall, old[-1])]
        if kind == "zone" and new:
            goes = sorted({n for s in self.before for n in whose(s.zones.get(id_), w)} - set(whose(new, w)), key=natural)
            out += [r for n in goes for v in sorted({v.id for s in self.before for v in s.vnets_in(id_)}, key=natural) for r in self.left_alone(n, v)]
            for v in {v.id for s in (*self.before, self.after) for v in s.vnets_in(id_)}:
                left = [g for g in _guests_on(w, [v]) if not on(new, str(g.get("node"))) and any(on(s.zones.get(id_), str(g.get("node"))) for s in self.before)]
                if left:
                    out.append(row("in_use", f"The zone {id_} would not be on {', '.join(sorted({str(g['node']) for g in left}, key=natural))} any more, where {listed(left)} {'uses' if len(left) == 1 else 'use'} VNet {v}."))
        if kind == "vnet" and new and any(o.values["zone"] != new.values["zone"] for o in old):  # not by Overvisor, but Proxmox can move it
            zone, was = self.after.zone_of(new), [s.zone_of(s.vnets[id_]) for s in self.before if id_ in s.vnets]
            out += [r for n in sorted({n for z in was for n in whose(z, w)} - set(whose(zone, w)), key=natural) for r in self.left_alone(n, id_)]
            if left := [g for g in _guests_on(w, [id_]) if not on(zone, str(g.get("node"))) and any(on(z, str(g.get("node"))) for z in was)]:
                out.append(row("in_use", f"VNet {id_} would be in the zone {new.values['zone']}, which is not on {', '.join(sorted({str(g['node']) for g in left}, key=natural))}, where {listed(left)} {'uses' if len(left) == 1 else 'use'} it."))
        if kind == "vnet" and new and any(o.values["vlanaware"] != new.values["vlanaware"] for o in old):
            them = [g for g in _guests_on(w, [id_]) if g.get("status") == "running" and any(x.get("bridge") == id_ and (x.get("tag") or x.get("trunks")) for x in nics(g, False))]
            if them:
                out.append(row("tagged_guests", f"VLAN aware of VNet {id_} goes {'on' if new.values['vlanaware'] else 'off'} while {listed(them)} {'runs' if len(them) == 1 else 'run'} on it with a VLAN. Stop "
                                                f"{'it' if len(them) == 1 else 'them'} first, or change this in Proxmox."))
        return out

    # ---- what is said and does not refuse ----

    @staticmethod
    def felt(op: str, kind: str, new: Obj | None, old: list[Obj]) -> bool:
        """Does the network of the guests on it change? Not by another alias, nor by the nodes of the zone: those that lose a guest's VNet are refused."""
        quiet = {"vnet": {"alias"}, "zone": {"nodes"}}.get(kind, set())
        return op != "create" and (new is None or kind == "subnet" or any(o.rest != new.rest or any(o.values.get(k) != new.values.get(k) for k in {*o.values, *new.values} - quiet) for o in old))

    def warnings(self, changes: list[tuple[str, str, str]]) -> list[dict]:
        w, out = self.w, []
        for op, kind, id_ in changes:
            new, old = self.after.of(kind).get(id_), [o for s in self.before if (o := s.of(kind).get(id_))]
            o = new or old[-1]
            if o.odd:
                continue
            vnets = {v for them in self.near(kind, o).values() for v in them}
            on_it = _guests_on(w, vnets)
            over = [g for n, vs in self.near(kind, o).items() for v in sorted(vs, key=natural) for _, them in self.above(n, v) for g in them]
            on_it += [g for i, g in enumerate(over) if g not in on_it and g not in over[:i]]
            if on_it and self.felt(op, kind, new, old):
                one, names = len(on_it) == 1, ", ".join(sorted(vnets, key=natural))
                out.append(row("guests", f"{len(on_it)} guest{' is' if one else 's are'} on {names}{f', or on what stands on {names} on a node' if over else ''}, whose network changes: {listed(on_it)}."))
                if w.any.console_guest is None:
                    out.append(row("console_guest_unknown", "It is not stated on which guest Overvisor runs (firewall_guard.console_guest in clusters.json). If it is one of these, this cuts Overvisor off."))
            for n, them in sorted(self.near(kind, o).items(), key=lambda x: natural(x[0])):
                at = self.node(n).guard
                out += [row("migration", f"On {n}: {v} carries migrations: {c['detail']}.") for v in sorted(them, key=natural) for c in at.chips.get(v, []) if c["what"] == "migration"]
                out += [row(r["code"], f"On {n}: {r['text']}") for v in sorted(them, key=natural) for r in at.neighbours(v)]
            zone = self.after.zone_of(new)
            if zone is None or op == "delete":
                continue
            where = whose(zone, w)
            if zone.type == "simple":
                subnets = [new] if kind == "subnet" else [s for v in ([new] if kind == "vnet" else self.after.vnets_in(id_)) for s in self.after.subnets_in(v.id)]
                for s in subnets:
                    was = [x.subnets.get(s.id) for x in self.before]

                    def new_on(key: str) -> list[str]:
                        return [n for n in where if not all(p is not None and p.values[key] == s.values[key] and (z := x.zone_of(p)) and z.type == "simple" and on(z, n) for x, p in zip(self.before, was))]
                    fresh, runs = new_on("gateway"), was[0]
                    if kind == "subnet" and runs is not None and runs.values["snat"] and runs.values["gateway"] and not s.values["snat"] and (z := w.running.zone_of(runs)) and z.type == "simple":
                        out.append(row("snat_off", f"SNAT for {s.values['cidr']} stops: its guests may lose their way out."))
                    if s.values["snat"] and not fresh and (starts := new_on("snat")):
                        out.append(row("forwarding", f"{', '.join(starts)} send{'s' if len(starts) == 1 else ''} the traffic from {s.values['cidr']} out with the address of the node itself (SNAT) from then on."))
                    if s.values["gateway"] and fresh:
                        out.append(row("forwarding", f"{', '.join(fresh)} {'gets' if len(fresh) == 1 else 'get'} the address {s.values['gateway']} and forward{'s' if len(fresh) == 1 else ''} traffic for {s.values['cidr']} from then on"
                                                     f"{', with the address of the node itself (SNAT)' if s.values['snat'] else ''}."))
            if zone.type == "vxlan" and kind != "subnet":
                if none := [n for n in where if sdnmodel.own_peer(w.nodes[n], zone.values["peers"]) is None]:
                    out.append(row("not_a_peer", f"{', '.join(none)} {'has' if len(none) == 1 else 'have'} none of the peers' addresses of zone {zone.id}: the other nodes do not know {'it' if len(none) == 1 else 'them'}, so its VNets may not work there."))
        mine = {(o.values["zone"] if k == "vnet" else i if k == "zone" else (self.after.zone_of(o) or w.running.zone_of(w.running.subnets.get(i)) or Obj("zone", "", {})).id)
                for _, k, i in changes for o in [self.after.of(k).get(i) or w.staged.of(k).get(i) or w.running.of(k).get(i)] if o}
        out += [row("zone_error", f"The zone {z} has an error on {n} now, and is not touched.") for z, n in w.faults if z not in mine]
        return unique(out)


def merged(rows: Iterable[dict]) -> list[dict]:
    """Without repeats, and "On node1: …" said once for all nodes where it is the same."""
    out: dict[tuple[str, str], list[str] | None] = {}
    for r in rows:
        m = re.fullmatch(r"On ([\w.-]+): (.*)", r["text"], re.DOTALL)
        at = out.setdefault((r["code"], m[2] if m else r["text"]), [] if m else None)
        if m and at is not None and m[1] not in at:
            at.append(m[1])
    return [row(code, f"On {', '.join(at)}: {text}" if at else text) for (code, text), at in out.items()]


# ---- the answers ----

def change(w: World, op: str, kind: str, id_: str, after: Side) -> tuple[list[dict], list[dict]]:
    """(refused, warnings) for one change. after: what would be staged then."""
    out = whole(w)
    if w.any is None or any(r["code"] in ("node_offline", "no_quorum") for r in out) or len(w.nodes) < len(w.states):
        return out, []
    j = Judge(w, after)
    return merged([*out, *j.one(op, kind, id_)]), merged(j.warnings([(op, kind, id_)]))


def not_offered(w: World, applying: bool) -> list[dict]:
    """What Overvisor does not show, or cannot judge, would go along."""
    out = [row("not_offered", f"{n} {OTHERS[k]}{'' if n == 1 else 's' if k != 'fabrics' else ' (several)'} of SDN {'waits' if n == 1 else 'wait'}, which Overvisor does not show. Apply or take back in Proxmox.")
           for k, n in w.waiting.items() if n]
    for op, kind, id_ in sdnmodel.touched(w.running, w.staged):
        for side in (w.running, w.staged):
            o = side.of(kind).get(id_)
            zone = side.zone_of(o) if o else None
            if zone and zone.type not in TYPES:
                out.append(row("not_offered", f"The {o.title} waits, and its zone is of the type {zone.type or 'unknown'}. Apply or take back in Proxmox."))
    if applying:
        out += [row("not_offered", f"The zone {z.id} is of the type {z.type or 'unknown'}: an apply loads what it needs again on every node, and Overvisor cannot judge that. Apply in Proxmox.")
                for side in (w.running, w.staged) for z in side.zones.values() if z.type not in TYPES]
        out += [row("not_offered", f"The {(w.staged.of(kind).get(id_) or w.running.of(kind)[id_]).title} has a setting of DHCP, DNS or IPAM that waits, which Overvisor does not show: {', '.join(them)}. Apply or take back in Proxmox.")
                for _, kind, id_ in sdnmodel.touched(w.running, w.staged) if (them := [k for k in sdnmodel.unseen(w.running, w.staged, kind, id_) if k in sdnmodel.SERVICES])]
    return unique(out)


def staged(w: World, dry: dict[str, sdnmodel.Dry | None]) -> tuple[list[dict], list[dict]]:
    """(refused, warnings) for applying what waits. dry: node → what its dry run says, None when it was not read."""
    out = whole(w) + not_offered(w, True)
    if w.any is None or len(w.nodes) < len(w.states):
        return unique(out), []
    changes = sdnmodel.touched(w.running, w.staged)
    j, warn = Judge(w, w.staged, applying=True), []
    warn += [row("also_waits", f"The {(w.staged.of(kind).get(id_) or w.running.of(kind)[id_]).title} has a setting that waits and that Overvisor does not show: {', '.join(them)}.")
             for _, kind, id_ in changes if (them := [k for k in sdnmodel.unseen(w.running, w.staged, kind, id_) if k not in sdnmodel.SERVICES])]
    for op, kind, id_ in changes:
        out += j.one(op, kind, id_)
    lacking: dict[int, list[str]] = {}  # how many lines the dry run leaves out → the nodes
    for n in sorted(w.nodes, key=natural):
        f = w.nodes[n]
        if f.read.difference is not None:
            out.append(row("node_staged", f"{n} has a staged change of its own network, which would go along. Apply it or throw it away first."))
        g = j.node(n).guard
        out += [row(r["code"], f"On {n}: {r['text']}") for r in g.rising(())]
        warn += [row("comes_up", f"{i.name} on {n} starts with the node and is down now: applying brings it up too.") for i in g.coming_up(())]
        d = dry.get(n)
        if d is None:
            out.append(row("partial", f"The dry run of {n} could not be read."))
            continue
        out += [row("not_understood", f"On {n}: the zone {z} has got its bridge {w.running.zones[z].values['bridge']} and is written with this apply, which nobody has judged here. Apply in Proxmox.") for z in d.came]
        out += [row("not_understood", f"The dry run of {n}: {x}.") for x in d.strange[:SHOWN]]
        if len(d.strange) > SHOWN:
            out.append(row("not_understood", f"The dry run of {n} has {len(d.strange) - SHOWN} more lines that nothing explains."))
        if d.hidden:
            out.append(row("hidden", f"A line of the dry run of {n} has something in it that Overvisor does not show, so nobody could check it here."))
        if d.already:
            warn.append(row("has_already", f"The file of {n} has already what waits: nothing changes in it."))
        if d.lacks:
            lacking.setdefault(len(d.lacks), []).append(n)
    warn += [row("not_in_dry_run", f"Applying also changes {k} line{'' if k == 1 else 's'} on {'each of ' if len(at) > 1 else ''}{', '.join(at)} that Proxmox's dry run does not show, because subnets wait.")
             for k, at in lacking.items()]
    return merged(out), merged([*j.warnings(changes), *warn])


SHOWN = 5


# ---- the menus of the page ----

def with_edit(data: dict, w: World, digest: str | None, off: tuple[str, str] | None, held: str | None = None) -> dict:
    """The answer of GET /network/sdn with `edit` at the top and in every object, from the page's own reads, which say less than those of a write: `check` may still refuse.
    off: (code, text), why nothing can be changed at all. held: what to say of a lock that Overvisor still holds; it comes last, for `lock_left` says it anyway."""
    no = [f"{x} could not be read." for x in w.unread] + [f"SDN's {k.replace('-', ' ')} could not be read." for k, n in w.waiting.items() if n is None]
    offline = sorted((n for n, up in w.states.items() if not up), key=natural)
    why = row(*off) if off else row("partial", no[0] if no else "SDN could not be read completely.") if no or digest is None else \
        row("node_offline", f"{', '.join(offline)} {'is' if len(offline) == 1 else 'are'} offline. Every node must be online.") if offline else row("locked", held) if held else None
    data["edit"] = {"can": why is None, "code": why["code"] if why else None, "why": why["text"] if why else None, "digest": digest}
    goes = row("read_only", "It waits to be deleted.")

    def edit(kind: str, id_: str) -> dict:
        o = w.staged.of(kind).get(id_)
        lock = why or (goes if o is None else row("read_only", text) if (text := locked(w.staged, o)) else None)
        rest = lock
        if rest is None and kind == "zone":
            rest = next((row("in_use", f"The VNet {v.id} is in it.") for v in w.staged.vnets_in(id_)), None)
        if rest is None and kind == "vnet":
            on_it = _guests_on(w, [id_])
            rest = next((row("in_use", f"It has the subnet {s.values['cidr']}.") for s in w.staged.subnets_in(id_)), None) or (row("in_use", f"In use by {listed(on_it)}.") if on_it else None)
        return netguard.menu(lock, rest)
    for z in data["zones"] or []:
        z["edit"] = edit("zone", z["zone"])
    for v in data["vnets"] or []:
        v["edit"] = edit("vnet", v["vnet"])
        for s in v["subnets"] or []:
            name = next((x.id for side in (w.staged, w.running) for x in side.subnets.values() if x.vnet == v["vnet"] and x.values["cidr"] == s["cidr"]), None)
            here = w.staged.subnets.get(name or "")
            s["edit"] = netguard.menu(why or goes, why or goes) if here is None or here.vnet != v["vnet"] else edit("subnet", name)
            s["id"] = name
    return data


# ---- values, and the parameters of a call ----

KEYS = {"nodes": "nodes", "mtu": "mtu", "bridge": "bridge", "tag": "tag", "vlan_protocol": "vlan-protocol", "peers": "peers", "alias": "alias", "vlanaware": "vlanaware", "isolate_ports": "isolate-ports",
        "gateway": "gateway", "snat": "snat"}


def params(values: dict) -> dict[str, Any]:
    """The values as Proxmox takes them, without what is not set."""
    return {KEYS[k]: ",".join(v) if isinstance(v, list) else v for k, v in values.items() if k in KEYS and v not in (None, False, [])}


def gone(before: dict, values: dict) -> list[str]:
    return sorted(params(before).keys() - params(values).keys())


def differs(expected: Side, got: Side) -> list[str]:
    """After a write: what is not as it should be, in words."""
    out = []
    for op, kind, id_ in sdnmodel.touched(expected, got):
        a, b = expected.of(kind).get(id_), got.of(kind).get(id_)
        if a is None or b is None:
            out.append(f"{(a or b).title} is {'not there' if b is None else 'there, and should not be'}")
        else:
            def of(v: Any) -> Any:
                return sorted(v) if isinstance(v, list) else v
            keys = sorted({k for k in {*a.values, *b.values} if of(a.values.get(k)) != of(b.values.get(k))} | {k for k in {*a.rest, *b.rest} if a.rest.get(k) != b.rest.get(k)}) 
            if not keys and (a.type, a.vnet, a.odd) == (b.type, b.vnet, b.odd):
                continue  # the same peers in another order
            out.append(f"{a.title}: {', '.join(keys) or 'its type or place'}")
    return out


# ---- the way back by hand ----

FILE = "/etc/network/interfaces.d/sdn"


def recovery(w: World, dry: dict[str, sdnmodel.Dry | None] | None = None) -> list[dict]:
    """[{node, steps}] for every node where something changes. dry: as for `staged`; the lines are then those of the node itself."""
    out = []
    for n in sorted(w.nodes, key=natural):
        f = w.nodes[n]
        lines = sdnmodel.lines_back(f, w.running, w.staged, (dry or {}).get(n))
        if not lines:
            continue
        gateway = next((g for i in f.read.ifaces for g in i.gateways if netcarry.address(g)), None)
        steps = [("Keep a copy of the new file.", f"cp {FILE} /root/sdn.new-state", []),
                 ("Edit the file: take out the lines with a + in front, and put back the lines with a - in front, without the sign, in the paragraph that stands above them. The lines without a sign show the "
                  "place. Where the line with iface has a + itself, the interface is new: take out its whole paragraph.", f"nano {FILE}", lines),
                 ("Load the file.", "ifreload -a", [])]
        if up := [i.name for i in netguard.waiting(f.read, f.read.staged, ())]:
            steps.append((f"{', '.join(up)} came up too: take {'it' if len(up) == 1 else 'them'} down.", f"ifdown {' '.join(map(netguard.shlex.quote, up))}", []))
        if gateway:
            steps.append(("Does the gateway answer?", f"ping -c 3 {gateway}", []))
        steps += [("Is the node back in the cluster?", "pvecm status", []),
                  ("When every node is back: undo the change in Proxmox, under Datacenter, SDN, and apply it there. Overvisor may refuse to apply it, and without it the next apply writes the file again.", None, [])]
        out.append({"node": n, "steps": [{"text": t, "command": c, "lines": x} for t, c, x in steps]})
    return out
