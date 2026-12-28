# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: the zones, VNets and subnets as Overvisor changes them, and what Proxmox makes of them on a node. Pure, no I/O.

Proxmox writes one file per node, /etc/network/interfaces.d/sdn, anew with each apply. `generated` says what will stand in it: worked out from the behaviour of Proxmox VE 9.3, for zones of the types
Simple, VLAN, QinQ and VXLAN and for nothing else. `understand` compares that with the dry run of a node, line for line. **The dry run leaves out subnets that wait** (Proxmox reads the running ones for
it), so what they add is told apart (`Dry.lacks`).

What this module cannot read or work out is `odd`, with the reason: app/sdnguard.py refuses then."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from difflib import SequenceMatcher
from typing import Any, Iterable

from . import netcarry, netguard, sdnstate
from .fwstate import flag, number, text
from .netcarry import natural, words
from .netstate import IFACE_RE, comment_of
from .redact import redact_text

ID_RE = re.compile(r"[A-Za-z][A-Za-z0-9]{1,7}")
TYPES = ("simple", "vlan", "qinq", "vxlan")
ON_BRIDGE = ("vlan", "qinq")
KINDS = ("zone", "vnet", "subnet")
VXLAN_MORE = 50  # bytes that VXLAN adds to each packet
# Settings that Overvisor does not change and that change nothing in the file, or that `generated` knows. Any other one makes the object read only
HARMLESS = {"zone": {"ipam", "dns", "reversedns", "dnszone", "dhcp", "vxlan-port", "bridge-disable-mac-learning"}, "vnet": set(), "subnet": {"dhcp-range", "dnszoneprefix", "dhcp-dns-server"}}
# Of these the ones that hand out addresses or write names somewhere: Overvisor leaves them to Proxmox, and does not apply them either
SERVICES = {"ipam", "dns", "reversedns", "dnszone", "dhcp", "dhcp-range", "dnszoneprefix", "dhcp-dns-server"}
OWN = {"zone": {"nodes", "mtu", "bridge", "tag", "vlan-protocol", "peers"}, "vnet": {"zone", "tag", "alias", "vlanaware", "isolate-ports"}, "subnet": {"gateway", "snat"}}
ABOUT = {"type", "state", "digest", "pending", "zone", "vnet", "subnet", "id", "cidr", "network", "mask"}
FIELDS = {"simple": (), "vlan": ("bridge",), "qinq": ("bridge", "tag", "vlan_protocol"), "vxlan": ("peers",)}
WORDS = {"zone": "zone", "vnet": "VNet", "subnet": "subnet"}


@dataclass(frozen=True)
class Obj:
    kind: str
    id: str  # of a subnet Proxmox's name, "office-10.20.50.0-24"
    values: dict  # as a change sends them
    type: str | None = None  # of a zone
    vnet: str | None = None  # of a subnet
    rest: dict = field(default_factory=dict)  # Proxmox's name → value, of what Overvisor does not change
    odd: str | None = None  # why Overvisor does not change it

    @property
    def title(self) -> str:
        return f"{WORDS[self.kind]} {self.values.get('cidr') or self.id if self.kind == 'subnet' else self.id}"

    @property
    def keeps(self) -> list[str]:
        return sorted(k for k, v in self.rest.items() if v is not None)


@dataclass(frozen=True)
class Side:
    """What runs, or what is staged."""
    zones: dict[str, Obj] = field(default_factory=dict)
    vnets: dict[str, Obj] = field(default_factory=dict)
    subnets: dict[str, Obj] = field(default_factory=dict)

    def of(self, kind: str) -> dict[str, Obj]:
        return {"zone": self.zones, "vnet": self.vnets, "subnet": self.subnets}[kind]

    def zone_of(self, o: Obj | None) -> Obj | None:
        """The zone of a VNet or a subnet."""
        if o is None or o.kind == "zone":
            return o
        vnet = self.vnets.get(o.vnet or "") if o.kind == "subnet" else o
        return self.zones.get(vnet.values["zone"]) if vnet else None

    def vnets_in(self, zone: str) -> list[Obj]:
        return [v for v in self.vnets.values() if v.values["zone"] == zone]

    def subnets_in(self, vnet: str) -> list[Obj]:
        return [s for s in self.subnets.values() if s.vnet == vnet]

    def plus(self, o: Obj) -> "Side":
        return replace(self, **{f"{o.kind}s": {**self.of(o.kind), o.id: o}})

    def without(self, kind: str, id_: str) -> "Side":
        return replace(self, **{f"{kind}s": {k: v for k, v in self.of(kind).items() if k != id_}})


def on(zone: Obj | None, node: str) -> bool:
    """Is the zone on this node?"""
    return zone is not None and (zone.values["nodes"] is None or node in zone.values["nodes"])


# ---- from Proxmox's rows ----

def _flag(v: Any) -> bool | None:
    return False if v in (None, "") else flag(v)


def subnet_id(zone: str, cidr: str) -> str:
    return f"{zone}-{cidr.replace('/', '-')}"


def _addresses(v: Any) -> list[str] | None:
    out = [str(ip) if (ip := netcarry.address(w)) else None for w in words(v)]
    return None if None in out else out


def _zone(id_: str, r: dict) -> tuple[dict, str | None]:
    kind, odd = r.get("type"), None
    values: dict[str, Any] = {"nodes": sorted(words(r["nodes"]), key=natural) if words(r.get("nodes")) else None, "mtu": number(r.get("mtu"))}
    if r.get("nodes") not in (None, "") and values["nodes"] is None or r.get("mtu") not in (None, "") and values["mtu"] is None:
        odd = "its nodes or its MTU cannot be read"
    if kind not in TYPES:
        return values, "which type of zone runs is not known" if kind in (None, "", "unknown") else f"Overvisor does not change zones of the type {text(kind) or 'unknown'}"
    for f in FIELDS[kind]:
        v = r.get(f.replace("_", "-"))
        values[f] = number(v) if f == "tag" else _addresses(v) if f == "peers" else text(v)
    if kind in ON_BRIDGE and not IFACE_RE.fullmatch(values["bridge"] or ""):
        odd = "its bridge cannot be read"
    if kind == "qinq" and not (type(values["tag"]) is int and 1 <= values["tag"] <= 4094 and values["vlan_protocol"] in (None, "802.1q", "802.1ad")):
        odd = "its VLAN cannot be read"
    if kind == "vxlan":
        if text(r.get("fabric")):
            odd = "it runs on a fabric"
        elif not values["peers"]:
            odd = "its peers cannot be read"
        values["peers"] = values["peers"] or []
    if r.get("bridge") and kind not in ON_BRIDGE:
        odd = "it has a bridge, which its type does not use"
    return values, odd


def _vnet(id_: str, r: dict) -> tuple[dict, str | None]:
    alias = text(r.get("alias"))
    shown = comment_of({"comments": alias}) if alias else None
    values = {"zone": text(r.get("zone")) or "", "tag": number(r.get("tag")), "alias": shown, "vlanaware": _flag(r.get("vlanaware")), "isolate_ports": _flag(r.get("isolate-ports"))}
    odd = "its tag cannot be read" if r.get("tag") not in (None, "") and values["tag"] is None else "its settings cannot be read" if None in (values["vlanaware"], values["isolate_ports"]) else \
        "its zone cannot be read" if not ID_RE.fullmatch(values["zone"]) else "its alias has something in it that Overvisor does not show" if shown != (alias.strip() or None if alias else None) else None
    return values, odd


def _subnet(id_: str, r: dict) -> tuple[dict, str | None]:
    gateway, snat, cidr = text(r.get("gateway")), _flag(r.get("snat")), sdnstate.cidr_of(r)
    ip = netcarry.address(gateway)
    values = {"cidr": cidr, "gateway": str(ip) if ip else None, "snat": snat}
    try:
        net = ipaddress.ip_network(cidr)
    except ValueError:
        return values, "its network cannot be read"
    odd = "its settings cannot be read" if snat is None or gateway and ip is None else "its gateway is not in it" if ip and (ip.version != net.version or ip not in net) else \
        "whether it runs in this VNet could not be read" if r.get(sdnstate.UNREAD) else None
    if net.version == 4 and net.prefixlen > 30 or net.version == 6 and net.prefixlen > 126:
        odd = odd or "it is so small that Proxmox treats it in another way"
    return values, odd


def _obj(kind: str, id_: str, row: dict, vnet: str | None = None) -> Obj:
    r = {str(k).replace("_", "-"): v for k, v in row.items() if v is not None}
    values, odd = {"zone": _zone, "vnet": _vnet, "subnet": _subnet}[kind](id_, r)
    rest = {k: v for k, v in r.items() if k not in OWN[kind] | ABOUT and v not in ("", []) and (k, v) != ("ipam", "pve") and (kind, k) != ("vnet", "mac")}
    if kind == "zone" and "ipam" not in r:
        rest["ipam"] = None  # a zone without one, as Proxmox takes it: not the same as `pve`, so a change between the two is seen
    if strange := sorted(k for k in rest if k not in HARMLESS[kind] and flag(rest[k]) is not False):
        odd = odd or f"it has the setting {', '.join(strange)}, and Overvisor does not know what that does on a node"
    if kind == "zone" and not ID_RE.fullmatch(id_) or kind == "vnet" and not ID_RE.fullmatch(id_):
        odd = "its name cannot be read"
    return Obj(kind, id_, values, r.get("type") if kind == "zone" else None, vnet, rest, odd)


def sides(zones: list[dict], vnets: list[dict], subnets: dict[str, list[dict]], resources: dict) -> tuple[Side, Side]:
    """(what runs, what is staged). zones and vnets as Proxmox gives them with `pending`; subnets: VNet → its rows, each where it runs and where it waits (sdnstate.placed);
    resources: the read of cluster/resources, which alone says what type of a changed zone runs."""
    out = []
    for later in (False, True):
        z = {str(r.get("zone")): _obj("zone", str(r.get("zone")), r) for r in netcarry.zones({"data": zones}, resources, later)["data"]}
        v = {str(r.get("vnet")): _obj("vnet", str(r.get("vnet")), r) for r in netcarry.view({"data": vnets}, later)["data"]}
        s: dict[str, Obj] = {}
        for name, rows in subnets.items():
            for r in netcarry.view({"data": rows}, later)["data"]:
                id_ = sdnstate.key_of(r) or f"{name}-?"
                s[id_] = _obj("subnet", id_, r, name)
        out.append(Side(z, v, s))
    return out[0], out[1]


def touched(running: Side, staged: Side) -> list[tuple[str, str, str]]:
    """[(create|change|delete, kind, id)] of what waits."""
    out = []
    for kind in KINDS:
        now, then = running.of(kind), staged.of(kind)
        for id_ in sorted({*now, *then}, key=natural):
            a, b = now.get(id_), then.get(id_)
            if a != b:
                out.append(("create" if a is None else "delete" if b is None else "change", kind, id_))
    return out


def unseen(running: Side, staged: Side, kind: str, id_: str) -> list[str]:
    """Proxmox's names of the settings that wait on this object and that Overvisor does not show. Those of an object that is deleted go with it: they do not wait."""
    now, then = (side.of(kind).get(id_) for side in (running, staged))
    if then is None:
        return []
    a, b = now.rest if now else {}, then.rest
    return sorted(k for k in {*a, *b} if a.get(k) != b.get(k) or now and (k in a) != (k in b))


# ---- what Proxmox writes on a node ----

@dataclass(frozen=True)
class Stanza:
    owner: tuple[str, str]  # (kind, id): the zone or the VNet that it is made for
    lines: tuple[str, ...]


def cards_of(f: netguard.Facts, bridge: str) -> list[str]:
    """The ports of a bridge for which Proxmox makes a VLAN: cards, bonds and VLANs."""
    i = next((i for i in f.read.ifaces if i.name == bridge), None)
    by = {x.name: x for x in f.read.ifaces}
    return [m for m in (i.members if i else []) if m not in by or by[m].type in ("eth", "bond", "vlan")]


def _aware(f: netguard.Facts, bridge: str) -> bool:
    return (f.read.running.get(bridge) or {}).get("vlan_aware") is True


def uplink(f: netguard.Facts, version: int) -> tuple[str, str] | None:
    """(interface, the node's address there) over which the node goes out: what Proxmox uses for SNAT."""
    for i in f.read.ifaces:
        for g in (netcarry.address(x) for x in i.gateways):
            for a in map(ipaddress.ip_interface, i.addresses):
                if g is not None and g.version == a.version == version and g in a.network:
                    return i.name, str(a.ip)
    return None


def own_peer(f: netguard.Facts, peers: Iterable[str]) -> tuple[str, str] | None:
    """(the peer that is this node, its interface)"""
    at = {str(netcarry.address(a.split("/")[0])): i.name for i in f.read.ifaces if i.type not in netcarry.SDN_TYPES for a in i.addresses}
    return next(((p, at[p]) for p in peers if p in at), None)


def tunnel_end(f: netguard.Facts, peers: Iterable[str]) -> tuple[str, str] | None:
    """(the node's address at its end of a VXLAN tunnel, its interface). A node that is no peer gets the tunnel too, with the address by which it reaches the peers."""
    if mine := own_peer(f, peers):
        return mine
    for ip in filter(None, map(netcarry.address, peers)):
        near = [(net.network.prefixlen, str(net.ip), i.name) for i in f.read.ifaces if i.type not in netcarry.SDN_TYPES for net in map(ipaddress.ip_interface, i.addresses)
                if net.version == ip.version and ip in net.network]
        if near:
            return max(near, key=lambda x: x[0])[1:]
        if way := uplink(f, ip.version):
            return way[1], way[0]
    return None


def vxlan_mtu(f: netguard.Facts, zone: Obj) -> int:
    """What Proxmox sets when the zone has none."""
    if zone.values["mtu"]:
        return zone.values["mtu"]
    mine = tunnel_end(f, zone.values["peers"])
    low = (f.read.shown.get(mine[1]) or {}).get("mtu") if mine else None
    return low - VXLAN_MORE if low else netguard.PLAIN_MTU - VXLAN_MORE


def generated(side: Side, f: netguard.Facts, subnets: Side | None = None) -> dict[str, Stanza]:
    """Interface → its paragraph in the node's file, its lines in Proxmox's order. subnets: the side whose subnets are used, for the dry run. A zone whose bridge the node does not have writes nothing."""
    out: dict[str, Stanza] = {}

    def add(name: str, owner: Obj, *lines: str | None) -> None:
        out.setdefault(name, Stanza((owner.kind, owner.id), tuple(x for x in lines if x)))
    for v in sorted(side.vnets.values(), key=lambda v: v.id):
        zone = side.zones.get(v.values["zone"])
        if zone is None or zone.type not in TYPES or not on(zone, f.node):
            continue
        z, w = zone.values, v.values
        mtu = f"mtu {z['mtu']}" if z["mtu"] else None
        tail = ("bridge_stp off", "bridge_fd 0", *(("bridge-vlan-aware yes", "bridge-vids 2-4094") if w["vlanaware"] else ()))
        alias = f"alias {w['alias']}" if w["alias"] else None
        if zone.type in ON_BRIDGE:
            bridge = z["bridge"]
            if bridge not in f.read.running:
                continue
            aware, cards = _aware(f, bridge), cards_of(f, bridge)
        if zone.type == "simple":
            lines: list[str] = []
            for s in sorted((subnets or side).subnets_in(v.id), key=lambda s: s.id):
                if (gateway := s.values["gateway"]) and s.odd is None:
                    six = ":" in gateway
                    lines.append(f"address {gateway}/{s.values['cidr'].split('/')[1]}")
                    tool, out_at = "ip6tables" if six else "iptables", uplink(f, 6 if six else 4)
                    if s.values["snat"] and out_at:
                        lines += [f"{when} {tool} -t nat {how} POSTROUTING -s {s.values['cidr']} -o {out_at[0]} -j SNAT --to-source {out_at[1]}" for when, how in (("post-up", "-A"), ("post-down", "-D"))]
                        lines += [f"{when} {tool} -t raw {how} PREROUTING -i fwbr+ -j CT --zone 1" for when, how in (("post-up", "-I"), ("post-down", "-D"))]
            families = {":" in x for x in lines if x.startswith("address ")}
            add(v.id, v, *lines, MAC, "bridge_ports none", *tail, mtu, alias, "ip-forward on" if False in families else None, "ip6-forward on" if True in families else None)
        elif zone.type == "vlan":
            if aware:
                add(v.id, v, f"bridge_ports {bridge}.{w['tag']}", *tail, mtu, alias)
                continue
            for a, b in (("ln", "pr"), ("pr", "ln")):
                add(f"{a}_{v.id}", v, "link-type veth", f"veth-peer-name {b}_{v.id}", mtu)
            add(f"{bridge}v{w['tag']}", v, " ".join(["bridge_ports", *(f"{c}.{w['tag']}" for c in cards), f"pr_{v.id}"]), "bridge_stp off", "bridge_fd 0", mtu)
            add(v.id, v, f"bridge_ports ln_{v.id}", *tail, mtu, alias)
        elif zone.type == "qinq":
            name, protocol = zone.id, z["vlan_protocol"]
            if aware:
                port = f"{bridge}.{z['tag']}"
                if protocol:
                    add(bridge, zone, f"bridge-vlan-protocol {protocol}")
                    add(port, zone, f"vlan-protocol {protocol}")
            else:
                port = f"sv_{name}" if cards else ""
                if cards:
                    add(port, zone, f"vlan-raw-device {cards[0]}", f"vlan-id {z['tag']}", f"vlan-protocol {protocol}" if protocol else None)
            for a, b in (("ln", "pr"), ("pr", "ln")):
                add(f"{a}_{name}", zone, "link-type veth", f"veth-peer-name {b}_{name}")
            add(f"z_{name}", zone, mtu, "bridge-stp off", f"bridge-ports {port} ln_{name}", "bridge-fd 0", "bridge-vlan-aware yes", "bridge-vids 2-4094")
            add(v.id, v, f"bridge_ports z_{name}.{w['tag']}" if w["tag"] else f"bridge_ports pr_{name}", *tail, mtu, alias)
        else:
            mine, size = tunnel_end(f, z["peers"]), f"mtu {vxlan_mtu(f, zone)}"
            port = text(str(zone.rest["vxlan-port"])) if zone.rest.get("vxlan-port") else None
            add(f"vxlan_{v.id}", v, f"vxlan-id {w['tag']}", f"vxlan-local-tunnelip {mine[0] if mine else ANY}", *(f"vxlan_remoteip {p}" for p in sorted(z["peers"]) if not mine or p != mine[0]),
                f"vxlan-port {port}" if port else None, size)
            add(v.id, v, f"bridge_ports vxlan_{v.id}", *tail, size, alias)
    return out


ANY = "*"  # what only the node knows. Never in a text for a person: `for_person`
MAC = f"hwaddress {ANY}"  # Proxmox makes up the address of a VNet in a Simple zone itself


def gateways(side: Side, f: netguard.Facts) -> dict[str, list[str]]:
    """VNet → the addresses, with prefix, that it gives to this node. Every VNet that is on the node is in it."""
    out: dict[str, list[str]] = {}
    for v in side.vnets.values():
        zone = side.zones.get(v.values["zone"])
        if on(zone, f.node):
            out[v.id] = [f"{s.values['gateway']}/{s.values['cidr'].split('/')[1]}" for s in side.subnets_in(v.id)
                         if zone.type not in ("vlan", "qinq", "vxlan") and s.values["gateway"] and "/" in s.values["cidr"]]
    return out


def same(line: str, own: frozenset[str] = frozenset()) -> str:
    """A line in the form in which two of them are compared: spelling, spaces, the order of ports. The card and the address of SNAT, the tunnel's own end and the address of a VNet's bridge are what the
    node says they are: they are compared as ANY, when they have the right form, the tunnel's end only when it is an address of the node."""
    w = line.split()
    if not w:
        return ""
    w[0] = w[0].replace("_", "-").lower()
    if w[0] == "bridge-ports":
        w[1:] = sorted(w[1:])
    line = " ".join(w)
    if w[0] == "hwaddress" and (len(w) == 2 and (w[1] == ANY or re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", w[1]))):
        return ""  # an older VNet has none
    if w[0] == "vxlan-local-tunnelip" and len(w) == 2 and w[1] in own:
        return f"{w[0]} {ANY}"
    if m := re.fullmatch(r"(post-(?:up|down) ip6?tables -t nat -[AD] POSTROUTING -s )'?([0-9a-f.:]+/\d+)'? -o '?[A-Za-z][\w.:-]*'? -j SNAT --to-source '?[0-9a-f.:]+'?", line):
        return f"{m[1]}{m[2]} -o {ANY} -j SNAT --to-source {ANY}"
    return line


# ---- the dry run ----

HUNK_RE = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@.*")


@dataclass
class Dry:
    """What a node's dry run says beside what was expected."""
    strange: list[str] = field(default_factory=list)  # in words: what nothing explains
    comes: set[str] = field(default_factory=set)  # the paragraphs that are new in the file, and that nothing explains
    came: list[str] = field(default_factory=list)  # zones that nobody touched and that this apply writes, for their missing bridge has come since. `strange` has only the rest then
    lacks: list[str] = field(default_factory=list)  # in words: what an apply writes and the dry run does not show
    shown: str | None = None  # the text for the page
    hidden: bool = False  # among what is strange is a line that is not shown
    already: bool = False  # nothing changes in the file, for it has already what waits: it was repaired by hand
    signed: list[tuple[str | None, str, str]] = field(default_factory=list)  # (paragraph, sign, line) of its text, when all of it is understood
    unsaid: list[tuple[str, str, str]] = field(default_factory=list)  # the same of what it `lacks`


def _lines(stanzas: dict[str, Stanza], own: frozenset[str]) -> Counter:
    """How often each line stands in each paragraph."""
    out: Counter = Counter()
    for n, s in stanzas.items():
        for x in (f"auto {n}", f"iface {n}", *(y for y in (same(x, own) for x in s.lines) if y)):
            out[n, x] += 1
    return out


def _places(stanzas: dict[str, Stanza]) -> list[str | None]:
    """Line of the file, from 1 → the paragraph that it is in."""
    out: list[str | None] = [None, None]  # nothing has the number 0; the first one is the version
    for n in sorted(stanzas):
        out += [None, n, n, *([n] * len(stanzas[n].lines))]
    return out


def _hunks(raw: str) -> list[tuple[int, int, list[tuple[int, str, str]]]] | None:
    """[(first line in the old file, in the new one, [(line of the text, sign, line)])]. None: this is no such text."""
    out: list[tuple[int, int, list[tuple[int, str, str]]]] = []
    lines = raw.split("\n")
    i = 0
    while i < len(lines):
        m = HUNK_RE.fullmatch(lines[i])
        if not m:
            if lines[i].strip() and not (not out and lines[i].startswith(("---", "+++"))) and not lines[i].startswith("\\"):
                return None
            i += 1
            continue
        left = [int(m[2] or 1), int(m[4] or 1)]
        rows: list[tuple[int, str, str]] = []
        i += 1
        while (left[0] > 0 or left[1] > 0) and i < len(lines):
            sign, body = lines[i][:1] or " ", lines[i][1:]
            if sign != "\\":
                if sign not in "+- ":
                    return None
                left[0] -= sign != "+"
                left[1] -= sign != "-"
                rows.append((i, sign, body))
            i += 1
        if left != [0, 0]:
            return None
        out.append((int(m[1]), int(m[3]), rows))
    return out or None


def differs(raw: Any) -> bool:
    """Does this dry run say that anything changes? Its head does not count: it names a file like /proc/1234/fd/6 and a time, which are others with every read. Nor does the file's version, which
    grows with every apply. What cannot be read does."""
    if raw in (None, ""):
        return False
    if not isinstance(raw, str):
        return True
    if all(not x.strip() or x.startswith(("---", "+++")) for x in raw.split("\n")):
        return False
    hunks = _hunks(raw)
    return hunks is None or any(sign != " " and not re.fullmatch(r"#version:\d+", body.strip()) for _, _, rows in hunks for _, sign, body in rows)


def _counted(hunks: list, old: dict[str, Stanza], new: dict[str, Stanza], own: frozenset[str]) -> tuple[Counter, dict[tuple[str | None, str], int], list[tuple[str | None, str, int]]]:
    """((paragraph, line) → how much more often it stands in the new file, where such a line stands in the text, and (paragraph, sign, its place in the text) of all that changes). A piece that begins inside
    a paragraph does not name it; the line's number does. The third is not the lines with a sign: a difference may give the last lines of a new paragraph to the one above it."""
    out: Counter = Counter()
    macs: Counter = Counter()  # the same for the lines that are not compared
    places: dict[tuple[str | None, str], int] = {}
    where: dict[tuple[str | None, str], int] = {}
    before, after = _places(old), _places(new)
    for a, b, rows in hunks:
        at = [before[a] if a < len(before) else None, after[b] if b < len(after) else None]
        named = [False, False]
        for i, sign, body in rows:
            words_ = body.split()
            sides = {" ": (0, 1), "-": (0,), "+": (1,)}[sign]
            if words_[:1] in (["auto"], ["iface"]) and len(words_) == 2:
                for s in sides:
                    at[s], named[s] = words_[1], True
            line = same(body, own)
            if not words_:
                for s in sides:
                    if not named[s]:  # the next paragraph begins, and its first line names it
                        at[s] = None
                continue
            if re.fullmatch(r"#version:\d+", line):
                continue
            for s in sides:
                places.setdefault((at[s], line), i)
                if not line:
                    macs[at[s], line] += 1 if s else -1
            if not line:
                continue
            for s in sides:
                out[at[s], line] += 1 if s else -1
                if sign != " ":
                    where.setdefault((at[s], line), i)
    signed = [(k[0], "+" if n > 0 else "-", places[k]) for k, n in (*out.items(), *macs.items()) if n]
    return Counter({k: n for k, n in out.items() if n}), where, sorted(signed, key=lambda x: x[2])


def understand(raw: Any, f: netguard.Facts, running: Side, staged: Side) -> Dry:
    """Is the dry run of this node (`interfaces-diff`, as Proxmox gave it) what the objects that wait explain, all of it and nothing else?"""
    own = frozenset(str(netcarry.address(a.split("/")[0])) for i in f.read.ifaces for a in i.addresses)
    old, full, partly = generated(running, f), generated(staged, f), generated(staged, f, running)

    def difference(new: dict[str, Stanza]) -> Counter:
        d = _lines(new, own)
        d.subtract(_lines(old, own))
        return Counter({k: n for k, n in d.items() if n})
    want, texts = difference(full), {**_texts(old, own), **_texts(full, own)}

    def lacks(dry: Dry, expected: Counter) -> Dry:
        """What an apply writes beside what this dry run could show."""
        for (at, line), n in sorted(want.items(), key=lambda x: (natural(x[0][0]), x[0][1])):
            if expected[at, line] != n:
                dry.unsaid.append((at, "+" if n > 0 else "-", for_person(texts[at, line])))
        dry.lacks = [f"{sign} iface {at}: {line.strip()}" for at, sign, line in dry.unsaid]
        return dry
    if raw not in (None, "") and not isinstance(raw, str):
        return Dry(["it is no text"])
    hunks = _hunks(raw) if differs(raw) else []
    if not hunks and hunks is not None:
        raw = None
    if hunks is None:
        return Dry(["it is not in the form of a difference"], shown=redact_text(raw), hidden=redact_text(raw) != raw)
    goes = difference(partly)
    if not hunks and goes and all(n < 0 for n in goes.values()):
        # Proxmox compares the file with what it would write, so the file is right already. Only for lines that go: one that should come and does not is a mistake of somebody's
        return lacks(Dry(already=True), goes)
    if not hunks and goes and (n := sum(map(abs, want.values()))):
        return Dry([f"it says that nothing changes, but what waits changes {n} line{'' if n == 1 else 's'} there. Somebody else may have applied it, or the file was repaired by hand: then apply in Proxmox"])
    best: Dry | None = None
    for new in (full, partly):
        got, where, signed = _counted(hunks, old, new, own)
        expected = difference(new)
        wrong = sorted((k for k in got.keys() | expected.keys() if got[k] != expected[k]), key=lambda k: (natural(k[0] or ""), k[1]))
        cut = redact_text(raw).split("\n") if raw else []
        understood = {i for k, i in where.items() if k not in wrong}
        lines = raw.split("\n") if raw else []
        dry = Dry(shown="\n".join(line if i in understood else c for i, (line, c) in enumerate(zip(lines, cut))) if raw else None)
        for k in wrong:
            at, line = k
            i = where.get(k)
            secret = i is not None and cut[i] != lines[i]
            dry.hidden = dry.hidden or secret
            if at and line == f"iface {at}" and got[k] > 0:
                dry.comes.add(at)
            what = "a line that Overvisor does not show" if secret else f"“{redact_text(line)}”"
            here = f" of {at}" if at else ""
            dry.strange.append(f"{what}{here} {'comes' if got[k] > 0 else 'goes'}, and nothing that waits explains it" if abs(got[k]) > abs(expected[k]) or got[k] * expected[k] < 0 else
                               f"“{line}”{here} should {'come' if expected[k] > 0 else 'go'}, and it does not say so")
        if new is partly:
            lacks(dry, expected)
        if not dry.strange:
            shown = (dry.shown or "").split("\n")
            dry.signed = [(at, sign, shown[i][1:]) for at, sign, i in signed]
            return dry
        if best is None or len(dry.strange) < len(best.strange):
            best = dry
    if came := _came(best.comes, f, running, staged):  # the file is from before the bridge came: compared once more with what stood in it then
        rest = understand(raw, f, replace(running, vnets={k: v for k, v in running.vnets.items() if v.values["zone"] not in came}), staged)
        return replace(rest, shown=best.shown, came=sorted({*came, *rest.came}, key=natural))
    return best


def _came(comes: set[str], f: netguard.Facts, running: Side, staged: Side) -> set[str]:
    """The zones that are the same in what runs and in what is staged, but for their nodes, and of which these paragraphs are."""
    def rest(z: Obj | None) -> Obj | None:
        return z and replace(z, values={k: v for k, v in z.values.items() if k != "nodes"})
    out = set()
    for name, s in generated(running, f).items():
        zone = running.zone_of(running.of(s.owner[0])[s.owner[1]])
        if name in comes and zone.type in ON_BRIDGE and rest(staged.zones.get(zone.id)) == rest(zone) and staged.of(s.owner[0]).get(s.owner[1]) == running.of(s.owner[0])[s.owner[1]]:
            out.add(zone.id)
    return out


def for_person(line: str) -> str:
    return line.replace(ANY, "…") if line == MAC or line.startswith("vxlan-local-tunnelip") else line


def _texts(stanzas: dict[str, Stanza], own: frozenset[str]) -> dict[tuple[str, str], str]:
    """(paragraph, a line as it is compared) → the line as it stands in the file."""
    return {(n, y): x if y.startswith(("auto ", "iface ")) else f"\t{x}" for n, s in stanzas.items() for x in (f"auto {n}", f"iface {n}", *s.lines) for y in (same(x, own),) if y}


def _in_place(them: list[tuple[str, str]], name: str, old: dict[str, Stanza], new: dict[str, Stanza]) -> list[tuple[str, str]]:
    """These lines (sign, line) of one paragraph in the order in which Proxmox writes it, an old line before the new one at its place: what the dry run does not show stands at the end of them otherwise.
    A line that `generated` does not know stays behind the one before it."""
    def key(line: str) -> str:
        word = line.split()[0].replace("_", "-").lower()
        return word if word in ("hwaddress", "vxlan-local-tunnelip") else same(line)  # these two are compared as ANY, or not at all
    a, b = ([key(x) for x in (f"auto {name}", f"iface {name}", *s[name].lines)] if name in s else [] for s in (old, new))
    places: dict[tuple[str, str], int] = {}
    for _, a0, a1, b0, b1 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        for sign, x in (*(("-", x) for x in a[a0:a1]), *(("+", x) for x in b[b0:b1])):
            places.setdefault((sign, x), len(places))
    at, out = -1, []
    for sign, line in them:
        at = places.get((sign, key(line)), at) if line.strip() else at
        out.append((at, sign, line))
    return [(sign, line) for _, sign, line in sorted(out, key=lambda x: x[0])]


def lines_back(f: netguard.Facts, running: Side, staged: Side, dry: Dry | None = None) -> list[str]:
    """What an apply changes in the node's file, for the way back by hand: `+` and `-` lines below the paragraph that they belong to, which has no sign. In the words of the node's own dry run, when that
    was read and understood, for only the node knows some of them; what that leaves out is added. Else as `generated` has them."""
    out: list[str] = []
    old, new = generated(running, f), generated(staged, f)
    if dry is not None and not dry.strange:
        for n in sorted({at or "" for at, _, _ in (*dry.signed, *dry.unsaid)}):
            mine = [f"{sign}{line.rstrip()}" for sign, line in _in_place([(sign, line) for at, sign, line in (*dry.signed, *dry.unsaid) if (at or "") == n], n, old, new)]
            out += mine if f"+iface {n}" in mine or f"-iface {n}" in mine or not n else [f"  iface {n}", *mine]
        return out
    for n in sorted({*old, *new}):
        a, b = (list(map(for_person, s[n].lines)) if n in s else None for s in (old, new))
        if a == b:
            continue
        if a is None or b is None:
            sign = "+" if a is None else "-"
            out += [f"{sign}auto {n}", f"{sign}iface {n}", *(f"{sign}\t{x}" for x in b or a)]
            continue
        more, less = Counter(b), Counter(a)
        less.subtract(Counter(b)), more.subtract(Counter(a))
        out += [f"  iface {n}", *(f"-\t{x}" for x in dict.fromkeys(a) if less[x] > 0), *(f"+\t{x}" for x in dict.fromkeys(b) if more[x] > 0)]
    return out
