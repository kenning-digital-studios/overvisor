# SPDX-License-Identifier: AGPL-3.0-or-later
# Derived in part from pve-firewall 6.0.9 (src/PVE/Firewall.pm), proxmox-firewall 1.2.7 and proxmox-ve-config 0.14.0 (src/firewall).
# Copyright (C) 2014-2026 Proxmox Server Solutions GmbH <support@proxmox.com>, AGPL-3.0-or-later.
# Modified: the order of the rules and what one matches, re-implemented in Python for tests, 2026-12-27.
"""FW-01 phase 4: a slow model of what a node does with ONE packet, to check app/fweval.py against. Written before the evaluator, from the source of
pve-firewall 6.0.9 (src/PVE/Firewall.pm) and proxmox-firewall 1.2.7 with proxmox-ve-config 0.14.0. It imports nothing of the application.

    world = {"options": {…}, "rules": […], "groups": {name: […]}, "aliases": {name: cidr}, "ipsets": {name: [{cidr, nomatch}]},
             "nodes": {name: {"options": {…}, "rules": […], "addresses": […], "local": cidr}},
             "links": [{"port": n, "addresses": {node: address}}],
             "guests": [{"vmid", "node", "options", "rules", "aliases", "ipsets"}], "vnets": {name: {"options", "rules"}},
             "storages": [a row of /storage], "datacenter": {"migration": {"type", "network"}, "replication": the same}}
    A node may have "nets": [address/prefix of each interface]; without it, its addresses in the net `local`.
    packet = Packet(src, dst, proto, dport, sport, iface)

`passes(world, node, "in"|"out", packet)`: is a NEW packet let through? What an open connection saves does not count. A node whose files have a fault that stops
the loading (`nft_fault`, `ipt_fault`) lets nothing through here: nobody knows which rules it has.
`errors(world, rule)`, `entry_errors(…)`: what Proxmox's API would put into `errors`. `passes` works it out itself and never reads that key.
"""
import ipaddress
import re
from dataclasses import dataclass

IP, NET = ipaddress.ip_address, ipaddress.ip_network
PORTS = {"ssh": 22, "http": 80, "https": 443}
NUMBER = {"icmp": 1, "tcp": 6, "udp": 17, "gre": 47, "esp": 50, "icmpv6": 58, "ipv6-icmp": 58, "sctp": 132}
WITH_PORTS = {"tcp", "udp", "sctp", "6", "17", "132"}
MACROS = {"SSH": [("tcp", "22")], "PMG": [("tcp", "8006")], "VNC": [("tcp", "5900:5999")], "HTTP": [("tcp", "80")], "Web": [("tcp", "80"), ("tcp", "443")],
          "Ping": [("icmp", None), ("icmpv6", None)], "SMB": [("udp", "135,445"), ("udp", "137:139"), ("udp", "1024:65535", "137"), ("tcp", "135,139,445")], "GRE": [("47", None)],
          "DNS": [("udp", "53"), ("tcp", "53")]}
LOWER = {m.lower(): m for m in MACROS}  # Firewall.pm:1990: a macro is found in any case
NAME = r"[A-Za-z][A-Za-z0-9\-_]+"


@dataclass(frozen=True)
class Packet:
    src: str
    dst: str
    proto: str = "tcp"
    dport: int | None = None
    sport: int | None = 40000
    iface: str = "vmbr0"

    @property
    def version(self):
        return IP(self.src).version


class Bad(Exception):
    """(field, words)"""


# ---- one value ----

def element_has(text, address):
    if "-" in text:
        a, b = (IP(x) for x in text.split("-"))
        return a.version == address.version and a <= address <= b
    n = NET(text, strict=False)
    return n.version == address.version and address in n


def c_number(text):
    """strtoul with base 0, as iptables reads a port: 022 is 18, and 08 is nothing. One udp or dccp port alone is a plain number to iptables 1.8.11;
    that is left out here on purpose: the evaluator says "unknown" to both, and what lets nothing through finds a "pass" that rests on it."""
    try:
        return int(text, 8) if re.fullmatch("0[0-9]+", text) else int(text)
    except ValueError:
        return None


def ports_have(text, port, backend="nftables"):
    read = c_number if backend == "iptables" else int
    for part in text.split(","):
        a, _, b = part.partition(":")
        a = str(PORTS.get(a, a))
        if port is not None and read(a) <= port <= read(b or a):
            return True
    return False


def alias_of(world, text, guest=None):
    m = re.fullmatch(rf"(dc/|guest/)?({NAME})", text)
    if not m:
        return None
    name = m[2].lower()
    if m[1] != "dc/" and guest and name in guest.get("aliases", {}):
        return guest["aliases"][name]
    return world["aliases"].get(name) if m[1] != "guest/" else None


def set_of(world, text, guest=None):
    """The entries. The name is compared as it is written: sets are in lower case, the name in a rule is not changed."""
    m = re.fullmatch(rf"\+(dc/|guest/)?({NAME})", text)
    if not m:
        return None
    if m[1] != "dc/" and guest and m[2] in guest.get("ipsets", {}):
        return guest["ipsets"][m[2]]
    return world["ipsets"].get(m[2]) if m[1] != "guest/" else None


def entry_net(world, entry, guest=None):
    text = entry["cidr"]
    return NET(text, strict=False) if re.match(r"[0-9a-fA-F:.]+(/\d+)?\Z", text) and (":" in text or text[0].isdigit()) else NET(alias_of(world, text, guest), strict=False)


def set_has(world, entries, address, backend, guest=None):
    good = [(entry_net(world, e, guest), bool(e.get("nomatch"))) for e in entries if not entry_errors(world, entries, e, guest)]
    hit = [(n, no) for n, no in good if n.version == address.version and address in n]
    if backend == "nftables":  # two kernel sets: in the one, and not in the other
        return any(not no for _, no in hit) and not any(no for _, no in hit)
    last = dict(hit)  # hash:net: the same network twice is one entry, the last one
    return not last[max(last, key=lambda n: n.prefixlen)] if last else False


# ---- what Proxmox finds wrong ----

def entry_errors(world, entries, entry, guest=None):
    text = entry["cidr"]
    try:
        net = NET(text, strict=False)
    except ValueError:
        got = alias_of(world, text, guest)
        if got is None:
            return {"cidr": f"no such alias '{text}'" if re.fullmatch(rf"(dc/|guest/)?{NAME}", text) else "value does not look like a valid IP address or CIDR network"}
        net = NET(got, strict=False)
    if net.prefixlen == 0:
        return {"cidr": "a zero prefix is not allowed in ipset entries"}
    at = next(i for i, e in enumerate(entries) if e is entry)
    if not entry.get("own") and any(e["cidr"] == text for e in entries[:at]):
        return {"cidr": f"duplicate ipset entry for '{text}'"}
    return None


def errors(world, rule, guest=None):
    out, versions = {}, []
    if rule["type"] == "group":
        return None
    for k in ("source", "dest"):
        text = rule.get(k)
        if not text:
            continue
        if text.startswith("+"):
            m = re.fullmatch(rf"\+(?:dc/|guest/|sdn/)?({NAME})", text)
            if not m or (m[1] not in world["ipsets"] and m[1] not in (guest or {}).get("ipsets", {})):  # the scope is not looked at here
                out[k] = "no such ipset"
        elif re.fullmatch(rf"(dc/|guest/)?{NAME}", text):
            got = alias_of(world, text, guest)
            if got is None:
                out[k] = "no such alias"
            else:
                versions.append(NET(got, strict=False).version)
        else:
            try:
                parts = text.split(",")
                vs = {IP(x).version for x in text.split("-")} if "-" in text else {NET(p).version for p in parts}
                if len(vs) > 1:
                    raise ValueError
                versions += vs
            except ValueError:
                out[k] = "invalid IP address"
    if len(set(versions)) > 1:
        out["source"] = "detected mixed ipv4/ipv6 addresses in rule"
    proto = rule.get("proto")
    if proto and proto not in NUMBER and not (proto.isdigit() and int(proto) < 143):
        out["proto"] = "unknown protocol"
    for k in ("dport", "sport"):
        text = rule.get(k)
        if text:
            if not proto and not rule.get("macro"):
                out["proto"] = "missing property"
            elif rule.get("macro"):
                out[k] = "already define in macro"
            elif proto not in WITH_PORTS:
                out[k] = "does not support ports"
            for part in text.split(","):
                ends = [PORTS.get(p, p) for p in part.split(":")]
                if not all(str(p).isdigit() and int(p) <= 65535 for p in ends) or (len(ends) == 2 and int(ends[0]) > int(ends[1])):
                    out[k] = f"invalid port '{part}'"
    if rule.get("macro") and rule["macro"].lower() not in LOWER:
        out["macro"] = "unknown macro"
    return out or None


# ---- one rule ----

def side_matches(world, text, address, backend, guest=None):
    if not text:
        return True
    if text.startswith("+"):
        got = set_of(world, text, guest)
        if got is None:
            raise Bad("no such ipset")  # the rule is left out, without a word in the API
        return set_has(world, got, address, backend, guest)
    got = alias_of(world, text, guest)
    return any(element_has(t, address) for t in ([got] if got else text.split(",")))


def rule_matches(world, rule, p, backend):
    if rule.get("iface") and rule["iface"] != p.iface:
        return False
    if not (side_matches(world, rule.get("source"), IP(p.src), backend) & side_matches(world, rule.get("dest"), IP(p.dst), backend)):
        return False
    want = MACROS[LOWER[rule["macro"].lower()]] if rule.get("macro") else [(rule.get("proto"), rule.get("dport"))]

    def number(x):
        return int(x) if x.isdigit() else NUMBER[x]
    return any((proto is None or number(proto) == number(p.proto) or (backend == "iptables" and proto == "0"))  # iptables: -p 0 is every protocol
               and (ports is None or ports_have(ports, p.dport, backend)) and not (more and not ports_have(more[0], p.sport)) for proto, ports, *more in want) and (not rule.get("sport") or ports_have(rule["sport"], p.sport, backend))


def walk(world, rules, direction, p, backend, outer=None):
    """True or False when a rule decides, None when none does."""
    for r in rules:
        if not r.get("enable") or (outer and outer.get("iface") and outer["iface"] != p.iface):
            continue
        if r["type"] == "group":
            got = walk(world, world["groups"].get(r["action"], []), direction, p, backend, r)
            if got is not None:
                return got
        elif r["type"] == direction and not errors(world, r):
            try:
                if rule_matches(world, r, p, backend):
                    return r["action"] == "ACCEPT"
            except Bad:
                continue
    return None


# ---- a node ----

def nft_fault(world, node):
    """Does something stop every update of this node?"""
    everywhere = [(world["rules"], None), (world["nodes"][node]["rules"], None), *((r, None) for r in world["groups"].values()),
                  *((v["rules"], None) for v in world.get("vnets", {}).values()), *((g["rules"], g) for g in world.get("guests", []) if g["node"] == node)]
    for rules, guest in everywhere:
        for r in rules:
            if errors(world, r, guest) or (r["type"] == "group" and r["action"] not in world["groups"]):
                return True
    sets = [(e, None) for e in world["ipsets"].values()] + [(e, g) for g in world.get("guests", []) if g["node"] == node for e in g.get("ipsets", {}).values()]
    return any(entry_errors(world, rows, e, g) for rows, g in sets for e in rows)


def ipt_takes(text):
    """Does iptables take this list of ports? What it says was tried with iptables-translate 1.8.11 (tests/test_fw04_fix1.py has the table)."""
    parts = [[c_number(str(PORTS.get(e, e))) for e in p.split(":")] for p in text.split(",")]
    if any(e is None for p in parts for e in p):
        return False
    pairs = [p for p in parts if len(p) == 2]
    if len(parts) == 1:
        return all(a <= b for a, b in pairs)
    return all(a < b for a, b in pairs) and sum(map(len, parts)) <= 15


def ipt_fault(world, node):
    """Does something of what Proxmox makes for this node stop iptables-restore or ipset? Then nothing new is loaded."""
    if "local_network" in world["aliases"] and NET(world["aliases"]["local_network"], strict=False).prefixlen == 0:
        return True
    rows = [(r, None) for r in [*world["rules"], *world["nodes"][node]["rules"]]] if world["nodes"][node]["options"].get("enable", 1) else []
    for g in world.get("guests", []):
        on = [n["key"] for n in g.get("nics", [{"key": "net0", "firewall": True}]) if n["firewall"]]
        if g["node"] == node and g["options"].get("enable"):
            rows += [(r, g) for r in g["rules"] if on and r.get("iface") in (None, *on)]
    rows = [(r, g) for r, g in rows if r.get("enable") and not errors(world, r, g)]
    rows += [(r, None) for name in {r["action"] for r, _ in rows if r["type"] == "group"} for r in world["groups"].get(name, []) if r.get("enable") and not errors(world, r)]
    return any(r["type"] in ("in", "out") and r.get(k) and not ipt_takes(r[k]) for r, _ in rows for k in ("dport", "sport"))


def management(world, node):
    local = world["aliases"].get("local_network", world["nodes"][node]["local"])
    # Firewall.pm:4518: added after the file was checked, so it is there also when the set has the same network already
    return [*world["ipsets"].get("management", []), {"cidr": local, "own": True}] if local else world["ipsets"].get("management", [])


def neighbours(world, node, direction, p, backend):
    """IPv6 needs neighbour discovery before the first packet arrives. Its option `ndp` is on unless it is 0."""
    if p.version == 4 or world["nodes"][node]["options"].get("ndp", 1):
        return True
    if backend == "nftables":
        return False
    ask = Packet(p.src, p.dst, "icmpv6", None, None, p.iface)
    got = walk(world, [*world["nodes"][node]["rules"], *world["rules"]], direction, ask, backend)
    return world["options"].get(f"policy_{direction}", {"in": "DROP", "out": "ACCEPT"}[direction]) == "ACCEPT" if got is None else got


def passes(world, node, direction, p):
    n, policy = world["nodes"][node], world["options"].get(f"policy_{direction}", {"in": "DROP", "out": "ACCEPT"}[direction])
    if not world["options"].get("enable"):
        return True
    backend = "nftables" if n["options"].get("nftables") else "iptables"
    if nft_fault(world, node) if backend == "nftables" else ipt_fault(world, node):
        return False
    if not n["options"].get("enable", 1):
        return True
    if backend == "nftables" and any(v["options"].get("enable") for v in world.get("vnets", {}).values()):
        return False  # its chain is in the host's table too; what it does depends on the interface: here it always drops
    world = {**world, "ipsets": {**world["ipsets"], **({"management": management(world, node)} if "management" in world["ipsets"] else {})}}
    if not neighbours(world, node, direction, p, backend):
        return False
    from_management = set_has(world, management(world, node), IP(p.src), backend) if direction == "in" else False
    rules = [*n["rules"], *world["rules"]]
    if backend == "nftables":
        if direction == "in":
            if p.proto == "tcp" and (p.dport in (8006, 3128, 22) or 5900 <= (p.dport or 0) <= 5999) and from_management:
                return True
            if p.proto == "udp" and 5405 <= (p.dport or 0) <= 5412:
                return True
        got = walk(world, rules, direction, p, backend)
        return policy == "ACCEPT" if got is None else got
    if direction == "in" and "blacklist" in world["ipsets"] and set_has(world, world["ipsets"]["blacklist"], IP(p.src), backend):
        return False
    got = walk(world, rules, direction, p, backend)
    if got is not None:
        return got
    if direction == "in" and p.proto == "tcp" and from_management and (p.dport in (8006, 3128, 22) or 5900 <= (p.dport or 0) <= 5999 or 60000 <= (p.dport or 0) <= 60050):
        return True
    if p.proto == "udp" and p.dport in (5404, 5405):
        far, near = (p.src, p.dst) if direction == "in" else (p.dst, p.src)
        for link in world["links"]:
            if link["addresses"].get(node) and IP(link["addresses"][node]) == IP(near) and any(IP(a) == IP(far) for o, a in link["addresses"].items() if o != node and a):
                return True
    if direction == "out" and p.proto == "tcp" and (p.dport in (8006, 22, 3128) or 5900 <= (p.dport or 0) <= 5999):
        if element_has(world["aliases"].get("local_network", n["local"]), IP(p.dst)):
            return True
    return policy == "ACCEPT"


# ---- the checks, one packet after the other ----

def edges(world, version):
    """Every address at which some rule, alias or set begins or ends, and its neighbours: between two of them nothing changes."""
    texts = [*world["aliases"].values(), *(e["cidr"] for rows in world["ipsets"].values() for e in rows), *(n["local"] for n in world["nodes"].values() if n["local"])]
    for rules in (world["rules"], *world["groups"].values(), *(n["rules"] for n in world["nodes"].values())):
        texts += [t for r in rules for k in ("source", "dest") for t in (r.get(k) or "").split(",")]
    out = set()
    top = 2 ** (32 if version == 4 else 128) - 1
    for text in texts:
        try:
            a, b = (IP(x) for x in text.split("-")) if "-" in text else (lambda n: (n[0], n[-1]))(NET(text, strict=False))
        except ValueError:
            continue
        if a.version == version:
            out |= {x for x in (int(a) - 1, int(a), int(b), int(b) + 1) if 0 <= x <= top}
    return out


def inside(world, nets, version):
    """The edges that lie in the networks, and the networks' own ends."""
    make = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    nets = [NET(n, strict=False) for n in nets if NET(n, strict=False).version == version]
    return [str(make(x)) for x in sorted({x for n in nets for x in edges(world, version) | {int(n[0]), int(n[-1])} if int(n[0]) <= x <= int(n[-1])})]


def ifaces(world, node):
    rules = [*world["rules"], *world["nodes"][node]["rules"]]
    return ["vmbr0", *sorted({r["iface"] for r in rules if r.get("iface")} - {"vmbr0"})]


def first_ports(world, key):
    """The first port of every range that a rule names for `key`; a macro counts with all of its parts."""
    rules = [r for rs in (world["rules"], *world["groups"].values(), *(n["rules"] for n in world["nodes"].values())) for r in rs]
    texts = [r.get(key) for r in rules] + [part[1 if key == "dport" else 2] for r in rules for part in MACROS.get(LOWER.get((r.get("macro") or "").lower()), []) if len(part) > (1 if key == "dport" else 2)]
    ports = [str(PORTS.get(p.split(":")[0], p.split(":")[0])) for t in texts if t for p in t.split(",")]
    return {int(p) for p in ports if p.isdigit() and int(p) <= 65535}


def sports(world):
    return sorted({40000} | first_ports(world, "sport"))


def inbound(world, node, nets, proto, port, to=None):
    """The first packet that does not get through, or None."""
    for dst in to or world["nodes"][node]["addresses"]:
        for src in inside(world, nets, IP(dst).version):
            for iface in ifaces(world, node):
                for sport in sports(world):
                    p = Packet(src, dst, proto, port, sport, iface)
                    if not passes(world, node, "in", p):
                        return p
    return None


def dropped_pairs(world, node, points):
    """Every source and destination that one outbound DROP or REJECT names, together."""
    n, out = world["nodes"][node], set()
    backend = "nftables" if n["options"].get("nftables") else "iptables"
    rows = [*n["rules"], *world["rules"]]
    for r in [*rows, *(x for g in rows if g["type"] == "group" for x in world["groups"].get(g["action"], []))]:
        if r["type"] == "out" and r["action"] != "ACCEPT" and (r.get("source") or r.get("dest")) and not errors(world, r):
            try:
                src, dst = ([x for x in points if side_matches(world, r.get(k), IP(x), backend)] for k in ("source", "dest"))
            except Bad:
                continue
            out |= {(a, b) for a in src for b in dst}
    return out


# ---- what the nodes serve to each other ----

FREE = [1, 111, 635, 2049, 20048, 32765, 45000, 65535]  # for a service whose ports are not fixed: some, and the edges of all that a rule names


def nets_of(world, node):
    n = world["nodes"][node]
    return [ipaddress.ip_interface(x) for x in n.get("nets") or [f"{a}/{NET(n['local']).prefixlen if n['local'] else IP(a).max_prefixlen}" for a in n["addresses"]]]


def speaks_from(world, node, dst):
    """The addresses that this node may use towards dst: those in the narrowest of its nets that has it; when none has, any."""
    mine = [i for i in nets_of(world, node) if i.version == IP(dst).version]
    near = [i for i in mine if IP(dst) in i.network]
    most = max((i.network.prefixlen for i in near), default=None)
    return [str(i.ip) for i in ([i for i in near if i.network.prefixlen == most] or mine)]


def named_hosts(row):
    """(addresses, names) in the fields of a storage that say where it is."""
    text = " ".join(str(row[k]) for k in ("server", "server2", "portal", "monhost") if row.get(k))
    six = re.findall(r"(?<![0-9a-f:.])(?:[0-9a-f]{1,4}:)+(?::?[0-9a-f]{1,4})*(?::[0-9a-f]{1,4}|:)", re.sub(r"\bv[12]:|\]:\d+", " ", text))
    rest = text
    for a in six:
        rest = rest.replace(a, " ")
    four = re.findall(r"\d+\.\d+\.\d+\.\d+", rest)
    names = [w for w in re.findall(r"[A-Za-z][A-Za-z0-9.-]*", rest) if w not in ("v1", "v2")]
    return [str(IP(a)) for a in [*six, *four]], names


def users(world, row):
    """The nodes that use a storage, also through an LVM that lies on it."""
    def on(r):
        return {n for n in world["nodes"] if not r.get("disable") and (not r.get("nodes") or n in r["nodes"].split(","))}
    return on(row).union(*(on(r) for r in world.get("storages", []) if r["type"] == "lvm" and str(r.get("base", "")).split(":")[0] == row["storage"]))


def port_edges(world):
    rules = [r for rs in (world["rules"], *world["groups"].values(), *(n["rules"] for n in world["nodes"].values())) for r in rs]
    texts = [t for r in rules for t in (r.get("dport"), *(part[1] for part in MACROS.get(LOWER.get((r.get("macro") or "").lower()), []))) if t]
    ends = {c_number(str(PORTS.get(e, e))) if base else int(e) if e.isdigit() else None for t in texts for p in t.split(",") for e in p.split(":") for base in (0, 1)} - {None}
    return {x for e in ends | {3128, 8006, 22, 5404, 5405, 5412, 5900, 5999, 60000, 60050} for x in (e - 1, e, e + 1) if 0 < x < 65536}


def tried(world, spans):
    return sorted({x for a, b in spans for x in {a, b} | {e for e in port_edges(world) if a <= e <= b}})


def served(world, node):
    """Every new connection that another node opens to this one because of a storage: (src, dst, proto, port)."""
    own, out = nets_of(world, node), []
    others = [n for n in world["nodes"] if n != node]
    everything = [(p, x) for p in ("tcp", "udp") for x in sorted({*FREE, *port_edges(world)})]
    ceph = False
    for row in world.get("storages", []):
        kind, (at, names) = row["type"], named_hosts(row)
        if kind in ("rbd", "cephfs"):  # its daemons run whether or not the storage is on
            ceph = ceph or not row.get("monhost") or bool(names) or any(IP(a) in {i.ip for m in world["nodes"] for i in nets_of(world, m)} for a in at)
            continue
        if kind in ("dir", "lvm", "lvmthin", "zfspool", "btrfs"):
            continue
        options = row.get("options") or ""
        port = re.search(r"(?:^|,)port=(\d+)", options)
        end = re.search(r"(?<=[0-9A-Za-z\]]):(\d+)$", row.get("portal") or "") if (row.get("portal") or "").count(":") == 1 or "]" in (row.get("portal") or "") else None
        if kind == "nfs":
            asked = [("tcp", int(port[1]) if port else 2049)] if re.search(r"(?:^|,)(?:nfs)?vers=4", options) else everything
        elif kind in ("cifs", "iscsi", "iscsidirect", "zfs", "pbs"):
            first = int(port[1]) if port and kind == "cifs" else 445 if kind == "cifs" else int(row.get("port") or 8007) if kind == "pbs" else int(end[1]) if end else 3260
            asked = [("tcp", first), *([("tcp", 22)] if kind == "zfs" else [])]
        else:
            asked = everything
        for dst in own:
            if names or str(dst.ip) in at:  # a name may be any node's
                out += [(src, str(dst.ip), p, x) for o in others if o in users(world, row) for src in speaks_from(world, o, dst.ip) if IP(src).version == dst.version for p, x in asked]
    if ceph:
        for o in others:
            pairs = [(a, b) for a in nets_of(world, o) for b in own if a.version == b.version]
            shared = [(a, b) for a, b in pairs if a.ip in b.network or b.ip in a.network]
            out += [(str(a.ip), str(b.ip), "tcp", x) for a, b in shared or pairs for x in tried(world, [(3300, 3300), (6789, 6789), (6800, 7300)])]
    return out


def moves(world, node):
    """The same for migrations and replications that are not encrypted: their own ports on the address in the network for them."""
    out = []
    dc = world.get("datacenter", {})
    for what in filter(None, (dc.get("migration"), dc.get("replication"))):
        if what.get("type") != "insecure":
            continue
        def at(n):
            return [str(i.ip) for i in nets_of(world, n) if not what.get("network") or i.ip in NET(what["network"], strict=False)] if what.get("network") else world["nodes"][n]["addresses"][:1]  # noqa: B023
        out += [(src, dst, "tcp", x) for o in world["nodes"] if o != node for dst in at(node) for src in speaks_from(world, o, dst) for x in tried(world, [(60000, 60050)])]
    return out


def first_lost(world, node, packets):
    for src, dst, proto, port in dict.fromkeys(packets):
        for iface in ifaces(world, node):
            for sport in sports(world):
                p = Packet(src, dst, proto, port, sport, iface)
                if not passes(world, node, "in", p):
                    return p
    return None


def check(world, node, name, console=(), admins=(), link=None):
    """The first packet that the check needs and that is dropped, or None."""
    others = [n for n in world["nodes"] if n != node]
    if name == "console":
        return inbound(world, node, console, "tcp", 8006)
    if name in ("admin_web", "admin_ssh"):
        return inbound(world, node, admins, "tcp", 8006 if name == "admin_web" else 22)
    if name in ("peers_web", "peers_ssh"):
        return inbound(world, node, [a for o in others for a in world["nodes"][o]["addresses"]], "tcp", 8006 if name == "peers_web" else 22)
    if name in ("served", "peers_migration"):
        return first_lost(world, node, (served if name == "served" else moves)(world, node))
    if name == "corosync":
        at = world["links"][link]
        own = at["addresses"][node]
        for o in others:
            got = inbound(world, node, [at["addresses"][o]], "udp", at["port"], [own])
            if got:
                return got
            for iface in ifaces(world, node):
                for sport in sports(world):
                    p = Packet(own, at["addresses"][o], "udp", at["port"], sport, iface)
                    if not passes(world, node, "out", p):
                        return p
        return None
    assert name == "outbound"
    for version, own in ((4, "10.20.0.1"), (6, "2001:db8::1")):
        points = inside(world, ["0.0.0.0/0" if version == 4 else "::/0"], version)
        if version == 6 and not any(IP(a).version == 6 for a in [*world["nodes"][node]["addresses"], *(x["addresses"].get(node) or "10.20.0.1" for x in world["links"])]) \
                and not world["nodes"][node]["options"].get("ndp", 1):
            world = {**world, "nodes": {**world["nodes"], node: {**world["nodes"][node], "options": {**world["nodes"][node]["options"], "ndp": 1}}}}
        pairs = {(own, d) for d in points} | {(s, own) for s in points} | {(s, s) for s in points} | dropped_pairs(world, node, [own, *points])
        for src, dst in sorted(pairs):
            for proto, port in [(x, y) for x in ("tcp", "udp", "sctp") for y in sorted({443, 3260} | first_ports(world, "dport"))] + [("icmp" if version == 4 else "icmpv6", None), ("gre", None)]:
                for iface in ifaces(world, node):
                    for sport in sports(world):
                        p = Packet(src, dst, proto, port, sport, iface)
                        if not passes(world, node, "out", p):
                            return p
    return None
