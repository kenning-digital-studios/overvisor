# SPDX-License-Identifier: AGPL-3.0-or-later
# Derived in part from pve-firewall 6.0.9 (src/PVE/Firewall.pm), proxmox-firewall 1.2.7 (proxmox-firewall: resources/proxmox-firewall.nft,
# src/firewall.rs, src/rule.rs, src/object.rs) and proxmox-ve-config 0.14.0 (src/firewall).
# Copyright (C) 2014-2026 Proxmox Server Solutions GmbH <support@proxmox.com>, AGPL-3.0-or-later.
# Modified: the order of the rules and what one matches, re-implemented in Python, 2026-12-27.
"""FW-01 phase 4: would this firewall configuration cut off a node, the cluster or Overvisor? Pure: facts in, verdicts out, no I/O.
The contract is in api/README.md.

`evaluate` answers for every node and every check with {node, check, verdict, by, detail}, for corosync also `link`:

    verdict   pass      Proxmox surely lets a new connection from every needed source in
              blocked   something drops one of them, or may drop it before anything surely lets it in
              unknown   it cannot be told. Both of these are a refusal
    by        what decides: {level: cluster|node, pos[, group, group_pos]} a rule; {level: builtin, builtin}; {level: policy, policy};
              {level: option, option}; None: nothing of the firewall, `detail` says what

How: the rules are taken in Proxmox's own order for each backend, on sets of addresses. What is still needed is a set of sources. A rule that surely
accepts takes its sources out of it; a DROP or REJECT that may match one that is left ends it. So a condition that is not known here (an interface, a source
port) counts for a DROP and never for an ACCEPT. A connection that is open already, or that the other side opened, does not count.

An address, an alias and an IP set mean what app/fwnames.py says, and whether a rule is on, faulty or names a missing group is app/fwstate.py's.

    iptables   the IP set blacklist, the node's rules, the cluster's, the built-in ones (the IP set management; corosync 5404:5405), policy_in
    nftables   the built-in ones (management; corosync 5405-5412), the node's rules, the cluster's, policy_in

A node applies nothing new when one of the files it reads has a fault, a guest's too, so then everything about it is unknown. Which faults these are says
app/fwload.py, for both backends. What proxmox-firewall may not read although nothing is marked is judged from the values that Proxmox's API gives (`_odd`); a line that the
API does not show cannot be seen here.

What was not handed in is unknown, never a default. Not covered: rules somebody made outside Proxmox's firewall, and multicast addresses, which send nothing."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any, Iterable, Iterator

from . import fwguard, fwload, fwmacros, fwnames, fwstate, fwuse

CHECKS = ("console", "admin_web", "admin_ssh", "peers_web", "peers_ssh", "peers_migration", "corosync", "served", "outbound", "overvisor_guest")
PASS, BLOCKED, UNKNOWN = "pass", "blocked", "unknown"
Spans = list[tuple[int, int]]  # (first, last), sorted, without overlaps
ALL: dict[int, Spans] = {v: [(0, 2 ** bits - 1)] for v, bits in fwnames.BITS.items()}
NOBODY = {4: ("224.0.0.0", "239.255.255.255"), 6: ("ff00::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")}  # multicast is no source
NO, MAYBE, YES = 0, 1, 2

MANAGEMENT = {fwstate.IPTABLES: ((8006, 8006), (5900, 5999), (3128, 3128), (22, 22), (60000, 60050)),
              fwstate.NFTABLES: ((8006, 8006), (5900, 5999), (3128, 3128), (22, 22))}
COROSYNC = {fwstate.IPTABLES: (5404, 5405), fwstate.NFTABLES: (5405, 5412)}
PORTS = {"ssh": 22, "domain": 53, "http": 80, "ntp": 123, "https": 443}  # names; any other cannot be told here
NUMBERS = {"tcp": "6", "udp": "17"}
OTHERS = {"icmp", "icmpv6", "ipv6-icmp", "igmp", "esp", "ah", "gre", "sctp", "dccp", "udplite"}
WITH_PORTS = {"tcp", "udp", "udplite", "dccp", "sctp", "6", "17", "136", "33", "132"}
ICMP = {"echo-request", "echo-reply", "destination-unreachable", "time-exceeded"}  # of those that both backends know
LOWEST = {"pve-firewall": (6, 0, 9), "proxmox-firewall": (1, 2, 7)}  # what was read and tried; older ones load nothing where these do. fwguard.CHECKED is the guards' own
SYNFLOOD = {"protection_synflood_rate": 200, "protection_synflood_burst": 1000}  # the defaults; 0 means them too
MACRO = {m.lower(): m for m in (*fwmacros.MACROS, *fwmacros.MACROS_V6)}


# ---- what goes in ----

@dataclass(frozen=True)
class Link:
    """One corosync link. port: its UDP port, None when it is not known. addresses: node → its address there, None when that is a name."""
    number: int
    port: int | None
    addresses: dict[str, str | None]


@dataclass(frozen=True)
class Flow:
    """New connections that other nodes open to one node: a storage that it serves to them, or a migration."""
    what: str  # in words, for `detail`
    ports: tuple[tuple[int, int], ...]  # TCP, ranges; (): which ones is not known, so everything must get in
    sources: tuple[str, ...]  # the other nodes' addresses, of the IP version of `to`
    to: str | None  # the node's address; None: one that is not known
    doubt: str | None = None  # why it is not certain that this is needed, or all of it: then what does not get in is unknown and not blocked


@dataclass
class Around:
    """What is outside the firewall's own configuration. A node that is missing in one of these was not read. Nothing here says how old it is: whoever fills this in reads all
    of it, and the `State` it goes with, at one time, as app/fwview.py's `everything` does."""
    addresses: dict[str, list[str]] = field(default_factory=dict)  # where Overvisor, the admins and the other nodes reach a node
    local_network: dict[str, list[str]] = field(default_factory=dict)  # the node's own subnet, as Proxmox finds it without the alias local_network
    versions: dict[str, Any] = field(default_factory=dict)  # the answer of apt/versions
    no_nftables: set[str] = field(default_factory=set)  # nodes where Proxmox knows no service proxmox-firewall
    links: list[Link] | None = None  # None: not read, or corosync's transport is not knet
    console: tuple[fwguard.Network, ...] = ()  # firewall_guard.console_sources and the API's own socket addresses
    admins: tuple[fwguard.Network, ...] = ()  # firewall_guard.admin_sources
    overvisor: int | str | None = None  # the guest that carries Overvisor, fwguard.OUTSIDE, or None: not known
    vnets: dict[str, bool | None] | None = None  # VNet → is its firewall on? Only nftables knows one. {}: there is no VNet; None: not read
    served: dict[str, list[Flow]] = field(default_factory=dict)  # what each node serves to the others as storage; []: nothing
    migration: dict[str, list[Flow]] = field(default_factory=dict)  # migrations and replications without encryption; []: none
    sdn_sets: set[str] | None = None  # the names of the IP sets that SDN makes (`scope: sdn` in cluster/firewall/refs); None: not read


# ---- sets of addresses ----

def _union(*spans: Spans) -> Spans:
    out: Spans = []
    for a, b in sorted(s for part in spans for s in part):
        if out and a <= out[-1][1] + 1:
            out[-1] = out[-1][0], max(b, out[-1][1])
        else:
            out.append((a, b))
    return out


def _minus(have: Spans, off: Spans) -> Spans:
    out = _union(have)
    for a, b in _union(off):
        out = [s for x, y in out for s in ((x, min(y, a - 1)), (max(x, b + 1), y)) if s[0] <= s[1]]
    return out


def _both(one: Spans, two: Spans) -> Spans:
    return _minus(one, _minus(one, two))


def _said(spans: Spans, version: int) -> str:
    """The first of them in words."""
    make = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    if _union(spans) == ALL[version]:
        return f"any IPv{version} address"
    a, b = spans[0]
    return (str(make(a)) if a == b else f"{make(a)} to {make(b)}") + (" and others" if len(spans) > 1 else "")


# ---- one rule ----

@dataclass
class Asked:
    """A new connection. dst: one address, or every address of the IP version. proto, port None: any."""
    version: int
    src: Spans
    dst: Spans
    proto: str | None
    port: int | None
    rule: str | None = None  # the ports as the rule that is proposed has them, when they are more than this one


@dataclass
class Step:
    """Something that accepts or drops: the sources it surely matches, those it may match, and whether every value in it is known."""
    accept: bool
    surely: Spans
    may: Spans
    by: dict
    words: str
    known: bool = True


def _port(text: Any, port: int | None, nft: bool) -> tuple[int, bool]:
    """(does this list of ports have the port, is every value in it known). iptables reads a number with a 0 in front as octal: 022 is 18."""
    if text in (None, ""):
        return YES, True
    if port is None:
        return MAYBE, True
    known = True
    for part in str(text).split(","):
        ends = [PORTS.get(p, p) for p in part.split(":")]
        if len(ends) > 2 or not all(str(p).isascii() and str(p).isdigit() for p in ends) or (not nft and any(re.match(r"0[0-9]", str(p)) for p in ends)):
            known = False
        elif int(ends[0]) <= port <= int(ends[-1]):
            return YES, True
    return (NO, True) if known else (MAYBE, False)


def _proto(text: Any, proto: str | None) -> tuple[int, bool]:
    if text in (None, ""):
        return YES, True
    text = str(text)
    if proto is None:
        return MAYBE, True
    if text in (proto, NUMBERS[proto]):
        return YES, True
    if text == "0":
        return MAYBE, True  # iptables takes it for every protocol
    number = text.isascii() and text.isdigit() and text == str(int(text)) and int(text) < 256
    return (NO, True) if number or text in OTHERS or text in NUMBERS else (MAYBE, False)


def _service(raw: dict, asked: Asked, nft: bool) -> tuple[int, bool]:
    """Protocol and ports, those of a macro too: one of its parts must match, and what the rule says itself as well."""
    parts: Iterable[fwmacros.Part | tuple[None, None, None]] = ((None, None, None),)
    if raw.get("macro") not in (None, ""):
        name = MACRO.get(str(raw["macro"]).lower())
        if name is None:
            return MAYBE, False
        parts = (asked.version == 6 and fwmacros.MACROS_V6.get(name)) or fwmacros.MACROS.get(name, ())
    best, known = NO, True
    for proto, dport, sport in parts:
        got = [_proto(proto, asked.proto), _proto(raw.get("proto"), asked.proto)]
        if all(yes for yes, _ in got):
            got += [_port(dport, asked.port, nft), _port(raw.get("dport"), asked.port, nft), *((MAYBE, True) for p in (sport, raw.get("sport")) if p not in (None, ""))]
        yes = min(y for y, _ in got)
        best = max(best, yes)
        known = known and (yes == NO or all(k for _, k in got))
    return best, known or best == YES


def _exact(text: str) -> bool:
    """Is a name of an IP set written as Proxmox compares it? The sets are in lower case, the name in a rule is not changed. An alias is."""
    return not text.startswith("+") or text == text.lower()


def _flat(rows: list[dict], names: fwnames.Names, version: int) -> tuple[Spans, Spans]:
    """An IP set on nftables: two sets in the kernel, so an address in any `nomatch` entry is out, whatever a narrower one says."""
    have: Spans = []
    unsure: Spans = []
    out: Spans = []
    for e in rows:
        nets, sure = names._entry(e)
        spans = [fwnames._span(n) for n in nets if n.version == version]
        if fwstate.flag(e.get("nomatch", 0)) is not False:
            out += spans
        elif sure:
            have += spans
        else:
            unsure += spans
    return _minus(have, out), _minus(have + unsure, out)


def _side(text: Any, names: fwnames.Names, version: int, nft: bool) -> tuple[Spans, Spans, bool]:
    """A source or destination: (what it surely has, what it may have, can it be told)"""
    if text in (None, ""):
        return ALL[version], ALL[version], True
    if not isinstance(text, str) or not _exact(text) or any(not m.isdigit() and "." in m for p in text.split(",") for m in p.split("/")[1:]):
        return [], ALL[version], False  # a mask that is written out: what a hole in it does was not checked
    if nft and text.startswith("+"):
        got = names._find(text)
        return (*_flat(got[0], names, version), True) if got else ([], ALL[version], False)
    has = names.side(text)
    return (_union(has[0][version]), _union(has[1][version]), True) if has else ([], ALL[version], False)


def _matches(raws: tuple[dict, ...], asked: Asked, names: fwnames.Names, nft: bool) -> tuple[Spans, Spans, bool]:
    """(the sources it surely matches, those it may match, can it be told). raws: a rule, or one of a security group and the rule that names it."""
    raw = raws[-1]
    yes, known = _service(raw, asked, nft)
    if any(r.get("iface") not in (None, "") for r in raws):
        yes = min(yes, MAYBE)
    to, may_to, told_to = _side(raw.get("dest"), names, asked.version, nft)
    if not _both(asked.dst, may_to):
        yes = NO
    elif _minus(asked.dst, to):
        yes = min(yes, MAYBE)
    src, may, told = _side(raw.get("source"), names, asked.version, nft)
    if yes == NO:
        return [], [], True
    return src if yes == YES else [], may, known and told and told_to


# ---- one node ----

class Node:
    """One node with its rules, for the configuration `state`."""

    def __init__(self, name: str, state: fwuse.State, options: dict, around: Around, before: fwuse.State | None):
        self.name, self.state, self.around, self.after = name, state, around, before is not None
        self.values = options
        self.facts = state.facts.get(name) or fwstate.UNREAD_NODE
        self.nft = self.facts["backend"] == fwstate.NFTABLES
        objects = state.objects
        alias = objects.aliases.get("local_network")
        self.local = [alias] if "local_network" in objects.aliases else around.local_network.get(name) or []
        # Proxmox adds the local network at the end of the set, for the rules that name it too
        held = [*objects.ipsets.get("management", []), *({"cidr": c} for c in self.local)]
        first = before and fwnames.Names(before.objects)

        def names(ipsets: dict[str, list[dict]]) -> fwnames.Names:
            return fwnames.Names(fwnames.Objects(objects.aliases, ipsets), None, first)
        self.builtin = names({"management": held, "blacklist": objects.ipsets.get("blacklist", [])})
        self.names = names({**objects.ipsets, **({"management": held} if "management" in objects.ipsets else {})})
        self.groups = set(state.groups)

    # -- what makes every answer about this node the same --

    def option(self, key: str, default: bool) -> bool | None:
        """An option of the node. None: it is set to something that makes no sense."""
        options = self.facts.get("options") or {"values": {}, "set": []}
        return options["values"].get(key) if key in options["set"] else default

    def whole(self) -> dict | None:
        """The one answer to every check of this node, or None: the rules decide."""
        def all_(verdict: str, detail: str, by: dict | None = None) -> dict:
            return {"verdict": verdict, "by": by, "detail": detail}
        on, f = self.values["enable"], self.facts
        if on is None:
            return all_(UNKNOWN, "The cluster's option enable could not be read.")
        if f["service"] is False:
            return all_(UNKNOWN, f"The firewall's service does not run on {self.name}, so it is not known which rules are loaded. Start it on the node.")
        if not on:
            return all_(PASS, "The cluster's firewall is off.", {"level": "option", "option": "enable", "node": None})
        # `service` is also None with a fault that is known already (fwstate.with_faults): it is named below
        if None in (f["host_enabled"], f["backend"], None if f["service"] is None and not f.get("detail") else True):
            return all_(UNKNOWN, f"{self.name} is offline, or its firewall's options or service could not be read.")
        if self.state.unread:
            return all_(UNKNOWN, f"Not read: {fwuse.listed(self.state.unread)}. Check that in Proxmox and try again.")
        if self.name not in self.state.nodes or (f.get("failed") and not f.get("detail")):
            return all_(UNKNOWN, f"The firewall's rules of {self.name} could not be read.")
        old = self.version()
        if old:
            return all_(UNKNOWN, old)
        fault = self.fault()
        if fault:
            return all_(UNKNOWN, fault)
        taken = None if self.nft else self.taken()
        if taken:
            return all_(UNKNOWN, taken)
        if not f["host_enabled"]:
            return all_(PASS, f"The firewall of {self.name} itself is off.", {"level": "option", "option": "enable", "node": self.name})
        if not self.local or any(fwnames._networks(c) is None for c in self.local if isinstance(c, str)) or not all(isinstance(c, str) for c in self.local):
            return all_(UNKNOWN, f"The local network of {self.name} is not known. Proxmox lets it in as part of the IP set management.")
        if self.nft:
            if self.around.vnets is None:
                return all_(UNKNOWN, "It was not read whether the firewall of a VNet is on. With nftables it also filters what reaches a node.")
            on_vnets = self.on_vnets()
            if on_vnets:
                return all_(UNKNOWN, f"The firewall of the VNet {on_vnets[0]} is on, or that could not be read. With nftables it also filters what reaches a node through the VNet, "
                                     "and that is not worked out here.")
        return None

    def on_vnets(self) -> list[str]:
        """The VNets whose firewall is on, or of which that is not known."""
        known = self.around.vnets or {}
        return [v for v in sorted({*self.state.vnets, *known}) if known.get(v) is not False]

    def taken(self) -> str | None:
        """iptables has one place for the cluster's IP sets and those of SDN: with the same name SDN's replaces the cluster's (Firewall.pm, compile_ipsets)."""
        if self.around.sdn_sets is None:
            return "The IP sets of SDN were not read. One with the name of an IP set of the cluster takes its place." if self.state.ipsets else None
        both = sorted({s.lower() for s in self.state.ipsets} & {s.lower() for s in self.around.sdn_sets})
        return f"SDN makes an IP set with the name {both[0]}, which takes the place of the cluster's on {self.name}. Give the cluster's another name." if both else None

    def version(self) -> str | None:
        """Why this node filters in a way this release was not checked against. For iptables it is the guard's own answer first."""
        answer, no_nft = self.around.versions.get(self.name), self.name in self.around.no_nftables
        if not self.nft:
            no = fwguard.unverified([(self.name, self.facts["backend"], answer, no_nft)])
            return no["reason"] if no else self.too_old("pve-firewall", fwguard.installed(answer, "pve-firewall") or "")
        for package, checked in fwguard.CHECKED.items():
            version = fwguard.installed(answer, package)
            if not version:
                return f"The version of {package} on {self.name} could not be read."
            if not version.startswith(f"{checked}."):
                return f"{self.name} has {package} {version}. This version of Overvisor was checked with {checked} only."
            old = self.too_old(package, version)
            if old:
                return old
        return None

    def too_old(self, package: str, version: str) -> str | None:
        """Below the lowest version that was checked, inside the series that `fwguard.CHECKED` names. `6.0.9~1` comes before 6.0.9."""
        lowest = LOWEST[package]
        got = re.match(r"([0-9]+)\.([0-9]+)\.([0-9]+)(~?)", version)
        if got and (tuple(map(int, got.groups()[:3])), not got[4]) >= (lowest, True):
            return None
        return f"{self.name} has {package} {version}, and older ones than {'.'.join(map(str, lowest))} can load nothing where this one does. Update the package on {self.name}."

    def fault(self) -> str | None:
        """Why this node may not load its firewall files, as a sentence: a fault (app/fwload.py), or on nftables a value of which it is not known here."""
        said = self.facts.get("detail")
        if not said:
            found = fwload.words(fwload.faults(fwuse.files(self.state, self.name, True), self.facts["backend"], self.after))
            said = found and f"{fwload.CANNOT_APPLY}{found}"
        if said:
            return f"{said[0].upper()}{said[1:]}. Until that is repaired nobody can say which rules {self.name} has."
        return self.odd() if self.nft else self.doubt()

    def doubt(self) -> str | None:
        """A single udp port with a 0 in front: iptables 1.8.11 takes 08080 there. Not tried on a node yet, and if it did not, nothing would be loaded."""
        found = fwload.faults(fwuse.files(self.state, self.name, True), self.facts["backend"], self.after, doubt=True)
        return f"Overvisor cannot tell whether {self.name} loads {found[0].said.split(' has ')[0]}: it has a port with a 0 in front. Write the port without it." if found else None

    def odd(self) -> str | None:
        """What proxmox-firewall may not read in a file of this node. If it does not, it loads nothing."""
        s, here = self.state, [g for g in self.state.guests if g.node == self.name]
        unsure = f" If nftables cannot read it, {self.name} loads nothing new."
        lists = [(s.cluster, "the cluster", self.names), (s.nodes.get(self.name, []), self.name, self.names),
                 *((rows, f"the security group {g}", self.names) for g, rows in s.groups.items()), *((rows, f"the VNet {v}", self.names) for v, rows in s.vnets.items())]
        entries = [(rows, f"the IP set {n}", self.names) for n, rows in s.ipsets.items()]
        for g in here:
            own = fwnames.Names(self.names.dc, fwnames.objects(g.aliases, g.ipsets))
            lists.append((g.rules, f"guest {g.vmid}", own))
            entries += [(rows, f"the IP set {n} of guest {g.vmid}", own) for n, rows in g.ipsets.items()]
        for rows, whose, names in lists:
            for i, raw in enumerate(rows):
                odd = _odd(raw, names)
                if odd:
                    return odd.format(at=f"rule {i} of {whose}") + unsure
        for rows, whose, names in entries:
            for e in rows:
                if _odd_address(e.get("cidr"), names) or any(n.prefixlen == 0 for n in names._entry(e)[0]):
                    return f"Overvisor cannot tell whether nftables may read the entry {fwstate.text(e.get('cidr'))} of {whose}. Write it as an address or a network that starts at its first address.{unsure}"
        if any(_odd_address(c, self.names) for c in self.local):
            return f"Overvisor cannot tell whether nftables may read the local network of {self.name}. Write the alias local_network as a network that starts at its first address.{unsure}"
        return None

    def limited(self) -> str | None:
        """Why a new TCP connection may be dropped before every rule: each source may open only so many in a second."""
        options = self.facts.get("options") or {"values": {}, "set": []}
        if "protection_synflood" not in options["set"] or options["values"].get("protection_synflood") is False:
            return None
        for key, default in SYNFLOOD.items():
            n = fwstate.number(options["values"].get(key)) if key in options["set"] else default
            if n is None or 0 < n < default:
                return (f"The option {key} of {self.name} is {fwstate.text(options['values'].get(key)) or 'not readable'}, below Proxmox's default of {default}: with protection_synflood on, "
                        f"{self.name} may drop new connections before any rule. Raise it, or turn protection_synflood off.")
        return None

    # -- the rules in their order --

    def rules(self, direction: str) -> Iterator[tuple[tuple[dict, ...], dict, str, bool]]:
        """The rules of the node and then of the cluster, a security group's in the place of the rule that names it: (the rule and the one around it, `by`,
        in words, can it be told that it counts). One that surely does nothing is left out."""
        def counts(raw: dict) -> bool | None:
            """None: it does nothing. False: cannot tell."""
            certain, unsure = fwstate.own(raw, self.groups)
            if certain == {"rule_error"} and self.after and fwnames._named(raw):
                return False  # Proxmox marked it before the change, and the name in it may mean something else now
            return None if certain else not unsure
        for level, rows in (("node", self.state.nodes.get(self.name, [])), ("cluster", self.state.cluster)):
            for pos, top in enumerate(rows):
                sure = counts(top)
                if sure is None:
                    continue
                by, words = {"level": level, "pos": pos, **({"node": self.name} if level == "node" else {})}, f"rule {pos} of {self.name if level == 'node' else 'the cluster'}"
                kind = str(top.get("type")).lower()
                if kind != "group":
                    if kind == direction or kind not in fwuse.RULE_TYPES:
                        yield (top,), by, words, sure and kind == direction
                    continue
                group = fwstate.text(top.get("action"))
                if group not in self.state.groups:
                    yield ({"action": "DROP"},), by, words, False
                    continue
                for i, raw in enumerate(self.state.groups[group]):
                    inner, kind = counts(raw), str(raw.get("type")).lower()
                    if inner is not None and (kind == direction or kind not in fwuse.RULE_TYPES):
                        yield (top, raw), {**by, "group": group, "group_pos": i}, f"rule {i} of the security group {group}, named by {words}", sure and inner and kind == direction

    def steps(self, direction: str, asked: Asked) -> Iterator[Step]:
        v, every = asked.version, ALL[asked.version]
        backend = fwstate.NFTABLES if self.nft else fwstate.IPTABLES
        ndp = self.option("ndp", True)
        if v == 6 and ndp is not True and (direction == "in" or self.nft) and self.has_ipv6():
            yield Step(False, every, every, {"level": "option", "option": "ndp", "node": self.name}, f"the option ndp of {self.name}, without which IPv6 finds no neighbour", ndp is not None)
        builtin = list(self.builtins(asked, backend)) if direction == "in" else list(self.corosync(asked)) if not self.nft else []
        if direction == "in" and "blacklist" in self.state.objects.ipsets:
            surely, may, told = _side("+blacklist", self.builtin, v, self.nft)
            yield Step(False, surely, may, {"level": "builtin", "builtin": "blacklist"}, "the IP set blacklist", told)
        if self.nft:
            yield from builtin
        for raws, by, words, sure in self.rules(direction):
            surely, may, told = _matches(raws, asked, self.names, self.nft)
            action = raws[-1].get("action")
            accept = action == "ACCEPT"
            known = sure and told and action in ("ACCEPT", "DROP", "REJECT")
            if may:
                yield Step(accept, surely if known else [], may, by, words, known)
        if not self.nft:
            yield from builtin
        policy = self.values[f"policy_{direction}"]
        yield Step(policy == "ACCEPT", every, every, {"level": "policy", "policy": f"policy_{direction}"}, f"the cluster's policy_{direction}" + (f" {policy}" if policy else ""),
                   policy in ("ACCEPT", "DROP", "REJECT"))

    def has_ipv6(self) -> bool:
        own = [*self.around.addresses.get(self.name, []), *(link.addresses.get(self.name) or "" for link in self.around.links or [])]
        return any(":" in str(a) for a in own)

    def builtins(self, asked: Asked, backend: str) -> Iterator[Step]:
        """What Proxmox lets in without a rule."""
        if asked.proto == "tcp" and any(a <= (asked.port or 0) <= b for a, b in MANAGEMENT[backend]):
            surely, may, told = _side("+management", self.builtin, asked.version, self.nft)
            yield Step(True, surely, may, {"level": "builtin", "builtin": "management"}, "Proxmox's own rule for the IP set management", told)
        if backend == fwstate.IPTABLES:
            yield from self.corosync(asked)
        elif asked.proto == "udp" and COROSYNC[backend][0] <= (asked.port or 0) <= COROSYNC[backend][1]:
            yield Step(True, ALL[asked.version], ALL[asked.version], {"level": "builtin", "builtin": "corosync"}, "Proxmox's own rule for corosync")

    def corosync(self, asked: Asked) -> Iterator[Step]:
        """iptables: between the addresses of two nodes on one link, in both directions the same. `asked` goes from one to the other."""
        first, last = COROSYNC[fwstate.IPTABLES]
        if asked.proto != "udp" or not first <= (asked.port or 0) <= last:
            return
        for link in self.around.links or []:
            own = _point(link.addresses.get(self.name))
            far = [p for n, a in link.addresses.items() if n != self.name for p in [_point(a)] if p]
            spans = _union(*(p[1] for p in far if own and p[0] == own[0] == asked.version))
            if own and asked.dst == own[1]:
                yield Step(True, spans, spans, {"level": "builtin", "builtin": "corosync"}, "Proxmox's own rule for corosync")
            elif own and asked.src == own[1] and not _minus(asked.dst, spans):
                yield Step(True, own[1], own[1], {"level": "builtin", "builtin": "corosync"}, "Proxmox's own rule for corosync")

    @cached_property
    def cuts(self) -> set[int]:
        """The ports at which something in a rule begins, or begins to be over: between two of them every port gets the same answer."""
        rows = [*self.state.nodes.get(self.name, []), *self.state.cluster, *(x for rs in self.state.groups.values() for x in rs)]
        texts = [x.get("dport") for x in rows] + [part[1] for x in rows for table in (fwmacros.MACROS, fwmacros.MACROS_V6) for part in table.get(MACRO.get(str(x.get("macro")).lower(), ""), ())]
        out = {x for spans in (*MANAGEMENT.values(), COROSYNC.values()) for a, b in spans for x in (a, b + 1)}
        for part in (p for t in texts if t not in (None, "") for p in str(t).split(",")):
            ends = [str(PORTS.get(p, p)) for p in part.split(":")]
            if all(p.isascii() and p.isdigit() for p in ends):
                out |= {int(ends[0]), int(ends[-1]) + 1}
        return out

    def needs(self, flow: Flow) -> list[dict]:
        """The verdicts on everything that a flow needs."""
        far = [_point(a) for a in flow.sources]
        to = _point(flow.to) if flow.to is not None else (far[0][0], ALL[far[0][0]]) if far and far[0] else None
        if to is None or not far or not all(p and p[0] == to[0] for p in far):
            return [_tell(f"{flow.what}: the addresses that it goes from or to are not known.")]
        src = _union(*(p[1] for p in far if p))
        if not flow.ports:
            asked = [Asked(to[0], src, to[1], None, None)]
        else:
            rule = ",".join(str(a) if a == b else f"{a}:{b}" for a, b in flow.ports)
            asked = [Asked(to[0], src, to[1], "tcp", port, rule) for a, b in flow.ports for port in sorted({a, *(c for c in self.cuts if a < c <= b)})]
        out = []
        for a in asked:
            got = self.ask("in", a)
            if got["verdict"] != PASS:
                got = {**got, "verdict": UNKNOWN if flow.doubt else got["verdict"], "detail": f"{flow.what}. " + (f"{flow.doubt} " if flow.doubt else "") + got["detail"]}
            out.append(got)
        return out

    # -- one question --

    def ask(self, direction: str, asked: Asked) -> dict:
        """The verdict on one kind of new connection."""
        need, doubts, used = _union(asked.src), [], []
        for s in self.steps(direction, asked):
            if s.accept and s.known:
                if _both(need, s.surely):
                    used.append(s)
                    need = _minus(need, s.surely)
                if not need:
                    break
                continue
            hit = _both(need, s.may)
            if hit and s.accept:
                doubts.append(s)
            elif hit:
                doubt = next((d for d in doubts if _both(hit, d.may)), None if s.known else s)
                return {"verdict": UNKNOWN if doubt else BLOCKED, "by": (doubt or s).by, "detail": self.why(direction, asked, hit, doubt or s, doubt is not None)}
        if need:  # not reached: a policy matches everything
            return {"verdict": UNKNOWN, "by": None, "detail": "It cannot be told."}
        words = list(dict.fromkeys(s.words for s in used))
        limit = self.limited() if direction == "in" and asked.proto in ("tcp", None) else None
        if limit:
            return {"verdict": UNKNOWN, "by": {"level": "option", "option": "protection_synflood", "node": self.name}, "detail": limit}
        return {"verdict": PASS, "by": used[-1].by, "detail": f"Let through by {fwuse.listed(words, 5)}.", "words": words}

    def why(self, direction: str, asked: Asked, hit: Spans, s: Step, unknown: bool) -> str:
        far, to = _said(hit, asked.version), _said(asked.dst, asked.version)
        what = f"{asked.proto} {asked.port} " if asked.proto else "" if direction == "out" else "a connection "
        packet = f"{what}from {far} to {to if asked.dst != ALL[asked.version] else f'any IPv{asked.version} address'}"
        if unknown:
            return f"It cannot be told whether {s.words} matches {packet}: a value in it is not known here. Write it with addresses and numbers, or change it in Proxmox."
        said = f"{packet[0].upper()}{packet[1:]} is not let through: {s.words}."
        level = s.by["level"]
        if level == "builtin":
            if self.nft:
                return (f"{what}from {far} is in the IP set blacklist. Overvisor treats the blacklist as in force on {self.name}, although nftables does not apply it. "
                        "Take the address out of the IP set blacklist.")
            return f"{said} Take the address out of the IP set blacklist."
        if level == "option":
            return f"{said} Remove that option or set it to 1."
        if direction == "out":
            return f"{said} Overvisor keeps everything a node sends free: " + ("set policy_out to ACCEPT." if level == "policy" else "delete that rule or turn it off.")
        if asked.proto is None:
            return f"{said} Add the rule IN ACCEPT for these sources, without ports" + ("." if level == "policy" else ", above it.")
        rule = f"IN ACCEPT -p {asked.proto} -dport {asked.rule or asked.port}"
        managed = any(a <= (asked.port or 0) <= b for a, b in MANAGEMENT[fwstate.NFTABLES if self.nft else fwstate.IPTABLES])
        if asked.proto == "udp":
            rule = f"IN ACCEPT -p udp -dport {'5405:5412' if 5405 <= (asked.port or 0) <= 5412 else asked.port}"
            return f"{said} Add the rule {rule} from the other nodes' link addresses" + (" to the cluster." if level == "policy" else " above it.")
        return f"{said} Add the rule {rule} for these sources" + ((", or put them into the IP set management." if managed else ".") if level == "policy" else " above it, or change that rule.")


def _point(address: Any) -> tuple[int, Spans] | None:
    """(IP version, the one address). None: it is a name, or nothing."""
    try:
        ip = ipaddress.ip_address(address) if isinstance(address, str) else None
    except ValueError:
        return None
    return ip and (ip.version, [(int(ip), int(ip))])


# ---- what nftables surely reads ----

def _odd_address(text: Any, names: fwnames.Names) -> bool:
    """Is this address, network or alias something proxmox-firewall may not read? An alias may be written in any case."""
    if not isinstance(text, str):
        return True
    try:
        ipaddress.ip_network(text)  # strict: a network starts at its first address
        return not all(m.isdigit() for m in text.split("/")[1:])
    except ValueError:
        got = None if text.startswith("+") else names._find(text)
        return got is None or not isinstance(got[0], str) or _odd_address(got[0], fwnames.Names(fwnames.Objects()))


def _apart(spans: Spans) -> bool:
    ordered = sorted(spans)
    return all(a[1] < b[0] for a, b in zip(ordered, ordered[1:]))


def _odd_list(text: Any, names: fwnames.Names) -> bool:
    """A source or destination: one IP set, one alias, or addresses, networks and ranges of one IP version. Two that overlap: the kernel may refuse the whole list."""
    if not isinstance(text, str) or not _exact(text):
        return True
    if text.startswith("+"):
        return names._find(text) is None
    parts = text.split(",")
    nets = [fwnames._networks(p) for p in parts]
    if None in nets:
        return len(parts) > 1 or _odd_address(text, names)
    spans = [(fwnames._span(n[0])[0], fwnames._span(n[-1])[1]) for n in nets]
    return len({n[0].version for n in nets}) > 1 or not _apart(spans) or any("-" not in p and _odd_address(p, names) for p in parts)


def _odd_ports(text: Any, k: str) -> str | None:
    spans = []
    for part in str(text).split(","):
        ends = [str(PORTS.get(p, p)) for p in part.split(":")]
        name = next((p for p in ends if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", p)), None)
        if name:
            return f"Overvisor does not know the port name {name} in {{at}}. Write the number."
        if len(ends) > 2 or not all(p.isascii() and p.isdigit() and int(p) < 65536 for p in ends) or int(ends[0]) > int(ends[-1]):
            return f"Overvisor cannot tell whether nftables may read the {k} of {{at}}. Write ports from 1 to 65535 or ranges like 8000:8010."
        spans.append((int(ends[0]), int(ends[-1])))
    return None if _apart(spans) else f"The {k} of {{at}} has ports that overlap, and nftables may not read that. Write each port once."


def _odd(raw: dict, names: fwnames.Names) -> str | None:
    """What in a rule proxmox-firewall may not read although Proxmox's API marks no error; one rule that is off counts too. A sentence with `{at}` for the rule, and what to
    write instead. None: nothing."""
    def unknown(what: str, k: str, instead: str) -> str:
        value = re.sub(r"[^A-Za-z0-9_.:/ -]", "?", str(raw.get(k)))[:40]  # it goes into `format`
        return f"Overvisor does not know the {what} {value} in {{at}}. {instead}"
    kind = str(raw.get("type")).lower()
    if kind == "group":
        return None
    if kind not in fwuse.RULE_TYPES or raw.get("action") not in ("ACCEPT", "DROP", "REJECT"):
        return "Overvisor does not know the type or the action of {at}. Change that rule in Proxmox."
    for k in fwnames.SIDES:
        if raw.get(k) not in (None, "") and _odd_list(raw[k], names):
            return f"The {k} of {{at}} is one that nftables may not read, or names something that does not exist. Write addresses that do not overlap, or one alias or IP set that exists."
    proto = fwstate.text(raw.get("proto"))
    if proto and not (proto in OTHERS or proto in NUMBERS or (proto.isascii() and proto.isdigit() and int(proto) < 256)):
        return unknown("protocol", "proto", "Write its number.")
    for k in ("dport", "sport"):
        odd = _odd_ports(raw[k], k) if raw.get(k) not in (None, "") and (proto in WITH_PORTS or raw.get("macro")) else None
        if odd:
            return odd
    icmp = fwstate.text(raw.get("icmp-type"))
    if icmp and icmp not in ICMP and not (icmp.isascii() and icmp.isdigit() and int(icmp) < 256):
        return unknown("ICMP type", "icmp-type", f"Use {fwuse.listed(sorted(ICMP))}, or leave the type out.")
    if raw.get("macro") not in (None, "") and str(raw["macro"]).lower() not in MACRO:
        return unknown("macro", "macro", "Write the protocol and the ports instead.")
    return None


# ---- the checks ----

def _worst(answers: list[dict]) -> dict:
    """Blocked before unknown before pass. When all pass, everything that lets something through is named."""
    first = next((a for v in (BLOCKED, UNKNOWN) for a in answers if a["verdict"] == v), None)
    if first is None:
        words = list(dict.fromkeys(w for a in answers for w in a.get("words", [])))
        first = {**answers[0], **({"detail": f"Let through by {fwuse.listed(words, 5)}."} if words else {})}
    return {k: first[k] for k in ("verdict", "by", "detail")}


def _tell(detail: str) -> dict:
    return {"verdict": UNKNOWN, "by": None, "detail": detail}


def _from(node: Node, sources: Iterable[fwguard.Network], port: int, who: str) -> dict:
    """New TCP connections from these sources to every address of the node. For an IP version of which the node has no known address the rules must let the
    source in whatever the address is."""
    own = [_point(a) for a in node.around.addresses.get(node.name, [])]
    if not own or None in own:
        return _tell(f"The addresses of {node.name} are not known.")
    answers = []
    for v in ALL:
        spans = _union([fwnames._span(n) for n in sources if n.version == v])
        a, b = (int(ipaddress.ip_address(x)) for x in NOBODY[v])
        need = _minus(spans, [(a, b)])
        if spans and not need:
            return _tell(f"{who} are given as multicast addresses, and nothing comes from these.")
        if need:
            answers += [node.ask("in", Asked(v, need, to, "tcp", port)) for to in [p[1] for p in own if p[0] == v] or [ALL[v]]]
    return _worst(answers) if answers else _tell(f"{who} are not known.")


def _peers(node: Node, others: list[str], port: int) -> dict:
    if not others:
        return {"verdict": PASS, "by": None, "detail": "There is no other node."}
    answers = []
    own = [_point(a) for a in node.around.addresses.get(node.name, [])]
    for o in others:
        far = [_point(a) for a in node.around.addresses.get(o, [])]
        pairs = [(f, t) for f in far for t in own if f and t and f[0] == t[0]]
        if None in far or None in own or not pairs:
            return _tell(f"The addresses of {o} or {node.name} are not known, or they have none of the same IP version.")
        answers += [node.ask("in", Asked(f[0], f[1], t[1], "tcp", port)) for f, t in pairs]
    return _worst(answers)


def _flows(node: Node, flows: list[Flow] | None, missing: str, nothing: str) -> dict:
    """What other nodes open to this one, beyond 8006 and SSH. The first that does not get in decides; the others are named."""
    if flows is None:
        return _tell(missing)
    if not flows:
        return {"verdict": PASS, "by": None, "detail": nothing}
    each = [(f, _worst(node.needs(f))) for f in flows]
    out = _worst([a for _, a in each])
    more = list(dict.fromkeys(f.what for f, a in each if a["verdict"] != PASS and a["detail"] != out["detail"]))
    more = [w for w in more if not out["detail"].startswith(f"{w}.")]
    return {**out, "detail": f"{out['detail']} The same is true of: {fwuse.listed(more)}."} if more else out


def _link(node: Node, others: list[str], link: Link) -> dict:
    own, answers = _point(link.addresses.get(node.name)), []
    if link.port is None:
        return _tell(f"The UDP port of corosync's link {link.number} is not known.")
    for o in others:
        far = _point(link.addresses.get(o))
        if not own or not far or own[0] != far[0]:
            return _tell(f"The addresses of {node.name} and {o} on corosync's link {link.number} are not known, or not of one IP version.")
        answers += [node.ask("in", Asked(own[0], far[1], own[1], "udp", link.port)), node.ask("out", Asked(own[0], own[1], far[1], "udp", link.port))]
    return _worst(answers)


def _guest(node: Node) -> dict:
    """The guest that carries Overvisor: its own firewall must not filter, because which port people use is not known here."""
    at, off = node.around.overvisor, {"verdict": PASS, "by": None}
    if at is None:
        return _tell("It is not known which guest carries Overvisor. Set firewall_guard.console_guest for this cluster in clusters.json.")
    if at == fwguard.OUTSIDE:
        return {**off, "detail": "Overvisor runs on no guest of this cluster."}
    if any(w.startswith("the guests") for w in node.state.unread):
        return _tell("The guests could not be read.")
    guest = next((g for g in node.state.guests if g.vmid == at), None)
    if guest is None:
        return _tell(f"Overvisor is said to run on guest {at}, which this cluster does not have.")
    if guest.node != node.name:
        return {**off, "detail": f"Overvisor runs on guest {at}, on {guest.node}."}
    s, on = node.state, node.values["enable"]
    if fwuse.title(guest.vmid, guest.name) in " ".join(s.unread):
        return _tell(f"The firewall of guest {at}, which carries Overvisor, could not be read.")
    fault = node.fault() if on else None
    if fault:
        return _tell(fault)  # also when its firewall is off: what the node loaded last may still filter
    if on and node.nft:
        forward = node.values["policy_forward"] not in (None, "ACCEPT") or any(
            str(r.get("type")).lower() == "forward" and r.get("action") != "ACCEPT" and fwstate.flag(r.get("enable")) is not False
            for rows in (s.cluster, s.nodes.get(node.name, []), *s.groups.values()) for r in rows)
        if forward or node.around.vnets is None or node.on_vnets():
            return _tell(f"{node.name} uses nftables, and a forward rule or policy or the firewall of a VNet may reach guest {at}, which carries Overvisor.")
    enabled = fwstate.options(guest.options, fwstate.GUEST_OPTIONS)["values"]["enable"]
    state = fwstate.guest_state(on, node.facts, enabled, guest.nics)
    if state in ("cluster_off", "off", "nic_off"):
        return {**off, "detail": f"The firewall of guest {at}, which carries Overvisor, does not filter."}
    by = {"level": "option", "option": "enable", "vmid": at}
    if state == "active" and fwguard.inbound_after(guest.options, guest.rules, set(s.groups), s.groups, on, node.facts, guest.nics)[1]:
        return {"verdict": BLOCKED, "by": by, "detail": f"Guest {at} carries Overvisor, its own firewall is on, and it accepts no new connection. Turn that guest's firewall off in Proxmox."}
    return {**_tell(f"Guest {at} carries Overvisor and its own firewall is on, or could not be read. Whether Overvisor stays reachable is not worked out: turn that guest's firewall off in Proxmox."), "by": by}


def evaluate(state: fwuse.State, options: dict, around: Around, before: fwuse.State | None = None) -> list[dict]:
    """Every check for every node, for the configuration `state` with the cluster's raw options. `options["enable"]` counts, not `state.cluster_on`, so that the same
    state can be asked for with the firewall on. before: the state when Proxmox marked the errors, for the configuration after a change; None: `state` is as
    it was read."""
    values = fwstate.options(options, fwstate.CLUSTER_OPTIONS)["values"]
    if fwstate.text(options.get("enable")) not in (None, "0", "1") and not isinstance(options.get("enable"), bool):
        values["enable"] = None  # Proxmox takes a larger number for a time
    named = {n for link in around.links or [] for n in link.addresses} | {g.node for g in state.guests}
    names, out = sorted({*state.nodes, *state.facts, *around.addresses, *named}), []
    if not names:  # so that nobody takes "no row fails" for "all is well"
        return [{"node": None, "check": c, **_tell("Nothing was read: no node is known.")} for c in CHECKS]
    for name in names:
        node, others = Node(name, state, values, around, before), [n for n in names if n != name]
        same = node.whole()

        def add(check: str, answer: dict, **more: Any) -> None:
            out.append({"node": name, "check": check, **more, **answer})

        def says(answer: Any) -> dict:
            return same or answer()
        needed = {c: _tell(f"firewall_guard.{key} is not set for this cluster in clusters.json.") if not got else None
                  for c, key, got in (("console", "console_sources", around.console), ("admin", "admin_sources", around.admins))}
        add("console", says(lambda: needed["console"] or _from(node, around.console, 8006, "Overvisor's addresses")))
        add("admin_web", says(lambda: needed["admin"] or _from(node, around.admins, 8006, "The admins' addresses")))
        add("admin_ssh", says(lambda: needed["admin"] or _from(node, around.admins, 22, "The admins' addresses")))
        add("peers_web", says(lambda: _peers(node, others, 8006)))
        add("peers_ssh", says(lambda: _peers(node, others, 22)))
        none = {"verdict": PASS, "by": None, "detail": "There is no other node."}
        add("peers_migration", none if not others else says(lambda: _flows(node, around.migration.get(name), "How guests are migrated, or over which addresses, is not known.",
                                                                          "Migrations are encrypted and go through SSH.")))
        if not others:
            add("corosync", none, link=None)
        elif not around.links:
            add("corosync", says(lambda: _tell("The links of corosync are not known.")), link=None)
        for link in (around.links or []) if others else []:
            add("corosync", says(lambda: _link(node, others, link)), link=link.number)
        add("served", none if not others else says(lambda: _flows(node, around.served.get(name), f"It could not be read which storages {name} serves to the other nodes.",
                                                                  f"No storage in Proxmox's list is on an address of {name}.")))
        add("outbound", says(lambda: _worst([node.ask("out", Asked(v, ALL[v], ALL[v], None, None)) for v in ALL])))
        add("overvisor_guest", _guest(node))
    return out
