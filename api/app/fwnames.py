# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01: a guest's rules with every alias and IP set written out to its addresses, so that app/fwguard.py can tell whether the guest still accepts a new
inbound connection when only an alias or an IP set changes. Pure: rows of Proxmox in, facts out, no I/O. One code for
a guest's own objects (app/fwwrite.py) and for the cluster's (app/fwuse.py).

- An alias is its address. In a guest's own rules and IP sets a bare name is the guest's when the guest has it, else the cluster's; in a security group it
  is the cluster's.
- An IP set is what its entries match: the narrowest entry decides, and `nomatch` takes addresses out. An entry that is faulty, or whose alias does not exist,
  adds nothing.
- A rule that then matches no address is left out (it counts as off, so that the positions stay). A rule without a name stays as it is.
- A name that cannot be written out, like an IP set of SDN, whose entries are not read, stays as it is: a condition, as before.
- Proxmox's `errors` are from before the change. A rule or entry that was faulty only because a name was missing works once the name is there; so does an
  entry whose alias had the prefix 0.

**What cannot be told counts so that the name is asked for** (`closing`): after the change an ACCEPT has only the addresses it surely has, and a DROP all it may
have; before the change it is the other way round. That is so for an entry with the prefix 0 that Proxmox has not marked yet (nobody has seen what it does
with one), and for an address that a set holds both with and without `nomatch`."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Iterable

from . import fwguard, fwstate

Ranges = dict[int, list[tuple[int, int]]]  # IP version → (first, last)
BITS = {4: 32, 6: 128}
ONLY = {"icmp": 4, "ipv6-icmp": 6}
SIDES = ("source", "dest")


@dataclass
class Objects:
    """The aliases and IP sets of the cluster or of one guest, by their names in lower case."""
    aliases: dict[str, Any] = field(default_factory=dict)
    ipsets: dict[str, list[dict]] = field(default_factory=dict)
    matched: dict[str, tuple[Ranges, Ranges]] = field(default_factory=dict)  # of the cluster: IP set → what it matches, worked out once for all guests


def objects(aliases: Iterable[dict], ipsets: dict[str, list[dict]]) -> Objects:
    out = Objects()
    for a in aliases:
        out.aliases.setdefault(str(a.get("name")).lower(), a.get("cidr"))
    for name, rows in ipsets.items():
        out.ipsets.setdefault(name.lower(), rows)
    return out


# ---- addresses ----

def _networks(text: str) -> list[fwguard.Network] | None:
    """An address, a network or a range `a-b`. None: something else, like a name."""
    try:
        if "-" in text:
            first, last = (ipaddress.ip_address(x.strip()) for x in text.split("-"))
            return list(ipaddress.summarize_address_range(first, last))
        return [ipaddress.ip_network(text.strip(), strict=False)]
    except (ValueError, TypeError):
        return None


def _span(n: fwguard.Network) -> tuple[int, int]:
    return int(n.network_address), int(n.broadcast_address)


def _narrowest(entries: dict[fwguard.Network, bool]) -> Ranges:
    """What a set of networks matches when the narrowest network that has an address decides (True: it matches)."""
    out: Ranges = {4: [], 6: []}
    for version, bits in BITS.items():
        open_: list[tuple[int, bool]] = []  # the networks around the current address, the narrowest last: (last address, matches)
        at = 0

        def until(end: int) -> None:
            if open_ and at <= end and open_[-1][1]:
                out[version].append((at, end))
        nets = sorted(((*_span(n), yes) for n, yes in entries.items() if n.version == version), key=lambda x: (x[0], -x[1]))
        for first, last, yes in [*nets, (2 ** bits, 2 ** bits, False)]:
            while open_ and open_[-1][0] < first:
                until(open_[-1][0])
                at = max(at, open_.pop()[0] + 1)
            until(first - 1)
            at = max(at, first)
            open_.append((last, yes))
    return out


def _text(r: Ranges) -> str:
    """As a rule could have it: `fwguard` understands it."""
    kinds = {4: ipaddress.IPv4Address, 6: ipaddress.IPv6Address}
    return ",".join(f"{kinds[v](a)}-{kinds[v](b)}" for v in r for a, b in r[v])


# ---- names ----

@dataclass
class Names:
    """What the names mean at one moment. `first`: what they meant when Proxmox marked the errors, before the change; None: this is that moment.
    own: the guest's objects; None in a rule of a security group."""
    dc: Objects
    own: Objects | None = None
    first: "Names | None" = None
    matched_own: dict[str, tuple[Ranges, Ranges]] = field(default_factory=dict)  # not in `own`: an entry of the guest's set can name the cluster's alias

    def cluster(self) -> "Names":
        """The same moment, for a rule of a security group and for the cluster's IP sets."""
        return Names(self.dc, None, self.first and self.first.cluster())

    def _find(self, part: str) -> tuple[Any, bool] | None:
        """(the address of an alias or the entries of an IP set, is it the guest's own). None: there is none, or it cannot be read."""
        part = part.strip().lower()
        scope, _, name = part.removeprefix("+").rpartition("/")
        for of, mine, scopes in ((self.own, True, ("", "guest")), (self.dc, False, ("", "dc"))):
            if of is not None and scope in scopes:
                got = (of.ipsets if part.startswith("+") else of.aliases).get(name)
                if got is not None:
                    return got, mine
        return None

    def alias(self, part: str) -> fwguard.Network | None:
        got = self._find(part)
        nets = _networks(got[0]) if got and isinstance(got[0], str) else None
        return nets[0] if nets and len(nets) == 1 else None

    def _entry(self, e: dict) -> tuple[list[fwguard.Network], bool]:
        """(what the entry has, is that sure)"""
        text = e.get("cidr")
        if not isinstance(text, str):
            return [], True
        nets, was_marked = _networks(text), bool(e.get("errors"))
        if nets is None:
            net, old = self.alias(text), (self.first or self).alias(text)
            if was_marked and old is not None and old.prefixlen:
                return [], True  # it is faulty for another reason
            nets = [] if net is None else [net]
        elif was_marked:
            return [], True
        if any(n.prefixlen == 0 for n in nets):  # Proxmox: "a zero prefix is not allowed in ipset entries"
            return ([], True) if was_marked else (nets, False)
        return nets, True

    def matched(self, name: str, mine: bool) -> tuple[Ranges, Ranges]:
        """(the addresses the IP set surely matches, those it may match)"""
        of, known = (self.own, self.matched_own) if mine else (self.dc, self.dc.matched)
        if name not in known:
            seen: dict[fwguard.Network, set[bool]] = {}
            unsure = []
            at = self if mine else self.cluster()
            for e in of.ipsets[name]:
                nets, sure = at._entry(e)
                yes = fwstate.flag(e.get("nomatch", 0)) is not True
                if sure:
                    for n in nets:
                        seen.setdefault(n, set()).add(yes)
                elif yes:
                    unsure += nets
            surely = _narrowest({n: flags == {True} for n, flags in seen.items()})
            maybe = _narrowest({**{n: True for n in unsure}, **{n: True in flags for n, flags in seen.items()}})
            known[name] = surely, maybe
        return known[name]

    def side(self, text: str) -> tuple[Ranges, Ranges] | None:
        """(what a source or destination surely has, what it may have). None: a part of it cannot be written out."""
        out: tuple[Ranges, Ranges] = ({4: [], 6: []}, {4: [], 6: []})
        for part in text.split(","):
            nets = _networks(part)
            if nets is None and part.strip().startswith("+"):
                got = self._find(part)
                if got is None:
                    return None
                both = self.matched(part.strip().lower().rpartition("/")[2].removeprefix("+"), got[1])
            else:
                nets = nets or [n for n in [self.alias(part)] if n is not None]
                if not nets:
                    return None
                has = {v: [_span(n) for n in nets if n.version == v] for v in BITS}
                both = has, has
            for mine, theirs in zip(out, both):
                for v in BITS:
                    mine[v] += theirs[v]
        return out

    def missing(self, raw: dict, k: str) -> bool:
        text = raw.get(k)
        return isinstance(text, str) and any(_networks(p) is None and self._find(p) is None for p in text.split(","))


def _named(raw: dict) -> list[str]:
    """The sides of a rule that have a name in them."""
    return [k for k in SIDES if isinstance(raw.get(k), str) and raw[k].strip() and any(_networks(p) is None for p in raw[k].split(","))]


def matters(raw: dict) -> bool:
    """Does what the rule names decide what comes in? Not when it is off, not inbound, or names nothing."""
    return str(raw.get("type")).lower() == "in" and fwstate.flag(raw.get("enable")) is not False and bool(_named(raw))


def _versions(text: Any) -> set[int]:
    nets = [_networks(p) for p in text.split(",")] if isinstance(text, str) and text else [None]
    return set(BITS) if None in nets else {n.version for part in nets for n in part}


def _rule(raw: dict, names: Names, closing: bool) -> dict:
    if not matters(raw):
        return raw
    accept, first = raw.get("action") == "ACCEPT", names.first or names
    out, errors = dict(raw), raw.get("errors")
    if errors:
        if not (isinstance(errors, dict) and set(errors) <= set(SIDES) and all(first.missing(raw, k) for k in errors)) or any(names.missing(raw, k) for k in SIDES):
            return raw  # it was faulty for another reason, or still is
        del out["errors"]
    for k in _named(raw):
        got = names.side(raw[k])
        if got is None:
            continue
        has = got[accept != closing]
        if not has[4] and not has[6]:
            return {**raw, "enable": 0}
        out[k] = _text(has)
    if not set.intersection(*(_versions(out.get(k)) for k in SIDES), {ONLY[out["proto"]]} if out.get("proto") in ONLY else set(BITS)) and (accept or not closing):
        return {**raw, "enable": 0}  # nothing is of both IP versions
    return out


# ---- the verdict on a change ----

@dataclass
class Inbound:
    """What decides whether a guest accepts something, at one moment."""
    options: dict
    rules: list[dict]
    groups: set[str]
    group_rules: dict[str, list[dict]]
    cluster_on: bool | None
    names: Names

    def around(self, node: dict, nics: list[dict] | None) -> tuple:
        return self.options, self.rules, self.groups, self.group_rules, self.cluster_on, node, nics

    def written(self, closing: bool) -> "Inbound":
        used = {r.get("action") for r in self.rules if str(r.get("type")).lower() == "group"}
        shared = self.names.cluster()
        return Inbound(self.options, [_rule(r, self.names, closing) for r in self.rules], self.groups,
                       {g: [_rule(r, shared, closing) for r in rows] for g, rows in self.group_rules.items() if g in used}, self.cluster_on, self.names)


@dataclass
class Verdict:
    asked: bool  # the change closes a guest that may have accepted something: a name is typed
    was_closed: bool  # it surely accepted nothing before
    inbound: dict  # the facts of `fwguard.inbound_after`


def verdict(before: Inbound, after: Inbound, node: dict, nics: list[dict] | None) -> Verdict:
    """The name is asked for when the rules as they stand say so, or the rules written out do: never less often than before."""
    inbound, closed = fwguard.inbound_after(*after.written(True).around(node, nics))
    was = fwguard.was_closed(*before.written(False).around(node, nics))
    plain = fwguard.inbound_after(*after.around(node, nics))[1] and not fwguard.was_closed(*before.around(node, nics))
    return Verdict(plain or (closed and not was), was and not plain, inbound)


def closed(at: Inbound, node: dict, nics: list[dict] | None) -> bool:
    """Do the rules let nothing new in, as they stand or written out? As if every NIC were filtered."""
    return any(fwguard.inbound_after(*x.around(node, nics))[1] for x in (at, at.written(True)))
