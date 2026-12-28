# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01: what keeps a node from loading its firewall files? Pure: rows of Proxmox in, a list of faults out, no I/O. One question, one place:
the evaluator (app/fweval.py), the guard (app/fwview.py, app/fwwrite.py, app/fwcluster.py) and the page (app/fwstate.py) ask here.

A node takes its whole firewall in one piece. With one of these faults nothing new is loaded, whoever changed what: the old rules stay, the service says "running",
and Proxmox's API marks nothing. Seen on a test cluster.

**nftables**: a rule or an entry of an IP set that Proxmox marked with an error, and a rule that names a security group which does not exist. In any file the node
reads, the VNets' and its guests' too, and also when the rule is off.

**iptables**: such a rule is left out, and nothing else happens. What stops the node is what Proxmox hands on and iptables or ipset refuses:
- a port with a zero in front that is no octal number (`08080`). `022` is one: it is loaded as port 18, which is no fault here (app/fweval.py knows). This is so for tcp and
  sctp and in every list; one port or range alone of udp or dccp is read as a plain number (iptables 1.8.11). `doubt` takes that as not certain, for the evaluator;
- more than 15 ports in one list, a range counting as two: Proxmox counts the numbers only, not a name like `ssh`;
- a range whose end is not above its start: in a list Proxmox takes `22:22`, and `9:010` is 9 to 8;
- the alias `local_network` with the prefix 0: Proxmox puts it into the IP set `management` without a look.
A rule counts when the node loads it: it is on, without an error, and of the cluster, the node or a guest there that filters, or in a security group that such a rule names.

What only Overvisor does not know, like the port name `smtp`, is no fault. A list that was not read has no known fault: that it was not read has to be said elsewhere."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

from .fwvalues import IPTABLES, NFTABLES, error_texts, flag, number, text

CANNOT_APPLY = "this node's firewall cannot apply its files: "
MOST = 15  # ports in one rule, xt_multiport
PLAIN_ALONE = {"udp", "17", "dccp", "33"}  # one port or range alone is no octal number there
WITH_PORTS = {"tcp", "6", "udp", "17", "sctp", "132", "udplite", "136", "dccp", "33"}
SIDES = {"source", "dest"}


@dataclass
class Guest:
    vmid: Any
    rules: list[dict] = field(default_factory=list)
    ipsets: list[tuple[str, list[dict]]] = field(default_factory=list)
    enabled: bool | None = None  # its own firewall; None: not known
    nics: list[dict] | None = None  # [{key, firewall}]; None: not known


@dataclass
class Files:
    """What one node reads. guests: those on this node."""
    node: str
    cluster_on: bool | None = None
    host_on: bool | None = None
    cluster: list[dict] = field(default_factory=list)
    host: list[dict] = field(default_factory=list)
    groups: list[tuple[str, list[dict]]] = field(default_factory=list)
    names: set[str] | None = None  # of the groups that exist; None: not known
    vnets: list[tuple[str, list[dict]]] = field(default_factory=list)
    ipsets: list[tuple[str, list[dict]]] = field(default_factory=list)
    aliases: list[dict] = field(default_factory=list)
    guests: list[Guest] = field(default_factory=list)


@dataclass(frozen=True)
class Fault:
    level: str  # cluster|node|group|vnet|guest: whose file or list
    name: str | int | None  # of the node, the group, the VNet, or the guest's number; None for the cluster
    kind: str  # rule|entry|alias
    pos: int | None  # of a rule
    ipset: str | None  # of an entry
    of: str | None  # the entry or the alias
    said: str  # in words, with the place
    reason: str  # without it

    @property
    def row(self) -> dict:
        return {k: getattr(self, k) for k in ("level", "name", "kind", "pos", "ipset", "of", "reason")}


Place = tuple[str, Any, str]  # (level, name, in words)


def words(found: list[Fault], limit: int = 5) -> str | None:
    """None: no fault."""
    more = f"; and {len(found) - limit} more" if len(found) > limit else ""
    return f"{'; '.join(f.said for f in found[:limit])}{more}" if found else None


def _pos(raw: dict, i: int) -> int:
    n = number(raw.get("pos"))
    return i if n is None else n


def _rule(raw: dict, i: int, place: Place, reason: str) -> Fault:
    level, name, whose = place
    return Fault(level, name, "rule", _pos(raw, i), None, None, f"rule {_pos(raw, i)} of {whose} {reason}", reason)


# ---- nftables ----

def _marks(errors: Any) -> str:
    return "has an error (" + (", ".join(f"{k}: {t}" for k, t in (error_texts(errors) or {}).items()) or "no reason given") + ")"


def _nftables(f: Files) -> Iterator[Fault]:
    everybody: Place = ("cluster", None, "the cluster")
    here = [(g, ("guest", g.vmid, f"guest {g.vmid}")) for g in f.guests]
    lists: list[tuple[list[dict], Place]] = [
        (f.cluster, everybody), *((rows, ("group", n, f"the security group {n}")) for n, rows in f.groups), *((rows, ("vnet", n, f"the VNet {n}")) for n, rows in f.vnets),
        (f.host, ("node", f.node, f.node)), *((g.rules, place) for g, place in here)]
    for rows, place in lists:
        for i, raw in enumerate(rows):
            if raw.get("errors"):
                yield _rule(raw, i, place, _marks(raw["errors"]))
            elif _is_group(raw) and f.names is not None and text(raw.get("action")) not in f.names:
                yield _rule(raw, i, place, f"names the security group {text(raw.get('action'))}, which does not exist")
    for sets, place in [(f.ipsets, everybody), *((g.ipsets, place) for g, place in here)]:
        for name, rows in sets:
            for e in rows:
                if e.get("errors"):
                    of = text(e.get("cidr"))
                    yield Fault(*place[:2], "entry", None, name, of, f"the entry {of} of the IP set {name} of {place[2]} {_marks(e['errors'])}", _marks(e["errors"]))


# ---- iptables ----

def _is_group(raw: dict) -> bool:
    return str(raw.get("type")).lower() == "group"


def refused_ports(ports: Any, proto: Any, doubt: bool = False) -> str | None:
    """Why iptables refuses this list of ports, which Proxmox has taken. A name counts and is what Proxmox makes of it: a number. doubt: see at the top."""
    spec, proto = text(ports), text(proto)
    if spec is None or proto not in WITH_PORTS:
        return None
    parts = [p.split(":") for p in spec.split(",")]
    listed = len(parts) > 1 or proto in ("udplite", "136")  # read by the match `multiport`; one port or range alone by the protocol's own
    octal = listed or doubt or proto not in PLAIN_ALONE
    for ends in parts:
        for end in ends:
            if octal and re.fullmatch(r"0[0-9]*[89][0-9]*", end):
                return f"has the port {end}, which iptables refuses: it reads a number with a 0 in front as octal, and that has no 8 or 9"
        if len(ends) == 2 and all(re.fullmatch(r"[0-9]+", e) for e in ends):
            first, last = (int(e, 8 if octal and e[0] == "0" else 10) for e in ends)
            if first > last or (listed and first == last):
                why = ", and it reads a number with a 0 in front as octal" if octal and any(e[0] == "0" and e != "0" for e in ends) else ""
                return f"has the ports {':'.join(ends)}, which iptables refuses: the end of a range must be above its start{why}"
    if listed and sum(map(len, parts)) > MOST:
        return f"has more than {MOST} ports, which iptables refuses (a range counts as two)"
    return None


def _iptables(f: Files, marked_before: bool, doubt: bool) -> Iterator[Fault]:
    if f.cluster_on is False:
        return  # nothing is loaded at all
    for a in f.aliases:
        cidr = text(a.get("cidr")) or ""
        if str(a.get("name")).lower() == "local_network" and re.search(r"/0+\Z", cidr):
            reason = f"is {cidr}, which Proxmox puts into the IP set management, and an IP set takes no network with the prefix 0"
            yield Fault("cluster", None, "alias", None, None, "local_network", f"the alias local_network of the cluster {reason}", reason)

    def loaded(rows: list[dict]) -> Iterator[tuple[int, dict]]:
        for i, raw in enumerate(rows):
            errors = raw.get("errors")
            if flag(raw.get("enable")) is not False and (not errors or (marked_before and isinstance(errors, dict) and set(errors) <= SIDES)):
                yield i, raw

    def of_guest(g: Guest) -> list[tuple[int, dict]]:
        on = None if g.nics is None else {n["key"] for n in g.nics if n["firewall"]}
        if g.enabled is False or on == set():
            return []
        return [(i, raw) for i, raw in loaded(g.rules) if on is None or raw.get("iface") in (None, "") or text(raw["iface"]) in on]
    host = f.host_on is not False
    lists: list[tuple[list[tuple[int, dict]], Place]] = [
        (list(loaded(f.cluster)) if host else [], ("cluster", None, "the cluster")), (list(loaded(f.host)) if host else [], ("node", f.node, f.node)),
        *((of_guest(g), ("guest", g.vmid, f"guest {g.vmid}")) for g in f.guests)]
    named = {text(raw.get("action")) for rows, _ in lists for _, raw in rows if _is_group(raw)}
    lists += [(list(loaded(rows)), ("group", n, f"the security group {n}")) for n, rows in f.groups if n in named]
    for rows, place in lists:
        for i, raw in rows:
            if str(raw.get("type")).lower() in ("group", "forward"):
                continue
            reason = next(filter(None, (refused_ports(raw.get(k), raw.get("proto"), doubt) for k in ("dport", "sport"))), None)
            if reason:
                yield _rule(raw, i, place, reason)


def faults(files: Files, backend: str | None, marked_before: bool = False, doubt: bool = False) -> list[Fault]:
    """What keeps this node from loading anything new; the first is what it stumbles over first, as far as that can be told. marked_before: the files are those after a
    change and Proxmox's errors are from before it, so a rule that was faulty because of a name may be loaded now. doubt: also what is only not certain to be loaded; never for something that is told as a fault."""
    if backend == NFTABLES:
        return list(_nftables(files))
    return list(_iptables(files, marked_before, doubt)) if backend == IPTABLES else []

