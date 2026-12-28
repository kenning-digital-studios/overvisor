# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 3: who uses a security group, an alias or an IP set of the cluster? Pure: what was read in, facts out, no I/O.
The contract is in api/README.md.

    rule → security group → its rules → alias or IP set → the aliases in the set

`uses` follows this from the object upwards, for every rule of the cluster, of a node, of a VNet and of a guest. A rule that is off or has an error
counts, and so does a guest whose firewall is off. What is compared is names, never objects: a rule that names something that does not exist yet
uses it as soon as somebody creates it.

- Names are compared in lower case. `dc/x` and the bare `x` are the cluster's; `guest/x` and `+sdn/x` are not.
- In a guest's own rules and IP sets a bare name is the guest's own alias or set when it has one. In a rule of a security group it is always the
  cluster's: a group does not know which guest names it.
- A guest's IP set counts even when no rule names it: `ipfilter-net<n>` filters without one.
- Proxmox itself uses the IP sets `management` and `blacklist` and the alias `local_network` on every node. So whatever has one of these names, and an
  alias that one of the two sets holds, reaches every node without any rule.

`refusal` says what follows for the lockout guard. What could not be read, or not be understood, is in `State.unread`: then nothing is changed.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import Any, Iterable

from . import fwguard, fwload, fwnames, fwstate

RESERVED = ("management", "blacklist", "local_network")
WORDS = {"group": "security group", "alias": "alias", "ipset": "IP set"}
IN_PROXMOX = "Change it in Proxmox."
Thing = tuple[str, str]  # (group|alias|ipset, its name in lower case)


@dataclass
class Guest:
    vmid: int
    node: str
    name: str
    type: str  # qemu|lxc
    rules: list[dict] = field(default_factory=list)
    aliases: list[dict] = field(default_factory=list)
    ipsets: dict[str, list[dict]] = field(default_factory=dict)  # name → entries
    options: dict = field(default_factory=dict)
    nics: list[dict] | None = None  # None: not read

    @property
    def row(self) -> dict:
        return {"vmid": self.vmid, "node": self.node, "name": self.name}

    @cached_property
    def own(self) -> set[Thing]:
        return {("alias", str(a.get("name")).lower()) for a in self.aliases} | {("ipset", s.lower()) for s in self.ipsets}


@dataclass
class State:
    """The configuration of the whole cluster. Rows are Proxmox's; whatever is in `unread` is empty here."""
    cluster_on: bool | None = None
    cluster: list[dict] = field(default_factory=list)
    nodes: dict[str, list[dict]] = field(default_factory=dict)
    vnets: dict[str, list[dict]] = field(default_factory=dict)
    groups: dict[str, list[dict]] = field(default_factory=dict)
    ipsets: dict[str, list[dict]] = field(default_factory=dict)
    guests: list[Guest] = field(default_factory=list)
    facts: dict[str, dict] = field(default_factory=dict)  # node → fwstate.node_facts
    unread: list[str] = field(default_factory=list)  # in words
    aliases: list[dict] = field(default_factory=list)

    @cached_property
    def objects(self) -> fwnames.Objects:
        return fwnames.objects(self.aliases, self.ipsets)

    # What names what, worked out once: a page asks for every object.
    @cached_property
    def holders(self) -> list[tuple[Thing, set[Thing]]]:
        """Every group and IP set of the cluster, with what it names."""
        return [(("group", g.lower()), set().union(*map(rule_names, rows))) for g, rows in self.groups.items()] + [
            (("ipset", s.lower()), set().union(*(names(e.get("cidr")) for e in rows))) for s, rows in self.ipsets.items()]

    @cached_property
    def rules(self) -> list[tuple[dict, set[Thing]]]:
        """Every rule that reaches a node or a VNet: ({level, node, vnet, pos}, what it names)."""
        places = [({"level": "cluster", "node": None, "vnet": None}, self.cluster)] + [
            ({"level": "node", "node": n, "vnet": None}, rows) for n, rows in sorted(self.nodes.items())] + [
            ({"level": "vnet", "node": None, "vnet": v}, rows) for v, rows in sorted(self.vnets.items())]
        return [({**place, "pos": i}, rule_names(raw)) for place, rows in places for i, raw in enumerate(rows)]

    @cached_property
    def by_guest(self) -> list[tuple[Guest, set[Thing]]]:
        return [(g, set().union(*(rule_names(r, g.own) for r in g.rules), *(names(e.get("cidr"), g.own) for rows in g.ipsets.values() for e in rows)))
                for g in sorted(self.guests, key=lambda g: g.vmid)]


# ---- names ----

def names(text: Any, own: Iterable[Thing] = ()) -> set[Thing]:
    """The aliases and IP sets of the cluster in a source, a destination or an IP set's entry. own: what a guest has itself."""
    out = set()
    for part in text.split(",") if isinstance(text, str) else ():
        part = part.strip().lower()
        kind = "ipset" if part.startswith("+") else "alias"
        scope, _, name = part.removeprefix("+").strip().rpartition("/")
        if name and (scope == "dc" or (not scope and (kind, name) not in own)):
            out.add((kind, name))
    return out


def rule_names(raw: dict, own: Iterable[Thing] = ()) -> set[Thing]:
    out = names(raw.get("source"), own) | names(raw.get("dest"), own)
    if str(raw.get("type")).lower() == "group":
        out.add(("group", str(raw.get("action")).strip().lower()))
    return out


# ---- who uses it ----

@dataclass
class Uses:
    rules: list[dict]  # what reaches a node or a VNet: {level: builtin|cluster|node|vnet, node, vnet, pos, via: [{kind, name}]}
    guests: list[Guest]


def _carriers(state: State, thing: Thing) -> dict[Thing, tuple[Thing, ...]]:
    """The object and everything of the cluster through which something can use it → the way to it, from the outside. The shortest ones."""
    found: dict[Thing, tuple[Thing, ...]] = {thing: ()}
    todo = deque([thing])
    while todo:
        at = todo.popleft()
        for holder, named in state.holders:
            if at in named and holder not in found:
                found[holder] = (holder, *found[at])
                todo.append(holder)
    return found


def uses(state: State, thing: Thing) -> Uses:
    found = _carriers(state, thing)

    def way(chain: tuple[Thing, ...]) -> list[dict]:
        return [{"kind": k, "name": n} for k, n in chain]
    rules = []
    itself = () if thing[1] in RESERVED else min((c for (k, n), c in found.items() if k == "ipset" and n in RESERVED), key=len, default=None)
    if itself is not None:
        rules.append({"level": "builtin", "node": None, "vnet": None, "pos": None, "via": way(itself)})
    for place, named in state.rules:
        hit = [found[t] for t in named if t in found]
        if hit:
            rules.append({**place, "via": way(min(hit, key=len))})
    return Uses(rules, [g for g, named in state.by_guest if not named.isdisjoint(found)])


def used_by(state: State, thing: Thing) -> list[dict]:
    """What names the object itself: {level: cluster, rule}, {level: node, node, rule}, {group, rule}, {ipset, cidr}, and the last two with {vmid, node, name} for a
    guest's own. Without the rules of the VNets, which `refusal` is about."""
    out: list[dict] = [{"level": "cluster", "rule": i} for i, r in enumerate(state.cluster) if thing in rule_names(r)]
    out += [{"level": "node", "node": n, "rule": i} for n, rows in sorted(state.nodes.items()) for i, r in enumerate(rows) if thing in rule_names(r)]
    out += [{"group": g, "rule": i} for g, rows in sorted(state.groups.items()) for i, r in enumerate(rows) if thing in rule_names(r)]
    out += [{"ipset": s, "cidr": e.get("cidr")} for s, rows in sorted(state.ipsets.items()) for e in rows if thing in names(e.get("cidr"))]
    for g in sorted(state.guests, key=lambda g: g.vmid):
        out += [{**g.row, "rule": i} for i, r in enumerate(g.rules) if thing in rule_names(r, g.own)]
        out += [{**g.row, "ipset": s, "cidr": e.get("cidr")} for s, rows in sorted(g.ipsets.items()) for e in rows if thing in names(e.get("cidr"), g.own)]
    return out


# ---- the guard's answers ----

def listed(words: list[str], limit: int = 10) -> str:
    return ", ".join(words[:limit]) + (f" and {len(words) - limit} more" if len(words) > limit else "")


def on_nodes(found: Uses) -> bool:
    """Does it reach a node: through a rule of the cluster or of a node, or because Proxmox itself uses it? Then app/fweval.py judges the change."""
    return any(u["level"] != "vnet" for u in found.rules)


def refusal(state: State, thing: Thing, found: Uses) -> dict | None:
    """`usage_unknown` or `reaches_vnet`, in this order. None: only guests and nodes use it, or nobody does."""
    if state.unread:
        return fwguard.refusal("usage_unknown", f"It cannot be told who uses it. Not read: {listed(state.unread)}.", "Check that in Proxmox and try again, or change it in Proxmox.")
    use = next((u for u in found.rules if u["level"] == "vnet"), None)
    if use is None:
        return None
    through = " and ".join(f"the {WORDS[v['kind']]} {v['name']}" for v in use["via"])
    said = f"Rule {use['pos']} of the VNet {use['vnet']} names it{f' through {through}' if through else ''}."
    return fwguard.refusal("reaches_vnet", f"{said} What the firewall of a VNet does with it was not checked.", IN_PROXMOX)


def closed_by(before: State, after: State, guests: list[Guest]) -> list[Guest]:
    """Those of the guests that may have accepted a new inbound connection and accept none after the change, with every alias and IP set written out
    to its addresses."""
    def closes(g: Guest) -> bool:
        own = fwnames.objects(g.aliases, g.ipsets)
        was = fwnames.Names(before.objects, own)
        return fwnames.verdict(_inbound(before, g, was), _inbound(after, g, fwnames.Names(after.objects, own, was)), after.facts.get(g.node, fwstate.UNREAD_NODE), g.nics).asked
    return [g for g in guests if closes(g)]


def _inbound(s: State, g: Guest, names: fwnames.Names) -> fwnames.Inbound:
    return fwnames.Inbound(g.options, g.rules, set(s.groups), s.groups, s.cluster_on, names)


def closed(state: State, g: Guest) -> bool:
    """Does this guest accept no new inbound connection, or cannot that be told, whatever it did before?"""
    return fwnames.closed(_inbound(state, g, fwnames.Names(state.objects, fwnames.objects(g.aliases, g.ipsets))), state.facts.get(g.node, fwstate.UNREAD_NODE), g.nics)


def files(state: State, node: str, cluster_on: bool | None) -> fwload.Files:
    """What this node reads, for app/fwload.py."""
    guests = [fwload.Guest(g.vmid, g.rules, list(g.ipsets.items()), fwstate.options(g.options, fwstate.GUEST_OPTIONS)["values"]["enable"], g.nics) for g in state.guests if g.node == node]
    facts = state.facts.get(node) or fwstate.UNREAD_NODE
    return fwload.Files(node, cluster_on, facts["host_enabled"], state.cluster, state.nodes.get(node, []), list(state.groups.items()), set(state.groups), list(state.vnets.items()),
                        list(state.ipsets.items()), state.aliases, guests)


def not_loaded(state: State, after: bool = False) -> dict | None:
    """The refusal `backend_unverified` while a node cannot load its files: no change takes effect there. after: `state` is the one after the change."""
    for node in sorted(state.nodes):
        no = fwguard.not_loaded(node, fwload.faults(files(state, node, state.cluster_on), (state.facts.get(node) or fwstate.UNREAD_NODE)["backend"], after), after)
        if no:
            return no
    return None


# ---- a change ----

def touched(op: str, at: dict, body: Any) -> list[Thing]:
    """The objects a request changes, creates or gives a name to."""
    kind = {"group": "group", "rule": "group", "alias": "alias", "ipset": "ipset", "entry": "ipset"}[op.split("_")[0]]
    old = at.get("group" if kind == "group" else "name")
    given = [old, getattr(body, "rename", None), body.name if op.endswith("_add") and old is None else None]
    return [(kind, n) for n in dict.fromkeys(n.lower() for n in given if n)]


def after(state: State, op: str, at: dict, body: Any, rules: list[dict]) -> State:
    """The configuration as it is after the request. rules: those of the security group or of the cluster, for an operation on one. An operation that is not
    known here is an error: the state before the change must never be judged in its place."""
    groups, ipsets, aliases = dict(state.groups), dict(state.ipsets), list(state.aliases)

    def key(of: dict) -> str | None:  # as Proxmox spells it
        return next((k for k in of if k.lower() == at.get("group" if of is groups else "name", "").lower()), None)
    if op.startswith("cluster_rule_"):
        return replace(state, cluster=rules)
    if op in ("cluster_options", "enable"):
        return replace(state)  # app/fweval.py gets the options by themselves
    if op == "group_add":
        groups[body.name] = []
    elif op == "group_delete":
        groups.pop(key(groups), None)
    elif op.startswith("rule_"):
        groups[key(groups)] = rules
    elif op == "ipset_add":
        ipsets[body.name] = []
    elif op in ("ipset_edit", "ipset_delete"):
        rows = ipsets.pop(key(ipsets))
        if op == "ipset_edit":
            ipsets[body.rename or at["name"]] = rows
    elif op.startswith("entry_"):
        ipsets[key(ipsets)] = entries_after(op, ipsets[key(ipsets)], body)
    elif op.startswith("alias_"):
        aliases = aliases_after(op, aliases, at.get("name"), body)
    elif op != "group_edit":  # a comment
        raise ValueError(f"no such operation: {op}")
    return replace(state, groups=groups, ipsets=ipsets, aliases=aliases)


def entries_after(op: str, rows: list[dict], body: Any) -> list[dict]:
    """The entries of an IP set after entry_add, entry_edit or entry_delete; a guest's too."""
    if op == "entry_add":
        return [*rows, {"cidr": body.cidr, "nomatch": int(body.nomatch)}]
    if op == "entry_edit":
        return [{**e, "nomatch": int(body.nomatch)} if e.get("cidr") == body.cidr else e for e in rows]
    return [e for e in rows if e.get("cidr") != body.cidr]


def aliases_after(op: str, rows: list[dict], name: str | None, body: Any) -> list[dict]:
    """The aliases after alias_add, alias_edit or alias_delete; a guest's too. name: the one in the path."""
    if op == "alias_add":
        return [*rows, {"name": body.name, "cidr": body.cidr}]
    rest = [a for a in rows if str(a.get("name")).lower() != str(name).lower()]
    return rest if op == "alias_delete" else [*rest, {"name": body.rename or name, "cidr": body.cidr}]


# ---- from what was read ----

RULE_TYPES = ("in", "out", "forward", "group")


def _rule_ok(raw: dict) -> bool:
    """Can it be told what the rule names?"""
    return (isinstance(raw.get("type"), str) and raw["type"].lower() in RULE_TYPES and isinstance(raw.get("action"), str)
            and all(raw.get(k) is None or isinstance(raw[k], str) for k in ("source", "dest")))


def _entry_ok(raw: dict) -> bool:
    return isinstance(raw.get("cidr"), str)


def _name_ok(raw: dict) -> bool:
    return isinstance(raw.get("name"), str)


def title(vmid: Any, name: str) -> str:
    return f"guest {vmid} ({name})"


def state(cluster: dict, nodes: dict, guests: dict, errs: fwstate.Errors | None = None) -> State:
    """From the reads of app/fwview.py, in the form that app/fwstate.py names; a guest with aliases, ipsets and ipset_entries. errs gets a row for each part
    that is missing. A row that cannot be understood makes its whole list unread."""
    errs = errs or fwstate.Errors()
    unread: list[str] = []

    def take(read: dict, ok: Any, scope: str, words: str, node: str | None = None, vmid: int | None = None) -> list[dict]:
        if "data" in read and not all(map(ok, read["data"])):
            read = {"error": "pve_error"}
        got = errs.take(read, scope, node, vmid)
        if got is None and words not in unread:
            unread.append(words)
        return got or []

    def anything(_: Any) -> bool:
        return True
    out = State(cluster_on=fwstate.cluster_enabled(cluster), unread=unread)
    out.cluster = take(cluster["rules"], _rule_ok, "cluster.rules", "the rules of the cluster")
    take(cluster["groups"], anything, "cluster.groups", "the security groups")
    out.groups = {n: take(r, _rule_ok, f"cluster.groups/{n}", f"the rules of the security group {n}") for n, r in cluster["group_rules"]}
    out.aliases = take(cluster["aliases"], _name_ok, "cluster.aliases", "the aliases of the cluster")
    take(cluster["ipsets"], anything, "cluster.ipsets", "the IP sets of the cluster")
    out.ipsets = {n: take(r, _entry_ok, f"cluster.ipsets/{n}", f"the entries of the IP set {n}") for n, r in cluster["ipset_entries"]}
    take(cluster["vnets"], anything, "cluster.vnets", "the VNets")
    out.vnets = {n: take(r, _rule_ok, f"cluster.vnets/{n}", f"the rules of the VNet {n}") for n, r in cluster["vnet_rules"]}
    for n in take(nodes, anything, "nodes", "the nodes"):
        out.nodes[n["node"]] = take(n["rules"] if n["online"] else {"error": "unreachable"}, _rule_ok, "node.rules", f"the rules of {n['node']}", n["node"])
        out.facts[n["node"]] = fwstate.node_facts(n, fwstate.Errors())
    for g in take(guests, anything, "guests", "the guests"):
        at = (g["node"], g["vmid"])
        guest = Guest(g["vmid"], g["node"], g["name"] or f"{'VM' if g['type'] == 'qemu' else 'CT'} {g['vmid']}", g["type"])
        words = f"the firewall of {title(guest.vmid, guest.name)}"
        out.guests.append(guest)
        if not g["online"]:
            take({"error": "unreachable"}, anything, "guest", words, *at)
            continue
        options = errs.take(g["options"], "guest.options", *at)
        if options is None and words not in unread:
            unread.append(words)
        guest.options = options or {}
        guest.rules = take(g["rules"], _rule_ok, "guest.rules", words, *at)
        guest.aliases = take(g["aliases"], _name_ok, "guest.aliases", words, *at)
        take(g["ipsets"], anything, "guest.ipsets", words, *at)
        guest.ipsets = {n: take(r, _entry_ok, f"guest.ipsets/{n}", words, *at) for n, r in g["ipset_entries"]}
        try:
            guest.nics = fwstate.nics(g["nets"]["data"]) if "data" in g["nets"] else None
        except ValueError:
            pass  # not known: the name is asked for more often, never less
    return out
