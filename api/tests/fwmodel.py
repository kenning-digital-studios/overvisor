# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 3, independent review: who uses an object of the cluster's firewall, and what a node, a VNet or a guest ends up with. Written before
app/fwuse.py was read and without looking at it; the only sources are what a real cluster answered and what is known of PVE/Firewall.pm.

One idea: write every rule out, with each name replaced by what it stands for, and note each name that is looked up in the cluster's file on the way, also when
it is not there. The first gives `reach` (what a node or a VNet has), the second `asks` (who uses what).

A world is {"dc": {"aliases": [{name, cidr}], "entries": {set: [{cidr, nomatch}]}, "group_rules": {group: [rule]}}, "cluster": [rule], "nodes": {node: [rule]},
"vnets": {vnet: [rule]}, "guests": {vmid: {"rules", "aliases", "entries"}}}. Names match in any case."""

BUILT_IN = (("ipset", "management"), ("ipset", "blacklist"), ("alias", "local_network"))


class Reader:
    def __init__(self, world, own=None):
        d = world["dc"]
        low = lambda x: {k.lower(): v for k, v in x.items()}  # noqa: E731
        self.shared = {"alias": low({a["name"]: a["cidr"] for a in d["aliases"]}), "ipset": low(d["entries"]), "group": low(d["group_rules"])}
        self.own = {"alias": low({a["name"]: a["cidr"] for a in own["aliases"]}), "ipset": low(own["entries"])} if own else None
        self.asked = set()

    def find(self, kind, scope, name, own):
        """(found, whose: True for the guest's own)."""
        name = name.lower()
        if own and self.own and scope in ("", "guest") and name in self.own[kind]:
            return self.own[kind][name], True
        if scope in ("", "dc"):
            self.asked.add((kind, name))
            return self.shared[kind].get(name), False
        return None, False

    def word(self, text, own):
        """One address, network, range, alias or +set."""
        text = text.strip()
        is_set, bare = text.startswith("+"), text.lstrip("+")
        scope, _, name = bare.rpartition("/") if bare.lower().startswith(("dc/", "guest/", "sdn/")) else ("", "", bare)
        if not is_set and (":" in name or not name[:1].isalpha()):
            return text
        kind = "ipset" if is_set else "alias"
        got, mine = self.find(kind, scope.lower(), name, own)
        if got is None:
            return f"nothing named {kind} {name.lower()}"
        return self.members(got, mine) if is_set else got

    def members(self, rows, own):
        return sorted((str(self.word(e["cidr"], own)), int(e.get("nomatch") or 0)) for e in rows)

    def everything_in(self, name):
        """The names an IP set of the cluster asks for."""
        r = Reader.__new__(Reader)
        r.shared, r.own, r.asked = self.shared, None, set()
        r.members(self.shared["ipset"].get(name, []), False)
        return r.asked

    def rule(self, r, own, seen=()):
        if r["type"] == "group":
            name = r["action"].lower()
            rows, _ = self.find("group", "", name, False)
            inner = "no such group" if rows is None else "again" if name in seen else [self.rule(x, False, (*seen, name)) for x in rows]  # a group's names are the cluster's
            return ["group", int(r.get("enable") or 0), r.get("iface"), inner]
        side = lambda k: [self.word(x, own) for x in r[k].split(",")] if r.get(k) else None  # noqa: E731
        return [sorted((k, str(v)) for k, v in r.items() if k not in ("source", "dest", "comment", "digest", "pos", "ipversion", "errors")), side("source"), side("dest")]


def _read(world, rules, own=None):
    r = Reader(world, own)
    out = [r.rule(x, own is not None) for x in rules]
    return out, r


def nodes(world):
    """(what reaches the nodes, the names asked for on the way), the names Proxmox uses by itself on every node included."""
    parts, asked = [], set(BUILT_IN)
    for rows in (world["cluster"], *(world["nodes"][n] for n in sorted(world["nodes"]))):
        out, r = _read(world, rows)
        parts.append(out)
        asked |= r.asked
    r = Reader(world)
    parts.append([r.word(x, False) for x in ("+management", "+blacklist", "local_network")])
    return parts, asked | r.asked


def vnets(world):
    parts, asked = [], set()
    for v in sorted(world["vnets"]):
        out, r = _read(world, world["vnets"][v])
        parts.append(out)
        asked |= r.asked
    return parts, asked


def guest(world, vmid):
    """A guest's own IP sets are loaded whether a rule names them or not."""
    g = world["guests"][vmid]
    out, r = _read(world, g["rules"], g)
    sets = {n.lower(): r.members(rows, True) for n, rows in g["entries"].items()}
    return [out, sets], r.asked


def reach(world):
    return nodes(world)[0], vnets(world)[0]


def users(world, thing):
    """(a node, a VNet, {guests})"""
    return thing in nodes(world)[1], thing in vnets(world)[1], {v for v in world["guests"] if thing in guest(world, v)[1]}
