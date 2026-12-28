# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2: a small model of what Linux does with a node's network, for the random walk of test_net02_walk.py. It shares no code with app/ and knows nothing of the guard: only
the standard library. It takes Proxmox's rows and what is really up, and says over which interface, which cards and which VLAN numbers the traffic to an address leaves.

It does not know: a loop between two cards in the same network, option lines, IPv6, SDN, and what somebody set by hand."""
import ipaddress


def members(r):
    return [m for k in ("bridge_ports", "slaves") for m in str(r.get(k) or "").split()]


class Kernel:
    """rows: what is loaded. up: the names of what is really up."""

    def __init__(self, rows, up):
        self.rows = {r["iface"]: r for r in rows}
        self.up = up & self.rows.keys()
        self.owner = {}  # port or slave → the bridge or bond that has it; the last one that came up took it
        for r in rows:
            if r["iface"] in self.up:
                self.owner |= dict.fromkeys(members(r), r["iface"])

    def vlan(self, name):
        """(raw device, number) of a VLAN, else None."""
        r = self.rows.get(name)
        if r is None or r["type"] != "vlan":
            return None
        return r.get("vlan-raw-device") or name.rpartition(".")[0], int(r.get("vlan-id") or name.rpartition(".")[2])

    def stolen(self, dev, tag, by=None):
        """A VLAN interface on this device takes the frames with its number, before a bridge gets them."""
        return any(n != by and self.vlan(n) == (dev, tag) for n in self.up)

    def allowed(self, bridge, tag):
        r = self.rows[bridge]
        if not r.get("bridge_vlan_aware"):
            return True
        spans = [(int(a), int(b or a)) for a, _, b in (w.partition("-") for w in str(r.get("bridge_vids") or "2-4094").split())]
        return tag is None or tag == 1 or any(a <= tag <= b for a, b in spans)

    def wire(self, dev, tags=()):
        """The cards, each with the VLAN numbers, on which a frame that is sent on this device leaves the node. Empty: it does not."""
        r = self.rows.get(dev)
        if r is None or dev not in self.up:
            return frozenset()
        if v := self.vlan(dev):
            raw, tag = v
            if self.rows.get(raw, {}).get("type") == "bridge":
                return self.ports(raw, tag, tags)
            return self.wire(raw, (tag, *tags))
        if r["type"] == "bridge":
            return self.ports(dev, None, tags)
        if r["type"] == "bond":
            return frozenset(x for m in members(r) if self.owner.get(m) == dev for x in self.wire(m, tags))
        return frozenset({(dev, tags)})

    def ports(self, bridge, tag, tags=()):
        """The same for a frame inside a bridge."""
        if bridge not in self.up or not self.allowed(bridge, tag):
            return frozenset()
        out = set()
        for m in members(self.rows[bridge]):
            if self.owner.get(m) == bridge and not (tag is not None and self.stolen(m, tag)) and not (tag is not None and any(
                    self.stolen(x, tag) for x in self.lower(m))):
                out |= self.wire(m, tags if tag is None else (tag, *tags))
        return frozenset(out)

    def lower(self, dev):
        """The slaves of a bond."""
        r = self.rows.get(dev, {})
        return members(r) if r.get("type") == "bond" else []

    def speaks(self, name):
        """Its own address works: it is up, and no bridge or bond has taken it."""
        return name in self.up and name not in self.owner

    def way(self, ip):
        """(interface, its cards) for an address elsewhere: the longest prefix, else the default gateway. None: there is no way."""
        ip = ipaddress.ip_address(ip)
        found = []
        for n, r in self.rows.items():
            if r.get("cidr") and self.speaks(n):
                net = ipaddress.ip_interface(r["cidr"]).network
                found += [(net.prefixlen, n)] if ip in net else []
                found += [(-1, n)] if r.get("gateway") else []
        best = max((b for b, _ in found), default=None)
        names = sorted({n for b, n in found if b == best})
        return (tuple(names), frozenset(x for n in names for x in self.wire(n))) if names else None  # two of the same length: nobody knows which one

    def guest(self, bridge, tag):
        """The cards over which a guest on this bridge leaves the node."""
        return self.ports(bridge, tag)

    def size(self, ip):
        """The MTU on the way."""
        way = self.way(ip)
        names = set(way[0]) if way else set()
        todo = list(names)
        while todo:
            n = todo.pop()
            low = [*members(self.rows.get(n, {})), *([v[0]] if (v := self.vlan(n)) else [])]
            todo += [m for m in low if m not in names]
            names |= set(low)
        return min((int(self.rows[n].get("mtu") or 1500) for n in names if n in self.rows), default=0)


def load(rows, up):
    """`ifreload -a`: what has autostart comes up with all that it stands on; what was up and is still in the file stays up; what is gone is gone, and a card stays up."""
    names = {r["iface"]: r for r in rows}
    out, todo = up & names.keys(), [n for n, r in names.items() if r.get("autostart")]
    while todo:
        n = todo.pop()
        if n not in names:
            continue
        out.add(n)
        r = names[n]
        low = members(r) + ([r.get("vlan-raw-device") or n.rpartition(".")[0]] if r["type"] == "vlan" else [])
        todo += [m for m in low if m not in out]
    return out
