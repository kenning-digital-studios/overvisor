# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: what Linux does with a node's network once /etc/network/interfaces.d/sdn is loaded too, for the random walk of test_sdn02_walk.py. It stands on netwaymodel.Kernel, shares no code with
app/ and knows nothing of the guard. It reads the text of the file, so a mistake of app/sdnmodel.py about it cannot hide here."""
from __future__ import annotations

import re

from .netwaymodel import Kernel, load, members


def rows_with(rows: list[dict], text: str) -> list[dict]:
    """The node's interfaces, and those of the file. A paragraph for an interface that the node has already adds to it; a port "eno4.20" that nobody has comes into being."""
    out = {r["iface"]: dict(r) for r in rows}
    for part in text.split("\nauto ")[1:]:
        lines = [x.strip() for x in part.strip().split("\n")]
        name, r = lines[0], {"type": "eth"}
        for x in lines[2:]:
            key, _, v = x.partition(" ")
            key, v = key.replace("-", "_"), v.strip()
            if key == "bridge_ports":
                r |= {"type": "bridge", "bridge_ports": "" if v == "none" else v}
            elif key == "bridge_vlan_aware":
                r["bridge_vlan_aware"] = 1
            elif key == "address" and "cidr" not in r:
                r["cidr"] = v
            elif key == "vlan_raw_device":
                r |= {"type": "vlan", "vlan-raw-device": v}
            elif key == "vlan_id":
                r["vlan-id"] = v
            elif key == "veth_peer_name":
                r["peer"] = v
            elif key == "bridge_vlan_protocol":
                r["protocol"] = v
            elif key == "mtu":
                r["mtu"] = v
        if name in out:
            out[name] |= {k: v for k, v in r.items() if k != "type"}
        else:
            out[name] = {"iface": name, "autostart": 1, **r}
    for r in list(out.values()):
        for m in members(r):
            if m not in out and (got := re.fullmatch(r"(.+)\.(\d+)", m)) and got[1] in out:
                out[m] = {"iface": m, "type": "vlan", "autostart": 1, "vlan-raw-device": got[1], "vlan-id": got[2]}
    return list(out.values())


class Net(Kernel):
    def wire(self, dev, tags=()):
        """Through a veth pair into the bridge at its other end."""
        r = self.rows.get(dev)
        if r is not None and r.get("peer"):
            to = self.owner.get(r["peer"])
            return frozenset(x for m in members(self.rows[to]) if m != r["peer"] and self.owner.get(m) == to for x in self.wire(m, tags)) if to and not self.rows[to].get("bridge_vlan_aware") else frozenset()
        return super().wire(dev, tags)

    def ports(self, bridge, tag, tags=()):
        """A bridge with another VLAN protocol sends each of its VLANs with that one."""
        got = super().ports(bridge, tag, tags)
        p = self.rows.get(bridge, {}).get("protocol")
        return frozenset((card, (p, *t)) for card, t in got) if p and tag is not None else got


__all__ = ["Net", "load", "rows_with"]
