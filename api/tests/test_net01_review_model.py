# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 1, independent review: a second model of what an interface carries, written from the work order before app/netcarry.py was read.

It works on Proxmox's own rows and knows nothing of the code's chips but `what` and `how`. The rule that matters: for each interface and each use that this model
finds, the answer has a chip with that `what`, or a chip "unknown". (The other way round, a chip too many, is only counted: it costs a refusal, not a node.)
"""
import collections
import ipaddress
import random
import re

import pytest

from app.netstate import answer

NODE, OTHER = "node1", "node2"
CARRIED = ("management", "corosync", "storage", "migration", "backup", "guests", "sdn")


def ip(v):
    try:
        return ipaddress.ip_address(str(v).strip("[]"))
    except ValueError:
        return None


def hosts(storage):
    """The addresses or names that a storage is reached by."""
    out = []
    for key in ("server", "server2", "portal", "monhost"):
        for w in re.split(r"[\s,;]+", str(storage.get(key) or "")):
            if not w:
                continue
            m = re.fullmatch(r"\[([^\]]+)\](?::\d+)?", w)
            out.append(m[1] if m else w if ip(w) else w.rsplit(":", 1)[0] if re.search(r":\d+$", w) else w)
    return out


class Model:
    def __init__(self, rows, reads, endpoints=()):
        self.rows = {r["iface"]: r for r in rows}
        self.alt = {a: r["iface"] for r in rows for a in r.get("altnames", [])}
        self.reads, self.endpoints = reads, endpoints
        self.uses = collections.defaultdict(set)  # interface → what

    def real(self, name):
        return name if name in self.rows else self.alt.get(name)

    def nets(self, name):
        r = self.rows[name]
        return [ipaddress.ip_interface(r[k]) for k in ("cidr", "cidr6") if r.get(k)]

    def lower(self, name):
        """What the traffic of `name` goes out by."""
        r = self.rows.get(name)
        if r is None:  # a port that is not listed: `eno1.7` is still a VLAN of eno1
            return [name.rsplit(".", 1)[0]] if "." in name else []
        out = []
        for key in ("bridge_ports", "slaves", "ovs_ports", "ovs_bonds"):
            out += [m for m in str(r.get(key) or "").split() if self.rows.get(m, {}).get("type") != "OVSIntPort"]  # an end of the bridge, not a way out
        if r.get("vlan-raw-device"):
            out.append(r["vlan-raw-device"])
        elif r["type"] == "vlan" and "." in name:
            out.append(name.rsplit(".", 1)[0])
        if r["type"] == "alias":
            out.append(name.split(":")[0])
        if r.get("ovs_bridge") and r["type"] == "OVSIntPort":
            out.append(r["ovs_bridge"])
        if r["type"] == "vnet":
            for z in self.zones_of(name):
                if z.get("bridge"):
                    out.append(z["bridge"])
        return out

    def zones_of(self, vnet):
        z = {v["zone"] for v in self.reads["vnets"]["data"] if v["vnet"] == vnet}
        return [x for x in self.reads["zones"]["data"] if x["zone"] in z]

    def use(self, name, what):
        todo, seen = [name], set()
        while todo:
            n = todo.pop()
            if n in seen:
                continue
            seen.add(n)
            real = self.real(n)
            if real:
                self.uses[real].add(what)
                seen.add(real)
            todo += self.lower(real or n)

    def owners(self, address):
        return [n for n in self.rows if any(i.ip == address for i in self.nets(n))]

    def route(self, address):
        best, where = -1, []
        for n in self.rows:
            for i in self.nets(n):
                if i.version == address.version and address in i.network and i.network.prefixlen >= best:
                    where = [n] if i.network.prefixlen > best else [*where, n]
                    best = i.network.prefixlen
        if where:
            return where
        return [n for n, r in self.rows.items() if r.get("gateway6" if address.version == 6 else "gateway")]

    def run(self):
        for n, r in self.rows.items():
            if r.get("gateway") or r.get("gateway6"):
                self.use(n, "management")
        mine = next(r for r in self.reads["status"]["data"] if r.get("name") == NODE)
        for a in (mine["ip"], *self.endpoints):
            for n in self.owners(ip(a)):
                self.use(n, "management")
        for row in self.reads["corosync"]["data"]:
            if row["node"] != NODE:
                continue
            for k, v in row.items():
                if re.fullmatch(r"ring\d_addr", k) and ip(v):
                    for n in self.owners(ip(v)):
                        self.use(n, "corosync")
        for s in self.reads["storage"]["data"]:
            if s.get("disable") or s.get("nodes") and NODE not in s["nodes"].split(","):
                continue
            for h in hosts(s):
                if ip(h) and not self.owners(ip(h)):  # served by the node itself: known
                    for n in self.route(ip(h)):
                        self.use(n, "backup" if s["type"] == "pbs" else "storage")
        net = (self.reads["options"]["data"].get("migration") or {}).get("network")
        for n in self.rows:
            if any(i in ipaddress.ip_network(net, strict=False) for i in (x.ip for x in self.nets(n))) if net else ip(mine["ip"]) in [x.ip for x in self.nets(n)]:
                self.use(n, "migration")
        for g in self.reads["guests"]["data"]:
            if g["node"] == NODE:
                for v in g["nets"]["data"].values():
                    m = re.search(r"(?:^|,)bridge=([^,]+)", v)
                    if m:
                        self.use(m[1], "guests")
        for z in self.reads["zones"]["data"]:
            if z.get("nodes") and NODE not in z["nodes"].split(","):
                continue
            if z.get("bridge"):
                self.use(z["bridge"], "sdn")
            for p in str(z.get("peers") or "").split(","):
                if ip(p) and not self.owners(ip(p)):
                    for n in self.route(ip(p)):
                        self.use(n, "sdn")
        for n, r in self.rows.items():
            if r["type"] in ("vnet", "fabric"):
                self.use(n, "sdn")
        return self.uses


# ---- random nodes ----

def network(rng):
    """(rows as Proxmox gives them, reads, endpoints)"""
    rows, free = [], []

    def add(name, type_, **over):
        row = {"iface": name, "type": type_, "active": 1, "autostart": 1, "method": "manual", "method6": "manual", "families": ["inet"], "exists": None, **over}
        rows.append(row)
        return name

    for i in range(rng.randint(1, 5)):
        alt = {"altnames": [f"enxbc24110000{i:02x}"]} if rng.random() < .5 else {}
        free.append(add(f"ens{i}", "eth", exists=1, **alt))
    called = lambda n: next((r["altnames"][0] for r in rows if r["iface"] == n and r.get("altnames") and rng.random() < .3), n)

    def take(k):
        got = rng.sample(free, min(k, len(free)))
        for g in got:
            free.remove(g)
        return got

    ovs = rng.random() < .3
    for i in range(rng.randint(0, 2)):
        slaves = " ".join(called(s) for s in take(2))
        if ovs and rng.random() < .5:
            free.append(add(f"bond{i}", "OVSBond", ovs_bonds=slaves, ovs_bridge="vmbr0", bond_mode="balance-slb"))
        else:
            free.append(add(f"bond{i}", "bond", slaves=slaves, bond_mode="802.3ad"))
    base = list(free)

    def vlan(over):
        tag = rng.randint(2, 60)
        if rng.random() < .3:
            name = f"vlan{tag}"
            extra = {"vlan-raw-device": over, "vlan-id": str(tag)}
        else:
            name = f"{over}.{tag}"
            extra = {"vlan-raw-device": over, "vlan-id": str(tag)} if rng.random() < .7 else {}
        if any(r["iface"] == name for r in rows):
            return None
        return add(name, "vlan", **extra)

    for _ in range(rng.randint(0, 3)):
        v = vlan(rng.choice(base)) if base else None
        if v and rng.random() < .5:
            free.append(v)
            if rng.random() < .3:
                w = vlan(v)  # a VLAN in a VLAN
                if w:
                    free.append(w)
    bridges = []
    for i in range(rng.randint(0, 3)):
        ports = [called(p) for p in take(rng.randint(0, 2))]
        if base and rng.random() < .15:
            ports.append(f"{rng.choice(base)}.{rng.randint(70, 90)}")  # a port that no paragraph describes
        if ovs:
            inner = add(f"in{i}", "OVSIntPort", ovs_bridge=f"vmbr{i}", ovs_tag="9") if rng.random() < .6 else None
            listed = ports + ([inner] if inner and rng.random() < .7 else [])
            bridges.append(add(f"vmbr{i}", "OVSBridge", ovs_ports=" ".join(listed)))
        else:
            aware = {"bridge_vlan_aware": 1, "bridge_vids": "2-4094"} if rng.random() < .5 else {}
            bridges.append(add(f"vmbr{i}", "bridge", bridge_ports=" ".join(ports), **aware))
            if rng.random() < .4:
                vlan(f"vmbr{i}")
    for r in list(rows):
        if rng.random() < .15 and ":" not in r["iface"]:
            add(f"{r['iface']}:{rng.randint(0, 2)}", "alias")
    zones, vnets = [], []
    for i in range(rng.randint(0, 2)):
        kind = rng.choice(["vlan", "qinq", "simple", "vxlan", "evpn"])
        z = {"zone": f"z{i}", "type": kind}
        if kind in ("vlan", "qinq"):
            z["bridge"] = rng.choice(bridges) if bridges else "vmbr7"
        if kind == "vxlan":
            z["peers"] = f"10.{rng.randint(1, 3)}.{rng.randint(0, 3)}.200,10.{rng.randint(1, 3)}.0.201"
        if rng.random() < .3:
            z["nodes"] = rng.choice([NODE, OTHER, f"{OTHER},{NODE}"])
        zones.append(z)
        for j in range(rng.randint(0, 2)):
            name = f"vn{i}{j}"
            vnets.append({"vnet": name, "zone": z["zone"], "type": "vnet", "tag": 10 + j})
            if NODE in z.get("nodes", NODE):
                add(name, "vnet")

    def address():
        a = f"10.{rng.randint(1, 3)}.{rng.randint(0, 3)}.{rng.randint(1, 99)}"
        return a, rng.choice(["8", "16", "24", "24", "24", "30"])
    owned = []
    for r in rng.sample(rows, rng.randint(0, len(rows))):
        if rng.random() < .8:
            a, bits = address()
            r.update(address=a, netmask=bits, cidr=f"{a}/{bits}", method="static")
            owned.append(a)
        if rng.random() < .3:
            a6 = f"fd00:{rng.randint(1, 3)}::{rng.randint(1, 99):x}"
            r.update(address6=a6, netmask6="64", cidr6=f"{a6}/64", method6="static", families=["inet", "inet6"])
            owned.append(a6)
    for r in rng.sample(rows, min(len(rows), rng.choice([0, 1, 1, 1, 2]))):
        r["gateway"] = "10.1.0.254"
        if rng.random() < .3:
            r["gateway6"] = "fd00:1::fe"
    for r in rows:
        if rng.random() < .1:
            r.pop("active")

    def host():
        return rng.choice([f"10.{rng.randint(1, 4)}.{rng.randint(0, 3)}.{rng.randint(100, 250)}", f"fd00:{rng.randint(1, 4)}::{rng.randint(100, 250):x}"])
    storage = []
    for i in range(rng.randint(0, 5)):
        h, t = host(), rng.choice(["nfs", "cifs", "pbs", "iscsi", "rbd", "cephfs", "esxi", "dir"])
        s = {"storage": f"s{i}", "type": t}
        port = f"[{h}]:3260" if ":" in h else f"{h}:3260"
        if t == "iscsi":
            s["portal"] = rng.choice([h, port])
        elif t in ("rbd", "cephfs"):
            s["monhost"] = rng.choice([" ", ",", ";", ", "]).join([h, host(), port])
        elif t != "dir":
            s["server"] = h if rng.random() < .85 else "files.acme.example"
        if rng.random() < .15:
            s["disable"] = 1
        if rng.random() < .3:
            s["nodes"] = rng.choice([NODE, OTHER, f"{OTHER},{NODE}"])
        storage.append(s)
    any_own = lambda: rng.choice(owned) if owned and rng.random() < .85 else rng.choice(["10.9.9.9", "node1.acme.example"])
    own_ip = rng.choice(owned) if owned and rng.random() < .9 else "10.9.9.8"
    ring = {f"ring{i}_addr": any_own() for i in range(rng.randint(1, 3))}
    options = {}
    if rng.random() < .6:
        options["migration"] = {"type": "secure", "network": rng.choice(["10.1.0.0/16", "10.2.0.0/24", "10.2.1.0/24", "fd00:2::/64", "10.0.0.0/8"])}
    guests = []
    for i in range(rng.randint(0, 5)):
        nets = {}
        for j in range(rng.randint(0, 2)):
            on = rng.choice([*bridges, *(v["vnet"] for v in vnets), "vmbr8"])
            tag = f",tag={rng.randint(2, 50)}" if rng.random() < .5 else ""
            nets[f"net{j}"] = f"virtio=BC:24:11:00:00:0{j},bridge={on}{tag}"
        guests.append({"vmid": 100 + i, "name": None, "node": rng.choice([NODE, NODE, OTHER]), "type": "qemu", "status": rng.choice(["running", "stopped"]),
                       "template": False, "online": True, "nets": {"data": nets}})
    rng.shuffle(rows)
    reads = {"status": [{"type": "node", "name": NODE, "ip": own_ip, "online": 1}, {"type": "node", "name": OTHER, "ip": "10.8.8.8", "online": 1}],
             "resources": [], "corosync": [{"node": NODE, "name": NODE, **ring}], "options": options, "storage": storage, "zones": zones, "vnets": vnets,
             "guests": guests}
    ends = rng.sample(owned, min(len(owned), rng.randint(0, 2)))
    return rows, {k: {"data": v} for k, v in reads.items()}, ends


def said(rows, reads, ends, changes=None):
    out = answer(reads, {NODE: {"data": rows, "changes": changes}}, [f"https://{'[' + e + ']' if ':' in e else e}:8006" for e in ends])
    row = next(n for n in out["nodes"] if n["node"] == NODE)
    assert row["state"] == "ok"
    return {i["iface"]: i for i in row["interfaces"]}


def missing(rows, reads, ends):
    """[(interface, what)] that this model finds and the answer has neither as a chip nor as an unknown."""
    got, want, out = said(rows, reads, ends), Model(rows, reads, ends).run(), []
    for n, whats in want.items():
        have = {c["what"] for c in got[n]["carries"]}
        out += [(n, w) for w in sorted(whats) if w not in have and "unknown" not in have]
    return out


@pytest.mark.parametrize("block", range(10))
def test_nothing_that_the_second_model_finds_is_left_out(block):
    for seed in range(block * 1000, block * 1000 + 300):
        assert missing(*network(random.Random(seed))) == [], seed
