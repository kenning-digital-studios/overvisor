# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: random walks through app/sdnguard.py. Somebody changes zones, VNets and subnets of an invented cluster, now and then past the guard, and applies.
A small model of Linux (sdnwaymodel.py), which shares no code with the guard, reads the file that each node gets and says where its traffic leaves: to the gateway, the other nodes, the storage, Overvisor,
the admins, of the guest that Overvisor runs on, and of every VNet that nobody touched. **No apply that was allowed may change one of these ways, on any node.** The second test takes parts of the guard away
and wants the walk to find that; the third compares with a second, simple guard."""
from __future__ import annotations

import ipaddress
import random

import pytest

from app import sdnguard, sdnmodel

from .net02lab import NODES, card, device, reads, rows_of
from .sdn02lab import Config, apply, file_of, lists, subnet, vnet, world, zone
from .sdnwaymodel import Net, load, rows_with

SEEDS, WALKS, STEPS, WANTED = 6, 12, 10, 240
NEEDED = {"the gateway": "10.20.0.1", "node2": "10.20.0.22", "node3": "10.20.0.23", "corosync": "10.20.10.22", "the storage": "10.20.30.5", "Overvisor": "10.20.8.50", "an admin": "10.20.9.77"}
TAGS = (10, 20, 30, 40, 50, 60, 70)
AWARE = {"bridge_vlan_aware": 1, "bridge_vids": "2-4094"}


def network(r, n):
    """eno1 has management in vmbr0; corosync and the storage are on cards, or on VLANs of a card or of a bridge that SDN may use too."""
    rows = {f"eno{i}": card(f"eno{i}", 1 if i < 7 else 0) for i in range(1, 9)}

    def add(x):
        rows[x["iface"]] = x
    add(device("vmbr0", "bridge", cidr=f"10.20.0.{20 + n}/24", gateway="10.20.0.1", bridge_ports="eno1", **(AWARE if r.random() < 0.5 else {})))
    add(device("vmbr1", "bridge", bridge_ports="eno6", **(AWARE if r.random() < 0.5 else {})))
    for third, name in ((10, "eno3"), (30, "eno4")):
        how = r.choice(("card", name, "vmbr0", "eno1", "eno6", "vmbr1"))
        cidr = f"10.20.{third}.{20 + n}/24"
        if how == "card":
            rows[name] |= {"cidr": cidr, "autostart": 1}
        else:
            add(device(f"{how}.{third}", "vlan", cidr=cidr))
    return list(rows.values())


def cidr(r):
    third = r.choice((0, 8, 9, 10, 30)) if r.random() < 0.25 else r.randrange(40, 60)
    bits = r.choice((24, 24, 25, 22))
    net = ipaddress.ip_network(f"10.20.{third}.0/{bits}", strict=False)
    return str(net), str(net[r.randrange(100, 120)])


def step(r, c: Config) -> tuple | None:
    """(op, kind, id, the new row)"""
    pick = r.random()
    if pick < 0.25 or not c.zones:
        id_, type_ = f"zone{r.randrange(5)}", r.choice(("vlan", "vlan", "qinq", "simple", "simple", "vxlan"))
        if id_ in c.zones:
            old = c.zones[id_]
            if r.random() < 0.3:
                return "delete", "zone", id_, None
            return "change", "zone", id_, {**{k: v for k, v in old.items() if k != "nodes"}, **({"nodes": ",".join(sorted(r.sample(NODES, 2)))} if r.random() < 0.5 else {}),
                                           **({"tag": r.choice(TAGS)} if old["type"] == "qinq" else {})}
        more = {"bridge": r.choice(("vmbr0", "vmbr1"))} if type_ in ("vlan", "qinq") else {}
        more |= {"tag": r.choice(TAGS), **({"vlan-protocol": "802.1ad"} if r.random() < 0.3 else {})} if type_ == "qinq" else {}
        return "create", "zone", id_, zone(id_, type_, nodes=",".join(sorted(r.sample(NODES, r.choice((1, 2))))) if r.random() < 0.3 else None, **more)
    if pick < 0.7:
        id_ = f"net{r.randrange(8)}"
        if id_ in c.vnets:
            old = c.vnets[id_]
            if r.random() < 0.4:
                return "delete", "vnet", id_, None
            return "change", "vnet", id_, {**old, **({"tag": r.choice(TAGS)} if old.get("tag") else {}), **({"alias": "Lab"} if r.random() < 0.5 else {})}
        z = r.choice(list(c.zones.values()))
        return "create", "vnet", id_, vnet(id_, z["zone"], r.choice(TAGS) if z["type"] != "simple" else None)
    if c.subnets and r.random() < 0.4:
        return "delete", "subnet", r.choice(sorted(c.subnets)), None
    simple = [v for v in c.vnets.values() if c.zones[v["zone"]]["type"] == "simple"]
    if not simple:
        return None
    v = r.choice(simple)
    net, gateway = cidr(r)
    new = subnet(v["zone"], v["vnet"], net, gateway, **({"snat": 1} if r.random() < 0.3 else {}))
    return ("change" if new["subnet"] in c.subnets else "create", "subnet", new["subnet"], new) if c.subnets.get(new["subnet"], new)["vnet"] == v["vnet"] else None


def with_step(c: Config, s) -> Config:
    op, kind, id_, new = s
    out = c.copy()
    if op == "delete":
        getattr(out, f"{kind}s").pop(id_)
    else:
        getattr(out, f"{kind}s")[id_] = new
    return out


def side(c: Config):
    z, v, s = lists(c, c)
    return sdnmodel.sides(z, v, s, {"data": []})[1]


def whole(c: Config) -> bool:
    """Proxmox would take it: what is named is there."""
    return all(v["zone"] in c.zones for v in c.vnets.values()) and all(s["vnet"] in c.vnets for s in c.subnets.values())


def ways(rows, up, text, node, guest_tag, vnets):
    k = Net(rows_with(rows, text), up)
    ips = {w: ip for w, ip in NEEDED.items() if w != node}
    out = {w: (k.way(ip), k.size(ip)) for w, ip in ips.items()}
    if node == "node1":
        out["Overvisor's own guest"] = k.guest("vmbr1", guest_tag)
    return out | {v: k.guest(v, None) for v in vnets if v in k.rows}


def walk(seed):
    """(allowed applies, refused ones, [what was lost])"""
    r = random.Random(seed)
    allowed, refused, bad = 0, 0, []
    for _ in range(WALKS):
        rows = {f"node{i}": network(r, i) for i in (1, 2, 3)}
        tag = r.choice((None, 30, 20))
        guests = {"data": [{"vmid": 101, "name": "console01", "node": "node1", "type": "qemu", "status": "running", "template": False,
                            "nets": {"data": {"net0": "virtio=X,bridge=vmbr1" + (f",tag={tag}" if tag else "")}}}]}
        more = {"guests": guests, "corosync": {"data": [{"node": f"node{i}", "name": f"node{i}", "ring0_addr": f"10.20.10.{20 + i}"} for i in (1, 2, 3)]}, "console_guest": 101}
        now = Config()
        up = {n: load(x, {y["iface"] for y in x if y.get("active")}) for n, x in rows.items()}
        for _ in range(STEPS):
            then = now
            for _ in range(r.randrange(1, 4)):
                s = step(r, then)
                if s is None:
                    continue
                new = with_step(then, s)
                if not whole(new):
                    continue
                past = r.random() < 0.35  # somebody else stages it in Proxmox, where nobody asks
                if past or not sdnguard.change(world(now, then, rows=rows, **more), s[0], s[1], s[2], side(new))[0]:
                    then = new
            if then == now:
                continue
            w = world(now, then, rows=rows, **more)
            w.raw = rows
            if apply(w, now, then)[0]:
                refused += 1
                continue
            allowed += 1
            same = {v for v, x in now.vnets.items() if then.vnets.get(v) == x and then.zones[x["zone"]] == now.zones[x["zone"]] and x["zone"] in then.zones}
            for n in NODES:
                old, new = (file_of(c, n, rows[n]) for c in (now, then))
                loaded = load(rows_with(rows[n], new), up[n])
                a, b = ways(rows[n], up[n], old, n, tag, same), ways(rows[n], loaded, new, n, tag, same)
                gone = [k for k in a if a[k] != b.get(k)]
                if gone:
                    bad.append((n, gone, sdnmodel.touched(w.running, w.staged)))
                up[n] = loaded
            now = then
    return allowed, refused, bad


@pytest.mark.parametrize("seed", range(SEEDS))
def test_no_allowed_apply_loses_a_way(seed):
    allowed, refused, bad = walk(seed)
    assert bad == []
    assert allowed >= WANTED // SEEDS and refused >= 4, (allowed, refused)


def none(*_a, **_k):
    return []


WITHOUT = {"tags": [(sdnguard, "tag_taken")], "addresses": [(sdnguard.Judge, "addresses"), (sdnguard.Node, "ways"), (sdnguard.Guard, "carries")]}


@pytest.mark.parametrize("part", WITHOUT)
def test_the_walk_finds_a_guard_that_lacks_a_part(monkeypatch, part):
    for where, name in WITHOUT[part]:
        monkeypatch.setattr(where, name, none)
    if part == "addresses":  # the chips of a VNet are asked in `on_node`
        monkeypatch.setattr(sdnguard.Guard, "stops", lambda *a: False)
        monkeypatch.setattr(sdnguard.Node, "__post_init__", lambda self, was=sdnguard.Node.__post_init__: (was(self), self.guard.more.clear())[0])
    assert any(walk(seed)[2] for seed in range(3))


# ---- the second guard ----

def simple(now: Config, then: Config, new: Config, rows, guests, s) -> str | None:
    """Why it must be refused, straight from the rules, on Proxmox's own rows. It says yes when it does not know."""
    op, kind, id_, row = s
    if op == "delete":
        if kind == "vnet" and any(f"bridge={id_}" in g for g in guests):
            return "a guest is on it"
        return None
    touched = [v for v in new.vnets.values() if (kind, id_) in (("vnet", v["vnet"]), ("zone", v["zone"]))]
    if kind == "vnet" and new.zones[row["zone"]]["type"] in ("qinq", "vxlan") and any(v["vnet"] != id_ and v["zone"] == row["zone"] and v["tag"] == row["tag"] for c in (now, then) for v in c.vnets.values()):
        return "the number is another VNet's in this zone"
    for n in NODES:
        def here(c, z):
            return n in (z.get("nodes") or n).split(",")
        names = {x["iface"]: x for x in rows[n]}
        z = new.zones[id_] if kind == "zone" else new.zones[new.vnets[id_ if kind == "vnet" else row["vnet"]]["zone"]]
        if not here(new, z):
            continue
        if z["type"] in ("vlan", "qinq") and kind != "subnet":
            bridge = names.get(z["bridge"])
            if bridge is None:
                return "no bridge"
            if z["type"] == "qinq" and z.get("vlan-protocol") and bridge.get("bridge_vlan_aware"):
                return "the protocol of the bridge"
            numbers = [z["tag"]] if z["type"] == "qinq" and kind == "zone" else [v["tag"] for v in touched] if z["type"] == "vlan" else []
            for t in numbers:
                if any(f"{x}.{t}" in names for x in (z["bridge"], *bridge["bridge_ports"].split())):
                    return "the number is an interface"
                for c in (now, then, new):
                    for v in c.vnets.values():
                        y = c.zones[v["zone"]]
                        if y["type"] == "vlan" and y["bridge"] == z["bridge"] and v["tag"] == t and v["vnet"] not in [x["vnet"] for x in touched] and here(c, y):
                            return "the number is another VNet's"
        if kind == "subnet" and z["type"] == "simple" and row.get("gateway"):
            net = ipaddress.ip_network(row["cidr"])
            for x in names.values():
                if x.get("cidr") and ipaddress.ip_interface(x["cidr"]).network.overlaps(net):
                    return "a subnet of the node"
            if any(ipaddress.ip_address(ip) in net for ip in NEEDED.values()):
                return "an address that is needed"
            for o in then.subnets.values():
                y = then.zones[then.vnets[o["vnet"]]["zone"]]
                if o["subnet"] != id_ and y["type"] == "simple" and here(then, y) and ipaddress.ip_network(o["cidr"]).overlaps(net):
                    return "a subnet of SDN"
    return None


@pytest.mark.parametrize("seed", range(4))
def test_what_the_simple_guard_refuses_the_real_one_refuses(seed):
    r = random.Random(1000 + seed)
    passed = no = 0
    for _ in range(25):
        rows = {f"node{i}": network(r, i) for i in (1, 2, 3)}
        now = Config()
        for _ in range(12):
            s = step(r, now)
            if s and whole(new := with_step(now, s)):
                now = new
        then = now
        for _ in range(3):
            s = step(r, then)
            if s and whole(new := with_step(then, s)):
                then = new
        on = r.choice([*now.vnets, "vmbr1"])
        net = f"virtio=X,bridge={on}"
        guests = {"data": [*reads()["guests"]["data"], {"vmid": 102, "name": "lab102", "node": "node2", "type": "qemu", "status": "running", "template": False, "nets": {"data": {"net0": net}}}]}
        w = world(now, then, rows=rows, guests=guests)
        for _ in range(12):
            s = step(r, then)
            if s is None or not whole(new := with_step(then, s)):
                continue
            real, why = sdnguard.change(w, s[0], s[1], s[2], side(new))[0], simple(now, then, new, rows, [net], s)
            assert real or why is None, (why, s)
            passed, no = passed + (not real), no + (why is not None)
    assert passed >= 30 and no >= 30, (passed, no)


def test_the_model_itself():
    rows = [card("eno1", 1), device("vmbr0", "bridge", cidr="10.20.0.21/24", gateway="10.20.0.1", bridge_ports="eno1"), device("eno1.30", "vlan", cidr="10.20.30.21/24")]
    c = Config([zone("office", bridge="vmbr0"), zone("lab", "simple")], [vnet("staff", "office", 20), vnet("apps", "lab")], [subnet("lab", "apps", "10.20.9.0/24", "10.20.9.1")])

    def look(conf):
        got = rows_with(rows, file_of(conf, "node1", rows))
        return Net(got, load(got, {"eno1"}))
    k = look(c)
    assert k.guest("staff", None) == {("eno1", (20,))} and k.way("10.20.30.5") == (("eno1.30",), {("eno1", (30,))}) and k.way("10.20.9.77")[0] == ("apps",)
    c.vnets["staff"]["tag"] = 30
    assert look(c).way("10.20.30.5") == (("vmbr0",), {("eno1", ())})  # the VNet took the card's VLAN, and its address with it
    assert rows_of(1)
