# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2: random walks through app/netguard.py. On random networks, with interfaces that
wait in the file, somebody changes, applies, changes again. A small model of Linux that shares no code with the guard (netwaymodel.py) says over which interface and which cards the
traffic to the storage, the other nodes, the gateway, Overvisor and the admins leaves, and the one of the guest that Overvisor runs on. **No apply that was allowed may change one of these
ways.** The seeds are fixed. The second test takes parts of the guard away, and wants the walk to find that: else it would say nothing."""
import ipaddress
import random

import pytest

from app import netdiff, netguard, netstate

from .net02lab import card, changes, device, reads, rows_of, values
from .netwaymodel import Kernel, load, members
from .test_net02_guard_model import finish, spelled

SEEDS, WALKS, STEPS = 8, 30, 12  # per seed: walks on a new network, and applies that are tried in each
WANTED = 1000  # applies that were allowed, over all seeds
OVERVISOR, ADMIN = "10.20.8.50", "10.20.9.77"
GUARDS = (ipaddress.ip_network("10.20.8.50/32"), ipaddress.ip_network("10.20.9.0/24"))
NEEDED = {"the gateway": "10.20.0.1", "node2": "10.20.0.22", "node3": "10.20.0.23", "node2, corosync": "10.20.10.22", "the storage": "10.20.30.5", "Overvisor": OVERVISOR, "an admin": ADMIN}
TAG = 30  # of Overvisor's own guest
NETS = (0, 8, 9, 10, 30, 40, 41, 50, 51, 60)  # the third part of an address: the first ones are those that matter


OTHERS = {f"node{i}": netstate.understand({"data": rows_of(i), "changes": None}) for i in (2, 3)}


def look(running, staged, text, more):
    nodes = {**OTHERS, "node1": netstate.understand({"data": staged, "changes": text})}
    return netguard.Facts(node="node1", reads=reads(**more), nodes=nodes, rows=[netdiff.plain(x) for x in staged], endpoints=("https://10.20.0.21:8006",), guards=GUARDS, console_guest=101)


def address(r, bad=0.25):
    third = r.choice(NETS[:5]) if r.random() < bad else r.choice(NETS[5:])
    return {"cidr": f"10.20.{third}.{r.randrange(100, 250)}/{r.choice((24, 24, 25, 28))}"}


def network(r):
    """eno1 (or a bond of eno1 and eno2) carries management in vmbr0; corosync and the storage are on cards, on VLANs of a card, or on VLANs of vmbr0. vmbr1 is for guests."""
    rows = {f"eno{i}": card(f"eno{i}", 0) for i in range(1, 10)}

    def add(row):
        rows[row["iface"]] = finish({k: v for k, v in row.items() if v is not None})
    base = "eno1"
    if r.random() < 0.4:
        add(device("bond0", "bond", slaves="eno1 eno2"))
        base = "bond0"
    aware = {"bridge_vlan_aware": 1, "bridge_vids": "2-4094"}
    add(device("vmbr0", "bridge", cidr="10.20.0.21/24", gateway="10.20.0.1", bridge_ports=base, **(aware if r.random() < 0.6 else {})))
    for third, name in ((10, "eno3"), (30, "eno4")):
        how = r.choice(("card", "vlan", "above", "beside"))
        cidr = f"10.20.{third}.21/24"
        if how == "card":
            rows[name] = finish({**rows[name], "cidr": cidr, "autostart": 1})
        else:
            add(device(f"{ {'vlan': name, 'above': 'vmbr0', 'beside': base}[how]}.{third}", "vlan", cidr=cidr))
    if r.random() < 0.4:  # an address in the network of the admins
        add(device("eno5.9", "vlan", cidr="10.20.9.21/24"))
    add(device("vmbr1", "bridge", bridge_ports="eno6", **(aware if r.random() < 0.6 else {})))
    if r.random() < 0.4:
        add(device("eno7.40", "vlan", cidr="10.20.40.21/24"))
    if r.random() < 0.3:
        add(device("vmbr2", "bridge", bridge_ports="eno8"))
    return list(rows.values())


def wait(r, rows):
    """Something that somebody wrote into the file and never loaded, some of it harmless."""
    there = {x["iface"] for x in rows}
    kind = r.choice(("address", "address", "number", "gateway", "bridge", "harmless", "harmless"))
    raw = r.choice([n for n in ("eno5", "eno7", "eno8", "eno9") if n in there])
    if kind == "address":
        new = device(f"{raw}.77", "vlan", **address(r, 0.5))
    elif kind == "number":  # on a card that is in use, with the number of something that is needed, or not
        new = device(f"{r.choice(('eno1', 'eno3', 'eno4', 'eno6', 'eno6'))}.{r.choice((TAG, TAG, 10, 78))}", "vlan")
    elif kind == "gateway":
        new = device(f"{raw}.79", "vlan", cidr="10.20.77.9/24", gateway="10.20.77.1")
    elif kind == "bridge":
        new = device("vmbr9", "bridge", bridge_ports=r.choice(("eno3", "eno4", "eno6", "eno9")))
    else:
        new = device(f"{raw}.80", "vlan", **r.choice(({}, {"cidr": "10.20.61.21/24"})))
    return [] if new["iface"] in there else [finish({k: v for k, v in new.items() if v is not None})]


def request(r, rows):
    """(op, name, kind, values that differ): mostly on what is free."""
    names = {x["iface"]: x for x in rows}
    cards = ["eno5", "eno7", "eno8", "eno9"] if r.random() < 0.8 else [f"eno{i}" for i in range(1, 10)]
    tops = [n for n, x in names.items() if x["type"] in ("bond", "bridge")]
    if r.random() < 0.55:
        kind = r.choice(("vlan", "vlan", "bridge", "bond"))
        more = address(r, 0.15) if r.random() < 0.35 else {}
        if kind == "vlan":
            raw = r.choice([*cards, *tops, "eno6"])
            tag = r.choice((TAG, 10, *range(100, 130)))
            return "create", f"{raw}.{tag}", kind, {"raw_device": raw, "id": tag, **more}
        if kind == "bond":
            return "create", f"bond{r.randrange(5, 8)}", kind, {"slaves": sorted(r.sample(cards, r.randrange(1, 3))), **more}
        ports = r.sample([*cards, *(n for n, x in names.items() if x["type"] in ("bond", "vlan"))], r.randrange(0, 2))
        return "create", f"vmbr{r.randrange(3, 8)}", kind, {"ports": ports, "vlan_aware": r.random() < 0.5, **more}
    free = [n for n in names if n not in ("vmbr0", "eno1", "eno2", "bond0")]
    name = r.choice(free if r.random() < 0.9 else list(names))
    kind = names[name]["type"]
    if kind != "eth" and r.random() < 0.55:
        return "delete", name, kind, {}
    what = r.choice(("mtu", "comment", "autostart", "address", "ports"))
    if what == "address" and kind != "eth":
        return "change", name, kind, address(r, 0.15) if r.random() < 0.7 else {"cidr": None}
    if what == "ports" and kind == "bridge":
        return "change", name, kind, {"ports": r.sample(cards, r.randrange(0, 3))}
    return "change", name, kind, {"autostart": r.random() < 0.7} if what == "autostart" else {"mtu": r.choice((None, 1400, 9000))} if what == "mtu" else {"comment": r.choice((None, "lab"))}


def seen(rows, up, r):
    """The rows as Proxmox's web API gives them. `active` is what it saw at some time: a card that is up may be said to be down."""
    old = {x["iface"] for x in rows if x["type"] == "eth" and r.random() < 0.15}
    return [{**{k: v for k, v in x.items() if k != "active"}, "priority": i, **({"active": 1} if x["iface"] in up and x["iface"] not in old else {})} for i, x in enumerate(rows, 3)]


def ways(rows, up, tag):
    k = Kernel(rows, up)
    out = {what: (k.way(ip), k.size(ip)) for what, ip in NEEDED.items()}
    return {**out, "Overvisor's own guest": k.guest("vmbr1", tag)}


def lost(before, after):
    return [w for w in before if before[w] != after[w]]


def walk(seed):
    """(allowed applies, refused applies, [what was lost])"""
    r = random.Random(seed)
    allowed, refused, bad = 0, 0, []
    for _ in range(WALKS):
        running = network(r)
        up = load(running, set())
        up |= {f"eno{i}" for i in range(5, 10) if r.random() < 0.3}  # cards that are up, and nobody says what for
        if r.random() < 0.5:
            running = running + wait(r, running)
        tag = r.choice((None, TAG))
        guests = {"data": [{"vmid": 101, "name": "console01", "node": "node1", "type": "qemu", "status": "running", "template": False,
                            "nets": {"data": {"net0": "virtio=X,bridge=vmbr1" + (f",tag={tag}" if tag else "")}}}]}
        more = {"guests": guests, "corosync": {"data": [{"node": f"node{i}", "name": f"node{i}", "ring0_addr": f"10.20.10.{20 + i}"} for i in (1, 2, 3)]}}
        for _ in range(STEPS):
            shown = seen(running, up, r)
            staged = shown
            for _ in range(r.randrange(1, 4)):
                op, name, kind, new = request(r, staged)
                f = look(shown, staged, changes(shown, staged), more)
                old = next((x for x in f.rows if x["iface"] == name), None)
                if (op == "create") is not (old is None) or old is not None and name in f.read.locked:
                    continue
                v = None if op == "delete" else (values(kind) if old is None else netguard.values_of(old)) | new
                after = netguard.after_rows(f.rows, op, name, kind, v)
                if r.random() < 0.12 or not netguard.change(f, op, name, netstate.view(after))[0]:  # sometimes somebody else stages it in Proxmox, where nobody asks
                    staged = [{**spelled(x), "priority": i} for i, x in enumerate(after, 3)]
            text = changes(shown, staged)
            if text is None:
                continue
            f = look(shown, staged, text, more)
            if netguard.staged(f, text)[0]:
                refused += 1
                continue
            allowed += 1
            then = load(staged, up)
            gone = lost(ways(running, up, tag), ways(staged, then, tag))
            if gone:
                bad.append((gone, sorted(netguard.touched(f.read)), sorted(then - up)))
            running, up = [{k: v for k, v in x.items() if k not in ("active", "priority")} for x in staged], then
    return allowed, refused, bad


@pytest.mark.parametrize("seed", range(SEEDS))
def test_no_allowed_apply_loses_a_way(seed):
    allowed, refused, bad = walk(seed)
    assert bad == []
    assert allowed >= WANTED // SEEDS and refused >= 20, (allowed, refused)


WITHOUT = {"what only comes up": {"rising": []}, "what an interface carries": {"carries": []}, "the guest of Overvisor": {"console": [], "takes": []},
           "the ways of the node itself": {"addresses": [], "peers": [], "reached": []}}  # a new address is asked twice: when it is new, and for what is in its subnet


@pytest.mark.parametrize("part", WITHOUT)
def test_the_walk_finds_a_guard_that_lacks_a_part(monkeypatch, part):
    for name, nothing in WITHOUT[part].items():
        monkeypatch.setattr(netguard.Guard, name, lambda *a, nothing=nothing: list(nothing))  # a new one each time: the guard adds to it
    assert any(walk(seed)[2] for seed in range(4))


def test_the_model_itself():
    rows = [card("eno1", 1), card("eno2", 1), device("vmbr0", "bridge", cidr="10.20.0.21/24", gateway="10.20.0.1", bridge_ports="eno1", bridge_vlan_aware=1, bridge_vids="2-50"),
            device("vmbr0.30", "vlan", cidr="10.20.30.21/24"), device("eno1.30", "vlan", active=0, autostart=0)]
    up = load(rows, set())
    assert up == {"eno1", "vmbr0", "vmbr0.30"} and load(rows, {"eno2", "gone"}) == up | {"eno2"}
    k = Kernel(rows, up)
    assert k.way("10.20.30.5") == (("vmbr0.30",), {("eno1", (30,))}) and k.way("10.20.9.9") == (("vmbr0",), {("eno1", ())})
    assert k.guest("vmbr0", 20) == {("eno1", (20,))} and k.guest("vmbr0", 60) == set()
    taken = Kernel(rows, up | {"eno1.30"})
    assert taken.way("10.20.30.5") == (("vmbr0.30",), frozenset()) and taken.guest("vmbr0", 30) == set() and taken.guest("vmbr0", 20)
    assert Kernel(rows, up - {"vmbr0"}).way("10.20.0.22") is None
    assert members(rows[2]) == ["eno1"] and netdiff.plain(rows[3])["vlan_id"] == "30"
