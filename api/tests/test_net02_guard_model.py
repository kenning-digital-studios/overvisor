# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2: a second, simple guard, written from the rules alone, on Proxmox's own rows. It knows nothing of app/netguard.py or app/netcarry.py. Random
networks, random staged changes, random requests: **what this guard refuses, the real one refuses too.** The other way round is only counted: the real one also refuses what it cannot
tell. It knows the lines that nobody reads, the networks of Overvisor and its admins, and the guest that Overvisor runs on. And to be sure that the comparison says something, a share of the requests must pass."""
import ipaddress
import random

import pytest

from app import netdiff, netguard, netstate

from .net02lab import card, changes, device, facts, reads, values

IP = ipaddress.ip_interface


class Simple:
    """One state of the node, as a graph: a → what a stands on."""

    def __init__(self, rows, storage, own, admins=()):
        self.rows = {r["iface"]: r for r in rows}
        self.on = {n: [m for m in (str(r.get("bridge_ports") or "") + " " + str(r.get("slaves") or "")).split()] + ([n.rsplit(".", 1)[0]] if "." in n else []) for n, r in self.rows.items()}
        self.holy = set()
        for n, r in self.rows.items():
            if r.get("gateway") or r.get("cidr") and str(IP(r["cidr"]).ip) == own or r.get("options"):
                self.holy.add(n)
            if r.get("cidr") and any(IP(r["cidr"]).network.overlaps(a) for a in admins):
                self.holy.add(n)
        for s in storage:
            ways = [(IP(r["cidr"]).network.prefixlen, n) for n, r in self.rows.items() if r.get("cidr") and ipaddress.ip_address(s) in IP(r["cidr"]).network]
            top = max((b for b, _ in ways), default=None)
            self.holy |= {n for b, n in ways if b == top} if ways else {n for n, r in self.rows.items() if r.get("gateway")}

    def stack(self, name):
        """What it stands on, and what stands on it."""
        out, todo = {name} | self.climb(name), [name]
        while todo:
            for d in self.on.get(todo.pop(), []):
                if d not in out:
                    out.add(d)
                    todo.append(d)
        return out

    def connected(self, name):
        def go(step):
            out, todo = set(), [name]
            while todo:
                for m in step(todo.pop()):
                    if m not in out:
                        out.add(m)
                        todo.append(m)
            return out
        down, up = go(lambda n: self.on.get(n, [])), go(lambda n: [u for u, d in self.on.items() if n in d])
        # what stands on something below it is felt there too
        return {name} | down | up | {u for d in down for u in Simple.climb(self, d)}

    def climb(self, name):
        out, todo = set(), [name]
        while todo:
            n = todo.pop()
            for u, d in self.on.items():
                if n in d and u not in out:
                    out.add(u)
                    todo.append(u)
        return out


def refuses(states, op, name, kind, guests, needed, others, admins, console):
    """The codes that must be there. states: running, staged, after."""
    out = set()
    if any(s.connected(name) & s.holy for s in states):
        out.add("carries")
    if any(console in s.stack(name) for s in states):
        out.add("console_guest")
    after = states[-1]
    if op == "delete":
        if any(name in d for s in states for d in s.on.values()) or name in guests:
            out.add("in_use")
        return out
    r = after.rows[name]
    if r.get("cidr") and not all(s.rows.get(name, {}).get("cidr") == r["cidr"] for s in states[:2]):
        me = IP(r["cidr"])
        mine = [IP(x["cidr"]) for s in states for n, x in s.rows.items() if n != name and x.get("cidr")]
        if any(me.ip == i for i in needed) or any(me.ip == i.ip for i in (*mine, *others)):
            out.add("address_taken")
        if any(i != me.ip and i in me.network for i in needed) or any(me.network.overlaps(i.network) for i in mine) or any(i.ip != me.ip and i.ip in me.network for i in others):
            out.add("address_pulls")
        out |= {"address_taken" if me.ip in a else "address_pulls" for a in admins if me.network.overlaps(a)}
    if kind in ("bridge", "bond"):
        old = [set(s.on.get(name, [])) for s in states[:2]]
        for m in set(after.on[name]) - (old[0] & old[1]):
            for s in states:
                x = s.rows.get(m, {})
                if x.get("cidr") or x.get("gateway") or any(m in d for u, d in s.on.items() if u != name) or m not in s.rows:
                    out.add("member_busy")
    size = lambda n: int(after.rows.get(n, {}).get("mtu") or 1500)  # noqa: E731
    if any(size(name) > size(m) for m in after.on[name]) or any(size(u) > size(name) for u, d in after.on.items() if name in d):
        out.add("mtu")
    return out


def network(r):
    """Cards, some in bonds and bridges, VLANs, addresses and MTUs, here and there with a mistake in it."""
    cards = [f"eno{i}" for i in range(1, 9)]
    mtus = lambda: {"mtu": r.choice(("1400", "9000"))} if r.random() < 0.15 else {}  # noqa: E731
    rows = [card(c, **mtus()) for c in cards]
    rows += [device("bond0", "bond", active=0, slaves="eno1 eno2"), device("vmbr0", "bridge", active=0, cidr="10.20.0.21/24", gateway="10.20.0.1", bridge_ports="bond0")]
    free = cards[2:]
    r.shuffle(free)
    tops = ["bond0", "vmbr0"]
    if r.random() < 0.5:
        rows.append(device("bond1", "bond", active=0, slaves=" ".join(sorted(free[:2])), **mtus()))
        free = [*free[2:], "bond1"]
        tops.append("bond1")
    for i in range(1, r.randrange(1, 4)):
        ports = [free.pop(r.randrange(len(free))) for _ in range(r.randrange(0, 2))]
        rows.append(device(f"vmbr{i}", "bridge", active=0, bridge_ports=" ".join(ports), **mtus(), **({"cidr": None} | address(r)) if r.random() < 0.3 else {}))
        tops.append(f"vmbr{i}")
    for _ in range(r.randrange(0, 3)):
        raw = r.choice([*free, *tops])
        name = f"{raw}.{r.randrange(2, 9)}"
        if name not in [x["iface"] for x in rows]:
            rows.append(device(name, "vlan", active=0, **mtus(), **(address(r) if r.random() < 0.6 else {})))
    if r.random() < 0.3:
        r.choice(rows[2:])["options"] = ["post-up ip route add 10.20.70.0/24 via 10.20.60.1"]
    return [{k: v for k, v in x.items() if v is not None} for x in rows]


def address(r):
    return {"cidr": f"10.20.{r.choice((0, 30, 31, 40, 41, 50))}.{r.randrange(1, 40)}/{r.choice((24, 24, 28, 32))}"}


def request(r, rows):
    names = [x["iface"] for x in rows]
    if r.random() < 0.5:
        kind = r.choice(("vlan", "bridge", "bond"))
        more = address(r) if r.random() < 0.5 else {}
        pick = lambda n: sorted(r.sample([x for x in names if x.startswith(("eno", "bond")) and "." not in x], n))  # noqa: E731
        if kind == "vlan":
            raw = r.choice([x for x in names if "." not in x])
            return "create", f"{raw}.77", kind, {"raw_device": raw, "id": 77, **more}
        return ("create", "vmbr77", kind, {"ports": pick(r.randrange(0, 2)), **more}) if kind == "bridge" else ("create", "bond77", kind, {"slaves": pick(1), **more})
    row = r.choice(rows)
    if r.random() < 0.4 and row["type"] != "eth":
        return "delete", row["iface"], row["type"], {}
    more = r.choice(({"mtu": r.choice((None, 1400, 9000))}, {"comment": "x"}, address(r) if row["type"] != "eth" else {"autostart": True}))
    return "change", row["iface"], row["type"], more


def finish(row):
    """`address` and `method` as Proxmox gives them beside `cidr`."""
    if row.get("cidr"):
        row["address"], _, row["netmask"] = row["cidr"].partition("/")
        row["method"] = "static"
    return row


@pytest.mark.parametrize("seed", range(8))
def test_what_a_simple_guard_refuses_the_real_one_refuses(seed):
    r = random.Random(seed)
    passed = agreed = 0
    seen = set()
    for _ in range(150):
        running = [finish(x) for x in network(r)]
        staged = running
        if r.random() < 0.5:  # somebody has staged something
            op, name, kind, more = request(r, running)
            plain = [netdiff.plain(x) for x in running]
            old = next((x for x in plain if x["iface"] == name), None)
            v = None if op == "delete" else (values(kind) if old is None else netguard.values_of(old)) | more
            staged = [spelled(x) for x in netguard.after_rows(plain, op, name, kind, v)]
        op, name, kind, more = request(r, staged)
        storage = [f"10.20.{r.choice((0, 30, 31))}.{r.randrange(1, 40)}"]
        guests = [{"vmid": 101, "name": "a", "node": "node1", "type": "qemu", "nets": {"data": {"net0": f"virtio=X,bridge={r.choice(('vmbr1', 'vmbr2', 'vmbr0'))}"}}}]
        guests = [g for g in guests if g["nets"]["data"]["net0"].split("=")[-1] in {x["iface"] for x in running} & {x["iface"] for x in staged}]
        others = {n: netstate.understand({"data": [finish(device("vmbr0", "bridge", active=0, cidr=f"10.20.0.{20 + i}/24", gateway="10.20.0.1", bridge_ports="eno1")), card("eno1")], "changes": None})
                  for i, n in ((2, "node2"), (3, "node3"))}
        admins = [ipaddress.ip_network(r.choice(("10.20.41.0/24", "10.20.50.16/28")))] if r.random() < 0.4 else []
        bridge = guests[0]["nets"]["data"]["net0"].split("=")[-1] if guests and r.random() < 0.4 else None  # Overvisor's own guest is on it
        for g in guests:
            g["status"] = "running"
        f = facts(running=running, staged=staged, others=others, guards=admins, console_guest=101 if bridge else None, storage={"data": [{"storage": "nas", "type": "nfs", "server": storage[0]}]}, guests={"data": guests})
        old = next((x for x in f.rows if x["iface"] == name), None)
        if op == "create" and old is not None:
            continue
        v = None if op == "delete" else (values(kind) if old is None else netguard.values_of(old)) | more
        after = netguard.after_rows(f.rows, op, name, kind, v)
        no, _ = netguard.change(f, op, name, netstate.view(after))
        got = {x["code"] for x in no}
        needed = [ipaddress.ip_address(x) for x in ("10.20.0.1", "10.20.0.21", "10.20.0.22", "10.20.0.23", storage[0])]
        want = refuses([Simple(x, storage, "10.20.0.21", a) for x, a in ((running, admins), (staged, admins), (after, ()))], op, name, kind, {g["nets"]["data"]["net0"].split("=")[-1] for g in guests}, needed,
                       [IP("10.20.0.22/24"), IP("10.20.0.23/24")], admins, bridge)
        seen |= want
        assert want <= got, (op, name, more, want, no, running, staged)
        passed += not got
        agreed += bool(want)
    assert passed >= 8 and agreed >= 30 and {"carries", "console_guest", "address_taken", "address_pulls", "in_use"} <= seen, (passed, agreed, seen)


def spelled(row):
    """`plain` keys back to Proxmox's own."""
    return {{"vlan_id": "vlan-id", "vlan_raw_device": "vlan-raw-device", "bond_primary": "bond-primary"}.get(k, k): v for k, v in row.items()}


def test_the_lab_itself_is_whole():
    assert netguard.whole(facts()) == [] and set(reads()) == set(netguard.NAMES)
    assert changes([card("eno1")], [card("eno1")]) is None
