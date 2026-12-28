# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 3: who uses an object (app/fwuse.py), alone and against a second statement of the rules that shares nothing with it: this file works the
other way round, from each rule down to every address it can mean, as Proxmox does when it compiles the rules."""
import random

import pytest

from app import fwguard, fwstate, fwuse
from app.fwuse import Guest, State


def rule(source=None, dest=None, type="in", action="ACCEPT", **kw):
    return {"type": type, "action": action, "enable": 1, **({"source": source} if source else {}), **({"dest": dest} if dest else {}), **kw}


def group(name, **kw):
    return {"type": "group", "action": name, "enable": 1, **kw}


def guest(vmid=100, *rules, aliases=(), ipsets=None, **kw):
    return Guest(vmid, "node1", f"g{vmid}", "qemu", list(rules), [{"name": a, "cidr": "10.20.0.9"} for a in aliases],
                 {s: [{"cidr": c} for c in cidrs] for s, cidrs in (ipsets or {}).items()}, **kw)


# ---- one by one ----

@pytest.mark.parametrize("text, own, found", [
    ("x1", (), {("alias", "x1")}), ("dc/x1", (), {("alias", "x1")}), ("+x1", (), {("ipset", "x1")}), ("+dc/x1", (), {("ipset", "x1")}), ("DC/X1", (), {("alias", "x1")}), ("+DC/X1", (), {("ipset", "x1")}),
    ("guest/x1", (), set()), ("+guest/x1", (), set()), ("+sdn/x1", (), set()), ("", (), set()), (None, (), set()), ("10.20.0.5", (), {("alias", "10.20.0.5")}),
    ("10.20.0.0/24", (), set()), ("dc/x1, +x2", (), {("alias", "x1"), ("ipset", "x2")}),
    ("x1", [("alias", "x1")], set()), ("x1", [("ipset", "x1")], {("alias", "x1")}), ("dc/x1", [("alias", "x1")], {("alias", "x1")}), ("+x1", [("ipset", "x1")], set()), ("X1", [("alias", "x1")], set())])
def test_names(text, own, found):
    assert fwuse.names(text, own) == found


def level(state, thing):
    u = fwuse.uses(state, thing)
    return [x["level"] for x in u.rules], [g.vmid for g in u.guests]


@pytest.mark.parametrize("state, thing, want", [
    (State(cluster=[rule("dc/x1")]), ("alias", "x1"), (["cluster"], [])),
    (State(nodes={"node1": [rule(dest="+x1", enable=0)]}), ("ipset", "x1"), (["node"], [])),
    (State(vnets={"v1": [rule("x1", type="forward")]}), ("alias", "x1"), (["vnet"], [])),
    (State(cluster=[group("Web")]), ("group", "web"), (["cluster"], [])),
    (State(cluster=[group("web")], groups={"web": [rule("+x1")]}, ipsets={"x1": [{"cidr": "dc/a1"}]}), ("alias", "a1"), (["cluster"], [])),
    (State(ipsets={"management": [{"cidr": "a1"}]}), ("alias", "a1"), (["builtin"], [])),
    (State(ipsets={"Blacklist": [{"cidr": "dc/a1"}]}), ("alias", "a1"), (["builtin"], [])),
    (State(), ("alias", "local_network"), (["builtin"], [])), (State(), ("group", "management"), (["builtin"], [])),
    (State(ipsets={"x1": [{"cidr": "dc/a1"}]}), ("alias", "a1"), ([], [])),
    (State(guests=[guest(100, group("web", enable=0))]), ("group", "web"), ([], [100])),
    (State(guests=[guest(100, rule("a1"), aliases=["A1"])]), ("alias", "a1"), ([], [])),
    (State(guests=[guest(100, rule("dc/a1"), aliases=["a1"])]), ("alias", "a1"), ([], [100])),
    (State(guests=[guest(100, rule("+x1"), ipsets={"x1": []})], ipsets={"x1": [{"cidr": "a1"}]}), ("alias", "a1"), ([], [])),
    # a group does not know the guest: its bare name is the cluster's though the guest has one of its own
    (State(guests=[guest(100, group("web"), aliases=["a1"])], groups={"web": [rule("a1")]}), ("alias", "a1"), ([], [100])),
    # a set of the guest that no rule names, like its IP filter
    (State(guests=[guest(100, ipsets={"ipfilter-net0": ["a1"]})]), ("alias", "a1"), ([], [100])),
    (State(guests=[guest(100, ipsets={"ipfilter-net0": ["a1"]}, aliases=["a1"])]), ("alias", "a1"), ([], [])),
])
def test_uses(state, thing, want):
    assert level(state, thing) == want


def test_the_shortest_way_is_said():
    s = State(cluster=[group("web"), rule("+x1"), rule("a1")], groups={"web": [rule("+x1")]}, ipsets={"x1": [{"cidr": "a1"}]})
    assert [[v["name"] for v in u["via"]] for u in fwuse.uses(s, ("alias", "a1")).rules] == [["web", "x1"], ["x1"], []]


def test_what_is_not_read_comes_first_and_a_vnet_is_refused_beside_a_node():
    s = State(cluster=[rule("a1")], vnets={"v1": [rule("a1")]}, unread=["the rules of node1"])
    say = lambda st: (fwuse.refusal(st, ("alias", "a1"), fwuse.uses(st, ("alias", "a1"))) or {}).get("check")  # noqa: E731
    assert say(s) == "usage_unknown"
    both, node = State(cluster=[rule("a1")], vnets={"v1": [rule("a1")]}), State(cluster=[rule("a1")])
    assert say(both) == "reaches_vnet"  # phase 4: the evaluator judges the nodes, and nobody the VNets
    assert say(node) is None and all(fwuse.on_nodes(fwuse.uses(s, ("alias", "a1"))) for s in (both, node))
    assert say(State(vnets={"v1": [rule("a1")]})) == "reaches_vnet" and say(State(guests=[guest(100, rule("a1"))])) is None


# ---- reads that make no sense ----

GOOD = {"options": {"data": {"enable": 1}}, "rules": {"data": []}, "groups": {"data": []}, "group_rules": [], "aliases": {"data": []}, "ipsets": {"data": []}, "ipset_entries": [],
        "vnets": {"data": []}, "vnet_rules": []}
SERVICE = {"data": {"state": "running"}}
NODE = {"node": "node1", "online": True, "options": {"data": {}}, "rules": {"data": []}, "pve_firewall": SERVICE, "proxmox_firewall": SERVICE}
VM = {"vmid": 100, "name": "g100", "node": "node1", "type": "qemu", "online": True, "nets": {"data": {}}, "options": {"data": {}}, "rules": {"data": []}, "aliases": {"data": []},
      "ipsets": {"data": []}, "ipset_entries": []}
NO = {"error": "timeout"}
ODD = [{"type": "in", "action": 7}, {"type": None, "action": "ACCEPT"}, {"type": "other", "action": "ACCEPT"}, {"type": "in", "action": "ACCEPT", "source": ["a1"]}, {"action": "ACCEPT"}]


def unread(cluster=None, node=None, vm=None, nodes=None, guests=None):
    return fwuse.state({**GOOD, **(cluster or {})}, nodes or {"data": [{**NODE, **(node or {})}]}, guests or {"data": [{**VM, **(vm or {})}]}).unread


@pytest.mark.parametrize("kw, words", [
    ({}, []), ({"cluster": {"rules": NO}}, ["the rules of the cluster"]), ({"cluster": {"groups": NO}}, ["the security groups"]), ({"cluster": {"group_rules": [["web", NO]]}}, ["the rules of the security group web"]),
    ({"cluster": {"aliases": NO}}, ["the aliases of the cluster"]), ({"cluster": {"ipsets": NO}}, ["the IP sets of the cluster"]), ({"cluster": {"ipset_entries": [["x1", NO]]}}, ["the entries of the IP set x1"]),
    ({"cluster": {"ipset_entries": [["x1", {"data": [{"nomatch": 1}]}]]}}, ["the entries of the IP set x1"]), ({"cluster": {"vnets": NO}}, ["the VNets"]), ({"cluster": {"vnet_rules": [["v1", NO]]}}, ["the rules of the VNet v1"]),
    ({"node": {"rules": NO}}, ["the rules of node1"]), ({"node": {"online": False}}, ["the rules of node1"]), ({"nodes": NO}, ["the nodes"]), ({"guests": NO}, ["the guests"]),
    *(({"vm": {k: NO}}, ["the firewall of guest 100 (g100)"]) for k in ("options", "rules", "aliases", "ipsets")), ({"vm": {"ipset_entries": [["x1", NO]]}}, ["the firewall of guest 100 (g100)"]),
    ({"vm": {"aliases": {"data": [{"cidr": "10.20.0.1"}]}}}, ["the firewall of guest 100 (g100)"]), ({"vm": {"online": False}}, ["the firewall of guest 100 (g100)"]), ({"vm": {"nets": NO}}, []),
    *(({"cluster": {"rules": {"data": [r]}}}, ["the rules of the cluster"]) for r in ODD), *(({"vm": {"rules": {"data": [r]}}}, ["the firewall of guest 100 (g100)"]) for r in ODD)])
def test_what_was_not_read_is_named(kw, words):
    assert unread(**kw) == words


# ---- against an independent one ----

POOL = ["a1", "a2", "office", "management", "blacklist", "local_network", "web", "db"]


def spell(rng, name, sign=""):
    name = rng.choice([name, name, name.upper(), name.title()])
    return f"{sign}{rng.choice(['', '', 'dc/', 'dc/', 'guest/'])}{name}"


def random_rule(rng, level, groups=POOL):
    if level != "group" and rng.random() < .35:
        return {"type": "group", "action": rng.choice(groups), "enable": rng.randint(0, 1)}
    out = {"type": rng.choice(["in", "out", "forward"] if level in ("cluster", "vnet", "group") else ["in", "out"]), "action": rng.choice(["ACCEPT", "DROP", "REJECT"]), "enable": rng.randint(0, 1)}
    for k in ("source", "dest"):
        x = rng.random()
        if x < .35:
            out[k] = spell(rng, rng.choice(POOL), rng.choice(["", "+"]))
        elif x < .5:
            out[k] = rng.choice(["10.20.0.5", "10.20.0.0/24", "10.20.0.1-10.20.0.9", "10.20.0.1,10.20.0.2"])
    return out


def random_state(rng, few=3):
    def rules(level):
        return [random_rule(rng, level) for _ in range(rng.choice([0, 0, 1, few]))]

    def entries():
        return [{"cidr": rng.choice(["10.20.0.5", "2001:db8::/64", spell(rng, rng.choice(POOL))])} for _ in range(rng.randint(0, 2))]
    pick = lambda n: rng.sample(POOL, rng.randint(0, n))  # noqa: E731
    sparse = rng.random() < .6  # most rules of a cluster and its nodes would reach everything
    return State(cluster_on=True, cluster=[] if sparse else rules("cluster"), nodes={f"node{i}": [] if sparse else rules("node") for i in (1, 2)},
                 vnets={"vnet1": rules("vnet") if rng.random() < .7 else []}, groups={g: rules("group") for g in pick(4)}, ipsets={s: entries() for s in pick(4)},
                 guests=[guest(100 + i, *rules("guest"), aliases=pick(2)) for i in range(3)]
                 if rng.random() < .5 else [Guest(100 + i, "node1", f"g{i}", "qemu", rules("guest"), [{"name": a} for a in pick(2)], {s: entries() for s in pick(2)}) for i in range(3)])


def meant(text, own_aliases, own_sets):
    """The cluster's objects that one source, destination or entry means: (kind, name)."""
    t = text.lower()
    kind, t = ("ipset", t[1:]) if t[0] == "+" else ("alias", t)
    if t.startswith("dc/"):
        return {(kind, t[3:])}
    if "/" in t or t in (own_sets if kind == "ipset" else own_aliases):
        return set()
    return {(kind, t)}


def reached(rules, state, own_aliases=frozenset(), own_sets=frozenset()):
    """Everything of the cluster that these rules lead to, from the top down."""
    out = set()
    for r in rules:
        if r["type"] == "group":
            g = r["action"].lower()
            out |= {("group", g)} | reached(next((rows for n, rows in state.groups.items() if n.lower() == g), []), state)
        for k in ("source", "dest"):
            for t in meant(r[k], own_aliases, own_sets) if r.get(k) else ():
                out |= {t} | (inside(state, t[1]) if t[0] == "ipset" else set())
    return out


def inside(state, name):
    return set().union(*(meant(e["cidr"], (), ()) for n, rows in state.ipsets.items() if n.lower() == name for e in rows))


def independent(state, thing):
    kind, name = thing
    # Proxmox uses two sets and one alias; the three names are taken for any kind of object, which refuses a little more
    names = ("management", "blacklist", "local_network")
    own = name in names or any(thing in inside(state, n) for n in names)
    on_nodes = own or thing in reached(state.cluster, state) or any(thing in reached(r, state) for r in state.nodes.values())
    users = set()
    for g in state.guests:
        aliases, sets = {a["name"].lower() for a in g.aliases}, {s.lower() for s in g.ipsets}
        if thing in reached(g.rules, state, aliases, sets) or any(thing in meant(e["cidr"], aliases, sets) for rows in g.ipsets.values() for e in rows):
            users.add(g.vmid)
    return on_nodes, any(thing in reached(r, state) for r in state.vnets.values()), users


def test_random_clusters_agree():
    rng, seen = random.Random(63), {"node": 0, "vnet": 0, "guest": 0, "nobody": 0}
    for _ in range(4000):
        s = random_state(rng)
        for kind in ("group", "alias", "ipset"):
            for name in POOL:
                u = fwuse.uses(s, (kind, name))
                nodes, vnets, users = independent(s, (kind, name))
                got = (any(x["level"] != "vnet" for x in u.rules), any(x["level"] == "vnet" for x in u.rules), {g.vmid for g in u.guests})
                assert got == (nodes, vnets, users), (kind, name, s)
                no = fwuse.refusal(s, (kind, name), u)
                assert (no and no["check"]) == ("reaches_vnet" if vnets else None) and fwuse.on_nodes(u) == nodes
                seen["node" if nodes else "vnet" if vnets else "guest" if users else "nobody"] += 1
    assert min(seen.values()) > 1000, seen


# ---- the guests that are closed ----

ACCEPT, DROP = {"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "443"}, {"type": "in", "action": "DROP", "enable": 1}
NICS = [{"key": "net0", "bridge": "vmbr0", "firewall": True}]


@pytest.mark.parametrize("before, after, options, rules, closed", [
    ([ACCEPT], [], {"enable": 1}, [group("web")], True), ([ACCEPT], [], {"enable": 0}, [group("web")], False), ([ACCEPT], [], {}, [group("web")], False),
    ([ACCEPT], [], {"enable": 1, "policy_in": "ACCEPT"}, [group("web")], False), ([], [DROP], {"enable": 1, "policy_in": "ACCEPT"}, [group("web")], True),
    ([ACCEPT], [], {"enable": 1}, [group("web", enable=0)], False), ([ACCEPT], [], {"enable": 1}, [group("web"), ACCEPT], False), ([], [DROP], {"enable": 1}, [group("web"), ACCEPT], True),
    ([ACCEPT], [DROP, ACCEPT], {"enable": 1}, [group("web")], True), ([], [], {"enable": 1}, [group("web")], False), ([ACCEPT], [], {"enable": "perhaps"}, [group("web")], True)])
def test_closed(before, after, options, rules, closed):
    g = Guest(100, "node1", "g", "qemu", rules, options=options, nics=NICS)
    s = [State(cluster_on=True, groups={"web": rows}, guests=[g]) for rows in (before, after)]
    assert fwuse.closed_by(*s, [g]) == ([g] if closed else [])


# ---- the versions ----

def versions(pve="6.0.9", nft="1.2.7", state="Installed"):
    return [{"Package": "pve-firewall", "CurrentState": state, "OldVersion": pve, "Version": pve}, {"Package": "proxmox-firewall", "CurrentState": "Installed", "OldVersion": nft, "Version": nft}]  # the same while no update waits; see test_fw03_fix1.py


@pytest.mark.parametrize("backend, answer, gone, ok", [
    ("iptables", versions(), False, True), ("iptables", versions("6.0.10"), False, True), ("iptables", versions("6.0.9~1"), False, True), ("nftables", versions(), False, False), (None, versions(), False, False),
    *(("iptables", versions(v), False, False) for v in ("6.1.0", "5.0.9", "60.1", "6.0", "", None, 6, "6.0.9\nx", "16.0.9")), *(("iptables", versions(nft=v), False, False) for v in ("1.3.0", "2.0", None)),
    ("iptables", versions(state="HalfInstalled"), False, False), ("iptables", versions(state="NotInstalled"), False, False), ("iptables", None, False, False), ("iptables", None, True, False), ("iptables", [], True, False),
    ("iptables", versions()[:1], False, False), ("iptables", versions()[:1], True, True), ("iptables", [versions()[0], {"Package": "proxmox-firewall", "CurrentState": "NotInstalled", "Version": "1.3"}], False, True),
    ("iptables", versions() + versions(), False, False), ("iptables", {"data": 1}, False, False)])
def test_the_versions(backend, answer, gone, ok):
    assert (fwguard.unverified([("node1", backend, answer, gone)]) is None) is ok
    assert (fwguard.unverified([("node0", "iptables", versions(), False), ("node1", backend, answer, gone)]) is None) is ok


# ---- a node with nftables that cannot apply its files ----

BAD = {"type": "in", "action": "ACCEPT", "enable": 0, "errors": {"dest": "no such alias 'dc/old'"}}
MISSING = {"type": "group", "action": "gone", "enable": 0}
FAULTY = {"cidr": "dc/old", "errors": {"cidr": "no such alias"}}
SAYS = "this node's firewall cannot apply its files: "


def answers(cluster=None, node=None, vm=None, nft=1):
    n = {**NODE, "options": {"data": {"nftables": nft}}, **(node or {})}
    g = {**VM, "name": "g", "status": "running", "template": False, "options": {"data": {"enable": 1}}, "nets": {"data": {"net0": "virtio=x,bridge=vmbr0,firewall=1"}}, **(vm or {})}
    c = {**GOOD, **(cluster or {})}
    other = {**n, "node": "node2", "options": {"data": {}}, "rules": {"data": []}}
    d, rows = fwstate.firewall(c, {"data": [n, other]}, {"data": [g]}), fwstate.guest_list(c, {"data": [n, other]}, {"data": [g]})["guests"]
    return d, d["nodes"][0], rows[0], fwstate.guest_detail(c, n, g), d["nodes"][1]


@pytest.mark.parametrize("kw, words", [
    ({"cluster": {"rules": {"data": [BAD]}}}, "rule 0 of the cluster has an error (dest: no such alias 'dc/old')"),
    ({"cluster": {"rules": {"data": [ACCEPT, MISSING]}}}, "rule 1 of the cluster names the security group gone, which does not exist"),
    ({"cluster": {"group_rules": [["web", {"data": [BAD]}]]}}, "rule 0 of the security group web has an error (dest: no such alias 'dc/old')"),
    ({"cluster": {"ipset_entries": [["s1", {"data": [FAULTY]}]]}}, "the entry dc/old of the IP set s1 of the cluster has an error (cidr: no such alias)"),
    ({"cluster": {"vnet_rules": [["v1", {"data": [MISSING]}]]}}, "rule 0 of the VNet v1 names the security group gone, which does not exist"),
    ({"node": {"rules": {"data": [MISSING]}}}, "rule 0 of node1 names the security group gone, which does not exist"),
    ({"vm": {"rules": {"data": [BAD]}}}, "rule 0 of guest 100 has an error (dest: no such alias 'dc/old')"),
    ({"vm": {"ipset_entries": [["s1", {"data": [FAULTY]}]]}}, "the entry dc/old of the IP set s1 of guest 100 has an error (cidr: no such alias)"),
])
def test_a_node_that_cannot_apply_its_files(kw, words):
    d, node, listed, detail, other = answers(**kw)
    for x in (node, listed, detail):
        assert (x["state"], x["state_detail"]) == ("unknown", SAYS + words)
    assert other["state"] == "active" and "state_detail" not in other
    assert not any(r["active"] for r in [*(node["rules"] or []), *detail["rules"]])
    _, node, listed, detail, _ = answers(**kw, nft=0)  # the same files on iptables, which skips what is wrong
    assert {x["state"] for x in (node, listed, detail)} == {"active"} and not any("state_detail" in x for x in (node, listed, detail))


@pytest.mark.parametrize("kw", [{}, {"cluster": {"groups": NO, "rules": {"data": [MISSING]}}}, {"cluster": {"rules": NO}}])
def test_without_a_known_fault_it_is_as_before(kw):
    _, node, listed, detail, _ = answers(**kw)
    assert listed["state"] == detail["state"] == "active" and not listed["verified"] and not detail["verified"]
    assert not any("state_detail" in x for x in (node, listed, detail))


def test_many_faults_are_counted_and_other_nodes_do_not_count():
    assert answers(cluster={"rules": {"data": [BAD] * 7}})[1]["state_detail"].endswith("; and 2 more")
    g = {**VM, "node": "node2", "rules": {"data": [BAD]}}
    assert fwstate.cannot_apply(GOOD, NODE, "nftables", [g]) is None and fwstate.cannot_apply(GOOD, {**NODE, "node": "node2"}, "nftables", [g])
