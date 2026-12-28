# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 3, independent review: the reviewer's own model of who uses an object (tests/fwmodel.py) against
app/fwuse.py and against what the routes send, on random clusters. FW03_REVIEW_WORLDS and FW03_REVIEW_ROUNDS make the runs longer."""
import copy
import os
import random

import pytest

from app import fwuse
from tests import fwmodel, pvemock
from tests.fwlab import dc, make_dc, make_lab  # noqa: F401  (fixtures)
from tests.test_fw02_write import agent

WORLDS, ROUNDS = int(os.environ.get("FW03_REVIEW_WORLDS", 150)), int(os.environ.get("FW03_REVIEW_ROUNDS", 8))
NAMES = ["n1", "n2", "n3", "n4", "office", "management", "blacklist", "local_network"]
ADDRESSES = ["10.20.0.5", "10.20.7.0/24", "2001:db8::5", "0.0.0.0/0"]
KINDS = ("group", "alias", "ipset")


def written(rng, sign=""):
    n = rng.choice(NAMES)
    n = rng.choice([n, n, n.upper(), n.capitalize()])
    return sign + rng.choice(["", "", "", "dc/", "dc/", "guest/", *(["sdn/"] if sign else [])]) + n


def side(rng):
    one = lambda: rng.choice([written(rng), written(rng, "+"), written(rng, "+"), rng.choice(ADDRESSES)])  # noqa: E731
    return ",".join(one() for _ in range(rng.choice([1, 1, 1, 1, 2])))


def rule(rng, place):
    if rng.random() < (.12 if place == "group" else .4):
        g = rng.choice(NAMES)
        return {"type": "group", "action": rng.choice([g, g, g.upper()]), "enable": rng.randint(0, 1)}
    out = {"type": rng.choice(["in", "in", "out", *([] if place == "guest" else ["forward"])]), "action": rng.choice(["ACCEPT", "DROP", "REJECT"]), "enable": rng.randint(0, 1)}
    for k in ("source", "dest"):
        if rng.random() < .45:
            out[k] = side(rng)
    if rng.random() < .1:
        out["errors"] = {"source": "invented"}
    return out


def rules(rng, place, most):
    return [rule(rng, place) for _ in range(rng.randint(0, most))]


def entries(rng):
    texts = dict.fromkeys(rng.choice([written(rng), rng.choice(ADDRESSES[:3])]) for _ in range(rng.randint(0, 3)))
    return [{"cidr": c, **({"nomatch": 1} if rng.random() < .2 else {})} for c in texts]


def some(rng, most):
    return sorted(rng.sample(NAMES, rng.randint(0, most)))


def objects(rng, most=5):
    return {"aliases": [{"name": a, "cidr": rng.choice(ADDRESSES)} for a in some(rng, most)], "entries": {s: entries(rng) for s in some(rng, most)}}


def world(rng):
    quiet = rng.random() < .5  # otherwise nearly everything reaches a node and nothing is ever sent
    few = lambda most, p=.5: 0 if quiet and rng.random() < .85 else most if rng.random() < p else 0  # noqa: E731
    return {"dc": {**objects(rng), "group_rules": {g: rules(rng, "group", 3) for g in some(rng, 5)}}, "cluster": rules(rng, "cluster", few(2)),
            "nodes": {n: rules(rng, "node", few(2, .3)) for n in pvemock.NODES}, "vnets": {v: rules(rng, "vnet", few(1)) for v in ("vnet1", "vnet2")},
            "guests": {v: {**objects(rng, 2), "rules": rules(rng, "guest", 3)} for v in (251, 252, 205)}}


def state(w):
    guests = [fwuse.Guest(v, "node1", f"g{v}", "qemu", g["rules"], g["aliases"], g["entries"]) for v, g in w["guests"].items()]
    return fwuse.State(True, w["cluster"], w["nodes"], w["vnets"], w["dc"]["group_rules"], w["dc"]["entries"], guests)


@pytest.mark.parametrize("seed", range(4))
def test_who_uses_what(seed):
    """Also of names that nothing has yet. The code is stricter in one way: the three names of Proxmox's own are reserved
    for every kind of object, so an alias in an IP set `local_network` counts too, though Proxmox uses only the alias of that name."""
    rng, told = random.Random(9100 + seed), {True: 0, False: 0}
    for _ in range(WORLDS):
        w = world(rng)
        s = state(w)
        for thing in [(k, n) for k in KINDS for n in (*NAMES, "fresh")]:
            node, vnet, guests = fwmodel.users(w, thing)
            got = fwuse.uses(s, thing)
            strict = thing[1] in fwuse.RESERVED or thing in fwmodel.Reader(w).everything_in("local_network")
            levels = {r["level"] for r in got.rules}
            assert (bool(levels - {"vnet"}), "vnet" in levels, {g.vmid for g in got.guests}) == (node or strict, vnet, guests), (thing, w)
            told[node or vnet] += 1
            # phase 4: a VNet's use is refused, a node's is handed to the evaluator
            assert (fwuse.refusal(s, thing, got) is None) == (not vnet) and fwuse.on_nodes(got) == (node or strict)
    assert min(told.values()) > WORLDS


def test_the_model_notices_what_a_node_gets():
    """The model itself: each of these reaches a node on another way, and each change shows in `reach`."""
    empty = {"dc": {"aliases": [], "entries": {}, "group_rules": {}}, "cluster": [], "nodes": {"node1": []}, "vnets": {}, "guests": {}}
    by = lambda **kw: {**copy.deepcopy(empty), **{k: v for k, v in kw.items() if k != "dc"}, "dc": {**copy.deepcopy(empty["dc"]), **kw.get("dc", {})}}  # noqa: E731
    in_, a = {"type": "in", "action": "ACCEPT", "enable": 0}, [{"name": "a1", "cidr": "10.20.0.1"}]
    for w, thing, other in (
            (by(cluster=[{**in_, "source": "DC/A1"}], dc={"aliases": a}), ("alias", "a1"), {"aliases": []}),
            (by(nodes={"node1": [{**in_, "dest": "+S1"}]}, dc={"entries": {"s1": [{"cidr": "a1"}]}, "aliases": a}), ("alias", "a1"), {"aliases": [{"name": "a1", "cidr": "10.20.0.2"}]}),
            (by(nodes={"node1": [{"type": "group", "action": "Web", "enable": 0}]}, dc={"group_rules": {"web": [{**in_, "source": "a1"}]}, "aliases": a}), ("alias", "a1"), {"aliases": []}),
            (by(cluster=[{"type": "group", "action": "web", "enable": 1}]), ("group", "web"), {"group_rules": {"web": []}}),
            (by(dc={"entries": {"management": [{"cidr": "dc/a1"}]}, "aliases": a}), ("alias", "a1"), {"aliases": []}),
            (by(), ("ipset", "blacklist"), {"entries": {"blacklist": [{"cidr": "10.20.0.0/24"}]}}), (by(), ("alias", "local_network"), {"aliases": [{"name": "local_network", "cidr": "10.20.0.1"}]})):
        assert fwmodel.users(w, thing)[0] and fwmodel.reach(w) != fwmodel.reach({**w, "dc": {**w["dc"], **other}}), thing


# ---- through the routes ----

def put(lab, w):  # noqa: F811
    d, rows = lab.fw.dc, lambda x: [{**r, "pos": i, "digest": "d"} for i, r in enumerate(x)]
    d["aliases"], d["entries"], d["group_rules"] = (copy.deepcopy(w["dc"][k]) for k in ("aliases", "entries", "group_rules"))
    d["groups"], d["ipsets"] = [{"group": g} for g in d["group_rules"]], [{"name": s} for s in d["entries"]]
    lab.paths = {"/cluster/firewall/rules": rows(w["cluster"]), "/cluster/sdn/vnets": [{"vnet": v, "zone": "z1", "type": "vnet"} for v in w["vnets"]],
                 **{f"/cluster/sdn/vnets/{v}/firewall/rules": rows(r) for v, r in w["vnets"].items()}, **{f"/nodes/{n}/firewall/rules": rows(r) for n, r in w["nodes"].items()}}
    for v, node in ((251, "node1"), (252, "node5"), (205, "node3")):
        g = copy.deepcopy(w["guests"][v])
        lab.state(f"{node}/{v}").update(options={"enable": 1, "policy_in": "DROP"}, rules=g["rules"], aliases=g["aliases"], entries=g["entries"], ipsets=[{"name": s} for s in g["entries"]])


def seen(lab, w):  # noqa: F811
    return {**w, "dc": copy.deepcopy({k: lab.fw.dc[k] for k in ("aliases", "entries", "group_rules")})}


def ask(rng, d):
    """A random request that would be right but for the guard: (op, method, path, body, what it changes or names)."""
    digest = lambda x: pvemock.GuestFirewalls.digest(x) if x else None  # noqa: E731
    new, any_case = rng.choice([*NAMES, "fresh"]), lambda n: rng.choice([n, n, n.upper()])
    kind = rng.choice(["group", "rule", "alias", "ipset", "entry"])
    have = {"group": list(d["group_rules"]), "rule": list(d["group_rules"]), "alias": [a["name"] for a in d["aliases"]], "ipset": list(d["entries"]), "entry": list(d["entries"])}[kind]
    verb = rng.choice(["add", "edit", "delete", *(["move"] if kind == "rule" else [])]) if have else "add"
    if kind in ("rule", "entry") and not have:
        return None
    old = rng.choice(have) if have else None
    cidr = rng.choice(["10.20.9.9", "10.20.8.0/24", "2001:db8::9"])
    names = [f"{s}{n}" for s, of in (("dc/", [a["name"] for a in d["aliases"]]), ("+dc/", d["entries"])) for n in of]
    if kind == "group":
        body = {"digest": digest(d["groups"])}
        return {"add": ("group_add", "POST", "/groups", {**body, "name": new}, [("group", new)]), "edit": ("group_edit", "PUT", f"/groups/{any_case(old or 'x1')}", {**body, "comment": "x"}, [("group", old)]),
                "delete": ("group_delete", "DELETE", f"/groups/{any_case(old or 'x1')}", {**body, "confirm": old}, [("group", old)])}[verb]
    if kind == "rule":
        rows, base = d["group_rules"][old], f"/groups/{any_case(old)}/rules"
        r = {"type": rng.choice(["in", "out"]), "action": rng.choice(["ACCEPT", "DROP"]), "enable": rng.random() < .7, **({"source": rng.choice(names)} if names and rng.random() < .7 else {})}
        at = rng.randrange(len(rows) or 1)
        body, tail, method = {"add": ({"rule": r}, base, "POST"), "edit": ({"rule": r}, f"{base}/{at}", "PUT"), "move": ({"to": rng.randrange(len(rows) or 1)}, f"{base}/{at}/move", "POST"), "delete": ({}, f"{base}/{at}", "DELETE")}[verb]
        return f"rule_{verb}", method, tail, {"digest": digest(rows) or (None if verb == "add" else "a"), "confirm": old, **body}, [("group", old)]
    if kind == "entry":
        rows = d["entries"][old]
        what = rng.choice([cidr, *[n for n in names if n[0] != "+"]]) if verb == "add" or not rows else rng.choice(rows)["cidr"]
        return f"entry_{verb}", {"add": "POST", "edit": "PUT", "delete": "DELETE"}[verb], f"/ipsets/{any_case(old)}/entries", {
            "digest": digest(rows) or (None if verb == "add" else "a"), "cidr": what, **({} if verb == "delete" else {"nomatch": rng.random() < .5})}, [("ipset", old)]
    where, body = {"alias": "aliases", "ipset": "ipsets"}[kind], {"digest": digest(d["aliases" if kind == "alias" else "ipsets"])}
    if verb == "add":
        return f"{kind}_add", "POST", f"/{where}", {**body, "name": any_case(new), **({"cidr": rng.choice([cidr, '0.0.0.0/0'])} if kind == "alias" else {})}, [(kind, new)]
    if verb == "delete":
        return f"{kind}_delete", "DELETE", f"/{where}/{any_case(old)}", {**body, "confirm": old}, [(kind, old)]
    rename = {"rename": any_case(new)} if rng.random() < .5 else {}
    return f"{kind}_edit", "PUT", f"/{where}/{any_case(old)}", {**body, **({"cidr": rng.choice([cidr, '0.0.0.0/0'])} if kind == "alias" else {"comment": "x"}), **rename}, [(kind, old), *([(kind, new)] if rename else [])]


@pytest.mark.parametrize("seed", range(4))
def test_nothing_is_sent_that_reaches_a_node_or_a_vnet(dc, seed):  # noqa: F811
    """After every request that Proxmox got, the nodes and VNets have what they had, written out to addresses. Nor did one of them look the name up before or
    after, which is more: a name that stands for nothing today counts. Overvisor runs on guest 252 in every other cluster, and nothing is sent that 252 uses.
    A refusal sends nothing; `check` says what the write does, and sends nothing."""
    rng, sent, said, node_reaching = random.Random(9200 + seed), {}, {}, 0
    for i in range(ROUNDS):
        w = world(rng)
        put(dc, w)
        if i % 2:
            dc.paths["/nodes/node5/qemu/252/agent/network-get-interfaces"] = agent("10.20.0.50")
        for _ in range(8):
            before = seen(dc, w)
            asked = ask(rng, dc.fw.dc)
            if asked is None:
                continue
            op, method, tail, body, things = asked
            things = [(k, n.lower()) for k, n in things]
            n = len(dc.up.writes)
            path = tail.split("/")[1:]
            where = ({"group" if path[0] == "groups" else "name": path[1]} if len(path) > 1 else {}) | ({"pos": int(path[3])} if len(path) > 3 else {})
            would = dc.do("POST", "/check", {"op": op, **where, **body})
            assert len(dc.up.writes) == n, "check sent something"
            r = dc.do(method, tail, body)
            after = seen(dc, w)
            reached = any(fwmodel.users(x, t)[i] for x in (before, after) for t in things for i in (0, 1))
            node_reaching += reached
            console = i % 2 and any(252 in fwmodel.users(x, t)[2] for x in (before, after) for t in things)
            if r.status_code == 200:
                sent[op] = sent.get(op, 0) + 1
                assert len(dc.up.writes) == n + 1 and would.status_code == 200, (asked, would.text)
                assert not reached and not console and fwmodel.reach(before) == fwmodel.reach(after), (asked, w)
            else:
                word = r.json().get("check") or r.json()["error"]
                said[word] = said.get(word, 0) + 1
                assert len(dc.up.writes) == n and before == after and r.status_code < 500, (asked, r.text)
                assert would.json().get("confirm_needed") or (would.status_code, would.json()) == (r.status_code, r.json()), (asked, would.text, r.text)
                if reached:
                    assert word in ("guard_not_set", "reaches_vnet"), (asked, r.text)  # phase 4: a node's is judged, and this cluster has no admin_sources
    assert ROUNDS < 8 or said.get("console_guest")
    print(f"seed {seed}: sent {sum(sent.values())} {sent}; refused {said}; node or VNet reached: {node_reaching}")
    assert sum(sent.values()) > ROUNDS / 2 and node_reaching > ROUNDS / 4
