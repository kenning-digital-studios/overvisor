# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 3, fix round 1: whenever a guest that accepted something accepts nothing any more, the name was asked
for. Random clusters and requests through the routes, the cluster's and a guest's own; what is true is worked out by the reviewer's model (tests/fwmodel.py), which
writes the names out to addresses, on what the mocked Proxmox holds before and after the write. FW03_FIX_ROUNDS makes the runs longer.

`errors` are put on the rows as Proxmox does when it reads the files (names that do not exist, a prefix of 0 in a set, both IP versions in one rule)."""
import copy
import ipaddress
import os
import random
from types import SimpleNamespace

import pytest

from app import fwuse
from tests import fwmodel, pvemock
from tests.fwlab import dc, make_dc, make_lab  # noqa: F401  (fixtures)
from tests.test_fw02_write import check_body
from tests.test_fw03_review_model import put

ROUNDS = int(os.environ.get("FW03_FIX_ROUNDS", 12))
NAMES = ["n1", "n2", "n3"]
ADDRESSES = ["10.20.5.0/24", "10.20.5.0/25", "10.20.5.128/25", "0.0.0.0/1", "128.0.0.0/1", "2001:db8::/32", "::/1", "8000::/1"]
GUESTS = {251: "node1", 252: "node5", 205: "node3"}
MISSING = "nothing named"


# ---- what is true ----

def spans(text):
    """[(version, first, last)] of an address, a network or a list of them."""
    nets = [ipaddress.ip_network(p) for p in text.split(",")]
    return [(n.version, int(n.network_address), int(n.broadcast_address)) for n in nets]


def zero(text):
    return text.endswith("/0")


def side(reader, text, own):
    """What the model makes of a source or destination: (a function: is this address in it, the points where that can change, is a name missing, versions of what is written).
    None for a rule without one."""
    tests, points, gone, versions = [], set(), False, set()
    for part in text.split(","):
        got = reader.word(part, own)
        if isinstance(got, str) and got.startswith(MISSING):
            gone = True
        elif isinstance(got, str):
            versions |= {v for v, *_ in spans(got)}
            points |= {(v, x) for v, a, b in spans(got) for x in (a, b + 1)}
            tests.append(lambda v, x, s=spans(got): any(v == w and a <= x <= b for w, a, b in s))
        else:
            rows = [(spans(c)[0], not no) for c, no in got if not c.startswith(MISSING) and not zero(c)]
            points |= {(v, x) for (v, a, b), _ in rows for x in (a, b + 1)}

            def inside(v, x, rows=rows):
                around = [(b - a, yes) for (w, a, b), yes in rows if w == v and a <= x <= b]
                return bool(around) and min(around)[1]  # the narrowest; the generator never has one network twice in a set
            tests.append(inside)
    return (lambda v, x: any(t(v, x) for t in tests)), points, gone, versions


def rows_of(world, g):
    for r in g["rules"]:
        if r["type"] == "group":
            if r.get("enable"):
                yield from ((x, False) for x in world["dc"]["group_rules"].get(r["action"], []))
        else:
            yield r, True


def judged(world, vmid):
    """For each inbound rule that works, in order: (action, has another condition, it matches something, the IP versions of which it matches every address)."""
    g = world["guests"][vmid]
    reader = fwmodel.Reader(world, g)
    for r, own in rows_of(world, g):
        if r["type"] != "in" or not r["enable"] or r.get("broken"):
            continue
        two = [side(reader, r[k], own) for k in ("source", "dest") if r.get(k)]
        if any(gone for _, _, gone, _ in two) or len(set().union(*(v for *_, v in two))) > 1:
            continue
        some, every = False, set()
        for v, bits in ((4, 32), (6, 128)):
            has = [[f(v, x) for x in {0, *(p for w, p in points if w == v and p < 2 ** bits)}] for f, points, _, _ in two]
            some |= all(map(any, has))
            if all(map(all, has)):
                every.add(v)
        yield r["action"], "dport" in r, some, every


def closed(world, vmid, surely):
    """Does the guest accept nothing? Something comes in through the first ACCEPT that matches an address, unless a DROP without a condition stands before it. One of
    every address of a single IP version ends it after the change; `surely`, before the change, it has to be both."""
    ended = set()
    for action, condition, some, every in judged(world, vmid):
        if action == "ACCEPT" and some:
            return False
        if action != "ACCEPT" and not condition:
            ended |= every if surely else {4, 6} if every else set()
            if surely and every == {4, 6} or not surely and ended:
                return True
    return world["guests"][vmid]["policy"] != "ACCEPT"


# ---- a cluster ----

def name(rng, sign, scopes):
    return sign + rng.choice(scopes) + rng.choice(NAMES)


def rule(rng, scopes):
    out = {"type": "in" if rng.random() < .95 else "out", "action": rng.choice(["ACCEPT", "ACCEPT", "DROP"]), "enable": int(rng.random() < .92)}
    for k in ("source", "dest"):
        if rng.random() < (.85 if k == "source" else .15):
            out[k] = name(rng, rng.choice(["+", "+", ""]), scopes) if rng.random() < .85 else rng.choice([*ADDRESSES, "0.0.0.0/0"])
    if out["action"] == "ACCEPT" and rng.random() < .6:
        out |= {"proto": "tcp", "dport": "443"}
    if rng.random() < .04:
        out["broken"] = True
    return out


def edge(rng, scopes):
    """The rules of a guest that one change of an object can close: its only ACCEPT is from a name, or a DROP from a name stands above it."""
    k, named = rng.choice(["source", "source", "dest"]), name(rng, rng.choice(["+", "+", ""]), scopes)
    https = {"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "443"}
    return [{**https, k: named}] if rng.random() < .5 else [{"type": "in", "action": "DROP", "enable": 1, k: named}, https]


def objects(rng, scopes, most):
    sets = {}
    for s in rng.sample(NAMES, rng.randint(0, most)):
        if rng.random() < .5:
            sets[s] = [{"cidr": rng.choice(["0.0.0.0/1", "128.0.0.0/1", "10.20.5.0/24", *(sc + n for n in NAMES for sc in scopes[:1])])}]
            continue
        nets = rng.sample([*ADDRESSES, *(sc + n for n in NAMES for sc in scopes[:1])], rng.choice([0, 1, 1, 2, 2, 3]))
        sets[s] = [{"cidr": c, **({"nomatch": 1} if rng.random() < .25 else {})} for c in nets]
    # an alias is no network that also stands in a set, so that no set has one twice
    return {"aliases": [{"name": a, "cidr": rng.choice(["0.0.0.0/0", "10.20.6.0/24", "10.20.7.0/24", "::/0"])} for a in sorted(rng.sample(NAMES, rng.randint(0, most)))], "entries": dict(sorted(sets.items()))}


def world(rng):
    def of_guest():
        scopes = ["", "dc/", "guest/"]
        if rng.random() < .7:
            return edge(rng, scopes)
        return [{"type": "group", "action": rng.choice(["web", "db"]), "enable": 1} if rng.random() < .4 else rule(rng, scopes) for _ in range(rng.randint(1, 3))]
    return {"dc": {**objects(rng, ["dc/"], 3), "group_rules": {g: edge(rng, ["", "dc/"]) if rng.random() < .6 else [rule(rng, ["", "dc/"]) for _ in range(rng.randint(0, 2))] for g in ("web", "db")}}, "cluster": [], "nodes": {n: [] for n in pvemock.NODES},
            "vnets": {}, "guests": {v: {**objects(rng, ["", "guest/"], 2), "rules": of_guest()} for v in GUESTS}}


def live(lab, w):
    """What the mocked Proxmox holds now: its own rows, not copies."""
    out = {**w, "dc": {k: lab.fw.dc[k] for k in ("aliases", "entries", "group_rules")}, "guests": {}}
    for v, node in GUESTS.items():
        s = lab.state(f"{node}/{v}")
        out["guests"][v] = {k: s[k] for k in ("rules", "aliases", "entries")} | {"policy": s["options"].get("policy_in", "DROP")}
    return out


def mark(w):
    """`errors` on the rows of this world, as Proxmox puts them on what it reads."""
    def rules(rows, reader, own):
        for r in rows:
            r.pop("errors", None)
            sides = {k: side(reader, r[k], own) for k in ("source", "dest") if r.get(k)}
            errors = {k: "no such alias or IP set" for k, (_, _, gone, _) in sides.items() if gone}
            if not errors and len(set().union(*(v for *_, v in sides.values()))) > 1:
                errors = {"source": "detected mixed ipv4/ipv6 addresses in rule"}
            if r.get("broken"):
                errors["dport"] = "invalid port"
            if errors:
                r["errors"] = errors

    def entries(sets, reader, own):
        for e in (e for rows in sets.values() for e in rows):
            e.pop("errors", None)
            got = reader.word(e["cidr"], own)
            if got.startswith(MISSING) or zero(got):
                e["errors"] = {"cidr": "no such alias" if got.startswith(MISSING) else "a zero prefix is not allowed in ipset entries"}
    for rows in w["dc"]["group_rules"].values():
        rules(rows, fwmodel.Reader(w), False)
    entries(w["dc"]["entries"], fwmodel.Reader(w), False)
    for g in w["guests"].values():
        rules(g["rules"], fwmodel.Reader(w, g), True)
        entries(g["entries"], fwmodel.Reader(w, g), True)


def shut(before, after):
    """The guests that accepted something and accept nothing any more. One whose rules, written out, are what they were is not closed by the change, whatever a DROP
    of one IP version makes of `surely`."""
    return {v for v in before["guests"] if closed(after, v, False) and not closed(before, v, True) and list(judged(before, v)) != list(judged(after, v))}


# ---- a request ----

def ask(rng, d, guest, named=()):
    """A random change of an alias, an IP set or an entry, or a rule: (op, method, path, body). d: the objects of the cluster or of a guest. named: names in rules;
    most changes are of one of those."""
    def pick(names):
        return rng.choice([n for n in names if n in named and rng.random() < .8] or list(names))
    digest = lambda rows: pvemock.GuestFirewalls.digest(rows) if rows else None  # noqa: E731
    kind = rng.choice(["alias", "alias", "entry", "entry", "entry", "ipset", "rule"])
    if kind == "rule":
        g = None if guest else rng.choice(["web", "db"])
        rows = d["rules"] if guest else d["group_rules"][g]
        base = "/rules" if guest else f"/groups/{g}/rules"
        verb, at = rng.choice(["add", "edit", "delete"] if rows else ["add"]), rng.randrange(len(rows) or 1)
        r = {k: v for k, v in rule(rng, ["dc/", "guest/"] if guest else ["dc/"]).items() if k != "broken"}
        body = {} if verb == "delete" else {"rule": {**r, "enable": bool(r["enable"])}}
        return f"rule_{verb}", *{"add": ("POST", base), "edit": ("PUT", f"{base}/{at}"), "delete": ("DELETE", f"{base}/{at}")}[verb], {"digest": digest(rows), **body}
    if kind == "entry":
        if not d["entries"]:
            return None
        s = pick(d["entries"])
        rows, verb = d["entries"][s], rng.choice(["add", "add", "edit", "delete", "delete"])
        cidr = rng.choice([*ADDRESSES, "0.0.0.0/1", "128.0.0.0/1", *(f"{'guest' if guest else 'dc'}/{a['name']}" for a in d["aliases"])]) if verb == "add" or not rows else rng.choice(rows)["cidr"]
        return f"entry_{verb}", {"add": "POST", "edit": "PUT", "delete": "DELETE"}[verb], f"/ipsets/{s}/entries", {
            "digest": digest(rows) or (None if verb == "add" else "a"), "cidr": cidr, **({} if verb == "delete" else {"nomatch": rng.random() < .5})}
    where, rows = {"alias": ("aliases", d["aliases"]), "ipset": ("ipsets", d["ipsets"])}[kind]
    cidr = {"cidr": rng.choice(["0.0.0.0/0", "0.0.0.0/0", "10.20.6.0/24", "10.20.7.0/24", "::/0"])} if kind == "alias" else {}
    if not rows or rng.random() < .4:
        return f"{kind}_add", "POST", f"/{where}", {"digest": digest(rows), "name": pick(NAMES), **cidr}
    old = pick([x["name"] for x in rows])
    return f"{kind}_edit", "PUT", f"/{where}/{old}", {"digest": digest(rows), **cidr, **({"rename": pick(NAMES)} if rng.random() < .4 or kind == "ipset" else {})}


def names_in(w, vmid):
    rules = [r for v in ([vmid] if vmid else w["guests"]) for r in w["guests"][v]["rules"]] + ([] if vmid else [r for rows in w["dc"]["group_rules"].values() for r in rows])
    return {r[k].rpartition("/")[2].lstrip("+") for r in rules for k in ("source", "dest") if r.get(k)}


@pytest.mark.parametrize("seed", range(4))
def test_nobody_is_closed_by_the_clusters_objects(seed):
    """Without the routes, so that there are many: app/fwuse.py on the state before the change and after it."""
    rng, asked, closings = random.Random(9500 + seed), 0, {}
    for _ in range(ROUNDS * 60):
        w = world(rng)
        for g in w["guests"].values():
            g["policy"] = rng.choice(["DROP", "DROP", "DROP", "ACCEPT"])
        mark(w)
        d = {**w["dc"], "ipsets": [{"name": n} for n in w["dc"]["entries"]]}
        got = ask(rng, d, False, names_in(w, None))
        if got is None:
            continue
        op, _, path, body = got
        parts = path.split("/")
        at = {"group" if op.startswith("rule") else "name": parts[2]} if len(parts) > 2 else {}
        new = {k: body.get(k) for k in ("name", "rename", "cidr", "nomatch")}
        rows = list(w["dc"]["group_rules"][at["group"]]) if op.startswith("rule") else []
        if op.startswith("rule"):
            pos = int(parts[4]) if len(parts) > 4 else 0
            rows[pos:pos + (op != "rule_add")] = [body["rule"]] if "rule" in body else []
            if "rule" in body and any(side(fwmodel.Reader(w), body["rule"][k], False)[2] for k in ("source", "dest") if body["rule"].get(k)):
                continue  # refused: it names what is not there
        old = at.get("name")
        have = {a["name"] for a in d["aliases"]} if op.startswith("alias") else set(d["entries"])
        if (new["rename"] or new["name"]) in have or (new["rename"] and old in names_in(w, None)) or (op == "entry_add" and any(e["cidr"] == new["cidr"] for e in d["entries"][old])):
            continue  # refused: the name is there, or the old one is used
        guests = [fwuse.Guest(v, GUESTS[v], f"g{v}", "qemu", g["rules"], g["aliases"], g["entries"], {"enable": 1, "policy_in": g["policy"]}, [{"key": "net0", "bridge": "b", "firewall": True}]) for v, g in w["guests"].items()]
        before = fwuse.State(True, groups=w["dc"]["group_rules"], ipsets=w["dc"]["entries"], aliases=w["dc"]["aliases"], guests=guests)
        after = fwuse.after(before, op, at, SimpleNamespace(**new), rows)
        gone = shut(w, {**w, "dc": {"aliases": after.aliases, "entries": after.ipsets, "group_rules": after.groups}})
        told = {g.vmid for g in fwuse.closed_by(before, after, guests)}
        assert gone <= told, "\n".join(map(str, (got, gone, told, w["dc"], *(w["guests"][v] for v in gone - told))))
        asked += len(told)
        if gone:
            closings[op] = closings.get(op, 0) + len(gone)
    print(f"seed {seed}: named {asked}, closed {closings}")
    assert sum(closings.values()) > ROUNDS and {"alias_edit", "entry_delete"} <= set(closings) and {"entry_add", "entry_edit"} & set(closings)


@pytest.mark.parametrize("seed", range(4))
def test_nobody_is_closed_without_a_question(dc, seed):  # noqa: F811
    rng, asked, closings, sent = random.Random(9400 + seed), {}, {}, 0
    for _ in range(ROUNDS):
        w = world(rng)
        put(dc, w)
        for v, node in GUESTS.items():
            dc.state(f"{node}/{v}")["options"]["policy_in"] = rng.choice(["DROP", "DROP", "DROP", "ACCEPT"])
        for _ in range(8):
            now = live(dc, w)
            mark(now)
            vmid = rng.choice([None, 251, 252])
            guest = vmid and f"{GUESTS[vmid]}/{vmid}"
            got = ask(rng, dc.fw.dc if vmid is None else dc.state(guest), vmid is not None, names_in(now, vmid))
            if got is None:
                continue
            op, method, path, body = got
            before = copy.deepcopy(now)
            where = check_body(op, path, body) if vmid else {"op": op, **({"group" if "/groups/" in path else "name": path.split("/")[2]} if path.count("/") > 1 else {}),
                                                             **({"pos": int(path.split("/")[4])} if path.count("/") > 3 else {}), **body}
            said = dc.do("POST", "/check", where, guest)
            n = len(dc.up.writes)
            if said.status_code != 200:
                r = dc.do(method, path, body, guest)
                assert (r.status_code, r.json()) == (said.status_code, said.json()) and len(dc.up.writes) == n and r.status_code < 500, (got, r.text)
                continue
            said, r = said.json(), dc.do(method, path, body, guest)
            if said["confirm_needed"]:
                assert (r.status_code, r.json()["error"]) == (409, "confirm_needed") and len(dc.up.writes) == n, (got, r.text)
                body = {**body, "confirm": {251: "web1", 252: "web2"}.get(vmid) or (body.get("name") if op.endswith("_add") and op != "entry_add" and op != "rule_add" else path.split("/")[2])}
                r = dc.do(method, path, body, guest)
                asked[op] = asked.get(op, 0) + 1
            assert r.status_code == 200, (got, r.text)
            sent += 1
            after = copy.deepcopy(live(dc, w))
            gone = shut(before, after)
            told = ({vmid} if said["confirm_needed"] else set()) if vmid else {g["vmid"] for g in said["closes"]}
            assert gone <= told, "\n".join(map(str, (got, vmid, gone, said, before["dc"], *(before["guests"][v] for v in gone - told))))
            for _ in gone:
                closings[(op, bool(vmid))] = closings.get((op, bool(vmid)), 0) + 1
    print(f"seed {seed}: sent {sent}, asked {asked}, closed {closings}")
    assert sent > ROUNDS * 3 and closings


def test_the_model_notices_each_way_to_close():
    """The model itself: a guest that accepts something, and one change of an object after which it does not."""
    https, drop = {"type": "in", "action": "ACCEPT", "enable": 1, "dport": "443"}, {"type": "in", "action": "DROP", "enable": 1}

    def at(rules, aliases=(), entries=None, own=None):
        return {"dc": {"aliases": [{"name": n, "cidr": c} for n, c in aliases], "entries": entries or {}, "group_rules": {}}, "guests": {1: {"rules": rules, "aliases": [], "entries": {}, "policy": "DROP", **(own or {})}}}
    a = {"cidr": "10.20.5.0/24"}
    for rules, before, after in (
            ([{**https, "source": "+s"}], ((), {"s": [a]}), ((), {"s": []})), ([{**https, "source": "+s"}], ((), {"s": [a]}), ((), {"s": [{**a, "nomatch": 1}]})),
            ([{**https, "source": "+s"}], ([("x", "10.20.5.0/24")], {"s": [{"cidr": "x"}]}), ([("x", "0.0.0.0/0")], {"s": [{"cidr": "x"}]})),
            ([{**drop, "source": "x"}, https], ([("x", "10.20.5.0/24")],), ([("x", "0.0.0.0/0")],)), ([{**drop, "source": "x"}, https], ((),), ([("x", "0.0.0.0/0")],)),
            ([{**drop, "source": "+s"}, https], ((), {"s": [{"cidr": "0.0.0.0/1"}]}), ((), {"s": [{"cidr": "0.0.0.0/1"}, {"cidr": "128.0.0.0/1"}]}))):
        assert not closed(at(rules, *before), 1, True) and closed(at(rules, *after), 1, False), (rules, after)
