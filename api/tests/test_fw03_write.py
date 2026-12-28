# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 3: the routes of the cluster's security groups, aliases and IP sets (app/fwcluster.py) against the mocked cluster: what is sent, that nothing is
sent which reaches a node, for random clusters and requests, and what the page reads afterwards. The answers are in test_fw03_contract.py."""
import asyncio
import copy
import random

import httpx
import pytest

from app import activity, fwcluster, fwwrite, pve_ops
from tests import apidoc, pvemock
from tests.fwlab import WEB1, WEB2, dc, make_dc  # noqa: F401  (fixtures)
from tests.test_fw02_write import CT, INTERFACES, RULE, VM, agent, every, lab, make_lab  # noqa: F401
from tests.test_fw03_contract import GUESTS, REQUESTS, check_body, request
from tests.test_fw03_use import POOL, group, independent, random_rule, spell

OFTEN = ("group_add", "alias_add", "ipset_add", "entry_add", "rule_add")


def calls(lab):  # noqa: F811
    """(method, path, parameters) of everything sent with the ops token."""
    return [(m, p, params) for m, p, params in lab.up.ops_calls()]


# ---- each route once ----

SUPPLIERS = "$ipset:suppliers"
SENT = {
    "group_add": ("POST", "groups", {"group": "dns", "comment": "Name servers"}),
    "group_edit": ("POST", "groups", {"group": "webservers", "rename": "webservers", "comment": "Later", "digest": "$groups"}),
    "group_delete": ("DELETE", "groups/spare", {}),
    "rule_add": ("POST", "groups/webservers", {"type": "in", "action": "ACCEPT", "enable": "1", "proto": "tcp", "source": "+dc/suppliers", "dport": "443", "log": "nolog", "comment": "Web"}),
    "rule_edit": ("PUT", "groups/webservers/2", {"type": "in", "action": "ACCEPT", "enable": "1", "proto": "tcp", "source": "+dc/suppliers", "dport": "443", "log": "nolog", "comment": "Web",
                                                 "delete": "macro,dest,sport,iface", "digest": "$group:webservers"}),
    "rule_move": ("PUT", "groups/webservers/0", {"moveto": "2", "digest": "$group:webservers"}),
    "rule_delete": ("DELETE", "groups/webservers/1", {"digest": "$group:webservers"}),
    "alias_add": ("POST", "aliases", {"name": "shop", "cidr": "10.20.0.90", "comment": "The shop"}),
    "alias_edit": ("PUT", "aliases/spare", {"cidr": "10.20.0.91", "comment": "Later", "rename": "extra", "digest": "$aliases"}),
    "alias_delete": ("DELETE", "aliases/spare", {"digest": "$aliases"}),
    "ipset_add": ("POST", "ipset", {"name": "contractors", "comment": "Contractors"}),
    "ipset_edit": ("POST", "ipset", {"rename": "printers", "name": "later", "comment": "Later", "digest": "$ipsets"}),
    "ipset_delete": ("DELETE", "ipset/printers", {}),
    "entry_add": ("POST", "ipset/suppliers", {"cidr": "10.20.3.0/24", "nomatch": "0", "comment": "Third"}),
    "entry_edit": ("PUT", "ipset/suppliers/10.20.5.0%2F24", {"nomatch": "1", "digest": SUPPLIERS}),
    "entry_delete": ("DELETE", "ipset/suppliers/10.20.5.0%2F24", {"digest": SUPPLIERS}),
}


@pytest.mark.parametrize("op", REQUESTS)
def test_one_call(dc, op):  # noqa: F811
    digests = dc.digests()
    assert request(dc, op).status_code == 200
    (method, path, params), = dc.sent()  # checked against the reference there
    want = {k: digests[v[1:]] if v.startswith("$") else v for k, v in SENT[op][2].items()}
    assert (method, path, {k: v for k, v in params.items() if v != ""}) == (*SENT[op][:2], want)
    assert dc.up.writes[0].url.path.startswith("/api2/json/cluster/firewall/")
    line = dc.audit()[-1]
    assert line["target"] == {k: v for k, v in check_body(op, REQUESTS[op][1], {}).items() if k != "op"}


def test_a_name_is_sent_in_lower_case_and_found_in_any(dc):  # noqa: F811
    assert request(dc, "group_add", over={"name": "DNS"}).status_code == 200 and dc.sent()[0][2]["group"] == "dns"
    assert request(dc, "group_edit", tail="/groups/WebServers").status_code == 200 and dc.sent()[1][2]["group"] == "webservers"
    assert request(dc, "rule_delete", tail="/groups/WebServers/rules/1").status_code == 200 and dc.sent()[2][1] == "groups/webservers/1"
    assert request(dc, "ipset_edit", tail="/ipsets/PRINTERS", over={"rename": None}).status_code == 200 and dc.sent()[3][2]["name"] == "printers"
    assert request(dc, "rule_add", over={"rule": {"type": "in", "action": "DROP", "enable": True, "source": "dc/office", "proto": "udp"}}).status_code == 200


def test_a_comment_is_removed(dc):  # noqa: F811
    assert request(dc, "group_edit", over={"comment": None}).status_code == 200
    assert dc.up.writes[0].content.decode().count("comment=&") == 1 and "comment" not in dc.dc["groups"][2]


def test_viewers_read_and_do_not_check(make_dc):  # noqa: F811
    lab = make_dc(role="viewer")  # noqa: F811
    assert lab.do("GET", "/objects").status_code == 200 and lab.do("GET", "/choices").status_code == 200
    assert request(lab, "group_add", check=True).status_code == 403


# ---- pve_ops: what these functions cannot send ----

@pytest.mark.parametrize("call", [
    lambda o: pve_ops.fw_rule_add(o, None, pve_ops.FwCluster(), {"type": "in", "action": "ACCEPT", "enable": 1}),  # the rules of the cluster itself
    lambda o: pve_ops.fw_rule_add(o, None, pve_ops.FwCluster("../rules"), {"type": "in", "action": "ACCEPT", "enable": 1}),
    lambda o: pve_ops.fw_rule_delete(o, None, pve_ops.FwCluster("x"), 0, "a"), lambda o: pve_ops.fw_options_set(o, None, pve_ops.FwCluster(), {"enable": True}, [], "a"),
    lambda o: pve_ops.fw_group_add(o, None, "a/b", None), lambda o: pve_ops.fw_group_delete(o, None, "rules/0"), lambda o: pve_ops.fw_group_comment(o, None, "", None, "a"),
    lambda o: pve_ops.fw_rule_add(o, None, pve_ops.FwCluster("web"), {"type": "in", "action": "ACCEPT", "enable": 1, "pos": 0})])
def test_what_cannot_be_sent(call):
    class Ops:
        async def call(self, *a, **kw):
            raise AssertionError(a)
    with pytest.raises(ValueError):
        asyncio.run(call(Ops()))


# ---- the lockout guard ----

def test_every_node_is_looked_at(dc):  # noqa: F811
    for n in pvemock.NODES:
        dc.paths = {f"/nodes/{n}/firewall/options": {"nftables": 1, "digest": "x"}}
        assert request(dc, "alias_add").json()["reason"].startswith(f"{n} uses the nftables firewall")
        dc.paths = {f"/nodes/{n}/firewall/rules": [{**group("webservers", enable=0), "pos": 0, "digest": "x"}]}
        assert {"level": "node", "node": n, "vnet": None, "pos": 0, "via": []}.items() <= dc.fire(tail="/objects")["groups"][2]["uses"]["rules"][0].items()
        assert request(dc, "rule_delete").json()["check"] == "guard_not_set"  # phase 4: it reaches a node, and this cluster has no admin_sources
    assert dc.sent() == []


READS = ["/cluster/firewall/groups", "/cluster/firewall/groups/backup-clients", "/cluster/firewall/aliases", "/cluster/firewall/ipset", "/cluster/firewall/ipset/printers", "/cluster/sdn/vnets",
         *(f"/nodes/node2/qemu/227/firewall/{x}" for x in ("options", "rules", "aliases", "ipset"))]


@pytest.mark.parametrize("answer", [500, 403, httpx.ReadTimeout("x"), {"not": "a list"}, [7], None])
@pytest.mark.parametrize("path", READS)
def test_one_read_that_fails_stops_every_change(dc, path, answer):  # noqa: F811
    """Whatever the object is, also one that nobody uses."""
    if path.endswith("options"):
        answer = [7] if isinstance(answer, dict) else answer
    real = dc.over
    dc.up.override = lambda p, params: ((_ for _ in ()).throw(answer) if isinstance(answer, Exception) else (answer, {"data": None}) if isinstance(answer, int) else (200, {"data": answer})) \
        if p == path else real(p, params)
    for op in ("alias_add", "rule_add", "ipset_delete"):
        r = request(dc, op)
        assert (r.status_code, r.json().get("check")) == (409, "usage_unknown"), r.text
    assert dc.sent() == []


def test_a_guest_that_makes_no_sense_is_not_left_out(dc):  # noqa: F811
    dc.up.cluster.resources.append({"type": "qemu", "vmid": "12", "node": "node1", "status": "running"})
    r = request(dc, "alias_add")
    assert (r.status_code, r.json()["check"]) == (409, "usage_unknown") and dc.sent() == []


def test_the_cluster_option_cannot_be_read(dc):  # noqa: F811
    for answer, status in ((500, 503), ({"enable": "perhaps"}, 502), (403, 502)):
        dc.paths = {"/cluster/firewall/options": answer}
        assert request(dc, "alias_add").status_code == status
    assert dc.sent() == []


@pytest.mark.parametrize("kind", ["qemu", "lxc"])
def test_overvisors_own_guest_among_many(dc, kind):  # noqa: F811
    """The last guest that uses it, through an IP set of the guest's own that no rule names; and one that cannot be told does not hide it."""
    g = dc.fw.state("node5", "lxc", 250) if kind == "lxc" else dc.state("node4/266")
    g["ipsets"].append({"name": "mine"})
    g["entries"]["mine"] = [{"cidr": "dc/spare"}]
    dc.state()["rules"].append({"type": "in", "action": "ACCEPT", "enable": 0, "source": "spare"})
    eth = {"name": "eth0", "ip-addresses": [{"ip-address": "10.20.0.50", "prefix": 24, "ip-address-type": "inet"}]}
    dc.paths = {INTERFACES[CT]: [eth]} if kind == "lxc" else {"/nodes/node4/qemu/266/agent/network-get-interfaces": agent("10.20.0.50")}
    dc.paths[INTERFACES[VM]] = 500
    for op, over in (("alias_edit", {"rename": None}), ):
        r = request(dc, op, over=over).json()
        assert r["check"] == "console_guest" and r["reason"].startswith(f"Guest {'250 (proxy1)' if kind == 'lxc' else '266 (queue2)'} uses it. ")
    assert dc.sent() == []


def test_a_stopped_guest_and_one_that_is_stated_elsewhere(make_dc):  # noqa: F811
    lab = make_dc(console_guest=205)  # noqa: F811
    lab.paths = {INTERFACES[VM]: 500, "/nodes/node5/qemu/252/status/current": {"status": "stopped"}}
    assert request(lab, "rule_delete").status_code == 200  # the admin has said where Overvisor runs
    assert lab.audit()[-1]["result"] == {"status": 200, "guard": "passes", "basis": "stated"}


def test_an_endpoint_given_by_name(dc, monkeypatch):  # noqa: F811
    monkeypatch.setattr(fwwrite, "own_addresses", lambda endpoints: None)
    assert request(dc, "rule_delete").json()["check"] == "console_guest_unknown" and request(dc, "alias_add").status_code == 200


# ---- no change reaches a node ----

def effective(state) -> list:
    """Every rule that a node applies, with all that it names written out: the rules of the cluster and of the nodes, a group's in the place of the rule that
    names it, an IP set as its entries, an alias as its address; and what Proxmox itself uses on every node. Stated here again, without app/fwuse.py."""
    d = state["dc"]
    alias = {a["name"].lower(): a["cidr"] for a in d["aliases"]}
    sets = {n.lower(): rows for n, rows in d["entries"].items()}

    def address(text):
        name = text.lower().removeprefix("dc/")
        return alias.get(name, f"no alias {name}") if name[:1].isalpha() and "/" not in name else text

    def in_set(name):
        return [(address(e["cidr"]), e.get("nomatch", 0)) for e in sets[name]] if name in sets else f"no set {name}"

    def side(text):
        return None if text is None else [in_set(p[1:].lower().removeprefix("dc/")) if p[0] == "+" else address(p) for p in text.split(",")]

    def out(r):
        if r["type"] == "group":
            rows = {n.lower(): x for n, x in d["group_rules"].items()}.get(r["action"].lower())
            return [r["enable"], r.get("iface"), "no group" if rows is None else [out(x) for x in rows]]
        return [{k: v for k, v in r.items() if k not in ("comment", "digest", "pos", "ipversion", "errors")}, side(r.get("source")), side(r.get("dest"))]
    return [[out(r) for r in rows] for rows in (state["cluster"], *state["nodes"].values(), *state["vnets"].values())] + [
        sorted(map(str, in_set("management"))), sorted(map(str, in_set("blacklist"))), alias.get("local_network")]


def fill(lab, rng):  # noqa: F811
    """A random cluster into the mocked one: the objects of the cluster, its rules, those of the nodes, of a VNet, and of three guests."""
    fw, d = lab.fw, lab.fw.dc
    calm = rng.random() < .5

    def rules(level, n=2):
        return [random_rule(rng, level) for _ in range(rng.randint(0, n))]

    def entries():
        return [{"cidr": c} for c in {rng.choice(["10.20.0.5", "10.20.7.0/24", spell(rng, rng.choice(POOL))]) for _ in range(rng.randint(0, 2))}]
    d["groups"] = [{"group": g} for g in sorted(rng.sample(POOL, rng.randint(1, 4)))]
    d["group_rules"] = {g["group"]: [r for r in rules("group", 3) if r["type"] != "forward"] for g in d["groups"]}
    d["aliases"] = [{"name": a, "cidr": rng.choice(["10.20.0.5", "10.20.6.0/24", "2001:db8::5"])} for a in sorted(rng.sample(POOL, rng.randint(1, 4)))]
    d["ipsets"] = [{"name": s} for s in sorted(rng.sample(POOL, rng.randint(1, 4)))]
    d["entries"] = {s["name"]: entries() for s in d["ipsets"]}
    place = {"cluster": [] if calm else rules("cluster"), "nodes": {n: [] if calm or rng.random() < .6 else rules("cluster") for n in pvemock.NODES},
             "vnets": {"vnet1": rules("vnet", 1) if rng.random() < .2 else []}}
    rows = lambda x: [{**r, "pos": i, "digest": "x"} for i, r in enumerate(x)]  # noqa: E731
    lab.paths = {"/cluster/firewall/rules": rows(place["cluster"]), "/cluster/sdn/vnets": [{"vnet": "vnet1", "zone": "z", "type": "vnet"}],
                 "/cluster/sdn/vnets/vnet1/firewall/rules": rows(place["vnets"]["vnet1"]), **{f"/nodes/{n}/firewall/rules": rows(r) for n, r in place["nodes"].items()}}
    for g in (VM, "node5/252", "node3/205"):
        mine = lab.state(g)
        sets = rng.sample(POOL, rng.randint(0, 2))
        mine.update(options={"enable": 1}, rules=rules("guest", 3), aliases=[{"name": a, "cidr": "10.20.0.9"} for a in rng.sample(POOL, rng.randint(0, 2))],
                    ipsets=[{"name": s} for s in sets], entries={s: entries() for s in sets})
    return place


def change(rng, d):
    """A random request that has the right digest and mostly a sensible body: (op, path, body)."""
    first = lambda x: pvemock.GuestFirewalls.digest(x) if x else None  # noqa: E731
    has = {"group": d["groups"], "rule": d["groups"], "alias": d["aliases"], "ipset": d["ipsets"], "entry": d["ipsets"]}
    op = rng.choice([o for o in (*REQUESTS, *OFTEN) if has[o.split("_")[0]] or o in ("group_add", "alias_add", "ipset_add")])
    kind = op.split("_")[0]
    fresh, old = rng.choice(POOL + ["fresh1"]), rng.choice([*{"group": d["group_rules"], "rule": d["group_rules"], "ipset": d["entries"], "entry": d["entries"], "alias": [a["name"] for a in d["aliases"]]}[kind], *([] if has[kind] else ["none"])])
    spelled = rng.choice([old, old, old.upper()])
    cidr = rng.choice(["10.20.0.77", "10.20.8.0/24", "2001:db8::7", *(f"dc/{a['name']}" for a in d["aliases"])])
    if kind == "rule":
        rows, base = d["group_rules"][old], f"/groups/{spelled}/rules"
        named = [f"+dc/{s}" for s in d["entries"]] + [f"dc/{a['name']}" for a in d["aliases"]]
        rule = {"type": rng.choice(["in", "out"]), "action": rng.choice(["ACCEPT", "DROP"]), "enable": rng.random() < .8, **({"source": rng.choice(named)} if named and rng.random() < .6 else {"proto": "tcp", "dport": str(rng.randint(1, 9999))})}
        pos = rng.randrange(max(len(rows), 1))
        tail, body = {"rule_add": (base, {"rule": rule}), "rule_edit": (f"{base}/{pos}", {"rule": rule}), "rule_move": (f"{base}/{pos}/move", {"to": rng.randrange(max(len(rows), 1))}), "rule_delete": (f"{base}/{pos}", {})}[op]
        return op, tail, {"digest": first(rows) or ("a" if op != "rule_add" else None), **body, "confirm": old}
    if kind == "entry":
        rows = d["entries"][old]
        cidr = cidr if op == "entry_add" or not rows else rng.choice(rows)["cidr"]
        return op, f"/ipsets/{spelled}/entries", {"digest": first(rows) or ("a" if op != "entry_add" else None), "cidr": cidr, **({} if op == "entry_delete" else {"nomatch": rng.random() < .3})}
    where, rows = {"group": ("groups", d["groups"]), "alias": ("aliases", d["aliases"]), "ipset": ("ipsets", d["ipsets"])}[kind]
    body = {"digest": first(rows)}
    if op.endswith("_add"):
        return op, f"/{where}", {**body, "name": fresh, **({"cidr": cidr if cidr[0] != "d" else "10.20.0.8"} if kind == "alias" else {})}
    if op.endswith("_delete"):
        return op, f"/{where}/{spelled}", {**body, "confirm": old}
    return op, f"/{where}/{spelled}", {**body, "comment": "x", **({"cidr": cidr if cidr[0] != "d" else "10.20.0.8"} if kind == "alias" else {}), **({"rename": fresh} if kind != "group" and rng.random() < .5 else {})}


METHOD = {op: REQUESTS[op][0] for op in REQUESTS}


@pytest.mark.parametrize("seed", range(8))
def test_no_change_is_sent_after_which_a_node_filters_differently(dc, seed):  # noqa: F811
    """Random clusters, random requests. Every write that Proxmox got is compared on the whole set of rules that reach a node, before and after; and the other
    way round, no request is refused for reaching a node when it does not: enough of both are seen. This cluster has no admin_sources (phase 4), so what
    reaches a node is `guard_not_set`."""
    rng, sent, refused = random.Random(6300 + seed), 0, {}
    for _ in range(12):
        place = fill(dc, rng)
        for _ in range(5):
            op, tail, body = change(rng, dc.dc)
            before = copy.deepcopy(dc.dc)
            n = len(dc.up.writes)
            r = dc.do(METHOD[op], tail, body)
            if r.status_code == 200:
                sent += 1
                assert len(dc.up.writes) == n + 1
                assert effective({"dc": before, **place}) == effective({"dc": dc.dc, **place}), (op, tail, body, before, place)
            else:
                assert len(dc.up.writes) == n and dc.dc == before, r.text
                why = r.json().get("check") or r.json()["error"]
                refused[why] = refused.get(why, 0) + 1
    assert sent >= 8 and refused.get("guard_not_set", 0) >= 8, (sent, refused)


def test_the_comparison_notices_a_change():
    """`effective` itself: each kind of change below a rule of a node makes a difference."""
    dc_ = {"aliases": [{"name": "a1", "cidr": "10.20.0.1"}], "entries": {"s1": [{"cidr": "dc/a1"}], "management": [{"cidr": "a1"}]}, "group_rules": {"web": [{"type": "in", "action": "ACCEPT", "enable": 1, "source": "+S1"}]}}
    place = {"cluster": [], "nodes": {"node1": [group("Web")]}, "vnets": {}}
    was = effective({"dc": dc_, **place})
    for path, value in ((("aliases", 0, "cidr"), "10.20.0.2"), (("entries", "s1"), []), (("entries", "management"), []), (("group_rules", "web"), []), (("group_rules", "web", 0, "action"), "DROP")):
        other = copy.deepcopy(dc_)
        at = other
        for k in path[:-1]:
            at = at[k]
        at[path[-1]] = value
        assert effective({"dc": other, **place}) != was, path


@pytest.mark.parametrize("seed", range(2))
def test_random_requests_are_answered_as_an_independent_reading_says(dc, seed):  # noqa: F811
    """The page's `uses` for every object of random clusters."""
    from app import fwuse
    rng = random.Random(77 + seed)
    for _ in range(12):
        place = fill(dc, rng)
        d = dc.fire(tail="/objects")
        guests = [fwuse.Guest(int(g.split("/")[1]), "n", "g", "qemu", s["rules"], s["aliases"], s["entries"]) for g in (VM, "node5/252", "node3/205") for s in [dc.state(g)]]
        others = {248}  # stock1 names a group that the example does not have
        state = fwuse.State(True, place["cluster"], place["nodes"], place["vnets"], dc.dc["group_rules"], dc.dc["entries"], guests)
        for where, field, kind in (("groups", "group", "group"), ("aliases", "name", "alias"), ("ipsets", "name", "ipset")):
            for row in d[where]:
                nodes, vnets, users = independent(state, (kind, row[field].lower()))
                got = {x["level"] for x in row["uses"]["rules"]}
                assert (bool(got - {"vnet"}), "vnet" in got, {g["vmid"] for g in row["uses"]["guests"]} - others) == (nodes, vnets, users), (kind, row, place)


# ---- what is refused in the last moment ----

def test_the_state_afterwards_is_looked_at_too(dc, monkeypatch):  # noqa: F811
    """Today no request makes something else use an object, so the second look never finds more. It would refuse."""
    from app import fwuse
    real = fwuse.after

    def after(*a):
        s = real(*a)
        s.cluster = [group("webservers")]
        return s
    monkeypatch.setattr(fwuse, "after", after)
    r = request(dc, "rule_add")
    assert r.json()["check"] == "guard_not_set" and dc.sent() == [] and dc.audit()[-1]["result"]["guard"] == "guard_not_set"


# ---- one after the other ----

def test_turns():
    async def run():
        t, log = fwwrite.Turns(), []

        async def write(name, vmid, hold=3):
            async with t.take(vmid):
                log.append(f"+{name}")
                for _ in range(hold):
                    await asyncio.sleep(0)
                log.append(f"-{name}")
        a = [asyncio.create_task(write(*x)) for x in (("a1", 1), ("b1", 2), ("a2", 1), ("dc", None), ("b2", 2))]
        await asyncio.sleep(0)
        lost = asyncio.create_task(write("lost", None))
        await asyncio.sleep(0)
        lost.cancel()
        await asyncio.gather(*a, lost, return_exceptions=True)
        return t, log
    t, log = asyncio.run(run())
    assert not t._guests and not t._cluster and "+lost" not in log and len(log) == 10
    inside = set()
    for x in log:  # the cluster's alone, one guest's never twice, two guests at a time
        if x[0] == "+":
            assert not inside if x == "+dc" else "dc" not in inside and x[1] not in {y[0] for y in inside}
            inside.add(x[1:])
        else:
            inside.remove(x[1:])
    assert log.index("+b1") < log.index("-a1")


# ---- the page afterwards, and the audit ----

def test_the_pages_forget_what_they_read(dc):  # noqa: F811
    """A guest's choices name the cluster's aliases, and its rules can have an error because of one."""
    names = lambda: [r["name"] for r in dc.do("GET", "/choices", guest=VM).json()["data"]["refs"]]  # noqa: E731
    dc.fire(VM), names()
    assert request(dc, "alias_add").status_code == 200
    assert "shop" in names() and "shop" in [a["name"] for a in dc.do("GET", "").json()["data"]["aliases"]] and "shop" in [a["name"] for a in dc.do("GET", "/objects").json()["data"]["aliases"]]


def test_the_answer_does_not_wait_for_the_pages_data(dc):  # noqa: F811
    """Nothing is read after the change was saved, so it is also `ok` when nothing can be read any more."""
    after = []
    dc.up.hook = lambda q: dc.paths.update({"/cluster/firewall/options": 500}) or after.append(q) if q.method != "GET" or after else None
    r = request(dc, "alias_add")  # the digests are read before
    assert (r.status_code, r.json()) == (200, {"ok": True, "firewall": None, "objects": None}) and len(after) == 1


@pytest.mark.parametrize("op, before, want", [("rule_add", True, "passes"), ("rule_add", False, "not known"), ("alias_add", True, "not known"), ("ipset_delete", True, "passes")])
def test_the_attempt_line(dc, op, before, want):  # noqa: F811
    if before:
        dc.fire(tail="/objects")
    request(dc, op)
    first = [x for x in dc.audit() if x["phase"] == "attempt"][0] if "phase" in dc.audit()[0] else dc.audit()[0]
    assert first["params"]["guard"] == want


def test_the_attempt_line_has_the_refusal_the_page_showed(dc):  # noqa: F811
    dc.fire(tail="/objects")
    request(dc, "alias_edit", tail="/aliases/office", over={"rename": None})
    assert dc.audit()[0]["params"]["guard"] == "guard_not_set"


def test_every_route_has_words_on_the_activity_page():
    words = {op: activity.action_of(m, "/api/v1/firewall" + {"group_add": "/groups", "group_edit": "/groups/{group}", "group_delete": "/groups/{group}", "rule_add": "/groups/{group}/rules",
             "rule_edit": "/groups/{group}/rules/{pos}", "rule_move": "/groups/{group}/rules/{pos}/move", "rule_delete": "/groups/{group}/rules/{pos}", "alias_add": "/aliases", "ipset_add": "/ipsets",
             "alias_edit": "/aliases/{name}", "alias_delete": "/aliases/{name}", "ipset_edit": "/ipsets/{name}", "ipset_delete": "/ipsets/{name}"}.get(op, "/ipsets/{name}/entries"), {})
             for op, (m, _, _) in REQUESTS.items()}
    assert len(set(words.values())) == 16 and all(w.startswith(("security group", "cluster alias", "cluster IP set")) for w in words.values()), words


def test_nothing_else_is_ever_named_in_a_call(dc):  # noqa: F811
    """What app/fwcluster.py can send at all, by the reference: only below groups, aliases and ipset, and no `force`."""
    for op in fwcluster.OPS:
        request(dc, op)
    for m, path, params in calls(dc):
        assert path.split("/")[1:3] == ["cluster", "firewall"] and path.split("/")[3] in ("groups", "aliases", "ipset") and "force" not in params
        assert apidoc.check_call(m, path.replace("10.20.5.0/24", "10.20.5.0%2F24"), params) == [] and params.get("rename") in (None, params.get("group"), "printers", "extra")
    assert len(calls(dc)) >= 14


# ---- a guest's new alias that takes the place of the cluster's ----

TAKES = {"error": "in_use", "detail": "This name is still used by rule 0: there it means the cluster's alias, and would mean this guest's instead", "used_by": [{"rule": 0}]}


@pytest.mark.parametrize("source", ["office", "OFFICE", "10.20.0.1,office"])
@pytest.mark.parametrize("over", [{"name": "office"}, {"name": "Office", "cidr": "2001:db8::1"}])
def test_a_guests_alias_that_takes_the_place_of_the_clusters(lab, source, over):  # noqa: F811
    lab.state()["rules"].insert(0, {"type": "in", "action": "ACCEPT", "enable": 0, "source": source})
    add = {"digest": lab.digests()["aliases"], "cidr": "10.20.0.90", **over}
    new = {"digest": add["digest"], "cidr": "10.20.0.81", "rename": over["name"]}
    for method, tail, body, op in (("POST", "/aliases", add, "alias_add"), ("PUT", "/aliases/spare", new, "alias_edit")):
        for r in (lab.do(method, tail, body), lab.do("POST", "/check", {"op": op, **({"name": "spare"} if op == "alias_edit" else {}), **body})):
            assert (r.status_code, r.json()) == (409, TAKES), r.text
    assert lab.sent() == []


@pytest.mark.parametrize("name, source", [("office", "dc/office"), ("office", "guest/office"), ("office", "+office"), ("other", "other"), ("shop", "office")])
def test_and_when_it_does_not(lab, name, source):  # noqa: F811
    """With a scope, as an IP set, or a name that the cluster has no alias of: a rule that has done nothing so far."""
    lab.state()["rules"].insert(0, {"type": "in", "action": "ACCEPT", "enable": 1, "dest": source})
    assert lab.do("POST", "/aliases", {"digest": lab.digests()["aliases"], "name": name, "cidr": "10.20.0.90"}).status_code == 200


def test_the_clusters_aliases_are_read_only_when_they_matter(lab):  # noqa: F811
    lab.paths = {"/cluster/firewall/aliases": 500}
    body = {"digest": lab.digests()["aliases"], "name": "office", "cidr": "10.20.0.90"}
    assert lab.do("POST", "/aliases", body).status_code == 200  # no rule names it: phase 2's reads
    lab.state()["rules"].insert(0, {"type": "in", "action": "ACCEPT", "enable": 1, "dest": "office2"})
    assert lab.do("POST", "/aliases", {"digest": lab.digests()["aliases"], "name": "office2", "cidr": "10.20.0.90"}).status_code == 503


assert GUESTS and WEB1 and WEB2 and RULE and every  # names other tests of this phase import from here
