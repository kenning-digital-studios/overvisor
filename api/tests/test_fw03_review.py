# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 3, the independent review of the API half. Its 16 strict xfails lost their marks with
fix round 1: where one stood, a comment says what was found. The random comparison is in test_fw03_review_model.py."""
import asyncio
import json
import threading
from contextlib import asynccontextmanager

import httpx
import pytest

from app import fwstate, fwuse, fwview, fwwrite
from app.pve import PveClient
from app.pve_ops import PveOpsClient
from tests import pvemock
from tests.fwlab import WEB1, dc, make_dc  # noqa: F401  (fixtures)
from tests.test_fw02_write import VM, lab, make_lab  # noqa: F401
from tests.test_fw03_contract import REQUESTS, request

ACCEPT, DROP = {"type": "in", "action": "ACCEPT", "enable": 1}, {"type": "in", "action": "DROP", "enable": 1}
HTTPS = {**ACCEPT, "proto": "tcp", "dport": "443"}


def rules_of_web1(lab, *rules):  # noqa: F811
    s = lab.state()
    s["rules"][:] = [dict(r) for r in rules]
    s["options"].update(enable=1, policy_in="DROP")
    return s


# ---- the typed name, for a change of an alias or an IP set ----

CLOSING = {
    "the last entry of the only source is deleted": (HTTPS | {"source": "+dc/suppliers"},), "it becomes an exception": (HTTPS | {"source": "+dc/suppliers"},),
    "an alias in that set gets a prefix of 0, which Proxmox leaves out of a set": (HTTPS | {"source": "+dc/suppliers"},),
    "the alias of a DROP is every address": (DROP | {"source": "dc/spare"}, HTTPS), "a new alias of every address wakes a DROP": (DROP | {"source": "dc/shop", "errors": {"source": "no such alias"}}, HTTPS),
    "the set of a DROP becomes every address": (DROP | {"source": "+dc/suppliers"}, HTTPS), "a new DROP in the group from an alias of every address": ({"type": "group", "action": "webservers", "enable": 1}, HTTPS)}


def close(lab, how):  # noqa: F811
    d, every = lab.dc, "0.0.0.0/0"
    d["entries"]["suppliers"] = [{"cidr": {"an alias in that set gets a prefix of 0, which Proxmox leaves out of a set": "dc/partners", "the set of a DROP becomes every address": "0.0.0.0/1"}.get(how, "10.20.5.0/24")}]
    if how.startswith("a new DROP"):
        next(a for a in d["aliases"] if a["name"] == "spare")["cidr"] = every
    return {"the last": ("entry_delete", None, {}), "it becom": ("entry_edit", None, {}), "an alias": ("alias_edit", "/aliases/partners", {"rename": None, "cidr": every}),
            "the alia": ("alias_edit", None, {"rename": None, "cidr": every}), "a new al": ("alias_add", None, {"cidr": every}), "the set ": ("entry_add", None, {"cidr": "128.0.0.0/1"}),
            "a new DR": ("rule_add", None, {"rule": {"type": "in", "action": "DROP", "enable": True, "source": "dc/spare"}})}[how[:8]]


# was a strict xfail: a change of an alias or of an IP set closes a guest and nobody is asked
@pytest.mark.parametrize("how", CLOSING)
def test_a_guest_that_is_closed_through_an_alias_or_a_set(dc, how):  # noqa: F811
    rules_of_web1(dc, *CLOSING[how])
    op, tail, over = close(dc, how)
    said = request(dc, op, True, tail, over)
    r = request(dc, op, False, tail, over)
    assert dc.sent() == [] and (r.status_code, r.json()["error"]) == (409, "confirm_needed") and WEB1 in r.json()["closes"]
    assert said.json()["confirm_needed"] is True and WEB1 in said.json()["closes"]


@pytest.mark.parametrize("how", CLOSING)
def test_the_guest_is_at_least_named(dc, how):  # noqa: F811
    """What `check` does say in each of these: that web1 uses the object."""
    rules_of_web1(dc, *CLOSING[how])
    op, tail, over = close(dc, how)
    r = request(dc, op, True, tail, over)
    assert r.status_code == 200 and WEB1 in r.json()["guests"], r.text


def test_a_source_of_every_address_written_out_is_noticed(dc):  # noqa: F811
    rules_of_web1(dc, {"type": "group", "action": "webservers", "enable": 1}, HTTPS)
    for source in ("0.0.0.0/0", "0.0.0.0/1,128.0.0.0/1", "0.0.0.0-255.255.255.255"):
        r = request(dc, "rule_add", over={"rule": {"type": "in", "action": "DROP", "enable": True, "source": source}})
        assert r.json()["error"] == "confirm_needed" and WEB1 in r.json()["closes"], source


# ---- a guest's own IP set or alias that takes the place of the cluster's ----

# was a strict xfail: an IP set of the guest takes the place of the cluster's without a question
@pytest.mark.parametrize("rule", [HTTPS | {"source": "+suppliers"}, DROP | {"source": "+suppliers"}, HTTPS | {"dest": "+suppliers"}], ids=["it closes the guest", "it lets the blocked in", "dest"])
@pytest.mark.parametrize("op", ["ipset_add", "ipset_edit"])
def test_a_guests_set_that_takes_the_place_of_the_clusters(dc, op, rule):  # noqa: F811
    s = rules_of_web1(dc, rule, {**HTTPS, "enable": 0})
    if op == "ipset_edit":
        s["ipsets"].append({"name": "mine"})
        s["entries"]["mine"] = []
    d = {"digest": dc.digests(VM)["ipsets"]}
    r = dc.do("POST", "/ipsets", {**d, "name": "suppliers"}, guest=VM) if op == "ipset_add" else dc.do("PUT", "/ipsets/mine", {**d, "rename": "suppliers"}, guest=VM)
    assert dc.sent() == [] and (r.status_code, r.json()["error"], r.json()["used_by"]) == (409, "in_use", [{"rule": 0}])


# was a strict xfail: the check of a new alias looks at the guest's rules only, not at the entries of its IP sets
def test_a_guests_alias_that_takes_the_place_of_the_clusters_in_a_set_of_the_guest(dc):  # noqa: F811
    s = rules_of_web1(dc, HTTPS | {"source": "+guest/mine"})
    s["ipsets"].append({"name": "mine"})
    s["entries"]["mine"] = [{"cidr": "partners"}]
    r = dc.do("POST", "/aliases", {"digest": dc.digests(VM)["aliases"], "name": "partners", "cidr": "10.20.0.200"}, guest=VM)
    assert dc.sent() == [] and (r.status_code, r.json()["error"]) == (409, "in_use")


# was a strict xfail: a new IP set of the cluster takes the place of SDN's set of that name in a guest's rule
def test_a_set_of_the_cluster_that_takes_the_place_of_sdns(dc):  # noqa: F811
    """PVE/Firewall.pm, ipt_gen_src_or_dst_match: a bare name is the guest's set, then the cluster's, then SDN's."""
    rules_of_web1(dc, HTTPS | {"source": "+vnet1-all"})
    assert request(dc, "ipset_add", over={"name": "vnet1-all"}).status_code == 409 and dc.sent() == []


def test_overvisor_itself_takes_the_bare_name(dc):  # noqa: F811
    """So such a rule need not come from Proxmox's own pages: Proxmox lists the bare form, and a rule may then have it."""
    dc.paths = {"/nodes/node1/qemu/251/firewall/refs": [{"type": "ipset", "scope": "dc", "name": "suppliers", "ref": "+suppliers"}]}
    r = dc.do("POST", "/rules", {"digest": dc.digests(VM)["rules"], "rule": {"type": "in", "action": "ACCEPT", "enable": True, "source": "+suppliers"}}, guest=VM)
    assert r.status_code == 200 and dc.sent()[0][2]["source"] == "+suppliers"


# ---- a node that is left out ----

# was a strict xfail: a node whose name the API does not accept is left out, and its rules are not missed
def test_a_node_with_a_name_that_makes_no_sense(dc):  # noqa: F811
    status = [{**x, **({"nodes": x["nodes"] + 1} if x["type"] == "cluster" else {})} for x in pvemock.answer("/cluster/status", {})[1]["data"]]
    dc.paths = {"/cluster/status": [*status, {"type": "node", "name": "node_6", "online": 1, "id": "node/node_6"}]}
    dc.up.cluster.resources.append({"type": "node", "node": "node_6", "status": "online", "id": "node/node_6"})
    r = request(dc, "alias_edit", over={"rename": None})
    assert dc.sent() == [] and r.status_code == 409, "node_6 was never read"


# ---- reads that are slow or odd ----

def slow(monkeypatch, part, seconds=60):
    real = PveClient.get

    async def get(self, path, *a, **kw):
        if part in path:
            await asyncio.sleep(seconds)
        return await real(self, path, *a, **kw)
    monkeypatch.setattr(PveClient, "get", get)


@pytest.mark.parametrize("op", ["group_edit", "rule_add", "alias_add", "ipset_delete", "entry_add"])
@pytest.mark.parametrize("part", ["/nodes/node4/firewall/rules", "/qemu/236/firewall/ipset", "/cluster/firewall/rules", "/cluster/firewall/groups/spare", "/nodes/node3/apt/versions"])
def test_a_read_that_hangs(dc, monkeypatch, op, part):  # noqa: F811
    dc.digests()
    monkeypatch.setattr(fwview, "TIMEOUT", .05)
    slow(monkeypatch, part)
    for check in (True, False):
        r = request(dc, op, check)
        assert (r.status_code, r.json()["check"]) == (409, "backend_unverified" if "apt" in part else "usage_unknown"), r.text
    assert dc.sent() == []


def test_the_addresses_of_the_guests_hang(dc, monkeypatch):  # noqa: F811
    monkeypatch.setattr(fwview, "USERS_TIMEOUT", .05)
    slow(monkeypatch, "/qemu/251/status/current")
    r = request(dc, "rule_add")
    assert r.json()["check"] == "console_guest_unknown" and "timeout" in r.json()["reason"] and dc.sent() == []


@pytest.mark.parametrize("path, answer", [
    ("/cluster/firewall/rules", [{"type": "in", "action": "ACCEPT", "source": {"a": 1}}]), ("/cluster/firewall/rules", [{"type": "xyz", "action": "ACCEPT"}]), ("/cluster/firewall/rules", [None]), ("/cluster/firewall/rules", "x"),
    ("/cluster/firewall/groups", [{"group": "a/b"}]), ("/cluster/firewall/groups", [{}]), ("/cluster/firewall/groups/spare", {}), ("/cluster/firewall/aliases", [{"cidr": "10.20.0.1"}]), ("/cluster/firewall/aliases", [{"name": None}]),
    ("/cluster/firewall/ipset", [{"name": 5}]), ("/cluster/firewall/ipset/printers", [{"nomatch": 1}]), ("/cluster/firewall/ipset/printers", [{"cidr": ["10.20.0.1"]}]), ("/cluster/sdn/vnets", [{"vnet": "../x"}]), ("/cluster/sdn/vnets", [{}]),
    ("/nodes/node4/firewall/rules", [{"action": "ACCEPT"}]), ("/nodes/node4/firewall/rules", None), ("/nodes/node5/qemu/236/firewall/rules", [{"type": "group", "action": None}]), ("/nodes/node5/qemu/236/firewall/ipset", [{"name": "x y"}])])
def test_an_answer_that_makes_no_sense(dc, path, answer):  # noqa: F811
    real = dc.over
    dc.up.override = lambda p, params: (200, {"data": answer}) if p == path else real(p, params)
    for op in ("alias_add", "rule_delete", "entry_add"):
        for check in (True, False):
            r = request(dc, op, check)
            assert (r.status_code, r.json().get("check")) == (409, "usage_unknown"), r.text
    assert dc.sent() == []


# ---- two objects whose names differ only in case ----

@pytest.mark.parametrize("first", [True, False])
@pytest.mark.parametrize("op, kind, row, name", [("rule_add", "groups", "group", "Webservers"), ("entry_add", "ipsets", "name", "Suppliers"), ("alias_edit", "aliases", "name", "Spare")])
def test_a_use_of_either_counts(dc, op, kind, row, name, first):  # noqa: F811
    """Proxmox keeps these names in lower case, so it is an odd answer. A node's rule that names one of the two stops the change of both."""
    twin = {row: name, **({"cidr": "10.20.0.99"} if kind == "aliases" else {})}
    dc.dc[kind].insert(0 if first else len(dc.dc[kind]), twin)
    if kind != "aliases":
        dc.dc["group_rules" if kind == "groups" else "entries"][name] = []
    names = {"groups": {"type": "group", "action": name}, "ipsets": {**DROP, "source": f"+{name}"}, "aliases": {**DROP, "source": f"dc/{name}"}}[kind]
    dc.paths = {"/nodes/node3/firewall/rules": [{**names, "enable": 0, "pos": 0, "digest": "x"}]}
    for over in ({}, {"rename": None}) if op == "alias_edit" else ({},):
        assert request(dc, op, over=over).json()["check"] == "guard_not_set"  # phase 4: judged, and this cluster has no admin_sources
    assert dc.sent() == []


# ---- two requests at the same time ----

@asynccontextmanager
async def no_turns(self, vmid):
    yield


def together(dc, monkeypatch, *asks):  # noqa: F811
    """The answers to requests that arrive at the same moment. A write is on its way for a while, so that the other request can decide before it is saved."""
    real = PveOpsClient.call

    async def call(self, *a, **kw):
        await asyncio.sleep(.5)
        return await real(self, *a, **kw)
    monkeypatch.setattr(PveOpsClient, "call", call)
    out, start = {}, threading.Barrier(len(asks))

    def go(i, method, url, body):
        start.wait()
        out[i] = dc.c.request(method, url, content=json.dumps(body), headers={"Content-Type": "application/json"}).status_code
    threads = [threading.Thread(target=go, args=(i, *a)) for i, a in enumerate(asks)]
    [t.start() for t in threads], [t.join() for t in threads]
    return [out[i] for i in range(len(asks))]


def pair(dc, which):  # noqa: F811
    g, d = dc.digests(VM), dc.digests()
    names_spare = ("POST", dc.url("/rules", VM), {"digest": g["rules"], "rule": {"type": "in", "action": "ACCEPT", "enable": True, "source": "dc/spare"}})
    delete = ("DELETE", dc.url("/aliases/spare"), {"digest": d["aliases"], "confirm": "spare"})
    group = ("POST", dc.url("/groups"), {"digest": d["groups"], "name": "fresh"})
    entry = ("POST", dc.url("/ipsets/printers/entries"), {"digest": None, "cidr": "dc/spare"})
    return {"a guest begins to use what is deleted": (names_spare, delete), "a set begins to use what is deleted": (entry, delete), "the same twice": (group, group)}[which]


@pytest.mark.parametrize("which", ["a guest begins to use what is deleted", "a set begins to use what is deleted", "the same twice"])
def test_two_at_the_same_time(dc, monkeypatch, which):  # noqa: F811
    got = together(dc, monkeypatch, *pair(dc, which))
    assert sorted(x == 200 for x in got) == [False, True] and len(dc.up.writes) == 1, got


def test_and_without_turns_both_would_be_sent(dc, monkeypatch):  # noqa: F811
    """That the test above can see the fault."""
    asks = pair(dc, "a guest begins to use what is deleted")
    monkeypatch.setattr(fwwrite.Turns, "take", no_turns)
    together(dc, monkeypatch, *asks)
    assert len(dc.up.writes) == 2


@pytest.mark.parametrize("op", REQUESTS)
def test_somebody_else_changes_the_object_first(dc, op):  # noqa: F811
    """Between the page and the request: refused by our own comparison, on every route."""
    d = dc.digests()
    method, tail, body = REQUESTS[op]
    body = {k: d[v[1:]] if isinstance(v, str) and v[0] == "$" else v for k, v in body.items()}
    kind = op.split("_")[0]
    if kind == "rule":
        dc.dc["group_rules"]["webservers"][0]["comment"] = "Changed"
    elif kind == "entry":
        dc.dc["entries"]["suppliers"][0]["comment"] = "Changed"
    else:
        dc.dc[{"group": "groups", "alias": "aliases", "ipset": "ipsets"}[kind]][0]["comment"] = "Changed"
    r = dc.do(method, tail, body)
    assert (r.status_code, r.json()["error"]) == (409, "changed") and dc.sent() == []


@pytest.mark.parametrize("op", ["rule_edit", "rule_move", "rule_delete", "alias_edit", "alias_delete", "ipset_edit", "entry_edit", "entry_delete", "group_edit"])
def test_and_between_our_read_and_the_write(dc, op):  # noqa: F811
    """Proxmox compares the digest that was sent."""
    def hook(q):
        if q.method != "GET":
            for rows in (dc.dc["group_rules"]["webservers"], dc.dc["aliases"], dc.dc["ipsets"], dc.dc["entries"]["suppliers"], dc.dc["groups"]):
                rows[0]["comment"] = "Changed"
    dc.up.hook = hook
    r = request(dc, op)
    assert (r.status_code, r.json()["error"]) == (409, "changed")


# ---- a node with nftables that cannot apply its files ----

def fault(rules=(), sets=(), own=(), guest=(), vnet=(), nft=True, guest_node="node1"):
    ok = lambda x: {"data": list(x)}  # noqa: E731
    c = {"options": ok([]) | {"data": {"enable": 1}}, "rules": ok(rules), "groups": ok([{"group": "web"}]), "group_rules": [["web", ok([])]], "ipset_entries": [["s1", ok(sets)]], "vnet_rules": [["v1", ok(vnet)]]}
    n = {"node": "node1", "online": True, "options": {"data": {"nftables": int(nft)}}, "rules": ok(own), "pve_firewall": {"data": {"state": "running"}}, "proxmox_firewall": {"data": {"state": "running"}}}
    g = {"vmid": 100, "node": guest_node, "online": True, "rules": ok(guest), "ipset_entries": []}
    return fwstate.cannot_apply(c, n, fwstate.node_facts(n, fwstate.Errors())["backend"], [g])


BAD, GONE = {**ACCEPT, "errors": {"dport": "invalid port '99999'"}}, {"type": "group", "action": "gone", "enable": 0}


def test_the_faults_that_a_node_with_nftables_stumbles_over():
    assert fault() is None and fault([{"type": "group", "action": "web", "enable": 1}]) is None
    for kw, words in (({"rules": [BAD]}, "rule 0 of the cluster has an error"), ({"rules": [ACCEPT, GONE]}, "rule 1 of the cluster names the security group gone"), ({"own": [BAD]}, "rule 0 of node1"),
                      ({"vnet": [GONE]}, "rule 0 of the VNet v1"), ({"guest": [GONE]}, "rule 0 of guest 100"), ({"sets": [{"cidr": "999.1.1.1", "errors": {"cidr": "x"}}]}, "the entry 999.1.1.1 of the IP set s1")):
        assert fault(**kw).startswith("this node's firewall cannot apply its files: ") and words in fault(**kw)
        assert fault(**kw, nft=False) is None  # iptables skips such a line
    assert fault(guest=[GONE], guest_node="node2") is None


# ---- a guest's name that Proxmox compares with the case ----

def test_what_a_name_in_other_case_means():
    """`GROUP Web` finds no `[group web]` in Proxmox. The use counts all the same, which is the strict side."""
    s = fwuse.State(cluster=[{"type": "group", "action": "Web", "enable": 1}], groups={"web": []})
    assert fwuse.on_nodes(fwuse.uses(s, ("group", "web")))


def test_a_failed_look_after_a_saved_change(dc):  # noqa: F811
    """Whatever the page's reads answer afterwards, what was saved is 200."""
    for after in ({"/cluster/firewall/options": 500}, {"/cluster/resources": 500}, {"/cluster/sdn/vnets": [7]}, {"/nodes/node1/firewall/rules": httpx.ReadTimeout("x")}):
        dc.paths = {}
        dc.up.hook = lambda q, after=after: dc.paths.update(after) if q.method != "GET" else None
        r = request(dc, "group_edit")
        assert r.status_code == 200 and r.json()["ok"] is True, r.text
