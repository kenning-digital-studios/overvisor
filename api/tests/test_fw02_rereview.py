# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 2, the second independent review of the API half. A strict xfail names the
finding it shows; it is removed with the fix. The guard and the inbound verdict are compared with statements of the rules
written for this file, on random facts: nothing in them comes from app/."""
import asyncio
import ipaddress
import json
import random
import re
import time

import httpx
import pytest

from app import fwguard, fwwrite, pve_ops
from app.cache import Cache
from app.ctstate import CtStates
from app.pve import PveHttpError, PveUnreachable
from tests import apidoc, pvemock
from tests.test_fw01_state import IPT
from tests.test_fw02_fix1 import DROP, STATUS_PATH, last, rows
from tests.test_fw02_review import on_the_wire
from tests.test_fw02_write import CT, INTERFACES, STATUS, VM, agent, answer_of, check_body, every, lab, make_lab, random_body  # noqa: F401

OTHER = "/nodes/node5/qemu/252/status/current"  # guest 252 runs on node5 in the example cluster; 251 is the guest to be changed
ENDS = "dhcp"


def resources(lab, change=None, drop=()):  # noqa: F811
    """The cluster's list for this test only: `change` {vmid: {key: value}}, `drop`: numbers the read token does not see."""
    lab.up.cluster.resources = [{**x, **(change or {}).get(x.get("vmid"), {})} for x in lab.up.cluster.resources if x.get("vmid") not in drop]


def one(lab, guest=VM, digest="a"):  # noqa: F811
    """One write with the clock standing still: the guard's word, None when it let the write pass."""
    got = lab.c.put(lab.url("/options", guest), json={"digest": digest, "set": {ENDS: True}})
    return got.json().get("check")


# ---- (2) check 6, stated a second time ----

class Cluster:
    """A client that answers from a dict: path → data or an exception."""

    def __init__(self, paths):
        self.paths, self.asked = paths, []

    status_timeout = list_timeout = 5.0

    async def get(self, path, params=None, within=None):
        self.asked.append(path)
        got = self.paths.get(path, PveHttpError(500))
        if isinstance(got, Exception):
            raise got
        return got

    async def agent_get(self, path, timeout):
        got = self.paths.get(path)
        self.asked.append(path)
        if isinstance(got, Exception):  # a container's `interfaces` (app/ctstate.py)
            raise got
        return (None, got) if isinstance(got, str) else (got, None)


POOL = [("10.20.0.68", "other"), ("2001:db8::68", "other"), ("10.20.0.50", "ours"), ("::ffff:10.20.0.50", "ours"), ("10.20.7.9/24", "ours"), ("2001:db8:7::1%eth0", "ours"),
        ("172.31.255.4", "own"), ("127.0.0.1", "nothing"), ("fe80::1%2", "nothing"), ("nonsense", "bad"), ("10.20.0.300", "bad"), (None, "bad"), (7, "bad")]
SOURCES = tuple(ipaddress.ip_network(x) for x in ("10.20.0.50", "10.20.7.0/24", "2001:db8:7::/48"))
OWN = {ipaddress.ip_address("172.31.255.4")}


def world(rnd):
    """Random facts: what Proxmox answers, and beside it what is true of them in plain words."""
    w = {"kind": rnd.choice(["qemu", "lxc"]), "sources": rnd.random() < .93, "own": rnd.choices(["known", "none", "name"], [8, 1, 1])[0],
         "quorate": rnd.random() < .95, "node3": rnd.random() < .95, "backend": rnd.choices(["iptables", "nftables", None], [8, 1, 1])[0],
         "key": rnd.choice([None, None, "outside", "outside", 104, 251, 252, 252, 252]),
         "status": rnd.choices(["running", "stopped", "paused", None], [6, 2, 1, 1])[0],
         "listed": rnd.random() < .9, "template": rnd.random() < .1, "stated": rnd.choices(["running", "stopped", None], [8, 1, 1])[0]}
    w["cards"] = [[rnd.choices(POOL, [12, 6, 1, 1, 1, 1, 1, 4, 3, 1, 1, 1, 1])[0] for _ in range(rnd.randint(0, 3))] for _ in range(rnd.randint(1, 3))]
    w["shape"] = rnd.choices(["good", "error", "no list", "garbage"], [7, 2, 1, 1])[0]
    return w


def said(w):
    """The guard's checks in their own order: the check that refuses, or None."""
    if not w["sources"]:
        return "guard_not_set"
    if not (w["quorate"] and w["node3"]):
        return "cluster_not_whole"
    stated = w["key"]
    runs = {251: w["status"], 252: w["stated"]}
    if isinstance(stated, int):
        if stated == 104 or (stated == 252 and (not w["listed"] or w["template"])) or runs[stated] != "running":
            return "console_guest_missing"
        if stated == 251:
            return "console_guest"
    if w["status"] != "stopped":
        words = [kind for card in w["cards"] for _, kind in card]
        shown = {"good": words, "no list": words, "error": [], "garbage": []}[w["shape"]]
        whole = w["shape"] == "good" and "bad" not in words and {"other", "ours", "own"} & set(words)
        ours = "ours" in shown or ("own" in shown and w["own"] == "known")
        if ours and (whole or stated is not None):
            return "console_guest"
        if not whole and (stated is None or w["kind"] == "lxc"):  # a container needs no agent
            return "console_guest_unknown"
        if w["own"] != "known":
            return "console_guest_unknown"
    return None if w["backend"] == "iptables" else "backend_unverified"


def answered(w, monkeypatch):
    """The same facts through app/fwwrite.Guard: its reads and its verdict."""
    base = f"/nodes/node1/{w['kind']}/251"
    cards = [{"name": f"eth{i}", "ip-addresses": [{"ip-address": t} for t, _ in card]} for i, card in enumerate(w["cards"])]
    if w["shape"] == "no list":
        cards.append({"name": "eth9", "ip-addresses": "x"})
    vm = w["kind"] == "qemu"
    got = {"error": "not running" if vm else PveHttpError(500), "garbage": 7}.get(w["shape"], {"result": cards} if vm else cards)
    paths = {STATUS_PATH: rows(quorate=int(w["quorate"]), node3=int(w["node3"])), f"{base}{'/agent/network-get-interfaces' if vm else '/interfaces'}": got}
    for path, status in ((base, w["status"]), ("/nodes/node5/qemu/252", w["stated"])):
        paths[f"{path}/status/current"] = {"status": status} if status else PveUnreachable("x")
    listed = [{"type": "node", "node": f"node{i}", "status": "online"} for i in range(1, 6)] + [{"type": w["kind"], "vmid": 251, "node": "node1"}]
    listed += [{"type": "qemu", "vmid": 252, "node": "node5", "template": int(w["template"])}] if w["listed"] else []
    monkeypatch.setattr(fwwrite, "own_addresses", lambda e: {"known": OWN, "none": set(), "name": None}[w["own"]])
    cluster = Cluster(paths)
    guard = fwwrite.Guard(cluster, (), SOURCES if w["sources"] else (), None, w["key"], CtStates(cluster, Cache(), time.monotonic))

    async def ask():
        whole, facts = await guard.whole(listed), await guard.facts("node1", w["kind"], 251, listed)
        return guard.verdict(whole, facts, w["backend"], 251, listed)
    no = asyncio.run(ask())
    return no and no["check"]


def test_the_guard_against_a_second_statement_on_random_facts(monkeypatch):
    rnd, words = random.Random(6), {}
    for _ in range(6000):
        w = world(rnd)
        want = said(w)
        assert answered(w, monkeypatch) == want, w
        words[want] = words.get(want, 0) + 1
    assert len(words) == 7 and min(words.values()) >= 50, words


def test_the_key_loosens_only_step_3_on_random_facts(monkeypatch):
    """The same facts without the key: a refusal that the key turns into a pass is always `the addresses could not be read`."""
    rnd, loosened = random.Random(12), 0
    for _ in range(4000):
        w = world(rnd)
        if w["key"] is None:
            continue
        without = answered({**w, "key": None}, monkeypatch)
        if answered(w, monkeypatch) is None and without is not None:
            assert without == "console_guest_unknown" and w["own"] == "known" and w["status"] != "stopped" and w["key"] != 251
            assert w["shape"] != "good" or not {"ours", "own"} & {k for c in w["cards"] for _, k in c}
            loosened += 1
    assert loosened >= 50


# ---- (2) Overvisor runs on guest 251: does any state of the key let its firewall be changed? ----

DEAD = [500, 403, {"result": []}, {"result": "x"}, agent("fe80::1"), agent("nonsense"), httpx.ReadTimeout("x")]
STATES = {  # the key, what is changed in the list of guests, what Proxmox answers beside the guest's addresses
    "stated rightly": (251, {}, {}), "stated rightly, its status unreadable": (251, {}, {STATUS[VM]: 500}), "stated rightly, said to be stopped": (251, {}, {STATUS[VM]: {"status": "stopped"}}),
    "stated rightly, marked a template": (251, {"change": {251: {"template": 1}}}, {}), "a number nobody has": (104, {}, {}), "a template": (901, {}, {}),
    "another guest, stopped": (252, {}, {OTHER: {"status": "stopped"}}), "another guest, unreadable": (252, {}, {OTHER: 500}), "another guest, not permitted": (252, {}, {OTHER: 403}),
    "another guest, hidden from the read token": (252, {"drop": (252,)}, {}), "another guest, it moved and the list is old": (252, {"change": {252: {"node": "node2"}}}, {"/nodes/node2/qemu/252/status/current": 500}),
    "another guest, its row has no node": (252, {"change": {252: {"node": None}}}, {}), "no key": (None, {}, {})}


@pytest.mark.parametrize("name", STATES)
def test_overvisors_guest_whose_addresses_cannot_be_read(make_lab, name):  # noqa: F811
    key, change, paths = STATES[name]
    lab = make_lab(console_guest=key)  # noqa: F811
    resources(lab, **change)
    for dead in DEAD:
        lab.paths = {INTERFACES[VM]: dead, **paths}
        lab.clock.t += 5
        assert one(lab), (name, dead)
        assert last(lab)["guard"] not in ("passes", "not reached")
    assert lab.sent() == []


@pytest.mark.parametrize("key", [None, "outside", 252, 251, 104])
@pytest.mark.parametrize("guest", [VM, CT])
def test_overvisors_guest_that_shows_its_address_somewhere(make_lab, key, guest):  # noqa: F811
    """Whole, or in an answer that is otherwise garbage: refused with every value of the key."""
    lab = make_lab(console_guest=key)  # noqa: F811
    for more in ([], ["nonsense"], ["10.20.0.300", "10.20.0.68"], ["fe80::1"]):
        for text in ("10.20.0.50", "::ffff:a14:32", "172.31.255.4"):
            for where in ([*more, text], [text, *more]):
                lab.paths = {INTERFACES[guest]: answer_of(guest, *where)}
                lab.clock.t += 5
                assert one(lab, guest) in ("console_guest", "console_guest_unknown", "console_guest_missing"), where
    assert lab.sent() == []


@pytest.mark.parametrize("key", [252, "outside"])
def test_what_the_key_cannot_notice(make_lab, key):  # noqa: F811
    """The limit that docs/CONFIG.md must name: a wrong statement that nothing contradicts is believed."""
    lab = make_lab(console_guest=key)  # noqa: F811
    lab.paths = {INTERFACES[VM]: 500}
    assert one(lab, digest=lab.digests()["options"]) is None and len(lab.sent()) == 1
    assert last(lab) == {"status": 200, "guard": "passes", "basis": "stated"}


@pytest.mark.parametrize("key", [None, 252, "outside"])
@pytest.mark.parametrize("i", range(14))
def test_the_pages_answer_is_never_used_for_a_write(lab, make_lab, key, i):  # noqa: F811
    """The page says writable, at the same moment (its 10 s copy) the guest shows Overvisor's address: every route refuses."""
    lab = make_lab(console_guest=key)  # noqa: F811
    _, method, tail, body, _ = every(lab)[i]
    assert lab.c.get(lab.url("")).json()["data"]["writable"] is True
    lab.paths = {INTERFACES[VM]: agent("10.20.0.50", *(["x"] if key else []))}
    assert lab.c.get(lab.url("")).json()["data"]["writable"] is True  # still the copy
    got = lab.c.request(method, lab.url(tail), json=body)
    assert (got.status_code, got.json()["check"]) == (409, "console_guest") and lab.sent() == []
    assert lab.audit()[0]["params"]["guard"] == "passes" and last(lab) == {**last(lab), "guard": "console_guest", "basis": "addresses"}


@pytest.mark.parametrize("gone", ["deleted", "moved", "stopped"])
def test_the_stated_guest_changes_after_the_list_was_read(make_lab, gone):  # noqa: F811
    """The write reads the list once; what happens to the stated guest after that is seen by the read of its status."""
    lab = make_lab(console_guest=252)  # noqa: F811
    d = lab.digests()["options"]
    seen = []

    def hook(q):
        if q.url.path.endswith("/cluster/resources"):
            seen.append(q)
            lab.paths = {OTHER: {"status": "stopped"} if gone == "stopped" else 500, INTERFACES[VM]: 500}
    lab.up.hook = hook
    assert one(lab, digest=d) == "console_guest_missing" and seen and lab.sent() == []


def test_the_guest_to_be_changed_moves_or_goes_after_the_page_was_read(make_lab):  # noqa: F811
    lab = make_lab(console_guest="outside")  # noqa: F811
    d = lab.digests()["options"]
    before = lab.up.cluster.resources
    for change, status in (({"change": {251: {"node": "node2"}}}, 409), ({"drop": (251,)}, 404)):
        lab.up.cluster.resources = before
        resources(lab, **change)
        got = lab.c.put(lab.url("/options"), json={"digest": d, "set": {ENDS: True}})
        assert got.status_code == status and last(lab)["guard"] == "not reached" and "basis" not in last(lab)
    assert lab.sent() == []


# ---- (3) cluster_not_whole: an answer that contradicts itself ----

ONLINE = [{"type": "node", "node": f"node{i}", "status": "online"} for i in range(1, 6)]


# was a strict xfail: cluster/status that contradicts itself or the list of guests and nodes counts as whole
@pytest.mark.parametrize("status, resources", [
    ([{"type": "cluster", "quorate": 1, "nodes": 5}, *rows()[1:4]], ONLINE),                      # five nodes, three of them listed
    ([{"type": "cluster", "quorate": 1, "nodes": 5}, *rows()[1:4]], ONLINE[:3]),                  # the same in both answers
    ([{"type": "node", "name": "node1", "online": 1}], ONLINE),                                   # "in no cluster", and five nodes
    ([{"type": "node", "name": "node1", "online": 1}], [ONLINE[0], {"type": "qemu", "vmid": 252, "node": "node5"}]),
    (rows()[:5], ONLINE),                                                                         # node5 is not in cluster/status
    ([rows()[0], {"type": "node", "name": "node3", "online": 0}, *rows()[1:]], ONLINE)])          # node3 twice, offline and online
def test_an_answer_that_contradicts_itself_is_not_whole(status, resources):
    assert fwguard.whole(status, resources) is not None


@pytest.mark.parametrize("status, listed", [
    (rows(quorate=0), ONLINE), (rows(node4=0), ONLINE), (rows(), [*ONLINE[:4], {**ONLINE[4], "status": "offline"}]), (rows(), [*ONLINE[:4], {**ONLINE[4], "status": "unknown"}]),
    (rows(), [*ONLINE[:4], {"type": "node", "node": "node5"}]), (rows(), None), (None, ONLINE), ([], ONLINE), ({}, ONLINE), (rows() + rows()[:1], ONLINE), (rows(node2="maybe"), ONLINE)])
def test_when_one_of_the_two_answers_lags(status, listed):
    assert fwguard.whole(status, listed)["check"] == "cluster_not_whole"


def test_whole_and_alone():
    assert fwguard.whole(rows(), ONLINE) is None and fwguard.whole([{"type": "node", "name": "node1", "online": 1}], ONLINE[:1]) is None


# ---- (3) the audit's result line, whatever comes of a write ----

def ends(lab):  # noqa: F811
    """(what, method, tail, body, answers, status, guard, basis)"""
    d = lab.digests()
    options = {"digest": d["options"], "set": {ENDS: True}}
    put = ("PUT", "/options", options)
    return [
        ("saved", *put, {}, 200, "passes", "addresses"), ("changed", "PUT", "/options", {**options, "digest": "a"}, {}, 409, "passes", "addresses"),
        ("needs the name", "POST", "/rules", {"digest": d["rules"], "rule": DROP}, {}, 409, "passes", "addresses"),
        ("wrong name", "DELETE", "/aliases/spare", {"digest": d["aliases"], "confirm": "x"}, {}, 409, "passes", "addresses"),
        ("in use", "DELETE", "/ipsets/members", {"digest": d["ipsets"], "confirm": "members"}, {}, 409, "passes", "addresses"),
        ("not there", "DELETE", "/aliases/nobody", {"digest": d["aliases"], "confirm": "x"}, {}, 404, "passes", "addresses"),
        ("no such group", "POST", "/rules", {"digest": d["rules"], "rule": {"type": "group", "action": "nobody", "enable": True}}, {}, 400, "passes", "addresses"),
        ("a read fails", *put, {"/cluster/firewall/groups": 400}, 502, "passes", "addresses"), ("Overvisor's", *put, {INTERFACES[VM]: agent("10.20.0.50")}, 409, "console_guest", "addresses"),
        ("cannot tell", *put, {INTERFACES[VM]: 500}, 409, "console_guest_unknown", "addresses"), ("not whole", *put, {STATUS_PATH: rows(node3=0)}, 409, "cluster_not_whole", None),
        ("nftables", *put, {"/nodes/node1/firewall/options": {"nftables": 1, "digest": "x"}}, 409, "backend_unverified", None),
        ("no list of guests", *put, {"/cluster/resources": 500}, 503, "not reached", None)]


@pytest.mark.parametrize("n", range(13))
def test_the_result_line_in_every_outcome(lab, n):  # noqa: F811
    what, method, tail, body, answers, status, guard, basis = ends(lab)[n]
    lab.paths = answers
    got = lab.do(method, tail, body)
    attempt, result = lab.audit()
    assert got.status_code == status == result["result"]["status"], (what, got.text)
    assert (result["result"]["guard"], result["result"].get("basis")) == (guard, basis) and ("basis" in result["result"]) is (basis is not None)
    assert "basis" not in attempt["params"] and len(lab.sent()) == (status == 200)


# ---- (3) what reaches Proxmox ----

@pytest.mark.parametrize("key, dead", [(None, False), ("outside", True), (252, True)])
def test_every_call_is_in_the_table_and_in_the_reference(lab, make_lab, key, dead):  # noqa: F811
    """Each route, then random valid bodies, with and without the key: the writes against the table of allowed calls, every read against the reference."""
    lab = make_lab(console_guest=key)  # noqa: F811
    for i in range(14):
        lab.paths = {INTERFACES[VM]: 500} if dead else {}
        _, method, tail, body, call = every(lab)[i]
        n = len(lab.up.writes)
        kept = json.dumps(lab.state())
        assert lab.do(method, tail, body).status_code == 200 and len(lab.up.writes) == n + 1
        lab.fw.guests[251] = json.loads(kept)
    rnd = random.Random(str(key))
    for _ in range(25):
        method, tail, body = random_body(rnd, rnd.choice(["options", "rule_add", "rule_edit"]), lab.digests())
        got = lab.do(method, tail, body)
        if got.status_code == 400:  # by chance the rule that is rule 0 already
            assert got.json()["errors"] == {"rule": "the same rule is rule 0 already"} and method == "POST"
            got = lab.do(method, tail, {**body, "rule": {**body["rule"], "comment": "Another"}})
        assert got.status_code == 200
    assert on_the_wire(lab) == 39
    reads = {(q.url.path.removeprefix("/api2/json"), tuple(q.url.params.items())) for q in lab.up.calls if q not in lab.up.writes}
    assert all(q.method == "GET" for q in lab.up.calls if q not in lab.up.writes)
    for path, params in reads:
        assert apidoc.check_call("GET", path, dict(params)) == [], path
    assert {p for p, _ in reads if "252" in p} == ({OTHER} if key == 252 else set())


def test_only_the_dot_check_keeps_a_dot_away(lab):  # noqa: F811
    """An entry that is a dot, again in an ordinary set, on the wire: the first review's own test names a reserved set by now and proves nothing any more."""
    for bad in (".", ".."):
        lab.state()["entries"]["members"] = [{"cidr": bad}]
        for method in ("PUT", "DELETE"):
            assert lab.do(method, "/ipsets/members/entries", {"digest": lab.digests()["ipset:members"], "cidr": bad}).status_code == 400
        with pytest.raises(Exception):
            asyncio.run(pve_ops.fw_entry_delete(None, None, ("node1", "qemu", 251), "members", bad, "a"))
    assert lab.up.writes == []


# ---- (3) the IP filters: no way around ----

OFFICE = {a["name"]: a["cidr"] for a in pvemock.FIREWALL["paths"]["/cluster/firewall/aliases"]}


def filters(g):
    """What each NIC may send from, as Proxmox resolves it: a bare name is the guest's alias, else the cluster's."""
    mine = {a["name"].lower(): a["cidr"] for a in g["aliases"]}

    def address(text):
        scope, _, name = text.lower().rpartition("/")
        if not re.fullmatch(r"[a-z][\w-]*", name) or scope not in ("", "dc", "guest"):
            return text
        return (mine.get(name) if scope != "dc" else None) or (OFFICE.get(name) if scope != "guest" else None)
    sets = {s["name"] for s in g["ipsets"] if s["name"].lower().startswith("ipfilter-net")}
    return {s: sorted((str(address(e["cidr"])), e.get("nomatch", 0)) for e in g["entries"][s]) for s in sets}, g["options"].get("ipfilter")


@pytest.mark.parametrize("seed", range(6))
def test_no_chain_of_changes_moves_an_ip_filter(lab, seed):  # noqa: F811
    """Random chains of alias, set and entry changes in every spelling of the names: what the NICs may send from stays the same."""
    rnd, g = random.Random(seed), lab.state()
    g["ipsets"].append({"name": "ipfilter-net3"})
    g["entries"]["ipfilter-net0"] = [{"cidr": x} for x in ("10.20.0.68", "office", "guest/spare", "dc/monitoring", "Guest/Later")]
    g["entries"]["ipfilter-net3"] = [{"cidr": "Balancer"}, {"cidr": "ghost"}]
    g["aliases"] += [{"name": x, "cidr": "10.20.0.90"} for x in ("extra", "other", "third")]
    aliases = ["third", "Third", "Extra", "office", "OFFICE", "spare", "Spare", "balancer", "later", "ghost", "monitoring", "extra", "other"]
    sets = ["ipfilter-net0", "IPFILTER-NET0", "ipfilter-net3", "ipfilter-net1", "IPFilter-Net01", "members", "zspare", "more"]
    cidrs = ["10.20.0.99", "10.20.0.81", "10.20.0.0/24", "spare", "guest/office", "dc/office", "office"]
    want, made = filters(g), {}
    for _ in range(110):
        d, a, s, other = lab.digests(), rnd.choice(aliases), rnd.choice(sets), rnd.choice(sets)
        listed = next((v for k, v in d.items() if k.lower() == f"ipset:{s}".lower()), None)
        held = next((v for k, v in g["entries"].items() if k.lower() == s.lower()), [])
        op, method, tail, body = rnd.choice([
            ("alias_add", "POST", "/aliases", {"digest": d["aliases"], "name": a, "cidr": rnd.choice(cidrs[:3])}),
            ("alias_edit", "PUT", f"/aliases/{a}", {"digest": d["aliases"], "cidr": rnd.choice(cidrs[:3]), "rename": rnd.choice([None, *aliases])}),
            ("alias_delete", "DELETE", f"/aliases/{a}", {"digest": d["aliases"], "confirm": a.lower()}),
            ("ipset_add", "POST", "/ipsets", {"digest": d["ipsets"], "name": s}), ("ipset_edit", "PUT", f"/ipsets/{s}", {"digest": d["ipsets"], "rename": rnd.choice([None, other]), "comment": "x"}),
            ("ipset_delete", "DELETE", f"/ipsets/{s}", {"digest": d["ipsets"], "confirm": s.lower()}),
            ("entry_add", "POST", f"/ipsets/{s}/entries", {"digest": listed, "cidr": rnd.choice(cidrs)}),
            ("entry_edit", "PUT", f"/ipsets/{s}/entries", {"digest": listed or "a", "cidr": rnd.choice(held)["cidr"] if held else "x", "nomatch": True}),
            ("entry_delete", "DELETE", f"/ipsets/{s}/entries", {"digest": listed or "a", "cidr": rnd.choice(held)["cidr"] if held else "x"})])
        got = lab.do(method, tail, body)
        assert got.status_code in (200, 400, 404, 409), got.text
        made[op] = made.get(op, 0) + (got.status_code == 200)
        assert filters(g) == want, (op, tail, body)
    assert sum(made.values()) >= 12 and sum(v for k, v in made.items() if k.startswith("alias")) >= 2, made


# ---- (3) the inbound verdict, stated a second time ----

KEYS = {"macro": "SSH", "proto": "tcp", "sport": "1", "dport": "443", "icmp-type": "any", "iface": "net0", "source": "10.20.0.0/24", "dest": "10.20.0.68"}
ANY = ["0.0.0.0/0", "::/0", "10.20.0.0/24,0.0.0.0/0"]


def some_rule(rnd, group=True):
    if group and rnd.random() < .35:
        x = {"type": "group", "action": rnd.choice(["web", "shut", "mixed", "gone"])}
        return x | {"enable": int(rnd.random() < .85)} | ({"iface": rnd.choice(["net0", "net7"])} if rnd.random() < .25 else {})
    x = {"type": rnd.choice(["in", "in", "in", "out"]), "action": rnd.choice(["ACCEPT", "DROP", "REJECT"]), "enable": int(rnd.random() < .8)}
    if rnd.random() < .4:
        k = rnd.choice(list(KEYS))
        x[k] = KEYS[k]
    if rnd.random() < .15:
        x["iface"] = "net7"  # not a NIC of this guest
    if rnd.random() < .2:
        x[rnd.choice(["source", "dest"])] = rnd.choice(ANY)
    return x | ({"errors": {"source": "x"}} if rnd.random() < .1 else {}) | ({"comment": "c", "log": "info"} if rnd.random() < .2 else {})


def opens(options, rules, groups):
    """When the name must be typed, for a guest whose only NIC is net0: (the rules that open, the rule that ends it when nothing opened, is the name typed)."""
    lines = []
    for pos, x in enumerate(rules):
        if x["enable"] and not x.get("errors") and (x["type"] != "group" or x["action"] in groups):
            for y in groups[x["action"]] if x["type"] == "group" else [x]:
                if y["enable"] and not y.get("errors") and y["type"] == "in":
                    lines.append((pos, x["action"] if x["type"] == "group" else None, y["action"], [z for z in (x, y)]))
    found, end = [], None
    for pos, group, action, both in lines:
        asks = {k for z in both for k in KEYS if z.get(k) and not (k == "iface" and z[k] == "net0") and not (k in ("source", "dest") and {"0.0.0.0/0", "::/0"} & set(z[k].split(",")))}
        if action == "ACCEPT":
            found += [pos] if pos not in found and all(z.get("iface") in (None, "net0") for z in both) else []
        elif not asks:
            end = {"pos": pos, "group": group}
            break
    return found, None if found else end, bool(options["enable"]) and not found and (end is not None or options["policy_in"] != "ACCEPT")


def test_the_inbound_verdict_against_a_second_statement_on_random_rules():
    rnd, closed, ended = random.Random(5), 0, 0
    nics = [{"key": "net0", "bridge": "vmbr0", "firewall": True}]
    for _ in range(20000):
        groups = {k: [some_rule(rnd, False) for _ in range(rnd.randint(0, 3))] for k in ("web", "shut", "mixed")}
        rules = [some_rule(rnd) for _ in range(rnd.randint(0, 5))]
        options = {"enable": int(rnd.random() < .85), "policy_in": rnd.choice(["ACCEPT", "DROP", "REJECT"])}
        facts, needs = fwguard.inbound_after(options, rules, set(groups), groups, True, IPT, nics)
        assert (facts["accept_rules"], facts["closed_by"], needs) == opens(options, rules, groups), (options, rules, groups)
        closed, ended = closed + needs, ended + bool(facts["closed_by"])
    assert closed > 2000 and ended > 1000


def test_a_drop_on_the_guests_only_nic_is_asked_about(lab):  # noqa: F811
    """As it was decided: the guest's only NIC is no condition."""
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1}]
    body = {"digest": lab.digests()["rules"], "rule": {**DROP, "iface": "net0"}}
    got = lab.do("POST", "/check", check_body("rule_add", "/rules", body)).json()
    assert got["confirm_needed"] is True and got["inbound_after"]["accept_rules"] == [] and got["inbound_after"]["closed_by"] == {"pos": 0, "group": None}


# ---- (5) for lines of the fix rounds whose change no test noticed ----

@pytest.mark.parametrize("empty", ["", {}, 0, False])
def test_a_vms_list_of_addresses_is_a_list_or_not_there(empty):
    """Only a list that is left out means `no addresses`; something else in its place is an answer that cannot be read."""
    rows_ = agent("10.20.0.68")["result"]
    assert fwguard.addresses({"result": [*rows_, {"name": "eth1", "ip-addresses": None}]})[0] == ["10.20.0.68"]
    assert fwguard.addresses({"result": [*rows_, {"name": "eth1", "ip-addresses": empty}]}) == (None, "the answer makes no sense")


@pytest.mark.parametrize("held, status", [("10.20.0.81/32", 200), ("nonsense", 400), ("10.20.0.81/24", 400), (None, 400)])
def test_the_comment_of_a_reserved_alias_by_what_it_holds(lab, held, status):  # noqa: F811
    """The same address in another spelling is no change; one that cannot be read is never `the same`."""
    g = lab.state()
    g["entries"]["ipfilter-net0"].append({"cidr": "guest/spare"})
    next(a for a in g["aliases"] if a["name"] == "spare")["cidr"] = held
    got = lab.do("PUT", "/aliases/spare", {"digest": lab.digests()["aliases"], "cidr": "10.20.0.81", "comment": "x"})
    assert got.status_code == status and len(lab.sent()) == (status == 200), got.text


@pytest.mark.parametrize("rules, groups", [
    ([{"type": "in", "action": "drop", "enable": 1}], {}), ([{"type": "IN", "action": "Reject", "enable": 1}], {}),
    ([{"type": "in", "action": "DROP", "enable": 1, "source": "10.20.0.0/24, 0.0.0.0/0"}], {}), ([{"type": "GROUP", "action": "shut", "enable": 1}], {"shut": [{"type": "in", "action": "DROP", "enable": 1}]})])
def test_an_odd_spelling_of_a_rule_that_closes(rules, groups):
    more = [{"type": "in", "action": "ACCEPT", "enable": 1}]
    facts, needs = fwguard.inbound_after({"enable": 1, "policy_in": "DROP"}, rules + more, set(groups), groups, True, IPT, [{"key": "net0", "bridge": "vmbr0", "firewall": True}])
    assert facts["accept_rules"] == [] and facts["closed_by"]["pos"] == 0 and needs is True
