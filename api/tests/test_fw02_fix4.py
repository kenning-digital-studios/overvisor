# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 2, fix round 4 of the API half: a cluster answer that contradicts itself, a DROP on a guest's only NIC, a paused
guest and a lost answer. Each is the stricter reading; the tests `…_becomes_a_pass` and `…_is_no_longer_asked_for` hold that against the rules as they were."""
import asyncio
import itertools
import json
import random
from urllib.parse import parse_qsl

import httpx
import pytest

from app import fwguard, fwwrite
from tests.test_fw01_state import IPT, OFF, ON, r
from tests.test_fw02_fix1 import DROP, STATUS_PATH, last, rows
from tests.test_fw02_guard import OWN, nets
from tests.test_fw02_rereview import ONLINE, OTHER, Cluster, resources
from tests.test_fw02_write import CT, INTERFACES, STATUS, VM, agent, check_body, every, lab, make_lab, refused  # noqa: F401

UNREAD = {"check": "cluster_not_whole", "reason": "It could not be read whether the cluster is quorate and every node is online.",
          "fix": "Check the cluster's state in Proxmox, then try again."}
GUEST = {"type": "qemu", "vmid": 252, "node": "node5"}


def cluster(nodes, **online):
    return [{**rows()[0], "nodes": nodes}, *rows(**online)[1:]]


# ---- a cluster answer that contradicts itself ----

@pytest.mark.parametrize("nodes", [5, "5"])
def test_an_answer_that_agrees_with_itself_is_whole(nodes):
    assert fwguard.whole(cluster(nodes), [*ONLINE, GUEST]) is None
    assert fwguard.whole(rows(), [*ONLINE, GUEST]) is None  # `nodes` may be missing
    assert fwguard.whole(cluster(nodes), [*ONLINE, {"type": "storage", "node": "elsewhere"}, {"type": "pool", "pool": "x"}]) is None  # neither a node nor a guest


def counted(nodes, n, of_them=""):
    return {**UNREAD, "reason": f"Proxmox says that the cluster has {nodes} nodes, but lists {n}{of_them}."}


@pytest.mark.parametrize("nodes, want", [(4, counted(4, 5)), (6, counted(6, 5, " of them")), (0, counted(0, 5)), ("6", counted(6, 5, " of them")),
                                         *((n, UNREAD) for n in (-5, "", None, True, [5], "five", 5.5))])
def test_the_count_of_nodes_is_the_number_of_rows(nodes, want):
    assert fwguard.whole(cluster(nodes), ONLINE) == want


def test_true_is_not_one_node():
    one = [{"type": "cluster", "quorate": 1, "nodes": 1}, rows()[1]]
    assert fwguard.whole(one, ONLINE[:1]) is None and fwguard.whole([{**one[0], "nodes": True}, one[1]], ONLINE[:1]) == UNREAD


@pytest.mark.parametrize("first, second", [(0, 1), (1, 0), (1, 1), (0, 0)])
def test_a_name_that_comes_twice(first, second):
    twice = {"type": "node", "name": "node3"}
    others = [x for x in rows() if x.get("name") != "node3"]
    assert fwguard.whole([*others, {**twice, "online": first}, {**twice, "online": second}], ONLINE) == UNREAD


def left(what, node):
    """What contradicts is named."""
    return {**UNREAD, "reason": f"Proxmox lists {what}, but the cluster has no node of that name.",
            "fix": f"If {node} was removed from the cluster, its guests' files are still in /etc/pve/nodes/{node}: in Proxmox, move them to another node or delete them. "
                   f"If {node} has just joined, wait a moment and try again."}


@pytest.mark.parametrize("row, want", [({"type": "node", "node": "node6", "status": "online"}, left("the node node6", "node6")), ({"type": "node", "node": "node6", "status": "offline"}, left("the node node6", "node6")),
                                       ({"type": "node", "status": "online"}, UNREAD), ({**GUEST, "node": "node6"}, left("guest 252 on node6", "node6")), ({**GUEST, "type": "lxc", "node": "NODE5"}, left("guest 252 on NODE5", "NODE5")),
                                       ({**GUEST, "node": None}, UNREAD), ({"type": "qemu", "vmid": 252}, UNREAD), ({**GUEST, "node": ["node5"]}, UNREAD)])
def test_a_node_that_the_cluster_does_not_name(row, want):
    assert fwguard.whole(rows(), [*ONLINE, row]) == want


def test_a_contradiction_comes_before_what_the_answer_says():
    """What an answer that cannot be right says about a node or the quorum is not repeated."""
    assert fwguard.whole(cluster(6, node3=0), ONLINE) == counted(6, 5, " of them")


@pytest.mark.parametrize("how", ["count", "twice", "node", "guest"])
@pytest.mark.parametrize("guest", [VM, CT])
def test_a_contradiction_refuses_every_write(lab, how, guest):  # noqa: F811
    assert refused(lab, guest) is None
    if how == "guest":
        resources(lab, {252: {"node": "node9"}})
    else:
        lab.paths = {STATUS_PATH: {"count": cluster(6), "twice": [*rows(), rows()[3]], "node": rows()[:5]}[how]}
    want = {"count": counted(6, 5, " of them"), "twice": UNREAD, "node": left(f"guest {min(x['vmid'] for x in lab.up.cluster.resources if x.get('node') == 'node5' and 'vmid' in x)} on node5", "node5"),
            "guest": left("guest 252 on node9", "node9")}[how]
    assert refused(lab, guest) == "cluster_not_whole" and lab.fire(guest)["write_blocked"] == want
    assert last(lab)["guard"] == "cluster_not_whole" and "basis" not in last(lab)


def was_whole(status, listed):
    """The rule for a whole cluster as fix round 3 left it, written down once more: does it pass?"""
    heads, up = [x for x in status if x["type"] == "cluster"], {x["name"]: x["online"] for x in status if x["type"] == "node"}
    quorate = heads[0]["quorate"] if len(heads) == 1 else not heads and len(up) == 1
    return bool(quorate and up and all(up.values()) and all(x.get("status") == "online" for x in listed if x["type"] == "node"))


def test_no_cluster_that_was_refused_becomes_a_pass():
    rnd, passes, turned = random.Random(8), 0, 0
    for _ in range(20000):
        n = rnd.randint(1, 4)
        names = [f"node{i}" for i in range(1, n + 1)]
        status = [{"type": "node", "name": x, "online": int(rnd.random() < .95)} for x in names + rnd.choices(names, k=int(rnd.random() < .1))]
        head = {"type": "cluster", "quorate": int(rnd.random() < .9)} | ({"nodes": rnd.choice([n, n, n, n + 1])} if rnd.random() < .7 else {})
        status = [head] * rnd.choices([1, 0, 2], [8, 2, 1])[0] + status
        listed = [{"type": "node", "node": x, "status": rnd.choices(["online", "offline"], [20, 1])[0]} for x in names + ["node9"] * (rnd.random() < .1)]
        listed += [{**GUEST, "node": rnd.choice([*names, *names, "node8"])}] if rnd.random() < .5 else []
        old, new = was_whole(status, listed), fwguard.whole(status, listed) is None
        in_status = [x["name"] for x in status if x["type"] == "node"]
        agrees = len(set(in_status)) == len(in_status) and all(x.get("nodes", len(in_status)) == len(in_status) for x in status if x["type"] == "cluster")
        assert new == (old and agrees and {x["node"] for x in listed} <= set(in_status)), (status, listed)
        passes, turned = passes + new, turned + (old and not new)
    assert passes > 2000 and turned > 1000


# ---- a DROP on the only NIC, or from every address ----

TWO = [*ON, {"key": "net1", "bridge": "vmbr1", "firewall": True}]
D0 = r(action="DROP", iface="net0")
CLOSED = ([], {"pos": 0, "group": None}, True)
OPEN = ([1], None, False)


def after(rules, groups=None, nics=ON, policy="DROP"):
    groups = groups or {}
    facts, needs = fwguard.inbound_after({"enable": 1, "policy_in": policy}, rules, set(groups), groups, True, IPT, nics)
    return facts["accept_rules"], facts["closed_by"], needs


@pytest.mark.parametrize("nics, want", [(ON, CLOSED), (OFF, CLOSED), (TWO, OPEN), ([{**ON[0], "key": "net3"}], OPEN), ([], OPEN), (None, CLOSED)])
def test_a_drop_for_one_nic(nics, want):
    """Closes when it is the only one the guest has; also when the guest's NICs could not be read. For a NIC that is not there it closes nothing."""
    assert after([D0, r()], nics=nics) == want
    assert after([r(action="REJECT", iface="net0"), r()], nics=nics, policy="ACCEPT") == want


def test_the_only_nic_through_a_group():
    group = {"pos": 0, "group": "web"}
    for rules, web in (([r("group", "web", iface="net0"), r()], [r(action="DROP")]), ([r("group", "web"), r()], [D0]), ([r("group", "web", iface="net0"), r()], [D0])):
        assert after(rules, {"web": web}) == ([], group, True) and after(rules, {"web": web}, TWO) == OPEN


def test_what_comes_with_the_only_nic_still_counts():
    assert after([{**D0, "proto": "tcp"}, r()]) == OPEN and after([{**D0, "source": "10.20.0.0/24"}, r()]) == OPEN
    assert after([{**D0, "source": "0.0.0.0/1,128.0.0.0/1"}, r()]) == CLOSED
    assert after([r(), D0]) == ([0], None, False)


EVERY = ["0.0.0.0-255.255.255.255", "0.0.0.0/1,128.0.0.0/1", "128.0.0.0/1, 0.0.0.0/1", "::/1,8000::/1", "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
         "0.0.0.0-127.255.255.255,128.0.0.0/1", "0.0.0.0-200.0.0.0,100.0.0.0-255.255.255.255", "10.0.0.0/8,0.0.0.0/1,128.0.0.0/2,192.0.0.0/2", "0.0.0.0/128.0.0.0,128.0.0.0/128.0.0.0",
         "office,0.0.0.0/1,128.0.0.0/1", "::/1,0.0.0.0/1,128.0.0.0/1", "0.0.0.1/1,128.0.0.0/1"]
PART = ["0.0.0.0/1", "0.0.0.0/1,::/1", "0.0.0.0/1,8000::/1", "0.0.0.0/1,128.0.0.0/2", "0.0.0.0/1,192.0.0.0/2,128.0.0.0/3", "0.0.0.1-255.255.255.255", "0.0.0.0-255.255.255.254",
        "0.0.0.0/1,128.0.0.1-255.255.255.255", "255.255.255.255-0.0.0.0", "0.0.0.0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::/1,8000::/2", "0.0.0.0/1,dc/office", "dc/all-of-it", "+guest/a-b",
        "0.0.0.0-", "-255.255.255.255", "-", ",", "0.0.0.0-128.0.0.0-255.255.255.255", "::-255.255.255.255"]


@pytest.mark.parametrize("field", ["source", "dest"])
@pytest.mark.parametrize("value, want", [(v, CLOSED) for v in EVERY] + [(v, OPEN) for v in PART])
def test_addresses_that_together_are_every_address(field, value, want):
    assert after([r(action="DROP", **{field: value}), r()]) == want
    group = after([r("group", "web"), r()], {"web": [r(action="REJECT", **{field: value})]})
    assert group == (want if want == OPEN else ([], {"pos": 0, "group": "web"}, True))


def test_every_split_of_the_addresses():
    """A network cut into pieces at random, in any order, is still every address; without one piece it is not."""
    rnd = random.Random(3)
    for text in ("0.0.0.0/0", "::/0"):
        for _ in range(200):
            parts = [fwguard.network(text)]
            for _ in range(rnd.randint(1, 12)):
                parts += parts.pop(rnd.randrange(len(parts))).subnets()
            rnd.shuffle(parts)
            said = [str(p) if rnd.random() < .5 else f"{p[0]}-{p[-1]}" for p in parts]
            assert after([r(action="DROP", source=",".join(said)), r()]) == CLOSED, said
            assert after([r(action="DROP", source=",".join(said[1:])), r()]) == OPEN, said[1:]


@pytest.mark.parametrize("more", [{"dport": "1:65535", "proto": "tcp"}, {"proto": "tcp"}, {"macro": "SSH"}, {"icmp-type": "any", "proto": "icmp"}, {"source": "dc/office"}, {"source": "+dc/management"}])
def test_what_stays_a_condition(more):
    """The limits that api/README.md names."""
    assert after([{**D0, **more}, r()]) == OPEN


@pytest.mark.parametrize("rule", [{**DROP, "iface": "net0"}, {**DROP, "source": "0.0.0.0-255.255.255.255"}, {**DROP, "dest": "0.0.0.0/1,128.0.0.0/1"}, {**DROP, "source": "::/1,8000::/1"}])
def test_the_name_is_typed_on_the_route(lab, rule):  # noqa: F811
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1}]
    body = {"digest": lab.digests()["rules"], "rule": rule}
    facts = {"policy_in": "DROP", "accept_rules": [], "closed_by": {"pos": 0, "group": None}, "filters_now": True, "why": [], "unfiltered_nics": []}
    got = lab.do("POST", "/rules", body)
    assert (got.status_code, got.json()["error"], got.json()["inbound_after"]) == (409, "confirm_needed", facts) and lab.sent() == []
    assert lab.do("POST", "/check", check_body("rule_add", "/rules", body)).json() == {"ok": True, "confirm_needed": True, "was_closed": False, "inbound_after": facts}
    assert lab.do("POST", "/rules", {**body, "confirm": "web1"}).status_code == 200 and len(lab.sent()) == 1


def test_a_second_nic_on_the_route(lab):  # noqa: F811
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1}]
    lab.paths = {"/nodes/node1/qemu/251/config": {"name": "web1", **{f"net{i}": f"virtio=BC:24:11:00:00:0{i},bridge=vmbr0,firewall=1" for i in range(2)}}}
    got = lab.do("POST", "/check", check_body("rule_add", "/rules", {"digest": lab.digests()["rules"], "rule": {**DROP, "iface": "net0"}})).json()
    assert (got["confirm_needed"], got["inbound_after"]["accept_rules"]) == (False, [1])


def test_no_name_is_no_longer_asked_for(monkeypatch):
    """Random rules against the conditions as fix round 3 left them: whoever had to type the name still has to."""
    def was(raw, key, *_):
        v = raw.get(key)
        return v not in (None, "") and not (key in ("source", "dest") and {"0.0.0.0/0", "::/0"} & set(v.split(",")))
    now, rnd, asked, more = fwguard._condition, random.Random(4), 0, 0
    values = {"iface": ["net0", "net1", "net7"], "source": [*EVERY, *PART, "0.0.0.0/0", "::/0"], "dest": [*EVERY, *PART, "10.20.0.0/24,0.0.0.0/0"], "proto": ["tcp"], "dport": ["443"]}

    def some(kinds):
        return r(rnd.choice(["in", "in", "out"]), rnd.choice(kinds), rnd.choice([1, 1, 0]), **{k: rnd.choice(values[k]) for k in rnd.sample(list(values), rnd.choice([0, 1, 1, 2]))})
    for _ in range(8000):
        groups = {"web": [some(["ACCEPT", "DROP", "REJECT"]) for _ in range(rnd.randint(0, 3))]}
        rules = [r("group", "web", **rnd.choice([{}, {"iface": "net0"}])) if rnd.random() < .25 else some(["ACCEPT", "DROP", "REJECT"]) for _ in range(rnd.randint(0, 4))]
        facts = (rules, groups, rnd.choice([ON, TWO, None, []]), rnd.choice(["ACCEPT", "DROP"]))
        monkeypatch.setattr(fwguard, "_condition", was)
        old = after(*facts)
        monkeypatch.setattr(fwguard, "_condition", now)
        new = after(*facts)
        assert set(new[0]) <= set(old[0]) and new[2] >= old[2], facts
        asked, more = asked + old[2], more + (new[2] and not old[2])
    assert asked > 1000 and more > 100


# ---- a stated VM that is paused ----

def current(status="running", **more):
    return {"status": status, "vmid": 252, **more}


@pytest.mark.parametrize("state", ["paused", "suspended", "io-error", "internal-error", "prelaunch", "inmigrate", "postmigrate", "shutdown", "guest-panicked", "Running"])
def test_a_stated_vm_that_does_not_run_now(make_lab, state):  # noqa: F811
    lab = make_lab(console_guest=252)  # noqa: F811
    lab.paths = {OTHER: current(qmpstatus="running")}
    assert refused(lab) is None
    for paths in ({}, {INTERFACES[VM]: 500}, {STATUS[VM]: {"status": "stopped"}}):
        lab.paths = {OTHER: current(qmpstatus=state), **paths}
        assert refused(lab) == "console_guest_missing"
    no = lab.fire()["write_blocked"]
    assert no["reason"] == f"clusters.json says that Overvisor runs on guest 252, but that guest does not run now: its state is {state}."
    assert no["fix"] == "Correct firewall_guard.console_guest for this cluster in clusters.json, then restart the API."
    assert (last(lab)["guard"], last(lab)["basis"]) == ("console_guest_missing", "stated")


@pytest.mark.parametrize("state", [None, "", 7, True, [], {}, "a\nb", "x" * 200, "paused; or not"])
def test_a_state_that_makes_no_sense_was_not_read(make_lab, state):  # noqa: F811
    lab = make_lab(console_guest=252)  # noqa: F811
    lab.paths = {OTHER: current(qmpstatus=state)}
    assert refused(lab) == "console_guest_missing"
    assert "it could not be read whether that guest runs" in lab.fire()["write_blocked"]["reason"]


def test_a_vm_without_that_field_is_as_before(make_lab):  # noqa: F811
    lab = make_lab(console_guest=252)  # noqa: F811
    lab.paths = {OTHER: current()}
    assert refused(lab) is None
    lab.paths = {OTHER: current("stopped", qmpstatus="paused")}  # stopped comes first
    assert lab.fire()["write_blocked"]["reason"].endswith("but that guest is stopped.")
    lab.paths = {OTHER: current(qmpstatus="stopped")}
    assert lab.fire()["write_blocked"]["reason"].endswith("but that guest is stopped.")


def test_a_container_has_no_such_field(make_lab):  # noqa: F811
    lab = make_lab(console_guest=250)  # noqa: F811
    lab.paths = {STATUS[CT]: {"status": "running", "qmpstatus": "paused"}}
    assert refused(lab, VM) is None


def test_the_stated_vm_itself_when_it_is_paused(make_lab):  # noqa: F811
    lab = make_lab(console_guest=251)  # noqa: F811
    lab.paths = {STATUS[VM]: {"status": "running", "qmpstatus": "paused"}}
    assert refused(lab, VM) == refused(lab, CT) == "console_guest_missing"


def test_the_guest_to_be_changed_may_be_paused(make_lab):  # noqa: F811
    """Only the stated guest is asked for it: any other paused guest is looked at as a running one."""
    for key in (None, 252, "outside"):
        lab = make_lab(console_guest=key)  # noqa: F811
        lab.paths = {STATUS[VM]: {"status": "running", "qmpstatus": "paused"}}
        assert refused(lab) is None
        lab.paths[INTERFACES[VM]] = agent("10.20.0.50")
        assert refused(lab) == "console_guest"


def test_no_guest_that_was_refused_becomes_a_pass(monkeypatch):
    """Every combination of the other facts: with a `qmpstatus` the answer is the one without it (which the old code gave in every case), or
    console_guest_missing."""
    seen = [GUEST | {"type": "qemu"}, {"type": "qemu", "vmid": 251, "node": "node1"}, *ONLINE]
    passes = turned = 0

    def word(key, own, status, stated, found, backend, more):
        base, other = "/nodes/node1/qemu/251", "/nodes/node5/qemu/252"
        paths = {f"{base}/status/current": {"status": status, **(more if key == 251 else {})}, f"{other}/status/current": {"status": stated, **more},
                 f"{base}/agent/network-get-interfaces": found}
        monkeypatch.setattr(fwwrite, "own_addresses", lambda e: own)
        guard = fwwrite.Guard(Cluster(paths), (), nets("10.20.0.50"), None, key)
        no = guard.verdict(None, asyncio.run(guard.facts("node1", "qemu", 251, seen)), backend, 251, seen)
        return no and no["check"]
    for facts in itertools.product([None, 251, 252, 104, "outside"], [None, OWN], ["running", "stopped", "x"], ["running", "stopped", "x"],
                                   ["timeout", agent("10.20.0.68"), agent("10.20.0.50")], ["iptables", "nftables"]):
        old = word(*facts, {})
        for state in ("running", "paused", "io-error", None, 7):
            new = word(*facts, {"qmpstatus": state})
            stands = state == "running" or facts[0] not in (251, 252)
            assert new == (old if stands else "console_guest_missing"), (facts, state)
            passes, turned = passes + (new is None), turned + (old is None and new is not None)
    assert passes and turned


# ---- Proxmox saved the write, and its answer was lost ----

LOST = [502, 503, 504, 595, 596, 597, 598, 599]
BROKEN = [httpx.ReadTimeout, httpx.WriteTimeout, httpx.ReadError, httpx.WriteError, httpx.RemoteProtocolError, httpx.CloseError]


def saves_then(lab, answer, saves=True):  # noqa: F811
    """Proxmox makes the change; then its answer is this status, or the connection breaks. Returns what was asked after the write."""
    asked = []

    def hook(q):
        if q.method == "GET":
            if lab.up.writes:
                asked.append(q.url.path)
            return None
        params = dict(parse_qsl(q.content.decode(), keep_blank_values=True)) if q.method in ("POST", "PUT") else dict(q.url.params)
        assert not saves or lab.up.cluster.write(q.method, q.url.path.removeprefix("/api2/json"), params)[0] == 200
        if not isinstance(answer, int):
            raise answer("x", request=q)
        return httpx.Response(answer, json={"data": None, "message": "detected modified configuration - file changed by other user? Try again."})
    lab.up.hook = hook
    return asked


@pytest.mark.parametrize("answer", [*LOST, *BROKEN])
@pytest.mark.parametrize("i", range(14))
def test_an_outcome_that_is_not_known_is_never_called_changed(lab, i, answer):  # noqa: F811
    _, method, tail, body, call = every(lab)[i]
    before = json.dumps(lab.state())
    asked = saves_then(lab, answer)
    got = lab.do(method, tail, body)
    status = answer if isinstance(answer, int) else None
    assert (got.status_code, got.json()["error"], got.json().get("upstream_status")) == (504, "write_uncertain", status), got.text
    assert ("upstream_status" in got.json()) is (status is not None) and "Nothing was saved" not in got.text
    assert lab.sent() == [call] and json.dumps(lab.state()) != before  # sent once, and saved
    assert asked == []  # no digest was looked at
    said = "sent, no answer" if status is None else f"Proxmox {status}: outcome not known"
    assert last(lab) == {"status": 504, "error": said, "guard": "passes", "basis": "addresses"}


@pytest.mark.parametrize("answer", [596, httpx.ReadTimeout])
def test_the_page_reads_again_after_an_outcome_that_is_not_known(lab, answer):  # noqa: F811
    d = lab.digests()["options"]
    assert lab.c.get(lab.url("")).json()["data"]["options"]["values"]["dhcp"] is not True
    saves_then(lab, answer)
    assert lab.c.put(lab.url("/options"), json={"digest": d, "set": {"dhcp": True}}).status_code == 504
    lab.up.hook = None
    assert lab.c.get(lab.url("")).json()["data"]["options"]["values"]["dhcp"] is True  # the clock stands still: not the copy


@pytest.mark.parametrize("answer", [400, 404, 500, 501, 505, 594, 600])
def test_every_other_status_is_a_refusal_as_before(lab, answer):  # noqa: F811
    """The digest is looked at: the same words of Proxmox are `changed`, others are its refusal."""
    d = lab.digests()["options"]
    saves_then(lab, answer, saves=False)
    got = lab.do("PUT", "/options", {"digest": d, "set": {"dhcp": True}})
    assert (got.status_code, got.json()["error"]) == (409, "changed")
    lab.up.hook = lambda q: None if q.method == "GET" else httpx.Response(answer, json={"data": None, "message": "disk full"})
    got = lab.do("PUT", "/options", {"digest": d, "set": {"dhcp": True}})
    assert (got.status_code, got.json()["error"], got.json()["upstream_status"]) == (502, "pve_refused", answer)


def test_other_routes_answer_a_lost_answer_as_before(lab):  # noqa: F811
    lab.up.hook = lambda q: None if q.method == "GET" else httpx.Response(596, json={"data": None, "message": "x"})
    got = lab.c.post("/api/v1/vms/node1/251/snapshots", json={"name": "before"})
    assert (got.status_code, got.json()["error"], got.json()["upstream_status"]) == (502, "pve_refused", 596)
