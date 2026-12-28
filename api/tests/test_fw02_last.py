# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 2, the last round: a 500 after a saved write, a rule that is rule 0 already, the words
for a node without a row, the typed name of a guest that was closed before, and `ipversion` as text; at the end an alias's address
of the other IP version. The tests of api/app/cache.py are in test_cache.py."""
import json
import random
from urllib.parse import parse_qsl

import httpx
import pytest

from app import fwguard, fwwrite
from tests.test_fw01_state import IPT, ON, r
from tests.test_fw02_fix1 import DROP, last, rows
from tests.test_fw02_fix4 import UNREAD
from tests.test_fw02_rereview import ONLINE
from tests.test_fw02_write import CT, RULE, VM, check_body, every, lab, make_lab  # noqa: F401

ROUTES = range(14)
WITHOUT_DIGEST = (1, 5, 8, 10, 11)  # Proxmox takes no digest there, or does not look at it
STALE = "detected modified configuration - file changed by other user? Try again."
WORDS = "unable to write file: input/output error"
OTHERS = [500, 501, 505, 594, 600]


# ---- Proxmox answered something else than a 4xx, and may have saved ----

def answer(lab, status, words=WORDS, saves=True, reads=None):  # noqa: F811
    """reads: path → what its reads answer from the write on."""
    def hook(q):
        if q.method == "GET":
            return None
        form = dict(parse_qsl(q.content.decode(), keep_blank_values=True)) if q.method in ("POST", "PUT") else dict(q.url.params)
        assert not saves or lab.up.cluster.write(q.method, q.url.path.removeprefix("/api2/json"), form)[0] == 200
        lab.paths = {**lab.paths, **(reads or {})}
        return httpx.Response(status, json={"data": None, "message": words})
    lab.up.hook = hook


SAID = {"moved": "Proxmox answered {} ({}), and this guest's firewall is not what it was before. It is not known whether this change was saved. "
                 "It was not sent again: look at the current values before you try again.",
        "unread": "Proxmox answered {} ({}), and this guest's firewall could not be read again. It is not known whether this change was saved. "
                  "It was not sent again: look at the current values before you try again."}


@pytest.mark.parametrize("status", OTHERS)
@pytest.mark.parametrize("i", ROUTES)
def test_saved_and_then_an_error_is_not_known(lab, i, status):  # noqa: F811
    _, method, tail, body, call = every(lab)[i]
    before = json.dumps(lab.state())
    answer(lab, status)
    got = lab.do(method, tail, body)
    assert (got.status_code, got.json()) == (504, {"error": "write_uncertain", "upstream_status": status, "detail": SAID["moved"].format(status, WORDS)})
    assert lab.sent() == [call] and json.dumps(lab.state()) != before
    assert last(lab) == {"status": 504, "error": f"Proxmox {status}: outcome not known", "guard": "passes", "basis": "addresses"}


@pytest.mark.parametrize("saves", [True, False])
@pytest.mark.parametrize("i", ROUTES)
def test_a_digest_that_cannot_be_read_is_not_known(lab, i, saves):  # noqa: F811
    _, method, tail, body, _ = every(lab)[i]
    answer(lab, 500, saves=saves, reads={"/nodes/node1/qemu/251/firewall/rules": 500, "/nodes/node1/qemu/251/firewall/options": httpx.ReadTimeout("x")})
    got = lab.do(method, tail, body)
    assert (got.status_code, got.json()) == (504, {"error": "write_uncertain", "upstream_status": 500, "detail": SAID["unread"].format(500, WORDS)})


@pytest.mark.parametrize("i, part", [(1, "rules"), (5, "aliases"), (8, "ipset"), (11, "ipset/members")])
def test_a_list_without_its_digest_is_not_the_one_from_before(lab, i, part):  # noqa: F811
    """Also when the list was empty before, and so had none."""
    g = lab.state()
    g["rules"], g["aliases"] = [], []
    g["entries"]["members"] = []
    if part == "ipset":
        g["ipsets"], g["entries"] = [], {}
    _, method, tail, body, _ = every(lab)[i] if part != "ipset" else ("", "POST", "/ipsets", {"digest": None, "name": "partners"}, None)
    assert body["digest"] is None
    row = {"rules": {"type": "in", "action": "ACCEPT", "enable": 1, "pos": 0}, "ipset/members": {"cidr": "10.20.0.1"}}.get(part, {"name": "shop", "cidr": "10.20.0.1"})
    answer(lab, 500, saves=False, reads={f"/nodes/node1/qemu/251/firewall/{part}": [row], **({"/nodes/node1/qemu/251/firewall/ipset/shop": []} if part == "ipset" else {})})
    assert lab.do(method, tail, body).json()["error"] == "write_uncertain"


def test_a_set_that_is_gone_is_not_the_one_from_before(lab):  # noqa: F811
    def hook(q):
        if q.method != "GET":
            g = lab.state()
            g["ipsets"] = [x for x in g["ipsets"] if x["name"] != "zspare"]
            g["entries"].pop("zspare")
            return httpx.Response(500, json={"data": None, "message": "no such IPSet 'zspare'"})
    lab.digests()
    lab.up.hook = hook
    assert lab.do("POST", "/ipsets/zspare/entries", {"digest": None, "cidr": "10.20.3.0/24"}).json()["error"] == "write_uncertain"


@pytest.mark.parametrize("i", ROUTES)
def test_the_first_and_the_last_of_a_list(lab, i):  # noqa: F811
    """An empty list has no digest: nothing before and something afterwards, or the other way round, is a change; nothing twice is none."""
    g = lab.state() if lab.digests() else None
    g["rules"][:] = g["rules"][:2]
    op, method, tail, body, _ = every(lab)[i]
    if op.endswith("_add"):
        g.update(rules=[], aliases=[], **({"ipsets": [], "entries": {}} if op == "ipset_add" else {}))
        g["entries"].update({"members": []} if op == "entry_add" else {})
        body = {**body, "digest": None}
    elif op == "alias_delete":
        g["aliases"] = [{"name": "spare", "cidr": "10.20.0.81"}]
    elif op == "ipset_delete":
        g["ipsets"], g["entries"] = [{"name": "zspare"}], {"zspare": []}
    elif op == "entry_delete":
        g["entries"]["members"] = [{"cidr": "2001:db8::68"}]
    elif op == "rule_delete":
        g["rules"][:] = [{"type": "out", "action": "ACCEPT", "enable": 1}]
        body = {**body, "confirm": "web1"}
    else:
        return
    if not op.endswith("_add"):
        d = lab.digests()
        body = {**body, "digest": d[{"alias_delete": "aliases", "ipset_delete": "ipsets", "entry_delete": "ipset:members", "rule_delete": "rules"}[op]]}
    answer(lab, 500, saves=False)
    assert lab.do(method, tail, body).json()["error"] == "pve_refused"
    answer(lab, 500)
    assert lab.do(method, tail, body).json()["error"] == "write_uncertain"


@pytest.mark.parametrize("status", [400, *OTHERS])
@pytest.mark.parametrize("i", ROUTES)
def test_proxmoxs_words_of_a_stale_digest_are_changed(lab, i, status):  # noqa: F811
    _, method, tail, body, _ = every(lab)[i]
    answer(lab, status, STALE, saves=False)
    got = lab.do(method, tail, body)
    assert (got.status_code, got.json()["error"]) == (409, "changed") and "Nothing was saved" in got.json()["detail"]


@pytest.mark.parametrize("status", [400, 404, 499])
@pytest.mark.parametrize("i", ROUTES)
def test_a_4xx_stays_what_it_was(lab, i, status):  # noqa: F811
    """Proxmox checks parameters and rights before it saves: never `write_uncertain`. Where it looks at a digest, another one is why."""
    _, method, tail, body, _ = every(lab)[i]
    answer(lab, status, saves=False)
    assert (lab.do(method, tail, body).json()["error"]) == "pve_refused"

    def hook(q):
        if q.method == "GET":
            return None
        g = lab.state()
        g["options"]["ndp"] = 0
        for part in (g["rules"], g["aliases"], g["ipsets"], g["entries"]["members"]):
            part[0]["comment"] = "changed"
        return httpx.Response(status, json={"data": None, "message": WORDS})
    lab.up.hook = hook
    assert lab.do(method, tail, body).json()["error"] == ("pve_refused" if i in WITHOUT_DIGEST else "changed")


def test_what_proxmox_says_in_the_detail(lab):  # noqa: F811
    for words, shown in (("", "Proxmox answered 500 (Internal Server Error), and"), ("Disk full.\n", "Proxmox answered 500 (Disk full), and"), ("x" * 5000, f"Proxmox answered 500 ({'x' * 300}), and")):
        d = lab.digests()
        answer(lab, 500, words)
        got = lab.do("PUT", "/options", {"digest": d["options"], "set": {"dhcp": not lab.state()["options"].get("dhcp")}}).json()
        assert got["detail"].startswith(shown), got
        lab.up.hook = None


def test_the_page_reads_again_after_it(lab):  # noqa: F811
    d = lab.digests()["options"]
    assert lab.c.get(lab.url("")).json()["data"]["options"]["values"]["dhcp"] is not True
    answer(lab, 500)
    assert lab.c.put(lab.url("/options"), json={"digest": d, "set": {"dhcp": True}}).status_code == 504
    lab.up.hook = None
    assert lab.c.get(lab.url("")).json()["data"]["options"]["values"]["dhcp"] is True  # the clock stands still: not the copy


# ---- a new rule that is rule 0 already ----

TWICE = {"error": "invalid", "detail": "Not sent to Proxmox: rule: the same rule is rule 0 already", "errors": {"rule": "the same rule is rule 0 already"}}
FULL = {"type": "in", "action": "ACCEPT", "enable": True, "macro": None, "proto": "tcp", "source": "10.20.0.0/24", "dest": "10.20.0.68", "sport": "1024:65535", "dport": "443", "iface": "net0", "log": "info", "comment": "Web"}


def add(lab, rule, check=False, **more):  # noqa: F811
    body = {"digest": lab.digests()["rules"], "rule": rule, "confirm": "web1", **more}
    return lab.do("POST", "/check", check_body("rule_add", "/rules", body)) if check else lab.do("POST", "/rules", body)


@pytest.mark.parametrize("rule", [FULL, RULE, {**RULE, "enable": False}, {"type": "group", "action": "webservers", "enable": True, "iface": "net0"}, {"type": "in", "action": "DROP", "enable": True},
                                  {**RULE, "source": "10.20.0.5/32,2.2.2.0/24"}, {**RULE, "source": "2001:DB8:0::1"}, {**RULE, "source": "dc/office", "comment": "  pad "}])
def test_the_same_rule_is_refused_once_it_is_rule_0(lab, rule):  # noqa: F811
    assert add(lab, rule).status_code == 200
    before = json.dumps(lab.state())
    for check in (True, False):
        got = add(lab, rule, check)
        assert (got.status_code, got.json()) == (400, TWICE)
    assert len(lab.sent()) == 1 and json.dumps(lab.state()) == before
    assert last(lab) == {"status": 400, "error": f"invalid: {TWICE['detail']}", "guard": "passes", "basis": "addresses"}


@pytest.mark.parametrize("field, value", [("type", "out"), ("action", "DROP"), ("enable", False), ("proto", "udp"), ("source", "10.20.1.0/24"), ("source", None), ("dest", "10.20.0.69"), ("sport", None),
                                          ("dport", "444"), ("iface", None), ("log", "nolog"), ("log", None), ("comment", "web"), ("comment", None)])
def test_one_field_that_differs_is_another_rule(lab, field, value):  # noqa: F811
    assert add(lab, FULL).status_code == 200
    other = {**FULL, field: value}
    assert add(lab, other, True).status_code == 200 and add(lab, other).status_code == 200
    assert add(lab, FULL).status_code == 200  # rule 1 is no rule 0


def test_what_only_rule_0_has(lab):  # noqa: F811
    """An ICMP type cannot be set here, and a rule whose `enable` cannot be read is not known to be the same."""
    ping = {"type": "in", "action": "ACCEPT", "enable": True, "proto": "icmp"}
    for raw in ({"icmp-type": "echo-request", "enable": 1}, {"enable": "perhaps"}, {}):
        lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "proto": "icmp", **raw}]
        assert add(lab, ping, True).status_code == 200
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "proto": "icmp", "enable": "1", "source": "", "ipversion": "4", "errors": {"x": "y"}}]
    assert add(lab, ping, True).json() == TWICE


def test_only_adding_is_refused(lab):  # noqa: F811
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1, "macro": m} for m in ("SSH", "Ping")]
    d = lab.digests()["rules"]
    ssh = {"type": "in", "action": "ACCEPT", "enable": True, "macro": "SSH"}
    assert lab.do("PUT", "/rules/1", {"digest": d, "rule": ssh}).status_code == 200
    assert lab.do("PUT", "/rules/0", {"digest": lab.digests()["rules"], "rule": ssh}).status_code == 200


def test_a_list_that_changed_comes_first(lab):  # noqa: F811
    assert add(lab, RULE).status_code == 200
    for check in (True, False):
        assert add(lab, RULE, check, digest="a" * 40).json()["error"] == "changed"


# ---- which guest or node ----

def cluster(nodes=None, n=5):
    head, *nodes_ = rows()
    return [{**head, **({} if nodes is None else {"nodes": nodes})}, *nodes_[:n]]


def fix(node):
    return (f"If {node} was removed from the cluster, its guests' files are still in /etc/pve/nodes/{node}: in Proxmox, move them to another node or delete them. "
            f"If {node} has just joined, wait a moment and try again.")


def guest(vmid=252, node="node9", kind="qemu"):
    return {"type": kind, "vmid": vmid, "node": node}


@pytest.mark.parametrize("more, reason, node", [
    ([guest()], "Proxmox lists guest 252 on node9, but the cluster has no node of that name.", "node9"),
    ([guest(kind="lxc")], "Proxmox lists guest 252 on node9, but the cluster has no node of that name.", "node9"),
    ([guest(1000), guest(260), guest(999, "node8")], "Proxmox lists guest 260 on node9, but the cluster has no node of that name.", "node9"),
    ([{"type": "node", "node": "node9", "status": "online"}, guest()], "Proxmox lists guest 252 on node9, but the cluster has no node of that name.", "node9"),
    ([{"type": "node", "node": n, "status": "offline"} for n in ("node9", "node10")], "Proxmox lists the node node10, but the cluster has no node of that name.", "node10"),
    ([guest(252, "NODE5")], "Proxmox lists guest 252 on NODE5, but the cluster has no node of that name.", "NODE5"),
    ([guest(252, "x\ny"), guest(260)], "Proxmox lists guest 260 on node9, but the cluster has no node of that name.", "node9"),
])
def test_the_guest_or_node_is_named(more, reason, node):
    want = {"check": "cluster_not_whole", "reason": reason, "fix": fix(node)}
    assert fwguard.whole(rows(), [*ONLINE, *more]) == fwguard.whole(rows(), [*more[::-1], *ONLINE]) == want


@pytest.mark.parametrize("nodes, n, reason", [(5, 3, "has 5 nodes, but lists 3 of them."), ("5", 1, "has 5 nodes, but lists 1 of them."), (4, 5, "has 4 nodes, but lists 5."), (1, 5, "has 1 node, but lists 5."), (0, 2, "has 0 nodes, but lists 2.")])
def test_the_count_is_named(nodes, n, reason):
    """The list is not complete then, so nothing is said about a node that is not in it: it was perhaps never removed."""
    want = {"check": "cluster_not_whole", "reason": f"Proxmox says that the cluster {reason}", "fix": UNREAD["fix"]}
    assert fwguard.whole(cluster(nodes, n), ONLINE) == fwguard.whole(cluster(nodes, n), [*ONLINE, guest()]) == want


@pytest.mark.parametrize("name", [None, "", 5, ["node9"], "node9; rm", "../node9", "-node", "n" * 64, "node9\n", "nöde"])
def test_a_name_that_is_none_is_not_repeated(name):
    for more in (guest(252, name), {"type": "node", "node": name, "status": "online"}):
        assert fwguard.whole(rows(), [*ONLINE, more]) == UNREAD


@pytest.mark.parametrize("vmid", [None, "252", True, 2.5, -1])
def test_nor_is_a_number_that_is_none(vmid):
    assert fwguard.whole(rows(), [*ONLINE, guest(vmid)]) == UNREAD


@pytest.mark.parametrize("nodes", [None, True, "", "05", "five", -5, 5.5, [5], "6" * 40])
def test_a_count_that_is_none_is_not_repeated(nodes):
    head, *rest = rows()
    assert fwguard.whole([{**head, "nodes": nodes}, *rest], ONLINE) == UNREAD


def test_the_words_on_the_route_and_in_the_page(lab):  # noqa: F811
    lab.up.cluster.resources.append({"id": "qemu/260", "type": "qemu", "vmid": 260, "node": "node9", "name": "left1", "status": "stopped"})
    no = {"check": "cluster_not_whole", "reason": "Proxmox lists guest 260 on node9, but the cluster has no node of that name.", "fix": fix("node9")}
    for g in (VM, CT):
        assert lab.fire(g)["write_blocked"] == no
        assert lab.do("POST", "/aliases", {"digest": lab.digests(g)["aliases"], "name": "shop", "cidr": "10.20.0.1"}, g).json() == {"error": "lockout_guard", "detail": f"{no['reason']} {no['fix']}", **no}
    assert lab.sent() == [] and last(lab)["guard"] == "cluster_not_whole"


# ---- the name is asked for only when the guest accepted something before ----

def before(options, rules, groups=None, nics=ON):
    groups = groups or {}
    return fwguard.was_closed(options, rules, set(groups), groups, True, IPT, nics)


ANY = r(action="DROP")
SHUT = {"enable": 1, "policy_in": "DROP"}


@pytest.mark.parametrize("options, rules, groups, nics, want", [
    (SHUT, [], {}, ON, True), ({"enable": 1}, [], {}, ON, True), ({**SHUT, "policy_in": "REJECT"}, [r("out"), r(enable=0), r("group", "gone")], {}, ON, True),
    (SHUT, [ANY, r()], {}, ON, True), ({**SHUT, "policy_in": "ACCEPT"}, [ANY, r()], {}, ON, True), (SHUT, [{**ANY, "iface": "net0"}, r()], {}, ON, True),
    (SHUT, [r("group", "web"), r()], {"web": [ANY]}, ON, True), (SHUT, [r(iface="net7")], {}, ON, True), (SHUT, [r(action="DROP", proto="tcp")], {}, ON, True),
    # it accepts something
    ({"enable": 0}, [], {}, ON, False), ({}, [], {}, ON, False), ({**SHUT, "policy_in": "ACCEPT"}, [], {}, ON, False), (SHUT, [r()], {}, ON, False), (SHUT, [r(action="DROP", proto="tcp"), r()], {}, ON, False),
    (SHUT, [r("group", "web")], {"web": [r(proto="tcp")]}, ON, False),
    # a DROP from every address of one IP version leaves the other one open
    (SHUT, [r(action="DROP", source="0.0.0.0/0"), r()], {}, ON, False), (SHUT, [r(action="DROP", dest="::/1,8000::/1"), r()], {}, ON, False),
    ({**SHUT, "policy_in": "ACCEPT"}, [r(action="DROP", source="0.0.0.0/0")], {}, ON, False), (SHUT, [r(action="DROP", source="0.0.0.0/0")], {}, ON, True),
    # cannot tell: then it is asked, as before
    ({"enable": "perhaps"}, [], {}, ON, False), ({"enable": 1, "policy_in": "x"}, [], {}, ON, False), ({"enable": 1, "policy_in": []}, [], {}, ON, False), (SHUT, [r(enable="perhaps")], {}, ON, False),
    (SHUT, [{**ANY, "enable": "perhaps"}, r()], {}, ON, False), (SHUT, [], {}, None, False), (SHUT, [ANY], {}, None, False), (SHUT, [r(action="accept")], {}, ON, False), (SHUT, [r(action=None)], {}, ON, False),
    (SHUT, [{"action": "ACCEPT", "enable": 1}], {}, ON, False), (SHUT, [r("group", "web")], {"web": [r(enable=None)]}, ON, False), (SHUT, [r("inbound")], {}, ON, False),
])
def test_was_it_closed_before(options, rules, groups, nics, want):
    assert before(options, rules, groups, nics) is want
    if want:
        assert fwguard.inbound_after(options, rules, set(groups), groups, True, IPT, nics)[1] is True  # by the same function


def test_a_group_whose_rules_were_not_read_is_not_closed():
    assert fwguard.was_closed(SHUT, [r("group", "web")], {"web"}, {}, True, IPT, ON) is False


V4, V6 = "10.20.0.5", "2001:db8::5"
PACKETS = [(nic, src, proto) for nic in ("net0", "net1") for src in (V4, "200.0.0.1", V6, "f000::1") for proto in ("tcp", "udp")]
SOURCES = {"0.0.0.0/0": (V4, "200.0.0.1"), "::/0": (V6, "f000::1"), "0.0.0.0/1,128.0.0.0/1": (V4, "200.0.0.1"), "0.0.0.0-255.255.255.255": (V4, "200.0.0.1"), "10.20.0.0/24": (V4,), "2001:db8::/64": (V6,)}


def may_come_in(options, rules, groups, nics):
    """Said once more and differently: is there a packet that this guest may accept, whatever cannot be told being read as it opens most?"""
    def lets(rule, p):
        """1 surely matches, 0 not, None perhaps."""
        nic, src, proto = p
        if rule.get("enable") in (0, "0") or rule.get("errors") or str(rule.get("type") or "in") == "out":
            return 0
        if rule.get("iface") not in (None, nic) or rule.get("proto") not in (None, proto) or ("source" in rule and rule["source"] != "dc/office" and src not in SOURCES[rule["source"]]):
            return 0
        return 1 if rule.get("enable") == 1 and rule.get("type") and rule.get("source") != "dc/office" else None

    def accepted(p):
        for top in rules:
            if top["type"] != "group":
                inner = [(top, 1)]
            elif top["action"] not in groups:
                continue
            else:
                inner = [(x, lets({**top, "type": "in"}, p)) for x in groups[top["action"]]]
            for rule, outer in inner:
                m = 0 if 0 in (outer, lets(rule, p)) else None if None in (outer, lets(rule, p)) else 1
                if m != 0 and rule["action"] not in ("DROP", "REJECT"):
                    return True
                if m == 1:
                    return False
        return options.get("policy_in", "DROP") not in ("DROP", "REJECT")
    if options.get("enable", 0) != 1:
        return options.get("enable", 0) != 0 or True
    return any(accepted(p) for p in PACKETS if nics is None or p[0] in {n["key"] for n in nics})


TWO = [*ON, {"key": "net1", "bridge": "vmbr1", "firewall": True}]


def a_rule(rnd, kinds=("ACCEPT", "DROP", "REJECT"), odd=.05):
    more = rnd.choice([{}, {}, {"proto": "tcp"}, {"source": rnd.choice([*SOURCES, "dc/office"])}, {"iface": rnd.choice(["net0", "net1", "net7"])}, {"errors": {"source": "x"}}])
    return r(rnd.choice(["in", "in", "in", "out"]), rnd.choice(kinds), "perhaps" if rnd.random() < odd else rnd.choice([1, 1, 1, 0]), **more)


def a_guest(rnd, odd=.05):
    groups = {"web": [a_rule(rnd, odd=odd) for _ in range(rnd.randint(0, 2))]}
    rules = [r("group", rnd.choice(["web", "web", "gone"]), rnd.choice([1, 1, 0]), **rnd.choice([{}, {"iface": "net0"}])) if rnd.random() < .25 else a_rule(rnd, odd=odd) for _ in range(rnd.randint(0, 3))]
    options = {"enable": "perhaps" if rnd.random() < odd else rnd.choice([1, 1, 1, 0]), "policy_in": rnd.choice(["DROP", "DROP", "REJECT", "ACCEPT"])}
    return options, rules, groups, rnd.choice([ON, ON, TWO, *([None] if odd else [])])


def a_change(rnd, options, rules):
    how = rnd.choice(["options", "add", "edit", "move", "delete"])
    at = rnd.randrange(len(rules)) if rules else None
    if how == "options" or (at is None and how != "add"):
        return {**options, rnd.choice(["enable", "policy_in"]): rnd.choice([1, 0])} if rnd.random() < .3 else {**options, "enable": 1, "policy_in": rnd.choice(["DROP", "ACCEPT"])}, rules
    if how == "add":
        return options, [a_rule(rnd), *rules]
    rest = [*rules[:at], *rules[at + 1:]]
    if how == "delete":
        return options, rest
    to = rnd.randint(0, len(rest)) if how == "move" else at
    return options, [*rest[:to], rules[at] if how == "move" else a_rule(rnd), *rest[to:]]


def test_a_guest_that_accepts_something_is_never_closed_without_its_name():
    """Random guests and changes. Before this round the name was asked for whenever nothing is accepted afterwards; now it is left out only
    when nothing could come in before either."""
    rnd, asked, left_out, one_version = random.Random(20), 0, 0, 0
    for _ in range(30000):
        options, rules, groups, nics = a_guest(rnd)
        after = a_change(rnd, options, rules)
        facts = (set(groups), groups, True, IPT, nics)
        closed = fwguard.inbound_after(*after, *facts)[1]
        was = fwguard.was_closed(options, rules, *facts)
        comes_in = may_come_in(options, rules, groups, nics)
        assert not (was and comes_in), (options, rules, groups, nics)  # "closed before" is only said when it is certain
        if closed and comes_in:
            asked += 1
            one_version += fwguard.inbound_after(options, rules, *facts)[1]  # the function alone would call it closed already
        left_out += closed and was
    assert asked > 3000 and left_out > 3000 and one_version > 50


@pytest.mark.parametrize("seed", range(12))
def test_the_same_on_the_routes(lab, seed):  # noqa: F811
    """What the write itself does: 409 and nothing sent exactly when nothing is accepted afterwards and something was before; `check` says the same.
    The facts are those of the function, and no other answer of the routes depends on the state before."""
    rnd, seen = random.Random(seed), set()
    lab.state()
    names = {"/cluster/firewall/groups": [{"group": "webservers"}]}
    for _ in range(40):
        options, rules, groups, _ = a_guest(rnd, odd=0)
        groups = {"webservers": groups["web"]}
        rules = [{**x, "action": "webservers"} if x["action"] == "web" else x for x in rules]
        lab.paths = {**names, "/cluster/firewall/groups/webservers": [{**x, "pos": i, "digest": "x"} for i, x in enumerate(groups["webservers"])]}
        lab.state()["options"] = dict(options)
        lab.state()["rules"] = [dict(x) for x in rules]
        d, n, facts = lab.digests(), len(rules), (set(groups), groups, True, IPT, ON)
        op = rnd.choice(["options", "rule_add", *(["rule_edit", "rule_delete"] if n else []), *(["rule_move"] if n > 1 else [])])
        new = {**rnd.choice([{"type": "in", "action": "DROP"}, {"type": "in", "action": "ACCEPT"}, {"type": "in", "action": "ACCEPT", "proto": "tcp"}]), "enable": rnd.random() < .7}
        raw = {**new, "enable": int(new["enable"])}
        pos, to = (rnd.randrange(n), rnd.randrange(n)) if n else (0, 0)
        if op == "rule_move" and to == pos:
            continue
        rest = [*rules[:pos], *rules[pos + 1:]]
        if op == "options":
            values = rnd.choice([{"enable": True}, {"policy_in": "DROP"}, {"policy_in": "ACCEPT"}, {"macfilter": True}])
            method, tail, body, after = "PUT", "/options", {"digest": d["options"], "set": values}, ({**options, **values}, rules)
        elif op == "rule_add":
            method, tail, body, after = "POST", "/rules", {"digest": d["rules"], "rule": new}, (options, [raw, *rules])
            if rules and {k: v for k, v in rules[0].items() if k not in ("errors", "digest")} == raw:
                continue
        elif op == "rule_edit":
            method, tail, body, after = "PUT", f"/rules/{pos}", {"digest": d["rules"], "rule": new}, (options, [*rules[:pos], raw, *rules[pos + 1:]])
        elif op == "rule_delete":
            method, tail, body, after = "DELETE", f"/rules/{pos}", {"digest": d["rules"]}, (options, rest)
        else:
            method, tail, body, after = "POST", f"/rules/{pos}/move", {"digest": d["rules"], "to": to}, (options, [*rest[:to], rules[pos], *rest[to:]])
        said, closed = fwguard.inbound_after(*after, *facts)
        was, comes_in = fwguard.was_closed(options, rules, *facts), may_come_in(options, rules, groups, ON)
        needs = closed and not was
        assert not closed or needs or not comes_in
        assert lab.do("POST", "/check", check_body(op, tail, body)).json() == {"ok": True, "confirm_needed": needs, "was_closed": was, "inbound_after": said}
        sent = len(lab.up.writes)
        got = lab.do(method, tail, body)
        if needs:
            assert (got.status_code, got.json()["error"], got.json()["was_closed"], got.json()["inbound_after"]) == (409, "confirm_needed", False, said) and len(lab.up.writes) == sent
            assert lab.do(method, tail, {**body, "confirm": "web"}).json()["error"] == "confirm_needed" and len(lab.up.writes) == sent
            assert lab.do(method, tail, {**body, "confirm": "web1"}).status_code == 200
        else:
            assert got.status_code == 200, got.text
        seen.add((closed, was))
    assert len(seen) >= 3


def test_a_closed_guest_is_not_asked_again_and_opening_it_is_not_forgotten(lab):  # noqa: F811
    lab.digests()
    lab.state()["rules"][:] = []
    for tail, body in (("/options", {"set": {"macfilter": True}}), ("/options", {"set": {"policy_in": "REJECT"}})):
        assert lab.do("PUT", tail, {**body, "digest": lab.digests()["options"]}).status_code == 200
    ping = {"type": "in", "action": "ACCEPT", "enable": True, "macro": "Ping"}
    got = lab.do("POST", "/check", {"op": "rule_add", "digest": None, "rule": ping}).json()
    assert (got["was_closed"], got["confirm_needed"], got["inbound_after"]["accept_rules"]) == (True, False, [0])
    assert lab.do("POST", "/rules", {"digest": None, "rule": ping}).status_code == 200
    got = lab.do("DELETE", "/rules/0", {"digest": lab.digests()["rules"]})  # now it accepts something
    assert (got.status_code, got.json()["error"], got.json()["was_closed"]) == (409, "confirm_needed", False)


def test_a_firewall_that_was_off_let_everything_in(lab):  # noqa: F811
    lab.digests()
    lab.state()["rules"][:] = []
    lab.state()["options"].update(enable=0)
    body = {"digest": lab.digests()["options"], "set": {"enable": True}}
    assert lab.do("PUT", "/options", body).json()["error"] == "confirm_needed"
    assert lab.do("POST", "/rules", {"digest": None, "rule": DROP}).status_code == 200  # still off


def test_the_name_of_an_alias_or_a_set_is_typed_all_the_same(lab):  # noqa: F811
    lab.digests()
    lab.state()["rules"][:] = []
    d = lab.digests()
    for tail, digest in (("/aliases/spare", d["aliases"]), ("/ipsets/zspare", d["ipsets"])):
        assert lab.do("DELETE", tail, {"digest": digest}).json()["error"] == "confirm_mismatch"
    got = lab.do("POST", "/check", {"op": "alias_delete", "name": "spare", "digest": d["aliases"]}).json()
    assert got["confirm_needed"] is True and got["was_closed"] is True


# ---- `ipversion` is text or a number ----

@pytest.mark.parametrize("rule, raw", [({"source": "10.20.0.5"}, "4"), ({"dest": "2001:db8::/64"}, "6"), ({"source": "10.20.0.5-10.20.0.9"}, "4"), ({"source": "10.20.0.5,10.20.1.0/24"}, "4"),
                                       ({"proto": "icmp"}, 4), ({"proto": "ipv6-icmp"}, 6), ({"proto": "ipv6-icmp", "source": "2001:db8::5"}, 6), ({"source": "dc/office"}, 4), ({"source": "guest/spare"}, 4),
                                       ({"source": "+dc/management", "dest": "10.20.0.5"}, "4"), ({}, None)])
def test_the_version_is_a_number_for_both(lab, rule, raw):  # noqa: F811
    lab.digests()
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1, **rule}]
    listed = lab.up.cluster.fw.read("/nodes/node1/qemu/251/firewall/rules")[1]["data"][0].get("ipversion")
    assert (type(listed), listed) == (type(raw), raw)
    got = lab.fire()["rules"][0]["ipversion"]
    assert got == (None if raw is None else int(raw)) and type(got) is (type(None) if raw is None else int)


# ---- no answer at all ----

SILENT = ("The request reached Proxmox but no answer came back: it is not known whether the change was saved. "
          "It was not sent again: look at the current values before you try again.")


@pytest.mark.parametrize("broken", [httpx.ReadTimeout, httpx.RemoteProtocolError])
@pytest.mark.parametrize("i", ROUTES)
def test_no_answer_sends_nobody_to_a_task_list(lab, i, broken):  # noqa: F811
    _, method, tail, body, _ = every(lab)[i]

    def hook(q):
        if q.method != "GET":
            raise broken("x", request=q)
    lab.up.hook = hook
    got = lab.do(method, tail, body)
    assert (got.status_code, got.json()) == (504, {"error": "write_uncertain", "detail": SILENT})
    assert last(lab)["error"] == "sent, no answer"


def test_other_routes_keep_their_words(lab):  # noqa: F811
    def hook(q):
        if q.method != "GET":
            raise httpx.ReadTimeout("x", request=q)
    lab.up.hook = hook
    got = lab.c.post("/api/v1/vms/node1/251/snapshots", json={"name": "before"})
    assert (got.status_code, got.json()) == (504, {"error": "write_uncertain", "detail": "The request reached Proxmox but no answer came back. It was not sent again: check the task list before retrying."})


# ---- a NIC without firewall=1 is not filtered ----

def test_the_flag_of_a_nic_does_not_change_when_the_name_is_asked():
    """Random guests and changes, each with every combination of flags: the same verdict before and after, the same positions, and the keys named."""
    rnd, seen = random.Random(4), set()
    for _ in range(4000):
        options, rules, groups, nics = a_guest(rnd)
        after = a_change(rnd, options, rules)
        facts = (set(groups), groups, True, IPT)
        want = None
        for flags in range(1 << len(nics or [])):
            some = nics and [{**n, "firewall": bool(flags >> i & 1)} for i, n in enumerate(nics)]
            said, closed = fwguard.inbound_after(*after, *facts, some)
            assert said["unfiltered_nics"] == (None if some is None else [n["key"] for n in some if not n["firewall"]])
            verdict = (closed, fwguard.was_closed(options, rules, *facts, some), said["accept_rules"], said["closed_by"], said["policy_in"])
            want = want or verdict
            assert verdict == want
            seen.add((None if some is None else len(said["unfiltered_nics"]), closed))
    assert {(n, c) for n in (0, 1) for c in (True, False)} <= seen
    assert fwguard.inbound_after({"enable": 1}, [], set(), {}, True, IPT, None)[0]["unfiltered_nics"] is None


# ---- an alias's address of the other IP version ----

OPENS = {"type": "in", "action": "ACCEPT", "enable": 1}
MIXED = "a rule that names it would mix IPv4 and IPv6"


@pytest.mark.parametrize("now, new", [("10.20.0.81", "2001:db8::81"), ("10.20.0.0/24", "::/0"), ("2001:db8::81", "10.20.0.81"), ("2001:db8::/64", "10.20.0.0/24")])
@pytest.mark.parametrize("rule", [{"source": "guest/spare"}, {"dest": "Spare"}, {"source": "guest/SPARE", "dest": "10.20.0.5"}, {"source": "spare", "enable": 0}, {"dest": "guest/spare", "type": "out"}])
def test_the_other_version_is_refused_while_a_rule_names_the_alias(lab, now, new, rule):  # noqa: F811
    lab.digests()
    g = lab.state()
    next(a for a in g["aliases"] if a["name"] == "spare")["cidr"] = now
    g["rules"][:] = [dict(OPENS), {**OPENS, **rule}]
    body = {"digest": lab.digests()["aliases"], "cidr": new, "comment": "x"}
    want = {"error": "in_use", "detail": f"This alias is still used by rule 1: {MIXED}", "used_by": [{"rule": 1}]}
    for got in (lab.do("POST", "/check", check_body("alias_edit", "/aliases/spare", body)), lab.do("PUT", "/aliases/spare", body)):
        assert (got.status_code, got.json()) == (409, want)
    assert lab.sent() == []


@pytest.mark.parametrize("body, rules, entries", [
    ({"cidr": "10.20.0.99"}, True, True), ({"cidr": "10.20.0.0/24"}, True, True), ({"cidr": "10.20.0.81", "comment": "x"}, True, True), ({"cidr": "2001:db8::81"}, False, True),
    ({"cidr": "2001:db8::81"}, False, False), ({"cidr": "2001:db8::81", "rename": "extra"}, False, False)])
def test_what_does_not_mix_is_saved_as_before(lab, body, rules, entries):  # noqa: F811
    """The same version, a comment, and an alias that only an IP set or nothing names. `dc/spare` is the cluster's alias, not the guest's."""
    lab.digests()
    g = lab.state()
    g["rules"][:] = [{**OPENS, "source": "guest/spare"}] if rules else [{**OPENS, "source": "dc/spare"}, {**OPENS, "source": "+guest/spare"}]
    if entries:
        g["entries"]["members"].append({"cidr": "guest/spare"})
    assert lab.do("PUT", "/aliases/spare", {"digest": lab.digests()["aliases"], **body}).status_code == 200


def test_the_older_refusals_of_an_alias_come_first(lab):  # noqa: F811
    lab.digests()
    g = lab.state()
    g["rules"][:] = [{**OPENS, "source": "guest/spare"}]
    six = {"cidr": "2001:db8::81"}

    def says(body):
        got = lab.do("PUT", "/aliases/spare", {"digest": lab.digests()["aliases"], **body})
        return got.status_code, got.json().get("errors") or got.json()["detail"]
    assert says({**six, "rename": "extra"}) == (409, "This alias is still used by rule 0")
    assert says({**six, "rename": "balancer"}) == (400, {"rename": "this guest has one of that name already"})
    assert says({**six, "digest": "a" * 40})[1] == fwwrite.CHANGED
    g["entries"]["ipfilter-net0"].append({"cidr": "guest/spare"})
    assert says(six)[0] == 400
