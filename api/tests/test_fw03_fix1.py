# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 3, fix round 1: the typed name for a change of an alias or an IP set, of the cluster and of a guest;
a set or alias that takes the place of another one; what is not read; a version that cannot be told. The random comparison is in test_fw03_fix1_model.py."""
import ipaddress
import random

import pytest

from app import fwguard, fwnames, fwstate, fwuse
from tests import pvemock
from tests.fwlab import WEB1, dc, make_dc  # noqa: F401  (fixtures)
from tests.test_fw02_write import VM, check_body, lab, make_lab  # noqa: F401
from tests.test_fw03_contract import request

ACCEPT, DROP = {"type": "in", "action": "ACCEPT", "enable": 1}, {"type": "in", "action": "DROP", "enable": 1}
EVERY, HALF, REST = "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"
GONE = {"errors": {"source": "no such alias"}}


# ---- what an IP set matches ----

def held(ranges, address):
    return any(a <= address <= b for a, b in ranges)


def test_the_narrowest_entry_decides():
    """Against the definition, on every address of a small network."""
    rng = random.Random(1)
    base = int(ipaddress.ip_address("10.0.0.0"))
    for _ in range(400):
        nets = {ipaddress.ip_network((base + rng.randrange(64) // 2 ** (32 - p) * 2 ** (32 - p), p)): rng.random() < .6 for p in (rng.randint(26, 32) for _ in range(rng.randint(0, 7)))}
        got = fwnames._narrowest(nets)
        for a in range(base - 2, base + 66):
            around = [n for n in nets if ipaddress.ip_address(a) in n]
            assert held(got[4], a) is bool(around and nets[max(around, key=lambda n: n.prefixlen)]), (nets, a)
        assert got[6] == []


def test_the_ends_of_all_addresses():
    n = ipaddress.ip_network
    assert fwnames._narrowest({n(HALF): True, n(REST): True})[4] == [(0, 2 ** 31 - 1), (2 ** 31, 2 ** 32 - 1)]
    assert fwnames._narrowest({n("::/0"): True, n("ffff::/16"): False})[6] == [(0, (0xffff << 112) - 1)]


def matched(rows, aliases=(), own=None, first=None):
    names = fwnames.Names(fwnames.objects(aliases, {"s": rows}), own, first)
    return [fwnames._text(r) for r in names.matched("s", False)]


A, B = "10.20.5.0/24", "10.20.5.0-10.20.5.255"


@pytest.mark.parametrize("rows, surely, maybe", [
    ([], "", ""), ([{"cidr": A}], B, B), ([{"cidr": A, "nomatch": 1}], "", ""), ([{"cidr": A, "errors": {"cidr": "x"}}], "", ""),
    ([{"cidr": A}, {"cidr": "10.20.5.0/25", "nomatch": 1}, {"cidr": "10.20.5.128/25", "nomatch": 1}], "", ""),  # its exceptions leave nothing
    ([{"cidr": "10.20.5.0/25"}, {"cidr": A, "nomatch": 1}], "10.20.5.0-10.20.5.127", "10.20.5.0-10.20.5.127"),
    ([{"cidr": "dc/gone"}], "", ""), ([{"cidr": "a1"}], B, B), ([{"cidr": "DC/A1"}], B, B), ([{"cidr": "guest/a1"}], "", ""),
    ([{"cidr": "wide"}], "", "0.0.0.0-255.255.255.255"),  # not marked: nobody has seen what Proxmox makes of it
    ([{"cidr": "wide", "errors": {"cidr": "a zero prefix is not allowed in ipset entries"}}], "", ""),
    ([{"cidr": "a1"}, {"cidr": A, "nomatch": 1}], "", B),  # the same network twice: which one counts cannot be told
    ([{"cidr": 7}], "", "")])
def test_what_a_set_matches(rows, surely, maybe):
    assert matched(rows, [{"name": "a1", "cidr": A}, {"name": "wide", "cidr": EVERY}]) == [surely, maybe]


def test_an_entry_whose_fault_is_gone():
    """`errors` are from before the change: an alias that did not exist, or that had the prefix 0."""
    rows = [{"cidr": "a1", "errors": {"cidr": "x"}}]
    for old, now in (([], B), ([{"name": "a1", "cidr": EVERY}], B), ([{"name": "a1", "cidr": "10.20.9.0/24"}], "")):  # the last was faulty for another reason
        first = fwnames.Names(fwnames.objects(old, {"s": rows}))
        assert matched(rows, [{"name": "a1", "cidr": A}], first=first) == [now, now]


def test_a_guests_own_name_comes_first_and_not_in_a_group():
    own = fwnames.objects([{"name": "a1", "cidr": "10.20.0.7"}], {"s": [{"cidr": "a1"}, {"cidr": "dc/a1"}]})
    names = fwnames.Names(fwnames.objects([{"name": "a1", "cidr": A}], {"s": [{"cidr": "a1"}]}), own)
    text = lambda n, side: fwnames._text(n.side(side)[0])  # noqa: E731
    assert [text(names, x) for x in ("a1", "dc/a1", "guest/A1")] == ["10.20.0.7-10.20.0.7", B, "10.20.0.7-10.20.0.7"]
    assert [text(names, x) for x in ("+s", "+guest/s", "+dc/s")] == [f"10.20.0.7-10.20.0.7,{B}"] * 2 + [B]
    assert text(names.cluster(), "a1") == B and names.cluster().side("guest/a1") is None and names.side("+sdn/s") is None


# ---- one rule ----

def verdict(rules, before, after, options=None):
    """asked, was_closed, accept_rules. before, after: (aliases, sets) of the cluster."""
    first = fwnames.Names(fwnames.objects(*before))
    at = lambda names: fwnames.Inbound(options or {"enable": 1, "policy_in": "DROP"}, rules, set(), {}, True, names)  # noqa: E731
    v = fwnames.verdict(at(first), at(fwnames.Names(fwnames.objects(*after), None, first)), {"host_enabled": True, "backend": fwstate.IPTABLES, "service": True},
                        [{"key": "net0", "bridge": "vmbr0", "firewall": True}])
    return v.asked, v.was_closed, v.inbound["accept_rules"]


def al(**kw):
    return [{"name": n, "cidr": c} for n, c in kw.items()]


HTTPS = {**ACCEPT, "proto": "tcp", "dport": "443"}
SIX = "2001:db8::/32"


@pytest.mark.parametrize("rules, before, after, want", [
    ([{**HTTPS, "source": "+s"}], ([], {"s": [{"cidr": A}]}), ([], {"s": []}), (True, False, [])),
    ([{**HTTPS, "source": "+s"}], ([], {"s": []}), ([], {"s": []}), (False, True, [])),  # closed before, and nobody is asked again
    ([{**HTTPS, "source": "+s"}], ([], {"s": []}), ([], {"s": [{"cidr": A}]}), (False, True, [0])),
    ([{**HTTPS, "source": "+s"}, HTTPS], ([], {"s": [{"cidr": A}]}), ([], {"s": []}), (False, False, [1])),
    # an exception in the set keeps the condition of a DROP; one of the other IP version does not
    ([{**DROP, "source": "+s"}, HTTPS], ([], {"s": [{"cidr": HALF}, {"cidr": A, "nomatch": 1}]}), ([], {"s": [{"cidr": HALF}, {"cidr": REST}, {"cidr": A, "nomatch": 1}]}), (False, False, [1])),
    ([{**DROP, "source": "+s"}, HTTPS], ([], {"s": [{"cidr": HALF}, {"cidr": SIX, "nomatch": 1}]}), ([], {"s": [{"cidr": HALF}, {"cidr": REST}, {"cidr": SIX, "nomatch": 1}]}), (True, False, [])),
    # only addresses of the other version are left
    ([{**HTTPS, "source": "+s", "dest": "10.20.0.9"}], ([], {"s": [{"cidr": A}, {"cidr": SIX}]}), ([], {"s": [{"cidr": SIX}]}), (True, False, [])),
    ([{**ACCEPT, "proto": "icmp", "source": "+s"}], ([], {"s": [{"cidr": A}, {"cidr": SIX}]}), ([], {"s": [{"cidr": SIX}]}), (True, False, [])),
    # a rule that begins to work; one that is faulty for another reason does not; nor one whose alias is still missing
    ([{**DROP, "source": "x1", **GONE}, HTTPS], ([], {}), (al(x1=EVERY), {}), (True, False, [])),
    ([{**DROP, "source": "x1", "errors": {"source": "no such alias", "dport": "x"}}, HTTPS], ([], {}), (al(x1=EVERY), {}), (False, False, [1])),
    ([{**DROP, "source": "x1", "dest": "x2", **GONE}, HTTPS], ([], {}), (al(x1=EVERY), {}), (False, False, [1])),
    ([{**HTTPS, "source": "x1", **GONE}], ([], {}), (al(x1=A), {}), (False, True, [0])),
    ([{**HTTPS, "source": "x1", "dest": "2001:db8::1", **GONE}], ([], {}), (al(x1=A), {}), (False, True, [])),  # and mixes the versions
    # what cannot be told: a prefix of 0 in a set, not marked by Proxmox
    ([{**DROP, "source": "+s"}, HTTPS], (al(x1=A), {"s": [{"cidr": "x1"}]}), (al(x1=EVERY), {"s": [{"cidr": "x1"}]}), (True, False, [])),
    ([{**DROP, "source": "+s"}, HTTPS], (al(x1=EVERY), {"s": [{"cidr": "x1", "errors": {"cidr": "x"}}]}), (al(x1=EVERY), {"s": [{"cidr": "x1", "errors": {"cidr": "x"}}]}), (False, False, [1])),
    # as before: a set of SDN, a rule that is off, one that goes out
    ([{**HTTPS, "source": "+sdn/vnet1-all"}], ([], {}), ([], {}), (False, False, [0])),
    ([{**DROP, "source": "x1", "enable": 0}, {**DROP, "type": "out", "source": "x1"}, HTTPS], (al(x1=A), {}), (al(x1=EVERY), {}), (False, False, [2])),
])
def test_the_verdict(rules, before, after, want):
    assert verdict(rules, before, after) == want


def test_what_was_asked_before_is_asked_still():
    """The rule from an empty set goes: nothing came in, but the rules as they stand said so already and the name was asked for. `was_closed` agrees with it."""
    names = fwnames.Names(fwnames.objects([], {"s": []}))
    at = lambda rules: fwnames.Inbound({"enable": 1}, rules, set(), {}, True, names)  # noqa: E731
    v = fwnames.verdict(at([{**HTTPS, "source": "+s"}]), at([]), {"host_enabled": True, "backend": fwstate.IPTABLES, "service": True}, [{"key": "net0", "bridge": None, "firewall": True}])
    assert (v.asked, v.was_closed) == (True, False)


# ---- a guest's own aliases and IP sets, through the routes of phase 2 ----

OWN = {  # what: (web1's rules, changes of its objects before, op, path, body without its digest, whose digest)
    "the last entry goes": ([{**HTTPS, "source": "+guest/mine"}], {"mine": [{"cidr": A}]}, "entry_delete", "/ipsets/mine/entries", {"cidr": A}, "ipset:mine"),
    "it becomes an exception": ([{**HTTPS, "source": "+mine"}], {"mine": [{"cidr": A}]}, "entry_edit", "/ipsets/mine/entries", {"cidr": A, "nomatch": True}, "ipset:mine"),
    "the exception that leaves nothing": ([{**HTTPS, "dest": "+mine"}], {"mine": [{"cidr": A}, {"cidr": "10.20.5.128/25", "nomatch": 1}]}, "entry_add", "/ipsets/mine/entries", {"cidr": "10.20.5.0/25", "nomatch": True}, "ipset:mine"),
    "a DROP from every address": ([{**DROP, "source": "+mine"}, HTTPS], {"mine": [{"cidr": HALF}]}, "entry_add", "/ipsets/mine/entries", {"cidr": REST}, "ipset:mine"),
    "the exception goes": ([{**DROP, "source": "+mine"}, HTTPS], {"mine": [{"cidr": HALF}, {"cidr": REST}, {"cidr": A, "nomatch": 1}]}, "entry_delete", "/ipsets/mine/entries", {"cidr": A}, "ipset:mine"),
    "the alias of a DROP": ([{**DROP, "source": "guest/spare"}, HTTPS], {}, "alias_edit", "/aliases/spare", {"cidr": EVERY}, "aliases"),
    "the alias in the only set": ([{**HTTPS, "source": "+mine"}], {"mine": [{"cidr": "spare"}]}, "alias_edit", "/aliases/spare", {"cidr": EVERY}, "aliases"),
    "a new alias wakes a DROP": ([{**DROP, "source": "guest/shop", **GONE}, HTTPS], {}, "alias_add", "/aliases", {"name": "shop", "cidr": EVERY}, "aliases"),
    "a new name wakes a DROP": ([{**DROP, "source": "guest/shop", **GONE}, HTTPS], {"spare": EVERY}, "alias_edit", "/aliases/spare", {"cidr": EVERY, "rename": "shop"}, "aliases"),
    "a set's new name wakes a DROP": ([{**DROP, "source": "+guest/shop", **GONE}, HTTPS], {"mine": [{"cidr": HALF}, {"cidr": REST}]}, "ipset_edit", "/ipsets/mine", {"rename": "shop"}, "ipsets"),
}
METHOD = {"add": "POST", "edit": "PUT", "delete": "DELETE"}


def prepare(lab, rules, objects):  # noqa: F811
    s = lab.state()
    s["rules"][:] = [dict(r) for r in rules]
    s["options"].update(enable=1, policy_in="DROP")
    for name, what in objects.items():
        if isinstance(what, str):
            next(a for a in s["aliases"] if a["name"] == name)["cidr"] = what
        else:
            s["ipsets"].append({"name": name})
            s["entries"][name] = [dict(e) for e in what]


@pytest.mark.parametrize("how", OWN)
def test_a_guest_that_closes_itself_through_its_own_objects(lab, how):  # noqa: F811
    rules, objects, op, path, body, of = OWN[how]
    prepare(lab, rules, objects)
    body = {"digest": lab.digests()[of], **body}
    said = lab.do("POST", "/check", check_body(op, path, body)).json()
    assert (said["confirm_needed"], said["was_closed"], said["inbound_after"]["accept_rules"]) == (True, False, []), said
    for wrong in (None, "spare", "mine"):  # the guest's name, not the object's
        r = lab.do(METHOD[op.split("_")[1]], path, {**body, "confirm": wrong})
        assert (r.status_code, r.json()["error"], r.json()["inbound_after"]) == (409, "confirm_needed", said["inbound_after"]) and lab.sent() == []
    assert lab.do("POST", "/check", check_body(op, path, {**body, "confirm": "web1"})).json()["confirm_needed"] is False
    assert lab.do(METHOD[op.split("_")[1]], path, {**body, "confirm": "web1"}).status_code == 200 and len(lab.sent()) == 1


def test_an_alias_of_the_cluster_in_a_rule_of_the_guest(lab):  # noqa: F811
    """A guest's new DROP from an alias or a set of the cluster that is every address, or a group's: what the names stand for is read."""
    lab.state()["rules"][:] = [HTTPS]
    lab.paths = {"/cluster/firewall/aliases": [{"name": "office", "cidr": EVERY, "digest": "a"}], "/cluster/firewall/ipset": [{"name": "management", "digest": "a"}],
                 "/cluster/firewall/ipset/management": [{"cidr": HALF, "digest": "a"}, {"cidr": REST, "digest": "a"}]}
    for source in ("dc/office", "+dc/management"):
        r = lab.do("POST", "/rules", {"digest": lab.digests()["rules"], "rule": {"type": "in", "action": "DROP", "enable": True, "source": source}})
        assert (r.status_code, r.json()["error"], r.json()["inbound_after"]["closed_by"]) == (409, "confirm_needed", {"pos": 0, "group": None}), source
    lab.paths["/cluster/firewall/groups/webservers"] = [{**DROP, "source": "office", "pos": 0, "digest": "a"}]
    r = lab.do("POST", "/rules", {"digest": lab.digests()["rules"], "rule": {"type": "group", "action": "webservers", "enable": True}})
    assert (r.json()["error"], r.json()["inbound_after"]["closed_by"]) == ("confirm_needed", {"pos": 0, "group": "webservers"}) and lab.sent() == []


@pytest.mark.parametrize("path", ["/cluster/firewall/aliases", "/cluster/firewall/ipset", "/cluster/firewall/ipset/management"])
def test_what_the_names_stand_for_cannot_be_read(lab, path):  # noqa: F811
    """Then nothing is sent; but only where a rule needs it."""
    body = {"digest": lab.digests()["options"], "set": {"dhcp": True}}
    rules = lab.state()["rules"]
    rules[:] = [{**HTTPS, "source": "+dc/management"}]
    lab.paths = {path: 400}
    assert lab.do("PUT", "/options", body).status_code == 502 and lab.sent() == []
    for harmless in ({**HTTPS, "source": "+dc/management", "enable": 0}, {**HTTPS, "type": "out", "source": "+dc/management"}, {**HTTPS, "source": "10.20.0.0/24"}):
        rules[:] = [harmless]
        lab.up.writes.clear()
        assert lab.do("PUT", "/options", {**body, "digest": lab.digests()["options"]}).status_code == 200, harmless


# ---- the cluster's, beside the reviewer's seven ----

def test_a_sets_new_name_wakes_a_drop(dc):  # noqa: F811
    """The one way for an IP set by itself to close a guest: so this body has `confirm` too."""
    s = dc.state()
    s["rules"][:] = [{**DROP, "source": "+dc/later", **GONE}, HTTPS]
    dc.dc["entries"]["printers"] = [{"cidr": HALF}, {"cidr": REST}]
    r = request(dc, "ipset_edit")
    assert (r.status_code, r.json()["error"], r.json()["closes"]) == (409, "confirm_needed", [WEB1]) and "IP set (printers)" in r.json()["detail"] and dc.sent() == []
    assert request(dc, "ipset_edit", over={"confirm": "printers"}).status_code == 200 and len(dc.sent()) == 1


@pytest.mark.parametrize("op, over, name", [("alias_edit", {"rename": None, "cidr": EVERY}, "spare"), ("alias_add", {"cidr": EVERY}, "shop")])
def test_the_objects_name_is_typed(dc, op, over, name):  # noqa: F811
    s = dc.state()
    s["rules"][:] = [{**DROP, "source": f"dc/{name}", **(GONE if op == "alias_add" else {})}, HTTPS]
    for wrong in (None, "web1"):
        r = request(dc, op, over={**over, "confirm": wrong})
        assert r.json() == {"error": "confirm_needed", "detail": f"After this change the firewall of guest 251 (web1) allows no new inbound connection. Type the name of the alias ({name}) to confirm.",
                            "closes": [WEB1]}
    assert dc.sent() == [] and request(dc, op, over={**over, "confirm": name}).status_code == 200


# ---- a name that takes the place of another ----

@pytest.mark.parametrize("op", ["ipset_add", "ipset_edit"])
@pytest.mark.parametrize("name, whose", [("vnet1-all", "SDN's"), ("suppliers", "the cluster's")])
def test_a_guests_set_named_like_another(dc, op, name, whose):  # noqa: F811
    s = dc.state()
    s["rules"][:] = [HTTPS, {**HTTPS, "enable": 0, "source": f"+{name.upper()}"}]
    s["ipsets"].append({"name": "mine"})
    s["entries"]["mine"] = [{"cidr": A}]
    d = {"digest": dc.digests(VM)["ipsets"]}

    def ask(check, new=name):
        path, body = ("/ipsets", {**d, "name": new}) if op == "ipset_add" else ("/ipsets/mine", {**d, "rename": new})
        return dc.do("POST", "/check", check_body(op, path, body), VM) if check else dc.do(METHOD[op[6:]], path, body, VM)
    for check in (True, False):
        r = ask(check)
        assert r.status_code == 409 and r.json() == {"error": "in_use", "used_by": [{"rule": 1}],
                                                     "detail": f"This name is still used by rule 1: there it means {whose} IP set, and would mean this guest's instead"}
    assert dc.sent() == []
    s["rules"][1]["source"] = f"+{'sdn' if whose[0] == 'S' else 'dc'}/{name}"  # with its scope it keeps its meaning
    d["digest"] = dc.digests(VM)["ipsets"]
    assert ask(False).status_code == 200


@pytest.mark.parametrize("op", ["alias_add", "alias_edit"])
def test_a_guests_alias_named_like_one_in_its_set(dc, op):  # noqa: F811
    s = dc.state()
    s["rules"][:] = [HTTPS]
    s["aliases"].append({"name": "mine", "cidr": "10.20.0.8"})
    s["ipsets"].append({"name": "some"})
    s["entries"]["some"] = [{"cidr": "Partners"}]
    d = dc.digests(VM)["aliases"]
    ask = lambda: dc.do("POST", "/aliases", {"digest": d, "name": "partners", "cidr": "10.20.0.9"}, VM) if op == "alias_add" else \
        dc.do("PUT", "/aliases/mine", {"digest": d, "rename": "partners", "cidr": "10.20.0.8"}, VM)  # noqa: E731
    r = ask()
    assert r.status_code == 409 and r.json() == {"error": "in_use", "used_by": [{"ipset": "some", "cidr": "Partners"}],
                                                 "detail": "This name is still used by IP set some: there it means the cluster's alias, and would mean this guest's instead"}
    assert dc.sent() == []
    s["entries"]["some"] = [{"cidr": "dc/partners"}]
    assert ask().status_code == 200


@pytest.mark.parametrize("op", ["ipset_add", "ipset_edit"])
def test_a_set_of_the_cluster_named_like_one_of_sdns(dc, op):  # noqa: F811
    over = {"name": "vnet1-all"} if op == "ipset_add" else {"rename": "vnet1-all"}
    dc.state()["rules"][:] = [HTTPS, {**HTTPS, "source": "+vnet1-all"}]
    dc.dc["group_rules"]["webservers"].insert(0, {**DROP, "enable": 0, "dest": "+vnet1-all"})
    for check in (True, False):
        r = request(dc, op, check, over=over)
        assert r.status_code == 409 and r.json() == {"error": "in_use", "used_by": [{"group": "webservers", "rule": 0}, {**WEB1, "rule": 1}],
                                                     "detail": "This name is still used by rule 0 of the security group webservers, rule 1 of guest 251 (web1): there it means SDN's IP set, and would mean the cluster's instead"}
    assert dc.sent() == []
    dc.dc["group_rules"]["webservers"].pop(0)
    dc.state()["rules"][1]["source"] = "+sdn/vnet1-all"
    assert request(dc, op, over=over).status_code == 200


def test_the_choices_that_cannot_be_read(dc):  # noqa: F811
    """Whether SDN has such a set is not known then, and nothing is sent; without a rule that names it nobody asks."""
    dc.state()["rules"][:] = [{**HTTPS, "source": "+contractors"}]
    dc.paths = {"/cluster/firewall/refs": 400, "/nodes/node1/qemu/251/firewall/refs": 400}
    assert request(dc, "ipset_add").status_code == 502 and dc.sent() == []
    assert dc.do("POST", "/ipsets", {"digest": dc.digests(VM)["ipsets"], "name": "contractors"}, VM).status_code == 502 and dc.sent() == []
    dc.state()["rules"].clear()
    assert request(dc, "ipset_add").status_code == 200


# ---- what is not read ----

@pytest.mark.parametrize("n", [1, 2])
def test_the_nodes_that_were_not_read_are_counted(dc, n):  # noqa: F811
    status = [{**x, **({"nodes": x["nodes"] + n} if x["type"] == "cluster" else {})} for x in pvemock.answer("/cluster/status", {})[1]["data"]]
    more = [f"node_{i}" for i in range(n)]
    dc.paths = {"/cluster/status": status + [{"type": "node", "name": m, "online": 1, "id": f"node/{m}"} for m in more]}
    dc.up.cluster.resources += [{"type": "node", "node": m, "status": "online", "id": f"node/{m}"} for m in more]
    for check in (True, False):
        r = request(dc, "group_edit", check)
        assert (r.status_code, r.json()["check"]) == (409, "usage_unknown")
        assert r.json()["reason"] == f"It cannot be told who uses it. Not read: {'1 node in Proxmox' if n == 1 else '2 nodes in Proxmox'}'s list that make{'s' if n == 1 else ''} no sense."
    assert dc.sent() == []


# ---- versions ----

@pytest.mark.parametrize("package", fwguard.CHECKED)
@pytest.mark.parametrize("old, new, told", [("ok", "ok", True), ("ok", "9.9.9", True), ("9.9.9", "ok", False), ("ok", None, False), (None, "ok", False)])
def test_of_two_versions_the_installed_one_counts(package, old, new, told):
    rows = [{"Package": p, "CurrentState": "Installed", "OldVersion": f"{v}.9", "Version": f"{v}.9"} for p, v in fwguard.CHECKED.items()]
    for row in rows:
        if row["Package"] == package:
            row.update({k: row[k] if v == "ok" else v for k, v in (("OldVersion", old), ("Version", new))})
    for no_nftables in (False, True):  # the service being unknown does not help: the package is installed
        got = fwguard.unverified([("node1", fwstate.IPTABLES, rows, no_nftables)])
        assert (got is None) is told and (told or (got["check"], package in got["reason"]) == ("backend_unverified", True))
    assert fwguard.installed(rows, package) == (None if None in (old, new) else old if old != "ok" else f"{fwguard.CHECKED[package]}.9")


# ---- a guest whose own firewall is off ----

@pytest.mark.parametrize("enabled, cluster_on, state", [(0, True, "off"), (0, False, "off"), (1, True, "unknown"), (1, False, "unknown")])
def test_a_guest_that_is_off_on_a_node_with_a_fault(enabled, cluster_on, state):
    g = {"vmid": 100, "node": "node2", "online": True, "nets": {"data": {"net0": "bridge=vmbr0,firewall=1"}}, "options": {"data": {"enable": enabled}}, "rules": {"data": []}}
    node = {"host_enabled": True, "backend": fwstate.NFTABLES, "service": None, "detail": "a fault"}
    got = fwstate.guest_facts(g, node, cluster_on, fwstate.Errors())
    assert (got["state"], got.get("state_detail")) == (state, "a fault" if state == "unknown" else None)
    healthy = fwstate.guest_facts(g, {**node, "detail": None, "service": True}, cluster_on, fwstate.Errors())
    assert healthy["state"] == ("cluster_off" if not cluster_on else "off" if not enabled else "active")  # as before


def test_the_use_of_a_set_named_local_network():
    s = fwuse.State(ipsets={"local_network": [{"cidr": "dc/a1"}], "management": [{"cidr": "dc/a2"}]})
    # phase 4: no refusal with words any more; the use is told with the set it goes through, and the evaluator judges it
    for alias, held in (("a1", "local_network"), ("a2", "management")):
        u = fwuse.uses(s, ("alias", alias))
        assert [(r["level"], r["via"]) for r in u.rules] == [("builtin", [{"kind": "ipset", "name": held}])] and fwuse.on_nodes(u) and fwuse.refusal(s, ("alias", alias), u) is None
