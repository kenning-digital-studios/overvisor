# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 2, fix round 1 of the API half: the decisions on the review that its own file
(test_fw02_review.py) does not already hold a test for."""
import ipaddress
import json
import re
import socket
from pathlib import Path

import httpx
import pytest

from app import activity, fwguard, fwwrite, pve_ops
from app.clusters import from_settings, parse_registry
from tests.test_fw01_state import IPT, OFF, ON, r
from tests.test_fw02_guard import OWN, entry, nets
from tests.test_fw02_write import CT, INTERFACES, RULE, STATUS, VM, agent, check_body, every, every_shape, lab, make_lab  # noqa: F401
from tests.test_static import FW01_WRITES

STATUS_PATH = "/cluster/status"
DROP = {"type": "in", "action": "DROP", "enable": True}


# ---- the guard's fresh verdict in the result line ----

def last(lab):
    return lab.audit()[-1]["result"]


def test_the_result_line_of_a_refusal_by_the_guard_names_the_check(lab):
    lab.paths = {INTERFACES[VM]: agent("10.20.0.50")}
    assert lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}).status_code == 409
    assert last(lab)["guard"] == "console_guest" and last(lab)["status"] == 409


@pytest.mark.parametrize("paths, guest, status", [({}, "node1/999", 404), ({}, "node3/251", 409), ({"/cluster/resources": 500}, VM, 503)])
def test_the_result_line_says_when_the_guard_was_not_reached(lab, paths, guest, status):
    lab.paths = paths
    assert lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}, guest).status_code == status
    assert last(lab)["guard"] == "not reached"


@pytest.mark.parametrize("how, status", [("refused", 502), ("uncertain", 504), ("token", 502), ("read", 502)])
def test_the_result_line_names_the_verdict_when_something_later_fails(lab, how, status):
    d = lab.digests()["options"]
    if how == "read":
        lab.paths = {"/cluster/firewall/groups": 400}

    def hook(q):
        if q.method == "GET":
            return None
        if how == "uncertain":
            raise httpx.ReadTimeout("x", request=q)
        return httpx.Response(401 if how == "token" else 500, json={"data": None, "message": "no"})
    lab.up.hook = hook
    assert lab.do("PUT", "/options", {"digest": d, "set": {"dhcp": True}}).status_code == status
    assert last(lab)["guard"] == "passes" and last(lab)["status"] == status


def test_the_result_line_names_the_verdict_when_overvisor_itself_fails(lab, monkeypatch):
    async def fails(*a):
        raise RuntimeError("x")
    d = lab.digests()["options"]
    monkeypatch.setattr(pve_ops, "fw_options_set", fails)
    with pytest.raises(RuntimeError):
        lab.do("PUT", "/options", {"digest": d, "set": {"dhcp": True}})
    assert last(lab) == {"status": 500, "error": "RuntimeError", "guard": "passes", "basis": "addresses"}


def test_the_result_lines_of_other_routes_are_as_they_were(lab):
    assert lab.c.post("/api/v1/vms/node1/251/snapshots", json={"name": "before"}).status_code == 202
    assert "guard" not in last(lab)


# ---- a container's row without its list ----

@pytest.mark.parametrize("row", [{"name": "eth1", "error": "x"}, {"name": "eth1"}, {"name": "eth1", "inet": "10.20.0.9/24"}, {"name": "eth1", "ip-addresses": None}, {"name": "eth1", "ip-addresses": {}}])
def test_one_row_without_its_list_makes_a_containers_answer_unreadable(row):
    good = {"name": "eth0", "inet": "10.20.0.250/24", "ip-addresses": [{"ip-address": "10.20.0.250"}]}
    assert fwguard.addresses([good])[0] == ["10.20.0.250"] and fwguard.addresses([good, {"name": "eth2", "ip-addresses": []}])[0] == ["10.20.0.250"]
    assert fwguard.addresses([good, row]) == (None, "the answer makes no sense")


def test_a_vm_may_leave_the_list_out():
    """The guest agent does so for an interface without addresses."""
    assert fwguard.addresses({"result": [{"name": "eth0", "ip-addresses": [{"ip-address": "10.20.0.68"}]}, {"name": "eth1"}]})[0] == ["10.20.0.68"]


# ---- what still opens, in Proxmox's order ----

def after(rules, groups=None, nics=ON, policy="DROP", enable=1):
    groups = groups or {}
    facts, needs = fwguard.inbound_after({"enable": enable, "policy_in": policy}, rules, set(groups), groups, True, IPT, nics)
    return facts["accept_rules"], facts["closed_by"], needs


D = r(action="DROP")
@pytest.mark.parametrize("rules, groups, want", [
    ([D, r()], {}, ([], {"pos": 0, "group": None}, True)),
    ([r(action="REJECT"), r()], {}, ([], {"pos": 0, "group": None}, True)),
    ([r(), D, r()], {}, ([0], None, False)),
    ([r("out", "DROP"), r()], {}, ([1], None, False)),
    ([r(action="DROP", enable=0), r()], {}, ([1], None, False)),
    ([{**D, "errors": {"source": "x"}}, r()], {}, ([1], None, False)),
    *[([r(action="DROP", **{k: v}), r()], {}, ([1], None, False)) for k, v in (
        ("macro", "SSH"), ("proto", "tcp"), ("source", "10.20.0.1"), ("dest", "10.20.0.1"), ("sport", "1"), ("dport", "1"), ("icmp_type", "any"))],
    ([r(action="DROP", iface="net0"), r()], {}, ([], {"pos": 0, "group": None}, True)),                    # its only NIC
    ([r(action="DROP", log="info", comment="x"), r()], {}, ([], {"pos": 0, "group": None}, True)),       # neither is a condition
    ([r("group", "web"), r()], {"web": [D]}, ([], {"pos": 0, "group": "web"}, True)),
    ([r("group", "web"), r()], {"web": [r(), D]}, ([0], None, False)),
    ([r("group", "web"), r()], {"web": [D, r()]}, ([], {"pos": 0, "group": "web"}, True)),
    ([r("group", "web", enable=0), r()], {"web": [D]}, ([1], None, False)),
    ([r("group", "gone"), r()], {"web": [D]}, ([1], None, False)),
    ([r("group", "web", iface="net0"), r()], {"web": [D]}, ([], {"pos": 0, "group": "web"}, True)),       # its only NIC
    ([r("group", "web")], {"web": [r("group", "ssh"), D], "ssh": [r()]}, ([], {"pos": 0, "group": "web"}, True)),
    ([r(enable=0), D], {}, ([], {"pos": 1, "group": None}, True)),
    ([], {}, ([], None, True)),
    ([{k: v for k, v in D.items() if k != "enable"}, r()], {}, ([], {"pos": 0, "group": None}, True)),    # it may be on: cannot tell
    ([{k: v for k, v in D.items() if k != "type"}, r()], {}, ([], {"pos": 0, "group": None}, True)),      # it may be inbound
    ([{k: v for k, v in r("group", "web").items() if k != "enable"}, r()], {"web": [D]}, ([], {"pos": 0, "group": "web"}, True)),
    ([{k: v for k, v in r("group", "web").items() if k != "enable"}], {"web": [r()]}, ([], None, True)),
    ([r("group", "web")], {"web": [{k: v for k, v in r().items() if k != "enable"}]}, ([], None, True)),
])
def test_what_opens_and_what_closes(rules, groups, want):
    assert after(rules, groups) == want


def test_a_policy_of_accept_opens_only_what_reaches_it():
    assert after([], policy="ACCEPT") == ([], None, False)
    assert after([D, r()], policy="ACCEPT") == ([], {"pos": 0, "group": None}, True)
    assert after([r(), D], policy="ACCEPT") == ([0], None, False)
    assert after([D], policy="ACCEPT", enable=0) == ([], {"pos": 0, "group": None}, False)  # off: nothing is closed


@pytest.mark.parametrize("rules, groups, nics, opens", [
    ([r(iface="net7")], {}, ON, []), ([r(iface="net0")], {}, ON, [0]), ([r(iface="net0")], {}, OFF, [0]), ([r(iface="net0")], {}, None, []), ([r()], {}, None, [0]),
    ([r("group", "web", iface="net7")], {"web": [r()]}, ON, []), ([r("group", "web", iface="net0")], {"web": [r()]}, ON, [0]),
    ([r("group", "web")], {"web": [r(iface="net7")]}, ON, []), ([r("group", "web")], {"web": [r(iface="net7"), r()]}, ON, [0])])
def test_an_accept_rule_opens_only_a_nic_that_is_there(rules, groups, nics, opens):
    assert after(rules, groups, nics) == (opens, None, not opens)


@pytest.mark.parametrize("op, method, tail", [("rule_add", "POST", "/rules"), ("rule_move", "POST", "/rules/1/move")])
def test_adding_and_moving_ask_for_the_guests_name(lab, op, method, tail):
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1}] + ([{**DROP, "enable": 1}] if op == "rule_move" else [])
    body = {"digest": lab.digests()["rules"], **({"rule": DROP} if op == "rule_add" else {"to": 0})}
    facts = {"policy_in": "DROP", "accept_rules": [], "closed_by": {"pos": 0, "group": None}, "filters_now": True, "why": [], "unfiltered_nics": []}
    for given in ({}, {"confirm": "web2"}, {"confirm": "WEB1"}):
        got = lab.do(method, tail, {**body, **given})
        assert (got.status_code, got.json()["error"], got.json()["inbound_after"]) == (409, "confirm_needed", facts)
        assert lab.do("POST", "/check", check_body(op, tail, {**body, **given})).json() == {"ok": True, "confirm_needed": True, "was_closed": False, "inbound_after": facts}
    assert lab.sent() == []
    assert lab.do(method, tail, {**body, "confirm": "web1"}).status_code == 200 and len(lab.sent()) == 1


# ---- an entry that is a dot ----

def test_the_entry_dot_in_an_ordinary_set(lab):
    """The reviewer's test names a set that is reserved now, so it no longer comes as far as the entry."""
    lab.state()["entries"]["members"] = [{"cidr": "."}]
    for method in ("PUT", "DELETE"):
        got = lab.do(method, "/ipsets/members/entries", {"digest": lab.digests()["ipset:members"], "cidr": "."})
        assert (got.status_code, list(got.json()["errors"])) == (400, ["cidr"])
    assert lab.up.writes == []


def test_the_ops_client_refuses_it_too():
    base = "/nodes/node1/qemu/251/firewall/ipset/members/"
    assert not pve_ops.FW_ENTRY_PATH.fullmatch(base + ".") and not pve_ops.FW_ENTRY_PATH.fullmatch(base + "..")
    for good in ("10.20.0.1", "10.20.1.0%2F24", "2001%3Adb8%3A%3A68", "spare"):
        assert pve_ops.FW_ENTRY_PATH.fullmatch(base + good)


# ---- endpoints given by name; IPv6 endpoints ----

def test_a_name_among_the_endpoints_refuses_every_running_guest():
    assert fwwrite.own_addresses(("https://127.0.0.1:8006", "https://node2.acme.example:8006")) is None
    no = fwguard.check6(nets("10.20.0.50"), None, "running", ["10.20.0.68"], None, "iptables")
    assert no["check"] == "console_guest_unknown" and "by name" in no["reason"] and "docs/INSTALL.md" in no["fix"] and "route" not in no["reason"]
    assert fwguard.check6(nets("10.20.0.50"), None, "running", ["10.20.0.50"], None, "iptables")["check"] == "console_guest"  # certain all the same
    assert fwguard.check6(nets("10.20.0.50"), None, "stopped", None, "it is stopped", "iptables") is None


def test_a_name_among_the_endpoints_on_the_route(lab, monkeypatch):
    monkeypatch.setattr(fwwrite, "own_addresses", lambda endpoints: None)
    assert lab.do("PUT", "/options", {"digest": lab.digests()["options"], "set": {"dhcp": True}}).json()["check"] == "console_guest_unknown"
    assert lab.up.writes == []


def test_an_ipv6_endpoint_keeps_its_brackets(settings):
    import dataclasses
    v6 = json.loads(entry())
    v6[0]["endpoints"] = ["https://[2001:DB8::21]:8006", "https://[2001:db8::22]", "https://10.20.0.23:8006"]
    want = ("https://[2001:db8::21]:8006", "https://[2001:db8::22]:8006", "https://10.20.0.23:8006")
    assert parse_registry(json.dumps(v6))[0].endpoints == want
    from app.config import parse_endpoints
    assert from_settings(dataclasses.replace(settings, endpoints=parse_endpoints(",".join(v6[0]["endpoints"])))).endpoints == want


class FakeSocket:
    asked: list = []

    def __init__(self, family, kind):
        self.family, self.kind = family, kind

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def connect(self, to):
        if to[0] == "2001:db8::99":
            raise OSError("no route")
        FakeSocket.asked.append((self.family, self.kind, to))

    def getsockname(self):
        return ("fe80::7%eth0", 1, 0, 2) if self.family == socket.AF_INET6 else ("172.31.255.4", 1)


def test_the_own_address_towards_an_ipv6_node(monkeypatch):
    monkeypatch.setattr(fwwrite.socket, "socket", FakeSocket)
    FakeSocket.asked = []
    got = fwwrite.own_addresses(("https://[2001:db8::21]:8443", "https://10.20.0.21", "https://[2001:db8::99]:8006"))
    assert got == {ipaddress.ip_address("fe80::7"), ipaddress.ip_address("172.31.255.4")}  # no route: no connection of ours either
    assert FakeSocket.asked == [(socket.AF_INET6, socket.SOCK_DGRAM, ("2001:db8::21", 8443)), (socket.AF_INET, socket.SOCK_DGRAM, ("10.20.0.21", 8006))]


# ---- quorate, and every node online ----

def rows(quorate=1, **online):
    return [{"type": "cluster", "name": "acme-lab", "quorate": quorate}] + [{"type": "node", "name": f"node{i}", "online": online.get(f"node{i}", 1)} for i in range(1, 6)]


@pytest.mark.parametrize("status, says", [
    (rows(quorate=0), "not quorate"), (rows(node3=0), "node3"), (rows(node2=0, node3=0), "node2, node3"), (rows(quorate=0, node3=0), "node3"),
    (500, "could not be read"), ("garbage", "could not be read"), ([], "could not be read"), (["x"], "could not be read"), (rows(quorate="perhaps"), "could not be read"),
    (rows(node3=None), "could not be read"), (rows()[1:], "could not be read"), (rows()[:1], "could not be read"), (httpx.ConnectError("x"), "could not be read"),
    ([*rows(), {"type": "node", "online": 1}], "could not be read")])
def test_a_cluster_that_is_not_whole_changes_nothing(lab, status, says):
    lab.paths = {STATUS_PATH: status}
    for op, method, tail, body, _ in every_shape("a" * 40):
        for got in (lab.do(method, tail, body), lab.do("POST", "/check", check_body(op, tail, body))):
            assert (got.status_code, got.json()["error"], got.json()["check"]) == (409, "lockout_guard", "cluster_not_whole"), got.text
            assert says in got.json()["reason"] and got.json()["fix"]
        assert last(lab)["guard"] == "cluster_not_whole"
    assert lab.sent() == []
    shown = lab.fire()
    assert (shown["writable"], shown["write_blocked"]["check"]) == (False, "cluster_not_whole") and says in shown["write_blocked"]["reason"]


def test_a_node_that_only_the_resources_call_offline(lab):
    """Two answers that disagree: cannot tell, so refused."""
    lab.up.cluster.resources = [{**x, "status": "unknown"} if x.get("id") == "node/node3" else x for x in lab.up.cluster.resources]
    got = lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}).json()
    assert got["check"] == "cluster_not_whole" and "node3" in got["reason"] and lab.sent() == []


def test_a_stopped_guest_needs_a_whole_cluster_too(lab):
    lab.paths = {STATUS_PATH: rows(quorate=0), STATUS[VM]: {"status": "stopped"}}
    assert lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}).json()["check"] == "cluster_not_whole"


def test_a_node_without_a_cluster_is_whole():
    alone = {"type": "node", "name": "node1", "online": 1}
    listed = [{"type": "node", "node": "node1", "status": "online"}]
    assert fwguard.whole([alone], listed) is None
    assert fwguard.whole([alone], [])["check"] == "cluster_not_whole"  # nothing of that node was read
    assert fwguard.whole([{**alone, "online": 0}], listed)["check"] == "cluster_not_whole"
    assert fwguard.whole([alone, {**alone, "name": "node2"}], [*listed, {**listed[0], "node": "node2"}])["check"] == "cluster_not_whole"  # two nodes and no word about quorum


def test_whether_the_cluster_is_whole_is_read_after_the_attempt_line(lab):
    d = lab.digests()["options"]
    lab.c.get(lab.url(""))
    seen = []
    lab.up.hook = lambda q: seen.append(bool(lab.audit())) if q.url.path.endswith(STATUS_PATH) else None
    assert lab.c.put(lab.url("/options"), json={"digest": d, "set": {"dhcp": True}}).status_code == 200
    assert True in seen


def test_nothing_is_asked_when_the_guard_is_not_set_up(make_lab):
    lab = make_lab(sources=())
    assert lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}).json()["check"] == "guard_not_set"
    assert not [q for q in lab.up.calls if q.url.path.endswith(STATUS_PATH)]


# ---- the names Proxmox gives a meaning ----

@pytest.mark.parametrize("op, method, tail, body, fields", [
    ("ipset_add", "POST", "/ipsets", {"name": "ipfilter-net1"}, ["name"]), ("ipset_add", "POST", "/ipsets", {"name": "IPFilter-Net12"}, ["name"]),
    ("ipset_edit", "PUT", "/ipsets/zspare", {"rename": "ipfilter-net1"}, ["rename"]), ("ipset_edit", "PUT", "/ipsets/ipfilter-net0", {"rename": "other"}, ["name"]),
    ("ipset_edit", "PUT", "/ipsets/ipfilter-net0", {"rename": "ipfilter-net1"}, ["name", "rename"]), ("ipset_edit", "PUT", "/ipsets/IPFILTER-net0", {"rename": "other"}, ["name"]),
    ("ipset_delete", "DELETE", "/ipsets/ipfilter-net0", {"confirm": "ipfilter-net0"}, ["name"]),
    ("entry_add", "POST", "/ipsets/ipfilter-net0/entries", {"cidr": "10.20.0.1"}, ["name"]), ("entry_edit", "PUT", "/ipsets/ipfilter-net0/entries", {"cidr": "10.20.0.68"}, ["name"]),
    ("entry_delete", "DELETE", "/ipsets/ipfilter-net0/entries", {"cidr": "10.20.0.68"}, ["name"])])
def test_an_ip_filter_is_not_changed(lab, op, method, tail, body, fields):
    d = lab.digests()
    body = {"digest": d["ipset:ipfilter-net0"] if "entries" in tail else d["ipsets"], **body}
    for got in (lab.do(method, tail, body), lab.do("POST", "/check", check_body(op, tail, body))):
        assert (got.status_code, got.json()["error"], sorted(got.json()["errors"])) == (400, "invalid", fields), got.text
        assert all(re.fullmatch(r"reserved by Proxmox: it limits the addresses net\d+ may send from; change it in Proxmox", t) for t in got.json()["errors"].values())
    assert lab.sent() == [] and lab.audit() == []


@pytest.mark.parametrize("name", ["ipfilter", "ipfilter-net", "ipfilter-net0x", "my-ipfilter-net0", "ipfilter-eth0"])
def test_other_names_are_free(lab, name):
    assert lab.do("POST", "/ipsets", {"digest": lab.digests()["ipsets"], "name": name}).status_code == 200


def test_the_comment_of_an_ip_filter_may_change_and_a_rule_may_name_it(lab):
    assert lab.do("PUT", "/ipsets/ipfilter-net0", {"digest": lab.digests()["ipsets"], "comment": "Its addresses", "rename": "IPFILTER-NET0"}).status_code == 200
    assert lab.sent()[0][2]["name"] == lab.sent()[0][2]["rename"] == "ipfilter-net0"
    assert lab.do("POST", "/rules", {"digest": lab.digests()["rules"], "rule": {**RULE, "source": "+guest/ipfilter-net0"}}).status_code == 200


def test_the_option_ipfilter_is_shown_and_not_changed(lab):
    d = lab.digests()["options"]
    for body, field in (({"set": {"ipfilter": False}}, "ipfilter"), ({"unset": ["ipfilter"]}, "unset.0")):
        for got in (lab.do("PUT", "/options", {"digest": d, **body}), lab.do("POST", "/check", {"op": "options", "digest": d, **body})):
            assert (got.status_code, list(got.json()["errors"])) == (400, [field])
    assert "ipfilter" not in pve_ops.FW_OPTIONS and lab.sent() == [] and lab.fire()["options"]["values"]["ipfilter"] is True


# ---- changes no test noticed ----

def test_a_cluster_with_neither_guard_nor_ops_token(make_lab):
    lab = make_lab(sources=(), writes=False)
    got = lab.fire()
    assert (got["writable"], got["write_blocked"]["check"]) == (False, "guard_not_set")  # the first thing to do
    assert not any(s in q.url.path for q in lab.up.calls for s in ("agent", "interfaces", "status/current", STATUS_PATH))


@pytest.mark.parametrize("bad", ["x", None, ["vmid", 251]])
def test_a_guest_list_with_one_bad_row_was_not_read(lab, bad):
    lab.up.cluster.resources = [*lab.up.cluster.resources, bad]
    assert lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}).status_code == 502 and lab.sent() == []


def test_a_row_of_another_type_with_the_guests_number_is_not_the_guest(lab):
    lab.up.cluster.resources = [{"id": "storage/node3/x", "type": "storage", "vmid": 251, "node": "node3"}, {"id": "x", "type": "openvz", "vmid": 999, "node": "node1"}, *lab.up.cluster.resources]
    assert lab.do("PUT", "/options", {"digest": lab.digests()["options"], "set": {"dhcp": True}}).status_code == 200
    assert lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}, "node1/999").status_code == 404


def test_a_rule_may_be_edited_into_a_group_no_rule_named_yet(lab):
    """The rules of that group are read for the verdict."""
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1}]
    body = {"digest": lab.digests()["rules"], "rule": {"type": "group", "action": "webservers", "enable": True}}
    got = lab.do("POST", "/check", {"op": "rule_edit", "pos": 0, **body}).json()
    assert got["inbound_after"]["accept_rules"] == [0] and got["confirm_needed"] is False
    assert lab.do("PUT", "/rules/0", body).status_code == 200


def test_a_refused_rename_of_an_alias_names_our_field(lab):
    d = lab.digests()["aliases"]
    lab.up.hook = lambda q: None if q.method == "GET" else httpx.Response(400, json={"data": None, "message": "Parameter verification failed.", "errors": {"name": "exists"}})
    body = {"digest": d, "cidr": "10.20.0.1"}
    assert lab.do("PUT", "/aliases/spare", {**body, "rename": "other"}).json()["errors"] == {"rename": "exists"}
    assert lab.do("PUT", "/aliases/spare", body).json()["errors"] == {"name": "exists"}  # nothing was renamed


# ---- after a refusal, and `changed` ----

def test_the_guests_page_is_fresh_after_a_refusal(lab):
    lab.c.get(lab.url(""))
    lab.state()["rules"].clear()
    assert lab.c.get(lab.url("")).json()["data"]["rules"] != []  # from the cache
    assert lab.c.put(lab.url("/options"), json={"digest": "a", "set": {"dhcp": True}}).json()["error"] == "changed"
    assert lab.c.get(lab.url("")).json()["data"]["rules"] == []


def test_the_guests_page_is_fresh_after_check_said_changed(lab):
    lab.c.get(lab.url(""))
    guests = lab.c.get("/api/v1/firewall/guests").json()["data"]
    lab.state()["rules"].clear()
    body = {"op": "options", "digest": "a", "set": {"dhcp": True}}
    assert lab.c.post(lab.url("/check"), json=body).json()["error"] == "changed"
    assert lab.c.get(lab.url("")).json()["data"]["rules"] == [] and lab.c.get("/api/v1/firewall/guests").json()["data"] != guests


def test_check_keeps_the_copy_when_nothing_changed(lab):
    d = lab.digests()["options"]
    lab.c.get(lab.url(""))
    assert lab.c.post(lab.url("/check"), json={"op": "options", "digest": d, "set": {"dhcp": True}}).status_code == 200
    assert lab.c.post(lab.url("/check"), json={"op": "rule_delete", "pos": 9, "digest": lab.c.get(lab.url("")).json()["data"]["rules"][0]["digest"]}).status_code == 404
    before = len(lab.up.calls)
    lab.c.get(lab.url(""))
    assert not [q for q in lab.up.calls[before:] if "/firewall" in q.url.path]


# ---- one process ----

def test_the_image_starts_one_worker():
    """Writes of one guest wait for each other in the memory of one process (api/README.md, "Limits")."""
    text = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text()
    assert re.findall(r'"--workers",\s*"([^"]*)"', text) == ["1"] and "WEB_CONCURRENCY" not in text


# ---- the activity page ----

def test_every_route_has_words_on_the_activity_page():
    routes = {(m, path) for path, (m,) in FW01_WRITES if not path.endswith("/check")}
    words = {activity.action_of(m, path, {}) for m, path in routes}
    assert len(routes) == len(words) == 14
    assert all(re.fullmatch(r"firewall (options|(rule|alias|IP set|IP set entry) (add|change|move|delete))", w) for w in words), words


def test_the_words_of_a_change_on_the_activity_page(lab):
    assert lab.do("POST", "/rules", {"digest": lab.digests()["rules"], "rule": RULE}).status_code == 200
    got = [x for x in lab.c.get("/api/v1/activity", params={"vmid": "251"}).json()["data"] if x["source"] == "overvisor"]
    assert [(x["action"], x["status"]) for x in got] == [("firewall rule add", "ok")]
