# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 2, fix round 2 of the API half: the setting `console_guest` loosens one thing
and nothing else; an alias in an IP filter, a DROP for every address, and the refusal while a node is down."""
import itertools

import httpx
import pytest

from app import fwguard, fwwrite
from app.clusters import FirewallGuard, parse_registry
from tests.test_fw01_state import r
from tests.test_fw02_fix1 import DROP, STATUS_PATH, after, last, rows
from tests.test_fw02_guard import OWN, entry, nets
from tests.test_fw02_write import CT, INTERFACES, STATUS, VM, agent, answer_of, check_body, every, lab, make_lab, refused  # noqa: F401

NFT = {"/nodes/node1/firewall/options": {"nftables": 1, "digest": "x"}}
UNREAD = [500, 403, 401, {"data": 1}, "garbage", httpx.ReadTimeout("x"), httpx.ConnectError("x")]


# ---- the key ----

@pytest.mark.parametrize("value", [100, 104, 999_999_999, "outside"])
def test_the_key_console_guest(value):
    g = parse_registry(entry(firewall_guard={"console_sources": ["10.20.0.50"], "console_guest": value}))[0].firewall_guard
    assert g.console_guest == value and type(g.console_guest) is type(value) and len(g.console_sources) == 1


def test_without_the_key():
    assert parse_registry(entry(firewall_guard={"console_sources": ["10.20.0.50"]}))[0].firewall_guard.console_guest is None


def test_the_key_does_not_replace_console_sources(make_lab):  # noqa: F811
    """The file is valid, and the guard is still not set up."""
    assert parse_registry(entry(firewall_guard={"console_guest": 252}))[0].firewall_guard == FirewallGuard(console_guest=252)
    for value in (252, 251, 104, "outside"):
        assert refused(make_lab(sources=(), console_guest=value)) == "guard_not_set"


# ---- check 6 with and without it: every combination ----

def test_the_key_loosens_one_thing():
    """The answer with the key against the answer without it. `readable`: what the answer without it would be, had the addresses been
    read and been another guest's: whatever still refuses then must still refuse."""
    facts = {"sources": [(), nets("10.20.0.50")], "own": [None, set(), OWN], "status": ["running", "stopped", "paused", None],
             "found": [None, ["10.20.0.68"], ["10.20.0.68", "10.20.0.50"], ["172.31.255.4"]], "backend": ["iptables", "nftables", None, "other"]}
    loosened = 0
    for sources, own, status, found, backend in itertools.product(*facts.values()):
        def ask(addresses, stated=None):
            no = fwguard.check6(sources, own, status, addresses, None if addresses else "timeout", backend, stated)
            assert no is None or (set(no) == {"check", "reason", "fix"} and all(isinstance(v, str) and v for v in no.values()))
            return no and no["check"]
        without, readable = ask(found), ask(["10.20.0.68"])
        for guests in ({251, 252}, set(), None):  # None: the list of guests could not be read
            stated = lambda value: fwguard.Stated(value, 251, guests, (), "running")  # noqa: E731, B023
            assert ask(found, stated(104)) == ("console_guest_missing" if sources else "guard_not_set")
            if guests != {251, 252}:
                assert ask(found, stated(251)) == ask(found, stated(252)) == ("console_guest_missing" if sources else "guard_not_set")
                continue
            assert ask(found, stated(251)) == ("console_guest" if sources else "guard_not_set")
            for value in (252, "outside"):
                got = ask(found, stated(value))
                assert got == (readable if found is None and status != "stopped" else without), (sources, own, status, found, backend)
                if got != without:
                    assert without == "console_guest_unknown" and found is None and status != "stopped"
                    loosened += got is None
    assert loosened == 3 * 2 * 1  # running, paused or unknown; two statements; own address known, iptables


@pytest.mark.parametrize("value, says", [(252, "guest 252"), ("outside", "outside this cluster")])
def test_the_statement_and_the_addresses_disagree(value, says):
    for address in ("10.20.0.50", "172.31.255.4"):
        no = fwguard.check6(nets("10.20.0.50"), OWN, "running", ["10.20.0.68", address], None, "iptables", fwguard.Stated(value, 251, {251, 252}, (), "running"))
        assert no["check"] == "console_guest" and address in no["reason"] and says in no["reason"] and "console_guest" in no["fix"]


# ---- on every route, in `check` and on the page ----

@pytest.mark.parametrize("guest", [VM, CT])
@pytest.mark.parametrize("value", [252, "outside"])
def test_a_running_guest_whose_addresses_cannot_be_read_passes(make_lab, guest, value):  # noqa: F811
    """But for a container: it needs no guest agent, so its silence and every error are "cannot tell", also with the key."""
    lab = make_lab(console_guest=value)  # noqa: F811
    for unread in [*UNREAD, answer_of(guest), answer_of(guest, "nonsense")]:
        lab.paths = {INTERFACES[guest]: unread}
        assert refused(lab, guest) == ("console_guest_unknown" if guest == CT else None), unread
        if guest == CT and isinstance(unread, httpx.ReadTimeout):
            lab.clock.t += 60  # app/ctstate.py asks it again
    lab.paths = {INTERFACES[guest]: 500, STATUS[guest]: 500}
    assert refused(lab, guest) == ("console_guest_unknown" if guest == CT else None)


@pytest.mark.parametrize("i", range(14))
def test_the_write_is_made(lab, make_lab, i):  # noqa: F811
    lab = make_lab(console_guest="outside")  # noqa: F811
    lab.paths = {INTERFACES[VM]: 500}
    _, method, tail, body, call = every(lab)[i]
    assert lab.do(method, tail, body).status_code == 200 and lab.sent() == [call]
    assert last(lab) == {"status": 200, "guard": "passes", "basis": "stated"}


@pytest.mark.parametrize("value", [252, "outside"])
@pytest.mark.parametrize("read", [True, False])
@pytest.mark.parametrize("paths, word", [
    ({STATUS_PATH: rows(quorate=0)}, "cluster_not_whole"), ({STATUS_PATH: rows(node3=0)}, "cluster_not_whole"), ({STATUS_PATH: 500}, "cluster_not_whole"),
    (NFT, "backend_unverified"), ({"/nodes/node1/firewall/options": 500}, "backend_unverified"), ({**NFT, STATUS[VM]: {"status": "stopped"}}, "backend_unverified"),
    ({INTERFACES[VM]: agent("10.20.0.68", "10.20.0.50")}, "console_guest"), ({INTERFACES[VM]: agent("172.31.255.4")}, "console_guest"),
    ({INTERFACES[VM]: agent("::ffff:10.20.0.50")}, "console_guest")])
def test_everything_else_still_refuses(make_lab, value, read, paths, word):  # noqa: F811
    lab = make_lab(console_guest=value)  # noqa: F811
    lab.paths = {**({} if read else {INTERFACES[VM]: 500}), **paths}
    assert refused(lab) == word


@pytest.mark.parametrize("own", [None, set()])
def test_an_own_address_that_is_not_known_still_refuses(make_lab, monkeypatch, own):  # noqa: F811
    """An endpoint given by name, or no route to a node."""
    lab = make_lab(console_guest="outside")  # noqa: F811
    monkeypatch.setattr(fwwrite, "own_addresses", lambda endpoints: own)
    for paths in ({}, {INTERFACES[VM]: 500}):
        lab.paths = paths
        assert refused(lab) == "console_guest_unknown"
        assert ("by name" if own is None else "no route") in lab.fire()["write_blocked"]["reason"]


@pytest.mark.parametrize("answer", [
    agent("10.20.0.50", "10.20.0.300"), agent("nonsense", "172.31.255.4"), {"result": [{"name": "eth0", "ip-addresses": "x"}, *agent("10.20.0.50")["result"]]},
    {"result": [None, *agent("::ffff:10.20.0.50")["result"]]}, agent(*[f"10.{21 + i // 62500}.{i // 250 % 250}.{i % 250 + 1}" for i in range(5000)], "10.20.0.50")])
def test_overvisors_address_in_an_answer_that_is_half_garbage(make_lab, answer):  # noqa: F811
    """The answer as a whole cannot be read, but the address that matters can: refused, as when all of it can."""
    assert refused(make_lab(), VM) is None
    lab = make_lab(console_guest="outside")  # noqa: F811
    lab.paths = {INTERFACES[VM]: answer}
    assert refused(lab) == "console_guest"
    lab = make_lab()
    lab.paths = {INTERFACES[VM]: answer}
    assert refused(lab) == "console_guest_unknown"  # without the key as before


def test_a_containers_row_without_its_list_shows_what_it_has(make_lab):  # noqa: F811
    lab = make_lab(console_guest="outside")  # noqa: F811
    lab.paths = {INTERFACES[CT]: [{"name": "eth0", "inet": "10.20.0.50/24"}]}
    assert refused(lab, CT) == "console_guest"
    lab.paths = {INTERFACES[CT]: [{"name": "eth0", "inet": "10.20.0.70/24"}]}
    assert refused(lab, CT) == "console_guest_unknown"  # not an answer as a whole: others may be hidden


@pytest.mark.parametrize("bad", [None, "", 7, [], {}, [[]], "10.20.0.50", {"ip-address": None}, {"ip-address": ["x"]}, {"x": "10.20.0.50"}])
def test_nothing_to_see(bad):
    assert fwguard.seen(bad) == []


def test_what_can_be_seen():
    assert set(fwguard.seen([[{"inet": "10.20.0.50/24"}], {"a": {"inet6": "2001:db8::1", "ip-address": "127.0.0.1"}}, {"ip-address": "x"}])) == {"10.20.0.50", "2001:db8::1"}


# ---- a number nobody has; the stated guest ----

@pytest.mark.parametrize("guest", [VM, CT])
def test_a_number_that_no_guest_has_refuses_every_write_of_the_cluster(make_lab, guest):  # noqa: F811
    lab = make_lab(console_guest=104)  # noqa: F811
    for paths in ({}, {INTERFACES[guest]: 500}, {INTERFACES[guest]: answer_of(guest, "10.20.0.50")}, {STATUS[guest]: {"status": "stopped"}}):
        lab.paths = paths
        assert refused(lab, guest) == "console_guest_missing"
    assert "104" in lab.fire(guest)["write_blocked"]["reason"]


def test_only_a_guest_counts_as_one(make_lab):  # noqa: F811
    lab = make_lab(console_guest=104)  # noqa: F811
    lab.up.cluster.resources = [*lab.up.cluster.resources, {"id": "storage/x", "type": "storage", "vmid": 104, "node": "node1"}, {"id": "qemu/x", "type": "qemu", "vmid": "104", "node": "node1"}]
    assert refused(lab) == "console_guest_missing"


def test_the_list_of_guests_is_read_afresh(make_lab):  # noqa: F811
    """The stated guest is deleted after the page was read: the write sees it."""
    lab = make_lab(console_guest=252)  # noqa: F811
    d = lab.digests()["options"]
    assert lab.c.get(lab.url("")).json()["data"]["writable"] is True
    lab.up.cluster.resources = [x for x in lab.up.cluster.resources if x.get("vmid") != 252]
    got = lab.c.put(lab.url("/options"), json={"digest": d, "set": {"dhcp": True}})
    assert (got.status_code, got.json()["check"]) == (409, "console_guest_missing") and lab.sent() == []
    assert lab.audit()[0]["params"]["guard"] == "passes" and last(lab)["guard"] == "console_guest_missing"


@pytest.mark.parametrize("guest, number", [(VM, 251), (CT, 250)])
def test_the_stated_guest_is_refused_running_or_stopped(make_lab, guest, number):  # noqa: F811
    lab = make_lab(console_guest=number)  # noqa: F811
    for paths in ({}, {INTERFACES[guest]: 500}, {INTERFACES[guest]: answer_of(guest, "10.20.0.50")}):
        lab.paths = paths
        assert refused(lab, guest) == "console_guest"
    for paths in ({STATUS[guest]: {"status": "stopped"}}, {STATUS[guest]: 500}):  # then the statement is wrong
        lab.paths = paths
        assert refused(lab, guest) == "console_guest_missing"
    lab.paths = {}
    assert refused(lab, CT if guest == VM else VM) is None


def test_a_stopped_guest_passes_as_before(make_lab):  # noqa: F811
    for value in (252, "outside"):
        lab = make_lab(console_guest=value)  # noqa: F811
        lab.paths = {STATUS[VM]: {"status": "stopped"}, INTERFACES[VM]: agent("10.20.0.50")}
        assert refused(lab) is None


# ---- the audit: what the verdict rests on ----

@pytest.mark.parametrize("value, paths, guard, basis", [
    (None, {}, "passes", "addresses"), (None, {STATUS[VM]: {"status": "stopped"}}, "passes", "addresses"), (None, {INTERFACES[VM]: 500}, "console_guest_unknown", "addresses"),
    (None, {INTERFACES[VM]: agent("10.20.0.50")}, "console_guest", "addresses"), (None, NFT, "backend_unverified", None), (None, {STATUS_PATH: 500}, "cluster_not_whole", None),
    ("outside", {}, "passes", "addresses"), ("outside", {STATUS[VM]: {"status": "stopped"}}, "passes", "addresses"), ("outside", {INTERFACES[VM]: 500}, "passes", "stated"),
    ("outside", {INTERFACES[VM]: agent("10.20.0.50")}, "console_guest", "addresses"), ("outside", {INTERFACES[VM]: agent("10.20.0.50", "x")}, "console_guest", "addresses"),
    (252, {INTERFACES[VM]: 500}, "passes", "stated"), (251, {}, "console_guest", "stated"), (251, {INTERFACES[VM]: agent("10.20.0.50")}, "console_guest", "stated"),
    (104, {}, "console_guest_missing", "stated"), (252, {**NFT, INTERFACES[VM]: 500}, "backend_unverified", None)])
def test_the_result_line_says_what_the_verdict_rests_on(make_lab, value, paths, guard, basis):  # noqa: F811
    lab = make_lab(console_guest=value)  # noqa: F811
    lab.paths = paths
    lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}})
    assert (last(lab)["guard"], last(lab).get("basis")) == (guard, basis) and ("basis" in last(lab)) is (basis is not None)
    assert "basis" not in lab.audit()[0]["params"]


def test_the_line_of_a_guard_that_is_not_set_up(make_lab):  # noqa: F811
    lab = make_lab(sources=())  # noqa: F811
    lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}})
    assert last(lab)["guard"] == "guard_not_set" and "basis" not in last(lab)


# ---- an alias that an entry of `ipfilter-net<n>` names ----

@pytest.fixture(params=["guest/spare", "spare", "Guest/SPARE"])
def named(lab, request):  # noqa: F811
    lab.state()["entries"]["ipfilter-net0"].append({"cidr": request.param})
    return lab


@pytest.mark.parametrize("op, method, body, fields", [
    ("alias_edit", "PUT", {"cidr": "10.20.0.99"}, ["cidr"]), ("alias_edit", "PUT", {"cidr": "10.20.0.81", "rename": "other"}, ["rename"]),
    ("alias_edit", "PUT", {"cidr": "10.20.0.0/24", "rename": "other"}, ["cidr", "rename"]), ("alias_delete", "DELETE", {"confirm": "spare"}, ["name"]), ("alias_delete", "DELETE", {}, ["name"])])
def test_an_alias_of_an_ip_filter_stays(named, op, method, body, fields):
    lab = named  # noqa: F811
    body = {"digest": lab.digests()["aliases"], **body}
    for got in (lab.do(method, "/aliases/spare", body), lab.do("POST", "/check", check_body(op, "/aliases/spare", body))):
        assert (got.status_code, got.json()["error"], sorted(got.json()["errors"])) == (400, "invalid", fields), got.text
        assert all(t.startswith("reserved by Proxmox") and "ipfilter-net0" in t for t in got.json()["errors"].values())
    assert lab.sent() == []


def test_the_comment_of_such_an_alias_may_change(named):
    lab = named  # noqa: F811
    for cidr in ("10.20.0.81", "10.20.0.81/32"):
        assert lab.do("PUT", "/aliases/spare", {"digest": lab.digests()["aliases"], "cidr": cidr, "comment": cidr, "rename": "SPARE"}).status_code == 200
    assert [x[2]["cidr"] for x in lab.sent()] == ["10.20.0.81"] * 2


def test_every_reserved_set_that_names_the_alias_is_named(lab):  # noqa: F811
    g = lab.state()
    g["ipsets"].append({"name": "ipfilter-net3"})
    g["entries"]["ipfilter-net3"] = [{"cidr": "guest/spare"}]
    g["entries"]["ipfilter-net0"].append({"cidr": "guest/spare"})
    text = lab.do("DELETE", "/aliases/spare", {"digest": lab.digests()["aliases"], "confirm": "spare"}).json()["errors"]["name"]
    assert "ipfilter-net0, ipfilter-net3" in text and "net0, net3 may" in text


def test_other_aliases_and_other_sets_are_free(lab):  # noqa: F811
    g = lab.state()
    g["entries"]["ipfilter-net0"].append({"cidr": "dc/spare"})  # the cluster's alias of that name
    g["entries"]["members"].append({"cidr": "guest/spare"})
    assert lab.do("PUT", "/aliases/spare", {"digest": lab.digests()["aliases"], "cidr": "10.20.0.99"}).status_code == 200
    assert lab.do("DELETE", "/aliases/spare", {"digest": lab.digests()["aliases"], "confirm": "spare"}).json()["error"] == "in_use"


# ---- a DROP from or to every address ----

ANY = ["0.0.0.0/0", "::/0", "0.0.0.0/0,10.20.0.0/24", "10.20.0.1,0.0.0.0/0", "0.0.0.0/00", "0/0", "0.0.0.0/0.0.0.0", "::/::"]


@pytest.mark.parametrize("action", ["DROP", "REJECT"])
@pytest.mark.parametrize("field", ["source", "dest"])
@pytest.mark.parametrize("value", ANY)
def test_every_address_is_no_condition(value, field, action):
    closes = r(action=action, **{field: value})
    assert after([closes, r()]) == ([], {"pos": 0, "group": None}, True)
    assert after([r("group", "web"), r()], {"web": [closes]}) == ([], {"pos": 0, "group": "web"}, True)
    assert after([closes, r()], policy="ACCEPT") == ([], {"pos": 0, "group": None}, True)
    assert after([r(), closes]) == ([0], None, False)


def test_both_sides_at_once():
    assert after([r(action="DROP", source="0.0.0.0/0", dest="::/0"), r()])[2] is True
    assert after([r(action="DROP", source="0.0.0.0/0", dest="10.20.0.1"), r()]) == ([1], None, False)


@pytest.mark.parametrize("more", [{"proto": "tcp"}, {"dport": "1:65535", "proto": "tcp"}, {"macro": "SSH"}, {"iface": "net0"}, {"icmp_type": "any"}])
def test_the_other_conditions_stay_conditions(more):
    """For a guest with two NICs; the only NIC of a guest is no condition."""
    two = [{"key": k, "bridge": "vmbr0", "firewall": True} for k in ("net0", "net1")]
    rules = [r(action="DROP", source="0.0.0.0/0", **more), r()]
    assert after(rules, nics=two) == ([1], None, False)
    assert after(rules) == (([], {"pos": 0, "group": None}, True) if "iface" in more else ([1], None, False))


@pytest.mark.parametrize("value", ["0.0.0.0/1", "10.0.0.0/8", "10.20.0.0", "::/1", "::", "10.20.0.0/10", "dc/office", "+dc/management", "0.0.0.0", "10.20.0.0-10.20.0.9"])
def test_a_part_of_the_addresses_is_a_condition(value):
    assert after([r(action="DROP", source=value), r()]) == ([1], None, False)


@pytest.mark.parametrize("source", ["0.0.0.0/0", "::/0"])
def test_such_a_rule_asks_for_the_name(lab, source):  # noqa: F811
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1}]
    body = {"digest": lab.digests()["rules"], "rule": {**DROP, "source": source}}
    assert lab.do("POST", "/rules", body).json()["error"] == "confirm_needed" and lab.sent() == []
    assert lab.do("POST", "/rules", {**body, "confirm": "web1"}).status_code == 200


# ---- the refusal while a node is down ----

def test_a_node_that_is_down_is_named_with_the_way_out(lab):  # noqa: F811
    lab.paths = {STATUS_PATH: rows(node3=0)}
    no = lab.fire()["write_blocked"]
    assert "node3" in no["reason"] and "in Proxmox" in no["fix"]
    lab.paths = {STATUS_PATH: rows(quorate=0, node3=0)}
    assert "in Proxmox" not in lab.fire()["write_blocked"]["fix"]  # without quorum Proxmox cannot save it either


# ---- test data as a real node answers ----

def test_the_mock_has_the_version_of_an_address(lab):  # noqa: F811
    """A real cluster: 4 on an alias. Rules: PVE/Firewall.pm, verify_rule, from the addresses, the guest's or the cluster's alias, and the ICMP protocols."""
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1, **x} for x in (
        {}, {"source": "10.20.0.0/24"}, {"dest": "2001:db8::1"}, {"source": "guest/spare"}, {"source": "dc/office"}, {"source": "+dc/management"}, {"proto": "icmp"}, {"proto": "ipv6-icmp"})]
    d = lab.fire()
    assert [x["ipversion"] for x in d["rules"]] == [None, 4, 6, 4, 4, None, 4, 6] and [a["ipversion"] for a in d["aliases"]] == [4, 4]


def test_the_mock_lists_entries_as_proxmox_saves_them(lab):  # noqa: F811
    """PVE/Firewall.pm, format_ipsets: sorted by their text, whatever was added last."""
    for cidr in ("10.20.3.0/24", "10.20.10.1", "guest/spare"):
        assert lab.do("POST", "/ipsets/members/entries", {"digest": lab.digests()["ipset:members"], "cidr": cidr}).status_code == 200
    got = next(s for s in lab.fire()["ipsets"] if s["name"] == "members")["entries"]
    assert [e["cidr"] for e in got] == ["10.20.0.68", "10.20.1.0/24", "10.20.10.1", "10.20.3.0/24", "2001:db8::68", "guest/spare"]
