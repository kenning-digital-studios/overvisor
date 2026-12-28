# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 2, fix round 3 of the API half: two decisions. Each is the stricter reading:
a stated `console_guest` that cannot be the one Overvisor runs on, and a new name that would change an IP filter."""
import itertools

import httpx
import pytest

from app import fwguard
from tests.test_fw02_fix1 import STATUS_PATH, last, rows
from tests.test_fw02_guard import OWN, nets
from tests.test_fw02_write import CT, INTERFACES, STATUS, VM, answer_of, check_body, every, lab, make_lab, refused  # noqa: F401

OTHER = "/nodes/node5/qemu/252/status/current"  # guest 252: in the example cluster it runs; 901 is a template
STOPPED = {"status": "stopped"}
UNREADABLE = [500, 403, 401, {}, {"status": None}, {"status": "unknown"}, {"status": ["running"]}, "running", [], httpx.ReadTimeout("x"), httpx.ConnectError("x")]


def row(lab, vmid):  # noqa: F811
    """The guest's row in cluster/resources, for this test only."""
    lab.up.cluster.resources = [dict(x) for x in lab.up.cluster.resources]
    return next(x for x in lab.up.cluster.resources if x.get("vmid") == vmid)


def blocked(lab, guest=VM):  # noqa: F811
    return lab.fire(guest)["write_blocked"]


# ---- 1. nothing becomes a pass that was a refusal ----

def before(sources, own, status, found, backend, guest, vmid, guests):
    """The guard's word for a stated guest as fix round 2 left it, written down once more."""
    if not sources:
        return "guard_not_set"
    if guest != "outside" and (guests is None or guest not in guests):
        return "console_guest_missing"
    if guest == vmid:
        return "console_guest"
    if status != "stopped":
        if any(a == "10.20.0.50" or (own and a == "172.31.255.4") for a in found or []):
            return "console_guest"
        if not own:
            return "console_guest_unknown"
    return None if backend == "iptables" else "backend_unverified"


def combinations():
    return itertools.product([(), nets("10.20.0.50")], [None, set(), OWN], ["running", "stopped", "paused", None],
                             [None, ["10.20.0.68"], ["10.20.0.68", "10.20.0.50"], ["172.31.255.4"]], ["iptables", "nftables", None],
                             [251, 252, 104, "outside"], [{251, 252}, set(), None])


def word(sources, own, status, found, backend, guest, guests, *console):
    no = fwguard.check6(sources, own, status, found, None if found else "timeout", backend, fwguard.Stated(guest, 251, guests, [], *console))
    return no and no["check"]


def test_no_refusal_becomes_a_pass():
    """Every combination of the other facts, with every state of the stated guest: the old answer, or console_guest_missing."""
    passes = turned = 0
    for sources, own, status, found, backend, guest, guests in combinations():
        old = before(sources, own, status, found, backend, guest, 251, guests)
        for console, template in itertools.product(["running", "stopped", None, "paused"], [False, True]):
            new = word(sources, own, status, found, backend, guest, guests, console, template)
            stands = guest == "outside" or (console == "running" and not template)
            assert new == (old if stands or not sources else "console_guest_missing"), (sources, own, status, found, backend, guest, guests, console, template)
            assert not (new is None and old is not None)
            passes += new is None
            turned += old is None and new is not None
    assert passes and turned


def test_what_is_not_said_about_the_stated_guest_refuses():
    assert word(nets("10.20.0.50"), OWN, "running", ["10.20.0.68"], "iptables", 252, {251, 252}) == "console_guest_missing"


# ---- 1. on every route, in `check` and on the page ----

@pytest.mark.parametrize("guest", [VM, CT])
def test_a_stated_guest_that_is_stopped_refuses_every_write_of_the_cluster(make_lab, guest):  # noqa: F811
    lab = make_lab(console_guest=252)  # noqa: F811
    assert refused(lab, guest) is None
    for paths in ({}, {INTERFACES[guest]: 500}, {INTERFACES[guest]: answer_of(guest, "10.20.0.50")}, {STATUS[guest]: STOPPED}):
        lab.paths = {OTHER: STOPPED, **paths}
        assert refused(lab, guest) == "console_guest_missing"
    no = blocked(lab, guest)
    assert "guest 252" in no["reason"] and "stopped" in no["reason"] and "firewall_guard.console_guest" in no["fix"]


@pytest.mark.parametrize("answer", UNREADABLE)
def test_a_stated_guest_whose_status_cannot_be_read(make_lab, answer):  # noqa: F811
    lab = make_lab(console_guest=252)  # noqa: F811
    lab.paths = {OTHER: answer}
    assert refused(lab) == "console_guest_missing"
    no = blocked(lab)
    assert "guest 252" in no["reason"] and "could not be read" in no["reason"] and "firewall_guard.console_guest" in no["fix"]


@pytest.mark.parametrize("status", [None, {"status": "running"}, 500])
def test_a_stated_guest_that_is_a_template(make_lab, status):  # noqa: F811
    lab = make_lab(console_guest=901)  # noqa: F811
    lab.paths = {} if status is None else {"/nodes/node4/qemu/901/status/current": status}
    for guest in (VM, CT):
        assert refused(lab, guest) == "console_guest_missing"
    no = blocked(lab)
    assert "guest 901" in no["reason"] and "template" in no["reason"] and "firewall_guard.console_guest" in no["fix"]


@pytest.mark.parametrize("value, ok", [(0, True), ("0", True), (False, True), (None, True), (1, False), ("1", False), (True, False), ("x", False), ([], False)])
def test_what_counts_as_a_template(make_lab, value, ok):  # noqa: F811
    """A mark that makes no sense counts as one."""
    lab = make_lab(console_guest=252)  # noqa: F811
    row(lab, 252)["template"] = value
    assert refused(lab) == (None if ok else "console_guest_missing")
    row(lab, 252).pop("template")
    assert refused(lab) is None


@pytest.mark.parametrize("node", [None, "", 7, "../node5", "node5/qemu"])
def test_a_row_without_a_node_that_can_be_asked(make_lab, node):  # noqa: F811
    """Such a list was not read, and the text of the row is never put into a path."""
    lab = make_lab(console_guest=252)  # noqa: F811
    row(lab, 252)["node"] = node
    assert refused(lab) == "cluster_not_whole" and not any("/252/" in str(q.url) for q in lab.up.calls)


@pytest.mark.parametrize("guest, number", [(VM, 251), (CT, 250)])
def test_the_stated_guest_itself(make_lab, guest, number):  # noqa: F811
    """Running it is refused as Overvisor's guest; else the statement is wrong, for this guest as for all."""
    lab = make_lab(console_guest=number)  # noqa: F811
    assert refused(lab, guest) == "console_guest"
    for answer in (STOPPED, 500):
        lab.paths = {STATUS[guest]: answer}
        assert refused(lab, guest) == refused(lab, CT if guest == VM else VM) == "console_guest_missing"


def test_a_stated_container(make_lab):  # noqa: F811
    lab = make_lab(console_guest=250)  # noqa: F811
    assert refused(lab, VM) is None
    lab.paths = {STATUS[CT]: STOPPED}
    assert refused(lab, VM) == "console_guest_missing"


def test_what_comes_first_stays_first(make_lab):  # noqa: F811
    lab = make_lab(console_guest=252, sources=())  # noqa: F811
    lab.paths = {OTHER: STOPPED}
    assert refused(lab) == "guard_not_set"
    lab = make_lab(console_guest=252)
    lab.paths = {OTHER: STOPPED, STATUS_PATH: rows(quorate=0)}
    assert refused(lab) == "cluster_not_whole"
    lab.paths = {OTHER: STOPPED, "/nodes/node1/firewall/options": {"nftables": 1, "digest": "x"}}
    assert refused(lab) == "console_guest_missing"


def test_the_status_is_read_afresh_on_every_write(make_lab):  # noqa: F811
    """The stated guest is stopped after the page was read: the write and `check` see it."""
    lab = make_lab(console_guest=252)  # noqa: F811
    d = lab.digests()["options"]
    assert lab.c.get(lab.url("")).json()["data"]["writable"] is True
    lab.paths = {OTHER: STOPPED}
    body = {"digest": d, "set": {"dhcp": True}}
    for got in (lab.c.post(lab.url("/check"), json={"op": "options", **body}), lab.c.put(lab.url("/options"), json=body)):
        assert (got.status_code, got.json()["error"], got.json()["check"]) == (409, "lockout_guard", "console_guest_missing")
    assert lab.sent() == [] and lab.audit()[0]["params"]["guard"] == "passes"
    assert (last(lab)["guard"], last(lab)["basis"]) == ("console_guest_missing", "stated")
    assert lab.c.get(lab.url("")).json()["data"]["write_blocked"]["check"] == "console_guest_missing"  # the page looks again at once


@pytest.mark.parametrize("i", range(14))
def test_the_write_is_made_when_the_stated_guest_runs(lab, make_lab, i):  # noqa: F811
    lab = make_lab(console_guest=252)  # noqa: F811
    _, method, tail, body, call = every(lab)[i]
    assert lab.do(method, tail, body).status_code == 200 and lab.sent() == [call]


@pytest.mark.parametrize("value, more", [(None, set()), ("outside", set()), (104, set()), (252, {OTHER})])
def test_what_is_read_for_it(make_lab, value, more):  # noqa: F811
    """One more read of a kind this API makes already, of the stated guest only; none without a number that some guest has."""
    def reads(lab):  # noqa: F811
        n = len(lab.up.calls)
        lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}})
        return {q.url.path.removeprefix("/api2/json") for q in lab.up.calls[n:] if "/current" in q.url.path or "/agent/" in q.url.path}
    assert reads(make_lab(console_guest=value)) == {STATUS[VM], INTERFACES[VM]} | more


# ---- 2. a new name that an entry of `ipfilter-net<n>` uses ----

NEW = [("alias_add", "POST", "/aliases", {"name": "office", "cidr": "10.20.0.99"}, "name"),
       ("alias_add", "POST", "/aliases", {"name": "OFFICE", "cidr": "10.20.0.99"}, "name"),
       ("alias_edit", "PUT", "/aliases/spare", {"cidr": "10.20.0.81", "rename": "office"}, "rename"),
       ("alias_edit", "PUT", "/aliases/spare", {"cidr": "10.20.0.99", "rename": "Office"}, "rename")]


@pytest.mark.parametrize("used", ["office", "Office", "guest/office"])
@pytest.mark.parametrize("op, method, tail, body, field", NEW)
def test_a_name_that_an_ip_filter_uses_is_not_given(lab, used, op, method, tail, body, field):  # noqa: F811
    """The bare `office` means the cluster's alias until the guest has one of that name: a new one would change what net0 may send from."""
    lab.state()["entries"]["ipfilter-net0"].append({"cidr": used})
    body = {"digest": lab.digests()["aliases"], **body}
    for got in (lab.do(method, tail, body), lab.do("POST", "/check", check_body(op, tail, body))):
        assert (got.status_code, got.json()["error"], list(got.json()["errors"])) == (400, "invalid", [field]), got.text
        text = got.json()["errors"][field]
        assert text.startswith("reserved by Proxmox") and "ipfilter-net0" in text and "net0 may" in text
    assert lab.sent() == []


@pytest.mark.parametrize("op, method, tail, body, field", NEW)
def test_another_use_of_that_name_is_free(lab, op, method, tail, body, field):  # noqa: F811
    """The cluster's alias by its full name keeps its meaning. An ordinary set filters no NIC, so its bare `office` is no 400; but it would mean the guest's alias from
    then on, which is refused as in use."""
    g = lab.state()
    g["entries"]["ipfilter-net0"] += [{"cidr": "dc/office"}, {"cidr": "office2"}]
    g["entries"]["members"].append({"cidr": "office"})
    ask = lambda: lab.do(method, tail, {"digest": lab.digests()["aliases"], **body})  # noqa: E731
    got = ask()
    assert (got.status_code, got.json()["error"], got.json()["used_by"]) == (409, "in_use", [{"ipset": "members", "cidr": "office"}]) and lab.sent() == []
    g["entries"]["members"][-1] = {"cidr": "dc/office"}
    assert ask().status_code == 200


def test_every_reserved_set_that_uses_the_name_is_named(lab):  # noqa: F811
    g = lab.state()
    g["ipsets"].append({"name": "ipfilter-net3"})
    g["entries"]["ipfilter-net3"] = [{"cidr": "office"}]
    g["entries"]["ipfilter-net0"].append({"cidr": "office"})
    text = lab.do("POST", "/aliases", {"digest": lab.digests()["aliases"], "name": "office", "cidr": "10.20.0.99"}).json()["errors"]["name"]
    assert "ipfilter-net0, ipfilter-net3" in text and "net0, net3 may" in text


# ---- 3. the setting as a way out ----

def test_the_fix_names_the_setting(lab):  # noqa: F811
    lab.paths = {INTERFACES[VM]: 500}
    no = blocked(lab)
    assert no["check"] == "console_guest_unknown" and "console_guest" in no["fix"] and "docs/CONFIG.md" in no["fix"]
    assert "guest agent" in no["fix"] and "in Proxmox" in no["fix"]


@pytest.mark.parametrize("own", [None, set()])
def test_the_fix_does_not_name_it_where_it_does_not_help(own):
    """Overvisor's own address towards a node is not known: with the setting that is refused just the same."""
    no = fwguard.check6(nets("10.20.0.50"), own, "running", ["10.20.0.68"], None, "iptables")
    assert no["check"] == "console_guest_unknown" and "console_guest" not in no["fix"]
