# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 2: the write routes of a guest's firewall (app/fwwrite.py) against the mocked cluster: what is sent, what is refused before
anything is sent, the lockout guard with fresh reads, the audit, and what the page reads afterwards."""
import asyncio
import dataclasses
import ipaddress
import json
import os
import random
from pathlib import Path
from urllib.parse import parse_qsl, unquote

import httpx
import pytest
from fastapi.testclient import TestClient

from app import fwguard, fwwrite
from app.clusters import FirewallGuard, from_settings
from app.config import tls_context
from app.main import create_app
from app.pve import PveClient
from app.pve_ops import PveOpsClient
from tests import apidoc, pvemock
from tests.conftest import APP_IP, OPS_SECRET, WRITE_HEADERS

VM, CT = "node1/251", "node5/250"
OWN = {ipaddress.ip_address("172.31.255.4")}
RULE = {"type": "in", "action": "ACCEPT", "enable": True, "proto": "tcp", "dport": "443"}
FORBIDDEN = {"force", "pos", "log_ratelimit", "log_level_in", "log_level_out", "icmp-type", "ipfilter"}


def agent(*addresses):
    return {"result": [{"name": "eth0", "ip-addresses": [{"ip-address": a, "prefix": 24} for a in addresses]}]}


class Lab:
    """One app with the guard set up, the mocked cluster behind it, and what reached that cluster."""

    def __init__(self, client, upstream, audit_dir, clock, sign_in):
        self.c, self.up, self.audit_dir, self.clock, self.sign_in = client, upstream, audit_dir, clock, sign_in
        self.fw = upstream.cluster.fw
        self.paths: dict = {}  # path → data, or an HTTP status, or an exception
        upstream.override = self.over

    def over(self, path, params):
        got = self.paths.get(path)
        if isinstance(got, Exception):
            raise got
        return None if got is None else (got, {"data": None}) if isinstance(got, int) else (200, {"data": got})

    def url(self, tail, guest=VM):
        return f"/api/v1/vms/{guest}/firewall{tail}"

    def do(self, method, tail, body=None, guest=VM):
        self.clock.t += 5  # the budget of writes per minute is tested in test_writes.py
        self.sign_in()
        return self.c.request(method, self.url(tail, guest), content=None if body is None else json.dumps(body), headers={"Content-Type": "application/json"})

    def fire(self, guest=VM):
        """The firewall as the page shows it, never from the cache."""
        self.clock.t += 100
        self.sign_in()
        r = self.c.get(self.url("", guest))
        assert r.status_code == 200, r.text
        return r.json()["data"]

    def digests(self, guest=VM):
        d = self.fire(guest)
        first = lambda rows: rows[0]["digest"] if rows else None  # noqa: E731
        return {"options": d["options"]["digest"], "rules": first(d["rules"]), "aliases": first(d["aliases"]), "ipsets": first(d["ipsets"]),
                **{f"ipset:{s['name']}": s["entries_digest"] for s in d["ipsets"]}}

    def state(self, guest=VM):
        return self.fw.guests[int(guest.split("/")[1])]

    def sent(self):
        """(method, path below /firewall/, form) of everything sent with the ops token; checked against the reference."""
        out = []
        for r in self.up.writes:
            path = r.url.raw_path.decode().split("?")[0][len("/api2/json"):]
            params = dict(parse_qsl(r.content.decode(), keep_blank_values=True)) if r.method in ("POST", "PUT") else dict(r.url.params)
            assert apidoc.check_call(r.method, path, params) == [] and not (set(params) | set(params.get("delete", "").split(","))) & FORBIDDEN, (path, params)
            out.append((r.method, path.split("/firewall/")[1], params))
        return out

    def audit(self):
        return [json.loads(x) for p in sorted(self.audit_dir.iterdir()) for x in p.read_text().splitlines()]


@pytest.fixture
def make_lab(settings, clock, upstream, jwks, audit_dir, monkeypatch):
    made = []
    monkeypatch.setattr(fwwrite, "own_addresses", lambda endpoints: OWN)

    def _make(role="admin", sources=("10.20.0.50",), writes=True, console_guest=None, admin_sources=()):
        upstream.cluster.fw = upstream.cluster.fw or pvemock.GuestFirewalls()
        if not any(r.get("vmid") == 250 for r in upstream.cluster.resources):
            upstream.cluster.resources.append({"id": "lxc/250", "type": "lxc", "vmid": 250, "node": "node5", "name": "proxy1", "status": "running"})
        stated = {**({} if console_guest is None else {"console_guest": console_guest}), **({"admin_sources": tuple(fwguard.network(s) for s in admin_sources)} if admin_sources else {})}
        guard = FirewallGuard(console_sources=tuple(fwguard.network(s) for s in sources), **stated) if sources or stated else None
        entry = dataclasses.replace(from_settings(settings), firewall_guard=guard)
        pve = PveClient(settings.endpoints, settings.token_id, Path(settings.token_file).read_text(), tls_context(settings.ca_file), clock=clock)
        ops = PveOpsClient(settings.endpoints, settings.ops_token_id, OPS_SECRET, tls_context(settings.ca_file), clock=clock) if writes else None
        app = create_app(settings, client=pve, ops=ops, clusters=[entry], jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
        app.state.clusters["acme-lab"].app.state.known_nodes.update(pvemock.NODES)
        c = TestClient(app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000", headers=WRITE_HEADERS)

        def sign_in():  # a token lasts an hour, and these tests move the clock
            if role:
                c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), role=role)}"
        sign_in()
        c.__enter__()
        made.append(c)
        return Lab(c, upstream, audit_dir, clock, sign_in)
    yield _make
    for c in made:
        c.__exit__(None, None, None)


@pytest.fixture
def lab(make_lab):
    lab = make_lab()
    g = lab.fw.state("node1", "qemu", 251)  # an alias and two sets to work with, beside what the example data has (its set is reserved)
    g["aliases"].append({"name": "spare", "cidr": "10.20.0.81"})
    g["ipsets"] += [{"name": "members", "comment": "Web servers"}, {"name": "zspare", "comment": "Not used"}]
    g["entries"]["zspare"] = []
    g["entries"]["members"] = [{"cidr": "10.20.0.68"}, {"cidr": "10.20.1.0/24", "comment": "Second"}, {"cidr": "2001:db8::68", "nomatch": 1}]
    return lab


def every(lab, guest=VM):
    """One valid request per route: (op, method, path, body, the Proxmox call it makes)."""
    d = lab.digests(guest)
    return [
        ("options", "PUT", "/options", {"digest": d["options"], "set": {"policy_in": "REJECT", "dhcp": True}, "unset": ["ndp"]},
         ("PUT", "options", {"policy_in": "REJECT", "dhcp": "1", "delete": "ndp", "digest": d["options"]})),
        ("rule_add", "POST", "/rules", {"digest": d["rules"], "rule": RULE}, ("POST", "rules", {"type": "in", "action": "ACCEPT", "enable": "1", "proto": "tcp", "dport": "443"})),
        ("rule_edit", "PUT", "/rules/1", {"digest": d["rules"], "rule": {**RULE, "comment": "Web"}},
         ("PUT", "rules/1", {"type": "in", "action": "ACCEPT", "enable": "1", "proto": "tcp", "dport": "443", "comment": "Web",
                             "delete": "macro,source,dest,sport,iface,log", "digest": d["rules"]})),
        ("rule_move", "POST", "/rules/0/move", {"digest": d["rules"], "to": 1}, ("PUT", "rules/0", {"moveto": "2", "digest": d["rules"]})),
        ("rule_delete", "DELETE", "/rules/0", {"digest": d["rules"]}, ("DELETE", "rules/0", {"digest": d["rules"]})),
        ("alias_add", "POST", "/aliases", {"digest": d["aliases"], "name": "Shop", "cidr": "10.20.0.90/32", "comment": "The shop"},
         ("POST", "aliases", {"name": "shop", "cidr": "10.20.0.90", "comment": "The shop"})),
        ("alias_edit", "PUT", "/aliases/spare", {"digest": d["aliases"], "cidr": "10.20.2.0/24", "rename": "extra"},
         ("PUT", "aliases/spare", {"cidr": "10.20.2.0/24", "comment": "", "rename": "extra", "digest": d["aliases"]})),
        ("alias_delete", "DELETE", "/aliases/spare", {"digest": d["aliases"], "confirm": "spare"}, ("DELETE", "aliases/spare", {"digest": d["aliases"]})),
        ("ipset_add", "POST", "/ipsets", {"digest": d["ipsets"], "name": "partners"}, ("POST", "ipset", {"name": "partners"})),
        ("ipset_edit", "PUT", "/ipsets/zspare", {"digest": d["ipsets"], "comment": "Later", "rename": "later"},
         ("POST", "ipset", {"rename": "zspare", "name": "later", "comment": "Later", "digest": d["ipsets"]})),
        ("ipset_delete", "DELETE", "/ipsets/zspare", {"digest": d["ipsets"], "confirm": "zspare"}, ("DELETE", "ipset/zspare", {})),
        ("entry_add", "POST", "/ipsets/members/entries", {"digest": d["ipset:members"], "cidr": "10.20.3.0/24", "nomatch": True},
         ("POST", "ipset/members", {"cidr": "10.20.3.0/24", "nomatch": "1"})),
        ("entry_edit", "PUT", "/ipsets/members/entries", {"digest": d["ipset:members"], "cidr": "10.20.1.0/24"},
         ("PUT", "ipset/members/10.20.1.0%2F24", {"nomatch": "0", "comment": "", "digest": d["ipset:members"]})),
        ("entry_delete", "DELETE", "/ipsets/members/entries", {"digest": d["ipset:members"], "cidr": "2001:db8::68"},
         ("DELETE", "ipset/members/2001%3Adb8%3A%3A68", {"digest": d["ipset:members"]})),
    ]


ALL = range(14)


def test_every_route_is_here(lab):
    assert [x[0] for x in every(lab)] == list(fwwrite.OPS)


def check_body(op, tail, body):
    """The body of `check` for the same change."""
    parts = tail.split("/")
    where = {"pos": int(parts[2]) if parts[2].isdigit() else parts[2]} if op in ("rule_edit", "rule_move", "rule_delete") else {"name": parts[2]} if len(parts) > 2 else {}
    return {"op": op, **where, **body}


# ---- each route once ----

@pytest.mark.parametrize("i", ALL)
def test_one_call_and_the_fresh_answer(lab, i):
    op, method, tail, body, call = every(lab)[i]
    before = lab.fire()
    r = lab.do(method, tail, body)
    assert r.status_code == 200, r.text
    assert lab.sent() == [call]
    got = r.json()
    assert set(got) == {"ok", "firewall"} and got["ok"] is True
    assert got["firewall"] == lab.fire() and got["firewall"]["writable"] is True and got["firewall"] != before


@pytest.mark.parametrize("i", ALL)
def test_check_says_the_same_and_sends_nothing(lab, i):
    op, method, tail, body, _ = every(lab)[i]
    r = lab.do("POST", "/check", check_body(op, tail, body))
    assert r.status_code == 200 and set(r.json()) == {"ok", "confirm_needed", "was_closed", "inbound_after"}, r.text
    assert r.json()["confirm_needed"] is False and r.json()["was_closed"] is False and lab.sent() == [] and lab.audit() == []


@pytest.mark.parametrize("i", ALL)
def test_a_container_too(lab, i):
    g = lab.fw.state("node5", "lxc", 250)
    g.update(options={"enable": 1, "ipfilter": 1}, rules=[{"type": "in", "action": "ACCEPT", "enable": 1, "macro": "Ping"}, {"type": "in", "action": "ACCEPT", "enable": 1, "macro": "SSH"}],
             aliases=[{"name": "spare", "cidr": "10.20.0.81"}], ipsets=[{"name": "members"}, {"name": "zspare"}],
             entries={"members": [{"cidr": "10.20.1.0/24"}, {"cidr": "2001:db8::68"}], "zspare": []})
    op, method, tail, body, call = every(lab, CT)[i]
    r = lab.do(method, tail, body, CT)
    assert r.status_code == 200, r.text
    assert lab.sent() == [call] and "/nodes/node5/lxc/250/firewall/" in str(lab.up.writes[0].url)
    assert r.json()["firewall"]["kind"] == "lxc"


# ---- what each write leaves behind ----

def test_a_new_rule_is_rule_0_and_an_order_can_be_changed(lab):
    for port in ("1001", "1002", "1003"):
        assert lab.do("POST", "/rules", {"digest": lab.digests()["rules"], "rule": {**RULE, "dport": port}}).status_code == 200
    ports = lambda: [r.get("dport") or r["action"] for r in lab.fire()["rules"]]  # noqa: E731
    first = ports()
    assert first == ["1003", "1002", "1001", "webservers", "ACCEPT"]
    for pos in range(5):
        for to in range(5):
            if to == pos:
                continue
            was = ports()
            assert lab.do("POST", f"/rules/{pos}/move", {"digest": lab.digests()["rules"], "to": to}).status_code == 200
            row = was.pop(pos)
            was.insert(to, row)
            assert ports() == was, (pos, to)


def test_an_edit_replaces_the_rule_but_keeps_an_icmp_type(lab):
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "icmp", "icmp-type": "echo-request", "source": "10.20.0.0/24", "log": "info"}]
    ok = lab.do("PUT", "/rules/0", {"digest": lab.digests()["rules"], "rule": {"type": "in", "action": "ACCEPT", "enable": True, "proto": "icmp"}})
    assert ok.status_code == 200 and lab.state()["rules"] == [{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "icmp", "icmp-type": "echo-request"}]
    for rule in (RULE, {"type": "group", "action": "webservers", "enable": True}):
        no = lab.do("PUT", "/rules/0", {"digest": lab.digests()["rules"], "rule": rule})
        assert (no.status_code, list(no.json()["errors"])) == (400, ["proto"])
    assert len(lab.sent()) == 1


def test_a_rule_may_be_new_off(lab):
    assert lab.do("POST", "/rules", {"digest": lab.digests()["rules"], "rule": {**RULE, "enable": False}}).status_code == 200
    assert lab.sent()[0][2]["enable"] == "0" and lab.fire()["rules"][0]["why"] == ["rule_off"]


def test_the_first_of_each_list(lab):
    """An empty list has no digest: null says that an empty list was seen."""
    guest = "node5/252"
    lab.fw.state("node5", "qemu", 252)["rules"].clear()
    for tail, body in (("/rules", {"rule": RULE}), ("/aliases", {"name": "shop", "cidr": "10.20.0.90"}), ("/ipsets", {"name": "partners"}), ("/ipsets/partners/entries", {"cidr": "guest/shop"})):
        assert lab.do("POST", tail, {"digest": None, **body}, guest).status_code == 200, tail
        r = lab.do("POST", tail, {"digest": None, **body}, guest)
        assert (r.status_code, r.json()["error"]) == (409, "changed"), tail  # now it is not empty any more
    assert len(lab.sent()) == 4


@pytest.mark.parametrize("path, tail, body", [("aliases/balancer", "/aliases/balancer", {"cidr": "10.20.0.80"}), ("ipset", "/ipsets/ipfilter-net0", {})])
def test_a_comment_can_be_removed(lab, path, tail, body):
    g = lab.state()
    g["aliases"][0]["comment"] = "x"
    what = "aliases" if "aliases" in tail else "ipsets"
    assert lab.do("PUT", tail, {"digest": lab.digests()[what], **body}).status_code == 200
    assert "comment" not in g[what][0] and lab.sent()[0][2]["comment"] == ""


# ---- formats: 400, nothing sent, nothing in the audit ----

LONG = "a" * 65
@pytest.mark.parametrize("rule, field", [
    ({"type": "forward"}, "type"), ({"type": None}, "type"), ({"action": "ALLOW"}, "action"), ({"action": "accept"}, "action"), ({"enable": 1}, "enable"), ({"enable": "yes"}, "enable"),
    ({"enable": None}, "enable"), ({"proto": "gopher"}, "proto"), ({"proto": "6"}, "proto"), ({"proto": "TCP"}, "proto"), ({"proto": None}, "dport"), ({"proto": "icmp"}, "dport"),
    ({"dport": "0"}, "dport"), ({"dport": "65536"}, "dport"), ({"dport": "443,"}, "dport"), ({"dport": "90:80"}, "dport"), ({"dport": "1:2:3"}, "dport"), ({"dport": "https"}, "dport"),
    ({"dport": "443 "}, "dport"), ({"dport": "443\n"}, "dport"), ({"dport": ",".join(str(p) for p in range(1, 17))}, "dport"), ({"dport": ",".join(["1:2"] * 8)}, "dport"), ({"dport": 443}, "dport"),
    ({"sport": "x"}, "sport"), ({"source": ""}, "source"), ({"source": "10.20.0.5/24"}, "source"), ({"source": "10.20.0.1,2001:db8::1"}, "source"), ({"source": "10.20.0.9-10.20.0.5"}, "source"),
    ({"source": "10.20.0.1-10.20.0.5,10.20.0.9"}, "source"), ({"source": "10.20.0.0/24-10.20.1.0/24"}, "source"), ({"source": ",".join(["10.20.0.1"] * 33)}, "source"),
    ({"source": "10.20.0.1", "dest": "2001:db8::1"}, "dest"), ({"proto": "ipv6-icmp", "dport": None, "source": "10.20.0.1"}, "source"), ({"source": "+dc/man agement"}, "source"),
    ({"source": "10.20.0.1 -j ACCEPT"}, "source"), ({"source": "!10.20.0.1"}, "source"), ({"source": "+other/management"}, "source"), ({"source": "$(id)"}, "source"),
    ({"iface": "eth0"}, "iface"), ({"iface": "net0\n"}, "iface"), ({"log": "loud"}, "log"), ({"comment": "a\nb"}, "comment"), ({"comment": "a" * 257}, "comment"), ({"comment": "a\u2028b"}, "comment"),
    ({"macro": "SSH"}, "dport"), ({"macro": "S H", "proto": None, "dport": None}, "macro"), ({"icmp_type": "echo-request"}, "icmp_type"), ({"icmp-type": "any"}, "icmp-type"),
    ({"pos": 3}, "pos"), ({"log_ratelimit": "1/s"}, "log_ratelimit"), ({"digest": "a"}, "digest"),
    ({"type": "group", "action": "webservers"}, "dport"), ({"type": "group", "action": "web servers", "proto": None, "dport": None}, "action"),
    ({"type": "group", "action": "a" * 19, "proto": None, "dport": None}, "action"), ({"type": "group", "action": "webservers", "proto": None, "dport": None, "log": "info"}, "log"),
])
def test_a_rule_with_a_fault(lab, rule, field):
    body = {"digest": lab.digests()["rules"], "rule": {**RULE, **rule}}
    for method, tail in (("POST", "/rules"), ("PUT", "/rules/1")):
        r = lab.do(method, tail, body)
        assert (r.status_code, r.json()["error"]) == (400, "invalid") and field in r.json()["errors"], r.text
        assert all(isinstance(t, str) and t for t in r.json()["errors"].values())
        c = lab.do("POST", "/check", check_body("rule_add" if method == "POST" else "rule_edit", tail, body))
        assert (c.status_code, c.json()) == (400, r.json())
    assert lab.sent() == [] and lab.audit() == []


@pytest.mark.parametrize("rule, sent", [
    ({"source": "10.20.0.1,10.20.1.0/24"}, "10.20.0.1,10.20.1.0/24"), ({"source": "2001:DB8:0::1,2001:db8:1::/48"}, "2001:db8::1,2001:db8:1::/48"), ({"source": "10.20.0.5-10.20.0.9"}, "10.20.0.5-10.20.0.9"),
    ({"source": "dc/office"}, "dc/office"), ({"source": "+dc/management"}, "+dc/management"), ({"source": "guest/balancer"}, "guest/balancer"), ({"source": "+guest/ipfilter-net0"}, "+guest/ipfilter-net0"),
    ({"source": "+sdn/vnet1-all"}, "+sdn/vnet1-all"), ({"source": "0.0.0.0/0"}, "0.0.0.0/0")])
def test_sources_that_are_sent(lab, rule, sent):
    assert lab.do("POST", "/rules", {"digest": lab.digests()["rules"], "rule": {**RULE, **rule}}).status_code == 200
    assert lab.sent()[0][2]["source"] == sent


@pytest.mark.parametrize("rule, field", [
    ({"type": "group", "action": "nobody", "proto": None, "dport": None}, "action"), ({"macro": "Telnet", "proto": None, "dport": None}, "macro"), ({"macro": "ssh", "proto": None, "dport": None}, "macro"),
    ({"source": "dc/nothing"}, "source"), ({"dest": "+dc/office"}, "dest"), ({"source": "management"}, "source"), ({"source": "office"}, "source"), ({"iface": "net7"}, "iface")])
def test_names_that_do_not_exist(lab, rule, field):
    r = lab.do("POST", "/rules", {"digest": lab.digests()["rules"], "rule": {**RULE, **rule}})
    assert (r.status_code, r.json()["error"], list(r.json()["errors"])) == (400, "invalid", [field])
    assert lab.sent() == [] and [x["phase"] for x in lab.audit()] == ["attempt", "result"]


@pytest.mark.parametrize("method, tail, body, field", [
    ("PUT", "/options", {"set": {}}, "set"), ("PUT", "/options", {"set": {"policy_in": "ALLOW"}}, "policy_in"), ("PUT", "/options", {"set": {"enable": 1}}, "enable"),
    ("PUT", "/options", {"set": {"log_level_in": "info"}}, "log_level_in"), ("PUT", "/options", {"set": {"ipfilter": True}}, "ipfilter"), ("PUT", "/options", {"unset": ["ipfilter"]}, "unset.0"), ("PUT", "/options", {"unset": ["log_level_in"]}, "unset.0"), ("PUT", "/options", {"set": {"dhcp": True}, "unset": ["dhcp"]}, "dhcp"),
    ("PUT", "/options", {"unset": ["dhcp", "dhcp"]}, "unset"), ("PUT", "/options", {"set": {"dhcp": True}, "digest": None}, "digest"), ("PUT", "/options", {"set": {"dhcp": True}, "digest": "xyz"}, "digest"),
    ("PUT", "/options", {"set": {"dhcp": True}, "force": True}, "force"), ("POST", "/rules/0/move", {"to": "1"}, "to"), ("POST", "/rules/0/move", {"to": True}, "to"),
    ("PUT", "/rules/0", {}, "rule"), ("POST", "/aliases", {"name": "1shop", "cidr": "10.20.0.1"}, "name"), ("POST", "/aliases", {"name": LONG, "cidr": "10.20.0.1"}, "name"),
    ("POST", "/aliases", {"name": "shop", "cidr": "dc/office"}, "cidr"), ("POST", "/aliases", {"name": "shop", "cidr": "10.20.0.1-10.20.0.9"}, "cidr"), ("POST", "/aliases", {"name": "shop"}, "cidr"),
    ("PUT", "/aliases/spare", {"cidr": "10.20.0.1", "rename": "a b"}, "rename"), ("POST", "/ipsets", {"name": "a/b"}, "name"), ("DELETE", "/ipsets/zspare", {"force": True, "confirm": "zspare"}, "force"),
    ("POST", "/ipsets/zspare/entries", {"cidr": "+dc/management"}, "cidr"), ("POST", "/ipsets/zspare/entries", {"cidr": "0.0.0.0/0"}, "cidr"), ("POST", "/ipsets/zspare/entries", {"cidr": "10.20.0.1", "nomatch": 1}, "nomatch"),
    ("DELETE", "/rules/0", {"pos": 1}, "pos"), ("DELETE", "/rules/0", {"confirm": "web1\ud800"}, "confirm"), ("DELETE", "/ipsets/zspare/entries", {"cidr": "10.20.0.1\n"}, "cidr"),
])
def test_other_bodies_with_a_fault(lab, method, tail, body, field):
    r = lab.do(method, tail, {"digest": "a" * 40, **body})
    assert (r.status_code, r.json()["error"]) == (400, "invalid") and field in r.json()["errors"], r.text
    assert lab.sent() == [] and lab.audit() == []


@pytest.mark.parametrize("raw", [b"", b"[]", b"null", b"{", b'"x"', b"[" * 5000])
def test_a_body_that_is_no_object(lab, raw):
    for method, tail in (("PUT", "/options"), ("DELETE", "/rules/0"), ("POST", "/check")):
        lab.clock.t += 5
        r = lab.c.request(method, lab.url(tail), content=raw)
        assert (r.status_code, r.json()["error"]) == (400, "invalid")
    assert lab.sent() == []


@pytest.mark.parametrize("method, tail", [("PUT", "/rules/x"), ("PUT", "/rules/-1"), ("DELETE", "/rules/0x1"), ("DELETE", "/rules/123456"), ("PUT", "/aliases/a.b"), ("DELETE", "/ipsets/1x"), ("POST", "/ipsets/a%0Ab/entries")])
def test_a_path_with_a_fault(lab, method, tail):
    r = lab.do(method, tail, {"digest": "a"})
    assert (r.status_code, r.json()["error"]) == (400, "bad_request") and lab.sent() == []


def test_a_refusal_never_repeats_the_value(lab):
    for rule in ({"source": "s3cr3t-value"}, {"macro": "s3cr3t value"}, {"dport": "s3cr3t"}, {"proto": "s3cr3t"}, {"comment": "s3cr3t\n"}):
        assert "s3cr3t" not in lab.do("POST", "/rules", {"digest": None, "rule": {**RULE, **rule}}).text


# ---- there, and as it was seen ----

def test_what_is_not_there(lab):
    d = lab.digests()
    for method, tail, body in (("PUT", "/rules/9", {"digest": d["rules"], "rule": RULE}), ("DELETE", "/rules/2", {"digest": d["rules"]}), ("PUT", "/aliases/gone", {"digest": d["aliases"], "cidr": "10.20.0.1"}),
                               ("DELETE", "/ipsets/gone", {"digest": d["ipsets"], "confirm": "gone"}), ("POST", "/ipsets/gone/entries", {"digest": None, "cidr": "10.20.0.1"}),
                               ("DELETE", "/ipsets/members/entries", {"digest": d["ipset:members"], "cidr": "10.20.9.9"})):
        r = lab.do(method, tail, body)
        assert (r.status_code, r.json()["error"]) == (404, "not_found"), tail
    r = lab.do("PUT", "/options", {"digest": d["options"], "set": {"dhcp": True}}, "node2/251")
    assert (r.status_code, r.json()["error"], r.json()["node"]) == (409, "moved", "node1")
    assert lab.do("PUT", "/options", {"digest": d["options"], "set": {"dhcp": True}}, "node1/999").status_code == 404
    for to in (0, 2, -1, 99):
        assert lab.do("POST", "/rules/0/move", {"digest": d["rules"], "to": to}).json()["error"] == "invalid"
    assert lab.sent() == []


@pytest.mark.parametrize("i", ALL)
def test_a_firewall_that_changed_in_the_meantime(lab, i):
    op, method, tail, body, _ = every(lab)[i]
    g = lab.state()  # someone changes every part
    g["options"]["ndp"] = 0
    g["rules"].append({"type": "out", "action": "DROP", "enable": 1})
    g["aliases"].append({"name": "other", "cidr": "10.20.0.99"})
    g["ipsets"].append({"name": "zz"})
    g["entries"].update({"zz": [], "members": g["entries"]["members"] + [{"cidr": "10.20.0.99"}]})
    r = lab.do(method, tail, body)
    assert (r.status_code, r.json()["error"]) == (409, "changed"), r.text
    assert lab.do("POST", "/check", check_body(op, tail, body)).json() == r.json()
    assert lab.sent() == []


@pytest.mark.parametrize("words", ["detected modified configuration - file changed by other user? Try again.", "some other words"])
@pytest.mark.parametrize("i", [i for i in ALL if i not in (1, 5, 8, 10, 11)])
def test_a_change_between_our_read_and_the_write(lab, i, words):
    """Proxmox compares the digest that is sent. With other words than those of a stale digest it is not known what was saved."""
    _, method, tail, body, call = every(lab)[i]
    assert "digest" in call[2]

    def hook(request):
        if request.method == "GET":
            return None
        g = lab.state()
        g["options"]["ndp"] = 0
        for rows in (g["rules"], g["aliases"], g["ipsets"], g["entries"]["members"]):
            rows[0]["comment"] = "changed"
        return httpx.Response(500, json={"data": None, "message": words})
    lab.up.hook = hook
    r = lab.do(method, tail, body)
    assert (r.status_code, r.json()["error"]) == ((409, "changed") if words.startswith("detected") else (504, "write_uncertain")), r.text
    assert len(lab.sent()) == 1 and lab.audit()[-1]["result"]["status"] == r.status_code


def test_another_refusal_keeps_proxmoxs_words_and_our_names(lab):
    d = lab.digests()
    said = {"errors": {"name": "already exists", "icmp-type": "bad", "digest": "x"}, "message": "Parameter verification failed."}
    lab.up.hook = lambda q: None if q.method == "GET" else httpx.Response(400, json={"data": None, **said})
    r = lab.do("PUT", "/ipsets/zspare", {"digest": d["ipsets"], "rename": "later"})
    assert (r.status_code, r.json()["error"], r.json()["upstream_status"]) == (502, "pve_refused", 400)
    assert r.json()["errors"] == {"rename": "already exists", "icmp_type": "bad", "digest": "x"}
    assert lab.do("POST", "/aliases", {"digest": d["aliases"], "name": "shop", "cidr": "10.20.0.1"}).json()["errors"]["name"] == "already exists"


def test_a_name_that_is_taken(lab):
    d = lab.digests()
    for method, tail, body, field in (("POST", "/aliases", {"digest": d["aliases"], "name": "SPARE", "cidr": "10.20.0.1"}, "name"), ("PUT", "/aliases/spare", {"digest": d["aliases"], "cidr": "10.20.0.1", "rename": "Balancer"}, "rename"),
                                      ("POST", "/ipsets", {"digest": d["ipsets"], "name": "zspare"}, "name"), ("PUT", "/ipsets/zspare", {"digest": d["ipsets"], "rename": "members"}, "rename"),
                                      ("POST", "/ipsets/members/entries", {"digest": d["ipset:members"], "cidr": "10.20.0.68/32"}, "cidr")):
        r = lab.do(method, tail, body)
        assert (r.status_code, list(r.json()["errors"])) == (400, [field]), r.text
    assert lab.sent() == []


# ---- still used ----

@pytest.mark.parametrize("where, used", [
    ({"rules": {"source": "guest/spare"}}, {"rule": 0}), ({"rules": {"dest": "spare"}}, {"rule": 0}), ({"rules": {"source": "SPARE", "enable": 0}}, {"rule": 0}),
    ({"entry": "guest/spare"}, {"ipset": "members", "cidr": "guest/spare"}), ({"entry": "spare"}, {"ipset": "members", "cidr": "spare"})])
def test_an_alias_that_is_used(lab, where, used):
    g = lab.state()
    if "rules" in where:
        g["rules"].insert(0, {"type": "in", "action": "ACCEPT", "enable": 1, **where["rules"]})
    else:
        g["entries"]["members"].append({"cidr": where["entry"]})
    d = lab.digests()
    for method, body in (("DELETE", {"confirm": "spare"}), ("PUT", {"cidr": "10.20.0.1", "rename": "other"})):
        r = lab.do(method, "/aliases/spare", {"digest": d["aliases"], **body})
        assert (r.status_code, r.json()["error"], r.json()["used_by"]) == (409, "in_use", [used])
    assert lab.sent() == [] and lab.do("PUT", "/aliases/spare", {"digest": d["aliases"], "cidr": "10.20.0.1"}).status_code == 200  # the address may change


def test_an_ip_set_that_is_used_or_not_empty(lab):
    g = lab.state()
    d = lab.digests()
    r = lab.do("DELETE", "/ipsets/members", {"digest": d["ipsets"], "confirm": "members"})
    assert (r.status_code, r.json()["error"], r.json()["entries"]) == (409, "not_empty", 3)
    for ref in ("+zspare", "+guest/zspare", "+Guest/ZSpare"):
        g["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1, "source": ref}]
        for method, body in (("DELETE", {"confirm": "zspare"}), ("PUT", {"rename": "other"})):
            r = lab.do(method, "/ipsets/zspare", {"digest": d["ipsets"], **body})
            assert (r.status_code, r.json()["error"], r.json()["used_by"]) == (409, "in_use", [{"rule": 0}])
    g["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1, "source": ref} for ref in ("+dc/zspare", "zspare", "guest/zspare")]  # others of that name
    assert lab.sent() == [] and lab.do("DELETE", "/ipsets/zspare", {"digest": d["ipsets"], "confirm": "zspare"}).status_code == 200


# ---- the typed name ----

def closing(lab):
    """(op, method, path, body): after each, nothing inbound is accepted on web1."""
    d = lab.digests()
    return [("rule_edit", "PUT", "/rules/0", {"digest": d["rules"], "rule": {"type": "group", "action": "webservers", "enable": False}}), ("rule_delete", "DELETE", "/rules/0", {"digest": d["rules"]}),
            ("options", "PUT", "/options", {"digest": d["options"], "unset": ["policy_in"], "set": {"macfilter": False}})]


@pytest.mark.parametrize("i", [0, 1, 2])
def test_the_name_is_typed_when_nothing_comes_in_any_more(lab, i):
    g = lab.state()
    g["rules"][:] = [{"type": "group", "action": "webservers", "enable": 1}] if i < 2 else []
    g["options"]["policy_in"] = "DROP" if i < 2 else "ACCEPT"
    op, method, tail, body = closing(lab)[i]
    facts = {"policy_in": "DROP", "accept_rules": [], "closed_by": None, "filters_now": True, "why": [], "unfiltered_nics": []}
    for given in ({}, {"confirm": "web2"}, {"confirm": "WEB1"}):
        r = lab.do(method, tail, {**body, **given}) if i < 2 or given else lab.do(method, tail, body)
        assert (r.status_code, r.json()["error"], r.json()["inbound_after"]) == (409, "confirm_needed", facts), r.text
        assert lab.do("POST", "/check", check_body(op, tail, {**body, **given})).json() == {"ok": True, "confirm_needed": True, "was_closed": False, "inbound_after": facts}
    assert lab.sent() == []
    right = {**body, "confirm": "web1"}
    assert lab.do("POST", "/check", check_body(op, tail, right)).json()["confirm_needed"] is False
    assert lab.do(method, tail, right).status_code == 200 and len(lab.sent()) == 1


def test_a_container_is_confirmed_by_its_host_name(lab):
    lab.fw.state("node5", "lxc", 250)["rules"].append({"type": "in", "action": "ACCEPT", "enable": 1, "macro": "SSH"})
    body = {"digest": lab.digests(CT)["rules"]}
    assert lab.do("DELETE", "/rules/0", body, CT).json()["error"] == "confirm_needed"
    assert lab.do("DELETE", "/rules/0", {**body, "confirm": "proxy1"}, CT).status_code == 200


def test_a_deletion_asks_for_the_name_of_what_goes(lab):
    d = lab.digests()
    for tail, name in (("/aliases/spare", "spare"), ("/ipsets/zspare", "zspare")):
        body = {"digest": d[tail.split("/")[1]]}
        for given in ({}, {"confirm": "web1"}, {"confirm": name.upper()}):
            r = lab.do("DELETE", tail, {**body, **given})
            assert (r.status_code, r.json()["error"]) == (409, "confirm_mismatch")
        assert lab.do("POST", "/check", {"op": "alias_delete" if "alias" in tail else "ipset_delete", "name": name, **body}).json()["confirm_needed"] is True
    assert lab.sent() == []


# ---- the lockout guard ----

INTERFACES = {VM: "/nodes/node1/qemu/251/agent/network-get-interfaces", CT: "/nodes/node5/lxc/250/interfaces"}
STATUS = {VM: "/nodes/node1/qemu/251/status/current", CT: "/nodes/node5/lxc/250/status/current"}


def answer_of(guest, *addresses):
    return agent(*addresses) if guest == VM else [{"name": "eth0", "ip-addresses": [{"ip-address": a, "prefix": 24} for a in addresses]}]


def refused(lab, guest=VM):
    """The guard's word for every route and for `check`, or None. Nothing was sent when it refuses."""
    words = set()
    sent = len(lab.up.writes)
    d = "a" * 40  # the guard comes before everything that a wrong digest could say
    for op, method, tail, body, _ in every_shape(d):
        for r in (lab.do(method, tail, body, guest), lab.do("POST", "/check", check_body(op, tail, body), guest)):
            got = r.json()
            assert got["error"] != "lockout_guard" or (r.status_code == 409 and set(got) >= {"check", "reason", "fix"}), got
            words.add(got["check"] if got["error"] == "lockout_guard" else None)
    assert len(words) == 1 and len(lab.up.writes) == sent
    lab.clock.t += 100
    shown = lab.c.get(lab.url("", guest)).json()["data"]
    word = words.pop()
    assert (shown["writable"], shown["write_blocked"] and shown["write_blocked"]["check"]) == (word is None, word)
    return word


def every_shape(d):
    return [("options", "PUT", "/options", {"digest": d, "set": {"dhcp": True}}, None), ("rule_add", "POST", "/rules", {"digest": d, "rule": RULE}, None), ("rule_edit", "PUT", "/rules/0", {"digest": d, "rule": RULE}, None),
            ("rule_move", "POST", "/rules/0/move", {"digest": d, "to": 1}, None), ("rule_delete", "DELETE", "/rules/0", {"digest": d}, None),
            ("alias_add", "POST", "/aliases", {"digest": d, "name": "shop", "cidr": "10.20.0.1"}, None), ("alias_edit", "PUT", "/aliases/spare", {"digest": d, "cidr": "10.20.0.1"}, None), ("alias_delete", "DELETE", "/aliases/spare", {"digest": d}, None),
            ("ipset_add", "POST", "/ipsets", {"digest": d, "name": "shop"}, None), ("ipset_edit", "PUT", "/ipsets/members", {"digest": d}, None), ("ipset_delete", "DELETE", "/ipsets/members", {"digest": d}, None),
            ("entry_add", "POST", "/ipsets/members/entries", {"digest": d, "cidr": "10.20.0.1"}, None), ("entry_edit", "PUT", "/ipsets/members/entries", {"digest": d, "cidr": "10.20.0.68"}, None),
            ("entry_delete", "DELETE", "/ipsets/members/entries", {"digest": d, "cidr": "10.20.0.68"}, None)]


@pytest.mark.parametrize("guest", [VM, CT])
def test_guard_1_not_set_up(make_lab, guest):
    lab = make_lab(sources=())
    assert refused(lab, guest) == "guard_not_set"
    assert not any("agent" in str(q.url) or "interfaces" in str(q.url) for q in lab.up.calls)  # nothing is asked for nothing


@pytest.mark.parametrize("guest", [VM, CT])
def test_guard_2_and_3_and_4(lab, guest):
    if guest == CT:
        lab.fw.state("node5", "lxc", 250)["entries"]["members"] = []
    assert refused(lab, guest) is None
    for mine in (["10.20.0.50"], ["10.20.0.68", "2001:db8::9", "10.20.0.50"], ["172.31.255.4"], ["::ffff:10.20.0.50"], [f"10.21.{i // 250}.{i % 250 + 1}" for i in range(999)] + ["10.20.0.50"]):
        lab.paths = {INTERFACES[guest]: answer_of(guest, *mine)}
        assert refused(lab, guest) == "console_guest", mine[:3]
    for nothing in (500, 403, 401, {"data": 1}, "garbage", answer_of(guest), answer_of(guest, "nonsense"), answer_of(guest, "10.20.0.68", "10.20.0.300"), httpx.ReadTimeout("x")):
        lab.paths = {INTERFACES[guest]: nothing}
        assert refused(lab, guest) == "console_guest_unknown", nothing
    lab.clock.t += 60  # LXC-01: a container that was silent is asked again when no task holds it, after 10 s at the earliest (app/ctstate.py)
    lab.paths = {STATUS[guest]: {"status": "stopped"}, INTERFACES[guest]: answer_of(guest, "10.20.0.50")}
    assert refused(lab, guest) is None  # stopped: it cannot be the one that answers here
    for status in ({"status": "paused"}, {}, 500, "stopped"):
        lab.paths[STATUS[guest]] = status
        assert refused(lab, guest) == "console_guest", status


def test_guard_ipv6(make_lab):
    lab = make_lab(sources=("2001:db8:7::/48",))
    lab.paths = {INTERFACES[VM]: agent("10.20.0.50", "fe80::1", "2001:db8:7:1::2")}
    assert refused(lab) == "console_guest"
    lab.paths = {INTERFACES[VM]: agent("10.20.0.50", "2001:db8:8::2")}
    assert refused(lab) is None


def test_guard_5_the_nodes_backend(lab):
    for options, word in (({"nftables": 1, "digest": "x"}, "backend_unverified"), (500, "backend_unverified"), ({"digest": "x"}, None)):
        lab.paths = {"/nodes/node1/firewall/options": options}
        assert refused(lab) == word
        lab.paths[STATUS[VM]] = {"status": "stopped"}
        assert refused(lab) == word


def test_the_guard_reads_afresh_on_every_write(lab):
    """What the page showed ten seconds ago does not count."""
    d = lab.digests()
    body = {"digest": d["options"], "set": {"dhcp": True}}
    assert lab.c.get(lab.url("")).json()["data"]["writable"] is True
    lab.paths = {INTERFACES[VM]: agent("10.20.0.50")}
    r = lab.c.put(lab.url("/options"), json=body)
    assert r.json()["check"] == "console_guest" and lab.sent() == []
    attempt, result = lab.audit()
    assert (attempt["params"]["guard"], result["result"]["guard"]) == ("passes", "console_guest") and "Overvisor runs on this guest" in result["result"]["error"]


def test_the_own_addresses_are_the_ones_of_a_route(monkeypatch):
    assert fwwrite.own_addresses(("https://127.0.0.1:8006",)) == {ipaddress.ip_address("127.0.0.1")}
    for other in ("https://node1:8006", "nonsense", "https://127.0.0.1:x"):  # one that is no address: not known, never left out
        assert fwwrite.own_addresses(("https://127.0.0.1:8006", other)) is None
    assert fwwrite.own_addresses(()) == set()


# ---- before Proxmox: who, the lock, the audit ----

@pytest.mark.parametrize("role, status", [(None, 401), ("viewer", 403)])
def test_who_may_write(make_lab, role, status):
    lab = make_lab(role=role)
    for op, method, tail, body, _ in every_shape("a" * 40):
        assert lab.do(method, tail, body).status_code == lab.do("POST", "/check", check_body(op, tail, body)).status_code == status
    assert lab.do("GET", "/choices").status_code == (401 if role is None else 200)
    assert lab.sent() == [] and lab.audit() == []


def test_the_gate(lab):
    for op, method, tail, body, _ in every_shape("a" * 40) + [("", "POST", "/check", {"op": "options"}, None)]:
        assert lab.c.request(method, lab.url(tail), json=body, headers={"X-Overvisor-Intent": ""}).status_code == 403
        assert lab.c.request(method, lab.url(tail), json=body, headers={"Origin": "https://evil.example"}).status_code == 403
    assert lab.sent() == [] and lab.audit() == []


def test_a_cluster_without_ops_token(make_lab):
    lab = make_lab(writes=False)
    for op, method, tail, body, _ in every_shape("a" * 40):
        for r in (lab.do(method, tail, body), lab.do("POST", "/check", check_body(op, tail, body))):
            assert (r.status_code, r.json()["error"]) == (503, "writes_not_configured")
    got = lab.fire()
    assert got["writable"] is False and got["write_blocked"]["check"] == "writes_not_configured"


def test_check_has_its_own_budget(lab):
    body = {"op": "options", "digest": lab.digests()["options"], "set": {"dhcp": True}}
    codes = [lab.c.post(lab.url("/check"), json=body).status_code for _ in range(121)]
    assert codes == [200] * 120 + [429] and lab.c.put(lab.url("/options"), json={k: v for k, v in body.items() if k != "op"}).status_code == 200


@pytest.mark.parametrize("bad", [{}, {"op": "nothing"}, {"op": ["options"]}, {"op": None}])
def test_check_needs_an_op(lab, bad):
    assert list(lab.do("POST", "/check", bad).json()["errors"]) == ["op"]
    assert lab.do("POST", "/check", {"op": "rule_delete", "digest": "a"}).status_code == 400  # and its position


@pytest.mark.parametrize("guest", [VM, CT])
def test_a_locked_guest(lab, guest):
    lab.fw.locks[250] = "backup"
    if guest == VM:
        lab.paths = {"/nodes/node1/qemu/251/config": {"name": "web1", "lock": "backup", "net0": "virtio=x,firewall=1"}}
    r = lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}, guest)
    assert (r.status_code, r.json()["error"]) == (409, "locked") and lab.sent() == []


@pytest.mark.parametrize("i", ALL)
def test_the_audit_comes_first(lab, i):
    op, method, tail, body, _ = every(lab)[i]
    seen = []
    lab.up.hook = lambda q: seen.append((q.method, [e["phase"] for e in lab.audit()]))
    assert lab.do(method, tail, body).status_code == 200
    assert [p for m, p in seen if m != "GET"] == [["attempt"]]
    attempt, result = lab.audit()
    assert result["result"] == {"status": 200, "guard": "passes", "basis": "addresses"} and attempt["target"]["vmid"] == 251 and attempt["params"]["guard"] == "passes"
    assert attempt["method"] == method and attempt["route"].endswith(tail.replace("zspare", "{name}").replace("spare", "{name}").replace("members", "{name}").replace("/0", "/{pos}").replace("/1", "/{pos}"))


@pytest.mark.parametrize("i", ALL)
def test_no_audit_no_write(lab, i):
    _, method, tail, body, _ = every(lab)[i]
    os.chmod(lab.audit_dir, 0o500)
    try:
        r = lab.do(method, tail, body)
    finally:
        os.chmod(lab.audit_dir, 0o700)
    assert (r.status_code, r.json()["error"]) == (500, "audit_failed") and lab.sent() == []


# ---- reads that fail: refused, never guessed ----

@pytest.mark.parametrize("path", ["/cluster/resources", "/cluster/firewall/options", "/cluster/firewall/groups", "/cluster/firewall/groups/webservers", "/cluster/firewall/macros", "/nodes/node1/qemu/251/config",
                                  *(f"/nodes/node1/qemu/251/firewall/{x}" for x in ("options", "rules", "aliases", "ipset", "ipset/ipfilter-net0", "ipset/members", "refs"))])
@pytest.mark.parametrize("how", [500, 403, "garbage", httpx.ReadTimeout("x")])
def test_a_read_that_is_needed_and_fails(lab, path, how):
    d = lab.digests()
    lab.paths = {path: how}
    r = lab.do("PUT", "/rules/1", {"digest": d["rules"], "rule": {"type": "in", "action": "ACCEPT", "enable": True, "macro": "SSH"}})
    assert r.status_code in (500, 502, 503) and lab.sent() == [], r.text
    assert [x["phase"] for x in lab.audit()] == ["attempt", "result"]


def test_a_write_that_is_saved_but_cannot_be_read_back(lab):
    d = lab.digests()

    def hook(q):
        if q.method != "GET":
            lab.paths = {"/nodes/node1/qemu/251/firewall/rules": 500, "/cluster/firewall/options": 500}
    lab.up.hook = hook
    r = lab.do("PUT", "/options", {"digest": d["options"], "set": {"dhcp": True}})
    assert (r.status_code, r.json()) == (200, {"ok": True, "firewall": None}) and lab.audit()[-1]["result"] == {"status": 200, "guard": "passes", "basis": "addresses"}


def test_a_write_without_an_answer_is_not_repeated(lab):
    d = lab.digests()

    def hook(q):
        if q.method != "GET":
            raise httpx.ReadTimeout("x", request=q)
    lab.up.hook = hook
    r = lab.do("PUT", "/options", {"digest": d["options"], "set": {"dhcp": True}})
    assert r.status_code == 504 and len(lab.up.writes) == 1


# ---- caches, order ----

def test_the_pages_read_afresh_after_a_write(lab):
    d = lab.digests()
    routes = ("/api/v1/firewall", "/api/v1/firewall/guests", lab.url(""))
    before = [lab.c.get(p).json()["data"] for p in routes]
    assert lab.c.request("DELETE", lab.url("/rules/0"), json={"digest": d["rules"]}).status_code == 200  # the clock stands still
    after = [lab.c.get(p).json()["data"] for p in routes]
    assert all(a != b for a, b in zip(after, before))
    group = next(g for g in after[0]["groups"] if g["group"] == "webservers")
    assert [u["vmid"] for u in group["used_by"]] == [252]


def test_writes_of_one_guest_wait_for_each_other(lab):
    d = lab.digests()
    busy, most = [], []

    async def slow(q):
        if q.method != "GET":
            busy.append(1)
            most.append(len(busy))
            await asyncio.sleep(.05)
            busy.pop()
        return lab.up.handler(q)
    lab.up.router.routes.clear()
    lab.up.router.route(host__regex=r"^10\.20\.0\.2[1-5]$", port=8006).mock(side_effect=slow)
    app = lab.c.app

    async def both():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(APP_IP, 5)), base_url="http://overvisor-api:8000", headers=dict(lab.c.headers)) as c:
            return await asyncio.gather(*(c.post(lab.url("/rules"), json={"digest": d["rules"], "rule": {**RULE, "dport": str(p)}}) for p in (1, 2, 3)))
    got = lab.c.portal.call(both)
    assert sorted(r.status_code for r in got) == [200, 409, 409] and most == [1]  # the second one sees the first one's rule


# ---- choices ----

def test_choices(lab):
    r = lab.do("GET", "/choices")
    d = r.json()["data"]
    assert set(d) == {"macros", "refs", "errors"} and d["errors"] == []
    assert d["macros"][0] == {"macro": "HTTPS", "descr": "Hypertext Transfer Protocol (WWW) over SSL"}
    assert {x["ref"] for x in d["refs"]} == {"dc/monitoring", "dc/office", "guest/balancer", "guest/spare", "+dc/management", "+dc/printers", "+guest/ipfilter-net0", "+guest/members", "+guest/zspare", "+sdn/vnet1-all"}
    assert lab.sent() == []  # the read token
    for ref in [x["ref"] for x in d["refs"]]:  # each of them is accepted
        assert lab.do("POST", "/check", {"op": "rule_add", "digest": lab.digests()["rules"], "rule": {**RULE, "source": ref}}).status_code == 200
    lab.do("GET", "/choices")
    calls = len(lab.up.calls)
    assert lab.do("GET", "/choices").json()["data"] == d and not any("refs" in str(q.url) for q in lab.up.calls[calls:])  # kept 60 s


def test_choices_that_cannot_be_read(lab):
    lab.paths = {"/cluster/firewall/macros": 403}
    d = lab.do("GET", "/choices").json()["data"]
    assert d["macros"] is None and d["refs"] and [e["scope"] for e in d["errors"]] == ["cluster.macros"]
    assert lab.do("GET", "/choices", guest="node1/999").status_code == 404


# ---- random valid bodies ----

def random_body(rnd, op, d):
    comment = rnd.choice([{}, {"comment": "Text, with ' and \" and é"}, {"comment": None}])
    refs = ["dc/office", "guest/spare", "+dc/management", "+guest/ipfilter-net0"]

    def rule():
        r = {"type": rnd.choice(["in", "out"]), "action": rnd.choice(["ACCEPT", "DROP", "REJECT"]), "enable": rnd.random() < .7, **comment}
        if rnd.random() < .2:
            return {"type": "group", "action": "webservers", "enable": True, **comment, **rnd.choice([{}, {"iface": "net0"}])}
        proto = rnd.choice(fwwrite.PROTOCOLS)
        r |= rnd.choice([{"macro": "SSH"}, {"proto": proto, **({"dport": rnd.choice(["443", "1:65535", "80,443,8000:8010"]), "sport": "1024:65535"} if proto in fwwrite.WITH_PORTS else {})}, {}])
        v6 = r.get("proto") == "ipv6-icmp"
        plain = ["2001:db8::1", "2001:db8::/32", "2001:db8::1-2001:db8::9"] if v6 else ["10.20.0.1", "10.20.0.0/24,10.20.1.1", "10.20.0.1-10.20.0.9"]
        return r | {k: rnd.choice(plain + ([] if v6 else refs)) for k in ("source", "dest") if rnd.random() < .4} | rnd.choice([{}, {"iface": "net0"}, {"log": rnd.choice(fwwrite.LOG_LEVELS)}])
    if op == "options":
        names = rnd.sample(["enable", "policy_in", "policy_out", "dhcp", "macfilter", "ndp", "radv"], rnd.randint(1, 7))
        cut = rnd.randint(0, len(names))
        return "PUT", "/options", {"digest": d["options"], "confirm": "web1", "unset": names[cut:], "set": {n: rnd.choice(["ACCEPT", "DROP", "REJECT"]) if n.startswith("policy") else rnd.random() < .5 for n in names[:cut]}}
    if op == "rule_add":
        return "POST", "/rules", {"digest": d["rules"], "rule": rule(), "confirm": "web1"}
    return "PUT", f"/rules/{rnd.randint(0, 1)}", {"digest": d["rules"], "rule": rule(), "confirm": "web1"}


@pytest.mark.parametrize("seed", range(4))
def test_random_valid_bodies_send_only_what_the_table_names(lab, seed):
    """`sent` checks every call against the reference and for parameters that are never sent."""
    rnd = random.Random(seed)
    for n in range(40):
        method, tail, body = random_body(rnd, rnd.choice(["options", "rule_add", "rule_edit"]), lab.digests())
        r = lab.do(method, tail, body)
        if r.status_code == 400:  # by chance the rule that is rule 0 already: refused, nothing sent, and one more word makes it another
            assert r.json()["errors"] == {"rule": "the same rule is rule 0 already"} and method == "POST" and len(lab.sent()) == n
            r = lab.do(method, tail, {**body, "rule": {**body["rule"], "comment": "Another"}})
        assert r.status_code == 200, (body, r.text)
        assert len(lab.sent()) == n + 1
    assert all(unquote(p) in ("options", "rules", "rules/0", "rules/1") for _, p, _ in lab.sent())
