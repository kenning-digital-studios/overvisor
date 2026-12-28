# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 2: app/fwguard.py, pure: check 6 of the lockout guard with its five cases, the addresses a guest reports, and the
inbound verdict that decides whether a name must be typed; and the key `firewall_guard` of clusters.json."""
import ast
import ipaddress
import json
import random
from pathlib import Path

import pytest

from app import fwguard, fwstate
from app.clusters import ConfigError, parse_registry
from tests.test_fw01_state import IPT, NFT, OFF, ON, guest, node, ok, r

OWN = {ipaddress.ip_address("172.31.255.4")}


def nets(*texts):
    return tuple(fwguard.network(t) for t in texts)


def agent(*addresses, name="eth0"):
    """What the guest agent answers."""
    return {"result": [{"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1", "ip-address-type": "ipv4", "prefix": 8}]},
                       {"name": name, "hardware-address": "bc:24:11:00:00:01", "ip-addresses": [
                           {"ip-address": a, "ip-address-type": "ipv6" if ":" in a else "ipv4", "prefix": 24} for a in addresses]}]}


def verdict(*addresses, sources=("10.20.0.50",), own=OWN, status="running", backend="iptables", unread=None):
    found = None if unread else [str(a) for a in addresses]
    got = fwguard.check6(nets(*sources), own, status, found, unread, backend)
    assert got is None or (set(got) == {"check", "reason", "fix"} and all(isinstance(v, str) and v for v in got.values()))
    return got and got["check"]


# ---- an address or network, as text ----

@pytest.mark.parametrize("text, want", [("10.20.0.50", "10.20.0.50/32"), ("10.20.0.0/24", "10.20.0.0/24"), ("2001:DB8::1", "2001:db8::1/128"),
                                        ("2001:db8::/32", "2001:db8::/32"), ("10.20.0.50/32", "10.20.0.50/32"), ("0.0.0.0/0", "0.0.0.0/0")])
def test_a_network(text, want):
    assert str(fwguard.network(text)) == want


@pytest.mark.parametrize("bad", ["", "10.20.0", "10.20.0.300", "10.20.0.5/24", "10.20.0.0/33", "10.20.0.0/255.255.255.0", "010.20.0.1", "fe80::1%eth0", " 10.20.0.1",
                                 "10.20.0.1\n", "::ffff:10.20.0.50", "node1", "10.20.0.1-10.20.0.9", "10.20.0.0/", "10.20.0.0/-1", "٣.1.1.1", None, 7, ["10.20.0.1"]])
def test_no_network(bad):
    with pytest.raises(ValueError):
        fwguard.network(bad)


def test_the_text_that_is_sent():
    assert [fwguard.plain(fwguard.network(t)) for t in ("10.20.0.5/32", "2001:DB8:0::5", "10.20.0.0/24")] == ["10.20.0.5", "2001:db8::5", "10.20.0.0/24"]


# ---- the addresses a guest reports ----

def test_the_addresses_of_a_vm():
    assert fwguard.addresses(agent("10.20.0.68", "2001:db8::68", "fe80::1%5")) == (["10.20.0.68", "2001:db8::68", "fe80::1"], None)


def test_the_addresses_of_a_container():
    rows = [{"name": "lo", "hwaddr": "00:00:00:00:00:00", "inet": "127.0.0.1/8", "inet6": "::1/128", "ip-addresses": [{"ip-address": "127.0.0.1", "prefix": 8}]},
            {"name": "eth0", "hwaddr": "bc:24:11:00:00:01", "inet": "10.20.0.70/24", "inet6": "2001:db8::70/64",
             "ip-addresses": [{"ip-address": "10.20.0.70", "ip-address-type": "inet", "prefix": 24}, {"ip-address": "10.20.0.71", "ip-address-type": "inet", "prefix": 24}]}]
    assert fwguard.addresses(rows) == (["10.20.0.70", "10.20.0.71", "2001:db8::70"], None)


def test_an_address_on_the_loopback_interface_counts():
    """A service address often sits on `lo`. app/ips.py drops that interface; the guard may not."""
    assert fwguard.addresses({"result": [{"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1"}, {"ip-address": "10.20.0.50"}]}]})[0] == ["10.20.0.50"]


def test_an_ipv4_address_written_as_ipv6_is_the_ipv4_address():
    assert fwguard.addresses(agent("::ffff:10.20.0.50"))[0] == ["10.20.0.50"]


def test_a_thousand_addresses_are_all_looked_at():
    many = [f"10.21.{i // 250}.{i % 250 + 1}" for i in range(1000)]
    found, why = fwguard.addresses(agent(*many, "10.20.0.50"))
    assert why is None and len(found) == 1001 and fwguard.check6(nets("10.20.0.50"), OWN, "running", found, None, "iptables")["check"] == "console_guest"


@pytest.mark.parametrize("bad", [None, "", "10.20.0.68", 7, {}, {"result": None}, {"result": {"error": "x"}}, {"result": ["eth0"]}, {"result": [{"name": "eth0", "ip-addresses": "10.20.0.68"}]},
                                 {"result": [{"name": "eth0", "ip-addresses": [{"ip-address": "nonsense"}]}]}, {"result": [{"name": "eth0", "ip-addresses": [{"ip-address": 10}]}]},
                                 {"result": [{"name": "eth0", "ip-addresses": [{}]}]}, {"result": [{"name": "eth0", "ip-addresses": ["10.20.0.68"]}]}, [{"name": "eth0", "inet": 5}],
                                 [{"name": "eth0", "inet": "10.20.0.300/24"}], agent("10.20.0.68", "999.1.1.1"), agent(*["10.21.0.1"] * 5000)])
def test_an_answer_that_makes_no_sense_is_not_an_answer(bad):
    """One address that cannot be read may be the one that matters."""
    found, why = fwguard.addresses(bad)
    assert found is None and why


@pytest.mark.parametrize("empty", [{"result": []}, [], agent(), agent("127.0.0.1", "::1"), agent("fe80::1"), agent("169.254.3.4"), {"result": [{"name": "eth0"}]}])
def test_a_running_guest_without_an_address_was_not_read(empty):
    """Agent up, network not yet: that says nothing about which guest it is."""
    found, why = fwguard.addresses(empty)
    assert found is None and why


# ---- check 6 ----

def test_case_1_no_console_sources():
    for status, backend in (("stopped", "iptables"), ("running", "iptables"), ("running", "nftables")):
        assert verdict("10.20.0.68", sources=(), status=status, backend=backend) == "guard_not_set"


def test_case_2_a_stopped_guest_cannot_be_this_overvisor():
    assert verdict(status="stopped", unread="VM not running") is None
    assert verdict("10.20.0.50", status="stopped") is None


@pytest.mark.parametrize("status", ["running", "paused", "suspended", "prelaunch", "", None, "STOPPED"])
def test_case_2_every_other_status_counts_as_running(status):
    assert verdict("10.20.0.50", status=status) == "console_guest" and verdict(status=status, unread="timeout") == "console_guest_unknown"


@pytest.mark.parametrize("sources, addresses", [
    (["10.20.0.50"], ["10.20.0.50"]), (["10.20.0.0/24"], ["10.20.0.68"]), (["10.20.9.1", "10.20.0.50"], ["10.21.0.1", "2001:db8::1", "10.20.0.50"]),
    (["2001:db8::50"], ["10.20.0.68", "2001:db8:0:0::50"]), (["2001:db8::/64"], ["2001:db8::1:2:3:4"]), (["0.0.0.0/0"], ["192.0.2.1"])])
def test_case_3_a_guest_with_an_address_of_overvisor(sources, addresses):
    assert verdict(*addresses, sources=sources) == "console_guest"


def test_case_3_the_address_of_the_apis_own_connection():
    assert verdict("10.20.0.68", "172.31.255.4") == "console_guest"
    assert verdict("2001:db8::9", own={ipaddress.ip_address("2001:db8::9")}) == "console_guest"


def test_case_4_a_running_guest_whose_addresses_are_not_known():
    for why in ("not configured", "not running", "timeout", "not permitted", "agent error", "unreachable"):
        assert verdict(unread=why) == "console_guest_unknown"
    got = fwguard.check6(nets("10.20.0.50"), OWN, "running", None, "not configured", "iptables")
    assert "not configured" in got["reason"] and "Proxmox" in got["fix"]


def test_case_4_when_the_apis_own_address_is_not_known():
    assert verdict("10.20.0.68", own=set()) == "console_guest_unknown"
    assert verdict("10.20.0.50", own=set()) == "console_guest"  # certain all the same


@pytest.mark.parametrize("backend", ["nftables", None, "", "other"])
@pytest.mark.parametrize("status", ["running", "stopped"])
def test_case_5_a_backend_nobody_verified(backend, status):
    assert verdict("10.20.0.68", backend=backend, status=status) == "backend_unverified"
    assert verdict("10.20.0.50", backend=backend, status="running") == "console_guest"  # the more serious reason is named


def test_an_ordinary_guest_passes():
    assert verdict("10.20.0.68") is None and verdict("10.20.0.68", "10.21.0.3", "2001:db8::68", "fe80::1", sources=["10.20.0.50", "2001:db8::50"]) is None


def test_only_a_guest_that_is_certain_to_be_another_one_passes():
    """Random inputs against check 6 of the guard, said a second time and differently."""
    rnd = random.Random(6)
    pool = ["10.20.0.50", "10.20.0.68", "10.20.9.9", "2001:db8::50", "2001:db8::68", "172.31.255.4"]
    for _ in range(3000):
        sources = rnd.sample(["10.20.0.50", "10.20.9.0/24", "2001:db8::50"], rnd.randint(0, 3))
        mine = rnd.choice([OWN, set()])
        status, backend = rnd.choice(["running", "stopped", "paused", None]), rnd.choice(["iptables", "iptables", "nftables", None])
        addresses = rnd.sample(pool, rnd.randint(1, 4)) if rnd.random() < .8 else None
        got = fwguard.check6(nets(*sources), mine, status, addresses, None if addresses else "timeout", backend)
        console = {a for a in pool if (a == "10.20.9.9" and "10.20.9.0/24" in sources) or a in sources or (a == "172.31.255.4" and mine)}
        safe = bool(sources) and backend == "iptables" and (status == "stopped" or (addresses is not None and bool(mine) and not console & set(addresses)))
        assert (got is None) is safe


# ---- the inbound verdict ----

def inbound(options, rules, groups=None, cluster_on=True, at=IPT, nics=ON):
    groups = groups or {}
    return fwguard.inbound_after({**options, "digest": "x"}, [{**x, "pos": i} for i, x in enumerate(rules)], set(groups), groups, cluster_on, at, nics)


WEB = {"web": [r(proto="tcp", dport="443")]}
@pytest.mark.parametrize("options, rules, groups, closed, accept", [
    ({"enable": 1}, [], {}, True, []),
    ({"enable": 1}, [r()], {}, False, [0]),
    ({"enable": 1, "policy_in": "REJECT"}, [r(action="DROP"), r(), r(macro="SSH")], {}, True, []),   # nothing gets past rule 0
    ({"enable": 1, "policy_in": "REJECT"}, [r(action="DROP", proto="udp"), r(), r(macro="SSH")], {}, False, [1, 2]),
    ({"enable": 1, "policy_in": "ACCEPT"}, [], {}, False, []),
    ({"enable": 0}, [], {}, False, []),
    ({}, [], {}, False, []),                                                          # off is the default
    ({"enable": 1}, [r(enable=0)], {}, True, []),
    ({"enable": 1}, [{**r(), "errors": {"source": "no such alias"}}], {}, True, []),
    ({"enable": 1}, [r("out")], {}, True, []),
    ({"enable": 1}, [r("group", "web")], WEB, False, [0]),
    ({"enable": 1}, [r("group", "web", enable=0)], WEB, True, []),
    ({"enable": 1}, [r("group", "gone")], WEB, True, []),
    ({"enable": 1}, [r("group", "web")], {"web": [r(enable=0), r("out"), r(action="DROP"), {**r(), "errors": {"dport": "x"}}]}, True, []),
    ({"enable": 1}, [r("group", "web")], {"web": []}, True, []),
    ({"enable": 1}, [{k: v for k, v in r().items() if k != "enable"}], {}, True, []),  # nobody can say that it is on
    ({"enable": "perhaps"}, [], {}, True, []),                                        # nor that the firewall is off
    ({"enable": 1, "policy_in": []}, [], {}, True, []),
])
def test_when_a_name_must_be_typed(options, rules, groups, closed, accept):
    facts, needs = inbound(options, rules, groups)
    assert (needs, facts["accept_rules"]) == (closed, accept) and set(facts) == {"policy_in", "accept_rules", "closed_by", "filters_now", "why", "unfiltered_nics"}


@pytest.mark.parametrize("cluster_on, at, nics, enable, why", [
    (True, IPT, ON, 1, []), (False, IPT, ON, 1, ["cluster_off"]), (True, IPT, OFF, 1, ["nic_off"]), (True, IPT, ON, 0, ["guest_off"]),
    (True, {**IPT, "service": False}, ON, 1, ["service_down"]), (False, IPT, OFF, 0, ["cluster_off", "guest_off", "nic_off"]), (True, {**IPT, "service": None}, ON, 1, ["unknown"])])
def test_whether_it_filters_afterwards(cluster_on, at, nics, enable, why):
    facts, needs = inbound({"enable": enable}, [], cluster_on=cluster_on, at=at, nics=nics)
    assert (facts["filters_now"], facts["why"]) == (not why, why) and needs is bool(enable)  # also while nothing filters yet


def test_the_inbound_verdict_agrees_with_phase_1_on_random_guests():
    rnd = random.Random(2)
    for _ in range(2000):
        groups = {g: [r(rnd.choice(["in", "out"]), rnd.choice(["ACCEPT", "DROP"]), rnd.choice([0, 1])) for _ in range(rnd.randint(0, 2))] for g in ("web", "db")}
        rules = [r("group", rnd.choice(["web", "db", "gone"]), rnd.choice([0, 1])) if rnd.random() < .4 else
                 r(rnd.choice(["in", "out"]), rnd.choice(["ACCEPT", "DROP", "REJECT"]), rnd.choice([0, 1]), **rnd.choice([{}, {"errors": {"source": "x"}}])) for _ in range(rnd.randint(0, 4))]
        options = {k: v for k, v in (("enable", rnd.choice([0, 1])), ("policy_in", rnd.choice(["ACCEPT", "DROP"]))) if rnd.random() < .8}
        on, at, flag = rnd.random() < .8, rnd.choice([IPT, NFT, {**IPT, "service": False}]), rnd.random() < .8
        facts, _ = inbound(options, rules, groups, on, at, ON if flag else OFF)
        g = guest(rules=[{**x, "pos": i} for i, x in enumerate(rules)], nets={"net0": f"virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall={int(flag)}"}) | {"options": ok({**options, "digest": "x"})}
        n = node(options={"nftables": int(at["backend"] == "nftables")}, pve="running" if at["service"] else "dead")
        c = {"options": ok({"enable": int(on), "digest": "c"}), "groups": ok([{"group": x} for x in groups]), "rules": ok([]), "group_rules": [], "ipset_entries": [], "vnet_rules": []}
        d = fwstate.guest_detail(c, n, g)
        # a node with nftables that cannot apply its files: the page says "unknown", but "off" for a guest whose own firewall is off. The guard refuses
        # every guest there before this verdict is asked for
        faulty = at["backend"] == "nftables" and any(x.get("errors") or x["action"] == "gone" for x in rules)
        off = not options.get("enable")
        assert (faulty and not off) is ("state_detail" in d) and (d["state"] == ("off" if off else "unknown") if faulty else facts["filters_now"] is (d["state"] == "active"))
        assert facts["policy_in"] == d["options"]["values"]["policy_in"]
        live = [(x["pos"], x["type"], x["action"]) for x in d["rules"] if not {"rule_off", "rule_error", "group_missing"} & set(x["why"])]
        flat = [(p, a) for p, t, name in live for (kind, a) in ([(t, name)] if t != "group" else [(y["type"], y["action"]) for y in groups[name] if y["enable"]]) if kind == "in"]
        end = next((i for i, (_, a) in enumerate(flat) if a != "ACCEPT"), None)  # no rule here has a condition: the first DROP or REJECT ends it
        opens = {p for p, _ in flat[:end]}
        assert set(facts["accept_rules"]) == opens
        assert (facts["closed_by"] and facts["closed_by"]["pos"]) == (None if opens or end is None else flat[end][0])


def test_the_module_is_pure():
    tree = ast.parse(Path(fwguard.__file__).read_text())
    names = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | {n.module or "." for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert names <= {"__future__", "dataclasses", "ipaddress", "re", "typing", "."}


# ---- clusters.json ----

def entry(**kw):
    return json.dumps([{"id": "acme-lab", "endpoints": ["https://10.20.0.21:8006"], "ca": "/run/secrets/pve/ca.pem", "read_token_id": "overvisor@pve!console",
                        "read_token_file": "/run/secrets/pve/token", **kw}])


def test_the_key_of_clusters_json():
    g = parse_registry(entry(firewall_guard={"console_sources": ["10.20.0.50", "2001:db8::50"], "admin_sources": ["10.20.9.0/24"]}))[0].firewall_guard
    assert [str(n) for n in g.console_sources] == ["10.20.0.50/32", "2001:db8::50/128"] and [str(n) for n in g.admin_sources] == ["10.20.9.0/24"]
    assert parse_registry(entry())[0].firewall_guard is None
    only = parse_registry(entry(firewall_guard={"admin_sources": ["10.20.9.0/24"]}))[0].firewall_guard
    assert only.console_sources == () and "firewall_guard" not in parse_registry(entry(firewall_guard={"console_sources": ["10.20.0.50"]}))[0].public()


@pytest.mark.parametrize("bad", [None, [], {}, "10.20.0.50", True, {"console_sources": []}, {"console_sources": "10.20.0.50"}, {"console_sources": ["overvisor"]},
                                 {"console_sources": ["10.20.0.50"] * 17}, {"console_sources": [None]}, {"console_sources": None}, {"console_sources": ["10.20.0.5/24"]},
                                 {"console_sources": ["10.20.0.50"], "force": True}, *({"console_sources": ["10.20.0.50"], "console_guest": v} for v in (
                                     None, True, False, 0, 99, -104, 1_000_000_000, 104.0, "104", "", "Outside", "outside ", "inside", [104], ["outside"], {"vmid": 104})), {"admin_sources": ["::ffff:10.20.0.50"]}])
def test_anything_else_in_that_key_stops_the_start(bad):
    with pytest.raises(ConfigError, match="acme-lab: firewall_guard"):
        parse_registry(entry(firewall_guard=bad))
