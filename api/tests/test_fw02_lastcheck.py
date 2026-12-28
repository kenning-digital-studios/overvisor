# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 2, the check of the very last round. The tests of its first
two findings were strict xfails until they were repaired. The model of Proxmox's rule order below works on packets and shares nothing with app/fwguard.py."""
import asyncio
import gc
import itertools
import json
import random
import weakref
from urllib.parse import parse_qsl

import httpx
import pytest

from app import fwguard, fwstate
from app.cache import Cache
from app.pve import PveUnreachable
from tests.test_fw01_state import IPT
from tests.test_fw02_write import VM, check_body, every, lab, make_lab  # noqa: F401

ROUTES = range(14)

# ---- the model: which packets can come in? ----

ON_WORDS, OFF_WORDS = (1, "1", True, "on", "yes"), (0, "0", False, "off", "no")
V4 = {"10.20.0.5": 4, "10.20.0.9": 4, "0.0.0.1": 4, "200.0.0.1": 4}
V6 = {"2001:db8::5": 6, "::1:1": 6, "f000::1": 6}
ALL4, ALL6 = set(V4), set(V6)
# text of a source or destination → the addresses of the model in it; None: only the cluster knows (an alias, a set, nonsense)
WHERE = {"0.0.0.0/0": ALL4, "::/0": ALL6, "0.0.0.0/1,128.0.0.0/1": ALL4, "0.0.0.0-255.255.255.255": ALL4, "::/1,8000::/1": ALL6, "10.20.0.0/24": {"10.20.0.5", "10.20.0.9"},
         "10.20.0.5": {"10.20.0.5"}, "10.20.0.5-10.20.0.9": {"10.20.0.5", "10.20.0.9"}, "0.0.0.0/1": {"10.20.0.5", "10.20.0.9", "0.0.0.1"}, "2001:db8::/64": {"2001:db8::5"},
         "0.0.0.2-255.255.255.255": ALL4 - {"0.0.0.1"}, "dc/office": None, "+dc/management": None, "guest/spare": None, "+guest/members": None, "what is this": None}
KINDS = [("tcp", 22), ("tcp", 443), ("udp", 53), ("icmp", "echo-request"), ("icmp", "redirect"), ("gre", None)]  # icmp: also ICMPv6
MACROS = {"SSH": {("tcp", 22)}, "Ping": {("icmp", "echo-request")}, "HTTPS": {("tcp", 443)}, "Odd": None}
PACKETS = [(nic, src, dst, kind) for nic in ("net0", "net1", "net2") for group in (V4, V6) for src in group for dst in list(group)[:2] for kind in KINDS]
YES, NO, PERHAPS = 1, 0, None


def both(*parts):
    return NO if NO in parts else PERHAPS if PERHAPS in parts else YES


def takes(rule, p):
    """Does this rule take the packet? A rule that is off or faulty takes none."""
    nic, src, dst, (proto, detail) = p
    if rule.get("errors") or ("enable" in rule and rule["enable"] in OFF_WORDS):
        return NO
    parts = [YES if "enable" in rule and rule["enable"] in ON_WORDS else PERHAPS]
    way = rule.get("type")
    parts.append(NO if way in ("out", "forward") else YES if way in ("in", "group") else PERHAPS)
    if rule.get("iface"):
        parts.append(YES if rule["iface"] == nic else NO)
    for key, address in (("source", src), ("dest", dst)):
        if rule.get(key):
            known = WHERE[rule[key]]
            parts.append(PERHAPS if known is None else YES if address in known else NO)
    if rule.get("macro"):
        known = MACROS[rule["macro"]]
        parts.append(PERHAPS if known is None else YES if (proto, detail) in known else NO)
    if rule.get("proto"):
        want = {"ipv6-icmp": "icmp"}.get(rule["proto"], rule["proto"])
        parts.append(YES if want == proto and (proto != "icmp" or (rule["proto"] == "icmp") == (src in V4)) else NO)
    if rule.get("dport"):
        low, _, high = str(rule["dport"]).partition(":")
        parts.append(YES if isinstance(detail, int) and int(low) <= detail <= int(high or low) else NO)
    if rule.get("icmp-type"):
        parts.append(YES if rule["icmp-type"] == detail else NO)
    return both(*parts)


def gets_in(p, options, rules, groups):
    """May the packet reach the guest once the firewall works everywhere? What cannot be told is read as it lets most in."""
    enable = options.get("enable", 0)
    if enable not in ON_WORDS:
        return True
    for top in rules:
        if top.get("type") == "group":
            if top.get("action") not in groups:
                continue  # an empty chain
            chain = [(both(takes(top, p), takes(x, p)), x) for x in groups[top["action"]]]
        else:
            chain = [(takes(top, p), top)]
        for match, rule in chain:
            action = rule.get("action")
            if match is NO:
                continue
            if action not in ("DROP", "REJECT"):
                return True  # an ACCEPT, or a word that is none
            if match is YES:
                return False
    return options.get("policy_in", "DROP") not in ("DROP", "REJECT")


def open_for(options, rules, groups, nics):
    """The first packet that may get in. NICs that could not be read: any."""
    keys = None if nics is None else {n["key"] for n in nics}
    return next((p for p in PACKETS if (keys is None or p[0] in keys) and gets_in(p, options, rules, groups)), None)


def nic(key, on=True):
    return {"key": key, "bridge": "vmbr0", "firewall": on}


def some_rule(rnd, inner=False):
    r = {"type": rnd.choice(["in"] * 8 + ["out", "forward"]), "action": rnd.choice(["ACCEPT", "DROP", "DROP", "REJECT"]), "enable": rnd.choice([1] * 8 + ["1", 0, "0"])}
    if rnd.random() < .06:
        r.update(rnd.choice([{"enable": "perhaps"}, {"enable": None}, {"type": None}, {"type": "inwards"}, {"action": "accept"}, {"action": None}, {"action": "PASS"}]))
    if rnd.random() < .02:
        r.pop("enable")
    for _ in range(rnd.choice([0, 0, 1, 1, 2])):
        r.update(rnd.choice([{"source": rnd.choice(list(WHERE))}, {"dest": rnd.choice(list(WHERE))}, {"macro": rnd.choice(list(MACROS))}, {"proto": rnd.choice(["tcp", "udp", "icmp", "ipv6-icmp"])},
                             {"proto": "tcp", "dport": rnd.choice(["22", "443", "1:65535"])}, {"proto": "icmp", "icmp-type": "echo-request"}, {"errors": {"source": "x"}}, {"errors": {}},
                             {"source": ""}, {"comment": "Web"}, {"log": "info"}, *([] if inner else [{"iface": rnd.choice(["net0", "net1", "net7"])}] * 3)]))
    return r


def some_guest(rnd):
    groups = {g: [some_rule(rnd, True) for _ in range(rnd.randint(0, 3))] for g in ("web", "empty") if g == "web" or rnd.random() < .5}
    rules = [{"type": "group", "action": rnd.choice(["web", "web", "empty", "gone"]), "enable": rnd.choice([1, 1, 1, 0, "perhaps"]), **rnd.choice([{}, {}, {"iface": "net0"}, {"iface": "net1"}])}
             if rnd.random() < .25 else some_rule(rnd) for _ in range(rnd.randint(0, 4))]
    options = {**rnd.choice([{"enable": 1}] * 8 + [{"enable": 0}, {}, {"enable": "perhaps"}, {"enable": "1"}]), **rnd.choice([{}, {"policy_in": "DROP"}, {"policy_in": "DROP"}, {"policy_in": "REJECT"}, {"policy_in": "ACCEPT"}, {"policy_in": "drop"}, {"policy_in": None}])}
    nics = rnd.choice([[nic("net0")], [nic("net0")], [nic("net0"), nic("net1")], [nic("net0", False)], [nic("net0"), nic("net1", False)], [nic(f"net{i}", rnd.random() < .5) for i in range(3)], [], None])
    return options, rules, groups, nics


def was(options, rules, groups, nics, cluster_on=True, node=IPT):
    return fwguard.was_closed(options, rules, set(groups), groups, cluster_on, node, nics)


def closes(options, rules, groups, nics):
    return fwguard.inbound_after(options, rules, set(groups), groups, True, IPT, nics)[1]


@pytest.mark.parametrize("seed", range(4))
def test_no_packet_gets_into_a_guest_that_was_closed(seed):
    rnd, said, silent = random.Random(seed), 0, 0
    for _ in range(12_000):
        g = some_guest(rnd)
        p = open_for(*g)
        for on, node in ((True, IPT), (False, IPT), (None, {"host_enabled": None, "backend": None, "service": None})):
            closed = was(*g, on, node)
            assert not (closed and p), (g, p)
        said += closed
        silent += closed is False and p is None
    assert said > 1500 and silent > 50  # `silent`: it is closed and that is not said, so the name is asked for: the safe side


ACCEPT, DROP = {"type": "in", "action": "ACCEPT", "enable": 1}, {"type": "in", "action": "DROP", "enable": 1}
ONE, TWO = [nic("net0")], [nic("net0"), nic("net1")]
SHUT = {"enable": 1, "policy_in": "DROP"}


@pytest.mark.parametrize("options, rules, groups, nics", [
    (SHUT, [{**DROP, "source": "0.0.0.0/0"}, {**DROP, "source": "10.20.0.0/24"}, ACCEPT], {}, ONE),  # IPv6 comes in
    (SHUT, [{**DROP, "dest": "::/0"}, ACCEPT], {}, ONE),
    (SHUT, [{**DROP, "iface": "net0"}, ACCEPT], {}, TWO), (SHUT, [{**DROP, "iface": "net0"}, {**ACCEPT, "iface": "net1"}], {}, TWO),
    (SHUT, [{**DROP, "iface": "net7"}, ACCEPT], {}, ONE),  # the DROP is for a NIC that is not there
    (SHUT, [{"type": "group", "action": "web", "enable": 1, "iface": "net1"}, ACCEPT], {"web": [DROP]}, TWO),
    (SHUT, [{"type": "group", "action": "web", "enable": 1}], {"web": [{**DROP, "enable": 0}, ACCEPT]}, ONE),
    (SHUT, [{**DROP, "errors": {"x": "y"}}, ACCEPT], {}, ONE), (SHUT, [{**DROP, "enable": 0}, ACCEPT], {}, ONE), (SHUT, [{**DROP, "type": "out"}, ACCEPT], {}, ONE),
    (SHUT, [{**ACCEPT, "macro": "SSH"}], {}, ONE), (SHUT, [{**DROP, "macro": "SSH"}, ACCEPT], {}, ONE), (SHUT, [{**DROP, "proto": "tcp", "dport": "1:65535"}, ACCEPT], {}, ONE),
    (SHUT, [{**ACCEPT, "source": "+guest/members"}], {}, ONE), (SHUT, [{**ACCEPT, "source": "what is this"}], {}, ONE), (SHUT, [{**ACCEPT, "enable": "perhaps"}], {}, ONE),
    (SHUT, [{**DROP, "enable": None}, ACCEPT], {}, ONE), ({**SHUT, "policy_in": "ACCEPT"}, [{**DROP, "source": "0.0.0.0/0"}], {}, ONE), ({"policy_in": "DROP"}, [], {}, ONE),
    ({**SHUT, "enable": 0}, [DROP], {}, ONE), ({**SHUT, "policy_in": "ACCEPT"}, [{**DROP, "iface": "net0"}], {}, TWO), (SHUT, [ACCEPT, DROP], {}, None), (SHUT, [{**DROP, "iface": "net0"}, ACCEPT], {}, None)])
def test_open_guests_that_look_closed(options, rules, groups, nics):
    assert open_for(options, rules, groups, nics) and not was(options, rules, groups, nics)


@pytest.mark.parametrize("policy", ["DROP", "REJECT"])
def test_closed_guests(policy):
    shut = {"enable": 1, "policy_in": policy}
    for rules in ([], [DROP, ACCEPT], [{**DROP, "iface": "net0"}, ACCEPT], [{**ACCEPT, "iface": "net7"}], [{**ACCEPT, "errors": {"x": "y"}}]):
        assert open_for(shut, rules, {}, ONE) is None and was(shut, rules, {}, ONE)


# ---- a change in two steps or more ----

def step(rnd, options, rules):
    at = rnd.randrange(len(rules)) if rules else None
    how = rnd.choice(["options", "add", "edit", "move", "delete", "delete"])
    if how == "options" or (at is None and how != "add"):
        return {**options, **rnd.choice([{"enable": 1}, {"enable": 0}, {"policy_in": "DROP"}, {"policy_in": "REJECT"}, {"policy_in": "ACCEPT"}])}, rules
    if how == "add":
        return options, [some_rule(rnd), *rules][:5]
    rest = [*rules[:at], *rules[at + 1:]]
    if how == "delete":
        return options, rest
    to = rnd.randint(0, len(rest)) if how == "move" else at
    return options, [*rest[:to], rules[at] if how == "move" else some_rule(rnd), *rest[to:]]


def test_no_way_of_small_steps_closes_an_open_guest_without_the_name():
    """The state after a step is the state before the next one. Never: open at the start, `closed` at the end, and not asked on the way."""
    rnd, ended = random.Random(77), {"asked": 0, "closed all the time": 0}
    for _ in range(8_000):
        options, rules, groups, nics = some_guest(rnd)
        started_open, asked = open_for(options, rules, groups, nics) is not None, False
        for _ in range(rnd.randint(2, 6)):
            after = step(rnd, options, rules)
            shut = closes(*after, groups, nics)
            asked |= shut and not was(options, rules, groups, nics)
            options, rules = after
            if shut and started_open:
                assert asked, (options, rules, groups, nics)
                ended["asked"] += 1
            elif shut and not asked:
                ended["closed all the time"] += 1
    assert min(ended.values()) > 500


def test_two_steps_on_the_routes(lab):  # noqa: F811
    """By hand: a DROP for IPv4 and then the policy; a rule for one NIC; the firewall off, emptied and on again."""
    def asks(method, tail, body, part="rules"):
        got = lab.do(method, tail, {"digest": lab.digests()[part], **body})
        assert got.status_code in (200, 409), got.text
        return got.status_code == 409 and got.json()["error"] == "confirm_needed"
    lab.digests()
    g = lab.state()
    g["options"], g["rules"][:] = {"enable": 1, "policy_in": "ACCEPT"}, []
    assert asks("POST", "/rules", {"rule": {**DROP, "enable": True, "source": "0.0.0.0/0"}})  # the first step asks already
    g["rules"][:] = [{**DROP, "source": "0.0.0.0/0"}]
    assert asks("PUT", "/options", {"set": {"policy_in": "DROP"}}, "options")
    g["options"], g["rules"][:] = {"enable": 1, "policy_in": "DROP"}, [dict(ACCEPT)]
    assert not asks("PUT", "/options", {"set": {"enable": False}}, "options") and not asks("DELETE", "/rules/0", {}) and asks("PUT", "/options", {"set": {"enable": True}}, "options")


def test_an_alias_that_makes_the_last_accept_rule_faulty(lab):  # noqa: F811
    """Proxmox marks a rule whose addresses are of two IP versions as faulty when it reads the file, and leaves it out. First step: the alias gets an
    IPv6 address. Second step: any change of the closed guest. The first step is refused now, so the guest stays open."""
    lab.digests()
    g = lab.state()
    g["options"], g["rules"][:] = {"enable": 1, "policy_in": "DROP"}, [{**ACCEPT, "source": "guest/spare", "dest": "10.20.0.68"}]
    got = []
    for method, tail, body, part in (("PUT", "/aliases/spare", {"cidr": "2001:db8::81"}, "aliases"), ("PUT", "/options", {"set": {"macfilter": True}}, "options")):
        got.append(lab.do(method, tail, {"digest": lab.digests()[part], **body}))
        if part == "aliases" and got[0].status_code == 200:  # what Proxmox's own reading does next
            g["rules"][0]["errors"] = {"dest": "detected mixed ipv4/ipv6 addresses in rule"}
    assert (got[0].status_code, got[0].json()["error"], got[0].json()["used_by"]) == (409, "in_use", [{"rule": 0}]) and g["rules"][0].get("errors") is None
    assert got[1].status_code == 200  # the guest is as open as before: no name


# ---- 14 routes: saved, not saved, not read again ----

BASE = "/nodes/node1/qemu/251/firewall"
PART = {"options": "options", "rule": "rules", "alias": "aliases", "ipset": "ipset", "entry": "ipset/members"}


def fails(lab, status, saves, reads=None, body=None):  # noqa: F811
    def hook(q):
        if q.method == "GET":
            return None
        form = dict(parse_qsl(q.content.decode(), keep_blank_values=True)) if q.method in ("POST", "PUT") else dict(q.url.params)
        if saves:
            assert lab.up.cluster.write(q.method, q.url.path.removeprefix("/api2/json"), form)[0] == 200
        lab.paths = {**lab.paths, **(reads or {})}
        return httpx.Response(status, **(body or {"json": {"data": None, "message": "disk full"}}))
    lab.up.hook = hook


ODD_READS = [500, 403, httpx.ReadTimeout("x"), httpx.ConnectError("x"), [], {}, "text", None, [None], [{"digest": None}], [{"digest": {}}], [{"digest": "f" * 40, "name": "../x"}], {"digest": []}]


@pytest.mark.parametrize("i", ROUTES)
def test_nothing_was_saved_is_never_said_when_it_may_have_been(lab, i):  # noqa: F811
    """Every status, with answers of the read afterwards that make no sense, and bodies that are no JSON."""
    op, method, tail, body, _ = every(lab)[i]
    kept = json.dumps(lab.state())
    for n, (status, odd, words) in enumerate([(s, None, b) for s in (201, 204, 302, 500, 501, 502, 504, 505, 520, 595, 599) for b in (None, {"text": "<html>"}, {"json": [1]}, {"json": {"message": 5, "errors": [1]}})]
                                             + [(500, o, None) for o in ODD_READS]):
        lab.up.hook, lab.paths = None, {}
        lab.fw.guests[251] = json.loads(kept)
        path = f"{BASE}/{PART[op.split('_')[0]]}"
        fails(lab, status, True, {path: odd} if n >= 44 and odd is not None else None, words)
        sent = len(lab.up.writes)
        got = lab.do(method, tail, body)
        said = got.json()
        assert (got.status_code, said["error"]) == (504, "write_uncertain"), (status, odd, got.text)
        assert "othing was" not in said["detail"] and "not known whether" in said["detail"] and len(lab.up.writes) == sent + 1
        assert lab.audit()[-1]["result"]["status"] == 504


@pytest.mark.parametrize("i", ROUTES)
def test_saved_nothing_and_said_so(lab, i):  # noqa: F811
    _, method, tail, body, _ = every(lab)[i]
    kept = json.dumps(lab.state())
    for status in (400, 404, 500, 501, 505):
        fails(lab, status, False)
        got = lab.do(method, tail, body)
        assert (got.status_code, got.json()["error"], got.json()["upstream_status"]) == (502, "pve_refused", status) and json.dumps(lab.state()) == kept
    lab.up.hook = None
    assert lab.do(method, tail, body).status_code == 200  # the same request is good again


# ---- app/cache.py ----

async def turn():
    for _ in range(6):
        await asyncio.sleep(0)


class Upstream:
    def __init__(self):
        self.begun, self.now, self.most, self.gate = 0, 0, 0, asyncio.Event()

    async def fetch(self):
        self.begun += 1
        n = self.begun
        self.now += 1
        self.most = max(self.most, self.now)
        try:
            await self.gate.wait()
            return n
        finally:
            self.now -= 1


def test_many_callers_between_two_invalidations_share_one_fetch():
    """At most one fetch for each invalidation that a reader follows; invalidations that nobody follows cost nothing."""
    async def run():
        cache, up = Cache(), Upstream()
        waiting = []
        for _ in range(20):
            for _ in range(50):
                cache.invalidate(lambda k: True)
            waiting += [asyncio.create_task(cache.get("k", 5, up.fetch)) for _ in range(30)]
            await turn()
        assert up.begun == up.most == 20
        up.gate.set()
        got = [(await t).value for t in waiting]
        assert got == [n for n in range(1, 21) for _ in range(30)] and cache.peek("k").value == 20
        await turn()
        assert up.now == 0 and not cache._inflight and len(asyncio.all_tasks()) == 1
    asyncio.run(run())


def test_a_forgotten_fetch_whose_callers_left_is_not_lost():
    """The loop keeps only a weak reference to a task, and the cache lets go of this one. What it waits for holds it."""
    async def run():
        cache, up, notes = Cache(), Upstream(), []
        asyncio.get_running_loop().set_exception_handler(lambda _l, c: notes.append(c["message"]))
        t = asyncio.create_task(cache.get("k", 5, up.fetch))
        await turn()
        ref = weakref.ref(cache._inflight["k"].task)
        t.cancel()
        await asyncio.gather(t, return_exceptions=True)
        cache.invalidate(lambda k: True)
        del t
        gc.collect()
        assert ref() is not None and up.now == 1
        up.gate.set()
        await turn()
        gc.collect()
        assert ref() is None and up.now == 0 and notes == []
    asyncio.run(run())


def test_cache_promises_on_random_histories():
    """Readers, readers that leave, invalidations, ends and errors in any order. Who asks after an invalidation never gets a value read before it, a value is
    never stored over a newer one, and nothing is left behind."""
    async def story(seed):
        rnd, clock, cache = random.Random(seed), [0.0], None
        cache = Cache(clock=lambda: clock[0], wall=lambda: clock[0])
        gates, version, asked = [], [0], []

        async def fetch():
            seen, gate = version[0], asyncio.get_running_loop().create_future()
            gates.append(gate)
            await gate
            return seen
        for _ in range(60):
            what = rnd.random()
            if what < .4:
                asked.append((version[0], asyncio.create_task(cache.get("k", 5, fetch))))
            elif what < .55:
                version[0] += 1
                cache.invalidate(lambda k: True)
            elif what < .65 and asked:
                rnd.choice(asked)[1].cancel()
            elif what < .75:
                clock[0] += rnd.choice([1, 6, 90])
            elif [g for g in gates if not g.done()]:
                g = rnd.choice([g for g in gates if not g.done()])
                g.set_exception(PveUnreachable("x")) if rnd.random() < .3 else g.set_result(None)
            before = cache.peek("k") and cache.peek("k").value
            await turn()
            after = cache.peek("k") and cache.peek("k").value
            assert after is None or (after == version[0] and (before is None or after >= before))
        while [g for g in gates if not g.done()]:
            [g.set_result(None) for g in gates if not g.done()]
            await turn()
        for oldest, t in asked:
            got = (await asyncio.gather(t, return_exceptions=True))[0]
            assert isinstance(got, (PveUnreachable, asyncio.CancelledError)) or got.value >= oldest
        await turn()
        assert not cache._inflight and len(asyncio.all_tasks()) == 1
    for seed in range(300):
        asyncio.run(story(seed))


# ---- the words ----

NET = "virtio=BC:24:11:00:02:51,bridge=vmbr0"


def nics_on_the_route(lab, *flags):  # noqa: F811
    lab.digests()
    lab.paths = {"/nodes/node1/qemu/251/config": {"name": "web1", **{f"net{i}": NET + ("" if f is None else f",firewall={f}") for i, f in enumerate(flags)}}}
    lab.state()["options"], lab.state()["rules"][:] = {"enable": 1, "policy_in": "DROP"}, [dict(ACCEPT)]
    return lab.do("DELETE", "/rules/0", {"digest": lab.digests()["rules"]})


@pytest.mark.parametrize("flags", [f for n in range(4) for f in itertools.product((1, 0, None), repeat=n)] + [("perhaps",), (1, "perhaps")])
def test_the_name_is_asked_for_whatever_the_nics_are(lab, flags):  # noqa: F811
    got = nics_on_the_route(lab, *flags)
    left = None if "perhaps" in flags else [f"net{i}" for i, f in enumerate(flags) if f != 1]
    assert (got.status_code, got.json()["error"], got.json()["inbound_after"]["unfiltered_nics"]) == (409, "confirm_needed", left)
    assert ("not filtered:" in got.json()["detail"]) == bool(left)


@pytest.mark.parametrize("flags", [(None,), (0, None)])
def test_no_nic_is_filtered_and_the_words_say_so(lab, flags):  # noqa: F811
    """Everything still arrives, on every NIC."""
    assert "its filtered NICs" not in nics_on_the_route(lab, *flags).json()["detail"]


def test_the_model_reads_a_macro_a_group_and_a_version():
    """The model itself: a few packets by hand."""
    assert open_for(SHUT, [{**ACCEPT, "macro": "Ping"}], {}, ONE)[3] == ("icmp", "echo-request")
    assert open_for(SHUT, [{"type": "group", "action": "web", "enable": 1, "iface": "net1"}], {"web": [ACCEPT]}, TWO)[0] == "net1"
    assert open_for(SHUT, [{**DROP, "source": "0.0.0.0/0"}, ACCEPT], {}, ONE)[1] in V6
    assert open_for({**SHUT, "policy_in": "ACCEPT"}, [{**DROP, "source": "0.0.0.0/0"}, {**DROP, "source": "::/0"}], {}, ONE) is None
    assert fwstate.flag("perhaps") is None and VM == "node1/251"
