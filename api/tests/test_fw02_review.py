# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 2, the independent review of the API half. A strict xfail names the finding it
shows; it is removed with the fix (fix round 1: every one of them is an ordinary test now). What is sent is compared with a table
written for this file, not with the code's own lists."""
import json
import random
import re
from urllib.parse import parse_qsl

import httpx
import pytest

from app import fwguard, fwstate, fwwrite
from tests import apidoc
from tests.conftest import OPS_TOKEN_ID
from tests.test_fw01_state import IPT, OFF, ON, r
from tests.test_fw02_write import CT, INTERFACES, RULE, STATUS, VM, agent, check_body, every, every_shape, lab, make_lab  # noqa: F401

GUEST = r"/api2/json/nodes/(?:node1/qemu/251|node5/lxc/250)/firewall/"
NAME = r"[A-Za-z][A-Za-z0-9_-]{1,63}"
RULE_KEYS = {"type", "action", "enable", "macro", "proto", "source", "dest", "sport", "dport", "iface", "log", "comment"}
OPTION_KEYS = {"enable", "policy_in", "policy_out", "dhcp", "macfilter", "ndp", "radv"}  # not ipfilter
TABLE = [  # method, the path as it goes over the wire, the parameters it may have
    ("PUT", "options", OPTION_KEYS | {"delete", "digest"}), ("POST", "rules", RULE_KEYS), ("PUT", r"rules/\d{1,5}", RULE_KEYS | {"delete", "digest"}),
    ("PUT", r"rules/\d{1,5}", {"moveto", "digest"}), ("DELETE", r"rules/\d{1,5}", {"digest"}),
    ("POST", "aliases", {"name", "cidr", "comment"}), ("PUT", f"aliases/{NAME}", {"cidr", "comment", "rename", "digest"}), ("DELETE", f"aliases/{NAME}", {"digest"}),
    ("POST", "ipset", {"name", "comment", "rename", "digest"}), ("DELETE", f"ipset/{NAME}", set()), ("POST", f"ipset/{NAME}", {"cidr", "nomatch", "comment"}),
    ("PUT", rf"ipset/{NAME}/(?:[A-Za-z0-9_-]|\.(?!\.)|%2F|%3A){{2,}}", {"nomatch", "comment", "digest"}),
    ("DELETE", rf"ipset/{NAME}/(?:[A-Za-z0-9_-]|\.(?!\.)|%2F|%3A){{2,}}", {"digest"})]
ADDR = r"[0-9A-Fa-f.:/,-]+"
VALUES = {
    "type": r"in|out|group", "action": NAME, "enable": "[01]", "macro": r"[A-Za-z][A-Za-z0-9_-]*", "proto": "tcp|udp|icmp|ipv6-icmp|sctp|gre|esp|ah|igmp",
    "source": rf"{ADDR}|\+?(?:(?:dc|guest|sdn)/)?{NAME}", "dest": rf"{ADDR}|\+?(?:(?:dc|guest|sdn)/)?{NAME}", "sport": "[0-9:,]+", "dport": "[0-9:,]+", "iface": r"net\d{1,3}",
    "log": "emerg|alert|crit|err|warning|notice|info|debug|nolog", "comment": r"[^\x00-\x1f\x7f-\x9f\u2028\u2029]{0,256}", "digest": "[0-9a-f]{1,64}", "moveto": r"\d+",
    "delete": "[a-z_]+(?:,[a-z_]+)*", "name": NAME, "rename": NAME, "cidr": rf"{ADDR}|(?:(?:dc|guest|sdn)/)?{NAME}", "nomatch": "[01]",
    "policy_in": "ACCEPT|REJECT|DROP", "policy_out": "ACCEPT|REJECT|DROP", **{k: "[01]" for k in ("dhcp", "macfilter", "ndp", "radv")}}


def on_the_wire(lab):
    """Every request of the ops token is one of the fixed calls with values of a known form; the raw target is looked at, not httpx's view of it."""
    for q in lab.up.writes:
        target, _, query = q.url.raw_path.decode("ascii").partition("?")
        form = dict(parse_qsl((q.content.decode() if q.method in ("POST", "PUT") else query), keep_blank_values=True))
        assert q.method != "DELETE" or not q.content
        assert q.method == "DELETE" or not query
        assert any(q.method == m and re.fullmatch(GUEST + p, target) and set(form) <= keys for m, p, keys in TABLE), (q.method, target, form)
        assert all(re.fullmatch(VALUES[k], v) for k, v in form.items()), form
        assert apidoc.check_call(q.method, target[len("/api2/json"):], form) == []
        assert set(q.headers) <= {"host", "accept", "accept-encoding", "connection", "user-agent", "authorization", "content-length", "content-type"}
        assert OPS_TOKEN_ID in q.headers["authorization"] and q.url.host.startswith("10.20.0.2")
    return len(lab.up.writes)


# ---- (1) what can reach Proxmox ----

NASTY = ["", " ", ".", "..", "../../access/users", "a/../../options", "%2e%2e%2f", "10.20.0.1%2f..", "10.20.0.1\r\nX-Evil: 1", "net0\n", "443\r\n", "a\x00b", "a\u2028b", "a\u200bb", "\u202eabc", "\ud800",
         "\uff11\uff10.20.0.1", "\u0661.1.1.1", "\u0440roxy", "\uff0bdc/management", "ne\u0442" + "0", "\u00b2", "\uff14\uff14\uff13", "10.20.0.1&force=1", "x?force=1", "x#y", "x;force=1", "force", "-j ACCEPT", "$(id)",
         "`id`", "+dc/management,+dc/printers", "10.20.0.1, 10.20.0.2", "10.20.0.1/32/32", "0x0a.1.1.1", "167772161", "1e3", "::ffff:10.20.0.50", "fe80::1%eth0", "a" * 65, "9" * 600, "1," * 300 + "1",
         "a" * 60000, True, False, 0, -1, 1.5, 10 ** 30, [], ["a"], {}, {"a": 1}, None]


def spots(body, at=()):
    """Every place in a body that holds a value."""
    for k, v in body.items():
        yield (*at, k)
        if isinstance(v, dict):
            yield from spots(v, (*at, k))


@pytest.mark.parametrize("i", range(14))
def test_no_value_leaves_the_table(lab, i):
    """Each nasty value in each place of each route's body, the route's optional places too."""
    op, _, _, body, _ = every(lab)[i]
    extra = {"rule": {**RULE, "source": "10.20.0.1", "dest": "10.20.0.2", "sport": "1", "iface": "net0", "log": "info", "comment": "x", "macro": None}} if "rule" in body else {}
    optional = {k: body.get(k, "10.20.0.0/24" if k == "cidr" else "web1") for k in fwwrite.OPS[op][0].model_fields if k not in ("rule", "set", "unset", "nomatch", "to")}
    places = list(spots({**optional, **body, **extra}))
    for place in places + [("force",), ("pos",)]:
        for bad in NASTY:
            _, method, tail, fresh, _ = every_cached(lab, i)
            made = json.loads(json.dumps({**fresh, **extra}))
            inner = made
            for k in place[:-1]:
                inner = inner[k]
            inner[place[-1]] = bad
            before = len(lab.up.writes)
            lab.clock.t += 5
            if len(lab.up.calls) % 40 == 0:
                lab.sign_in()
            got = lab.c.request(method, lab.url(tail), content=json.dumps(made))
            assert got.status_code in (200, 400, 404, 409, 413), (place, bad, got.text)
            assert len(lab.up.writes) - before == (got.status_code == 200)
            if got.status_code == 200:
                on_the_wire(lab)
                reset(lab)
    on_the_wire(lab)


def every_cached(lab, i):
    if not hasattr(lab, "kept"):
        lab.saved = json.dumps(lab.state())
        lab.kept = every(lab)
    lab.sign_in()
    return lab.kept[i]


def reset(lab):
    g = lab.state()
    g.clear()
    g.update(json.loads(lab.saved))


@pytest.mark.parametrize("url", [
    "node1%2f..%2fnode2/251/firewall/options", "..%2f..%2faccess/251/firewall/options", "node1%0d%0aX:1/251/firewall/options", "node\u0661/251/firewall/options", "NODE1/251/firewall/options", "node1%00/251/firewall/options",
    "node1/251%2fconfig/firewall/options", "node1/\u0662\u0665\u0661/firewall/options", "node1/+251/firewall/options", "node1/251%20/firewall/options", "node1/99/firewall/options", "node1/1000000000/firewall/options"])
def test_the_guest_in_the_url(lab, url):
    r = lab.c.put(f"/api/v1/vms/{url}", json={"digest": "a", "set": {"dhcp": True}})
    assert r.status_code in (400, 404) and lab.up.writes == []


@pytest.mark.parametrize("name", ["..", "%2e%2e", "a%2f..%2fb", "sp%00are", "spare%0d%0a", "spare%20", "\u0455pare", "spare%3fforce=1", "a" * 65, "s"])
def test_a_name_in_the_url(lab, name):
    for method, tail in (("PUT", f"/aliases/{name}"), ("DELETE", f"/aliases/{name}"), ("DELETE", f"/ipsets/{name}"), ("POST", f"/ipsets/{name}/entries"), ("PUT", f"/rules/{name}")):
        assert lab.c.request(method, lab.url(tail), json={"digest": "a", "cidr": "10.20.0.1", "confirm": "spare"}).status_code in (400, 404, 405)
    assert lab.up.writes == []


def test_a_parameter_in_the_query_is_ignored(lab):
    _, method, tail, body, call = every(lab)[10]
    assert lab.c.request(method, lab.url(tail) + "?force=1&pos=0", json=body).status_code == 200
    assert lab.sent() == [call] and on_the_wire(lab) == 1


@pytest.mark.parametrize("cidr", ["10.20.0.1", "10.20.1.0/24", "2001:db8::68", "2001:db8::/32", "dc/office", "guest/spare", "spare"])
def test_the_address_of_an_entry_is_one_segment(lab, cidr):
    lab.state()["entries"]["members"] = [{"cidr": cidr}]
    d = lab.digests()["ipset:members"]
    for method in ("PUT", "DELETE"):
        d = lab.digests()["ipset:members"]
        assert lab.do(method, "/ipsets/members/entries", {"digest": d, "cidr": cidr}).status_code == 200
    assert on_the_wire(lab) == 2


@pytest.mark.parametrize("cidr", ["..", "a/../b", "10.20.0.1?x", "a b", "a%2fb", "\u0661.1.1.1", "a#b", "a&b"])
def test_a_listed_entry_that_cannot_be_named(lab, cidr):
    lab.state()["entries"]["members"] = [{"cidr": cidr}]
    d = lab.digests()["ipset:members"]
    for method in ("PUT", "DELETE"):
        assert lab.do(method, "/ipsets/members/entries", {"digest": d, "cidr": cidr}).status_code == 400
    assert lab.up.writes == []


# was a strict xfail: httpx removes the segment `.`, so the call names the IP set, not its entry
def test_an_entry_that_is_a_dot(lab):
    lab.state()["entries"]["members"] = [{"cidr": "."}]
    lab.do("DELETE", "/ipsets/members/entries", {"digest": lab.digests()["ipset:members"], "cidr": "."})
    on_the_wire(lab)


# ---- (2) the guard ----

@pytest.mark.parametrize("text", ["::ffff:10.20.0.50", "::FFFF:0A14:0032", "0:0:0:0:0:ffff:a14:32", "10.20.0.50/24", "::ffff:10.20.0.50/120", "10.20.0.50%3", "::ffff:10.20.0.50%eth0/64"])
@pytest.mark.parametrize("guest", [VM, CT])
def test_every_way_to_write_overvisors_address(lab, guest, text):
    rows = [{"name": "eth0", "ip-addresses": [{"ip-address": "10.20.0.68"}, {"ip-address": text}]}]
    lab.paths = {INTERFACES[guest]: {"result": rows} if guest == VM else rows}
    got = lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}, guest).json()
    assert (got["error"], got["check"]) == ("lockout_guard", "console_guest") and lab.up.writes == []


@pytest.mark.parametrize("text", ["2001:0DB8:0007:0000::1", "2001:db8:7::1%eth0", "2001:db8:7::1/64"])
def test_every_way_to_write_an_ipv6_address(make_lab, text):
    lab = make_lab(sources=("2001:db8:7::1",))
    lab.paths = {INTERFACES[VM]: agent("10.20.0.68", text)}
    assert lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}).json()["check"] == "console_guest" and lab.up.writes == []


@pytest.mark.parametrize("text", ["", " 10.20.0.50", "10.20.0.50 ", "10.20.0.050", "10.20.50", "169086002", "0x0a140032", "\uff11\uff10.20.0.50", "10.20.0.50\n", None, 169086002, True, ["10.20.0.50"], "::ffff:10.20.0.300"])
def test_an_address_that_cannot_be_read_is_never_dropped(text):
    assert fwguard.addresses({"result": [{"name": "eth0", "ip-addresses": [{"ip-address": "10.20.0.68"}, {"ip-address": text}]}]})[0] is None


# was a strict xfail: a container's row without `ip-addresses` (the reference: always there) may hide further addresses
def test_a_container_row_without_its_list_of_addresses(lab):
    lab.paths = {INTERFACES[CT]: [{"name": "eth0", "hwaddr": "bc:24:11:00:02:50", "inet": "10.20.0.250/24"}]}  # `inet` holds one address
    got = lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}, CT).json()
    assert got["error"] == "lockout_guard"


# was a strict xfail: an endpoint given by name is left out of the API's own addresses
def test_an_endpoint_by_name_is_not_forgotten():
    known = fwwrite.own_addresses(("https://127.0.0.1:8006",))
    both = fwwrite.own_addresses(("https://127.0.0.1:8006", "https://node2.acme.example:8006"))
    assert both != known  # the address towards node2 is not known, and nothing says so


@pytest.mark.parametrize("i", range(14))
def test_the_binding_facts_are_read_after_the_attempt_line_on_every_write(lab, i):
    """The page's answer is in the cache (the clock stands still); the write reads everything again."""
    _, method, tail, body, _ = every(lab)[i]
    lab.c.get(lab.url(""))
    seen = []
    lab.up.hook = lambda q: seen.append((q.url.path, bool(lab.audit())))
    assert lab.c.request(method, lab.url(tail), json=body).status_code == 200
    after = {p[len("/api2/json"):] for p, attempted in seen if attempted}
    assert {STATUS[VM], INTERFACES[VM], "/nodes/node1/firewall/options", "/cluster/resources", "/nodes/node1/qemu/251/config"} <= after


def test_a_guest_that_becomes_the_console_guest_after_check(lab):
    d = lab.digests()
    body = {"digest": d["options"], "set": {"dhcp": True}}
    assert lab.c.post(lab.url("/check"), json={"op": "options", **body}).status_code == 200
    lab.paths = {INTERFACES[VM]: agent("10.20.0.68", "10.20.0.50")}
    assert lab.c.put(lab.url("/options"), json=body).json()["check"] == "console_guest" and lab.up.writes == []


@pytest.mark.parametrize("broken", [{"/nodes/node1/firewall/options": {"nftables": 1}}, {"/nodes/node1/firewall/options": 595}, {"/nodes/node1/firewall/options": {"nftables": "perhaps"}},
                                    {STATUS[VM]: 595, INTERFACES[VM]: 595}, {"/cluster/resources": []}, {STATUS[VM]: httpx.ConnectError("x"), INTERFACES[VM]: httpx.ConnectError("x")}])
def test_a_node_that_is_away_or_not_understood(lab, broken):
    lab.paths = broken
    for op, method, tail, body, _ in every_shape("a" * 40):
        assert lab.do(method, tail, body).status_code in (404, 409, 503)
    assert lab.up.writes == []


def test_another_node_that_is_offline_is_a_refusal(lab):
    """`every node online` and `quorate` are preconditions of every change of the firewall, of a guest's too."""
    lab.up.cluster.resources = [{**x, "status": "offline"} if x.get("id") == "node/node3" else x for x in lab.up.cluster.resources]
    got = lab.do("PUT", "/options", {"digest": lab.digests()["options"], "set": {"dhcp": True}})
    assert (got.status_code, got.json()["check"]) == (409, "cluster_not_whole") and "node3" in got.json()["reason"] and lab.up.writes == []


# ---- (3) the audit, two processes ----

# was a strict xfail: the fresh verdict belongs in the result line, a pass too
@pytest.mark.parametrize("i", range(14))
def test_the_result_line_names_the_fresh_verdict(lab, i):
    _, method, tail, body, _ = every(lab)[i]
    assert lab.do(method, tail, body).status_code == 200
    assert "passes" in json.dumps(lab.audit()[-1]["result"])


# was a strict xfail: the same when the guard passed and something later refused
def test_the_result_line_names_the_verdict_of_a_later_refusal(lab):
    assert lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}).json()["error"] == "changed"
    assert "passes" in json.dumps(lab.audit()[-1]["result"])


def test_the_attempt_line_can_say_passes_while_the_guard_refuses_and_the_other_way_round(lab):
    d = lab.digests()["options"]
    lab.paths = {INTERFACES[VM]: agent("10.20.0.50")}
    lab.clock.t += 100
    lab.sign_in()
    lab.c.get(lab.url(""))
    lab.paths = {}
    assert lab.c.put(lab.url("/options"), json={"digest": d, "set": {"dhcp": True}}).status_code == 200
    attempt, result = lab.audit()
    assert attempt["params"]["guard"] == "console_guest" and result["result"] == {"status": 200, "guard": "passes", "basis": "addresses"}  # the result line has the verdict that counts


@pytest.mark.parametrize("i, second", [(1, 200), (4, 409)])
def test_two_processes(lab, make_lab, i, second):
    """The lock is in the memory of one process. Where Proxmox takes a digest it settles it; a new rule is added twice, though the second one's
    author saw a list without the first. The image starts one worker (Dockerfile, `--workers 1`)."""
    _, method, tail, body, _ = every(lab)[i]
    other = make_lab()
    lab.up.override = lab.over
    answers = []

    def hook(q):
        if q.method != "GET" and not answers:
            answers.append(None)
            answers[0] = other.c.request(method, other.url(tail), json=body).status_code
    lab.up.hook = hook
    assert (lab.c.request(method, lab.url(tail), json=body).status_code, answers) == (second, [200])


# ---- (4) digests, typed names, the inbound verdict ----

def closed(options, rules, groups):
    """Does the guest accept nothing, said once more: on, and the first inbound rule that is on and free of errors is no ACCEPT (no rule here has a
    condition, so that rule decides everything); without one, the policy is not ACCEPT."""
    if options.get("enable", 0) != 1:
        return False
    flat = [y for x in rules if x.get("enable") == 1 and not x.get("errors") for y in (groups.get(x["action"], []) if x["type"] == "group" else [x])]
    first = next((y["action"] for y in flat if y["type"] == "in" and y.get("enable") == 1 and not y.get("errors")), options.get("policy_in", "DROP"))
    return first != "ACCEPT"


def random_rule(rnd):
    if rnd.random() < .3:
        return r("group", rnd.choice(["webservers", "gone"]), rnd.choice([0, 1]))
    return r(rnd.choice(["in", "out"]), rnd.choice(["ACCEPT", "DROP", "REJECT"]), rnd.choice([0, 1]), **rnd.choice([{}, {}, {"errors": {"source": "x"}}]))


@pytest.mark.parametrize("seed", range(4))
def test_the_name_cannot_be_skipped_on_random_guests(lab, seed):
    rnd = random.Random(100 + seed)
    groups = {"webservers": [r()]}
    lab.paths = {"/cluster/firewall/groups/webservers": groups["webservers"]}
    asked = 0
    for _ in range(100):  # so many because a guest that was closed before is not asked
        g = lab.state()
        g["rules"][:] = [{k: v for k, v in random_rule(rnd).items() if k != "digest"} for _ in range(rnd.randint(1, 3))]
        g["options"].clear()
        g["options"].update({k: v for k, v in (("enable", rnd.choice([0, 1, 1])), ("policy_in", rnd.choice(["ACCEPT", "DROP", "REJECT"]))) if rnd.random() < .8})
        d, n = lab.digests(), rnd.randrange(len(g["rules"]))
        options, rules = dict(g["options"]), [dict(x) for x in g["rules"]]
        was = closed(options, rules, groups)  # then the name is not asked for again
        what = rnd.choice(["options", "edit", "delete"])
        if what == "options":
            to = {"enable": rnd.random() < .8, "policy_in": rnd.choice(["ACCEPT", "DROP"])}
            method, tail, body = "PUT", "/options", {"digest": d["options"], "set": to}
            options.update(enable=int(to["enable"]), policy_in=to["policy_in"])
        elif what == "edit":
            to = {"type": "in", "action": rnd.choice(["ACCEPT", "DROP"]), "enable": rnd.random() < .5}
            method, tail, body = "PUT", f"/rules/{n}", {"digest": d["rules"], "rule": to}
            rules[n] = {**to, "enable": int(to["enable"])}
        else:
            method, tail, body = "DELETE", f"/rules/{n}", {"digest": d["rules"]}
            rules.pop(n)
        want = closed(options, rules, groups) and not was
        before = len(lab.up.writes)
        for confirm in (None, "web", "WEB1", "web1 "):
            got = lab.do(method, tail, {**body, **({"confirm": confirm} if confirm else {})}) if want or confirm is None else None
            if want:
                assert (got.status_code, got.json()["error"]) == (409, "confirm_needed")
        assert len(lab.up.writes) == before + (not want)
        if want:
            asked += 1
            assert lab.do(method, tail, {**body, "confirm": "web1"}).status_code == 200
    assert asked >= 3
    on_the_wire(lab)


def test_rules_that_went_after_the_person_looked_ask_for_the_name(lab):
    """The digest of the options says nothing about the rules: the verdict is made on the fresh ones."""
    g = lab.state()
    g["options"].update(enable=0, policy_in="DROP")
    d = lab.digests()["options"]
    g["rules"].clear()
    assert lab.do("PUT", "/options", {"digest": d, "set": {"enable": True}}).json()["error"] == "confirm_needed" and lab.up.writes == []


def after(options, rules, nics=ON):
    return fwguard.inbound_after(options, rules, set(), {}, True, IPT, nics)


# was a strict xfail: a DROP of everything above the ACCEPT rules closes the guest and no name is asked for
@pytest.mark.parametrize("op", ["add", "move"])
def test_a_drop_of_everything_on_top_asks_for_the_name(lab, op):
    drop = {"type": "in", "action": "DROP", "enable": True}
    lab.state()["options"].update(enable=1, policy_in="DROP")
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1}] + ([{**drop, "enable": 1}] if op == "move" else [])
    d = lab.digests()["rules"]
    body = {"op": "rule_add", "digest": d, "rule": drop} if op == "add" else {"op": "rule_move", "pos": 1, "digest": d, "to": 0}
    assert lab.do("POST", "/check", body).json()["confirm_needed"] is True


# was a strict xfail: an ACCEPT rule for a network interface the guest does not have counts as open
def test_an_accept_rule_for_an_interface_that_is_gone():
    rule = r(iface="net7")
    assert fwstate.on_guest(set(), False, False, "net7", True, IPT, True, ON) == (False, ["nic_off"])  # phase 1: it never filters
    assert after({"enable": 1}, [rule])[1] is True


def test_the_verdict_does_not_depend_on_whether_it_filters_now():
    for nics in (ON, OFF, None, []):
        assert after({"enable": 1}, [], nics)[1] is True


# ---- (5) who, and where ----

def test_another_clusters_guest(lab):
    for tail in ("options", "rules/0"):
        for cid in ("lab2", "acme-lab%2f..%2flab2"):
            got = lab.c.put(f"/api/v1/clusters/{cid}/vms/lab-a/201/firewall/{tail}", json={"digest": "a", "set": {"dhcp": True}})
            assert got.status_code == 404
    assert lab.do("PUT", "/options", {"digest": "a", "set": {"dhcp": True}}, "lab-a/201").status_code == 400  # not a node of this cluster
    assert lab.up.writes == []


def test_check_tells_a_viewer_nothing(make_lab):
    lab = make_lab(role="viewer")
    assert lab.do("POST", "/check", {"op": "nothing"}).json()["error"] == "forbidden"  # before the body is looked at
    assert not [q for q in lab.up.calls if "/firewall" in q.url.path]


# ---- (7) for lines whose change no test noticed ----

def test_an_entry_names_only_an_alias_that_is_listed(lab):
    d = lab.digests()["ipset:members"]
    for name in ("dc/nothing", "guest/ipfilter-net0", "nothing", "sdn/office"):
        got = lab.do("POST", "/ipsets/members/entries", {"digest": d, "cidr": name})
        assert (got.status_code, list(got.json()["errors"])) == (400, ["cidr"]), name
    assert lab.up.writes == []


def test_a_source_is_not_longer_than_proxmox_takes(lab):
    long = ",".join(f"2001:db8:1111:2222:3333:4444:5555:{i:x}" for i in range(0x1000, 0x1010))  # 16 addresses, 575 characters
    assert len(long) > 512
    got = lab.do("POST", "/rules", {"digest": lab.digests()["rules"], "rule": {**RULE, "source": long}})
    assert list(got.json()["errors"]) == ["source"] and lab.up.writes == []


@pytest.mark.parametrize("comment, sent", [("x" * 256, "x" * 256), ("  Web  ", "Web"), ("   ", None)])
def test_a_comment_as_it_is_sent(lab, comment, sent):
    assert lab.do("POST", "/rules", {"digest": lab.digests()["rules"], "rule": {**RULE, "comment": comment}}).status_code == 200
    assert lab.sent()[0][2].get("comment") == sent


@pytest.mark.parametrize("only", ["0.0.0.0", "::"])
def test_no_address_at_all_is_not_an_address(only):
    assert fwguard.addresses(agent(only))[0] is None


def test_a_group_inside_a_group_opens_nothing():
    groups = {"web": [r("group", "ssh")], "ssh": [r()]}  # Proxmox knows no such thing: phase 1 does not count it either
    assert fwguard.inbound_after({"enable": 1}, [r("group", "web")], set(groups), groups, True, IPT, ON)[1] is True


@pytest.mark.parametrize("rule, good", [({"dport": "80:80"}, False), ({"dport": ",".join(str(p) for p in range(1, 16))}, True), ({"source": "10.20.0.1-2001:db8::1"}, False),
                                        ({"source": "10.20.0.5-10.20.0.5"}, True), ({"source": ",".join(f"10.20.0.{n}" for n in range(1, 33))}, True)])
def test_the_edges_of_ports_and_ranges(lab, rule, good):
    got = lab.do("POST", "/rules", {"digest": lab.digests()["rules"], "rule": {**RULE, **rule}})
    assert got.status_code == (200 if good else 400) and on_the_wire(lab) == good


def test_the_bare_form_of_a_reference_only_as_proxmox_lists_it(lab):
    refs = "/nodes/node1/qemu/251/firewall/refs"
    lab.paths = {refs: [{"type": "ipset", "scope": "dc", "name": "management", "ref": "+management"}, {"type": "alias", "scope": "dc", "name": "office", "ref": "office"},
                        {"type": "alias", "scope": "dc", "name": "other", "ref": "another"}]}
    for source, good in (("+management", True), ("office", True), ("+office", False), ("management", False), ("another", False), ("other", False)):
        body = {"op": "rule_add", "digest": lab.digests()["rules"], "rule": {**RULE, "source": source}}
        assert lab.do("POST", "/check", body).status_code == (200 if good else 400), source


def test_a_list_without_a_digest_is_not_an_empty_list(lab):
    lab.paths = {"/nodes/node1/qemu/251/firewall/rules": [{"type": "in", "action": "ACCEPT", "enable": 1, "pos": 0}]}
    assert lab.do("POST", "/rules", {"digest": None, "rule": RULE}).json()["error"] == "changed" and lab.up.writes == []


def test_only_five_routes_ask_for_the_guests_name(lab):
    """Each of the five when its change closes the guest; the rest needs its own name or none. On a guest that is closed already nobody is asked."""
    accept, drop, out = ({"type": t, "action": a, "enable": 1} for t, a in (("in", "ACCEPT"), ("in", "DROP"), ("out", "DROP")))

    def asked(policy, *rules):
        lab.state()["rules"][:] = [dict(x) for x in rules]
        lab.state()["options"].update(enable=1, policy_in=policy)
        found, was = set(), set()
        for op, _, tail, body, _ in every(lab):
            got = lab.do("POST", "/check", check_body(op, tail, {**body, **({"rule": {**RULE, "enable": False} if policy != "DROP" or rules[0] == drop else {"type": "in", "action": "DROP", "enable": True}} if "rule" in body else {})}))
            assert got.status_code == 200, got.text
            found |= {op} if got.json()["confirm_needed"] else set()
            was.add(got.json()["was_closed"])
        assert was == {rules[0] == drop}
        return found
    assert asked("DROP", drop, out) == set()
    assert asked("ACCEPT", out, out) == {"options"}
    assert asked("DROP", accept, drop) == {"rule_add", "rule_move", "rule_delete"} and asked("DROP", out, accept) == {"rule_add", "rule_edit"}


def test_a_new_name_that_is_the_old_one_renames_nothing(lab):
    g = lab.state()
    g["rules"].insert(0, {"type": "in", "action": "ACCEPT", "enable": 1, "source": "guest/spare"})
    g["rules"].insert(0, {"type": "in", "action": "ACCEPT", "enable": 1, "source": "+guest/zspare"})
    for tail, what, body in (("/aliases/spare", "aliases", {"cidr": "10.20.0.1"}), ("/ipsets/zspare", "ipsets", {})):
        assert lab.do("PUT", tail, {"digest": lab.digests()[what], "rename": tail.split("/")[2].upper(), **body}).status_code == 200
    assert "rename" not in lab.sent()[0][2] and lab.sent()[1][2]["name"] == "zspare"


def test_a_guest_without_a_name(lab):
    lab.paths = {"/nodes/node1/qemu/251/config": {"net0": "virtio=x,firewall=1"}}
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1}]
    body = {"digest": lab.digests()["rules"]}
    assert lab.do("DELETE", "/rules/0", body).json()["error"] == "confirm_needed"
    assert lab.do("DELETE", "/rules/0", {**body, "confirm": "VM 251"}).status_code == 200


def test_check_without_an_origin(lab):
    del lab.c.headers["Origin"]
    assert lab.do("POST", "/check", {"op": "options", "digest": lab.digests()["options"], "set": {"dhcp": True}}).status_code == 200
