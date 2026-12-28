# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent review of the merge of FW-01 and LXC-01: what holds only when both sides are taken together. The faults that
some of them showed are corrected."""
import asyncio
import ipaddress
import json
import re

import httpx
import pytest

from app import fwguard, fwwrite, lxcpolicy, pve_ops
from app.cache import Cache
from tests.test_fw02_write import CT, INTERFACES, RULE, STATUS, VM, answer_of, check_body, every_shape, lab, make_lab  # noqa: F401

OURS = "10.20.0.50"  # in console_sources of `make_lab`
CONFIG = "/nodes/node5/lxc/250/config"
GOOD = {"hostname": "proxy1", "unprivileged": 1, "rootfs": "san-vm:vm-250-disk-0,size=8G", "net0": "name=eth0,bridge=vmbr0,type=veth"}


def ask(lab, guest=CT):  # noqa: F811
    r = lab.do("POST", "/check", {"op": "options", "digest": lab_digest(lab, guest), "set": {"dhcp": True}}, guest)
    return r.json().get("check") or r.json().get("error") or ("passes" if r.status_code == 200 else r.text)


def lab_digest(lab, guest):  # noqa: F811
    return lab.c.get(lab.url("", guest)).json()["data"]["options"]["digest"]


# ---- question 2: the lockout guard on a missing or an older answer ----

def test_with_the_statement_an_address_of_overvisor_is_still_refused(make_lab):  # noqa: F811
    """The rule itself: the statement is wrong, and the container reports it."""
    lab = make_lab(console_guest="outside")  # noqa: F811
    lab.paths = {INTERFACES[CT]: answer_of(CT, OURS)}
    assert ask(lab) == "console_guest"


@pytest.mark.parametrize("silent", [STATUS[CT], INTERFACES[CT]])
@pytest.mark.parametrize("stated", ["outside", 251])
def test_one_silence_does_not_hide_overvisors_address(make_lab, stated, silent):  # noqa: F811
    """One read had no answer; the next request comes when Proxmox answers again. fw-01 alone reads the addresses and refuses."""
    lab = make_lab(console_guest=stated)  # noqa: F811
    lab.paths = {INTERFACES[CT]: answer_of(CT, OURS)}
    digest = lab_digest(lab, CT)
    lab.paths[silent] = httpx.ReadTimeout("x")
    lab.clock.t += 100
    lab.c.get(lab.url("", CT))  # somebody opens the tab: this read is the one without an answer
    del lab.paths[silent]
    lab.paths[INTERFACES[CT]] = answer_of(CT, OURS)
    r = lab.do("PUT", "/options", {"digest": digest, "set": {"dhcp": True}}, CT)
    assert r.json().get("check") in ("console_guest", "console_guest_unknown") and lab.sent() == []


def test_nor_does_a_backup_that_runs_for_an_hour(make_lab):  # noqa: F811
    """The mark stays as long as the task list shows any task for the container, also one during which Proxmox answers."""
    lab = make_lab(console_guest="outside")  # noqa: F811
    lab.paths = {INTERFACES[CT]: answer_of(CT, OURS)}
    digest = lab_digest(lab, CT)
    lab.up.cluster.new_task("node5", "vzdump", 250)
    lab.paths[INTERFACES[CT]] = httpx.ReadTimeout("x")
    lab.clock.t += 100
    lab.c.get(lab.url("", CT))
    lab.paths[INTERFACES[CT]] = answer_of(CT, OURS)
    lab.clock.t += 3600
    r = lab.do("PUT", "/options", {"digest": digest, "set": {"dhcp": True}}, CT)
    assert r.json().get("check") in ("console_guest", "console_guest_unknown") and lab.sent() == []


def test_without_the_statement_a_marked_container_is_refused(lab):  # noqa: F811
    lab.up.cluster.new_task("node5", "vzdump", 250)
    lab.paths = {INTERFACES[CT]: httpx.ReadTimeout("x")}
    assert ask(lab) == "console_guest_unknown"
    lab.paths = {}
    lab.clock.t += 3600
    assert ask(lab) == "console_guest_unknown"  # closed: only the length of it is new


def test_a_marked_console_container_closes_every_firewall_until_its_task_ends(make_lab):  # noqa: F811
    """What was called "some seconds longer" lasts as long as the task: here an hour of a backup, after one silence of 5 s."""
    lab = make_lab(console_guest=250)  # noqa: F811
    assert ask(lab, VM) == "passes"
    task = lab.up.cluster.new_task("node5", "vzdump", 250)
    lab.paths = {STATUS[CT]: httpx.ReadTimeout("x")}
    assert ask(lab, VM) == "console_guest_missing"
    lab.paths = {}  # Proxmox answers for it again
    lab.clock.t += 3600
    assert ask(lab, VM) == "console_guest_missing"
    lab.up.cluster.tasks[task].update(status="stopped", exitstatus="OK", endtime=1)
    lab.clock.t += 60
    assert ask(lab, VM) == "passes"


class Slow:
    """Proxmox takes the answer when the read arrives and hands it over when the gate opens."""
    status_timeout = list_timeout = 5.0

    def __init__(self):
        self.status, self.addresses, self.gates, self.asked = {}, {}, {}, []

    async def later(self, path, got):
        self.asked.append(path)
        if gate := self.gates.pop(path, None):
            await gate.wait()
        return got

    async def get(self, path, params=None, within=None):
        if path == "/cluster/tasks":
            return []
        if path.endswith("/interfaces"):  # fw-01 alone reads them so
            return (await self.agent_get(path, 5))[0]
        return await self.later(path, {"status": self.status[path.split("/")[4]]})

    async def agent_get(self, path, timeout):
        return await self.later(path, [{"name": "eth0", "ip-addresses": [], "inet": f"{self.addresses[path.split(chr(47))[4]]}/24"}]), None


def guard_with(client, **more):
    states = {}
    try:
        from app.ctstate import CtStates
        states = {"ct_states": CtStates(client, Cache(), lambda: 0.0)}
    except ImportError:
        pass  # the same test on fw-01 alone
    return fwwrite.Guard(client, ("https://127.0.0.1:8006",), (fwguard.network(OURS),), None, **states, **more)


ROWS = [{"type": "lxc", "vmid": 250, "node": "node5"}, {"type": "lxc", "vmid": 260, "node": "node5"}]


async def during(client, guard, path, change):
    """A page's read of `path` is on its way, with the answer from before `change`; then a write asks the guard."""
    async def verdict():
        return guard.verdict(None, await guard.facts("node5", "lxc", 250, ROWS), "iptables", 250, ROWS)
    gate = client.gates[path] = asyncio.Event()
    page = asyncio.ensure_future(verdict())
    for _ in range(20):
        await asyncio.sleep(0)
    assert path in client.asked
    change()
    write = asyncio.ensure_future(verdict())
    for _ in range(20):
        await asyncio.sleep(0)
    gate.set()
    await page
    return await write


def test_a_write_does_not_take_addresses_that_were_read_before_it(monkeypatch):
    """Read fresh. It holds because the guard asks for the state first, and that waits for the open read of the addresses."""
    monkeypatch.setattr(fwwrite, "own_addresses", lambda e: {ipaddress.ip_address("172.31.255.4")})
    client = Slow()
    client.status, client.addresses = {"250": "running"}, {"250": "10.20.0.99"}
    no = asyncio.run(during(client, guard_with(client), INTERFACES[CT], lambda: client.addresses.update({"250": OURS})))
    assert no and no["check"] == "console_guest"


def test_a_write_does_not_take_a_state_from_before_it(monkeypatch):
    """Stopped by a fresh read. The container was stopped when the page asked; it runs now, with an address of console_sources."""
    monkeypatch.setattr(fwwrite, "own_addresses", lambda e: {ipaddress.ip_address("172.31.255.4")})
    client = Slow()
    client.status, client.addresses = {"250": "stopped"}, {"250": OURS}
    no = asyncio.run(during(client, guard_with(client), STATUS[CT], lambda: client.status.update({"250": "running"})))
    assert no and no["check"] == "console_guest"


def test_a_write_does_not_take_the_state_of_the_stated_container_from_before_it(monkeypatch):
    """The stated container has stopped, so the statement is wrong and every write is refused."""
    monkeypatch.setattr(fwwrite, "own_addresses", lambda e: {ipaddress.ip_address("172.31.255.4")})
    client = Slow()
    client.status, client.addresses = {"250": "running", "260": "running"}, {"250": "10.20.0.99"}
    no = asyncio.run(during(client, guard_with(client, console_guest=260), "/nodes/node5/lxc/260/status/current", lambda: client.status.update({"260": "stopped"})))
    assert no and no["check"] == "console_guest_missing"


# ---- question 3: not_managed ----

REASONS = [({"unprivileged": 0}, "privileged"), ({"unprivileged": None}, "privileged"), ({"Unprivileged": 1}, "privileged"), ({"features": "nesting=1,keyctl=1"}, "feature"), ({"features": "mount=nfs"}, "feature"),
           ({"features": "nesting=maybe"}, "feature"), ({"features": "newthing=1"}, "feature"), ({"hookscript": "local:snippets/x"}, "hookscript"), ({"hookscript": ""}, "hookscript"), ({"dev0": "/dev/fuse"}, "device"),
           ({"dev": "x"}, "device"), ({"lxc": [["lxc.environment", "canary"]]}, "raw_lxc"), ({"lxc": "x"}, "raw_lxc"), ({"lxc.apparmor.profile": "canary"}, "raw_lxc"), ({"newoption": "canary"}, "raw_lxc"),
           ({"net0": "name=eth0,bridge=vmbr0,type=phys"}, "raw_lxc"), ({"net0": "x"}, "raw_lxc"), ({"rootfs": "/srv/x"}, "bind_mount"), ({"rootfs": None}, "bind_mount"), ({"mp0": "/srv,mp=/srv"}, "bind_mount"),
           ({"mp0": "san-vm:vm-250-disk-1,mp=/a,mp=/b"}, "bind_mount"), ({"unused0": "/srv"}, "bind_mount"), ({"mp3": "/dev/sdb,mp=/srv"}, "device_mount"), ({"unused1": "/dev/sdb"}, "device_mount")]


def test_every_code_of_the_policy_is_tried():
    assert {code for _, code in REASONS} == set(lxcpolicy.CODES)


@pytest.mark.parametrize("where", ["now", "pending"])
@pytest.mark.parametrize("more, code", REASONS)
def test_each_reason_on_all_fourteen_routes_and_in_check(lab, monkeypatch, where, more, code):  # noqa: F811
    bad = {k: v for k, v in {**GOOD, **more}.items() if v is not None}
    mine = {"current": bad if where == "now" else GOOD, "later": bad}
    plain = lab.over
    lab.up.override = lambda path, params: (200, {"data": mine["current" if "current" in params else "later"]}) if path == CONFIG else plain(path, params)
    blocks = lxcpolicy.blocks(mine["current"], mine["later"])
    assert blocks[0]["code"] == code and blocks[0]["pending"] is (where == "pending")
    shapes = every_shape("a" * 40)
    assert [s[0] for s in shapes] == list(fwwrite.OPS) and len(shapes) == 14
    for op, method, tail, body, _ in shapes:
        for r in (lab.do(method, tail, body, CT), lab.do("POST", "/check", check_body(op, tail, body), CT)):
            assert (r.status_code, r.json()["error"], r.json()["blocks"]) == (409, "not_managed", blocks), op
            assert "canary" not in r.text
    lines = lab.audit()
    assert lab.sent() == [] and len(lines) == 28 and "canary" not in json.dumps(lines)
    assert {x["params"]["guard"] for x in lines if x["phase"] == "attempt"} == {"not_managed"}
    assert {(x["result"]["status"], x["result"]["guard"]) for x in lines if x["phase"] == "result"} == {(409, "not_managed")}


@pytest.mark.parametrize("answer", [httpx.ReadTimeout("x"), 500, 403, 401, "garbage", []])
def test_a_config_without_an_answer(lab, answer):  # noqa: F811
    lab.paths = {CONFIG: answer}
    for op, method, tail, body, _ in every_shape("a" * 40):
        assert lab.do(method, tail, body, CT).status_code in (409, 502, 503, 504)
        assert lab.do("POST", "/check", check_body(op, tail, body), CT).status_code in (409, 502, 503, 504)
    assert lab.sent() == []


@pytest.mark.parametrize("stated", [None, 250])
@pytest.mark.parametrize("backend", [{}, {"nftables": 1}])
def test_overvisors_own_container_is_named_before_not_managed_and_the_backend(make_lab, stated, backend):  # noqa: F811
    lab = make_lab(console_guest=stated)  # noqa: F811
    lab.paths = {CONFIG: {**GOOD, "unprivileged": 0}, "/nodes/node5/firewall/options": {**backend, "digest": "x"}, INTERFACES[CT]: answer_of(CT, OURS)}
    for op, method, tail, body, _ in every_shape("a" * 40):
        for r in (lab.do(method, tail, body, CT), lab.do("POST", "/check", check_body(op, tail, body), CT)):
            assert (r.status_code, r.json()["error"], r.json()["check"]) == (409, "lockout_guard", "console_guest")
    lab.clock.t += 100
    assert lab.c.get(lab.url("", CT)).json()["data"]["write_blocked"]["check"] == "console_guest" and lab.sent() == []


# ---- question 3: the allow-list is what the routes send ----

class Recorder:
    def __init__(self):
        self.calls = []

    async def call(self, record, method, path, params=None, **_):
        form = {k: pve_ops.form_value(v) if hasattr(pve_ops, "form_value") else str(v) for k, v in (params or {}).items() if v is not None}
        lxcpolicy.check_call(method, path, form)
        self.calls.append((method, path.partition("/lxc")[2], frozenset(form)))


FULL_RULE = {k: "x" for k in pve_ops.FW_RULE} | {"enable": True}
AT = ("node5", "lxc", 250)


def everything_sent():
    r, d = Recorder(), "a" * 40

    async def run():
        await pve_ops.fw_options_set(r, None, AT, {k: "x" for k in pve_ops.FW_OPTIONS}, [], d)
        await pve_ops.fw_options_set(r, None, AT, {}, ["enable"], d)
        await pve_ops.fw_rule_add(r, None, AT, FULL_RULE)
        await pve_ops.fw_rule_edit(r, None, AT, 3, FULL_RULE, d)
        await pve_ops.fw_rule_edit(r, None, AT, 3, {"type": "in", "action": "DROP", "enable": False}, d)
        await pve_ops.fw_rule_move(r, None, AT, 3, 1, d)
        await pve_ops.fw_rule_delete(r, None, AT, 3, d)
        await pve_ops.fw_alias_add(r, None, AT, "shop", "10.20.0.1", "x")
        await pve_ops.fw_alias_edit(r, None, AT, "shop", "10.20.0.1", "x", "store", d)
        await pve_ops.fw_alias_delete(r, None, AT, "shop", d)
        await pve_ops.fw_ipset_add(r, None, AT, "members", "x")
        await pve_ops.fw_ipset_edit(r, None, AT, "members", "team", "x", d)
        await pve_ops.fw_ipset_delete(r, None, AT, "members")
        await pve_ops.fw_entry_add(r, None, AT, "members", "2001:db8::/32", True, "x")
        await pve_ops.fw_entry_edit(r, None, AT, "members", "2001:db8::/32", False, "x", d)
        await pve_ops.fw_entry_delete(r, None, AT, "members", "2001:db8::/32", d)
    asyncio.run(run())
    return r.calls


def test_the_allow_list_is_exactly_what_is_sent():
    """No firewall row of CALLS is unused, and none allows a parameter that no function sends."""
    calls, rows = everything_sent(), [c for c in lxcpolicy.CALLS if "firewall" in c[1].pattern]
    used = {i: set() for i in range(len(rows))}
    for method, path, names in calls:
        hit = [i for i, (m, pattern, allowed) in enumerate(rows) if m == method and pattern.fullmatch(path) and names <= allowed]
        assert len(hit) == 1, (method, path, names)
        used[hit[0]] |= names
    assert [used[i] for i in used] == [set(allowed) for _, _, allowed in rows]


@pytest.mark.parametrize("name", ["force", "pos", "log_ratelimit", "icmp-type", "ipfilter", "log_level_in", "log_level_out", "skiplock", "unprivileged"])
def test_nothing_else_beside_it(name):
    for method, path, names in everything_sent():
        with pytest.raises(ValueError):
            lxcpolicy.check_call(method, f"/nodes/node5/lxc{path}", {**{n: "1" for n in names}, name: "1"})


@pytest.mark.parametrize("method, tail", [("POST", "/firewall/options"), ("DELETE", "/firewall/options"), ("PUT", "/firewall/rules"), ("POST", "/firewall/rules/0"), ("DELETE", "/firewall/rules/123456"), ("PUT", "/firewall/ipset/members"),
                                          ("DELETE", "/firewall"), ("GET", "/firewall/options"), ("POST", "/firewall/ipset/members/x/y"), ("PUT", "/firewall/ipset/members/x/y"), ("DELETE", "/firewall/ipset/1x"), ("PUT", "/firewall/log")])
def test_no_other_firewall_path(method, tail):
    with pytest.raises(ValueError):
        lxcpolicy.check_call(method, f"/nodes/node5/lxc/250{tail}", {})


# ---- question 4: the cache ----

def test_who_waits_with_patience_does_not_get_the_value_from_before_a_change():
    """Not asked after the change, but served after it: the patience ends later. Its own except branch for PveUnreachable looks at the entry again."""
    async def run():
        t, asked = [0.0], []
        cache, gate = Cache(clock=lambda: t[0], wall=lambda: t[0]), asyncio.Event()

        async def fetch():
            asked.append(1)
            if len(asked) == 2:  # the fetch that is on its way when the change comes
                await gate.wait()
            return f"read {len(asked)}"
        await cache.get("k", 5, fetch)
        t[0] = 6
        waits = asyncio.ensure_future(cache.get("k", 5, fetch, patience=0.05))
        await asyncio.sleep(0.01)
        cache.invalidate(lambda k: True)  # a write has ended
        r = await asyncio.wait_for(waits, 5)
        kept = cache.peek("k")
        gate.set()
        await asyncio.sleep(0)
        return r.value, kept.value if kept else None
    got, kept = asyncio.run(run())
    assert kept in (None, "read 3")  # nothing from before it is stored
    assert got == "read 3"


def test_nobody_who_asks_after_a_change_gets_or_keeps_what_was_read_before_it():
    """Every order of: an old value or none, patience or none, the change before or after the patience ran out, the old fetch ending first or last."""
    async def one(held, patience, late, first):
        t = [0.0]
        cache, old_gate, new_gate = Cache(clock=lambda: t[0], wall=lambda: t[0]), asyncio.Event(), asyncio.Event()

        async def gated(gate, v):
            await gate.wait()
            return v

        async def now():
            return "before"
        if held:
            await cache.get("k", 5, now)
            t[0] = 6
        early = asyncio.ensure_future(cache.get("k", 5, lambda: gated(old_gate, "before"), patience=patience))
        await asyncio.sleep(0.02 if late else 0)
        cache.invalidate(lambda k: k == "k")
        asked = asyncio.ensure_future(cache.get("k", 5, lambda: gated(new_gate, "after"), patience=patience))
        await asyncio.sleep(0.02)
        assert not asked.done()  # there is nothing it could be given
        for gate in ((old_gate, new_gate) if first else (new_gate, old_gate)):
            gate.set()
            await asyncio.sleep(0.005)
        assert (await asked).value == "after" and cache.peek("k").value == "after" and not cache._inflight
        await early

    async def run():
        for held in (True, False):
            for patience in (None, 0.01):
                for late in (True, False):
                    for first in (True, False):
                        await one(held, patience, late, first)
    asyncio.run(run())


def test_the_containers_policy_answer_is_dropped_with_the_guests_other_answers():
    """`vm:fwmanaged:…` ends as writes.invalidate_guest and fwwrite.drop expect it."""
    import inspect

    from app import fwview
    keys = re.findall(r'k\.cached\(f"(vm:[^"]+)"', inspect.getsource(fwview))
    assert "vm:fwmanaged:{node}:{vmid}" in keys and all(k.startswith("vm:") and k.endswith((":{vmid}", ":{id_}")) for k in keys)
