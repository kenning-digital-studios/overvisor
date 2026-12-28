# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 beside LXC-01, fix round 1: the decisions on the review of the merge. A container that is silent, or that app/ctstate.py does
not ask, is "cannot tell" for the lockout guard, also when `console_guest` is set; and the guard goes by nothing that was read before the request."""
import asyncio
import ipaddress
import random

import httpx
import pytest

from app import fwguard, fwwrite, lxcpolicy
from app.cache import Cache
from app.ctstate import CtStates
from app.pve import PveHttpError, PveNoAnswer
from tests.test_fw02_fix1 import last
from tests.test_fw02_write import CT, INTERFACES, STATUS, VM, lab, make_lab, refused  # noqa: F401

OURS = "10.20.0.50"
SILENT = httpx.ReadTimeout("x")


# ---- 1. a silent container ----

@pytest.mark.parametrize("path", [STATUS[CT], INTERFACES[CT]])
@pytest.mark.parametrize("stated", [None, "outside", 251])
def test_a_silent_container_is_refused_with_any_statement(make_lab, stated, path):  # noqa: F811
    lab = make_lab(console_guest=stated)  # noqa: F811
    digest = lab.digests(CT)["options"]
    lab.paths = {path: SILENT}
    body = {"digest": digest, "set": {"dhcp": True}}
    for _ in range(4):  # the first asks and gets no answer, the others do not ask
        r = lab.do("PUT", "/options", body, CT)
        assert (r.status_code, r.json()["error"], r.json()["check"]) == (409, "lockout_guard", "console_guest_unknown")
    assert (last(lab)["status"], last(lab)["guard"], last(lab)["basis"]) == (409, "console_guest_unknown", "addresses")
    assert lab.sent() == [] and lab.fire(CT)["write_blocked"]["check"] == "console_guest_unknown"
    lab.paths = {}
    lab.clock.t += 60
    assert lab.do("PUT", "/options", body, CT).status_code == 200


@pytest.mark.parametrize("stated", ["outside", 251])
@pytest.mark.parametrize("answer", [500, 403, 401, {"data": 1}, "garbage", httpx.ConnectError("x")])
def test_errors_of_a_container_are_refused_and_the_silence_of_a_vm_passes_with_the_statement(make_lab, stated, answer):  # noqa: F811
    """The errors passed too, until it was decided that they are "cannot tell"."""
    lab = make_lab(console_guest=stated)  # noqa: F811
    lab.paths = {INTERFACES[CT]: answer}
    assert refused(lab, CT) == "console_guest_unknown"
    lab = make_lab(console_guest="outside")  # noqa: F811
    lab.paths = {INTERFACES[VM]: SILENT}
    assert refused(lab, VM) is None


def test_an_answer_with_a_key_of_that_name_is_no_silence(make_lab):  # noqa: F811
    lab = make_lab(console_guest="outside")  # noqa: F811
    lab.paths = {STATUS[CT]: {"status": "running", "silent": {"task": "x"}}, INTERFACES[CT]: 500}
    assert refused(lab, CT) == "console_guest_unknown"  # for the error
    assert lab.fire(CT)["write_blocked"]["reason"].endswith("Its addresses could not be read: read error.")


def test_the_refusal_names_the_task_when_it_is_known(make_lab):  # noqa: F811
    lab = make_lab(console_guest="outside")  # noqa: F811
    lab.paths = {INTERFACES[CT]: SILENT}
    no = lab.fire(CT)["write_blocked"]
    assert no["check"] == "console_guest_unknown" and "Proxmox gives no answer" in no["reason"] and "task" not in no["reason"]
    assert no["fix"].startswith("Try again in a moment") and "in Proxmox" in no["fix"] and "guest agent" not in no["fix"] and "console_guest" not in no["fix"]
    lab.up.cluster.new_task("node5", "vzdump", 250)
    lab.fire(CT)  # 100 s later: it is asked once more, and is silent
    lab.paths = {}  # Proxmox would answer again, but while the task runs nobody asks
    no = lab.fire(CT)["write_blocked"]
    assert no["check"] == "console_guest_unknown" and "a running task holds it (Backup)" in no["reason"]
    assert no["fix"].startswith("Wait until the task has ended") and "in Proxmox" in no["fix"]
    assert "guest agent" not in no["fix"] and "console_guest" not in no["fix"]


def test_the_refusal_of_every_firewall_names_the_task_of_the_stated_container(make_lab):  # noqa: F811
    lab = make_lab(console_guest=250)  # noqa: F811
    lab.paths = {STATUS[CT]: SILENT}
    no = lab.fire(VM)["write_blocked"]
    assert no["check"] == "console_guest_missing" and "guest 250" in no["reason"] and "Proxmox gives no answer" in no["reason"]
    lab.clock.t += 100
    lab.up.cluster.new_task("node5", "vzdump", 250)
    no = lab.fire(VM)["write_blocked"]
    assert no["check"] == "console_guest_missing" and "a running task holds it (Backup)" in no["reason"] and no["fix"].startswith("Wait until the task has ended")
    assert "correct firewall_guard.console_guest" in no["fix"]
    lab.paths = {STATUS[CT]: 500}
    lab.up.cluster.tasks.clear()
    lab.clock.t += 100
    no = lab.fire(VM)["write_blocked"]  # an error is not silence: the words as before
    assert no["reason"] == "clusters.json says that Overvisor runs on guest 250, but it could not be read whether that guest runs."
    assert no["fix"].startswith("Check guest 250 in Proxmox and try again.")


def test_a_silence_is_named_before_the_backend():
    """As every other "cannot tell" about Overvisor itself; and an address that was read decides, whatever else was not."""
    facts = dict(sources=(fwguard.network(OURS),), own={ipaddress.ip_address("172.31.255.4")}, backend="iptables")
    quiet = fwguard.Silence(None)
    assert fwguard.check6(status=None, found=[OURS], unread=None, silent=None, **facts)["check"] == "console_guest"
    for backend in ("iptables", "nftables", None):
        assert fwguard.check6(status="running", found=None, unread="no answer", silent=quiet, stated=fwguard.Stated("outside", 250, {250}, []),
                              **{**facts, "backend": backend})["check"] == "console_guest_unknown"


# ---- 2. nothing from before the request ----

class Slow:
    """Counts the open reads of a container; each is answered with what was true when it arrived, after `gate` or a moment."""
    status_timeout = list_timeout = 5.0

    def __init__(self):
        self.open, self.most, self.asked, self.state, self.hold = 0, 0, [], "stopped", None

    async def _one(self, what, got):
        self.asked.append(what)
        self.open += 1
        self.most = max(self.most, self.open)
        try:
            await (self.hold.wait() if self.hold else asyncio.sleep(0.001))
        finally:
            self.open -= 1
        return got

    async def get(self, path, params=None, *, within=None):
        return [] if path == "/cluster/tasks" else await self._one("status", {"status": self.state})

    async def agent_get(self, path, timeout):
        return await self._one("interfaces", [{"name": "eth0", "ip-addresses": [], "inet": "10.20.0.99/24"}]), None


async def turns(n=20):
    for _ in range(n):
        await asyncio.sleep(0)


def test_fresh_readers_share_a_read_that_began_after_they_asked():
    """One read is open from before. Five writes ask: they wait for it, then send one of their own between them, and never two at once."""
    async def run():
        client = Slow()
        states = CtStates(client, Cache(), lambda: 0.0)
        client.hold = asyncio.Event()
        page = asyncio.ensure_future(states.status("node5", 250))
        await turns()
        client.state = "running"
        writes = [asyncio.ensure_future(states.status("node5", 250, since=states.sent)) for _ in range(5)]
        viewer = asyncio.ensure_future(states.status("node5", 250))
        await turns()
        assert client.asked == ["status"]
        client.hold.set()
        assert (await page)["status"] == (await viewer)["status"] == "stopped"  # who only looks shares it as before
        assert {(await w)["status"] for w in writes} == {"running"}
        assert client.asked == ["status", "status"] and client.most == 1 and states._open == {}
    asyncio.run(run())


def test_a_fresh_reader_does_not_ask_a_container_that_fell_silent_while_it_waited():
    async def run():
        class Silent(Slow):
            async def get(self, path, params=None, *, within=None):
                got = await super().get(path)
                if path != "/cluster/tasks":
                    raise PveNoAnswer("x")
                return got
        client = Silent()
        states = CtStates(client, Cache(), lambda: 0.0)
        client.hold = asyncio.Event()
        page = asyncio.ensure_future(states.status("node5", 250))
        await turns()
        writes = [asyncio.ensure_future(states.status("node5", 250, since=states.sent)) for _ in range(3)] + [asyncio.ensure_future(states.interfaces("node5", 250, since=states.sent))]
        await turns()
        client.hold.set()
        got = await asyncio.gather(page, *writes, return_exceptions=True)
        assert [type(e) for e in got] == [PveNoAnswer] * 5 and client.asked == ["status"] and client.most == 1
    asyncio.run(run())


def test_the_stated_container_is_asked_once_for_its_own_check(monkeypatch):
    """The guest to be changed is the stated one: both halves of the guard need its state, and one read serves both."""
    monkeypatch.setattr(fwwrite, "own_addresses", lambda e: {ipaddress.ip_address("172.31.255.4")})
    client = Slow()
    client.state = "running"
    guard = fwwrite.Guard(client, (), (fwguard.network(OURS),), None, 250, CtStates(client, Cache(), lambda: 0.0))
    listed = [{"type": "lxc", "vmid": 250, "node": "node5"}]

    async def run():
        for _ in range(3):  # the second time nothing has to be waited for before the first read: the task list was looked at a moment ago
            client.asked.clear()
            facts = await guard.facts("node5", "lxc", 250, listed)
            assert facts["status"] == facts["console"] == "running" and client.asked == ["status", "interfaces"] and client.most == 1
    asyncio.run(run())


def test_never_two_open_reads_whoever_asks():
    """Random readers of both kinds, fresh or not, at random moments: one open read, and nobody who asks fresh gets what was read before."""
    async def run(seed):
        rnd = random.Random(seed)
        client = Slow()
        n = [0]

        async def _one(what, got, plain=client._one):
            n[0] += 1
            mine = n[0]
            await plain(what, got)
            return {"status": mine} if what == "status" else [mine]
        client._one = _one
        states = CtStates(client, Cache(), lambda: 0.0)

        async def reader():
            await asyncio.sleep(rnd.random() * 0.01)
            fresh = rnd.random() < .5
            since, began = states.sent if fresh else 0, n[0]
            got = (await states.status("node5", 250, since=since))["status"] if rnd.random() < .5 else (await states.interfaces("node5", 250, since=since))[0][0]
            assert not fresh or got > began
        await asyncio.gather(*(reader() for _ in range(25)))
        assert client.most == 1 and states._open == {}
    for seed in range(30):
        asyncio.run(run(seed))


# ---- 5. the last check before a call reads what is taken away ----

D = "a" * 40


@pytest.mark.parametrize("tail, params", [
    ("options", {"delete": "ipfilter"}), ("options", {"delete": "dhcp,ipfilter"}), ("options", {"delete": "log_level_in"}), ("options", {"delete": ""}), ("options", {"delete": "dhcp,"}),
    ("options", {"delete": "dhcp ipfilter"}), ("options", {"delete": "DHCP"}), ("options", {"delete": "digest"}),
    ("rules/0", {"type": "in", "delete": "icmp-type"}), ("rules/0", {"type": "in", "delete": "macro,icmp-type"}), ("rules/0", {"type": "in", "delete": "log_ratelimit"}),
    ("rules/0", {"type": "in", "delete": "type"}), ("rules/0", {"type": "in", "delete": "action"}), ("rules/0", {"type": "in", "delete": "enable"}), ("rules/0", {"type": "in", "delete": ""})])
def test_only_what_overvisor_takes_away_may_be_deleted(tail, params):
    with pytest.raises(ValueError):
        lxcpolicy.check_call("PUT", f"/nodes/node5/lxc/250/firewall/{tail}", {**params, "digest": D})


@pytest.mark.parametrize("tail, params", [("options", {"delete": "enable,policy_in,policy_out,dhcp,macfilter,ndp,radv"}), ("options", {"dhcp": "1"}),
                                          ("rules/0", {"type": "in", "delete": "macro,proto,source,dest,sport,dport,iface,log,comment"}), ("rules/0", {"moveto": "2"})])
def test_what_it_does_take_away_passes(tail, params):
    lxcpolicy.check_call("PUT", f"/nodes/node5/lxc/250/firewall/{tail}", {**params, "digest": D})


# ---- the guard on random answers: only more is refused than before ----

class World:
    """Proxmox at one moment: path → an answer, an error or silence."""
    status_timeout = list_timeout = 5.0

    def __init__(self):
        self.paths, self.tasks, self.asked = {}, [], []

    async def get(self, path, params=None, *, within=None):
        if path == "/cluster/tasks":
            if self.tasks is None:
                raise PveHttpError(500)
            return self.tasks
        return self._say(path)

    async def agent_get(self, path, timeout):
        got = self._say(path)
        return (None, got) if isinstance(got, str) else (got, None)

    def _say(self, path):
        self.asked.append(path)
        if isinstance(got := self.paths[path], Exception):
            raise got
        return got


def test_what_the_guard_lets_pass_after_any_silence(monkeypatch):
    """A second statement of these decisions on random containers, silences, tasks and statements, with the memory of app/ctstate.py between the requests: a
    write passes only when the state was read now, and with it either that it is stopped, or addresses that are not Overvisor's."""
    own = ipaddress.ip_address("172.31.255.4")
    monkeypatch.setattr(fwwrite, "own_addresses", lambda e: {own})
    rnd, seen = random.Random(23), {"passed": 0, "silent": 0, "not asked": 0}
    listed = [{"type": "lxc", "vmid": v, "node": "node5"} for v in (250, 260)]
    base = "/nodes/node5/lxc/250"
    for _ in range(400):
        t, world = [0.0], World()
        stated = rnd.choice([None, "outside", 260])
        guard = fwwrite.Guard(world, (), (fwguard.network(OURS),), None, stated, CtStates(world, Cache(clock=lambda: t[0]), lambda: t[0]))
        for _ in range(12):
            t[0] += rnd.choice([0, 1, 4, 11, 30, 61])
            status = rnd.choices(["running", "stopped", "silent", "error"], [6, 1, 2, 1])[0]
            address = rnd.choices(["other", "ours", "silent", "error"], [4, 3, 2, 2])[0]
            answer = {"silent": PveNoAnswer("x"), "error": PveHttpError(500)}
            world.paths = {f"{base}/status/current": answer.get(status, {"status": status}), "/nodes/node5/lxc/260/status/current": {"status": "running"},
                           f"{base}/interfaces": answer.get(address) or [{"name": "eth0", "ip-addresses": [], "inet": f"{OURS if address == 'ours' else '10.20.0.99'}/24"}]}
            world.tasks = rnd.choice([None, [], [], [{"id": "250", "type": "vzdump", "upid": "x", "user": "root@pam", "starttime": 1}]])
            world.asked.clear()
            facts = asyncio.run(guard.facts("node5", "lxc", 250, listed))
            no = guard.verdict(None, facts, "iptables", 250, listed)
            asked = {p for p in world.asked if p.startswith(base)}
            read = {p for p in asked if not isinstance(world.paths[p], PveNoAnswer)}
            if f"{base}/status/current" in read and status == "stopped":
                want = None
            elif f"{base}/interfaces" in read and address in ("other", "ours"):
                want = "console_guest" if address == "ours" else None
            else:
                want = "console_guest_unknown"
            if want == "console_guest_unknown" and f"{base}/interfaces" not in read:
                seen["silent" if asked else "not asked"] += 1
            assert (no and no["check"]) == want, (stated, status, address, asked)
            seen["passed"] += no is None
    assert min(seen.values()) > 200, seen
