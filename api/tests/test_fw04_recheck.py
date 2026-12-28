# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: the last check of the API before the merge. First its findings, worst first, which were strict xfails
until the last round repaired them; then what was tried around the eleven repairs and is right."""
import asyncio
import copy
import json
import time

import certifi
import httpx
import pytest

from app import fwwatch
from app.config import tls_context
from app.pve import PveClient, single
from tests import test_fw02_write
from tests.fwlab4 import doors, make_doors, shut  # noqa: F401  (fixtures)
from tests.test_fw02_write import make_lab  # noqa: F401
from tests.test_fw04_api_review import ended
from tests.test_fw04_contract import request
from tests.test_fw04_watch import EVERY, FILE, change, no_undo, plain, state, stop, undone_heals, wait  # noqa: F401  (`state`: a fixture)


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    for k in ("STEP", "WAIT", "JUDGE_AGAIN"):
        monkeypatch.setattr(fwwatch, k, 0.01)


# ---- findings ----

class ThreeAtATime:
    """A node that answers every read in 0.02 s, three at a time, as pveproxy with its three workers. The cluster has 40 groups and 40 IP sets."""
    LISTED = [{"group": f"g{i}", "name": f"s{i}"} for i in range(40)]

    async def __aenter__(self):
        self.open, self.workers = 0, asyncio.Semaphore(3)
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        self.url = f"http://127.0.0.1:{self.server.sockets[0].getsockname()[1]}"
        return self

    async def serve(self, reader, writer):
        self.open += 1
        try:
            path = (await reader.readuntil(b"\r\n\r\n")).split()[1].decode()
            async with self.workers:
                await asyncio.sleep(0.02)
            body = json.dumps({"data": {} if path.endswith("/options") else self.LISTED if path.endswith(("/groups", "/ipset")) else []}).encode()
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            await writer.drain()
            await reader.read()  # until the client closes
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            self.open -= 1
            writer.close()

    async def __aexit__(self, *_):
        self.server.close()


def with_node(what):
    async def run():
        async with ThreeAtATime() as node:
            client = PveClient((node.url,), "a@b!c", "x", tls_context(certifi.where()))
            probe = single(client, node.url)
            try:
                return await what(node, fwwatch.Watch(fwwatch.Kit("acme-lab", {node.url: probe}, None, None, None, time.time, None, None)))
            finally:
                await probe.aclose()
                await client.aclose()
    return asyncio.run(run())


# was a strict xfail: all lists are asked at once, and each one's time runs while it waits for the others
def test_the_lists_are_read_before_the_way_back_on_a_cluster_with_many_of_them(monkeypatch):
    """No read takes longer than 0.02 s, and each may take 0.25 s. Still `lists` gives up, in the same way every time, and without the lists the opposite is not sent."""
    monkeypatch.setattr(fwwatch, "LOOK_TIMEOUT", 0.25)
    assert with_node(lambda node, watch: watch.lists(node.url)) is not None


# was a strict xfail: the way back asks one address after the other while turning off waits for its turn
def test_turning_off_does_not_wait_for_every_address(doors, monkeypatch):  # noqa: F811
    """node4 is cut off, and at the others the read of the aliases hangs. Turning off needs none of that, but waits until each address has had its time."""
    monkeypatch.setattr(fwwatch, "LOOK_TIMEOUT", 0.4)
    monkeypatch.setattr(fwwatch, "WAIT", 0.5)
    get, asked = httpx.AsyncClient.get, []

    async def slow(self, url, **kw):
        if str(url).endswith("/cluster/firewall/aliases") and self._transport_for_url(httpx.URL(url))._pool._max_keepalive_connections == 0:  # the check's own clients
            asked.append(httpx.URL(url).host)
            await asyncio.sleep(30)
        return await get(self, url, **kw)
    monkeypatch.setattr(httpx.AsyncClient, "get", slow)
    change(doors)
    doors.cut("node4")
    end = time.monotonic() + 5
    while not asked and time.monotonic() < end:
        time.sleep(0.005)
    assert request(doors, "enable").status_code == 200 and doors.watch()["state"] == "superseded"
    assert len(asked) == 1, asked


# was a strict xfail: `resume` does not look at `sent`
def test_nothing_was_taken_back_is_not_said_when_it_was(make_doors):  # noqa: F811
    """The API stops right after the opposite was sent, and starts more than STILL seconds later."""
    lab = make_doors()
    change(lab)
    stop(lab, {"state": "undoing", "sent": True, "waiting_since": lab.clock.wall(), "failed": ["node4 is offline"]})
    lab.dc["rules"].pop(0)  # it arrived
    lab.clock.t += fwwatch.STILL + 60
    w = make_doors().watch()
    assert w["state"] == "interrupted" and "nothing was taken back" not in w["detail"], w


# ---- tried, and right ----

def test_no_connection_is_left_open(monkeypatch):
    """After a read of all lists, and after looks that were cut off by their time."""
    async def what(node, watch):
        pool = next(iter(watch.k.probes.values()))._http._transport._pool
        assert await watch.lists(node.url) is not None and pool.connections == []
        monkeypatch.setattr(fwwatch, "LOOK_TIMEOUT", 0.005)
        for _ in range(5):
            assert (await watch.look(["node1"])).silent
        assert pool.connections == []
        end = time.monotonic() + 3
        while node.open and time.monotonic() < end:
            await asyncio.sleep(0.01)
        return node.open
    assert with_node(what) == 0


@pytest.mark.parametrize("op, tail, over", EVERY)
def test_every_change_is_taken_back_after_a_restart(make_doors, monkeypatch, op, tail, over):  # noqa: F811
    """Then only the fingerprint of the lists in the file says that nobody has changed anything since. It must be that of what Proxmox really has after each kind of change."""
    monkeypatch.setattr(test_fw02_write, "FORBIDDEN", test_fw02_write.FORBIDDEN - {"icmp-type"})
    lab = make_doors()
    if op == "cluster_rule_edit" and tail is None:
        tail = "/rules/1"
    if op.startswith(("rule_", "group_")):  # the group is one that the nodes use
        lab.dc["rules"].append({"type": "group", "action": "webservers", "enable": 1})
    before = copy.deepcopy(lab.dc)
    change(lab, op, tail, over)
    stop(lab)
    lab = make_doors()
    undone_heals(lab)
    lab.cut("node4")
    w = ended(lab, 8)
    assert w["state"] == "undone" and plain(lab.dc) == plain(before), w


@pytest.mark.parametrize("when", ["running", "undo_waiting", "undoing"])
def test_off_and_on_again(doors, when):  # noqa: F811
    """Turned off in each state, and turned on again at once: the check of the first change sends nothing any more, and does not end the second."""
    change(doors)
    if when != "running":
        doors.cut("node4", quorate=int(when == "undoing"))
        wait(doors, when)
    change(doors, "enable")
    n = len(doors.sent())
    assert doors.watch()["state"] == "superseded"
    doors.heal()
    change(doors, "enable", over={"enable": True})
    time.sleep(0.3)
    assert len(doors.sent()) == n + 1 and doors.dc["options"]["enable"] == 1 and (doors.watch()["op"], doors.watch()["state"]) == ("enable", "running")


def test_off_with_a_lost_answer(doors):  # noqa: F811
    """It is off, but Overvisor does not know. A node is cut off then: nothing is taken back."""
    change(doors)

    def hook(q):
        if q.method != "GET":
            doors.up.hook = None
            doors.dc["options"]["enable"] = 0
            raise httpx.ReadTimeout("x", request=q)
    doors.up.hook = hook
    assert request(doors, "enable").status_code == 504
    doors.cut("node4")
    assert ended(doors, 5)["state"] == "superseded"
    no_undo(doors, 2)


@pytest.mark.parametrize("cut, repair, want", [(False, False, "passed"), (False, True, "passed"), (True, False, "changed"), (True, True, "changed")])
def test_the_file_of_the_first_version(make_doors, cut, repair, want):  # noqa: F811
    """As the first version wrote it: it does not say whether every door was open before, nor what was judged. It ends, and nothing is sent that could close a door."""
    lab = make_doors()
    if repair:
        shut(lab)
        assert request(lab, "cluster_rule_delete", tail="/rules/0").status_code == 200
    else:
        change(lab)
    n, r = stop(lab), json.loads((lab.state / FILE).read_text())
    for k in ("shut", "judged", "because", "unsure", "place"):
        r.pop(k)
    for k in ("key", "was", "at", "then"):
        r["back"].pop(k)
    (lab.state / FILE).write_text(json.dumps(r))
    lab = make_doors()
    if cut:
        lab.cut("node4")
    else:
        lab.clock.t += fwwatch.WATCH_FOR + 1
    assert ended(lab, 8)["state"] == want and len(lab.up.writes) == n
