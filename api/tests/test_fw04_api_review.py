# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: the findings of the independent review of the API, worst first. Each was a strict xfail and
lost its mark with fix round 1. The tests at the end hold what the review tried and found right."""
import asyncio
import copy
import json
import os
import time

import certifi
import httpx
import pytest

from app import fwaround, fwdoors, fwview, fwwatch
from app.config import tls_context
from app.pve import PveClient, single
from tests import pvemock
from tests.conftest import OPS_SECRET, SECRET
from tests.fwlab4 import ADMINS, doors, make_doors, shut  # noqa: F401  (fixtures)
from tests.test_fw02_write import make_lab  # noqa: F401
from tests.test_fw04_contract import request
from tests.test_fw04_watch import change, state, undone_heals, wait  # noqa: F401  (`state`: a fixture)

DROP_SSH = {"type": "in", "action": "DROP", "enable": 1, "proto": "tcp", "dport": "22", "source": ADMINS}


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(fwwatch, "STEP", 0.01)
    monkeypatch.setattr(fwwatch, "WAIT", 0.01)


def ended(lab, seconds=3.0):
    """The watch once it is over, or as it still is after so many seconds; None: there is none."""
    end = time.monotonic() + seconds
    while (w := lab.watch()) and w["state"] in fwwatch.RUNNING and time.monotonic() < end:
        time.sleep(0.01)
    return w


# ---- 1 ----

class Node:
    """A node's port 8006, without TLS. `close`: from now on no new connection gets in, and those that are open stay, as connection tracking does it."""

    def __init__(self):
        self.taken, self.tasks = 0, set()

    async def __aenter__(self):
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        self.url = f"http://127.0.0.1:{self.server.sockets[0].getsockname()[1]}"
        return self

    async def serve(self, reader, writer):
        self.taken += 1
        self.tasks.add(asyncio.current_task())
        body = b'{"data": [{"type": "cluster", "quorate": 1}, {"type": "node", "name": "node1", "online": 1}]}'
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                last = b"connection: close" in head.lower()
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n%s\r\n" % (len(body), b"Connection: close\r\n" if last else b"") + body)
                await writer.drain()
                if last:
                    break
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.CancelledError):
            pass
        writer.close()

    def close(self):
        self.server.close()  # the listener only

    async def __aexit__(self, *_):
        for t in self.tasks:
            t.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)


# was a strict xfail: every look goes over the connection from before the change
def test_the_second_check_opens_a_new_connection():
    """fwwatch.STEP is 3 s, and httpx keeps a connection for 5 s: every look goes over the one from before the change, which connection tracking lets through whatever
    the new rules say. So "every node answers on 8006" is said of nodes that nobody can reach any more."""
    async def run():
        async with Node() as node:
            client = PveClient((node.url,), "a@b!c", "x", tls_context(certifi.where()))
            watch = fwwatch.Watch(fwwatch.Kit("acme-lab", {node.url: single(client, node.url)}, None, None, None, time.time, None, None))
            assert (await watch.look(["node1"])).failed == []
            node.close()
            with pytest.raises(OSError):
                await asyncio.open_connection("127.0.0.1", int(node.url.rsplit(":", 1)[1]))
            got = await watch.look(["node1"])
            await client.aclose()
            return got, node.taken
    got, taken = asyncio.run(run())
    assert len(got.silent) == 1, (got, taken)


# ---- 2 ----

# was a strict xfail: the opposite of a repair shuts the door again
def test_the_way_back_does_not_close_a_door(doors):  # noqa: F811
    """A door was shut, and the change opened it. Another node is switched off: the opposite shuts the door again, which no request could have done."""
    shut(doors)
    assert request(doors, "cluster_rule_delete", tail="/rules/0").status_code == 200
    undone_heals(doors)
    doors.cut("node4")
    ended(doors)
    assert DROP_SSH not in doors.dc["rules"]


# ---- 3 ----

# was a strict xfail: turning off is sent to the first address, also when that node has no quorum
def test_turning_off_goes_through_a_node_that_has_quorum(doors):  # noqa: F811
    """The first address is that of a node which is alone; the other four are quorate and would take the write. The way back knows this case (`_Only`), turning off does not."""
    rows, first = pvemock.load("cluster_status"), []

    def hook(q):
        first[:] = first or [q.url.host]
        alone = q.url.host == first[0]
        if q.method != "GET" and alone:
            return httpx.Response(500, json={"data": None, "message": "cfs-lock 'domain-firewall' error: no quorum!"})
        if q.url.path.endswith("/cluster/status"):
            return httpx.Response(200, json={"data": [{**r, **({"quorate": int(not alone)} if r["type"] == "cluster" else {})} for r in rows]})
    doors.up.hook = hook
    for _ in range(2):  # not only the first time
        r = request(doors, "enable")
        if r.status_code == 200:
            break
    assert r.status_code == 200 and doors.dc["options"]["enable"] == 0, r.text


# ---- 4 ----

# was a strict xfail: only one list's digest counts between the judgement and the call
@pytest.mark.parametrize("op", ["enable", "cluster_rule_add"])
def test_a_change_in_proxmox_while_the_doors_are_judged(doors, monkeypatch, op):  # noqa: F811
    """The digest that is sent is that of one list: the options' for `enable`, and for a new rule none counts. Somebody changes another list in Proxmox after it was read."""
    doors.dc["options"]["enable"] = 0
    look, seen = fwdoors.Doors.look, []

    async def later(self, rows):  # after all was read and before anything is judged
        got = await look(self, rows)
        if not seen:
            seen.append(1)
            doors.dc["rules"].insert(0, dict(DROP_SSH)) if op == "enable" else doors.dc["options"].update(enable=1)
        return got
    over = {"enable": True} if op == "enable" else {"rule": {**DROP_SSH, "enable": True}}
    monkeypatch.setattr(fwdoors.Doors, "look", later)
    r = request(doors, op, over=over)
    assert seen and r.status_code == 409 and r.json()["error"] == "changed" and doors.sent() == [], (r.status_code, doors.dc["options"], doors.dc["rules"][0])


# ---- 5 ----

# was a strict xfail: the task ends, and the watch runs for ever
def test_an_error_that_nobody_thought_of_does_not_end_the_check(doors):  # noqa: F811
    """One answer that cannot be unpacked. The task ends with it, the watch says "running" for ever, nothing is taken back, and every later change is refused."""
    change(doors)
    seen = []

    def hook(q):
        if q.url.path.endswith("/cluster/status") and not seen:
            seen.append(1)
            raise httpx.DecodingError("bad gzip", request=q)
    doors.up.hook = hook
    while not seen:
        time.sleep(0.01)
    doors.clock.t += fwwatch.WATCH_FOR
    assert ended(doors)["state"] == "passed" and request(doors, "cluster_options").status_code == 200


# ---- 6 ----

# was a strict xfail: TimeoutError, which is a 500
def test_turning_off_while_three_addresses_are_silent(doors, monkeypatch):  # noqa: F811
    """What a closed port 8006 looks like: no answer, 3 s for each address, and 8 s for the read of the name. The times here are a hundredth of that."""
    monkeypatch.setattr(fwaround, "READ_TIMEOUT", 0.08)
    get, dark = httpx.AsyncClient.get, ("10.20.0.22", "10.20.0.24", "10.20.0.25")  # the first three of clusters.json

    async def slow(self, url, **kw):
        if httpx.URL(url).host in dark:
            await asyncio.sleep(0.03)
            raise httpx.ConnectTimeout("dropped")
        return await get(self, url, **kw)
    monkeypatch.setattr(httpx.AsyncClient, "get", slow)
    r = request(doors, "enable")
    assert r.status_code == 200, r.text


# ---- 7 ----

# was a strict xfail: another option counts as somebody else's change
def test_turning_on_is_taken_back_whatever_else_was_changed(doors):  # noqa: F811
    """Turning on cut a node off. Somebody has set another option in Proxmox meanwhile: `enable` is still what Overvisor made of it, and its opposite closes no door."""
    doors.dc["options"]["enable"] = 0
    change(doors, "enable", over={"enable": True})
    doors.dc["options"]["log_ratelimit"] = "enable=1"
    undone_heals(doors)
    doors.cut("node4")
    w = ended(doors)
    assert (w["state"], doors.dc["options"]["enable"]) == ("undone", 0), w


# ---- 8 ----

# was a strict xfail: taken back although no node loads it
def test_a_rule_made_while_the_firewall_is_off_stays(doors):  # noqa: F811
    """With the cluster's firewall off no node loads a rule, so none can have cut a node off."""
    doors.dc["options"]["enable"] = 0
    change(doors)
    n = len(doors.dc["rules"])
    doors.cut("node4")
    ended(doors, 1.0)
    assert len(doors.dc["rules"]) == n


# ---- 9 ----

# was a strict xfail: the list is not looked at before `passed`
def test_passed_is_not_said_of_a_change_that_is_not_there(doors):  # noqa: F811
    """No answer came to the change, and Proxmox never made it."""
    def hook(q):
        if q.method != "GET":
            doors.up.hook = None
            raise httpx.ReadTimeout("x", request=q)
    doors.up.hook = hook
    before = copy.deepcopy(doors.dc)
    assert request(doors, "cluster_rule_add").status_code == 504 and doors.dc == before
    doors.clock.t += fwwatch.WATCH_FOR
    assert ended(doors)["state"] != "passed"


# ---- 10 ----

# was a strict xfail: the words name the quorum
def test_the_reason_is_the_audit_when_it_is_the_audit(doors):  # noqa: F811
    """Three nodes answer and are quorate; what is missing is the audit's line. "No node with quorum answers" sends a person to the consoles instead of to a full disk."""
    change(doors)
    os.chmod(doors.audit_dir, 0o500)
    for f in doors.audit_dir.iterdir():
        os.chmod(f, 0o400)
    try:
        doors.cut("node4")
        end = time.monotonic() + 3
        while not (w := doors.watch())["steps"] and time.monotonic() < end:
            time.sleep(0.01)
    finally:
        os.chmod(doors.audit_dir, 0o700)
        for f in doors.audit_dir.iterdir():
            os.chmod(f, 0o600)
    assert w["state"] == "undo_waiting" and "audit" in w["detail"], w


# ---- 11 ----

# was a strict xfail: the words name one guest and a door
def test_a_cluster_that_is_read_too_slowly_is_told_so(doors, monkeypatch):  # noqa: F811
    """200 guests are about 1000 reads, eight at a time, in 12 s: at 0.1 s each they are never all read, and every change is refused as if a door were in doubt. Here one
    guest is slow and the limit short."""
    monkeypatch.setattr(fwview, "EVERYTHING_TIMEOUT", 0.3)
    get = httpx.AsyncClient.get

    async def slow(self, url, **kw):
        if "/251/firewall/" in str(url):
            await asyncio.sleep(1)
        return await get(self, url, **kw)
    monkeypatch.setattr(httpx.AsyncClient, "get", slow)
    r = request(doors, "cluster_options")
    assert r.status_code == 409 and doors.sent() == [] and "too long" in r.json()["detail"], r.json()["detail"]


# ---- tried, and right ----

def test_two_good_deletions_do_not_close_a_door_together(doors):  # noqa: F811
    """Rules 0 and 1 both let the admins in. Either may go, not both; while the first is checked the second waits."""
    allow = {"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "22", "source": ADMINS}
    doors.dc["entries"]["management"].pop(0)  # the admins' network: Proxmox's own rule for the set would let them in
    doors.dc["rules"][:] = [dict(allow), {**allow, "comment": "The same"}, {**allow, "dport": "8006"}]
    change(doors, "cluster_rule_delete", "/rules/0")
    assert request(doors, "cluster_rule_delete", tail="/rules/0").json()["error"] == "watch_running"
    doors.clock.t += fwwatch.WATCH_FOR
    wait(doors, "passed")
    r = request(doors, "cluster_rule_delete", tail="/rules/0")
    assert (r.status_code, r.json().get("check"), len(doors.sent())) == (409, "admin_ssh", 1), r.text[:300]


def test_no_token_anywhere(doors, caplog):  # noqa: F811
    """The answers, the log, the audit and the file of a change that Proxmox refuses to take back, with words that hold the header."""
    texts = [json.dumps(change(doors))]
    doors.up.hook = lambda q: httpx.Response(500, json={"data": None, "message": f"no: {q.headers['authorization']}"}) if q.method != "GET" else None
    doors.cut("node4")
    texts += [json.dumps(wait(doors, "undo_failed")), request(doors, "enable").text, caplog.text, *(f.read_text() for d in (doors.state, doors.audit_dir) for f in d.iterdir())]
    assert not [t for t in texts if SECRET in t or OPS_SECRET in t]


def test_the_browser_is_gone_and_the_change_is_made_and_watched(doors, monkeypatch):  # noqa: F811
    """nginx gives up after 45 s and closes its connection while the doors are judged."""
    silent = fwdoors.Doors.silent

    async def slow(self):
        await asyncio.sleep(0.3)
        return await silent(self)
    monkeypatch.setattr(fwdoors.Doors, "silent", slow)
    body = json.dumps({"digest": doors.digests()["options"], "policy_in": "REJECT"}).encode()
    doors.sign_in()
    head = {**dict(doors.c.headers), "content-type": "application/json", "content-length": str(len(body))}
    path, came = "/api/v1/firewall/options", []

    async def receive():
        came.append(1)
        if len(came) == 1:
            return {"type": "http.request", "body": body, "more_body": False}
        await asyncio.sleep(0.05)
        return {"type": "http.disconnect"}

    async def send(_):
        pass

    async def ask():
        await doors.c.app({"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "PUT", "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
                           "scheme": "http", "headers": [(k.lower().encode(), v.encode()) for k, v in head.items()], "client": (doors.c._transport.client[0], 1), "server": ("x", 80), "state": {}},
                          receive, send)
    doors.c.portal.call(ask)
    assert doors.dc["options"]["policy_in"] == "REJECT" and [x["phase"] for x in doors.audit()] == ["attempt", "checked", "result"] and doors.watch()["state"] == "running"
