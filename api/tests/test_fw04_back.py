# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4, fix round 1: the check after a change opens new connections and judges the doors once more, and Overvisor takes back only
its own change, only when that opens a door again and closes none. The findings themselves are in test_fw04_api_review.py; these are the cases around them."""
import asyncio
import json
import time
from urllib.parse import parse_qsl

import certifi
import httpx
import pytest

from app import fwview, fwwatch
from app.config import tls_context
from app.pve import PveClient, single
from tests.fwlab4 import ADMINS, doors, make_doors, shut  # noqa: F401  (fixtures)
from tests.test_fw02_write import make_lab  # noqa: F401
from tests.test_fw04_api_review import DROP_SSH, Node, ended
from tests.test_fw04_contract import DARK, RULE, WATCHES, request, watch_is
from tests.test_fw04_watch import FILE, a_while, change, no_undo, plain, state, stop, undone_heals, wait  # noqa: F401  (`state`: a fixture)

SSH = {"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "22", "source": ADMINS}
WEB = {**SSH, "dport": "8006"}


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    for k in ("STEP", "WAIT", "JUDGE_AGAIN"):
        monkeypatch.setattr(fwwatch, k, 0.01)


def meanwhile(lab, what):
    """Somebody else does this in Proxmox after the last look at the lists, and before Overvisor's change arrives."""
    def hook(q):
        if q.method != "GET":
            lab.up.hook = None
            what(lab.dc)
    lab.up.hook = hook


def no_admins(dc):
    """The admins' network leaves the set `management`: Proxmox's own rules and rule 0 of the example let them in no more."""
    dc["entries"]["management"].pop(0)


def judged(lab, n=1):
    """Until the doors were judged so many times more: each time asks for the storages once."""
    def count():
        return len([c for c in lab.up.calls if c.url.path == "/api2/json/storage"])
    first, end = count(), time.monotonic() + 8
    while count() < first + n and time.monotonic() < end:
        time.sleep(0.01)
    assert count() >= first + n
    time.sleep(0.05)


def time_is_over(lab):
    lab.clock.t += fwwatch.WATCH_FOR


# ---- 1: new connections ----

def test_no_probe_uses_a_connection_twice():
    """A real server. The client of the pages keeps its connection and gets answers although the port takes no new one; every look and every read of the check opens one, and
    finds the port closed."""
    async def run():
        async with Node() as node:
            client = PveClient((node.url,), "a@b!c", "x", tls_context(certifi.where()))
            probe = single(client, node.url)
            watch = fwwatch.Watch(fwwatch.Kit("acme-lab", {node.url: probe}, None, None, None, time.time, None, None))
            assert await client.get("/cluster/status") and await client.get("/cluster/status") and node.taken == 1
            for i in range(3):
                assert (await watch.look(["node1"])).failed == [] and node.taken == 2 + i
            assert await asyncio.gather(*(probe.get("/cluster/status") for _ in range(4))) and node.taken == 8
            node.close()
            for _ in range(2):
                assert (await watch.look(["node1"])).silent == [node.url.removeprefix("http://")]
            assert await client.get("/cluster/status") and node.taken == 8  # the old connection says that all is well
            await probe.aclose()
            await client.aclose()
    asyncio.run(run())


def test_a_probe_has_the_same_rules_for_tls():
    client = PveClient(("https://10.20.0.21:8006",), "a@b!c", "x", tls_context(certifi.where()))
    probe = single(client, "https://10.20.0.21:8006")
    pool = probe._http._transport._pool
    assert probe._http is not client._http and pool._ssl_context is client._http._transport._pool._ssl_context and pool._ssl_context.check_hostname and pool._max_keepalive_connections == 0


# ---- 2: a door was not open before ----

def test_a_repair_is_not_taken_back_after_a_restart_either(make_doors):  # noqa: F811
    lab = shut(make_doors())
    assert request(lab, "cluster_rule_delete", tail="/rules/0").status_code == 200
    assert json.loads((lab.state / FILE).read_text())["shut"] == ["the admins to SSH: not open on node1, node2, node3, node4"]
    n = stop(lab)
    lab = make_doors()
    lab.cut("node4")
    watch_is(wait(lab, "changed"), WATCHES["not open before"], op="cluster_rule_delete")
    assert len(lab.up.writes) == n


# ---- 3, 6: turning off ----

def test_off_when_no_node_has_quorum_is_tried_as_before(doors):  # noqa: F811
    doors.cut("node3", "node4", "node5", quorate=0)
    doors.up.broken.clear()
    doors.up.hook = lambda q: httpx.Response(500, json={"data": None, "message": "no quorum!"}) if q.method != "GET" else None
    r = request(doors, "enable")
    assert r.status_code == 502 and "no quorum!" in r.json()["detail"] and len(doors.sent()) == 1


def test_off_when_the_node_goes_away_before_the_call(doors):  # noqa: F811
    """It said that it has quorum, and then it cannot be connected to: nothing was sent, so the others are asked."""
    tried = []

    def hook(q):
        if q.method != "GET":
            tried.append(q.url.host)
            if len(tried) == 1:
                raise httpx.ConnectError("refused", request=q)
    doors.up.hook = hook
    assert request(doors, "enable").status_code == 200 and doors.dc["options"]["enable"] == 0 and len(tried) == 2


def test_off_when_the_answer_is_lost_is_not_sent_twice(doors):  # noqa: F811
    def hook(q):
        if q.method != "GET":
            raise httpx.ReadTimeout("x", request=q)
    doors.up.hook = hook
    assert request(doors, "enable").status_code == 504 and len(doors.sent()) == 1


def test_off_when_nobody_answers(doors):  # noqa: F811
    doors.cut("node1", "node2", "node4", "node5")
    r = request(doors, "enable")
    assert r.status_code == 503 and doors.sent() == []


# ---- 4: before the call ----

@pytest.mark.parametrize("what", [
    lambda dc: dc["aliases"][0].update(cidr="10.20.77.0/24"), lambda dc: dc["entries"]["management"].pop(), lambda dc: dc["group_rules"]["webservers"].pop(), lambda dc: dc["options"].update(log_level_in="info"),
    lambda dc: dc["ipsets"][0].update(comment="Other"), lambda dc: dc["groups"].append({"group": "new"}) or dc["group_rules"].update(new=[]), lambda dc: dc["rules"].append(dict(SSH))])
@pytest.mark.parametrize("op", ["cluster_rule_add", "group_add"])
def test_every_list_of_the_cluster_is_compared(doors, monkeypatch, op, what):  # noqa: F811
    from app import fwdoors
    look = fwdoors.Doors.look

    async def later(self, rows):
        got = await look(self, rows)
        what(doors.dc)
        return got
    monkeypatch.setattr(fwdoors.Doors, "look", later)
    r = request(doors, op)
    assert (r.status_code, r.json()["error"]) == (409, "changed") and doors.sent() == [] and doors.watch() is None, r.text


# ---- 4: after the call ----

def test_both_changes_together_close_a_door(doors):  # noqa: F811
    """The admins get in by a rule and by the set. Overvisor deletes the rule while somebody empties the set: each alone is good. Overvisor's is taken back."""
    doors.dc["rules"].insert(0, dict(SSH))
    before = plain(doors.dc)
    meanwhile(doors, no_admins)
    change(doors, "cluster_rule_delete", "/rules/0")
    w = wait(doors, "undone", "changed", "passed", "interrupted", "undo_failed")
    assert (w["state"], w["failed"], w["steps"]) == ("undone", ["the admins to SSH: not open on node1, node2, node3, node4"], []) and plain(doors.dc)["rules"] == before["rules"], w
    assert len(doors.sent()) == 2 and [x["phase"] for x in doors.audit() if x["route"] == "firewall_undo"] == ["attempt", "result"]


def test_turning_on_while_somebody_closes_a_door(doors):  # noqa: F811
    doors.dc["options"]["enable"] = 0
    meanwhile(doors, lambda dc: dc["rules"].insert(0, dict(DROP_SSH)))
    change(doors, "enable", over={"enable": True})
    assert wait(doors, "undone", "changed", "passed")["state"] == "undone" and doors.dc["options"]["enable"] == 0 and DROP_SSH in doors.dc["rules"]


def test_a_door_that_somebody_else_closed(doors):  # noqa: F811
    """Taking back Overvisor's change would not open it. The nodes are looked at until the end, and then it is said."""
    doors.dc["rules"].insert(0, dict(SSH))

    def close(dc):
        no_admins(dc)
        next(a for a in dc["aliases"] if a["name"] == "office").update(cidr="10.20.77.0/24")
    meanwhile(doors, close)
    change(doors)
    judged(doors, 3)
    assert doors.watch()["state"] == "running" and doors.watch()["failed"] == WATCHES["closed by another change"]["failed"]
    time_is_over(doors)
    watch_is(wait(doors, "changed", "passed", "undone"), WATCHES["closed by another change"])
    no_undo(doors)


def test_and_opens_it_again(doors):  # noqa: F811
    gone = []
    meanwhile(doors, lambda dc: gone.append(dc["entries"]["management"].pop(0)))
    change(doors)
    judged(doors, 3)
    assert doors.watch()["failed"]
    doors.dc["entries"]["management"].insert(0, *gone)
    end = time.monotonic() + 5
    while doors.watch()["failed"] and time.monotonic() < end:  # a judgement may have begun before
        time.sleep(0.01)
    assert doors.watch()["failed"] == [] and doors.watch()["state"] == "running"
    time_is_over(doors)
    watch_is(wait(doors, "changed", "passed", "undone"), WATCHES["passed"])


def test_the_opposite_would_close_another_door(doors):  # noqa: F811
    """SSH is closed by both together, but Overvisor's change is also the only thing that lets the admins in to port 8006."""
    doors.dc["rules"][:2] = [dict(SSH)]  # the rule that is edited: from SSH to 8006
    meanwhile(doors, no_admins)
    change(doors, "cluster_rule_edit", "/rules/0", {"rule": {**WEB, "enable": True}})
    judged(doors, 3)
    time_is_over(doors)
    w = wait(doors, "changed", "passed", "undone")
    assert w["state"] == "changed" and w["failed"] == ["the admins to SSH: not open on node1, node2, node3, node4"], w
    no_undo(doors)


def test_somebody_changes_a_list_right_before_the_opposite(doors, monkeypatch):  # noqa: F811
    """The opposite was judged on lists that are not there any more: it is judged again, and then it opens nothing."""
    doors.dc["rules"].insert(0, dict(SSH))
    meanwhile(doors, no_admins)
    lists, seen = fwwatch.Watch.lists, []

    async def later(self, endpoint):
        if not seen:
            seen.append(1)
            doors.dc["entries"]["management"].insert(0, {"cidr": ADMINS})
        return await lists(self, endpoint)
    monkeypatch.setattr(fwwatch.Watch, "lists", later)
    change(doors, "cluster_rule_delete", "/rules/0")
    end = time.monotonic() + 5
    while not seen and time.monotonic() < end:
        time.sleep(0.01)
    judged(doors, 2)
    time_is_over(doors)
    assert seen and wait(doors, "passed", "undone", "changed")["state"] == "passed"
    no_undo(doors)


# ---- 4: the judgement itself fails ----

@pytest.mark.parametrize("op, over", [("cluster_rule_add", {}), ("enable", {"enable": True})])
def test_the_doors_cannot_be_read(doors, op, over):  # noqa: F811
    """That takes nothing back, also not turning on, without which every door would be open. And it is not `passed`."""
    if op == "enable":
        doors.dc["options"]["enable"] = 0
    broken = {"/nodes/node3/firewall/rules": 500}
    doors.up.hook = lambda q: doors.paths.update(broken) if q.method != "GET" else None
    change(doors, op, over=over)
    judged(doors, 4)
    time_is_over(doors)
    w = wait(doors, "interrupted", "undone", "passed", "changed")
    assert w["state"] == "interrupted" and w["steps"] == [] and "it cannot be told whether every door is open: node1, " in w["detail"], w
    no_undo(doors)


@pytest.fixture
def judge(monkeypatch):
    """How the judgements go: the first ones as told, then the real one."""
    from app import fwdoors
    first, real = [], fwdoors.Doors.judge

    async def one(self, rows, back):
        if first:
            how = first.pop(0)
            if isinstance(how, Exception):
                raise how
            await asyncio.sleep(how)
        return await real(self, rows, back)
    monkeypatch.setattr(fwdoors.Doors, "judge", one)
    return first


def test_it_fails_once_and_is_tried_again(doors, judge):  # noqa: F811
    judge[:] = [httpx.DecodingError("bad gzip"), OSError()]
    change(doors)
    time_is_over(doors)
    assert wait(doors, "passed", "interrupted")["state"] == "passed" and judge == []


def test_the_judgement_fails_every_time(doors, judge):  # noqa: F811
    judge[:] = [RuntimeError("something nobody thought of")] * 100_000
    change(doors)
    time_is_over(doors)
    a_while(doors)
    assert doors.watch()["state"] == "running"  # it is still tried, and the end is not `passed`
    doors.clock.t += fwwatch.LATE
    watch_is(wait(doors, "interrupted", "passed"), WATCHES["doors not read"])
    no_undo(doors)


def test_a_node_is_cut_off_while_the_doors_are_read(doors, judge):  # noqa: F811
    """The looks do not wait for a judgement that takes long."""
    judge[:] = [30]
    change(doors)
    undone_heals(doors)
    doors.cut("node4")
    start = time.monotonic()
    assert wait(doors, "undone")["steps"] == [] and time.monotonic() - start < 5


def test_one_that_takes_too_long_is_given_up_and_tried_again(doors, judge, monkeypatch):  # noqa: F811
    monkeypatch.setattr(fwwatch, "JUDGE_FOR", 2)
    judge[:] = [30]
    change(doors)
    time_is_over(doors)
    assert wait(doors, "passed", "interrupted")["state"] == "passed" and judge == []


def test_it_takes_too_long(doors, judge, monkeypatch):  # noqa: F811
    monkeypatch.setattr(fwwatch, "JUDGE_FOR", 0.05)
    judge[:] = [30] * 1000
    change(doors)
    time_is_over(doors)
    a_while(doors)
    assert doors.watch()["state"] == "running"  # and not `passed`
    doors.clock.t += fwwatch.LATE
    watch_is(wait(doors, "interrupted", "passed"), WATCHES["doors not read"])
    no_undo(doors)


# ---- a node is cut off, and somebody has changed another list since ----

def test_the_opposite_still_closes_nothing(doors):  # noqa: F811
    change(doors)
    doors.dc["aliases"].append({"name": "extra", "cidr": "10.20.0.99"})
    undone_heals(doors)
    doors.cut("node4")
    assert wait(doors, "undone", "changed")["state"] == "undone" and len(doors.dc["rules"]) == 5


@pytest.mark.parametrize("restart", [False, True])
def test_the_opposite_would_close_a_door_now(make_doors, restart):  # noqa: F811
    """Overvisor's rule is what lets the admins in to SSH since somebody has emptied the set. After a restart nobody can tell, which is the same."""
    lab = make_doors()
    change(lab, over={"rule": {**SSH, "enable": True}})
    if restart:
        stop(lab)
        lab = make_doors()
        lab.dc["aliases"].append({"name": "extra", "cidr": "10.20.0.99"})
    else:
        no_admins(lab.dc)
    lab.cut("node4")
    w = wait(lab, "changed", "undone")
    assert w["state"] == "changed" and "may close a door" in w["detail"] and w["steps"][2]["text"] == fwwatch.FIND, w
    no_undo(lab)


def test_somebody_turned_it_off_in_proxmox(doors):  # noqa: F811
    """No rule closes anything any more."""
    change(doors)
    doors.dc["options"]["enable"] = 0
    doors.cut("node4")
    assert wait(doors, "superseded", "undone", "changed")["state"] == "superseded"
    no_undo(doors)


# ---- 5, 9 ----

def test_an_error_in_the_check_itself(doors, monkeypatch, caplog):  # noqa: F811
    def no(*_):
        raise RuntimeError("something nobody thought of")
    over = fwwatch.Watch.over
    monkeypatch.setattr(fwwatch.Watch, "over", no)
    change(doors)
    time_is_over(doors)
    w = wait(doors, "interrupted")
    assert "failed in Overvisor itself" in w["detail"] and w["steps"] == [] and "RuntimeError" in caplog.text
    monkeypatch.setattr(fwwatch.Watch, "over", over)
    assert request(doors, "cluster_options").status_code == 200


def lost(lab, later=None):
    """No answer comes to the change, and Proxmox makes it later, or never."""
    def hook(q):
        if q.method != "GET":
            lab.up.hook = None
            if later is not None:
                later.append((q.method, q.url.path.removeprefix("/api2/json"), dict(parse_qsl(q.content.decode()))))
            raise httpx.ReadTimeout("x", request=q)
    lab.up.hook = hook
    assert request(lab, "cluster_rule_add").status_code == 504


def test_it_was_never_made(doors):  # noqa: F811
    lost(doors)
    time_is_over(doors)
    watch_is(wait(doors, "changed", "passed"), WATCHES["not there"])


def test_it_arrives_late(doors):  # noqa: F811
    """A node fails before the change is there. It is not left alone, but taken back when it comes."""
    later = []
    lost(doors, later)
    doors.cut("node4")
    end = time.monotonic() + 5
    while not (w := doors.watch())["detail"] and time.monotonic() < end:
        time.sleep(0.01)
    assert w["state"] == "undo_waiting" and "it may still arrive" in w["detail"]
    assert doors.up.cluster.write(*later[0])[0] == 200 and len(doors.dc["rules"]) == 6
    undone_heals(doors)
    assert wait(doors, "undone", "changed")["state"] == "undone" and len(doors.dc["rules"]) == 5


def test_a_change_that_set_what_was_there(doors):  # noqa: F811
    """It is there, so it passes."""
    old = {k: v for k, v in doors.dc["rules"][1].items() if k in RULE}
    change(doors, "cluster_rule_edit", "/rules/1", {"rule": {**old, "enable": True}})
    time_is_over(doors)
    assert wait(doors, "passed", "changed")["state"] == "passed"


# ---- 11 ----

def test_the_reads_of_the_guests_go_side_by_side(doors, monkeypatch):  # noqa: F811
    get, now, most = httpx.AsyncClient.get, {"all": 0, "251": 0}, {"all": 0, "251": 0}

    async def slow(self, url, **kw):
        keys = ["all"] * ("/qemu/" in str(url) or "/lxc/" in str(url)) + ["251"] * ("/qemu/251/" in str(url))
        for k in keys:
            now[k] += 1
            most[k] = max(most[k], now[k])
        try:
            await asyncio.sleep(0.005)
            return await get(self, url, **kw)
        finally:
            for k in keys:
                now[k] -= 1
    monkeypatch.setattr(httpx.AsyncClient, "get", slow)
    assert request(doors, "cluster_options", True).status_code == 200
    assert 12 <= most["all"] <= fwview.GUEST_READS + 2 and most["251"] >= 4, most  # and Overvisor's own guest beside them


def test_the_lists_with_a_change_and_without_it():
    """What is inside a set or group goes with its name."""
    base = {"options": {"enable": 1, "digest": "a"}, "rules": [dict(SSH)], "groups": [{"group": "web"}], "aliases": [], "ipsets": [{"name": "old"}], "group_rules": {"web": [dict(WEB)]},
            "entries": {"old": [{"cidr": "10.20.0.1"}]}}
    from app.fwcluster import GroupAdd
    from app.fwwrite import IpsetEdit, NamedDelete
    rename = fwwatch.of_object("ipset_edit", {"name": "old"}, IpsetEdit(digest="a", comment=None, rename="new"), base)
    after = {**base, "ipsets": [{"name": "new"}], "entries": {"new": base["entries"]["old"]}}
    assert fwwatch.with_list(after, rename, rename.was) == base and fwwatch.shapes(fwwatch.with_list(base, rename, rename.after)) == fwwatch.shapes(after)
    add = fwwatch.of_object("group_add", {}, GroupAdd(digest="a", name="more", comment=None), base)
    after = {**base, "groups": [{"group": "more"}, {"group": "web"}], "group_rules": {**base["group_rules"], "more": []}}
    assert fwwatch.with_list(after, add, add.was) == base and fwwatch.mark(fwwatch.shapes(fwwatch.with_list(base, add, add.after))) == fwwatch.mark(fwwatch.shapes(after))
    gone = fwwatch.of_object("ipset_delete", {"name": "old"}, NamedDelete(digest="a", confirm="old"), {**base, "entries": {"old": []}})
    assert fwwatch.with_list({**base, "ipsets": [], "entries": {}}, gone, gone.was) == {**base, "entries": {"old": []}}
    on = fwwatch.of_options("enable", "", {"digest": "a"}, "enable", 1, "")
    assert fwwatch.with_list({**base, "options": {"enable": 1, "log_ratelimit": "enable=1"}}, on, on.was)["options"] == {"log_ratelimit": "enable=1"}


# ---- the steps for a person, and the guests that go dark ----

def step(w):
    """What the steps say of Proxmox. While it runs they are in `by_hand`."""
    steps = w["steps"] or w["by_hand"]
    assert [s["command"] for s in steps] == [fwwatch.STOP["command"], fwwatch.QUORUM["command"], None, fwwatch.START["command"]], w
    return steps[2]["text"].removeprefix("In Proxmox, Datacenter, Firewall: ")


def until(lab, want):
    end = time.monotonic() + 5
    while (got := step(lab.watch())) != want and time.monotonic() < end:
        time.sleep(0.01)
    assert got == want


OPEN_22 = {"type": "in", "action": "ACCEPT", "enable": 0, "proto": "tcp", "dport": "22", "source": "10.20.9.0/28"}
R9090 = "IN ACCEPT -source dc/office -p tcp -dport 9090"


def test_the_steps_follow_the_rule(doors):  # noqa: F811
    change(doors)
    until(doors, f"delete the rule {R9090}, now rule 0.")
    doors.dc["rules"].insert(0, dict(OPEN_22))
    until(doors, f"delete the rule {R9090}, now rule 1.")
    mine = doors.dc["rules"].pop(1)
    until(doors, f"delete the rule {R9090}, which is not in the list now.")
    doors.dc["rules"][:0] = [mine, dict(mine)]
    until(doors, f"delete the rule {R9090}.")  # which of the two cannot be told
    doors.dc["rules"].pop(0)
    until(doors, f"delete the rule {R9090}, now rule 0.")
    doors.paths["/cluster/firewall/rules"] = 500
    until(doors, f"delete the rule {R9090}.")


@pytest.mark.parametrize("op, tail, over, first, later", [
    ("cluster_rule_edit", "/rules/1", {"rule": {**OPEN_22, "enable": False, "dport": "8006", "source": "10.20.9.0/24"}}, None, None),
    ("cluster_rule_move", "/rules/1/move", {"to": 3}, "move the rule {1}, now rule 3, back to position 1.", "move the rule {1}, now rule 4, back to position 1."),
    ("cluster_rule_delete", "/rules/3", {}, "add the rule {3} (off) again; it was rule 3.", "add the rule {3} (off) again; it was rule 3."),
    ("cluster_options", None, {}, None, None)])
def test_the_step_of_each_change(doors, op, tail, over, first, later):  # noqa: F811
    old = [fwwatch.rule_text(r) for r in doors.dc["rules"]]
    if op == "cluster_rule_edit":  # it stays open by another rule
        doors.dc["rules"].append(dict(WEB))
        new = "IN ACCEPT -source 10.20.9.0/24 -p tcp -dport 8006 (off)"
        first, later = (f"make the rule {new}, now rule {n}, what it was: {old[1]}." for n in (1, 2))
    change(doors, op, tail, over)
    now = step(doors.watch())
    if first is None:
        assert now == "set Input Policy to DROP."
        return
    first, later = (x.replace("{1}", old[1]).replace("{3}", old[3]) for x in (first, later))
    assert now == first
    doors.dc["rules"].insert(0, dict(OPEN_22))
    until(doors, later)


def test_the_steps_after_a_restart_name_no_old_position(make_doors, monkeypatch):  # noqa: F811
    lab = make_doors()
    change(lab)
    until(lab, f"delete the rule {R9090}, now rule 0.")
    stop(lab)
    monkeypatch.setattr(fwwatch, "STEP", 60)  # before the first look
    lab = make_doors()
    lab.cut("node1", "node2", "node4", "node5")
    w = lab.watch()
    assert w["state"] in fwwatch.RUNNING and step(w) == f"delete the rule {R9090}."


def test_the_steps_of_a_repair_do_not_undo_it(make_doors):  # noqa: F811
    lab = shut(make_doors())
    assert request(lab, "cluster_rule_delete", tail="/rules/0").status_code == 200
    w = lab.watch()
    assert w["state"] == "running" and w["steps"] == [] and w["by_hand"][2]["text"] == f"{fwwatch.FIND} Do not undo the last change: it opened a door."


def test_every_guest_that_goes_dark_is_named(doors):  # noqa: F811
    """While the firewall is off nothing filters, so a guest without any rule that lets something in goes dark as well."""
    for on in (0, 1):
        doors.dc["options"]["enable"] = on
        assert doors.fire(tail="/doors")["starts"]["closes"] == DARK
    doors.dc["options"]["enable"] = 0
    assert request(doors, "enable", True, over={"enable": True}).json()["closes"] == DARK
