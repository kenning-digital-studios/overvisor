# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: the second check after a change that reaches the nodes, and the one way back (app/fwwatch.py). The mocked
cluster keeps what is written, so "the exact opposite" is: afterwards everything is as it was, to the last field."""
import copy
import json
import os
import time
from urllib.parse import parse_qsl

import httpx
import pytest

from app import fwwatch
from tests import pvemock, test_fw02_write
from tests.fwlab4 import doors, make_doors  # noqa: F401  (fixtures)
from tests.test_fw02_write import make_lab  # noqa: F401
from tests.test_fw04_contract import REACHING, RULE, UNDO_ACTION, WATCHES, request, watch_is

FILE = "firewall-watch-acme-lab.json"


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(fwwatch, "STEP", 0.01)
    monkeypatch.setattr(fwwatch, "WAIT", 0.01)


def wait(lab, *states):
    """Until the watch is in one of these states."""
    end = time.monotonic() + 8
    while time.monotonic() < end:
        w = lab.watch()
        if w and w["state"] in states:
            return w
        time.sleep(0.01)
    raise AssertionError(f"still {lab.watch()}")


def a_while(lab, rounds=6):
    """Some more looks at the cluster; when nothing is going on, a moment in which one would show."""
    if (lab.watch() or {}).get("state") not in fwwatch.RUNNING:
        return time.sleep(0.15)
    n = len([c for c in lab.up.calls if c.url.path.endswith("/cluster/status")])
    end = time.monotonic() + 5
    while len([c for c in lab.up.calls if c.url.path.endswith("/cluster/status")]) < n + 4 * rounds and time.monotonic() < end:
        time.sleep(0.01)


def change(lab, op="cluster_rule_add", tail=None, over=None):
    r = request(lab, op, tail=tail, over=over)
    assert r.status_code == 200, r.text
    return r.json()


def undone_heals(lab):
    """The nodes come back with the first call of the opposite."""
    def hook(q):
        if q.method != "GET":
            lab.heal()
    lab.up.hook = hook


def no_undo(lab, sent=1):
    a_while(lab)
    assert len(lab.sent()) == sent and not [x for x in lab.audit() if x["route"] == "firewall_undo"]


# ---- it goes well ----

def test_it_passes(doors):  # noqa: F811
    change(doors)
    a_while(doors)
    assert doors.watch()["state"] == "running"  # not before its time
    doors.clock.t += fwwatch.WATCH_FOR
    watch_is(wait(doors, "passed"), WATCHES["passed"])
    no_undo(doors)
    assert change(doors, "cluster_options")["watch"]["state"] == "running"  # and the next one may come


def test_one_failure_is_not_two_in_a_row(doors):  # noqa: F811
    """Every other look fails."""
    change(doors)
    seen = {"n": 0}

    def hook(q):
        if q.url.host == "10.20.0.24" and q.url.path.endswith("/cluster/status"):
            seen["n"] += 1
            if seen["n"] % 2:
                raise httpx.ConnectError("refused", request=q)
    doors.up.hook = hook
    a_while(doors, 12)
    assert seen["n"] >= 6 and doors.watch()["state"] == "running"
    no_undo(doors)


def test_a_token_that_dies_after_the_change(doors):  # noqa: F811
    """The undo is sent once. The page and the audit say that it failed, and what to do by hand."""
    change(doors)
    n = len(doors.sent())
    doors.up.hook = lambda q: httpx.Response(401, json={"data": None}) if q.method != "GET" else None
    doors.cut("node4")
    w = wait(doors, "undone", "undo_failed", "changed")
    by_hand = [s["text"] for s in w["steps"]]
    assert w["state"] == "undo_failed" and "Overvisor tried once to take the change back, and Proxmox did not accept the ops token" in w["detail"], w
    assert len(by_hand) == 4 and "In Proxmox, Datacenter, Firewall" in by_hand[2]
    a_while(doors)
    assert len(doors.sent()) == n + 1
    end, = [x["result"] for x in doors.audit() if x["route"] == "firewall_undo" and x["phase"] == "result"]
    assert end["status"] == 502 and "The change was not taken back. Proxmox 401" in end["error"] and "By hand: In Proxmox, Datacenter, Firewall" in end["error"]


# ---- the exact opposite ----

DELETE = [("cluster_rule_delete", f"/rules/{i}", {}) for i in (1, 2, 3, 4)] + [("cluster_rule_delete", "/rules/0", {})]
EVERY = [("cluster_rule_add", None, {}), ("cluster_rule_edit", None, {}), ("cluster_rule_edit", "/rules/0", {"rule": {**RULE, "dport": "22"}}), ("cluster_rule_move", None, {}), ("cluster_rule_move", "/rules/3/move", {"to": 0}),
         ("cluster_rule_move", "/rules/1/move", {"to": 4}), *DELETE, ("cluster_options", None, {}), ("cluster_options", None, {"policy_in": None}), *(x[:3] for x in REACHING),
         ("entry_edit", "/ipsets/management/entries", {"digest": "$ipset:management", "cidr": "10.20.0.99", "nomatch": True, "comment": "Other"}),
         ("ipset_edit", "/ipsets/management", {"rename": None, "comment": "Other"}), ("alias_add", None, {"name": "local_network", "cidr": "10.20.0.0/24"}),
         ("rule_add", None, {}), ("rule_edit", None, {}), ("rule_move", None, {}), ("rule_delete", None, {}), ("rule_delete", "/groups/webservers/rules/0", {}), ("group_edit", None, {})]


@pytest.mark.parametrize("op, tail, over", EVERY)
def test_everything_is_as_it_was(doors, monkeypatch, op, tail, over):  # noqa: F811
    # `lab.sent()` refuses this parameter everywhere else: only the way back sends it, to restore a rule
    monkeypatch.setattr(test_fw02_write, "FORBIDDEN", test_fw02_write.FORBIDDEN - {"icmp-type"})
    doors.dc["rules"][3]["icmp-type"] = "echo-request"
    doors.dc["rules"][3]["proto"] = "icmp"
    doors.dc["rules"][3].pop("dport")
    if op == "cluster_rule_edit" and tail is None:
        tail = "/rules/1"
    if op.startswith(("rule_", "group_")):  # the group is one that the nodes use
        doors.dc["rules"].append({"type": "group", "action": "webservers", "enable": 1})
    before = copy.deepcopy(doors.dc)
    w = change(doors, op, tail, over)["watch"]
    assert doors.dc != before and w["state"] == "running"
    after, n = copy.deepcopy(doors.dc), len(doors.sent())
    undone_heals(doors)
    doors.cut("node4")
    w = wait(doors, "undone", "undo_failed", "changed")
    assert (w["state"], w["steps"], w["op"]) == ("undone", [], op), w
    assert plain(doors.dc) == plain(before) and doors.dc != after
    a_while(doors)
    calls = doors.sent()[n:]
    # a rule that was not the first comes back switched off, goes to its place, and is switched on there if it was on
    steps = 1 if not op.endswith("rule_delete") or tail and tail.endswith("/0") else 2 if tail == "/rules/3" else 3
    # Proxmox takes no digest for a new thing, and none for deleting a whole IP set or group
    assert len(calls) == steps and all(m == "POST" or "digest" in p or op == "ipset_add" for m, _, p in calls), calls


def plain(dc):
    """What a person set: without `errors`, which Proxmox works out for each answer, `nomatch: 0` is as good as none, and the entries of an IP set in one order, as Proxmox gives them."""
    out = copy.deepcopy(dc)
    for r in out["rules"]:
        r.pop("errors", None)
    out["entries"] = {k: sorted(({x: y for x, y in e.items() if x != "errors" and (x, y) != ("nomatch", 0)} for e in v), key=lambda e: e["cidr"]) for k, v in out["entries"].items()}
    for k in ("aliases", "ipsets", "groups"):
        out[k] = sorted(out[k], key=lambda r: str(r.get("name", r.get("group"))))
    return out


def test_turning_it_on_is_taken_back(doors):  # noqa: F811
    for was in ({"enable": 0}, {}):
        doors.dc["options"].pop("enable", None)
        doors.dc["options"].update(was)
        before = copy.deepcopy(doors.dc["options"])
        change(doors, "enable", over={"enable": True})
        undone_heals(doors)
        doors.cut("node4")
        assert wait(doors, "undone")["what"] == "turning on the cluster's firewall" and doors.dc["options"] == before
        doors.up.hook = None


def test_what_is_told_and_written(doors):  # noqa: F811
    first = change(doors)["watch"]["id"]
    undone_heals(doors)
    doors.cut("node4")
    w = wait(doors, "undone")
    watch_is(w, WATCHES["undone"])
    lines = [x for x in doors.audit() if x["route"] == "firewall_undo"]
    assert [x["phase"] for x in lines] == ["attempt", "result"] and lines[0]["user"] == "overvisor" and lines[1]["result"] == {"status": 200}
    assert lines[0]["params"] == {"change": first, "op": "cluster_rule_add", "what": w["what"], "failed": w["failed"]} and first == doors.audit()[0]["id"]
    row = next(r for r in doors.c.get("/api/v1/activity").json()["data"] if r["action"] == UNDO_ACTION)
    assert (row["status"], row["user"]) == ("ok", "overvisor")
    assert doors.fire(tail="/doors")["watch"] == w


def test_the_line_is_written_before_the_call(doors):  # noqa: F811
    change(doors)
    seen = []

    def hook(q):
        if q.method != "GET":
            seen.append(doors.audit()[-1])
            seen.append(json.loads((doors.state / FILE).read_text()))
            doors.heal()
    doors.up.hook = hook
    doors.cut("node4")
    wait(doors, "undone")
    assert (seen[0]["route"], seen[0]["phase"]) == ("firewall_undo", "attempt") and (seen[1]["sent"], seen[1]["state"]) == (True, "undoing")


@pytest.fixture(autouse=True)
def state(state_dir):
    """`lab.state` is a guest's firewall in the older labs; here the volume."""
    from tests.fwlab4 import DoorLab
    DoorLab.state = state_dir
    yield
    del DoorLab.state


# ---- the cases that were asked for ----

def test_the_api_itself_is_cut_off(doors):  # noqa: F811
    """Nothing can be sent, so nothing was; and once a node answers, it is sent, although all is well again by then: the rules do not mend themselves."""
    change(doors)
    before = len(doors.up.writes)
    doors.cut("node1", "node2", "node4", "node5")
    w = wait(doors, "undo_waiting")
    a_while_waiting(doors)
    w = doors.watch()
    assert w["state"] == "undo_waiting" and w["steps"] == WATCHES["undo_waiting"]["steps"] and len(doors.up.writes) == before and len(w["failed"]) == 4
    assert not [x for x in doors.audit() if x["route"] == "firewall_undo"]
    doors.heal()
    assert wait(doors, "undone")["steps"] == [] and len(doors.up.writes) == before + 1 and len(doors.dc["rules"]) == 5


def a_while_waiting(lab):
    end = time.monotonic() + 5
    while not (lab.watch() or {}).get("steps") and time.monotonic() < end:
        time.sleep(0.01)


def test_no_quorum(doors):  # noqa: F811
    change(doors)
    doors.cut("node3", "node4", "node5", quorate=0)
    doors.up.broken.clear()  # they all answer
    wait(doors, "undo_waiting")
    a_while_waiting(doors)
    watch_is(doors.watch(), WATCHES["undo_waiting"])
    no_undo(doors)
    doors.clock.t += fwwatch.GIVE_UP
    w = wait(doors, "undo_failed")
    assert w["steps"] == WATCHES["undo_waiting"]["steps"] and w["detail"].endswith("For 30 minutes the change could not be taken back, and Overvisor has stopped trying.")
    doors.heal()
    no_undo(doors)


def test_it_is_sent_through_a_node_that_has_quorum(doors):  # noqa: F811
    """node2 is alone and answers first; Proxmox would refuse a write there."""
    change(doors)
    rows = pvemock.load("cluster_status")
    alone = [{**r, **({"quorate": 0} if r["type"] == "cluster" else {"online": int(r["name"] == "node2")})} for r in rows]
    others = [{**r, **({} if r["type"] == "cluster" else {"online": int(r["name"] != "node2")})} for r in rows]
    to = []

    def hook(q):
        if q.method != "GET":
            to.append(q.url.host)
            doors.up.hook = None
        elif q.url.path.endswith("/cluster/status"):
            return httpx.Response(200, json={"data": alone if q.url.host == "10.20.0.22" else others})
    doors.up.hook = hook
    wait(doors, "undone")
    assert len(to) == 1 and to[0] != "10.20.0.22"


def test_another_person_changes_something_in_between(doors):  # noqa: F811
    change(doors)
    doors.dc["rules"].insert(0, {"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "9999"})  # in Proxmox, which makes it rule 0
    doors.cut("node4")
    w = wait(doors, "changed")
    watch_is(w, WATCHES["changed"])
    no_undo(doors)


def test_somebody_took_it_back_by_hand(doors):  # noqa: F811
    change(doors)
    doors.dc["rules"].pop(0)
    doors.cut("node4")
    w = wait(doors, "changed")
    assert w["steps"] == [] and w["detail"].endswith("The change is not there any more, so there is nothing to take back.")
    no_undo(doors)


def test_proxmox_refuses_the_opposite(doors):  # noqa: F811
    change(doors)
    doors.up.hook = lambda q: httpx.Response(500, json={"data": None, "message": "disk full"}) if q.method != "GET" else None
    doors.cut("node4")
    watch_is(wait(doors, "undo_failed"), WATCHES["undo_failed"])
    a_while(doors) if doors.watch()["state"] in fwwatch.RUNNING else time.sleep(0.2)
    assert len(doors.sent()) == 2 and doors.audit()[-1]["result"] == {"status": 502, "error": "Proxmox 500: disk full"}


@pytest.mark.parametrize("saved", [True, False])
def test_the_answer_to_the_opposite_is_lost(doors, saved):  # noqa: F811
    change(doors)

    def hook(q):
        if q.method != "GET":
            if saved:
                assert doors.up.cluster.write(q.method, q.url.path.removeprefix("/api2/json"), dict(q.url.params))[0] == 200
            raise httpx.ReadTimeout("x", request=q)
    doors.up.hook = hook
    doors.cut("node4")
    w = wait(doors, *(["undoing"] if saved else ["undo_failed"]))
    if saved:
        doors.heal()
        w = wait(doors, "undone")
    time.sleep(0.2)
    assert len(doors.sent()) == 2 and bool(w["steps"]) != saved


def test_still_cut_off_after_the_way_back(doors):  # noqa: F811
    """A node without quorum does not get the old rules by itself: then a person has to go to its console."""
    change(doors)
    doors.cut("node4")
    wait(doors, "undoing")
    doors.clock.t += fwwatch.WATCH_FOR
    w = wait(doors, "undone")
    assert "30 seconds later: 10.20.0.24:8006 does not answer; node4 is offline." in w["detail"] and [s["command"] for s in w["steps"]] == [fwwatch.STOP["command"], fwwatch.START["command"]]


def test_without_the_audits_line_nothing_is_sent(doors):  # noqa: F811
    change(doors)
    os.chmod(doors.audit_dir, 0o500)
    for f in doors.audit_dir.iterdir():
        os.chmod(f, 0o400)
    try:
        doors.cut("node4")
        wait(doors, "undo_waiting")
        a_while(doors)
        assert len(doors.sent()) == 1
    finally:
        os.chmod(doors.audit_dir, 0o700)
        for f in doors.audit_dir.iterdir():
            os.chmod(f, 0o600)
    doors.heal()
    wait(doors, "undone")
    assert len(doors.sent()) == 2


def test_turning_it_off_ends_it(doors):  # noqa: F811
    change(doors)
    change(doors, "enable")
    w = doors.watch()
    assert (w["state"], w["steps"]) == ("superseded", []) and doors.dc["options"]["enable"] == 0
    doors.cut("node4")
    no_undo(doors, 2)


def test_a_change_with_an_unknown_outcome_is_watched_too(doors):  # noqa: F811
    def hook(q):
        if q.method != "GET":
            doors.up.hook = None
            doors.up.cluster.write(q.method, q.url.path.removeprefix("/api2/json"), dict(parse_qsl(q.content.decode())))
            raise httpx.ReadTimeout("x", request=q)
    doors.up.hook = hook
    assert request(doors, "cluster_rule_add").status_code == 504 and doors.watch()["state"] == "running" and len(doors.dc["rules"]) == 6
    undone_heals(doors)
    doors.cut("node4")
    wait(doors, "undone")
    assert len(doors.dc["rules"]) == 5


def test_a_change_that_was_refused_is_not(doors):  # noqa: F811
    doors.up.hook = lambda q: httpx.Response(400, json={"data": None, "message": "no"}) if q.method != "GET" else None
    assert request(doors, "cluster_rule_add").status_code == 502 and doors.watch() is None
    assert json.loads((doors.state / FILE).read_text())["state"] == "nothing"


# ---- the API stops in the middle ----

def stop(lab, before=None):
    """The API ends here; before: the file as it was at an earlier moment."""
    text = json.loads((lab.state / FILE).read_text())
    lab.c.__exit__(None, None, None)
    if before:
        (lab.state / FILE).write_text(json.dumps({**text, **before}))
    else:
        assert json.loads((lab.state / FILE).read_text())["state"] == text["state"]
    return len(lab.up.writes)


@pytest.mark.parametrize("state_", ["running", "armed"])
def test_a_restart_while_it_is_checked(make_doors, state_):  # noqa: F811
    """`armed`: it stopped between writing the file and the answer of Proxmox; the change was saved."""
    lab = make_doors()
    change(lab)
    n = stop(lab, {"state": state_, "until": None if state_ == "armed" else 1.0})
    lab = make_doors()
    assert lab.watch()["state"] == "running"
    undone_heals(lab)
    lab.cut("node4")
    wait(lab, "undone")
    assert len(lab.up.writes) == n + 1 and len(lab.dc["rules"]) == 5


def test_a_restart_before_the_change_was_saved(make_doors):  # noqa: F811
    lab = make_doors()
    change(lab)
    n = stop(lab, {"state": "armed"})
    lab.dc["rules"].pop(0)
    lab = make_doors()
    lab.cut("node4")
    assert wait(lab, "changed")["steps"] == [] and len(lab.up.writes) == n


@pytest.mark.parametrize("arrived", [True, False])
def test_a_restart_while_the_opposite_is_sent(make_doors, arrived):  # noqa: F811
    """It is never sent again: the list tells what became of it."""
    lab = make_doors()
    change(lab)
    n = stop(lab, {"state": "undoing", "sent": True, "waiting_since": lab.clock.wall(), "failed": ["node4 is offline"]})
    if arrived:
        lab.dc["rules"].pop(0)
    lab = make_doors()
    w = wait(lab, "undone", "undo_failed")
    assert w["state"] == ("undone" if arrived else "undo_failed") and bool(w["steps"]) != arrived and len(lab.up.writes) == n


def test_a_restart_much_later(make_doors):  # noqa: F811
    lab = make_doors()
    change(lab)
    n = stop(lab)
    lab.clock.t += fwwatch.STILL + 60
    lab = make_doors()
    lab.cut("node4")
    w = lab.watch()
    assert (w["state"], w["steps"]) == ("interrupted", []) and len(lab.up.writes) == n
    a_moment = len(lab.up.calls)
    time.sleep(0.2)
    assert len(lab.up.calls) == a_moment


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"state": "running"}', '{"state": "running", "back": 3, "seen": 1}', '{"state": "undoing", "back": {"op": 1}}'])
def test_a_file_that_makes_no_sense(make_doors, state_dir, text):  # noqa: F811
    (state_dir / FILE).write_text(text)
    lab = make_doors()
    assert lab.watch() is None and request(lab, "cluster_rule_add").status_code == 200


def test_it_is_forgotten_after_a_day(doors):  # noqa: F811
    change(doors)
    doors.clock.t += fwwatch.WATCH_FOR
    wait(doors, "passed")
    doors.clock.t += fwwatch.SHOWN_FOR + 1
    doors.sign_in()
    assert doors.watch() is None


def test_a_comment_that_cannot_be_sent_back(doors):  # noqa: F811
    doors.dc["rules"][3]["comment"] = "one\ttwo"
    r = request(doors, "cluster_rule_delete")
    assert r.status_code == 409 and r.json()["check"] == "no_way_back" and doors.sent() == [] and doors.watch() is None




@pytest.mark.parametrize("what", ["the line", "the file"])
def test_nothing_is_sent_when_it_cannot_be_written_down_first(doors, monkeypatch, what):  # noqa: F811
    """The audit's line `checked`, and the way back on the state volume."""
    from app.audit import AuditError, AuditRecord
    from app.state import StateError, StateStore

    def full(*_):
        raise AuditError("disk full") if what == "the line" else StateError("disk full")
    monkeypatch.setattr(*((AuditRecord, "checked") if what == "the line" else (StateStore, "save_firewall_watch")), full)
    r = request(doors, "cluster_rule_add")
    assert (r.status_code, r.json()["error"]) == ((500, "audit_failed") if what == "the line" else (500, "state_failed")), r.text
    assert doors.sent() == [] and doors.watch() is None and doors.audit()[-1]["phase"] == "result"
