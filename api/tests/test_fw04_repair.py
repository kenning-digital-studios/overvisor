# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: a change that repairs what keeps a node from loading its firewall.

For the cluster's rules and options, and for what guests and nodes share, it is let through when every door is open on the state after it: then everything that was held
back is loaded at once, and it was judged with it. Any other change is refused as before. A guest's own rules stay refused, because nobody judges the doors there."""
import pytest

from app import fwwatch
from tests.fwlab import dc, make_dc  # noqa: F401  (fixtures)
from tests.fwlab4 import ADMINS, doors, make_doors  # noqa: F401
from tests.test_fw02_write import RULE, make_lab  # noqa: F401
from tests.test_fw04_contract import request
from tests.test_fw04_watch import plain, quick, undone_heals, wait  # noqa: F401

BAD = {"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "08080"}
DROP_SSH = {"type": "in", "action": "DROP", "enable": 1, "proto": "tcp", "dport": "22", "source": ADMINS}
GOOD = {"type": "in", "action": "ACCEPT", "enable": True, "proto": "tcp", "dport": "8080"}
WEB = {"type": "group", "action": "ops", "enable": 1}


def both(lab, op, tail, body):
    """`check` and the write say the same."""
    parts = tail.split("/")
    where = {"group": parts[2], "pos": int(parts[4])} if parts[1] == "groups" and len(parts) > 4 else {"pos": int(parts[2])} if parts[1] == "rules" and len(parts) > 2 else {}
    would = lab.do("POST", "/check", {"op": op, **where, **body})
    n = len(lab.sent())
    r = lab.do("DELETE" if op.endswith("delete") else "PUT", tail, body)
    assert would.status_code == r.status_code and (r.status_code == 200 or would.json() == r.json()), (would.text, r.text)
    assert len(lab.sent()) == n + (r.status_code == 200)
    return r


def in_group(lab, *rows):
    """The security group `ops`, used by a rule of the cluster, has these rules."""
    lab.dc["groups"].append({"group": "ops"})
    lab.dc["group_rules"]["ops"] = [dict(r) for r in rows]
    lab.dc["rules"].append(dict(WEB))


def digest(rows):
    from tests import pvemock
    return pvemock.GuestFirewalls.digest(rows)


# ---- the cluster's own rules ----

def test_the_repair_of_the_clusters_rule(doors):  # noqa: F811
    doors.dc["rules"].insert(0, dict(BAD))
    assert both(doors, "cluster_rule_edit", "/rules/0", {"digest": doors.digests()["rules"], "rule": GOOD}).status_code == 200


def test_its_deletion_is_a_repair_too(doors):  # noqa: F811
    doors.dc["rules"].insert(0, dict(BAD))
    assert both(doors, "cluster_rule_delete", "/rules/0", {"digest": doors.digests()["rules"]}).status_code == 200


@pytest.mark.parametrize("op, body", [("cluster_rule_edit", {"rule": GOOD}), ("cluster_rule_delete", {})])
def test_a_rule_that_is_held_back_closes_a_door(doors, op, body):  # noqa: F811
    """The DROP is saved and not loaded, because of the other rule. The repair would load it."""
    doors.dc["rules"][:0] = [dict(BAD), dict(DROP_SSH)]
    r = both(doors, op, "/rules/0", {"digest": doors.digests()["rules"], **body})
    assert (r.status_code, r.json()["error"], r.json()["check"], r.json()["verdict"]) == (409, "lockout_guard", "admin_ssh", "blocked") and r.json()["by"]["level"] == "cluster"
    assert doors.sent() == []


def test_the_rule_that_closes_the_door_cannot_go_first(doors):  # noqa: F811
    """After its deletion the fault is still there, so nobody can say what the nodes have."""
    doors.dc["rules"][:0] = [dict(BAD), dict(DROP_SSH)]
    r = both(doors, "cluster_rule_delete", "/rules/1", {"digest": doors.digests()["rules"]})
    assert r.status_code == 409 and r.json()["verdict"] == "unknown" and "08080" in r.json()["reason"]


# ---- what is shared ----

def test_the_repair_of_a_groups_rule(doors):  # noqa: F811
    in_group(doors, BAD)
    r = both(doors, "rule_edit", "/groups/ops/rules/0", {"digest": digest(doors.dc["group_rules"]["ops"]), "rule": GOOD})
    assert r.status_code == 200 and r.json()["watch"]["state"] == "running"


def test_a_group_that_only_a_guest_uses(doors):  # noqa: F811
    """No node uses the group, so without the fault no door would be looked at. With it everything that waits is loaded, so all are."""
    doors.dc["groups"].append({"group": "ops"})
    doors.dc["group_rules"]["ops"] = [dict(BAD)]
    doors.state("node1/251")["rules"].append(dict(WEB))
    doors.state("node1/251")["options"]["enable"] = 1
    body = {"digest": digest(doors.dc["group_rules"]["ops"]), "rule": GOOD}
    doors.dc["rules"].insert(0, dict(DROP_SSH))  # saved while node1 loads nothing
    r = both(doors, "rule_edit", "/groups/ops/rules/0", body)
    assert (r.status_code, r.json()["check"], r.json()["node"]) == (409, "admin_ssh", "node1") and doors.sent() == []
    doors.dc["rules"].pop(0)
    r = both(doors, "rule_edit", "/groups/ops/rules/0", body)
    assert r.status_code == 200 and r.json()["watch"] is not None


def test_a_held_back_rule_in_the_same_group(doors):  # noqa: F811
    in_group(doors, BAD, DROP_SSH)
    doors.dc["rules"].insert(0, doors.dc["rules"].pop())
    r = both(doors, "rule_delete", "/groups/ops/rules/0", {"digest": digest(doors.dc["group_rules"]["ops"])})
    assert (r.status_code, r.json()["check"]) == (409, "admin_ssh") and doors.sent() == []


@pytest.mark.parametrize("op", ["alias_add", "group_add", "ipset_add"])
def test_what_repairs_nothing_stays_refused(doors, op):  # noqa: F811
    in_group(doors, BAD)
    for check in (True, False):
        r = request(doors, op, check)
        assert (r.status_code, r.json()["check"]) == (409, "backend_unverified") and "loads no change of its firewall now" in r.json()["reason"] and "that repairs it" in r.json()["fix"]
    assert doors.sent() == []


def test_two_faults(doors):  # noqa: F811
    """The repair of one is not enough."""
    in_group(doors, BAD, BAD)
    r = both(doors, "rule_edit", "/groups/ops/rules/0", {"digest": digest(doors.dc["group_rules"]["ops"]), "rule": GOOD})
    assert (r.status_code, r.json()["check"]) == (409, "backend_unverified")


def test_a_fault_in_a_nodes_own_file(doors):  # noqa: F811
    doors.paths["/nodes/node3/firewall/rules"] = [{**BAD, "pos": 0, "digest": "x"}]
    assert request(doors, "alias_add").json()["check"] == "backend_unverified" and request(doors, "cluster_rule_add").json()["verdict"] == "unknown" and doors.sent() == []


def test_without_the_admins_addresses(dc):  # noqa: F811
    """Nobody can judge the doors, so it is as before."""
    in_group(dc, BAD)
    dc.paths = {"/cluster/firewall/rules": [{**r, "pos": i, "digest": "x"} for i, r in enumerate(dc.dc["rules"])]}
    r = dc.do("PUT", "/groups/ops/rules/0", {"digest": digest(dc.dc["group_rules"]["ops"]), "rule": GOOD})
    assert (r.status_code, r.json()["check"], r.json()["fix"]) == (409, "backend_unverified", "Repair that in Proxmox, then try again.") and dc.sent() == []


def test_the_page_offers_it(doors):  # noqa: F811
    in_group(doors, BAD)
    d = doors.fire(tail="/objects")
    assert d["writable"] is True and d["write_blocked"] is None


# ---- a guest's own rules ----

def test_a_guests_own_rule_stays_refused(doors):  # noqa: F811
    s = doors.state("node1/251")
    s["options"]["enable"] = 1
    s["rules"].insert(0, dict(BAD))
    for op, body in (("rule_edit", {"pos": 0, "rule": {**RULE, "dport": "8080"}}), ("rule_delete", {"pos": 0})):
        r = doors.do("POST", "/check", {"op": op, "digest": digest(s["rules"]), **body}, guest="node1/251")
        assert (r.status_code, r.json()["check"], r.json()["fix"]) == (409, "backend_unverified", "Repair that in Proxmox, then try again."), r.text
    assert doors.sent() == []


# ---- the way back of a repair ----

@pytest.mark.parametrize("group", [False, True])
def test_a_repair_is_not_taken_back(doors, group):  # noqa: F811
    """Before it no door was surely open, so its opposite could only bring that back. Until then this test wanted the exact opposite here too."""
    if group:
        in_group(doors, BAD)
    else:
        doors.dc["rules"].insert(0, dict(BAD))
    rows = doors.dc["group_rules"]["ops"] if group else doors.dc["rules"]
    r = doors.do("PUT", "/groups/ops/rules/0" if group else "/rules/0", {"digest": digest(rows), "rule": GOOD})
    assert r.status_code == 200, r.text
    after = plain(doors.dc)
    undone_heals(doors)
    doors.cut("node4")
    w = wait(doors, "undone", "changed", "undo_failed", "passed")
    assert w["state"] == "changed" and plain(doors.dc) == after and len(doors.sent()) == 1
    assert "Before this change not every door was open (Overvisor to port 8006: it cannot be told on node1" in w["detail"]
    assert [s["command"] for s in w["steps"]] == [fwwatch.STOP["command"], fwwatch.QUORUM["command"], None, fwwatch.START["command"]] and "Do not undo the last change" in w["steps"][2]["text"]
