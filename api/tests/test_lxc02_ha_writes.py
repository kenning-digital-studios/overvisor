# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 2: every HA write asks which running containers it makes HA move (app/hamoves.py), and so do the power and delete
routes of a guest that is in HA; the VM's own move, `along`, and no deploy into a rule that places a container."""
import pytest

from app import pveha
from tests.conftest import WRITE_HEADERS as H
from tests.test_lxc02_actions import CTS, admin, audit_lines, refused, sent  # noqa: F401 (admin: a fixture)
from tests.test_lxc02_move import EVERYWHERE, HA, disarmed, ha_state, snapshot_on_local, storage
from tests.test_prov import wait_job

TOGETHER = {"rule": "together", "type": "resource-affinity", "affinity": "positive", "resources": "ct:311,vm:214"}


def add_rule(upstream, **rule):
    upstream.cluster.ha_rules.append(rule)


def out_of_san_nodes(upstream):
    """The example cluster's node rule names vm:214, and Proxmox allows a guest in one node rule only."""
    r = next(r for r in upstream.cluster.ha_rules if r["rule"] == "san-nodes")
    r["resources"] = r["resources"].replace("vm:214,", "")


def resource(upstream, sid, **more):
    next(r for r in upstream.cluster.ha_resources if r["sid"] == sid).update(more)


def test_a_rule_that_names_only_the_vm_moves_the_container_that_stays_with_it(admin, upstream):
    """Rules.pm 855: the container gets the VM's node rule. The port says so too: node2 is the only node HA would choose."""
    out_of_san_nodes(upstream)
    add_rule(upstream, **TOGETHER)
    body = {"rule": "pin-vm", "type": "node-affinity", "resources": ["vm:214"], "nodes": [{"node": "node2"}], "strict": True}
    after = pveha.compile_rules([TOGETHER, {**body, "resources": "vm:214", "nodes": "node2", "strict": 1}], ["node1", "node2", "node3", "node4", "node5"])
    assert after.node_affinity["ct:311"] == {"node2": 0}
    refused(admin.post(f"{HA}/rules", json=body, headers=H), 409, "restart_required")
    assert sent(upstream) == []


def test_and_its_blockers_are_seen(admin, upstream):
    out_of_san_nodes(upstream)
    add_rule(upstream, **TOGETHER)
    snapshot_on_local(upstream)
    body = {"rule": "pin-vm", "type": "node-affinity", "resources": ["vm:214"], "nodes": [{"node": "node2"}], "strict": True, "restart": True}
    refused(admin.post(f"{HA}/rules", json=body, headers=H), 409, "migrate_blocked")
    assert sent(upstream) == []


def test_the_vm_route_does_not_take_a_running_container_along_without_a_word(admin, upstream):
    raw = {"running": 1, "allowed_nodes": ["node2"], "not_allowed_nodes": {}, "local_disks": [], "local_resources": [],
           "dependent-ha-resources": ["ct:311"]}
    upstream.override = lambda path, params: (200, {"data": raw}) if path == "/nodes/node4/qemu/214/migrate" and upstream.calls[-1].method == "GET" else None
    refused(admin.post("/api/v1/vms/node4/214/migrate", json={"target": "node2", "online": True}, headers=H), 409, "restart_required")
    assert sent(upstream) == []


@pytest.mark.parametrize("managed", [True, False], ids=["managed", "not-managed"])
def test_a_deploy_does_not_change_a_rule_that_names_a_running_container(admin, upstream, managed):
    add_rule(upstream, **TOGETHER, digest="ab12")
    if not managed:
        upstream.cluster.set_container(311, unprivileged=None)
    body = {"count": 1, "names": ["lab-db1"], "target_node": "node5", "full": True, "start_after": True, "ha": {"rule": "together"}}
    r = admin.post("/api/v1/templates/node4/901/deploy", json=body, headers=H)
    if "job" in r.json():
        wait_job(admin, r.json()["job"])
    assert [c for c in sent(upstream) if c[1].startswith("/cluster/ha/rules")] == []


@pytest.mark.parametrize("change", [{"failback": True}, {"state": "started"}], ids=["failback", "no-longer-ignored"])
def test_an_ha_setting_that_moves_a_running_container_needs_the_restart_accepted(admin, upstream, change):
    """It runs on node4, its rule prefers node2: HA moves it as soon as fail back is on (Manager.pm 368-388) or it is managed again."""
    add_rule(upstream, rule="prefer-2", type="node-affinity", resources="ct:311", nodes="node2:2,node4:1")
    if "state" in change:
        ha_state(upstream, "ct:311", "ignored")
    else:
        resource(upstream, "ct:311", failback=0)  # on when it is not set
    digest = next(r["digest"] for r in admin.get(f"{HA}/resources").json()["data"] if r["sid"] == "ct:311")
    refused(admin.put(f"{HA}/resources/ct:311", json={**change, "digest": digest}, headers=H), 409, "restart_required")
    assert sent(upstream) == []


def test_adding_a_running_container_that_a_rule_wants_elsewhere(admin, upstream):
    add_rule(upstream, rule="prefer-2", type="node-affinity", resources="ct:312", nodes="node2", strict=1)
    refused(admin.post(f"{HA}/resources", json={"sid": "ct:312"}, headers=H), 409, "migrate_blocked")
    assert sent(upstream) == []


@pytest.mark.parametrize("method,body", [
    ("POST", {"rule": "stay", "type": "node-affinity", "resources": ["ct:311"], "nodes": [{"node": "node4"}], "strict": True, "restart": True}),
    ("PUT", {"type": "node-affinity", "comment": "why", "restart": True}), ("DELETE", {"restart": True})], ids=["pin", "comment", "delete"])
def test_a_rule_that_keeps_a_blocked_container_where_it_is(admin, upstream, method, body):
    snapshot_on_local(upstream)
    if method != "POST":
        add_rule(upstream, rule="stay", type="node-affinity", resources="ct:311", nodes="node4", strict=1)
    url = f"{HA}/rules" + ("" if method == "POST" else "/stay")
    assert admin.request(method, url, json=body, headers=H).status_code == 200


# ---- what HA would choose (Manager.pm 344-412) ----

NODES = {"node1", "node2", "node3"}


def choose(rules, sid="ct:1", node="node1", failback=True, online=NODES, **on):
    ss = {s.replace("_", ":"): {"state": "started", "node": n, "target": None} for s, n in {sid.replace(":", "_"): node, **on}.items()}
    return pveha.choices(pveha.compile_rules(rules, sorted(NODES)), sid, node, failback, online, ss)


PREFER = {"rule": "p", "type": "node-affinity", "resources": "ct:1", "nodes": "node2:2,node1:1"}
APART = {"rule": "a", "type": "resource-affinity", "affinity": "negative", "resources": "ct:1,vm:2"}
PAIR = {"rule": "t", "type": "resource-affinity", "affinity": "positive", "resources": "ct:1,vm:2"}


def test_choices_without_a_rule_and_with_fail_back():
    assert choose([]) == ["node1", "node2", "node3"]
    assert choose([PREFER]) == ["node2"] and choose([PREFER], failback=False) == ["node1"]
    assert choose([PREFER], online=NODES - {"node2"}) == ["node1"]
    assert choose([{**PREFER, "nodes": "node2", "strict": 1}], failback=False) == ["node2"]  # its own node is not allowed at all
    assert choose([{**PREFER, "nodes": "node2", "strict": 1}], online={"node1"}) == []


def test_choices_with_partners():
    assert choose([APART], vm_2="node1", failback=False) == ["node2", "node3"] and choose([APART], vm_2="node3", failback=False) == ["node1"]
    assert choose([PAIR], vm_2="node3") == ["node3"] and choose([PAIR], vm_2="node3", failback=False) == ["node1"]


def test_choices_with_the_node_it_left_for_maintenance():
    """Manager.pm 386-387: after fail back (363-373) and only when the rules prefer that node."""
    def back(rules, home="node3", **more):
        ss = {"ct:1": {"state": "started", "node": "node1", "target": None, "maintenance_node": home}, "vm:2": {"state": "started", "node": "node3", "target": None}}
        return pveha.choices(pveha.compile_rules(rules, sorted(NODES)), "ct:1", "node1", more.get("failback", True), more.get("online", NODES), ss)
    assert back([]) == ["node3"] and back([], failback=False) == ["node1"] and back([], home="node1") == ["node1"]
    assert back([], online=NODES - {"node3"}) == ["node1", "node2"]  # still in maintenance
    assert back([PREFER]) == ["node2"] and back([APART]) == ["node1", "node2"] and back([PAIR]) == ["node3"]


# ---- rules ----

@pytest.mark.parametrize("change", ["with failback off", "ignored", "not in HA", "disarmed", "stopped", "disabled rule"])
def test_a_rule_that_does_not_move_the_container_asks_nothing(admin, upstream, change):
    snapshot_on_local(upstream)
    body = {"rule": "pref", "type": "node-affinity", "resources": ["ct:311"], "nodes": [{"node": "node2", "priority": 2}, {"node": "node4", "priority": 1}]}
    refused(admin.post(f"{HA}/rules", json={**body, "restart": True}, headers=H), 409, "migrate_blocked")
    if change == "with failback off":
        resource(upstream, "ct:311", failback=0)
    elif change == "ignored":
        ha_state(upstream, "ct:311", "ignored")
    elif change == "not in HA":
        upstream.cluster.ha_resources = [r for r in upstream.cluster.ha_resources if r["sid"] != "ct:311"]
    elif change == "disarmed":
        disarmed(upstream, "ignore")
    elif change == "stopped":
        upstream.cluster.set_container(311, status="stopped")
    else:
        body["disable"] = True
    assert admin.post(f"{HA}/rules", json=body, headers=H).status_code == 200 and len(sent(upstream)) == 1


def test_a_container_that_ha_moves_anyway_is_not_this_writes_question(admin, upstream):
    """HA wants it on node2 before and after: a rule about others does not change that."""
    add_rule(upstream, rule="pin", type="node-affinity", resources="ct:311", nodes="node2", strict=1)
    body = {"rule": "r9", "type": "resource-affinity", "affinity": "negative", "resources": ["vm:224", "vm:261"]}
    assert admin.post(f"{HA}/rules", json=body, headers=H).status_code == 200
    n = len(upstream.calls)
    assert admin.put(f"{HA}/rules/pin", json={"type": "node-affinity", "comment": "why"}, headers=H).status_code == 200
    assert "/cluster/ha/status/current" not in {c.url.path.removeprefix("/api2/json") for c in upstream.calls[n:]}  # a comment decides nothing


def test_what_ha_is_to_stop_is_not_moved_and_pulls_nobody(admin, upstream):
    pin = {"rule": "pin", "type": "node-affinity", "resources": ["ct:311"], "nodes": [{"node": "node2"}], "strict": True}
    ha_state(upstream, "ct:311", "stopped")
    assert admin.post(f"{HA}/rules", json=pin, headers=H).status_code == 200
    upstream.cluster.ha_rules.pop()
    ha_state(upstream, "ct:311", "started")
    pair = {"rule": "together", "type": "resource-affinity", "affinity": "positive", "resources": ["ct:311", "vm:224"]}
    refused(admin.post(f"{HA}/rules", json=pair, headers=H), 409, "restart_required")
    ha_state(upstream, "vm:224", "stopped")
    assert admin.post(f"{HA}/rules", json=pair, headers=H).status_code == 200


def test_while_ha_is_disarmed_in_the_mode_freeze_a_rule_is_judged(admin, upstream):
    disarmed(upstream, "freeze")
    body = {"rule": "pin", "type": "node-affinity", "resources": ["ct:311"], "nodes": [{"node": "node2"}], "strict": True}
    refused(admin.post(f"{HA}/rules", json=body, headers=H), 409, "restart_required")


@pytest.mark.parametrize("method,body", [("DELETE", None), ("PUT", {"type": "resource-affinity", "disable": True}),
                                         ("PUT", {"type": "resource-affinity", "resources": ["vm:266", "vm:271"]})], ids=["deleted", "disabled", "taken out"])
def test_a_rule_that_held_it_back_lets_it_move(admin, upstream, method, body):
    """Proxmox drops a node rule with more than one priority for a guest that is in a resource rule too, so "pref" counts only without "apart"."""
    add_rule(upstream, rule="pref", type="node-affinity", resources="ct:311", nodes="node2:2,node4:1")
    add_rule(upstream, rule="apart", type="resource-affinity", affinity="negative", resources="ct:311,vm:218")
    assert admin.request(method, f"{HA}/rules/apart", json=body, headers=H).status_code == 409
    assert sent(upstream) == []
    assert admin.request(method, f"{HA}/rules/apart", json={**(body or {}), "restart": True}, headers=H).status_code == 200
    assert len(sent(upstream)) == 1 and "restart" not in sent(upstream)[0][2]


def test_a_container_joined_through_other_rules_is_seen(admin, upstream):
    out_of_san_nodes(upstream)
    add_rule(upstream, **{**TOGETHER, "resources": "ct:311,vm:900"})
    add_rule(upstream, **{**TOGETHER, "rule": "more", "resources": "vm:900,vm:214"})
    body = {"rule": "pin-vm", "type": "node-affinity", "resources": ["vm:214"], "nodes": [{"node": "node2"}], "strict": True}
    d = refused(admin.post(f"{HA}/rules", json=body, headers=H), 409, "restart_required")
    assert d["containers"] == [{"sid": "ct:311", "name": "assets1"}]
    assert d["detail"] == ("This can make HA move assets1, and it restarts a running container when it moves it. Send restart: true to accept that")
    assert admin.post(f"{HA}/rules", json={**body, "restart": True}, headers=H).status_code == 200 and "restart" not in sent(upstream)[0][2]


def test_a_joined_container_that_overvisor_does_not_manage_is_judged_too(admin, upstream):
    out_of_san_nodes(upstream)
    add_rule(upstream, **TOGETHER)
    upstream.cluster.set_container(311, mp5="/srv/media,mp=/media", unprivileged=None)
    body = {"rule": "pin-vm", "type": "node-affinity", "resources": ["vm:214"], "nodes": [{"node": "node2"}], "strict": True, "restart": True}
    d = refused(admin.post(f"{HA}/rules", json=body, headers=H), 409, "migrate_blocked")
    assert d["sids"] == ["ct:311"] and d["detail"].endswith("HA could not move it; let the HA rules keep it on node4")


def test_only_the_container_that_moves_is_named(admin, upstream):
    """The run on the test cluster turned round: the other container of the rule is where the rule wants it."""
    upstream.cluster.add_container(330, {**upstream.cluster.containers[311]["config"], "hostname": "assets2"}, node="node2")
    upstream.cluster.ha_resources.append({"sid": "ct:330", "state": "started"})
    snapshot_on_local(upstream, 330)
    body = {"rule": "pin", "type": "node-affinity", "resources": ["ct:311", "ct:330"], "nodes": [{"node": "node2"}], "strict": True}
    assert refused(admin.post(f"{HA}/rules", json=body, headers=H), 409, "restart_required")["containers"] == [{"sid": "ct:311", "name": "assets1"}]


def test_a_node_that_is_offline_now_counts_when_nothing_else_is_allowed(admin, upstream):
    next(e for e in upstream.cluster.status if e.get("name") == "node2")["online"] = 0
    snapshot_on_local(upstream)
    storage(upstream, scratch=EVERYWHERE, **{"san-vm": {"nodes": "node3,node4"}})
    body = {"rule": "pin", "type": "node-affinity", "resources": ["ct:311"], "nodes": [{"node": "node2"}], "strict": True, "restart": True}
    d = refused(admin.post(f"{HA}/rules", json=body, headers=H), 409, "migrate_blocked")
    assert "not on node2, where HA may move it" in d["blockers"][0]


@pytest.mark.parametrize("path", ["/cluster/ha/resources", "/cluster/ha/status/current", "/cluster/status", "/cluster/ha/rules", "/cluster/ha/status/manager_status"])
def test_what_cannot_be_read_stops_the_write(admin, upstream, path):
    body = {"rule": "pin", "type": "node-affinity", "resources": ["vm:214"], "nodes": [{"node": "node4"}]}
    upstream.override = lambda p, params: (500, {"data": None}) if p == path else None
    assert admin.post(f"{HA}/rules", json=body, headers=H).status_code >= 500 and sent(upstream) == []


def test_a_container_whose_state_cannot_be_read_counts_as_running(admin, upstream):
    out_of_san_nodes(upstream)
    add_rule(upstream, **TOGETHER)
    upstream.override = lambda p, params: (500, {"data": None}) if p == "/nodes/node4/lxc/311/status/current" else None
    body = {"rule": "pin-vm", "type": "node-affinity", "resources": ["vm:214"], "nodes": [{"node": "node2"}], "strict": True}
    refused(admin.post(f"{HA}/rules", json=body, headers=H), 409, "restart_required")


def after_maintenance(upstream, home="node2"):
    """ct:311 runs on node4 since maintenance of `home`, which is over. Manager.pm 386-387: it goes back as soon as nothing holds it."""
    row = {"state": "started", "node": "node4", "maintenance_node": home}
    answer = {"manager_status": {"service_status": {"ct:311": row}}}
    upstream.override = lambda p, params: (200, {"data": answer}) if p == "/cluster/ha/status/manager_status" else None


def test_fail_back_turned_on_sends_it_back_to_the_node_it_left_for_maintenance(admin, upstream):
    after_maintenance(upstream)
    resource(upstream, "ct:311", failback=0)
    digest = next(r["digest"] for r in admin.get(f"{HA}/resources").json()["data"] if r["sid"] == "ct:311")
    refused(admin.put(f"{HA}/resources/ct:311", json={"failback": True, "digest": digest}, headers=H), 409, "restart_required")
    assert sent(upstream) == []


def test_so_does_deleting_the_rule_that_held_it(admin, upstream):
    after_maintenance(upstream)
    add_rule(upstream, rule="hold", type="node-affinity", resources="ct:311", nodes="node4", strict=1)
    refused(admin.request("DELETE", f"{HA}/rules/hold", json={}, headers=H), 409, "restart_required")
    assert sent(upstream) == []


def test_a_container_that_goes_back_anyway_is_not_this_writes_question(admin, upstream):
    after_maintenance(upstream)
    body = {"rule": "r9", "type": "resource-affinity", "affinity": "negative", "resources": ["vm:224", "vm:261"]}
    assert admin.post(f"{HA}/rules", json=body, headers=H).status_code == 200


@pytest.mark.parametrize("mode", ["freeze", "ignore"])
def test_arming_ha_sends_it_back_too(admin, upstream, mode):
    """Manager.pm 1018: `maintenance_node` outlives a disarm."""
    after_maintenance(upstream)
    disarmed(upstream, mode)
    refused(admin.post(f"{HA}/arm", json={}, headers=H), 409, "restart_required")


def test_with_no_allowed_node_online_every_one_of_them_is_compared(admin, upstream):
    """Not only the node it left: HA takes the first that comes back."""
    after_maintenance(upstream, home="node1")
    manager = upstream.override
    for e in upstream.cluster.status:
        if e.get("name") in ("node1", "node2"):
            e["online"] = 0
    snapshot_on_local(upstream)
    storage(upstream, **{"scratch": {"nodes": "node1,node4"}, "san-vm": EVERYWHERE})
    storages = upstream.override
    upstream.override = lambda p, params: manager(p, params) or storages(p, params)
    body = {"rule": "pin", "type": "node-affinity", "resources": ["ct:311"], "nodes": [{"node": "node1"}, {"node": "node2"}], "strict": True, "restart": True}
    d = refused(admin.post(f"{HA}/rules", json=body, headers=H), 409, "migrate_blocked")
    assert "scratch, which holds a volume of it, is not on node2, where HA may move it" in d["blockers"][0]


def test_a_partner_that_is_moving_counts_where_it_goes(admin, upstream):
    """vm:214 is on its way to node2: a new rule that keeps the container with it sends the container there."""
    next(e for e in upstream.cluster.ha_status if e.get("sid") == "vm:214")["crm_state"] = "migrate"
    manager = {"manager_status": {"service_status": {"vm:214": {"state": "migrate", "node": "node4", "target": "node2"}}}}
    upstream.override = lambda p, params: (200, {"data": manager}) if p == "/cluster/ha/status/manager_status" else None
    body = {"rule": "together", "type": "resource-affinity", "affinity": "positive", "resources": ["ct:311", "vm:214"]}
    refused(admin.post(f"{HA}/rules", json=body, headers=H), 409, "restart_required")


def test_the_refusal_is_in_the_audit_log_and_so_is_the_accepted_restart(admin, upstream, audit_dir):
    body = {"rule": "pin", "type": "node-affinity", "resources": ["ct:311"], "nodes": [{"node": "node2"}], "strict": True}
    admin.post(f"{HA}/rules", json=body, headers=H)
    admin.post(f"{HA}/rules", json={**body, "restart": True}, headers=H)
    lines = audit_lines(audit_dir)
    assert [x["phase"] for x in lines] == ["attempt", "result"] * 2 and "restart_required" in str(lines[1]) and lines[2]["params"]["restart"] is True


# ---- resources ----

def digest(admin, sid):
    return next(r["digest"] for r in admin.get(f"{HA}/resources").json()["data"] if r["sid"] == sid)


@pytest.mark.parametrize("sid,change", [("ct:311", {"max_restart": 2}), ("ct:311", {"comment": "x"}), ("vm:214", {"max_relocate": 2, "auto_rebalance": False})])
def test_a_change_that_decides_nothing_about_nodes_reads_nothing_more(admin, upstream, sid, change):
    add_rule(upstream, rule="prefer-2", type="node-affinity", resources="ct:311", nodes="node2:2,node4:1")
    d = digest(admin, sid)
    n = len(upstream.calls)
    assert admin.put(f"{HA}/resources/{sid}", json={**change, "digest": d}, headers=H).status_code == 200
    assert not {"/cluster/ha/rules", "/cluster/ha/status/current"} & {c.url.path.removeprefix("/api2/json") for c in upstream.calls[n:]}


def test_an_accepted_change_sends_no_restart(admin, upstream):
    add_rule(upstream, rule="prefer-2", type="node-affinity", resources="ct:311", nodes="node2:2,node4:1")
    resource(upstream, "ct:311", failback=0)
    body = {"failback": True, "digest": digest(admin, "ct:311")}
    d = refused(admin.put(f"{HA}/resources/ct:311", json=body, headers=H), 409, "restart_required")
    assert d["containers"] == [{"sid": "ct:311", "name": "assets1"}]
    assert admin.put(f"{HA}/resources/ct:311", json={**body, "restart": True}, headers=H).status_code == 200
    assert sent(upstream) == [("PUT", "/cluster/ha/resources/ct:311", {"failback": "1", "digest": "abc123"})]
    assert admin.put(f"{HA}/resources/ct:311", json={"restart": True, "digest": "abc123"}, headers=H).status_code == 400  # changes nothing


def test_fail_back_that_is_on_already_and_a_container_that_stays(admin, upstream):
    snapshot_on_local(upstream)
    for change in ({"failback": True}, {"failback": False}, {"state": "started"}, {"state": "ignored"}):
        assert admin.put(f"{HA}/resources/ct:311", json={**change, "digest": "abc123"}, headers=H).status_code == 200
    assert len(sent(upstream)) == 4


def test_a_vm_that_starts_elsewhere_pulls_its_container(admin, upstream):
    """Manager.pm 1446: a guest starts on its own node, and then its partner is moved to it."""
    add_rule(upstream, **{**TOGETHER, "resources": "ct:311,vm:224"})  # on node4 and node1
    ha_state(upstream, "vm:224", "stopped")
    next(e for e in upstream.cluster.ha_status if e.get("sid") == "vm:224")["crm_state"] = "stopped"
    d = refused(admin.put(f"{HA}/resources/vm:224", json={"state": "started", "digest": "abc123"}, headers=H), 409, "restart_required")
    assert d["containers"] == [{"sid": "ct:311", "name": "assets1"}] and sent(upstream) == []
    assert admin.put(f"{HA}/resources/vm:224", json={"state": "started", "digest": "abc123", "restart": True}, headers=H).status_code == 200


def test_a_vm_that_ha_no_longer_ignores_pulls_its_container(admin, upstream):
    """Proxmox shows an ignored guest with the state `ignored` and no crm_state."""
    add_rule(upstream, **{**TOGETHER, "resources": "ct:311,vm:224"})
    ha_state(upstream, "vm:224", "ignored")
    e = next(e for e in upstream.cluster.ha_status if e.get("sid") == "vm:224")
    e["state"] = "ignored"
    del e["crm_state"]
    refused(admin.put(f"{HA}/resources/vm:224", json={"state": "started", "digest": "abc123"}, headers=H), 409, "restart_required")


def test_a_vm_that_is_added_elsewhere_pulls_its_container(admin, upstream):
    add_rule(upstream, **{**TOGETHER, "resources": "ct:311,vm:290"})
    where = next(r for r in upstream.cluster.resources if r.get("vmid") == 290)["node"]
    assert where != "node4"
    refused(admin.post(f"{HA}/resources", json={"sid": "vm:290"}, headers=H), 409, "restart_required")
    snapshot_on_local(upstream)
    assert refused(admin.post(f"{HA}/resources", json={"sid": "vm:290", "restart": True}, headers=H), 409, "migrate_blocked")["sids"] == ["ct:311"]
    assert sent(upstream) == []
    assert admin.post(f"{HA}/resources", json={"sid": "vm:290", "state": "ignored"}, headers=H).status_code == 200


def test_an_ordinary_add_asks_nothing(admin, upstream):
    assert admin.post(f"{HA}/resources", json={"sid": "ct:312"}, headers=H).status_code == 200  # it cannot move, and does not have to
    assert sent(upstream) == [("POST", "/cluster/ha/resources", {"sid": "ct:312", "state": "started"})]


@pytest.mark.parametrize("purge", [True, False])
def test_taking_a_guest_out_of_ha_can_move_the_ones_that_stay(admin, upstream, purge):
    """vm:214 is in two node rules, so Proxmox drops both; without it "prefer" counts and sends the container to node2."""
    add_rule(upstream, rule="prefer", type="node-affinity", resources="ct:311,vm:214", nodes="node2", strict=1)
    url = f"{HA}/resources/vm:214"
    if purge:
        d = refused(admin.request("DELETE", url, json={"purge": True}, headers=H), 409, "restart_required")
        assert d["containers"] == [{"sid": "ct:311", "name": "assets1"}] and sent(upstream) == []
    assert admin.request("DELETE", url, json={"purge": purge, **({"restart": True} if purge else {})}, headers=H).status_code == 200
    assert sent(upstream) == [("DELETE", "/cluster/ha/resources/vm:214", {"purge": str(int(purge))})]


# ---- power and delete on the guest's own page ----

V = "/api/v1/vms"
ASSETS1 = [{"sid": "ct:311", "name": "assets1"}]


def read_since(upstream, n):
    return [c.url.path.removeprefix("/api2/json") for c in upstream.calls[n:] if c.method == "GET"]


def stopped_partner(upstream, sid):
    """`sid` is stopped on node1 and in HA as stopped; ct:311 runs on node4 and has to stay with it."""
    if not any(r["sid"] == sid for r in upstream.cluster.ha_resources):
        upstream.cluster.ha_resources.append({"sid": sid, "digest": "ab12"})
    resource(upstream, sid, state="stopped")
    add_rule(upstream, **{**TOGETHER, "resources": f"ct:311,{sid}"})


def held_away(upstream):
    """ct:311 prefers node1, where vm:224 runs and keeps it away."""
    add_rule(upstream, rule="pref", type="node-affinity", resources="ct:311", nodes="node1")
    add_rule(upstream, rule="apart", type="resource-affinity", affinity="negative", resources="ct:311,vm:224")


START = [("vm:224", f"{V}/node1/224", "/nodes/node1/qemu/224"), ("ct:313", f"{CTS}/node1/313", "/nodes/node1/lxc/313")]


@pytest.mark.parametrize("sid,url,path", START, ids=["vm", "ct"])
def test_starting_a_guest_that_pulls_a_running_container(admin, upstream, audit_dir, sid, url, path):
    """As it went on the test cluster."""
    stopped_partner(upstream, sid)
    d = refused(admin.post(f"{url}/power", json={"action": "start"}, headers=H), 409, "restart_required")
    assert d["containers"] == ASSETS1
    assert d["detail"] == "This can make HA move assets1, and it restarts a running container when it moves it. Send restart: true to accept that"
    refused(admin.post(f"{url}/power", json={"action": "start", "restart": False}, headers=H), 409, "restart_required")
    assert upstream.ops_calls() == []
    assert admin.post(f"{url}/power", json={"action": "start", "restart": True}, headers=H).status_code == 202
    assert upstream.ops_calls() == [("POST", f"{path}/status/start", {})]
    lines = audit_lines(audit_dir)
    assert [x["phase"] for x in lines] == ["attempt", "result"] * 3 and lines[-1]["params"] == {"action": "start", "restart": True}


@pytest.mark.parametrize("sid,url,path", START, ids=["vm", "ct"])
def test_and_one_that_cannot_move_stops_the_start(admin, upstream, sid, url, path):
    stopped_partner(upstream, sid)
    snapshot_on_local(upstream)
    storage(upstream, scratch=EVERYWHERE)
    cause = "assets1: Snapshot old on scratch: Proxmox cannot move a container with snapshots on this storage"
    d = refused(admin.post(f"{url}/power", json={"action": "start", "restart": True}, headers=H), 409, "migrate_blocked")
    assert d["blockers"] == [cause] and d["sids"] == ["ct:311"]
    assert d["detail"] == f"{cause}. HA could not move it; delete the snapshots or let the HA rules keep it on node4"
    assert upstream.ops_calls() == []


@pytest.mark.parametrize("body", [{"action": "shutdown", "timeout": 60}, {"action": "stop", "confirm": "files1"}], ids=["shutdown", "stop"])
def test_stopping_a_guest_that_kept_a_container_away(admin, upstream, body):
    held_away(upstream)
    url = f"{V}/node1/224/power"
    assert refused(admin.post(url, json=body, headers=H), 409, "restart_required")["containers"] == ASSETS1
    assert admin.post(url, json={**body, "restart": True}, headers=H).status_code == 202
    assert upstream.ops_calls() == [("POST", f"/nodes/node1/qemu/224/status/{body['action']}", {"timeout": "60"} if "timeout" in body else {})]


@pytest.mark.parametrize("body", [{"action": "shutdown"}, {"action": "stop", "confirm": "ci1"}], ids=["shutdown", "stop"])
def test_stopping_a_container_that_kept_another_away(admin, upstream, body):
    upstream.cluster.ha_resources.append({"sid": "ct:312", "state": "started"})
    add_rule(upstream, rule="pref", type="node-affinity", resources="ct:311", nodes="node1")
    add_rule(upstream, rule="apart", type="resource-affinity", affinity="negative", resources="ct:311,ct:312")
    url = f"{CTS}/node1/312/power"
    assert refused(admin.post(url, json=body, headers=H), 409, "restart_required")["containers"] == ASSETS1
    assert admin.post(url, json={**body, "restart": True}, headers=H).status_code == 202
    assert upstream.ops_calls() == [("POST", f"/nodes/node1/lxc/312/status/{body['action']}", {})]


@pytest.mark.parametrize("url,body", [
    *[(f"{V}/node1/224", {"action": a, **({"confirm": "files1"} if a == "reset" else {})}) for a in ("reboot", "reset", "suspend", "resume")],
    (f"{CTS}/node4/311", {"action": "reboot"})], ids=["vm-reboot", "vm-reset", "vm-suspend", "vm-resume", "ct-reboot"])
def test_an_action_that_changes_nothing_for_ha_does_not_even_read_it(admin, upstream, url, body):
    held_away(upstream)
    n = len(upstream.calls)
    assert admin.post(f"{url}/power", json=body, headers=H).status_code == 202 and len(upstream.ops_calls()) == 1
    assert [p for p in read_since(upstream, n) if p.startswith("/cluster/ha")] == []


@pytest.mark.parametrize("how", ["not in HA", "ignored"])
def test_a_guest_that_ha_does_not_manage_starts_and_stops_without_a_question(admin, upstream, how):
    held_away(upstream)
    if how == "ignored":
        ha_state(upstream, "vm:224", "ignored")
    else:
        upstream.cluster.ha_resources = [r for r in upstream.cluster.ha_resources if r["sid"] != "vm:224"]
    for body in ({"action": "shutdown"}, {"action": "stop", "confirm": "files1"}, {"action": "start"}):
        n = len(upstream.calls)
        assert admin.post(f"{V}/node1/224/power", json=body, headers=H).status_code == 202
        assert [p for p in read_since(upstream, n) if p.startswith("/cluster/ha")] == ["/cluster/ha/resources"]
    assert len(upstream.ops_calls()) == 3


def test_a_start_and_a_stop_that_move_no_container_send_one_call(admin, upstream):
    snapshot_on_local(upstream)  # it could not move, and does not have to
    assert admin.post(f"{CTS}/node4/311/power", json={"action": "shutdown"}, headers=H).status_code == 202
    assert admin.post(f"{V}/node1/224/power", json={"action": "shutdown"}, headers=H).status_code == 202
    resource(upstream, "vm:224", state="stopped")
    assert admin.post(f"{V}/node1/224/power", json={"action": "start"}, headers=H).status_code == 202
    assert [c[1].split("/")[-1] for c in upstream.ops_calls()] == ["shutdown", "shutdown", "start"]


def test_the_guests_own_refusals_come_first(admin, upstream):
    held_away(upstream)
    refused(admin.post(f"{V}/node1/224/power", json={"action": "stop", "restart": True}, headers=H), 409, "confirm_mismatch")
    stopped_partner(upstream, "ct:313")
    refused(admin.post(f"{CTS}/node1/313/power", json={"action": "shutdown"}, headers=H), 409, "wrong_state")
    delete = {"purge": True, "destroy_unreferenced_disks": True, "confirm": "wrong"}
    for url in (f"{V}/node1/224", f"{CTS}/node1/313"):
        refused(admin.request("DELETE", url, json=delete, headers=H), 409, "confirm_mismatch")
    assert upstream.ops_calls() == []


@pytest.mark.parametrize("path", ["/cluster/ha/resources", "/cluster/ha/rules", "/cluster/ha/status/current", "/cluster/ha/status/manager_status"])
@pytest.mark.parametrize("method,url,body", [("POST", f"{V}/node1/224/power", {"action": "shutdown"}), ("POST", f"{CTS}/node1/313/power", {"action": "start"}),
                                             ("DELETE", f"{V}/node1/224", {"purge": True, "destroy_unreferenced_disks": True, "confirm": "files1"})],
                         ids=["vm", "ct", "delete"])
def test_ha_that_cannot_be_read_stops_the_power_action(admin, upstream, method, url, body, path):
    stopped_partner(upstream, "ct:313")
    upstream.override = lambda p, params: (500, {"data": None}) if p == path else None
    assert admin.request(method, url, json={**body, "restart": True}, headers=H).status_code >= 500 and upstream.ops_calls() == []


@pytest.mark.parametrize("sid,url,path,name", [("vm:214", f"{V}/node4/214", "/nodes/node4/qemu/214", "crm1"), ("ct:313", f"{CTS}/node1/313", "/nodes/node1/lxc/313", "wiki1")],
                         ids=["vm", "ct"])
def test_deleting_a_guest_takes_it_out_of_the_rules(admin, upstream, sid, url, path, name):
    """It is in two node rules, so Proxmox drops both; without it "prefer" counts and sends the container to node2."""
    if sid == "ct:313":
        upstream.cluster.ha_resources.append({"sid": sid, "state": "stopped"})
        add_rule(upstream, rule="other", type="node-affinity", resources=sid, nodes="node1")
    add_rule(upstream, rule="prefer", type="node-affinity", resources=f"ct:311,{sid}", nodes="node2", strict=1)
    body = {"purge": True, "destroy_unreferenced_disks": True, "confirm": name}
    assert refused(admin.request("DELETE", url, json=body, headers=H), 409, "restart_required")["containers"] == ASSETS1
    assert upstream.ops_calls() == []
    assert admin.request("DELETE", url, json={**body, "restart": True}, headers=H).status_code == 202
    assert upstream.ops_calls() == [("DELETE", path, {"purge": "1", "destroy-unreferenced-disks": "1"})]


def test_deleting_a_guest_that_is_only_named_in_the_rules_asks_nothing(admin, upstream):
    """Config.pm 445: Proxmox takes a guest that is not in HA out of no rule."""
    upstream.cluster.ha_resources = [r for r in upstream.cluster.ha_resources if r["sid"] != "vm:214"]
    add_rule(upstream, rule="prefer", type="node-affinity", resources="ct:311,vm:214", nodes="node2", strict=1)
    body = {"purge": True, "destroy_unreferenced_disks": True, "confirm": "crm1"}
    assert admin.request("DELETE", f"{V}/node4/214", json=body, headers=H).status_code == 202


# ---- arm ----

@pytest.mark.parametrize("mode", ["freeze", "ignore"])
def test_arming_ha_asks_about_every_container_that_is_not_where_it_should_be(admin, upstream, mode):
    disarmed(upstream, mode)
    assert admin.post(f"{HA}/arm", json={}, headers=H).status_code == 200
    disarmed(upstream, mode)
    add_rule(upstream, rule="pin", type="node-affinity", resources="ct:311", nodes="node2", strict=1)
    assert refused(admin.post(f"{HA}/arm", json={}, headers=H), 409, "restart_required")["containers"] == [{"sid": "ct:311", "name": "assets1"}]
    assert admin.post(f"{HA}/arm", json={"restart": True}, headers=H).status_code == 200
    disarmed(upstream, mode)
    snapshot_on_local(upstream)
    refused(admin.post(f"{HA}/arm", json={"restart": True}, headers=H), 409, "migrate_blocked")
    assert sent(upstream) == [("POST", "/cluster/ha/status/arm-ha", {})] * 2


def test_arming_ha_that_is_armed_moves_nothing(admin, upstream):
    add_rule(upstream, rule="pin", type="node-affinity", resources="ct:311", nodes="node2", strict=1)
    assert admin.post(f"{HA}/arm", json={}, headers=H).status_code == 200


# ---- the VM's own move, and who moves along ----

def vm_check(upstream, *sids, **more):
    upstream.cluster.migrate_pre = {"running": 1, "allowed_nodes": ["node2"], "not_allowed_nodes": {}, "local_disks": [], "local_resources": [],
                                    "dependent-ha-resources": list(sids), **more}


def test_a_vms_own_move_takes_a_container_along_when_that_is_accepted(admin, upstream):
    vm_check(upstream, "ct:311")
    url = "/api/v1/vms/node4/214/migrate"
    d = refused(admin.post(url, json={"target": "node2", "online": True}, headers=H), 409, "restart_required")
    assert d["containers"] == [{"sid": "ct:311", "name": "assets1"}] and d["detail"].startswith("HA moves assets1 along with this VM")
    assert admin.post(url, json={"target": "node2", "online": True, "restart": True}, headers=H).status_code == 202
    assert sent(upstream) == [("POST", "/nodes/node4/qemu/214/migrate", {"target": "node2", "online": "1"})]
    snapshot_on_local(upstream)
    storage(upstream, scratch=EVERYWHERE)
    d = refused(admin.post(url, json={"target": "node2", "restart": True}, headers=H), 409, "migrate_blocked")
    assert d["sids"] == ["ct:311"] and d["blockers"][0].startswith("HA moves assets1 along, and it cannot move: Snapshot old on scratch")
    assert admin.get(f"{url}?target=node2").json()["data"]["blockers"] == d["blockers"] and len(sent(upstream)) == 1


def test_a_vms_own_move_without_a_running_container_asks_nothing(admin, upstream):
    url = "/api/v1/vms/node4/214/migrate"
    vm_check(upstream, "vm:218")
    n = len(upstream.calls)
    assert admin.post(url, json={"target": "node2"}, headers=H).status_code == 202
    assert [c.url.path.removeprefix("/api2/json") for c in upstream.calls[n:]] == ["/cluster/resources"] + ["/nodes/node4/qemu/214/migrate"] * 2
    vm_check(upstream, "ct:311")
    upstream.cluster.set_container(311, status="stopped")
    assert admin.post(url, json={"target": "node2"}, headers=H).status_code == 202
    upstream.cluster.set_container(311, status="running")["row"]["node"] = "node2"
    assert admin.post(url, json={"target": "node2"}, headers=H).status_code == 202


def test_a_vm_that_moves_along_does_not_restart(admin, upstream):
    upstream.cluster.containers[311]["migrate"] = {"running": 1, "allowed-nodes": ["node2"], "dependent-ha-resources": ["vm:214"]}
    d = refused(admin.post(f"{CTS}/node4/311/migrate", json={"target": "node2"}, headers=H), 409, "restart_required")
    assert d["containers"] == [{"sid": "ct:311", "name": "assets1"}] and "along" not in d["detail"]


def test_along_in_both_checks(admin, upstream):
    """ct:311 and vm:214 are on node4; vm:218 is on the target already, ct:4242 does not exist."""
    upstream.cluster.containers[311]["migrate"] = {"running": 1, "allowed-nodes": ["node2"], "dependent-ha-resources": ["vm:214", "vm:218", "ct:313", "ct:312"]}
    ct, vm = f"{CTS}/node4/311/migrate", "/api/v1/vms/node4/214/migrate"
    assert admin.get(f"{ct}?target=node2").json()["data"]["along"] == [
        {"sid": "ct:312", "name": "ci1", "running": True}, {"sid": "ct:313", "name": "wiki1", "running": False}, {"sid": "vm:214", "name": "crm1", "running": True}]
    vm_check(upstream, "vm:218", "ct:4242", "ct:311")
    assert admin.get(f"{vm}?target=node2").json()["data"]["along"] == [{"sid": "ct:311", "name": "assets1", "running": True}]
    assert admin.get(vm).json()["data"]["along"] == admin.get(ct).json()["data"]["along"] == []
    upstream.cluster.set_container(311, status="stopped")
    assert admin.get(f"{vm}?target=node2").json()["data"]["along"][0]["running"] is False
    upstream.override = lambda path, params: (500, {"data": None}) if path == "/nodes/node4/lxc/311/status/current" else None
    assert admin.get(f"{vm}?target=node2").json()["data"]["along"][0]["running"] is True
    upstream.override = None
    ha_state(upstream, "ct:311", "ignored")
    assert admin.get(f"{ct}?target=node2").json()["data"]["along"] == []


# ---- deploy into a rule ----

DEPLOY = {"count": 1, "names": ["lab-db1"], "target_node": "node5", "full": True, "start_after": True}
SENTENCE = ("This rule also places a container. Deploy without this rule, then add the VM to it on the HA page, which asks before the "
            "container restarts")


@pytest.mark.parametrize("rules,rule,places", [
    ([TOGETHER], "together", True), ([{**TOGETHER, "disable": 1}], "together", True), ([TOGETHER], "san-nodes", True),
    ([{**TOGETHER, "disable": 1}], "san-nodes", False), ([{**TOGETHER, "affinity": "negative"}], "san-nodes", False),
    ([{**TOGETHER, "resources": "ct:311,vm:999"}, {**TOGETHER, "rule": "b", "resources": "vm:999,vm:205"}], "db-files-apart", True)],
    ids=["named", "named, off", "joined", "joined by a rule that is off", "kept apart", "through two"])
def test_no_deploy_into_a_rule_that_places_a_container(admin, upstream, rules, rule, places):
    upstream.cluster.ha_rules += rules
    r = admin.post("/api/v1/templates/node4/901/deploy/plan", json={**DEPLOY, "ha": {"rule": rule}}, headers=H)
    if places:
        assert refused(r, 409, "container_rule")["detail"] == SENTENCE
        refused(admin.post("/api/v1/templates/node4/901/deploy", json={**DEPLOY, "ha": {"rule": rule}}, headers=H), 409, "container_rule")
    else:
        assert r.status_code == 200, r.text
    assert sent(upstream) == []


def test_a_rule_that_gets_a_container_while_the_job_runs(admin, upstream):
    def hook(request):
        if request.method == "POST" and request.url.path.endswith("/cluster/ha/resources"):
            add_rule(upstream, **{**TOGETHER, "resources": "ct:311,vm:205"})
        return None
    upstream.hook = hook
    r = admin.post("/api/v1/templates/node4/901/deploy", json={**DEPLOY, "ha": {"rule": "db-files-apart"}}, headers=H)
    job = wait_job(admin, r.json()["job"])
    step = next(s for s in job["chains"][0]["steps"] if s["key"] == "ha")
    assert step["status"] == "failed" and f"{SENTENCE} (the VM is HA-managed, but in no rule)" in str(step)
    assert [c for c in sent(upstream) if c[1].startswith("/cluster/ha/rules")] == []
