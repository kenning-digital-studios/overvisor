# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 2: moving containers. The migrate check and its blockers, the move, HA with ct: ids, maintenance and balance."""
import json

import pytest

from app import balancestate, lxc
from tests import pvemock
from tests.conftest import WRITE_HEADERS as H
from tests.test_lxc02_actions import CANARY, CTS, FORBIDDEN, admin, audit_text, refused, sent, valid  # noqa: F401 (admin: a fixture)

HA = "/api/v1/cluster/ha"
CAUSE = "Snapshot before-upgrade, clean on scratch: Proxmox cannot move a container with snapshots on this storage"
SNAP_TEXT = f"{CAUSE}. It would shut the container down, fail and start it again."
NO_SCRATCH = "node2: it does not have the storage scratch, which holds a volume of this container"  # in the example it is on node1 only


def without_snapshots(upstream, vmid=312):
    upstream.cluster.containers[vmid]["snapshots"] = []


def storage(upstream, **by_name):
    """GET /storage with other types: {name: {...}}, None takes one away."""
    rows = [{**s, **(by_name.get(s["storage"]) or {})} for s in pvemock.load("storage_cfg") if by_name.get(s["storage"], 1) is not None]
    upstream.override = lambda path, params: (200, {"data": rows}) if path == "/storage" else None


EVERYWHERE = {"nodes": ""}


def ha_state(upstream, sid, state):
    for r in upstream.cluster.ha_resources:
        if r["sid"] == sid:
            r["state"] = state
    for e in upstream.cluster.ha_status:
        if e.get("sid") == sid:
            e["request_state"] = state


def disarmed(upstream, mode):
    next(e for e in upstream.cluster.ha_status if e.get("type") == "fencing").update({"armed-state": "disarmed", "resource_mode": mode})


def snapshot_on_local(upstream, vmid=311):
    ct = upstream.cluster.containers[vmid]
    ct["config"]["mp0"] = f"scratch:vm-{vmid}-disk-1,mp=/data,size=1G"
    ct["snapshots"] = [{"name": "old", "snaptime": 1}]


# ---- the check ----

def test_the_check_has_the_contracts_answer(admin, upstream):
    d = admin.get(f"{CTS}/node1/312/migrate?target=node2").json()["data"]
    assert set(d) == {"running", "restart", "timeout_default", "ha", "allowed_nodes", "not_allowed_nodes", "local_volumes", "along", "blockers"}
    assert d["along"] == []
    assert (d["running"], d["restart"], d["timeout_default"], d["ha"]) == (True, True, 180, False)
    assert d["allowed_nodes"] == ["node2", "node3", "node4", "node5"] and d["not_allowed_nodes"] == {}
    root = next(v for v in d["local_volumes"] if v["key"] == "rootfs")
    assert set(root) == {"key", "volid", "storage", "storage_type", "shared", "snapshots"}
    assert (root["storage"], root["storage_type"], root["shared"], sorted(root["snapshots"])) == ("scratch", "lvmthin", False, ["before-upgrade", "clean"])
    assert d["blockers"] == [NO_SCRATCH, SNAP_TEXT] and admin.get(f"{CTS}/node1/312/migrate").json()["data"]["blockers"] == [SNAP_TEXT]
    storage(upstream, scratch=EVERYWHERE)
    assert admin.get(f"{CTS}/node1/312/migrate?target=node2").json()["data"]["blockers"] == [SNAP_TEXT] and valid(upstream) and sent(upstream) == []


def test_a_stopped_container_and_a_shared_storage(admin, upstream):
    d = admin.get(f"{CTS}/node1/313/migrate?target=node2").json()["data"]
    assert d["running"] is d["restart"] is False and d["blockers"] == []
    d = admin.get(f"{CTS}/node4/311/migrate?target=node2").json()["data"]
    assert d["ha"] is True and all(v["shared"] for v in d["local_volumes"]) and d["blockers"] == []


@pytest.mark.parametrize("change,blocked", [
    ({"type": "lvmthin"}, True), ({"type": "dir"}, True), ({"type": "lvm"}, True), ({"type": "zfs-new"}, True), (None, True),
    ({"type": "zfspool"}, False), ({"type": "btrfs"}, False), ({"type": "nfs"}, False), ({"type": "dir", "shared": 1}, False)])
def test_snapshots_block_by_storage_type(admin, upstream, change, blocked):
    storage(upstream, scratch=change and {**change, **EVERYWHERE})
    url = f"{CTS}/node1/312/migrate"
    assert bool(admin.get(f"{url}?target=node2").json()["data"]["blockers"]) is blocked
    r = admin.post(url, json={"target": "node2", "restart": True}, headers=H)
    if blocked:
        assert refused(r, 409, "migrate_blocked")["blockers"][0].startswith("Snapshot ") and sent(upstream) == []
    else:
        assert r.status_code == 202 and len(sent(upstream)) == 1


def test_a_snapshot_on_an_unused_volume_blocks():
    rows = lxc.local_volumes({"unused0": "scratch:vm-1-disk-1"}, {"old": {"unused0": "scratch:vm-1-disk-1"}}, [{"storage": "scratch", "type": "lvmthin"}])
    assert lxc.snapshot_blockers(rows) != []


def test_a_target_without_the_containers_storage_blocks(admin, upstream):
    upstream.cluster.containers[311]["config"]["mp0"] = "scratch:vm-311-disk-1,mp=/data,size=1G"
    storage(upstream, scratch={"nodes": "node1,node4"})
    d = admin.get(f"{CTS}/node4/311/migrate?target=node2").json()["data"]
    assert d["blockers"] != []


def test_a_storage_that_is_not_on_the_target_stops_the_move(admin, upstream):
    without_snapshots(upstream)
    body = refused(admin.post(f"{CTS}/node1/312/migrate", json={"target": "node2", "restart": True}, headers=H), 409, "migrate_blocked")
    assert body["blockers"] == [NO_SCRATCH] and sent(upstream) == []
    storage(upstream, scratch={"nodes": "node1,node2"})
    assert admin.post(f"{CTS}/node1/312/migrate", json={"target": "node2", "restart": True}, headers=H).status_code == 202


@pytest.mark.parametrize("option,text", [
    ({"mp5": "/srv/media,mp=/media"}, "mp5 is a directory of the node"), ({"mp5": "/dev/sdb1,mp=/disk"}, "mp5 is a device of the node"),
    ({"rootfs": "/srv/root"}, "rootfs is a directory of the node"), ({"mp5": "/srv/media,mp=/media,shared=0"}, "mp5 is a directory of the node"),
    ({"mp5": "volume=/srv/media,mp=/media,shared=what"}, "mp5 is a directory of the node"),
    ({"mp5": "/srv/media,mp=/media,shared=1"}, None), ({"mp5": "san-vm:vm-1-disk-1,mp=/d"}, None), ({}, None)])
def test_mounts_of_the_node_block_unless_they_are_shared(option, text):
    out = lxc.mount_blockers(option)
    assert out == ([f"{text} that is not shared: Proxmox cannot move the container"] if text else [])


def test_a_volume_that_only_a_snapshot_holds_blocks_too():
    rows = lxc.local_volumes({"rootfs": "san:vm-1-disk-0,size=8G"}, {"old": {"rootfs": "san:vm-1-disk-0", "mp0": "scratch:vm-1-disk-1,mp=/d"}},
                             [{"storage": "san", "type": "lvm", "shared": 1}, {"storage": "scratch", "type": "lvmthin"}])
    assert [(r["volid"], r["snapshots"]) for r in rows] == [("san:vm-1-disk-0", ["old"]), ("scratch:vm-1-disk-1", ["old"])]
    assert lxc.snapshot_blockers(rows)[0].startswith("Snapshot old on scratch:")


def test_proxmoxs_reasons_and_the_own_node_block(admin, upstream):
    upstream.cluster.containers[311]["migrate"] = {
        "running": 1, "allowed-nodes": ["node1"], "not-allowed-nodes": {
            "node2": {"blocking-ha-resources": [{"sid": "vm:214", "cause": "resource-affinity"}]},
            "node3": {"guest-identity-unsupported": {"version": "9.2.1", "required-version": "9.3.0"}}}}
    def blockers(t):
        return admin.get(f"{CTS}/node4/311/migrate?target={t}").json()["data"]["blockers"]
    assert blockers("node1") == []
    assert blockers("node2") == ["node2: blocked by HA rules: vm:214 (resource-affinity)"]
    assert blockers("node3") == ["node3: its Proxmox VE 9.2.1 does not keep the identity of a guest (from 9.3.0 on)"]
    assert blockers("node4") == ["The container is already on node4"]
    assert blockers("node5") == ["node5: Proxmox does not list it as a node this container may move to"]
    for t in ("node2", "node3", "node4", "node5"):
        refused(admin.post(f"{CTS}/node4/311/migrate", json={"target": t, "restart": True}, headers=H), 409, "migrate_blocked")
        refused(admin.post(f"{HA}/resources/ct:311/relocate", json={"node": t}, headers=H), *((400, "bad_request") if t == "node4" else (409, "migrate_blocked")))
    assert sent(upstream) == []


# ---- the move ----

def test_no_allowed_node_at_all_blocks(admin, upstream):
    upstream.cluster.containers[312]["snapshots"] = []
    upstream.cluster.containers[312]["migrate"] = {"running": 1, "allowed-nodes": [], "not-allowed-nodes": {}}
    refused(admin.post(f"{CTS}/node1/312/migrate", json={"target": "node2", "restart": True}, headers=H), 409, "migrate_blocked")


@pytest.mark.parametrize("answer", [{"running": 1, "allowed-nodes": []}, {"running": 1}, {"running": 1, "allowed-nodes": None}, None])
def test_no_list_of_allowed_nodes_blocks_with_nothing_else_in_the_way(admin, upstream, answer):
    upstream.override = lambda path, params: (200, {"data": answer}) if path == "/nodes/node4/lxc/311/migrate" else None
    body = refused(admin.post(f"{CTS}/node4/311/migrate", json={"target": "node2", "restart": True}, headers=H), 409, "migrate_blocked")
    assert body["blockers"] == ["node2: Proxmox does not list it as a node this container may move to"] and sent(upstream) == []


def test_a_container_that_only_proxmoxs_check_calls_running_needs_restart(admin, upstream):
    upstream.cluster.containers[313]["migrate"] = {"running": 1, "allowed-nodes": ["node2"], "not-allowed-nodes": {}}
    refused(admin.post(f"{CTS}/node1/313/migrate", json={"target": "node2"}, headers=H), 409, "restart_required")
    assert admin.post(f"{CTS}/node1/313/migrate", json={"target": "node2", "restart": True}, headers=H).status_code == 202
    assert sent(upstream)[0][2] == {"target": "node2", "restart": "1", "timeout": "180"}


def test_a_running_container_moves_only_with_restart(admin, upstream):
    without_snapshots(upstream)
    storage(upstream, scratch=EVERYWHERE)
    url = f"{CTS}/node1/312/migrate"
    for body in ({"target": "node2"}, {"target": "node2", "restart": False}):
        refused(admin.post(url, json=body, headers=H), 409, "restart_required")
    assert sent(upstream) == []
    r = admin.post(url, json={"target": "node2", "restart": True}, headers=H)
    assert r.status_code == 202 and r.json()["restart"] is True and r.json()["upid"].split(":")[5] == "vzmigrate"
    admin.post(url, json={"target": "node2", "restart": True, "timeout": 60}, headers=H)
    assert [c[2] for c in sent(upstream)] == [{"target": "node2", "restart": "1", "timeout": t} for t in ("180", "60")] and valid(upstream)


def test_a_stopped_container_moves_without_restart(admin, upstream):
    r = admin.post(f"{CTS}/node1/313/migrate", json={"target": "node3", "restart": True}, headers=H)
    assert r.json()["restart"] is False and sent(upstream) == [("POST", "/nodes/node1/lxc/313/migrate", {"target": "node3"})]


def test_an_ha_managed_container_moves_through_ha(admin, upstream):
    r = admin.post(f"{CTS}/node4/311/migrate", json={"target": "node2", "restart": True}, headers=H)
    assert r.status_code == 200 and r.json()["restart"] is True and r.json()["requested_node"] == "node2"
    assert sent(upstream) == [("POST", "/cluster/ha/resources/ct:311/relocate", {"node": "node2"})] and valid(upstream)


def test_a_container_that_ha_ignores_is_moved_by_its_own_call(admin, upstream):
    ha_state(upstream, "ct:311", "ignored")
    r = admin.post(f"{CTS}/node4/311/migrate", json={"target": "node2", "restart": True}, headers=H)
    assert r.status_code == 202, r.text
    assert sent(upstream) == [("POST", "/nodes/node4/lxc/311/migrate", {"target": "node2", "restart": "1", "timeout": "180"})]


def test_while_ha_is_disarmed_in_the_mode_ignore_a_container_moves_by_its_own_call(admin, upstream):
    url = f"{CTS}/node4/311/migrate"
    disarmed(upstream, "freeze")
    assert admin.get(f"{url}?target=node2").json()["data"]["ha"] is True
    disarmed(upstream, "ignore")
    assert admin.get(f"{url}?target=node2").json()["data"]["ha"] is False
    assert admin.post(url, json={"target": "node2", "restart": True}, headers=H).status_code == 202
    assert [c[1] for c in sent(upstream)] == ["/nodes/node4/lxc/311/migrate"]


def test_ha_on_standby_is_not_disarmed():
    entry = {"type": "fencing", "resource_mode": "ignore"}
    assert [lxc.ha_ignores([{**entry, "armed-state": s}]) for s in ("armed", "standby", "disarming", "disarmed")] == [False, False, True, True]


def test_ha_rules_that_block_a_relocate_are_a_refusal(admin, upstream):
    answer = {"requested-node": "node2", "blocking-resources": [{"sid": "vm:214", "cause": "resource-affinity"}]}
    upstream.override = lambda path, params: (200, {"data": answer}) if path.endswith("/relocate") else None
    r = admin.post(f"{CTS}/node4/311/migrate", json={"target": "node2", "restart": True}, headers=H)
    assert refused(r, 409, "ha_blocked")["blocking"] == [{"sid": "vm:214", "cause": "resource-affinity"}]


@pytest.mark.parametrize("body", [{"target": "node2", "online": True}, {"target": "node2", "timeout": 0}, {"target": "node2", "timeout": 3601},
                                  {"target": "node9", "restart": True}, {"target": "a/b"}, {"target": "node2", "targetstorage": "x"}, {}])
def test_other_move_parameters_are_400(admin, upstream, body):
    assert admin.post(f"{CTS}/node1/313/migrate", json=body, headers=H).status_code == 400 and upstream.ops_calls() == []


@pytest.mark.parametrize("what", FORBIDDEN)
def test_a_container_that_is_not_managed_does_not_move_and_ha_does_not_change_it(admin, upstream, audit_dir, what):
    options, code = FORBIDDEN[what]
    upstream.cluster.set_container(311, **options)
    calls = [admin.get(f"{CTS}/node4/311/migrate?target=node2"),
             admin.post(f"{CTS}/node4/311/migrate", json={"target": "node2", "restart": True}, headers=H),
             admin.post(f"{HA}/resources", json={"sid": "ct:311"}, headers=H),
             admin.put(f"{HA}/resources/ct:311", json={"state": "stopped", "confirm": "assets1"}, headers=H),
             admin.request("DELETE", f"{HA}/resources/ct:311", json={}, headers=H),
             admin.post(f"{HA}/resources/ct:311/migrate", json={"node": "node2"}, headers=H),
             admin.post(f"{HA}/resources/ct:311/relocate", json={"node": "node2"}, headers=H),
             admin.post(f"{HA}/rules", json={"rule": "r1", "type": "node-affinity", "resources": ["ct:311"], "nodes": [{"node": "node2"}]}, headers=H)]
    assert [[b["code"] for b in refused(r, 409, "not_managed")["blocks"]] for r in calls] == [[code]] * len(calls)
    assert upstream.ops_calls() == [] and CANARY not in "".join(r.text for r in calls) + audit_text(audit_dir)


# ---- HA ----

@pytest.mark.parametrize("how", ["migrate", "relocate"])
def test_an_ha_move_of_a_running_container_needs_the_restart_accepted(admin, upstream, how):
    refused(admin.post(f"{HA}/resources/ct:311/{how}", json={"node": "node2"}, headers=H), 409, "restart_required")
    assert sent(upstream) == []


def test_the_refusal_names_who_would_restart(admin, upstream):
    d = refused(admin.post(f"{HA}/resources/ct:311/migrate", json={"node": "node2", "restart": False}, headers=H), 409, "restart_required")
    assert d["containers"] == [{"sid": "ct:311", "name": "assets1"}]
    assert d["detail"] == ("A running container cannot move live: The HA manager shuts it down, moves it and starts it on the target. "
                           "Send restart: true to accept that")
    upstream.cluster.set_container(311, status="stopped")
    r = admin.post(f"{HA}/resources/ct:311/migrate", json={"node": "node2"}, headers=H)
    assert r.status_code == 200 and r.json()["restart"] is False


@pytest.mark.parametrize("how", ["migrate", "relocate"])
def test_ha_does_not_get_a_move_that_it_would_throw_away(admin, upstream, how):
    def go():
        return refused(admin.post(f"{HA}/resources/ct:311/{how}", json={"node": "node2", "restart": True}, headers=H), 409, "ha_ignored")["detail"]
    ha_state(upstream, "ct:311", "ignored")
    assert go() == "HA does not move ct:311: its requested state is ignored. Move the container itself, with Migrate on its page"
    ha_state(upstream, "ct:311", "started")
    disarmed(upstream, "ignore")
    assert go().startswith("HA does not move ct:311: HA is disarmed") and sent(upstream) == []


def test_an_ha_move_of_a_container_that_ha_does_not_manage(admin, upstream):
    refused(admin.post(f"{HA}/resources/ct:313/relocate", json={"node": "node2"}, headers=H), 404, "not_found")
    assert sent(upstream) == []


def test_an_ha_move_of_a_container_takes_no_conntrack_state(admin, upstream):
    refused(admin.post(f"{HA}/resources/ct:311/migrate", json={"node": "node2", "with_conntrack_state": True}, headers=H), 400, "bad_request")
    assert sent(upstream) == []


def test_an_unknown_container_id_in_ha_is_404(admin, upstream):
    refused(admin.post(f"{HA}/resources", json={"sid": "ct:4242"}, headers=H), 404, "not_found")
    assert sent(upstream) == [] and lxc.UNREADABLE


@pytest.mark.parametrize("how", ["migrate", "relocate"])
def test_both_ha_moves_send_relocate_for_a_container(admin, upstream, how):
    r = admin.post(f"{HA}/resources/ct:311/{how}", json={"node": "node2", "restart": True}, headers=H)
    assert r.status_code == 200 and r.json()["restart"] is True
    assert sent(upstream) == [("POST", "/cluster/ha/resources/ct:311/relocate", {"node": "node2"})]
    r = admin.post(f"{HA}/resources/vm:214/{how}", json={"node": "node2"}, headers=H)
    if r.status_code == 200:
        assert "restart" not in r.json() and sent(upstream)[1][1].endswith(f"vm:214/{how}")


def test_ha_add_change_and_remove_a_container(admin, upstream):
    refused(admin.post(f"{HA}/resources", json={"sid": "ct:311"}, headers=H), 409, "exists")
    refused(admin.post(f"{HA}/resources", json={"sid": "ct:314"}, headers=H), 400, "bad_request")  # a template
    refused(admin.post(f"{HA}/resources", json={"sid": "ct:214"}, headers=H), 400, "bad_request")  # a VM
    refused(admin.post(f"{HA}/resources", json={"sid": "ct:312", "state": "stopped"}, headers=H), 409, "confirm_mismatch")
    assert sent(upstream) == []
    assert admin.post(f"{HA}/resources", json={"sid": "ct:312", "max_restart": 2}, headers=H).status_code == 200
    digest = next((r.get("digest") for r in upstream.cluster.ha_resources if r["sid"] == "ct:311"), None) or "ab12"
    refused(admin.put(f"{HA}/resources/ct:311", json={"state": "stopped", "digest": digest}, headers=H), 409, "confirm_mismatch")
    assert admin.put(f"{HA}/resources/ct:311", json={"state": "stopped", "digest": digest, "confirm": "assets1"}, headers=H).status_code == 200
    assert admin.request("DELETE", f"{HA}/resources/ct:312", json={"purge": True}, headers=H).status_code == 200
    assert [(m, p) for m, p, _ in sent(upstream)] == [("POST", "/cluster/ha/resources"), ("PUT", "/cluster/ha/resources/ct:311"),
                                                      ("DELETE", "/cluster/ha/resources/ct:312")]


# ---- HA moves guests together ----

def bound(upstream, vmid=214, *sids):
    """ct:311 has to stay with this guest (both are on node4), and Proxmox's check says so."""
    upstream.cluster.ha_rules.append({"rule": "together", "type": "resource-affinity", "affinity": "positive", "resources": f"vm:{vmid},ct:311"})
    upstream.cluster.migrate_pre = {"running": 1, "allowed_nodes": ["node2"], "dependent-ha-resources": list(sids) or ["ct:311"]}


@pytest.mark.parametrize("how", ["migrate", "relocate"])
def test_a_vm_that_takes_a_running_container_along_needs_the_restart_accepted(admin, upstream, how):
    bound(upstream)
    url = f"{HA}/resources/vm:214/{how}"
    d = refused(admin.post(url, json={"node": "node2"}, headers=H), 409, "restart_required")
    assert d["containers"] == [{"sid": "ct:311", "name": "assets1"}] and d["detail"].startswith("HA moves assets1 along with this VM") and sent(upstream) == []
    r = admin.post(url, json={"node": "node2", "restart": True}, headers=H)
    assert r.status_code == 200 and r.json() == {"requested_node": "node2", "blocking": [], "comigrated": [], "restart": True}
    assert sent(upstream) == [("POST", f"/cluster/ha/resources/vm:214/{how}", {"node": "node2"})]


@pytest.mark.parametrize("why", ["snapshot", "storage", "mount", "unreadable"])
def test_a_vm_does_not_take_a_container_along_that_cannot_move(admin, upstream, why):
    bound(upstream)
    if why == "snapshot":
        snapshot_on_local(upstream)
        storage(upstream, scratch=EVERYWHERE)
    elif why == "storage":
        storage(upstream, **{"san-vm": {"nodes": "node4,node5"}})
    elif why == "mount":
        upstream.cluster.set_container(311, mp5="/srv/media,mp=/media")
    else:
        upstream.override = lambda path, params: (403, {"data": None}) if path.startswith("/nodes/node4/lxc/311/") else None
    d = refused(admin.post(f"{HA}/resources/vm:214/migrate", json={"node": "node2", "restart": True}, headers=H), 409, "migrate_blocked")
    assert d["sids"] == ["ct:311"] and len(d["blockers"]) == 1 and d["blockers"][0].startswith("HA moves assets1 along, and it cannot move: ")
    assert sent(upstream) == []


def test_a_vm_without_a_running_container_beside_it_answers_as_before(admin, upstream):
    url, before = f"{HA}/resources/vm:214/migrate", {"requested_node": "node2", "blocking": [], "comigrated": []}
    assert admin.post(url, json={"node": "node2"}, headers=H).json() == before
    assert [c[0] for c in upstream.ops_calls()] == ["POST"]  # no rule binds a VM to a container: Proxmox is not even asked
    bound(upstream, 214, "vm:218", "ct:4242")  # another VM, and a container that no longer exists
    assert admin.post(url, json={"node": "node2"}, headers=H).json() == before
    upstream.cluster.migrate_pre["dependent-ha-resources"] = ["ct:311"]
    upstream.cluster.set_container(311, status="stopped")
    assert admin.post(url, json={"node": "node2"}, headers=H).json() == before
    upstream.cluster.set_container(311, status="running")["row"]["node"] = "node2"  # it is there already
    assert admin.post(url, json={"node": "node2"}, headers=H).json() == before


def test_a_container_that_takes_another_one_along(admin, upstream):
    upstream.cluster.add_container(330, {**upstream.cluster.containers[311]["config"], "hostname": "assets2"}, node="node4")
    upstream.cluster.containers[311]["migrate"] = {"running": 0, "allowed-nodes": ["node2"], "dependent-ha-resources": ["ct:330"]}
    upstream.cluster.set_container(311, status="stopped")
    url = f"{CTS}/node4/311/migrate"
    d = admin.get(f"{url}?target=node2").json()["data"]
    assert (d["running"], d["restart"], d["blockers"]) == (False, True, [])
    for u, b in ((url, {"target": "node2"}), (f"{HA}/resources/ct:311/relocate", {"node": "node2"})):
        assert refused(admin.post(u, json=b, headers=H), 409, "restart_required")["containers"] == [{"sid": "ct:330", "name": "assets2"}]
    snapshot_on_local(upstream, 330)
    assert any(x.startswith("HA moves assets2 along, and it cannot move: Snapshot old on scratch") for x in
               refused(admin.post(url, json={"target": "node2", "restart": True}, headers=H), 409, "migrate_blocked")["blockers"])
    assert sent(upstream) == []


# ---- HA rules ----


@pytest.mark.parametrize("method", ["PUT", "DELETE"])
def test_a_rule_with_a_container_that_is_not_managed_is_not_changed(admin, upstream, method):
    upstream.cluster.ha_rules.append({"rule": "pin-ct", "type": "node-affinity", "resources": "ct:311", "nodes": "node4", "strict": 1})
    upstream.cluster.set_container(311, unprivileged=None)
    body = {"type": "node-affinity", "nodes": [{"node": "node2"}], "strict": True} if method == "PUT" else None
    refused(admin.request(method, f"{HA}/rules/pin-ct", json=body, headers=H), 409, "not_managed")
    assert sent(upstream) == []


def test_a_rule_does_not_send_a_blocked_container_away(admin, upstream):
    """HA moves it to comply with the rule: shut down, fail, start again."""
    snapshot_on_local(upstream)
    body = {"rule": "pin-ct", "type": "node-affinity", "resources": ["ct:311"], "nodes": [{"node": "node2"}], "strict": True}
    refused(admin.post(f"{HA}/rules", json=body, headers=H), 409, "migrate_blocked")
    assert sent(upstream) == []


def test_a_changed_rule_goes_through_the_guard(admin, upstream):
    upstream.cluster.ha_rules.append({"rule": "pin-ct", "type": "node-affinity", "resources": "vm:224", "nodes": "node1"})
    upstream.cluster.set_container(311, unprivileged=None)
    body = {"type": "node-affinity", "resources": ["vm:224", "ct:311"], "nodes": [{"node": "node2"}]}
    refused(admin.put(f"{HA}/rules/pin-ct", json=body, headers=H), 409, "not_managed")
    assert sent(upstream) == []


PIN = {"type": "node-affinity", "resources": ["ct:311"], "nodes": [{"node": "node2"}], "strict": True}


def pinned(upstream, **more):
    """Without the example cluster's own node rule for vm:224: Proxmox drops both rules when a guest is in two."""
    san = next(r for r in upstream.cluster.ha_rules if r["rule"] == "san-nodes")
    san["resources"] = san["resources"].replace("vm:224,", "")
    upstream.cluster.ha_rules.append({"rule": "pin-ct", "type": "node-affinity", "resources": "vm:224,ct:311", "nodes": "node4", "strict": 1, **more})


NOTHING_MOVES = [("PUT", {"type": "node-affinity", "comment": "x"}), ("PUT", {"type": "node-affinity", "resources": ["vm:224"]}), ("DELETE", {}), ("DELETE", None)]


@pytest.mark.parametrize("method,path,body", [("POST", "", {"rule": "new-pin", **PIN}), ("PUT", "/pin-ct", PIN),
                                              ("PUT", "/pin-ct", {"type": "node-affinity", "nodes": [{"node": "node2"}]})],
                         ids=["new", "changed", "not named in the request"])
def test_a_rule_that_moves_a_running_container_needs_the_restart_accepted(admin, upstream, method, path, body):
    if path:
        pinned(upstream)
    d = refused(admin.request(method, f"{HA}/rules{path}", json=body, headers=H), 409, "restart_required")
    assert d["containers"] == [{"sid": "ct:311", "name": "assets1"}] and "HA move assets1" in d["detail"] and sent(upstream) == []
    assert admin.request(method, f"{HA}/rules{path}", json={**body, "restart": True}, headers=H).status_code == 200
    assert len(sent(upstream)) == 1 and "restart" not in sent(upstream)[0][2]


@pytest.mark.parametrize("blocked", [False, True])
@pytest.mark.parametrize("method,body", NOTHING_MOVES, ids=["comment", "taken out", "deleted", "deleted without a body"])
def test_a_change_of_its_rule_that_leaves_the_container_where_it_is_asks_nothing(admin, upstream, method, body, blocked):
    pinned(upstream)
    if blocked:
        snapshot_on_local(upstream)
    assert admin.request(method, f"{HA}/rules/pin-ct", json=body, headers=H).status_code == 200 and len(sent(upstream)) == 1


def test_a_rule_with_a_stopped_container_needs_nothing(admin, upstream):
    pinned(upstream)
    upstream.cluster.set_container(311, status="stopped")
    snapshot_on_local(upstream)
    assert admin.put(f"{HA}/rules/pin-ct", json=PIN, headers=H).status_code == 200
    assert admin.delete(f"{HA}/rules/pin-ct", headers=H).status_code == 200


def test_a_blocked_container_stops_a_change_that_would_move_it(admin, upstream):
    snapshot_on_local(upstream)
    storage(upstream, scratch=EVERYWHERE)
    cause = "Snapshot old on scratch: Proxmox cannot move a container with snapshots on this storage"
    d = refused(admin.post(f"{HA}/rules", json={"rule": "new-pin", **PIN, "restart": True}, headers=H), 409, "migrate_blocked")
    assert d["detail"] == f"assets1: {cause}. HA could not move it; delete the snapshots or leave it out of the rule"
    assert (d["blockers"], d["sids"]) == ([f"assets1: {cause}"], ["ct:311"])
    pinned(upstream)
    for restart in (True, False):
        d = refused(admin.put(f"{HA}/rules/pin-ct", json={**PIN, "restart": restart}, headers=H), 409, "migrate_blocked")
        assert d["detail"].endswith("HA could not move it; delete the snapshots or let the HA rules keep it on node4")
    assert sent(upstream) == []


def test_a_rule_is_judged_by_the_nodes_it_leaves(admin, upstream):
    """Only where the rules as they would be could send the container is its storage needed."""
    storage(upstream, **{"san-vm": {"nodes": "node3,node4"}})
    def go(node, **more):
        return admin.post(f"{HA}/rules", json={"rule": "new-pin", **PIN, "nodes": [{"node": node}], "restart": True, **more}, headers=H)
    d = refused(go("node2"), 409, "migrate_blocked")
    assert d["blockers"] == ["assets1: the storage san-vm, which holds a volume of it, is not on node2, where HA may move it"]
    assert d["detail"].endswith("HA could not move it; leave it out of the rule")
    assert go("node3").status_code == 200
    # the example cluster does not move it: it is still on node4. Without that rule HA could choose any node, and then it stays
    assert admin.put(f"{HA}/rules/new-pin", json={"type": "node-affinity", "disable": True}, headers=H).status_code == 200
    upstream.cluster.ha_rules[-1]["disable"] = 1
    d = refused(admin.put(f"{HA}/rules/new-pin", json={"type": "node-affinity", "nodes": [{"node": "node1"}], "disable": False}, headers=H), 409, "migrate_blocked")
    assert "not on node1" in d["blockers"][0]
    assert admin.put(f"{HA}/rules/new-pin", json={"type": "node-affinity", "disable": False, "restart": True}, headers=H).status_code == 200
    assert admin.delete(f"{HA}/rules/new-pin", headers=H).status_code == 200
    assert [c[0] for c in sent(upstream)] == ["POST", "PUT", "PUT", "DELETE"]


# ---- maintenance ----

def plan(client, node="node4"):
    return client.get(f"/api/v1/nodes/{node}/maintenance").json()["data"]


def test_maintenance_says_which_containers_restart(admin, upstream):
    rows = {g["vmid"]: g for g in plan(admin)["guests"]}
    assert rows[311]["on_maintenance"]["kind"] == "moves" and rows[311]["restart"] is True
    assert all("restart" not in g for v, g in rows.items() if v != 311)
    r = admin.put("/api/v1/nodes/node4/maintenance", json={"enable": True}, headers=H)
    assert r.status_code == 200 and sent(upstream) == [("PUT", "/nodes/node4/maintenance", {"maintenance-mode": "enable"})]


def test_a_stopped_container_is_not_announced_as_a_restart(admin, upstream):
    upstream.cluster.set_container(311, status="stopped")
    row = next(g for g in admin.get("/api/v1/nodes/node4/maintenance").json()["data"]["guests"] if g["vmid"] == 311)
    assert row["on_maintenance"]["kind"] == "moves" and "restart" not in row


DOWN = "Proxmox would shut it down and keep it down for the whole maintenance."
IGNORED = "et its HA state to ignored (it then stays on the node and runs)."


def test_maintenance_with_a_blocked_container(admin, upstream):
    """Proxmox moves the guests by itself: Overvisor cannot leave one out, so it does not turn maintenance mode on."""
    snapshot_on_local(upstream)
    storage(upstream, scratch=EVERYWHERE)
    row = next(g for g in plan(admin)["guests"] if g["vmid"] == 311)
    assert row["on_maintenance"]["kind"] == "blocked" and row["on_maintenance"]["blockers"][0].startswith("Snapshot old on scratch:")
    assert "restart" not in row
    body = refused(admin.put("/api/v1/nodes/node4/maintenance", json={"enable": True}, headers=H), 409, "migrate_blocked")
    cause = "Snapshot old on scratch: Proxmox cannot move a container with snapshots on this storage"
    assert (body["sids"], body["blockers"]) == (["ct:311"], [f"assets1: {cause}"])
    assert body["detail"] == f"assets1 cannot move, because {cause}. {DOWN} Delete the snapshots, or s{IGNORED}"
    assert sent(upstream) == []
    assert admin.put("/api/v1/nodes/node4/maintenance", json={"enable": False}, headers=H).status_code == 200


def test_what_cannot_be_read_blocks(admin, upstream):
    upstream.override = lambda path, params: (403, {"data": None}) if path == "/nodes/node4/lxc/311/snapshot" else None
    row = next(g for g in plan(admin)["guests"] if g["vmid"] == 311)
    assert row["on_maintenance"] == {"kind": "blocked", "blockers": [lxc.UNREADABLE]}
    d = refused(admin.put("/api/v1/nodes/node4/maintenance", json={"enable": True}, headers=H), 409, "migrate_blocked")["detail"]
    assert d == f"assets1: {lxc.UNREADABLE}. If it cannot, {DOWN} S{IGNORED}" and "elete the snapshots" not in d and sent(upstream) == []


def test_maintenance_and_a_bind_mount(admin, upstream):
    upstream.cluster.set_container(311, mp5="/srv/media,mp=/media")
    row = next(g for g in admin.get("/api/v1/nodes/node4/maintenance").json()["data"]["guests"] if g["vmid"] == 311)
    assert row["on_maintenance"]["kind"] == "blocked"


def test_maintenance_sees_a_mount_and_a_storage_that_not_every_node_has(admin, upstream):
    def go():
        r = admin.put("/api/v1/nodes/node4/maintenance", json={"enable": True}, headers=H)
        return r.status_code if r.status_code == 200 else refused(r, 409, "migrate_blocked")["detail"]
    upstream.cluster.set_container(311, mp5="/srv/media,mp=/media")
    assert go() == f"assets1 cannot move, because mp5 is a directory of the node that is not shared: Proxmox cannot move the container. {DOWN} S{IGNORED}"
    upstream.cluster.set_container(311, mp5="/srv/media,mp=/media,shared=1")  # not managed, and it moves
    storage(upstream, **{"san-vm": {"nodes": "node3,node4,node5"}})
    assert go() == ("assets1 cannot move, because the storage san-vm, which holds a volume of it, is not on node1, node2, where HA may move it. "
                    f"{DOWN} S{IGNORED}")
    assert sent(upstream) == []
    upstream.cluster.ha_rules.append({"rule": "where", "type": "node-affinity", "resources": "ct:311", "nodes": "node3,node4", "strict": 1})
    assert go() == 200


def test_an_ignored_container_does_not_stop_maintenance(admin, upstream):
    snapshot_on_local(upstream)
    ha_state(upstream, "ct:311", "ignored")
    assert admin.put("/api/v1/nodes/node4/maintenance", json={"enable": True}, headers=H).status_code == 200


# ---- balance ----

def rows(**kinds):
    base = {"node": "node1", "not_ha": [], "ha_state": [], "auto_off": [], "kept_with": [], "no_target": []}
    return [{**base, **kinds}]


def guest(sid, **more):
    return {"vmid": int(sid[3:]), "sid": sid, "name": sid.replace(":", ""), "mem": 1.0, "passthrough": False, **more}


def test_a_container_is_proposed_only_without_a_vm_and_only_when_it_can_move():
    fixes = balancestate._fixes
    clear, blocked = {"ct:311": []}, {"ct:311": ["a snapshot"]}
    both, only = rows(not_ha=[guest("ct:311"), guest("vm:214")]), rows(not_ha=[guest("ct:311")])
    assert fixes(both, None, clear) == ["Add vm214 to HA or move it by hand"]
    assert fixes(only, None, clear) == ["Add ct311 (container: restarts) to HA or move it by hand"]
    assert fixes(only, None, blocked) == fixes(only, None) == []  # blocked, or not known
    assert fixes(rows(auto_off=[guest("ct:311")]), None, clear) == ["Allow auto-rebalance on ct311 (container: restarts)"]
    assert fixes(rows(auto_off=[guest("ct:311")], not_ha=[guest("vm:214")]), None, clear) == ["Add vm214 to HA or move it by hand"]
    assert fixes(rows(), 10, clear, [{"resources": ["ct:311"]}]) == ["Lower the margin (now 10 %) in Balancing settings (only containers can move: they restart)"]
    assert fixes(rows(), 10, blocked, [{"resources": ["ct:311"]}]) == []
    assert fixes(rows(), 10, None, [{"resources": ["ct:311"]}, {"resources": ["vm:214"]}]) == [
        "Lower the margin (now 10 %) in Balancing settings (HA may pick a container, which restarts)"]
    assert fixes(rows(), 10, None, [{"resources": ["vm:214"]}]) == ["Lower the margin (now 10 %) in Balancing settings"]


def test_the_audit_log_names_the_container(admin, upstream, audit_dir):
    admin.post(f"{HA}/resources/ct:311/migrate", json={"node": "node2"}, headers=H)
    line = json.loads(audit_text(audit_dir).splitlines()[0])
    assert line["phase"] == "attempt" and line["target"] == {"sid": "ct:311", "vmid": 311}
