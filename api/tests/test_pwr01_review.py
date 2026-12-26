# SPDX-License-Identifier: AGPL-3.0-or-later
"""PWR-01 review. Invented names, the example cluster. test_a_member_that_answers_like_a_standalone_node_* holds finding 1 of
the review closed. The others close gaps the mutation check found."""

import pytest

from app.nodes import only_member
from tests.test_ops01 import H, OWN_HA, OWN_RESOURCES, STANDALONE, admin, one_node, sent  # noqa: F401 (admin and one_node are fixtures)


def test_a_member_that_answers_like_a_standalone_node_is_not_an_only_node(admin, upstream):  # noqa: F811
    """GET /cluster/status of a cluster member without a member list (pmxcfs in local mode, or not reachable for a
    moment) is the same one row as a standalone node's. The guests and the HA rows still name the other nodes."""
    upstream.cluster.status = [dict(e) for e in STANDALONE]
    assert {r["node"] for r in upstream.cluster.ha_status if r.get("node")} > {"node1"}
    r = admin.post("/api/v1/nodes/node1/power", json={"command": "reboot", "confirm": "node1"}, headers=H)
    assert r.status_code == 409, r.text
    assert sent(upstream) == []


@pytest.mark.parametrize("nodes", [None, "1", 0, True, 1.0, 2])
def test_cluster_row_that_does_not_say_one(nodes):
    assert only_member([{"type": "cluster", "nodes": nodes}, *STANDALONE], "node1", OWN_RESOURCES, OWN_HA) is False


def test_cluster_row_that_says_one_next_to_two_node_rows():
    one = {"type": "cluster", "nodes": 1}
    assert only_member([one, *STANDALONE, {"type": "node", "name": "node2", "online": 0}], "node1", OWN_RESOURCES, OWN_HA) is False
    assert only_member([one, *STANDALONE, {"type": "node", "online": 1}], "node1", OWN_RESOURCES, OWN_HA) is False
    assert only_member([one, {"type": "cluster", "nodes": 3}, *STANDALONE], "node1", OWN_RESOURCES, OWN_HA) is False


@pytest.mark.parametrize("ignore_ha", [False, True])
def test_only_node_in_maintenance_mode_and_ignore_ha_change_nothing(admin, one_node, ignore_ha):  # noqa: F811
    one_node.cluster.ha_status += [
        {"id": "lrm:node1", "type": "lrm", "node": "node1", "status": "node1 (maintenance mode, now)"},
        {"id": "service:vm:290", "type": "service", "sid": "vm:290", "node": "node1", "state": "started",
         "crm_state": "started", "request_state": "started"}]
    r = admin.post("/api/v1/nodes/node1/power", json={"command": "shutdown", "confirm": "node1", "ignore_ha": ignore_ha}, headers=H)
    assert r.status_code == 200, r.text
    assert sent(one_node) == [("POST", "/nodes/node1/status", {"command": "shutdown"})]


def test_only_node_sends_nothing_when_the_audit_log_cannot_be_written(admin, one_node, monkeypatch):  # noqa: F811
    from app.audit import AuditError
    auditor = type(admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.kit.ctx.auditor)

    def broken(self, **kw):
        raise AuditError("disk full")
    monkeypatch.setattr(auditor, "begin", broken)
    r = admin.post("/api/v1/nodes/node1/power", json={"command": "reboot", "confirm": "node1"}, headers=H)
    assert r.status_code == 500 and sent(one_node) == []


def test_the_power_route_reads_the_status_anew(admin, one_node):  # noqa: F811
    """A plan read a moment ago is not used: the node that has just joined counts."""
    assert admin.get("/api/v1/nodes/node1/maintenance").json()["data"]["only_node"] is True
    one_node.cluster.status = [{"type": "cluster", "name": "acme-lab", "nodes": 2, "quorate": 1}, *STANDALONE,
                               {"type": "node", "name": "node2", "online": 1}]
    r = admin.post("/api/v1/nodes/node1/power", json={"command": "reboot", "confirm": "node1"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "quorum") and sent(one_node) == []


@pytest.mark.parametrize("read", ["resources", "ha_status"])
def test_the_power_route_reads_the_resources_and_the_ha_status_anew(admin, one_node, read):  # noqa: F811
    """Second look: a row of another node that came after the plan was read (and is not in the cache) counts."""
    assert admin.get("/api/v1/nodes/node1/maintenance").json()["data"]["only_node"] is True
    getattr(one_node.cluster, read)[:] = [*getattr(one_node.cluster, read), {"id": "x", "type": "x", "node": "node2"}]
    r = admin.post("/api/v1/nodes/node1/power", json={"command": "reboot", "confirm": "node1"}, headers=H)
    assert (r.status_code, r.json()["error"]) == (409, "quorum") and sent(one_node) == []
