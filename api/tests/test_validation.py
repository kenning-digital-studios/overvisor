# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validation: anything outside the fixed routes and values is refused and never reaches Proxmox."""
import pytest


@pytest.mark.parametrize("path", [
    "/api/v1/nodes/node9/storage",           # not a node of the cluster (after /cluster/status)
    "/api/v1/nodes/NODE1/storage",
    "/api/v1/nodes/node2;ls/storage",
    "/api/v1/nodes/..%2e/storage",
    "/api/v1/vms/node2/99",                   # vmid below 100
    "/api/v1/vms/node2/1000000000",           # above 999999999
    "/api/v1/vms/node2/abc",
    "/api/v1/vms/node2/-218",
    "/api/v1/vms/node2/109.0",
    "/api/v1/vms/node2/218/rrd?timeframe=year",
    "/api/v1/vms/node2/218/rrd?timeframe=hour%26cf%3DMAX",
    "/api/v1/vms/pvex/218",
])
def test_bad_values_are_400_and_not_forwarded(make, upstream, path):
    c = make()
    c.get("/api/v1/cluster/status")  # learn the node names
    before = len(upstream.calls)
    r = c.get(path)
    assert r.status_code == 400, (path, r.text)
    assert r.json()["error"] == "bad_request"
    assert len(upstream.calls) == before


def test_node_names_are_read_before_the_first_request_that_names_one(make, upstream):
    """GEN-01: there was a fallback to nodeN names until /cluster/status had been read. Now it is read first."""
    c = make(nodes_known=False)
    assert c.get("/api/v1/nodes/node7/storage").status_code == 400  # plausible, but not this cluster's
    assert c.get("/api/v1/nodes/node2/storage").status_code == 200  # learnt without anyone asking for the status
    assert c.get("/api/v1/nodes/node9/storage").status_code == 400
    c.get("/api/v1/cluster/status")
    assert c.get("/api/v1/nodes/node7/storage").status_code == 400  # now the cluster's own list applies


def test_guest_on_another_node_or_unknown_is_404_and_not_forwarded(make, upstream):
    c = make()
    assert c.get("/api/v1/vms/node4/218").json()["error"] == "not_found"   # 218 is on node2
    assert c.get("/api/v1/vms/node2/4242").status_code == 404
    assert [r.url.path for r in upstream.calls] == ["/api2/json/cluster/resources"]


def test_client_query_strings_are_not_forwarded(make, upstream):
    c = make()
    c.get("/api/v1/cluster/resources?type=vm&path=/access/users")
    c.get("/api/v1/vms/node2/218/rrd?timeframe=day&cf=MAX&ds=x")
    assert upstream.calls[0].url.query == b""
    assert dict(upstream.calls[-1].url.params) == {"timeframe": "day", "cf": "AVERAGE"}


@pytest.mark.parametrize("path", ["/api/v1/access/users", "/api2/json/cluster/resources", "/api/v1/nodes/node2/qemu",
                                  "/api/v1/cluster/resources/extra", "/api/v1/proxy/nodes/node2/status", "/"])
def test_no_other_path_exists(make, upstream, path):
    assert make().get(path).status_code == 404
    assert upstream.calls == []


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
def test_other_methods_are_refused(make, upstream, method):
    paths = ["/api/v1/cluster/resources", "/api/v1/meta", "/api/v1/vms/node2/218/rrd"]
    if method != "DELETE":  # DELETE /api/v1/vms/{node}/{vmid} is the delete-VM route since ACT-01 (tests/test_writes.py)
        paths.append("/api/v1/vms/node2/218")
    for path in paths:
        assert make().request(method, path).status_code == 405
    assert upstream.calls == []
