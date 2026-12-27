# SPDX-License-Identifier: AGPL-3.0-or-later
"""Every route against the mocked cluster (the two example data)."""
from tests import pvemock
from tests.conftest import ENDPOINTS


def data(r):
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["stale"] is False and isinstance(body["fetched_at"], float)
    return body["data"]


def test_cluster_routes_pass_the_payload_through(make, upstream):
    c = make()
    assert data(c.get("/api/v1/cluster/resources")) == pvemock.RESOURCES
    assert data(c.get("/api/v1/cluster/status")) == pvemock.load("cluster_status")
    assert data(c.get("/api/v1/cluster/ha/status")) == pvemock.load("ha_status")
    assert data(c.get("/api/v1/cluster/ha/rules")) == pvemock.load("ha_rules")
    paths = [r.url.path for r in upstream.calls]
    assert paths == ["/api2/json/cluster/resources", "/api2/json/cluster/status",
                     "/api2/json/cluster/ha/status/current", "/api2/json/cluster/ha/rules"]


def test_nodes_are_the_node_summary_fields_sorted(make):
    nodes = data(make().get("/api/v1/nodes"))
    assert [n["node"] for n in nodes] == ["node1", "node2", "node3", "node4", "node5"]
    assert set(nodes[0]) == {"node", "status", "cpu", "maxcpu", "mem", "maxmem", "uptime"}  # no ssl_fingerprint, id, level


def test_storage_config_and_node_storage(make):
    c = make()
    cfg = data(c.get("/api/v1/storage/config"))
    assert [s["storage"] for s in cfg] == [s["storage"] for s in pvemock.load("storage_cfg")]
    assert data(c.get("/api/v1/nodes/node4/storage")) == pvemock.load("storage_node4")


def test_vm_detail_reads_config_status_and_snapshots(make, upstream):
    vm = data(make().get("/api/v1/vms/node2/218"))
    assert set(vm) == {"config", "status", "snapshots"}
    assert vm["config"]["name"] == pvemock.load("vm218_config")["name"]
    assert vm["snapshots"] == pvemock.load("vm218_snapshots")
    assert sorted(r.url.path for r in upstream.calls) == sorted([
        "/api2/json/cluster/resources", "/api2/json/nodes/node2/qemu/218/config",
        "/api2/json/nodes/node2/qemu/218/status/current", "/api2/json/nodes/node2/qemu/218/snapshot"])


def test_vm_detail_for_a_container_uses_lxc_paths(make, upstream):
    ct = {"id": "lxc/250", "type": "lxc", "vmid": 250, "node": "node5", "name": "ct250", "status": "running", "maxmem": 2**30, "maxcpu": 1}
    upstream.override = lambda path, params: (
        (200, {"data": pvemock.RESOURCES + [ct]}) if path == "/cluster/resources" else
        (200, {"data": {"hostname": "ct250"}}) if path.startswith("/nodes/node5/lxc/250/") else None)
    vm = data(make().get("/api/v1/vms/node5/250"))
    assert vm["config"] == {"hostname": "ct250"}
    assert {r.url.path for r in upstream.calls if "/lxc/" in r.url.path} == {
        "/api2/json/nodes/node5/lxc/250/config", "/api2/json/nodes/node5/lxc/250/status/current", "/api2/json/nodes/node5/lxc/250/snapshot"}


def test_rrd_hour_day_week(make, upstream):
    c = make()
    hour = data(c.get("/api/v1/vms/node2/218/rrd?timeframe=hour"))
    assert hour == pvemock.CAPTURE["guests"]["218"]["rrd_hour"] and len(hour) > 30
    assert data(c.get("/api/v1/vms/node2/218/rrd?timeframe=week")) == []
    rrd = [r for r in upstream.calls if r.url.path.endswith("/rrddata")]
    assert [dict(r.url.params) for r in rrd] == [{"timeframe": "hour", "cf": "AVERAGE"}, {"timeframe": "week", "cf": "AVERAGE"}]


def test_rrd_defaults_to_hour(make, upstream):
    make().get("/api/v1/vms/node2/218/rrd")
    assert dict([r for r in upstream.calls if r.url.path.endswith("/rrddata")][0].url.params)["timeframe"] == "hour"


def test_live_has_the_expected_shape(make):
    live = data(make().get("/api/v1/live"))
    assert set(live) >= {"cluster_resources", "guests", "nodes"}
    running = {str(r["vmid"]) for r in pvemock.RESOURCES if r["type"] in ("qemu", "lxc") and r["status"] == "running" and not r.get("template")}
    assert set(live["guests"]) == running
    g = live["guests"]["218"]
    assert {"name", "node", "type", "status", "rrd_hour"} <= set(g)
    assert g["status"]["ballooninfo"] and "pressurememoryfull" in g["status"]
    assert not {"blockstat", "nics", "proxmox-support"} & set(g["status"])  # slimmed like the fixture build
    assert set(live["nodes"]) == {"node1", "node2", "node3", "node4", "node5"}
    n = live["nodes"]["node2"]
    assert n["status"]["memory"]["available"] > 0 and len(n["rrd_hour"]) > 30
    assert "flags" not in n["status"]["cpuinfo"]


def test_live_leaves_out_a_guest_proxmox_cannot_answer_for(make, upstream):
    upstream.override = lambda path, params: (500, {"data": None}) if path.startswith("/nodes/node2/qemu/218/") else None
    live = data(make().get("/api/v1/live"))
    assert "218" not in live["guests"] and "214" in live["guests"]


def test_remotes_is_empty_for_now(make, upstream):
    assert data(make().get("/api/v1/remotes")) == []
    assert upstream.calls == []


def test_meta(make, clock):
    m = make().get("/api/v1/meta").json()
    assert m == {"version": "2026.10.05-1", "ref": "0" * 40, "endpoint_in_use": ENDPOINTS[0],
                 "pve_version": "9.3.1", "fetched_at": clock.wall(), "stale": False,
                 "source_url": "https://github.com/kenning-digital-studios/overvisor/tree/" + "0" * 40}  # AGPL-3.0 section 13


def test_healthz(make, upstream):
    assert make().get("/healthz").json() == {"ok": True}
    assert upstream.calls == []


def test_ttls_serve_from_cache(make, upstream, clock):
    c = make()
    c.get("/api/v1/cluster/resources")
    c.get("/api/v1/cluster/resources")
    assert len(upstream.calls) == 1
    clock.t += 5.01
    c.get("/api/v1/cluster/resources")
    assert len(upstream.calls) == 2
    c.get("/api/v1/storage/config")
    clock.t += 14
    c.get("/api/v1/storage/config")
    assert len(upstream.calls) == 3
    clock.t += 1.01
    c.get("/api/v1/storage/config")
    assert len(upstream.calls) == 4


def test_responses_are_no_store(make):
    assert make().get("/api/v1/cluster/resources").headers["cache-control"] == "no-store"


def test_live_ttl_is_30_seconds():
    from app.main import TTL
    assert TTL["live"] == 30
