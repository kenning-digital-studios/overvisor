# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-02 addition: the guest agent's IP addresses.

GET /api/v1/vms/{node}/{vmid}/ips and GET /api/v1/ips: read token only, validated like every read route, cached 60 s
single-flight, at most 6 agent calls at once, 5 s per guest, a short reason per guest that never fails the list, and
an agent error is never a reason to skip a Proxmox endpoint. The mocked cluster answers from
fixtures/ui-02-synthetic/agent_interfaces.json.
"""

from __future__ import annotations

import asyncio
import threading
import time

import httpx
import pytest

from tests.conftest import ENDPOINTS, SECRET, TOKEN_ID

AGENT = "/agent/network-get-interfaces"


def agent_calls(upstream):
    return [c for c in upstream.calls if c.url.path.endswith(AGENT)]


def test_a_windows_guest_one_interface_with_both_families_loopback_dropped(make, upstream):
    r = make().get("/api/v1/vms/node5/210/ips")
    assert r.status_code == 200, r.text
    d = r.json()["data"]
    assert d["reason"] is None
    assert d["interfaces"] == [{"name": "Ethernet", "mac": "bc:24:11:00:02:10",
                                "ipv4": [{"address": "10.20.0.60", "prefix": 24}],
                                "ipv6": [{"address": "fe80::5c1a:9e2b:41d0:7f3a", "prefix": 64}]}]  # %5 zone dropped
    assert isinstance(r.json()["fetched_at"], (int, float))
    # read token, GET, on the node the VM is on
    (call,) = agent_calls(upstream)
    assert call.method == "GET" and call.url.path == f"/api2/json/nodes/node5/qemu/210{AGENT}"
    assert call.headers["authorization"] == f"PVEAPIToken={TOKEN_ID}={SECRET}"
    assert upstream.writes == []


def test_a_docker_host_keeps_every_interface_but_lo(make):
    d = make().get("/api/v1/vms/node4/214/ips").json()["data"]
    assert [i["name"] for i in d["interfaces"]] == ["docker0", "eth0", "br-4f1c2a9e7b10", "veth3a1b2c4"]
    assert d["interfaces"][1]["ipv4"] == [{"address": "10.20.0.64", "prefix": 24}]
    assert d["interfaces"][3]["ipv4"] == []


@pytest.mark.parametrize("message,reason", [
    ("No QEMU guest agent configured", "not configured"),
    ("QEMU guest agent is not running", "not running"),
    ("VM 214 qmp command 'guest-network-get-interfaces' failed - got timeout", "timeout"),
    ("something else went wrong", "agent error"),
])
def test_agent_errors_are_a_short_reason_and_never_skip_an_endpoint(make, upstream, message, reason):
    upstream.override = lambda path, params: (500, {"data": None, "message": message + "\n"}) if path.endswith(AGENT) else None
    c = make()
    r = c.get("/api/v1/vms/node4/214/ips")
    assert r.status_code == 200
    assert r.json()["data"] == {"interfaces": [], "reason": reason}
    assert len(agent_calls(upstream)) == 1  # not retried on the other endpoints
    assert c.app.state.client.bad_endpoints() == {}
    assert message not in r.text  # the upstream text is never passed on


def test_an_appliance_has_no_agent_configured(make):
    assert make().get("/api/v1/vms/node2/258/ips").json()["data"] == {"interfaces": [], "reason": "not configured"}


def test_a_slow_agent_is_a_timeout_for_that_guest_only(make, upstream):
    def hook(req):
        if req.url.path.endswith(f"/qemu/214{AGENT}"):
            raise httpx.ReadTimeout("timed out", request=req)
        return None
    upstream.hook = hook
    c = make()
    assert c.get("/api/v1/vms/node4/214/ips").json()["data"] == {"interfaces": [], "reason": "timeout"}
    assert c.app.state.client.bad_endpoints() == {}
    rows = {r["vmid"]: r for r in c.get("/api/v1/ips").json()["data"]}
    assert rows[214]["reason"] == "timeout"
    assert rows[210]["reason"] is None and rows[210]["interfaces"][0]["ipv4"][0]["address"] == "10.20.0.60"


def test_a_dead_endpoint_still_fails_over(make, upstream):
    upstream.broken[ENDPOINTS[0]] = "connect"
    d = make().get("/api/v1/vms/node5/210/ips").json()["data"]
    assert d["reason"] is None
    assert {f"https://{c.url.host}:{c.url.port}" for c in agent_calls(upstream)} <= set(ENDPOINTS[1:])


def test_the_list_every_running_vm_one_reason_each_never_failing(make, upstream):
    upstream.override = lambda path, params: (500, {"data": None, "message": "QEMU guest agent is not running"}) \
        if path.endswith(f"/qemu/231{AGENT}") else None
    r = make().get("/api/v1/ips")
    assert r.status_code == 200
    rows = r.json()["data"]
    assert len(rows) == 26  # the 23 running VMs and (LXC-01) the 3 running containers; templates are not asked
    by = {x["vmid"]: x for x in rows}
    assert 901 not in by and 902 not in by
    assert by[258]["reason"] == "not configured"
    assert by[231]["reason"] == "not running"
    assert sum(1 for x in rows if x["reason"] is None) == 24
    assert by[210]["node"] == "node5" and all("fetched_at" in x for x in rows)


def test_cached_60_s_single_flight(make, upstream, clock):
    c = make()
    c.get("/api/v1/vms/node5/210/ips")
    c.get("/api/v1/vms/node5/210/ips")
    c.get("/api/v1/ips")  # the list reuses erp1's cached answer
    assert len([x for x in agent_calls(upstream) if "/qemu/210/" in x.url.path]) == 1
    n = len(agent_calls(upstream))
    c.get("/api/v1/ips")
    assert len(agent_calls(upstream)) == n
    clock.t += 61
    c.get("/api/v1/ips")
    assert len(agent_calls(upstream)) == 2 * n


def test_at_most_six_agent_calls_at_once(make, upstream):
    state = {"now": 0, "max": 0}
    lock = threading.Lock()

    def hook(req):
        if req.url.path.endswith(AGENT):
            with lock:
                state["now"] += 1
                state["max"] = max(state["max"], state["now"])
            time.sleep(0.02)
            with lock:
                state["now"] -= 1
        return None
    upstream.hook = hook
    assert make().get("/api/v1/ips").status_code == 200
    assert 1 <= state["max"] <= 6


def test_a_wedged_agent_call_is_cut_at_the_timeout(monkeypatch):
    from app import ips

    class Slow:
        async def agent_get(self, path, timeout):
            await asyncio.sleep(10)

    class Cache:
        async def get(self, key, ttl, fetch):
            from app.cache import Result
            return Result(await fetch(), 0.0, False, False)
    monkeypatch.setattr(ips, "TIMEOUT", 0.05)
    from fastapi import FastAPI
    app = FastAPI()
    kit = ips.Kit(client=Slow(), cache=Cache(), check_node=lambda n: n, check_vmid=int,
                  guest_kind=None, resources=None, envelope=None, wall=lambda: 0.0, bad_request=ValueError)
    ips.register(app, kit)
    # reach the inner per-guest function through the list route's closure: call the route with one running guest
    from app.cache import Result

    async def res():
        return Result([{"type": "qemu", "vmid": 214, "node": "node4", "status": "running"}], 0.0, False, False)
    kit.resources = res
    kit.envelope = lambda r: r.value
    route = next(r for r in app.routes if getattr(r, "path", "") == "/api/v1/ips")
    started = time.monotonic()
    out = asyncio.run(route.endpoint())
    assert out == [{"vmid": 214, "node": "node4", "interfaces": [], "reason": "timeout", "fetched_at": 0.0, "stale": False}]
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("path,status", [
    ("/api/v1/vms/node5/abc/ips", 400), ("/api/v1/vms/node5/99/ips", 400), ("/api/v1/vms/node5/1000000000/ips", 400),
    ("/api/v1/vms/node2/210/ips", 404),  # erp1 is on node5
    ("/api/v1/vms/node5/4242/ips", 404),
])
def test_validated_like_every_read_route(make, upstream, path, status):
    c = make()
    assert c.get(path).status_code == status
    assert c.get(path.removesuffix("/ips")).status_code == status  # the VM route answers the same
    assert agent_calls(upstream) == []


def test_unknown_node_once_the_cluster_is_known(make, upstream):
    c = make()
    c.get("/api/v1/cluster/status")  # the API learns the node names
    assert c.get("/api/v1/vms/node9/210/ips").status_code == 400
    assert agent_calls(upstream) == []


def test_templates_and_stopped_vms_are_not_asked(make, upstream):
    c = make()
    assert c.get("/api/v1/vms/node4/901/ips").json()["data"] == {"interfaces": [], "reason": "template"}
    stopped = [x for x in c.get("/api/v1/cluster/resources").json()["data"] if x.get("type") == "qemu" and x["status"] == "stopped" and not x.get("template")]
    for g in stopped:
        assert c.get(f"/api/v1/vms/{g['node']}/{g['vmid']}/ips").json()["data"]["reason"] == "VM not running"
    assert agent_calls(upstream) == []


@pytest.mark.parametrize("role,code", [("viewer", 200), ("admin", 200), (None, 401)])
def test_roles_like_every_read_route(make, role, code):
    c = make(role=role)
    assert c.get("/api/v1/ips").status_code == code
    assert c.get("/api/v1/vms/node5/210/ips").status_code == code


def test_guest_supplied_text_is_bounded(make, upstream):
    weird = {"result": [
        {"name": "eth0\u0000‮<script>" + "x" * 200, "hardware-address": "not-a-mac",
         "ip-addresses": [{"ip-address": "10.20.0.35", "ip-address-type": "ipv4", "prefix": 99},
                          {"ip-address": "999.1.1.1", "ip-address-type": "ipv4", "prefix": 24},
                          {"ip-address": "10.0.0.1", "ip-address-type": "ipv4", "prefix": True}]},
    ] + [{"name": f"e{i}", "ip-addresses": []} for i in range(50)]}
    upstream.override = lambda path, params: (200, {"data": weird}) if path.endswith(AGENT) else None
    d = make().get("/api/v1/vms/node4/214/ips").json()["data"]
    first = d["interfaces"][0]
    assert first["name"].startswith("eth0<script>") and len(first["name"]) == 64 and "\u0000" not in first["name"] and "‮" not in first["name"]
    assert first["mac"] is None
    assert first["ipv4"] == [{"address": "10.20.0.35", "prefix": None}, {"address": "10.0.0.1", "prefix": None}]
    assert len(d["interfaces"]) == 32


# ---- UI-02 review L1: a cluster blip serves the last good addresses (stale), never caches "unreachable" ----

def test_review_l1_a_blip_serves_the_last_addresses_stale_in_the_list_too(make, upstream, clock):
    c = make()
    first = {r["vmid"]: r for r in c.get("/api/v1/ips").json()["data"]}
    assert first[210]["interfaces"] and first[210]["stale"] is False
    clock.t += 61
    for e in ENDPOINTS:
        upstream.broken[e] = "connect"
    r = c.get("/api/v1/ips").json()
    rows = {x["vmid"]: x for x in r["data"]}
    assert rows[210]["interfaces"] == first[210]["interfaces"] and rows[210]["stale"] is True
    assert r["stale"] is True


def test_review_l1_without_a_last_value_unreachable_is_said_and_not_cached(make, upstream, clock):
    c = make()
    c.get("/api/v1/vms/node5/210")  # the cluster is known; the agent has not been asked yet
    for e in ENDPOINTS:
        upstream.broken[e] = "connect"
    r = c.get("/api/v1/vms/node5/210/ips").json()
    assert r["data"] == {"interfaces": [], "reason": "unreachable"}
    upstream.broken.clear()
    r = c.get("/api/v1/vms/node5/210/ips").json()  # asked again at once: the failure was not cached for 60 s
    assert r["data"]["reason"] is None and r["data"]["interfaces"]
