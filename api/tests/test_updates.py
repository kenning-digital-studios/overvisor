# SPDX-License-Identifier: AGPL-3.0-or-later
"""GET /nodes/updates: what waits on every node. The main fault to look for is a false all-clear: an answer that is missing or not understood must never
look like 0 updates, a current kernel or a fresh list.

    PM_WRITE_FIXTURES=1 python -m pytest -q tests/test_updates.py    # writes fixtures/clu-01-synthetic/updates-acme-lab.json
"""
import asyncio
import copy
import dataclasses
import json
import os
import time

import httpx
import pytest

from app import updates
from tests import apidoc, pvemock
from tests.conftest import ENDPOINTS

URL = "/api/v1/nodes/updates"
FIXTURE = pvemock.ROOT / "fixtures" / "clu-01-synthetic" / "updates-acme-lab.json"
NOW = 1_791_188_200  # conftest.Clock.wall()


def pkg(name, old, new=None, state="Installed", **more):
    return {"Package": name, "Title": name, "Description": "long text", "Origin": "Proxmox", "Arch": "amd64", "Section": "admin", "Priority": "optional",
            "CurrentState": state, "OldVersion": old, "Version": new or old, **more}


def kernel(release, state="Installed", prefix="proxmox-kernel-", suffix="-pve-signed"):
    return pkg(f"{prefix}{release}{suffix}", release, state=state)


def versions(running="7.0.0-1-pve", installed=("7.0.0-1",), pve="9.3.1"):
    return [pkg("proxmox-ve", "9.3.0", RunningKernel=running), pkg("pve-manager", pve, ManagerVersion=f"{pve}/0123456789abcdef"), pkg("proxmox-kernel-helper", "9.0.4"),
            pkg("proxmox-kernel-7.0", "7.0.0-1"), *(kernel(r) for r in installed)]


def refresh(node, hours, status="OK"):
    end = int(NOW - hours * 3600)
    return [{"upid": f"UPID:{node}:00001000:00002000:{end - 9:08X}:aptupdate::root@pam:", "node": node, "type": "aptupdate", "id": "", "user": "root@pam",
             "starttime": end - 9, "endtime": end, "status": status}]


NEW = [pkg("proxmox-kernel-7.0", "7.0.0-1", "7.0.0-2"), {**pkg("proxmox-kernel-7.0.0-2-pve-signed", None, "7.0.0-2"), "OldVersion": None}, pkg("pve-manager", "9.3.1", "9.3.2"),
       pkg("libssl3t64", "3.5.4-1~deb13u1", "3.5.4-1~deb13u2", Origin="Debian")]


def lab() -> dict:
    """node1 is current, node2's last refresh failed, node3 has a newer kernel than the one it runs, node4 has updates. node5 is offline."""
    both = ("7.0.0-1", "7.0.0-2")
    return {
        "/nodes/node1/apt/update": [], "/nodes/node1/apt/versions": versions("7.0.0-2-pve", both, "9.3.2"), "/nodes/node1/tasks": refresh("node1", 5),
        "/nodes/node2/apt/update": [], "/nodes/node2/apt/versions": versions(), "/nodes/node2/tasks": refresh("node2", 6, "command 'apt-get update' failed: exit code 100"),
        "/nodes/node3/apt/update": [], "/nodes/node3/apt/versions": versions("7.0.0-1-pve", both, "9.3.2"), "/nodes/node3/tasks": refresh("node3", 4.5),
        "/nodes/node4/apt/update": NEW, "/nodes/node4/apt/versions": versions(), "/nodes/node4/tasks": refresh("node4", 75)}


@pytest.fixture
def paths(upstream):
    """path → data, or a status; what is not in it is answered by the example cluster. node5 is offline."""
    p = lab()
    status = copy.deepcopy(pvemock.load("cluster_status"))
    next(r for r in status if r["name"] == "node5")["online"] = 0
    p["/cluster/status"] = status

    def answer(path, params):
        if path not in p:
            return None
        return (p[path], {"data": None}) if type(p[path]) is int else (200, {"data": p[path]})
    upstream.override = answer
    return p


def rows(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return {n["node"]: n for n in r.json()["data"]["nodes"]}


def test_the_example_cluster_and_the_file_that_the_page_shows(make, paths):
    got = make(role="viewer").get(URL).json()
    if os.environ.get("PM_WRITE_FIXTURES"):
        FIXTURE.write_text(json.dumps(got, indent=1) + "\n")
    assert got == json.loads(FIXTURE.read_text())
    n = {x["node"]: x for x in got["data"]["nodes"]}
    assert list(n) == ["node1", "node2", "node3", "node4", "node5"] and got["data"]["mixed"] is True and got["stale"] is False
    assert n["node1"] == {"node": "node1", "online": True, "maintenance": False, "pve": "9.3.2", "updates": {"count": 0, "packages": []},
                          "kernel": {"running": "7.0.0-2-pve", "newest_installed": "7.0.0-2-pve", "state": "current"}, "refreshed": {"at": NOW - 5 * 3600, "ok": True}}
    assert n["node2"]["refreshed"] == {"at": NOW - 6 * 3600, "ok": False}
    assert n["node3"]["kernel"] == {"running": "7.0.0-1-pve", "newest_installed": "7.0.0-2-pve", "state": "newer_installed"}
    assert n["node4"]["updates"]["count"] == 4 and n["node4"]["updates"]["packages"][1:3] == [
        {"Package": "proxmox-kernel-7.0.0-2-pve-signed", "OldVersion": None, "Version": "7.0.0-2", "Origin": "Proxmox"},
        {"Package": "pve-manager", "OldVersion": "9.3.1", "Version": "9.3.2", "Origin": "Proxmox"}]
    assert n["node5"] == {"node": "node5", "online": False, "maintenance": False, "pve": None, "updates": {"error": "Offline"}, "kernel": updates.UNKNOWN_KERNEL,
                          "refreshed": {"at": None, "ok": None}}


def test_only_get_with_the_read_token_and_an_offline_node_is_not_asked(make, paths, upstream):
    rows(make(role="viewer"))
    assert upstream.writes == [] and {c.method for c in upstream.calls} == {"GET"}
    asked = sorted((c.url.path.removeprefix("/api2/json"), tuple(c.url.params.items())) for c in upstream.calls)
    per_node = [(f"/nodes/node{i}/{p}", q) for i in range(1, 5) for p, q in (("apt/update", ()), ("apt/versions", ()), ("tasks", (("typefilter", "aptupdate"), ("limit", "1"))))]
    assert asked == sorted([("/cluster/status", ()), ("/cluster/ha/status/current", ()), *per_node])
    for path, params in asked:
        assert apidoc.check_call("GET", path, dict(params)) == []


def test_who_may_read(make, paths):
    assert make(role=None).get(URL).status_code == 401
    assert make(role="viewer").get("/api/v1/clusters/acme-lab/nodes/updates").status_code == 200


# what one part answers → the error of the updates; the versions and the refresh have no field for it
FAULTS = [(403, "PveForbidden"), (401, "PveUnauthorized"), (500, "PveHttpError"), (595, "PveHttpError"), (None, "Unreadable"), ("not a list", "Unreadable"), ({}, "Unreadable"),
          (["text"], "Unreadable"), ([None], "Unreadable")]


@pytest.mark.parametrize("fault,error", [*FAULTS, ([{}], "Unreadable"), ([pkg("a", "1"), {"Package": 7}], "Unreadable")])
def test_a_fault_of_the_updates_costs_that_cell(make, paths, fault, error):
    want = rows(make())["node1"]
    paths["/nodes/node1/apt/update"] = fault
    got = rows(make())
    assert got["node1"] == {**want, "updates": {"error": error}}
    assert got["node4"]["updates"]["count"] == 4


@pytest.mark.parametrize("fault,_error", [*FAULTS, ([], "")])
def test_a_fault_of_the_versions_is_no_current_kernel(make, paths, fault, _error):
    want = rows(make())["node1"]
    paths["/nodes/node1/apt/versions"] = fault
    assert rows(make())["node1"] == {**want, "pve": None, "kernel": updates.UNKNOWN_KERNEL}


@pytest.mark.parametrize("fault,_error", [*FAULTS, ([], ""), ([{"type": "aptupdate"}], ""), ([{"type": "aptupdate", "starttime": 5}], ""), ([{**refresh("node1", 1)[0], "type": "vzdump"}], ""),
                                          ([{**refresh("node1", 1)[0], "endtime": "soon"}], ""), ([{**refresh("node1", 1)[0], "endtime": True}], "")])
def test_a_fault_of_the_task_list_or_no_refresh_is_not_known(make, paths, fault, _error):
    want = rows(make())["node1"]
    paths["/nodes/node1/tasks"] = fault
    assert rows(make())["node1"] == {**want, "refreshed": {"at": None, "ok": None}}


def test_a_refresh_with_warnings_is_neither_good_nor_failed():
    assert updates.refreshed(refresh("node1", 1, "WARNINGS: 2")) == {"at": NOW - 3600, "ok": None}


@pytest.mark.parametrize("answer", [500, 403, None, "text", [1]])
def test_the_ha_status_costs_the_maintenance_only(make, paths, answer):
    want = rows(make())
    paths["/cluster/ha/status/current"] = answer
    assert rows(make()) == {k: {**v, "maintenance": None} for k, v in want.items()}


def test_maintenance(make, paths):
    ha = copy.deepcopy(pvemock.load("ha_status"))
    next(r for r in ha if r["id"] == "lrm:node3")["maintenance-requested"] = 1
    paths["/cluster/ha/status/current"] = ha
    assert [k for k, v in rows(make()).items() if v["maintenance"]] == ["node3"]


@pytest.mark.parametrize("answer", [500, None, "text", []])
def test_without_the_list_of_nodes_there_is_no_answer(make, paths, answer):
    paths["/cluster/status"] = answer
    assert make().get(URL).status_code == 503


def test_a_standalone_node(make, paths):
    paths["/cluster/status"] = [{"type": "node", "id": "node/node1", "name": "node1", "online": 1, "local": 1, "nodeid": 0, "ip": "10.20.0.21", "level": ""}]
    paths["/cluster/ha/status/current"] = [{"id": "quorum", "node": "node1", "quorate": 1, "status": "OK", "type": "quorum"}]
    got = make().get(URL).json()["data"]
    assert [n["node"] for n in got["nodes"]] == ["node1"] and got["mixed"] is False and got["nodes"][0]["kernel"]["state"] == "current"


def test_at_most_200_packages_with_the_true_count(make, paths):
    paths["/nodes/node1/apt/update"] = [pkg(f"p{i}", "1", "2", ChangeLogUrl="x") for i in range(312)]
    got = rows(make())["node1"]["updates"]
    assert (got["count"], len(got["packages"])) == (312, 200) and all(tuple(p) == updates.UPDATE_KEYS for p in got["packages"])


# ---- kernels ----

@pytest.mark.parametrize("running,installed,state,newest", [
    ("7.0.9-1-pve", ["7.0.9-1", "7.0.14-1"], "newer_installed", "7.0.14-1-pve"),          # numbers, not text
    ("7.0.14-1-pve", ["7.0.9-1", "7.0.14-1"], "current", "7.0.14-1-pve"),
    ("7.0.14-9-pve", ["7.0.14-9", "7.0.14-37"], "newer_installed", "7.0.14-37-pve"),
    ("6.17.4-2-pve", ["6.17.4-2", "7.0.0-1"], "newer_installed", "7.0.0-1-pve"),          # two series
    ("7.0.0-1-pve", ["6.17.13-9", "7.0.0-1"], "current", "7.0.0-1-pve"),
    ("7.0.14-1-pve", ["7.0.9-1"], "unknown", "7.0.9-1-pve"),                              # the running one is not installed any more
    ("7.0.14-1-pve", [], "unknown", None),
    ("6.12.0-custom", ["7.0.0-1"], "unknown", "7.0.0-1-pve"),
    (None, ["7.0.0-1"], "unknown", "7.0.0-1-pve"), (7, ["7.0.0-1"], "unknown", "7.0.0-1-pve"),
])
def test_kernels(running, installed, state, newest):
    got = updates.kernels(versions(running, installed))
    assert (got["state"], got["newest_installed"]) == (state, newest)
    assert got["running"] == (running if isinstance(running, str) and running.endswith("-pve") else None)


def test_the_meta_packages_and_a_kernel_that_is_not_installed_do_not_count():
    here = versions("7.0.0-1-pve", ["7.0.0-1"])
    more = [pkg("proxmox-kernel-7.1", "7.1.0-3"), pkg("pve-kernel-libc-dev", "9"), pkg("proxmox-default-kernel", "2.1.0"), kernel("7.1.0-3", "NotInstalled"), kernel("7.1.0-4", "ConfigFiles")]
    assert updates.kernels(here + more) == {"running": "7.0.0-1-pve", "newest_installed": "7.0.0-1-pve", "state": "current"}


@pytest.mark.parametrize("name", ["pve-kernel-7.0.0-2-pve", "proxmox-kernel-7.0.0-2-pve"])
def test_the_other_names_of_a_kernel_package(name):
    assert updates.kernels([*versions(), pkg(name, "7.0.0-2")])["state"] == "newer_installed"


@pytest.mark.parametrize("odd", [kernel("7.1.0-3", "HalfInstalled"), kernel("7.1.0-3", None), pkg("proxmox-kernel-7.1.0-rc1-pve-signed", "7.1.0"), {"Package": None}])
def test_a_kernel_package_that_is_not_understood_is_no_current_kernel(odd):
    assert updates.kernels([*versions(), odd]) == {"running": "7.0.0-1-pve", "newest_installed": None, "state": "unknown"}
    assert updates.kernels([*versions(installed=("7.0.0-1", "7.0.0-2")), odd])["state"] == "newer_installed"  # that one is known all the same


# ---- the cache, slow nodes and lost ones ----

def test_the_answers_are_kept_for_300_s_and_the_updates_shared_with_the_node_page(make, paths, upstream, clock):
    c = make()
    rows(c)
    first = [x for x in upstream.calls if "/node4/" in x.url.path]
    clock.t += 299
    got = c.get(URL).json()
    assert got["fetched_at"] == NOW
    d = c.get("/api/v1/nodes/node4/detail").json()["data"]["updates"]
    assert d["count"] == 4 and "Priority" in d["packages"][0]  # the node page's own fields
    assert len([x for x in upstream.calls if x.url.path.endswith("/node4/apt/update")]) == 1 and len(first) == 3
    clock.t += 2
    rows(c)
    assert len([x for x in upstream.calls if x.url.path.endswith("/node4/apt/update")]) == 2


def test_a_failed_read_is_not_kept(make, paths):
    c = make()
    paths["/nodes/node1/apt/versions"] = None
    assert rows(c)["node1"]["kernel"]["state"] == "unknown"
    paths.update(lab())
    assert rows(c)["node1"]["kernel"]["state"] == "current"


def test_a_node_that_goes_away_during_the_read_costs_its_own_cells_and_no_endpoint(make, paths, upstream):
    want = rows(make())
    for p in ("apt/update", "apt/versions", "tasks"):
        paths[f"/nodes/node3/{p}"] = 595
    c = make()
    got = rows(c)
    assert got.pop("node3") == {**want.pop("node3"), "pve": None, "updates": {"error": "PveHttpError"}, "kernel": updates.UNKNOWN_KERNEL, "refreshed": {"at": None, "ok": None}}
    assert got == want
    upstream.calls.clear()
    c.get("/api/v1/cluster/resources")
    assert upstream.endpoints_called() == [ENDPOINTS[0]]  # still the first one: none was marked bad


def test_a_node_offline_after_it_was_read_is_not_shown_as_it_was(make, paths, clock):
    c = make()
    assert rows(c)["node1"]["updates"] == {"count": 0, "packages": []}
    paths["/cluster/status"][-1]["online"] = 0
    assert paths["/cluster/status"][-1]["name"] == "node1"
    clock.t += 6
    assert rows(c)["node1"]["updates"] == {"error": "Offline"} and rows(c)["node1"]["kernel"]["state"] == "unknown"


def test_one_silent_node_does_not_hold_up_the_others(make, paths, upstream, settings):
    async def handler(request):
        if "/nodes/node3/" in request.url.path:
            await asyncio.sleep(3)
        return upstream.handler(request)
    upstream.router.routes.clear()
    upstream.router.route(host__regex=r"^10\.20\.0\.2[1-5]$", port=8006).mock(side_effect=handler)
    c = make(with_settings=dataclasses.replace(settings, read_timeout=0.3))
    t = time.monotonic()
    got = rows(c)
    assert time.monotonic() - t < 2
    assert got["node3"]["updates"] == {"error": "PveNoAnswer"} and got["node3"]["kernel"]["state"] == "unknown" and got["node4"]["updates"]["count"] == 4


def test_a_read_timeout_asks_no_other_endpoint_and_marks_none_bad(make, paths, upstream):
    def hook(request):
        if "/nodes/node3/" in request.url.path:
            raise httpx.ReadTimeout("timed out", request=request)
    upstream.hook = hook
    c = make()
    assert rows(c)["node3"]["updates"] == {"error": "PveNoAnswer"}
    assert len([x for x in upstream.calls if "/node3/" in x.url.path]) == 3
    upstream.calls.clear()
    c.get("/api/v1/cluster/resources")
    assert upstream.endpoints_called() == [ENDPOINTS[0]]


@pytest.mark.parametrize("path", ["/nodes/node1/apt/repositories", "/nodes/node1/tasks/x", "/nodes/../apt/update", "/cluster/status"])
def test_the_client_reads_only_these_paths_that_way(make, path):
    c = make()
    client = c.app.state.clusters["acme-lab"].client
    with pytest.raises(ValueError):
        asyncio.run(client.node_get(path))
