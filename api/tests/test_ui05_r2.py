# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-05 re-review 2 R2: every part of the node detail checks
the type of Proxmox's answer; a wrong type (including null) is "Unreadable", never empty data. Right types are unchanged."""
import httpx
import pytest

PATHS = {"disks": "/nodes/node1/disks/list", "network": "/nodes/node1/network", "updates": "/nodes/node1/apt/update",
         "status": "/nodes/node1/status", "subscription": "/nodes/node1/subscription"}
LISTS = ("disks", "network", "updates")


def answer(path, data):
    return lambda req: httpx.Response(200, json={"data": data}) if req.url.path.endswith(path) else None


def detail(make):
    return make(role="viewer").get("/api/v1/nodes/node1/detail").json()["data"]


@pytest.mark.parametrize("section", list(PATHS))
@pytest.mark.parametrize("payload", [None, 5, 1.5, True, "abc", "", {"a": 1}, {}, [1], []],
                         ids=["null", "int", "float", "bool", "str", "empty-str", "dict", "empty-dict", "list", "empty-list"])
def test_r2_wrong_type_is_unreadable_right_type_is_data(make, upstream, section, payload):
    upstream.hook = answer(PATHS[section], payload)
    got = detail(make)[section]
    want_list = section in LISTS
    if isinstance(payload, list) == want_list and isinstance(payload, dict) == (not want_list):
        assert got != {"error": "Unreadable"}
    else:
        assert got == {"error": "Unreadable"}


def test_r2_one_unreadable_part_leaves_the_others(make, upstream):
    upstream.hook = answer(PATHS["status"], "abc")
    d = detail(make)
    assert d["status"] == {"error": "Unreadable"}
    assert isinstance(d["disks"], list) and isinstance(d["network"], list) and "count" in d["updates"]


def test_r2_empty_lists_are_still_empty_data(make, upstream):
    upstream.hook = lambda req: (httpx.Response(200, json={"data": []})
                                 if req.url.path.endswith(("/disks/list", "/network", "/apt/update")) else None)
    d = detail(make)
    assert d["disks"] == [] and d["network"] == [] and d["updates"] == {"count": 0, "packages": []}


def test_r2_status_drops_cpu_flags_and_keeps_the_rest(make, upstream):
    upstream.hook = answer(PATHS["status"], {"cpuinfo": {"model": "x", "flags": "fpu sse"}, "uptime": 5, "cpu": "bad"})
    st = detail(make)["status"]
    assert st == {"cpuinfo": {"model": "x"}, "uptime": 5, "cpu": "bad"}
