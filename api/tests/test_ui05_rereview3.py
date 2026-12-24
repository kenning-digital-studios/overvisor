# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-05 re-review 3: passing pins. Every wrong-typed Proxmox answer
of every kind is "Unreadable" in its own part; the right type stays data, even when empty."""
import httpx
import pytest

PATH = {"disks": "/disks/list", "network": "/network", "updates": "/apt/update", "status": "/status",
        "subscription": "/subscription"}
LISTS, DICTS = ("disks", "network", "updates"), ("status", "subscription")
KINDS = {"dict": {"a": 1}, "list": [{"a": 1}], "str": "abc", "num": 5, "float": 1.5, "null": None, "bool": True}


def detail(make, upstream, section, payload):
    upstream.hook = lambda req: (httpx.Response(200, json={"data": payload})
                                 if req.url.path.endswith("/nodes/node1" + PATH[section]) else None)
    return make(role="viewer").get("/api/v1/nodes/node1/detail").json()["data"]


WRONG = [(s, k) for s in PATH for k in KINDS if not (k == "list" and s in LISTS) and not (k == "dict" and s in DICTS)]


@pytest.mark.parametrize("section,kind", WRONG, ids=[f"{s}-{k}" for s, k in WRONG])
def test_rr3_every_wrong_type_is_unreadable_and_costs_only_its_part(make, upstream, section, kind):
    d = detail(make, upstream, section, KINDS[kind])
    assert d[section] == {"error": "Unreadable"}
    assert all(not (isinstance(d[o], dict) and d[o].get("error")) for o in PATH if o != section)


@pytest.mark.parametrize("section", PATH)
def test_rr3_the_right_type_empty_is_data_not_an_error(make, upstream, section):
    d = detail(make, upstream, section, [] if section in LISTS else {})
    assert d[section] == ({"count": 0, "packages": []} if section == "updates" else [] if section in LISTS else {})


def test_rr3_status_keeps_every_field_but_the_cpu_flags(make, upstream):
    st = {"cpuinfo": {"model": "M", "cpus": 4, "flags": "fpu vme"}, "uptime": 5, "pveversion": "pve-manager/9"}
    assert detail(make, upstream, "status", st)["status"] == {"cpuinfo": {"model": "M", "cpus": 4}, "uptime": 5,
                                                              "pveversion": "pve-manager/9"}
