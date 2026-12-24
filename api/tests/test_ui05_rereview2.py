# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-05 re-review 2. Regression R2: a
Proxmox answer of the wrong type for disks, network, updates, status or subscription is not "Unreadable" but empty
data (an empty table, "0 package updates pending", an empty summary): part() reports "Unreadable" only when keep()
happens to raise (`data: 5`), while a dict or a string is iterated as an empty list. The other tests pin the 403 name."""
import httpx
import pytest

SECTION_PATH = {"disks": "/nodes/node1/disks/list", "network": "/nodes/node1/network", "updates": "/nodes/node1/apt/update",
                "status": "/nodes/node1/status", "subscription": "/nodes/node1/subscription"}


def answer(path, code=200, data=None):
    return lambda req: httpx.Response(code, json={"data": data}) if req.url.path.endswith(path) else None


WRONG = [("disks", {"a": 1}), ("disks", "abc"), ("network", {"a": 1}), ("network", "abc"), ("updates", {"a": 1}),
         ("updates", "abc"), ("status", "abc"), ("subscription", "abc")]


@pytest.mark.parametrize("section,payload", WRONG, ids=[f"{s}-{type(p).__name__}" for s, p in WRONG])
def test_regression_r2_an_answer_of_the_wrong_type_is_unreadable_not_empty(make, upstream, section, payload):
    upstream.hook = answer(SECTION_PATH[section], data=payload)
    d = make(role="viewer").get("/api/v1/nodes/node1/detail").json()["data"]
    assert d[section] == {"error": "Unreadable"}


@pytest.mark.parametrize("section", ["disks", "network", "updates", "status", "subscription", "repositories"])
def test_rr2_a_403_is_pveforbidden_in_every_section(make, upstream, section):
    path = SECTION_PATH.get(section, "/nodes/node1/apt/repositories")
    upstream.hook = answer(path, 403)
    d = make(role="viewer").get("/api/v1/nodes/node1/detail").json()["data"]
    assert d[section] == {"error": "PveForbidden"}


@pytest.mark.parametrize("code,name", [(401, "PveUnauthorized"), (400, "PveHttpError"), (404, "PveHttpError"),
                                       (500, "PveUnreachable")])
def test_rr2_pveforbidden_only_for_a_403(make, upstream, code, name):
    upstream.hook = answer("/nodes/node1/disks/list", code)
    d = make(role="viewer").get("/api/v1/nodes/node1/detail").json()["data"]
    assert d["disks"] == {"error": name}


def test_rr2_a_401_elsewhere_still_answers_pve_unauthorized():
    """PveForbidden is a node-detail part name only: the exception class and the API's error code are unchanged."""
    from app import pve
    assert not hasattr(pve, "PveForbidden") and issubclass(pve.PveUnauthorized, pve.PveError)
