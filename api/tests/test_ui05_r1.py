# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-05 re-review fixes (R1): the node detail names Proxmox's 403 as
"PveForbidden" (the only error for which the page gives a permission reason); a 401, an outage and an unreadable
answer keep their own names. N1: an empty file type is None, as in the e2e port."""
import httpx
import pytest

from app.nodes import apt_repositories


def answer(path_end, status):
    return lambda req: httpx.Response(status, json={"data": None}) if req.url.path.endswith(path_end) else None


def test_r1_a_403_on_disks_is_pve_forbidden(make, upstream):
    upstream.hook = answer("/nodes/node1/disks/list", 403)
    d = make(role="viewer").get("/api/v1/nodes/node1/detail").json()["data"]
    assert d["disks"] == {"error": "PveForbidden"}
    assert isinstance(d["network"], list) and len(d["repositories"]["entries"]) == 7


def test_r1_a_401_is_not_a_permission_error(make, upstream):
    upstream.hook = answer("/nodes/node1/disks/list", 401)
    d = make(role="viewer").get("/api/v1/nodes/node1/detail").json()["data"]
    assert d["disks"] == {"error": "PveUnauthorized"}


@pytest.mark.parametrize("status,name", [(404, "PveHttpError"), (500, "PveUnreachable")])
def test_r1_other_errors_keep_their_class(make, upstream, status, name):
    upstream.hook = answer("/nodes/node1/network", status)
    d = make(role="viewer").get("/api/v1/nodes/node1/detail").json()["data"]
    assert d["network"] == {"error": name}


def test_r1_unreadable_stays_unreadable(make, upstream):
    upstream.hook = lambda req: httpx.Response(200, json={"data": 5}) if req.url.path.endswith("/nodes/node1/disks/list") else None
    d = make(role="viewer").get("/api/v1/nodes/node1/detail").json()["data"]
    assert d["disks"] == {"error": "Unreadable"}


def test_n1_empty_file_type_is_none():
    out = apt_repositories({"files": [{"path": "/a", "file-type": "", "repositories": [{"FileType": ""}, {"FileType": "list"}]}]})
    assert [e["file_type"] for e in out["entries"]] == [None, "list"]
