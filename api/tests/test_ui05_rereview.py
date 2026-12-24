# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-05 re-review: the part() fallback on the other sections of the
node detail. Passing checks; the UI side of R1 is a FINDING test in e2e/ui05-rereview.spec.js."""
import logging

import httpx


def malformed(paths):
    def hook(request):
        if any(request.url.path.endswith(p) for p in paths):
            return httpx.Response(200, json={"data": 5})
    return hook


class Keep(logging.Handler):
    def __init__(self):
        super().__init__(logging.ERROR)
        self.records = []

    def emit(self, record):
        self.records.append(record)


def test_rr_a_malformed_network_or_disks_answer_costs_its_section_only(make, upstream):
    upstream.hook = malformed(("/nodes/node1/network", "/nodes/node1/disks/list", "/nodes/node1/apt/update"))
    client = make(role="viewer")
    keep = Keep()
    logging.getLogger("overvisor.pve").addHandler(keep)  # main.py: own handler, propagate=False
    try:
        r = client.get("/api/v1/nodes/node1/detail")
    finally:
        logging.getLogger("overvisor.pve").removeHandler(keep)
    assert r.status_code == 200
    d = r.json()["data"]
    assert d["network"] == {"error": "Unreadable"} and d["disks"] == {"error": "Unreadable"}
    assert d["updates"] == {"error": "Unreadable"}
    assert len(d["repositories"]["entries"]) == 7 and d["subscription"]["status"]
    # not hidden: each one is logged with its traceback
    recs = [x for x in keep.records if "could not read one part" in x.getMessage()]
    assert len(recs) == 3 and all(x.exc_info and x.exc_info[0] is TypeError for x in recs)


def test_rr_a_pve_error_is_still_reported_by_its_class(make, upstream):
    upstream.hook = lambda req: httpx.Response(403, json={"data": None}) if req.url.path.endswith("/apt/repositories") else None
    d = make(role="viewer").get("/api/v1/nodes/node1/detail").json()["data"]
    assert set(d["repositories"]) == {"error"} and d["repositories"]["error"] != "Unreadable"


def test_rr_pin_p23_enabled_is_a_boolean_or_0_1_not_a_string():
    from app.nodes import apt_repositories
    out = apt_repositories({"files": [{"path": "/a", "repositories": [{"Enabled": "1"}, {"Enabled": "0"}, {"Enabled": True}]}]})
    assert [e["enabled"] for e in out["entries"]] == [None, None, 1]
