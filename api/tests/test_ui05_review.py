# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-05: regression tests for its review."""
import copy

import pytest

import tests.pvemock as pvemock
from app.nodes import REPO_LIST_MAX, REPO_MAX, apt_repositories

D = "/etc/apt/sources.list.d/"


def entry(**k):
    return {"Types": ["deb"], "URIs": ["http://x/"], "Suites": ["s"], "Components": ["main"], "Enabled": True, **k}


# ---- F1: a non-string infos[].path (list/dict) raises TypeError; part() catches only PveError -> the detail route
# fails as a whole (500), so disks, subscription, updates and network are lost with it.
@pytest.mark.parametrize("path", [["x"], {"a": 1}])
def test_regression_f1_unhashable_info_path_does_not_raise(path):
    out = apt_repositories({"files": [], "infos": [{"kind": "warning", "message": "m", "path": path, "index": 0},
                                                   {"kind": "origin", "message": "o", "path": path, "index": 0}]})
    assert out["unmatched"] and out["unmatched"][0]["path"] is None  # kept, as "a warning ... is never dropped"


def test_regression_f1_detail_route_survives_a_malformed_info_path(make, monkeypatch):
    bad = copy.deepcopy(pvemock.APT_NODE4)
    bad["infos"].append({"kind": "warning", "message": "m", "path": ["x"], "index": 0})
    monkeypatch.setattr(pvemock, "APT_NODE4", bad)
    r = make(role="viewer").get("/api/v1/nodes/node1/detail")
    assert r.status_code == 200, r.status_code
    assert len(r.json()["data"]["repositories"]["entries"]) == 7


# ---- F2: truncation is silent. Work order: "Nothing dropped silently: bounds and truncation are visible".
def test_regression_f2_warnings_past_the_per_entry_cap_are_not_lost():
    infos = [{"kind": "warning", "message": f"w{n}", "path": D + "a.list", "index": 0} for n in range(REPO_LIST_MAX + 5)]
    out = apt_repositories({"files": [{"path": D + "a.list", "repositories": [entry()]}], "infos": infos})
    shown = len(out["entries"][0]["warnings"]) + len(out["unmatched"])
    assert shown == REPO_LIST_MAX + 5 or any(k in out["entries"][0] for k in ("warnings_total", "truncated")), \
        f"{REPO_LIST_MAX + 5} warnings in, {shown} out, no marker"


def test_regression_f2_entries_past_the_cap_are_marked():
    out = apt_repositories({"files": [{"path": D + "a.sources", "repositories": [entry()] * (REPO_MAX + 3)}]})
    assert len(out["entries"]) == REPO_MAX
    assert any(k in out for k in ("entries_total", "truncated")), "3 configured entries vanished with no marker"


def test_regression_f2_uris_past_the_cap_are_marked():
    out = apt_repositories({"files": [{"path": D + "a.sources",
                                       "repositories": [entry(URIs=[f"http://m{n}/" for n in range(REPO_LIST_MAX + 1)])]}]})
    e = out["entries"][0]
    assert len(e["uris"]) == REPO_LIST_MAX + 1 or any(k in e for k in ("uris_total", "truncated")), \
        "the 21st URI of the entry vanished with no marker"


# ---- passing pins for mutants that survived test_ui05.py (see the review's mutation table)
def test_pin_m1_origin_is_joined_by_path_and_index():
    out = apt_repositories({"files": [{"path": D + "a.sources", "repositories": [entry(), entry()]}],
                            "infos": [{"kind": "origin", "message": "First", "path": D + "a.sources", "index": "0"},
                                      {"kind": "origin", "message": "Second", "path": D + "a.sources", "index": "1"}]})
    assert [e["origin"] for e in out["entries"]] == ["First", "Second"]


def test_pin_same_index_in_two_files_and_a_warning_on_the_second_entry():
    out = apt_repositories({"files": [{"path": D + "a.list", "repositories": [entry(), entry()]},
                                      {"path": D + "b.list", "repositories": [entry()]}],
                            "infos": [{"kind": "warning", "message": "on a#1", "path": D + "a.list", "index": "1"},
                                      {"kind": "origin", "message": "OB", "path": D + "b.list", "index": 0}]})
    assert [(e["origin"], [w["message"] for w in e["warnings"]]) for e in out["entries"]] == \
        [(None, []), (None, ["on a#1"]), ("OB", [])]
