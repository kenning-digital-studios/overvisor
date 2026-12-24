# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-05 review fixes: F1 (a malformed answer never raises; one unreadable part
costs its section, not the node detail), F2 (every bounded list comes with its total; warnings past the per-entry cap
are counted), L4 (fixtures/ui05-apt-golden.json: the Python's output, which e2e/aptRepositories.mjs must match; see
src/components/ui05-fixes.test.js)."""
import copy
import json
import random
from pathlib import Path

import pytest

import tests.pvemock as pvemock
from app import nodes
from app.nodes import REPO_LIST_MAX, REPO_MAX, apt_repositories

GOLDEN = json.loads((Path(__file__).resolve().parents[2] / "fixtures" / "ui05-apt-golden.json").read_text())
ENTRY_KEYS = {"path", "index", "file_type", "enabled", "types", "types_total", "uris", "uris_total", "suites",
              "suites_total", "components", "components_total", "signed_by", "origin", "warnings", "warnings_total"}


@pytest.mark.parametrize("case", GOLDEN["cases"], ids=[c["name"] for c in GOLDEN["cases"]])
def test_golden(case):
    assert apt_repositories(copy.deepcopy(case["input"])) == case["output"]


def test_golden_covers_the_example_and_every_bound():
    names = [c["name"] for c in GOLDEN["cases"]]
    assert "node1 example" in names and "F2: every bound" in names
    cap = next(c for c in GOLDEN["cases"] if c["name"] == "node1 example")
    assert cap["input"] == pvemock.APT_NODE4


# ---- F1 ----

JUNK = [None, True, False, 0, 1, -1, 1.5, 2**40, "", "0", "²", "x", [], ["x"], [1], {}, {"a": 1}, [[]], [{}]]


def junk(rng, depth=0):
    if depth > 2 or rng.random() < 0.5:
        return rng.choice(JUNK)
    if rng.random() < 0.5:
        return [junk(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    keys = ["path", "index", "kind", "message", "property", "error", "files", "infos", "errors", "repositories",
            "Enabled", "URIs", "Suites", "Components", "Types", "Options", "Key", "Values", "file-type", "FileType"]
    return {rng.choice(keys): junk(rng, depth + 1) for _ in range(rng.randint(0, 5))}


def mutate(rng, x):
    """The example data with one value anywhere replaced by junk."""
    x = copy.deepcopy(x)
    spots = []

    def walk(o):
        for k, v in (o.items() if isinstance(o, dict) else enumerate(o) if isinstance(o, list) else []):
            spots.append((o, k))
            walk(v)
    walk(x)
    o, k = rng.choice(spots)
    o[k] = junk(rng)
    return x


def test_f1_no_malformed_answer_raises():
    rng = random.Random(505)
    for _ in range(3000):
        out = apt_repositories(mutate(rng, pvemock.APT_NODE4) if rng.random() < 0.7 else junk(rng))
        assert set(out) == {"entries", "entries_total", "errors", "errors_total", "unmatched", "unmatched_total"}
        for e in out["entries"]:
            assert set(e) == ENTRY_KEYS and isinstance(e["path"], str)
            assert all(isinstance(s, str) for k in ("types", "uris", "suites", "components") for s in e[k])
            assert e["enabled"] in (0, 1, None) and (e["origin"] is None or isinstance(e["origin"], str))
        for w in out["unmatched"] + [w for e in out["entries"] for w in e["warnings"]]:
            assert all(w[k] is None or isinstance(w[k], str) for k in ("message", "property"))
        json.dumps(out)


def test_f1_one_unreadable_part_costs_its_section_not_the_page(make, monkeypatch):
    def boom(_):
        raise ValueError("a parser bug")
    monkeypatch.setattr(nodes, "apt_repositories", boom)
    r = make(role="viewer").get("/api/v1/nodes/node1/detail")
    assert r.status_code == 200
    d = r.json()["data"]
    assert d["repositories"] == {"error": "Unreadable"}
    assert d["status"]["pveversion"] and d["disks"] and d["updates"]["count"] >= 0 and d["subscription"]["status"]


def test_f1_index_digits_are_ascii_only():
    out = apt_repositories({"files": [{"path": "/a", "repositories": [{}] * 3}],
                            "infos": [{"kind": "warning", "message": "m", "path": "/a", "index": "²"}]})
    assert out["unmatched"] == [{"path": "/a", "index": None, "kind": "warning", "message": "m", "property": None}]


# ---- F2 ----

def test_f2_totals_with_every_bounded_list():
    out = next(c for c in GOLDEN["cases"] if c["name"] == "F2: every bound")["output"]
    assert (len(out["entries"]), out["entries_total"]) == (REPO_MAX, REPO_MAX + 3)
    assert (len(out["errors"]), out["errors_total"]) == (REPO_MAX, REPO_MAX + 3)
    # 204 for an unlisted file + the warning on the entry past the cap
    assert (len(out["unmatched"]), out["unmatched_total"]) == (REPO_MAX, REPO_MAX + 5)
    e = out["entries"][0]
    assert [(len(e[k]), e[f"{k}_total"]) for k in ("uris", "suites", "components", "types", "warnings")] == [
        (REPO_LIST_MAX, REPO_LIST_MAX + 2), (REPO_LIST_MAX, REPO_LIST_MAX + 1), (REPO_LIST_MAX, REPO_LIST_MAX + 3),
        (REPO_LIST_MAX, REPO_LIST_MAX + 4), (REPO_LIST_MAX, REPO_LIST_MAX + 5)]
    assert [w["message"] for w in e["warnings"]] == [f"w{n}" for n in range(REPO_LIST_MAX)]


def test_f2_the_warning_on_an_entry_past_the_cap_is_unmatched_not_lost():
    out = next(c for c in GOLDEN["cases"] if c["name"] == "F2: every bound")["output"]
    assert out["unmatched"][0] == {"path": "/m", "index": REPO_MAX + 1, "kind": "warning",
                                   "message": "past the entry cap", "property": None}


def test_f2_the_example_is_not_cut():
    out = apt_repositories(copy.deepcopy(pvemock.APT_NODE4))
    assert (out["entries_total"], out["errors_total"], out["unmatched_total"]) == (7, 0, 0)
    assert all(e[f"{k}_total"] == len(e[k]) for e in out["entries"] for k in ("uris", "suites", "components", "types",
                                                                            "warnings"))


# ---- Types column: the entry's Types as Proxmox gives them, bounded and counted

def _case(name):
    return next(c for c in GOLDEN["cases"] if c["name"] == name)["output"]


def test_types_deb_and_deb_src_for_the_same_uri_are_two_entries():
    out = _case("Types: deb and deb-src for the same URI in one file")
    assert [(e["types"], e["uris"], e["suites"], e["index"]) for e in out["entries"]] == [
        (["deb"], ["http://deb.debian.org/debian/"], ["trixie"], 0),
        (["deb-src"], ["http://deb.debian.org/debian/"], ["trixie"], 1)]


def test_types_several_on_one_entry_in_proxmox_order():
    (e,) = _case("Types: several types on one entry")["entries"]
    assert (e["types"], e["types_total"]) == (["deb", "deb-src"], 2)


def test_types_missing_or_malformed_invent_nothing():
    (e,) = _case("Types: missing")["entries"]
    assert (e["types"], e["types_total"]) == ([], 0)
    assert [(e["types"], e["types_total"]) for e in _case("Types: not a list")["entries"]] == [
        ([], 0), ([], 0), ([], 0), (["deb-src"], 1), ([], 0)]


def test_types_bounded_and_counted():
    e = _case("F2: every bound")["entries"][0]
    assert (len(e["types"]), e["types_total"]) == (REPO_LIST_MAX, REPO_LIST_MAX + 4)


def test_types_on_the_example_route(make):
    d = make(role="viewer").get("/api/v1/nodes/node1/detail").json()["data"]["repositories"]
    assert [(e["types"], e["types_total"]) for e in d["entries"]] == [(["deb"], 1)] * 7
