# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-05: the node page's repositories from files[].repositories[] (the configured state), not standard-repos. Each
Proxmox warning sits on the entry with the same path and index; a warning that matches no entry is kept; file errors
are rows of their own. On node1's example data (fixtures/acme-lab/apt-repositories-node1.json)."""
import copy

import pytest

from app.nodes import REPO_MAX, apt_repositories
from tests.pvemock import APT_NODE4

D = "/etc/apt/sources.list.d/"


def cap():
    return copy.deepcopy(APT_NODE4)


def by_file(out):
    return {e["path"].removeprefix(D): e for e in out["entries"]}


def test_the_example_seven_rows_in_proxmox_order():
    out = apt_repositories(cap())
    assert [(e["path"].removeprefix(D), e["index"]) for e in out["entries"]] == [
        ("debian.sources", 0), ("debian.sources", 1), ("example.list", 0), ("pve-enterprise.sources", 0),
        ("ceph.sources", 0), ("pve-no-subscription.sources", 0), ("ceph-no-sub.list", 0)]
    assert out["errors"] == [] and out["unmatched"] == []
    assert (out["entries_total"], out["errors_total"], out["unmatched_total"]) == (7, 0, 0)
    assert "standard" not in out
    deb = out["entries"][1]
    assert deb == {"path": D + "debian.sources", "index": 1, "file_type": "sources", "enabled": 1, "types": ["deb"],
                   "uris": ["http://security.debian.org/debian-security/"], "suites": ["trixie-security"],
                   "components": ["main", "contrib", "non-free-firmware"],
                   "signed_by": "/usr/share/keyrings/debian-archive-keyring.gpg", "origin": "Debian", "warnings": [],
                   "types_total": 1, "uris_total": 1, "suites_total": 1, "components_total": 3, "warnings_total": 0}


def test_a_third_party_entry_carries_its_warning_with_property_suites_and_its_origin():
    w = by_file(apt_repositories(cap()))["example.list"]
    assert w["origin"] == "Example stable" and w["suites"] == ["stable"] and w["file_type"] == "list"
    assert w["uris"] == ["https://packages.example.com/apt/"] and w["signed_by"] == "/usr/share/keyrings/example.gpg"
    assert w["warnings"] == [{"kind": "warning", "message": "use the name of the stable distribution instead of 'stable'!",
                              "property": "Suites"}]
    # the only warning in the answer: no other row has one
    assert [e["path"] for e in apt_repositories(cap())["entries"] if e["warnings"]] == [D + "example.list"]


def test_enterprise_repos_are_off():
    f = by_file(apt_repositories(cap()))
    assert f["pve-enterprise.sources"]["enabled"] == 0 and f["ceph.sources"]["enabled"] == 0
    assert f["pve-enterprise.sources"]["origin"] == "Proxmox"
    assert [e["enabled"] for e in apt_repositories(cap())["entries"]] == [1, 1, 1, 0, 0, 1, 1]


def test_only_ceph_tentacle_is_the_enabled_ceph_row():
    """standard-repos says Squid, Tentacle and Umbrella No-Subscription are all on; the files configure Tentacle only."""
    rows = [e for e in apt_repositories(cap())["entries"] if any("ceph" in u for u in e["uris"])]
    assert [(e["uris"], e["enabled"]) for e in rows] == [
        (["https://enterprise.proxmox.com/debian/ceph-squid"], 0),
        (["http://download.proxmox.com/debian/ceph-tentacle"], 1)]
    assert [e["uris"][0] for e in rows if e["enabled"]] == ["http://download.proxmox.com/debian/ceph-tentacle"]
    assert not any("umbrella" in u for e in apt_repositories(cap())["entries"] for u in e["uris"])


def test_an_unmatched_warning_is_kept_with_its_path():
    r = cap()
    r["infos"] += [{"index": 5, "kind": "warning", "message": "gone", "path": D + "example.list", "property": "URIs"},
                   {"index": "0", "kind": "ignore-pre-upgrade-warning", "message": "elsewhere", "path": D + "other.list"},
                   {"index": 0, "kind": "warning", "message": "no path"}]
    out = apt_repositories(r)
    assert out["unmatched"] == [
        {"path": D + "example.list", "index": 5, "kind": "warning", "message": "gone", "property": "URIs"},
        {"path": D + "other.list", "index": 0, "kind": "ignore-pre-upgrade-warning", "message": "elsewhere", "property": None},
        {"path": None, "index": 0, "kind": "warning", "message": "no path", "property": None}]
    assert len(by_file(out)["example.list"]["warnings"]) == 1


def test_index_as_a_string_matches_the_apidoc_type():
    """The 9.3.1 apidoc types infos[].index as a string; the example data has integers. Both match."""
    r = cap()
    for i in r["infos"]:
        i["index"] = str(i["index"])
    out = apt_repositories(r)
    assert by_file(out)["example.list"]["warnings"][0]["property"] == "Suites" and out["unmatched"] == []
    assert out["entries"][1]["origin"] == "Debian"


def test_file_errors_are_rows_of_their_own():
    r = cap()
    r["errors"] = [{"path": D + "broken.list", "error": "malformed entry on line 1 - unable to parse line"}, "junk"]
    out = apt_repositories(r)
    assert out["errors"] == [{"path": D + "broken.list", "error": "malformed entry on line 1 - unable to parse line"}]
    assert len(out["entries"]) == 7


def test_enabled_as_a_boolean_and_lowercase_signed_by():
    r = cap()
    r["files"][0]["repositories"][0]["Enabled"] = False
    r["files"][0]["repositories"][1]["Enabled"] = True
    out = apt_repositories(r)
    assert [out["entries"][0]["enabled"], out["entries"][1]["enabled"]] == [0, 1]
    assert by_file(out)["example.list"]["signed_by"] == "/usr/share/keyrings/example.gpg"  # signed-by, as in the .list


@pytest.mark.parametrize("bad", [None, [], "x", 3, {"files": "x", "infos": {}, "errors": 7},
                                 {"files": [None, 1, "x", {"path": 5}, {"path": "/a", "repositories": "x"},
                                            {"path": "/b", "repositories": [None, {"URIs": "x", "Suites": [1, "s"],
                                                                                   "Options": [None, {"Key": "Signed-By", "Values": "x"}],
                                                                                   "Enabled": "yes"}]}],
                                  "infos": [None, "x", {"kind": "origin", "message": 5, "path": "/b", "index": 0},
                                            {"kind": "warning", "message": ["m"], "path": "/b", "index": True}],
                                  "errors": [{"path": 1, "error": None}]}])
def test_malformed_input(bad):
    out = apt_repositories(bad)
    assert set(out) == {"entries", "entries_total", "errors", "errors_total", "unmatched", "unmatched_total"}
    for e in out["entries"]:
        assert all(isinstance(x, str) for k in ("uris", "suites", "components", "types") for x in e[k])
    if isinstance(bad, dict) and isinstance(bad.get("files"), list):
        (b,) = out["entries"]  # /b's one dict entry; the index counts the None before it
        assert (b["path"], b["index"], b["uris"], b["suites"], b["enabled"], b["signed_by"], b["origin"]) == \
            ("/b", 1, [], ["s"], None, None, None)
        assert out["unmatched"] == [{"path": "/b", "index": None, "kind": "warning", "message": None, "property": None}]
        assert out["errors"] == [{"path": None, "error": None}]


def test_lists_are_bounded():
    many = {"path": "/m", "repositories": [{"URIs": ["u"] * 50, "Suites": ["s"], "Enabled": 1}] * (REPO_MAX + 30)}
    out = apt_repositories({"files": [many], "infos": [{"kind": "warning", "message": "w", "path": "/m", "index": REPO_MAX + 5}],
                            "errors": [{"path": "/e", "error": "x"}] * (REPO_MAX + 1)})
    assert len(out["entries"]) == REPO_MAX and len(out["entries"][0]["uris"]) == 20
    assert len(out["errors"]) == REPO_MAX
    assert out["unmatched"][0]["index"] == REPO_MAX + 5  # past the cut: kept as unmatched, not dropped


def test_node_detail_route_serves_the_rows(make, upstream):
    d = make(role="viewer").get("/api/v1/nodes/node1/detail").json()["data"]["repositories"]
    assert len(d["entries"]) == 7 and d["errors"] == [] and d["unmatched"] == []
    assert by_file(d)["example.list"]["warnings"][0]["property"] == "Suites"
    assert any(c.method == "GET" and c.url.path.endswith("/nodes/node1/apt/repositories") for c in upstream.calls)
