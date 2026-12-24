# SPDX-License-Identifier: AGPL-3.0-or-later
"""BAL-01: the balancing controls (app/balsettings.py, app/balance.py Params, the HA route's auto-rebalance).

Proxmox is tests/pvemock.py; /cluster/options is served by `Options` below (object or string form, as a test sets it),
which records what the ops token writes."""
import json
from pathlib import Path

import pytest

from app import balance as bal
from app import balsettings as bs
from tests import apidoc
from tests.conftest import WRITE_HEADERS
from tests.test_ops01 import HA_DIGEST, audit_lines, sent

H = WRITE_HEADERS
LIVE = {"ha": "dynamic", "ha-auto-rebalance": 1, "ha-auto-rebalance-threshold": 15,
        "ha-auto-rebalance-hold-duration": 30, "ha-auto-rebalance-margin": 10, "ha-rebalance-on-start": 1}
ROOT = Path(__file__).resolve().parents[2]


class Options:
    """GET /cluster/options answers `crs` (an object, as the API returns it on 9.3.1, or a string); PUT stores the
    string Proxmox would then return."""

    def __init__(self, crs):
        self.crs = crs
        self.puts: list[dict] = []
        self.gets = 0
        self.after_get = None  # callable run after each GET (a concurrent editor)

    def __call__(self, path, params):
        if path != "/cluster/options":
            return None
        if "crs" in params or "delete" in params:
            self.puts.append(dict(params))
            self.crs = params.get("crs")
            return 200, {"data": None}
        self.gets += 1
        out = (200, {"data": {"crs": self.crs, "keyboard": "en-us"} if self.crs is not None else {"keyboard": "en-us"}})
        if self.after_get:
            self.after_get(self)
        return out


@pytest.fixture
def options(upstream):
    o = Options(dict(LIVE))
    upstream.override = o
    return o


@pytest.fixture
def admin(make):
    return make(role="admin")


@pytest.fixture
def viewer(make):
    return make(role="viewer")


def settings_of(c):
    r = c.get("/api/v1/cluster/balance/settings")
    assert r.status_code == 200, r.text
    return r.json()["data"]


def crs_format_problems(text: str) -> list[str]:
    """The crs property string against apidoc's format (keys, enums, booleans, number ranges)."""
    fmt = apidoc.properties("/cluster/options", "PUT")[0]["crs"]["format"]
    out = []
    seen = set()
    for part in text.split(","):
        k, _, v = part.partition("=")
        f = fmt.get(k)
        seen.add(k)
        if f is None:
            out.append(f"unknown key {k}")
            continue
        if "enum" in f and v not in f["enum"]:
            out.append(f"{k}={v} not in enum")
        if f["type"] == "boolean" and v not in ("0", "1"):
            out.append(f"{k}={v} not boolean")
        if f["type"] == "number":
            x = float(v)
            if "minimum" in f and x < float(f["minimum"]) or "maximum" in f and x > float(f["maximum"]):
                out.append(f"{k}={v} out of range")
        if f.get("requires") and f["requires"] not in [p.partition("=")[0] for p in text.split(",")]:
            out.append(f"{k} requires {f['requires']}")
    return out


# ---- schema and permission evidence ----

def test_crs_schema_is_apidocs():
    fmt = apidoc.properties("/cluster/options", "PUT")[0]["crs"]["format"]
    assert set(fmt) == set(bs.CRS_SCHEMA)
    for k, mine in bs.CRS_SCHEMA.items():
        theirs = fmt[k]
        assert mine["type"] == ("enum" if "enum" in theirs else theirs["type"]), k
        if "enum" in theirs:
            assert list(mine["enum"]) == theirs["enum"], k
        assert (mine["default"] in (0, False) and theirs["default"] in (0, False)) or mine["default"] == theirs["default"], k
        for b in ("minimum", "maximum"):
            if b in theirs:
                assert mine[b] == theirs[b], (k, b)
        assert "maximum" not in theirs or mine.get("maximum") is not None
        assert mine.get("requires") == theirs.get("requires"), k
    # hold duration: apidoc has no maximum; HOLD_MAX is ours (said so in the UI)
    assert "maximum" not in fmt["ha-auto-rebalance-hold-duration"] and bs.HOLD_MAX == 360


def test_put_cluster_options_needs_sys_modify_on_root_which_the_ops_token_has():
    idx = apidoc.index()
    assert idx["/cluster/options"]["info"]["PUT"]["permissions"]["check"] == ["perm", "/", ["Sys.Modify"]]
    assert idx["/cluster/options"]["info"]["GET"]["permissions"]["check"] == ["perm", "/", ["Sys.Audit"]]
    assert "digest" not in apidoc.properties("/cluster/options", "PUT")[0]  # Proxmox has no compare-and-set here
    priv = (ROOT / "docs" / "PVE-PRIVILEGES.md").read_text()
    assert "| `OvervisorCluster` | Sys.Audit, Sys.Console, Sys.Modify |" in priv
    assert "| `/` | OvervisorCluster | **no** |" in priv
    script = (ROOT / "scripts" / "Set-OvervisorOpsToken.ps1").read_text()
    assert "Sys.Modify" in script and "OvervisorCluster" in script
    # the HA resource's auto-rebalance: Sys.Console on / (the HA route's privilege)
    assert idx["/cluster/ha/resources/{sid}"]["info"]["PUT"]["permissions"]["check"] == ["perm", "/", ["Sys.Console"]]
    props, _ = apidoc.properties("/cluster/ha/resources/{sid}", "PUT")
    assert props["auto-rebalance"]["type"] == "boolean" and props["auto-rebalance"]["default"] == 1


# ---- parsing, keeping unknown keys ----

def test_object_and_string_forms_parse_alike_and_digest_alike():
    obj = bs.parse_crs(LIVE)
    txt = bs.parse_crs("ha=dynamic,ha-auto-rebalance=1,ha-auto-rebalance-threshold=15,"
                       "ha-auto-rebalance-hold-duration=30,ha-auto-rebalance-margin=10,ha-rebalance-on-start=1")
    assert obj == txt and bs.crs_digest(obj) == bs.crs_digest(txt)
    v = bs.crs_values(obj)
    assert v["ha"]["effective"] == "dynamic" and v["ha-auto-rebalance"]["effective"] is True
    assert v["ha-auto-rebalance-threshold"]["effective"] == 15.0
    assert v["ha-auto-rebalance-method"] == {"set": False, "value": None, "effective": "bruteforce", "text": None}
    assert bs.parse_crs(None) == {} and bs.parse_crs({"ha": None}) == {}
    assert bs.parse_crs({"ha-auto-rebalance": True, "x": 1.5}) == {"ha-auto-rebalance": "1", "x": "1.5"}


def test_unknown_keys_are_kept_on_the_way_back():
    raw = bs.parse_crs("ha=static,ha-future-knob=7,ha-auto-rebalance=1,bare")
    change = bs.CrsChange(digest="0" * 64, threshold=20)
    new, added = bs.merge_crs(raw, change)
    assert bs.serialize_crs(new) == "ha=static,ha-auto-rebalance=1,ha-auto-rebalance-threshold=20,ha-future-knob=7,bare"
    assert added == []


def test_a_requiring_key_without_ha_auto_rebalance_gets_it_written_explicitly():
    raw = bs.parse_crs("ha=dynamic")
    new, added = bs.merge_crs(raw, bs.CrsChange(digest="0" * 64, margin=5))
    assert new == {"ha": "dynamic", "ha-auto-rebalance-margin": "5", "ha-auto-rebalance": "0"}
    assert crs_format_problems(bs.serialize_crs(new)) == [] and added and "requires" in added[0]
    new, _ = bs.merge_crs(bs.parse_crs("ha=dynamic,ha-auto-rebalance=1,ha-auto-rebalance-method=topsis"),
                          bs.CrsChange(digest="0" * 64, method="default"))
    assert new == {"ha": "dynamic", "ha-auto-rebalance": "1"}


def test_notes_basic_mode_zero_threshold_and_margin_and_kept_while_off():
    codes = lambda s: [n["code"] for n in bs.crs_notes(bs.parse_crs(s))]  # noqa: E731
    assert codes("ha=basic,ha-auto-rebalance=1") == ["basic_no_balancer"]
    assert codes("ha-auto-rebalance=1") == ["basic_no_balancer"]  # basic is the default mode
    assert codes("ha=dynamic,ha-auto-rebalance=1,ha-auto-rebalance-threshold=0,ha-auto-rebalance-margin=0") == ["zero_threshold_margin"]
    assert codes("ha=dynamic,ha-auto-rebalance=0,ha-auto-rebalance-threshold=15") == ["kept_while_off"]
    assert codes("ha=dynamic,ha-auto-rebalance=1,ha-auto-rebalance-threshold=15") == []
    assert codes("ha=weird") == ["unreadable"]


def test_hold_text_and_imbalance_sources():
    assert bs.hold_text(3) == "≈ 30 s" and bs.hold_text(30) == "≈ 5 min" and bs.hold_text(9) == "≈ 1.5 min"
    from app import balancestate as bst
    from tests.pvemock import load
    # N1-01: one reader for the panel and the settings; manager_status.imbalance (written every round) first
    assert bst.imbalance_pct(load("ha_status"), {}) == 6.0
    assert bst.imbalance_pct(load("ha_status"), {"manager_status": {"imbalance": 0.0604}}) == pytest.approx(6.04)  # N1-01 F10: unrounded
    assert bst.imbalance_pct(None, None) is None


# ---- GET settings ----

def test_viewer_reads_the_settings_but_may_not_edit(viewer, options):
    d = settings_of(viewer)
    assert d["crs"]["values"]["ha-auto-rebalance-threshold"]["effective"] == 15
    assert d["crs"]["digest"] == bs.crs_digest(bs.parse_crs(LIVE))
    assert d["crs"]["unknown"] == {} and d["crs"]["notes"] == []
    assert d["imbalance"]["pct"] == 6.0  # this mock's manager_status has no imbalance: the master line
    assert d["can_edit_crs"] is False and d["why_not"] == "Needs overvisor-admins"
    assert "params" not in d and "can_edit_params" not in d  # N1-01 §D: the rating's parameters are gone
    assert d["schema"]["ha-auto-rebalance-hold-duration"]["maximum"] == 360 and d["round_s"] == 10


def test_admin_may_edit_and_the_string_form_reads_too(admin, options):
    options.crs = "ha=dynamic,ha-auto-rebalance=1,ha-rebalance-on-start=1"
    d = settings_of(admin)
    assert d["can_edit_crs"] and d["why_not"] is None
    assert d["crs"]["string"] == "ha=dynamic,ha-auto-rebalance=1,ha-rebalance-on-start=1"


def test_read_only_cluster_does_not_edit_crs(make, options):
    ro = make(role="admin", writes=False)
    d = settings_of(ro)
    assert d["can_edit_crs"] is False and "ops token" in d["why_not"]
    r = ro.put("/api/v1/cluster/balance/crs", json={"digest": d["crs"]["digest"], "threshold": 20}, headers=H)
    assert r.status_code == 503


@pytest.mark.parametrize("path,method", [("/api/v1/cluster/balance/params", "PUT"), ("/api/v1/cluster/balance/preview", "POST")])
def test_the_rating_routes_are_gone(admin, options, path, method):
    """N1-01 §D: Overvisor's rating parameters and their preview were removed with the rating."""
    assert admin.request(method, path, json={}, headers=H).status_code in (404, 405)


def test_crs_unreadable_is_reported_not_fatal(admin, upstream):
    upstream.override = lambda path, params: (500, {"data": None}) if path == "/cluster/options" else None
    d = settings_of(admin)
    assert d["crs"] is None and d["crs_error"]


# ---- PUT crs ----

def test_crs_change_sends_current_plus_changes_and_is_audited(admin, options, upstream, audit_dir):
    options.crs = {**LIVE, "ha-future-knob": "7"}
    d = settings_of(admin)
    r = admin.put("/api/v1/cluster/balance/crs", json={"digest": d["crs"]["digest"], "threshold": 20.5, "hold_duration": 6,
                                                        "method": "topsis"}, headers=H)
    assert r.status_code == 200, r.text
    calls = sent(upstream)
    assert len(calls) == 1
    m, p, params = calls[0]
    assert (m, p) == ("PUT", "/cluster/options")
    assert params == {"crs": "ha=dynamic,ha-auto-rebalance=1,ha-auto-rebalance-threshold=20.5,ha-auto-rebalance-margin=10,"
                             "ha-auto-rebalance-hold-duration=6,ha-auto-rebalance-method=topsis,ha-rebalance-on-start=1,"
                             "ha-future-knob=7"}
    assert apidoc.check_call(m, p, params) == []
    assert crs_format_problems(params["crs"]) == ["unknown key ha-future-knob"]  # kept: Proxmox gave it to us
    out = r.json()
    assert out["before"].startswith("ha=dynamic,ha-auto-rebalance=1,ha-auto-rebalance-threshold=15,")
    assert out["after"] == params["crs"]
    lines = audit_lines(audit_dir)
    assert [(x["route"], x["phase"]) for x in lines] == [("/api/v1/cluster/balance/crs", "attempt"),
                                                         ("/api/v1/cluster/balance/crs", "result")]
    assert lines[0]["target"] == {"cluster_options": "crs"}
    assert lines[0]["params"]["before"] == out["before"] and lines[0]["params"]["after"] == out["after"]
    assert lines[0]["params"]["changes"] == {"threshold": 20.5, "hold_duration": 6, "method": "topsis"}
    assert lines[1]["result"]["status"] == 200
    # the next read shows the new value with a new digest
    d2 = settings_of(admin)
    assert d2["crs"]["values"]["ha-auto-rebalance-method"]["effective"] == "topsis" and d2["crs"]["digest"] != d["crs"]["digest"]


def test_crs_every_field_reaches_proxmox_valid(admin, options, upstream):
    d = settings_of(admin)
    body = {"digest": d["crs"]["digest"], "mode": "static", "auto_rebalance": False, "threshold": 0, "margin": 100,
            "hold_duration": 360, "method": "bruteforce", "rebalance_on_start": False}
    r = admin.put("/api/v1/cluster/balance/crs", json=body, headers=H)
    assert r.status_code == 200, r.text
    crs = sent(upstream)[0][2]["crs"]
    assert crs == ("ha=static,ha-auto-rebalance=0,ha-auto-rebalance-threshold=0,ha-auto-rebalance-margin=100,"
                   "ha-auto-rebalance-hold-duration=360,ha-auto-rebalance-method=bruteforce,ha-rebalance-on-start=0")
    assert crs_format_problems(crs) == []


def test_stale_digest_is_refused_and_nothing_is_sent(admin, options, upstream, audit_dir):
    d = settings_of(admin)
    options.crs = {**LIVE, "ha-auto-rebalance-threshold": 25}  # someone else changed it
    r = admin.put("/api/v1/cluster/balance/crs", json={"digest": d["crs"]["digest"], "threshold": 20}, headers=H)
    assert r.status_code == 409 and r.json()["error"] == "changed"
    assert r.json()["current"]["values"]["ha-auto-rebalance-threshold"]["effective"] == 25
    assert sent(upstream) == [] and options.puts == []


def test_a_change_between_the_check_and_the_write_is_caught_inside_the_audit(admin, options, upstream, audit_dir):
    d = settings_of(admin)
    n = options.gets

    def editor(o):
        if o.gets == n + 1:  # right after the API's first read: another editor writes
            o.crs = {**LIVE, "ha": "static"}
    options.after_get = editor
    r = admin.put("/api/v1/cluster/balance/crs", json={"digest": d["crs"]["digest"], "threshold": 20}, headers=H)
    assert r.status_code == 409 and options.puts == [] and sent(upstream) == []
    lines = audit_lines(audit_dir)
    assert [x["phase"] for x in lines] == ["attempt", "result"] and lines[1]["result"]["status"] == 409


def test_unchanged_value_sends_nothing(admin, options, upstream, audit_dir):
    d = settings_of(admin)
    r = admin.put("/api/v1/cluster/balance/crs", json={"digest": d["crs"]["digest"], "threshold": 15}, headers=H)
    assert r.status_code == 200 and r.json()["unchanged"] is True
    assert sent(upstream) == [] and audit_lines(audit_dir) == []


def test_clearing_the_only_key_deletes_crs(admin, options, upstream):
    options.crs = "ha-auto-rebalance-method=topsis"
    d = settings_of(admin)
    r = admin.put("/api/v1/cluster/balance/crs", json={"digest": d["crs"]["digest"], "method": "default"}, headers=H)
    assert r.status_code == 200, r.text
    assert sent(upstream)[0][1:] == ("/cluster/options", {"delete": "crs"})
    assert apidoc.check_call("PUT", "/cluster/options", {"delete": "crs"}) == []


@pytest.mark.parametrize("body", [
    {"threshold": 101}, {"threshold": -1}, {"margin": 100.5}, {"threshold": 12.34}, {"hold_duration": -1},
    {"hold_duration": 361}, {"hold_duration": 2.5}, {"mode": "fancy"}, {"method": "random"}, {"auto_rebalance": "yes"},
    {"threshold": "15"}, {"unknown": 1}, {}, {"mode": None}, {"threshold": float("nan")},
])
def test_crs_body_validation(admin, options, upstream, body):
    d = settings_of(admin)
    r = admin.put("/api/v1/cluster/balance/crs", content=json.dumps({"digest": d["crs"]["digest"], **body}).replace("NaN", "NaN"),
                  headers={**H, "Content-Type": "application/json"})
    assert r.status_code == 400, (body, r.text)
    assert sent(upstream) == []


@pytest.mark.parametrize("digest", ["", "abc", "g" * 64, "A" * 64])
def test_crs_digest_format(admin, options, digest):
    r = admin.put("/api/v1/cluster/balance/crs", json={"digest": digest, "threshold": 20}, headers=H)
    assert r.status_code == 400


@pytest.mark.parametrize("path,method", [("/api/v1/cluster/balance/crs", "PUT")])
def test_viewer_and_csrf_refused_before_the_body(make, options, upstream, audit_dir, path, method):
    viewer = make(role="viewer")
    r = viewer.request(method, path, json={"not": "valid"}, headers=H)
    assert (r.status_code, r.json()["detail"]) == (403, "Needs overvisor-admins")
    admin = make(role="admin")
    assert admin.request(method, path, json={"not": "valid"}).json()["error"] == "csrf"
    r = admin.request(method, path, json={"not": "valid"}, headers={**H, "Origin": "https://evil.example"})
    assert (r.status_code, r.json()["error"]) == (403, "csrf")
    assert sent(upstream) == [] and audit_lines(audit_dir) == []
    assert make(role=None).request(method, path, json={}, headers=H).status_code == 401


def test_cluster_scoped_path_works(admin, options):
    assert admin.get("/api/v1/clusters/acme-lab/cluster/balance/settings").status_code == 200


# ---- rating parameters ----


# ---- preview ----


# ---- the rating functions with Params ----

def _node(name, mem, cpu=0.2, total=100 * bal.GiB, **kw):
    return bal.NodeLoad(name, True, mem * total, total, cpu, 8, **kw)


# ---- per-guest automatic rebalancing (the HA route) ----

def test_ha_auto_rebalance_through_the_audited_ha_route(admin, upstream, audit_dir):
    r = admin.put("/api/v1/cluster/ha/resources/vm:214", json={"auto_rebalance": False, "digest": HA_DIGEST}, headers=H)
    assert r.status_code == 200, r.text
    assert sent(upstream) == [("PUT", "/cluster/ha/resources/vm:214", {"auto-rebalance": "0", "digest": HA_DIGEST})]
    assert apidoc.check_call(*sent(upstream)[0]) == []
    lines = audit_lines(audit_dir)
    assert lines[0]["params"] == {"auto_rebalance": False, "digest": HA_DIGEST} and lines[0]["target"] == {"sid": "vm:214", "vmid": 214}
    assert make_not_strict(admin) == 400


def make_not_strict(admin):
    return admin.put("/api/v1/cluster/ha/resources/vm:214", json={"auto_rebalance": 0}, headers=H).status_code
