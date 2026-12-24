# SPDX-License-Identifier: AGPL-3.0-or-later
"""BAL-01 re-review.

The re-review's FINDING test (N2) was renamed to a regression name once the fix made it pass; assertions unchanged.
Every other test here is evidence for a verdict in the re-review passes."""
import pytest

from app import balsettings as bs
from app import clusterview as cv
from tests.test_balsettings import H, LIVE, Options
from tests.test_ops01 import audit_lines, sent


@pytest.fixture
def options(upstream):
    o = Options(dict(LIVE))
    upstream.override = o
    return o


@pytest.fixture
def admin(make):
    return make(role="admin")


def ha_digest(upstream, sid, digest):
    for r in upstream.cluster.ha_resources:
        if r["sid"] == sid:
            r["digest"] = digest
            return
    raise AssertionError(sid)


# ---- F1 (API side): a stale digest is refused before anything is sent, whatever else the body asks ----

@pytest.mark.parametrize("body", [
    {"state": "stopped", "confirm": "x"},  # a state change that would stop the VM
    {"state": "started"},
    {"max_restart": 3, "max_relocate": 3, "failback": False, "comment": "", "auto_rebalance": True},
])
def test_stale_ha_digest_refuses_any_change_and_sends_nothing(admin, upstream, audit_dir, body):
    ha_digest(upstream, "vm:214", "a" * 40)
    r = admin.put("/api/v1/cluster/ha/resources/vm:214", json={**body, "digest": "b" * 40}, headers=H)
    assert r.status_code == 409 and r.json()["error"] == "changed", r.text
    assert sent(upstream) == []
    assert [x["phase"] for x in audit_lines(audit_dir)] == ["attempt", "result"]


def test_current_ha_digest_sends_only_the_given_fields(admin, upstream):
    ha_digest(upstream, "vm:214", "c" * 40)
    r = admin.put("/api/v1/cluster/ha/resources/vm:214", json={"max_relocate": 2, "digest": "c" * 40}, headers=H)
    assert r.status_code == 200, r.text
    assert sent(upstream) == [("PUT", "/cluster/ha/resources/vm:214", {"max_relocate": "2", "digest": "c" * 40})]


@pytest.mark.parametrize("digest", ["", "G" * 40, "A" * 40, "a" * 65])
def test_ha_digest_must_be_lower_case_hex(admin, upstream, digest):
    r = admin.put("/api/v1/cluster/ha/resources/vm:214", json={"auto_rebalance": False, "digest": digest}, headers=H)
    assert r.status_code == 400 and sent(upstream) == []


# ---- TIER-01 merge: the reserve decision ----


# ---- TIER-01 merge: two crs parsers (clusterview.crs_of for the Balance panel, balsettings.parse_crs for the
# settings panel and the write). They agree on every form Proxmox returns today (object form, plain property
# string, defaults), but not where F7 changed only one of them. ----

@pytest.mark.parametrize("crs", [
    {"ha": "static", "ha-auto-rebalance": 1, "ha-auto-rebalance-threshold": "15"},
    {"ha": "dynamic", "ha-auto-rebalance-threshold": 33.3333333, "ha-auto-rebalance": True},
    "ha=static, ha-auto-rebalance=1 ,ha-auto-rebalance-threshold=12.5",
    "ha=static,ha-auto-rebalance=yes",
    "ha=static",
    "",
])
def test_the_two_crs_parsers_agree_on_the_forms_proxmox_returns(crs):
    _agree(crs)


@pytest.mark.parametrize("crs", [
    'ha=static,note="a,ha=dynamic"',  # F7's case: a quoted comma
    "dynamic",  # a bare part: crs has no default_key in apidoc; crs_of reads it as `ha`, parse_crs as an unknown key
])
def test_the_two_crs_parsers_agree_on_quoted_and_bare_parts(crs):
    _agree(crs)


def _agree(crs):
    view = cv.crs_of({"crs": crs}, None)
    eff = {k: v["effective"] for k, v in bs.crs_values(bs.parse_crs(crs)).items()}
    assert view["mode"] == eff["ha"]
    assert view["auto_rebalance"]["enabled"] == eff["ha-auto-rebalance"]
    assert view["auto_rebalance"]["threshold_pct"] == float(eff["ha-auto-rebalance-threshold"])
    assert view["auto_rebalance"]["margin_pct"] == float(eff["ha-auto-rebalance-margin"])
    assert view["auto_rebalance"]["hold_rounds"] == float(eff["ha-auto-rebalance-hold-duration"])
    assert view["rebalance_on_start"] == eff["ha-rebalance-on-start"]


# ---- preview and params: no side effects; a hostile file name cannot be formed ----


# ---- F2: the catch-all and the cap, version-independent ----
# The API image runs Python 3.13 (api/Dockerfile); this suite runs on 3.14, whose JSON decoder does not raise
# RecursionError for any nesting that fits under the 64 KiB cap, so test_bal01_review's deep-nesting file only ever
# reaches the size check here. On 3.13 a ~2 KB file of nested arrays raises RecursionError. This forces that path.


