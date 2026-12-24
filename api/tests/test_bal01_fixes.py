# SPDX-License-Identifier: AGPL-3.0-or-later
"""BAL-01 review fixes: tests for what the review's own regression
tests (tests/test_bal01_review.py, once its FINDING tests) do not cover."""

import pytest

from app import balance as bal
from app import balsettings as bs
from tests.test_balsettings import H, LIVE, Options, settings_of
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
    raise AssertionError(f"{sid} is not in the mock's HA resources")


# ---- F1: the HA route refuses a stale digest with 409 and passes a current one to Proxmox ----

def test_ha_change_with_a_stale_digest_is_refused_audited_and_sends_nothing(admin, upstream, audit_dir):
    ha_digest(upstream, "vm:214", "a" * 40)
    r = admin.put("/api/v1/cluster/ha/resources/vm:214", json={"auto_rebalance": False, "digest": "b" * 40}, headers=H)
    assert r.status_code == 409 and r.json()["error"] == "changed", r.text
    assert "digest" not in r.json()["current"] and r.json()["current"]["sid"] == "vm:214"
    assert sent(upstream) == []
    assert [x["phase"] for x in audit_lines(audit_dir)] == ["attempt", "result"]


def test_ha_change_with_the_current_digest_sends_only_the_change_and_the_digest(admin, upstream):
    ha_digest(upstream, "vm:214", "a" * 40)
    r = admin.put("/api/v1/cluster/ha/resources/vm:214", json={"auto_rebalance": False, "digest": "a" * 40}, headers=H)
    assert r.status_code == 200, r.text
    assert sent(upstream) == [("PUT", "/cluster/ha/resources/vm:214", {"auto-rebalance": "0", "digest": "a" * 40})]


# ---- F2: any parameters file gives the defaults and a warning; the save route still overwrites it ----


# ---- F4: the params stale digest is audited too (the CRS one: test_bal01_review) ----


def test_unchanged_crs_with_a_current_digest_is_still_a_silent_no_op(admin, options, upstream, audit_dir):
    d = settings_of(admin)["crs"]["digest"]
    r = admin.put("/api/v1/cluster/balance/crs", json={"digest": d, "threshold": 15}, headers=H)
    assert r.status_code == 200 and r.json()["unchanged"] and sent(upstream) == [] and audit_lines(audit_dir) == []


# ---- F3 / nit: exact numbers; -0 ----

@pytest.mark.parametrize("value,text", [(15, "15"), (15.0, "15"), ("15", "15"), (-0.0, "0"), (33.3333333, "33.3333333"),
                                        (1234567, "1234567"), (0.1, "0.1"), (True, "1"), (1e20, "100000000000000000000")])
def test_object_form_values_are_exact(value, text):
    assert bs.parse_crs({"k": value}) == {"k": text}


def test_object_and_string_forms_still_digest_alike():
    a = bs.parse_crs({"ha": "dynamic", "ha-auto-rebalance": True, "ha-auto-rebalance-threshold": 15.0})
    b = bs.parse_crs("ha=dynamic,ha-auto-rebalance=1,ha-auto-rebalance-threshold=15")
    assert bs.crs_digest(a) == bs.crs_digest(b)


def test_negative_zero_margin_is_written_as_0(admin, options, upstream):
    r = admin.put("/api/v1/cluster/balance/crs", json={"digest": settings_of(admin)["crs"]["digest"], "margin": -0.0},
                  headers=H)
    assert r.status_code == 200, r.text
    crs = sent(upstream)[0][2]["crs"]
    assert "ha-auto-rebalance-margin=0" in crs.split(",") and "-0" not in crs


# ---- F7: quoted values with commas ----

def test_quoted_value_with_commas_is_one_value_and_cannot_pose_as_a_key():
    raw = bs.parse_crs('ha=static,note="a,b",x="q\\",ha=basic"')
    assert raw == {"ha": "static", "note": '"a,b"', "x": '"q\\",ha=basic"'}
    assert bs.crs_values(raw)["ha"]["effective"] == "static"
    assert bs.serialize_crs(raw) == 'ha=static,note="a,b",x="q\\",ha=basic"'
    assert bs.crs_public(raw)["unknown"] == {"note": '"a,b"', "x": '"q\\",ha=basic"'}


def test_quoted_value_survives_a_write(admin, options, upstream):
    options.crs = 'ha=dynamic,ha-auto-rebalance=1,note="a,b"'
    r = admin.put("/api/v1/cluster/balance/crs", json={"digest": settings_of(admin)["crs"]["digest"], "mode": "static"},
                  headers=H)
    assert r.status_code == 200
    assert sent(upstream)[0][2]["crs"] == 'ha=static,ha-auto-rebalance=1,note="a,b"'


# ---- nits: the store checks its cid; the directory is fsynced after the rename ----


# ---- TIER-01 merge: the reserve ----
# The per-tier N+1 models what tierguard does on the nodes, so it keeps tierguard's fixed reserve; the every-guest
# N+1 and the score use params.reserve; when the two differ, the overview carries one line saying so.

def test_balance_reserve_equals_tierguards():
    from tests.test_tier01 import tierguard
    assert bal.NODE_RESERVE == tierguard.RESERVE == 2 * bal.GiB


def _two_nodes(guest_gib):
    nodes = [bal.NodeLoad(name=f"n{i}", online=True, mem_used=1 * bal.GiB, mem_total=64 * bal.GiB, cpu=0.1, cores=8)
             for i in range(2)]
    g = bal.Guest(vmid=100, name="g", node="n0", maxmem=guest_gib * bal.GiB, mem_used=1 * bal.GiB, ha=True, tier=1,
                  tier_tagged=True)
    return nodes, [g], bal.parse_rules([])


def test_tiers_n_plus_one_takes_a_reserve_and_defaults_to_tierguards():
    nodes = [bal.NodeLoad(name=f"n{i}", online=True, mem_used=1 * bal.GiB, mem_total=64 * bal.GiB, cpu=0.1, cores=8)
             for i in range(2)]
    g = bal.Guest(vmid=100, name="g", node="n0", maxmem=60 * bal.GiB, mem_used=1 * bal.GiB, ha=True, tier=1,
                  tier_tagged=True)
    rules = bal.parse_rules([])
    assert bal.tiers_n_plus_one(nodes, [g], rules)["ok"] is True  # 64 − 2 GiB free on n1
    assert bal.tiers_n_plus_one(nodes, [g], rules, 8 * bal.GiB)["ok"] is False  # 64 − 8


# ---- re-review N1: no HA change without a digest; the 5 s cache nit ----

@pytest.mark.parametrize("body", [{"auto_rebalance": False}, {"state": "ignored"}, {"max_relocate": 2, "comment": "x"}])
def test_ha_change_without_a_digest_is_refused_audited_and_sends_nothing(admin, upstream, audit_dir, body):
    r = admin.put("/api/v1/cluster/ha/resources/vm:214", json=body, headers=H)
    assert (r.status_code, r.json()["error"]) == (400, "digest_required"), r.text
    assert sent(upstream) == []
    assert [x["phase"] for x in audit_lines(audit_dir)] == ["attempt", "result"]


def test_not_ha_managed_is_still_404_before_the_digest_check(admin, upstream):
    r = admin.put("/api/v1/cluster/ha/resources/vm:999", json={"auto_rebalance": False}, headers=H)
    assert r.status_code == 404 and sent(upstream) == []


def test_after_a_409_the_ha_list_is_read_again_not_from_the_5s_cache(admin, upstream):
    ha_digest(upstream, "vm:214", "a" * 40)
    listed = lambda: {x["sid"]: x for x in admin.get("/api/v1/cluster/ha/resources").json()["data"]}  # noqa: E731
    assert listed()["vm:214"]["digest"] == "a" * 40  # cached for 5 s from here
    ha_digest(upstream, "vm:214", "b" * 40)  # changed elsewhere
    r = admin.put("/api/v1/cluster/ha/resources/vm:214", json={"auto_rebalance": False, "digest": "a" * 40}, headers=H)
    assert r.status_code == 409
    assert listed()["vm:214"]["digest"] == "b" * 40  # "Load the current values" gets the new digest at once
