# SPDX-License-Identifier: AGPL-3.0-or-later
"""BAL-01: regression tests for its review."""
import asyncio
import dataclasses

import httpx
import pytest

from app import balsettings as bs
from app.clusters import CLUSTER_ID_RE
from tests import apidoc
from tests.conftest import APP_IP
from tests.test_balsettings import H, Options, crs_format_problems, settings_of
from tests.test_clu01 import lab2, two  # noqa: F401  (fixtures)
from tests.test_ops01 import HA_DIGEST, audit_lines, sent

# The live value as the work order gives it (pvesh, object form): numbers as strings, booleans as integers.
LIVE_REAL = {"ha": "dynamic", "ha-auto-rebalance": 1, "ha-auto-rebalance-hold-duration": "30",
             "ha-auto-rebalance-margin": "10", "ha-auto-rebalance-threshold": "15", "ha-rebalance-on-start": 1}
LIVE_STR = ("ha=dynamic,ha-auto-rebalance=1,ha-auto-rebalance-threshold=15,ha-auto-rebalance-margin=10,"
            "ha-auto-rebalance-hold-duration=30,ha-rebalance-on-start=1")


@pytest.fixture
def live(upstream):
    o = Options(dict(LIVE_REAL))
    upstream.override = o
    return o


@pytest.fixture
def admin(make):
    return make(role="admin")


def put_crs(c, digest, **changes):
    return c.put("/api/v1/cluster/balance/crs", json={"digest": digest, **changes}, headers=H)


# ---- 1. the crs write ----

def test_live_value_one_change_writes_exactly_one_parameter_and_keeps_the_rest(admin, live, upstream):
    d = settings_of(admin)["crs"]["digest"]
    assert d == bs.crs_digest(bs.parse_crs(LIVE_STR))  # object (string numbers) and string forms: same digest
    r = put_crs(admin, d, threshold=20)
    assert r.status_code == 200, r.text
    assert sent(upstream) == [("PUT", "/cluster/options", {"crs": LIVE_STR.replace("threshold=15", "threshold=20")})]
    assert crs_format_problems(sent(upstream)[0][2]["crs"]) == []
    assert apidoc.check_call(*sent(upstream)[0]) == []


def test_unknown_and_bare_keys_keep_their_relative_order(admin, live, upstream):
    live.crs = "zeta=1,ha=dynamic,bare,ha-auto-rebalance=1,alpha=x y"
    r = put_crs(admin, settings_of(admin)["crs"]["digest"], margin=12)
    assert r.status_code == 200, r.text
    assert sent(upstream)[0][2]["crs"] == "ha=dynamic,ha-auto-rebalance=1,ha-auto-rebalance-margin=12,zeta=1,bare,alpha=x y"


def test_turning_rebalancing_off_keeps_its_sub_options(admin, live, upstream):
    r = put_crs(admin, settings_of(admin)["crs"]["digest"], auto_rebalance=False)
    assert r.status_code == 200
    assert sent(upstream)[0][2]["crs"] == LIVE_STR.replace("ha-auto-rebalance=1", "ha-auto-rebalance=0")


def test_requires_ha_auto_rebalance_is_satisfied_when_it_was_absent(admin, live, upstream):
    live.crs = "ha=static"
    r = put_crs(admin, settings_of(admin)["crs"]["digest"], method="topsis")
    assert r.status_code == 200
    crs = sent(upstream)[0][2]["crs"]
    assert crs == "ha=static,ha-auto-rebalance=0,ha-auto-rebalance-method=topsis" and crs_format_problems(crs) == []
    assert r.json()["added"]


def test_method_default_removes_only_that_key(admin, live, upstream):
    live.crs = LIVE_STR + ",ha-auto-rebalance-method=topsis"
    r = put_crs(admin, settings_of(admin)["crs"]["digest"], method="default")
    assert r.status_code == 200 and sent(upstream)[0][2]["crs"] == LIVE_STR


@pytest.mark.parametrize("field,value", [("threshold", "15"), ("margin", "10"), ("hold_duration", "30"),
                                         ("threshold", True), ("auto_rebalance", 1), ("auto_rebalance", "1"),
                                         ("rebalance_on_start", "yes"), ("hold_duration", 30.0)])
def test_strict_types(admin, live, upstream, field, value):
    r = put_crs(admin, settings_of(admin)["crs"]["digest"], **{field: value})
    assert r.status_code == 400 and sent(upstream) == []


def test_object_form_numbers_are_written_back_exactly(admin, live, upstream):
    """Regression for review F3 (fixed). The bug: parse_crs turned JSON numbers into text with `{:g}` (6 significant digits). A value Proxmox holds and the
    user did not touch is rewritten: 1234567 → 1.23457e+06, 33.3333333 → 33.3333."""
    live.crs = {**LIVE_REAL, "ha-auto-rebalance-margin": 33.3333333, "ha-future-knob": 1234567}
    r = put_crs(admin, settings_of(admin)["crs"]["digest"], mode="static")
    assert r.status_code == 200
    crs = sent(upstream)[0][2]["crs"]
    assert "ha-auto-rebalance-margin=33.3333333" in crs and "ha-future-knob=1234567" in crs, crs


# ---- 2. compare-and-set ----

def test_stale_digest_refusal_is_audited(admin, live, upstream, audit_dir):
    """Regression for review F4 (fixed). The bug: the first compare (outside `audited`) refused with 409 and writes no audit line; the same refusal one read
    later (inside) is audited. The work order: "audited like every write" (failures included)."""
    d = settings_of(admin)["crs"]["digest"]
    live.crs = {**LIVE_REAL, "ha": "static"}
    r = put_crs(admin, d, threshold=20)
    assert r.status_code == 409 and sent(upstream) == []
    assert [x["phase"] for x in audit_lines(audit_dir)] == ["attempt", "result"]


def test_two_concurrent_editors_one_wins_one_gets_409(admin, live, upstream, monkeypatch):
    """The per-cluster lock: two PUTs from the same digest at once; exactly one write reaches Proxmox. Each read of
    /cluster/options yields to the loop (as a real network read does), so without the lock both requests would pass
    both digest checks and the second write would silently undo the first (killed mutant M6)."""
    d = settings_of(admin)["crs"]["digest"]
    app = admin.app
    from app.pve import PveClient
    real_get = PveClient.get

    async def slow_get(self, path, *a, **kw):
        out = await real_get(self, path, *a, **kw)
        if path == "/cluster/options":
            await asyncio.sleep(0.02)
        return out
    monkeypatch.setattr(PveClient, "get", slow_get)

    async def both():
        t = httpx.ASGITransport(app=app, client=(APP_IP, 50000))
        async with httpx.AsyncClient(transport=t, base_url="http://overvisor-api:8000",
                                     headers={**H, "Authorization": admin.headers["Authorization"]}) as c:
            return await asyncio.gather(
                c.put("/api/v1/cluster/balance/crs", json={"digest": d, "threshold": 20}),
                c.put("/api/v1/cluster/balance/crs", json={"digest": d, "margin": 5}))
    a, b = asyncio.run(both())
    assert sorted([a.status_code, b.status_code]) == [200, 409], (a.text, b.text)
    assert len(live.puts) == 1


# ---- 3. gates ----

def test_crs_rate_limit(make, live, settings, upstream):
    c = make(role="admin", with_settings=dataclasses.replace(settings, writes_per_minute=2))
    d = settings_of(c)["crs"]["digest"]
    codes = [put_crs(c, d, threshold=t).status_code for t in (20, 21, 22)]
    assert codes[-1] == 429 and len(live.puts) <= 2


def test_admin_without_ops_token_crs_refused_before_body(make, live, upstream, state_dir):
    c = make(role="admin", writes=False)
    r = c.put("/api/v1/cluster/balance/crs", json={"nonsense": True}, headers=H)
    assert (r.status_code, r.json()["error"]) == (503, "writes_not_configured")
    assert settings_of(c)["can_edit_crs"] is False and sent(upstream) == []


def test_non_acme_lab_cluster_writes_go_to_that_cluster_only(two, lab2, upstream, state_dir):
    c = two()
    s = c.get("/api/v1/clusters/lab2/cluster/balance/settings").json()["data"]
    assert s["crs"]["string"] == "ha=basic"
    upstream.calls.clear()
    lab2.calls.clear()
    r = c.put("/api/v1/clusters/lab2/cluster/balance/crs", json={"digest": s["crs"]["digest"], "mode": "static"}, headers=H)
    puts = [x for x in lab2.calls if x.method == "PUT"]
    assert len(puts) == 1 and puts[0].url.path.endswith("/cluster/options")
    assert "lab2" in puts[0].headers["authorization"].lower() or "PVEAPIToken" in puts[0].headers["authorization"]
    assert not [x for x in upstream.calls if x.method != "GET"]
    assert r.status_code in (200, 502)  # lab2mock answers 501 to every write it does not know


def test_non_acme_lab_cluster_without_ops_token_refuses_crs(two, lab2, upstream):
    c = two(lab2_ops=False)
    s = c.get("/api/v1/clusters/lab2/cluster/balance/settings").json()["data"]
    assert s["can_edit_crs"] is False
    r = c.put("/api/v1/clusters/lab2/cluster/balance/crs", json={"digest": s["crs"]["digest"], "mode": "static"}, headers=H)
    assert r.status_code == 503 and not [x for x in lab2.calls if x.method != "GET"]


# ---- 4. per-guest auto-rebalance ----

def test_ha_auto_rebalance_only_for_ha_managed_vms(admin, upstream, audit_dir):
    r = admin.put("/api/v1/cluster/ha/resources/vm:999", json={"auto_rebalance": False}, headers=H)
    assert r.status_code == 404 and sent(upstream) == []
    r = admin.put("/api/v1/cluster/ha/resources/ct:214", json={"auto_rebalance": False}, headers=H)
    assert r.status_code == 400 and sent(upstream) == []
    r = admin.put("/api/v1/cluster/ha/resources/vm:214", json={"auto_rebalance": True}, headers=H)
    # BAL-01 re-review N1: without a digest the change is refused, and nothing is sent
    assert (r.status_code, r.json()["error"]) == (400, "digest_required") and sent(upstream) == []
    r = admin.put("/api/v1/cluster/ha/resources/vm:214", json={"auto_rebalance": True, "digest": HA_DIGEST}, headers=H)
    assert r.status_code == 200 and sent(upstream) == [("PUT", "/cluster/ha/resources/vm:214", {"auto-rebalance": "1", "digest": HA_DIGEST})]


# ---- 5. the parameters file ----

@pytest.mark.parametrize("cid", ["../x", "a/b", "acme-lab/../../etc", ".hidden", "Acme-Lab", "a b", "h\x00", "a" * 40])
def test_cluster_ids_that_could_escape_the_state_dir_are_refused_by_the_registry(cid):
    assert not CLUSTER_ID_RE.fullmatch(cid)


# ---- 6. preview has no side effects ----

