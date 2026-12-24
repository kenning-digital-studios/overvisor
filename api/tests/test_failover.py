# SPDX-License-Identifier: AGPL-3.0-or-later
"""Endpoint order, the 60 s penalty, and what is (not) a failover reason."""
import pytest

from tests.conftest import ENDPOINTS

E1, E2, E3, E4 = ENDPOINTS


@pytest.mark.parametrize("how", ["connect", "timeout", 500, 502, 503, 595])
def test_failover_to_the_next_endpoint(make, upstream, how):
    upstream.broken[E1] = how
    c = make()
    r = c.get("/api/v1/cluster/resources")
    assert r.status_code == 200
    assert upstream.endpoints_called() == [E1, E2]
    assert c.get("/api/v1/meta").json()["endpoint_in_use"] == E2


def test_uses_the_first_healthy_endpoint_in_order(make, upstream):
    upstream.broken.update({E1: "connect", E2: "timeout", E3: 503})
    assert make().get("/api/v1/cluster/status").status_code == 200
    assert upstream.endpoints_called() == [E1, E2, E3, E4]


def test_a_bad_endpoint_is_skipped_for_60_s_then_retried(make, upstream, clock):
    upstream.broken[E1] = "connect"
    c = make()
    c.get("/api/v1/cluster/resources")
    del upstream.broken[E1]  # back up, but still penalised
    upstream.calls.clear()
    clock.t += 30
    c.get("/api/v1/cluster/resources")
    assert upstream.endpoints_called() == [E2]
    upstream.calls.clear()
    clock.t += 30.01  # 60 s after the failure
    c.get("/api/v1/cluster/resources")
    assert upstream.endpoints_called() == [E1]


def test_when_all_healthy_ones_fail_the_penalised_are_tried_last(make, upstream, clock):
    upstream.broken[E1] = "connect"
    c = make()
    c.get("/api/v1/cluster/resources")          # E1 penalised, E2 in use
    del upstream.broken[E1]
    upstream.broken.update({E2: "connect", E3: "connect", E4: "connect"})
    upstream.calls.clear()
    clock.t += 6
    assert c.get("/api/v1/cluster/resources").status_code == 200
    assert upstream.endpoints_called() == [E2, E3, E4, E1]


@pytest.mark.parametrize("status", [401, 403])
def test_401_403_are_not_failed_over(make, upstream, status):
    upstream.broken[E1] = status
    r = make().get("/api/v1/cluster/resources")
    assert r.status_code == 502
    assert r.json() == {"error": "pve_unauthorized", "upstream_status": status}
    assert upstream.endpoints_called() == [E1]


def test_other_4xx_is_not_failed_over_either(make, upstream):
    upstream.broken[E1] = 400
    r = make().get("/api/v1/cluster/ha/rules")
    assert (r.status_code, r.json()) == (502, {"error": "pve_error", "upstream_status": 400})
    assert upstream.endpoints_called() == [E1]


def test_all_down_is_503(make, upstream):
    upstream.broken.update({e: "connect" for e in ENDPOINTS})
    r = make().get("/api/v1/cluster/resources")
    assert (r.status_code, r.json()) == (503, {"error": "cluster_unreachable"})
    assert upstream.endpoints_called() == list(ENDPOINTS)


def test_timeouts_are_3_s_connect_and_10_s_read(make):
    c = make()
    t = c.app.state.client._http.timeout
    assert (t.connect, t.read) == (3.0, 10.0)
