# SPDX-License-Identifier: AGPL-3.0-or-later
"""N1-01 re-review.

Tests named test_regression_R* (test_FINDING_* in the re-review, renamed after the fix with their assertions
unchanged) each prove one defect, now fixed, against pve-ha-manager 5.2.8 (c86bca4, PVE 9.3.1;
the vendored copy in docs/reference/pve-ha-manager-5.2.8/) and passes once it is fixed. The other tests pin down new
oracle scenarios that the re-review checked and found correct.

The oracle is tests/test_n1_01_review.py's `proxmox()`, a line-by-line model of Manager.pm load_balance()'s hold counter
(231-300) and manage()'s call (1176-1186)."""
from __future__ import annotations

import asyncio

from tests.test_n1_01_review import false_no_move, panel, proxmox

HOLD = 30
GRACE_ROUNDS = 6


# ---- new oracle scenarios (pinned: no false Uneven) ----

def test_two_balancer_moves_in_a_row_never_show_a_false_no_move():
    """Evaluation at 30 → move (31-36), still above → evaluation at 66 → second move (67-71), still above, then
    Proxmox evaluates at 101 and finds nothing."""
    trace = ([{"imb": 5.0}] + [{"imb": 30.0}] * 30 + [{"imb": 27.0, "motion": True}] * 6 + [{"imb": 25.0}] * 30
             + [{"imb": 23.0, "motion": True}] * 5 + [{"imb": 21.0}] * 45)
    px = proxmox(trace)
    assert [i for i, p in enumerate(px) if p["evaluated"]] == [30, 66, 101]
    assert false_no_move(trace) == []
    pn = panel(trace)
    assert pn[101 + GRACE_ROUNDS + 1]["state"] == "Uneven"  # after the third evaluation found nothing


def test_master_failover_during_a_migration_never_shows_a_false_no_move():
    trace = ([{"imb": 5.0}] + [{"imb": 12.0}] * 20 + [{"imb": 12.0, "motion": True}] * 3
             + [{"imb": 12.0, "motion": True, "new_master": True}] + [{"imb": 12.0}] * 50)

    def mgr(r, t, _seen={"m": "node2"}):
        from tests.test_n1_01 import manager
        if r.get("new_master"):
            _seen["m"] = "node4"
        m = manager(ts=t - 2)
        m["manager_status"]["master_node"] = _seen["m"]
        return m
    assert false_no_move(trace, mgr_for=mgr) == []


# ---- FINDINGS, fixed: regression tests ----

def false_rebalancing(trace, **kw) -> list[int]:
    """Rounds where the panel still says Rebalancing (hold in progress) although Proxmox evaluated more than the grace
    minute ago, found nothing (no motion after it), and nothing restarted its counter since: its hold was over."""
    px, pn = proxmox(trace), panel(trace, **kw)
    bad = []
    for i, s in enumerate(pn):
        if s["state"] != "Rebalancing" or "as measured by Overvisor" not in (s["detail"] or ""):
            continue
        for j in range(i, -1, -1):
            r = trace[j]
            if px[j]["evaluated"]:
                if i - j > GRACE_ROUNDS and not (j + 1 < len(trace) and trace[j + 1].get("motion")):
                    bad.append(i)
                break
            if r["imb"] <= 10.0 or r.get("new_master"):
                break
    return bad


def test_regression_R1_a_pause_freezes_proxmox_counter_it_does_not_restart_it():
    """Manager.pm 237-239 (and 245-253, 1176-1186) return *before* the counter: it is neither raised nor reset, so
    Proxmox goes on from where it was when the pause ends. The fix restarts the measured hold at a pause, like a dip.
    A manual migration of 3 min after 4 min above: Proxmox's counter is 24 when it ends, it evaluates 6 rounds later
    (round 48) and finds nothing; the panel says "above 10 % for 0 … 5 of 5 min, as measured by Overvisor"
    (Rebalancing) until round 78: half a hold of a made-up progress while Proxmox has already decided."""
    trace = [{"imb": 5.0}] + [{"imb": 12.0}] * 24 + [{"imb": 12.0, "motion": True}] * 18 + [{"imb": 12.0}] * 40
    assert [i for i, p in enumerate(proxmox(trace)) if p["evaluated"]] == [48, 78]
    bad = false_rebalancing(trace)
    assert bad == [], f"Rebalancing (hold in progress) in rounds {bad[:3]}…{bad[-1:]} after Proxmox evaluated at 48"


def test_regression_R2_the_sampler_reads_auto_rebalance_with_the_views_ttl(make, upstream, clock):
    """F3 through the real sampler. clusterview.sample() takes the CRS settings from k.cache.peek("view:options"): the
    last value the *view* read, however old (peek ignores expiry; the sampler never reads /cluster/options). Nobody has
    the page open while auto-rebalance is off in Proxmox for 20 min with the imbalance above; then it is turned on and
    the page is opened: the sampled off-rounds were never marked as paused, so the panel at once says Uneven "Proxmox
    started no move", although Proxmox's counter only starts now (237)."""
    state = {"on": 1, "imb": 0.05}
    opts = lambda: {"crs": {"ha": "dynamic", "ha-auto-rebalance": state["on"], "ha-auto-rebalance-hold-duration": "30",  # noqa: E731
                            "ha-auto-rebalance-margin": "10", "ha-auto-rebalance-threshold": "15"}}
    upstream.override = lambda path, params: (
        (200, {"data": opts()}) if path == "/cluster/options" else
        (200, {"data": {"manager_status": {"imbalance": state["imb"], "master_node": "node2",
                                           "timestamp": clock.wall(), "node_status": {}}}})
        if path == "/cluster/ha/status/manager_status" else None)
    c = make(role="viewer")
    view = c.app.state.clusters["acme-lab"].app.state.view
    assert c.get("/api/v1/cluster/overview").json()["data"]["balance"]["state"] == "Balanced"  # options read: on

    async def rounds(n):
        for _ in range(n):
            clock.t += 10
            await view.sample()
    state.update(on=0, imb=0.20)  # turned off in Proxmox's own UI; nobody looks at Overvisor
    asyncio.run(rounds(120))
    state.update(on=1)  # turned on again
    asyncio.run(rounds(7))  # 70 s of rounds: the view's cached options (60 s) have expired when the page is opened
    b = c.get("/api/v1/cluster/overview").json()["data"]["balance"]
    assert not (b["state"] == "Uneven" and [x["code"] for x in b["blockers"]] == ["no_move"]), b["detail"]


def drive(make, upstream, clock, script, start=None):
    """The real sampler and view: `script` is [(rounds, {imbalance, moving, on})]; the page is opened once at the start
    (so the view has read /cluster/options) and once at the end. Returns the balance after the last round."""
    cur = {"imb": 0.05, "moving": False, "on": 1, "thr": "15", "margin": "10", **(start or {})}
    opts = lambda: {"crs": {"ha": "dynamic", "ha-auto-rebalance": cur["on"], "ha-auto-rebalance-hold-duration": "30",  # noqa: E731
                            "ha-auto-rebalance-margin": cur["margin"], "ha-auto-rebalance-threshold": cur["thr"]}}

    def ms():
        ss = {"vm:218": {"state": "migrate" if cur["moving"] else "started", "node": "node2", "target": "node4"}}
        return {"manager_status": {"imbalance": cur["imb"], "master_node": "node2", "timestamp": clock.wall(),
                                   "node_status": {}, "service_status": ss}}
    upstream.override = lambda path, params: (
        (200, {"data": opts()}) if path == "/cluster/options" else
        (200, {"data": ms()}) if path == "/cluster/ha/status/manager_status" else None)
    c = make(role="viewer")
    view = c.app.state.clusters["acme-lab"].app.state.view
    c.get("/api/v1/cluster/overview")

    async def run():
        for n, change in script:
            cur.update(change)
            for _ in range(n):
                clock.t += 10
                await view.sample()
    asyncio.run(run())
    return c.get("/api/v1/cluster/overview").json()["data"]["balance"]


def test_unobserved_multi_step_rebalance_through_the_sampler_is_not_a_false_no_move(make, upstream, clock):
    """F1 through the production path (kills the surviving mutant N5, the sampler adding no round flags). Nobody
    looks: above 15 % for 30 rounds, a balancer move for 6 rounds (manager_status service_status: migrate), still
    above for 12 rounds; then the page is opened. Proxmox's counter is at 12 of 30: the panel must not say no_move."""
    b = drive(make, upstream, clock, [(30, {"imb": 0.30}), (6, {"imb": 0.27, "moving": True}),
                                      (12, {"imb": 0.25, "moving": False})])
    assert b["state"] == "Rebalancing" and b["detail"].startswith("25.0 % · above 15 % for 1 of 5 min"), b["detail"]


def test_unobserved_zero_threshold_and_margin_rounds_are_pauses_in_the_sampler(make, upstream, clock):
    """Kills the surviving mutant N7 (inactive() ignoring threshold = margin = 0) through the sampler. The page is
    opened while threshold and margin are both 0 (the view reads those options); 20 min of rounds; then the margin is
    raised to 10 % in Proxmox and the page opened again 70 s later. Proxmox's counter only starts now (245-253 return
    before it): Rebalancing, not no_move."""
    b = drive(make, upstream, clock, [(120, {}), (7, {"margin": "10"})],
              start={"thr": "0", "margin": "0", "imb": 0.08})
    # n1-01-fix2 (R1): Overvisor's history begins with paused rounds, so the value Proxmox's frozen counter holds is
    # not known (a pause freezes, it does not reset): Unknown with a lower bound, never no_move. Was "Rebalancing",
    # written before R1; N7 is still killed (with N7 the 120 rounds count and the panel says no_move).
    assert b["state"] == "Unknown" and "for at least" in b["detail"], (b["state"], b["detail"])
