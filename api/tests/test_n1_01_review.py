# SPDX-License-Identifier: AGPL-3.0-or-later
"""N1-01: regression tests for its review.

Tests named test_regression_F* (test_FINDING_* in the review, renamed after the fix with their assertions unchanged) each prove one defect, now fixed, against pve-ha-manager 5.2.8 (c86bca4, PVE 9.3.1)
src/PVE/HA/Manager.pm and passes once it is fixed. The other tests pin down what the review checked and found correct.

`proxmox()` below is a line-by-line model of Manager.pm load_balance()'s hold counter (lines 231-300) and of its caller
manage() (1176-1186), used as the oracle: it says, round by round, whether Proxmox's balancer has actually evaluated a
move since the imbalance went above the threshold. The panel may say "Uneven … Proxmox started no move" only after such
an evaluation found nothing."""
from __future__ import annotations

import copy

from app import balancestate as bst
from tests.n1fixture import snapshot
from tests.test_n1_01 import CRS, NOW, manager, nodes, services

HOLD = 30  # rounds, as CRS above (5 min)


def proxmox(trace: list[dict], hold: int = HOLD, threshold: float = 10.0) -> list[dict]:
    """Manager.pm load_balance() per CRM round. Each round: {imb (percent), motion (bool), enabled (bool, default
    True), disarm (bool), new_master (bool)}. Returns per round {counter, evaluated} where `evaluated` means
    load_balance reached get_resource_migration_candidates() (line 269) that round."""
    counter, out = 0, []
    for r in trace:
        evaluated = False
        if r.get("new_master"):
            counter = 0  # Manager->new: sustained_imbalance_round => 0 (line 76), not persisted across a failover
        if r.get("disarm"):
            pass  # manage() 1176-1181: load_balance not called at all
        elif not r.get("enabled", True):
            pass  # line 237
        elif r.get("motion"):
            pass  # line 239: any_resource_motion_queued_or_running, the counter is neither raised nor reset
        elif r["imb"] <= threshold:  # line 260 (both fractions in Proxmox; the same order in percent)
            counter = 0
        else:
            counter += 1
            if counter >= hold:  # line 265: return if counter < hold
                counter = 0
                evaluated = True
        out.append({"counter": counter, "evaluated": evaluated})
    return out


def panel(trace: list[dict], crs: dict = CRS, ha_for=None, mgr_for=None) -> list[dict]:
    """What Overvisor shows after each round, fed exactly as clusterview.build and the sampler feed it: one sample
    of manager_status.imbalance per round into one History, then balancestate.state() with the ha status of that
    round."""
    h = bst.History()
    snap = snapshot()
    out = []
    for i, r in enumerate(trace):
        t = NOW + i * 10
        h.add(t, r["imb"])
        ha = ha_for(r) if ha_for else services(snap, **({"vm_258": "migrate"} if r.get("motion") else {}))
        mgr = mgr_for(r, t) if mgr_for else manager(ts=t - 2, **({"disarm": {"mode": "freeze", "state": "disarmed"}}
                                                                 if r.get("disarm") else {}))
        c = crs if r.get("enabled", True) else {**crs, "auto_rebalance": {**crs["auto_rebalance"], "enabled": False}}
        out.append(bst.state(crs=c, imbalance=r["imb"], run=h.run(c["auto_rebalance"]["threshold_pct"]), now=t,
                             quorate=True, ha_status=ha, manager=mgr, ha_resources=snap["/cluster/ha/resources"],
                             rules=snap["/cluster/ha/rules"], resources=snap["/cluster/resources"], tasks=[],
                             hostpci=snap["hostpci"], nodes=nodes()))
    return out


def false_no_move(trace, **kw) -> list[int]:
    """Rounds where the panel says Uneven/no_move although Proxmox has not evaluated a move since its counter last
    started (so "Proxmox started no move" is not a fact yet)."""
    px, pn = proxmox(trace), panel(trace, **kw)

    def claim_true(i: int) -> bool:
        # walking back from round i: Proxmox's last evaluation must come before any event that restarts or freezes
        # its counter, and must have found nothing (no motion right after it)
        for j in range(i, -1, -1):
            if px[j]["evaluated"]:
                return not (j + 1 < len(trace) and trace[j + 1].get("motion"))
            r = trace[j]
            if r.get("motion") or r.get("new_master") or r.get("disarm") or not r.get("enabled", True) \
                    or r["imb"] <= 10.0:
                return False
        return False
    return [i for i, s in enumerate(pn)
            if s["state"] == "Uneven" and [b["code"] for b in s["blockers"]] == ["no_move"] and not claim_true(i)]


# ---- what is right (pinned) ----

def test_oracle_and_panel_agree_on_a_plain_stretch_with_no_move():
    """Above 10 % from round 1 on, nothing moves: Proxmox evaluates at round 30 (the hold-th round above, line 265);
    the panel says Rebalancing until hold + 1 min, then Uneven/no_move. Correct."""
    trace = [{"imb": 5.0}] + [{"imb": 12.0}] * 40
    px, pn = proxmox(trace), panel(trace)
    assert [i for i, p in enumerate(px) if p["evaluated"]] == [30]
    assert pn[20]["state"] == "Rebalancing" and pn[36]["state"] == "Rebalancing"
    assert pn[38]["state"] == "Uneven" and pn[38]["blockers"][0]["code"] == "no_move"
    assert false_no_move(trace) == []


def test_threshold_is_compared_with_less_or_equal_like_line_260():
    trace = [{"imb": 5.0}] + [{"imb": 10.0}] * 40  # exactly at the threshold: never above (line 260 uses <=)
    assert all(s["state"] == "Balanced" for s in panel(trace))
    assert not any(p["evaluated"] for p in proxmox(trace))


def test_the_imbalance_fraction_is_read_as_percent():
    assert bst.imbalance_pct([], {"manager_status": {"imbalance": 0.124}}) == 12.4
    assert bst.imbalance_pct([{"type": "master", "status": "node2 (active, x) - dynamic load CRS (load imbalance: 8.4%)"}],
                             {}) == 8.4


def test_auto_rebalance_defaults_to_on_like_config_pm_121():
    snap = snapshot()  # no auto-rebalance key anywhere: Config.pm 121 sets 1
    s = bst.state(crs=CRS, imbalance=12.0, run={"above": True, "start": NOW - 900, "known": True, "last": NOW},
                  now=NOW, quorate=True, ha_status=services(snap), manager=manager(),
                  ha_resources=snap["/cluster/ha/resources"], rules=snap["/cluster/ha/rules"],
                  resources=snap["/cluster/resources"], tasks=[], hostpci=snap["hostpci"], nodes=nodes())
    assert not any(r["auto_off"] for r in s["blockers"][0]["limits"])


def test_disarm_in_any_state_blocks_like_manage_1176():
    for disarm in ({"mode": "freeze", "state": "disarming"}, {"mode": "ignore", "state": "disarmed"}):
        snap = snapshot()
        s = bst.state(crs=CRS, imbalance=12.0, run={"above": True, "start": NOW - 60, "known": True, "last": NOW},
                      now=NOW, quorate=True, ha_status=services(snap), manager=manager(disarm=disarm),
                      ha_resources=snap["/cluster/ha/resources"], rules=snap["/cluster/ha/rules"],
                      resources=snap["/cluster/resources"], tasks=[], hostpci=snap["hostpci"], nodes=nodes())
        assert s["state"] == "Uneven" and s["blockers"][0]["code"] == "disarmed"


# ---- FINDINGS, fixed: regression tests ----

def test_regression_F1_after_a_balancer_move_still_above_the_threshold_the_hold_restarts():
    """The ordinary multi-step rebalance. Above 10 % from round 1; at round 30 Proxmox moves phone1 (line 265 resets its
    counter to 0, line 299 queues the move); the migration runs rounds 31-36; the imbalance falls from 30 % to 25 %,
    still above. Proxmox now needs 30 more rounds before it evaluates again. Overvisor's run never dipped, so from
    round 37 on it says "Uneven: … Proxmox started no move", which is false: it started one six rounds ago."""
    trace = [{"imb": 5.0}] + [{"imb": 30.0}] * 30 + [{"imb": 27.0, "motion": True}] * 6 + [{"imb": 25.0}] * 20
    bad = false_no_move(trace)
    assert bad == [], f"panel says Uneven/no_move in rounds {bad} while Proxmox's counter is at " \
                      f"{[proxmox(trace)[i]['counter'] for i in bad[:3]]}… of {HOLD}"


def test_regression_F2_an_ha_migration_restarts_the_measured_hold():
    """Line 239 returns before the counter (no ++ and no reset) while any HA resource migrates. A manual migration of
    3 min during a 4-min stretch above: Proxmox still needs 6 rounds when the migration ends; the panel says
    Uneven/no_move at once."""
    trace = [{"imb": 5.0}] + [{"imb": 12.0}] * 24 + [{"imb": 12.0, "motion": True}] * 18 + [{"imb": 12.0}] * 5
    bad = false_no_move(trace)
    assert bad == [], f"Uneven/no_move in rounds {bad}"


def test_regression_F3_turning_auto_rebalance_on_starts_the_measured_hold():
    """Off for 20 min while above (Uneven 'off', correct); turned on: Proxmox's counter starts counting only now (line
    237 returned before it), the panel at once says Proxmox found no move."""
    trace = [{"imb": 5.0}] + [{"imb": 12.0, "enabled": False}] * 120 + [{"imb": 12.0}] * 3
    bad = false_no_move(trace)
    assert bad == [], f"Uneven/no_move in rounds {bad}"


def test_regression_F3b_arming_ha_again_starts_the_measured_hold():
    trace = [{"imb": 5.0}] + [{"imb": 12.0, "disarm": True}] * 120 + [{"imb": 12.0}] * 3
    bad = false_no_move(trace)
    assert bad == [], f"Uneven/no_move in rounds {bad}"


def test_regression_F4_a_crm_master_failover_restarts_the_measured_hold():
    """Manager->new sets sustained_imbalance_round to 0 (line 76, 'not persisted for a CRM failover'). The panel does
    not look at master_node, so a failover 4 min into a stretch shows Uneven/no_move 2 min later."""
    trace = [{"imb": 5.0}] + [{"imb": 12.0}] * 24 + [{"imb": 12.0, "new_master": True}] + [{"imb": 12.0}] * 14

    def mgr(r, t, _seen={"m": "node2"}):
        if r.get("new_master"):
            _seen["m"] = "node4"
        m = manager(ts=t - 2)
        m["manager_status"]["master_node"] = _seen["m"]
        return m
    bad = false_no_move(trace, mgr_for=mgr)
    assert bad == [], f"Uneven/no_move in rounds {bad}"


def test_regression_F5_a_node_in_maintenance_is_no_blocker():
    """Known (work order error, report decision 8). manage() skips load_balance() only while disarmed (1183-1185); a
    node in maintenance is only left out of online_node_usage (NodeStatus list_online_nodes: status 'online' only), so
    it is no target. While the balancer is moving a guest the panel must not say Uneven 'node4 is in maintenance'."""
    snap = snapshot()
    mgr = manager()
    mgr["lrm_status"]["node4"]["mode"] = "maintenance"
    mgr["manager_status"]["node_status"]["node4"] = "maintenance"
    s = bst.state(crs=CRS, imbalance=12.0, run={"above": True, "start": NOW - 100, "known": True, "last": NOW},
                  now=NOW, quorate=True, ha_status=services(snap, vm_258="migrate"), manager=mgr,
                  ha_resources=snap["/cluster/ha/resources"], rules=snap["/cluster/ha/rules"],
                  resources=snap["/cluster/resources"], tasks=[], hostpci=snap["hostpci"], nodes=nodes())
    assert s["state"] == "Rebalancing", (s["state"], [b["why"] for b in s["blockers"]])


def test_regression_F6_an_ha_service_in_error_is_no_blocker():
    """No line of load_balance() or manage() looks at a service in 'error' (it is only not 'started', so not movable,
    line 153). An unrelated guest in error (no migrate task at all) while the balancer is moving phone1: the panel says
    Uneven 'is in HA error state' instead of Rebalancing."""
    snap = snapshot()
    s = bst.state(crs=CRS, imbalance=12.0, run={"above": True, "start": NOW - 100, "known": True, "last": NOW},
                  now=NOW, quorate=True, ha_status=services(snap, vm_258="migrate", vm_236="error"), manager=manager(),
                  ha_resources=snap["/cluster/ha/resources"], rules=snap["/cluster/ha/rules"],
                  resources=snap["/cluster/resources"], tasks=[], hostpci=snap["hostpci"], nodes=nodes())
    assert s["state"] == "Rebalancing", (s["state"], [b["why"] for b in s["blockers"]])


def test_regression_F7_threshold_and_margin_both_zero_is_its_own_blocker():
    """Line 245-253: with threshold and margin both 0 load_balance() logs a warning and returns, every round. The panel
    says 'Proxmox started no move: no single move lowers it … (by the 0 % margin)' with the fix 'Lower the threshold or
    the margin', which cannot help (both are already 0; one must be raised)."""
    zero = {**CRS, "auto_rebalance": {**CRS["auto_rebalance"], "threshold_pct": 0.0, "margin_pct": 0.0}}
    snap = snapshot()
    s = bst.state(crs=zero, imbalance=3.0, run={"above": True, "start": NOW - 900, "known": True, "last": NOW},
                  now=NOW, quorate=True, ha_status=services(snap), manager=manager(),
                  ha_resources=snap["/cluster/ha/resources"], rules=snap["/cluster/ha/rules"],
                  resources=snap["/cluster/resources"], tasks=[], hostpci=snap["hostpci"], nodes=nodes())
    assert s["state"] == "Uneven"
    assert s["blockers"][0]["code"] != "no_move" and "Lower" not in s["blockers"][0]["fix"], s["blockers"][0]


def no_move_rows(snap, ha_resources=None):
    s = bst.state(crs=CRS, imbalance=12.0, run={"above": True, "start": NOW - 900, "known": True, "last": NOW},
                  now=NOW, quorate=True, ha_status=services(snap), manager=manager(),
                  ha_resources=ha_resources or snap["/cluster/ha/resources"], rules=snap["/cluster/ha/rules"],
                  resources=snap["/cluster/resources"], tasks=[], hostpci=snap["hostpci"], nodes=nodes())
    b = s["blockers"][0]
    assert b["code"] == "no_move"
    return b


def without_214_in_shared_rule(snap):
    """Proxmox drops every node-affinity rule that shares a resource with another (NodeAffinity.pm 233-275,
    Rules.pm transform 446-456), so a second rule for crm1 needs crm1 out of san-nodes."""
    r = next(x for x in snap["/cluster/ha/rules"] if x["rule"] == "san-nodes")
    r["resources"] = ",".join(x for x in r["resources"].split(",") if x != "vm:214")
    return snap


def test_regression_F8_only_the_highest_priority_nodes_are_targets():
    """get_resource_migration_candidates (line 211) takes the *preferred* nodes of get_node_affinity (NodeAffinity.pm
    452-456): only the highest-priority online nodes, minus the current one. crm1 on node2 with 'node2:2,node4:1,node5:1'
    has no target at all; the panel ignores the priority and lists nothing for crm1."""
    snap = without_214_in_shared_rule(snapshot())
    snap["/cluster/ha/rules"].append({"rule": "portal-prefers-node1", "type": "node-affinity", "strict": 1,
                                      "nodes": "node2:2,node4:1,node5:1", "resources": "vm:214"})
    for r in snap["/cluster/resources"]:
        if r["vmid"] == 214:
            r["node"] = "node2"
    b = no_move_rows(snap)
    assert any("crm1" in line for line in b["limits_text"]), b["limits_text"]


def test_regression_F9_a_bundle_with_an_unmovable_member_is_a_limit():
    """get_active_stationary_movable_resource_bundles (171): a bundle is skipped when a dependent resource has
    auto-rebalance off. shop1 + cms1 kept together, cms1 auto-rebalance 0: neither moves. The panel lists cms1
    only, and shop1 (12 GiB, the heavier) not at all."""
    snap = snapshot()
    snap["/cluster/ha/rules"].append({"rule": "shop-with-cms", "type": "resource-affinity", "affinity": "positive",
                                      "resources": "vm:218,vm:227"})
    ha_res = copy.deepcopy(snap["/cluster/ha/resources"])
    next(h for h in ha_res if h["sid"] == "vm:227")["auto-rebalance"] = 0
    b = no_move_rows(snap, ha_res)
    assert any("shop1" in line for line in b["limits_text"]), b["limits_text"]


def test_regression_F10_the_threshold_comparison_is_unrounded():
    """imbalance_pct rounds to 2 decimals before `imbalance <= t`; Proxmox compares the raw fraction (line 260).
    0.100004 > 0.10 is above for Proxmox (its counter runs) but Balanced in the panel."""
    imb = bst.imbalance_pct([], {"manager_status": {"imbalance": 0.100004}})
    snap = snapshot()
    s = bst.state(crs=CRS, imbalance=imb, run={"above": True, "start": NOW - 60, "known": True, "last": NOW},
                  now=NOW, quorate=True, ha_status=services(snap), manager=manager(),
                  ha_resources=snap["/cluster/ha/resources"], rules=snap["/cluster/ha/rules"],
                  resources=snap["/cluster/resources"], tasks=[], hostpci=snap["hostpci"], nodes=nodes())
    assert s["state"] != "Balanced"


def test_regression_F11_topsis_is_worded_as_its_chosen_move():
    """With method topsis (line 274) Proxmox takes the TOPSIS winner, not the move with the lowest imbalance; when the
    winner's change is below the margin, another move may still have cut it enough. The Why 'no single move lowers it
    to … or less' is then not a fact."""
    topsis = {**CRS, "auto_rebalance": {**CRS["auto_rebalance"], "method": "topsis"}}
    snap = snapshot()
    s = bst.state(crs=topsis, imbalance=12.0, run={"above": True, "start": NOW - 900, "known": True, "last": NOW},
                  now=NOW, quorate=True, ha_status=services(snap), manager=manager(),
                  ha_resources=snap["/cluster/ha/resources"], rules=snap["/cluster/ha/rules"],
                  resources=snap["/cluster/resources"], tasks=[], hostpci=snap["hostpci"], nodes=nodes())
    assert "no single move" not in s["blockers"][0]["why"], s["blockers"][0]["why"]


def test_regression_F12_an_ha_guest_not_started_is_named_by_its_ha_state():
    """limits() files every running guest whose HA state is not 'started' under 'not HA' and the Fix says 'Add … to
    HA'. A running HA guest in 'request_start' (or freeze, recovery …) is HA already; the fix is wrong for it."""
    snap = snapshot()
    ha = services(snap, vm_236="request_start")
    s = bst.state(crs=CRS, imbalance=12.0, run={"above": True, "start": NOW - 900, "known": True, "last": NOW},
                  now=NOW, quorate=True, ha_status=ha, manager=manager(),
                  ha_resources=snap["/cluster/ha/resources"], rules=snap["/cluster/ha/rules"],
                  resources=snap["/cluster/resources"], tasks=[], hostpci=snap["hostpci"], nodes=nodes())
    assert "Add helpdesk1 to HA" not in s["blockers"][0]["fix"], s["blockers"][0]["fix"]


def test_regression_F13_a_negative_node_affinity_rule_is_its_complement():
    """pve-ha-manager 5.2.8 node-affinity rules have `affinity` positive|negative (NodeAffinity.pm 41, 87-89); a
    negative rule is turned into its complement (invert_negative_node_affinity_rules, 390-405). crm1 with 'not on
    node4, node5, node1' (negative, strict) may only run on node2 and has no other node; limits() reads the rule as
    positive and says 'crm1 can only go to node5' (or similar): the opposite."""
    snap = without_214_in_shared_rule(snapshot())
    snap["/cluster/ha/rules"].append({"rule": "portal-not-elsewhere", "type": "node-affinity", "affinity": "negative",
                                      "strict": 1, "nodes": "node1,node2,node3,node5", "resources": "vm:214"})
    b = no_move_rows(snap)
    line = next((x for x in b["limits_text"] if "crm1" in x), "")
    # crm1 is on node4, the only node the negative rule leaves: it has no other node
    assert "crm1 12 GiB has no other node" in line, b["limits_text"]


def test_regression_F14_conflicting_node_affinity_rules_are_dropped():
    """check_single_resource_reference (NodeAffinity.pm 233-275) + transform (Rules.pm 446-456): every node-affinity
    rule that shares a resource with another is dropped ("Drop rule …, because resource … is already used in another
    node affinity rule"). The report's own no_move fixture (test_n1_01.py: portal-node1 beside san-nodes, both
    with vm:214) is such a pair: Proxmox restricts crm1 by neither, the panel says 'crm1 can only go to node2' and
    the Fix 'Allow crm1 more nodes in portal-node1'."""
    snap = snapshot()
    snap["/cluster/ha/rules"].append({"rule": "portal-node1", "type": "node-affinity", "strict": 1, "nodes": "node2,node4",
                                      "resources": "vm:214"})
    b = no_move_rows(snap)
    assert not any("crm1" in x for x in b["limits_text"]), b["limits_text"]


# ---- through the API (pinned) ----

import asyncio  # noqa: E402

import pytest  # noqa: E402

from tests.test_clu01 import lab2, two  # noqa: E402,F401  (fixtures)


@pytest.mark.parametrize("prefix", ["/api/v1", "/api/v1/clusters/acme-lab", "/api/v1/clusters/lab2"])
@pytest.mark.parametrize("path,method", [("/cluster/balance/params", "PUT"), ("/cluster/balance/params", "GET"),
                                         ("/cluster/balance/preview", "POST")])
def test_removed_rating_routes_are_gone_on_every_cluster(two, prefix, path, method):
    c = two(role="admin")
    assert c.request(method, prefix + path, json={}).status_code in (404, 405)


def test_each_cluster_has_its_own_history_and_an_unreachable_one_records_gaps(two, upstream):
    """Multi-cluster isolation: acme-lab and lab2 each keep their own History; lab2's manager_status failing gives
    lab2 a failed-read sample (None) and leaves acme-lab's samples alone."""
    c = two(role="viewer")
    home = c.app.state.clusters["acme-lab"].app.state.view
    lab = c.app.state.clusters["lab2"].app.state.view
    assert home.history is not lab.history
    upstream.override = lambda path, params: (500, {"data": None}) if path == "/cluster/ha/status/manager_status" else None

    async def both():
        await home.sample()
        await lab.sample()
    asyncio.run(both())
    # one sample each, in its own History: acme-lab's failed read (500) and lab2's (its mock reports no imbalance)
    assert [p for _t, p in home.history.samples] == [None] and [p for _t, p in lab.history.samples] == [None]
    lab.history.add(lab.history.samples[-1][0] + 10, 40.0)
    assert len(home.history.samples) == 1  # lab2's samples never reach acme-lab


# ---- tests the review added to kill mutants that survived the work order's own tests (pinned) ----

def test_a_sample_exactly_at_the_threshold_is_a_dip_like_line_260():
    """Kills M3 (run(): `pct <= threshold` → `<`): Proxmox resets its counter at imbalance == threshold."""
    h = bst.History()
    for i, p in enumerate([12.0, 12.0, 10.0, 12.0, 12.0]):
        h.add(NOW + i * 10, p)
    assert h.run(10.0) == {"above": True, "start": NOW + 30, "known": True, "last": NOW + 40}


def test_a_queued_migrate_command_is_rebalancing_even_past_the_hold():
    """Kills M11: the work order's test asserts the queued command only inside the hold, where the measured run gives
    Rebalancing anyway. Past the hold, only the queued `cmd` (any_resource_motion_queued_or_running, line 690) keeps
    it from Uneven/no_move."""
    snap = snapshot()
    mgr = manager(service_status={"vm:258": {"state": "started", "cmd": ["migrate", "node4"]}})
    s = bst.state(crs=CRS, imbalance=12.0, run={"above": True, "start": NOW - 900, "known": True, "last": NOW},
                  now=NOW, quorate=True, ha_status=services(snap), manager=mgr,
                  ha_resources=snap["/cluster/ha/resources"], rules=snap["/cluster/ha/rules"],
                  resources=snap["/cluster/resources"], tasks=[], hostpci=snap["hostpci"], nodes=nodes())
    assert s["state"] == "Rebalancing"


def test_negative_resource_affinity_leaving_no_target_is_listed():
    """Kills M24: queue2 (node4) kept to node4/node1 and apart from queue1 (node1) has no other node."""
    snap = snapshot()
    shared = next(x for x in snap["/cluster/ha/rules"] if x["rule"] == "san-nodes")
    shared["resources"] = ",".join(x for x in shared["resources"].split(",") if x != "vm:266")
    snap["/cluster/ha/rules"].append({"rule": "queue2-nodes", "type": "node-affinity", "strict": 1, "nodes": "node4,node1",
                                      "resources": "vm:266"})
    b = no_move_rows(snap)
    assert b["limits_text"][1] == "node4: queue2 3 GiB has no other node (queue-apart, queue2-nodes)"


def test_regression_F15_lower_the_margin_only_with_candidates():
    """Q4: the margin Fix is offered whatever the movable set is. With auto-rebalance 0 on every HA guest
    get_resource_migration_candidates() returns nothing (line 155) and load_balance() returns at line 279 whatever the
    margin; 'Lower the margin to 5 %' cannot allow a move. (More generally Overvisor does not know the best move's
    relative change, so the margin fix is never known to help; it is a guess.)"""
    snap = snapshot()
    ha_res = copy.deepcopy(snap["/cluster/ha/resources"])
    for h in ha_res:
        h["auto-rebalance"] = 0
    b = no_move_rows(snap, ha_res)
    assert "Lower the margin" not in b["fix"], b["fix"]


def test_regression_F16_a_pinned_tag_is_no_limit():
    """Q1/Q4: Proxmox's balancer does not read tags (Manager.pm 147-229 look at state, auto-rebalance and rules only).
    An HA guest tagged 'pinned' is in the movable set, yet the Why lists it under 'tagged pinned' as a limit."""
    snap = snapshot()
    for r in snap["/cluster/resources"]:
        if r["vmid"] == 218:
            r["tags"] = "pinned;tier-1"
    b = no_move_rows(snap)
    assert not any("tagged pinned" in x for x in b["limits_text"]), b["limits_text"]
