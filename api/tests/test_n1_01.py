# SPDX-License-Identifier: AGPL-3.0-or-later
"""N1-01.

B: the monitoring's failover alerts, every one, one line each (clusterview.n1_alerts).
D: the Balance panel shows Proxmox's balancer state under its current CRS settings (app/balancestate.py): Balanced,
   Rebalancing (measured by the sampler), Uneven only with a blocker (Why and Fix), Unknown (which read failed);
   nothing of Overvisor's old rating is left in any response the UI reads.

The monitoring's own N+1 check was removed from the product."""
from __future__ import annotations

import copy
import dataclasses
import json
import time

import httpx
import pytest

from app import balancestate as bst
from app import clusterview as cv
from tests.n1fixture import GiB, snapshot
from tests.pvemock import SYN

AM_URL = "http://10.20.0.70:9093/api/v2/alerts"
NOW = 1_791_274_400.0
CRS = {"mode": "dynamic", "auto_rebalance": {"enabled": True, "threshold_pct": 10.0, "margin_pct": 10.0,
                                              "hold_rounds": 30.0, "method": "bruteforce"}}
FORBIDDEN = {"score", "grade", "rating_grade", "sigma_mem", "sigma_cpu", "penalty_mem", "penalty_cpu", "penalty_nplus1",
             "raw", "formula", "suggestions", "never_suggested", "params", "db1", "nplus1", "nplus1_tiers",
             "nplus1_model", "nplus1_summary", "nplus1_all", "db1_alert", "db1_failures", "reserve"}


# ---- the sample history ----

def hist(*pcts, step=10.0, end=NOW):
    h = bst.History()
    for i, p in enumerate(pcts):
        h.add(end - (len(pcts) - 1 - i) * step, p)
    return h


def test_history_measures_the_stretch_above_and_a_dip_resets_it():
    h = hist(8, 9, 12, 12, 13)  # below, then above for the last three samples (20 s)
    r = h.run(10)
    assert r == {"above": True, "start": NOW - 20, "known": True, "last": NOW}
    h.add(NOW + 10, 9.9)  # a dip: below again
    assert h.run(10)["above"] is False
    h.add(NOW + 20, 11)
    assert h.run(10) == {"above": True, "start": NOW + 20, "known": True, "last": NOW + 20}


def test_a_gap_or_a_failed_read_is_never_assumed():
    h = hist(8, 12, 12)
    h.add(NOW + 60, 12)  # 60 s without a sample: the stretch before it is not counted
    assert h.run(10) == {"above": True, "start": NOW + 60, "known": False, "last": NOW + 60}
    h = hist(8, None, 12, 12)
    assert h.run(10)["known"] is False and h.run(10)["start"] == NOW - 10
    h.add(NOW + 10, None)
    assert h.run(10)["above"] is None
    assert bst.History().run(10)["above"] is None


def test_a_last_sample_exactly_at_the_threshold_is_not_above():
    """Kills the review's M2 (run(): the last sample `<=` → `<`): Manager.pm 260 resets at imbalance == threshold."""
    assert hist(12, 12, 10).run(10)["above"] is False


@pytest.mark.parametrize("flag", ["motion", "disarm", "inactive", "nomaster"])
def test_a_round_that_cannot_count_freezes_the_counter(flag):
    """Re-review R1: Manager.pm 237-253, 1100-1103 and 1176-1186 return before the counter, which is neither raised
    nor reset; Proxmox goes on from where it was when the pause ends."""
    h = hist(8, 12, 12, 12, 12, 12)
    h.note(NOW - 20, {flag: True})
    assert h.run(10, 30) == {"above": True, "start": NOW - 40, "known": True, "last": NOW, "counter": 4,
                             "nothing_at": None}
    h.note(NOW, {flag: True})  # this very round: the counter does not count now
    assert h.run(10, 30)["counter"] == 3
    assert h.run(10) == {"above": True, "start": NOW - 40, "known": True, "last": NOW}  # no hold: no counter


def test_the_counter_evaluates_every_hold_rounds_and_remembers_a_run_of_no_moves():
    """Manager.pm 263-267: at the hold-th counted round Proxmox evaluates and resets. An evaluation followed by motion
    moved a guest; one followed by a counted round found nothing. Evaluations in a row that find nothing keep the
    first one; a pause after it (or a dip, or a new master) ends that."""
    h = hist(*([5.0] + [12.0] * 7), end=NOW)  # dip at NOW-70, 7 counted rounds
    assert h.run(10, 3) == {"above": True, "start": NOW - 60, "known": True, "last": NOW, "counter": 1,
                            "nothing_at": NOW - 40}  # evaluations at NOW-40 and NOW-10: both found nothing
    h.add(NOW + 10, 12.0, {"motion": True})  # a manual migration: frozen, and the no-move run is over
    h.add(NOW + 20, 12.0)
    assert h.run(10, 3)["counter"] == 2 and h.run(10, 3)["nothing_at"] is None
    h.add(NOW + 30, 12.0)  # the third counted round since NOW-10: an evaluation
    h.add(NOW + 40, 12.0, {"motion": True})  # right after it: Proxmox moved a guest
    h.add(NOW + 50, 12.0)
    assert h.run(10, 3)["counter"] == 1 and h.run(10, 3)["nothing_at"] is None


def test_while_the_counter_is_not_known_a_motion_restarts_the_lower_bound():
    """Without a dip or a new master in the samples, the counter is only a lower bound; a motion may then have been a
    balancer move (which follows an evaluation), so the bound restarts: never an early evaluation."""
    h = hist(12, 12, 12, 12)
    h.note(NOW - 20, {"motion": True})
    assert h.run(10, 30)["counter"] == 2 and h.run(10, 30)["known"] is False
    h = hist(8, 12, 12, 12, 12)
    h.note(NOW - 20, {"motion": True})
    assert h.run(10, 30)["counter"] == 3  # known: frozen, not restarted


def test_unknown_crs_settings_make_the_counter_unknown():
    """Re-review R2: a round whose CRS settings could not be read (after a restart, a failed read) may or may not
    have counted: what follows is a lower bound, never active time."""
    h = hist(8, 12, 12, 12, 12)
    h.note(NOW - 20, {"unknown": True})
    r = h.run(10, 30)
    assert (r["known"], r["counter"], r["start"]) == (False, 2, NOW - 10)


def test_a_new_crm_master_restarts_the_run():
    """F4: Manager.pm 76, the counter is not kept across a failover."""
    h = bst.History()
    for i, m in enumerate(["node2", "node2", "node2", "node4", "node4", None, "node4"]):
        h.add(NOW + i * 10, 12.0, {"master": m} if m else None)
    assert h.run(10) == {"above": True, "start": NOW + 30, "known": True, "last": NOW + 60}


def test_note_only_marks_a_sample_that_exists_and_keeps_the_first_master():
    h = hist(12, 12)
    h.note(NOW + 5, {"motion": True})
    assert h.flags == {}
    h.note(NOW, {"master": "node2"})
    h.note(NOW, {"master": "node4", "disarm": True})
    assert h.flags[NOW] == {"master": "node2", "disarm": True}
    h.add(NOW, 12, {"motion": True})  # the same round read again (sampler and view): its flags are added
    assert h.flags[NOW]["motion"] is True and len(h.samples) == 2


def test_history_keeps_at_least_hold_plus_two_minutes():
    """L6: Proxmox has no maximum hold."""
    h = bst.History()
    h.keep_for(3 * 3600)
    assert h.keep_s == 3 * 3600 + 120
    h.keep_for(60)
    assert h.keep_s == bst.KEEP_MIN_S


def test_state_records_what_it_sees_in_the_round_it_judges():
    """The view (and the review's panel()) only add (t, imbalance); state() notes the round's motion, disarm,
    balancer and master in that sample first, so the next round's counter does not count it."""
    h = hist(*([5.0] + [12.0] * 40))
    snap = snapshot()
    s = bst.state(crs=CRS, imbalance=12.0, run=h.run(10.0), now=NOW, quorate=True,
                  ha_status=services(snap, vm_258="migrate"), manager=manager(), ha_resources=None,
                  rules=snap["/cluster/ha/rules"], resources=snap["/cluster/resources"], tasks=[],
                  hostpci=set(), nodes=nodes())
    assert s["state"] == "Rebalancing" and h.flags[NOW] == {"motion": True, "master": "node2"}
    h.add(NOW + 10, 12.0)
    # 39 counted rounds: an evaluation at the 30th, then 9; the motion froze the counter and ended the no-move run
    assert h.run(10.0, 30)["counter"] == 10 and h.run(10.0, 30)["nothing_at"] is None


def test_history_is_in_order_and_bounded():
    h = bst.History(keep_s=100)
    for i in range(30):
        h.add(NOW + i * 10, 5)
    h.add(NOW, 50)  # out of order: ignored
    assert len(h.samples) == 11 and h.samples[0][0] == NOW + 190 and h.run(10)["above"] is False


# ---- the state ----

def services(snap: dict, **override) -> list[dict]:
    """/cluster/ha/status/current rows for the fixture's HA resources (state as requested)."""
    rows = [{"type": "service", "sid": h["sid"], "state": h["state"], "request_state": h["state"],
             "node": next(r["node"] for r in snap["/cluster/resources"] if f"vm:{r['vmid']}" == h["sid"])}
            for h in snap["/cluster/ha/resources"]]
    for sid, st in override.items():
        next(r for r in rows if r["sid"] == sid.replace("_", ":"))["state"] = st
    return [{"type": "master", "node": "node2", "status": "node2 (active)"}, *rows]


def manager(ts=NOW - 5, **extra) -> dict:
    snap = snapshot()
    ms = copy.deepcopy(snap["/cluster/ha/status/manager_status"])
    ms["manager_status"].update(timestamp=ts, **extra)
    return ms


def nodes():
    return [{"node": n, "mem": 0.5, "cpu": 0.1, "guests": 5} for n in ("node1", "node2", "node3", "node4", "node5")]


def st(imbalance=12.4, run=None, crs=CRS, quorate=True, ha=None, mgr=None, tasks=None, snap=None, ha_resources=None):
    snap = snap or snapshot()
    return bst.state(crs=crs, imbalance=imbalance, run=run if run is not None else {"above": True, "start": NOW - 120,
                                                                                    "known": True, "last": NOW},
                     now=NOW, quorate=quorate, ha_status=ha if ha is not None else services(snap),
                     manager=mgr if mgr is not None else manager(), ha_resources=ha_resources or snap["/cluster/ha/resources"],
                     rules=snap["/cluster/ha/rules"], resources=snap["/cluster/resources"], tasks=tasks or [],
                     hostpci=snap["hostpci"], nodes=nodes())


def test_balanced_at_or_below_the_threshold():
    s = st(imbalance=7.0, run={"above": False})
    assert (s["state"], s["colour"], s["detail"]) == ("Balanced", "green", "7.0 % · at or below 10 %")
    assert s["blockers"] == [] and s["last_move"] is None
    assert s["settings"] == "Auto-rebalance on · dynamic · threshold 10 % · margin 10 % · hold 30 rounds (5 min)"
    assert st(imbalance=10.0, run={"above": False})["state"] == "Balanced"  # load_balance: <= threshold does nothing
    # even with auto-rebalance off: the imbalance is within the threshold
    off = {**CRS, "auto_rebalance": {**CRS["auto_rebalance"], "enabled": False}}
    assert st(imbalance=7.0, crs=off)["state"] == "Balanced" and st(imbalance=7.0, crs=off)["settings"] == "Auto-rebalance off · dynamic"


def test_rebalancing_measured_hold_progress():
    s = st(run={"above": True, "start": NOW - 150, "known": True, "last": NOW})
    assert (s["state"], s["colour"], s["detail"]) == ("Rebalancing", "neutral", "12.4 % · above 10 % for 2 of 5 min, "
                                                                     "as measured by Overvisor")  # L2
    s = st(run={"above": True, "start": NOW - 330, "known": True, "last": NOW})  # past the hold, inside the grace minute
    assert s["state"] == "Rebalancing" and s["detail"].endswith("for 5 of 5 min, as measured by Overvisor")
    short = {**CRS, "auto_rebalance": {**CRS["auto_rebalance"], "hold_rounds": 3.0}}
    assert st(crs=short, run={"above": True, "start": NOW - 20, "known": True, "last": NOW})["detail"] == \
        "12.4 % · above 10 % for 20 of 30 s, as measured by Overvisor"


def test_unknown_while_the_samples_do_not_cover_the_hold():
    s = st(run={"above": True, "start": NOW - 90, "known": False, "last": NOW})
    assert s["state"] == "Unknown" and s["colour"] == "neutral"
    assert s["detail"] == ("12.4 % · above 10 % for at least 1.5 min (of 5 min); Overvisor has no samples from "
                           "before that")
    assert st(run={"above": None})["state"] == "Unknown"


@pytest.mark.parametrize("crs,imb,why", [
    ({"mode": None}, 12.0, "The CRS settings could not be read (/cluster/options)"),
    (CRS, None, "The HA manager reports no imbalance (no CRM master, or its status could not be read)")])
def test_unknown_says_which_read_failed(crs, imb, why):
    s = st(imbalance=imb, crs=crs)
    assert (s["state"], s["detail"]) == ("Unknown", why)


def blocker(s, code):
    assert s["state"] == "Uneven" and s["colour"] == "amber" and s["blockers"], s
    return next(b for b in s["blockers"] if b["code"] == code)


def test_uneven_auto_rebalance_off_or_basic():
    off = {**CRS, "auto_rebalance": {**CRS["auto_rebalance"], "enabled": False}}
    b = blocker(st(crs=off), "off")
    assert (b["why"], b["fix"]) == ("Automatic rebalancing is off", "Turn it on in Balancing settings")
    b = blocker(st(crs={**CRS, "mode": "basic"}), "off")
    assert b["why"] == "The scheduler mode is basic: it has no balancer"


def test_uneven_ha_manager_not_balancing():
    assert blocker(st(quorate=False), "quorum")["why"].startswith("The cluster has no quorum")
    snap = snapshot()
    no_master = [x for x in services(snap) if x["type"] != "master"]
    mgr = manager()
    mgr["manager_status"].pop("master_node")
    assert blocker(st(ha=no_master, mgr=mgr), "no_master")["fix"].startswith("Check pve-ha-crm")
    assert blocker(st(mgr=manager(disarm={"mode": "freeze"})), "disarmed")["fix"] == "Arm HA again (Cluster view → HA)"


def test_stale_is_judged_on_proxmox_own_clock():
    """L7: the master line says "old timestamp - dead?" when the answering node's clock is more than 30 s past the
    CRM master's timestamp (API2/HA/Status.pm 20-31). Overvisor's own clock is not compared, so a skew of minutes
    gives no false stale."""
    snap = snapshot()
    ha = services(snap)
    ha[0] = {"type": "master", "node": "node2", "status": "node2 (old timestamp - dead?, Thu Dec 17 20:00:00 2026)"}
    b = blocker(st(ha=ha), "stale")
    assert (b["why"], b["fix"]) == ("The CRM master (node2) has not updated the HA manager's status for over 30 s "
                                    "(Proxmox: old timestamp): it is not working", "Check pve-ha-crm on node2")
    assert st(mgr=manager(ts=NOW - 3600))["state"] == "Rebalancing"  # skew: Overvisor's clock an hour ahead


def test_F7_threshold_and_margin_both_zero_blocks():
    zero = {**CRS, "auto_rebalance": {**CRS["auto_rebalance"], "threshold_pct": 0.0, "margin_pct": 0.0}}
    b = blocker(st(crs=zero, imbalance=3.0), "zero")
    assert (b["why"], b["fix"]) == ("Threshold and margin are both 0 %, so Proxmox skips balancing",
                                    "Raise the threshold or the margin above 0 % in Balancing settings")
    one = {**CRS, "auto_rebalance": {**CRS["auto_rebalance"], "threshold_pct": 0.0, "margin_pct": 1.0}}
    assert st(crs=one, imbalance=3.0)["state"] == "Rebalancing"


def test_F5_maintenance_is_no_blocker_only_no_target():
    """Manager.pm 1176-1186 runs load_balance() whatever the nodes' maintenance; NodeStatus.pm 77-88 leaves the node
    out of the online nodes, so it is no target (and then listed as such in no_move)."""
    snap = snapshot()
    mgr = manager()
    mgr["lrm_status"]["node4"]["mode"] = "maintenance"
    mgr["manager_status"]["node_status"]["node4"] = "maintenance"
    assert st(mgr=mgr)["state"] == "Rebalancing"
    # queue2 (node4) is kept apart from queue1 (node1): with node2, node3 and node5 in maintenance it has no target
    mgr["manager_status"]["node_status"].update(node2="maintenance", node3="maintenance", node5="maintenance", node4="online")
    s = st(mgr=mgr, snap=snap, run={"above": True, "start": NOW - 900, "known": True, "last": NOW})
    assert any(line.startswith("node4: ") and "queue2 3 GiB has no other node" in line and "queue-apart" in line
               for line in s["blockers"][0]["limits_text"]), s["blockers"][0]["limits_text"]


def test_F6_an_ha_error_is_no_blocker_only_not_movable():
    snap = snapshot()
    s = st(ha=services(snap, vm_258="error"))
    assert s["state"] == "Rebalancing"
    s = st(ha=services(snap, vm_258="error"), run={"above": True, "start": NOW - 900, "known": True, "last": NOW})
    b = blocker(s, "no_move")
    assert "node2: phone1 2 GiB is in HA state error" in b["limits_text"]
    assert "Clear the HA error state of phone1 (HA view)" in b["fix"]


def test_F12_an_ha_guest_not_started_is_named_by_its_state():
    snap = snapshot()
    s = st(ha=services(snap, vm_236="request_start"), run={"above": True, "start": NOW - 900, "known": True, "last": NOW})
    b = blocker(s, "no_move")
    assert "node5: helpdesk1 6 GiB is in HA state request_start" in b["limits_text"] and "helpdesk1" not in b["fix"]


def test_migration_running_is_rebalancing_and_a_slow_one_blocks():
    snap = snapshot()
    ha = services(snap, vm_258="migrate")
    task = {"type": "qmigrate", "id": "258", "starttime": NOW - 60, "upid": "UPID:node2:1:2:3:qmigrate:258:root@pam:"}
    s = st(ha=ha, tasks=[task], run={"above": True, "start": NOW - 900, "known": True, "last": NOW})
    assert (s["state"], s["detail"]) == ("Rebalancing", "12.4 % · an HA migration is running (phone1, 1 min)")
    task["starttime"] = NOW - 14 * 60
    b = blocker(st(ha=ha, tasks=[task]), "migration_slow")
    assert b["why"].startswith("phone1 has been migrating for 14 min") and b["fix"] == f"See task {task['upid']}"
    # a queued command in manager_status counts as running too
    mgr = manager(service_status={"vm:258": {"state": "started", "cmd": ["migrate", "node4"]}})
    assert st(mgr=mgr)["state"] == "Rebalancing"


def test_no_move_after_the_hold_lists_what_limits_the_movable_set():
    """The example cluster, above 10 % for 7 min and no move: Proxmox evaluated (bruteforce) and no move cut
    the imbalance by the margin. Why: what it may not move, by node, with numbers; Fix: only what would allow a move.
    crm1 under a strict node2,node4 rule still has a target, so it is no limit (review F14)."""
    snap = snapshot()
    ha_res = copy.deepcopy(snap["/cluster/ha/resources"])
    next(h for h in ha_res if h["sid"] == "vm:210")["auto-rebalance"] = 0  # erp1
    s = st(snap=snap, ha_resources=ha_res, run={"above": True, "start": NOW - 420, "known": True, "last": NOW})
    b = blocker(s, "no_move")
    assert s["detail"] == "12.4 % · above 10 % for 7 min"
    assert b["why"] == ("12.4 % has stayed above 10 % for 7 min and Proxmox started no move: no single move lowers it "
                        "to 11.2 % or less (by the 10 % margin)")
    assert b["limits_text"] == ["node1: not HA: render1 64 GiB, license1 6 GiB", "node5: auto-rebalance off: erp1 16 GiB"]
    assert b["fix"] == ("Lower the margin (now 10 %) in Balancing settings; Allow auto-rebalance on erp1; "
                        "Add license1 to HA or move it by hand")  # render1 has a PCI device: not "move it by hand"
    assert b["candidates"] > 0
    node1 = next(r for r in b["limits"] if r["node"] == "node1")
    assert [(x["name"], x["mem"] / GiB, x["passthrough"]) for x in node1["not_ha"]] == [("render1", 64, True), ("license1", 6, False)]
    # the measured start may be unknown: once the samples cover hold + 1 min, the answer is the same
    assert st(snap=snap, ha_resources=ha_res, run={"above": True, "start": NOW - 420, "known": False, "last": NOW})["state"] == "Uneven"


def test_a_non_ha_guest_that_can_move_gets_its_fix():
    snap = snapshot()
    snap["/cluster/resources"].append({"type": "qemu", "vmid": 140, "name": "scratch1", "node": "node1", "maxmem": 2 * GiB,
                                       "status": "running", "tags": ""})
    b = blocker(st(snap=snap, run={"above": True, "start": NOW - 600, "known": True, "last": NOW}), "no_move")
    assert "Add license1, scratch1 to HA or move them by hand" in b["fix"]


def test_F15_no_candidate_says_why_for_each_guest_and_offers_no_margin():
    snap = snapshot()
    ha_res = copy.deepcopy(snap["/cluster/ha/resources"])
    for h in ha_res:
        h["auto-rebalance"] = 0
    b = blocker(st(snap=snap, ha_resources=ha_res, run={"above": True, "start": NOW - 900, "known": True, "last": NOW}),
                "no_move")
    assert b["why"].endswith("Proxmox started no move: there is no HA guest it may move") and b["candidates"] == 0
    assert b["limits_text"][1].startswith("node2: auto-rebalance off: shop1 72 GiB")
    assert b["fix"].startswith("Allow auto-rebalance on kube2") and "margin" not in b["fix"]


def test_F9_a_bundle_and_F8_priorities_in_the_why():
    snap = snapshot()
    snap["/cluster/ha/rules"].append({"rule": "shop-with-cms", "type": "resource-affinity", "affinity": "positive",
                                      "resources": "vm:218,vm:227"})
    ha_res = copy.deepcopy(snap["/cluster/ha/resources"])
    next(h for h in ha_res if h["sid"] == "vm:227")["auto-rebalance"] = 0
    b = blocker(st(snap=snap, ha_resources=ha_res, run={"above": True, "start": NOW - 900, "known": True, "last": NOW}),
                "no_move")
    assert any("is kept with" in line and "(shop-with-cms), which has auto-rebalance off" in line
               for line in b["limits_text"]), b["limits_text"]
    # F8: a bundle whose only top-priority node is its own: one line for the bundle, with the rule
    snap = snapshot()
    shared = next(x for x in snap["/cluster/ha/rules"] if x["rule"] == "san-nodes")
    shared["resources"] = ",".join(x for x in shared["resources"].split(",") if x not in ("vm:248", "vm:281"))
    snap["/cluster/ha/rules"] += [
        {"rule": "stock-build", "type": "resource-affinity", "affinity": "positive", "resources": "vm:248,vm:281"},
        {"rule": "stock-home", "type": "node-affinity", "strict": 1, "nodes": "node3", "resources": "vm:248"}]
    b = blocker(st(snap=snap, run={"above": True, "start": NOW - 900, "known": True, "last": NOW}), "no_move")
    assert any("has no other node (stock-home)" in line and " + " in line for line in b["limits_text"]), b["limits_text"]
    assert "more nodes in stock-home" in b["fix"]


def test_F11_topsis_words_the_chosen_move():
    topsis = {**CRS, "auto_rebalance": {**CRS["auto_rebalance"], "method": "topsis"}}
    b = blocker(st(crs=topsis, run={"above": True, "start": NOW - 900, "known": True, "last": NOW}), "no_move")
    assert b["why"].endswith("Proxmox started no move: Proxmox's chosen move (TOPSIS) did not improve the imbalance by "
                             "the 10 % margin")


def test_L4_sizes_one_decimal_below_100_gib():
    assert [bst._gib(x * GiB) for x in (12, 12.5, 10.75, 0.5, 100.4, 128)] == \
        ["12 GiB", "12.5 GiB", "10.8 GiB", "0.5 GiB", "100 GiB", "128 GiB"]


def test_F10_compared_unrounded():
    assert bst.imbalance_pct([], {"manager_status": {"imbalance": 0.100004}}) == pytest.approx(10.0004)
    assert st(imbalance=10.0004)["state"] != "Balanced" and st(imbalance=10.0004)["detail"].startswith("10.0 % ·")


def test_uneven_never_without_a_reason():
    for kw in ({}, {"quorate": False}, {"crs": {**CRS, "mode": "basic"}},
               {"run": {"above": True, "start": NOW - 3600, "known": True, "last": NOW}}):
        s = st(**kw)
        if s["state"] == "Uneven":
            assert s["blockers"] and all(b["why"] and b["fix"] for b in s["blockers"])


# ---- through the API ----

FORBID_PATHS = ("/api/v1/cluster/overview", "/api/v1/clusters", "/api/v1/cluster/balance/settings")


def keys_of(x, out=None):
    out = set() if out is None else out
    if isinstance(x, dict):
        for k, v in x.items():
            out.add(k)
            keys_of(v, out)
    elif isinstance(x, list):
        for v in x:
            keys_of(v, out)
    return out


def test_no_rating_fields_left_in_what_the_ui_reads(make):
    c = make(role="admin")
    for path in FORBID_PATHS:
        body = c.get(path).json()
        left = keys_of(body) & FORBIDDEN
        assert not left, (path, left)


def test_overview_balance_on_the_mocked_cluster(make):
    """The mocked cluster: dynamic, auto-rebalance on, threshold 15 %; its manager_status has no imbalance, so the
    master line's 6.0 % (the 08:00 example data): Balanced."""
    b = make(role="viewer").get("/api/v1/cluster/overview").json()["data"]["balance"]
    assert (b["state"], b["colour"], b["detail"]) == ("Balanced", "green", "6.0 % · at or below 15 %")
    assert b["settings"] == "Auto-rebalance on · dynamic · threshold 15 % · margin 10 % · hold 30 rounds (5 min)"
    assert [n["node"] for n in b["nodes"]] == ["node1", "node2", "node3", "node4", "node5"] and b["last_move"] is None
    card = next(x for x in make(role="viewer").get("/api/v1/clusters").json()["data"] if x["id"] == "acme-lab")
    assert card["summary"]["balance"] == {"state": "Balanced", "colour": "green", "detail": "6.0 % · at or below 15 %"}


def test_overview_unknown_when_options_cannot_be_read(make, upstream):
    upstream.override = lambda path, params: (500, {"data": None}) if path == "/cluster/options" else None
    b = make(role="viewer").get("/api/v1/cluster/overview").json()["data"]["balance"]
    assert (b["state"], b["detail"]) == ("Unknown", "The CRS settings could not be read (/cluster/options)")


def test_overview_measures_with_the_sampler_history(make, upstream, clock):
    """Above the threshold (20 % > 15 %): with no history the view says Unknown; with samples every round since a dip
    2.5 min ago it says Rebalancing with the measured progress."""
    upstream.override = lambda path, params: (200, {"data": {"manager_status": {"imbalance": 0.20, "master_node": "node2",
                                                                             "timestamp": clock.wall()}}}) \
        if path == "/cluster/ha/status/manager_status" else None
    c = make(role="viewer")
    view = c.app.state.clusters["acme-lab"].app.state.view
    view.history.add(clock.wall() - 160, 10.0)
    for i in range(15, 0, -1):
        view.history.add(clock.wall() - i * 10, 20.0)
    b = c.get("/api/v1/cluster/overview").json()["data"]["balance"]
    assert (b["state"], b["detail"]) == ("Rebalancing", "20.0 % · above 15 % for 2 of 5 min, as measured by Overvisor")
    assert b["measured"]["known"] is True


def test_the_view_and_the_sampler_share_one_manager_read_per_round(make, settings, upstream, clock):
    """Review L5: the sampler and the view read manager_status through one cache entry; the sample is placed at the
    read's own time, so the round is in the history once, with the flags the sampler saw (master, motion)."""
    upstream.override = lambda path, params: (200, {"data": {"manager_status": {
        "imbalance": 0.20, "master_node": "node2",
        "service_status": {"vm:258": {"state": "started", "node": "node2", "cmd": ["migrate", "node4"]}}}}}) \
        if path == "/cluster/ha/status/manager_status" else None
    s = dataclasses.replace(settings, balance_sample_seconds=10.0)
    c = make(role="viewer", with_settings=s)
    view = c.app.state.clusters["acme-lab"].app.state.view
    calls = lambda: len([x for x in upstream.calls if x.url.path.endswith("/cluster/ha/status/manager_status")])
    import asyncio
    asyncio.run(view.sample())
    n = calls()
    b = c.get("/api/v1/cluster/overview").json()["data"]["balance"]
    assert calls() == n  # the view used the sampler's read
    assert len(view.history.samples) == 1 and view.history.flags[view.history.samples[0][0]] == {
        "master": "node2", "motion": True}
    assert b["state"] == "Rebalancing" and "an HA migration is running" in b["detail"]


def test_overview_unknown_right_after_a_restart(make, upstream, clock):
    upstream.override = lambda path, params: (200, {"data": {"manager_status": {"imbalance": 0.20, "master_node": "node2",
                                                                             "timestamp": clock.wall()}}}) \
        if path == "/cluster/ha/status/manager_status" else None
    b = make(role="viewer").get("/api/v1/cluster/overview").json()["data"]["balance"]
    assert b["state"] == "Unknown" and b["detail"].startswith("20.0 % · above 15 % for at least 0 s (of 5 min)")


def test_the_sampler_loop_runs_every_round_in_the_background(make, settings, upstream, clock):
    s = dataclasses.replace(settings, balance_sample_seconds=0.02)
    make(role="viewer", with_settings=s)
    for _ in range(15):  # the test clock is frozen: move it one round on at a time, past the shared cache
        time.sleep(0.02)
        clock.t += 10
    n = len([x for x in upstream.calls if x.url.path.endswith("/cluster/ha/status/manager_status")])
    assert n >= 3


def test_the_sampler_is_off_in_hand_built_settings(make, upstream):
    make(role="viewer")
    time.sleep(0.1)
    assert not [x for x in upstream.calls if x.url.path.endswith("/cluster/ha/status/manager_status")]


def test_load_settings_samples_every_ha_round():
    from tests.conftest import SITE_FILE
    from app.config import load_settings
    env = {"PVE_ENDPOINTS": "https://node2.example.invalid:8006", "PVE_TOKEN_ID": "overvisor@pve!console",
           "OVERVISOR_TENANT_ID": "00000000-0000-0000-0000-000000000000",
           "OVERVISOR_ORIGIN": "https://overvisor.acme.example", "OVERVISOR_SITE_FILE": SITE_FILE,
           "OVERVISOR_CLIENT_ID": "00000000-0000-0000-0000-000000000001",
           "OVERVISOR_VIEW_GROUP": "00000000-0000-0000-0000-000000000002",
           "OVERVISOR_ADMIN_GROUP": "00000000-0000-0000-0000-000000000003"}
    assert load_settings(env).balance_sample_seconds == 10.0


# ---- B: the monitoring's failover alerts ----

def am(labels: dict, summary: str | None = None) -> dict:
    return {"name": labels.get("alertname"), "severity": "warning", "since": "2026-10-10T06:00:00Z", "summary": summary,
            "vuln": False, "labels": labels, "target": None}


def per_guest(node, guest, vmid, tier, gib, reason="no room"):
    return am({"alertname": "ClusterNPlusOneNotMet", "alertgroup": "rightsize", "instance": "jobs1", "failed_node": node,
               "guest": guest, "vmid": str(vmid), "tier": str(tier), "reason": reason, "severity": "warning"},
              f"If {node} fails, {guest} ({'tier ' + str(tier)}, {gib} GiB) has nowhere to restart ({reason})")


def test_every_alert_one_line_each_grouped_by_failed_node_and_linked():
    alerts = [per_guest("node5", "kube3", 273, 1, 6, "cannot move"), per_guest("node2", "shop1", 218, 1, 72),
              per_guest("node2", "db1", 205, 0, 4), per_guest("node9", "ghost", 999, 1, 2),
              am({"alertname": "ClusterNPlusOneCheckFailed", "severity": "warning"}, "vm-rightsize n1 is stale"),
              am({"alertname": "ClusterNPlusOneNotMet", "instance": "jobs1"}, "The cluster could not take the loss of a node"),
              am({"alertname": "NodeDown", "severity": "critical"}), {**per_guest("node2", "x", 1, 1, 1), "vuln": True}]
    got = cv.n1_alerts(alerts, {218, 205, 273})
    assert [x["text"] for x in got["lines"]] == [
        "The failover check is broken or stale: vm-rightsize n1 is stale",
        "If node2 fails: db1 (tier 0, 4 GiB) has nowhere to restart (no room)",
        "If node2 fails: shop1 (tier 1, 72 GiB) has nowhere to restart (no room)",
        "If node5 fails: kube3 (tier 1, 6 GiB) has nowhere to restart (cannot move)",
        "If node9 fails: ghost (tier 1, 2 GiB) has nowhere to restart (no room)",
        "ClusterNPlusOneNotMet (a rule without per-guest labels): The cluster could not take the loss of a node"]
    assert [x["link"] for x in got["lines"]] == [None, 205, 218, 273, None, None] and got["count"] == 6


def test_alert_without_a_summary_still_has_its_line():
    a = per_guest("node2", "shop1", 218, 1, 72)
    a["summary"] = None
    assert cv.n1_alerts([a], set())["lines"][0]["text"] == "If node2 fails: shop1 (tier 1) has nowhere to restart (no room)"


def test_Q5_the_size_gib_annotation_comes_first_and_the_summary_is_the_fallback():
    from app import alerts as al
    raw = [{"status": {"state": "active"}, "startsAt": "2026-10-10T20:00:00Z",
            "labels": {"alertname": "ClusterNPlusOneNotMet", "failed_node": "node2", "guest": "shop1", "vmid": "218",
                       "tier": "1", "reason": "no room", "severity": "warning"},
            "annotations": {"summary": "If node2 fails, shop1 (tier 1, 72 GiB) has nowhere to restart (no room)",
                            "size_gib": "11.7"}}]
    parsed = al.parse(raw)
    assert parsed[0]["size_gib"] == "11.7"
    assert cv.n1_alerts(parsed, set())["lines"][0]["text"] == \
        "If node2 fails: shop1 (tier 1, 11.7 GiB) has nowhere to restart (no room)"
    raw[0]["annotations"].pop("size_gib")
    assert cv.n1_alerts(al.parse(raw), set())["lines"][0]["text"] == \
        "If node2 fails: shop1 (tier 1, 72 GiB) has nowhere to restart (no room)"


def test_overview_and_card_carry_the_alert_lines(make, settings, upstream):
    upstream.router.route(host="10.20.0.70", port=9093).mock(
        side_effect=lambda _r: httpx.Response(200, json=SYN["alerts_alertmanager"]))
    c = make(role="viewer", with_settings=dataclasses.replace(settings, alerts_url=AM_URL))
    d = c.get("/api/v1/cluster/overview").json()["data"]
    want = ["If node2 fails: shop1 (tier 1, 72 GiB) has nowhere to restart (no room)"]
    assert [x["text"] for x in d["n1_alerts"]["lines"]] == want and d["n1_alerts"]["lines"][0]["link"] == 218
    assert "n1_alerts" not in d["balance"] and "fails" not in json.dumps(d["balance"])  # not in the Balance panel
    card = next(x for x in c.get("/api/v1/clusters").json()["data"] if x["id"] == "acme-lab")
    assert [x["text"] for x in card["summary"]["n1_alerts"]["lines"]] == want
