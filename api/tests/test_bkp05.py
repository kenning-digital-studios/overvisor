# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-05: a guest is late when its job's run passed it by; without a run to judge by, when its backup is older than 36 hours."""
import copy

import pytest

from app import backupview as bv
from app import clusterview as cv
from tests import pvemock
from tests.test_bkp01 import NIGHTLY, T0, UPGRADE, URL, WEEKLY, backups_by, fail, guest, last, only_an_earlier_task, part

H, DAY = 3600, 86400
G = 218  # on node2, in the nightly job only
UNKNOWN_WHY = (None, None, None)


def judged(c) -> dict:
    """The page's answer; the Cluster tile must say the same in every test here."""
    d = c.get(URL).json()["data"]
    tile = c.get("/api/v1/cluster/overview").json()["data"]["backups"]
    assert tile["known"] == d["known"] and tile["hours"] == d["hours"] == 36
    late = [g for g in d["guests"] if g["late"]]
    assert {(s["vmid"], s["name"], s["node"], s["last"]) for s in tile["stale"]} == {
        (g["vmid"], g["name"], g["node"], (g["last"] or {}).get("ctime")) for g in late}
    assert tile["count"] == (len(late) if d["known"] else None)
    assert all(set(s) == {"vmid", "name", "node", "last"} for s in tile["stale"])
    assert all(g["late"] or (g["late_why"], g["due"], g["late_job"]) == UNKNOWN_WHY for g in d["guests"])
    assert all((g["late_why"] is None) == (g["due"] is None) == (g["late_job"] is None) for g in d["guests"])
    assert all(g["late_job"] is None or g["late_job"] in g["jobs"] for g in d["guests"])
    return d


def said(d: dict, vmid: int = G) -> tuple:
    g = guest(d, vmid)
    return g["late"], g["due"], g["late_why"]


def newest(upstream, vmid: int, *times: int) -> None:
    """The guest's backups are exactly from these times (none: it has no backup)."""
    rows = upstream.cluster.content["backup-a"]
    one = next(r for r in rows if r["vmid"] == vmid)
    for kept in upstream.cluster.content.values():
        kept[:] = [r for r in kept if r.get("vmid") != vmid or r.get("content") != "backup"]
    rows += [{**one, "ctime": t, "volid": f"backup-a:backup/vm/{vmid}/{t}"} for t in times]


def the_job(upstream, jid: str) -> dict:
    return next(j for j in upstream.cluster.backup_jobs if j["id"] == jid)


def at(clock, when: int) -> None:
    """Move the wall clock, before the API is made; the monotonic clock never goes back."""
    ahead = when - clock.t
    clock.wall = lambda: ahead + clock.t


def weekly_ran(upstream, start: int, status: str = "OK", vmids: str = "210") -> None:
    """The weekly job selects these guests and ran once, on node5 (where 210 is)."""
    the_job(upstream, WEEKLY)["vmid"] = vmids
    log = [f"INFO: starting new backup job: vzdump {vmids.replace(',', ' ')} --quiet 1 --mode stop --storage backup-b-enc --notes-template '{{{{guestname}}}} weekly'"]
    upstream.cluster.backup_tasks += [t | {"id": "", "log": log, "status": status} for t in backups_by("root@pam", "node5", start, 1)]


def out_of_nightly(upstream, *vmids: int) -> None:
    ex = ",".join(["245", "290", "291", *map(str, vmids)])
    the_job(upstream, NIGHTLY)["exclude"] = ex
    for t in upstream.cluster.backup_tasks:
        t["log"] = [x.replace("--exclude 245,290,291 ", f"--exclude {ex} ") for x in t["log"]]


@pytest.fixture(autouse=True)
def whole_history(monkeypatch):
    only_an_earlier_task(monkeypatch)


@pytest.fixture
def later(clock, jwks):
    """later(c, when): move the time of an API that runs already, and sign in again."""
    def move(c, when: float) -> None:
        assert when > clock.wall()
        clock.t += when - clock.wall()
        c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), role='viewer')}"
    return move


# ---- a run that ended ----

def test_a_guest_that_an_ended_run_left_out_is_late_at_once(make, upstream, clock):
    newest(upstream, G, T0 - DAY + 60)
    at(clock, T0 + 720)  # the last node was done a minute ago; the backup is 24 hours old
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "ok"
    assert said(d) == (True, T0, "The run that started 2026-10-04 20:00 UTC ended without a backup of this guest")
    assert guest(d, G)["late_job"] == NIGHTLY
    assert said(d, 214) == (False, None, None)


def test_while_the_run_goes_on_on_another_node_it_is_not_late_yet(make, upstream, clock):
    newest(upstream, G, T0 - DAY + 60)
    at(clock, T0 + 900)
    t = part(upstream.cluster, "node5")
    del t["endtime"], t["status"]
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "running" and said(d) == (False, None, None)


def test_a_failed_part_does_not_end_a_run_that_goes_on_elsewhere(make, upstream, clock):
    newest(upstream, G, T0 - DAY)
    at(clock, T0 + 2 * H)
    t = part(upstream.cluster, "node5")
    end = t.pop("endtime")
    t.pop("status")
    part(upstream.cluster, "node2")["status"] = "job errors"
    c = make()
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "failed" and said(d)[0] is False
    t.update(endtime=end, status="OK")
    clock.t += 31
    assert said(judged(c))[:2] == (True, T0)


def test_a_failed_run_makes_only_the_guests_without_a_backup_late(make, upstream):
    part(upstream.cluster, "node2")["status"] = "job errors"
    on2 = [g["vmid"] for g in upstream.cluster.resources if g["type"] == "qemu" and g["node"] == "node2" and not g.get("template")
           and g["vmid"] not in (245, 290, 291, 205, 210)]
    assert G in on2 and len(on2) > 1
    for v in on2:
        newest(upstream, v, T0 - DAY + 60)
    d = judged(make())
    assert {g["vmid"] for g in d["guests"] if g["late"]} == {*on2, 290, 291}
    assert said(d) == (True, T0, "The run that started 2026-10-04 20:00 UTC failed without a backup of this guest")


def test_a_weekly_guest_is_not_late_between_its_runs(make, upstream, clock):
    out_of_nightly(upstream, 210)
    start = T0 + 6 * H - 7 * DAY  # Sunday 2026-09-27 02:00
    weekly_ran(upstream, start)
    newest(upstream, 210, start + 120)
    at(clock, start + 3 * DAY)
    upstream.cluster.backup_tasks[:] = [t for t in upstream.cluster.backup_tasks if t["starttime"] <= clock.wall()]
    d = judged(make())
    assert last(d, WEEKLY)["state"] == "ok" and said(d, 210) == (False, None, None)


# ---- a run that was due and did not start ----

def test_a_run_that_was_due_and_did_not_start(make, upstream, clock):
    due = T0 + DAY
    at(clock, due + bv.LATE_S)
    assert said(judged(make())) == (False, None, None)
    clock.t += 1
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "unknown"
    assert said(d) == (True, due, "No run of this job was found since 2026-10-05 20:00 UTC") and guest(d, G)["late_job"] == NIGHTLY


def test_a_run_that_did_not_start_while_its_schedule_was_known(make, upstream, clock):
    """Here the job was seen with this schedule before the run was due, so it is known that it did not run."""
    due = T0 + DAY
    at(clock, due)
    c = make()
    assert said(judged(c)) == (False, None, None)
    clock.t += bv.LATE_S + 1
    assert said(judged(c)) == (True, due, "It was due at 2026-10-05 20:00 UTC and did not run")
    asked = {dict(r.url.params)["starttime"] for r in upstream.calls if r.url.path.endswith("/schedule-analyze")}
    assert str(T0 - cv.CLOCK_SLACK_S) not in asked  # whether the run was one of this schedule matters only when the due time was not seen
    at(clock, due + 1)  # seen a second too late
    c = make()
    judged(c)
    clock.t += bv.LATE_S + 1
    assert said(judged(c)) == (True, due, "No run of this job was found since 2026-10-05 20:00 UTC")


@pytest.mark.parametrize("ago, late", [(cv.CLOCK_SLACK_S, False), (cv.CLOCK_SLACK_S + 1, True)])
def test_a_backup_made_by_hand_stands_for_the_run_that_was_due(make, upstream, clock, ago, late):
    due = T0 + DAY
    newest(upstream, G, due - ago)
    at(clock, due + 2 * H)
    assert said(judged(make()))[:2] == (late, due if late else None)


def test_a_backup_made_by_hand_does_not_stand_for_all_later_runs(make, upstream, clock):
    """The scheduler has been down for days: the next run that was due after that backup is missing as well."""
    newest(upstream, G, T0 + DAY + H)
    due = T0 + 2 * DAY
    at(clock, due + bv.LATE_S)
    assert said(judged(make()))[0] is False
    clock.t += 1
    assert said(judged(make())) == (True, due, "No run of this job was found since 2026-10-06 20:00 UTC")
    clock.t += 5 * DAY
    d = judged(make())
    assert said(d)[1] == due and said(d, 214)[1] == T0 + DAY


def test_each_backup_made_by_hand_is_judged_by_its_own_time(make, upstream, clock):
    newest(upstream, G, T0 + DAY + H)
    newest(upstream, 214, T0 + 2 * DAY + 60)
    at(clock, T0 + 2 * DAY + 2 * H)
    d = judged(make())
    assert said(d)[:2] == (True, T0 + 2 * DAY) and said(d, 214) == (False, None, None)


@pytest.mark.parametrize("ago, late", [(cv.CLOCK_SLACK_S, False), (cv.CLOCK_SLACK_S + 1, True)])
def test_the_clocks_slack_holds_for_the_later_runs_too(make, upstream, clock, ago, late):
    newest(upstream, G, T0 + 2 * DAY - ago)
    at(clock, T0 + 2 * DAY + 2 * H)
    assert said(judged(make()))[0] is late


def test_when_the_later_runs_cannot_be_asked_for_the_fallback_holds(make, upstream, clock):
    newest(upstream, G, T0 + DAY + H)
    upstream.override = lambda p, q: (403, {"data": None}) if p.endswith("/schedule-analyze") and q["starttime"] != str(T0) else None
    at(clock, T0 + DAY + H + 36 * H)
    assert said(judged(make())) == (False, None, None)
    clock.t += 1
    d = judged(make())
    assert said(d) == (True, None, None) and said(d, 214)[1] == T0 + DAY


def test_the_answers_about_later_runs_are_kept(make, upstream, clock):
    newest(upstream, G, T0 + DAY + H)
    at(clock, T0 + DAY + 2 * H)
    c = make()
    judged(c)
    asked = [r for r in upstream.calls if r.url.path.endswith("/schedule-analyze")]
    clock.t += 31
    judged(c)
    assert len([r for r in upstream.calls if r.url.path.endswith("/schedule-analyze")]) == len(asked) <= 4


def test_a_failed_job_whose_schedule_cannot_be_read_does_not_keep_its_guests_fresh(make, upstream, clock):
    """Whether a later run is missing is not known: the backup since the failed run counts for 36 hours only."""
    part(upstream.cluster, "node4")["status"] = "job errors"
    newest(upstream, G, T0 + 60)
    upstream.override = lambda p, q: (403, {"data": None}) if p.endswith("/schedule-analyze") else None
    at(clock, T0 + 60 + 36 * H)
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "failed" and said(d) == (False, None, None)
    clock.t += 1
    assert said(judged(make())) == (True, None, None)


def test_after_a_failure_a_later_doubtful_run_is_not_said_to_have_been_missed(make, upstream, clock):
    part(upstream.cluster, "node4")["status"] = "job errors"
    upstream.cluster.backup_tasks += [t | {"id": "", "log": ["INFO: something else"]} for t in backups_by("root@pam", "node2", T0 + DAY, 1)]
    newest(upstream, G, T0 + 60)
    at(clock, T0 + DAY + 2 * H)
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "failed" and set(last(d, NIGHTLY)) == {"state", "started", "ended", "upid", "why"}
    assert said(d) == (False, None, None)
    clock.t += 12 * H
    assert said(judged(make())) == (True, None, None)


# ---- while a run goes on ----

def nightly_ran(upstream, start: int, *, end: bool = True, status: str = "OK") -> list[dict]:
    """Another run of the nightly job, on every node, as the one of T0."""
    out = []
    for t in [t for t in upstream.cluster.backup_tasks if t["starttime"] == T0 and t["id"] == "" and "--exclude" in " ".join(t["log"])]:
        new = copy.deepcopy(t) | {"starttime": start, "endtime": start + t["endtime"] - T0, "status": status,
                                  "upid": t["upid"].replace(f"{T0:08X}", f"{start:08X}")}
        assert new["upid"] != t["upid"]
        out.append(new)
    assert len(out) == 5
    upstream.cluster.backup_tasks += out
    if not end:
        still(*out)
    return out


def still(*tasks: dict) -> None:
    for t in tasks:
        t.pop("endtime", None), t.pop("status", None)


@pytest.mark.parametrize("before, late", [(cv.CLOCK_SLACK_S, False), (cv.CLOCK_SLACK_S + 1, True)])
def test_a_running_job_is_judged_by_its_run_before(make, upstream, clock, before, late):
    nightly_ran(upstream, T0 + DAY, end=False)
    newest(upstream, G, T0 - before)
    at(clock, T0 + DAY + H)
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "running"
    assert said(d) == ((True, T0, "The run that started 2026-10-04 20:00 UTC ended without a backup of this guest") if late else (False, None, None))
    assert guest(d, G)["late_job"] == (NIGHTLY if late else None)


def test_a_weekly_guest_is_not_late_while_its_job_runs(make, upstream, clock):
    out_of_nightly(upstream, 210)
    start = T0 + 6 * H - 7 * DAY
    weekly_ran(upstream, start)
    weekly_ran(upstream, T0 + 6 * H)
    still(upstream.cluster.backup_tasks[-1])
    the_job(upstream, WEEKLY)["schedule"] = "mon 02:00"
    newest(upstream, 210, start + 120)
    at(clock, T0 + 7 * H)
    d = judged(make())
    assert last(d, WEEKLY)["state"] == "running" and said(d, 210) == (False, None, None)
    newest(upstream, 210, start - 7 * DAY)
    assert said(judged(make()), 210)[1] == start


def test_a_running_job_whose_run_before_failed(make, upstream, clock):
    nightly_ran(upstream, T0 + DAY, end=False)
    part(upstream.cluster, "node2")["status"] = "job errors"
    newest(upstream, G, T0 - DAY)
    at(clock, T0 + DAY + H)
    assert said(judged(make())) == (True, T0, "The run that started 2026-10-04 20:00 UTC failed without a backup of this guest")


def test_a_failed_part_and_a_running_one_are_judged_by_the_run_before(make, upstream, clock):
    run = nightly_ran(upstream, T0 + DAY)
    still(run[0])
    run[1]["status"] = "job errors"
    newest(upstream, G, T0 + 60)
    newest(upstream, 214, T0 - DAY)
    at(clock, T0 + DAY + H)
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "failed" and last(d, NIGHTLY)["ended"] is None
    assert said(d) == (False, None, None) and said(d, 214)[1] == T0


def test_a_run_before_that_has_not_ended_says_nothing(make, upstream, clock):
    nightly_ran(upstream, T0 + DAY, end=False)
    still(part(upstream.cluster, "node5"))
    newest(upstream, G, T0 - 10 * H)
    at(clock, T0 + DAY + 2 * H)  # 36 hours
    assert said(judged(make())) == (False, None, None)
    clock.t += 1
    assert said(judged(make())) == (True, None, None)


def test_a_doubtful_run_between_the_two_leaves_the_fallback(make, upstream, clock):
    """The run before is satisfied; a later one, whose job is not known, may have passed the guest by."""
    nightly_ran(upstream, T0 + DAY, end=False)
    newest(upstream, G, T0 + 60)
    at(clock, T0 + DAY + 13 * H)
    assert said(judged(make())) == (False, None, None)
    upstream.cluster.backup_tasks += [t | {"id": "", "log": ["INFO: something else"]} for t in backups_by("root@pam", "node2", T0 + 5 * H, 1)]
    assert said(judged(make())) == (True, None, None)


def test_a_stray_run_between_the_two_leaves_the_fallback(make, upstream, clock):
    nightly_ran(upstream, T0 + DAY, end=False)
    newest(upstream, G, T0 + 60)
    at(clock, T0 + DAY + 13 * H)
    log = ["INFO: starting new backup job: vzdump 218 --quiet 1 --mode stop --storage backup-x"]
    upstream.cluster.backup_tasks += [t | {"log": log} for t in backups_by("root@pam", "node2", T0 + 5 * H, 1)]
    assert said(judged(make())) == (True, None, None)


def test_a_run_that_hangs_past_the_next_one_leaves_the_fallback(make, upstream, clock):
    """The run before is satisfied for ever; without the fallback the guest would stay fresh for as long as the job hangs."""
    nightly_ran(upstream, T0 + DAY, end=False)
    newest(upstream, G, T0 + 60)
    at(clock, T0 + 2 * DAY + bv.LATE_S)
    assert said(judged(make())) == (False, None, None)  # two days old, and the job's own rule still holds
    clock.t += 1
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "running" and said(d) == (True, None, None)


@pytest.mark.parametrize("which", [{str(T0), str(T0 + DAY)}, {str(T0 + DAY)}])
def test_a_running_job_whose_schedule_cannot_be_read_leaves_the_fallback(make, upstream, clock, which):
    nightly_ran(upstream, T0 + DAY, end=False)
    newest(upstream, G, T0 + 60)
    at(clock, T0 + DAY + 13 * H)
    assert said(judged(make())) == (False, None, None)
    upstream.override = lambda p, q: (403, {"data": None}) if p.endswith("/schedule-analyze") and q["starttime"] in which else None
    assert said(judged(make())) == (True, None, None)


def test_a_run_before_that_began_at_an_odd_time(make, upstream, clock):
    """It shows a change of the schedule, but the run that goes on now followed it as planned: nothing can be missing between them."""
    nightly_ran(upstream, T0 + DAY, end=False)
    for t in upstream.cluster.backup_tasks:
        if t["starttime"] == T0:
            t.update(starttime=T0 + H, endtime=t["endtime"] + H)
    newest(upstream, G, T0 + H + 60)
    at(clock, T0 + DAY + 14 * H)
    assert said(judged(make())) == (False, None, None)


def test_a_change_while_a_run_goes_on(make, upstream, clock):
    nightly_ran(upstream, T0 + DAY, end=False)
    newest(upstream, G, T0 + 60)
    at(clock, T0 + DAY + 13 * H)
    c = make()
    assert said(judged(c)) == (False, None, None)
    the_job(upstream, NIGHTLY)["schedule"] = "02:00"
    clock.t += 31
    assert said(judged(c)) == (False, None, None)


def hanging(upstream, clock, when: int) -> None:
    """The run of the 5th goes on and on; the guest's backup is from the run before it."""
    nightly_ran(upstream, T0 + DAY, end=False)
    newest(upstream, G, T0 + 60)
    at(clock, when)


def test_a_change_just_after_the_next_run_was_due_does_not_save_a_hanging_one(make, upstream, clock, later):
    """The time was passed before the change, so 15 minutes after it the run hangs, whatever the schedule says now."""
    due = T0 + 2 * DAY
    hanging(upstream, clock, due + 1)
    c = make()
    judged(c)
    the_job(upstream, NIGHTLY)["schedule"] = "19:00"
    later(c, due + bv.LATE_S - 31)
    assert said(judged(c)) == (False, None, None)
    clock.t += 31
    assert said(judged(c)) == (False, None, None)
    clock.t += 31
    assert said(judged(c)) == (True, None, None)


def test_a_hanging_run_that_began_at_no_time_of_the_schedule_is_doubted_after_a_restart(make, upstream, clock):
    """Nobody saw the change. A run started by hand looks the same, so only after 36 hours."""
    the_job(upstream, NIGHTLY)["schedule"] = "sun 02:00"
    hanging(upstream, clock, T0 + DAY + 36 * H)
    assert said(judged(make())) == (False, None, None)
    clock.t += 1
    assert said(judged(make())) == (True, None, None)


def test_a_long_run_that_began_when_the_schedule_says_is_not_doubted_after_a_restart(make, upstream, clock):
    the_job(upstream, NIGHTLY)["schedule"] = "mon 20:00"
    hanging(upstream, clock, T0 + 4 * DAY)
    assert said(judged(make())) == (False, None, None)
    asked = str(T0 + DAY - bv.CLOCK_SLACK_S)
    upstream.override = lambda p, q: (403, {"data": None}) if p.endswith("/schedule-analyze") and q["starttime"] == asked else None
    assert said(judged(make())) == (True, None, None)  # when it should have begun is not known


@pytest.mark.parametrize("first,change,late", [(T0 + 12 * H, None, False), (T0 + DAY + 13 * H, "sat 02:00", True)])
def test_what_was_seen_of_the_schedule_is_not_doubted(make, upstream, clock, later, first, change, late):
    """The job was seen before the run began: then what was seen decides. If it was first seen after that, a change seen since does not
    say what the schedule was when the run began."""
    the_job(upstream, NIGHTLY)["schedule"] = "sun 02:00"
    hanging(upstream, clock, first)
    c = make()
    judged(c)
    if change:
        the_job(upstream, NIGHTLY)["schedule"] = change
    later(c, T0 + 4 * DAY)
    assert said(judged(c)) == (late, None, None)


def test_a_change_before_the_next_run_was_due_moves_the_time_after_which_it_hangs(make, upstream, clock, later):
    """Seen in the very second it was due: Proxmox had not planned it any more."""
    due = T0 + 2 * DAY
    hanging(upstream, clock, due - 31)
    c = make()
    judged(c)
    the_job(upstream, NIGHTLY)["schedule"] = "21:00"
    clock.t += 31
    judged(c)
    later(c, due + H + bv.LATE_S)
    assert said(judged(c)) == (False, None, None)
    clock.t += 31
    assert said(judged(c)) == (True, None, None)


def test_a_change_before_a_run_began_does_not_make_it_hang(make, upstream, clock, later):
    """19:00 became 20:00 two hours before the run: its own time is not a later one."""
    the_job(upstream, NIGHTLY)["schedule"] = "19:00"
    newest(upstream, G, T0 + 60)
    at(clock, T0 + 12 * H)
    c = make()
    judged(c)
    later(c, T0 + DAY - 2 * H)
    the_job(upstream, NIGHTLY)["schedule"] = "20:00"
    judged(c)
    nightly_ran(upstream, T0 + DAY, end=False)
    later(c, T0 + DAY + 13 * H)
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "running" and said(d) == (False, None, None)


def test_each_schedule_of_a_hanging_job_counts_for_the_time_it_held(make, upstream, clock, later):
    hanging(upstream, clock, T0 + DAY + 13 * H)
    c = make()
    judged(c)
    the_job(upstream, NIGHTLY)["schedule"] = "23:00"  # it held at 23:00 of the 6th, not at 23:00 of the 5th
    clock.t += 31
    judged(c)
    later(c, T0 + 2 * DAY + H)
    assert said(judged(c)) == (False, None, None)
    later(c, T0 + 2 * DAY + 3 * H + bv.LATE_S)
    the_job(upstream, NIGHTLY)["schedule"] = "sun 02:00"
    assert said(judged(c)) == (False, None, None)
    clock.t += 31
    assert said(judged(c)) == (True, None, None)
    the_job(upstream, NIGHTLY)["schedule"] = "sun 03:00"
    clock.t += 31
    assert said(judged(c)) == (True, None, None)


def test_a_hanging_job_whose_old_schedule_cannot_be_read_leaves_the_fallback(make, upstream, clock):
    hanging(upstream, clock, T0 + DAY + 13 * H)
    upstream.override = lambda p, q: (403, {"data": None}) if p.endswith("/schedule-analyze") and q["schedule"] == "21:00" else None
    c = make()
    assert said(judged(c)) == (False, None, None)
    for schedule in ("21:00", "sun 02:00"):
        the_job(upstream, NIGHTLY)["schedule"] = schedule
        clock.t += 31
        assert said(judged(c)) == (True, None, None)


def task(start: int, end: int | None = None, node: str = "node1", jobs=("a",), **more) -> dict:
    return {"node": node, "starttime": start, "endtime": end, "status": "OK", "jobs": list(jobs), "doubt": None, "near": [], **more}


def test_when_the_run_that_goes_on_began():
    waits = {"jobs": ["a", "b"], "doubt": "waits"}
    assert bv.goes_on("a", [task(5000, 5100)]) is None and bv.goes_on("a", []) is None
    assert bv.goes_on("a", [task(5000, 5100), task(5290, 5300), task(5580, **waits)]) == 5000  # one run, all within WINDOW of its newest part
    assert bv.goes_on("a", [task(5000, 5100), task(5300, **waits)]) == 5000
    assert bv.goes_on("a", [task(5000, 5100), task(5301, **waits)]) == 5301
    assert bv.goes_on("a", [task(5000, 5100), task(4700, **waits)]) == 4700 and bv.goes_on("a", [task(5000, 5100), task(4699, **waits)]) is None
    assert bv.goes_on("a", [task(5000, 5100), task(5200, jobs=["b"])]) is None


def test_which_doubtful_tasks_can_be_a_part_of_a_run():
    """Those within WINDOW of its parts; a later one is another run."""
    def gap(when: int) -> str | None:
        parts = {"node1": task(5000, 5100), "node2": task(5100, 5200, "node2")}
        return bv.gap_in({"id": "a", "vmid": "1"}, 5000, parts, [], [task(when, when + 9, "node3", doubt="who?")], [], [], {}, 0, None, None)
    assert [gap(t) for t in (4699, 4700, 5400, 5401)] == [None, "who?", "who?", None]


def test_the_run_before():
    runs = [task(1000, 1100), task(5000, 5900), task(5100, 5200, "node2", status="job errors"), task(9000)]
    assert bv.run_before("a", runs, 9000) == {"started": 5000, "ended": 5900, "state": "failed", "doubt": False}
    assert bv.run_before("a", runs, 5000) == {"started": 1000, "ended": 1100, "state": "ok", "doubt": False}
    assert bv.run_before("a", runs, 1300) is None and bv.run_before("a", runs, 1301)["started"] == 1000


def test_a_job_that_starts_again_after_missed_runs_makes_nobody_fresh(make, upstream, clock, later):
    """The scheduler was down for days. What was late before the new run begins stays late until it ends."""
    c = make()
    judged(c)
    later(c, T0 + 3 * DAY - H)
    assert said(judged(c)) == (True, T0 + DAY, "It was due at 2026-10-05 20:00 UTC and did not run")
    newest(upstream, 214, T0 + 2 * DAY + H)  # by hand, after the last run that was due
    run = nightly_ran(upstream, T0 + 3 * DAY, end=False)
    later(c, T0 + 3 * DAY + H)
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "running" and said(d) == (True, T0 + DAY, "It was due at 2026-10-05 20:00 UTC and did not run")
    assert said(d, 214) == (False, None, None)
    assert said(judged(make())) == (True, T0 + DAY, "No run of this job was found between 2026-10-05 20:00 UTC and 2026-10-07 20:00 UTC")
    newest(upstream, G, T0 + 3 * DAY + 60)
    for t in run:
        t.update(endtime=T0 + 3 * DAY + 600, status="OK")
    assert said(judged(make())) == (False, None, None)


def test_a_job_that_waits_on_every_node_is_judged_by_its_last_known_run(make, upstream, clock):
    """Two jobs at one hour: every part of this one waits for the lock and names no settings yet."""
    for t in nightly_ran(upstream, T0 + DAY, end=False):
        t["log"] = ["INFO: trying to get global lock - waiting..."]
    newest(upstream, G, T0 + 60)
    newest(upstream, 214, T0 - H)
    at(clock, T0 + DAY + 14 * H)  # 38 hours
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "unknown" and "waits" in last(d, NIGHTLY)["why"]
    assert said(d) == (False, None, None) and said(d, 214)[:2] == (True, T0)


def test_an_old_task_that_never_ended_does_not_stop_the_judgement_of_a_newer_run(make, upstream, clock):
    nightly_ran(upstream, T0 + DAY)
    still(part(upstream.cluster, "node5"))
    newest(upstream, G, T0 + 60)
    at(clock, T0 + DAY + H)
    assert said(judged(make()))[:2] == (True, T0 + DAY)


def test_the_run_before_is_looked_for_behind_many_logs(make, upstream, clock):
    upstream.cluster.backup_jobs = [j for j in upstream.cluster.backup_jobs if j["id"] == NIGHTLY]
    log = ["INFO: starting new backup job: vzdump 218 --storage backup-a"]
    upstream.cluster.backup_tasks += backups_by("root@pam", "node2", T0 + H, 2 * bv.BATCH, log)
    nightly_ran(upstream, T0 + DAY, end=False)
    newest(upstream, G, T0 - DAY)
    at(clock, T0 + DAY + H)
    assert said(judged(make()))[:2] == (True, T0)


def test_the_run_before_is_judged_by_a_listing_that_holds_it(make, upstream, clock):
    """The run of T0 ended and the next one began between two answers."""
    upstream.cluster.backup_jobs = [j for j in upstream.cluster.backup_jobs if j["id"] == NIGHTLY]
    content = upstream.cluster.content["backup-a"]
    fresh = [r for r in content if r["vmid"] == G and r["ctime"] > T0]
    content[:] = [r for r in content if r not in fresh]
    tasks, done = upstream.cluster.backup_tasks, copy.deepcopy(upstream.cluster.backup_tasks)
    still(*tasks)
    at(clock, T0 + DAY - 10)
    c = make()
    judged(c)
    content += fresh
    tasks[:] = done
    nightly_ran(upstream, T0 + DAY, end=False)
    clock.t += 31
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "running" and said(d) == (False, None, None)


# ---- a schedule that was changed ----

def test_a_change_that_was_seen_is_no_missed_run(make, upstream, clock, later):
    """20:00 becomes 02:00 at 08:00. The next run that was due and did not start is one all the same."""
    at(clock, T0 + 12 * H)
    c = make()
    judged(c)
    the_job(upstream, NIGHTLY)["schedule"] = "02:00"
    clock.t += 31
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "ok" and said(d) == (False, None, None)
    later(c, T0 + DAY + 6 * H + bv.LATE_S)
    assert said(judged(c)) == (False, None, None)
    clock.t += 31
    assert said(judged(c)) == (True, T0 + DAY + 6 * H, "It was due at 2026-10-06 02:00 UTC and did not run")


def test_after_the_next_run_an_earlier_change_does_not_matter(make, upstream, clock, later):
    at(clock, T0 - 12 * H)
    done = copy.deepcopy(upstream.cluster.backup_tasks)
    upstream.cluster.backup_tasks.clear()
    the_job(upstream, NIGHTLY)["schedule"] = "02:00"
    c = make()
    judged(c)
    the_job(upstream, NIGHTLY)["schedule"] = "20:00"
    clock.t += 31
    judged(c)
    upstream.cluster.backup_tasks += done
    later(c, T0 + 12 * H)
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "ok" and said(d) == (False, None, None)


def test_a_change_during_a_run_that_outlasts_the_next_one(make, upstream, clock, later):
    """No run can have been missed while the job ran."""
    t = part(upstream.cluster, "node5")
    still(t)
    newest(upstream, G, T0 + 60)
    at(clock, T0 + DAY + 3 * H)
    c = make()
    judged(c)
    the_job(upstream, NIGHTLY)["schedule"] = "18:00"
    clock.t += 31
    judged(c)
    t.update(endtime=T0 + DAY + 6 * H, status="OK")
    later(c, T0 + DAY + 13 * H)
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "ok" and said(d) == (False, None, None)


def test_a_change_hides_no_run_that_the_old_schedule_missed(make, upstream, clock):
    at(clock, T0 + DAY + 13 * H)
    c = make()
    assert said(judged(c))[0] is True
    the_job(upstream, NIGHTLY)["schedule"] = "sun 02:00"
    clock.t += 31
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "unknown" and last(d, NIGHTLY)["why"] == bv.CHANGED
    assert said(d) == (True, None, None)


def test_a_weekly_jobs_change_makes_nobody_late(make, upstream, clock):
    out_of_nightly(upstream, 210)
    start = T0 - 18 * H  # Sunday 2026-10-04 02:00
    weekly_ran(upstream, start)
    the_job(upstream, WEEKLY)["schedule"] = "sun 02:00"
    newest(upstream, 210, start + 120)
    at(clock, start + 4 * DAY)
    c = make()
    judged(c)
    for schedule in ("sun 03:00", "sun 04:00"):
        the_job(upstream, WEEKLY)["schedule"] = schedule
        clock.t += 31
        d = judged(c)
        assert last(d, WEEKLY)["state"] == "ok" and said(d, 210) == (False, None, None)


@pytest.mark.parametrize("pause, late", [(2 * H, False), (30 * H, True)])
def test_a_job_that_is_enabled_again(make, upstream, clock, later, pause, late):
    """No run is said to be missed. When one would have been due in the pause, the fallback goes on until the next run."""
    at(clock, T0 + 12 * H)
    c = make()
    judged(c)
    the_job(upstream, NIGHTLY)["enabled"] = 0
    clock.t += 31
    judged(c)
    the_job(upstream, NIGHTLY)["enabled"] = 1
    later(c, clock.wall() + pause)
    assert said(judged(c)) == (late, None, None)
    clock.t += 31
    assert said(judged(c)) == (late, None, None)


def test_after_a_start_a_run_at_no_time_of_the_schedule_shows_a_change(make, upstream, clock, later):
    """What was missed before is then not known: the fallback, until a run is due that the console knows of."""
    the_job(upstream, NIGHTLY)["schedule"] = "02:00"
    newest(upstream, G, T0 + 60)
    at(clock, T0 + 60 + 36 * H)
    c = make()
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "unknown" and last(d, NIGHTLY)["why"] == bv.CHANGED and said(d) == (False, None, None)
    clock.t += 31
    assert said(judged(c)) == (True, None, None)
    later(c, T0 + 2 * DAY + 6 * H + bv.LATE_S + 1)
    assert said(judged(c)) == (True, T0 + 2 * DAY + 6 * H, "It was due at 2026-10-07 02:00 UTC and did not run")


@pytest.mark.parametrize("after, known", [(cv.CLOCK_SLACK_S - 1, True), (cv.CLOCK_SLACK_S, False)])
def test_a_run_that_began_a_little_after_its_time_is_of_this_schedule(make, upstream, clock, after, known):
    for t in upstream.cluster.backup_tasks:
        t["starttime"] += after
        t["endtime"] += after
    at(clock, T0 + DAY + 2 * H)
    assert said(judged(make()))[1] == (T0 + DAY if known else None)


def test_a_job_that_was_removed_is_forgotten(make):
    seen = {}
    a, b = {"id": "a", "schedule": "1:00"}, {"id": "b", "schedule": "2:00"}
    bv.look(seen, [a, b], 10)
    bv.look(seen, [a], 20)
    bv.look(seen, [a, b], 30)
    assert (seen["a"].first, seen["b"].first, seen["a"].changes) == (10, 30, [])
    for n in range(50):
        bv.look(seen, [a | {"schedule": f"{n}:30"}], 40 + n)
    assert len(seen["a"].changes) == bv.MAX_CHANGES and seen["a"].changes[-1] == (89, "48:30")


# ---- a run of which not every part is known ----

def offline(upstream, node: str) -> None:
    next(r for r in upstream.cluster.resources if r["type"] == "node" and r["node"] == node)["status"] = "offline"


def silent(upstream, node: str) -> None:
    """Its tasks cannot be read; its storages can."""
    fail(upstream, f"/nodes/{node}/tasks")


def cut(upstream) -> None:
    """node5's list of backup tasks is full of newer ones: its part of the run has dropped out."""
    upstream.cluster.backup_tasks.remove(part(upstream.cluster, "node5"))
    upstream.cluster.backup_tasks += backups_by("someone@pve", "node5", T0 + H, bv.HISTORY)


@pytest.mark.parametrize("how", ["silent", "cut", "end not recorded"])
def test_a_run_not_known_in_full_is_judged_and_adds_the_fallback(make, upstream, clock, how):
    if how == "silent":
        silent(upstream, "node5")
    elif how == "cut":
        cut(upstream)
    else:
        part(upstream.cluster, "node5")["status"] = "unexpected status"
    newest(upstream, G, T0 - cv.CLOCK_SLACK_S - 1)
    newest(upstream, 214, T0 - cv.CLOCK_SLACK_S)
    at(clock, T0 + 3 * H)
    d = judged(make())
    run = last(d, NIGHTLY)
    assert run["state"] == "unknown" and run["started"] == T0 and set(run) == {"state", "started", "ended", "upid", "why"}
    assert said(d) == (True, T0, "No backup of this guest was found since 2026-10-04 20:00 UTC, when a run started; not every part of that run is known")
    assert guest(d, G)["late_job"] == NIGHTLY and said(d, 214) == (False, None, None)
    # a run on a weekly schedule leaves the time for the fallback
    the_job(upstream, NIGHTLY)["schedule"] = "sun 20:00"
    newest(upstream, G, T0 + 60)
    at(clock, T0 + 60 + 36 * H)
    assert said(judged(make())) == (False, None, None)
    clock.t += 1
    assert said(judged(make())) == (True, None, None)


@pytest.mark.parametrize("how", ["offline", "cut"])
@pytest.mark.parametrize("backup, answer", [(T0 + 60, (True, None)), (T0 - DAY, (True, T0)), (T0 + 2 * H, (False, None))])
def test_the_answer_is_the_same_before_and_while_the_next_run_goes_on(make, upstream, clock, how, backup, answer):
    next_run = [t for t in nightly_ran(upstream, T0 + 36 * H) if t["node"] != "node5"]
    still(*next_run)
    upstream.cluster.backup_tasks[:] = [t for t in upstream.cluster.backup_tasks if t["starttime"] < T0 + 36 * H]
    offline(upstream, "node5") if how == "offline" else cut(upstream)
    the_job(upstream, NIGHTLY)["schedule"] = "sun 20:00"
    newest(upstream, G, backup)
    at(clock, T0 + 60 + 36 * H + 1)
    assert said(judged(make()))[:2] == answer
    upstream.cluster.backup_tasks += next_run
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "running" and said(d)[:2] == answer


def test_the_history_before_the_run_before_is_asked_for_too(make, upstream, clock, monkeypatch):
    """node5 had no guest of the job and has no older task: a failed part of the run before could have been there."""
    j = the_job(upstream, NIGHTLY)
    j.pop("all"), j.pop("exclude")
    j.update(vmid=f"{G},214", schedule="sun 20:00")
    nodes = {g["node"] for g in upstream.cluster.resources if g.get("vmid") in (G, 214)}
    empty = next(n for n in pvemock.NODES if n not in nodes)
    for t in upstream.cluster.backup_tasks:
        t["log"] = [x.replace("vzdump ", f"vzdump {G} 214 ", 1).replace("--exclude 245,290,291 ", "").replace("--all 1 ", "") for x in t["log"]]
    upstream.cluster.backup_tasks[:] = [t for t in upstream.cluster.backup_tasks if t["starttime"] == T0 and t["id"] == "" and t["node"] in nodes]
    again = [copy.deepcopy(t) | {"starttime": T0 + 36 * H, "upid": t["upid"].replace(f"{T0:08X}", f"{T0 + 36 * H:08X}")}
             for t in upstream.cluster.backup_tasks]
    still(*again)
    upstream.cluster.backup_tasks += again
    newest(upstream, G, T0 + 60)
    at(clock, T0 + 37 * H)
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "running" and said(d) == (False, None, None)
    only_an_earlier_task(monkeypatch, *(n for n in pvemock.NODES if n != empty))
    assert said(judged(make())) == (True, None, None)


def test_a_failed_run_with_a_silent_node_adds_the_fallback(make, upstream, clock):
    """As for a run that did not fail: a failure must not make its other guests look better."""
    out_of_nightly(upstream, 210)
    start = T0 - 18 * H  # Sunday 02:00
    weekly_ran(upstream, start, status="job errors")
    the_job(upstream, WEEKLY)["schedule"] = "sun 02:00"
    newest(upstream, 210, start + 120)
    at(clock, start + 3 * DAY)
    d = judged(make())
    assert last(d, WEEKLY)["state"] == "failed" and said(d, 210) == (False, None, None)
    silent(upstream, "node1")
    d = judged(make())
    assert last(d, WEEKLY)["state"] == "failed" and said(d, 210) == (True, None, None)
    newest(upstream, 210, start - DAY)
    assert said(judged(make()), 210) == (True, start, "The run that started 2026-10-04 02:00 UTC failed without a backup of this guest")
    the_job(upstream, WEEKLY)["node"] = "node5"  # then no other node matters
    for t in upstream.cluster.backup_tasks:
        t["log"] = [x.replace("vzdump 210 ", "vzdump 210 --node node5 ") for x in t["log"]]
    newest(upstream, 210, start + 120)
    assert said(judged(make()), 210) == (False, None, None)


def test_a_later_run_that_may_be_the_jobs_does_not_hide_what_the_known_one_left_out(make, upstream, clock):
    """The same before and while the next run goes on."""
    upstream.cluster.backup_tasks += [t | {"id": "", "log": ["INFO: something else"]} for t in backups_by("root@pam", "node2", T0 + 5 * H, 1)]
    newest(upstream, G, T0 - H)
    newest(upstream, 214, T0 + 60)
    at(clock, T0 + 6 * H)
    ended = (True, T0, "The run that started 2026-10-04 20:00 UTC ended without a backup of this guest")
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "unknown" and last(d, NIGHTLY)["started"] is None
    assert said(d) == ended and said(d, 214) == (False, None, None)
    nightly_ran(upstream, T0 + DAY, end=False)
    at(clock, T0 + DAY + H)
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "running" and said(d) == ended


def test_a_missing_run_is_not_said_to_have_not_run_while_a_node_is_silent(make, upstream, clock, later):
    silent(upstream, "node5")
    at(clock, T0 + 2 * H)
    c = make()
    judged(c)
    later(c, T0 + DAY + bv.LATE_S)
    assert said(judged(c)) == (False, None, None)
    clock.t += 31
    assert said(judged(c)) == (True, T0 + DAY, "No run of this job was found since 2026-10-05 20:00 UTC")
    upstream.override = None
    clock.t += 31
    assert said(judged(c)) == (True, T0 + DAY, "It was due at 2026-10-05 20:00 UTC and did not run")


def test_a_run_missed_before_the_present_one_is_not_said_to_have_not_run_while_a_node_is_silent(make, upstream, clock, later):
    at(clock, T0 + 2 * H)
    c = make()
    judged(c)
    nightly_ran(upstream, T0 + 2 * DAY, end=False)
    later(c, T0 + 2 * DAY + H)
    assert said(judged(c)) == (True, T0 + DAY, "It was due at 2026-10-05 20:00 UTC and did not run")
    silent(upstream, "node5")
    clock.t += 31
    assert said(judged(c)) == (True, T0 + DAY, "No run of this job was found between 2026-10-05 20:00 UTC and 2026-10-06 20:00 UTC")


# ---- a storage that could not be read ----

def test_a_missing_run_is_still_named_when_a_storage_could_not_be_read(make, upstream, clock):
    fail(upstream, "/nodes/node3/storage/local/content")
    at(clock, T0 + DAY + 2 * H)
    late, due, why = said(judged(make()))
    assert late and due == T0 + DAY and why.startswith("No run of this job was found since 2026-10-05 20:00 UTC; ") and "not every backup storage" in why


# ---- several jobs ----

def test_of_two_jobs_the_one_without_a_backup_is_named(make, upstream, clock):
    weekly_ran(upstream, T0 + 6 * H)  # Monday 02:00 after the nightly run, which did back it up
    the_job(upstream, WEEKLY)["schedule"] = "mon 02:00"
    newest(upstream, 210, T0 + 120)
    d = judged(make())
    assert last(d, WEEKLY)["state"] == "ok"
    assert said(d, 210) == (True, T0 + 6 * H, "The run that started 2026-10-05 02:00 UTC ended without a backup of this guest")
    assert guest(d, 210)["late_job"] == WEEKLY


def test_of_two_jobs_that_both_missed_it_the_earlier_is_named(make, upstream):
    weekly_ran(upstream, T0 + 6 * H)
    the_job(upstream, WEEKLY)["schedule"] = "mon 02:00"
    newest(upstream, 210, T0 - DAY)
    d = judged(make())
    assert said(d, 210)[1] == T0 and guest(d, 210)["late_job"] == NIGHTLY
    # and not merely the first job in Proxmox's list
    upstream.cluster.backup_jobs.reverse()
    assert said(judged(make()), 210)[1] == T0


def test_a_running_job_does_not_hide_another_ones_miss(make, upstream):
    weekly_ran(upstream, T0 + 6 * H)
    t = upstream.cluster.backup_tasks[-1]
    del t["endtime"], t["status"]
    newest(upstream, 210, T0 - DAY)
    d = judged(make())
    assert last(d, WEEKLY)["state"] == "running" and said(d, 210)[1] == T0


# ---- the fallback ----

@pytest.mark.parametrize("age, late", [(30 * H, False), (36 * H, False), (36 * H + 1, True), (40 * H, True)])
@pytest.mark.parametrize("how", ["no job", "disabled job", "jobs unreadable", "unknown run"])
def test_the_fallback(make, upstream, clock, how, age, late):
    if how in ("no job", "disabled job"):
        out_of_nightly(upstream, G)
    if how == "disabled job":
        the_job(upstream, UPGRADE)["vmid"] = str(G)
    if how == "jobs unreadable":
        fail(upstream, "/cluster/backup")
    if how == "unknown run":
        the_job(upstream, NIGHTLY)["storage"] = "backup-x"  # changed since its run
    newest(upstream, G, int(clock.wall()) - age)
    d = judged(make())
    assert d["jobs_known"] is (how != "jobs unreadable")
    assert guest(d, G)["jobs"] == ([NIGHTLY] if how == "unknown run" else [])
    assert said(d) == (late, None, None)


def test_a_disabled_jobs_run_makes_nobody_late(make, upstream, clock):
    the_job(upstream, NIGHTLY)["enabled"] = 0
    newest(upstream, G, int(clock.wall()) - 30 * H)
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "ok" and said(d) == (False, None, None)


def test_an_unknown_job_hides_no_other_jobs_miss_and_adds_the_fallback(make, upstream, clock):
    """205 is in the weekly job too, whose run is not known."""
    newest(upstream, 205, T0 - 10 * H)  # before the nightly run, less than 36 hours ago
    d = judged(make())
    assert last(d, WEEKLY)["state"] == "unknown" and last(d, NIGHTLY)["state"] == "ok"
    assert guest(d, 205)["jobs"] == [NIGHTLY, WEEKLY] and said(d, 205)[:2] == (True, T0) and guest(d, 205)["late_job"] == NIGHTLY
    # and where the nightly run is satisfied, the fallback holds for the weekly job
    the_job(upstream, NIGHTLY)["schedule"] = "sun 20:00"  # as that run was
    newest(upstream, 205, T0 + 60)
    at(clock, T0 + 60 + 36 * H)
    assert said(judged(make()), 205) == (False, None, None)
    clock.t += 1
    assert said(judged(make()), 205) == (True, None, None)


def test_a_run_dated_in_the_future_judges_nobody(make, upstream, clock):
    for t in upstream.cluster.backup_tasks:
        t["status"] = "job errors"
    at(clock, T0 - cv.CLOCK_SLACK_S - 1)
    newest(upstream, G, int(clock.wall()) - 30 * H)
    assert said(judged(make())) == (False, None, None)
    clock.t += 1  # within the clocks' slack it is a run like any other
    assert said(judged(make()))[1] == T0


# ---- no backup, and the clocks ----

@pytest.mark.parametrize("known", [True, False])
def test_a_guest_without_any_backup_is_never_and_no_run_is_blamed(make, upstream, known):
    """Such as one created after the last run. As before: in the tile's count, with `last` null; the page calls it "never"."""
    newest(upstream, G)
    if not known:
        fail(upstream, "/cluster/backup")
    d = judged(make())
    assert guest(d, G)["last"] is None and said(d) == (True, None, None)


@pytest.mark.parametrize("before, late", [(cv.CLOCK_SLACK_S, False), (cv.CLOCK_SLACK_S + 1, True)])
def test_a_backup_stamped_a_little_before_the_run(make, upstream, before, late):
    newest(upstream, G, T0 - before)
    assert said(judged(make()))[0] is late


@pytest.mark.parametrize("ahead, late", [(cv.CLOCK_SLACK_S, False), (cv.CLOCK_SLACK_S + 1, True)])
def test_a_backup_dated_in_the_future_proves_nothing(make, upstream, clock, ahead, late):
    newest(upstream, G, T0 - DAY, int(clock.wall()) + ahead)
    assert said(judged(make()))[:2] == (late, T0 if late else None)


def test_templates_are_never_late(make, upstream):
    newest(upstream, 901, T0 - 9 * DAY)
    assert said(judged(make()), 901) == (False, None, None)


# ---- the reads ----

@pytest.mark.parametrize("path", ["/cluster/backup", "/not-backed-up"])
def test_the_overview_says_why_the_backups_are_not_known(make, upstream, caplog, path):
    upstream.override = lambda p, q: (200, {"data": 7}) if p.endswith(path) else None
    r = make().get("/api/v1/cluster/overview")
    b = r.json()["data"]["backups"]
    assert r.status_code == 200 and b["known"] is False and b["count"] is None and b["stale"] == []
    assert "could not be read" in b["why"] and "unexpected error: TypeError" in caplog.text


def test_a_run_that_just_ended_is_judged_by_a_new_listing(make, upstream, clock):
    """The listing is kept for 300 s and the tasks for 30 s: the old one does not hold the backups of the run's end."""
    at(clock, T0 + 2 * H)
    c = make()
    content, tasks = upstream.cluster.content["backup-a"], upstream.cluster.backup_tasks
    done = copy.deepcopy(tasks)
    fresh = [r for r in content if r["vmid"] == G and r["ctime"] > T0]
    content[:] = [r for r in content if r not in fresh]
    for t in tasks:
        t.pop("endtime"), t.pop("status")
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "running" and said(d)[0] is False
    content += fresh
    tasks[:] = done
    clock.t += 31
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "ok" and said(d) == (False, None, None) and guest(d, G)["last"]["ctime"] > T0
    n = len(upstream.writes)
    clock.t += 31
    judged(c)
    assert len(upstream.writes) == n  # once for each run


def test_the_tile_follows_the_page_within_its_own_cache_time(make, upstream, clock):
    c = make()
    judged(c)
    clock.t += 20
    c.get("/api/v1/cluster/overview")
    newest(upstream, G, T0 - DAY)
    clock.t += 11  # the page is built anew
    judged(c)


def test_the_tile_does_not_fail_the_overview(make, upstream, monkeypatch):
    c = make()
    real = cv.newest_backups
    monkeypatch.setattr(bv, "newest_backups", lambda *a: (_ for _ in ()).throw(cv.PveUnreachable("x")))
    r = c.get("/api/v1/cluster/overview")
    b = r.json()["data"]["backups"]
    assert r.status_code == 200 and b["known"] is False and b["count"] is None and "could not be read" in b["why"]
    monkeypatch.setattr(bv, "newest_backups", real)
    judged(c)


def test_the_schedules_mock_is_as_proxmox():
    """The tests above rest on it: the next run strictly after the start."""
    got = pvemock.Ops01Cluster().read("/cluster/jobs/schedule-analyze", {"schedule": "20:00", "starttime": str(T0)})
    assert got[1]["data"][0]["timestamp"] == T0 + DAY
