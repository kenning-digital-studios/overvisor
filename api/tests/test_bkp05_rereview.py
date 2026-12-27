# SPDX-License-Identifier: AGPL-3.0-or-later
"""Second review of BKP-05. Tests named test_regression_* showed a defect and failed until it was fixed; the others held."""
import pytest

from app import backupview as bv
from tests.test_bkp01 import NIGHTLY, T0, WEEKLY, fail, last, only_an_earlier_task, part
from tests.test_bkp05 import DAY, G, H, at, judged, later, newest, nightly_ran, out_of_nightly, said, still, the_job, weekly_ran  # noqa: F401


@pytest.fixture(autouse=True)
def whole_history(monkeypatch):
    only_an_earlier_task(monkeypatch)


def offline(upstream, node: str) -> None:
    next(r for r in upstream.cluster.resources if r["type"] == "node" and r["node"] == node)["status"] = "offline"


# ---- a guest that should be late is shown fresh ----

def test_regression_a_change_of_the_schedule_makes_the_guests_of_a_hanging_job_fresh(make, upstream, clock, later):  # noqa: F811
    """The run of the 5th hangs. Late since the next one was due; then somebody moves the job, and a backup of 61 hours is fresh."""
    nightly_ran(upstream, T0 + DAY, end=False)
    newest(upstream, G, T0 + 60)
    at(clock, T0 + 2 * DAY + 13 * H)
    c = make()
    assert said(judged(c))[0] is True
    the_job(upstream, NIGHTLY)["schedule"] = "21:00"
    clock.t += 31
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "running"
    assert said(d)[0] is True


def test_regression_pausing_a_hanging_job_and_enabling_it_makes_its_guests_fresh(make, upstream, clock, later):  # noqa: F811
    """The same, with what an administrator does first to a job that hangs."""
    nightly_ran(upstream, T0 + DAY, end=False)
    newest(upstream, G, T0 + 60)
    at(clock, T0 + 2 * DAY + 13 * H)
    c = make()
    assert said(judged(c))[0] is True
    for on in (0, 1):
        the_job(upstream, NIGHTLY)["enabled"] = on
        clock.t += 31
        d = judged(c)
        assert said(d)[0] is True, f"enabled={on}"


def test_regression_a_node_that_is_offline_hides_what_the_run_left_out_on_another_node(make, upstream, clock):
    """node2's part has ended and has no backup of the guest; that node5 cannot be asked changes nothing about it."""
    newest(upstream, G, T0 - DAY + 60)
    at(clock, T0 + 2 * H)
    assert said(judged(make()))[:2] == (True, T0)
    offline(upstream, "node5")
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "unknown" and last(d, NIGHTLY)["started"] == T0 and last(d, NIGHTLY)["ended"]
    assert said(d)[0] is True


def test_regression_with_a_node_offline_a_guest_is_late_only_while_the_next_run_goes_on(make, upstream, clock, later):  # noqa: F811
    """The run before is judged without asking for every node, the last run not: late during the run, fresh when it has ended
    and left the guest out again."""
    offline(upstream, "node5")
    newest(upstream, G, T0 - 4 * H)
    run = [t for t in nightly_ran(upstream, T0 + 12 * H) if t["node"] != "node5"]  # an extra run at 08:00
    still(*run)
    at(clock, T0 + 13 * H)
    during = said(judged(make()))
    assert during[:2] == (True, T0)
    for t in run:
        t.update(endtime=T0 + 13 * H, status="OK")
    clock.t += 60
    assert said(judged(make()))[0] is True


# ---- a reason that is not true ----

def test_regression_did_not_run_is_said_though_a_node_could_not_be_asked(make, upstream, clock, later):  # noqa: F811
    """The job has one guest, which has moved from node2 to node5 since the run that failed. The next run was on node5 and failed
    too; node5's tasks cannot be read. The text says as a fact that there was no run."""
    j = the_job(upstream, NIGHTLY)
    j.pop("all", None), j.pop("exclude", None)
    j["vmid"] = str(G)
    t = part(upstream.cluster, "node2")
    t["status"] = "job errors"
    t["log"] = [x.replace("vzdump ", f"vzdump {G} ", 1).replace("--exclude 245,290,291 ", "").replace("--all 1 ", "") for x in t["log"]]
    upstream.cluster.backup_tasks[:] = [t]
    newest(upstream, G, T0 - DAY)
    at(clock, T0 + H)
    c = make()
    assert last(judged(c), NIGHTLY)["state"] == "failed", t["log"]
    newest(upstream, G, T0 + 2 * H)  # by hand, after the failure
    next(r for r in upstream.cluster.resources if r.get("vmid") == G)["node"] = "node5"
    fail(upstream, "/nodes/node5/tasks")
    later(c, T0 + DAY + H)
    d = judged(c)
    assert last(d, NIGHTLY)["state"] == "failed"
    assert "did not run" not in (said(d)[2] or "")


# ---- what holds ----

def test_an_offline_node_never_keeps_a_guest_fresh_beyond_the_fallback(make, upstream, clock):
    offline(upstream, "node5")
    at(clock, T0 + 2 * H)
    newest(upstream, G, int(clock.wall()) - 37 * H)
    assert said(judged(make()))[0] is True


def test_a_weekly_job_that_hangs_counts_as_its_run_before_until_the_next_is_due(make, upstream, clock):
    """As the fix order says; a limit to know: the backup is up to two weeks old by then."""
    out_of_nightly(upstream, 210)
    the_job(upstream, WEEKLY)["schedule"] = "sun 02:00"
    start = T0 - 18 * H - 7 * DAY
    weekly_ran(upstream, start)
    weekly_ran(upstream, start + 7 * DAY)
    still(upstream.cluster.backup_tasks[-1])
    newest(upstream, 210, start + 120)
    at(clock, start + 14 * DAY + bv.LATE_S)
    assert said(judged(make()), 210) == (False, None, None)
    clock.t += 1
    assert said(judged(make()), 210) == (True, None, None)
