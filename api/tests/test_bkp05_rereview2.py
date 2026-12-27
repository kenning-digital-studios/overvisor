# SPDX-License-Identifier: AGPL-3.0-or-later
"""Third review of BKP-05. Tests named test_regression_* showed a defect and failed until it was fixed; the others held."""
import pytest

from app import backupview as bv
from tests.test_bkp01 import NIGHTLY, T0, fail, guest, last, only_an_earlier_task, part
from tests.test_bkp05 import DAY, G, H, at, judged, later, newest, nightly_ran, said, the_job  # noqa: F401

ON5 = 236  # on node5, in the nightly job only


@pytest.fixture(autouse=True)
def whole_history(monkeypatch):
    only_an_earlier_task(monkeypatch)


def hanging_and_moved(upstream, clock) -> None:
    """The nightly run of the 5th hangs; on the 8th the job is weekly, and the guest's backup is four days old."""
    nightly_ran(upstream, T0 + DAY, end=False)
    newest(upstream, G, T0 + 60)
    at(clock, T0 + 4 * DAY)


def test_a_hanging_job_moved_to_a_weekly_schedule_stays_late_while_the_api_runs(make, upstream, clock):
    hanging_and_moved(upstream, clock)
    c = make()
    assert said(judged(c))[0] is True
    the_job(upstream, NIGHTLY)["schedule"] = "sun 02:00"
    clock.t += 31
    assert said(judged(c))[0] is True


def test_regression_after_a_restart_a_hanging_job_that_was_moved_has_fresh_guests(make, upstream, clock):
    """The same after a restart of the API. The run began at 20:00 on a Monday, no time of the present schedule, so the schedule was
    changed since and whether the run passed a due time is not known: the fallback must count."""
    hanging_and_moved(upstream, clock)
    the_job(upstream, NIGHTLY)["schedule"] = "sun 02:00"
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "running"
    assert said(d)[0] is True


def silent_node5(make, upstream, clock, failed: bool) -> str:
    """node5's part still goes on, then node5's tasks cannot be read. That its guest is late follows from the order (N2); that the run
    passed it by is not known. Returns the reason."""
    going = part(upstream.cluster, "node5")
    del going["endtime"], going["status"]
    if failed:
        part(upstream.cluster, "node2")["status"] = "job errors"
    newest(upstream, ON5, T0 - DAY + 60)
    at(clock, T0 + 900)
    d = judged(make())
    assert guest(d, ON5)["node"] == "node5" and said(d, ON5) == (False, None, None)  # it goes on: not late yet
    fail(upstream, "/nodes/node5/tasks")
    late, due, why = said(judged(make()), ON5)
    assert (late, due) == (True, T0)
    return why


def test_the_reason_leaves_it_open_when_the_guests_node_is_silent(make, upstream, clock):
    assert "not every part of that run is known" in silent_node5(make, upstream, clock, failed=False)


def test_regression_a_failed_part_on_another_node_makes_the_reason_a_fact(make, upstream, clock):
    """Only node2's part failed. For the guest on node5 the reason says "failed without a backup of this guest" all the same."""
    assert "not every part of that run is known" in silent_node5(make, upstream, clock, failed=True)
