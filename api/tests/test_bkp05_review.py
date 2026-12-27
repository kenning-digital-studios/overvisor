# SPDX-License-Identifier: AGPL-3.0-or-later
"""Review of BKP-05. Tests named test_regression_* showed a defect and failed until it was fixed."""
import pytest

from tests.test_bkp01 import NIGHTLY, T0, fail, last, only_an_earlier_task, part
from tests.test_bkp05 import DAY, G, H, at, judged, newest, said, the_job

OVERVIEW = "/api/v1/cluster/overview"


@pytest.fixture(autouse=True)
def whole_history(monkeypatch):
    only_an_earlier_task(monkeypatch)


def test_regression_a_running_job_makes_a_guest_with_a_very_old_backup_fresh(make, upstream, clock):
    """The guest is late before the run and turns fresh when the run starts, for as long as the run lasts."""
    newest(upstream, G, T0 - 6 * DAY)
    assert said(judged(make()))[0] is True
    t = part(upstream.cluster, "node5")
    del t["endtime"], t["status"]
    d = judged(make())
    assert last(d, NIGHTLY)["state"] == "running"
    assert said(d)[0] is True


def test_regression_a_job_that_hangs_keeps_everything_fresh_for_ever(make, upstream, clock):
    t = part(upstream.cluster, "node5")
    del t["endtime"], t["status"]
    at(clock, T0 + 10 * DAY)
    assert said(judged(make()))[0] is True  # its newest backup is ten days old


def test_regression_a_part_that_waits_for_the_lock_is_a_part_that_goes_on(make, upstream, clock):
    """node2 waits behind another job and does not name its settings yet, while node4's part has failed already."""
    newest(upstream, G, T0 - DAY + 60)
    part(upstream.cluster, "node4")["status"] = "job errors"
    t = part(upstream.cluster, "node2")
    del t["endtime"], t["status"]
    t["log"] = ["INFO: trying to get global lock - waiting..."]
    at(clock, T0 + 900)
    assert said(judged(make())) == (False, None, None)


def test_regression_a_changed_schedule_is_not_a_missed_run(make, upstream, clock):
    """20:00 became 02:00 at 08:00 in the morning. Proxmox counts from the change (PVE/Jobs.pm, get_last_runtime): nothing was missed."""
    the_job(upstream, NIGHTLY)["schedule"] = "02:00"
    at(clock, T0 + 12 * H)
    assert said(judged(make())) == (False, None, None)


def test_regression_a_storage_that_could_not_be_read_is_not_a_missing_backup(make, upstream, clock):
    """With a part of the backups unread, nobody can say that the run left the guest without one."""
    newest(upstream, G, T0 - DAY + 60)
    fail(upstream, "/nodes/node3/storage/local/content")
    d = judged(make())
    assert [e["storage"] for e in d["errors"]] == ["local"]
    assert "ended without a backup" not in (said(d)[2] or "")


def test_regression_the_overview_survives_an_unexpected_answer_that_only_the_backups_page_reads(make, upstream):
    upstream.override = lambda p, q: (200, {"data": 7}) if p.endswith("/cluster/backup") else None
    c = make()
    assert c.get(OVERVIEW).status_code == 200


def test_what_is_read_for_one_overview(make, upstream, clock, capsys):
    """Not a finding: the count of requests, for the review file."""
    c = make()
    counts = []
    for _ in range(3):
        n = len(upstream.calls)
        assert c.get(OVERVIEW).status_code == 200
        counts.append(len(upstream.calls) - n)
        clock.t += 31
    with capsys.disabled():
        print("requests per overview (first, then every 30 s):", counts)
