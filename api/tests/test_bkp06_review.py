# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent review of BKP-06: finding R1, which BKP-08 fixed, kept as a regression test, and the reviewer's other checks."""
from __future__ import annotations

import random

import pytest

from tests.pbsmock import DAY, HOUR, NOW, run, snap
from tests.test_bkp01 import NIGHTLY, T0, only_an_earlier_task
from tests.test_bkp02 import COPY, P, copies, state, without_newest, world  # noqa: F401  (world is the fixture)
from tests.test_bkp02_rules import THIRD, chain
from tests.test_bkp05 import hanging, judged, later, said, the_job  # noqa: F401  (later is a fixture)


@pytest.fixture(autouse=True)
def whole_history(monkeypatch):
    only_an_earlier_task(monkeypatch)


# ---- the finding, fixed ----

@pytest.mark.parametrize("how", ["paused and enabled", "moved again"])
def test_regression_r1_a_change_after_the_restart_makes_the_guests_of_a_hanging_job_fresh(make, upstream, clock, later, how):
    """The nightly run of the 5th hangs, the job is moved to Sundays, and the API restarts: the guest is late. Then somebody pauses the job
    and enables it again. The run still began at no time of the schedule that the API saw first, and nothing was backed up, so the guest
    stays late (it was fresh). A change, or pausing and enabling, must not make the guests of a hanging job fresh."""
    the_job(upstream, NIGHTLY)["schedule"] = "sun 02:00"
    hanging(upstream, clock, T0 + 4 * DAY)
    c, job = make(), the_job(upstream, NIGHTLY)
    assert said(judged(c)) == (True, None, None)
    if how == "moved again":
        job["schedule"] = "sat 02:00"
    else:
        job["enabled"] = 0
        later(c, T0 + 4 * DAY + 60)
        judged(c)
        job["enabled"] = 1
    later(c, T0 + 4 * DAY + 120)
    assert said(judged(c)) == (True, None, None)


@pytest.mark.parametrize("schedules,late", [(["mon 20:00", "sun 02:00"], False), (["mon 20:00", "sun 02:00", "sat 02:00"], False),
                                            (["sun 02:00", "mon 20:00"], True), (["sun 02:00", "mon 20:00", "sat 02:00"], True)])
def test_the_oldest_schedule_that_is_known_says_whether_the_run_was_planned(make, upstream, clock, later, schedules, late):
    """The run began on Monday at 20:00, before the API was started, and still goes on on Thursday. Whether that was its time is asked of the schedule
    that the API saw first, and of none that the job got later: else moving a job would make a long weekly run look like one that hangs."""
    job = the_job(upstream, NIGHTLY)
    hanging(upstream, clock, T0 + 4 * DAY)
    c = None
    for i, schedule in enumerate(schedules):
        job["schedule"] = schedule
        c = c or make()
        later(c, T0 + 4 * DAY + 60 * (i + 1))
        assert said(judged(c)) == (late, None, None)


# ---- the other checks ----

@pytest.mark.parametrize("seed", range(8))
def test_synced_only_when_all_is_read_and_the_newest_backup_is_there(world, seed):
    """vault -> copy-s3 -> third with a storage on copy-s3, random backups (some dated in the future), runs and unread places."""
    dice = random.Random(seed)
    times, future = [P + i * HOUR for i in range(-3, 4)], NOW + 30 * DAY
    chain(world)
    for _ in range(12):   # a login lasts an hour
        a, b, c = (sorted(dice.sample(times, dice.randint(0, 4))) for _ in range(3))
        if dice.random() < .2:
            b.append(future)
        broken = [s for s in ("vault", "copy-s3") if dice.random() < .2]
        world.pbs.broken = {f"/admin/datastore/{s}/snapshots": 500 for s in broken}
        for store, there in (("vault", a), ("copy-s3", b), ("third", c)):
            world.pbs.snapshots[(store, "")] = [snap(205, t) for t in there]
        for job in world.pbs.sync:
            job.update(run(P + dice.randint(-4, 4) * HOUR + 60, P + 5 * HOUR, dice.choice(["OK", "error"])))
        world.later(200)
        got = copies(world())
        direct = b if b and b[-1] != future else []
        for where, there, sources, read in ((COPY, b, a + direct, not broken), (THIRD, c, a + b, not broken)):
            if where not in got:
                continue
            g = got[where]
            assert (g["state"] == "synced") is (read and bool(sources) and max(sources) in there), (where, a, b, c, broken, g)
            assert g["behind"] == 0 if g["state"] == "synced" else g["behind"] is None or g["behind"] >= 1, (where, a, b, c, g)


def test_a_source_that_lost_its_newest_backup_is_behind_only_while_the_one_before_it_is_missing(world):
    """The copy has something newer than its source. No storage writes there."""
    world.pbs.rows("copy-s3").append(snap(205, P + HOUR))
    assert state(world()) == ("synced", 0, None)
    without_newest(world)  # P + HOUR
    without_newest(world)  # P
    world.pbs.rows("copy-s3").append(snap(205, P + HOUR))
    world.later(121)
    assert state(world())[:2] == ("behind", 1)
