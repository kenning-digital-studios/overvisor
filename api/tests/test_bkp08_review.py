# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent review of BKP-08: a test named test_regression_... is a finding that was fixed; the others are checks of the reviewer."""
from __future__ import annotations

from functools import lru_cache

import pytest

from app import backupcopies as bc
from app import backupview
from tests.pbsmock import Pbs, snap, sync
from tests.test_bkp01 import NIGHTLY, T0, only_an_earlier_task
from tests.test_bkp02 import COPY, MAIN, P, world  # noqa: F401  (world is a fixture)
from tests.test_bkp05 import DAY, hanging, judged, later, said, the_job  # noqa: F401  (later is a fixture)
from tests.test_bkp08 import bare, names, put, there  # noqa: F401  (bare is a fixture)
from tests.test_bkp08 import said as copies_said


@pytest.fixture(autouse=True)
def whole_history(monkeypatch):
    only_an_earlier_task(monkeypatch)


# ---- part A ----

def moved(make, upstream, clock, later, schedules):
    """The run began on Monday at 20:00 and goes on; the API starts on Thursday and sees these schedules one after the other."""
    job = the_job(upstream, NIGHTLY)
    hanging(upstream, clock, T0 + 4 * DAY)
    c, out = None, []
    for i, (schedule, enabled) in enumerate(schedules):
        job["schedule"], job["enabled"] = schedule, enabled
        c = c or make()
        later(c, T0 + 4 * DAY + 60 * (i + 1))
        out.append(said(judged(c))[0])
    return out


SUN, SAT = ("sun 02:00", 1), ("sat 02:00", 1)
OFF = ("sun 02:00", 0)


@pytest.mark.parametrize("schedules", [[SUN, OFF, SUN], [SUN, SAT, SUN], [SUN, SAT, ("sat 02:00", 0), SAT], [SUN, OFF, SAT, SUN], [SUN, SUN, SAT, SAT]],
                         ids=["pause, enable", "move, move back", "move, pause, enable", "pause, move while off, back", "move once"])
def test_every_order_of_events_keeps_the_guest_late(make, upstream, clock, later, schedules):
    got = moved(make, upstream, clock, later, schedules)
    assert [late for late, (_, on) in zip(got, schedules) if on] == [True] * sum(on for _, on in schedules)


def test_regression_the_oldest_schedule_is_forgotten_after_many_changes(make, upstream, clock, later):
    """MAX_CHANGES are remembered. After one more, `changes[0]` is no longer the oldest schedule that was seen. Here the one that is then the
    oldest fits the start of the run by chance, and the guest of the hanging job is fresh."""
    schedules = [SUN] + [("mon 20:00", 1), SAT] * (backupview.MAX_CHANGES // 2 + 1)
    assert moved(make, upstream, clock, later, schedules) == [True] * len(schedules)


def test_what_was_first_seen_of_a_job_is_not_forgotten():
    seen = {}
    for n in range(3 * backupview.MAX_CHANGES):
        backupview.look(seen, [{"id": "a", "schedule": f"{n % 24}:30", "enabled": n % 2}], 100 + n)
    assert seen["a"].oldest == "0:30" and len(seen["a"].changes) == backupview.MAX_CHANGES
    backupview.look(seen, [], 200)
    backupview.look(seen, [{"id": "a", "schedule": "5:00"}], 201)  # removed, and made anew: another job
    assert seen["a"].oldest == "5:00"


# ---- part B, the API ----

def test_regression_a_guest_row_without_a_type_makes_a_deleted_guest(world):
    """A row with a number and no type is no node and no storage. The number is taken: the guest is not deleted, or it is not known."""
    del world.guests[0]["type"]
    d = world()
    assert d["deleted"] is None or "vm/205" not in names(d)


def test_a_row_that_is_no_guest_takes_no_number(world):
    """Only `vmid` makes a row a guest. A node and a storage have none, and none of this cluster's guests is a deleted one."""
    world.guests += [{"type": "node", "node": "node1"}, {"type": "storage", "storage": "vault", "node": "node1"}, {"vmid": 250}]
    assert names(world()) == ["vm/260"]


def test_a_number_that_is_not_understood_is_not_known_whatever_the_type(world):
    world.guests.append({"type": None, "vmid": "250"})
    assert world()["deleted"] is None


def test_regression_a_filter_is_worked_out_once_for_an_answer_however_many_groups_there_are(bare, monkeypatch):
    """The shared cache may be too small for all of them: what the loop with its pauses found must still be there for the rules."""
    small, asked = lru_cache(maxsize=2)(bc.included.__wrapped__), []

    def included(filters, group):
        asked.append((filters, group))
        return small(filters, group)
    monkeypatch.setattr(bc, "included", included)
    bare.pbs.sync[0]["group-filter"] = ["regex:^vm/.*"]
    bare.pbs.sync += [sync("second", store="fourth", **{"group-filter": ["exclude:type:ct"]}),
                      sync("other", store="fourth", **{"remote-store": "vault2", "group-filter": ["type:ct"]})]
    put(bare, "vault", *(snap(n, P) for n in range(300, 340)))
    first = bare()
    assert len(asked) == len(set(asked)) == 3 * (len(bare.guests) + 40)
    asked.clear()
    assert bare()["deleted"] == first["deleted"] and len(asked) == len(set(asked)) == 3 * (len(bare.guests) + 40)


def test_regression_other_requests_go_on_while_the_entries_are_made(bare, monkeypatch):
    """Without any filter there is a pause for every guest and every group too."""
    pauses, sleep = [], bc.asyncio.sleep

    async def seen(seconds):
        pauses.append(seconds)
        await sleep(seconds)
    monkeypatch.setattr(bc.asyncio, "sleep", seen)
    del bare.pbs.sync[0]["group-filter"]
    put(bare, "vault", *(snap(n, P) for n in range(300, 340)))
    assert len(bare()["deleted"]) == 40 and pauses.count(0) >= len(bare.guests) + 40


def test_regression_a_list_that_may_lack_some_is_not_marked_when_a_whole_server_is_down(world):
    """api/README.md: "A list with entries can lack some when a place could not be read; `errors` names it"."""
    b = Pbs()
    b.broken[""] = "connect"
    world.add_server(b)
    d = world()
    assert names(d) == ["vm/250", "vm/260"] and [s["known"] for s in d["servers"]] == [True, False]
    assert any("pbs-b" in str(e["location"]) for e in d["errors"])


def test_two_copies_of_one_place_both_say_not_in_source(bare):
    """What the state means today: nothing about the copy beside it."""
    bare.pbs.sync.append(sync("second", store="fourth"))
    put(bare, "copy-s3", snap(300, P))
    put(bare, "fourth", snap(300, P))
    d = bare()
    assert copies_said(d, "vm/300")[COPY][1] == copies_said(d, "vm/300")["pbs-a/fourth"][1] == "not_in_source"


@pytest.mark.parametrize("how", [403, 500])
def test_not_in_source_beside_a_copy_that_was_not_read(bare, how):
    """The API says it, and names the other copy in `errors`."""
    bare.pbs.sync.append(sync("second", store="fourth"))
    put(bare, "copy-s3", snap(300, P))
    bare.pbs.broken["/admin/datastore/fourth/snapshots"] = how
    d = bare()
    assert copies_said(d, "vm/300")[COPY][1] == "not_in_source" and "pbs-a/fourth" in [e["location"] for e in d["errors"]]


def test_a_primary_place_that_another_place_fills_is_not_told_apart(bare):
    """As in Proxmox's own list: what is in the cluster's own place counts as this cluster's. No error says so."""
    bare.pbs.sync.append(sync("into-vault", store="vault", **{"remote-store": "vault2"}))
    put(bare, "vault", snap(300, P))
    d = bare()
    assert names(d) == ["vm/300"] and there(d, "vm/300")[MAIN]["count"] == 1 and not [e for e in d["errors"] if e["location"] == MAIN]


def test_a_copy_that_holds_nothing_is_not_said_to_hold_it(bare):
    """No test of the order noticed when `not_in_source` did not ask whether the copy itself holds the guest."""
    bare.pbs.sync.append(sync("second", store="fourth"))
    put(bare, "fourth", snap(300, P))
    d = copies_said(bare(), "vm/300")
    assert d["pbs-a/fourth"][:2] == (1, "not_in_source") and d[COPY][:2] == (0, "unknown")
