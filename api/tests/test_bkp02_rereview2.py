# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent review of BKP-02, fix round 2. A test named test_regression_... failed until its finding was fixed;
the others are checks of the reviewer that passed."""
from __future__ import annotations

import random
import re

import pytest

from app import backupcopies as bc
from tests.pbsmock import HOUR, run, snap, sync
from tests.test_bkp02 import COPY, P, copies, state, without_newest, world  # noqa: F401  (world is the fixture)
from tests.test_bkp02_rules import THIRD, chain, second


# ---- findings ----

def test_regression_s1_the_newest_backup_that_a_storage_wrote_into_the_copy_itself_counts(world):
    """A storage of the cluster is on copy-s3 too. After vault's backup (P) it wrote a newer one there. The sync that ran next skipped P:
    PBS takes nothing older than the copy's newest (src/server/pull.rs, last_sync_time), and it never will. The guest's newest
    backup, wherever this cluster wrote it, is in the copy. The answer is "behind" by 0, and the page calls the guest a problem."""
    world.storages.append({**world.storages[0], "storage": "direct", "datastore": "copy-s3"})
    without_newest(world)
    world.pbs.rows("copy-s3").append(snap(205, P + HOUR))
    d = world()
    assert copies(d)[COPY]["last"] == P + HOUR
    assert state(d)[0] == "synced", state(d)


def test_regression_s2_an_unread_copy_on_the_way_may_hold_the_newest_backup(world):
    """vault -> copy-s3 -> third, with a storage on copy-s3 too, which wrote the guest's newest backup. third lacks it: "behind". When
    copy-s3 cannot be read, the same third is "synced"."""
    chain(world, snap(205, P))
    world.pbs.rows("copy-s3").append(snap(205, P + HOUR))
    assert state(world(), where=THIRD)[0] == "behind"
    world.pbs.broken["/admin/datastore/copy-s3/snapshots"] = 500
    world.later(121)
    d = world()
    assert state(d)[0] == "unknown"
    assert state(d, where=THIRD)[0] != "synced"


# ---- checks that pass ----

@pytest.mark.parametrize("seed", range(8))
def test_synced_only_with_the_newest_backup_of_all_sources(world, seed):
    """Random backups in two sources and the copy, and random runs of the two jobs."""
    dice = random.Random(seed)
    times = [P + i * HOUR for i in range(-3, 4)]
    second(world)
    for _ in range(15):   # a login lasts an hour
        a, b, c = (sorted(dice.sample(times, dice.randint(0, 4))) for _ in range(3))
        for store, there in (("vault", a), ("vault2", b), ("copy-s3", c)):
            world.pbs.snapshots[(store, "")] = [snap(205, t) for t in there]
        for job in world.pbs.sync:
            job.update(run(P + dice.randint(-4, 4) * HOUR + 60, P + 5 * HOUR, dice.choice(["OK", "error", "WARNINGS: 1"])))
        world.later(200)
        got = copies(world()).get(COPY)
        if a or b:
            assert (got["state"] == "synced") is (max(a + b) in c), (a, b, c, got)


def test_random_filters_with_nested_groups_agree_with_pythons_search():
    dice = random.Random(77)
    atoms = ["v", "2", "/", ".", "\\d", "\\W", "[0-9]", "[^0-4]", "vm", "[a-z/]", "(^)", "($)"]

    def some(depth: int) -> str:
        out = ""
        for _ in range(dice.randint(0, 3)):
            out += dice.choice(["(", "(?:"]) + "|".join(some(depth - 1) for _ in range(dice.randint(1, 3))) + ")" if depth and dice.random() < .4 \
                else dice.choice(atoms)
            out += dice.choice(["", "", "?", "{2}", "{1,2}", "{0}", "{3}", "+?"])
        return out
    for _ in range(1500):
        pattern = some(2)
        if len(pattern) <= bc.MAX_REGEX:
            for group in ("vm/205", "ct/22"):
                assert bc.included((f"regex:{pattern}",), group) is (re.search(pattern, group) is not None), (pattern, group)
