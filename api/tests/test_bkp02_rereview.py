# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent re-review of BKP-02, fix round 1. A test named test_regression_... fails by design until its finding is fixed;
the others are checks of the re-reviewer that pass."""
from __future__ import annotations

import time

import pytest

from app import backupcopies as bc
from tests.pbsmock import DAY, HOUR, snap, sync
from tests.test_bkp02 import COPY, P, copies, state, world  # noqa: F401  (world is a fixture)


# ---- findings ----

def test_regression_r1_a_copy_with_two_of_this_clusters_sources_is_not_synced_without_the_newest_backup(world):
    """The guests' backups moved from the storage on vault to a storage on vault2; a sync job fills copy-s3 from each. The job
    from vault2 fails: the newest backup is in vault2 only. The copy is compared with vault alone and is "synced"."""
    world.storages.append({**world.storages[0], "storage": "backup-new", "datastore": "vault2"})
    world.pbs.sync.append(sync("vault2-to-s3", **{"remote-store": "vault2", "last-run-state": "connection error"}))
    world.pbs.snapshots[("vault2", "")] = [snap(205, P + HOUR), snap(205, P + DAY // 4)]
    d = world()
    assert copies(d)["pbs-a/vault2"]["last"] > copies(d)[COPY]["last"]
    assert state(d)[0] != "synced", d["errors"]


def test_regression_r2_a_removable_datastore_that_is_unplugged_does_not_hide_the_server(world):
    """PBS lists a removable datastore that is not mounted to every token, whatever its rights
    (src/api2/status/mod.rs:61-72); while it is mounted, a token without rights does not see it. No storage and no sync job
    of this cluster uses it. The console loses every copy whenever the disk is taken out."""
    world.pbs.rights = {"/datastore/vault": ["Datastore.Audit"], "/datastore/copy-s3": ["Datastore.Audit"]}
    assert world()["servers"][0]["known"]
    world.pbs.usage.append({"store": "usb-disk", "mount-status": "notmounted", "backend-type": "filesystem"})
    world.later(31)
    s = world()["servers"][0]
    assert s["known"], s["why"]


def test_regression_r3_group_filters_can_still_hold_the_api_for_seconds(world):
    """`(){999}` counts as one repeat of 13 lengths, but the search runs it 999 times for each way to match what stands before
    it. The limit is for one pattern and one guest: a job may have any number of filters, and nothing is remembered."""
    pattern = "(|)" * 8 + "(){999}x"
    assert bc.cheap(pattern), "refused now: the finding is fixed"
    filters = (f"regex:{pattern}",) * 5
    began = time.perf_counter()
    for vmid in range(100, 200):
        bc.included(filters, f"vm/{vmid}000000")
    took = time.perf_counter() - began
    assert took < 1, f"5 filters of {len(pattern)} characters against 100 guests: {took:.1f} s in the event loop"


@pytest.mark.parametrize("pattern", ["^(vm|ct)/(1[0-9]{2}|2[0-9]{2}|3[0-9]{2})$", "^vm/1[0-9]{2}$|^vm/2[0-9]{2}$|^ct/3[0-9]{2}$|^ct/4[0-9]{2}$"])
def test_regression_r4_an_ordinary_filter_is_understood(pattern):
    """Understood before this round. `{2}` has one length, not 13; every guest of such a copy is "unknown" now."""
    assert bc.included((f"regex:{pattern}",), "vm/205") is True


def test_regression_r5_a_right_that_is_not_propagated_is_not_enough(world):
    """The value beside a privilege is PBS's propagate bit (src/api2/access/mod.rs:192, 278). False: the token may read the
    datastore itself and nothing in its namespaces. PBS then hides the jobs of the namespaces, and the server is "known"."""
    world.pbs.broken["/access/permissions"] = ("data", {"/datastore/x": {"Datastore.Audit": False}})
    world.pbs.sync = []  # its target is a namespace: PBS leaves it out (src/api2/config/sync.rs:26-30)
    d = world()
    assert not d["servers"][0]["known"] or d["errors"]


# ---- checks that pass ----

@pytest.mark.parametrize("missing", ["vault only", "both"])
def test_no_link_of_a_chain_is_synced_without_the_newest_backup(world, missing):
    """vault -> copy-s3 -> third -> fourth, all of them storages too."""
    stores = ["vault", "copy-s3", "third", "fourth"]
    world.storages += [{**world.storages[0], "storage": s, "datastore": s} for s in stores[1:]]
    world.pbs.sync = [sync(f"to-{b}", store=b, **{"remote-store": a}) for a, b in zip(stores, stores[1:])]
    for s in stores[1:]:
        world.pbs.snapshots[(s, "")] = [snap(205, P - DAY)] + ([snap(205, P)] if s == "copy-s3" and missing == "both" else [])
    d = world()
    want = {s: "synced" if s == "copy-s3" and missing == "both" else "behind" for s in stores[1:]}
    assert {s: state(d, where=f"pbs-a/{s}")[0] for s in stores[1:]} == want


@pytest.mark.parametrize("text", ["WARNINGS: 0", "WARNINGS: 3", "WARNINGS: x", "WARNINGS:3", "warnings: 3", "OK ", "ok"])
def test_only_ok_is_ok(text):
    r = bc.last_run({"last-run-upid": "UPID:a:00004A21:0012D5B0:00000003:6AFD0DA8:prune:x:root@pam:", "last-run-state": text,
                     "last-run-endtime": 0x6AFD0DA8}).public()
    assert r["state"] in ("warnings", "failed") and r["why"] and text not in r["why"]
