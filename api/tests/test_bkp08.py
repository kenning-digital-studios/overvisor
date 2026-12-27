# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-08: `deleted` in GET /cluster/backup-copies: the backups of guests that no longer exist, in every place that holds them. The
mock's own two (tests/pbsmock.py): 250 is in vault and in its copy, 260 only in the copy."""
from __future__ import annotations

import pytest

from app import backupcopies as bc
from tests.pbsmock import DAY, HOUR, NOW, Pbs, run, snap, sync
from tests.test_bkp02 import COPY, MAIN, P, namespaced, world  # noqa: F401  (world is a fixture)
from tests.test_bkp02_rules import THIRD, chain

EMPTY = {"count": 0, "first": None, "last": None, "verified": None, "encrypted": None}
NODE = {"type": "node", "node": "node1", "status": "online"}


@pytest.fixture
def bare(world):
    """Without the example's own two deleted guests."""
    for rows in world.pbs.snapshots.values():
        rows[:] = [r for r in rows if r["backup-id"] not in ("250", "260")]
    return world


def put(w, store: str, *rows, ns: str = "") -> None:
    w.pbs.rows(store, ns).extend(rows)


def names(d: dict) -> list[str]:
    return [f"{g['type']}/{g['vmid']}" for g in d["deleted"]]


def there(d: dict, name: str) -> dict:
    return {c["location"]: c for g in d["deleted"] if f"{g['type']}/{g['vmid']}" == name for c in g["copies"]}


def said(d: dict, name: str) -> dict:
    return {k: (c["count"], c["state"], c["behind"], c["why"]) for k, c in there(d, name).items()}


# ---- where a deleted guest's backups are ----

def test_in_both_places_and_only_in_the_copy(world):
    d = world()
    assert names(d) == ["vm/250", "vm/260"] and [set(g) for g in d["deleted"]] == [{"type", "vmid", "copies"}] * 2
    assert said(d, "vm/250") == {MAIN: (3, None, None, None), COPY: (3, "synced", 0, None)}
    assert said(d, "vm/260") == {MAIN: (0, None, None, None), COPY: (2, "not_in_source", None, None)}
    assert there(d, "vm/260")[MAIN] == {"location": MAIN, **EMPTY, "state": None, "behind": None, "why": None}
    assert not {250, 260} & {g["vmid"] for g in d["guests"]}


def test_only_in_the_first_place(bare):
    put(bare, "vault", snap(300, P - DAY), snap(300, P))
    why = "No backup of this guest is in the copy, though a sync has run since its first backup"
    assert said(bare(), "vm/300") == {MAIN: (2, None, None, None), COPY: (0, "missing", 2, why)}


def test_a_copy_with_fewer_backups(bare):
    put(bare, "vault", *(snap(300, P - i * DAY) for i in range(4)))
    put(bare, "copy-s3", snap(300, P - DAY), snap(300, P))
    assert said(bare(), "vm/300") == {MAIN: (4, None, None, None), COPY: (2, "synced", 0, None)}


def test_a_container_and_the_order(bare):
    put(bare, "copy-s3", snap(1300, P), snap(300, P, kind="ct"))
    put(bare, "vault", snap(300, P), snap(299, P, kind="ct"))
    assert names(bare()) == ["ct/299", "ct/300", "vm/300", "vm/1300"]


def test_a_number_that_exists_again_as_another_type_is_not_listed(bare):
    """As in `deleted` of /cluster/backups. The mock has a ct/205 beside the guest vm/205."""
    bare.guests[1]["type"] = "lxc"
    put(bare, "copy-s3", snap(205, P, kind="ct"))
    assert names(bare()) == []


@pytest.mark.parametrize("rows", [[{**snap(1, P, kind="host"), "backup-id": "300"}], [snap(300, P, done=False)],
                                  [{**snap(1, P), "backup-id": n} for n in ("admin-pc", "0300", "0", "300a", "9" * 30)]])
def test_what_is_no_guests_backup(bare, rows):
    put(bare, "vault", *rows)
    put(bare, "copy-s3", *rows)
    assert bare()["deleted"] == []


# ---- whether it is known ----

def test_none(bare):
    assert bare()["deleted"] == []


def test_without_a_backup_server_or_a_storage_on_it(world):
    world.storages = world.storages[2:]
    assert world()["deleted"] is None


def test_no_backup_server(world):
    world.servers = []
    assert world()["deleted"] is None


def test_an_old_guest_list_makes_no_guest_a_deleted_one(world, upstream):
    assert names(world()) == ["vm/250", "vm/260"]
    good = upstream.override
    upstream.override = lambda path, params: (503, {"data": None}) if path == "/cluster/resources" else good(path, params)
    world.later(20)
    r = world.get().json()
    assert r["stale"] is True and r["data"]["deleted"] is None and len(r["data"]["guests"]) == 6


def test_no_guest_list_at_all(world, upstream):
    """The whole answer fails, as before: nothing in it says that there are no guests."""
    good = upstream.override
    upstream.override = lambda path, params: (503, {"data": None}) if path == "/cluster/resources" else good(path, params)
    assert world.get().status_code == 503


@pytest.mark.parametrize("rows", [None, []])
def test_an_empty_guest_list_is_not_known(world, rows):
    """Proxmox lists the cluster's nodes in it: without a single row it is no list of this cluster."""
    world.guests = rows
    d = world()
    assert d["deleted"] is None and d["guests"] == []


def test_a_cluster_without_guests(bare):
    bare.guests = [NODE]
    assert names(bare()) == ["ct/205", "vm/205", "vm/210", "vm/215", "vm/220", "vm/230"]


def test_a_guest_whose_number_was_not_understood(world):
    world.guests.append({"type": "qemu", "vmid": None, "node": "node1"})
    assert world()["deleted"] is None


# ---- what could not be read ----

def test_a_source_that_is_not_read(world):
    world.pbs.broken["/admin/datastore/vault/snapshots"] = 500
    d, why = world(), "vault: The backup server answered with an error (500)"
    assert names(d) == ["vm/250", "vm/260"]  # both are in the copy
    assert said(d, "vm/260") == {MAIN: (None, None, None, None), COPY: (2, "unknown", None, why)}
    assert said(d, "vm/250")[COPY] == (3, "unknown", None, why)


def test_a_copy_that_is_not_read(world):
    world.pbs.broken["/admin/datastore/copy-s3/snapshots"] = 500
    d, why = world(), "Offsite: The backup server answered with an error (500)"
    assert said(d, "vm/250") == {MAIN: (3, None, None, None), COPY: (None, "unknown", None, why)}
    assert names(d) == ["vm/250"] and [e["location"] for e in d["errors"]] == [COPY]  # that 260 may be missing is said there


def test_a_copy_that_the_token_may_not_read(world):
    world.pbs.broken["/admin/datastore/copy-s3/snapshots"] = 403
    d = world()
    assert said(d, "vm/250") == {MAIN: (3, None, None, None)} and names(d) == ["vm/250"] and [e["location"] for e in d["errors"]] == [COPY]


def test_a_server_that_is_down(world):
    world.pbs.broken[""] = "connect"
    d = world()
    assert d["deleted"] is None and d["servers"][0]["known"] is False


@pytest.mark.parametrize("store", ["vault", "copy-s3"])
@pytest.mark.parametrize("how", [403, 500])
def test_none_is_said_only_when_every_place_was_read(bare, store, how):
    bare.pbs.broken[f"/admin/datastore/{store}/snapshots"] = how
    assert bare()["deleted"] is None
    bare.pbs.broken.clear()
    bare.later(301)
    assert bare()["deleted"] == []


def test_a_second_server_that_is_down_may_hold_some(bare):
    b = Pbs()
    b.broken[""] = "connect"
    bare.add_server(b)
    assert bare()["deleted"] is None


# ---- whose is it? ----

def test_a_copy_that_another_place_fills_too(world):
    """260 may be another cluster's guest. 250 is in vault: it is this one's, but what the copy holds may be the other's."""
    world.pbs.sync.append(sync("other", **{"remote-store": "vault2"}))
    d = world()
    assert names(d) == ["vm/250"] and said(d, "vm/250")[MAIN] == (3, None, None, None)
    c = there(d, "vm/250")[COPY]
    assert (c["count"], c["last"], c["state"]) == (None, None, "unknown") and "another guest's backups" in c["why"]


@pytest.mark.parametrize("rule,listed", [("exclude:group:vm/260", True), ("type:ct", True), ("group:vm/260", False), ("regex:[", False)])
def test_a_filter_of_the_other_job(world, rule, listed):
    world.pbs.sync.append(sync("other", **{"remote-store": "vault2", "group-filter": [rule]}))
    assert ("vm/260" in names(world())) is listed


def test_only_in_a_copy_of_a_copy_that_something_else_fills(bare):
    chain(bare, snap(300, P))
    bare.pbs.sync.append(sync("other", **{"remote-store": "vault2"}))
    assert bare()["deleted"] == []


def test_a_group_of_another_namespace(world):
    namespaced(world)
    put(world, "vault", snap(301, P))
    put(world, "vault", snap(302, P), ns="other")
    put(world, "copy-s3", snap(303, P), ns="other")
    put(world, "copy-s3", snap(304, P), ns="acme/lab")
    d = world()
    assert not {"vm/301", "vm/302", "vm/303"} & set(names(d)) and "vm/304" in names(d)


# ---- the rules of the sync jobs ----

def test_a_group_filter_that_leaves_the_guest_out(bare):
    bare.pbs.sync[0]["group-filter"] = ["exclude:group:vm/300", "exclude:group:vm/301"]
    put(bare, "vault", snap(300, P))
    put(bare, "copy-s3", snap(301, P))  # copied before the filter was set, then pruned in vault
    d = bare()
    assert said(d, "vm/300")[COPY] == (0, "excluded", None, "The sync job's group filter leaves this guest out")
    assert said(d, "vm/301")[COPY] == (1, "not_in_source", None, None)


def test_a_filter_that_takes_too_long(bare, monkeypatch):
    """The groups of deleted guests go through the loop that pauses after each one, and the steps for each are bounded."""
    pauses, sleep = [], bc.asyncio.sleep

    async def seen(seconds):
        pauses.append(seconds)
        await sleep(seconds)
    monkeypatch.setattr(bc.asyncio, "sleep", seen)
    bare.pbs.sync[0]["group-filter"] = ["regex:" + ".*" * 99 + "x"]
    put(bare, "vault", *(snap(n, P) for n in range(100000001, 100000005)))
    d = bare()
    assert [said(d, n)[COPY] for n in names(d)] == [(0, "unknown", None, "The sync job's group filter was not understood")] * 4
    assert pauses.count(0) >= len(bare.guests) + 4


def test_no_other_request(world):
    world()
    reads = [p for p in world.pbs.paths() if "snapshots" in p or "namespace" in p]
    assert sorted(reads) == ["/admin/datastore/copy-s3/snapshots", "/admin/datastore/vault/snapshots"]


# ---- "not in source" ----

def test_a_copy_of_a_copy(bare):
    """`third` is filled from copy-s3: what copy-s3 holds is not only in `third`."""
    chain(bare, snap(300, P - DAY), snap(301, P), snap(302, P))
    put(bare, "copy-s3", snap(300, P - DAY), snap(300, P), snap(302, P))
    d = bare()
    assert said(d, "vm/300")[MAIN] == (0, None, None, None)
    assert [said(d, "vm/300")[k][1] for k in (COPY, THIRD)] == ["not_in_source", "behind"]
    assert said(d, "vm/301")[THIRD] == (1, "not_in_source", None, None) and said(d, "vm/301")[COPY][0] == 0
    assert [said(d, "vm/302")[k][1] for k in (COPY, THIRD)] == ["not_in_source", "synced"]


def test_a_copy_of_a_copy_that_is_not_read(bare):
    chain(bare, snap(301, P))
    bare.pbs.broken["/admin/datastore/copy-s3/snapshots"] = 500
    d = bare()
    assert said(d, "vm/301")[THIRD] == (1, "unknown", None, "Offsite: The backup server answered with an error (500)")


@pytest.mark.parametrize("broken,state_", [(None, "not_in_source"), (500, "unknown")])
def test_every_source_must_have_been_read(bare, broken, state_):
    bare.storages.append({**bare.storages[0], "storage": "second", "datastore": "vault2"})
    bare.pbs.sync.append(sync("second", **{"remote-store": "vault2"}))
    bare.pbs.snapshots[("vault2", "")] = []
    put(bare, "copy-s3", snap(300, P))
    if broken:
        bare.pbs.broken["/admin/datastore/vault2/snapshots"] = broken
    assert said(bare(), "vm/300")[COPY][1] == state_


def test_a_storage_of_the_cluster_on_the_copy(bare):
    bare.storages.append({**bare.storages[0], "storage": "direct", "datastore": "copy-s3"})
    put(bare, "copy-s3", snap(300, P))
    assert said(bare(), "vm/300")[COPY] == (1, "not_in_source", None, None)


@pytest.mark.parametrize("last", [run(NOW - 600), run(P + HOUR, P + 2 * HOUR, "error")])
def test_what_the_job_does_changes_nothing(world, last):
    world.pbs.sync[0].update(last)
    assert said(world(), "vm/260")[COPY] == (2, "not_in_source", None, None)


def test_a_guest_that_exists_never_has_the_state_of_deleted_ones(bare):
    put(bare, "copy-s3", snap(240, P))
    g = next(g for g in bare()["guests"] if g["vmid"] == 240)
    assert [(c["state"], c["why"]) for c in g["copies"]][1] == ("unknown", "The source holds no backup of this guest to compare with")


def test_a_copy_of_a_copy_when_the_first_place_holds_it(bare):
    """The copy on the way lost it: it is still in vault, so it is not only in `third`."""
    chain(bare, snap(300, P))
    put(bare, "vault", snap(300, P))
    assert [c[0] for c in said(bare(), "vm/300").values()] == [1, 0, 1] and said(bare(), "vm/300")[THIRD][1] == "synced"


def test_one_of_two_copies_is_filled_by_another_place_too(bare):
    """What the shared copy holds may be another guest's, though the other copy shows that the number was one of this cluster's guests."""
    bare.pbs.sync += [sync("second", store="fourth"), sync("other", store="fourth", **{"remote-store": "vault2"})]
    put(bare, "copy-s3", snap(300, P))
    put(bare, "fourth", snap(300, P))
    d = bare()
    assert said(d, "vm/300")[COPY] == (1, "not_in_source", None, None)
    assert said(d, "vm/300")["pbs-a/fourth"][:2] == (None, "unknown")
