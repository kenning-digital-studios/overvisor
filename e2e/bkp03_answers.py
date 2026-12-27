# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-03: the answers of GET /cluster/backup-copies that the browser tests use (e2e/bkp03-answers.json), taken from the
route itself on the API tests' mock backup server. Run it from api/; it fails when the route answers something else now:

    python -m pytest -p tests.conftest ../e2e/bkp03_answers.py          compare
    WRITE=1 python -m pytest -p tests.conftest ../e2e/bkp03_answers.py  write the file anew
"""
import json
import os
from pathlib import Path

from tests.pbsmock import DAY, HOUR, NOW, Pbs, run, series, snap, sync
from tests.test_bkp02 import world  # noqa: F401 (the fixture)

FILE = Path(__file__).with_name("bkp03-answers.json")
START = 1794969000  # the sync's last run in the contract's example: after the night's backups


def down(w):
    w.pbs.broken[""] = "connect"


def refused(w):
    w.pbs.broken[""] = 401


def copy_forbidden(w):
    w.pbs.broken["/admin/datastore/copy-s3/snapshots"] = 403


def primary_unread(w):
    w.pbs.broken["/admin/datastore/vault/snapshots"] = 500


def primary_unread_no_copy(w):
    w.pbs.sync = []
    primary_unread(w)


def syncing(w):
    w.pbs.sync[0].update(run(NOW - 600))


def sync_failed(w):
    w.pbs.sync[0].update(run(START, START + 5400, "connection error"))


def sync_warnings(w):
    w.pbs.sync[0].update(run(START, START + 5400, "WARNINGS: 3"))


def namespaces(w):
    """The storages use the namespace acme/lab; the job copies the whole datastore."""
    for s in w.storages[:2]:
        s["namespace"] = "acme/lab"
    for store in ("vault", "copy-s3"):
        w.pbs.snapshots[(store, "acme/lab")] = w.pbs.snapshots[(store, "")]
        w.pbs.snapshots[(store, "")] = []


def copy_is_a_storage(w):
    w.storages.append({**w.storages[0], "storage": "offsite", "datastore": "copy-s3"})


def push_elsewhere(w):
    """The only sync sends the backups to a server that is not set up here."""
    w.pbs.remotes = [{"name": "site-b", "host": "10.20.0.99"}]
    w.pbs.sync = [sync("to-site-b", **{"store": "vault", "remote-store": "vault", "remote": "site-b", "sync-direction": "push"})]


def push_failed(w):
    push_elsewhere(w)
    w.pbs.sync[0].update(run(START, START + 5400, "connection error"))


def two_sources(w):
    """The storages moved to the datastore `vault2`: 205's newest backup is there, and the job from there to the copy failed."""
    w.storages.append({**w.storages[0], "storage": "backup-new", "datastore": "vault2"})
    w.pbs.usage.append({**w.pbs.usage[1], "store": "vault2"})
    w.pbs.sync.append(sync("vault2-to-s3", **{"remote-store": "vault2", **run(START, START + 60, "connection error")}))
    w.pbs.snapshots[("vault2", "")] = [snap(205, START - 6 * HOUR, verified="ok"), snap(205, START - HOUR, verified="ok")]


def copy_shared(w):
    """Another cluster's backups are synced into the same copy: a guest of the same number there cannot be told apart."""
    w.pbs.sync.append(sync("other-to-s3", **{"remote-store": "other"}))


def push_to_second(w):
    """The only sync sends the backups to a second server that is set up here."""
    second = Pbs()
    second.usage = [{**second.usage[1]}]
    second.verify, second.prune, second.sync = [], [], []
    second.gc = [second.gc[0]]
    second.snapshots = {("vault", ""): [*series(205, 1794423600, 1794942000, 7), *series(210, 1794510000, 1794942060 - DAY, 5)]}
    w.add_server(second)
    w.pbs.remotes = [{"name": "site-b", "host": "10.20.0.45"}]
    w.pbs.sync = [sync("to-second", **{"store": "vault", "remote-store": "vault", "remote": "site-b", "sync-direction": "push"})]


def second_down(w):
    """A second server is set up and does not answer: it may hold copies, and nothing else says so."""
    second = Pbs()
    second.broken[""] = "connect"
    w.add_server(second)


def pull_from_unknown(w):
    w.pbs.remotes = [{"name": "site-b", "host": "10.20.0.99"}]
    w.pbs.sync.append(sync("from-site-b", **{"store": "vault", "ns": "site-b", "remote-store": "vault", "remote": "site-b"}))


def no_collection(w):
    """`vault` has never had a garbage collection and has no schedule for one; PBS leaves `copy-s3` out."""
    w.pbs.gc = [{"store": "vault"}]


def no_collection_elsewhere(w):
    """PBS leaves a datastore out of its garbage collections that is no place of this cluster."""
    w.pbs.usage.append({**w.pbs.usage[1], "store": "spare"})


def failed_jobs(w):
    w.pbs.verify[0].update(run(1794965400, 1794967800, "verification failed - please check the log for details"))
    w.pbs.prune[0].update(run(1794971700, 1794971700, "unknown"))


def not_configured(w):
    w.servers = []


CASES = [down, refused, copy_forbidden, primary_unread, primary_unread_no_copy, syncing, sync_failed, sync_warnings, namespaces, copy_is_a_storage,
         push_elsewhere, push_failed, two_sources, copy_shared, push_to_second, second_down, pull_from_unknown, no_collection, no_collection_elsewhere, failed_jobs, not_configured]


def pytest_generate_tests(metafunc):
    if "case" in metafunc.fixturenames:
        metafunc.parametrize("case", CASES, ids=lambda f: f.__name__)


def test_the_route_still_answers_this(world, case):  # noqa: F811
    case(world)
    now = world()
    have = json.loads(FILE.read_text()) if FILE.exists() else {}
    if os.environ.get("WRITE"):
        have[case.__name__] = now
        FILE.write_text("{\n" + ",\n".join(f"{json.dumps(k)}: {json.dumps(have[k], ensure_ascii=False)}" for k in sorted(have)) + "\n}\n")
    assert have[case.__name__] == now
