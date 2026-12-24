# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-01, independent review: cases in which the page says that a job or a guest is fine and it is not. Each test failed
before the fix, and states what the answer should be."""
import copy

from tests.test_bkp01 import NIGHTLY, T0, guest, last, page, part


def later(cluster, node: str, change, status="job errors", after=7200) -> None:
    """A later scheduled run on `node`, like the nightly one but for its log."""
    t = copy.deepcopy(part(cluster, node))
    start = T0 + after
    t.update(upid=t["upid"].replace("00006001", "00006099").replace(f"{T0:08X}", f"{start:08X}"), starttime=start,
             endtime=start + 100, status=status, log=[change(x) for x in t["log"]])
    cluster.backup_tasks.append(t)


def test_a_run_whose_other_options_differ_is_not_this_jobs(make, upstream):
    """A job with the same guests, storage and mode but another retention ran and was deleted since. Its run is not a run of
    the job that is left, whose own last run is not known."""
    j = next(j for j in upstream.cluster.backup_jobs if j["id"] == NIGHTLY)
    j["prune-backups"] = {"keep-monthly": "12"}
    assert last(page(make()), NIGHTLY)["state"] == "unknown"


def test_a_later_failed_run_that_fits_no_job_does_not_leave_the_older_ok(make, upstream):
    """The job was pointed at another storage, failed there, and was changed back."""
    later(upstream.cluster, "node2", lambda x: x.replace("--storage backup-a", "--storage backup-x"))
    assert any("--storage backup-x" in x for x in upstream.cluster.backup_tasks[-1]["log"])
    assert last(page(make()), NIGHTLY)["state"] != "ok"


def test_a_job_that_has_not_run_for_ten_days_is_not_ok(make, clock):
    """Every evening at 20:00, and no task for ten days: the scheduler was down, or the job failed before its task began
    (PVE/Jobs.pm run_jobs records such a failure only on the node)."""
    clock.t += 10 * 86400
    x = last(page(make()), NIGHTLY)
    assert x["state"] != "ok" or x["why"]


def test_a_backup_dated_in_the_future_does_not_keep_a_guest_fresh(make, upstream, clock):
    """A node's clock was a year ahead when it wrote the backup: the guest would be fresh until then."""
    rows = [r for r in upstream.cluster.content["backup-a"] if r["vmid"] == 290]
    max(rows, key=lambda r: r["ctime"])["ctime"] = int(clock.wall()) + 365 * 86400
    assert guest(page(make()), 290)["late"] is True


def test_an_unfinished_pbs_snapshot_is_not_a_backup(make, upstream, clock):
    """Proxmox lists a snapshot that has no manifest yet, with size 1 (PVE/Storage/PBSPlugin.pm list_volumes)."""
    old = next(r for r in upstream.cluster.content["backup-a"] if r["vmid"] == 290)
    upstream.cluster.content["backup-a"].append({**old, "volid": "backup-a:backup/vm/290/2026-10-05T08:00:00Z", "ctime": int(clock.wall()) - 60, "size": 1})
    assert guest(page(make()), 290)["late"] is True
