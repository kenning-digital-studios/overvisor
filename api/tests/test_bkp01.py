# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-01: the Backups page (app/backupview.py): coverage, the last run of each job, deleted guests, every state."""
import copy
import json

import pytest

from app import backupview as bv
from tests import pvemock

URL = "/api/v1/cluster/backups"
NIGHTLY, CRITICAL, WEEKLY, UPGRADE = (j["id"] for j in pvemock.load("backup_jobs"))
T0 = pvemock.load("backup_tasks")[0]["starttime"]


def page(c) -> dict:
    r = c.get(URL)
    assert r.status_code == 200, r.text
    return r.json()["data"]


def job(d: dict, jid: str) -> dict:
    return next(j for j in d["jobs"] if j["id"] == jid)


def last(d: dict, jid: str) -> dict:
    return job(d, jid)["last"]


def guest(d: dict, vmid: int) -> dict:
    return next(g for g in d["guests"] if g["vmid"] == vmid)


def part(cluster, node: str, vmid="") -> dict:
    return next(t for t in cluster.backup_tasks if t["node"] == node and t["id"] == str(vmid))


def fail(upstream, *paths, status=403):
    before = upstream.override
    upstream.override = lambda p, q: (status, {"data": None}) if any(p.endswith(x) for x in paths) else before(p, q) if before else None


# ---- the page on the example cluster ----

def test_the_shape_is_the_contracts(make):
    r = make(role="viewer").get(URL).json()
    assert set(r) == {"data", "fetched_at", "stale"}
    d = r["data"]
    assert set(d) == {"known", "why", "hours", "guests", "deleted", "jobs", "jobs_known", "jobs_why", "errors"}
    assert all(set(g) == {"vmid", "name", "node", "type", "template", "count", "late", "last", "jobs", "covered",
                          "late_why", "late_job", "due"} for g in d["guests"])
    assert all(g["last"] is None or set(g["last"]) == {"ctime", "size", "verified", "encrypted", "volid", "location"} for g in d["guests"])
    assert all(set(x) == {"vmid", "name", "count", "last", "node", "storage"} for x in d["deleted"])
    assert all(set(j) == {"id", "comment", "enabled", "schedule", "next_run", "storage", "mode", "all", "pool", "node", "exclude",
                          "guests", "last"} for j in d["jobs"])
    assert all(set(j["last"]) == {"state", "started", "ended", "upid", "why"} for j in d["jobs"])
    assert d["known"] and d["jobs_known"] and d["why"] is d["jobs_why"] is None and d["errors"] == [] and d["hours"] == 36


def test_the_example_shows_each_case(make):
    d = page(make())
    assert [g["vmid"] for g in d["guests"] if g["covered"] is False] == [291]
    assert [g["vmid"] for g in d["guests"] if g["late"]] == [290, 291]
    assert guest(d, 291)["last"] is None and guest(d, 291)["count"] == 0
    assert [g["vmid"] for g in d["guests"] if (g["last"] or {}).get("verified") == "failed"] == [236]
    assert guest(d, 218)["last"]["verified"] is None  # not verified yet is not "ok"
    assert guest(d, 245)["last"]["encrypted"] is True and guest(d, 218)["last"]["encrypted"] is False
    assert [(x["vmid"], x["name"], x["count"]) for x in d["deleted"]] == [(226, "intranet1", 3), (239, None, 1)]
    assert [last(d, j)["state"] for j in (NIGHTLY, CRITICAL, WEEKLY, UPGRADE)] == ["ok", "failed", "unknown", "unknown"]
    assert last(d, CRITICAL)["why"] == "node1: job errors" and ":290:" in last(d, CRITICAL)["upid"]


def test_the_ops01_backups_are_among_the_generated_ones():
    rows = {r["volid"]: r for r in pvemock.load("backup_content")}
    for r in pvemock.SYN["content"]["backup-a"]:
        assert {k: rows[r["volid"]][k] for k in r} == r


@pytest.mark.parametrize("role,status", [("viewer", 200), ("admin", 200), (None, 401)])
def test_any_signed_in_role(make, role, status):
    assert make(role=role).get(URL).status_code == status


def test_read_only_and_only_the_listing_uses_the_ops_token(make, upstream):
    page(make())
    assert all(r.method == "GET" for r in upstream.calls)
    assert upstream.writes and all(r.url.path.endswith("/content") and dict(r.url.params) == {"content": "backup"} for r in upstream.writes)


def test_no_key_and_no_command_line_leaves_the_api(make):
    text = make().get(URL).text
    assert "encryption-key" not in text and "notes-template" not in text and "starting new backup job" not in text


# ---- the tile and the page ----

def test_the_tile_and_the_page_agree(make, upstream, clock):
    def compare(c):
        tile = c.get("/api/v1/cluster/overview").json()["data"]["backups"]
        d = page(c)
        assert tile["known"] == d["known"] and tile["hours"] == d["hours"]
        assert {s["vmid"]: s["last"] for s in tile["stale"]} == {g["vmid"]: (g["last"] or {}).get("ctime") for g in d["guests"] if g["late"]}
        return {g["vmid"] for g in d["guests"] if g["late"]}
    assert compare(make()) == {290, 291}
    clock.t += 86400  # a day without a backup: everything is late but the templates
    late = compare(make())
    assert len(late) == 27 and not late & {901, 902, 314}  # LXC-01: 25 VMs and 5 containers; 314 is the container template
    assert compare(make(writes=False)) == set()


def test_one_listing_serves_both(make, upstream):
    c = make()
    c.get("/api/v1/cluster/overview")
    n = len(upstream.writes)
    page(c)
    assert len(upstream.writes) == n


def test_templates_are_listed_and_never_late(make, upstream):
    upstream.cluster.content["backup-a"] = [r for r in upstream.cluster.content["backup-a"] if r["vmid"] != 901]
    g = guest(page(make()), 901)
    assert g["template"] is True and g["late"] is False and g["last"] is None and g["covered"] is True


# ---- states in which something is not known ----

def test_without_an_ops_token_nothing_is_called_fresh(make):
    d = page(make(writes=False))
    assert d["known"] is False and "ops token" in d["why"]
    assert all(g["last"] is None and g["count"] == 0 for g in d["guests"]) and d["deleted"] == []
    assert d["jobs_known"] and last(d, CRITICAL)["state"] == "failed"  # the jobs need no ops token


def test_one_storage_unreadable_is_named(make, upstream):
    fail(upstream, "/nodes/node3/storage/local/content")
    d = page(make())
    assert d["known"] is True and [e["storage"] for e in d["errors"]] == ["local"] and "node3" in d["errors"][0]["error"]


def test_no_storage_readable_is_unknown(make, upstream):
    fail(upstream, "/content")
    d = page(make())
    assert d["known"] is False and d["why"] == "No backup storage could be read"
    assert {e["storage"] for e in d["errors"]} == {"backup-a", "local"}


def test_a_node_that_is_offline_hides_its_local_backups_and_says_so(make, upstream):
    next(r for r in upstream.cluster.resources if r["type"] == "node" and r["node"] == "node4")["status"] = "offline"
    d = page(make())
    assert d["errors"] == [{"storage": "local", "error": "node4 is offline: the backups on it are not shown"}]
    assert last(d, NIGHTLY)["state"] == "unknown" and "node4 is offline" in last(d, NIGHTLY)["why"]


def test_no_jobs(make, upstream):
    upstream.cluster.backup_jobs, upstream.cluster.not_backed_up = [], [
        {"vmid": r["vmid"], "type": r["type"]} for r in upstream.cluster.resources if r["type"] in ("qemu", "lxc")]
    d = page(make())
    assert d["jobs"] == [] and d["jobs_known"] is True and d["jobs_why"] is None
    assert all(g["covered"] is False and g["jobs"] == [] for g in d["guests"])
    assert not [r for r in upstream.calls if r.url.path.endswith("/log")]


def test_jobs_unreadable(make, upstream):
    fail(upstream, "/cluster/backup")
    d = page(make())
    assert d["jobs_known"] is False and d["jobs_why"] == bv.NO_JOBS_READ and d["jobs"] == []
    assert guest(d, 291)["covered"] is False and guest(d, 218)["covered"] is True  # Proxmox still says who is covered


def test_coverage_unreadable_is_null_not_our_own_guess(make, upstream):
    fail(upstream, "/not-backed-up")
    d = page(make())
    assert d["jobs_known"] is True and d["jobs_why"] == bv.NO_COVER_READ
    assert all(g["covered"] is None for g in d["guests"]) and guest(d, 218)["jobs"] == [NIGHTLY]


def test_task_lists_unreadable(make, upstream):
    fail(upstream, *(f"/nodes/{n}/tasks" for n in pvemock.NODES))
    d = page(make())
    assert {j["last"]["state"] for j in d["jobs"]} == {"unknown"} and "could not be read" in last(d, NIGHTLY)["why"]


def test_one_nodes_task_list_unreadable(make, upstream):
    fail(upstream, "/nodes/node5/tasks")
    d = page(make())
    assert last(d, NIGHTLY)["state"] == "unknown" and "node5 could not be read" in last(d, NIGHTLY)["why"]
    assert last(d, CRITICAL)["state"] == "failed"  # what is known to have failed has failed


def test_the_history_is_asked_of_the_online_nodes_and_not_of_cluster_tasks(make, upstream):
    next(r for r in upstream.cluster.resources if r["type"] == "node" and r["node"] == "node4")["status"] = "offline"
    page(make())
    asked = [r for r in upstream.calls if r.url.path.endswith("/tasks") and r not in earlier_reads(upstream)]
    assert sorted(r.url.path.split("/")[-2] for r in asked) == ["node1", "node2", "node3", "node5"]
    assert all(dict(r.url.params) == {"typefilter": "vzdump", "source": "all", "limit": "100"} and r not in upstream.writes for r in asked)
    assert not [r for r in upstream.calls if "/node4/" in r.url.path]


# ---- coverage: our lists against Proxmox's rules ----

def proxmox_included(j: dict, guests: list[dict]) -> set[int]:
    """get_included_guests of PVE/VZDump.pm, written after its Perl and not after app/backupview.py."""
    ids = {g["vmid"]: g["node"] for g in guests}
    if j.get("pool"):
        picked = [g["vmid"] for g in guests if g.get("pool") == j["pool"]]
    elif j.get("vmid"):
        picked = [int(x) for x in str(j["vmid"]).split(",")]
    elif j.get("all"):
        out = [int(x) for x in str(j.get("exclude") or "").split(",") if x]
        picked = [v for v in ids if v not in out]
    else:
        return set()
    return {v for v in picked if v in ids and not (j.get("node") and j["node"] != ids[v])}


def proxmox_not_backed_up(jobs: list[dict], guests: list[dict]) -> list[dict]:
    """guests_not_in_backup of PVE/API2/Cluster/BackupInfo.pm: it does not look at `enabled`, nor at templates."""
    inc = set().union(*(proxmox_included(j, guests) for j in jobs))
    return [{"vmid": g["vmid"], "name": g["name"], "type": g["type"]} for g in guests if g["vmid"] not in inc]


JOBS = {
    "all": [{"id": "a", "all": 1}],
    "all but some": [{"id": "a", "all": 1, "exclude": "205,901"}],
    "a list": [{"id": "a", "vmid": "205,210"}, {"id": "b", "vmid": "218"}],
    "a list on one node": [{"id": "a", "vmid": "205,210,218", "node": "node2"}],
    "a pool": [{"id": "a", "pool": "shop"}],
    "a pool on one node": [{"id": "a", "pool": "shop", "node": "node1"}],
    "all on one node": [{"id": "a", "all": 1, "node": "node5", "exclude": "210"}],
    "a deleted guest in the list": [{"id": "a", "vmid": "205,777"}],
    "overlapping": [{"id": "a", "all": 1, "node": "node1"}, {"id": "b", "vmid": "290,205"}, {"id": "c", "pool": "shop"}],
    "none": [],
}


@pytest.mark.parametrize("jobs", JOBS.values(), ids=JOBS.keys())
def test_our_lists_and_not_backed_up_agree(make, upstream, jobs):
    rows = [r for r in upstream.cluster.resources if r["type"] in ("qemu", "lxc")]
    for r in rows:
        if r["vmid"] in (218, 251, 252):
            r["pool"] = "shop"
    upstream.cluster.backup_jobs = [{"storage": "backup-a", "schedule": "20:00", "enabled": 1, **j} for j in jobs]
    upstream.cluster.not_backed_up = proxmox_not_backed_up(jobs, rows)
    d = page(make())
    for g in d["guests"]:
        assert g["covered"] == bool(g["jobs"]), g
    for j in jobs:
        assert job(d, j["id"])["guests"] == sorted(proxmox_included(j, rows)) == [g["vmid"] for g in d["guests"] if j["id"] in g["jobs"]]


def test_the_examples_not_backed_up_is_what_proxmox_would_say(upstream):
    rows = [r for r in upstream.cluster.resources if r["type"] in ("qemu", "lxc")]
    assert [x["vmid"] for x in proxmox_not_backed_up(upstream.cluster.backup_jobs, rows)] == [x["vmid"] for x in upstream.cluster.not_backed_up]


def test_a_disabled_job_covers_nobody_here_though_proxmox_counts_it(make, upstream):
    upstream.cluster.backup_jobs.append({"id": "off", "enabled": 0, "vmid": "291", "schedule": "21:00", "next-run": T0 + 90000})
    upstream.cluster.not_backed_up = []
    d = page(make())
    assert guest(d, 291)["jobs"] == [] and guest(d, 291)["covered"] is True
    assert job(d, "off")["guests"] == [] and job(d, "off")["next_run"] is None and job(d, "off")["enabled"] is False


# ---- the last run ----

def test_two_jobs_in_the_same_second_with_empty_ids_are_told_apart(make, upstream):
    # node1 now has two guests of the second job, so its task has an empty id like the nightly one's
    j = next(j for j in upstream.cluster.backup_jobs if j["id"] == CRITICAL)
    j["vmid"] = "245,290,291"
    for t in upstream.cluster.backup_tasks:
        t["log"] = [x.replace("vzdump 245 290 ", "vzdump 245 290 291 ") for x in t["log"]]
        if t["id"] == "290":
            t["id"], t["upid"] = "", t["upid"].replace(":290:", "::")
    d = page(make())
    assert last(d, NIGHTLY)["state"] == "ok" and last(d, CRITICAL)["state"] == "failed"


def test_one_failed_node_fails_the_job(make, upstream):
    t = part(upstream.cluster, "node4")
    t["status"] = "job errors"
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "failed" and x["why"] == "node4: job errors" and x["upid"] == t["upid"] and x["started"] == T0


def test_running(make, upstream):
    t = part(upstream.cluster, "node5")
    del t["endtime"], t["status"]
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "running" and x["ended"] is None and x["upid"] == t["upid"]


def test_a_failed_part_wins_over_a_running_one(make, upstream):
    t = part(upstream.cluster, "node5")
    del t["endtime"], t["status"]
    part(upstream.cluster, "node1")["status"] = "job errors"
    assert last(page(make()), NIGHTLY)["state"] == "failed"


def test_warnings_are_ok_and_said(make, upstream):
    part(upstream.cluster, "node2")["status"] = "WARNINGS: 2"
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "ok" and x["why"] == "node2: finished with warnings"


@pytest.mark.parametrize("status", ["unexpected status", "", None])
def test_an_unrecorded_end_is_unknown(make, upstream, status):
    part(upstream.cluster, "node2")["status"] = status
    assert last(page(make()), NIGHTLY)["state"] == "unknown"


def test_jobs_with_the_same_settings_are_never_guessed(make, upstream):
    twin = copy.deepcopy(next(j for j in upstream.cluster.backup_jobs if j["id"] == NIGHTLY)) | {"id": "twin", "schedule": "20:00", "comment": "x"}
    upstream.cluster.backup_jobs.append(twin)
    d = page(make())
    for j in (NIGHTLY, "twin"):
        assert last(d, j)["state"] == "unknown" and "same settings" in last(d, j)["why"]
    assert last(d, CRITICAL)["state"] == "failed"


def test_jobs_that_differ_only_in_what_they_keep_are_told_apart(make, upstream):
    twin = copy.deepcopy(next(j for j in upstream.cluster.backup_jobs if j["id"] == NIGHTLY)) | {"id": "monthly", "prune-backups": {"keep-monthly": "12"}}
    upstream.cluster.backup_jobs.append(twin)
    d = page(make())
    assert last(d, NIGHTLY)["state"] == "ok" and last(d, "monthly")["state"] == "unknown"


def test_a_job_changed_since_its_run_has_no_known_run(make, upstream):
    next(j for j in upstream.cluster.backup_jobs if j["id"] == NIGHTLY)["storage"] = "backup-b-enc"
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "unknown" and "present settings" in x["why"]


def test_a_backup_started_by_hand_is_not_a_run_of_the_job(make, upstream):
    t = copy.deepcopy(part(upstream.cluster, "node2"))
    t.update(upid=t["upid"].replace("00006001", "00006099"), starttime=T0 + 7200, endtime=T0 + 7300, status="job errors",
             log=[x.replace("--quiet 1 ", "") for x in t["log"]])
    upstream.cluster.backup_tasks.append(t)
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "ok" and x["started"] == T0


def test_a_later_run_that_cannot_be_named_makes_it_unknown(make, upstream):
    """An older good run must not stand for a newer one whose job is not known."""
    t = copy.deepcopy(part(upstream.cluster, "node2"))
    t.update(upid=t["upid"].replace("00006001", "00006099"), starttime=T0 + 7200, endtime=T0 + 7300, status="got timeout",
             log=["INFO: trying to get global lock - waiting...", "ERROR: can't acquire lock"])
    upstream.cluster.backup_tasks.append(t)
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "unknown" and "node2" in x["why"]


def test_a_task_that_still_waits_for_the_lock_is_asked_again(make, upstream, clock):
    t = part(upstream.cluster, "node2")
    end, status, log = t.pop("endtime"), t.pop("status"), t["log"]
    t["log"] = ["INFO: trying to get global lock - waiting..."]
    c = make()
    x = last(page(c), NIGHTLY)
    assert x["state"] == "unknown" and "waits" in x["why"]
    t.update(endtime=end, status=status, log=log)
    clock.t += 31
    assert last(page(c), NIGHTLY)["state"] == "ok"


def test_an_unreadable_log_is_unknown_not_ok(make, upstream):
    fail(upstream, part(upstream.cluster, "node3")["upid"] + "/log", status=400)
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "unknown" and "node3" in x["why"]


def test_a_missing_part_is_unknown(make, upstream):
    upstream.cluster.backup_tasks.remove(part(upstream.cluster, "node5"))
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "unknown" and "node5" in x["why"] and x["started"] == T0


def only_an_earlier_task(monkeypatch, *nodes, at=T0 - 30 * 86400):
    """Each node's other history is one old task that is no backup (or none, on nodes not named)."""
    monkeypatch.setitem(pvemock.SYN, "tasks", {n: [
        {"upid": f"UPID:{n}:00000123:00A00000:{at:08X}:qmstart:218:root@pam:", "node": n, "type": "qmstart", "id": "218", "user": "root@pam",
         "starttime": at, "endtime": at + 5, "status": "OK"}] for n in nodes or pvemock.NODES})


def one_guest_job(c) -> None:
    """The second job has mail1 on node2 only, and its run left one task there."""
    next(j for j in c.backup_jobs if j["id"] == CRITICAL)["vmid"] = "245"
    c.backup_tasks.remove(part(c, "node1", 290))
    for t in c.backup_tasks:
        t["log"] = [s.replace("vzdump 245 290 ", "vzdump 245 ") for s in t["log"]]


def earlier_reads(upstream) -> list:
    return [r for r in upstream.calls if r.url.path.endswith("/tasks") and "typefilter" not in dict(r.url.params)]


def test_a_part_that_dropped_out_of_the_history_makes_the_run_unknown(make, upstream, monkeypatch):
    """render1 failed on node1 and has moved since; node1's history was cut and has dropped that part. Nothing there shows
    it, and node1 has no guest of the job: the run must not be "ok"."""
    c = upstream.cluster
    c.backup_tasks.remove(part(c, "node1", 290))
    next(r for r in c.resources if r.get("vmid") == 290)["node"] = "node2"
    c.backup_tasks.remove(part(c, "node1"))
    only_an_earlier_task(monkeypatch, "node2", "node3", "node4", "node5")
    x = last(page(make()), CRITICAL)
    assert x["state"] == "unknown" and "node1" in x["why"] and "could be missing" in x["why"] and x["started"] == T0
    # node1 holds tasks, but all from after the run began: no proof
    only_an_earlier_task(monkeypatch, "node1", at=T0 + 60)
    assert last(page(make()), CRITICAL)["state"] == "unknown"
    # a task that began before the run and ended after it is no proof either
    only_an_earlier_task(monkeypatch)
    pvemock.SYN["tasks"]["node1"][0].update(starttime=T0 - 60, endtime=T0 + 60)
    assert last(page(make()), CRITICAL)["state"] == "unknown"


def test_a_history_that_goes_back_further_proves_that_nothing_is_missing(make, upstream, monkeypatch):
    one_guest_job(upstream.cluster)
    only_an_earlier_task(monkeypatch)
    assert last(page(make()), CRITICAL)["state"] == "ok"
    reads = earlier_reads(upstream)
    assert sorted(r.url.path.split("/")[-2] for r in reads) == ["node1", "node3", "node4", "node5"]  # node2 has its part
    assert all(dict(r.url.params) == {"source": "archive", "until": str(T0 - 1), "limit": "20"} and r not in upstream.writes for r in reads)


def test_the_proof_is_cached_and_asked_again_with_the_tasks(make, upstream, monkeypatch, clock):
    one_guest_job(upstream.cluster)
    only_an_earlier_task(monkeypatch)
    c = make()
    assert last(page(c), CRITICAL)["state"] == "ok"
    page(c)
    assert len(earlier_reads(upstream)) == 4
    clock.t += 31
    only_an_earlier_task(monkeypatch, "node2", "node3", "node4")  # node5's history is cut meanwhile
    x = last(page(c), CRITICAL)
    assert x["state"] == "unknown" and "node5" in x["why"]


def test_an_unreadable_proof_is_no_proof(make, upstream, monkeypatch):
    one_guest_job(upstream.cluster)
    only_an_earlier_task(monkeypatch)
    upstream.override = lambda p, q: (403, {"data": None}) if p == "/nodes/node4/tasks" and "until" in q else None
    x = last(page(make()), CRITICAL)
    assert x["state"] == "unknown" and "node4" in x["why"]


def test_an_old_run_without_proof_does_not_hide_a_newer_one_with_it(make, upstream, monkeypatch):
    c = upstream.cluster
    one_guest_job(c)
    old = T0 - 5 * 86400
    log = ["INFO: starting new backup job: vzdump 210 --quiet 1 --mode stop --storage backup-b-enc --notes-template '{{guestname}} weekly'"]
    next(j for j in c.backup_jobs if j["id"] == WEEKLY)["vmid"] = "210"
    c.backup_tasks += [t | {"id": "210", "log": log} for t in backups_by("root@pam", "node5", old, 1)]
    only_an_earlier_task(monkeypatch, at=T0 - 86400)  # the nodes' history begins between the two runs
    d = page(make())
    assert last(d, CRITICAL)["state"] == "ok"
    assert last(d, WEEKLY)["state"] == "unknown" and "could be missing" in last(d, WEEKLY)["why"]


def backups_by(user: str, node: str, start: int, n: int = 100, log=()) -> list[dict]:
    """n other backup tasks on a node, one a minute from `start`."""
    return [{"upid": f"UPID:{node}:{0x700000 + start % 9973 + i:08X}:00A00000:{start + 60 * i:08X}:vzdump:218:{user}:", "node": node,
             "type": "vzdump", "id": "218", "user": user, "starttime": start + 60 * i, "endtime": start + 60 * i + 30, "status": "OK",
             "log": list(log)} for i in range(n)]


def test_a_full_task_list_that_no_longer_reaches_the_run_is_unknown(make, upstream, monkeypatch):
    """A failed part may have dropped out, on a node that has no guest of the job now."""
    only_an_earlier_task(monkeypatch)
    c = upstream.cluster
    one_guest_job(c)
    kept = list(c.backup_tasks)
    assert last(page(make()), CRITICAL)["state"] == "ok"
    c.backup_tasks = kept + backups_by("admin@pve", "node4", T0 + 3600)
    x = last(page(make()), CRITICAL)
    assert x["state"] == "unknown" and "node4 no longer goes back" in x["why"]
    c.backup_tasks = kept + backups_by("admin@pve", "node4", T0 + 3600, 98)  # with the nightly run 99: a list that is not full holds everything
    assert last(page(make()), CRITICAL)["state"] == "ok"
    # it started before the run but ended after it: what dropped out may have ended in between
    long = backups_by("admin@pve", "node4", T0 + 3600)
    long[0]["starttime"] = T0 - 60
    c.backup_tasks = kept + long
    assert last(page(make()), CRITICAL)["state"] == "unknown"


def test_a_weekly_run_is_found_behind_many_other_tasks(make, upstream, monkeypatch):
    only_an_earlier_task(monkeypatch)
    c = upstream.cluster
    old = T0 - 5 * 86400
    log = ["INFO: starting new backup job: vzdump 205 210 --quiet 1 --mode stop --storage backup-b-enc --notes-template '{{guestname}} weekly'"]
    c.backup_tasks += [t | {"id": "205", "log": log} for n in ("node3", "node5") for t in backups_by("root@pam", n, old, 1)]
    c.backup_tasks += backups_by("root@pam", "node3", T0 - 86400, 70, ["INFO: starting new backup job: vzdump 218 --storage backup-a"])
    next(j for j in c.backup_jobs if j["id"] == WEEKLY)["schedule"] = "tue 20:00"  # when that run began: none is missing since
    x = last(page(make()), WEEKLY)
    assert x["state"] == "ok" and x["started"] == old


def test_logs_are_read_only_as_far_back_as_needed(make, upstream, monkeypatch):
    only_an_earlier_task(monkeypatch)
    c = upstream.cluster
    c.backup_jobs = [j for j in c.backup_jobs if j["id"] != WEEKLY]  # its run is nowhere; the disabled job is not waited for
    c.backup_tasks += [t for n in pvemock.NODES[:3] for t in backups_by("root@pam", n, T0 - 86400, 90)]
    d = page(make())
    assert last(d, NIGHTLY)["state"] == "ok" and last(d, CRITICAL)["state"] == "failed"
    assert len([r for r in upstream.calls if r.url.path.endswith("/log")]) == bv.BATCH


def test_the_number_of_logs_is_bounded(make, upstream, monkeypatch):
    only_an_earlier_task(monkeypatch)
    monkeypatch.setattr(bv, "MAX_LOGS", 80)
    c = upstream.cluster
    byhand = ["INFO: starting new backup job: vzdump 218 --storage backup-a"]
    c.backup_tasks += [t for n in ("node1", "node2") for t in backups_by("root@pam", n, T0 - 86400, 90, byhand)]
    d = page(make())
    assert len([r for r in upstream.calls if r.url.path.endswith("/log")]) == 80
    assert last(d, NIGHTLY)["state"] == "ok" and last(d, WEEKLY)["state"] == "unknown"  # found before the bound; not found
    # the bound falls inside the run: a part that was not looked at may have failed
    c.backup_tasks = [t for t in c.backup_tasks if t["starttime"] == T0] + [
        t for n in ("node1", "node2") for t in backups_by("root@pam", n, T0 + 3600, 38, byhand)]
    assert last(page(make()), NIGHTLY)["state"] == "unknown"


def test_logs_are_read_once_with_the_read_token(make, upstream, clock):
    c = make()
    page(c)
    logs = [r for r in upstream.calls if r.url.path.endswith("/log")]
    assert {r.url.path.split("/")[-2] for r in logs} >= {t["upid"] for t in upstream.cluster.backup_tasks}
    assert all(dict(r.url.params) == {"start": "0", "limit": "20"} and r not in upstream.writes for r in logs)
    clock.t += 40
    page(c)
    assert len([r for r in upstream.calls if r.url.path.endswith("/log")]) == len(logs)


# ---- small parts ----

def test_the_command_line_is_read_as_proxmox_writes_it():
    got = bv.parse_command("vzdump 205 210 --notes-template 'it'\"'\"'s {{guestname}}' --prune-backups 'keep-last=3' --exclude-path /tmp "
                           "--exclude-path '/var/a b' --all 0")
    assert got == {"vmid": "205,210", "notes-template": "it's {{guestname}}", "prune-backups": "keep-last=3",
                   "exclude-path": ["/tmp", "/var/a b"], "all": "0"}
    assert bv.parse_command("vzdump --notes-template 'open") is None and bv.parse_command("vzdump 1 --quiet") is None


def test_settings_of_a_job_and_of_a_log_compare_equal():
    a = {"id": "x", "enabled": 1, "schedule": "1:00", "prune-backups": {"keep-last": 3}, "fleecing": {"enabled": 1, "storage": "local-lvm"},
         "all": True, "exclude": "205", "comment": "c"}
    b = bv.parse_command("vzdump --prune-backups keep-last=3 --fleecing 1,storage=local-lvm --exclude 205 --all 1 --quiet 1 --mode snapshot")
    assert bv.core(a) == bv.core(b) and bv.extras(a) == bv.extras(b)


@pytest.mark.parametrize("notes,templates,name", [
    ("intranet1", [], "intranet1"), ("intranet1 nightly", ["{{guestname}} nightly"], "intranet1"),
    ("intranet1 nightly", [], None), ("before the upgrade", ["{{guestname}} nightly"], None), (None, [], None), ("", ["{{guestname}}"], None),
    ("acme-lab: wiki1 (240)", ["{{cluster}}: {{guestname}} ({{vmid}})"], "wiki1"), ("<b>x</b>", ["{{guestname}}"], None)])
def test_a_deleted_guests_name(notes, templates, name):
    assert bv.name_from_notes(notes, templates) == name


def test_a_locations_name():
    from app.clusterview import location_name
    from app.content import backup_locations
    pbs = {"type": "pbs", "server": "10.20.30.34", "datastore": "store1"}
    sts = [{"storage": "a", **pbs}, {"storage": "b", **pbs, "namespace": "lab"}, {"storage": "nfs1", "type": "nfs"}]
    assert [location_name(x, None) for x in backup_locations(sts)] == ["store1 on 10.20.30.34", "store1/lab on 10.20.30.34", "nfs1"]
    assert [location_name(x, None) for x in backup_locations(sts, (("Offsite", ("a", "b")),))] == ["Offsite", "nfs1"]
    assert location_name(backup_locations([{"storage": "local", "type": "dir"}])[0], "node2") == "local on node2"


def test_a_local_storage_that_is_the_same_directory_everywhere_counts_once(make):
    # the mock gives the same `local` volumes on all five nodes: 4 on PBS and 1 file, not 4 + 5
    assert guest(page(make()), 218)["count"] == 5


def test_every_call_exists_in_proxmox_with_these_parameters(make, upstream):
    from tests.apidoc import properties, template_of
    page(make())
    for r in upstream.calls:
        props, _ = properties(template_of(r.url.path[len("/api2/json"):]), "GET")
        assert set(dict(r.url.params)) <= set(props), r.url
    assert "UPID" not in json.dumps([str(r.url) for r in upstream.writes])


# ---- after the review; its own tests are in test_bkp01_review.py ----

def analyze_reads(upstream) -> list:
    return [r for r in upstream.calls if r.url.path.endswith("/schedule-analyze")]


def log_reads(upstream) -> list:
    return [r for r in upstream.calls if r.url.path.endswith("/log")]


def test_a_later_run_for_other_guests_that_fits_no_job_says_nothing_about_this_one(make, upstream, monkeypatch):
    only_an_earlier_task(monkeypatch)
    log = ["INFO: starting new backup job: vzdump 291 --quiet 1 --mode stop --storage backup-b-enc"]
    upstream.cluster.backup_tasks += [t | {"id": "291", "log": log} for t in backups_by("root@pam", "node1", T0 + 7200, 1)]
    assert last(page(make()), NIGHTLY)["state"] == "ok"  # it leaves 291 out


def test_a_later_stray_run_is_seen_although_the_job_moved_to_another_node(make, upstream, monkeypatch):
    """The job was limited to another node for one run: no guest of it is there now."""
    only_an_earlier_task(monkeypatch)
    one_guest_job(upstream.cluster)
    log = ["INFO: starting new backup job: vzdump 245 --quiet 1 --node node4 --mode snapshot --storage backup-a-enc --notes-template '{{guestname}}'"]
    upstream.cluster.backup_tasks += [t | {"id": "", "log": log} for t in backups_by("root@pam", "node4", T0 + 7200, 1)]
    x = last(page(make()), CRITICAL)
    assert x["state"] == "unknown" and "node4" in x["why"] and "fits no" in x["why"]


def test_a_disabled_job_is_not_ok_when_a_later_log_cannot_be_read(make, upstream, clock):
    next(j for j in upstream.cluster.backup_jobs if j["id"] == NIGHTLY)["enabled"] = 0
    assert last(page(make()), NIGHTLY)["state"] == "ok"
    t = copy.deepcopy(part(upstream.cluster, "node2"))
    t.update(upid=t["upid"].replace("00006001", "00006099"), starttime=T0 + 7200, endtime=T0 + 7300, log=["INFO: something else"])
    upstream.cluster.backup_tasks.append(t)
    assert last(page(make()), NIGHTLY)["state"] == "unknown"


def test_when_the_next_run_was_due(make, upstream, clock):
    due = T0 + 86400
    clock.t += due + bv.LATE_S - clock.wall()
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "ok"
    clock.t += 40
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "unknown" and x["why"] == "The next run was due at 2026-10-05 20:00 UTC, and none was found" and x["started"] == T0
    # what failed has failed, and the missing run is said too
    x = last(page(make()), CRITICAL)
    assert x["state"] == "failed" and x["why"] == "node1: job errors; the next run was due at 2026-10-05 20:00 UTC, and none was found"


def test_the_schedule_is_asked_once_with_the_read_token(make, upstream, clock):
    c = make()
    page(c)
    asked = analyze_reads(upstream)
    assert [dict(r.url.params) for r in asked] == [{"schedule": "20:00", "starttime": str(T0), "iterations": "1"}] * len(asked)
    assert 1 <= len(asked) <= 2 and not [r for r in asked if r in upstream.writes]  # two jobs, the same question
    clock.t += 31
    page(c)
    assert len(analyze_reads(upstream)) == len(asked)


@pytest.mark.parametrize("answer", [(403, {"data": None}), (500, {"data": None}), (200, {"data": None}), (200, {"data": [{}]}),
                                    (200, {"data": [{"timestamp": "soon"}]}), (200, {"data": [{"timestamp": T0}]}), (200, {"data": ["x"]})])
def test_a_schedule_that_cannot_be_checked_is_not_ok(make, upstream, answer):
    upstream.override = lambda p, q: answer if p.endswith("/schedule-analyze") else None
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "unknown" and "could not be read" in x["why"]


def test_a_schedule_that_has_no_next_run_misses_none(make, upstream, clock):
    upstream.override = lambda p, q: (200, {"data": []}) if p.endswith("/schedule-analyze") else None
    clock.t += 10 * 86400
    assert last(page(make()), NIGHTLY)["state"] == "ok"


@pytest.mark.parametrize("schedule", ["20:00&x=1", "20:00\n", "20:00;id", "../../nodes", "20:00%0a", "20:00?", "'20:00'", "a" * 129, "20:00 " * 5, "", None, "é", "1" * 6])
def test_a_schedule_with_other_characters_never_reaches_proxmox(make, upstream, schedule):
    next(j for j in upstream.cluster.backup_jobs if j["id"] == NIGHTLY)["schedule"] = schedule
    next(j for j in upstream.cluster.backup_jobs if j["id"] == CRITICAL)["schedule"] = "sun 02:00"
    x = last(page(make()), NIGHTLY)
    if schedule == "20:00\n":  # Proxmox trims it too
        assert x["state"] == "ok"
    else:
        assert x["state"] == "unknown" and "not understood" in x["why"]
    assert {dict(r.url.params)["schedule"] for r in analyze_reads(upstream)} <= {"20:00", "sun 02:00"}


@pytest.mark.parametrize("schedule", ["20:00", "sun 02:00", "mon..fri 22:30", "mon,wed,sat 1:00", "*/15", "*:0/5", "*-*-* 02:05", "sat *-1..7 15:00",
                                      "2026-*-1/2 3:00:00", "daily", "mon-fri 21:00 UTC", "8..17,22:0/15"])
def test_proxmoxs_schedules_are_accepted(schedule):
    from app.pve import SCHEDULE_RE
    assert SCHEDULE_RE.fullmatch(schedule)


def test_the_schedules_characters_pass_for_that_one_parameter_only():
    import asyncio
    import ssl

    from app.pve import SCHEDULE_PATH, PveClient
    c = PveClient(("https://10.20.0.21:8006",), "a@pve!b", "x", ssl.create_default_context())
    for path, params in (("/cluster/tasks", {"schedule": "sun 02:00"}), (SCHEDULE_PATH, {"starttime": "sun 02:00"}),
                         (SCHEDULE_PATH, {"schedule": "20:00&starttime=1"}), (SCHEDULE_PATH, {"schedule": "20:00\n"}),
                         (SCHEDULE_PATH + "/x", {"schedule": "20:00"}), (SCHEDULE_PATH, {"Schedule": "20:00"})):
        with pytest.raises(ValueError):
            asyncio.run(c.get(path, params))


def test_a_run_dated_in_the_future_is_not_ok():
    run = {"state": "ok", "started": T0 + 90000, "ended": T0 + 90100, "upid": "x", "why": None}
    assert bv.still_last(run, None, None, T0)["state"] == "unknown"


def test_a_run_that_outlasted_the_next_one_is_not_missed():
    run = {"state": "ok", "started": T0, "ended": T0 + 100000, "upid": "x", "why": None}
    assert bv.still_last(run, T0 + 86400, None, T0 + 100000 + bv.LATE_S)["state"] == "ok"
    assert bv.still_last(run, T0 + 86400, None, T0 + 100001 + bv.LATE_S)["state"] == "unknown"


def test_a_future_backup_does_not_hide_a_recent_one_and_tile_and_page_agree(make, upstream, clock):
    rows = upstream.cluster.content["backup-a"]
    future = int(clock.wall()) + 365 * 86400
    max((r for r in rows if r["vmid"] == 290), key=lambda r: r["ctime"])["ctime"] = future
    rows.append({**next(r for r in rows if r["vmid"] == 218), "volid": "backup-a:backup/vm/218/2027-10-05T00:00:00Z", "ctime": future})
    c = make()
    d = page(c)
    assert guest(d, 290)["late"] is True and guest(d, 290)["last"]["ctime"] == future
    assert guest(d, 218)["late"] is False and guest(d, 218)["last"]["ctime"] == future
    tile = c.get("/api/v1/cluster/overview").json()["data"]["backups"]
    assert {s["vmid"]: s["last"] for s in tile["stale"]} == {g["vmid"]: (g["last"] or {}).get("ctime") for g in d["guests"] if g["late"]}


def test_a_clock_a_little_ahead_is_still_fresh(make, upstream, clock):
    max((r for r in upstream.cluster.content["backup-a"] if r["vmid"] == 290), key=lambda r: r["ctime"])["ctime"] = int(clock.wall()) + 120
    assert guest(page(make()), 290)["late"] is False


def test_an_unfinished_snapshot_is_neither_counted_nor_the_last_and_not_a_deleted_guest(make, upstream, clock):
    rows = upstream.cluster.content["backup-a"]
    before = guest(page(make()), 290)
    for v in (290, 777):
        rows.append({**next(r for r in rows if r["vmid"] == 290), "vmid": v, "volid": f"backup-a:backup/vm/{v}/2026-10-05T08:00:00Z",
                     "ctime": int(clock.wall()) - 60, "size": 1})
    c = make()
    d = page(c)
    assert guest(d, 290) == before and 777 not in [x["vmid"] for x in d["deleted"]]
    assert 290 in [s["vmid"] for s in c.get("/api/v1/cluster/overview").json()["data"]["backups"]["stale"]]


@pytest.mark.parametrize("status,most", [(403, 40), (500, 100)])
def test_logs_that_fail_are_not_asked_again_and_again(make, upstream, monkeypatch, clock, status, most):
    only_an_earlier_task(monkeypatch)
    upstream.cluster.backup_tasks += [t for n in pvemock.NODES for t in backups_by("root@pam", n, T0 - 86400, 90)]
    fail(upstream, "/log", status=status)
    c = make()
    assert last(page(c), NIGHTLY)["state"] == "unknown"
    n = len(log_reads(upstream))
    assert n <= most
    clock.t += 31
    page(c)
    assert len(log_reads(upstream)) == n  # kept for some minutes
    upstream.override = None
    clock.t += bv.KEEP_FAILED
    assert last(page(c), NIGHTLY)["state"] == "ok"


def test_the_cache_does_not_grow_with_the_runs(make, upstream):
    c = make()
    page(c)
    caches = [x for x in __import__("gc").get_objects() if type(x).__name__ == "Cache" and hasattr(x, "_entries")]
    keys = {key for x in caches for key in x._entries}
    assert "view:backups_page" in keys and not [key for key in keys if "UPID" in key or key.startswith(("view:earlier", "view:vzdump:"))]


def test_a_missing_run_among_only_the_newest_tasks_is_said_so(make, upstream, monkeypatch):
    only_an_earlier_task(monkeypatch)
    upstream.cluster.backup_tasks += backups_by("admin@pve", "node4", T0 - 86400)
    assert "older ones were not looked at" in last(page(make()), WEEKLY)["why"]


def test_as_of_is_the_listings_time(make, clock):
    c = make()
    first = c.get(URL).json()["fetched_at"]
    clock.t += 200
    assert c.get(URL).json()["fetched_at"] == first  # the page was built again, from the listing of before
    clock.t += 200
    assert c.get(URL).json()["fetched_at"] == first + 400


def test_the_guests_own_page_names_the_nodes_it_does_not_read(make):
    d = make().get("/api/v1/vms/node2/218/backups").json()["data"]
    assert d["elsewhere"] == [{"storage": "local", "nodes": ["node1", "node3", "node4", "node5"]}]


def test_a_finished_backup_refreshes_the_page(make, upstream, clock):
    c = make()
    first = c.get(URL).json()["fetched_at"]
    clock.t += 20
    upid = upstream.cluster.new_task("node2", "vzdump", 218)
    for _ in range(6):
        c.get(f"/api/v1/tasks/node2/{upid}")
        clock.t += 1
    assert c.get(URL).json()["fetched_at"] > first + 20


# ---- after the second review, points A to C ----

def later_run(cluster, log: str, node: str = "node4", status: str = "job errors") -> None:
    cluster.backup_tasks += [t | {"id": "", "status": status, "log": [log]} for t in backups_by("root@pam", node, T0 + 7200, 1)]


POOL_RUN = "INFO: starting new backup job: vzdump --quiet 1 --pool old --mode snapshot --storage backup-a"


def test_a_later_run_for_a_pool_without_guests_now_does_not_leave_the_older_ok(make, upstream, monkeypatch):
    """The job was pointed at a pool, failed there and was changed back; the pool is gone."""
    only_an_earlier_task(monkeypatch)
    assert last(page(make()), NIGHTLY)["state"] == "ok"
    later_run(upstream.cluster, POOL_RUN)
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "unknown" and "node4 was for a pool that has no guests now" in x["why"]


def test_a_later_run_for_a_pool_that_still_has_other_guests_says_nothing(make, upstream, monkeypatch):
    only_an_earlier_task(monkeypatch)
    next(g for g in upstream.cluster.resources if g.get("vmid") == 291)["pool"] = "old"  # the nightly job leaves 291 out
    later_run(upstream.cluster, POOL_RUN)
    assert last(page(make()), NIGHTLY)["state"] == "ok"


@pytest.mark.parametrize("log, said", [
    ("INFO: starting new backup job: vzdump 210 --quiet 1 --mode stop --storage backup-x", "a later scheduled run on node4 backed up guests of this job"),
    (POOL_RUN, "a later scheduled run on node4 was for a pool that has no guests now"),
    ("INFO: something else", "the log of a backup task on node4 does not name its settings")])
def test_a_known_failure_is_not_hidden_by_a_later_doubtful_run(make, upstream, log, said):
    t = part(upstream.cluster, "node4")
    t["status"] = "job errors"
    later_run(upstream.cluster, log, status="OK")
    x = last(page(make()), NIGHTLY)
    assert x["state"] == "failed" and x["started"] == T0 and x["upid"] == t["upid"]
    assert x["why"].startswith("node4: job errors; ") and said in x["why"]


@pytest.mark.parametrize("data", [None, [{}], [{"timestamp": "soon"}], [{"timestamp": T0}]])
def test_an_unusable_answer_about_the_schedule_is_asked_again_after_five_minutes_only(make, upstream, clock, data):
    upstream.override = lambda p, q: (200, {"data": data}) if p.endswith("/schedule-analyze") else None
    c = make()
    page(c)
    n = len(analyze_reads(upstream))
    for _ in range(3):
        clock.t += 31
        assert last(page(c), NIGHTLY)["state"] == "unknown"
    assert len(analyze_reads(upstream)) == n
    clock.t += bv.KEEP_FAILED
    page(c)
    assert len(analyze_reads(upstream)) > n
