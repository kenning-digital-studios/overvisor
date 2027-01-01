# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-01: the Backups page: every guest's backups, the backup jobs, and the backups of deleted guests. Read only.

    GET /api/v1/cluster/backups        any signed-in role; the shape is in api/README.md, "Backups"

Proxmox reads: `cluster/resources`, `storage`, `cluster/backup`, `cluster/backup-info/not-backed-up`,
`cluster/jobs/schedule-analyze`, each online node's `tasks?typefilter=vzdump` and the first lines of vzdump task logs with
the read token; the backup listing with the ops token, or where each person signs in to Proxmox as app/backuplists.py says (clusterview.backups). The Cluster tile shows this page's own cached
judgement (clusterview.backup_freshness), so the two cannot disagree.

Which guest is late (BKP-05): one that an enabled job selects and that has no backup since that job's last run began, once the
run has ended, or since a run was due that did not start. While a run goes on, the run before it is the one that counts. When no
such run is known, or not all of it, or no job selects the guest, a backup must not be older than BACKUP_FRESH_S (clusterview.lateness).
Proxmox does not say when a job's schedule was changed or the job was enabled, so what was seen of it is kept in memory (Seen).

Which job a run belongs to (read in Proxmox's source: PVE/Jobs/VZDump.pm, PVE/API2/VZDump.pm, PVE/VZDump.pm and
PVE/VZDump/Common.pm). A scheduled job starts one `vzdump` task per node, as root@pam with `quiet`. The task's id is a
VMID when the node has exactly one guest of the job, otherwise empty. The log holds

    INFO: starting new backup job: vzdump 205 210 --mode snapshot --quiet 1 --storage backup-a …

with every option of the job except its id: Proxmox leaves `job-id` out on purpose. (While another backup runs, the lines
"trying to get global lock - waiting..." come first.) So a run is tied to a job only when the options fit exactly one job;
otherwise the job's state is "unknown" with the reason.

A node answers its newest HISTORY backup tasks. Their logs are read newest first, only until the last run of every enabled job
is found, at most MAX_LOGS of them. A node that can't be asked, or whose history no longer goes back to the run, could hide a
failed part of it, so "ok" needs every node accounted for: it has a part of the run, or its history still holds a task that
ended before the run began. Proxmox drops the tasks that ended first, so then it has dropped none of the run. When the
backup tasks hold no such task, `tasks?until=<start>` asks for one of any type.

A job that fails before its task starts, or that no scheduler starts, leaves no task (PVE/Jobs.pm, run_jobs). So "ok" also
needs that no later run was due: Proxmox itself works out from the schedule when the next one was (`schedule-analyze`).
"""

from __future__ import annotations

import asyncio
import re
import shlex
from dataclasses import dataclass
from typing import Any

from fastapi import Request

from .backuplists import not_known
from .cache import Result
from .clusterview import BACKUP_FRESH_S, CLOCK_SLACK_S, NODE_RE, NOT_SAID, TTL_VIEW, JobRun, backup_freshness, newest_backups, stamp
from .pve import SCHEDULE_PATH, SCHEDULE_RE, UPID_RE, PveError, PveUnreachable

HISTORY = 100  # backup tasks asked of each node
EARLIER = 20  # tasks of any type from before a run, asked to see whether the history goes back that far
BATCH, MAX_LOGS = 40, 400  # logs looked at in one step, and in all, for one answer
WINDOW = 300  # seconds: the parts of one run start this close together on the nodes
HEAD_LINES = 20
MAX_CHANGES = 10  # changes of one job's schedule that are remembered
MAX_LOOKERS = 200
LATE_S = 900  # a run this long after it was due (or after the run before it ended) is missing
FAILS, KEEP_FAILED = 3, 300  # logs of one node that may fail before it is asked for no more, for this many seconds
START_RE = re.compile(r"starting new backup job: (vzdump(?: .*)?)$")
# Job settings that are not vzdump options, or that Proxmox adds or leaves out itself.
NOT_OPTIONS = {"id", "type", "enabled", "schedule", "starttime", "dow", "comment", "next-run", "repeat-missed", "digest", "job-id",
               "quiet", "stdout"}
CORE = {"vmid", "all", "exclude", "pool", "node", "storage", "mode"}
PROPERTY_STRINGS = {"prune-backups": "", "fleecing": "enabled", "performance": ""}  # and their default key


@dataclass
class Page:
    """What is cached of the page: the answer, when its backup listing was read, and the judgement the Cluster tile shows too."""
    data: dict
    listed: float | None
    fresh: dict


# ---- pure helpers ----

def vmids(v: Any) -> set[int]:
    """A pve-vmid-list: "205,210" (or separated by spaces or semicolons), one number, or a list."""
    parts = v if isinstance(v, list) else re.split(r"[\s,;]+", str(v if v is not None else ""))
    return {int(x) for x in parts if str(x).isdigit()}


def truth(v: Any) -> bool:
    return str(v).lower() in ("1", "true", "yes", "on")


def enabled(job: dict) -> bool:
    return truth(job.get("enabled", 1))


def backs_all(job: dict) -> bool:
    """Proxmox: `exclude` without a pool means `all` (verify_vzdump_parameters)."""
    return truth(job.get("all", 0)) or (job.get("exclude") not in (None, "") and not job.get("pool"))


def selection(job: dict, guests: list[dict]) -> tuple[set[int], set[int]]:
    """The guests a job includes, as get_included_guests (PVE/VZDump.pm) chooses them: the pool's, else the listed, else
    all but the excluded; then only those on the job's node. Second: listed guests that no longer exist (Proxmox tries
    them on every node, and fails)."""
    here = {g["vmid"]: g for g in guests}
    if job.get("pool"):
        want = {v for v, g in here.items() if g.get("pool") == job["pool"]}
    elif job.get("vmid"):
        want = vmids(job["vmid"])
    elif backs_all(job):
        want = set(here) - vmids(job.get("exclude"))
    else:
        want = set()
    node = job.get("node")
    return {v for v in want if v in here and (not node or here[v].get("node") == node)}, want - set(here)


def command_of(lines: list[str]) -> str | None:
    """The vzdump command line that a task log names in its first lines, or None."""
    return next((m[1] for t in lines if (m := START_RE.search(t.rstrip()))), None)


def parse_command(cmd: str) -> dict | None:
    """The options of a logged command line, spelled like a job's settings; None when it is not understood."""
    try:
        words = shlex.split(cmd)[1:]
    except ValueError:
        return None
    out: dict[str, Any] = {}
    n = 0
    while n < len(words) and not words[n].startswith("--"):
        n += 1
    if n:
        out["vmid"] = ",".join(words[:n])
    rest = words[n:]
    if len(rest) % 2:
        return None
    for key, value in zip(rest[::2], rest[1::2]):
        if not key.startswith("--"):
            return None
        if key == "--exclude-path":
            out.setdefault("exclude-path", []).append(value)
        else:
            out[key[2:]] = value
    return out


def core(o: dict) -> tuple:
    """What a job backs up, where and how: the settings that name a run in the log."""
    everything = backs_all(o)
    return (frozenset(vmids(o.get("vmid"))), everything, frozenset(vmids(o.get("exclude"))), str(o.get("pool") or ""),
            str(o.get("node") or ""), str(o.get("storage") or ""), str(o.get("mode") or "snapshot"))


def extras(o: dict) -> dict[str, Any]:
    """The other vzdump options, comparable between a job (JSON) and a command line (strings)."""
    out: dict[str, Any] = {}
    for key, v in o.items():
        if key in NOT_OPTIONS or key in CORE or v in (None, ""):
            continue
        if key in PROPERTY_STRINGS:
            if not isinstance(v, dict):
                v = dict(p.split("=", 1) if "=" in p else (PROPERTY_STRINGS[key], p) for p in str(v).split(","))
            out[key] = frozenset((str(a), plain(b)) for a, b in v.items())
        elif key == "exclude-path":
            out[key] = tuple(v if isinstance(v, list) else [str(v)])
        elif key == "mailto":
            out[key] = tuple(re.split(r"[\s,;]+", str(v)))
        else:
            out[key] = plain(v)
    return out


def plain(v: Any) -> str:
    return str(int(v)) if isinstance(v, bool) else str(v)


def fitting(command: dict, jobs: list[dict]) -> list[str]:
    """The ids of the jobs a command line can come from. One: it is that job's."""
    return [j["id"] for j in jobs if core(j) == core(command) and extras(j) == extras(command)]


def meant(o: dict, guests: list[dict]) -> set[int]:
    """Every guest a job or a command line may be about, on whatever node it is now."""
    return set.union(*selection({**o, "node": None}, guests))


def pool_gone(o: dict, guests: list[dict]) -> bool:
    """A command line for a pool that no guest is in now (removed or emptied): whom it was about can not be told any more."""
    return bool(o.get("pool")) and not meant(o, guests)


def outcome(t: dict) -> tuple[str, str | None]:
    """(state, why) of one task of a node's task list."""
    if not t.get("endtime"):
        return "running", None
    status = str(t.get("status") or "")
    if status == "OK":
        return "ok", None
    if status.startswith("WARNINGS"):
        return "ok", f"{t['node']}: finished with warnings"
    if not status or status.startswith(("unexpected status", "unable to")):
        return "unknown", f"How it ended on {t['node']} is not recorded"
    return "failed", f"{t['node']}: {status[:200]}"


def no_run(why: str, **known) -> dict:
    return {"state": "unknown", "started": None, "ended": None, "upid": None, "why": why, **known}


def last_run(job: dict, runs: list[dict], tasks: list[dict], guests: list[dict], nodes: dict[str, str | None],
             floor: int = 0, reach: dict[str, int] | None = None, asks: set[tuple[str, int]] | None = None) -> dict:
    """The last scheduled run of a job. `runs`: the scheduled vzdump tasks, each with `jobs` (the ids it can belong to; one:
    it is that job's), `doubt` (why it is not certain) and `near` (when it fits no job: the jobs that have guests in common with it; all jobs
    when it was for a pool without guests now, `pool_gone`). `nodes`: every node, and why its tasks are not known (None: they are).
    `floor`: tasks that started before it were not looked at. `reach`: per node, a run start back to which its history is known
    to be whole; what is missing there is added to `asks` as (node, start). `judge` in the answer is for the guests' judgement and not
    shown: None, or the newest run that is certainly the job's, when its start and end are known. In it `doubt` says that a later
    run may be the job's too, and `whole` that every part of the run is accounted for."""
    mine = [t for t in runs if t["jobs"] == [job["id"]] and not t.get("doubt")]
    doubtful = [t for t in runs if job["id"] in t["jobs"] and t not in mine]
    if not mine:
        if doubtful:
            return no_run(max(doubtful, key=lambda t: t["starttime"])["doubt"])
        if floor or any(len([t for t in tasks if t["node"] == n]) >= HISTORY for n in nodes):
            return no_run("No run with its present settings was found among the newest backup tasks; older ones were not looked at")
        return no_run("No run with its present settings was found in the nodes' backup task history")
    newest = max(t["starttime"] for t in mine)
    parts: dict[str, dict] = {}  # node -> its latest part of the run
    for t in sorted(mine, key=lambda t: t["starttime"]):
        if t["starttime"] >= newest - WINDOW:
            parts[t["node"]] = t
    start = min(t["starttime"] for t in parts.values())
    ends = [t.get("endtime") for t in parts.values()]
    known = {"started": start, "ended": max(ends) if all(ends) else None,
             "upid": max(parts.values(), key=lambda t: t["starttime"])["upid"]}
    since = None  # why a run after this one may be the job's last
    later = [t for t in doubtful if t["starttime"] > newest + WINDOW]
    stray = [t for t in runs if job["id"] in t.get("near", ()) and t["starttime"] > newest]
    if later:
        since = max(later, key=lambda t: t["starttime"])["doubt"]
    elif stray:
        s = max(stray, key=lambda t: t["starttime"])
        what = "was for a pool that has no guests now" if s.get("pool_gone") else "backed up guests of this job"
        since = f"A later scheduled run on {s['node']} {what} and fits no present job: the job may have been changed since"
    by = {"failed": [], "running": [], "unknown": [], "ok": []}
    for t in sorted(parts.values(), key=lambda t: t["node"]):
        state, why = outcome(t)
        by[state].append((t, why))
    gap = gap_in(job, start, parts, by["unknown"], doubtful, tasks, guests, nodes, floor, reach, asks) if known["ended"] else None
    judge = {"started": start, "ended": known["ended"], "state": "failed" if by["failed"] else "ok", "doubt": bool(since),
             "whole": gap is None} if known["ended"] else None
    if by["failed"]:
        # a known failure is not hidden by a later run that may be another job's
        said = [w for _, w in by["failed"]] + ([since[0].lower() + since[1:]] if since else [])
        return {"state": "failed", **known, "upid": by["failed"][0][0]["upid"], "why": "; ".join(said), "judge": judge}
    if since:
        return no_run(since, judge=judge)
    if by["running"]:
        return {"state": "running", **known, "upid": by["running"][0][0]["upid"], "why": None}
    if gap:
        unclear = by["unknown"][0][0] if by["unknown"] else known
        return no_run(gap, **{**known, "upid": unclear["upid"]}, judge=judge)
    return {"state": "ok", **known, "why": "; ".join(w for _, w in by["ok"] if w) or None, "judge": judge}


def gap_in(job: dict, start: int, parts: dict[str, dict], unclear: list[tuple[dict, str]], doubtful: list[dict], tasks: list[dict],
           guests: list[dict], nodes: dict[str, str | None], floor: int, reach: dict[str, int] | None,
           asks: set[tuple[str, int]] | None) -> str | None:
    """Why it is not certain that every part of an ended run is known and how it ended, or None. `parts`: those found, by node;
    `unclear`: those of them whose end is not recorded, with the reason; the others as in `last_run`."""
    if unclear:
        return unclear[0][1]
    newest = max(t["starttime"] for t in parts.values())
    near = [t for t in doubtful if start - WINDOW <= t["starttime"] <= newest + WINDOW]
    if near:
        return near[0]["doubt"]
    if floor > start - WINDOW:
        return "There are too many backup tasks to look at all parts of this run"
    chosen, gone = selection(job, guests)
    where = {g["node"] for g in guests if g["vmid"] in chosen}
    unproven: list[str] = []
    for n, silent in sorted(nodes.items()):
        if n in parts or (job.get("node") and job["node"] != n):
            continue
        if silent:
            return f"{silent}: whether a part of the run failed there is not known"
        listed = [t for t in tasks if t["node"] == n]
        # the history is in the order of the ends: what dropped out ended before everything still listed
        if not any(t.get("endtime") and t["endtime"] < start for t in listed):
            if len(listed) >= HISTORY:
                return f"The list of backup tasks of {n} no longer goes back to this run"
            if (reach or {}).get(n, start + 1) > start:
                unproven.append(n)
                if asks is not None:
                    asks.add((n, start))
        if n in where or gone or (backs_all(job) and not job.get("pool")):
            return f"No part of this run was found on {n}, which has guests of this job or should have run it"
    if unproven:
        return f"The task history of {', '.join(unproven)} may no longer go back to this run: a failed part could be missing"
    return None


def missed(run: dict, due: int | None, now: float) -> bool:
    """A run was due after this one, and is missing for more than LATE_S."""
    return due is not None and now > max(due, run["ended"] or 0) + LATE_S


def still_last(run: dict, due: int | None, why: str | None, now: float) -> dict:
    """The last run found, checked against the schedule. `due`: when the next one was due after it (None: never); `why`: that
    could not be found out. A run that should have followed and was not found leaves no "ok"; a failure stays one."""
    if run["state"] not in ("ok", "failed"):
        return run
    if run["started"] > now + CLOCK_SLACK_S:
        said = "This run is dated in the future: a node's clock was wrong"
    elif why:
        said = why
    elif not missed(run, due, now):
        return run
    else:
        said = f"The next run was due at {stamp(due)}, and none was found"
    if run["state"] == "failed":
        return {**run, "why": f"{run['why']}; {said[0].lower() + said[1:]}"}
    return {**run, "state": "unknown", "why": said}


def tied(jid: str, runs: list[dict]) -> list[dict]:
    """The tasks that are certainly this job's."""
    return [t for t in runs if t["jobs"] == [jid] and not t.get("doubt")]


def goes_on(jid: str, runs: list[dict]) -> int | None:
    """When the run of this job began that goes on now, or may: a task without an end that is, or can be, a part of its newest run
    or of a later one. A part that waits for another backup does not name its job yet."""
    newest = max((t["starttime"] for t in tied(jid, runs)), default=0)
    parts = [t for t in runs if jid in t["jobs"] and t["starttime"] >= newest - WINDOW]
    still = [t["starttime"] for t in parts if not t.get("endtime")]
    if not still:
        return None
    if min(still) > newest + WINDOW:
        return min(still)
    return min(still + [t["starttime"] for t in tied(jid, parts)])


def judged_before(job: dict, runs: list[dict], start: int, *known, **more) -> dict | None:
    """The run before the one that began at `start`, as `last_run` would have judged it then: what a run says about the guests must
    not change when the next one starts or ends. `known` and `more`: the other arguments of `last_run`."""
    before = run_before(job["id"], runs, start)
    if before is None:
        return None
    then = last_run(job, [t for t in runs if t["starttime"] < start - WINDOW], *known, **more)
    return {**before, "whole": then["judge"]["whole"]}


def run_before(jid: str, runs: list[dict], start: int) -> dict | None:
    """The run of a job before the one that began at `start`, if it was found and has ended. `doubt`: another one may lie between."""
    mine = [t for t in tied(jid, runs) if t["starttime"] < start - WINDOW]
    newest = max((t["starttime"] for t in mine), default=0)
    parts = [t for t in mine if t["starttime"] >= newest - WINDOW]
    if not parts or not all(t.get("endtime") for t in parts):
        return None
    return {"started": min(t["starttime"] for t in parts), "ended": max(t["endtime"] for t in parts),
            "state": "failed" if any(outcome(t)[0] == "failed" for t in parts) else "ok",
            "doubt": any(newest < t["starttime"] < start - WINDOW and (jid in t["jobs"] or jid in t.get("near", ())) for t in runs)}


@dataclass
class Seen:
    """A job's schedule and `enabled` as last seen. Proxmox records no time of a change, and counts the next run from it."""
    schedule: Any
    enabled: bool
    first: float  # when the job was first seen
    changes: list[tuple[int, Any]]  # when a change was seen, and the schedule before it; the newest MAX_CHANGES
    oldest: Any  # the schedule when it was first seen


def look(seen: dict[str, Seen], jobs: list[dict], now: float) -> None:
    """Note the jobs' schedules, and which of them changed since the last look."""
    for jid in set(seen) - {j["id"] for j in jobs}:
        del seen[jid]
    for j in jobs:
        s = seen.setdefault(j["id"], Seen(j.get("schedule"), enabled(j), now, [], j.get("schedule")))
        if (s.schedule, s.enabled) != (j.get("schedule"), enabled(j)):
            s.changes = [*s.changes, (int(now), s.schedule)][-MAX_CHANGES:]
            s.schedule, s.enabled = j.get("schedule"), enabled(j)


CHANGED = "Its schedule was changed, or it was disabled for a time, after this run: whether a run was missed before that is not known"


def name_from_notes(notes: Any, templates: list[str]) -> str | None:
    """A deleted guest's name out of its backup's notes: the notes are just a name (Proxmox's default template
    `{{guestname}}`), or they fit a job's notes-template. Anything else is text, not a name: None."""
    text = str(notes or "").strip()
    name = r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
    if re.fullmatch(name, text):
        return text
    for tpl in templates:
        if tpl.count("{{guestname}}") != 1:
            continue
        rx = "".join(f"({name})" if p == "{{guestname}}" else r".+?" if p.startswith("{{") else re.escape(p)
                     for p in re.split(r"(\{\{\w+\}\})", tpl.replace("\\n", "\n").replace("\\\\", "\\").strip()))
        m = re.fullmatch(rx, text, re.S)
        if m:
            return m[1]
    return None


def last_backup(rows: list[dict]) -> dict | None:
    """The newest of a guest's backups, in the page's shape. `verified`: null when it was not verified (yet)."""
    if not rows:
        return None
    r = max(rows, key=lambda r: (r.get("ctime") or 0, r["volid"]))
    v = r.get("verification")
    return {"ctime": r.get("ctime"), "size": r.get("size"), "verified": v if v in ("ok", "failed") else None,
            "encrypted": r["encrypted"], "volid": r["volid"], "location": r["location"]}


def shape(guests: list[dict], read, fresh: dict, jobs: list[dict] | None, jobs_why: str | None, uncovered: set[int] | None,
          lasts: dict[str, dict]) -> dict:
    by: dict[int, list[dict]] = {}
    for r in read.rows:
        if str(r.get("vmid", "")).isdigit():
            by.setdefault(int(r["vmid"]), []).append(r)
    late = {s["vmid"]: s for s in fresh["stale"]}
    jobs_known, jobs = jobs is not None, jobs or []
    # a disabled job backs up nothing: it covers nobody here (Proxmox's not-backed-up counts it all the same)
    chosen = {j["id"]: selection(j, guests)[0] if enabled(j) else set() for j in jobs}
    out_guests = [{"vmid": g["vmid"], "name": g.get("name"), "node": g.get("node"), "type": g["type"], "template": bool(g.get("template")),
                   "count": len(by.get(g["vmid"], [])), "late": g["vmid"] in late, "last": last_backup(by.get(g["vmid"], [])),
                   "jobs": [j["id"] for j in jobs if g["vmid"] in chosen[j["id"]]],
                   "covered": None if uncovered is None else g["vmid"] not in uncovered,
                   **{x: late.get(g["vmid"], NOT_SAID)[x] for x in NOT_SAID},
                   **({"unknown": fresh["unknown"].get(g["vmid"])} if "unread" in fresh else {})} for g in guests]
    templates = [str(j["notes-template"]) for j in jobs if j.get("notes-template")]
    deleted = []
    for v in sorted(set(by) - {g["vmid"] for g in guests}):
        rows = sorted(by[v], key=lambda r: (r.get("ctime") or 0, r["volid"]), reverse=True)
        deleted.append({"vmid": v, "name": next((n for r in rows if (n := name_from_notes(r.get("notes"), templates))), None),
                        "count": len(rows), "last": last_backup(rows), "node": rows[0]["node"], "storage": rows[0]["storage"]})
    out_jobs = [{"id": j["id"], "comment": j.get("comment"), "enabled": enabled(j), "schedule": j.get("schedule"),
                 # Proxmox names a next run for a disabled job too; it will not happen
                 "next_run": j.get("next-run") if enabled(j) else None, "storage": j.get("storage"),
                 "mode": j.get("mode") or "snapshot", "all": backs_all(j), "pool": j.get("pool"), "node": j.get("node"),
                 "exclude": sorted(vmids(j.get("exclude"))), "guests": sorted(chosen[j["id"]]), "last": lasts[j["id"]]} for j in jobs]
    return {"known": fresh["known"], "why": fresh.get("why"), "hours": fresh["hours"], "guests": out_guests, "deleted": deleted,
            "jobs": out_jobs, "jobs_known": jobs_known, "jobs_why": jobs_why, "errors": read.errors,
            **({"unread": fresh["unread"]} if "unread" in fresh else {})}


NO_JOBS_READ = "The backup jobs could not be read"
NO_COVER_READ = "Which guests no job covers could not be read"


# ---- the route ----

def register(app, k, *, soft, backups, one):
    """`soft`, `backups` and `one`: the cluster view's cached read that may fail, its backup listing, its limited GET. Returns
    the page's cached read (a Result of a Page), for the Cluster tile."""
    heads: dict[str, dict | None] = {}  # upid -> the parsed command line; a finished log's first lines never change
    dues: dict[tuple[str, int], int | None] = {}  # (schedule, start of a run) -> when the next one was due
    used: set[tuple[str, int]] = set()  # the entries of `dues` that the present answer needed
    seen: dict[str, Seen] = {}  # the jobs' schedules, since this process started
    # for each one who looks ("": everybody): the ended runs (job, start, end) that the backup listing in use is known to include
    ended: dict[str, set[tuple]] = {}
    refused: dict[str, float] = {}  # what could not be read (a log's upid, a node's logs, a schedule) -> not asked again before
    reading = asyncio.Semaphore(4)  # logs read at a time, so that a node whose logs fail is noticed early

    async def command(t: dict, bad: dict[str, int]) -> tuple[dict | None, str | None]:
        """(the options a task was started with, why they are not known). `bad`: failed log reads per node in this answer."""
        upid, node = t["upid"], t["node"]
        if upid in heads:
            return heads[upid], None if heads[upid] else f"The log of a backup task on {node} does not name its settings"
        no = f"The log of a backup task on {node} could not be read"
        async with reading:
            if upid in refused or f"logs of {node}" in refused:
                return None, no
            try:
                rows = await one(f"/nodes/{node}/tasks/{upid}/log", {"start": "0", "limit": str(HEAD_LINES)})
            except PveError as e:
                # no answer from any endpoint marks them all bad for a minute: do not repeat that for every log
                bad[node] = FAILS if isinstance(e, PveUnreachable) else bad.get(node, 0) + 1
                refused[upid] = k.wall() + KEEP_FAILED
                if bad[node] >= FAILS:
                    refused[f"logs of {node}"] = k.wall() + KEEP_FAILED
                return None, no
        lines = [str(x.get("t") or "") for x in rows or [] if isinstance(x, dict)]
        cmd = command_of(lines)
        if cmd is None and not t.get("endtime"):
            return None, f"A backup task on {t['node']} waits for another one and does not name its settings yet"
        heads[upid] = parse_command(cmd) if cmd else None
        return await command(t, bad)

    async def scheduled(jobs: list[dict], tasks: list[dict], guests: list[dict]) -> tuple[list[dict], int]:
        """The vzdump tasks the scheduler may have started, each with the jobs it can belong to, newest first; and the start
        time before which none was looked at (0: all were)."""
        rows = sorted((t for t in tasks if t.get("user") == "root@pam" and not t.get("tokenid")), key=lambda t: -t["starttime"])
        for upid in set(heads) - {t["upid"] for t in rows}:
            del heads[upid]
        about = {j["id"]: meant(j, guests) for j in jobs}
        bad: dict[str, int] = {}

        async def job_of(t: dict) -> dict | None:
            opts, doubt = await command(t, bad)
            if opts is not None:
                if not truth(opts.get("quiet", 0)):
                    return None  # started by hand: the scheduler always sets quiet
                ids = fitting(opts, jobs)
                gone = not ids and pool_gone(opts, guests)
                return {**t, "jobs": ids, "pool_gone": gone,
                        "near": [] if ids else [i for i, vs in about.items() if gone or vs & meant(opts, guests)],
                        "doubt": None if len(ids) < 2 else "Several jobs have the same settings, and Proxmox's task log does not say which of them ran"}
            only = vmids(t.get("id"))
            return {**t, "doubt": doubt, "jobs": [
                j["id"] for j in jobs if (not j.get("node") or j["node"] == t["node"])
                and (not only or only & set.union(*selection(j, guests)))]}

        def settled(j: dict, floor: int) -> bool:
            start = goes_on(j["id"], runs)  # then the run before it is looked for as well
            newest = max((t["starttime"] for t in tied(j["id"], runs) if start is None or t["starttime"] < start - WINDOW), default=None)
            return newest is not None and floor < newest - 2 * WINDOW
        runs: list[dict] = []
        for i in range(0, min(len(rows), MAX_LOGS), BATCH):
            batch = rows[i:i + BATCH]
            runs += [t for t in await asyncio.gather(*(job_of(t) for t in batch)) if t]
            if i + BATCH >= len(rows):
                break
            if all(settled(j, batch[-1]["starttime"]) for j in jobs if enabled(j)):
                return runs, batch[-1]["starttime"]
        return runs, rows[MAX_LOGS - 1]["starttime"] if len(rows) > MAX_LOGS else 0

    async def history(nodes: dict[str, bool]) -> tuple[list[dict], dict[str, str | None]]:
        """The newest backup tasks of every online node (running ones too), and per node why they are not known."""
        async def of(n: str):
            if not nodes[n]:
                return [], f"{n} is offline"
            got, err = await soft(f"view:vzdumps:{n}", TTL_VIEW, lambda: one(
                f"/nodes/{n}/tasks", {"typefilter": "vzdump", "source": "all", "limit": str(HISTORY)}))
            if err:
                return [], f"The backup tasks of {n} could not be read"
            return [t for t in got or [] if isinstance(t, dict) and t.get("node") == n and t.get("type") == "vzdump"
                    and isinstance(t.get("starttime"), int) and UPID_RE.fullmatch(str(t.get("upid")))
                    and str(t["upid"]).split(":")[1] == n], None
        got = await asyncio.gather(*(of(n) for n in nodes))
        return [t for rows, _ in got for t in rows], {n: why for n, (_, why) in zip(nodes, got)}

    async def reached(asks: set[tuple[str, int]]) -> dict[str, int]:
        """Per node the earliest of the asked run starts before which its history still holds an ended task of any type. Mostly
        one read per node: what holds for the earliest run holds for the later ones. Read after the backup tasks and not
        kept apart from the answer, so a history cut short in between is noticed."""
        async def of(n: str):
            for start in sorted(s for m, s in asks if m == n):
                try:
                    got = await one(f"/nodes/{n}/tasks", {"source": "archive", "until": str(start - 1), "limit": str(EARLIER)})
                except PveError:
                    return n, None
                if any(isinstance(t, dict) and isinstance(t.get("endtime"), int) and t["endtime"] < start for t in got or []):
                    return n, start
            return n, None
        got = await asyncio.gather(*(of(n) for n in sorted({n for n, _ in asks})))
        return {n: s for n, s in got if s is not None}

    async def next_due(schedule: Any, started: int) -> tuple[int | None, str | None]:
        """(when a job with this schedule was due next after `started`, why that is not known). Proxmox works it out, in the
        cluster's own time zone. (None, None): never again."""
        text = " ".join(str(schedule or "").split())
        if not SCHEDULE_RE.fullmatch(text):
            return None, "Its schedule was not understood, so a later run may be missing"
        key, no = (text, started), "Whether a later run was due could not be read"
        used.add(key)
        if key in dues:
            return dues[key], None
        if f"schedule {text}" in refused:
            return None, no
        try:
            rows = await one(SCHEDULE_PATH, {"schedule": text, "starttime": str(started), "iterations": "1"})
        except PveError:
            refused[f"schedule {text}"] = k.wall() + KEEP_FAILED
            return None, no
        if rows == []:
            dues[key] = None
            return None, None
        due = rows[0].get("timestamp") if isinstance(rows, list) and isinstance(rows[0], dict) else None
        if not isinstance(due, int) or due <= started:
            refused[f"schedule {text}"] = k.wall() + KEEP_FAILED
            return None, no
        dues[key] = due
        return due, None

    async def passed_by(j: dict, due: int, newest: dict[int, float], now: float) -> tuple[dict[int, int], set[int]]:
        """For a job that did not start when it was due: per guest the first run it missed after its newest backup, and the
        guests for which that is not known. A backup made by hand meanwhile stands only until the next run that was due."""
        out = {v: due for v, t in newest.items() if t < due - CLOCK_SLACK_S}
        rest = {v: t for v, t in newest.items() if v not in out}
        while rest:  # oldest first: when that one missed no run, the newer ones did not either
            due, why = await next_due(j.get("schedule"), int(min(rest.values())) + CLOCK_SLACK_S)
            if why:
                return out, set(rest)
            if due is None or now <= due + LATE_S:
                break
            late = {v for v, t in rest.items() if t < due - CLOCK_SLACK_S}
            out |= dict.fromkeys(late, due)
            rest = {v: t for v, t in rest.items() if v not in late}
        return out, set()

    async def due_after(j: dict, run: dict, until: float) -> tuple[int | None, str | None]:
        """(when the job was due next after `run`, why a run before `until` may be missing though that one is not). A due time from
        before a change of the schedule is no miss: Proxmox counts from the change. What the old schedule missed is not forgotten."""
        start, schedule = run["started"], j.get("schedule")
        s = seen[j["id"]]
        changes = [c for c in s.changes if start < c[0] <= until] if enabled(j) else []
        doubt = None
        if changes:
            for when, before in changes:
                due, why = await next_due(before, start)
                if why or (due is not None and when > max(due, run["ended"])):
                    doubt = CHANGED
                start = when
        else:
            due, why = await next_due(schedule, start)
            if why or not enabled(j) or not missed(run, due, until) or due >= s.first:
                return due, why
            # not seen what the schedule was then. A run that began at no time of the present one shows that it was changed
            planned, why = await next_due(schedule, start - CLOCK_SLACK_S)
            if why or (planned is not None and planned <= start):
                return due, None
            start, doubt = int(s.first), CHANGED
        due, why = await next_due(schedule, start)
        return due, why or (None if missed(run, due, until) else doubt)

    async def hangs(j: dict, start: int, now: float) -> bool:
        """Whether the run that began at `start` still goes on LATE_S after a later one was due, or that is not known. Each schedule
        counts for the time it held: a change does not undo that a run was due before it."""
        began, s = start, seen[j["id"]]
        changes = [c for c in s.changes if c[0] > start]
        for when, before in changes:
            due, why = await next_due(before, start)
            if why or (due is not None and due < when and now > due + LATE_S):
                return True
            start = when
        due, why = await next_due(j.get("schedule"), start)
        if why or (due is not None and now > due + LATE_S):
            return True
        if began >= s.first or now - began <= BACKUP_FRESH_S:
            return False
        # Not seen what the schedule was when the run began, whatever was changed since. One that began at no time of the oldest
        # schedule that is known shows that it was changed before, or was started by hand: only after BACKUP_FRESH_S does that count.
        planned, _ = await next_due(s.oldest, began - CLOCK_SLACK_S)
        return planned is None or planned > began  # None: never, or not known

    async def says_of(j: dict, run: dict, mine: dict[int, float], until: float, due: int | None, why: str | None) -> JobRun:
        """What an ended run, and the runs that were due after it and before `until`, say about the job's guests (`mine`: their
        newest backups)."""
        says = JobRun(j["id"], True, run["started"], run["state"] == "failed", seen_since=seen[j["id"]].first, whole=run["whole"])
        if not run["doubt"] and missed(run, due, until):
            says.due, says.unsure = await passed_by(j, due, mine, until)
        if why or run["doubt"] or not run["whole"]:
            says.unsure = set(mine)
        return says

    async def meanwhile(j: dict, start: int, before: dict | None, mine: dict[int, float], now: float) -> JobRun:
        """What a job says while its run from `start` goes on: what it said before that run. One that goes on past the time of the
        next run hangs: then the fallback counts too."""
        if before is None:
            return JobRun(j["id"], False)
        changes = seen[j["id"]].changes
        then = {**j, "schedule": next((old for when, old in changes if when > start), j.get("schedule"))}  # as it was when this run began
        says = await says_of(then, before, mine, start, *await due_after(then, before, start))
        says.until = start
        if await hangs(j, start, now):
            says.unsure = set(mine)
        return says

    async def checked(jobs: list[dict], lasts: dict[str, dict], going: dict[str, tuple[int, dict | None]], chosen: dict[str, set[int]],
                      newest: dict[int, float]) -> tuple[dict[str, dict], dict[str, JobRun]]:
        """The last runs, each checked against its job's schedule (a disabled job's too: when it was disabled is not recorded),
        and what the enabled jobs say about their guests (`chosen`), whose newest backups are `newest`. `going`: the jobs of
        which a run goes on, with its start and the run before it."""
        now = k.wall()

        async def of(j: dict):
            run = {x: v for x, v in lasts[j["id"]].items() if x != "judge"}
            judge = lasts[j["id"]].get("judge")
            mine = {v: newest.get(v, 0) for v in chosen.get(j["id"], ())}
            says = await meanwhile(j, *going[j["id"]], mine, now) if enabled(j) and j["id"] in going else None
            certain = run["state"] in ("ok", "failed")
            due = why = None
            if judge and (certain or (says is None and enabled(j))):
                due, why = await due_after(j, judge, now)
            elif certain:  # a part failed, another still runs
                due, why = await next_due(j.get("schedule"), run["started"])
            if says is None:
                ahead = judge is not None and judge["started"] > now + CLOCK_SLACK_S
                says = JobRun(j["id"], False) if judge is None or ahead else await says_of(j, judge, mine, now, due, why)
            return still_last(run, due, why, now), says
        got = dict(zip((j["id"] for j in jobs), await asyncio.gather(*(of(j) for j in jobs))))
        return {i: run for i, (run, _) in got.items()}, {j["id"]: got[j["id"]][1] for j in jobs if enabled(j)}

    async def listing(resources: list[dict], storage_cfg, nodes, known: list[tuple[str, dict]], who):
        """The backup listing. It is kept longer than the task lists: when these show a run (`known`: job, run) that ended since
        it was read, it is read again, or the guests of that run would look late for some minutes."""
        read, key_ = await backups(resources, storage_cfg, who), who.signin if who else ""
        runs = {(i, r["started"], r["ended"]) for i, r in known}
        seen = [e.fetched_at for n in nodes if (e := k.cache.peek(f"view:vzdumps:{n}")) is not None]
        if runs - ended.get(key_, set()) and read.at is not None and seen and read.at < max(seen):
            k.cache.invalidate(lambda key: key.startswith("view:backups:"))
            if k.lists is not None:
                k.lists.forget()
            read = await backups(resources, storage_cfg, who)
        ended.pop(key_, None)
        while len(ended) >= MAX_LOOKERS:  # sign-ins that are long over
            del ended[next(iter(ended))]
        ended[key_] = runs
        return read

    async def build(who=None) -> Page:
        used.clear()
        for key in [x for x, until in refused.items() if until <= k.wall()]:
            del refused[key]
        resources = (await k.cache.get("view:resources", 5, lambda: k.client.get("/cluster/resources"))).value or []
        storage_cfg, _ = await soft("view:storage_cfg", 15, lambda: k.client.get("/storage"), [])
        nodes = {r["node"]: r.get("status") == "online" for r in resources
                 if r.get("type") == "node" and NODE_RE.fullmatch(str(r.get("node", "")))}
        guests = sorted((r for r in resources if r.get("type") in ("qemu", "lxc") and isinstance(r.get("vmid"), int)),
                        key=lambda r: r["vmid"])
        jobs, jobs_err = await soft("view:backup_jobs", TTL_VIEW, lambda: k.client.get("/cluster/backup"))
        missing, cover_err = await soft("view:not_backed_up", TTL_VIEW, lambda: k.client.get("/cluster/backup-info/not-backed-up"))
        jobs = None if jobs_err or jobs is None else [j for j in jobs if isinstance(j, dict) and isinstance(j.get("id"), str)]
        uncovered = None if cover_err else {x["vmid"] for x in missing or [] if isinstance(x, dict) and isinstance(x.get("vmid"), int)}
        lasts: dict[str, dict] = {}
        going: dict[str, tuple[int, dict | None]] = {}
        silent: dict[str, str | None] = {}
        if jobs is not None:
            look(seen, jobs, k.wall())
        if jobs:
            tasks, silent = await history(nodes)
            if all(silent.values()):
                lasts = {j["id"]: no_run("The backup tasks of the nodes could not be read") for j in jobs}
            else:
                runs, floor = await scheduled(jobs, tasks, guests)
                asks: set[tuple[str, int]] = set()

                def found(**more) -> tuple[dict[str, dict], dict[str, tuple[int, dict | None]]]:
                    rest = tasks, guests, silent, floor
                    return ({j["id"]: last_run(j, runs, *rest, **more) for j in jobs},
                            {j["id"]: (start, judged_before(j, runs, start, *rest, **more)) for j in jobs
                             if (start := goes_on(j["id"], runs)) is not None})
                lasts, going = found(asks=asks)
                if asks:
                    lasts, going = found(reach=await reached(asks))
        judges = [*((i, run.get("judge")) for i, run in lasts.items()), *((i, before) for i, (_, before) in going.items())]
        read = await listing(resources, storage_cfg, nodes, [(i, run) for i, run in judges if run], who)
        chosen = {j["id"]: selection(j, guests)[0] for j in jobs or [] if enabled(j)}
        lasts, says = await checked(jobs or [], lasts, going, chosen, newest_backups(read.rows, k.wall())[1])
        for key in set(dues) - used:
            del dues[key]
        whole = not read.errors and not read.unread
        fresh = backup_freshness(guests, read.rows, k.wall(), read.readable, read.why,
                                 {g["vmid"]: [says[i] for i, vs in chosen.items() if g["vmid"] in vs] for g in guests}, whole,
                                 {n for n, no in silent.items() if no}, None if read.unread is None else not_known(read.unread, read.errors))
        if read.unread is not None:
            fresh = {"unknown": {}, **fresh, "unread": read.unread}
        why = "; ".join(w for w, bad in ((NO_JOBS_READ, jobs is None), (NO_COVER_READ, uncovered is None)) if bad) or None
        return Page(shape(guests, read, fresh, jobs, why, uncovered, lasts), read.at, fresh)

    async def cached(person=None) -> Result:
        """For everybody; where each person signs in to Proxmox, for this one, with their own sign-in if there is one."""
        who = await k.lists.signins.asking(person, k.entry.id) if k.lists is not None and person is not None else None
        if who is not None:
            return await k.lists.kept(who, "page", lambda: build(who), TTL_VIEW)
        return await k.cache.get("view:backups_page", TTL_VIEW, build)

    @app.get("/api/v1/cluster/backups")
    async def cluster_backups(request: Request):
        r = await cached(request.state.identity)  # the listing is kept longer than the page: "as of" is the listing's time
        return k.envelope(Result(r.value.data, min(r.fetched_at, r.value.listed or r.fetched_at), r.stale, r.hit))

    return cached
