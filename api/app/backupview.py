# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-01: the Backups page: every guest's backups, the backup jobs, and the backups of deleted guests. Read only.

    GET /api/v1/cluster/backups        any signed-in role; the shape is in api/README.md, "Backups"

Proxmox reads: `cluster/resources`, `storage`, `cluster/backup`, `cluster/backup-info/not-backed-up`,
`cluster/jobs/schedule-analyze`, each online node's `tasks?typefilter=vzdump` and the first lines of vzdump task logs with
the read token; the backup listing with the ops token (clusterview.backups, the same read as the Cluster tile, judged by
the same backup_freshness, so the two cannot disagree).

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
import time
from typing import Any

from .cache import Result
from .clusterview import CLOCK_SLACK_S, NODE_RE, TTL_VIEW, backup_freshness
from .pve import SCHEDULE_PATH, SCHEDULE_RE, UPID_RE, PveError, PveUnreachable

HISTORY = 100  # backup tasks asked of each node
EARLIER = 20  # tasks of any type from before a run, asked to see whether the history goes back that far
BATCH, MAX_LOGS = 40, 400  # logs looked at in one step, and in all, for one answer
WINDOW = 300  # seconds: the parts of one run start this close together on the nodes
HEAD_LINES = 20
LATE_S = 900  # a run this long after it was due (or after the run before it ended) is missing
FAILS, KEEP_FAILED = 3, 300  # logs of one node that may fail before it is asked for no more, for this many seconds
START_RE = re.compile(r"starting new backup job: (vzdump(?: .*)?)$")
# Job settings that are not vzdump options, or that Proxmox adds or leaves out itself.
NOT_OPTIONS = {"id", "type", "enabled", "schedule", "starttime", "dow", "comment", "next-run", "repeat-missed", "digest", "job-id",
               "quiet", "stdout"}
CORE = {"vmid", "all", "exclude", "pool", "node", "storage", "mode"}
PROPERTY_STRINGS = {"prune-backups": "", "fleecing": "enabled", "performance": ""}  # and their default key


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
    to be whole; what is missing there is added to `asks` as (node, start)."""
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
    if by["failed"]:
        # a known failure is not hidden by a later run that may be another job's
        said = [w for _, w in by["failed"]] + ([since[0].lower() + since[1:]] if since else [])
        return {"state": "failed", **known, "upid": by["failed"][0][0]["upid"], "why": "; ".join(said)}
    if since:
        return no_run(since)
    if by["running"]:
        return {"state": "running", **known, "upid": by["running"][0][0]["upid"], "why": None}
    if by["unknown"]:
        return no_run(by["unknown"][0][1], **{**known, "upid": by["unknown"][0][0]["upid"]})
    near = [t for t in doubtful if t["starttime"] >= start - WINDOW]
    if near:
        return no_run(near[0]["doubt"], **known)
    if floor > start - WINDOW:
        return no_run("There are too many backup tasks to look at all parts of this run", **known)
    chosen, gone = selection(job, guests)
    where = {g["node"] for g in guests if g["vmid"] in chosen}
    unproven: list[str] = []
    for n, silent in sorted(nodes.items()):
        if n in parts or (job.get("node") and job["node"] != n):
            continue
        if silent:
            return no_run(f"{silent}: whether a part of the run failed there is not known", **known)
        listed = [t for t in tasks if t["node"] == n]
        # the history is in the order of the ends: what dropped out ended before everything still listed
        if not any(t.get("endtime") and t["endtime"] < start for t in listed):
            if len(listed) >= HISTORY:
                return no_run(f"The list of backup tasks of {n} no longer goes back to this run", **known)
            if (reach or {}).get(n, start + 1) > start:
                unproven.append(n)
                if asks is not None:
                    asks.add((n, start))
        if n in where or gone or (backs_all(job) and not job.get("pool")):
            return no_run(f"No part of this run was found on {n}, which has guests of this job or should have run it", **known)
    if unproven:
        return no_run(f"The task history of {', '.join(unproven)} may no longer go back to this run: a failed part could be missing", **known)
    return {"state": "ok", **known, "why": "; ".join(w for _, w in by["ok"] if w) or None}


def still_last(run: dict, due: int | None, why: str | None, now: float) -> dict:
    """The last run found, checked against the schedule. `due`: when the next one was due after it (None: never); `why`: that
    could not be found out. A run that should have followed and was not found leaves no "ok"; a failure stays one."""
    if run["state"] not in ("ok", "failed"):
        return run
    if run["started"] > now + CLOCK_SLACK_S:
        said = "This run is dated in the future: a node's clock was wrong"
    elif why:
        said = why
    elif due is None or now <= max(due, run["ended"] or 0) + LATE_S:
        return run
    else:
        said = f"The next run was due at {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(due))}, and none was found"
    if run["state"] == "failed":
        return {**run, "why": f"{run['why']}; {said[0].lower() + said[1:]}"}
    return {**run, "state": "unknown", "why": said}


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
    late = {s["vmid"] for s in fresh["stale"]}
    jobs_known, jobs = jobs is not None, jobs or []
    # a disabled job backs up nothing: it covers nobody here (Proxmox's not-backed-up counts it all the same)
    chosen = {j["id"]: selection(j, guests)[0] if enabled(j) else set() for j in jobs}
    out_guests = [{"vmid": g["vmid"], "name": g.get("name"), "node": g.get("node"), "type": g["type"], "template": bool(g.get("template")),
                   "count": len(by.get(g["vmid"], [])), "late": g["vmid"] in late, "last": last_backup(by.get(g["vmid"], [])),
                   "jobs": [j["id"] for j in jobs if g["vmid"] in chosen[j["id"]]],
                   "covered": None if uncovered is None else g["vmid"] not in uncovered} for g in guests]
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
            "jobs": out_jobs, "jobs_known": jobs_known, "jobs_why": jobs_why, "errors": read.errors}


NO_JOBS_READ = "The backup jobs could not be read"
NO_COVER_READ = "Which guests no job covers could not be read"


# ---- the route ----

def register(app, k, *, soft, backups, one) -> None:
    """`soft`, `backups` and `one`: the cluster view's cached read that may fail, its backup listing, its limited GET."""
    heads: dict[str, dict | None] = {}  # upid -> the parsed command line; a finished log's first lines never change
    dues: dict[tuple[str, int], int | None] = {}  # (schedule, start of a run) -> when the next one was due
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
            newest = max((t["starttime"] for t in runs if t["jobs"] == [j["id"]] and not t["doubt"]), default=None)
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

    async def checked(jobs: list[dict], lasts: dict[str, dict]) -> dict[str, dict]:
        """The last runs, each checked against its job's schedule (a disabled job's too: when it was disabled is not recorded)."""
        async def of(j: dict):
            run = lasts[j["id"]]
            if run["state"] not in ("ok", "failed"):
                return j["id"], run
            return j["id"], still_last(run, *await next_due(j.get("schedule"), run["started"]), k.wall())
        out = dict(await asyncio.gather(*(of(j) for j in jobs)))
        starts = {r["started"] for r in out.values()}
        for key in [x for x in dues if x[1] not in starts]:
            del dues[key]
        return out

    async def build() -> tuple[dict, float | None]:
        """The answer, and when its backup listing was read."""
        for key in [x for x, until in refused.items() if until <= k.wall()]:
            del refused[key]
        resources = (await k.cache.get("view:resources", 5, lambda: k.client.get("/cluster/resources"))).value or []
        storage_cfg, _ = await soft("view:storage_cfg", 15, lambda: k.client.get("/storage"), [])
        nodes = {r["node"]: r.get("status") == "online" for r in resources
                 if r.get("type") == "node" and NODE_RE.fullmatch(str(r.get("node", "")))}
        guests = sorted((r for r in resources if r.get("type") in ("qemu", "lxc") and isinstance(r.get("vmid"), int)),
                        key=lambda r: r["vmid"])
        read = await backups(resources, storage_cfg)
        fresh = backup_freshness(guests, read.rows, k.wall(), read.readable, read.why)
        jobs, jobs_err = await soft("view:backup_jobs", TTL_VIEW, lambda: k.client.get("/cluster/backup"))
        missing, cover_err = await soft("view:not_backed_up", TTL_VIEW, lambda: k.client.get("/cluster/backup-info/not-backed-up"))
        jobs = None if jobs_err else [j for j in jobs or [] if isinstance(j, dict) and isinstance(j.get("id"), str)]
        uncovered = None if cover_err else {x["vmid"] for x in missing or [] if isinstance(x, dict) and isinstance(x.get("vmid"), int)}
        lasts: dict[str, dict] = {}
        if jobs:
            tasks, silent = await history(nodes)
            if all(silent.values()):
                lasts = {j["id"]: no_run("The backup tasks of the nodes could not be read") for j in jobs}
            else:
                runs, floor = await scheduled(jobs, tasks, guests)
                asks: set[tuple[str, int]] = set()
                lasts = {j["id"]: last_run(j, runs, tasks, guests, silent, floor, asks=asks) for j in jobs}
                if asks:
                    reach = await reached(asks)
                    lasts = {j["id"]: last_run(j, runs, tasks, guests, silent, floor, reach) for j in jobs}
                lasts = await checked(jobs, lasts)
        why = "; ".join(w for w, bad in ((NO_JOBS_READ, jobs is None), (NO_COVER_READ, uncovered is None)) if bad) or None
        return shape(guests, read, fresh, jobs, why, uncovered, lasts), read.at

    @app.get("/api/v1/cluster/backups")
    async def cluster_backups():
        r = await k.cache.get("view:backups_page", TTL_VIEW, build)
        data, listed = r.value  # the listing is kept longer than the page: "as of" is the listing's time
        return k.envelope(Result(data, min(r.fetched_at, listed or r.fetched_at), r.stale, r.hit))
