# SPDX-License-Identifier: AGPL-3.0-or-later
# Derived in part from proxmox-backup 4.2.16 (src/server/sync.rs) and pbs-api-types 1.0.23 (src/datastore.rs).
# Copyright (C) 2019-2026 Proxmox Server Solutions GmbH <support@proxmox.com>, AGPL-3.0-or-later.
# Modified: re-implemented in Python, 2026-12-25.
"""BKP-02: where every guest's backups are, read from Proxmox Backup Server (PBS). Read only.

    GET /api/v1/cluster/backup-copies        any signed-in role; the shape is in api/README.md, "Backup copies"

A *primary* location is a (server, datastore, namespace) that a pbs storage of this cluster points at. A *copy* is the target
of a PBS sync job whose source is a primary location. A guest's state in a copy is judged from three things PBS says itself:
which snapshots are in both places, when the job's last run started and how it ended, and when it runs next. No schedule is
read here. What cannot be read or understood is "unknown" with the reason, never "synced".

How PBS behaves was read in its source (proxmox-backup 4.2.16, pbs-api-types 1.0.23):

- A job that is running has `last-run-upid` but neither `last-run-state` nor `last-run-endtime`; how the run before it ended
  is not said (src/server/jobstate.rs, compute_schedule_status). The start of a run is in its UPID.
- A sync without `max-depth` copies all namespaces below its own. A namespace keeps its path below the target's.
- `group-filter`: no include filter means all groups; an exclude filter always wins.
- `encrypted-only` and `verified-only` choose snapshot by snapshot, as they are when the job runs.
- `transfer-last` leaves out older snapshots, never the newest. `remove-vanished` and `resync-corrupt` add nothing new.
- A snapshot without a size is not finished, and a sync skips it.
"""

from __future__ import annotations

import asyncio
import re
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Any, Callable

from fastapi import Request
from fastapi.responses import JSONResponse

from .cache import Result
from .clusterview import CLOCK_SLACK_S
from .config import ConfigError, Settings, read_token, tls_context
from .pbs import ACL_PATH_MAX, DATASTORE_RE, JOB_RE, NS_RE, REMOTE_RE, RIGHTS, TTL_SNAPSHOTS, PbsClient, PbsDown, PbsError, PbsForbidden, PbsReader, PbsStatus
from .site import PBS_PORT

OVERDUE_S = 900  # a run this long after it was due has not come
UPID_RE = re.compile(r"^UPID:[A-Za-z0-9][A-Za-z0-9-]*:[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8,9}:[0-9A-Fa-f]{8,16}:([0-9A-Fa-f]{8}):[^:\s]+:[^:\s]*:[^:\s]+:\Z")
GROUP_RE = re.compile(r"^(vm|ct|host)/[A-Za-z0-9_][A-Za-z0-9._-]*\Z")
GUEST_RE = re.compile(r"(vm|ct)/([1-9][0-9]{0,8})")  # a group that is a Proxmox guest's: its number has at most nine digits
# The part of Rust's regular expressions that means the same in Python. Anything else is "not understood".
SAME_REGEX = re.compile(r"(?:[A-Za-z0-9_/ ,:=@%~-]|\\[dDwW./_-]|\.|[\^$|]|\((?:\?:)?|\)|\[\^?(?:[A-Za-z0-9_/.](?:-[A-Za-z0-9])?|\\[dw./-])+-?\]"
                        r"|(?<![*+?}(|^])(?:[*+?]|\{[0-9]{1,3}(?:,[0-9]{0,3})?\})\??)*\Z")
TOKEN_RE = re.compile(r"\\.|\[(?:\\.|[^\]\\])*\]|\(\?:|[*+?]\??|\{[0-9,]+\}\??|.")
MAX_REGEX = 200  # characters
MAX_STEPS = 20_000  # for all the filters of one job against one guest: a millisecond or two
BACKEND_RE = re.compile(r"^[a-z0-9-]{1,32}\Z")
TYPES = {"qemu": "vm", "lxc": "ct"}
NEVER = {"state": "unknown", "started": None, "ended": None, "why": "No run of this job is recorded"}
UNLISTED = {**NEVER, "why": "The backup server does not say anything about this datastore's garbage collection"}
NOT_UNDERSTOOD = "The backup server's answer was not understood"


# ---- what PBS answered, checked and reduced ----

# For a person who does not see every cluster: the full text can name what belongs to another one.
NOT_SAID = "Something here could not be read, or is not certain. The reason is shown only to people who see every cluster"
NOT_SAID_SERVER = "This backup server could not be read. The reason is shown only to people who see every cluster"
NOT_SAID_COPY = "The reason is shown only to people who see every cluster"


def rows(data: Any) -> list[dict]:
    if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
        raise PbsError(NOT_UNDERSTOOD)
    return data


def need(ok: Any) -> None:
    if not ok:
        raise PbsError(NOT_UNDERSTOOD)


def matches(pattern: re.Pattern, v: Any) -> bool:
    return isinstance(v, str) and pattern.fullmatch(v) is not None


def number(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def text(v: Any) -> str | None:
    return v[:200] if isinstance(v, str) else None


@dataclass(frozen=True)
class Run:
    """A job's last run. `over`: it has ended, however; None: nothing certain is known about it."""
    state: str = "unknown"
    started: int | None = None
    ended: int | None = None
    over: bool | None = None
    recorded: bool = False  # PBS names a run at all
    why: str | None = NEVER["why"]  # for warnings, failed and unknown. Never PBS's own text: it can hold names and addresses

    def public(self) -> dict:
        return {"state": self.state, "started": self.started, "ended": self.ended, "why": self.why}


def last_run(j: dict, upid: Any = None) -> Run:
    upid = j.get("last-run-upid") if upid is None else upid
    state, end = j.get("last-run-state"), j.get("last-run-endtime")
    if upid is None and state is None and end is None:
        return Run()
    unclear = "What the backup server says about the last run was not understood"
    m = UPID_RE.fullmatch(upid) if isinstance(upid, str) else None
    if not m:
        return Run(recorded=True, why=unclear)
    started = int(m[1], 16)
    if state is None and end is None:
        return Run("running", started, None, False, True, None)
    if not isinstance(state, str) or not state or number(end) is None or end < started:
        return Run("unknown", started, None, None, True, unclear)
    if state == "unknown":  # PBS lost how it ended, and then gives the start as the end
        return Run("unknown", started, None, True, True, "The backup server does not know how the last run ended")
    if state == "OK":
        return Run("ok", started, end, True, True, None)
    if m := re.fullmatch(r"WARNINGS: ([0-9]{1,9})", state):  # a part of the work was not done
        return Run("warnings", started, end, True, True, f"The job ended with {int(m[1])} warning{'' if int(m[1]) == 1 else 's'}")
    return Run("failed", started, end, True, True, "The job ended with an error: its task log on the backup server says which")


def version(data: Any) -> str:
    need(isinstance(data, dict) and matches(re.compile(r"[0-9.]{1,20}"), data.get("version")))
    release = data.get("release")
    return f"{data['version']}.{release}" if matches(re.compile(r"[0-9.]{1,20}"), release) else data["version"]


def usage(data: Any) -> list[dict]:
    out = []
    for r in rows(data):
        backend = r.get("backend-type", "filesystem")  # PBS's own default; servers without S3 do not name it
        need(matches(DATASTORE_RE, r.get("store")) and matches(BACKEND_RE, backend))
        out.append({"store": r["store"], "backend": backend, "mounted": r.get("mount-status") != "notmounted", "disk": {k: number(r.get(k)) for k in ("used", "total", "avail")}})
    return sorted(out, key=lambda r: r["store"])


def jobs(data: Any) -> dict[str, list[dict]]:
    """Verify or prune jobs, by datastore."""
    out: dict[str, list[dict]] = {}
    for j in sorted(rows(data), key=lambda j: str(j.get("id"))):
        need(matches(JOB_RE, j.get("id")) and matches(DATASTORE_RE, j.get("store")))
        out.setdefault(j["store"], []).append({"id": j["id"], "schedule": text(j.get("schedule")), "next_run": number(j.get("next-run")),
                                               "last": last_run(j).public(), "ns": text(j.get("ns")) or ""})
    return out


def collections(data: Any) -> dict[str, dict]:
    """Garbage collection by datastore. `stored`: `disk-bytes` belongs to the last run that went to its end, warnings or not."""
    out = {}
    for g in rows(data):
        need(matches(DATASTORE_RE, g.get("store")))
        run, size = last_run(g, g.get("upid")), number(g.get("disk-bytes"))
        out[g["store"]] = {"stored": {"bytes": size, "at": run.ended} if run.state in ("ok", "warnings") and size is not None else None,
                           "gc": {"schedule": text(g.get("schedule")), "next_run": number(g.get("next-run")), "last": run.public()}}
    return out


@dataclass(frozen=True)
class Sync:
    id: str
    push: bool
    store: str
    ns: str
    remote: str | None
    remote_store: str
    remote_ns: str
    schedule: str | None
    next_run: int | None
    run: Run
    filters: tuple[str, ...]
    max_depth: int | None
    encrypted_only: bool
    verified_only: bool

    def public(self, server: str, other: str | None) -> dict:
        """`server`: the id of the server the job is on; `other`: that of its remote, None when that one is not set up here."""
        here = {"remote": None, "server": server, "store": self.store, "ns": self.ns}
        there = {"remote": self.remote, "server": other if self.remote else server, "store": self.remote_store, "ns": self.remote_ns}
        source, target = (here, there) if self.push else (there, here)
        return {"id": self.id, "from": source, "to": target,
                "direction": "push" if self.push else "pull", "schedule": self.schedule, "next_run": self.next_run,
                "last": self.run.public(),
                "limits": {"group_filter": list(self.filters), "max_depth": self.max_depth, "encrypted_only": self.encrypted_only,
                           "verified_only": self.verified_only}}


def syncs(data: Any) -> list[Sync]:
    """The sync jobs. An option that decides what is copied and is not understood makes the whole answer so."""
    out = []
    for j in rows(data):
        ns, remote_ns, remote = j.get("ns") or "", j.get("remote-ns") or "", j.get("remote")
        filters, depth = j.get("group-filter") or [], j.get("max-depth")
        need(matches(JOB_RE, j.get("id")) and matches(DATASTORE_RE, j.get("store")) and matches(DATASTORE_RE, j.get("remote-store")))
        need(matches(NS_RE, ns) and matches(NS_RE, remote_ns) and (remote is None or matches(REMOTE_RE, remote)))
        need(j.get("sync-direction") in (None, "pull", "push"))
        need(isinstance(filters, list) and all(isinstance(f, str) and len(f) <= 1000 for f in filters))
        need(depth is None or number(depth) is not None)
        need(all(j.get(k) in (None, True, False) for k in ("encrypted-only", "verified-only")))
        out.append(Sync(id=j["id"], push=j.get("sync-direction") == "push", store=j["store"], ns=ns, remote=remote,
                        remote_store=j["remote-store"], remote_ns=remote_ns, schedule=text(j.get("schedule")),
                        next_run=number(j.get("next-run")), run=last_run(j), filters=tuple(filters), max_depth=depth,
                        encrypted_only=bool(j.get("encrypted-only")), verified_only=bool(j.get("verified-only"))))
    return sorted(out, key=lambda s: s.id)


def remotes(data: Any) -> dict[str, tuple[str, int]]:
    """The servers a PBS knows as remotes: name -> (host, port)."""
    out = {}
    for r in rows(data):
        need(matches(REMOTE_RE, r.get("name")) and isinstance(r.get("host"), str))
        out[r["name"]] = (r["host"].strip("[]").lower(), number(r.get("port")) or PBS_PORT)
    return out


@dataclass(frozen=True)
class Snapshot:
    time: int
    verified: str | None  # ok, failed; None: not verified
    encrypted: bool | None  # None: not known
    checked: int | None = None  # when the verification that says so was started


def encrypted(files: Any) -> bool | None:
    """As PBS's own encrypted-only decides (src/server/sync.rs, exclude_not_verified_or_encrypted): every file but the manifest
    and the client's log. The snapshot's `fingerprint` does not say it: signed backups have one too."""
    if not isinstance(files, list) or not files or not all(isinstance(f, dict) and isinstance(f.get("filename"), str) for f in files):
        return None
    modes = [f.get("crypt-mode") for f in files if f["filename"] not in ("index.json.blob", "client.log.blob")]
    if not modes or not all(m in ("none", "sign-only", "encrypt") for m in modes):
        return None
    return all(m == "encrypt" for m in modes)


Groups = dict[str, list[Snapshot]]  # "vm/205" -> its finished snapshots, oldest first


def snapshots(data: Any) -> Groups:
    out: Groups = {}
    for s in rows(data):
        group = f"{s.get('backup-type')}/{s.get('backup-id')}"
        need(GROUP_RE.fullmatch(group) and number(s.get("backup-time")) is not None)
        if number(s.get("size")) is None:
            continue  # not finished, or broken: not a backup
        v = s.get("verification")
        state = v.get("state") if isinstance(v, dict) else None
        m = UPID_RE.fullmatch(v["upid"]) if isinstance(v, dict) and isinstance(v.get("upid"), str) else None
        out.setdefault(group, []).append(Snapshot(s["backup-time"], state if state in ("ok", "failed") else None, encrypted(s.get("files")),
                                                  int(m[1], 16) if m else None))
    for group in out.values():
        group.sort(key=lambda s: s.time)
    return out


def namespaces(data: Any) -> set[str]:
    out = [r.get("ns") for r in rows(data)]
    need(all(matches(NS_RE, n) for n in out))
    return set(out)


def audit(data: Any) -> bool | None:
    """The token's Datastore.Audit on the one path that was asked about. The value is PBS's propagate bit (src/api2/access/mod.rs,
    list_permissions): True: on what is below the path too; False: on the path alone; None: it has none."""
    need(isinstance(data, dict) and all(isinstance(v, dict) for v in data.values()))
    said = [v["Datastore.Audit"] for v in data.values() if "Datastore.Audit" in v]
    need(all(isinstance(v, bool) for v in said))
    return all(said) if said else None


# ---- the rules ----

class TooMuch(Exception):
    """MAX_STEPS is used up."""


@dataclass
class Work:
    left: int = MAX_STEPS

    def spend(self, steps: int) -> None:
        self.left -= steps
        if self.left < 0:
            raise TooMuch


@lru_cache(maxsize=1000)
def characters(token: str) -> frozenset[str]:
    return frozenset(c for c in map(chr, range(32, 127)) if re.fullmatch(token, c, re.ASCII))


@lru_cache(maxsize=1000)
def compiled(pattern: str) -> tuple | None:
    """A regular expression as a list of nodes, each after the ones it is made of; None: not understood. Python's own search tries
    one way to match after the other, which can take for ever and cannot be stopped. PBS's (Rust's) follows all at once, as
    `search` does."""
    if len(pattern) > MAX_REGEX or not SAME_REGEX.fullmatch(pattern):
        return None
    nodes: list[tuple] = []

    def add(*node) -> int:
        nodes.append(node)
        return len(nodes) - 1
    groups: list[list[list[int]]] = [[[]]]  # the open groups, each with its alternatives, each a sequence of nodes

    def close() -> int:
        return add("any", tuple(add("all", tuple(way)) for way in groups.pop()))
    for token in TOKEN_RE.findall(pattern):
        way = groups[-1][-1]
        if token in ("(", "(?:"):
            groups.append([[]])
        elif token == ")":
            if len(groups) == 1:
                return None
            whole = close()
            groups[-1][-1].append(whole)
        elif token == "|":
            groups[-1].append([])
        elif token in ("^", "$"):
            way.append(add(token))
        elif token[0] in "*+?{":
            low, high = {"*": (0, None), "+": (1, None), "?": (0, 1)}.get(token[0], (0, 0))
            if token[0] == "{":
                least, comma, most = token.strip("{}?").partition(",")
                low, high = int(least), int(most) if most else None if comma else int(least)
            if not way or nodes[way[-1]][0] in ("^", "$") or (high is not None and high < low):
                return None
            way[-1] = add("repeat", way[-1], low, high)
        else:
            try:
                way.append(add("one", characters(token)))
            except re.error:  # a range the wrong way round
                return None
    if len(groups) > 1:
        return None
    close()
    return tuple(nodes)


def cheap(pattern: str) -> bool:
    """Whether a regular expression can be used at all. How long it takes is not judged here: `search` counts its steps."""
    return compiled(pattern) is not None


def search(pattern: str, text: str, work: Work) -> bool:
    """Whether a pattern that is `cheap` matches anywhere in the text. For every node and every place in the text it is worked out
    once where a match that begins there can end, as a number with one bit for each place. TooMuch: `work` is used up."""
    places = range(len(text) + 1)
    ends: list[list[int]] = []  # for each node, for each place

    def go(node: list[int], starts: int) -> int:
        """Where the node can end from any of the places in `starts`."""
        out = 0
        work.spend(1 + starts.bit_count())
        while starts:
            lowest = starts & -starts
            out |= node[lowest.bit_length() - 1]
            starts ^= lowest
        return out

    def repeated(node: list[int], start: int, low: int, high: int | None) -> int:
        at = 1 << start
        for _ in range(low):
            after = go(node, at)
            if after == at:
                break  # from here on nothing changes, however often: {999} takes no longer than the text is
            at = after
        out, times = at, low
        while at and (high is None or times < high):
            at = go(node, at) & ~out
            out |= at
            times += 1
        return out
    for kind, *what in compiled(pattern) or ():
        work.spend(len(places))
        if kind == "one":
            ends.append([1 << i + 1 if i < len(text) and text[i] in what[0] else 0 for i in places])
        elif kind == "^":
            ends.append([1 if i == 0 else 0 for i in places])
        elif kind == "$":
            ends.append([1 << i if i == len(text) else 0 for i in places])
        elif kind == "repeat":
            ends.append([repeated(ends[what[0]], i, *what[1:]) for i in places])
        elif kind == "any":
            work.spend(len(places) * len(what[0]))
            row = [0] * len(places)
            for n in what[0]:
                row = [a | b for a, b in zip(row, ends[n])]
            ends.append(row)
        else:
            row = [1 << i for i in places]
            for n in what[0]:
                row = [go(ends[n], at) for at in row]
            ends.append(row)
    return any(ends[-1])


@lru_cache(maxsize=20_000)
def included(filters: tuple[str, ...], group: str) -> bool | None:
    """Whether a sync job's group filters let a group through, as PBS does it; None: a filter was not understood, or all of them
    together would take more than MAX_STEPS. The answer is kept: it depends on nothing else."""
    include, exclude, work = [], [], Work()
    for f in filters:
        rule = f.removeprefix("exclude:")
        kind, _, value = rule.removeprefix("include:").partition(":") if rule == f else rule.partition(":")
        if kind == "group":
            hit = value == group
        elif kind == "type" and value in ("vm", "ct", "host"):
            hit = group.startswith(f"{value}/")
        elif kind == "regex" and cheap(value):
            try:
                hit = search(value, group, work)
            except TooMuch:
                return None
        else:
            return None
        (include if rule == f else exclude).append(hit)
    return (not include or any(include)) and not any(exclude)


# What `included` said while the present answer is made. With very many groups its shared cache is too small for one answer: the rules
# would work the first ones out again, and that without a pause.
ANSWER: ContextVar[dict[tuple[tuple[str, ...], str], bool | None]] = ContextVar("the filters of this answer")


def chosen_by(filters: tuple[str, ...], group: str) -> bool | None:
    """`included`, worked out once for an answer."""
    kept = ANSWER.get()
    if (filters, group) not in kept:
        kept[filters, group] = included(filters, group)
    return kept[filters, group]


@dataclass(frozen=True)
class Judged:
    state: str
    why: str | None = None


def ready(s: Snapshot, job: Sync) -> int:
    """From when on a run of the job can take the snapshot: with verified-only not before its verification has begun."""
    return max(s.time, s.checked or 0) if job.verified_only and s.verified == "ok" else s.time


def expected_of(fit: list[Snapshot], copy: list[Snapshot], job: Sync, now: float) -> Judged:
    """The state when the newest of `fit`, the snapshots that the job copies, is not in the copy."""
    want, first, started = fit[-1], min(ready(s, job) for s in fit), job.run.started
    if job.run.over and started is not None and want.time < started <= ready(want, job):
        # The run was after the backup, but before its verification. Then the newest one it could take must be there: without
        # this, a sync that fails every day would look like one that waits for the next verification.
        could = [s for s in fit if ready(s, job) < started]
        if could and could[-1].time not in {s.time for s in copy}:
            want = could[-1]
    return expected(ready(want, job), first, copy, job, now)


def expected(at: int, first: int | None, copy: list[Snapshot], job: Sync, now: float) -> Judged:
    """The state when a snapshot that the job can take from the time `at` on is not in the copy. `first`: the same time of the
    first one it could take."""
    run = job.run
    if run.state == "running":
        return Judged("syncing")
    if not run.recorded:
        # Overdue: it never ran. When PBS has lost its record of a job it counts the next run from now, so it is never overdue
        # then (src/server/jobstate.rs), and whether the job has run before is not known.
        if job.next_run is not None and now - job.next_run > OVERDUE_S:
            return Judged("behind", "The sync that was due has not started")
        return Judged("unknown", "No run of the sync job is recorded")
    if run.over is None or run.started is None:
        return Judged("unknown", "The state of the sync job was not understood")
    if run.started > now + CLOCK_SLACK_S:
        return Judged("unknown", "The sync job's last run is dated in the future: a clock was wrong")
    failed = run.state == "failed"
    if not copy and first is not None and run.started > first:
        why = "No backup of this guest is in the copy, though a sync has run since its first backup"
        return Judged("missing", why + (": the last one failed" if failed else ""))
    if run.started > at:
        return Judged("behind", "The last sync failed and ended without this guest's newest backup" if failed
                      else "The last sync ended without this guest's newest backup")
    if job.next_run is None:
        return Judged("unknown", "The sync job has no next run, and none has started since the newest backup")
    if now - job.next_run > OVERDUE_S:
        return Judged("behind", "The sync that was due has not started")
    return Judged("waiting")


def judge(group: str, source: list[Snapshot], copy: list[Snapshot], job: Sync, reached: bool, now: float) -> Judged:
    """One group in one copy, by one sync job. `reached`: the job's max-depth includes the namespace."""
    newest, there = source[-1], {s.time for s in copy}
    if newest.time in there:
        return Judged("synced")
    if not reached:
        return Judged("excluded", "The sync job's max-depth leaves this namespace out")
    chosen = chosen_by(job.filters, group)
    if chosen is None:
        return Judged("unknown", "The sync job's group filter was not understood")
    if not chosen:
        return Judged("excluded", "The sync job's group filter leaves this guest out")
    if newest.time > now + CLOCK_SLACK_S:
        return Judged("unknown", "The newest backup is dated in the future: a clock was wrong")
    if job.encrypted_only and newest.encrypted is None:
        return Judged("unknown", "Whether the newest backup is encrypted is not known, and the sync job copies encrypted ones only")
    fit = [s for s in source if (not job.encrypted_only or s.encrypted) and (not job.verified_only or s.verified == "ok")]
    first = min(ready(s, job) for s in fit) if fit else None
    if fit and fit[-1] is newest:
        return expected_of(fit, copy, job, now)
    # The newest one is left out by an option that chooses snapshot by snapshot. If it is only not verified yet, the next run
    # may still take it. If not: the newest one that the job does copy must be there.
    plain = job.encrypted_only and not newest.encrypted
    if not plain and newest.verified is None and (job.run.started is None or job.run.started <= newest.time or job.run.state == "running"):
        return expected(newest.time, first, copy, job, now)
    if fit and fit[-1].time not in there:
        return expected_of(fit, copy, job, now)
    if plain:
        return Judged("excluded", "The sync job copies encrypted backups only, and the newest one is not encrypted")
    return Judged("excluded", "The sync job copies verified backups only, and the newest one "
                  + ("failed its verification" if newest.verified == "failed" else "is not verified"))


WORST = ("missing", "behind", "unknown", "waiting", "syncing", "synced", "excluded")
# Of several sources: one whose newest backup a job leaves out is not made up for by another one that is synced.
WORST_SOURCE = (*WORST[:-2], "excluded", "synced")


def judge_all(group: str, source: list[Snapshot], copy: list[Snapshot], by: list[tuple[Sync, bool]], now: float) -> Judged:
    """Several jobs may fill one copy, each with a part of the guests: one that leaves the guest out says nothing about it."""
    return min((judge(group, source, copy, job, reached, now) for job, reached in by), key=lambda j: WORST.index(j.state))


# ---- places ----

@dataclass
class Place:
    server: PbsReader
    store: str
    ns: str
    storages: list[str] = field(default_factory=list)
    by: list[tuple[Sync, bool]] = field(default_factory=list)  # a copy: its sync jobs, and whether they reach this namespace
    origins: "list[Place]" = field(default_factory=list)  # where each of them copies from
    mixed: list[Sync] = field(default_factory=list)  # jobs that write into this copy from a place that is not this cluster's
    groups: Groups | None = None
    error: str | None = None

    @property
    def key(self) -> str:
        return "/".join(x for x in (self.server.server.id, self.store, self.ns) if x)

    @property
    def label(self) -> str:
        label = self.server.server.labels.get(self.store, self.store)
        return f"{label}/{self.ns}" if self.ns else label

    def public(self) -> dict:
        """A copy with several sources names the first one."""
        return {"key": self.key, "server": self.server.server.id, "store": self.store, "ns": self.ns,
                "role": "copy" if self.origins else "primary", "label": self.label,
                "storages": sorted(self.storages), "via": self.by[0][0].id if self.by else None,
                "from": self.origins[0].key if self.origins else None}

    def above(self) -> "list[Place]":
        """All the places that this copy is filled from, directly or through other copies."""
        out: list[Place] = []
        for p in self.origins:
            out += [x for x in (p, *p.above()) if not any(x is y for y in out)]
        return out

    def first(self) -> "list[Place]":
        """Those of them that are no copies themselves; a primary place is its own."""
        return [p for p in self.above() if not p.origins] if self.origins else [self]


def server_of(readers: list[PbsReader], host: Any, port: Any) -> PbsReader | None:
    """The configured server at an address: its endpoint's or one of its `addresses`, on the endpoint's port. No name lookup."""
    if not isinstance(host, str) or not str(port).isdigit():
        return None
    return next((r for r in readers if int(port) == r.server.port and host.lower() in (r.server.host, *r.server.addresses)), None)


def primaries(readers: list[PbsReader], storage_cfg: Any) -> tuple[dict[str, Place], list[dict]]:
    out: dict[str, Place] = {}
    errors = []
    for st in storage_cfg if isinstance(storage_cfg, list) else []:
        if not isinstance(st, dict) or st.get("type") != "pbs" or st.get("disable"):
            continue
        reader = server_of(readers, st.get("server"), st.get("port") or PBS_PORT)
        if reader is None:
            continue
        ns = st.get("namespace") or ""
        if not matches(DATASTORE_RE, st.get("datastore")) or not matches(NS_RE, ns):
            errors.append({"location": None, "error": f"The datastore of storage {st.get('storage')} was not understood"})
            continue
        place = Place(reader, st["datastore"], ns)
        out.setdefault(place.key, place).storages.append(str(st.get("storage")))
    return dict(sorted(out.items())), errors


def below(ns: str, anchor: str) -> list[str] | None:
    """The part of `ns` below `anchor`; None: it is not there."""
    parts, top = (n.split("/") if n else [] for n in (ns, anchor))
    return parts[len(top):] if parts[:len(top)] == top else None


End = tuple[PbsReader | None, str, str]


@dataclass
class Read:
    """What one server said, or why it could not be read."""
    reader: PbsReader
    why: str | None = None
    version: str | None = None
    usage: list[dict] = field(default_factory=list)
    verify: dict = field(default_factory=dict)
    prune: dict = field(default_factory=dict)
    gc: dict = field(default_factory=dict)
    syncs: list[Sync] = field(default_factory=list)
    remotes: dict[str, tuple[str, int]] = field(default_factory=dict)
    fetched_at: float | None = None

    def other(self, job: Sync, readers: list[PbsReader]) -> PbsReader | None:
        """The server at the far end of a sync job; None: it is not one that is set up here."""
        return self.reader if job.remote is None else server_of(readers, *self.remotes.get(job.remote, (None, None)))

    def ends(self, job: Sync, readers: list[PbsReader]) -> tuple[End, End]:
        """Where a sync job copies from, and to: (server or None, datastore, namespace) each."""
        here, there = (self.reader, job.store, job.ns), (self.other(job, readers), job.remote_store, job.remote_ns)
        return (here, there) if job.push else (there, here)

    def public(self, first: set[tuple[int, str]], readers: list[PbsReader], only: list[Place] | None = None) -> dict:
        """`first`: the datastores with primary places, which come before the others. `only`: just what concerns these places; None: everything."""
        nothing = {"stored": None, "gc": {"schedule": None, "next_run": None, "last": UNLISTED}}

        def concerns(server: PbsReader | None, store: str, ns: str | None = None) -> bool:
            return only is None or any(p.server is server and p.store == store and (ns is None or below(p.ns, ns) is not None) for p in only)

        def of(jobs: dict, store: str) -> list[dict]:
            return [{k: v for k, v in j.items() if k != "ns"} for j in jobs.get(store, []) if concerns(self.reader, store, j["ns"])]

        def public(job: Sync) -> dict:
            other = self.other(job, readers)
            return job.public(self.reader.server.id, other.server.id if other else None)
        return {"id": self.reader.server.id, "name": self.reader.server.name, "known": self.why is None, "why": self.why, "version": self.version,
                "datastores": [{"store": u["store"], "backend": u["backend"], "disk": u["disk"],
                                "stored": self.gc.get(u["store"], nothing)["stored"], "verify": of(self.verify, u["store"]),
                                "prune": of(self.prune, u["store"]), "gc": self.gc.get(u["store"], nothing)["gc"]}
                               for u in sorted(self.usage, key=lambda u: ((id(self.reader), u["store"]) not in first, u["store"]))
                               if concerns(self.reader, u["store"])],
                "syncs": [public(s) for s in self.syncs if all(concerns(*end) for end in self.ends(s, readers))]}


def add_copies(places: dict[str, Place], reads: list[Read]) -> list[dict]:
    """Adds the copies the sync jobs make of the primary places. Returns what could not be placed. A push to a server that is not set
    up is not among it: the job is listed, and its `to.server` is null."""
    readers, errors = [r.reader for r in reads], []
    sources = list(places.values())
    # each (source place, server or None, store, namespace) a job fills, and whether its max-depth goes that far
    found = []
    for read in reads:
        for job in read.syncs:
            source, target = read.ends(job, readers)
            for place in sources:
                rest = below(place.ns, source[2])
                if place.server is not source[0] or place.store != source[1] or rest is None:
                    continue
                ns = "/".join(x for x in (target[2], *rest) if x)
                reached = job.max_depth is None or len(rest) <= job.max_depth
                if target[0] is None:
                    continue
                if matches(NS_RE, ns):
                    found.append((place, Place(target[0], target[1], ns), job, reached))
                elif reached:
                    errors.append({"location": place.key, "error": f"Sync job {job.id} cannot copy this: the namespace would be too deep "
                                   "or too long for PBS"})
    covered = {id(place) for place, _, _, reached in found if reached}
    for place, target, job, reached in sorted(found, key=lambda f: not f[3]):  # the jobs that reach the namespace first
        if not reached and id(place) in covered:
            continue  # another job copies this namespace
        have = places.setdefault(target.key, target)
        if have is place or any(p is have for p in place.above()):
            continue  # it is a copy of itself, in a circle: it stays what the cluster's storages make it
        if not reached and have.origins and not any(p is place for p in have.origins):
            errors.append({"location": place.key, "error": f"Sync job {job.id} does not copy this: its max-depth leaves the namespace out"})
        have.origins.append(place)
        have.by.append((job, reached))
    return errors


def in_reach(job: Sync, anchor: str, ns: str) -> list[str] | None:
    """The part of `ns` below `anchor`, one end of the job; None: the job does not go there."""
    rest = below(ns, anchor)
    return None if rest is None or (job.max_depth is not None and len(rest) > job.max_depth) else rest


async def find_mixed(places: dict[str, Place], reads: list[Read]) -> list[dict]:
    """Finds the sync jobs that write into a copy from a place that is not this cluster's: a guest of another cluster can have
    the same number there. Returns what to say about them, and about the pulls from a server that is not recognised, if they may
    concern this cluster: they write into one of its places, or read a datastore of the same name on another server."""
    readers, errors = [r.reader for r in reads], []
    for read in reads:
        for job in read.syncs:
            source, target = read.ends(job, readers)
            into = [(p, rest) for p in places.values() if p.server is target[0] and p.store == target[1]
                    and (rest := in_reach(job, target[2], p.ns)) is not None]
            if source[0] is None and (into or any(p.storages and p.server is not read.reader and p.store == source[1]
                                                  and in_reach(job, source[2], p.ns) is not None for p in places.values())):
                errors.append({"location": Place(*target).key, "error": f"Sync job {job.id} copies from the remote {job.remote}, which is not known as "
                               "one of the backup servers set up here: what it copies is not shown. If it is one of them, check its `addresses`, "
                               "and that the token may see the remote"})
            for place, rest in into:
                ns = "/".join(x for x in (source[2], *rest) if x)
                if not place.origins or not matches(NS_RE, ns):  # PBS can have no such namespace
                    continue
                if source[0] is not None:
                    if (key := Place(source[0], source[1], ns).key) in places:
                        continue
                    if rest:  # the job copies every namespace below its own: is this one there?
                        try:
                            if ns not in (await source[0].read(f"/admin/datastore/{source[1]}/namespace", namespaces)).value:
                                continue
                        except PbsError:
                            pass  # it may be there
                place.mixed.append(job)
                errors.append({"location": place.key, "error": f"Sync job {job.id} fills this copy too, from "
                               + (f"{key}, which holds none of this cluster's storages" if source[0] else "a backup server that is not set up here")
                               + ": a guest with the same number there cannot be told apart"})
    return errors


def foreign(place: Place, group: str) -> Judged | None:
    """Whether what is in a copy under this guest's number can be another guest's. What is mixed on the way is mixed here too."""
    for p in (place, *place.above()):
        for job in p.mixed:
            if chosen_by(job.filters, group) is not False:
                return Judged("unknown", f"Sync job {job.id} fills {'this copy' if p is place else p.key} from a place that is not this "
                              "cluster's: these can be another guest's backups")
    return None


def newest(place: Place, group: str) -> dict:
    if place.groups is None or foreign(place, group):
        return {"location": place.key, "count": None, "first": None, "last": None, "verified": None, "encrypted": None}
    have = place.groups.get(group, [])
    last = have[-1] if have else None
    return {"location": place.key, "count": len(have), "first": have[0].time if have else None, "last": last.time if last else None,
            "verified": last.verified if last else None, "encrypted": last.encrypted if last else None}


def unread(place: Place) -> Judged:
    return Judged("unknown", f"{place.label}: {place.error}")


def judge_from(place: Place, source: Place, group: str, now: float) -> Judged:
    """A copy against one place that it is filled from, on every way between the two. A copy of a copy that lacks the newest backup
    is not synced because the copy before it lacks it too."""
    if place.groups is None:
        return unread(place)
    there, here = source.groups[group], place.groups.get(group, [])
    ways = []
    for before in {id(p): p for p in place.origins}.values():
        by = [job for origin, job in zip(place.origins, place.by) if origin is before]
        if before is source:
            ways.append(judge_all(group, there, here, by, now))
        elif any(p is source for p in before.above()):
            ways.append(judge_through(before, source, group, here, by, now))
    return min(ways, key=lambda j: WORST.index(j.state))


def judge_through(before: Place, source: Place, group: str, here: list[Snapshot], by: list[tuple[Sync, bool]], now: float) -> Judged:
    """The same when the jobs `by` read the copy `before`."""
    middle = (before.groups or {}).get(group, [])
    # What verified-only looks at is the verification in the place that the job reads: a sync does not copy it.
    seen = {s.time: s for s in middle}
    own = judge_all(group, [seen.get(s.time, s) for s in source.groups[group]], here, by, now)
    if own.state in ("synced", "excluded"):
        return own
    above = judge_from(before, source, group, now)
    if above.state != "excluded":
        return above if above.state == "unknown" else own
    # The newest backup is left out on the way here. What did come through must be in this copy too.
    own = judge_all(group, middle, here, by, now) if middle else above
    return above if own.state in ("synced", "excluded") else own


def compared_with(place: Place, group: str) -> list[Place]:
    """The places that a guest's copy is held against: the first ones, and a copy on the way only when a storage of the cluster
    has written something newer there."""
    held = [p for p in place.above() if p.groups and p.groups.get(group)]
    first = [p for p in held if not p.origins]
    newest_there = max((p.groups[group][-1].time for p in first), default=-1)
    return first + [p for p in held if p.origins and p.groups[group][-1].time > newest_there]


def copy_state(place: Place, group: str, now: float) -> dict:
    """Whether the newest backup of the guest, wherever this cluster wrote it, is in the copy: a storage may write into the copy
    itself, too. If not, each source is judged with its own jobs, and the worst counts."""
    def answer(j: Judged, behind: int | None = None) -> dict:
        return {"state": j.state, "behind": None if j.state in ("unknown", "excluded") else behind, "why": j.why}
    if place.groups is None:
        return answer(unread(place))
    if mixed := foreign(place, group):
        return answer(mixed)
    here, held, first = place.groups.get(group, []), compared_with(place, group), place.first()
    # Storages of the cluster write into a copy on the way too, or `add_copies` would not follow it: unread, it can hide a backup.
    judged = [(p, unread(p)) for p in place.above() if p.groups is None]
    times = [p.groups[group][-1].time for p in held]
    if place.storages and here and here[-1].time <= now + CLOCK_SLACK_S:  # one dated in the future proves nothing
        times.append(here[-1].time)
    last = max(times, default=None)
    if not judged and last in {s.time for s in here}:
        return answer(Judged("synced"), 0)
    for p in held:
        own = p.groups[group][-1].time
        # A sync takes nothing that is older than the copy's newest (src/server/pull.rs, last_sync_time): that is no fault.
        if own == last or not here or own > here[-1].time:
            j = judge_from(place, p, group, now)
            judged.append((p, Judged(j.state, f"{p.label}: {j.why}") if j.why and len(first) > 1 else j))
    if not judged:
        return answer(Judged("unknown", "The source holds no backup of this guest to compare with"))
    newer = {s.time for p, j in judged if p.groups and j.state != "excluded" for s in p.groups[group] if not here or s.time > here[-1].time}
    worst = min((j for _, j in judged), key=lambda j: WORST_SOURCE.index(j.state))
    # At least the source's newest backup is missing, also when the copy's own newest one is later than that.
    return answer(worst, max(len(newer), 1))


def not_in_source(place: Place, group: str) -> bool:
    """Whether a copy holds the group while every place that it is made from was read and holds nothing of it. Another copy can hold it."""
    return bool(place.groups and place.groups.get(group)) and not foreign(place, group) and all(
        p.groups is not None and not p.groups.get(group) for p in place.above())


def deleted_groups(places: list[Place], resources: Any) -> list[tuple[int, str]] | None:
    """The groups of guests that this cluster does not have, by the number alone as `deleted` of /cluster/backups. None: which guests
    it has is not known. Proxmox lists the nodes among the resources too, so an empty list is no answer. A row with a number is a guest,
    whatever its type is."""
    guests = [r.get("vmid") for r in resources or [] if r.get("type") in TYPES or r.get("vmid") is not None]
    if not resources or not all(isinstance(v, int) for v in guests):
        return None
    found = {(int(m[2]), m[1]) for p in places for group in p.groups or () if (m := GUEST_RE.fullmatch(group))}
    return [(vmid, f"{kind}/{vmid}") for vmid, kind in sorted(found - {(v, k) for v in guests for k in ("vm", "ct")})]


def guest_copies(places: list[Place], group: str, now: float, deleted: bool = False) -> list[dict]:
    """A guest's entry for each place. A primary place and its copies in which nothing is found of the guest are left out.
    `deleted`: the guest does not exist, so a copy that nothing is left to compare with is no fault."""
    def state(p: Place) -> dict:
        if not p.origins or deleted and not_in_source(p, group):
            return {"state": "not_in_source" if p.origins else None, "behind": None, "why": None}
        return copy_state(p, group, now)

    def found_in(p: Place) -> bool:
        return p.groups is None or bool(p.groups.get(group))
    kept = set()
    for p in places:
        if found_in(p):  # of several sources only the ones that hold the guest, if any does
            kept |= {id(f) for f in [f for f in p.first() if found_in(f)] or p.first()}
    return [{**newest(p, group), **state(p)} for p in places if any(id(f) in kept for f in p.first())]


# ---- reading ----

def open_readers(settings: Settings, clock, wall) -> list[PbsReader]:
    """The clients of site.json's backup servers. A missing token or certificate stops the process, as for a cluster."""
    out = []
    for s in settings.site.backup_servers:
        try:
            out.append(PbsReader(s, PbsClient(s, read_token(s.token_file), tls_context(s.cert), clock=clock), clock=clock, wall=wall))
        except ConfigError as e:
            raise ConfigError(f"site.json: backup server {s.id}: {e}") from None
    return out


async def may_audit(reader: PbsReader, where: str) -> Result:
    return await reader.read(RIGHTS, audit, ns=where)


async def read_server(reader: PbsReader, stores: set[str]) -> Read:
    """Everything but the snapshots. One part that cannot be read makes the server unknown: a job list that is missing
    must not look like "no jobs". PBS leaves out what a token may not see without saying so, therefore the token's rights are
    read too: on every datastore it can see, and on `stores`, the ones that the cluster's storages use. But a removable datastore
    that is not mounted is listed to every token (src/api2/status/mod.rs): it counts only if something uses it."""
    try:
        first = await reader.read("/version", version)  # alone, so that a server that is down costs one time-out
        parts = await asyncio.gather(*(reader.read(path, understand) for path, understand in (
            ("/status/datastore-usage", usage), ("/admin/verify", jobs), ("/admin/prune", jobs), ("/admin/gc", collections),
            ("/admin/sync", syncs))), return_exceptions=True)
        for p in parts:
            if isinstance(p, BaseException):
                raise p
        if any(s.remote for s in parts[4].value):
            parts.append(await reader.read("/config/remote", remotes))
        used = stores | {s.store for s in parts[4].value} | {s.remote_store for s in parts[4].value if s.remote is None}
        stores = sorted(stores | {u["store"] for u in parts[0].value if u["mounted"] or u["store"] in used})
        rights = await asyncio.gather(*(may_audit(reader, s) for s in stores), return_exceptions=True)
        for r in rights:
            if isinstance(r, BaseException):
                raise r
        blind = [s for s, r in zip(stores, rights) if r.value is None]
        shallow = [s for s, r in zip(stores, rights) if r.value is False]
        if blind or shallow:
            why = [f"The token has no Datastore.Audit on {', '.join(blind)}: PBS hides jobs and backups from it"] if blind else []
            why += [f"The token's Datastore.Audit on {', '.join(shallow)} does not propagate: PBS hides the jobs and backups of the namespaces "
                    "from it"] if shallow else []
            return Read(reader, why=". ".join(why))
    except PbsError as e:
        return Read(reader, why=str(e))
    return Read(reader, None, first.value, *(p.value for p in parts), fetched_at=min(p.fetched_at for p in (first, *parts, *rights)))


async def read_place(place: Place) -> float | None:
    """The snapshots of one place, into it. Returns when they were read. PbsForbidden goes to the caller."""
    path = f"/admin/datastore/{place.store}"
    # A copy is read again when a run of its job has started or ended since: the list from before says nothing about it.
    mark = ",".join(f"{job.id}:{job.run.started}:{job.run.over}" for job, _ in place.by)
    where = f"{place.store}/{place.ns}"
    try:
        # A namespace can have rights of its own. With too few PBS does not refuse: it lists the token's own backups only.
        if place.ns and len(f"/datastore/{where}") <= ACL_PATH_MAX and (await may_audit(place.server, where)).value is None:
            raise PbsForbidden("The token has no Datastore.Audit on this namespace")
        r = await place.server.read(f"{path}/snapshots", snapshots, ns=place.ns, ttl=TTL_SNAPSHOTS, mark=mark)
        place.groups = r.value
        return r.fetched_at
    except PbsForbidden:
        raise
    except PbsStatus as e:
        try:  # PBS answers with an error for a namespace that is not there (yet)
            known = await place.server.read(f"{path}/namespace", namespaces) if place.ns else None
            if known is not None and place.ns not in known.value:
                place.groups = {}
                return known.fetched_at
        except PbsError:
            pass
        place.error = str(e)
    except PbsError as e:
        place.error = str(e)
    return None


@dataclass
class Kit:
    readers: list[PbsReader]
    resources: Callable  # () -> Result of /cluster/resources
    storage_cfg: Callable  # () -> Result of /storage
    wall: Callable[[], float]
    envelope: Callable
    sees_all: Callable  # (request) -> whether the person who asks sees every cluster


def without_names(data: dict) -> dict:
    """The same answer without the texts that can name a datastore, a namespace or a job of another cluster on the same server."""
    keys = {p["key"] for p in data["locations"]} | {f"{p['server']}/{p['store']}" for p in data["locations"]} | {s["id"] for s in data["servers"]}
    errors = [{"location": e["location"] if e["location"] in keys else None, "error": NOT_SAID} for e in data["errors"]]

    def guests(of: list[dict] | None) -> list[dict] | None:
        return of and [{**g, "copies": [{**c, "why": c["why"] and NOT_SAID_COPY} for c in g["copies"]]} for g in of]
    return {**data, "servers": [{**s, "why": s["why"] and NOT_SAID_SERVER} for s in data["servers"]], "guests": guests(data["guests"]),
            "deleted": guests(data["deleted"]), "errors": [e for n, e in enumerate(errors) if e not in errors[:n]]}


def nothing(why: str) -> dict:
    return {"configured": False, "why": why, "servers": [], "locations": [], "guests": [], "deleted": None, "errors": []}


def register(app, k: Kit) -> None:
    async def build(sees_all: bool) -> Result:
        if not k.readers:
            return Result(nothing("No backup server is set up in site.json"), k.wall(), stale=False, hit=False)
        storage = await k.storage_cfg()
        places, errors = primaries(k.readers, storage.value)
        if not places:
            return Result({**nothing("No storage of this cluster is on a backup server that is set up in site.json"), "errors": errors},
                          storage.fetched_at, storage.stale, hit=False)
        resources = await k.resources()
        reads = await asyncio.gather(*(
            read_server(r, {p.store for p in places.values() if p.server is r}) for r in k.readers))
        times = [storage.fetched_at, resources.fetched_at, *(r.fetched_at for r in reads if r.fetched_at is not None)]
        errors += add_copies(places, reads)
        errors += await find_mixed(places, reads)
        down = {id(r.reader): r.why for r in reads if r.why}

        async def fill(place: Place) -> str | None:
            """The key of a copy that this token may not read: it is not listed."""
            if id(place.server) in down:
                place.error = down[id(place.server)]
                return None
            try:
                if (at := await read_place(place)) is not None:
                    times.append(at)
            except PbsForbidden as e:
                place.error = str(e)
                if place.origins and not place.storages:
                    return place.key
            return None
        hidden = {key for key in await asyncio.gather(*(fill(p) for p in places.values())) if key}
        errors += [{"location": p.key, "error": p.error} for p in places.values() if p.error]
        # A server that was not read and holds no known place may hold copies that nothing else here names.
        errors += [{"location": r.reader.server.id, "error": r.why} for r in reads if r.why and not any(p.server is r.reader for p in places.values())]
        shown = [p for p in places.values() if p.key not in hidden]
        shown.sort(key=lambda p: (bool(p.origins), p.key))
        used = {id(p.server) for p in shown}
        ours = {(id(p.server), p.store) for p in places.values()}  # `errors` is about these only
        first = {(id(p.server), p.store) for p in shown if not p.origins}
        for r in reads:
            used |= {id(r.reader)} if r.why else set()  # it may hold copies: that it was not read is said
            mine = [u for u in r.usage if (id(r.reader), u["store"]) in ours]
            errors += [{"location": f"{r.reader.server.id}/{u['store']}", "error": "PBS gives no sizes for this datastore: it is probably not mounted"}
                       for u in mine if u["disk"]["total"] is None]
            errors += [{"location": f"{r.reader.server.id}/{u['store']}", "error": "PBS says nothing about this datastore's garbage collection: "
                        "whether one is scheduled is not known"} for u in mine if u["store"] not in r.gc]
        now = k.wall()
        guests = sorted((r for r in resources.value or [] if r.get("type") in TYPES and isinstance(r.get("vmid"), int)), key=lambda r: r["vmid"])
        groups = [(g["vmid"], f"{TYPES[g['type']]}/{g['vmid']}") for g in guests]
        gone = None if resources.stale else deleted_groups(shown, resources.value)
        ANSWER.set({})
        for filters in {job.filters for s in shown for p in (s, *s.above()) for job in (*(job for job, _ in p.by), *p.mixed) if job.filters}:
            for _, group in (*groups, *(gone or ())):
                chosen_by(filters, group)  # kept for the rules below
                await asyncio.sleep(0)  # other requests go on in between

        async def entries(of: list[tuple[int, str]], deleted: bool = False) -> list[tuple[str, dict]]:
            out = []
            for vmid, group in of:
                out.append((group, {"vmid": vmid, "copies": guest_copies(shown, group, now, deleted=deleted)}))
                await asyncio.sleep(0)
            return out
        if gone:  # what is only in copies that another place fills too can be another cluster's guest
            gone = [(vmid, group) for vmid, group in gone if any((p.groups or {}).get(group) and not foreign(p, group) for p in shown)]
        if not gone and (any(r.why for r in reads) or any(p.groups is None for p in places.values())):
            gone = None  # "none" is said only when everything was read
        data = {"configured": True, "why": None, "servers": [r.public(first, k.readers, None if sees_all else shown) for r in reads if id(r.reader) in used],
                "locations": [p.public() for p in shown],
                "guests": [g for _, g in await entries(groups)],
                "deleted": None if gone is None else [{"type": group.partition("/")[0], **g} for group, g in await entries(gone, deleted=True)],
                "errors": errors}
        return Result(data, min(times), storage.stale or resources.stale, hit=False)

    @app.get("/api/v1/cluster/backup-copies")
    async def backup_copies(request: Request):
        sees_all = k.sees_all(request)
        r = await build(sees_all)
        if not sees_all:
            r = replace(r, value=without_names(r.value))
        # Plain values already. FastAPI would go through all of them first, which takes much longer than writing them, without a pause.
        return JSONResponse(k.envelope(r))
