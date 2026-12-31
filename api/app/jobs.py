# SPDX-License-Identifier: AGPL-3.0-or-later
"""Jobs (PROV-01): a chain of Proxmox tasks that is one thing to the person who asked for it.

"Create as template" is two tasks (create, then template); "deploy 3 from a template" is three chains of clone →
configure → resize → HA → start. Proxmox runs each step as its own task, and a step can only begin once the one
before it has ended (the clone holds the VM's lock, the template is locked while it is cloned), so the API runs the
chain in the background and the UI follows the job: `GET /api/v1/jobs/{id}`, one entry in the task tray, with steps.

- Chains run one after another, steps in order. A failed step fails its chain; the chains after it are skipped
  ("an earlier VM failed"), because the cause (storage full, a lock, a name taken) usually hits them too.
- Every Proxmox call of a step goes through the audited write path (app/pve_ops.py `call`, its own attempt line
  before and result line after, the job id in the target). Waiting is done with the read token
  (`nodes/{node}/tasks/{upid}/status`), every `job_poll_seconds`.
- A task that is still running after `job_task_timeout` is left alone: the step says so and the job stops. A write
  that may have reached Proxmox without an answer (504 `write_uncertain`) is never sent again either.
- Jobs live in memory and are saved to the state volume after every change (app/state.py). After a restart they are
  shown as they were, a running one as "interrupted": nothing resumes it.
- A person can stop an import of several VMs (app/imports.py): `source.stopped_by`. If nothing in it failed, the job ends as "stopped".
  It is saved as "failed", because an older API and its page do not know the word; reading it again makes it "stopped" from `source`.
- Where changes are made with each person's own account in Proxmox, a job keeps who it is for (their id and groups) and never the ticket. A step without a good
  sign-in is `waiting` (app/prov.py), and is saved as "running".
"""

from __future__ import annotations

import asyncio
import logging
import secrets
from dataclasses import asdict, dataclass, field
from typing import Any, Awaitable, Callable

from .state import StateError, StateStore

log = logging.getLogger("overvisor.pve")

ENDED = frozenset({"ok", "warnings", "failed", "skipped", "interrupted"})


@dataclass
class Step:
    key: str  # clone | configure | resize | ha | start | create | template | check
    label: str
    status: str = "pending"  # pending | running | waiting (for a sign-in to Proxmox) | ok | warnings | failed | skipped | interrupted
    upid: str | None = None
    node: str | None = None
    detail: str | None = None
    started: float | None = None
    ended: float | None = None


@dataclass
class Chain:
    vmid: int
    name: str
    node: str
    steps: list[Step]
    status: str = "pending"
    guest = None  # app/prov.py `keep`: which guest it is about. No annotation, so no field: in no answer and in no file

    @property
    def waits(self) -> bool:
        return any(s.status == "waiting" for s in self.steps)

    def after_failure(self) -> str:
        """A chain that a person stopped while it waited has no step that failed."""
        return "failed" if any(s.status in ("failed", "interrupted") for s in self.steps) or not any(s.status == "skipped" for s in self.steps) else "skipped"


@dataclass
class Job:
    id: str
    kind: str  # deploy | create-template | convert-template | create-container | move-cluster | import
    title: str  # "Deploy 3 from debian-13-cloud"
    user: str
    oid: str
    node: str  # the node of the first chain (the tray's "on")
    created: float
    chains: list[Chain]
    status: str = "running"  # running | ok | warnings | failed | stopped | interrupted
    ended: float | None = None
    source: dict = field(default_factory=dict)  # {"vmid": 901, "node": "node4", "name": …} for deploy
    shown: str = ""  # OIDC-01: the name for other people (Identity.shown), when it is not `user`
    role_from: str = ""  # Identity.role_from, for the audit lines of the later steps; in memory only
    groups: tuple[str, ...] = ()  # the person's at the start; in memory only

    def public(self) -> dict:
        d = asdict(self)
        d.pop("oid", None)
        d.pop("role_from")
        d.pop("groups")
        d["user"] = d.pop("shown") or d["user"]
        return d

    def saved(self) -> dict:
        d = asdict(self)
        d.pop("role_from")
        d.pop("groups")
        for s in (s for c in d["chains"] for s in c["steps"] if s["status"] == "waiting"):  # as below: an older API does not know the word
            s["status"] = "running"
        if not self.shown:  # an API from before OIDC-01 (after a rollback) refuses a field it does not know
            d.pop("shown")
        if self.status == "stopped":  # as above: an older page would call it "Waiting"
            d["status"] = "failed"
        return d

    def stopped(self) -> bool:
        """A person stopped the VMs that did not run, and none of the others failed."""
        return "stopped_by" in self.source and not any(c.status in ("failed", "interrupted") for c in self.chains)


def job_from_dict(d: dict) -> Job | None:
    try:
        chains = [Chain(**{**c, "steps": [Step(**s) for s in c["steps"]]}) for c in d["chains"]]
        job = Job(**{**d, "chains": chains, "oid": d.get("oid", "")})
        if job.status == "failed" and job.stopped():
            job.status = "stopped"
        return job
    except (KeyError, TypeError):
        return None


class StepFailed(Exception):
    pass


class JobRunner:
    def __init__(self, store: StateStore, wall: Callable[[], float], *, poll_seconds: float, task_timeout: float,
                 read_status: Callable[[str, str], Awaitable[dict]], sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep):
        self.store = store
        self.wall = wall
        self.poll_seconds = poll_seconds
        self.task_timeout = task_timeout
        self.read_status = read_status
        self.sleep = sleep
        self.tend: Callable[[], Awaitable[None]] | None = None  # app/prov.py: keeps the sign-ins of the people whose jobs run
        self.jobs: dict[str, Job] = {}
        self._running: set[asyncio.Task] = set()
        self.noticed: dict[str, float] = {}  # the jobs found interrupted at this start -> when; in memory only
        for d in store.load_jobs():
            j = job_from_dict(d)
            if j is None:
                store.not_understood(store.jobs_file)
                continue
            if j.status == "running":
                j.status = "interrupted"
                self.noticed[j.id] = wall()
                for c in j.chains:
                    for s in c.steps:
                        if s.status in ("running", "pending"):
                            s.status = "interrupted"
                            s.detail = s.detail or j.source.get("interrupted") or "The API restarted while this job ran; check Proxmox's task list"
                    if c.status not in ENDED:
                        c.status = "interrupted"
            self.jobs[j.id] = j

    # ---- bookkeeping ----

    def new(self, *, kind: str, title: str, user: str, oid: str, chains: list[Chain], source: dict | None = None,
            shown: str = "", role_from: str = "", groups: frozenset[str] = frozenset()) -> Job:
        job = Job(id=secrets.token_hex(8), kind=kind, title=title, user=user, oid=oid, node=chains[0].node if chains else "",
                  created=self.wall(), chains=chains, source=source or {}, shown=shown if shown != user else "", role_from=role_from, groups=tuple(groups))
        self.jobs[job.id] = job
        self.save()
        return job

    def save(self) -> None:
        rows = sorted(self.jobs.values(), key=lambda j: j.created)
        try:
            self.store.save_jobs([j.saved() for j in rows])
        except StateError as e:
            log.warning("jobs not saved to the state volume: %s", e)
        while len(self.jobs) > 200:
            oldest = min(self.jobs.values(), key=lambda j: j.created)
            if oldest.status == "running":
                break
            self.jobs.pop(oldest.id, None)

    def get(self, job_id: str) -> Job | None:
        return self.jobs.get(job_id)

    def recent(self, since: float) -> list[Job]:
        return sorted((j for j in self.jobs.values() if j.created >= since or j.status == "running"),
                      key=lambda j: -j.created)

    def start(self, job: Job, work: Callable[[Job], Awaitable[None]]) -> None:
        async def run():
            try:
                await work(job)
            except Exception as e:  # noqa: BLE001 - a bug must not leave the job "running" forever
                log.error("job %s stopped by an unexpected error: %s", job.id, type(e).__name__)
                for c in job.chains:
                    for s in c.steps:
                        if s.status in ("running", "pending"):
                            s.status = "failed" if s.status == "running" else "skipped"
                            s.detail = s.detail or f"Stopped by an internal error ({type(e).__name__})"
                    if c.status not in ENDED:
                        c.status = "failed"
            # Not when the API stops, which cancels this: the job stays "running" in the file, and the next start shows it as interrupted
            self.finish(job)
        t = asyncio.get_running_loop().create_task(run())
        self._running.add(t)
        t.add_done_callback(self._running.discard)

    def finish(self, job: Job) -> None:
        if "stopped_by" in job.source:
            for c in job.chains:
                c.status = c.after_failure() if c.status == "failed" else c.status
        states = [c.status for c in job.chains]
        job.status = ("stopped" if job.stopped() else "failed" if any(s in ("failed", "skipped", "interrupted") for s in states)
                      else "warnings" if "warnings" in states else "ok")
        job.ended = self.wall()
        self.save()

    # ---- waiting for one Proxmox task ----

    async def wait(self, node: str, upid: str, *, patient: bool = False) -> str:
        """Poll the task's status until it ends; its exit status ("OK", "WARNINGS: 1", or an error). patient: a task that may take hours: the time counts only while
        nobody can say how it is."""
        waited = 0.0
        while True:
            if self.tend is not None:
                await self.tend()
            try:
                st = await self.read_status(node, upid)
            except Exception as e:  # noqa: BLE001 - a read that fails is tried again until the timeout
                st = {}
                log.warning("job: reading task status failed (%s); trying again", type(e).__name__)
            if isinstance(st, dict) and st.get("status") == "stopped":
                return str(st.get("exitstatus") or "unknown")
            if patient and isinstance(st, dict) and st.get("status"):
                waited = 0.0
            if waited >= self.task_timeout:
                if patient:
                    raise StepFailed(f"No answer about the task for {int(self.task_timeout // 60)} min; it may still run")
                raise StepFailed(f"Still running after {int(self.task_timeout // 60)} min: left alone; follow it in "
                                 "Proxmox's task list")
            await self.sleep(self.poll_seconds)
            waited += self.poll_seconds


def phase_of(exitstatus: str) -> str:
    if exitstatus == "OK":
        return "ok"
    if exitstatus.startswith("WARNINGS"):
        return "warnings"
    return "failed"
