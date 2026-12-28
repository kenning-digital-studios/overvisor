# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01: the one place that reads a container's `status/current` and `interfaces`, and what it remembers about each container.

While a task such as a rollback holds a container, Proxmox leaves these two reads open, and each occupies one of the node's few API workers until
the task ends, also after Overvisor has given it up. Four of them made a node silent about every other container on it, seen on a
test cluster. So a time limit is not enough: the read must not be sent again.

- One open read at a time for each container, whichever of the two it is. Who needs the same one waits for it and shares its result.
- `since`, the value of `sent` when a request began (the lockout guard): what was sent before that does not count. Its caller waits
  for a read that was open already and then sends one, or shares one that was sent since. Still never two at once, and a marked container is
  not asked for it either.
- The mark: a container whose read got no answer in time is not asked again while it is marked; its readers get PveNoAnswer at once.
- The mark goes when the cluster's task list shows no running task for the container, at the earliest MARK_MIN after it was set. The list is
  looked at when somebody asks, at most every LOOK_EVERY. While it cannot be read, the mark stays for MARK_BLIND.
- Marked without a read: before Overvisor itself sends the rollback of a running container (`expect`), and when the list shows a running rollback.

Nothing here runs by itself: without a request, nothing is read. One object for each cluster (app/main.py), shared by every route."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from .cache import Cache
from .pve import UPID_RE, PveClient, PveError, PveNoAnswer

LOOK_EVERY = 5.0
MARK_MIN = 10.0
MARK_BLIND = 60.0
TASKS_TTL = 3  # of the cached `cluster/tasks`, which the task tray reads too (app/writes.py)
ROLLBACK = "vzrollback"
# An open console is a task of the container too, for hours, but holds nothing: with it a mark would never go.
HOLDS_NOTHING = frozenset({"vncproxy", "vncshell", "termproxy", "spiceproxy", "spiceshell"})
TASK_WORDS = {ROLLBACK: "Rollback", "vzsnapshot": "Snapshot", "vzdelsnapshot": "Delete snapshot", "vzdump": "Backup", "vzrestore": "Restore",
              "vzcreate": "Create", "vzclone": "Clone", "vzmigrate": "Migrate", "hamigrate": "HA migrate", "vzdestroy": "Delete", "vzstart": "Start",
              "vzstop": "Stop", "vzshutdown": "Shutdown", "vzreboot": "Reboot", "vzsuspend": "Suspend", "vzresume": "Resume",
              "vztemplate": "Convert to template", "resize": "Resize", "move_volume": "Move volume"}


def task_word(kind: Any) -> str:
    return TASK_WORDS.get(kind) or (kind if isinstance(kind, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", kind) else "task")


def _shape(task: dict) -> dict:
    """`held_by` of the page's answer."""
    return {k: task.get(k) for k in ("type", "upid", "user", "starttime")}


def _running(task: Any) -> bool:
    return isinstance(task, dict) and not task.get("endtime") and task.get("status") in (None, "", "running")


@dataclass(eq=False)
class Mark:
    at: float
    task: dict | None = None  # what holds the container, when the task list or our own rollback says it


class CtStates:
    def __init__(self, client: PveClient, cache: Cache, clock: Callable[[], float]):
        self._client, self._cache, self._clock = client, cache, clock
        self._marks: dict[int, Mark] = {}
        self._open: dict[int, tuple[str, int, asyncio.Task]] = {}  # what is read, the number of the read, the read
        self.sent = 0  # reads so far, of all containers
        self._tasks: dict[int, dict] | None = None  # the task that holds each container, by the last look; None: the list could not be read
        self._looked: float | None = None
        self._looking: asyncio.Task | None = None

    # ---- the two reads ----

    async def status(self, node: str, vmid: int, *, since: int = 0) -> Any:
        """`status/current`. PveNoAnswer: the container is marked, or was just now because it did not answer in time."""
        got = await self._read(vmid, "status", lambda: self._client.get(f"/nodes/{node}/lxc/{vmid}/status/current", within=self._client.status_timeout), since)
        return dict(got) if isinstance(got, dict) else got  # shared: /live takes keys out of its own

    async def interfaces(self, node: str, vmid: int, *, since: int = 0) -> tuple[Any, str | None]:
        """`interfaces`, as PveClient.agent_get answers it: (data, None) or (None, reason). PveNoAnswer: as for `status`."""
        async def send():
            try:
                limit = self._client.status_timeout
                return await asyncio.wait_for(self._client.agent_get(f"/nodes/{node}/lxc/{vmid}/interfaces", limit), limit)
            except TimeoutError:
                raise PveNoAnswer("Proxmox did not answer this read in time") from None
        return await self._read(vmid, "interfaces", send, since)

    async def _read(self, vmid: int, what: str, send: Callable[[], Awaitable[Any]], since: int) -> Any:
        while True:
            await self.look()
            if self.marked(vmid):
                raise PveNoAnswer("a task may hold this container: it is not asked")
            # from here to the entry in _open there is no await: nobody can come between
            kind, number, task = self._open.get(vmid, (what, 0, None))
            if task is None:
                task = asyncio.ensure_future(self._ask(vmid, send))
                self.sent = number = self.sent + 1
                self._open[vmid] = (what, number, task)
                task.add_done_callback(lambda t: self._closed(vmid, t))
            if kind == what and number > since:
                return await asyncio.shield(task)  # a client that disconnects does not cancel it for the others
            await asyncio.wait([task])  # the other of the two reads, or an old one: its answer is not ours, but its silence marks the container

    async def _ask(self, vmid: int, send: Callable[[], Awaitable[Any]]) -> Any:
        try:
            return await send()
        except PveNoAnswer:
            self._mark(vmid)
            raise

    def _closed(self, vmid: int, task: asyncio.Task) -> None:
        if self._open.get(vmid, (None, 0, None))[2] is task:
            del self._open[vmid]
        if not task.cancelled():
            task.exception()  # retrieved, also when everybody who waited has left

    # ---- the mark ----

    def _mark(self, vmid: int, task: dict | None = None) -> Mark:
        return self._marks.setdefault(vmid, Mark(self._clock(), task or (self._tasks or {}).get(vmid)))

    def marked(self, vmid: int) -> bool:
        """By the last look; callers `look` first."""
        mark = self._marks.get(vmid)
        if mark is None:
            return False
        age = self._clock() - mark.at
        if age >= MARK_BLIND if self._tasks is None else age >= MARK_MIN and vmid not in self._tasks:
            del self._marks[vmid]
            return False
        return True

    def holder(self, vmid: int) -> dict | None:
        """The running task that holds the container, when it is known: {type, upid, user, starttime}."""
        mark = self._marks.get(vmid)
        task = (mark.task if mark else None) or (self._tasks or {}).get(vmid)
        return _shape(task) if task else None

    def expect(self, vmid: int) -> Callable[[Any], None]:
        """Just before Overvisor sends a rollback of a running container: no read may meet it. The returned function takes the task that Proxmox
        answered with, or None when nothing was started (the mark goes, unless it was there before or another rollback was sent since)."""
        new = vmid not in self._marks
        mark = self._mark(vmid)
        at = mark.at

        def sent(upid: Any) -> None:
            if upid is None:
                if new and self._marks.get(vmid) is mark and mark.task is None and mark.at == at:
                    del self._marks[vmid]
            elif isinstance(upid, str) and UPID_RE.fullmatch(upid):
                _, _, _, _, start, kind, _, user, _ = upid.split(":")
                self._marks[vmid] = mark  # Proxmox may have taken so long to answer that it had gone
                mark.at = self._clock()
                mark.task = {"type": kind, "upid": upid, "user": user, "starttime": int(start, 16)}
        return sent

    # ---- the cluster's task list ----

    async def look(self) -> None:
        """Read the task list, unless that was tried in the last LOOK_EVERY seconds. Never fails, and waits for it `list_timeout` at most."""
        if self._looking is None:
            if self._looked is not None and self._clock() - self._looked < LOOK_EVERY:
                return
            self._looking = asyncio.ensure_future(self._look())
            self._looking.add_done_callback(self._seen)
        await asyncio.shield(self._looking)

    def _seen(self, task: asyncio.Task) -> None:
        self._looking = None

    async def _look(self) -> None:
        began = self._looked = self._clock()
        try:
            r = await asyncio.wait_for(self._cache.get("tasks", TASKS_TTL, lambda: self._client.get("/cluster/tasks")), self._client.list_timeout)
            rows = None if r.stale or not isinstance(r.value, list | None) else r.value or []
        except (PveError, TimeoutError):
            rows = None
        if rows is None:
            self._tasks = None
            return
        self._tasks = {}
        for t in rows:
            if not _running(t) or t.get("type") in HOLDS_NOTHING or not re.fullmatch(r"[1-9][0-9]{2,8}", str(t.get("id") or "")):
                continue
            vmid = int(t["id"])
            if vmid not in self._tasks or t.get("type") == ROLLBACK:
                self._tasks[vmid] = t
        for vmid, mark in self._marks.items():
            if mark.at <= began:  # a rollback sent while the list was on its way is not in it yet
                mark.task = self._tasks.get(vmid)
        for vmid, t in self._tasks.items():
            if t.get("type") == ROLLBACK:
                self._mark(vmid, t)
