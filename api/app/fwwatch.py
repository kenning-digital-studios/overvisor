# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: the second check after a change that reaches the nodes, and the one way back.

After a saved change Overvisor asks every address in clusters.json for cluster/status, every STEP seconds for WATCH_FOR seconds, each time over a new connection: each
answers, says that the cluster is quorate, and has the same nodes online. Beside that everything is read again and every door is judged once more (`Judged`): somebody may
have changed something else at the same moment. When one of the two fails twice in a row, the exact opposite change is sent, once.

**Overvisor takes back its own change only, only when that opens a door again, and only when it closes none:**

    a door was not open before the change     nothing is taken back, whatever fails: the opposite would close that door
    a look fails                              the opposite is sent when the cluster's lists are what was judged, because then every door was open before. When another of
                                              them was changed since, it is judged on what was read before the change; a door that it would close, or nothing to judge
                                              it on: nothing is taken back. Turning the firewall on is always taken back: that closes nothing
    a door is closed, says the judgement      the same doors are judged without this change. It is taken back when one that is surely closed is open then, and none is less open than now, and the
                                              lists are still the same right before the call. Else somebody else's change closed it, and that one is not Overvisor's
    the judgement fails or takes long         that closes nothing and takes nothing back; the looks go on meanwhile. It is tried again; without one the end is `interrupted`
                                              and never `passed`

`Watch` is a task of the API, not of the request. What it needs is on the state volume **before** the change is sent, so a restart goes on where it was:

    the API stops in the middle       the file says what was sent. The list as it is now tells whether the change was saved, and whether the opposite was.
                                      After more than STILL seconds without the API nothing is taken back: too much may have happened since
    the API itself is cut off         nothing can be sent, so nothing was: it goes on trying for GIVE_UP seconds, and says what to do at a console
    no quorum                         Proxmox would refuse. The opposite is sent only through an address that answers and says "quorate"
    somebody changed something else   the opposite is only sent while the list is exactly what this change made of it, with the digest of that list. Else
                                      nothing is taken back
    Proxmox refuses the opposite      it is not sent again. The list is read once more, and what it says is told
    the answer is lost                the same
    the change had no answer          it may still come: while it is not there, the opposite waits until the time of the check is over
    something nobody thought of       the check ends as `interrupted`, and says so

The audit's line comes first here too: without it nothing is sent. What a person has to do then is in `steps`.

**What it cannot test:** SSH, the addresses the admins come from, and corosync: its connections were open before the change and stay open, so "quorate" does not prove that
one that is started again gets in."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

from . import fwguard, fwstate, fwview, pve_ops
from .audit import AuditError
from .pve import PveUnauthorized, PveUnreachable
from .pve_ops import PveWriteRefused, PveWriteUncertain
from .state import StateError
from .writes import WriteRefused

log = logging.getLogger("overvisor.pve")

STEP = 3.0
WATCH_FOR = 30.0
LOOK_TIMEOUT = 5.0
READS = 8  # so many of the cluster's lists are asked for at a time, right before the way back
LISTS_FOR = 30.0  # for all of them: turning the firewall off waits for it
WAIT = 10.0  # between two tries while the opposite cannot be sent
GIVE_UP = 1800.0
STILL = 600.0
JUDGE_FOR = 45.0  # the longest that one judgement of the doors may take
JUDGE_AGAIN = 5.0  # between two of them
LATE = 60.0  # how long after WATCH_FOR the doors may still be judged
SHOWN_FOR = 86400.0
RUNNING = ("running", "undo_waiting", "undoing")
BY_ITSELF = "overvisor"  # who does it, in the audit
STOP = {"text": "On the console of every node: stop its firewall.", "command": "systemctl stop pve-firewall proxmox-firewall"}
QUORUM = {"text": "If the cluster still has no quorum: on one node only.", "command": "pvecm expected 1"}
START = {"text": "On the console of every node: start its firewall again.", "command": "systemctl start pve-firewall proxmox-firewall"}
FIND = "In Proxmox, Datacenter, Firewall: find the rule that stops the connection and change it."
WHOLE = "All nodes answer, and the cluster is whole."


# ---- one list of Proxmox's, before and after ----

def _rule(raw: dict) -> dict:
    return {k: v for k, v in fwstate.rule(raw, 0).items() if k not in ("pos", "ipversion", "digest", "errors") and v is not None}


def _cidr(v: Any) -> Any:
    try:
        return fwguard.plain(fwguard.network(v))
    except ValueError:
        return v


SHAPES: dict[str, Callable[[dict], dict]] = {
    "rules": _rule,
    "aliases": lambda r: {"name": r.get("name"), "cidr": _cidr(r.get("cidr")), "comment": r.get("comment") or None},
    "ipsets": lambda r: {"name": r.get("name"), "comment": r.get("comment") or None},
    "groups": lambda r: {"group": r.get("group"), "comment": r.get("comment") or None},
    "entries": lambda r: {"cidr": _cidr(r.get("cidr")), "nomatch": bool(fwstate.flag(r.get("nomatch", 0))), "comment": r.get("comment") or None},
}


def shape(kind: str, got: Any) -> Any:
    """What Proxmox answers, in the form in which two answers are compared. Only rules have an order that says something."""
    if kind == "options":
        return {k: str(int(v)) if isinstance(v, bool) else str(v) for k, v in got.items() if k != "digest"}
    rows = [SHAPES[kind](r) for r in got]
    return rows if kind == "rules" else sorted(rows, key=lambda r: str(sorted(r.items(), key=str)))


@dataclass
class Back:
    """What a change does to one list, and its opposite. All of it can be written as JSON.

    kind, path: the list; before, after: `shape` of it. steps: the calls of the opposite, each [function of pve_ops, arguments]: `$digest` is the digest of the
    list as it is when the call is made. middle: `shape` of the list between two steps. by_hand, then: the same for a person in Proxmox.
    The place of the rule at that moment comes between the two (`hand`), because somebody else's rule moves it. at: the position in `after` of the rule that by_hand names."""
    op: str
    what: str
    kind: str
    path: str
    group: str | None
    before: Any
    after: Any
    steps: list[list]
    by_hand: str
    middle: list = field(default_factory=list)
    key: str | None = None  # the one option that is changed: another one is somebody else's business
    was: Any = None  # the list before the change, as Proxmox gave it
    at: int | None = None
    then: str = ""

    def place(self, now: Any) -> str | None:
        """Where the rule is in the list that was read now. None: it cannot be told, because there are several like it."""
        if self.at is None:
            return None
        found = [self.at] if now == self.after else [i for i, r in enumerate(now) if r == self.after[self.at]]
        return f", now rule {found[0]}" if len(found) == 1 else None if found else ", which is not in the list now"

    def hand(self, place: str | None) -> str:
        return f"{self.by_hand}{place or ''}{',' if place and self.then else ''}{self.then}"

    def is_(self, now: Any, then: Any) -> bool:
        """Is a list, in the form of `shape`, what it was at `then` (`before` or `after`)?"""
        return now.get(self.key) == then.get(self.key) if self.key else now == then

    def missing(self, now: Any) -> bool:
        """Is the list as it was before the change? Not when the change set what was there already."""
        return self.is_(now, self.before) and not self.is_(now, self.after)


# ---- all lists of the cluster that decide what reaches a node ----

LISTS = ("options", "rules", "groups", "aliases", "ipsets", "group_rules", "entries")
Lists = dict[str, Any]  # options, rules, groups, aliases, ipsets: as Proxmox gives them; group_rules, entries: name → rows


def lists_of(cluster: dict) -> Lists:
    """From the reads of app/fwview.py. A list that was not read is missing."""
    out = {k: cluster[k]["data"] for k in ("options", "rules", "groups", "aliases", "ipsets") if "data" in cluster[k]}
    for k, named in (("group_rules", "group_rules"), ("entries", "ipset_entries")):
        if all("data" in r for _, r in cluster[named]):
            out[k] = {n: r["data"] for n, r in cluster[named]}
    return out


def reads_of(cluster: dict, lists: Lists) -> dict:
    """The other way round: the reads of app/fwview.py with these lists in them."""
    return {**cluster, **{k: {"data": lists[k]} for k in ("options", "rules", "groups", "aliases", "ipsets")},
            "group_rules": [[n, {"data": r}] for n, r in lists["group_rules"].items()], "ipset_entries": [[n, {"data": r}] for n, r in lists["entries"].items()]}


async def read_lists(get: Callable[..., Any]) -> Lists:
    """Read now. get: (path, shape, name) → the data, or an exception."""
    fw = "/cluster/firewall"
    options, rules, groups, aliases, ipsets = await asyncio.gather(
        get(f"{fw}/options", dict), get(f"{fw}/rules"), get(f"{fw}/groups", name="group"), get(f"{fw}/aliases"), get(f"{fw}/ipset", name="name"))

    async def each(path: str, names: list[str]) -> dict[str, list]:
        return dict(zip(names, await asyncio.gather(*(get(f"{path}/{n}") for n in names))))
    group_rules, entries = await asyncio.gather(each(f"{fw}/groups", [g["group"] for g in groups]), each(f"{fw}/ipset", [s["name"] for s in ipsets]))
    return {"options": options, "rules": rules, "groups": groups, "aliases": aliases, "ipsets": ipsets, "group_rules": group_rules, "entries": entries}


def shapes(lists: Lists) -> Lists:
    return {k: {n: shape("rules" if k == "group_rules" else "entries", r) for n, r in v.items()} if k in ("group_rules", "entries") else shape(k, v) for k, v in lists.items()}


def mark(shaped: Lists) -> str:
    """The same for the same lists, in the form of `shapes`."""
    return hashlib.sha256(json.dumps(shaped, sort_keys=True, default=str).encode()).hexdigest()


def one_list(lists: Lists, back: Back) -> Any:
    """The list that the change is in; None: it is not there."""
    if back.kind == "entries":
        return lists["entries"].get(back.path.rsplit("/", 1)[1])
    return lists["group_rules"].get(back.group) if back.kind == "rules" and back.group else lists[back.kind]


def one_shape(lists: Lists, back: Back) -> Any:
    got = one_list(lists, back)
    return shape(back.kind, got if got is not None else [])


def with_list(lists: Lists, back: Back, rows: Any) -> Lists:
    """These lists with other rows in the place of the one that the change is in. A set or group that has another name then keeps what is in it."""
    out = dict(lists)
    if back.key:
        out["options"] = {**{k: v for k, v in lists["options"].items() if k != back.key}, **({back.key: rows[back.key]} if rows.get(back.key) is not None else {})}
    elif back.kind == "entries":
        out["entries"] = {**lists["entries"], back.path.rsplit("/", 1)[1]: rows}
    elif back.kind == "rules" and back.group:
        out["group_rules"] = {**lists["group_rules"], back.group: rows}
    else:
        out[back.kind] = rows
        inside, name = {"ipsets": ("entries", "name"), "groups": ("group_rules", "group")}.get(back.kind, (None, None))
        if inside:
            names, there = [r[name] for r in rows], lists[inside]
            gone = [there[n] for n in there if n not in names]
            out[inside] = {n: there[n] if n in there else gone.pop() if gone else [] for n in names}
    return out


@dataclass
class Judged:
    """The doors, judged anew after the change (app/fwdoors.py)."""
    mark: str  # of the lists that were judged
    shut: list[str]  # what is not surely open, in words; empty: every door is open
    first: str | None = None  # the first of them, with the way out
    told: bool = True  # False: none is surely closed, but of some it cannot be told
    helps: bool = False  # without this change one that is surely closed is open, and none is less open than now


def sendable(back: Back) -> bool:
    """Could Proxmox be given every value of the opposite? A comment made elsewhere may hold what Overvisor does not send."""
    try:
        for _, args in back.steps:
            for a in args:
                pve_ops.form_of(a if isinstance(a, dict) else {"value": a} if not isinstance(a, list) else {})
    except ValueError:
        return False
    return True


# ---- the look ----

def label(endpoint: str) -> str:
    u = urlsplit(endpoint)
    return f"{f'[{u.hostname}]' if ':' in (u.hostname or '') else u.hostname}:{u.port or 8006}"


@dataclass
class Look:
    silent: list[str]  # addresses
    failed: list[str]  # everything that is wrong, in words
    quorate: list[str]  # the endpoints that answer and say that the cluster is quorate


def quorate(rows: list[dict]) -> bool:
    """Of cluster/status. A node in no cluster has no such row."""
    cluster = [r for r in rows if r.get("type") == "cluster"]
    return not cluster or fwstate.flag(cluster[0].get("quorate")) is True


@dataclass
class Kit:
    cluster: str  # its id in clusters.json
    probes: dict[str, Any]  # endpoint → a PveClient (read token) that asks only this one, over a new connection each time
    ops: Any
    auditor: Any
    store: Any  # StateStore
    wall: Callable[[], float]
    turn: Callable[[], Any]  # the lock of a write of the cluster (fwwrite.Turns)
    changed: Callable[[], None]  # forget what the pages have read
    spawn: Callable[[Any], Any] | None = None  # main.py sets it
    # app/fwcluster.py sets these two. (change) → `Judged`, everything read now; an exception when it cannot be read
    judge: Callable[[Back], Any] | None = None
    # (what the change was judged on, the lists as they are now, change) → would its opposite close no door? Reads nothing
    safe: Callable[[Any, Lists, Back], bool] | None = None


class _Only:
    """The ops client, through one address only: the one that says it has quorum."""

    def __init__(self, ops: Any, endpoint: str):
        self.ops, self.endpoint = ops, endpoint

    async def call(self, record: Any, method: str, path: str, params: dict | None = None) -> Any:
        return await self.ops.call(record, method, path, params, only=self.endpoint)


class First(_Only):
    """The same for a change that must not get harder by it: when this address cannot be connected to, nothing was sent, and the others are asked as always."""

    async def call(self, record: Any, method: str, path: str, params: dict | None = None) -> Any:
        try:
            return await super().call(record, method, path, params)
        except PveWriteUncertain:  # before PveUnreachable, which it is a kind of: this one was sent
            raise
        except PveUnreachable:
            return await self.ops.call(record, method, path, params)


class Watch:
    """One change of a cluster at a time."""

    def __init__(self, k: Kit):
        self.k = k
        self.r: dict | None = None
        self.seen: Any = None  # what the change was judged on; in memory only, so not after a restart
        self.tried: set[str] = set()  # the addresses that the way back has used, until each had its turn
        self.no_audit = False  # the last try to take a change back failed at the audit's line

    # ---- what others ask ----

    @property
    def busy(self) -> bool:
        return self.r is not None and self.r["state"] in RUNNING

    def refuse(self) -> None:
        """409 for a second change: its digest would take the way back away from the first."""
        if self.busy:
            raise WriteRefused(409, "watch_running", f"Overvisor is still checking the change before this one ({self.r['back']['what']}). Wait until it has ended, or turn the cluster's "
                                                     "firewall off.")

    def public(self) -> dict | None:
        r = self.r
        if r is None or r["state"] == "armed" or (r["ended"] is not None and self.k.wall() - r["ended"] > SHOWN_FOR):
            return None
        return {"id": r["id"], "op": r["back"]["op"], "by_hand": self.what_to_do() if r["state"] in RUNNING else [], "what": r["back"]["what"], **{k: r[k] for k in ("state", "started", "ended", "failed", "detail", "steps")},
                "until": r["until"] if r["state"] == "running" else None}

    async def look(self, members: list[str] | None = None) -> Look:
        """members: the nodes that must be online. None: only who answers counts."""
        async def one(client: Any) -> list[dict] | None:
            try:
                got = await asyncio.wait_for(client.get("/cluster/status"), LOOK_TIMEOUT)
            except Exception:  # noqa: BLE001  whatever it is, it is no answer: it must not end the check
                return None
            return got if isinstance(got, list) and all(isinstance(r, dict) for r in got) else None
        answers = dict(zip(self.k.probes, await asyncio.gather(*map(one, self.k.probes.values()))))
        silent = [label(e) for e, a in answers.items() if a is None]
        whole, gone = [], set()
        for e, rows in answers.items():
            if rows is None:
                continue
            if quorate(rows):
                whole.append(e)
            online = {r.get("name") for r in rows if r.get("type") == "node" and fwstate.flag(r.get("online")) is True}
            gone |= set(members or []) - online
        answered = len(answers) - len(silent)
        failed = [f"{s} does not answer" for s in silent] + (["the cluster is not quorate"] if len(whole) < answered else []) + [f"{n} is offline" for n in sorted(gone)]
        return Look(silent, failed, whole)

    # ---- one change ----

    def arm(self, id_: str, back: Back, members: list[str], target: dict, shut: list[str], judged: str, seen: Any) -> None:
        """Before the change is sent. 500 when it cannot be written down: then nothing is sent. shut: the doors that are not open before the change, in words. judged: `mark` of
        the lists as they are after it. seen: what it was judged on."""
        r = {"id": id_, "state": "armed", "started": self.k.wall(), "until": None, "ended": None, "failed": [], "detail": None, "steps": [], "members": members, "target": target,
             "back": vars(back), "sent": False, "waiting_since": None, "seen": self.k.wall(), "shut": shut, "judged": judged, "because": None, "unsure": False, "place": None}
        try:
            self.k.store.save_firewall_watch(self.k.cluster, r)
        except StateError:
            raise WriteRefused(500, "state_failed", "The way back could not be written down, so nothing was sent to Proxmox.") from None
        self.r, self.seen, self.tried = r, seen, set()

    def sent(self, saved: bool | None) -> None:
        """The change was saved, it was not, or nobody knows (None): then it is watched too, and the list says later what became of it."""
        if self.r is None or self.r["state"] != "armed":
            return
        if saved is False:
            self.end("nothing", None)
            self.r = None
            return
        back = Back(**self.r["back"])
        self.r |= {"state": "running", "until": self.k.wall() + WATCH_FOR, "unsure": saved is None, "place": back.place(back.after) if saved else None}
        self.save()
        self.k.spawn(self.run())

    def supersede(self) -> None:
        """The cluster's firewall was turned off: nothing it could close is closed any more."""
        if self.busy:
            self.end("superseded", "The cluster's firewall was turned off meanwhile, so there is nothing to take back.")

    def resume(self) -> None:
        """At the start of the API: what was going on when it stopped?"""
        r = self.k.store.firewall_watch(self.k.cluster)
        try:
            if r is None or r["state"] not in ("armed", *RUNNING) or not isinstance(Back(**r["back"]), Back):
                self.r = r if r and r["state"] != "nothing" else None
                return
            gap = self.k.wall() - r["seen"]
            r = {"shut": [], "judged": None, "because": None, "unsure": False, **r, "place": None}
        except (KeyError, TypeError):
            log.warning("%s: the file about the last change of the firewall makes no sense, and is left alone", self.k.cluster)
            return
        self.r = r
        if not 0 <= gap <= STILL:
            if r["sent"]:
                self.end("interrupted", f"The API stood still while it took back {r['back']['what']}. Overvisor tried that once, and it is not known what became of it. Look at the nodes, and "
                                        "whether the change is still in Proxmox.")
                return
            self.end("interrupted", f"The API stood still while it checked {r['back']['what']}. Look at the nodes: nothing was taken back.")
            return
        if r["state"] in ("armed", "running"):
            r |= {"state": "running", "until": self.k.wall() + WATCH_FOR}
        self.save()
        self.k.spawn(self.run())

    def save(self) -> None:
        """While it runs, a file that cannot be written stops nothing: a second undo is also kept away by the list itself, which is not `after` any more."""
        self.r["seen"] = self.k.wall()
        try:
            self.k.store.save_firewall_watch(self.k.cluster, self.r)
        except StateError as e:
            log.error("%s: %s; the check of the firewall goes on", self.k.cluster, e)

    def end(self, state: str, detail: str | None, steps: list[dict] | None = None) -> None:
        self.r |= {"state": state, "detail": detail, "steps": steps or [], "ended": self.k.wall()}
        self.save()

    def after(self) -> str:
        return f"After {self.r['back']['what']}: {'; '.join(self.r['failed'])}."

    def by_hand(self, what: str | None = None) -> list[dict]:
        """what: the step in Proxmox; without it, the opposite of the change."""
        return [STOP, QUORUM, {"text": what or f"In Proxmox, Datacenter, Firewall: {Back(**self.r['back']).hand(self.r['place'])}.", "command": None}, START]

    def what_to_do(self) -> list[dict]:
        """The steps when nothing answers any more. The page has them from the start: it may not reach the API again."""
        return self.by_hand(f"{FIND} Do not undo the last change: it opened a door." if self.r["shut"] else None)

    async def find(self, endpoints: list[str]) -> None:
        """Where is the rule now that the steps name?"""
        back = Back(**self.r["back"])
        if back.at is not None:
            got = await self.read(endpoints[0]) if endpoints else None
            self.r["place"] = back.place(got[0]) if got else None

    # ---- the task ----

    async def run(self) -> None:
        r = self.r
        try:
            await self.check()
        except Exception as e:  # noqa: BLE001  else it would be `running` for ever, and every later change refused
            log.exception("%s: the check of the firewall ended with %s", self.k.cluster, type(e).__name__)
            if self.r is r and r["state"] in RUNNING:
                if r["sent"]:
                    r["place"] = None
                    return self.end("undo_failed", f"{self.after()} Overvisor tried once to take the change back, and it is not known what became of that.", self.by_hand())
                self.end("interrupted", f"The check of {r['back']['what']} failed in Overvisor itself. Look at the nodes: nothing was taken back.")

    async def check(self) -> None:
        r, now = self.r, asyncio.get_running_loop().time
        failures = closed = 0  # looks and judgements that failed, in a row
        judging: asyncio.Task | None = None
        doors: Judged | None = None
        next_ = now()

        def mine() -> bool:
            return self.r is r and r["state"] in RUNNING
        try:
            while mine():
                if r["state"] != "running":
                    if await self.back_again(doors):
                        return
                    if not mine():
                        return
                    if r["state"] != "running":
                        await asyncio.sleep(WAIT)
                    doors, failures, closed, next_ = None, 0, 0, now()  # `running` again: the door is open, or this change is not what closed it
                    continue
                if judging is None and (doors is None or doors.shut) and now() >= next_:
                    judging = asyncio.create_task(self.judged())
                await asyncio.sleep(STEP)
                look = await self.look(r["members"])
                if mine():
                    await self.find(look.quorate)
                if not mine():
                    return
                if judging is not None and judging.done():
                    got, judging, next_ = judging.result(), None, now() + JUDGE_AGAIN
                    if got:
                        doors, closed = got, closed + 1 if got.shut else 0
                r["failed"] = look.failed or (doors.shut if doors else [])  # while a node is silent, nothing about it can be read either
                failures = failures + 1 if look.failed else 0
                if failures >= 2 or (doors and doors.helps and closed >= 2):
                    if judging is not None:
                        judging.cancel()
                        judging = None
                    r |= {"state": "undo_waiting", "waiting_since": self.k.wall(), "because": "look" if failures >= 2 else "doors"}
                elif not failures and self.k.wall() >= r["until"] and await self.over(doors, closed):
                    return
                if mine():
                    self.save()
        finally:
            if judging is not None:
                judging.cancel()
                await asyncio.gather(judging, return_exceptions=True)

    async def judged(self) -> Judged | None:
        """None: it could not be read, or it took too long."""
        try:
            return await asyncio.wait_for(self.k.judge(Back(**self.r["back"])), JUDGE_FOR)
        except Exception as e:  # noqa: BLE001
            log.warning("%s: the doors could not be judged after a change of the firewall: %s", self.k.cluster, type(e).__name__)
            return None

    async def over(self, doors: Judged | None, closed: int) -> bool:
        """The time is over and all nodes answer. True: the check has ended."""
        r, late = self.r, self.k.wall() >= self.r["until"] + LATE
        back, there = Back(**r["back"]), False
        said = f"After {back.what}: {WHOLE[0].lower()}{WHOLE[1:]}"
        for endpoint in self.k.probes:
            got = await self.read(endpoint)
            if r["state"] != "running":
                return True
            if got and back.missing(got[0]):  # the answer to the change was lost, and it was not saved, or somebody has taken it back
                self.end("changed", f"{WHOLE} But {back.what} is not in Proxmox: it was not saved, or somebody has taken it back.")
                return True
            if got:
                there = True
                break
        if doors is None or (doors.shut and closed < 2):
            if not late:
                return False
            if doors is None or doors.helps:
                self.end("interrupted", f"{said} But it could not be read again whether every door is open. Look at the access to the nodes.")
                return True
        if doors.shut and not doors.told:
            self.end("interrupted", f"{said} But it cannot be told whether every door is open: {doors.first}")
            return True
        if doors.shut:
            self.end("changed", f"{self.after()} Taking the change back would not repair that, so Overvisor takes nothing back.", [
                {**STOP, "text": "If Proxmox's web interface does not answer: on the console of every node, stop its firewall."},
                {"text": f"In Proxmox, Datacenter, Firewall: {doors.first}", "command": None}, {**START, "text": "If you stopped the firewall: start it again on every node."}])
            return True
        if there:
            self.end("passed", WHOLE)
        elif late:
            self.end("interrupted", f"{said} But it could not be read whether the change is saved.")
        return there or late

    async def read(self, endpoint: str) -> tuple[Any, str | None] | None:
        """(the list in the form of `before` and `after`, its digest)"""
        kind = self.r["back"]["kind"]
        try:
            got = await asyncio.wait_for(self.k.probes[endpoint].get(self.r["back"]["path"]), LOOK_TIMEOUT)
            if not isinstance(got, dict if kind == "options" else list):
                return None
            return shape(kind, got), fwstate.text(got.get("digest")) if kind == "options" else fwstate.rows_digest(got)
        except Exception:  # noqa: BLE001  as in `look`
            return None

    async def lists(self, endpoint: str) -> Lists | None:
        """All lists of the cluster, from this address. A read's time starts when it is its turn. After one that failed no other is begun."""
        turns, failed = asyncio.Semaphore(READS), False

        async def get(path: str, shape_: type = list, name: str | None = None) -> Any:
            nonlocal failed
            async with turns:
                if failed:
                    raise PveUnreachable("another list could not be read")
                try:
                    return fwview.shaped(await asyncio.wait_for(self.k.probes[endpoint].get(path), LOOK_TIMEOUT), shape_, name)["data"]
                except Exception:
                    failed = True
                    raise
        try:
            return await asyncio.wait_for(read_lists(get), LISTS_FOR)
        except Exception:  # noqa: BLE001  as in `look`
            return None

    async def back_again(self, doors: Judged | None) -> bool:
        """One try to take the change back. True: the opposite was sent, and what became of it is told. Else it is over (`end`), or tried again, or the check goes on (`running`)."""
        r = self.r
        if r["shut"] and not r["sent"]:
            self.end("changed", f"{self.after()} Before this change not every door was open ({'; '.join(r['shut'])}), so Overvisor does not take it back.",
                     self.what_to_do())
            return False
        if r["because"] == "doors" and not r["sent"]:  # not in the turn below, for which turning the firewall off waits
            doors = doors or await self.judged()
            if r["state"] not in RUNNING:
                return False
            if doors is not None and not doors.helps:
                r |= {"state": "running", "waiting_since": None, "because": None}
                self.save()
                return False
        async with self.k.turn():
            became = await self.undo(doors) if self.r is r and r["state"] in RUNNING else None
        if became:
            await self.what_became(*became)
        return bool(became)

    async def undo(self, doors: Judged | None) -> tuple[Any, str | None] | None:
        """The arguments of `what_became` once the opposite was sent. None: nothing was sent, and it is over (`end`) or tried again."""
        r, back = self.r, Back(**self.r["back"])
        look = await self.look(r["members"])
        if look.failed and r["because"] == "doors":
            r |= {"because": "look", "failed": look.failed}
        why, r["place"] = "while no node with quorum answers", None
        # one address for each try, and another one at the next: turning the firewall off waits for this turn
        if not set(look.quorate) - self.tried:
            self.tried.clear()
        for endpoint in [e for e in look.quorate if e not in self.tried][:1]:
            self.tried.add(endpoint)
            now = await self.read(endpoint)
            if now is None:
                break
            r["place"] = back.place(now[0])
            if r["sent"]:
                return now[0], "Overvisor tried once to take the change back, and it is not known what became of that"
            if back.is_(now[0], back.before):
                if r["unsure"] and self.k.wall() < r["until"]:  # no answer came to the change, and it may still arrive
                    why = "while it is not there: no answer came to it, and it may still arrive"
                    break
                self.end("changed", f"{self.after()} The change is not there any more, so there is nothing to take back.")
                return None
            if not back.is_(now[0], back.after) or (now[0] and now[1] is None):
                self.end("changed", f"{self.after()} Somebody has changed the cluster's firewall since, so Overvisor takes nothing back.", self.by_hand())
                return None
            # the opposite of turning on closes no door, whatever else was changed
            lists = {} if back.op == "enable" and r["because"] == "look" else await self.lists(endpoint)
            if lists is None:
                why = "while the cluster's rules cannot be read"
                break
            if back.op != "enable" and not fwstate.options(lists["options"], fwstate.CLUSTER_OPTIONS)["values"]["enable"]:
                self.supersede()
                return None
            if r["because"] == "doors":
                if doors is None or mark(shapes(lists)) != doors.mark:
                    why = "while it is not known whether that opens the door again"
                    break
            elif lists and mark(shapes(lists)) != r["judged"] and not self.closes_none(lists, back):
                self.end("changed", f"{self.after()} Somebody has changed the cluster's firewall since, and taking this change back now may close a door, so Overvisor takes nothing back.",
                         self.by_hand(FIND))
                return None
            became = await self.take_back(endpoint, now[1])
            if became:
                return became
            if r["state"] not in RUNNING:
                return None
            why = "while Overvisor's audit log cannot be written: nothing is sent without its line" if self.no_audit else "while no node with quorum answers"
            break
        waited, limit = self.k.wall() - r["waiting_since"], LATE if r["because"] == "doors" else GIVE_UP
        if waited >= limit:
            for_ = f"{int(limit // 60)} minute{'' if limit < 120 else 's'}"
            self.end("undo_failed", f"{self.after()} For {for_} the change could not be taken back, and Overvisor has stopped trying.", self.by_hand())
            return None
        r |= {"detail": f"{self.after()} The change cannot be taken back {why}. Overvisor tries again for {int(limit // 60)} minute{'' if limit < 120 else 's'}.", "steps": self.by_hand()}
        self.save()
        return None

    def closes_none(self, lists: Lists, back: Back) -> bool:
        """Judged on what was read before the change, because now a node may be cut off. After a restart there is nothing to judge it on."""
        try:
            return self.seen is not None and self.k.safe(self.seen, lists, back)
        except Exception as e:  # noqa: BLE001
            log.warning("%s: it could not be judged whether the opposite of a change closes a door: %s", self.k.cluster, type(e).__name__)
            return False

    async def take_back(self, endpoint: str, digest: str | None) -> tuple[Any, str | None] | None:
        """The opposite, once, and then what `what_became` needs. None: nothing was sent."""
        r, back, self.no_audit = self.r, self.r["back"], False
        at = pve_ops.FwDatacenter() if back["path"] in ("/cluster/firewall/rules", "/cluster/firewall/options") else pve_ops.FwCluster(back["group"])
        try:
            rec = self.k.auditor.begin(user=BY_ITSELF, oid=BY_ITSELF, route="firewall_undo", method="TASK", target=r["target"], itself=True,
                                       params={"change": r["id"], "op": back["op"], "what": back["what"], "failed": list(r["failed"])})
        except AuditError as e:
            log.error("%s: the change of the firewall is not taken back yet: %s", self.k.cluster, e)
            self.no_audit = True
            return None
        r |= {"sent": True, "state": "undoing", "detail": None, "steps": []}
        self.save()
        ops, problem = _Only(self.k.ops, endpoint), None
        try:
            for i, (name, args) in enumerate(back["steps"]):
                if i:
                    now = await self.read(endpoint)
                    if now is None or now[0] != back["middle"][i - 1]:
                        problem = "somebody changed the cluster's firewall at the same moment, or it could not be read"
                        rec.finish(409, error=problem)
                        break
                    digest = now[1]
                takes = getattr(pve_ops, name)
                if name.startswith("fw_group_"):
                    await takes(ops, rec, *(digest if a == "$digest" else a for a in args))
                else:
                    await takes(ops, rec, at, *(digest if a == "$digest" else a for a in args))
        except PveWriteUncertain:  # before PveUnreachable, which it is a kind of: this one was sent
            rec.finish(504, error="sent, no answer")
            problem = "no answer came back"
        except PveUnreachable:
            rec.finish(503, error="PveUnreachable")
            if i == 0:  # no connection, so nothing was sent
                r |= {"sent": False, "state": "undo_waiting"}
                self.save()
                return None
            problem = "the node stopped answering in the middle of it"
        except PveWriteRefused as e:
            rec.finish(502, error=f"Proxmox {e.status}: {e.message}")
            problem = f"Proxmox refused it: {e.message.strip().removesuffix('.')}"
        except PveUnauthorized as e:
            rec.finish(502, error=f"The change was not taken back. Proxmox {e.status}: token refused. By hand: {self.by_hand()[2]['text']}")
            problem = "Proxmox did not accept the ops token"
        except Exception as e:  # noqa: BLE001  whatever it is, it is told and not tried again
            rec.finish(500, error=type(e).__name__)
            problem = "it failed in Overvisor itself"
        rec.finish(200)
        self.k.changed()
        now = await self.read(endpoint)
        return now and now[0], f"Overvisor tried once to take the change back, and {problem}" if problem else None

    async def what_became(self, now: Any, problem: str | None) -> None:
        """After the opposite was sent. problem: None when Proxmox said that it is done."""
        r, back = self.r, Back(**self.r["back"])
        r["place"] = back.place(now) if now is not None else None
        if problem and (now is None or not back.is_(now, back.before)):
            return self.end("undo_failed", f"{self.after()} {problem}.", self.by_hand())
        said = f"{self.after()} Overvisor has taken the change back."
        until = self.k.wall() + WATCH_FOR
        while True:  # a node that has no quorum does not get the old rules by itself
            look = await self.look(r["members"])
            if r["state"] not in RUNNING:
                return None
            if not look.failed:
                return self.end("undone", said)
            if self.k.wall() >= until:
                return self.end("undone", f"{said} {int(WATCH_FOR)} seconds later: {'; '.join(look.failed)}.", [
                    {**STOP, "text": "On the console of every node that is cut off: stop its firewall."}, {**START, "text": "Once the cluster is whole, on the same nodes: start it again."}])
            await asyncio.sleep(STEP)


# ---- the opposite of each change ----

def rule_text(raw: dict) -> str:
    """A rule in one line, as in Proxmox's files."""
    r = fwstate.rule(raw, 0)
    if r["type"] == "group":
        return f"GROUP {r['action']}"
    head = f"{(r['type'] or '?').upper()} {r['macro'] + '(' if r['macro'] else ''}{r['action']}{')' if r['macro'] else ''}"
    return head + "".join(f" -{opt} {r[k]}" for opt, k in (("i", "iface"), ("source", "source"), ("dest", "dest"), ("p", "proto"), ("dport", "dport"), ("sport", "sport")) if r[k])


def _named(raw: dict) -> str:
    return rule_text(raw) + ("" if fwstate.flag(raw.get("enable", 0)) else " (off)")


def _sent(raw: dict, icmp: bool = False) -> dict:
    """A rule of Proxmox as it can be sent."""
    names = (*pve_ops.FW_RULE, "icmp-type") if icmp else pve_ops.FW_RULE
    return {**{k: raw[k] for k in names if raw.get(k) not in (None, "")}, "enable": bool(fwstate.flag(raw.get("enable", 0)))}


def of_rules(op: str, path: str, group: str | None, rows: list[dict], after: list[dict], pos: int, to: int | None = None) -> Back:
    """op: …_add, …_edit, …_move, …_delete. rows, after: the rules before the change and after it."""
    of, verb, b, a = f"the security group {group}" if group else "the cluster", op.rsplit("_", 1)[1], shape("rules", rows), shape("rules", after)
    middle: list = []
    at, then = {"add": 0, "edit": pos, "move": to}.get(verb), ""
    if verb == "add":
        what, steps, hand = f"a new rule 0 of {of}", [["fw_rule_delete", [0, "$digest"]]], f"delete the rule {_named(after[0])}"
    elif verb == "edit":
        what, steps, hand = f"the change of rule {pos} of {of}", [["fw_rule_edit", [pos, _sent(rows[pos]), "$digest"]]], f"make the rule {_named(after[pos])}"
        then = f" what it was: {_named(rows[pos])}"
    elif verb == "move":
        what, steps, hand = f"the move of rule {pos} of {of} to position {to}", [["fw_rule_move", [to, pos if pos < to else pos + 1, "$digest"]]], f"move the rule {_named(rows[pos])}"
        then = f" back to position {pos}"
    else:
        old = _sent(rows[pos], True)
        what, hand = f"the deletion of rule {pos} of {of}", f"add the rule {_named(rows[pos])} again; it was rule {pos}"
        if pos == 0:
            steps = [["fw_rule_restore", [old]]]
        else:  # Proxmox makes a new rule rule 0. It is off until it is in its place: a DROP at the top could close more
            off, plain = {**old, "enable": False}, {k: v for k, v in old.items() if k != "icmp-type"}
            there = [*after[:pos], off, *after[pos:]]
            steps = [["fw_rule_restore", [off]], ["fw_rule_move", [0, pos + 1, "$digest"]]] + ([["fw_rule_edit", [pos, plain, "$digest"]]] if old["enable"] else [])
            middle = [shape("rules", [off, *after]), shape("rules", there)]
    return Back(op, what, "rules", path, group, b, a, steps, f"{'Security Group, ' + group + ': ' if group else ''}{hand}", middle, was=rows, at=at, then=then)


def of_options(op: str, what: str, old: dict, key: str, value: Any, hand: str) -> Back:
    """One option. value: None when it is not set any more."""
    after = {k: v for k, v in {**old, key: value}.items() if v is not None}
    was = old.get(key)
    return Back(op, what, "options", "/cluster/firewall/options", None, shape("options", old), shape("options", after),
                [["fw_options_set", [{} if was is None else {key: was}, [key] if was is None else [], "$digest"]]], hand, key=key, was=old)


def of_object(op: str, at: dict, body: Any, lists: dict) -> Back:
    """An alias, an IP set, an entry or a security group. lists: {aliases, ipsets, groups: rows; entries: IP set → rows}."""
    fw = "/cluster/firewall"
    kind, verb = op.split("_")
    if kind == "entry":
        name = next(n for n in lists["entries"] if n.lower() == at["name"].lower())
        rows, new = lists["entries"][name], {"cidr": body.cidr, "nomatch": getattr(body, "nomatch", False), "comment": getattr(body, "comment", None)}
        old = next((e for e in rows if e.get("cidr") == body.cidr), {})
        nomatch, rest = bool(fwstate.flag(old.get("nomatch", 0))), [e for e in rows if e.get("cidr") != body.cidr]
        what = f"{'a new' if verb == 'add' else 'the change of the' if verb == 'edit' else 'the deletion of the'} entry {body.cidr} of the IP set {name}"
        steps, hand = {"add": (["fw_entry_delete", [name, body.cidr, "$digest"]], f"delete the entry {body.cidr}"),
                       "edit": (["fw_entry_edit", [name, body.cidr, nomatch, old.get("comment"), "$digest"]], f"set nomatch of the entry {body.cidr} {'on' if nomatch else 'off'}"),
                       "delete": (["fw_entry_add", [name, body.cidr, nomatch, old.get("comment")]], f"add the entry {body.cidr}{' with nomatch' if nomatch else ''}")}[verb]
        return Back(op, what, "entries", f"{fw}/ipset/{name}", None, shape("entries", rows), shape("entries", rest + ([] if verb == "delete" else [new])), [steps], f"IPSet, {name}: {hand}", was=rows)
    field_, plural, tail, word = {"alias": ("name", "aliases", "aliases", "alias"), "ipset": ("name", "ipsets", "ipset", "IP set"), "group": ("group", "groups", "groups", "security group")}[kind]
    rows = lists[plural]
    old = next((r for r in rows if str(r.get(field_)).lower() == str(at.get(field_, "")).lower()), {}) if verb != "add" else {}
    name, comment = old.get(field_), old.get("comment") or None
    called = (getattr(body, "rename", None) or name) if verb == "edit" else getattr(body, "name", None)
    if verb == "edit" and called.lower() == name.lower():
        called = name
    new = {field_: called, "comment": getattr(body, "comment", None), **({"cidr": getattr(body, "cidr", None)} if kind == "alias" else {})}
    after = [r for r in rows if r is not old] + ([] if verb == "delete" else [new])
    what = f"the {'new' if verb == 'add' else 'change of the' if verb == 'edit' else 'deletion of the'} {word} {called if verb == 'add' else name}"
    calls: dict[str, list] = {
        "alias_add": ["fw_alias_delete", [called, "$digest"]], "alias_edit": ["fw_alias_edit", [called, old.get("cidr"), comment, name if called != name else None, "$digest"]],
        "alias_delete": ["fw_alias_add", [name, old.get("cidr"), comment]],
        "ipset_add": ["fw_ipset_delete", [called]], "ipset_edit": ["fw_ipset_edit", [called, name, comment, "$digest"]], "ipset_delete": ["fw_ipset_add", [name, comment]],
        "group_add": ["fw_group_delete", [called]], "group_edit": ["fw_group_comment", [name, comment, "$digest"]], "group_delete": ["fw_group_add", [name, comment]]}
    was = f" ({old.get('cidr')})" if kind == "alias" and verb != "add" else ""
    hand = {"add": f"delete the {word} {called}", "edit": f"make the {word} {called} what it was: {name}{was}", "delete": f"add the {word} {name}{was} again"}[verb]
    return Back(op, what, plural, f"{fw}/{tail}", None, shape(plural, rows), shape(plural, after), [calls[op]], hand, was=rows)
