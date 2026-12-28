# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2: does the node still answer after its network was applied?

`ifreload` can cut a node off, and its task may say "OK" all the same; cluster/status calls the node online as long as one of corosync's links works. So the node itself is asked,
through another node and, when clusters.json has an address of this node, by that one too, each time over a new connection:

    running      a round every STEP seconds. `applied` when the node answered three rounds in a row both ways, each of which began after the end of the task was read (or, when
                 that is not known, TASK_WITHIN seconds after the call), and a fresh read shows nothing staged
    no_answer    WATCH_FOR seconds without that. It is asked on, every SLOWLY seconds, for as long as it takes: it becomes `applied` when the node comes back
    failed       the task ended with an error and the node answers; or it answers and the change is still staged; or it is not in the cluster any more
    applied
    ended        an admin has stopped waiting for a node that does not answer (`stop`)

While it is `running` or `no_answer`, no node of this cluster takes a write (`refuse`). **It never sends anything to repair**: Overvisor cannot reach a node that is cut off, and
Proxmox has no way back. What a person has to do on the node's console is in `recovery`, made before the apply.

What it needs is on the state volume before anything is sent, so a restart goes on where it was. A file that says `armed` was written and nobody knows whether the call went out:
that is watched like one that did. The same holds for a lost answer; it is never sent again. A file that cannot be read, or that lacks something, may be about a node that does
not answer: then no network of this cluster is changed until somebody has looked (`blocked`).

SDN-01: an apply of SDN is watched by the same Watch, one at a time for both, so nothing else is changed meanwhile. Its record has `kind` "sdn" and every node with the ways to it; its rounds are in
app/sdnwatch.py. A record without `kind` is from before that and is one of a node."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Iterable

from . import fwstate
from .lxcview import log_line
from .pve import UPID_RE
from .redact import redact_text
from .state import StateError
from .writes import WriteRefused

log = logging.getLogger("overvisor.pve")

STEP = 2.0
SLOWLY = 10.0
WATCH_FOR = 60.0
IN_A_ROW = 3
TASK_WITHIN = 10.0
TASK_FOR = 600.0  # a task that still runs then is told as it is
ASK_FOR = 5.0  # one question
SHOWN_FOR = 86400.0
LINES = 20  # of the task's log
BUSY = ("armed", "running", "no_answer")
STATES = (*BUSY, "applied", "failed", "ended", "nothing")
NUMBER, WORD, MAYBE = (int, float), str, (str, type(None))
KEYS = {"node": WORD, "state": WORD, "started": NUMBER, "since": NUMBER, "by": WORD, "detail": MAYBE, "recovery": list, "own": list, "others": list, "upid": MAYBE, "unsure": bool,
        "until": NUMBER, "sent": NUMBER, "staged": WORD, "task": MAYBE}  # the record, all of it


SDN_KEYS = {"nodes": list, "silent": list, "ways": dict, "before": list, "known": list, "tasks": dict}  # and these in one of SDN


def sound(r: dict) -> bool:
    if not (all(k in r and isinstance(r[k], t) for k, t in KEYS.items()) and r["state"] in STATES and all(isinstance(e, str) for k in ("own", "others") for e in r[k])):
        return False
    if not isinstance(r.get("quiet", []), list) or not all(isinstance(t, str) for t in r.get("quiet", [])):
        return False
    if r.get("kind", "node") != "sdn":
        return r.get("kind", "node") == "node"
    return all(k in r and isinstance(r[k], t) for k, t in SDN_KEYS.items()) and all(isinstance(n, str) for k in ("nodes", "silent", "before") for n in r[k]) and bool(r["nodes"]) and set(r["nodes"]) <= set(r["ways"]) \
        and all(isinstance(w, dict) and all(isinstance(w.get(k), list) and all(isinstance(e, str) for e in w[k]) for k in ("own", "others")) for w in r["ways"].values()) \
        and all(isinstance(x, list) and len(x) == 2 for x in r["known"])


@dataclass
class Kit:
    cluster: str
    probes: dict[str, Any]  # endpoint → a PveClient (read token) that asks only this one, over a new connection each time
    store: Any  # StateStore
    wall: Callable[[], float]
    changed: Callable[[], None]  # forget what the pages have read
    spawn: Callable[[Any], Any] | None = None  # main.py sets it
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    file: str = "net-watch.json"  # the path of the record, to be named when it cannot be read
    sdn: Callable[["Watch"], Awaitable[None]] | None = None  # sdnwatch.run
    free: Callable[[], Awaitable[None]] | None = None  # sdnwrite.Lock.again: before the watch of SDN ends


def mark(changes: str) -> str:
    return hashlib.sha256(changes.encode()).hexdigest()


@dataclass
class Round:
    own: bool  # by its own address; also when there is none
    other: bool  # through another node; also when there is none
    through: list[str]  # the endpoints that got an answer from the node
    gone: bool = False  # another node says that the cluster has no such node

    @property
    def good(self) -> bool:
        return self.own and self.other and bool(self.through)


class Watch:
    """One apply of a cluster at a time."""

    def __init__(self, k: Kit):
        self.k = k
        self.r: dict | None = None
        self.blocked: str | None = None  # why nothing may be changed, when the record of the last apply cannot be read

    # ---- what others ask ----

    @property
    def busy(self) -> bool:
        return self.blocked is not None or self.r is not None and self.r["state"] in BUSY

    def why(self) -> str:
        if self.blocked is not None:
            return self.blocked
        r = self.r
        if self.sdn:
            if r["state"] == "no_answer" and not r["silent"]:
                return "SDN was applied, and every node answers again. Wait until Overvisor has checked it."
            return f"SDN was applied and {', '.join(r['silent'])} does not answer. No network of this cluster is changed until every node does." if r["state"] == "no_answer" else \
                "SDN is being applied on every node. Wait until it is known that all of them still answer."
        return f"The network of {r['node']} was applied and {r['node']} does not answer. No node of this cluster is changed until it does." if r["state"] == "no_answer" else \
            f"The network of {r['node']} is being applied. Wait until it is known that {r['node']} still answers."

    def refuse(self) -> None:
        if self.busy:
            raise WriteRefused(409, "busy", self.why(), node=self.r["node"] or None if self.r else None)

    @property
    def sdn(self) -> bool:
        return self.r is not None and self.r.get("kind") == "sdn"

    def target(self) -> dict:
        """For the audit."""
        return {"sdn": self.k.cluster} if self.sdn else {"node": self.r["node"] if self.r else None}

    def public(self) -> dict | None:
        r = self.r
        if r is None or not self.busy and self.k.wall() - r["since"] > SHOWN_FOR:
            return None
        about = {"kind": "sdn", "node": None, "nodes": r["nodes"], "silent": r["silent"]} if self.sdn else {
            "kind": "node", "node": r["node"], "nodes": [r["node"]], "silent": [r["node"]] if r["state"] == "no_answer" else []}
        return {**about, **{k: r[k] for k in ("started", "since", "by", "detail", "recovery")}, "state": "running" if r["state"] == "armed" else r["state"]}

    # ---- one apply ----

    async def answering(self, ways: dict[str, tuple[list[str], list[str]]]) -> tuple[dict[str, dict], list[dict], list[dict]]:
        """Right before an apply: which of the ways to each node answer now? (node → {own, others} without the silent ones, a warning `way_silent` for these, a refusal for each node that answers by none.)
        A way that was silent already would make the watch say that the apply has cut the node off. ways: node → (own, others)."""
        async def one(n: str, e: str) -> bool:
            got = await self.ask(e, lambda c: c.get(f"/nodes/{n}/status"))
            return isinstance(got, dict) and bool(got)
        pairs = list(dict.fromkeys((n, e) for n, (own, others) in ways.items() for e in (*own, *others)))
        said = dict(zip(pairs, await asyncio.gather(*(one(*p) for p in pairs))))
        out = {n: {"own": [e for e in own if said[n, e]], "others": [e for e in others if said[n, e]]} for n, (own, others) in ways.items()}
        silent = []
        for e in dict.fromkeys(e for _, e in pairs):
            asked, lost = [n for n, x in pairs if x == e], [n for n, x in pairs if x == e and not said[n, x]]
            if lost:
                whose = next((f", the address of {n}," for n, (own, _) in ways.items() if e in own), "")
                silent.append({"code": "way_silent", "text": f"{e}{whose} does not answer now already{'' if lost == asked else ' for ' + ', '.join(lost)}: it is not asked after the apply whether "
                                                             f"{', '.join(lost)} still {'answers' if len(lost) == 1 else 'answer'}."})
        return out, silent, [{"code": "partial", "text": f"{n} answers by none of the addresses in clusters.json now, so nobody could tell afterwards whether it still does."}
                             for n, w in out.items() if not w["own"] and not w["others"]]

    @staticmethod
    def not_asked(ways: dict[str, tuple[list[str], list[str]]], answer: dict[str, dict]) -> list[str]:
        """The ways that `answering` left out, one text for each: `silent_ways` of the staged changes, which the apply sends back."""
        return [f"{n} {e}" for n, (own, others) in ways.items() for e in dict.fromkeys((*own, *others)) if e not in answer[n]["own"] and e not in answer[n]["others"]]

    @staticmethod
    def as_shown(silent: list[str], shown: Iterable[str]) -> None:
        """409 when a way is silent that was not so when the person looked: it would be left out of the watch, and nobody told them."""
        if new := sorted(set(silent) - set(shown)):
            by: dict[str, list[str]] = {}
            for x in new:
                n, _, e = x.partition(" ")
                by.setdefault(e, []).append(n)
            raise WriteRefused(409, "changed", f"Nothing was applied: {'; '.join(f'{e} does not answer any more for {', '.join(them)}' for e, them in by.items())}, and it was not said to be silent when you "
                                               "looked at what waits. Look at it again, then repeat the apply.")

    def arm(self, node: str, by: str, own: list[str], others: list[str], changes: str, recovery: list[dict], sdn: dict | None = None, quiet: Iterable[str] = ()) -> None:
        """Before anything is sent. 500 when it cannot be written down: then nothing is sent. sdn: what a record of SDN has beside these (SDN_KEYS); its node is "". quiet: in words, which ways are not
        asked because they were silent before."""
        now = self.k.wall()
        r = {**({"kind": "sdn", **sdn} if sdn else {"kind": "node"}), "node": node, "state": "armed", "started": now, "since": now, "by": by, "detail": None, "recovery": recovery, "own": own, "others": others, "upid": None, "unsure": True,
             "until": now + WATCH_FOR, "sent": now, "staged": mark(changes), "task": None}
        r.setdefault("quiet", list(quiet))
        try:
            self.k.store.save_net_watch(self.k.cluster, r)
        except StateError:
            raise WriteRefused(500, "state_failed", "The way back could not be written down, so nothing was sent to Proxmox.") from None
        self.r = r

    def forget(self) -> None:
        """Nothing was sent, or Proxmox refused it."""
        if self.r is not None and self.r["state"] == "armed":
            self.r["state"] = "nothing"
            self.save()
            self.r = None

    def sent(self, upid: Any) -> None:
        """It was sent. upid: None when no answer came, or one that is no task."""
        if self.r is None or self.r["state"] != "armed":
            return
        now, known = self.k.wall(), isinstance(upid, str) and bool(UPID_RE.fullmatch(upid))
        self.r |= {"state": "running", "upid": upid if known else None, "unsure": not known, "sent": now, "until": now + WATCH_FOR,
                   "detail": None if known else f"It was sent, but no answer came back. It is not sent again; Overvisor watches {'every node' if self.sdn else 'the node'}."}
        self.save()
        self.go()

    def go(self) -> None:
        self.k.spawn(self.k.sdn(self) if self.sdn else self.run())

    def resume(self) -> None:
        """At the start of the API: was one going on when it stopped?"""
        try:
            r = self.k.store.net_watch(self.k.cluster)
        except StateError as e:
            return self.block(str(e))
        if r is None:
            return
        if not sound(r):
            return self.block("it lacks something that belongs to it")
        if r["state"] == "nothing":
            return
        self.r = r
        if not self.busy:
            return
        if r["state"] != "no_answer":
            r |= {"state": "running", "until": self.k.wall() + WATCH_FOR}
        # an address that was taken out of clusters.json meanwhile cannot be asked any more
        r |= {k: [e for e in r[k] if e in self.k.probes] for k in ("own", "others")}
        if self.sdn:
            r["ways"] = {n: {k: [e for e in w[k] if e in self.k.probes] for k in ("own", "others")} for n, w in r["ways"].items()}
            r["ways"] = {n: w if w["own"] or w["others"] else {"own": [], "others": list(self.k.probes)} for n, w in r["ways"].items()}
        elif not r["own"] and not r["others"]:  # else nobody could ever say that the node answers, or that it is not in the cluster any more
            r["others"] = list(self.k.probes)
        self.save()
        self.go()

    def block(self, why: str) -> None:
        log.error("%s: %s: %s; no network of this cluster is changed", self.k.cluster, self.k.file, why)
        self.blocked = (f"The record of the last apply of a network cannot be read ({self.k.file}). A node may not answer since, so no network of this cluster is changed. "
                        "See whether every node answers, then delete that file and restart the API.")

    def stop(self, confirm: str, by: str) -> None:
        """An admin does not wait any more for a node that does not answer. Nobody is asked from then on."""
        r = self.r
        if r is None or r["state"] != "no_answer":
            raise WriteRefused(409, "not_waiting", "Overvisor is not waiting for a node that does not answer.")
        name = self.k.cluster if self.sdn else r["node"]
        if confirm != name:
            raise WriteRefused(409, "confirm_mismatch", f"Type the name ({name}) to confirm")
        who = (", ".join(r["silent"]) or "A node") if self.sdn else name
        new = {**r, "state": "ended", "since": self.k.wall(),
               "detail": f"{who} has not answered, and {by} has stopped waiting for it. Changes {'of SDN and ' if self.sdn else ''}on other nodes are possible again, once every node in the cluster is online."}
        try:
            self.k.store.save_net_watch(self.k.cluster, new)
        except StateError:
            raise WriteRefused(500, "state_failed", "It could not be written down, so Overvisor still waits.") from None
        self.r = new  # another record: the round that is under way ends with the old one (`run`)
        self.k.changed()

    def save(self) -> None:
        """While it runs, a file that cannot be written stops nothing."""
        try:
            self.k.store.save_net_watch(self.k.cluster, self.r)
        except StateError as e:
            log.error("%s: %s; the watch of the node goes on", self.k.cluster, e)

    def end(self, r: dict, state: str, detail: str | None) -> None:
        if self.r is not r:
            return  # stopped meanwhile
        self.r |= {"state": state, "detail": detail, "since": self.k.wall()}
        self.save()
        self.k.changed()

    # ---- the task ----

    async def ask(self, endpoint: str, call: Callable[[Any], Awaitable[Any]]) -> Any:
        """None: no answer, whatever it is: it must not end the watch."""
        try:
            return await asyncio.wait_for(call(self.k.probes[endpoint]), ASK_FOR)
        except Exception:  # noqa: BLE001
            return None

    async def round(self) -> Round:
        r = self.r
        ends = [*r["own"], *r["others"]]

        async def one(e: str) -> bool:
            got = await self.ask(e, lambda c: c.get(f"/nodes/{r['node']}/status"))
            return isinstance(got, dict) and bool(got)
        said = dict(zip(ends, await asyncio.gather(*map(one, ends))))
        out = Round(all(said[e] for e in r["own"]), not r["others"] or any(said[e] for e in r["others"]), [e for e in ends if said[e]])
        if not out.good and r["others"]:
            for rows in await asyncio.gather(*(self.ask(e, lambda c: c.get("/cluster/status")) for e in r["others"])):
                names = {x.get("name") for x in rows if isinstance(x, dict) and x.get("type") == "node"} if isinstance(rows, list) else set()
                whole = bool(names) and any(isinstance(x, dict) and x.get("type") == "cluster" and fwstate.flag(x.get("quorate")) is True for x in rows)
                out.gone = out.gone or whole and r["node"] not in names
        return out

    async def the_task(self, through: list[str]) -> None:
        """What became of the task: None until it is known, "running", "ok", or its error."""
        r = self.r
        if r["upid"] is None or r["task"] not in (None, "running") or not through:
            return
        got = await self.ask(through[0], lambda c: c.get(f"/nodes/{r['node']}/tasks/{r['upid']}/status"))
        if isinstance(got, dict) and got.get("status") == "running":
            r["task"] = "running"
        elif isinstance(got, dict) and got.get("status") == "stopped":
            said = str(got.get("exitstatus") or "no exit status")
            r["task"] = "ok" if said == "OK" or said.startswith("WARNINGS") else said

    async def log_lines(self, through: list[str]) -> str:
        r = self.r
        got = await self.ask(through[0], lambda c: c.get(f"/nodes/{r['node']}/tasks/{r['upid']}/log", {"limit": "500"}))
        rows = [str(x.get("t") or "") for x in got if isinstance(x, dict)] if isinstance(got, list) else []
        return redact_text("\n".join(str(log_line(x)) for x in rows[-LINES:] if x.strip()))

    async def still_staged(self, through: list[str]) -> str | None:
        """"" when nothing is staged, else `mark` of the difference; None: it could not be read."""
        got = await self.ask(through[0], lambda c: c.network_get(f"/nodes/{self.r['node']}/network"))
        if got is None or not isinstance(got[0], list) or not got[0]:
            return None
        return "" if got[1] in (None, "") else mark(str(got[1]))

    async def run(self) -> None:
        r, good, sure, through = self.r, 0, 0, []  # good: rounds in a row; sure: those of them that began when the end of the task was known
        while self.r is r and self.busy:
            await self.k.sleep(SLOWLY if r["state"] == "no_answer" and not good else STEP)
            if self.r is not r:
                return
            try:
                was = r["task"]
                await self.the_task(through)
                sure = sure if r["task"] == was else 0
                over = r["task"] not in (None, "running") or r["task"] is None and self.k.wall() - r["sent"] >= TASK_WITHIN
                got = await self.round()
                good, sure, through = (good + 1, sure + 1 if over else 0, got.through) if got.good else (0, 0, got.through)
                if self.r is r:
                    await self.judge(got, good, sure)
            except Exception as e:  # noqa: BLE001  the watch goes on: ending it would free the other nodes for a change
                log.exception("%s: a round of the watch of %s failed: %s", self.k.cluster, r["node"], type(e).__name__)

    async def judge(self, got: Round, good: int, sure: int) -> None:
        r, now = self.r, self.k.wall()
        node, late = r["node"], now >= r["until"]
        if got.gone:
            return self.end(r, "failed", f"{node} is not in the cluster any more, so Overvisor does not ask on.")
        if good >= IN_A_ROW and r["task"] == "running" and now - r["sent"] >= TASK_FOR:
            return self.end(r, "failed", f"{node} answers, but the task still runs after {int(TASK_FOR // 60)} minutes. Look at it in Proxmox.")
        if sure >= IN_A_ROW:
            if r["task"] not in (None, "ok"):
                lines = await self.log_lines(got.through)
                return self.end(r, "failed", f"The task ended with an error, and {node} answers: {log_line(r['task'])}" + (f"\n{lines}" if lines else ""))
            staged = await self.still_staged(got.through)
            if staged == "":
                quiet = r.get("quiet", [])
                mine = any(f"the address of {node}," in t for t in quiet)
                asked = [w for w, there in ((f"Overvisor has no address of {node} itself in clusters.json, so it was only asked through other nodes.", r["own"] or mine),
                                            ("There is no other node to ask, so only its own address counts.", r["others"] or len(quiet) > mine)) if not there] + quiet
                return self.end(r, "applied", " ".join([f"{node} answers, and nothing is staged any more.", *asked]))
            if staged and late:
                return self.end(r, "failed", f"{node} answers, but " + (
                    "the change is still staged: it was not applied." if staged == r["staged"] else "something is staged there. Somebody has staged it since, or the change was applied only in part."))
        if got.good:
            if r["state"] == "running" and late and r["detail"] is None:
                r["detail"] = f"{node} answers. Overvisor still waits for the task to end, or for its network to be read."
                self.save()
            return None
        if r["state"] == "running" and late:
            how = "by its own address" if got.other and r["others"] else "through the other nodes" if got.own and r["own"] else "at all"
            r |= {"state": "no_answer", "since": now, "detail": f"{node} does not answer {how}. Overvisor goes on asking, and sends nothing to repair it: do that on the node's own console."}
            log.error("%s: %s does not answer after its network was applied", self.k.cluster, node)
            self.save()
            self.k.changed()
        return None
