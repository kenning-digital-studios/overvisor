# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: does every node still answer after SDN was applied, and does what was applied run there?

The rounds of app/netwatch.py for an apply of SDN; the record, the lock against other changes, the restart and the end are that module's. All nodes load their network at the same time, and Proxmox's
own task (`reloadnetworkall`) only starts one task on each node (`srvreload`) and **does not wait for them**, nor say when one could not be started. So each node is asked by itself, and each
one's task is looked for: those are the ones that were not in the list before the apply.

    running      a round every STEP seconds. `applied` when every node answered three rounds in a row, each of which began after all tasks had ended, and nothing waits any more, no node's dry run
                 has a difference, and every zone is good on every node that it is on
    no_answer    a node has not answered for WATCH_FOR seconds. All are asked on, for as long as it takes
                 A task that is in no list may still run: it is waited for RUNS_WITHIN seconds, and `detail` names the node
    failed       every node answers, but a task ended with an error, or RUNS_WITHIN seconds went by without the rest. With the node and Proxmox's reason ("missing vmbr9")

A zone with an error from before, which was not touched, does not count (`known`), but `applied` names it. It never sends anything to repair."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Iterable

from . import fwstate, netcarry, sdnmodel, sdnstate
from .fwview import VNET_RE
from .lxcview import log_line
from .netwatch import IN_A_ROW, SLOWLY, STEP, TASK_FOR, Watch
from .pve_ops import without_place
from .redact import redact_text

log = logging.getLogger("overvisor.pve")

SETTLES = 12.0  # Proxmox's list of the cluster has a zone's new state only after its next look at it, every 10 seconds
RUNS_WITHIN = 90.0
AFTER_ALL = 30.0  # that much is given when the last node answers late
FREE_FOR = 45.0
ENDED = ("ok", "unknown")


@dataclass
class After:
    """What a look at SDN shows after the apply, in words but for `behind`."""
    behind: list[str] = field(default_factory=list)  # the nodes that have not loaded what was applied
    wrong: list[str] = field(default_factory=list)  # the rest that is not as it should be
    still: list[str] = field(default_factory=list)  # sentences: the zones that had an error before and were not touched
    others: bool = True  # is there any other zone?

    @property
    def fine(self) -> bool:
        return not self.behind and not self.wrong


async def run(w: Watch) -> None:
    r, k = w.r, w.k
    good = sure = 0  # rounds in a row in which every node answered; those of them that began when the end of every task was known
    since: float | None = None  # when `sure` was first enough
    through: list[str] = []
    while w.r is r and w.busy:
        await k.sleep(SLOWLY if r["state"] == "no_answer" and not good else STEP)
        if w.r is not r:
            return
        try:
            was = dict(r["tasks"])
            await tasks(w, r, through)
            sure = sure if r["tasks"] == was else 0
            ends = [r["tasks"].get(n) for n in ("", *r["nodes"])]
            over = "running" not in ends and (None not in ends or k.wall() - r["sent"] >= RUNS_WITHIN)  # one that is in no list may still run
            silent, through = await ask_all(w, r)
            if w.r is not r:
                return
            if silent != r["silent"]:
                r["silent"] = silent
                w.save()
            good, sure = (0, 0) if silent else (good + 1, sure + 1 if over else 0)
            if not r["nodes"]:
                return await end(w, r, "failed", "None of the nodes is in the cluster any more.")
            if silent:
                since = None
                if r["state"] == "running" and k.wall() >= r["until"]:
                    who = ", ".join(silent)
                    r |= {"state": "no_answer", "since": k.wall(), "detail": f"{who} {'does' if len(silent) == 1 else 'do'} not answer by every way that did before. Overvisor goes on asking, and sends nothing to "
                                                                             "repair it: do that on the node's own console."}
                    log.error("%s: %s: no answer after SDN was applied", k.cluster, who)
                    w.save()
                    k.changed()
                continue
            if good >= IN_A_ROW and "running" in r["tasks"].values() and k.wall() - r["sent"] >= TASK_FOR:
                where = ", ".join(n or "the cluster" for n, t in r["tasks"].items() if t == "running")
                return await end(w, r, "failed", f"Every node answers, but the task still runs after {int(TASK_FOR // 60)} minutes on {where}. Look at it in Proxmox.")
            if sure < IN_A_ROW:
                continue
            since = since if since is not None else k.wall()
            if bad := [f"{n or 'the cluster'}: {log_line(without_place(t))}" for n, t in sorted(r["tasks"].items()) if t not in (*ENDED, None, "running")]:
                lines = await log_of(w, r, through)
                return await end(w, r, "failed", "Every node answers, but loading the network ended with an error on " + "; ".join(bad) + (f"\n{lines}" if lines else ""))
            if k.wall() - r["sent"] < SETTLES:
                continue
            seen = await look(w, r, through)
            if w.r is not r:
                return
            if seen.fine:
                quiet, unseen = r.get("quiet", []), [n or "the cluster" for n in ("", *r["nodes"]) if r["tasks"].get(n) is None]
                alone = [n for n in r["nodes"] if not r["ways"][n]["own"] and not any(f"the address of {n}," in t for t in quiet)]
                return await end(w, r, "applied", ("Every node answers, nothing waits any more, and every zone runs." if not seen.still else
                                                     " ".join(["Every node answers, and nothing waits any more.", *seen.still, *(["Every other zone runs."] if seen.others else [])])) + (
                    f" Overvisor has no address of {', '.join(alone)} in clusters.json, so {'it was' if len(alone) == 1 else 'they were'} only asked through other nodes." if alone else "") + (
                    f" Nobody saw the loading of the network end on {', '.join(unseen)}: Proxmox does not list the task." if unseen else "") + "".join(f" {t}" for t in quiet))
            if k.wall() >= max(r["sent"] + RUNS_WITHIN, since + AFTER_ALL):
                return await end(w, r, "failed", not_right(r, seen))
        except Exception as e:  # noqa: BLE001  the watch goes on: ending it would free the network for another change
            log.exception("%s: a round of the watch of SDN failed: %s", k.cluster, type(e).__name__)


async def end(w: Watch, r: dict, state: str, detail: str) -> None:
    """A lock of Proxmox that is still left is released first: the way back needs it."""
    if w.k.free is not None:
        try:
            await asyncio.wait_for(w.k.free(), FREE_FOR)
        except Exception as e:  # noqa: BLE001  it is tried again in the background
            log.error("%s: a try to release the lock on SDN failed: %s", w.k.cluster, type(e).__name__)
    w.end(r, state, detail)


async def ask_all(w: Watch, r: dict) -> tuple[list[str], list[str]]:
    """(the nodes that did not answer by their own address and through another node, the endpoints that did answer). A node that left the cluster is taken out."""
    ends = list(w.k.probes)

    async def one(n: str, e: str) -> bool:
        got = await w.ask(e, lambda c: c.get(f"/nodes/{n}/status"))
        return isinstance(got, dict) and bool(got)
    pairs = [(n, e) for n in r["nodes"] for e in (*r["ways"][n]["own"], *r["ways"][n]["others"])]
    said = dict(zip(pairs, await asyncio.gather(*(one(*p) for p in pairs))))
    silent = [n for n in r["nodes"] for ways in (r["ways"][n],)
              if not (all(said[n, e] for e in ways["own"]) and (not ways["others"] or any(said[n, e] for e in ways["others"])) and (ways["own"] or ways["others"]))]
    if silent:
        for rows in await asyncio.gather(*(w.ask(e, lambda c: c.get("/cluster/status")) for e in ends)):
            rows = [x for x in rows if isinstance(x, dict)] if isinstance(rows, list) else []
            names = {x.get("name") for x in rows if x.get("type") == "node"}
            if names and any(x.get("type") == "cluster" and fwstate.flag(x.get("quorate")) is True for x in rows) and (gone := [n for n in silent if n not in names]):
                r["nodes"] = [n for n in r["nodes"] if n not in gone]
                r["tasks"] = {n: t for n, t in r["tasks"].items() if n not in gone}
                silent = [n for n in silent if n not in gone]
                w.save()
    return silent, [e for e in ends if any(ok for (_, at), ok in said.items() if at == e)]


async def tasks(w: Watch, r: dict, through: list[str]) -> None:
    """What became of the task of the cluster ("") and of each node's: None until it is seen, "running", "ok", or its error."""
    if not through or all(t not in (None, "running") for t in map(r["tasks"].get, ("", *r["nodes"]))):
        return
    rows = await w.ask(through[0], lambda c: c.get("/cluster/tasks"))
    for t in sorted((t for t in rows if isinstance(t, dict)), key=lambda t: str(t.get("starttime"))) if isinstance(rows, list) else []:
        at = "" if t.get("type") == "reloadnetworkall" else t.get("node") if t.get("type") == "srvreload" else None
        if at is None or at not in ("", *r["nodes"]) or not isinstance(t.get("upid"), str) or t["upid"] in r["before"] or at == "" and r["upid"] not in (None, t["upid"]):
            continue
        said = str(t.get("status") or "")
        r["tasks"][at] = "running" if not said and not t.get("endtime") else "ok" if said == "OK" or said.startswith("WARNINGS") else said or "no exit status"
        r["upids"] = {**r.get("upids", {}), at: t["upid"]}


async def log_of(w: Watch, r: dict, through: list[str]) -> str:
    """The last lines of the first task that failed."""
    at = next((n for n, t in sorted(r["tasks"].items()) if n and t not in (*ENDED, None, "running")), None)
    if at is None or at not in r.get("upids", {}) or not through:
        return ""
    got = await w.ask(through[0], lambda c: c.get(f"/nodes/{at}/tasks/{r['upids'][at]}/log", {"limit": "500"}))
    rows = [str(x.get("t") or "") for x in got if isinstance(x, dict)] if isinstance(got, list) else []
    return redact_text("\n".join(str(log_line(x)) for x in rows[-20:] if x.strip()))


def not_right(r: dict, seen: After) -> str:
    """Why it is `failed`. After a node that did not answer, the first sentence says what is to be done: such a node was mostly repaired by hand, and then has not what was applied."""
    if r["state"] != "no_answer" or not seen.behind:
        rows = [*(f"{n} has not loaded what was applied" for n in seen.behind), *seen.wrong]
        return f"Every node answers{' again' if r['state'] == 'no_answer' else ''}, but: {'; '.join(rows[:8])}."
    last = {len(x["steps"]) for x in r["recovery"] if x.get("node") in seen.behind and x.get("steps")}  # the last step of sdnguard.recovery is the undoing
    where = f" (step {last.pop()})" if len(last) == 1 else " (the last step)" if last else ""
    return f"Every node answers again. {', '.join(seen.behind)} {'does' if len(seen.behind) == 1 else 'do'} not have what was applied: undo it in Proxmox{where}." + (
        f"\nAlso: {'; '.join(seen.wrong[:8])}." if seen.wrong else "")


def in_rows(said: Iterable[tuple[str, str, str]]) -> list[tuple[str, str, str]]:
    """(zone, node, what is said of it there) → ("the zone a" or "the zones a, b", "node1, node2", what is said), one for all zones and nodes with the same words."""
    by_node: dict[tuple[str, str], list[str]] = {}
    for z, n, what in said:
        by_node.setdefault((n, what), []).append(z)
    rows: dict[tuple[tuple[str, ...], str], list[str]] = {}
    for (n, what), zones in by_node.items():
        rows.setdefault((tuple(sorted(zones)), what), []).append(n)
    return [(f"the zone{'' if len(zones) == 1 else 's'} {', '.join(zones)}", ", ".join(nodes), what) for (zones, what), nodes in rows.items()]


async def look(w: Watch, r: dict, through: list[str]) -> After:
    """What cannot be read is not as it should be."""
    end = through[0]

    async def get(path: str, params: dict | None = None, sdn: bool = True) -> Any:
        return await w.ask(end, lambda c: (c.sdn_get if sdn else c.get)(path, params))
    zones, vnets, resources, *others = await asyncio.gather(get("/cluster/sdn/zones", {"pending": "1"}, False), get("/cluster/sdn/vnets", {"pending": "1"}, False), get("/cluster/resources", None, False),
                                                            *(get(path, params) for path, params in sdnstate.OTHERS.values()))
    if not all(isinstance(x, list) and all(isinstance(y, dict) for y in x) for x in (zones, vnets, resources)):
        return After(wrong=["SDN could not be read"])
    behind, out = [], [f"{what} {x.get(key)} still waits" for what, key, rows in (("the zone", "zone", zones), ("the VNet", "vnet", vnets)) for x in rows if netcarry.waits(x)]
    names = [str(v.get("vnet")) for v in vnets]
    for v, rows in zip(names, await asyncio.gather(*(get(f"/cluster/sdn/vnets/{v}/subnets", {"pending": "1"}) if VNET_RE.fullmatch(v) else nothing() for v in names))):
        out += [f"the subnets of {v} could not be read"] if not isinstance(rows, list) else [f"the subnet {sdnstate.cidr_of(x)} still waits" for x in rows if isinstance(x, dict) and netcarry.waits(x)]
    for kind, got in zip(sdnstate.OTHERS, others):
        try:
            out += [f"{kind} still wait"] if got is not None and sdnstate.count_waiting(kind, got) else []  # None: this Proxmox may have no such thing, and before the apply nothing of it waited
        except (ValueError, AttributeError):
            out.append(f"{kind} could not be read")
    for n, dry in zip(r["nodes"], await asyncio.gather(*(get("/cluster/sdn/dry-run", {"node": n}) for n in r["nodes"]))):
        if not isinstance(dry, dict):
            out.append(f"the dry run of {n} could not be read")
        elif sdnmodel.differs(dry.get("interfaces-diff")):
            behind.append(n)
    known, listed = {tuple(x) for x in r["known"]}, sdnstate.zone_states({"data": resources})
    places = [(str(z.get("zone")), n) for z in zones if VNET_RE.fullmatch(str(z.get("zone"))) and z.get("state") != "new" for n in r["nodes"] if not netcarry.words(z.get("nodes")) or n in netcarry.words(z["nodes"])]
    bad, still = [], []
    for (z, n), got in zip(places, await asyncio.gather(*(w.ask(end, lambda c, z=z, n=n: c.sdn_get(f"/nodes/{n}/sdn/zones/{z}/content")) for z, n in places))):
        read, state = isinstance(got, list), listed.get((z, n))
        said = "; ".join(dict.fromkeys(why or "an error" for _, why in sdnstate.problems({"data": [x for x in got if isinstance(x, dict)]}))) if read else ""
        fine = read and not said and state in ("available", "ok")
        if (z, n) in known:
            if not fine:
                still.append((z, n, "error" if said or state == "error" else "unread"))
        elif not read:
            bad.append((z, n, " could not be read"))
        elif not fine:
            bad.append((z, n, f": {redact_text(said)}" if said else f": Proxmox says {state or 'nothing'}"))
    out += [f"{zones} on {nodes}{what}" for zones, nodes, what in in_rows(bad)]
    return After(behind, out, [f"T{zones[1:]} still {'have' if zones.startswith('the zones') else 'has'} an error on {nodes}, as before." if what == "error" else
                               f"Whether {zones} still {'have' if zones.startswith('the zones') else 'has'} an error on {nodes} could not be read." for zones, nodes, what in in_rows(still)],
                 bool({z for z, _ in places} - {z for z, *_ in still}))


async def nothing() -> None:
    return None

