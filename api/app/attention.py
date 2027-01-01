# SPDX-License-Identifier: AGPL-3.0-or-later
"""What needs attention, over all clusters. Reads only.

    GET /api/v1/attention    the problems that the other pages already recognise, one row each, and what was checked for them

Nothing is judged anew. Quorum, nodes, HA, alerts and storage come out of the summary that /clusters has (`facts`, kept with it). The backups are the
Backups page's own judgement, the updates those of app/updates.py; both are slow, so they are read in the background (`Reader`) and an answer never waits
for them. The two limits of the page that no other module has (how full a storage is, which version is behind) and the age of package lists are here with
the page's numbers; src/lib/attention.cases.json holds cases that both sides must answer alike.

What could not be read is `unknown` in `checked`, with the reason, never left out. What is kept is kept for each cluster and for everybody; the answer for a person is
put together at the request from the clusters on which the person has a role then.
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any, Callable
from urllib.parse import quote, urlencode

from fastapi import FastAPI, Request

from .alerts import SEVERITY_ORDER, for_person
from .clusterview import CLOCK_SLACK_S, N1_ALERT, N1_CHECK_FAILED, n1_alerts
from .nodes import in_maintenance
from .pve import PveError, PveUnauthorized, PveUnreachable

log = logging.getLogger("overvisor.pve")

STORAGE_WATCH, STORAGE_ACT = 0.8, 0.9  # RULES.storage in src/lib/health.js
LIST_FRESH_S, LIST_CLOCK_S = 48 * 3600, 300  # FRESH_S and CLOCKS_S in src/lib/updates.js
JOB_S = 24 * 3600
MAX_ROWS = 200
NAMES = 5  # in one row; the others as a number
EVERY_S, OLD_S = 300, 900  # a cluster's slow reads at most this often; a result older than this is "old"
READ_LIMIT = 60.0  # seconds after which a slow read that has not ended is said to have no answer

SOURCES = ("cluster", "alerts", "storage", "backups", "updates", "jobs")
KINDS = ("unreachable", "no_quorum", "misconfigured", "duplicate", "node_offline", "ha_error", "alert", "n1", "storage_full", "backup", "reboot", "updates",
         "lists_old", "job")
WHY = {"PveForbidden": "not permitted", "PveNoAnswer": "no answer", "PveUnreachable": "no answer", "Unreadable": "answer not understood"}
NOT_YET = "Not read yet"
BROKEN = "The answer could not be understood"
HIDDEN = "Alerts that name no guest or node of this cluster are not shown to you"


@dataclass
class Part:
    """What one source of one cluster gave. `unread`: why (a part of) it is not known; `note`: something to say though all was read."""
    items: list[dict] = field(default_factory=list)
    unread: str | None = None
    note: str | None = None
    at: float | None = None
    state: str = "ok"  # of what was read: ok | old | off

    def checked(self, cluster: str, source: str) -> dict:
        return {"cluster": cluster, "source": source, "state": "unknown" if self.unread else self.state, "at": self.at, "why": self.unread or self.note}


# ---- pure helpers ----

def clean(v: Any, limit: int = 200) -> str:
    """Text of others as one line of printable characters."""
    text = "".join(ch for ch in " ".join(v.split()) if ch.isprintable()) if isinstance(v, str) else ""
    return text if len(text) <= limit else text[:limit - 1] + "…"


def number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v < float("inf")


def some(names: list[str]) -> str:
    names = [clean(n, 80) for n in names]
    return ", ".join(names[:NAMES]) + (f" and {len(names) - NAMES} more" if len(names) > NAMES else "")


def reasons(whys: list[str]) -> str | None:
    whys = list(dict.fromkeys(whys))
    return clean("; ".join(whys[:NAMES]) + (f"; and {len(whys) - NAMES} more" if len(whys) > NAMES else ""), 400) or None


def past(t: Any, now: float) -> float | None:
    """A time that a source gave, or None when it cannot be right."""
    return t if number(t) and 0 < t <= now + CLOCK_SLACK_S else None


def storage_state(used: Any, total: Any) -> str:
    if not number(used) or not number(total) or not total:
        return "unknown"
    return "act" if used / total >= STORAGE_ACT else "watch" if used / total >= STORAGE_WATCH else "normal"


def _numbers(v: str) -> tuple[int, ...] | None:
    if not re.fullmatch(r"[0-9]+(\.[0-9]+)*(-[0-9]+)?(-pve)?", v):
        return None
    out = [int(x) for x in re.split(r"[.-]", v.removesuffix("-pve"))]
    while out and out[-1] == 0:  # 9.3 and 9.3.0 are the same
        out.pop()
    return tuple(out)


def behind(versions: list[str | None]) -> list[str]:
    """The versions that are not the newest one, when they differ. One that cannot be compared leaves open which is behind: then all of them."""
    known = list(dict.fromkeys(v for v in versions if v))
    keys = {v: _numbers(v) for v in known}
    if len(known) < 2 or None in keys.values():
        return known if len(known) > 1 else []
    newest = max(known, key=lambda v: keys[v])
    return [v for v in known if v != newest]


def list_state(at: Any, ok: Any, now: float) -> str:
    """A node's package lists: fresh, old, failed (the last refresh) or unknown."""
    if not number(at) or not at or at - now > LIST_CLOCK_S or not isinstance(ok, bool):
        return "unknown"
    return "failed" if not ok else "old" if now - at > LIST_FRESH_S else "fresh"


def item(cluster: str, kind: str, level: str, text: str, where: str, name: str, to: str | None, *, vmid: int | None = None, count: int = 1,
         since: float | None = None) -> dict:
    return {"cluster": cluster, "kind": kind, "level": level, "text": clean(text, 400), "where": {"type": where, "name": clean(name, 400), "vmid": vmid, "count": count},
            "since": since, "to": to}


def page(cluster: str, *path: Any, **query: str) -> str:
    return "/".join(["/c", cluster, *(quote(str(p), safe="") for p in path)]) + (f"?{urlencode(query)}" if query else "")


def _guarded(what: str, make: Callable[[], Part], at: float | None = None) -> Part:
    """An error in one part costs that part only."""
    try:
        return make()
    except Exception:  # noqa: BLE001
        log.exception("attention: %s could not be judged", what)
        return Part(unread=BROKEN, at=at)


# ---- out of the summary of /clusters ----

def facts(cid: str, name: str, summary: dict, resources: list[dict], status: Any, ha_status: Any, storage_cfg: Any, errors: dict[str, str | None], alerts: dict,
          now: float) -> dict[str, Part]:
    """`cluster`, `alerts` (and `limited`: the alerts for a person who does not see every cluster) and `storage`. `errors`: per read of the summary why it failed."""
    vmids = {r["vmid"] for r in resources if r.get("type") in ("qemu", "lxc") and isinstance(r.get("vmid"), int)}
    return {"cluster": _guarded("the cluster", lambda: _cluster(cid, name, summary, resources, status, ha_status, errors)),
            "alerts": _guarded("the alerts", lambda: _alerts(cid, name, alerts, vmids, now)),
            "limited": _guarded("the alerts", lambda: _alerts(cid, name, alerts if alerts["data"] is None else for_person(alerts, False), vmids, now)),
            "storage": _guarded("the storage", lambda: _storage(cid, summary, resources, None if errors.get("storage") else storage_cfg))}


def _cluster(cid: str, name: str, summary: dict, resources: list[dict], status: Any, ha_status: Any, errors: dict[str, str | None]) -> Part:
    items, unread = [], []
    nodes = [r for r in resources if r.get("type") == "node"]
    rows = lambda v, kind: [x for x in v if isinstance(x, dict) and x.get("type") == kind] if isinstance(v, list) else []  # noqa: E731
    listed, members = {str(r["node"]) for r in nodes}, {str(x.get("name")) for x in rows(status, "node")}
    own = rows(status, "cluster")
    failed = errors.get("status") or (None if members or own else "Unreadable")
    if not failed and ("quorate" not in own[0] if own else len(listed | members) > 1):  # only a node on its own has no cluster row
        failed = "Unreadable"
    if failed:
        unread.append(f"The quorum could not be read ({WHY.get(failed, failed)})")
    elif not summary["quorate"]:
        items.append(item(cid, "no_quorum", "act", "No quorum", "cluster", name, page(cid)))
    if nodes and not errors.get("status") and (apart := listed ^ members):
        unread.append(f"Only in one of Proxmox's two lists of nodes: {some(sorted(apart))}")
    if errors.get("ha_status") or not rows(ha_status, "quorum"):  # Proxmox gives that row also where HA was never used
        unread.append("The state of HA could not be read")
        ha_status = None
    if not nodes:
        unread.append("No node is listed")
    for r in nodes:
        if r.get("status") == "online" or (ha_status and in_maintenance(ha_status, r["node"])):
            continue
        text = "Offline" if r.get("status") == "offline" else "Not online: its state is not known"
        items.append(item(cid, "node_offline", "act", text + (", and whether it is in maintenance is not known" if ha_status is None else ""), "node", r["node"],
                          page(cid, "nodes", r["node"])))
    names = {r.get("vmid"): r.get("name") for r in resources if r.get("type") in ("qemu", "lxc")}
    for e in summary["guests"]["ha_errors"]:
        num = str(e.get("sid")).partition(":")[2]
        vmid = int(num) if re.fullmatch(r"[0-9]{3,9}", num) else None
        items.append(item(cid, "ha_error", "act", f"HA state: {clean(e.get('state'), 40)}", "guest", clean(names.get(vmid)) or str(e.get("sid")),
                          page(cid, "guests", vmid) if vmid in names else page(cid, "ha"), vmid=vmid))
    return Part(items, reasons(unread))


def _started(v: Any, now: float) -> float | None:
    try:
        return past(datetime.fromisoformat(v).timestamp(), now)
    except (TypeError, ValueError, OverflowError):
        return None


def _alerts(cid: str, name: str, al: dict, vmids: set[int], now: float) -> Part:
    if al["data"] is None or al.get("error"):
        return Part(unread=f"The alerts could not be read ({clean(al.get('error')) or 'no answer'})")
    if not al.get("configured"):
        return Part(note="No Alertmanager address is set", state="off")
    unread = "The guests and nodes that the alerts are about could not be read" if al.get("unmatched") else None
    n1 = n1_alerts(al["data"], vmids)["lines"]
    groups: dict[str, list[dict]] = {}
    for a in al["data"]:
        if not a.get("vuln") and a["name"] not in (N1_ALERT, N1_CHECK_FAILED):
            groups.setdefault(a["name"], []).append(a)
    items = []
    for lines, more in (([x for x in n1 if x["kind"] != "check_failed"], "N+1 is not met: {} alerts. "), ([x for x in n1 if x["kind"] == "check_failed"], "{} alerts. ")):
        if lines:
            items.append(item(cid, "n1", "watch", (more.format(len(lines)) if len(lines) > 1 else "") + lines[0]["text"], "cluster", name, page(cid), count=len(lines),
                              since=min((t for x in lines if (t := _started(x["since"], now))), default=None)))
    for title, same in groups.items():
        targets = {(t["kind"], t.get("vmid") or t["node"]): t for a in same if (t := a.get("target"))}
        kinds = {kind for kind, _ in targets}
        where, label, to, vmid = "cluster", name, page(cid), None
        if len(kinds) == 1 and all(a.get("target") for a in same):
            where = kinds.pop()
            label = some([str(t.get("name") if where == "guest" else t["node"]) for t in targets.values()])
            if len(targets) == 1:
                t = next(iter(targets.values()))
                vmid = t["vmid"] if where == "guest" else None
                to = page(cid, "guests", vmid) if where == "guest" else page(cid, "nodes", t["node"])
        said = next((s for a in same if (s := clean(a.get("summary"), 300))), "")
        items.append(item(cid, "alert", "act" if any(SEVERITY_ORDER.get(a["severity"]) == 0 for a in same) else "watch",
                          clean(title) + (f" ({len(same)} alerts)" if len(same) > 1 else "") + (f": {said}" if said else ""), where, label, to, vmid=vmid, count=len(same),
                          since=min((t for a in same if (t := _started(a.get("since"), now))), default=None)))
    return Part(items, unread, HIDDEN if al.get("hidden") else None, al["fetched_at"], "old" if al.get("stale") else "ok")


def _storage(cid: str, summary: dict, resources: list[dict], cfg: Any) -> Part:
    """`cfg`: the storages that are set up (GET /storage), None when they could not be read."""
    items = []
    for scope, about in summary["storage"].items():
        for s in about["items"]:
            state = storage_state(s["used"], s["total"])
            if state not in ("watch", "act"):
                continue
            full = int(s["used"] / s["total"] * 1000) / 10
            items.append(item(cid, "storage_full", state, f"{full:.1f}% full", "storage", s["storage"] + (f" on {s['node']}" if scope == "local" else ""),
                              page(cid, "storage", name=s["storage"], **({"node": s["node"]} if scope == "local" else {}))))
    rows = [r for r in resources if r.get("type") == "storage"]
    whole = lambda r: r.get("status") == "available" and number(r.get("disk")) and number(r.get("maxdisk"))  # noqa: E731
    everywhere = lambda r: bool(r.get("shared")) or r.get("plugintype") == "pbs"  # noqa: E731
    name = lambda r: f"{r['storage']}" + ("" if everywhere(r) else f" on {r.get('node')}")  # noqa: E731
    sized = {r["storage"] for r in rows if everywhere(r) and number(r.get("maxdisk")) and r["maxdisk"]}
    hidden = {name(r) for r in rows if r.get("status") == "available" and not r.get("maxdisk") and r["storage"] not in sized
              and (r.get("plugintype") == "pbs" or "backup" in str(r.get("content", "")).split(","))}  # the account of the storage may not see how large it is
    read = {r["storage"] for r in rows if whole(r) and everywhere(r)}  # a shared one counts as read when one node gave its size
    online = {r["node"] for r in resources if r.get("type") == "node" and r.get("status") == "online"}  # another node has a row of its own
    bad = {name(r) for r in rows
           if not whole(r) and not (r["storage"] in read if everywhere(r) else r.get("node") not in online)}
    here, shared = {(r["storage"], r.get("node")) for r in rows}, {r["storage"] for r in rows if everywhere(r)}
    for st in cfg if isinstance(cfg, list) else []:
        sid, only = st["storage"], str(st.get("nodes") or "")
        if st.get("disable") or sid in shared:
            continue
        gone = [n for n in online if (not only or n in only.split(",")) and (sid, n) not in here]
        bad |= {sid} if gone and (st.get("shared") or st.get("type") == "pbs") else {f"{sid} on {n}" for n in gone}
    bad -= hidden
    sizeless = {str(r["storage"]) for r in rows if whole(r) and not r["maxdisk"] and r["storage"] not in sized and name(r) not in hidden}
    unread = [f"Could not be read: {some(sorted(bad))}"] if bad else []
    if hidden:
        unread.append(f"Size not known: {some(sorted(hidden))}")
    if not isinstance(cfg, list) or not cfg:
        unread.append("The list of the storages that are set up could not be read")
    return Part(items, reasons(unread) if rows else "No storage is listed",
                f"Without a size: {some(sorted(sizeless))}" if sizeless else None)


# ---- the slow sources ----

def judge_backups(cid: str, data: dict, fresh: dict, now: float) -> Part:
    """Out of the Backups page's answer (`data`) and its judgement (`fresh`). Where each person signs in to Proxmox (`unread` is there) it was read without
    anybody's sign-in, so only what is on the backup servers of site.json: a guest that is fine there is fine, whatever was not read."""
    own, guests = "unread" in data, [g for g in data["guests"] if not g.get("template")]
    skipped = list(dict.fromkeys(x["storage"] for x in (*data["unread"], *data["errors"]))) if own else []
    if not fresh["known"] and not skipped and (guests or not own):
        return Part(unread=clean(fresh.get("why"), 400) or "The backups could not be read")
    items, late = [], fresh["stale"]
    failed = [g for g in data["guests"] if (g.get("last") or {}).get("verified") == "failed"]

    def row(show: str, guests: list[dict], text: str, since: float | None) -> None:
        one = guests[0]["vmid"] if len(guests) == 1 else None
        items.append(item(cid, "backup", "watch", text, "guest", some([g.get("name") or str(g["vmid"]) for g in guests]), page(cid, "backups", show=show), vmid=one, count=len(guests), since=since))
    if late:
        never, times = len([g for g in late if g["last"] is None]), [past(g["last"], now) for g in late]
        text = ("No backup yet" if never else "The newest backup is late") if len(late) == 1 else f"{len(late)} guests have no current backup" + (f", {never} of them none at all" if never else "")
        row("late", late, text, None if None in times else min(times))
    if failed:
        times = [t for g in failed if (t := past(g["last"].get("ctime"), now))]
        row("unverified", failed, "The verification of the newest backup failed" + (f" for {len(failed)} guests" if len(failed) > 1 else ""), min(times, default=None))
    errors = [] if own else [f"{e.get('storage')}: {e.get('error')}" for e in data["errors"]]
    if own and (n := len([g for g in guests if g.get("unknown") or not fresh["known"]])):
        errors.append(f"{n} guest{' has' if n == 1 else 's have'} no current backup on what was read. Not read here: {some(skipped)}")
    if not data["jobs_known"]:
        errors.append(data.get("jobs_why") or "The backup jobs could not be read")
    return Part(items, reasons(errors))


def judge_updates(cid: str, nodes: list[dict], now: float) -> Part:
    """Out of the answer of GET /nodes/updates."""
    waiting, reboot, lists, unread = [], [], {"old": [], "failed": []}, []
    old = behind([n.get("pve") for n in nodes])
    late = []
    for n in nodes:
        name = n["node"]
        if not n["online"]:
            unread.append(f"{name} is offline")
            continue
        up, kernel, state = n["updates"], n["kernel"]["state"], list_state(n["refreshed"].get("at"), n["refreshed"].get("ok"), now)
        gaps = []
        if type(up.get("count")) is not int:
            gaps.append(f"packages: {WHY.get(up.get('error'), 'error')}")
        elif up["count"] > 0:
            waiting.append(name)
        if kernel == "newer_installed":
            reboot.append(name)
        elif kernel != "current":
            gaps.append("kernel not known")
        if state in lists:
            lists[state].append(n)
        elif state != "fresh":
            gaps.append("last refresh not known")
        if not n.get("pve"):
            gaps.append("version not known")
        elif n["pve"] in old:
            late.append(name)
        if gaps:
            unread.append(f"{name}: {', '.join(gaps)}")
    items = []

    def row(kind: str, names: list[str], text: str, since: float | None = None) -> None:
        items.append(item(cid, kind, "watch", text, "node", some(names), page(cid, "nodes", view="updates"), count=len(names), since=since))
    if reboot:
        row("reboot", reboot, "An installed kernel is newer than the running one")
    if waiting or late:
        texts = [f"Packages wait on {some(waiting)}"] * bool(waiting) + [f"Older Proxmox VE than on other nodes, or not comparable: {some(late)}"] * bool(late)
        row("updates", [n["node"] for n in nodes if n["node"] in {*waiting, *late}], "; ".join(texts))
    if lists["old"] or lists["failed"]:
        both = lists["failed"] + lists["old"]
        texts = [f"The last refresh of the package lists failed on {some([n['node'] for n in lists['failed']])}"] * bool(lists["failed"]) + \
                [f"Package lists older than 48 h on {some([n['node'] for n in lists['old']])}"] * bool(lists["old"])
        row("lists_old", [n["node"] for n in both], "; ".join(texts), min(n["refreshed"]["at"] for n in both))
    return Part(items, "No node is listed" if not nodes else reasons(unread))


class Reader:
    """The slow reads. One flight for each cluster, for everybody, and none waits for another cluster's; begun only by a request of somebody with a role there, and at most
    every EVERY_S, whatever came of it. Within a cluster one read after the other, and the next flight only when the last one has ended, however long it took. A failed read
    leaves the rows of the last good one, with the reason."""

    def __init__(self, runtimes: dict, *, clock, wall, spawn):
        self.runtimes, self.clock, self.wall, self.spawn = runtimes, clock, wall, spawn
        self.kept: dict[tuple[str, str], Part] = {}
        self.tried: dict[str, float] = {}
        self.flights: dict[str, asyncio.Task] = {}

    def look(self, cids: list[str]) -> None:
        now = self.clock()
        for cid in cids:
            flying = cid in self.flights and not self.flights[cid].done()
            if not flying and now - self.tried.get(cid, float("-inf")) >= EVERY_S and self.runtimes[cid].state == "ok":
                self.tried[cid] = now
                self.flights[cid] = self.spawn(self._run(cid))

    async def _run(self, cid: str) -> None:
        if self.runtimes[cid].ops is not None:
            await self._read(cid, "backups", self._backups)
        await self._read(cid, "updates", self._updates)

    async def _read(self, cid: str, source: str, read: Callable) -> None:
        def failed(why: str) -> None:
            self.kept[cid, source] = replace(self.kept.get((cid, source)) or Part(), unread=why)
        # The limit does not end the read: what it asked for would go on behind it, next to the following one.
        limit = asyncio.get_running_loop().call_later(READ_LIMIT, failed, "No answer")
        try:
            self.kept[cid, source] = await read(cid)
        except PveUnreachable:
            failed("No answer")
        except PveUnauthorized:
            failed("Proxmox refused the token")
        except PveError:
            failed("Proxmox answered with an error")
        except Exception:  # noqa: BLE001 — whatever it is, it costs this source of this cluster only
            log.exception("attention: the %s of one cluster could not be judged", source)
            failed(BROKEN)
        finally:
            limit.cancel()

    async def _backups(self, cid: str) -> Part:
        r = await self.runtimes[cid].app.state.view.backups()
        return replace(judge_backups(cid, r.value.data, r.value.fresh, self.wall()), at=min(r.fetched_at, r.value.listed or r.fetched_at))

    async def _updates(self, cid: str) -> Part:
        r = await self.runtimes[cid].app.state.ops01.extra["node_updates"]()
        return replace(judge_updates(cid, r["data"]["nodes"], self.wall()), at=r["fetched_at"])

    def part(self, cid: str, source: str) -> Part:
        rt = self.runtimes[cid]
        if source == "backups" and rt.ops is None:
            return Part(unread="The write token, which lists the backups, could not be read") if rt.entry.has_ops else \
                Part(note="No write token is set, and Proxmox lists backups only to that one", state="off")
        p = self.kept.get((cid, source))
        if p is None:
            return Part(unread=NOT_YET)
        old = p.at is None or not -CLOCK_SLACK_S <= self.wall() - p.at <= OLD_S
        return replace(p, state="old", note="No newer answer yet") if old else p


# ---- Overvisor's own jobs ----

def judge_jobs(cid: str, runner: Any, now: float, sees: Callable[[str], bool]) -> Part:
    """`sees`: whether the person has a role on that cluster: the title of a move names the one that the VM went to."""
    items = []
    for j in list(runner.jobs.values()):
        if j.status not in ("failed", "interrupted"):
            continue
        times = [j.created, j.ended, runner.noticed.get(j.id), *(t for c in j.chains for s in c.steps for t in (s.started, s.ended))]
        if now - (j.ended or max(t for t in times if t)) > JOB_S:
            continue
        target = (j.source.get("target") or {}).get("cluster") if j.kind == "move-cluster" else None
        title = j.title if j.kind != "move-cluster" or (target and sees(target)) else f"Move {j.source.get('name')} to another cluster"
        one = j.chains[0] if len(j.chains) == 1 else None
        items.append(item(cid, "job", "watch", f"{'Failed' if j.status == 'failed' else 'Interrupted'}: {clean(title, 300)}", "guest" if one else "node", one.name if one else j.node,
                          page(cid, "jobs", j.id), vmid=one.vmid if one else None, since=past(j.ended, now)))
    lost = runner.store.unread.get(runner.store.jobs_file)
    return Part(items, "The list of jobs, or a part of it, could not be read when Overvisor started" if lost is not None and now - lost <= JOB_S else None, at=now)


# ---- the route ----

def register_root(app: FastAPI, runtimes: dict, *, listing, order, roles, clock, wall, spawn) -> None:
    """`listing(person)`: the clusters the person sees and what gives (row, summary) of one, as /clusters answers; `order`: its sort key."""
    reader = app.state.attention = Reader(runtimes, clock=clock, wall=wall, spawn=spawn)

    def of(row: dict, summary: dict | None, person: Any, limited: bool, now: float) -> tuple[list[dict], dict[str, Part]]:
        cid, name = row["id"], row["name"]
        problem = {"misconfigured": "Misconfigured: its token or CA file cannot be read", "duplicate": f"Duplicate: {row.get('error')}"}.get(row["state"])
        if problem:
            return [item(cid, row["state"], "act", problem, "cluster", name, None)], {s: Part(unread=problem) for s in SOURCES}
        own, parts = [], {}
        slow = {s: reader.part(cid, s) for s in ("backups", "updates")}
        jobs = _guarded("the jobs", lambda: judge_jobs(cid, runtimes[cid].app.state.prov.jobs, now, lambda c: roles.on(person, c) is not None))
        waits = row.get("duplicate_check") == "pending"
        if row["reachable"] is False:
            why = "Unreachable: no endpoint answered" if row.get("error") == "unreachable" else f"Unreachable: Proxmox gave no usable answer ({clean(row.get('error'), 60)})"
            own = [item(cid, "unreachable", "act", why, "cluster", name, None)]
            slow = {s: p if p.state == "off" else replace(p, unread=why) for s, p in slow.items()}
        elif waits and row.get("duplicate_check_blocks", True):  # its pages are refused until then
            return [], {s: Part(unread=clean(row.get("duplicate_check_detail"), 400) or "Not compared with the other clusters yet") for s in SOURCES}
        elif summary is None:
            why = BROKEN if row.get("error") == "failed" else "Slow: no answer yet"
        if summary is None:
            parts = {s: Part(unread=why) for s in ("cluster", "alerts", "storage")}
        else:
            got, at = summary["attention"], summary["fetched_at"]
            parts = {"cluster": got["cluster"], "alerts": got["limited" if limited else "alerts"], "storage": got["storage"]}
            parts = {s: replace(p, at=at if p.at is None and p.state != "off" else p.at) for s, p in parts.items()}
            if summary["stale"]:
                said = "Slow to answer: this is its last answer" if row.get("slow") else "No answer now: this is the last one"
                parts = {s: p if p.state == "off" else replace(p, state="old", note=f"{said}. {p.note}" if p.note else said) for s, p in parts.items()}
            if waits:
                parts["cluster"] = replace(parts["cluster"], unread=reasons([w for w in (parts["cluster"].unread, clean(row.get("duplicate_check_detail"), 300)) if w]))
        return own, {**parts, **slow, "jobs": jobs}

    @app.get("/api/v1/attention")
    async def attention(request: Request):
        person = request.state.person
        seen, one = listing(person)

        async def safe(cid: str) -> tuple[dict, dict | None]:
            try:
                return await one(cid)
            except Exception:  # noqa: BLE001 — one cluster's fault is no other's
                log.exception("attention: the summary of one cluster failed")
                return {**runtimes[cid].entry.public(), "state": runtimes[cid].state, "reachable": None, "error": "failed"}, None
        got = await asyncio.gather(*(safe(cid) for cid in seen))
        got.sort(key=lambda x: order(x[0]))
        reader.look([r["id"] for r, _ in got if r["state"] == "ok" and r["reachable"] and not (r.get("duplicate_check") == "pending" and r.get("duplicate_check_blocks", True))])
        now, limited = wall(), not roles.sees_all(person)
        items, checked = [], []
        for row, summary in got:
            own, parts = of(row, summary, person, limited, now)
            items += own + [i for s in SOURCES for i in parts[s].items]
            checked += [parts[s].checked(row["id"], s) for s in SOURCES]
        place = {r["id"]: n for n, (r, _) in enumerate(got)}
        items.sort(key=lambda i: (i["level"] != "act", place[i["cluster"]], KINDS.index(i["kind"]), i["where"]["name"], i["text"]))
        return {"data": {"items": items[:MAX_ROWS], "more": max(0, len(items) - MAX_ROWS), "checked": checked},
                "fetched_at": now, "stale": any(c["state"] == "old" for c in checked)}
