# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01 §1, §3, §4: the cluster list with a live summary, the cluster view's aggregates and charts, and the balance
state (app/balancestate.py: Proxmox's balancer under its current CRS settings), all read with the cluster's read token
through its own cache.

Routes (per cluster, so `/api/v1/clusters/{cid}/…`; the un-prefixed ones are the default cluster's):

    GET /api/v1/cluster/overview                 header facts, aggregates, nodes, balance, backups, alerts
    GET /api/v1/cluster/backups                  the Backups page (BKP-01: app/backupview.py, registered here)
    GET /api/v1/cluster/rrd?timeframe=hour|day|week   cluster CPU and memory (sum of the nodes' rrd), and each node's

Root:

    GET /api/v1/clusters                         the registry plus a live summary per cluster
    GET /api/v1/attention                        app/attention.py, registered here

Nothing here writes. A part that cannot be read (CRS figure, a node's rrd, a backup storage) is left out with a note;
it never fails the whole view.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Collection

from fastapi import FastAPI, Request

from . import balance as bal
from . import balancestate as bst
from . import balsettings as bs
from .alerts import for_person
from .cache import Result
from .clusters import ClusterEntry
from .content import backup_locations, one_backup, shape_content
from .site import Site
from .pve import PveClient, PveError, PveUnreachable

log = logging.getLogger("overvisor.pve")

NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}\Z")
STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]\Z")
DISK_KEY_RE = re.compile(r"^(?:(?:scsi|virtio|sata|ide)\d{1,2}|efidisk0|tpmstate0|rootfs|mp\d{1,3})\Z")
VOLUME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]):")
BACKUP_FRESH_S = 36 * 3600  # BKP-05: only for guests whose jobs cannot say whether a backup is missing
CLOCK_SLACK_S = 600  # BKP-01: a time further ahead than this is a wrong clock's, not a new backup's
SUMMARY_TIMEOUT = 8.0
OTHERS_WAIT = 2.0  # /clusters waits at most this long in all for the non-default clusters' summaries (re-review R5)
UNREACHABLE_HOLD = 30.0  # /clusters answers "unreachable" without trying again for this long (review L2)
CONCURRENCY = 8
TTL_VIEW = 30
TTL_CONFIG = 60
TTL_BACKUPS = 300
TTL_RRD = {"hour": 30, "day": 300, "week": 300}


@dataclass
class Kit:
    entry: ClusterEntry
    client: PveClient
    cache: Any
    wall: Callable[[], float]
    writes: bool
    writes_reason: str | None
    envelope: Callable[[Result], dict]
    alerts: Any  # OPS-01's Ops01 (alerts_current in .extra)
    is_default: bool
    # UI-02b: backup volumes are listed only to the ops token (VM.Backup, Datastore.AllocateSpace); this cluster's, or
    # None (then backup freshness is unknown, with that reason: the read token would see no backups at all).
    ops: Any = None
    lists: Any = None  # app/backuplists.py's BackupLists, where each person signs in to Proxmox: then no backup is listed with the ops token
    # N1-01 review L5: the balance sampler's period (settings.balance_sample_seconds; 0 = off). The view and the sampler
    # share one manager_status read per period.
    sample_s: float = 0.0
    site: Site = Site()  # GEN-01: site.json (the pinning tag, named backup locations)


# ---- pure helpers (tests/test_clusterview.py) ----

def fixed_reason(config: dict, tags: set[str], shared: set[str], pinned_tag: str | None) -> str | None:
    """Why a guest cannot move to another node, or None. The site's pinning tag (site.json tags.pinned), a raw hostpci/usb device (not a cluster
    mapping), or a disk on storage that is not shared."""
    if pinned_tag and pinned_tag in tags:
        return "pinned"
    for k, v in (config or {}).items():
        sv = str(v)
        if re.fullmatch(r"hostpci\d+", k) and not sv.startswith("mapping="):
            return "raw PCI device"
        if re.fullmatch(r"usb\d+", k) and not (sv.startswith("mapping=") or sv.startswith("spice")):
            return "raw USB device"
    for k, v in (config or {}).items():
        if not DISK_KEY_RE.fullmatch(k):
            continue
        sv = str(v)
        if "media=cdrom" in sv or sv.startswith("none"):
            continue
        m = VOLUME_RE.match(sv)
        if m and m[1] not in shared:
            return f"local disk on {m[1]}"
    return None


def tags_of(r: dict) -> set[str]:
    return {t.strip().lower() for t in re.split(r"[;,\s]+", str(r.get("tags") or "")) if t.strip()}


def storage_totals(resources: list[dict]) -> dict:
    """Shared storages counted once, node-local per node, PBS separately. Only available storages with a size."""
    shared: dict[str, dict] = {}
    local: dict[str, dict] = {}
    pbs: dict[str, dict] = {}
    for r in resources:
        if r.get("type") != "storage" or r.get("status") != "available" or not r.get("maxdisk"):
            continue
        row = {"storage": r.get("storage"), "node": r.get("node"), "used": r.get("disk") or 0, "total": r.get("maxdisk"),
               "type": r.get("plugintype")}
        if r.get("plugintype") == "pbs":
            pbs.setdefault(str(r.get("storage")), row)
        elif r.get("shared"):
            shared.setdefault(str(r.get("storage")), row)
        else:
            local.setdefault(f"{r.get('node')}/{r.get('storage')}", row)

    def tot(d):
        return {"used": sum(x["used"] for x in d.values()), "total": sum(x["total"] for x in d.values()),
                "items": sorted(d.values(), key=lambda x: (str(x["node"]), str(x["storage"])))}
    return {"shared": {**tot(shared), "items": sorted(shared.values(), key=lambda x: str(x["storage"]))},
            "local": tot(local), "pbs": {**tot(pbs), "items": sorted(pbs.values(), key=lambda x: str(x["storage"]))}}


def ha_started(ha_status: list[dict]) -> set[int]:
    """vmids of HA resources requested started: `vm:<id>` and `ct:<id>` (review M3)."""
    out = set()
    for x in ha_status or []:
        if not (isinstance(x, dict) and x.get("type") == "service") or x.get("request_state", x.get("state")) != "started":
            continue
        kind, _, num = str(x.get("sid", "")).partition(":")
        if kind in bal.HA_KINDS and num.isdigit():
            out.add(int(num))
    return out


def lrm_of(ha_status: list[dict]) -> dict[str, dict]:
    out = {}
    for x in ha_status or []:
        if isinstance(x, dict) and x.get("type") == "lrm" and isinstance(x.get("node"), str):
            st = str(x.get("status") or "")
            m = re.search(r"\((\w[\w-]*)", st)
            state = m[1] if m else (st.split()[0] if st else "unknown")
            out[x["node"]] = {"state": state, "maintenance": "maintenance" in st}
    return out


def avg_cpu(rrd: list[dict] | None) -> float | None:
    vals = [p.get("cpu") for p in rrd or [] if isinstance(p, dict) and isinstance(p.get("cpu"), (int, float))]
    return sum(vals) / len(vals) if vals else None


def version_of(status: dict | None) -> str | None:
    v = (status or {}).get("pveversion")
    m = re.match(r"pve-manager/([0-9][0-9.]*)", str(v or ""))
    return m[1] if m else None


# TIER-01: datacenter.cfg's crs keys and the HA manager's defaults when a key is absent (pve-ha-manager 5.2.8
# Manager.pm update_crs_scheduler_mode; pve-cluster DataCenterConfig.pm): threshold and margin in percent, the hold in
# HA rounds. Without an `ha` key the HA manager uses `basic`.
def crs_of(options: dict | None, manager: dict | None) -> dict:
    """Proxmox CRS: the mode (`ha`), the auto-rebalance settings with the HA manager's defaults for absent keys
    (`set` lists the keys datacenter.cfg sets), and the HA manager's imbalance figure.

    BAL-01 re-review N2: one parser. The `crs` value (object or property string) is read by balsettings.parse_crs and
    typed by crs_values, the same as the Balancing settings panel and the write: a quoted comma does not split a value,
    and a bare part is not taken as `ha` (apidoc's `crs` format has no default key)."""
    crs = (options or {}).get("crs") if isinstance(options, dict) else None
    imb = None
    ms = (manager or {}).get("manager_status") if isinstance(manager, dict) else None
    if isinstance(ms, dict) and isinstance(ms.get("imbalance"), (int, float)) and not isinstance(ms["imbalance"], bool):
        imb = float(ms["imbalance"])
    if isinstance(crs, (dict, str)):
        raw = bs.parse_crs(crs)
    elif crs is None and isinstance(options, dict):
        raw = {}  # review L3: options were read and datacenter.cfg sets no `crs`: the HA manager's defaults (basic)
    else:
        # options that could not be read, or a `crs` of an unknown form: mode None ("unknown")
        return {"mode": None, "options": None, "imbalance": imb, "auto_rebalance": None, "rebalance_on_start": None,
                "set": []}
    eff = {k: v["effective"] for k, v in bs.crs_values(raw).items()}
    num = lambda k: float(eff[k])  # noqa: E731
    return {"mode": str(eff["ha"]), "options": crs if isinstance(crs, str) else bs.serialize_crs(raw),
            "imbalance": imb,
            "auto_rebalance": {"enabled": bool(eff["ha-auto-rebalance"]),
                               "threshold_pct": num("ha-auto-rebalance-threshold"),
                               "margin_pct": num("ha-auto-rebalance-margin"),
                               "hold_rounds": num("ha-auto-rebalance-hold-duration"),
                               "method": str(eff["ha-auto-rebalance-method"])},
            "rebalance_on_start": bool(eff["ha-rebalance-on-start"]),
            "set": sorted(raw)}


def combine_rrd(per_node: dict[str, list[dict]]) -> dict:
    """Sum of the nodes' series per time: CPU in cores used / cores, memory used / total; and each node's own."""
    buckets: dict[int, dict] = {}
    nodes_out: dict[str, list] = {}
    for node, rows in per_node.items():
        series = []
        for p in rows or []:
            if not isinstance(p, dict) or not isinstance(p.get("time"), (int, float)):
                continue
            t = int(p["time"])
            cpu, cores = p.get("cpu"), p.get("maxcpu")
            used = p.get("memused", p.get("mem"))
            total = p.get("memtotal", p.get("maxmem"))
            series.append({"time": t, "cpu": cpu, "mem": (used / total) if used is not None and total else None,
                           "memused": used, "memtotal": total, "load": p.get("loadavg")})
            b = buckets.setdefault(t, {"time": t, "cpu_used": 0.0, "cores": 0, "memused": 0.0, "memtotal": 0.0, "n": 0})
            if isinstance(cpu, (int, float)) and isinstance(cores, (int, float)):
                b["cpu_used"] += cpu * cores
                b["cores"] += cores
            if isinstance(used, (int, float)) and isinstance(total, (int, float)):
                b["memused"] += used
                b["memtotal"] += total
            b["n"] += 1
        nodes_out[node] = series
    cluster = []
    for t in sorted(buckets):
        b = buckets[t]
        cluster.append({"time": t, "cpu": (b["cpu_used"] / b["cores"]) if b["cores"] else None,
                        "cpu_used": b["cpu_used"], "cores": b["cores"],
                        "mem": (b["memused"] / b["memtotal"]) if b["memtotal"] else None,
                        "memused": b["memused"], "memtotal": b["memtotal"], "nodes": b["n"]})
    return {"cluster": cluster, "nodes": nodes_out}


NO_OPS_BACKUPS = ("Backups are listed with the ops token, which this cluster does not have: Proxmox shows backup "
                  "volumes only to a token with VM.Backup and Datastore.AllocateSpace")


@dataclass
class BackupRead:
    """What the backup listing gave: one row per backup (content.one_backup, plus the node it can be read on and its
    location's name), whether any storage answered, why not, and each storage that did not."""
    rows: list[dict]
    readable: bool
    why: str | None
    errors: list[dict]
    at: float | None = None  # when the oldest of these listings was read
    unread: list[dict] | None = None  # what only a person's own sign-in can read, or did not show whole (app/backuplists.py); None: no such cluster


def location_name(loc: dict, node: str | None) -> str:
    """A backup location in words: site.json's name, the PBS datastore, or the storage (a local one with its node)."""
    if loc["id"][0] == "site":
        return str(loc["id"][1])
    if loc.get("type") == "pbs":
        return f"{loc.get('datastore')}{'/' + str(loc['namespace']) if loc.get('namespace') else ''} on {loc.get('server')}"
    return f"{loc['storages'][0]} on {node}" if node else str(loc["storages"][0])


@dataclass
class JobRun:
    """BKP-05: what the last ended run of one enabled backup job, and the runs due after it, say about the guests the job selects."""
    job: str  # its id
    known: bool  # False: no ended run of it is known, so nothing can be said by this job
    started: int = 0
    failed: bool = False
    due: dict[int, int] = field(default_factory=dict)  # vmid -> the first run that was due after its newest backup and did not start
    unsure: set[int] = field(default_factory=set)  # guests for which a run may have been missed: only the fallback can clear them
    seen_since: float = 0  # the job's schedule is known from here on: a run due before it may never have been planned
    until: int | None = None  # when the run began that goes on now; the runs due before it are meant
    whole: bool = True  # False: a part of its run, or a later run, may be on a node that could not be asked or whose history was cut


NOT_SAID = {"due": None, "late_job": None, "late_why": None}


def stamp(t: float) -> str:
    """A time in the texts of the Backups page."""
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))


def newest_backups(backups: list[dict], now: float) -> tuple[dict[int, float], dict[int, float]]:
    """Per guest the time of its newest backup, and the same without backups dated in the future, which prove nothing."""
    last: dict[int, float] = {}
    dated: dict[int, float] = {}
    for b in backups:
        v, t = b.get("vmid"), b.get("ctime")
        try:
            v = int(v)
        except (TypeError, ValueError):
            continue
        if isinstance(t, (int, float)):
            last[v] = max(last.get(v, 0), t)
            if t <= now + CLOCK_SLACK_S:
                dated[v] = max(dated.get(v, 0), t)
    return last, dated


def lateness(vmid: int, newest: float, runs: list[JobRun], now: float, whole: bool = True,
             answered: bool = True) -> dict | None:
    """Why a guest is late (`due`, `late_job`, `late_why`), or None when it is not. `newest`: the time of its newest backup (0:
    none that counts). `runs`: the enabled jobs that select it. `whole`: every backup storage was read. `answered`: the backup tasks
    of the guest's own node were read. If not, its part of a run that failed elsewhere may still go on.

    A run that ended, or was due and did not start, must have left a backup; one job that says so is enough. Without a job, or
    when a job cannot say all, the guest is late by the fallback too, BACKUP_FRESH_S, and the three are None."""
    missed: list[tuple[int, str, str]] = []
    for r in runs:  # one that is not known has no start and no due times
        if newest < r.started - CLOCK_SLACK_S:
            due = r.started
            if whole and (r.whole or (r.failed and answered)):
                said = f"The run that started {stamp(due)} {'failed' if r.failed else 'ended'} without a backup of this guest"
            else:
                said = f"No backup of this guest was found since {stamp(due)}, when a run started; " + (
                    "not every part of that run is known" if whole else "not every backup storage could be read")
        elif vmid in r.due:
            due = r.due[vmid]
            if due >= r.seen_since and r.whole:
                said = f"It was due at {stamp(due)} and did not run"
            elif r.until is None:
                said = f"No run of this job was found since {stamp(due)}"
            else:
                said = f"No run of this job was found between {stamp(due)} and {stamp(r.until)}"
            if not whole:
                said += "; no backup of this guest was found since then, but not every backup storage could be read"
        else:
            continue
        missed.append((due, r.job, said))
    if missed:
        return dict(zip(("due", "late_job", "late_why"), min(missed, key=lambda m: m[0])))
    if now - newest > BACKUP_FRESH_S and (not runs or any(not r.known or vmid in r.unsure for r in runs)):
        return dict(NOT_SAID)
    return None


def backup_freshness(guests: list[dict], backups: list[dict], now: float, readable: bool, why: str | None = None,
                     runs: dict[int, list[JobRun]] | None = None, whole: bool = True,
                     silent: Collection[str] = (), not_known: str | None = None) -> dict:
    """Which guests are late or have no backup at all (`lateness`). `runs`: per guest, the enabled jobs that select it. `whole`:
    every backup storage was read. `silent`: the nodes whose backup tasks could not be read. A backup dated in the future makes no guest fresh; `last` is the newest one all the same. A guest
    without any backup is in `stale` with `last`, `due`, `late_job` and `late_why` None: "never", whatever its jobs did. `hours` is the fallback's figure.
    `not_known`: what to say instead of "late", where each person signs in to Proxmox and not everything was read: such guests are in `unknown`."""
    if not readable:
        return {"known": False, "stale": [], "count": None, "hours": BACKUP_FRESH_S // 3600,
                "why": why or "No backup storage could be read"}
    last, dated = newest_backups(backups, now)
    stale, unknown = [], {}
    for g in guests:
        v = g["vmid"]
        if g.get("template"):
            continue
        late = lateness(v, dated.get(v, 0), (runs or {}).get(v, []), now, whole, g.get("node") not in silent) if v in last else NOT_SAID
        if late is not None and not_known:
            unknown[v] = not_known
        elif late is not None:
            stale.append({"vmid": v, "name": g.get("name"), "node": g.get("node"), "last": last.get(v), **late})
    stale.sort(key=lambda x: (x["last"] or 0, x["vmid"]))
    return {"known": True, "stale": stale, "count": len(stale), "hours": BACKUP_FRESH_S // 3600, **({"unknown": unknown} if not_known else {})}


def backup_tile(fresh: dict) -> dict:
    """The overview's `backups`: the Backups page's own judgement, without the reasons."""
    return {**fresh, "stale": [{k: s[k] for k in ("vmid", "name", "node", "last")} for s in fresh["stale"]], **({"unknown": len(fresh["unknown"])} if "unread" in fresh else {})}


def build_inputs(resources: list[dict], ha_resources: set[int], configs: dict[int, dict], shared: set[str],
                 node_cpu: dict[str, float | None], pinned_tag: str | None = None, *,
                 maintenance: set[str] = frozenset()) -> tuple[list[bal.NodeLoad], list[bal.Guest]]:
    nodes = []
    for r in resources:
        if r.get("type") == "node" and isinstance(r.get("node"), str):
            c = node_cpu.get(r["node"])
            nodes.append(bal.NodeLoad(name=r["node"], online=r.get("status") == "online",
                                      mem_used=float(r.get("mem") or 0), mem_total=float(r.get("maxmem") or 0),
                                      cpu=float(r.get("cpu") or 0) if c is None else c, cores=int(r.get("maxcpu") or 1),
                                      maintenance=r["node"] in maintenance))
    nodes.sort(key=lambda n: n.name)
    guests = []
    for r in resources:
        if r.get("type") not in ("qemu", "lxc") or r.get("template") or r.get("status") != "running":
            continue
        vmid = r.get("vmid")
        if not isinstance(vmid, int):
            continue
        tags = tags_of(r)
        tier, tagged = bal.tier_of(tags)
        guests.append(bal.Guest(
            vmid=vmid, name=str(r.get("name") or vmid), node=str(r.get("node")), mem_used=float(r.get("mem") or 0),
            maxmem=float(r.get("maxmem") or 0), cpu=float(r.get("cpu") or 0), cores=int(r.get("maxcpu") or 1),
            ha=vmid in ha_resources, tags=frozenset(tags), kind=r["type"], tier=tier, tier_tagged=tagged,
            fixed=fixed_reason(configs.get(vmid) or {}, tags, shared, pinned_tag)))
    return nodes, guests


def balance_nodes(resources: list[dict], node_cpu: dict[str, float | None]) -> list[dict]:
    """The Balance panel's node table (N1-01 §D: balance data): online nodes, memory used / total, the 1-hour CPU
    average (the live figure when the hour cannot be read), running guests."""
    out = []
    for r in sorted((r for r in resources if r.get("type") == "node" and r.get("status") == "online"
                     and isinstance(r.get("node"), str) and r.get("maxmem")), key=lambda r: r["node"]):
        n = r["node"]
        c = node_cpu.get(n)
        out.append({"node": n, "mem": round(float(r.get("mem") or 0) / float(r["maxmem"]), 4),
                    "mem_used": r.get("mem"), "mem_total": r.get("maxmem"),
                    "cpu": round(float(r.get("cpu") or 0) if c is None else c, 4), "cores": r.get("maxcpu"),
                    "guests": len([g for g in resources if g.get("type") in ("qemu", "lxc") and g.get("node") == n
                                   and g.get("status") == "running" and not g.get("template")])})
    return out


N1_ALERT = "ClusterNPlusOneNotMet"
N1_CHECK_FAILED = "ClusterNPlusOneCheckFailed"
N1_SUMMARY_RE = re.compile(r"\(tier (\d+), ([0-9]+(?:\.[0-9]+)?) GiB\)")


def n1_alerts(alerts: list[dict] | None, cluster_vmids: set[int]) -> dict:
    """N1-01 B: the monitoring's failover alerts, one line each. ClusterNPlusOneNotMet is one alert per guest
    (labels failed_node, guest, vmid, tier, reason); the line is built from those labels, ordered by failed node:
    "If node2 fails: shop1 (tier 1, 72 GiB) has nowhere to restart (no room)". The GiB is read from the summary
    (Alertmanager does not carry the value) unless the alert has a `size_gib` annotation (review Q5), which wins. `vmid` links the guest when this cluster has it. An alert without those
    labels: its summary is shown as it is. ClusterNPlusOneCheckFailed: the check is broken or
    stale."""
    lines = []
    for a in alerts or []:
        if not isinstance(a, dict) or a.get("vuln") or a.get("name") not in (N1_ALERT, N1_CHECK_FAILED):
            continue
        lab = a.get("labels") or {}
        base = {"name": a.get("name"), "severity": a.get("severity"), "since": a.get("since")}
        if a.get("name") == N1_CHECK_FAILED:
            lines.append({**base, "kind": "check_failed", "node": None, "vmid": None, "link": None,
                          "text": "The failover check is broken or stale" + (f": {a['summary']}" if a.get("summary") else "")})
            continue
        if a.get("elsewhere") and not lab.get("failed_node") and not lab.get("guest"):  # `for_person` took the names out
            lines.append({**base, "kind": "older", "node": None, "vmid": None, "link": None, "text": "N+1 is not met"})
            continue
        if not lab.get("failed_node") or not lab.get("guest"):
            lines.append({**base, "kind": "older", "node": None, "vmid": None, "link": None,
                          "text": f"{N1_ALERT} (a rule without per-guest labels)"
                                  + (f": {a['summary']}" if a.get("summary") else "")})
            continue
        m = N1_SUMMARY_RE.search(a.get("summary") or "")
        size = str(a.get("size_gib") or "").strip()
        gib = size if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", size) else (m[2] if m else None)
        vmid = int(lab["vmid"]) if str(lab.get("vmid") or "").isdigit() else None
        tier = lab.get("tier") if str(lab.get("tier") or "").isdigit() else (m[1] if m else None)
        inner = ", ".join(x for x in (f"tier {tier}" if tier is not None else None, f"{gib} GiB" if gib else None) if x)
        lines.append({**base, "kind": "guest", "node": lab["failed_node"], "guest": lab["guest"], "vmid": vmid,
                      "tier": int(tier) if tier is not None else None, "reason": lab.get("reason"),
                      "link": vmid if vmid in cluster_vmids else None,
                      "text": f"If {lab['failed_node']} fails: {lab['guest']}" + (f" ({inner})" if inner else "")
                              + " has nowhere to restart" + (f" ({lab['reason']})" if lab.get("reason") else "")})
    order = {"check_failed": 0, "guest": 1, "older": 2}
    lines.sort(key=lambda x: (order[x["kind"]], x.get("node") or "", x.get("tier") if x.get("tier") is not None else 9,
                              x.get("guest") or ""))
    return {"count": len(lines), "lines": lines}


def summarize(resources: list[dict], status: list[dict], ha_status: list[dict]) -> dict:
    nodes = [r for r in resources if r.get("type") == "node"]
    online = [r for r in nodes if r.get("status") == "online"]
    guests = [r for r in resources if r.get("type") in ("qemu", "lxc")]
    real = [g for g in guests if not g.get("template")]
    cores = sum(int(n.get("maxcpu") or 0) for n in online)
    used = sum(float(n.get("cpu") or 0) * int(n.get("maxcpu") or 0) for n in online)
    services = [x for x in ha_status or [] if isinstance(x, dict) and x.get("type") == "service"]
    crow = next((x for x in status or [] if isinstance(x, dict) and x.get("type") == "cluster"), None)
    return {
        "name": crow.get("name") if crow else None,
        "pve_cluster_id": crow.get("cluster-id") if crow else None,
        # A standalone node has no cluster row: it is its own quorum.
        "quorate": bool(crow.get("quorate")) if crow else bool(online),
        "nodes": {"online": len(online), "total": len(nodes)},
        "cpu": {"cores": cores, "used": used, "fraction": (used / cores) if cores else None},
        "memory": {"used": sum(float(n.get("mem") or 0) for n in online),
                   "total": sum(float(n.get("maxmem") or 0) for n in online)},
        "guests": {"running": len([g for g in real if g.get("status") == "running"]),
                   "stopped": len([g for g in real if g.get("status") != "running"]),
                   "templates": len([g for g in guests if g.get("template")]), "total": len(real),
                   "ha": len(services),
                   "ha_errors": [{"sid": x.get("sid"), "state": x.get("state"), "node": x.get("node")}
                                 for x in services if x.get("state") in ("error", "fence", "recovery")]},
        "storage": storage_totals(resources),
    }


HELD_RE = re.compile(r"^tierguard: held (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ), node ([A-Za-z0-9-]+) fenced, tier (\d)")


def held_from(ha_resources: list[dict], resources: list[dict], nodes: list[bal.NodeLoad], guests: list[bal.Guest],
              rules: bal.Rules, rebalance_on_start: bool = False) -> list[dict]:
    """TIER-01: "Held after failure". tierguard (tierguard/, on the PVE nodes) holds a guest with
    `ha-manager set <sid> --state stopped --comment "tierguard: held <UTC>, node <n> fenced, tier <t>"`. The comment is
    the record Overvisor reads: it is cluster-wide and survives a CRM master change, which tierguard's own state
    file (on whichever node acted) does not. A guest counts as held while its requested state is still `stopped` and
    the comment is tierguard's. Each comes with whether it fits now, in the N+1 model's free memory, where a start puts
    it: on the node that has its config, or, with CRS `ha-rebalance-on-start`, on a node the CRS picks among the
    allowed ones (strict node affinity, keep-apart rules, not in maintenance; the one with the most free memory is
    shown). "fits" is False when the start would overcommit that node."""
    by_id = {r.get("vmid"): r for r in resources if r.get("type") in ("qemu", "lxc")}
    free = bal.free_memory(nodes, guests)
    available = {n.name for n in nodes if n.online and not n.maintenance}
    where = {g.vmid: g.node for g in guests}
    out = []
    for h in ha_resources or []:
        if not isinstance(h, dict) or h.get("state") != "stopped":
            continue
        m = HELD_RE.match(str(h.get("comment") or ""))
        kind, _, num = str(h.get("sid", "")).partition(":")
        if not m or kind not in bal.HA_KINDS or not num.isdigit():
            continue
        vmid = int(num)
        r = by_id.get(vmid) or {}
        need = float(r.get("maxmem") or 0)
        g = bal.Guest(vmid=vmid, name=str(r.get("name") or vmid), node=str(r.get("node")), maxmem=need)
        group, rule = bal._affinity(g, available, rules)
        cands = sorted((n for n in available if (group is None or n in group) and bal._apart_ok(g, n, where, rules)),
                       key=lambda n: (-free.get(n, 0.0), n))
        best = cands[0] if cands else None
        here = r.get("node")
        if r.get("status") == "running":
            fit = {"fits": True, "node": here, "why": "already running"}
        elif rebalance_on_start and best is not None:
            ok = free.get(best, 0.0) >= need
            fit = {"fits": ok, "node": best, "free": free.get(best, 0.0), "need": need,
                   "why": f"CRS rebalance-on-start picks the node; most free allowed: {best} "
                          f"({bal.fmt_gib(max(0.0, free.get(best, 0.0)))} free), needs {bal.fmt_gib(need)}"
                          + ("" if ok else ": starting it would overcommit")}
        elif here in available and (group is None or here in group):
            ok = free.get(here, 0.0) >= need
            fit = {"fits": ok, "node": here, "free": free.get(here, 0.0), "need": need,
                   "why": f"starts on {here}: {bal.fmt_gib(max(0.0, free.get(here, 0.0)))} free, needs {bal.fmt_gib(need)}"
                          + ("" if ok else ": starting it would overcommit"
                             + (f" (it fits on {best}: migrate it first)" if best and free.get(best, 0.0) >= need else ""))}
        else:
            fit = {"fits": False, "node": best, "need": need,
                   "why": f"{here} is not available to it (offline, maintenance or its rule)"
                          + (f"; migrate it to {best} first" if best else f"; no allowed node{f' (rule {rule})' if rule else ''}")}
        tier, tagged = bal.tier_of(tags_of(r))
        out.append({"sid": h["sid"], "vmid": vmid, "name": r.get("name"), "node": r.get("node"),
                    "status": r.get("status"), "held_at": m[1], "fenced": m[2], "tier": int(m[3]),
                    "tier_now": tier, "tagged": tagged, "mem": need, "fit": fit, "comment": h.get("comment"),
                    "digest": h.get("digest")})
    return sorted(out, key=lambda x: (x["tier"], x["held_at"], x["vmid"]))


# ---- routes ----

def register(app: FastAPI, k: Kit):
    from . import backuplists  # it uses what is here
    sem = asyncio.Semaphore(CONCURRENCY)
    history = bst.History()  # N1-01 §D: the HA manager's imbalance, sampled every HA round (in memory only)
    manager_ttl = 0.9 * k.sample_s if k.sample_s > 0 else 5.0

    async def manager_read() -> tuple[dict | None, float, bool]:
        """Review L5: one manager_status read per HA round, shared by the sampler and the view (cache key
        view:manager). Returns (value, the wall time it was fetched at, fresh): the sample is placed at the time of the
        read itself, so the view and the sampler never add the same round twice; a stale or failed read is no sample
        of this round (a gap)."""
        try:
            r = await k.cache.get("view:manager", manager_ttl,
                                  lambda: k.client.get("/cluster/ha/status/manager_status"))
        except PveError:
            return None, k.wall(), False
        return r.value, r.fetched_at, not r.stale

    async def cached(key: str, ttl: float, fetch):
        return (await k.cache.get(key, ttl, fetch)).value

    async def soft(key: str, ttl: float, fetch, default=None):
        """A part of the view that may fail on its own (None/default and a note, never the whole view)."""
        try:
            return await cached(key, ttl, fetch), None
        except PveError as e:
            return default, type(e).__name__

    async def one(path: str, params: dict | None = None):
        async with sem:
            return await k.client.get(path, params)

    async def node_parts(node: str) -> tuple[dict | None, list | None]:
        st, _ = await soft(f"view:nodestatus:{node}", TTL_VIEW, lambda: one(f"/nodes/{node}/status"))
        rrd, _ = await soft(f"view:noderrd:{node}:hour", TTL_RRD["hour"],
                            lambda: one(f"/nodes/{node}/rrddata", {"timeframe": "hour", "cf": "AVERAGE"}))
        return st, rrd

    async def configs_of(guests: list[dict]) -> dict[int, dict]:
        async def cfg(g):
            node, vmid, kind = g["node"], g["vmid"], g["type"]
            if not NODE_RE.fullmatch(str(node)):
                return vmid, {}
            c, _ = await soft(f"view:config:{vmid}", TTL_CONFIG, lambda: one(f"/nodes/{node}/{kind}/{vmid}/config"), {})
            return vmid, c or {}
        return dict(await asyncio.gather(*(cfg(g) for g in guests)))

    async def backups(resources, storage_cfg, who=None) -> BackupRead:
        """Every guest's backups, read as UI-02b's backup listing reads them: with this cluster's ops token (read only,
        not audited), once per backup location (the storages of one PBS datastore and namespace are one location, so
        each snapshot is counted once), on one online node for shared and PBS storages, on every node for local ones.
        BKP-01: the one read behind the Cluster tile and the Backups page. What could not be read is in `errors`.
        Where each person signs in to Proxmox app/backuplists.py reads them, for `who` (None: nobody, or somebody without a sign-in)."""
        if k.ops is None:
            return BackupRead([], False, NO_OPS_BACKUPS, [])
        names = [(str(r.get("node", "")), r.get("status") == "online") for r in resources if r.get("type") == "node"]
        online = [n for n, up in names if up and NODE_RE.fullmatch(n)]
        sts = [st for st in storage_cfg or [] if isinstance(st, dict) and isinstance(st.get("storage"), str)
               and STORAGE_RE.fullmatch(st["storage"]) and not st.get("disable")
               and "backup" in str(st.get("content", "")).split(",")]
        by = {st["storage"]: st for st in sts}
        rows, read_any, errors, seen, times, unread = [], False, [], set(), [], {}

        def allowed(st: dict, n: str) -> bool:
            return not st.get("nodes") or n in str(st["nodes"]).split(",")

        def on(st: dict) -> list[str]:
            return [n for n in online if allowed(st, n)]

        async def listed(n: str, sid: str) -> tuple[list[dict] | None, float | None, str | None]:
            """(the volumes, when they were read, the error). No volumes and no error: only a person's sign-in can read them, and there is none."""
            if k.lists is None:
                key = f"view:backups:{n}:{sid}"
                got, err = await soft(key, TTL_BACKUPS, lambda: k.ops.backup_content(n, sid), [])
                entry = k.cache.peek(key)
                return got, entry.fetched_at if err is None and entry is not None else None, err and f"Could not be read through {n} ({err})"
            try:
                r, state = await k.lists.read(who, n, by[sid])
            except PveError as e:
                return None, None, f"Could not be read ({backuplists.of(e)})"
            if state:
                unread[sid] = backuplists.entry(sid, state)
            return (r.value, r.fetched_at, None) if r is not None else (None, None, None)

        for loc in backup_locations(sts, k.site.backup_locations):
            if k.lists is not None:  # the one that a backup server set up here is known by comes first
                loc["storages"].sort(key=lambda sid: k.lists.server(by[sid]) is None)
            first = by[loc["storages"][0]]
            local = not (first.get("shared") or first.get("type") == "pbs")
            # a node and a storage of this location to read it through (a local storage: each node, its own volumes)
            reads = [(n, first["storage"]) for n in on(first)] if local else next(
                ([(on(by[sid])[0], sid)] for sid in loc["storages"] if on(by[sid])), [])
            if local:
                errors += [{"storage": first["storage"], "error": f"{n} is offline: the backups on it are not shown"}
                           for n, up in names if not up and allowed(first, n)]
            elif not reads:
                errors.append({"storage": first["storage"], "error": "No node that has it is online"})
            for n, sid in reads:
                got, at, error = await listed(n, sid)
                if error:
                    errors.append({"storage": sid, "error": error})
                elif got is not None:
                    read_any = True
                    if at is not None:
                        times.append(at)
                for b in shape_content(got):
                    volid = str(b.get("volid", ""))
                    if not volid.startswith(f"{sid}:"):
                        continue
                    if loc.get("type") == "pbs" and (b.get("size") or 0) <= 1:
                        continue  # PBS gave no size (Proxmox then says 1): not finished, or broken. Not a backup.
                    if local:
                        # a directory all nodes mount but the config does not call shared: the same file, seen once
                        same = (volid, b.get("ctime"), b.get("size"))
                        if same in seen:
                            continue
                        seen.add(same)
                    r = one_backup(b, loc)
                    rows.append({**r, "node": n if local else next(iter(on(by[r["storage"]])), n),
                                 "location": location_name(loc, n if local else None)})
        if k.lists is not None:
            why = "No backup storage was read: sign in to Proxmox" if unread and not errors and not read_any else None
            return BackupRead(rows, read_any, why, errors, min(times, default=None), list(unread.values()))
        return BackupRead(rows, read_any, None, errors, min(times, default=None))

    async def build() -> dict:
        reads: list[Result] = []  # what the state of the cluster is judged from: the view is as old as the oldest of them

        async def main_read(key: str, ttl: float, path: str) -> tuple[Any, str | None]:
            try:
                r = await k.cache.get(key, ttl, lambda: k.client.get(path))
            except PveError as e:
                return [], type(e).__name__
            reads.append(r)
            return r.value, None
        reads.append(await k.cache.get("view:resources", 5, lambda: k.client.get("/cluster/resources")))
        resources = reads[0].value or []
        status, no_status = await main_read("view:status", 5, "/cluster/status")
        ha_status, no_ha = await main_read("view:ha_status", 5, "/cluster/ha/status/current")
        ha_rules, _ = await soft("view:ha_rules", 5, lambda: k.client.get("/cluster/ha/rules"), [])
        storage_cfg, no_storage = await main_read("view:storage_cfg", 15, "/storage")
        out = summarize(resources, status or [], ha_status or [])
        online = [r["node"] for r in resources if r.get("type") == "node" and r.get("status") == "online"
                  and NODE_RE.fullmatch(str(r.get("node", "")))]
        parts = dict(zip(online, await asyncio.gather(*(node_parts(n) for n in online))))
        running = [r for r in resources if r.get("type") in ("qemu", "lxc") and r.get("status") == "running"
                   and not r.get("template") and isinstance(r.get("vmid"), int)]
        configs = await configs_of([r for r in running if r["type"] == "qemu"])
        lrm = lrm_of(ha_status or [])
        # a failed read is None (CRS "unknown"), not {} (no crs key: basic, review L3)
        options, _ = await soft("view:options", 60, lambda: k.client.get("/cluster/options"), None)
        manager, manager_t, manager_fresh = await manager_read()
        ha_res, _ = await soft("view:ha_resources", 5, lambda: k.client.get("/cluster/ha/resources"))
        tasks, _ = await soft("view:tasks", 15, lambda: k.client.get("/cluster/tasks"))
        crs = crs_of(options, manager)
        imb = bst.imbalance_pct(ha_status or [], manager)
        now = k.wall()
        history.add(manager_t, imb if manager_fresh else None)
        threshold = (crs.get("auto_rebalance") or {}).get("threshold_pct")
        out["balance"] = bst.state(
            crs=crs, imbalance=imb, run=history.run(threshold if threshold is not None else 30.0), now=now,
            quorate=out.get("quorate"), ha_status=ha_status or [], manager=manager,
            ha_resources=ha_res if isinstance(ha_res, list) else None, rules=ha_rules or [], resources=resources,
            tasks=tasks if isinstance(tasks, list) else None,
            hostpci={v for v, c in configs.items() if any(re.fullmatch(r"hostpci\d+", str(x)) for x in c or {})},
            nodes=balance_nodes(resources, {n: avg_cpu(p[1]) for n, p in parts.items()}))
        versions = {n: version_of(p[0]) for n, p in parts.items()}
        distinct = sorted({v for v in versions.values() if v})
        out["versions"] = {"by_node": versions, "distinct": distinct, "mixed": len(distinct) > 1}
        out["crs"] = crs
        master = next((x for x in ha_status or [] if isinstance(x, dict) and x.get("type") == "master"), None)
        out["ha_master"] = master.get("node") if master else None
        guests_all = [r for r in resources if r.get("type") in ("qemu", "lxc")]
        nodes_rows = []
        for r in sorted((r for r in resources if r.get("type") == "node"), key=lambda r: str(r.get("node"))):
            n = r.get("node")
            mine = [g for g in guests_all if g.get("node") == n and not g.get("template")]
            nodes_rows.append({
                "node": n, "status": r.get("status"), "cpu": r.get("cpu"), "cpu_hour": avg_cpu((parts.get(n) or (None, None))[1]),
                "maxcpu": r.get("maxcpu"), "mem": r.get("mem"), "maxmem": r.get("maxmem"), "uptime": r.get("uptime"),
                "guests_running": len([g for g in mine if g.get("status") == "running"]), "guests_total": len(mine),
                "ha": lrm.get(n), "version": versions.get(n),
                "loadavg": ((parts.get(n) or ({}, None))[0] or {}).get("loadavg"),
            })
        out["nodes_table"] = nodes_rows
        try:
            al = await k.alerts.extra["alerts_current"]()
        except Exception as e:  # alerts are optional: never fail the view
            al = {"data": None, "error": type(e).__name__}
        # N1-01 B: every firing ClusterNPlusOneNotMet (one per guest) and ClusterNPlusOneCheckFailed, one line each,
        # from every alert matched to this cluster, not only the first 20 listed (re-review R8)
        vmids = {r["vmid"] for r in resources if r.get("type") in ("qemu", "lxc") and isinstance(r.get("vmid"), int)}
        # The view is kept for everybody, so it has both answers: `chosen` gives a person the right one.
        limited = al if al["data"] is None else for_person(al, False)
        out.update({"alerts": alerts_part(al), "n1_alerts": n1_alerts(al["data"], vmids),
                    "limited": {"alerts": {**alerts_part(limited), "hidden": True}, "n1_alerts": n1_alerts(limited["data"], vmids)}})
        # What needs attention there, for everybody: /attention cuts a person's part out of it (`chosen` drops it from the other answers).
        out["attention"] = att.facts(k.entry.id, k.entry.name, out, resources, status, ha_status, storage_cfg, {"status": no_status, "ha_status": no_ha, "storage": no_storage}, al, now)
        out["read"] = {"at": min(r.fetched_at for r in reads), "stale": any(r.stale for r in reads)}  # `chosen` drops it too
        out["writes"] = k.writes
        if not k.writes:
            out["writes_reason"] = k.writes_reason if (k.writes_reason or "").startswith("Read-only") else \
                "Writes not configured: the ops token is not installed"
        return out

    async def overview_result(sees_all: bool, person=None) -> Result:
        """The view, with `backups` out of the Backups page's cached answer: one judgement for the tile and the page (BKP-05)."""
        async def judged() -> tuple[dict, bool]:
            try:
                r = await backups_page(person)
            except Exception as e:  # the overview does not need these reads: whatever they answer, it stays
                if not isinstance(e, PveError):
                    log.error("the backups' judgement stopped by an unexpected error: %s", type(e).__name__, exc_info=e)
                return backup_freshness([], [], k.wall(), False, f"The backups could not be read ({type(e).__name__})"), False
            return r.value.fresh, r.stale
        r, (fresh, stale) = await asyncio.gather(k.cache.get("view:overview", TTL_VIEW, build), judged())
        return Result({**chosen(r.value, sees_all), "backups": backup_tile(fresh)}, r.value["read"]["at"], r.stale or stale or r.value["read"]["stale"], r.hit)

    async def summary() -> dict:
        """For /api/v1/clusters: the overview without backups (cheaper; cached on its own). For a person: `chosen`."""
        r = await k.cache.get("view:summary", TTL_VIEW, build)
        return card_summary(r.value, r.stale)

    def last_summary() -> dict | None:
        """The last summary built, however old, without asking Proxmox (re-review R5: a slow cluster's card)."""
        e = k.cache.peek("view:summary")
        return None if e is None else card_summary(e.value, True)

    def card_summary(v: dict, stale: bool) -> dict:
        b = v["balance"]
        return {"reachable": True, "stale": stale or v["read"]["stale"], "fetched_at": v["read"]["at"], "pve_name": v["name"],
                "pve_cluster_id": v["pve_cluster_id"], "quorate": v["quorate"], "nodes": v["nodes"], "cpu": v["cpu"],
                "memory": v["memory"], "guests": {k2: v["guests"][k2] for k2 in ("running", "stopped", "templates", "total", "ha")} |
                {"ha_errors": len(v["guests"]["ha_errors"])},
                "storage": {x: {"used": v["storage"][x]["used"], "total": v["storage"][x]["total"]} for x in ("shared", "local", "pbs")},
                "limited": {"alerts": v["limited"]["alerts"].get("count"), "n1_alerts": v["limited"]["n1_alerts"]}, "alerts": v["alerts"].get("count"), "alerts_error": v["alerts"].get("error"),
                "alerts_configured": v["alerts"].get("configured"),
                "balance": {k2: b[k2] for k2 in ("state", "colour", "detail")},
                "n1_alerts": v["n1_alerts"], "attention": v["attention"],
                "versions": v["versions"]["distinct"], "writes": v["writes"], "writes_reason": v.get("writes_reason")}

    @app.get("/api/v1/cluster/overview")
    async def overview(request: Request):
        who = k.alerts.kit.identity(request)
        r = await overview_result(k.alerts.ctx.roles.sees_all(who), who)
        return {**k.envelope(r), "cluster": k.entry.public()}

    async def held_list(fresh: bool) -> list[dict]:
        """TIER-01: the guests tierguard held after a node failure, from the HA resources' comments (see held_from)."""
        async def get(key, ttl, path):
            return await (k.client.get(path) if fresh else cached(key, ttl, lambda: k.client.get(path)))
        ha_res = await get("view:ha_resources", 5, "/cluster/ha/resources") or []
        resources = await get("view:resources", 5, "/cluster/resources") or []
        ha_status, _ = await soft("view:ha_status", 5, lambda: k.client.get("/cluster/ha/status/current"), [])
        ha_rules, _ = await soft("view:ha_rules", 5, lambda: k.client.get("/cluster/ha/rules"), [])
        lrm = lrm_of(ha_status or [])
        nodes_in, guests_in = build_inputs(resources, ha_started(ha_status or []), {}, set(), {}, k.site.tags.pinned,
                                           maintenance={n for n, x in lrm.items() if x.get("maintenance")})
        options, _ = await soft("view:options", 60, lambda: k.client.get("/cluster/options"), {})
        return held_from(ha_res, resources, nodes_in, guests_in, bal.parse_rules(ha_rules or []),
                         bool(crs_of(options, None).get("rebalance_on_start")))

    @app.get("/api/v1/cluster/tiers/held")
    async def tiers_held(fresh: bool = False):
        """TIER-01: "Held after failure". `fresh=1` reads Proxmox now (the Start button checks the fit with it)."""
        return {"data": await held_list(fresh), "fetched_at": k.wall(), "stale": False}

    @app.get("/api/v1/cluster/rrd")
    async def cluster_rrd(timeframe: str = "hour"):
        if timeframe not in TTL_RRD:
            from .main import BadRequest
            raise BadRequest("timeframe must be hour, day or week")
        resources = await cached("view:resources", 5, lambda: k.client.get("/cluster/resources")) or []
        online = [r["node"] for r in resources if r.get("type") == "node" and r.get("status") == "online"
                  and NODE_RE.fullmatch(str(r.get("node", "")))]

        async def node(n):
            rows, _ = await soft(f"view:noderrd:{n}:{timeframe}", TTL_RRD[timeframe],
                                 lambda: one(f"/nodes/{n}/rrddata", {"timeframe": timeframe, "cf": "AVERAGE"}), [])
            return n, rows or []
        per = dict(await asyncio.gather(*(node(n) for n in sorted(online))))
        return {"data": combine_rrd(per), "fetched_at": k.wall(), "stale": False}

    async def sample() -> None:
        """One sample of the HA manager's imbalance for the history (the sampler loop calls it every HA round). A failed
        read is a sample too: a gap, never assumed above or below."""
        manager, t, fresh = await manager_read()
        if not fresh:
            history.add(t, None)
            return
        # what this round shows about Proxmox's hold counter (review F1-F4): motion, disarm, master (manager_status)
        # and whether load_balance() runs at all under the CRS settings, read here with the view's 60 s TTL
        # (re-review R2: never an expired entry); settings that cannot be read make the round unknown.
        try:
            opts = (await k.cache.get("view:options", 60, lambda: k.client.get("/cluster/options"))).value
        except PveError:
            opts = None
        crs = crs_of(opts, manager)
        history.add(t, bst.imbalance_pct([], manager), bst.round_flags(crs=crs, manager=manager))

    from . import attention as att, backupview  # they use what is here
    backups_page = backupview.register(app, k, soft=soft, backups=backups, one=one)

    return Handle(summary=summary, kit=k, last_summary=last_summary, overview=overview_result, sample=sample,
                  history=history, backups=backups_page)


@dataclass
class Handle:
    summary: Callable
    kit: Kit
    last_summary: Callable = lambda: None
    overview: Callable | None = None  # (sees_all) -> the overview Result (cached as GET /cluster/overview)
    sample: Callable | None = None  # N1-01 §D: one imbalance sample (the sampler loop)
    history: Any = None  # N1-01 §D: balancestate.History
    backups: Callable | None = None  # (person=None) -> the Backups page's Result of a backupview.Page


def alerts_part(al: dict) -> dict:
    """The overview's `alerts` from an answer of app/alerts.py; `data` None: it gave none."""
    if al["data"] is None:
        return {"configured": None, "count": None, "error": al["error"]}
    other = [a for a in al["data"] if not a.get("vuln")]
    return {"configured": al.get("configured"), "count": len(other), "vuln": len(al["data"]) - len(other), "error": al.get("error"),
            "firing": [{"name": a.get("name"), "severity": a.get("severity"), "target": a.get("target"), "summary": a.get("summary")} for a in other][:20]}


def chosen(value: dict, sees_all: bool) -> dict:
    """A view or a summary for one person: without the alerts that can be about a cluster that this person does not see."""
    rest = {key: v for key, v in value.items() if key not in ("limited", "attention", "read")}
    return rest if sees_all else {**rest, **value["limited"]}


def attention(c: dict) -> tuple:
    """Sort key for the Clusters page: most attention needed first."""
    if c.get("state") != "ok":
        return (0, c["id"])
    if not c.get("reachable"):
        return (1, c["id"])
    s = c.get("summary") or {}
    rank = {"Uneven": 0, "Unknown": 1, "Rebalancing": 2, "Balanced": 3}.get((s.get("balance") or {}).get("state"), 4)
    return (2, -(s.get("alerts") or 0) - (s.get("guests") or {}).get("ha_errors", 0) * 10 - (0 if s.get("quorate") else 100),
            rank, c["id"])


def register_root(app: FastAPI, runtimes: dict, default_id: str, *, wall, roles, note_identity, clock=None, identity=None,
                  spawn=None, group_name: Callable = lambda group: None):
    clock = clock or time.monotonic
    spawn = spawn or asyncio.ensure_future

    async def watch(rt):
        """One cluster's summary, run to the end in the background (re-review R5): /clusters waits for it at most
        OTHERS_WAIT (non-default clusters), and an unreachable answer holds the cluster down for UNREACHABLE_HOLD."""
        try:
            return await asyncio.wait_for(rt.app.state.view.summary(), timeout=SUMMARY_TIMEOUT)
        except (PveUnreachable, asyncio.TimeoutError, OSError):
            rt.down_until = clock() + UNREACHABLE_HOLD
            raise

    def summary_task(rt) -> asyncio.Task:
        t = getattr(rt, "summarizing", None)
        if t is None or t.done():
            t = rt.summarizing = spawn(watch(rt))
        return t

    def listing(person) -> tuple[dict, Callable]:
        """The clusters that this person sees, and what gives (its row, its whole summary or None) for one of them. The rows of one listing share
        OTHERS_WAIT, which begins now."""
        deadline = asyncio.get_running_loop().time() + OTHERS_WAIT
        seen, sees_all = roles.seen(person), roles.sees_all(person)
        first = next(iter(seen), None)

        def named(cids):
            return roles.named(person, cids)

        def about_role(cid) -> dict:
            if not roles.limited:
                return {}
            access = runtimes[cid].entry.access
            return {"role": "admin" if seen[cid].is_admin else "viewer", **({"access": access and access.written} if person.is_global_admin else {})}

        async def one(cid) -> tuple[dict, dict | None]:
            rt = runtimes[cid]
            row = {**rt.entry.public(), **about_role(cid), "default": cid == first, "state": rt.state, "reachable": False,
                   "writes": rt.ops is not None}
            if rt.state == "misconfigured":
                row["error"] = rt.problem
                return row, None
            if rt.state == "duplicate":
                row["error"] = f"same Proxmox cluster as {named([rt.duplicate_of])}"
                return row, None
            if identity is not None:
                # Re-review R3, verification V1: say whether this entry's duplicate check has run, and whether it is
                # refused meanwhile (duplicate_check_blocks); start the checks it needs (single-flight, at most every
                # IDENTIFY_RETRY seconds).
                for w in [*identity.unconfirmed(cid), cid]:
                    identity.ensure(runtimes[w])
                row.update(identity.status(cid, named))
            handle = rt.app.state.view
            if clock() < getattr(rt, "down_until", 0.0):
                row["error"] = "unreachable"  # tried within the last UNREACHABLE_HOLD seconds (review L2)
                return row, None
            task = summary_task(rt)
            if cid != default_id and not task.done():
                # Re-review R5: at most OTHERS_WAIT in all for the other clusters; a slow one is answered from its
                # last summary (if any) and goes on in the background.
                await asyncio.wait([task], timeout=max(0.0, deadline - asyncio.get_running_loop().time()))
            if cid == default_id or task.done():
                try:
                    summary = await asyncio.shield(task)
                except (PveError, asyncio.TimeoutError, OSError) as e:
                    unreachable = isinstance(e, (PveUnreachable, asyncio.TimeoutError, OSError))
                    row["error"] = "unreachable" if unreachable else type(e).__name__
                    return row, None
            else:
                summary = handle.last_summary()
                row["slow"] = True
                if summary is None:
                    row["reachable"] = None
                    row["error"] = "slow"
                    row["pending"] = True
                    return row, None
                summary = {**summary, "stale": True}
            row["reachable"] = True
            row["summary"] = chosen(summary, sees_all)
            if not sees_all:
                row["alerts_hidden"] = True
            row["writes_reason"] = summary.get("writes_reason")
            try:
                status = rt.app.state.cache.peek("view:status")
                if status is not None:
                    note_identity(rt, status.value)
            except Exception:  # never let the identity check fail the list
                pass
            if rt.state == "duplicate":
                row["state"], row["reachable"], row["error"] = "duplicate", False, f"same Proxmox cluster as {named([rt.duplicate_of])}"
                row.pop("summary", None)
                row.pop("alerts_hidden", None)
                row.pop("duplicate_check_detail", None)
                row.pop("duplicate_check_blocks", None)
                row["duplicate_check"] = "done"
            elif identity is not None:
                for k in ("duplicate_check_detail", "duplicate_check_blocks"):
                    row.pop(k, None)
                row.update(identity.status(cid, named))
            return row, summary if "summary" in row else None
        return seen, one

    @app.get("/api/v1/clusters")
    async def clusters(request: Request):
        seen, one = listing(request.state.person)
        rows = [row for row, _ in await asyncio.gather(*(one(cid) for cid in runtimes if cid in seen))]
        shown = {g for r in rows for groups in (r.get("access") or {}).values() for g in groups}
        names = {g: name for g in sorted(shown) if (name := group_name(g))}
        return {"data": rows, **({"group_names": names} if names else {}), "default": next(iter(seen), None), "attention": [r["id"] for r in sorted(rows, key=attention)], "order": list(seen), "fetched_at": wall(), "stale": False}

    from . import attention as att  # it uses what is here
    att.register_root(app, runtimes, listing=listing, order=attention, roles=roles, clock=clock, wall=wall, spawn=spawn)
