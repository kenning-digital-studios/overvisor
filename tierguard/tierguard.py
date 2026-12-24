#!/usr/bin/python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""tierguard (TIER-01): failover priority tiers for Proxmox VE HA.

Proxmox HA has no admission control: when a node is fenced, every HA resource requested `started` is recovered to a
survivor and started, however full the survivors are. tierguard runs on every PVE node; only the copy on the current
CRM master acts. While the CRM is fencing a node, it decides which of that node's HA guests fit on the survivors, in
tier order (Proxmox tags tier-0 … tier-3; an HA guest without one is tier 1, "untagged"), and sets the requested state
of the ones that do not fit (and of every tier-3 guest) to `stopped`. HA then recovers them to a survivor (the config
moves) but leaves them off. It never starts anything and never touches a guest it did not decide to hold.

The safety boundary (tierguard/README.md, "Safety boundary"): it acts on a service only while the CRM
has it in service state `fence` on a node whose node state is `fence`, or in `recovery` (entered only after the fence
succeeded). Never on `unknown`: a node can come back from `unknown`, and its LRM would then stop a running guest whose
requested state is `stopped`. From `fence` there is no way back: the node state stays `fence` until the CRM holds the
node's agent lock, and the node's LRM drops its lock and lets the watchdog reset the node while a fence is requested.

Every write is re-checked immediately before it is made (review F1): quorum, manager_status (fresh, this node still the
CRM master, the service still `fence` on a `fence` node or `recovery`) and resources.cfg (still requested `started`)
are read again, and `ha-manager set` gets `--digest` of the resources.cfg just read, so a change made in between makes
the write fail instead of overwriting it. A manager_status older than --max-status-age (30 s) is never acted on (F2).
The hold is recorded in held.json (fsync) before it is written (F3). Dry run is the default; only `--enforce` writes
(F9).

Python 3 standard library only. Reads /etc/pve/ha/manager_status, /etc/pve/.members, /etc/pve/ha/resources.cfg and
/etc/pve/ha/rules.cfg every poll (files on pmxcfs, cheap); `pvesh get /cluster/resources` only while a node is being
fenced; writes with `ha-manager set`. State: /var/lib/tierguard/held.json. Metrics: a node_exporter textfile.

    tierguard.py run [--enforce | --dry-run] [--interval 2] [--max-status-age 30] [--node NAME] [--state-dir DIR]
                     [--metrics-file FILE] [--defaults-file /etc/default/tierguard]
    tierguard.py status                     # what this node sees now (read-only)
    tierguard.py sim-step --node N --state-dir D < snapshot.json   # one poll against a pve-ha-manager simulator
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field

VERSION = "1.0.0"
GiB = 2**30
RESERVE = 2 * GiB  # per survivor, for the host (the same reserve as the app uses for N+1)
TIERS = (0, 1, 2, 3)
DEFAULT_TIER = 1  # an HA guest without a tier tag
HOLD_ALWAYS = 3  # tier 3 is never restarted by HA after a failure
NEVER_HOLD = 0  # tier 0 is never held (alert instead)
TIER_RE = re.compile(r"^tier-(\d+)$")
HA_KINDS = ("vm", "ct")
SID_RE = re.compile(r"^(vm|ct):(\d+)$")
# CRM service states in which tierguard may act. `fence`: the CRM decided to fence the service's node and does nothing
# with the service until the fence succeeds; `recovery`: the fence succeeded and the CRM looks for a new node.
ACT_STATES = ("fence", "recovery")
COMMENT_PREFIX = "tierguard: held"
PVE = "/etc/pve"
STATE_DIR = "/var/lib/tierguard"
METRICS_FILE = "/var/lib/prometheus/node-exporter/tierguard.prom"
DEFAULTS_FILE = "/etc/default/tierguard"
MAX_STATUS_AGE = 30.0  # s; the CRM writes manager_status every round (~10 s on a node, Manager.pm:315)


# ---------------------------------------------------------------- pure parts (tests/test_tierguard.py)

def parse_tier(tags) -> tuple[int, bool]:
    """Proxmox tags ("tier-2;prod", or a list) → (tier, tagged). No tier tag: (1, False). Several: the lowest number
    (the most important; overvisor allows only one). A tier-N outside 0–3 is ignored."""
    if isinstance(tags, str):
        parts = re.split(r"[;,\s]+", tags)
    else:
        parts = list(tags or [])
    found = []
    for t in parts:
        m = TIER_RE.match(str(t).strip().lower())
        if m and int(m[1]) in TIERS:
            found.append(int(m[1]))
    return (min(found), True) if found else (DEFAULT_TIER, False)


def parse_section_config(text: str) -> list[dict]:
    """Proxmox section config (ha/resources.cfg, ha/rules.cfg) → rows {"type", "id", key: value}."""
    rows, cur = [], None
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            if not line.strip():
                cur = None
            continue
        if not line[0].isspace():
            m = re.match(r"^([A-Za-z][\w-]*):\s*(\S+)\s*$", line)
            cur = {"type": m[1], "id": m[2]} if m else None
            if cur is not None:
                rows.append(cur)
            continue
        if cur is None:
            continue
        k, _, v = line.strip().partition(" ")
        cur[k] = v.strip()
    return rows


def resources_from_cfg(text: str) -> dict[str, dict]:
    """ha/resources.cfg → {sid: {"state", "comment"}}. The state defaults to `started` (Proxmox's default)."""
    out = {}
    for r in parse_section_config(text):
        if r["type"] in HA_KINDS:
            sid = f"{r['type']}:{r['id']}"
            st = r.get("state", "started")
            out[sid] = {"state": "started" if st == "enabled" else st, "comment": r.get("comment")}
    return out


@dataclass(frozen=True)
class Rules:
    apart: tuple[frozenset[str], ...] = ()  # resource-affinity negative
    # node-affinity: (sids, {node: priority}, strict)
    node_affinity: tuple[tuple[frozenset[str], dict, bool], ...] = ()


def rules_from_rows(rows: list[dict]) -> Rules:
    """ha/rules.cfg rows (or /cluster/ha/rules) → Rules. Disabled rules are ignored; positive resource affinity is not
    modelled (HA would recover such guests together)."""
    apart, na = [], []
    for r in rows or []:
        if str(r.get("disable", "0")) in ("1", "true"):
            continue
        sids = frozenset(s.strip() for s in str(r.get("resources", "")).split(",") if SID_RE.match(s.strip()))
        if not sids:
            continue
        kind = r.get("type")
        if kind == "resource-affinity" and r.get("affinity") == "negative" and len(sids) > 1:
            apart.append(sids)
        elif kind == "node-affinity":
            nodes = {}
            for part in str(r.get("nodes", "")).split(","):
                n, _, prio = part.strip().partition(":")
                if n:
                    nodes[n] = int(prio) if prio.isdigit() else 0
            if nodes:
                na.append((sids, nodes, str(r.get("strict", "0")) in ("1", "true")))
    return Rules(tuple(apart), tuple(na))


@dataclass(frozen=True)
class Node:
    name: str
    online: bool  # the CRM's node state is `online` (not maintenance, unknown, fence, gone)
    mem_total: float
    mem_used: float


@dataclass(frozen=True)
class Guest:
    sid: str
    name: str
    node: str  # where its config is now
    maxmem: float
    running: bool
    tier: int
    tagged: bool
    requested: str | None  # HA requested state (resources.cfg), None if not HA-managed
    crm_state: str | None  # CRM service state (manager_status), None if unknown
    comment: str | None = None


@dataclass
class Decision:
    sid: str
    name: str
    tier: int
    tagged: bool
    mem: float
    action: str  # place | hold | alert (tier 0 that does not fit: never held)
    node: str  # the fenced node
    target: str | None = None
    reason: str = ""

    def as_dict(self) -> dict:
        return {"sid": self.sid, "name": self.name, "tier": self.tier, "tagged": self.tagged, "mem": self.mem,
                "action": self.action, "node": self.node, "target": self.target, "reason": self.reason}


def fmt_gib(b: float) -> str:
    v = b / GiB
    return f"{v:.0f} GiB" if v >= 10 or v == int(v) else f"{v:.1f} GiB"


def eligible(manager_status: dict) -> dict[str, str]:
    """The services tierguard may act on now, {sid: fenced node}: CRM service state `fence` on a node whose CRM node
    state is `fence`, or `recovery` (only entered after the fence succeeded). Nothing else, never `unknown`."""
    ms = manager_status or {}
    ns = ms.get("node_status") or {}
    out = {}
    for sid, sd in (ms.get("service_status") or {}).items():
        if not isinstance(sd, dict) or not SID_RE.match(str(sid)):
            continue
        st, node = sd.get("state"), sd.get("node")
        if not node:
            continue
        if (st == "fence" and ns.get(node) == "fence") or st == "recovery":
            out[sid] = node
    return out


def free_memory(nodes: list[Node], guests: list[Guest], reserve: float = RESERVE) -> dict[str, float]:
    """Per survivor: total − max(configured memory of its guests that run or are HA-requested started + reserve,
    memory used now). A recovered guest that is not running yet still counts: HA is about to start it."""
    alloc: dict[str, float] = {}
    for g in guests:
        if g.running or g.requested == "started":
            alloc[g.node] = alloc.get(g.node, 0.0) + g.maxmem
    return {n.name: n.mem_total - max(alloc.get(n.name, 0.0) + reserve, n.mem_used) for n in nodes if n.online}


def _allowed_nodes(sid: str, survivors: set[str], rules: Rules) -> tuple[set[str], str | None]:
    """Where HA may recover `sid` among the survivors (as select_service_node: a node-affinity rule's highest-priority
    group that has an available node; strict: only that group, none = nowhere; non-strict: any node when none of its
    nodes is available)."""
    allowed = set(survivors)
    why = None
    for sids, nodes, strict in rules.node_affinity:
        if sid not in sids:
            continue
        up = {n: p for n, p in nodes.items() if n in survivors}
        if up:
            top = max(up.values())
            group = {n for n, p in up.items() if p == top}
        else:
            group = set() if strict else set(survivors)
        allowed &= group
        why = "strict node affinity" if strict else "node affinity"
    return allowed, why


def plan(nodes: list[Node], guests: list[Guest], fenced: dict[str, str], rules: Rules,
         prior: dict[str, dict] | None = None, reserve: float = RESERVE) -> list[Decision]:
    """The decision (pure). `fenced`: {sid: fenced node} from eligible(). `prior`: decisions already taken for this
    failure ({sid: Decision.as_dict()}): kept as they are, and their placements count against their target.

    Survivors: nodes the CRM has `online`. The fenced nodes' guests requested `started`, in tier order (0, 1, 2, 3),
    largest configured memory first within a tier, each onto the allowed survivor with the most free memory. Tier 3 is
    always held; a tier-1/2 guest that fits nowhere is held; a tier-0 guest is never held: it gets `alert`, and its
    memory is still counted on the allowed survivor with the most free memory (HA will start it there anyway)."""
    prior = dict(prior or {})
    survivors = {n.name for n in nodes if n.online}
    free = free_memory(nodes, guests, reserve)
    by_sid = {g.sid: g for g in guests}
    # where every HA guest is (or is going), for keep-apart rules: guests that run or will be started
    where: dict[str, str | None] = {g.sid: g.node for g in guests
                                    if (g.running or g.requested == "started") and g.sid not in fenced}
    out: list[Decision] = []
    for sid, d in sorted(prior.items()):
        if sid not in fenced:
            continue
        dec = Decision(**{k: d.get(k) for k in ("sid", "name", "tier", "tagged", "mem", "action", "node", "target",
                                                 "reason")})
        out.append(dec)
        if dec.action in ("place", "alert") and dec.target in free:
            free[dec.target] -= dec.mem
            where[sid] = dec.target
    todo = [by_sid[s] for s in fenced if s in by_sid and s not in prior and by_sid[s].requested == "started"]
    todo.sort(key=lambda g: (g.tier, -g.maxmem, g.sid))
    for g in todo:
        base = dict(sid=g.sid, name=g.name, tier=g.tier, tagged=g.tagged, mem=g.maxmem, node=fenced[g.sid])
        if g.tier >= HOLD_ALWAYS:
            out.append(Decision(**base, action="hold", reason=f"tier {g.tier}: never restarted after a failure"))
            where[g.sid] = None
            continue
        allowed, aff = _allowed_nodes(g.sid, survivors, rules)
        apart_ok = {n for n in allowed if not any(
            g.sid in grp and any(where.get(o) == n for o in grp if o != g.sid) for grp in rules.apart)}
        fits = sorted((n for n in apart_ok if free.get(n, float("-inf")) >= g.maxmem), key=lambda n: (-free[n], n))
        if fits:
            to = fits[0]
            free[to] -= g.maxmem
            where[g.sid] = to
            out.append(Decision(**base, action="place", target=to,
                                reason=f"fits on {to} ({fmt_gib(free[to] + g.maxmem)} free before)"))
            continue
        if not survivors:
            why = "no survivor is online"
        elif not allowed:
            why = f"its {aff or 'node affinity'} rule allows no survivor"
        elif not apart_ok:
            why = "keep-apart rules rule out every allowed survivor"
        else:
            best = max(apart_ok, key=lambda n: (free.get(n, 0.0), n))
            why = f"needs {fmt_gib(g.maxmem)}, the most free is {fmt_gib(max(0.0, free.get(best, 0.0)))} on {best}"
        if g.tier <= NEVER_HOLD:
            # HA starts it only where the rules allow; if they allow no survivor it stays in recovery (no memory used)
            cands = sorted(apart_ok, key=lambda n: (-free.get(n, 0.0), n))
            to = cands[0] if cands else None
            if to:
                free[to] -= g.maxmem
            where[g.sid] = to
            out.append(Decision(**base, action="alert", target=to,
                                reason=f"tier 0 does not fit ({why}); HA starts it anyway, never held"))
        else:
            where[g.sid] = None
            out.append(Decision(**base, action="hold", reason=f"tier {g.tier} does not fit: {why}"))
    order = {s: i for i, s in enumerate(d.sid for d in out)}
    out.sort(key=lambda d: (d.tier, -d.mem, order[d.sid]))
    return out


def overcommitted(nodes: list[Node], guests: list[Guest], reserve: float = RESERVE) -> dict[str, float]:
    """Survivors whose running and about-to-start guests (+ reserve) exceed their memory: {node: GiB short}."""
    return {n: -f for n, f in free_memory(nodes, guests, reserve).items() if f < 0}


def held_comment(at: str, node: str, tier: int) -> str:
    return f"{COMMENT_PREFIX} {at}, node {node} fenced, tier {tier}"


def utc(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def build_guests(resources: list[dict], ha: dict[str, dict], manager_status: dict) -> list[Guest]:
    """/cluster/resources rows (type qemu/lxc) + ha/resources.cfg + manager_status → Guests. Only HA-managed guests
    matter to the decision, but non-HA running guests count in free memory, so every guest is listed."""
    ss = (manager_status or {}).get("service_status") or {}
    out = []
    for r in resources or []:
        kind = {"qemu": "vm", "lxc": "ct"}.get(r.get("type"))
        if not kind or r.get("template") or not isinstance(r.get("vmid"), int):
            continue
        sid = f"{kind}:{r['vmid']}"
        tier, tagged = parse_tier(r.get("tags") or "")
        h = ha.get(sid)
        out.append(Guest(sid=sid, name=str(r.get("name") or r["vmid"]), node=str(r.get("node")),
                         maxmem=float(r.get("maxmem") or 0), running=r.get("status") == "running", tier=tier,
                         tagged=tagged, requested=h["state"] if h else None,
                         crm_state=(ss.get(sid) or {}).get("state"), comment=h.get("comment") if h else None))
    return out


def build_nodes(resources: list[dict], manager_status: dict) -> list[Node]:
    ns = (manager_status or {}).get("node_status") or {}
    out = []
    for r in resources or []:
        if r.get("type") == "node" and isinstance(r.get("node"), str):
            out.append(Node(name=r["node"], online=ns.get(r["node"]) == "online" and r.get("status") == "online",
                            mem_total=float(r.get("maxmem") or 0), mem_used=float(r.get("mem") or 0)))
    return sorted(out, key=lambda n: n.name)


# ---------------------------------------------------------------- backends (real node / simulator)

class RealBackend:
    """A PVE node: pmxcfs files, pvesh, ha-manager."""

    def __init__(self, node: str, dry_run: bool):
        self.node, self.dry_run = node, dry_run

    def now(self) -> float:
        return time.time()

    @staticmethod
    def _read(path: str) -> str | None:
        try:
            with open(path, encoding="utf-8") as f:
                return f.read()
        except FileNotFoundError:
            return None

    def quorate(self) -> bool:
        m = json.loads(self._read(f"{PVE}/.members") or "{}")
        c = m.get("cluster")
        # a standalone node (no cluster section) is its own quorum
        return bool(c.get("quorate")) if isinstance(c, dict) else os.path.exists(f"{PVE}/local")

    def manager_status(self) -> dict:
        return json.loads(self._read(f"{PVE}/ha/manager_status") or "{}")

    def ha_config(self) -> tuple[dict[str, dict], str]:
        """ha/resources.cfg → ({sid: {"state", "comment"}}, digest). The digest is what `ha-manager set --digest`
        compares: SHA-1 of the raw file (PVE::SectionConfig::parse_config; Config.pm update_resources_config asserts
        it under the HA domain lock)."""
        raw = self._read(f"{PVE}/ha/resources.cfg") or ""
        return resources_from_cfg(raw), hashlib.sha1(raw.encode("utf-8")).hexdigest()

    def ha_resources(self) -> dict[str, dict]:
        return self.ha_config()[0]

    def rules(self) -> Rules:
        return rules_from_rows(parse_section_config(self._read(f"{PVE}/ha/rules.cfg") or ""))

    def lrm_mode(self, node: str) -> str | None:
        """The node's LRM mode as its LRM last wrote it (/etc/pve/nodes/<node>/lrm_status, Config.pm:62-88): active,
        restart, shutdown, maintenance, disarm. `shutdown`: a planned shutdown that fails its guests over (LRM.pm:150-152)."""
        try:
            return json.loads(self._read(f"{PVE}/nodes/{node}/lrm_status") or "{}").get("mode")
        except (ValueError, AttributeError):
            return None

    _cache: tuple[float, list] | None = None

    def cluster_resources(self, fresh: bool = True) -> list[dict]:
        """pvesh is a Perl process (~0.5 s of CPU): fresh while a node is being fenced, else at most every 30 s."""
        if not fresh and self._cache and time.monotonic() - self._cache[0] < 30:
            return self._cache[1]
        out = subprocess.run(["pvesh", "get", "/cluster/resources", "--output-format", "json"],
                             capture_output=True, text=True, timeout=30, check=True)
        self._cache = (time.monotonic(), json.loads(out.stdout))
        return self._cache[1]

    def set_resource(self, sid: str, *, state: str | None = None, comment: str | None = None,
                     delete_comment: bool = False, digest: str | None = None) -> None:
        cmd = ["ha-manager", "set", sid]
        if state:
            cmd += ["--state", state]
        if comment is not None:
            cmd += ["--comment", comment]
        if delete_comment:
            cmd += ["--delete", "comment"]
        if digest:
            cmd += ["--digest", digest]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if r.returncode:
            raise RuntimeError(f"ha-manager set {sid} exited {r.returncode}: {(r.stderr or r.stdout).strip()[:300]}")


class SimBackend:
    """One poll against the pve-ha-manager simulator (tierguard/sim/).

    One-shot (a snapshot without "interactive"): the snapshot comes on stdin, the writes are returned as actions.
    Interactive (tierguard-tester.pl): a line protocol on stdin/stdout, so every read sees the simulator as it is at
    that moment, as files on pmxcfs are. tierguard sends {"log": line}, {"req": "snapshot"} (at the start of each read
    of the view: quorate() is always called first), {"req": "pvesh"} (cluster_resources: the harness may answer it
    rounds later, a slow pvesh) and {"req": "write", …} (applied at once, with the digest check `ha-manager set
    --digest` makes); the harness answers each req with one line. {"done": …} ends the poll."""

    def __init__(self, node: str, snap: dict, out=None, inp=None):
        self.node, self.snap, self.actions = node, snap, []
        self.dry_run = False
        self.interactive = bool(snap.get("interactive"))
        self._out, self._in = out, inp
        self._first = True

    def _ask(self, req: dict) -> dict:
        self._out.write(json.dumps(req) + "\n")
        self._out.flush()
        line = self._in.readline()
        if not line:
            raise RuntimeError("simulator harness closed the pipe")
        return json.loads(line)

    def log(self, line: str) -> None:
        self._out.write(json.dumps({"log": line}) + "\n")
        self._out.flush()

    def now(self) -> float:
        return float(self.snap["time"])

    def quorate(self) -> bool:
        if self.interactive and not self._first:
            self.snap = self._ask({"req": "snapshot"})
        self._first = False
        return bool(self.snap.get("quorate"))

    def manager_status(self) -> dict:
        return json.loads(json.dumps(self.snap.get("manager_status") or {}))

    def ha_config(self) -> tuple[dict[str, dict], str | None]:
        return ({sid: {"state": d.get("state", "started"), "comment": d.get("comment")}
                 for sid, d in (self.snap.get("ha_resources") or {}).items()}, self.snap.get("ha_digest"))

    def ha_resources(self) -> dict[str, dict]:
        return self.ha_config()[0]

    def rules(self) -> Rules:
        return rules_from_rows(parse_section_config(self.snap.get("rules_cfg") or ""))

    def lrm_mode(self, node: str) -> str | None:
        return (self.snap.get("lrm_modes") or {}).get(node)

    def cluster_resources(self, fresh: bool = True) -> list[dict]:
        if self.interactive and fresh:
            # pvesh runs for a while; what it returns is the cluster as it is when it ends. The view read before it
            # (manager_status, resources.cfg) stays as it was: that is the gap F1 is about.
            return self._ask({"req": "pvesh"}).get("cluster_resources") or []
        return self.snap.get("cluster_resources") or []

    def set_resource(self, sid, *, state=None, comment=None, delete_comment=False, digest=None):
        a = {"sid": sid, "state": state, "comment": comment, "delete_comment": delete_comment}
        if not self.interactive:
            self.actions.append(a)
            return
        r = self._ask({"req": "write", **a, "digest": digest})
        if not r.get("ok"):
            raise RuntimeError(r.get("error") or "write refused")
        self.actions.append(a)


# ---------------------------------------------------------------- the guard (one poll; state in held.json)

@dataclass
class Metrics:
    last_poll: float = 0.0
    is_master: int = 0
    quorate: int = 0
    held: int = 0
    tier0_unplaceable: int = 0
    fence_active: int = 0
    overcommitted_nodes: int = 0
    late_recoveries: int = 0  # counter
    holds: int = 0  # counter
    errors: int = 0  # counter
    dry_run: int = 0
    status_age: float = -1.0  # s; -1: unknown (no quorum, no timestamp)
    status_stale: int = 0
    recheck_skips: int = 0  # counter
    planned_shutdown_recoveries: int = 0  # counter
    config_valid: int = 1

    COUNTERS = ("late_recoveries", "holds", "errors", "recheck_skips", "planned_shutdown_recoveries")

    def text(self) -> str:
        rows = [
            ("tierguard_last_poll_timestamp_seconds", "gauge", "Unix time of the last poll", self.last_poll),
            ("tierguard_is_master", "gauge", "1 when this node is the HA CRM master (the only copy that acts)", self.is_master),
            ("tierguard_quorate", "gauge", "1 when this node is in the quorate partition", self.quorate),
            ("tierguard_held_guests", "gauge", "Guests this node holds (held.json)", self.held),
            ("tierguard_tier0_unplaceable", "gauge", "Tier-0 guests of the current failure that do not fit (started anyway)", self.tier0_unplaceable),
            ("tierguard_fence_active", "gauge", "Services the CRM has in fence or recovery", self.fence_active),
            ("tierguard_overcommitted_nodes", "gauge", "Survivors whose guests + reserve exceed their memory while a node is down", self.overcommitted_nodes),
            ("tierguard_late_recoveries_total", "counter", "HA guests recovered without a tierguard decision that it would have held (tier 3, or onto an overcommitted survivor): too late, e.g. the failed node was the CRM master", self.late_recoveries),
            ("tierguard_holds_total", "counter", "Holds applied (ha-manager set --state stopped)", self.holds),
            ("tierguard_errors_total", "counter", "Polls or writes that failed, and polls skipped because manager_status was stale", self.errors),
            ("tierguard_dry_run", "gauge", "1 in dry-run mode (decisions logged, nothing changed)", self.dry_run),
            ("tierguard_manager_status_age_seconds", "gauge", "Age of the CRM's manager_status timestamp at the last poll (-1: unknown)", self.status_age),
            ("tierguard_manager_status_stale", "gauge", "1 when manager_status is older than --max-status-age: this copy does nothing", self.status_stale),
            ("tierguard_recheck_skips_total", "counter", "Writes not made because the re-read just before them no longer allowed them", self.recheck_skips),
            ("tierguard_planned_shutdown_recoveries_total", "counter", "Guests recovered from a node whose LRM was in shutdown mode (planned shutdown: not covered, not late)", self.planned_shutdown_recoveries),
            ("tierguard_config_valid", "gauge", "0 when /etc/default/tierguard is missing or malformed: forced dry run", self.config_valid),
        ]
        out = []
        for name, kind, help_, v in rows:
            fmt = f"{v:.3f}" if name == rows[0][0] else f"{v:.0f}"
            out += [f"# HELP {name} {help_}", f"# TYPE {name} {kind}", f"{name} {fmt}"]
        out.append(f'tierguard_info{{version="{VERSION}"}} 1')
        return "\n".join(out) + "\n"


@dataclass
class View:
    """One read of what decides whether this copy may act: quorum, then manager_status (only when quorate)."""
    quorate: bool
    ms: dict
    age: float | None
    fresh: bool
    is_master: bool

    def why_not_master(self, node: str) -> str:
        master = self.ms.get("master_node") or "none"
        if not self.quorate:
            return "none, no quorum"
        if not self.fresh:
            return f"{master}, but manager_status " + ("has no timestamp" if self.age is None else
                                                      f"is {self.age:.0f} s old")
        return master


class Guard:
    def __init__(self, backend, state_dir: str, log=print, max_status_age: float = MAX_STATUS_AGE):
        self.b, self.state_dir, self.log = backend, state_dir, log
        self.max_status_age = max_status_age
        self.state = self._load()
        self.m = Metrics(**self.state.get("metrics", {}))
        self.m.dry_run = int(bool(getattr(backend, "dry_run", False)))

    # held.json: {"held": {sid: {...}}, "decisions": {sid: Decision}, "seen": {sid: [state, node]}, "metrics": {...},
    #             "was_master": 0|1, "lrm_modes": {node: mode}}
    # A "held" entry with "pending": true is a write-ahead record (F3): saved before `ha-manager set`, confirmed (or
    # dropped) from resources.cfg by reconcile_held().
    @property
    def path(self) -> str:
        return os.path.join(self.state_dir, "held.json")

    def _load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (FileNotFoundError, ValueError):
            return {}

    def save(self) -> None:
        """held.json, atomically and durably: write a temp file, fsync it, rename it over held.json, fsync the
        directory (so the rename itself survives a crash or power loss)."""
        if self.b.dry_run:
            return
        os.makedirs(self.state_dir, exist_ok=True)
        self.state["metrics"] = {k: getattr(self.m, k) for k in Metrics.COUNTERS}
        fd, tmp = tempfile.mkstemp(dir=self.state_dir, prefix=".held.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.state, f, indent=1, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        dfd = os.open(self.state_dir, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    # ---- reads

    def read_view(self) -> View:
        """Quorum, then manager_status. Called at the start of a poll and again immediately before every write (F1).
        Acting needs all three: quorate, a manager_status the CRM wrote less than max_status_age ago (F2), and this
        node named in it as the CRM master."""
        b = self.b
        quorate = b.quorate()
        ms = b.manager_status() if quorate else {}
        ts = ms.get("timestamp")
        age = b.now() - float(ts) if isinstance(ts, (int, float)) and not isinstance(ts, bool) else None
        fresh = age is not None and abs(age) <= self.max_status_age
        master = ms.get("master_node")
        is_master = quorate and fresh and master == self.b.node
        return View(quorate, ms, age, fresh, is_master)

    def _ha_config(self) -> tuple[dict[str, dict], str | None]:
        return self.b.ha_config()

    def recheck_hold(self, d: Decision) -> tuple[str | None, dict | None, str | None]:
        """F1: everything the hold depends on, read again now. → (why not, the resource's current entry, digest)."""
        v = self.read_view()
        if not v.is_master:
            return f"this node may no longer act (CRM master: {v.why_not_master(self.b.node)})", None, None
        now_fenced = eligible(v.ms)
        if now_fenced.get(d.sid) != d.node:
            sd = (v.ms.get("service_status") or {}).get(d.sid) or {}
            return (f"it is no longer in fence/recovery from {d.node} (CRM: {sd.get('state')} on {sd.get('node')}, "
                    f"node {sd.get('node')} {(v.ms.get('node_status') or {}).get(sd.get('node'))})"), None, None
        ha, digest = self._ha_config()
        h = ha.get(d.sid)
        if h is None:
            return "it is no longer HA-managed", None, None
        if h.get("state") != "started":
            return f"it is requested {h.get('state')} now, not started", None, None
        return None, h, digest

    def recheck_release(self, sid: str, entry: dict) -> tuple[str | None, str | None]:
        """F6: the comment restore, re-checked the same way: quorate, and resources.cfg read again with its digest;
        the guest must still be requested something other than stopped and still carry the comment tierguard wrote."""
        if not self.b.quorate():
            return "no quorum", None
        ha, digest = self._ha_config()
        h = ha.get(sid)
        if h is None:
            return "it is no longer HA-managed", None
        if h.get("state") == "stopped":
            return "it is requested stopped again", None
        if h.get("comment") != entry.get("comment"):
            return "its comment was changed meanwhile", None
        return None, digest

    def lrm_mode(self, node: str) -> str | None:
        f = getattr(self.b, "lrm_mode", None)
        return f(node) if f else None

    # ---- the poll

    def poll(self) -> None:
        b = self.b
        now = b.now()
        self.m.last_poll = now
        held = self.state.setdefault("held", {})
        decisions = self.state.setdefault("decisions", {})
        v = self.read_view()
        self.m.quorate = int(v.quorate)
        self.m.status_age = -1.0 if v.age is None else round(v.age, 3)
        self.m.status_stale = int(v.quorate and not v.fresh)
        is_master = v.is_master
        if self.state.get("was_master") != int(is_master):  # one line per change (held.json keeps it across restarts)
            self.state["was_master"] = int(is_master)
            self.log(f"master: {b.node} is the CRM master now: this copy acts" if is_master else
                     f"master: {b.node} is not the CRM master ({v.why_not_master(b.node)}): this copy only watches")
        self.m.is_master = int(is_master)
        if not v.quorate:
            # Without quorum pmxcfs is read-only and the manager status may be stale: never decide, never write.
            self.m.held = len(held)
            self.m.fence_active = 0
            return
        if not v.fresh:
            # F2: a manager_status the CRM has not written for a while (no CRM is master, or this node's pmxcfs copy
            # is behind) is not acted on: an error, and nothing else.
            self.m.errors += 1
            self.m.held = len(held)
            self.m.fence_active = 0
            if not self.state.get("stale"):
                self.log(f"error: manager_status {'has no timestamp' if v.age is None else f'is {v.age:.0f} s old'} "
                         f"(limit {self.max_status_age:.0f} s): no CRM is writing it or this node's copy is behind; "
                         f"doing nothing until it is fresh")
            self.state["stale"] = 1
            return
        if self.state.pop("stale", None):
            self.log(f"manager_status is fresh again ({v.age:.0f} s old)")
        ms = v.ms
        fenced = eligible(ms)
        self.m.fence_active = len(fenced)
        seen_before = self.state.get("seen") or {}
        seen = {sid: [sd.get("state"), sd.get("node")] for sid, sd in (ms.get("service_status") or {}).items()
                if isinstance(sd, dict)}
        ns = ms.get("node_status") or {}
        down = {n for n, s in ns.items() if s != "online" and s != "maintenance"}
        # the LRM mode each down node last had (F7): a planned shutdown leaves `shutdown` in its lrm_status
        modes = self.state.setdefault("lrm_modes", {})
        for n in down:
            mode = self.lrm_mode(n)
            if mode and modes.get(n) != "shutdown":  # sticky while the node stays down: it went down planned
                modes[n] = mode
        for n in [n for n in modes if n not in down]:
            del modes[n]
        ha, _digest = self._ha_config()
        # --- held.json against resources.cfg (F3 write-ahead records; released guests): before any new decision
        self.reconcile_held(held, ha)
        need_full = bool(fenced) or bool(down)
        guests = nodes = None
        if need_full:
            res = b.cluster_resources(fresh=bool(fenced))
            nodes, guests = build_nodes(res, ms), build_guests(res, ha, ms)
        # --- overcommit while a node is down
        oc = overcommitted(nodes, guests) if need_full else {}
        if oc and sorted(oc) != sorted(self.state.get("overcommitted") or []):
            self.log("overcommitted: " + ", ".join(f"{n} short by {fmt_gib(v_)}" for n, v_ in sorted(oc.items())))
        self.state["overcommitted"] = sorted(oc)
        self.m.overcommitted_nodes = len(oc)
        # --- too late: a service went from a down node to another node without a decision of this copy. Only the
        # master decides, so only the master can tell. Counted (an alert) only when tierguard would have held it: tier 3,
        # or it landed on a survivor that is now overcommitted. Never stopped (TIER-01). Not counted when the node's
        # LRM was in shutdown mode: a planned shutdown fails over in one CRM round and is not covered (F7).
        if seen_before and is_master:
            for sid, (st, node) in seen.items():
                old = seen_before.get(sid)
                if not old or old[1] == node or old[1] is None:
                    continue
                if ns.get(old[1]) in ("online", "maintenance") or sid in decisions:
                    continue  # a migration, or a recovery we decided on
                g = next((x for x in guests or [] if x.sid == sid), None)
                if g is None or g.requested != "started":
                    continue
                what = f"{sid} ({g.name}, tier {g.tier}{'' if g.tagged else ' untagged'}) recovered from {old[1]} to {node}"
                would_hold = g.tier >= HOLD_ALWAYS or node in oc
                if would_hold and (modes.get(old[1]) or self.lrm_mode(old[1])) == "shutdown":
                    self.m.planned_shutdown_recoveries += 1
                    self.log(f"planned: {what} (state {st}): {old[1]}'s LRM was in shutdown mode, a planned shutdown "
                             f"fails over in one CRM round; tierguard does not cover planned shutdowns (put the node "
                             f"in maintenance mode first); not counted as late")
                elif would_hold:
                    self.m.late_recoveries += 1
                    why = f"tier {g.tier} is never restarted" if g.tier >= HOLD_ALWAYS else f"{node} is overcommitted"
                    self.log(f"late: {what} (state {st}) without a tierguard decision, but {why}: it left fence/recovery "
                             f"before a poll of the master saw it (e.g. the failed node was the CRM master); not "
                             f"stopped (TIER-01)")
                else:
                    self.log(f"recovered: {what} without a decision of this copy (it was not master during the fence); "
                             f"{node} is not overcommitted, nothing to do")
        # --- decide and hold (master only)
        for sid in [s for s in decisions if s not in fenced]:
            del decisions[sid]  # the failure is over for this service
        t0 = 0
        if fenced and is_master:
            rules = b.rules()
            out = plan(nodes, guests, fenced, rules, prior=decisions)
            gmap = {g.sid: g for g in guests}
            for d in out:
                t0 += d.action == "alert"
                if d.sid in decisions:
                    continue
                decisions[d.sid] = d.as_dict()
                tag = "" if d.tagged else " untagged"
                if d.action == "place":
                    self.log(f"decide: {d.sid} ({d.name}, tier {d.tier}{tag}, {fmt_gib(d.mem)}) node {d.node} fenced: "
                             f"restart, {d.reason}")
                elif d.action == "alert":
                    self.log(f"ALERT: {d.sid} ({d.name}, tier 0, {fmt_gib(d.mem)}) node {d.node} fenced: {d.reason}")
                else:
                    g = gmap.get(d.sid)
                    if b.dry_run:
                        self.log(f"DRY-RUN would hold: {d.sid} ({d.name}, tier {d.tier}{tag}, {fmt_gib(d.mem)}) node "
                                 f"{d.node} fenced: {d.reason}")
                        continue
                    if g is None or g.requested != "started" or d.sid not in fenced:
                        continue
                    self.hold(d, tag, held, decisions)
        elif fenced and not is_master:
            t0 = sum(1 for d in decisions.values() if d.get("action") == "alert")
        self.m.tier0_unplaceable = t0
        self.m.held = len(held)
        self.state["seen"] = seen

    def hold(self, d: Decision, tag: str, held: dict, decisions: dict) -> None:
        """One hold: re-read (F1), record it in held.json and fsync (F3), then `ha-manager set --digest`."""
        b = self.b
        why, h, digest = self.recheck_hold(d)
        if why:
            self.m.recheck_skips += 1
            del decisions[d.sid]  # decided again on the next poll, from what is true then
            self.log(f"skip: {d.sid} ({d.name}) not held: {why} (re-read just before the write)")
            return
        at = utc(b.now())
        comment = held_comment(at, d.node, d.tier)
        held[d.sid] = {"name": d.name, "tier": d.tier, "tagged": d.tagged, "node": d.node, "at": at,
                       "prev_state": h.get("state"), "prev_comment": h.get("comment"), "comment": comment,
                       "reason": d.reason, "mem": d.mem, "pending": True}
        try:
            self.save()  # write-ahead: the intent and the previous comment are on disk before the write
        except OSError as e:
            del held[d.sid]
            del decisions[d.sid]
            self.m.errors += 1
            self.log(f"error: hold {d.sid} not written: cannot record it in {self.path} first: {e}")
            return
        try:
            b.set_resource(d.sid, state="stopped", comment=comment, digest=digest)
        except Exception as e:  # noqa: BLE001 - logged, counted, retried next poll
            self.m.errors += 1
            del decisions[d.sid]
            self.log(f"error: hold {d.sid} failed: {e}")
            # Did it land anyway (e.g. a timeout after the write)? If resources.cfg does not carry tierguard's comment,
            # drop the record now; if it cannot be read, the record stays pending and reconcile_held() decides later.
            try:
                if (self._ha_config()[0].get(d.sid) or {}).get("comment") != comment:
                    del held[d.sid]
            except Exception:  # noqa: BLE001
                pass
            return
        held[d.sid]["pending"] = False
        self.m.holds += 1
        self.log(f"hold: {d.sid} ({d.name}, tier {d.tier}{tag}, {fmt_gib(d.mem)}) node {d.node} fenced: "
                 f"{d.reason}; ha-manager set --state stopped")

    def reconcile_held(self, held: dict, ha: dict) -> None:
        """held.json against resources.cfg, every poll (so also right after a start):
        - not HA-managed any more: forget it;
        - a write-ahead record whose comment is not in resources.cfg: the write never landed, drop it;
        - a write-ahead record whose comment is there: the write landed (tierguard stopped before it saved), keep it;
        - still requested stopped: still held;
        - requested started (or anything but stopped) again: restore the previous comment if the comment is still
          tierguard's (re-read with digest, F6), then forget it."""
        b = self.b
        for sid in list(held):
            e = held[sid]
            h = ha.get(sid)
            ours = h is not None and h.get("comment") == e.get("comment")
            if h is None:
                self.log(f"released: {sid} is no longer HA-managed")
                del held[sid]
                continue
            if e.get("pending"):
                if not ours:
                    self.log(f"reconcile: {sid} ({e.get('name')}): the recorded hold never reached resources.cfg; dropped")
                    del held[sid]
                    continue
                e["pending"] = False
                self.log(f"reconcile: {sid} ({e.get('name')}): the hold recorded before a restart is in resources.cfg; "
                         f"kept (previous comment {e.get('prev_comment')!r})")
            if h["state"] == "stopped":
                continue
            if ours and not b.dry_run:
                why, digest = self.recheck_release(sid, e)
                if why:
                    self.m.recheck_skips += 1
                    self.log(f"skip: comment of {sid} not restored now: {why} (re-read just before the write)")
                    if why != "its comment was changed meanwhile" and why != "it is no longer HA-managed":
                        continue  # try again next poll
                else:
                    prev = e.get("prev_comment")
                    try:
                        if prev:
                            b.set_resource(sid, comment=prev, digest=digest)
                        else:
                            b.set_resource(sid, delete_comment=True, digest=digest)
                    except Exception as ex:  # noqa: BLE001
                        self.m.errors += 1
                        self.log(f"error: restoring the comment of {sid} failed: {ex}")
                        continue
            self.log(f"released: {sid} ({e.get('name')}) requested {h['state']} again; "
                     f"{'comment restored' if ours and not b.dry_run else 'comment left as it is'}")
            del held[sid]


def write_metrics(path: str, m: Metrics) -> None:
    if not path:
        return
    d = os.path.dirname(path) or "."
    if not os.path.isdir(d):
        return
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tierguard.")
    with os.fdopen(fd, "w") as f:
        f.write(m.text())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


# ---------------------------------------------------------------- CLI

def _log(line: str) -> None:
    print(line, flush=True)  # systemd: one journal line per decision


def _run_parser() -> argparse.ArgumentParser:
    r = argparse.ArgumentParser(prog="tierguard run", add_help=False, exit_on_error=False)
    mode = r.add_mutually_exclusive_group()
    # F9: dry run is the default; only an explicit --enforce writes. --dry-run is still accepted (and is the default).
    mode.add_argument("--enforce", dest="dry_run", action="store_false",
                      help="hold guests (ha-manager set); without it tierguard only logs what it would do")
    mode.add_argument("--dry-run", dest="dry_run", action="store_true", help="the default: log decisions, change nothing")
    r.set_defaults(dry_run=True)
    r.add_argument("--interval", type=float, default=2.0)
    r.add_argument("--max-status-age", type=float, default=MAX_STATUS_AGE,
                   help="act only on a manager_status the CRM wrote less than this many seconds ago (default 30)")
    r.add_argument("--node")
    r.add_argument("--state-dir", default=STATE_DIR)
    r.add_argument("--metrics-file", default=os.environ.get("TIERGUARD_METRICS_FILE", METRICS_FILE))
    r.add_argument("--defaults-file", default=DEFAULTS_FILE,
                   help="the systemd EnvironmentFile; missing or malformed: forced dry run ('' to skip the check)")
    return r


def check_defaults(path: str, dry_run: bool) -> str | None:
    """F9: /etc/default/tierguard must exist and set TIERGUARD_ARGS exactly once, as one double-quoted value that
    parses as `run` arguments, names exactly one of --enforce/--dry-run, and agrees with the mode tierguard was started
    with (systemd passes $TIERGUARD_ARGS on the command line). → None when it is fine, else why it is not."""
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except FileNotFoundError:
        return f"{path} is missing"
    except OSError as e:
        return f"{path} cannot be read: {e}"
    lines = [ln for ln in text.splitlines() if re.match(r"^\s*TIERGUARD_ARGS\s*=", ln)]
    if len(lines) != 1:
        return f"{path} sets TIERGUARD_ARGS {len(lines)} times (must be exactly once)"
    raw = lines[0].split("=", 1)[1].strip()
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"' or '"' in raw[1:-1]:
        return f"{path}: TIERGUARD_ARGS must be one double-quoted value, is {raw!r}"
    try:
        toks = shlex.split(raw[1:-1])
        _run_parser().parse_args(toks)
    except (ValueError, argparse.ArgumentError, SystemExit) as e:
        return f"{path}: TIERGUARD_ARGS does not parse: {e}"
    modes = [t for t in toks if t in ("--enforce", "--dry-run")]
    if len(modes) != 1:
        return f"{path}: TIERGUARD_ARGS must name exactly one of --enforce / --dry-run (names {modes or 'neither'})"
    if (modes[0] == "--dry-run") != dry_run:
        return (f"{path} says {modes[0]} but tierguard was started "
                f"{'without --enforce' if dry_run else 'with --enforce'}")
    return None


def cmd_run(a) -> int:
    node = a.node or socket.gethostname().split(".")[0]
    bad = check_defaults(a.defaults_file, a.dry_run)
    dry_run = a.dry_run or bool(bad)
    if bad:
        _log(f"WARNING: CONFIG INVALID: {bad}. tierguard runs in DRY RUN (holds nothing) until it is fixed: "
             f"reinstall with install.sh --dry-run or --enforce (metric tierguard_config_valid 0)")
    b = RealBackend(node, dry_run)
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    _log(f"tierguard {VERSION} on {node}{' (dry run: logs decisions, changes nothing)' if dry_run else ' (ENFORCING)'}; "
         f"poll every {a.interval} s; manager_status max age {a.max_status_age} s; state {a.state_dir}; "
         f"metrics {a.metrics_file or 'off'}")
    g = Guard(b, a.state_dir, _log, max_status_age=a.max_status_age)
    g.m.config_valid = int(not bad)
    last_err = None
    while not stop:
        try:
            g.poll()
            g.save()
            last_err = None
        except Exception as e:  # noqa: BLE001 - one bad poll must not stop the guard
            g.m.errors += 1
            msg = f"{type(e).__name__}: {e}"
            if msg != last_err:
                _log(f"error: poll failed: {msg}")
            last_err = msg
        try:
            write_metrics(a.metrics_file, g.m)
        except OSError as e:
            _log(f"error: metrics: {e}")
        time.sleep(a.interval)
    return 0


def cmd_status(a) -> int:
    node = a.node or socket.gethostname().split(".")[0]
    b = RealBackend(node, True)
    g = Guard(b, a.state_dir, _log)
    v = g.read_view()
    print(json.dumps({"node": node, "quorate": v.quorate, "master": v.ms.get("master_node"),
                      "manager_status_age_s": v.age, "fresh": v.fresh, "acts": v.is_master,
                      "node_status": v.ms.get("node_status"), "fence_or_recovery": eligible(v.ms),
                      "held": g.state.get("held", {})}, indent=1))
    return 0


def cmd_sim_step(a) -> int:
    first = sys.stdin.readline()
    rest = "" if first.strip().startswith("{") and _complete_json(first) else sys.stdin.read()
    snap = json.loads(first + rest)
    b = SimBackend(a.node, snap, out=sys.stdout, inp=sys.stdin)
    lines = []
    log = b.log if b.interactive else lines.append
    g = Guard(b, a.state_dir, log, max_status_age=a.max_status_age)
    g.poll()
    g.save()
    res = {"actions": b.actions, "log": lines, "metrics": {k: getattr(g.m, k) for k in vars(g.m)}}
    if b.interactive:
        sys.stdout.write(json.dumps({"done": res}) + "\n")
    else:
        json.dump(res, sys.stdout)
    sys.stdout.flush()
    return 0


def _complete_json(text: str) -> bool:
    try:
        json.loads(text)
        return True
    except ValueError:
        return False


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="tierguard", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", parents=[_run_parser()], add_help=True,
                   help="the service (dry run unless --enforce)")
    s = sub.add_parser("status")
    s.add_argument("--node")
    s.add_argument("--state-dir", default=STATE_DIR)
    m = sub.add_parser("sim-step")
    m.add_argument("--node", required=True)
    m.add_argument("--state-dir", required=True)
    m.add_argument("--max-status-age", type=float, default=MAX_STATUS_AGE)
    a = p.parse_args(argv)
    return {"run": cmd_run, "status": cmd_status, "sim-step": cmd_sim_step}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
