# SPDX-License-Identifier: AGPL-3.0-or-later
"""Failover placement for TIER-01: the per-tier N+1 (tierguard's plan) and the HA placement rules the Held-after-failure
view uses. Pure functions, no I/O: app/clusterview.py reads Proxmox and builds the inputs.

N1-01 §D: Overvisor's own balance rating (score, σ, grade, suggestions, its parameters) and the
every-guest N+1 were removed: the Balance panel shows Proxmox's balancer state (app/balancestate.py), and N+1 reaches
the administrator only as the monitoring's ClusterNPlusOneNotMet alerts.

Model (tiers_n_plus_one, held_from): each surviving node's free memory is its total minus the larger of (a) the
CONFIGURED memory (maxmem) of the guests running on it plus NODE_RESERVE (2 GiB, tierguard's fixed reserve) and (b) what
it uses now. A failed node's running HA guests (VMs and containers) go, in tier order and largest first, to the
surviving node with the most free memory that the HA rules allow:
  * node affinity: the highest-priority group of its nodes that has an available node (online, not in HA
    maintenance, not the failed node). Strict: only those; non-strict: those, or ANY available node when none of its
    nodes is available.
  * resource affinity "negative": never on a node that already holds another guest of the rule; "positive": on the
    node that holds a guest of the rule.
An HA guest that cannot move (a raw hostpci/usb device, a disk on node-local storage, tag `pinned`) cannot be recovered.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

GiB = 2**30
NODE_RESERVE = 2 * GiB  # per surviving node, for the host itself (tierguard.RESERVE)
HA_KINDS = {"vm": "qemu", "ct": "lxc"}


# TIER-01: failover priority tiers (Proxmox tags; tierguard/ holds what does not fit). An HA guest without a tier tag
# is tier 1 ("untagged"). N+1 holds when tiers 0 and 1 fit; tier 3 is never restarted after a failure.
TIERS = (0, 1, 2, 3)
DEFAULT_TIER = 1
TIER_RE = re.compile(r"^tier-(\d+)$")
TIER_NAMES = {0: "always restarted", 1: "restarted if room", 2: "restarted if room after tier 1",
              3: "never restarted after a failure"}


def tier_of(tags) -> tuple[int, bool]:
    """Tags → (tier, tagged). No tier tag: (1, False); several: the lowest (Overvisor allows one); tier-N outside
    0–3 is not a tier. The same rule as tierguard.parse_tier (tests/test_tier01.py checks both agree)."""
    found = sorted(int(m[1]) for t in tags or () if (m := TIER_RE.match(str(t).strip().lower())) and int(m[1]) in TIERS)
    return (found[0], True) if found else (DEFAULT_TIER, False)


@dataclass(frozen=True)
class NodeLoad:
    name: str
    online: bool
    mem_used: float
    mem_total: float
    cpu: float  # 0..1, 1-hour average
    cores: int
    maintenance: bool = False  # HA maintenance mode: never a target (review M2)


@dataclass(frozen=True)
class Guest:
    vmid: int
    name: str
    node: str
    mem_used: float = 0.0  # now
    maxmem: float = 0.0  # configured
    cpu: float = 0.0  # 0..1 of its own vCPUs
    cores: int = 1
    ha: bool = False  # HA-managed and requested started
    tags: frozenset[str] = frozenset()
    fixed: str | None = None  # why it cannot move ("pinned", "raw PCI device", "local disk on scratch"), else None
    kind: str = "qemu"
    tier: int = DEFAULT_TIER  # TIER-01
    tier_tagged: bool = False


@dataclass(frozen=True)
class Rules:
    # (vmids, {node: priority}, strict)
    node_affinity: tuple[tuple[frozenset[int], dict, bool], ...] = ()
    apart: tuple[frozenset[int], ...] = ()
    together: tuple[frozenset[int], ...] = ()
    names: dict = field(default_factory=dict)  # frozenset(vmids) -> rule name, for the explanation


def parse_rules(rows: list[dict]) -> Rules:
    """Proxmox's /cluster/ha/rules rows → Rules. Resources are `vm:<id>` or `ct:<id>` (review M3); vmids are unique
    across VMs and containers in a cluster, so both are keyed by id. Disabled rules and anything else are ignored."""
    na, apart, together, names = [], [], [], {}

    def vmids(text) -> frozenset[int]:
        out = set()
        for part in str(text or "").split(","):
            kind, _, num = part.strip().partition(":")
            if kind in HA_KINDS and num.isdigit():
                out.add(int(num))
        return frozenset(out)

    for r in rows or []:
        if not isinstance(r, dict) or r.get("disable") in (1, "1", True):
            continue
        ids = vmids(r.get("resources"))
        if not ids:
            continue
        if r.get("type") == "node-affinity":
            nodes = {}
            for part in str(r.get("nodes") or "").split(","):
                n, _, prio = part.strip().partition(":")
                if n:
                    nodes[n] = int(prio) if prio.isdigit() else 0
            if nodes:
                na.append((ids, nodes, r.get("strict") in (1, "1", True)))
                names[ids] = str(r.get("rule") or "")
        elif r.get("type") == "resource-affinity" and len(ids) > 1:
            (apart if r.get("affinity") == "negative" else together).append(ids)
            names[ids] = str(r.get("rule") or "")
    return Rules(tuple(na), tuple(apart), tuple(together), names)


# ---- placement ----

def _affinity(g: Guest, available: set[str], rules: Rules) -> tuple[set[str] | None, str | None]:
    """The nodes HA may restart `g` on among `available`, by its node-affinity rules (review M4): the highest-priority
    group of the rule's nodes that has an available node; a strict rule allows only that group (none: nowhere), a
    non-strict one falls back to any available node only when none of its nodes is available. (None, None) when no
    rule names `g`. The second value names the rule, for the explanation."""
    allowed: set[str] | None = None
    why = None
    for ids, nodes, strict in rules.node_affinity:
        if g.vmid not in ids:
            continue
        up = {n: p for n, p in nodes.items() if n in available}
        if up:
            top = max(up.values())
            group = {n for n, p in up.items() if p == top}
        else:
            group = set() if strict else set(available)
        allowed = group if allowed is None else allowed & group
        why = rules.names.get(ids) or why
    return allowed, why


def _apart_ok(g: Guest, target: str, where: dict[int, str], rules: Rules) -> bool:
    for ids in rules.apart:
        if g.vmid in ids and any(where.get(o) == target for o in ids if o != g.vmid):
            return False
    return True


def _together_target(g: Guest, where: dict[int, str], rules: Rules, gone: str | None) -> str | None:
    for ids in rules.together:
        if g.vmid in ids:
            for o in ids:
                if o != g.vmid and where.get(o) and where.get(o) != gone:
                    return where[o]
    return None


def free_memory(nodes: list[NodeLoad], guests: list[Guest], reserve: float = NODE_RESERVE) -> dict[str, float]:
    """Per online node: total − max(configured memory of its running guests + reserve, memory used now)."""
    alloc: dict[str, float] = {}
    for g in guests:
        alloc[g.node] = alloc.get(g.node, 0.0) + g.maxmem
    return {n.name: n.mem_total - max(alloc.get(n.name, 0.0) + reserve, n.mem_used) for n in nodes if n.online}


def _why_not(g: Guest, free: dict[str, float], where, rules: Rules, forced: str | None, group: set[str] | None) -> str:
    if not free:
        return "no other node is available"
    if forced and forced not in free:
        return "its positive-affinity partner is on the failed node or a node in maintenance"
    if forced:
        return f"must join its positive-affinity partner on {forced}, which has no room ({fmt_gib(free[forced])} free)"
    if group is not None and not group:
        return "its strict node-affinity rule allows no available node"
    cand = sorted(group) if group is not None else sorted(free)
    apart = [n for n in cand if _apart_ok(g, n, where, rules)]
    if not apart:
        return "resource affinity (apart) rules out every node it may use"
    best = max(apart, key=lambda n: free[n])
    if group is not None and set(group) != set(free):
        return f"node affinity sends it to {', '.join(cand)}; needs {fmt_gib(g.maxmem)}, {best} has {fmt_gib(max(0.0, free[best]))} free"
    return f"needs {fmt_gib(g.maxmem)}, the most free is {fmt_gib(max(0.0, free[best]))} on {best}"


# ---- TIER-01: N+1 per failover tier ----

def tiers_n_plus_one(nodes: list[NodeLoad], guests: list[Guest], rules: Rules,
                     reserve: float = NODE_RESERVE) -> dict:
    """Per failed node, what tierguard would do (tierguard/tierguard.py plan(), the same model as n_plus_one): the
    failed node's running HA guests in tier order (0, 1, 2, 3), largest configured memory first within a tier, each on
    the allowed survivor with the most free memory. Tier 3 is held; a tier-1/2 guest that does not fit is held (stays
    off); a tier-0 guest that does not fit is started anyway (HA overcommits; tierguard alerts) and its memory still
    counts; an HA guest that cannot move cannot be recovered whatever its tier. N+1 holds when every failed node's
    tier-0 and tier-1 guests fit. `reserve`: per surviving node; tierguard's fixed NODE_RESERVE by default."""
    online = [n for n in nodes if n.online]
    free0 = free_memory(nodes, guests, reserve)
    per_node, ok = [], True
    for failed in online:
        others = {n.name: free0[n.name] for n in online if n.name != failed.name and not n.maintenance}
        available = set(others)
        where = {g.vmid: g.node for g in guests}
        ha = sorted((g for g in guests if g.node == failed.name and g.ha), key=lambda g: (g.tier, -g.maxmem, g.vmid))
        rows = []
        for g in ha:
            row = {"vmid": g.vmid, "name": g.name, "tier": g.tier, "tagged": g.tier_tagged, "mem": g.maxmem}
            if g.tier >= 3:
                where[g.vmid] = None
                rows.append({**row, "outcome": "held", "why": "tier 3: never restarted after a failure"})
                continue
            if g.fixed:
                where[g.vmid] = None
                rows.append({**row, "outcome": "cannot", "why": f"HA cannot recover it: {g.fixed}"})
                continue
            forced = _together_target(g, where, rules, failed.name)
            group, _ = _affinity(g, available, rules)
            allowed = [n for n in others if (not forced or n == forced) and (group is None or n in group)
                       and _apart_ok(g, n, where, rules)]
            fits = sorted((n for n in allowed if others[n] >= g.maxmem), key=lambda n: (-others[n], n))
            if fits:
                to = fits[0]
                others[to] -= g.maxmem
                where[g.vmid] = to
                rows.append({**row, "outcome": "restarts", "to": to})
                continue
            why = _why_not(g, others, where, rules, forced, group)
            if g.tier == 0:
                to = min(allowed, key=lambda n: (-others[n], n), default=None)
                if to:
                    others[to] -= g.maxmem
                where[g.vmid] = to
                rows.append({**row, "outcome": "overcommits", "to": to, "why": f"does not fit ({why}); tier 0 starts anyway"})
            else:
                where[g.vmid] = None
                rows.append({**row, "outcome": "held", "why": why})
        tiers = {}
        for t in TIERS:
            mine = [r for r in rows if r["tier"] == t]
            tiers[str(t)] = {"guests": len(mine), "mem": sum(r["mem"] for r in mine),
                             "fit": all(r["outcome"] == "restarts" for r in mine) if t < 3 else None,
                             "off": [r["name"] for r in mine if r["outcome"] in ("held", "cannot")]}
        node_ok = tiers["0"]["fit"] and tiers["1"]["fit"]
        ok = ok and node_ok
        per_node.append({"node": failed.name, "ok": node_ok, "maintenance": failed.maintenance, "guests": rows,
                         "tiers": tiers, "fit_tiers": [t for t in TIERS[:3] if tiers[str(t)]["fit"]],
                         "stay_off": [r for r in rows if r["outcome"] in ("held", "cannot") and r["tier"] >= 2],
                         "free_after": dict(sorted(others.items()))})
    counts = {str(t): sum(1 for g in guests if g.ha and g.tier == t) for t in TIERS}
    untagged = sorted(g.name for g in guests if g.ha and not g.tier_tagged)
    return {"ok": ok, "nodes": per_node, "counts": counts, "untagged": untagged, "names": TIER_NAMES,
            "rule": "N+1 holds when every failed node's tier-0 and tier-1 HA guests restart on the others",
            "summary": tiers_summary(ok, per_node, untagged)}


def _tier_sentence(p: dict) -> str:
    bad = [r for r in p["guests"] if r["tier"] < 2 and r["outcome"] != "restarts"]
    if bad:
        txt = "; ".join(f"{r['name']} (tier {r['tier']}, {fmt_gib(r['mem'])}) "
                        + ("cannot be recovered by HA (" + r["why"].split(": ", 1)[-1] + ")" if r["outcome"] == "cannot"
                           else "starts anyway but overcommits" if r["outcome"] == "overcommits" else "doesn’t fit")
                        for r in bad)
    else:
        txt = f"tiers {', '.join(map(str, p['fit_tiers'])) or 'none'} fit"
    off = [r for r in p["guests"] if r["tier"] >= 2 and r["outcome"] in ("held", "cannot")]
    if off:
        txt += "; stay off: " + ", ".join(f"{r['name']} (tier {r['tier']})" for r in off)
    return f"If {p['node']} fails: {txt}"


def tiers_summary(ok: bool, per_node: list[dict], untagged: list[str]) -> str:
    if not per_node:
        return "No online nodes"
    note = f" ({len(untagged)} HA guest{'s' if len(untagged) != 1 else ''} untagged: counted as tier 1)" if untagged else ""
    if ok:
        off = sorted({r["name"] for p in per_node for r in p["stay_off"]})
        tail = f"; tier 2/3 guests that would stay off in some failure: {', '.join(off)}" if off else \
            "; every tier-2 guest fits too"
        return f"N+1 holds for tiers 0–1: any one node can fail and its tier-0 and tier-1 HA guests restart{tail}{note}"
    bad = [p for p in per_node if not p["ok"]]

    def worst(p):  # the lowest tier that fails, then the most memory that does not restart
        miss = [r for r in p["guests"] if r["tier"] < 2 and r["outcome"] != "restarts"]
        return (min(r["tier"] for r in miss), -sum(r["mem"] for r in miss), p["node"])
    more = f" (and {len(bad) - 1} other node{'s' if len(bad) != 2 else ''})" if len(bad) > 1 else ""
    return f"N+1 fails for tiers 0–1: {_tier_sentence(min(bad, key=worst))}{more}{note}"


def fmt_gib(b: float) -> str:
    v = b / GiB
    return f"{v:.0f} GiB" if v >= 10 or v == int(v) else f"{v:.1f} GiB"
