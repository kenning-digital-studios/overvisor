# SPDX-License-Identifier: AGPL-3.0-or-later
# Derived in part from pve-ha-manager 5.2.8 (src/PVE/HA/Manager.pm, src/PVE/API2/HA/Status.pm).
# Copyright (C) 2015-2026 Proxmox Server Solutions GmbH <support@proxmox.com>, AGPL-3.0-or-later.
# Modified: re-implemented in Python, 2026-12-17 and 2026-12-18.
"""N1-01 §D: the cluster's real balance state under its current Proxmox CRS settings. Pure functions plus a small
in-memory sample history; app/clusterview.py reads Proxmox and the sampler loop feeds the history.

The only source of truth is Proxmox's balancer, pve-ha-manager 5.2.8 (c86bca4, PVE 9.3.1); the files are in
docs/reference/pve-ha-manager-5.2.8/ and the line numbers below are theirs. Manager.pm:
  * manage() (1088-1186) calls load_balance() once per CRM round (CRM.pm 361-417: at most one per 10 s) unless HA is
    disarmed (1176-1186) or the master is not operational (1100-1103).
  * load_balance() (231-300) returns *without touching its hold counter* while auto-rebalance is off (237), the mode
    is not static/dynamic (238), any HA resource migrates or relocates or has such a command queued (239, 682-694), or
    threshold and margin are both 0 (245-253).
  * Otherwise imbalance ≤ threshold resets the counter (260-262); above it the counter counts, and on the
    hold-duration-th round it is reset and a move is evaluated (263-267), whether or not one is found.
  * The counter lives only in the Manager object (76): a new CRM master starts it at 0.
  * The move: the best (bruteforce) or TOPSIS-chosen (269-275) single move of a bundle in Proxmox's movable set
    (app/pveha.py), made only if it lowers the imbalance by at least `margin` of its current value (283-284).
  * A node in maintenance is not online (NodeStatus.pm 77-88): it is no target and not in the imbalance, but it does
    not stop the balancer. An HA service in `error` is not started, so it is not movable (147-155): no blocker either.

The measured hold restarts exactly when Proxmox's counter can: every sample records whether a round could not count
(HA motion, disarm, auto-rebalance off or a mode without balancer or threshold = margin = 0, no working master) and
which node was the CRM master; the measured run ends at such a sample or at a change of master, as it ends at a dip.

States (one, always with its reason):
  Balanced     (green)   imbalance ≤ threshold.
  Rebalancing  (neutral) an HA migration is running, or the imbalance has been above the threshold for less than the
                         hold time + 1 min since Proxmox's counter last (re)started, as measured by Overvisor.
  Uneven       (amber)   imbalance > threshold and something really blocks Proxmox's balancer: each with Why and Fix.
  Unknown      (neutral) the settings or the imbalance cannot be read, or the samples do not cover the hold time yet
                         (after a restart or a gap: a gap is never assumed to be "above" or "below").
"""
from __future__ import annotations

import re
from collections import deque

from . import pveha

ROUND_S = 10                  # one CRM round (CRM.pm 361-417: work, then sleep until start + 10 s)
GAP_S = 2.5 * ROUND_S         # samples further apart than this are a gap
GRACE_S = 60                  # after the hold time, Proxmox gets one more minute to start its move
MIGRATION_SLOW_S = 10 * 60    # an HA migration running (or queued) longer than this blocks balancing
KEEP_MIN_S = 75 * 60          # history kept: at least this, and at least hold + 2 min (review L6)
GiB = 2**30
COLOURS = {"Balanced": "green", "Rebalancing": "neutral", "Uneven": "amber", "Unknown": "neutral"}
PAUSES = ("motion", "disarm", "inactive", "nomaster")  # a round in which Proxmox's counter cannot count


class Run(dict):
    """History.run()'s answer: a plain dict ({above, start, known, last}, plus {counter, nothing_at} when the hold is
    given) that also remembers its History, so that state() can record what it sees in the round it judges (see
    History.note) and measure again with the hold in force."""
    history: "History | None" = None
    threshold: float = 0.0


class History:
    """The HA manager's imbalance (percent, or None when the read failed) sampled every round, in memory only: after a
    restart the state is Unknown until the samples cover the hold time (at most hold + 1 min).

    `samples` is [(t, pct)]; `flags[t]` holds what was seen in that round: the pauses (PAUSES), `unknown` (the CRS
    settings could not be read, so whether Proxmox counted is not known) and `master`."""

    def __init__(self, keep_s: float = KEEP_MIN_S):
        self.keep_s = keep_s
        self.samples: deque[tuple[float, float | None]] = deque()
        self.flags: dict[float, dict] = {}

    def keep_for(self, hold_s: float) -> None:
        """Keep at least hold + 2 min (review L6: Proxmox has no maximum hold)."""
        self.keep_s = max(KEEP_MIN_S, float(hold_s or 0) + 2 * 60)

    def add(self, t: float, pct: float | None, flags: dict | None = None) -> None:
        if self.samples and t <= self.samples[-1][0]:
            if flags and t == self.samples[-1][0]:
                self.note(t, flags)
            return  # never out of order (two readers in the same second)
        self.samples.append((t, pct))
        if flags:
            self.note(t, flags)
        while self.samples and self.samples[0][0] < t - self.keep_s:
            old, _ = self.samples.popleft()
            self.flags.pop(old, None)

    def note(self, t: float, flags: dict) -> None:
        """Add what was seen in the round sampled at `t`: pauses are or-ed, the master kept from the first reader."""
        if not any(s[0] == t for s in reversed(self.samples)):
            return
        f = self.flags.setdefault(t, {})
        for k in PAUSES + ("unknown",):
            if flags.get(k):
                f[k] = True
        if flags.get("master") and not f.get("master"):
            f["master"] = flags["master"]

    def _paused(self, t: float) -> bool:
        f = self.flags.get(t) or {}
        return any(f.get(k) for k in PAUSES)

    def run(self, threshold: float, hold_rounds: float | None = None) -> Run:
        """Proxmox's hold counter, replayed from the samples (Manager.pm load_balance 231-300, re-review R1).

        Per sample, oldest first:
          * a failed read, a gap or unknown CRS settings: what Proxmox counted is not known from here on
            (`known` False, the counter a lower bound from 0);
          * a new CRM master: the counter is 0 (Manager.pm 76), known;
          * a paused round (motion, disarm, balancer off or 0/0, no working master): the counter is frozen
            (237-253, 1100-1103, 1176-1186), neither raised nor reset. While the counter is not known, a motion
            restarts the lower bound instead: it may have been a balancer move, which follows a reset;
          * at or below the threshold: the counter is 0 (260-262), known;
          * above: the counter counts; when it reaches the hold Proxmox evaluates a move and resets it (263-267).

        {"above", "start" (the first counted sample since the counter was last reset by a dip or a new master, or
        since what came before is not known), "known", "last"}; with `hold_rounds` also "counter" (Proxmox's counter
        now) and "nothing_at" (the round of the first of the evaluations in a row that found nothing: no motion right
        after it, and no pause since; None if the last evaluation moved a guest or there was none)."""
        out = Run(self._run(threshold, hold_rounds))
        out.history, out.threshold = self, threshold
        return out

    def _run(self, threshold: float, hold: float | None) -> dict:
        if not self.samples:
            return {"above": None, "start": None, "known": False, "last": None}
        last_t, last = self.samples[-1]
        if last is None:
            return {"above": None, "start": None, "known": False, "last": last_t}
        if last <= threshold:
            return {"above": False, "start": None, "known": True, "last": last_t}
        count, known, start, master, prev = 0, False, None, None, None
        nothing_at = pending = None

        def reset(is_known: bool):
            nonlocal count, known, start, nothing_at, pending
            count, known, start, nothing_at, pending = 0, is_known, None, None, None
        for t, pct in self.samples:
            f = self.flags.get(t) or {}
            gap = prev is not None and t - prev > GAP_S
            prev = t
            if pct is None or f.get("unknown") or gap:
                reset(False)
                master = None
                if pct is None or f.get("unknown"):
                    continue
            m = f.get("master")
            if m and master and m != master:
                reset(True)
            master = m or master
            if self._paused(t):
                pending = nothing_at = None  # the evaluation before it is no longer "found nothing, nothing since"
                if f.get("motion") and not known:
                    count = 0
                continue
            if pct <= threshold:
                reset(True)
                continue
            if pending is not None:  # the round after an evaluation is not a motion: it found nothing
                nothing_at = nothing_at if nothing_at is not None else pending
                pending = None
            start = t if start is None else start
            count += 1
            if hold and count >= hold:
                count, pending = 0, t
        if pending is not None:  # the evaluation is the last round: no motion seen yet
            nothing_at = nothing_at if nothing_at is not None else pending
        out = {"above": True, "start": start if start is not None else last_t, "known": known, "last": last_t}
        if hold is not None:
            out.update(counter=count, nothing_at=nothing_at)
        return out


# ---- reading Proxmox's answers ----

IMBALANCE_RE = re.compile(r"load imbalance:\s*([0-9]+(?:\.[0-9]+)?)\s*%")


def imbalance_pct(ha_status, manager) -> float | None:
    """The HA manager's live imbalance in percent: manager_status.imbalance (a fraction, written every round by
    flush_master_status, Manager.pm 308-319), else the master's status line ("… (load imbalance: 8.4%)", printed with
    one decimal, API2/HA/Status.pm 225-226). Not rounded (review F10): the fraction × 100, only float noise removed."""
    ms = manager.get("manager_status") if isinstance(manager, dict) else None
    v = ms.get("imbalance") if isinstance(ms, dict) else None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return round(float(v) * 100, 9)
    for x in ha_status or []:
        if isinstance(x, dict) and x.get("type") == "master":
            m = IMBALANCE_RE.search(str(x.get("status") or ""))
            if m:
                return float(m[1])
    return None


def _ms(manager) -> dict:
    ms = manager.get("manager_status") if isinstance(manager, dict) else None
    return ms if isinstance(ms, dict) else {}


def _sid_vmid(sid) -> int | None:
    kind, _, num = str(sid or "").partition(":")
    return int(num) if kind in ("vm", "ct") and num.isdigit() else None


def service_states(ha_status, manager) -> dict[str, dict]:
    """Proxmox's service status `ss` (Manager.pm `$self->{ss}`): manager_status.service_status (state, node, target,
    cmd), with the state and node of /cluster/ha/status/current's service rows on top (the same table, as the API
    prints it)."""
    ss: dict[str, dict] = {}
    for sid, s in (_ms(manager).get("service_status") or {}).items():
        if isinstance(s, dict):
            ss[str(sid)] = {k: s.get(k) for k in ("state", "node", "target", "cmd")}
    for x in ha_status or []:
        if isinstance(x, dict) and x.get("type") == "service" and x.get("sid"):
            d = ss.setdefault(str(x["sid"]), {})
            d["state"] = x.get("state") if x.get("state") is not None else d.get("state")
            d["node"] = x.get("node") or d.get("node")
    return ss


def moving(ss: dict[str, dict]) -> list[str]:
    """Manager.pm 682-694 any_resource_motion_queued_or_running: the sids that migrate or relocate, or have such a
    command queued."""
    out = []
    for sid, s in sorted(ss.items()):
        cmd = s.get("cmd")
        if s.get("state") in pveha.MOVING or (isinstance(cmd, list) and cmd and cmd[0] in pveha.MOVING):
            out.append(sid)
    return out


def _master_row(ha_status) -> dict | None:
    return next((x for x in ha_status or [] if isinstance(x, dict) and x.get("type") == "master"), None)


def master_stale(ha_status) -> bool:
    """The master line says "old timestamp - dead?": the answering node found the CRM master's timestamp more than
    30 s behind its own clock (API2/HA/Status.pm 20-31, 204-208). One clock, Proxmox's: no skew between Overvisor's
    host and the nodes can make it false (review L7)."""
    row = _master_row(ha_status)
    return bool(row) and "old timestamp" in str(row.get("status") or "")


def disarmed(ha_status, manager) -> bool:
    """manage() skips load_balance() while ms->{disarm} is set, disarming or disarmed (Manager.pm 1176-1186)."""
    fencing = next((x for x in ha_status or [] if isinstance(x, dict) and x.get("type") == "fencing"), {})
    return bool(_ms(manager).get("disarm")) or fencing.get("armed-state") in ("disarmed", "disarming")


def inactive(crs: dict | None) -> bool:
    """load_balance() returns before its counter (Manager.pm 237-238, 245-253)."""
    if not isinstance(crs, dict) or crs.get("mode") is None:
        return False  # unknown: not assumed
    ar = crs.get("auto_rebalance") or {}
    if not ar.get("enabled") or crs.get("mode") not in ("static", "dynamic"):
        return True
    return float(ar.get("threshold_pct") or 0) <= 0 and float(ar.get("margin_pct") or 0) <= 0


def round_flags(*, crs=None, ha_status=None, manager=None, quorate=None) -> dict:
    """What one round shows about Proxmox's hold counter (History.note): the pauses and the master node."""
    ms = _ms(manager)
    master = ms.get("master_node") or (_master_row(ha_status) or {}).get("node")
    return {"motion": bool(moving(service_states(ha_status, manager))),
            "disarm": disarmed(ha_status, manager),
            "inactive": inactive(crs),
            "nomaster": quorate is False or (manager is not None and not master) or master_stale(ha_status),
            # re-review R2: settings not read (after a restart, or a failed read): whether Proxmox counted is unknown
            "unknown": not isinstance(crs, dict) or crs.get("mode") is None,
            "master": master}


# ---- text ----

def _mins(s: float) -> str:
    if s < 60:
        return f"{s:.0f} s"
    m = s / 60
    return f"{m:.0f} min" if abs(m - round(m)) < 0.05 or m >= 10 else f"{m:.1f} min"


def _of(above_s: float, hold_s: float) -> str:
    """"2 of 5 min" (whole minutes passed), or "40 of 50 s" for a hold under a minute."""
    if hold_s >= 60:
        return f"{int(above_s // 60)} of {_mins(hold_s)}"
    return f"{above_s:.0f} of {hold_s:.0f} s"


def _gib(b: float) -> str:
    """Exact enough (review L4): a whole number as it is, one decimal below 100 GiB, whole GiB from 100."""
    v = b / GiB
    if v == int(v):
        return f"{v:.0f} GiB"
    return f"{v:.1f} GiB" if v < 100 else f"{v:.0f} GiB"


def _pct(v: float) -> str:
    return f"{v:.1f} %"


def settings_text(crs: dict) -> str | None:
    """"Auto-rebalance on · dynamic · threshold 10 % · margin 10 % · hold 30 rounds (5 min)"."""
    if not isinstance(crs, dict) or crs.get("mode") is None:
        return None
    ar = crs.get("auto_rebalance") or {}
    if not ar.get("enabled"):
        return f"Auto-rebalance off · {crs['mode']}"
    return (f"Auto-rebalance on · {crs['mode']} · threshold {ar['threshold_pct']:g} % · margin {ar['margin_pct']:g} % · "
            f"hold {ar['hold_rounds']:g} rounds ({_mins(ar['hold_rounds'] * ROUND_S)})")


# ---- the movable set (for "Proxmox started no move") ----

def _auto(ha_resources, ha_status) -> dict[str, bool]:
    """Each HA resource's auto-rebalance: 1 unless set to 0 (Config.pm 121)."""
    auto: dict[str, bool] = {}
    for r in list(ha_resources or []) + [x for x in ha_status or [] if isinstance(x, dict) and x.get("type") == "service"]:
        if isinstance(r, dict) and r.get("sid") and str(r["sid"]) not in auto:
            auto[str(r["sid"])] = r.get("auto-rebalance") not in (0, "0", False)
    return auto


def limits(*, ss: dict[str, dict], auto: dict[str, bool], compiled: pveha.Compiled, online: set[str],
           resources: list[dict], hostpci: set[int]) -> tuple[list[dict], list[dict]]:
    """Proxmox's candidates (Manager.pm 195-229, ported in app/pveha.py) and, per node, every running guest that is
    not among them with the exact reason: not HA, an HA state other than started, auto-rebalance off, kept with a
    partner that cannot move or runs elsewhere, or no target node (with the rules or partners that take them)."""
    explain: dict[str, dict] = {}
    cands = pveha.candidates(ss, auto, compiled, online, explain)
    running = {r["vmid"]: r for r in resources if r.get("type") in ("qemu", "lxc") and r.get("status") == "running"
               and not r.get("template") and isinstance(r.get("vmid"), int)}
    names = {f"{'vm' if r['type'] == 'qemu' else 'ct'}:{v}": str(r.get("name") or v) for v, r in running.items()}
    mem = {f"{'vm' if r['type'] == 'qemu' else 'ct'}:{v}": float(r.get("maxmem") or 0) for v, r in running.items()}
    out: dict[str, dict] = {}

    def row(node):
        return out.setdefault(node, {"node": node, "not_ha": [], "ha_state": [], "auto_off": [], "kept_with": [],
                                     "no_target": []})
    for v, r in sorted(running.items(), key=lambda kv: (-(kv[1].get("maxmem") or 0), kv[0])):
        sid = f"{'vm' if r['type'] == 'qemu' else 'ct'}:{v}"
        item = {"vmid": v, "sid": sid, "name": names[sid], "mem": mem[sid]}
        node = (ss.get(sid) or {}).get("node") or r.get("node")
        if sid not in ss:
            row(node)["not_ha"].append({**item, "passthrough": v in hostpci})
            continue
        e = explain.get(sid)
        if e is None:
            continue  # movable (in a candidate bundle)
        if e["why"] == "state":
            row(node)["ha_state"].append({**item, "state": e.get("state")})
        elif e["why"] == "auto_off":
            row(node)["auto_off"].append(item)
        elif e["why"] in ("partner_auto_off", "partner_moving", "partner_elsewhere"):
            p = e["partner"]
            row(node)["kept_with"].append({**item, "partner": names.get(p, p), "why": e["why"], "rules": e["rules"],
                                           "partner_node": e.get("node")})
        elif e["why"] == "no_target" and e["leader"] == sid:
            members = [m for m in e["members"]]
            row(node)["no_target"].append({**item, "name": " + ".join(names.get(m, m) for m in members),
                                           "mem": sum(mem.get(m, 0.0) for m in members), "rules": e["rules"],
                                           "members": members})
    keys = ("not_ha", "ha_state", "auto_off", "kept_with", "no_target")
    return cands, [out[n] for n in sorted(out) if any(out[n][k] for k in keys)]


def _limits_text(rows: list[dict]) -> list[str]:
    lines = []
    for r in rows:
        parts = []
        if r["not_ha"]:
            parts.append("not HA: " + ", ".join(f"{x['name']} {_gib(x['mem'])}" for x in r["not_ha"]))
        for x in r["ha_state"]:
            parts.append(f"{x['name']} {_gib(x['mem'])} is in HA state {x['state']}")
        if r["auto_off"]:
            parts.append("auto-rebalance off: " + ", ".join(f"{x['name']} {_gib(x['mem'])}" for x in r["auto_off"]))
        for x in r["kept_with"]:
            how = {"partner_auto_off": "which has auto-rebalance off", "partner_moving": "which is moving",
                   "partner_elsewhere": f"which runs on {x['partner_node']}"}[x["why"]]
            rules = f" ({', '.join(x['rules'])})" if x["rules"] else ""
            parts.append(f"{x['name']} {_gib(x['mem'])} is kept with {x['partner']}{rules}, {how}")
        if r["no_target"]:
            parts.append("; ".join(f"{x['name']} {_gib(x['mem'])} has no other node" for x in r["no_target"])
                         + (f" ({', '.join(sorted({w for x in r['no_target'] for w in x['rules']}))})"
                            if any(x["rules"] for x in r["no_target"]) else " (no other node is online)"))
        lines.append(f"{r['node']}: " + "; ".join(parts))
    return lines


def _fixes(rows: list[dict], margin: float | None, ct_blockers: dict[str, list[str]] | None = None,
           cands: list[dict] | None = None) -> list[str]:
    """What the operator can do. LXC-01: a running container restarts when it moves, so it is named only when there is no VM to name, with
    that said, and only when `ct_blockers` ({"ct:<vmid>": [why it cannot move]}) knows that nothing blocks its move."""
    restarts = " (container: restarts)"
    is_ct = lambda x: any(m.startswith("ct:") for m in x.get("members") or [x["sid"]])  # noqa: E731
    named = [x for r in rows for x in [*r["auto_off"], *(y for y in r["not_ha"] if not y["passthrough"]), *r["no_target"]]]
    vms = any(not is_ct(x) for x in named)

    def clear(sids) -> bool:
        return all((ct_blockers or {}).get(m) == [] for m in sids if m.startswith("ct:"))

    def offer(x) -> bool:
        return not is_ct(x) or (not vms and clear(x.get("members") or [x["sid"]]))

    def name(x) -> str:
        return x["name"] + (restarts if is_ct(x) else "")
    fixes = []
    candidates = [m for c in cands or [] for m in c["resources"]]
    cts = [m for m in candidates if m.startswith("ct:")]
    ct_only = bool(cts) and len(cts) == len(candidates)
    if margin is not None and (not ct_only or clear(candidates)):  # only when Proxmox has candidates (review F15): the action, no predicted result
        fixes.append(f"Lower the margin (now {margin:g} %) in Balancing settings" + (" (only containers can move: they restart)" if ct_only else
                                                                                     " (HA may pick a container, which restarts)" if cts else ""))
    off = [name(x) for r in rows for x in r["auto_off"] if offer(x)]
    if off:
        fixes.append(f"Allow auto-rebalance on {', '.join(off)}")
    errs = [x["name"] for r in rows for x in r["ha_state"] if x["state"] == "error"]
    if errs:
        fixes.append(f"Clear the HA error state of {', '.join(errs)} (HA view)")
    movable = [name(x) for r in rows for x in r["not_ha"] if not x["passthrough"] and offer(x)]
    if movable:
        fixes.append(f"Add {', '.join(movable[:3])} to HA or move {'it' if len(movable[:3]) == 1 else 'them'} by hand")
    for r in rows:
        for x in r["no_target"]:
            if offer(x):
                fixes.append(f"Allow {name(x)} more nodes in {', '.join(x['rules'])}" if x["rules"]
                             else "Bring another node online")
    return fixes


# ---- the state ----

def state(*, crs: dict | None, imbalance: float | None, run: dict, now: float, quorate: bool | None,
          ha_status: list[dict], manager: dict | None, ha_resources: list[dict] | None, rules: list[dict],
          resources: list[dict], tasks: list[dict] | None, hostpci: set[int], nodes: list[dict],
          ct_blockers: dict[str, list[str]] | None = None) -> dict:
    """The panel's whole content: {state, colour, detail, blockers[], settings, imbalance_pct, threshold_pct, hold_s,
    nodes, last_move, measured}. Every blocker is {code, why, fix}; Uneven always has at least one.

    When `run` comes from History.run, what this round shows (round_flags) is recorded in the sample it judges first,
    and the run is measured again: the hold restarts exactly where Proxmox's counter can."""
    crs = crs if isinstance(crs, dict) else {}
    ar = crs.get("auto_rebalance") or {}
    hist = getattr(run, "history", None)
    if hist is not None and run.get("last") is not None:
        hist.note(run["last"], round_flags(crs=crs, ha_status=ha_status, manager=manager, quorate=quorate))
        hist.keep_for(float(ar.get("hold_rounds") or 0) * ROUND_S)
        run = hist.run(run.threshold, float(ar.get("hold_rounds") or 0) or None)
    out = {"state": "Unknown", "colour": COLOURS["Unknown"], "detail": None, "blockers": [],
           "settings": settings_text(crs), "imbalance_pct": imbalance, "threshold_pct": ar.get("threshold_pct"),
           "hold_s": (ar.get("hold_rounds") or 0) * ROUND_S if ar else None, "nodes": nodes, "last_move": None,
           "measured": {"start": run.get("start"), "known": run.get("known"), "last": run.get("last")}}

    def done(st: str, detail: str | None, blockers: list | None = None) -> dict:
        return {**out, "state": st, "colour": COLOURS[st], "detail": detail, "blockers": blockers or []}

    if crs.get("mode") is None:
        return done("Unknown", "The CRS settings could not be read (/cluster/options)")
    if imbalance is None:
        return done("Unknown", "The HA manager reports no imbalance (no CRM master, or its status could not be read)")
    t = float(ar.get("threshold_pct") if ar.get("threshold_pct") is not None else 30)
    margin = float(ar.get("margin_pct") if ar.get("margin_pct") is not None else 10)
    now_txt = _pct(imbalance)
    if imbalance <= t:  # Manager.pm 260 (unrounded, review F10)
        return done("Balanced", f"{now_txt} · at or below {t:g} %")

    # ---- above the threshold: what stops Proxmox's balancer ----
    blockers: list[dict] = []
    if not ar.get("enabled") or crs.get("mode") not in ("static", "dynamic"):  # Manager.pm 237-238
        why = "Automatic rebalancing is off" if not ar.get("enabled") else \
            f"The scheduler mode is {crs.get('mode')}: it has no balancer"
        blockers.append({"code": "off", "why": why,
                         "fix": "Turn it on in Balancing settings" if not ar.get("enabled") else
                                "Choose static or dynamic mode in Balancing settings"})
    elif t <= 0 and margin <= 0:  # Manager.pm 245-253 (review F7)
        blockers.append({"code": "zero", "why": "Threshold and margin are both 0 %, so Proxmox skips balancing",
                         "fix": "Raise the threshold or the margin above 0 % in Balancing settings"})
    ms = _ms(manager)
    master = _master_row(ha_status)
    if quorate is False:
        blockers.append({"code": "quorum", "why": "The cluster has no quorum: the HA manager does not run",
                         "fix": "Bring the nodes back until the cluster is quorate"})
    if master is None and not ms.get("master_node"):
        blockers.append({"code": "no_master", "why": "There is no CRM master: nothing runs the balancer",
                         "fix": "Check pve-ha-crm on the nodes (systemctl status pve-ha-crm)"})
    elif master_stale(ha_status):
        node = ms.get("master_node") or (master or {}).get("node")
        blockers.append({"code": "stale", "why": f"The CRM master ({node}) has not updated the HA manager's status for "
                                                 "over 30 s (Proxmox: old timestamp): it is not working",
                         "fix": f"Check pve-ha-crm on {node}"})
    if disarmed(ha_status, manager):  # Manager.pm 1176-1186
        blockers.append({"code": "disarmed", "why": "HA is disarmed: the balancer does not run while it is",
                         "fix": "Arm HA again (Cluster view → HA)"})
    ss = service_states(ha_status, manager)
    names = {f"{'vm' if r.get('type') == 'qemu' else 'ct'}:{r['vmid']}": str(r.get("name") or r["vmid"])
             for r in resources if isinstance(r.get("vmid"), int)}
    mig_tasks = [x for x in tasks or [] if isinstance(x, dict) and x.get("type") in ("qmigrate", "vzmigrate", "hamigrate")]
    slow, running = [], []
    for sid in moving(ss):  # Manager.pm 239: the balancer waits while any HA resource moves
        v = _sid_vmid(sid)
        tk = max((x for x in mig_tasks if str(x.get("id")) in (str(v), sid) and not x.get("endtime")),
                 key=lambda x: x.get("starttime") or 0, default=None)
        age = now - tk["starttime"] if tk and isinstance(tk.get("starttime"), (int, float)) else None
        item = {"sid": sid, "name": names.get(sid, sid), "age": age, "upid": (tk or {}).get("upid")}
        (slow if age is not None and age > MIGRATION_SLOW_S else running).append(item)
    for x in slow:
        blockers.append({"code": "migration_slow", "why": f"{x['name']} has been migrating for {_mins(x['age'])}: the "
                                                          "balancer waits until no HA migration runs",
                         "fix": f"See task {x['upid']}" if x["upid"] else f"Check {x['name']}'s migration"})
    if blockers:
        return done("Uneven", f"{now_txt} · above {t:g} %", blockers)
    if running:
        x = running[0]
        return done("Rebalancing", f"{now_txt} · an HA migration is running ({x['name']}"
                                   + (f", {_mins(x['age'])}" if x["age"] is not None else "") + ")")

    # ---- measured: Proxmox's hold counter, replayed from the samples (History.run) ----
    hold_s = float(ar.get("hold_rounds") or 0) * ROUND_S
    above_s = max(0.0, (run.get("last") or now) - (run.get("start") or now)) if run.get("above") else 0.0
    if run.get("above") is not True:
        return done("Unknown", f"{now_txt} · above {t:g} %, not yet measured")
    if "counter" in run:  # the counter itself (re-review R1): paused rounds are frozen, not restarted
        counted_s = max(0, run["counter"] - 1) * ROUND_S
        # time since Proxmox's evaluation that found nothing, one round on (a counter of n is n - 1 rounds of time)
        since = run["last"] - run["nothing_at"] - ROUND_S if run.get("nothing_at") is not None else None
    else:  # a bare {above, start, known, last}: no pause in between, so the counter is the time above
        counted_s = above_s
        since = above_s - hold_s if above_s >= hold_s else None
    if since is None or since < GRACE_S:
        shown = _of(hold_s, hold_s) if since is not None else _of(counted_s, hold_s)
        if run.get("known"):
            return done("Rebalancing", f"{now_txt} · above {t:g} % for {shown}, as measured by Overvisor")
        return done("Unknown", f"{now_txt} · above {t:g} % for at least {_mins(counted_s)} (of {_mins(hold_s)}); "
                               "Overvisor has no samples from before that")

    # ---- Proxmox evaluated a move and made none: its movable set says why ----
    ns = ms.get("node_status") if isinstance(ms.get("node_status"), dict) else {}
    online = {n for n, s in ns.items() if s == "online"} or {n["node"] for n in nodes if n.get("node")}
    cluster_nodes = sorted(ns) or sorted(online)
    compiled = pveha.compile_rules(rules, cluster_nodes)
    cands, rows = limits(ss=ss, auto=_auto(ha_resources, ha_status), compiled=compiled, online=online,
                         resources=resources, hostpci=hostpci)
    lead = f"{now_txt} has stayed above {t:g} % for {_mins(above_s)} and Proxmox started no move: "
    if cands:
        if ar.get("method") == "topsis":  # Manager.pm 273-275 (review F11)
            why = lead + f"Proxmox's chosen move (TOPSIS) did not improve the imbalance by the {margin:g} % margin"
        else:  # Manager.pm 271-272, 283-284: the best move did not reach the margin
            why = lead + (f"no single move lowers it to {_pct(imbalance * (1 - margin / 100))} or less (by the "
                          f"{margin:g} % margin)")
        fixes = _fixes(rows, margin, ct_blockers, cands) or ["Check the guests above in the HA view"]
    else:  # Manager.pm 277-279: no candidate at all
        why = lead + ("there is no HA guest it may move" if ss else "there is no HA guest")
        fixes = _fixes(rows, None, ct_blockers) or (["Add guests to HA"] if not ss else ["Check the guests above in the HA view"])
    return done("Uneven", f"{now_txt} · above {t:g} % for {_mins(above_s)}",
                [{"code": "no_move", "why": why, "limits": rows, "limits_text": _limits_text(rows),
                  "candidates": len(cands), "fix": "; ".join(fixes)}])
