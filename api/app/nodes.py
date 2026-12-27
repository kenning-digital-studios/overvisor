# SPDX-License-Identifier: AGPL-3.0-or-later
# Derived in part from pve-ha-manager 5.2.8 (src/PVE/API2/HA/Status.pm, src/PVE/HA: Helpers.pm, NodeStatus.pm,
# Usage.pm, Manager.pm).
# Copyright (C) 2015-2026 Proxmox Server Solutions GmbH <support@proxmox.com>, AGPL-3.0-or-later.
# Modified: re-implemented in Python, 2026-12-18.
"""OPS-01 §2: nodes. Reads with the read token; maintenance mode and node power with the ops token, audited.

Reads:
    GET /api/v1/nodes/{node}/detail       status, disks (with SMART health), subscription, repositories (UI-05: one row
                                          per configured entry, its origin and Proxmox's warnings), updates, network
    GET /api/v1/nodes/{node}/rrd          node RRD (hour, day, week), like the VM charts
    GET /api/v1/nodes/{node}/maintenance  every guest on the node (power state, CPU, memory, uptime, HA state, tier, node
                                          rule, resource affinity) and what maintenance mode does to it, from facts only
                                          (UI-04): the nodes Proxmox's rules allow an HA guest to move to, not a predicted
                                          target; while it moves, the HA manager's real target. `remaining` and `empty`
                                          let the UI follow maintenance until the node has no started HA guest left
Writes (admin, audited):
    PUT  /api/v1/nodes/{node}/maintenance {enable}      PUT nodes/{node}/maintenance (Sys.Modify on /)
    POST /api/v1/nodes/{node}/power {command, confirm, ignore_ha}
                                                        POST nodes/{node}/status (Sys.PowerMgmt on /nodes/{node})

Guard rails for power: the typed node name, the node must be online, the rest of the cluster must stay quorate, and
started HA guests on a node that is not in maintenance mode refuse the request (409 ha_guests_running) unless
`ignore_ha` is set: the UI offers maintenance mode first and waits for the node to empty. On an only node (no cluster,
or a cluster of one: only_member) just the first two apply: no other node keeps a quorum or could take a guest.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Literal

from fastapi import Depends, FastAPI, Request
from pydantic import Field

from . import balance, pveha
from .auth import Identity
from .lxc import UNREADABLE, Containers
from .pve import PveError, PveUnauthorized
from .writes import Strict, WriteRefused

log = logging.getLogger("overvisor.pve")
TIMEFRAMES = ("hour", "day", "week")
DISK_KEYS = ("devpath", "model", "serial", "size", "type", "health", "wearout", "used", "gpt", "mounted", "rpm", "vendor")
NET_KEYS = ("iface", "type", "active", "autostart", "method", "address", "cidr", "gateway", "bridge_ports", "slaves",
            "bond_mode", "vlan-id", "vlan-raw-device", "mtu", "comments")
UPDATE_KEYS = ("Package", "OldVersion", "Version", "Origin", "Priority", "Section")


class MaintenanceBody(Strict):
    """PUT nodes/{node}/maintenance: maintenance-mode enable|disable."""
    enable: bool


class NodePowerBody(Strict):
    """POST nodes/{node}/status: command reboot|shutdown. `confirm` is the node's name (SCOPE decision 5)."""
    command: Literal["reboot", "shutdown"]
    confirm: str | None = Field(default=None, min_length=1, max_length=63)
    ignore_ha: bool = False


REPO_WARNING_KINDS = ("warning", "ignore-pre-upgrade-warning")
REPO_MAX = 200      # entries, errors, unmatched warnings: each list is cut here, its total returned with it
REPO_LIST_MAX = 20  # URIs, suites, components, types and warnings of one entry: likewise, with a total


def _str(v) -> str | None:
    return v if isinstance(v, str) else None


def _strs(v) -> tuple[list[str], int]:
    """(the first REPO_LIST_MAX strings, how many strings there are)."""
    xs = [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
    return xs[:REPO_LIST_MAX], len(xs)


def _index(v) -> int | None:
    """infos[].index is a string in the 9.3.1 apidoc and an integer in the example data: accept both."""
    if isinstance(v, bool):
        return None
    if isinstance(v, float) and v.is_integer():  # JSON 1.0: JavaScript cannot tell it from 1 (e2e mock parity)
        v = int(v)
    if isinstance(v, int):
        return v if -2**31 <= v < 2**31 else None
    if isinstance(v, str) and re.fullmatch(r"[0-9]{1,9}", v):  # ASCII only: str.isdigit() takes "²", int() refuses it
        return int(v)
    return None


def _list(v) -> list:
    """UI-05 re-review 2 R2: a list part of the node detail; anything else is unreadable."""
    if not isinstance(v, list):
        raise TypeError(f"expected a list, got {type(v).__name__}")
    return v


def _dict(v) -> dict:
    """UI-05 re-review 2 R2: a dict part of the node detail; anything else is unreadable."""
    if not isinstance(v, dict):
        raise TypeError(f"expected a dict, got {type(v).__name__}")
    return v


def apt_repositories(r) -> dict:
    """GET nodes/{node}/apt/repositories as the configured state (UI-05): one row per entry of files[].repositories[],
    in Proxmox's order, with its origin and every warning Proxmox attached to that path and index; Proxmox's file
    errors; and the warnings that match no entry. standard-repos is not used: it reports repositories as on that no
    file configures (for example Ceph Squid and Umbrella No-Subscription).

    Never raises on a malformed answer (review F1): a value of the wrong type is treated as absent, and a warning whose
    path is not a string matches no entry. Nothing is dropped silently (review F2): every bounded list comes with its
    total (`entries_total`, `errors_total`, `unmatched_total`; per entry `uris_total`, `suites_total`,
    `components_total`, `types_total`, `warnings_total`)."""
    r = r if isinstance(r, dict) else {}
    infos = [i for i in r["infos"] if isinstance(i, dict)] if isinstance(r.get("infos"), list) else []
    origins: dict[tuple, str] = {}
    warnings: list[tuple[tuple, dict]] = []
    for i in infos:
        key = (_str(i.get("path")), _index(i.get("index")))
        kind = _str(i.get("kind"))
        if kind == "origin" and _str(i.get("message")) is not None and key[0] is not None:
            origins.setdefault(key, i["message"])
        elif kind in REPO_WARNING_KINDS:
            warnings.append((key, {"kind": kind, "message": _str(i.get("message")), "property": _str(i.get("property"))}))
    by_key: dict[tuple, list[dict]] = {}
    for k, w in warnings:
        by_key.setdefault(k, []).append(w)
    entries, seen, total = [], set(), 0
    files = r.get("files") if isinstance(r.get("files"), list) else []
    for f in files:
        if not isinstance(f, dict) or _str(f.get("path")) is None:
            continue
        repos = f.get("repositories") if isinstance(f.get("repositories"), list) else []
        for idx, e in enumerate(repos):
            if not isinstance(e, dict):
                continue
            total += 1
            if len(entries) >= REPO_MAX:
                continue  # counted in entries_total; its warnings stay in unmatched (not in seen)
            key = (f["path"], idx)
            seen.add(key)
            opts = [o for o in e["Options"] if isinstance(o, dict)] if isinstance(e.get("Options"), list) else []
            signed = next((_strs(o.get("Values"))[0] for o in opts if (_str(o.get("Key")) or "").lower() == "signed-by"), [])
            en = e.get("Enabled")
            types, uris, suites, comps = (_strs(e.get(k)) for k in ("Types", "URIs", "Suites", "Components"))
            ws = by_key.get(key, [])
            entries.append({
                "path": f["path"], "index": idx,
                "file_type": _str(f.get("file-type")) or _str(e.get("FileType")) or None,  # re-review N1: "" -> None, as the port
                "enabled": 1 if en is True or (type(en) in (int, float) and en == 1) else 0 if en is False or (type(en) in (int, float) and en == 0) else None,
                "types": types[0], "types_total": types[1], "uris": uris[0], "uris_total": uris[1],
                "suites": suites[0], "suites_total": suites[1], "components": comps[0], "components_total": comps[1],
                "signed_by": " ".join(signed) or None, "origin": origins.get(key),
                "warnings": ws[:REPO_LIST_MAX], "warnings_total": len(ws)})
    unmatched = [{"path": k[0], "index": k[1], **w} for k, w in warnings if k not in seen]
    errs = [x for x in r["errors"] if isinstance(x, dict)] if isinstance(r.get("errors"), list) else []
    errors = [{"path": _str(x.get("path")), "error": _str(x.get("error"))} for x in errs]
    return {"entries": entries, "entries_total": total, "errors": errors[:REPO_MAX], "errors_total": len(errors),
            "unmatched": unmatched[:REPO_MAX], "unmatched_total": len(unmatched)}


def in_maintenance(ha_status: list[dict], node: str) -> bool:
    for e in ha_status:
        if e.get("type") == "lrm" and e.get("node") == node:
            return bool(e.get("maintenance-requested")) or "maintenance" in str(e.get("status", "")).lower()
    return False


def armed_state(ha_status: list[dict]) -> str | None:
    """The `fencing` entry's armed-state (API2/HA/Status.pm:249-270): armed or standby without a disarm request;
    disarming or disarmed (any other value) with one. None: no fencing entry (older PVE)."""
    for e in ha_status:
        if e.get("type") == "fencing":
            return e.get("armed-state") if isinstance(e.get("armed-state"), str) else None
    return None


def ha_disarmed(ha_status: list[dict]) -> bool:
    """Proxmox ignores a maintenance request while a disarm is pending or done (Helpers.pm:76 check_enable_maintenance:
    `$ms->{disarm}`, logged and dropped by Manager.pm:794-796)."""
    state = armed_state(ha_status)
    return state is not None and state not in ("armed", "standby")


# HA manager states that carry a target in its manager status (Usage.pm:128): the endpoint reads that status while
# any service in the cluster is in one of them (review F2: a resource-affinity partner may move between other nodes).
MOVING_STATES = ("migrate", "relocate", "request_start_balance")


def ha_services(ha_status: list[dict]) -> list[dict]:
    return [e for e in ha_status if e.get("type") == "service" and isinstance(e.get("sid"), str)]


def tier_of(tags) -> tuple[int, bool]:
    """The tier-N tag rule (lowest wins; none: tier 1, untagged), as tierguard: app/balance.py tier_of."""
    return balance.tier_of([t for t in re.split(r"[,;\s]+", str(tags or "")) if t])


def cluster_nodes(status: list[dict]) -> list[str]:
    return sorted(e["name"] for e in status if e.get("type") == "node" and isinstance(e.get("name"), str))


def ha_online(status: list[dict], ha_status: list[dict]) -> set[str]:
    """The nodes the HA manager places guests on: online and not in maintenance (NodeStatus.pm:77, state 'online')."""
    return {e["name"] for e in status if e.get("type") == "node" and e.get("online") and isinstance(e.get("name"), str)
            and not in_maintenance(ha_status, e["name"])}


def _sid(r: dict) -> str:
    return f"{'ct' if r.get('type') == 'lxc' else 'vm'}:{r.get('vmid')}"


def _node_rules(sid: str, parsed: dict, compiled, cluster: set[str], names: dict[str, str]) -> list[dict]:
    """The node-affinity rules naming `sid` (Proxmox's own, enabled), and one it inherits through a positive resource
    affinity group (Rules.pm:855). Dropped ones say why; `any_node`: it allows every cluster node at one priority."""
    out = []
    for r in sorted(parsed.values(), key=lambda x: x.order):
        if r.type != "node-affinity":
            continue
        via = []
        if sid not in r.resources:
            group = compiled.positive.get(sid, set())
            if r.id in compiled.dropped_ids or not (set(r.resources) & group) or any(
                    x.type == "node-affinity" and sid in x.resources for x in parsed.values()):
                continue
            via = sorted(set(r.resources) & group)
        nodes = [{"node": n, "priority": p} for n, p in sorted(r.nodes.items(), key=lambda x: (-x[1], x[0]))]
        out.append({"rule": r.id, "affinity": r.affinity, "strict": r.strict, "nodes": nodes,
                    "any_node": r.affinity == "positive" and cluster <= set(r.nodes) and len(set(r.nodes.values())) <= 1,
                    "dropped": r.id in compiled.dropped_ids,
                    "via": [{"sid": s, "name": names.get(s)} for s in via]})
    return out


def _affinity(sid: str, parsed: dict, compiled, names: dict[str, str]) -> list[dict]:
    return [{"rule": r.id, "affinity": r.affinity, "dropped": r.id in compiled.dropped_ids,
             "with": [{"sid": s, "name": names.get(s)} for s in sorted(set(r.resources) - {sid})]}
            for r in sorted(parsed.values(), key=lambda x: x.order)
            if r.type == "resource-affinity" and sid in r.resources]


def plan_maintenance(node: str, ha_status: list[dict], rules: list[dict], resources: list[dict],
                     status: list[dict], manager: dict | None = None, ct_blockers: dict[int, list[str]] | None = None) -> dict:
    """UI-04: every guest on `node` with its HA facts and what maintenance mode on `node` does to it, from facts only:
    an HA guest moves to one of the nodes Proxmox's rules allow (online, not in maintenance; pveha.placement), and
    Proxmox picks which one when it happens: no target is predicted. While the HA manager moves a guest, its real
    target (manager_status service_status) is shown. While HA is disarmed Proxmox ignores maintenance requests, so the
    HA guests stay (review F1).

    LXC-01: a running container that would move restarts (`restart`). With `ct_blockers` ({vmid: [reason]}), one that Proxmox would shut
    down and then not be able to move is `blocked` with those reasons."""
    disarmed = ha_disarmed(ha_status)
    cluster = cluster_nodes(status)
    online = ha_online(status, ha_status) - {node}
    candidates = sorted(online)
    services = ha_services(ha_status)
    by_sid = {e["sid"]: e for e in services}
    ms = (manager or {}).get("manager_status") if isinstance(manager, dict) else None
    sstat = (ms or {}).get("service_status") if isinstance(ms, dict) else None
    sstat = sstat if isinstance(sstat, dict) else {}
    ss = {sid: {"state": e.get("crm_state") or e.get("state"), "node": e.get("node"),
                "target": (sstat.get(sid) or {}).get("target") if isinstance(sstat.get(sid), dict) else None}
          for sid, e in by_sid.items()}
    # One shared port of pve-ha-manager 5.2.8 (app/pveha.py, with N1-01): the user's enabled rules for display, the
    # compiled rules for placement, and the ids of the rules Proxmox drops.
    parsed = {r.id: r for r in pveha.parse_rules(rules) if not r.disabled}
    compiled = pveha.compile_rules(rules, cluster)
    guests = [r for r in resources if r.get("type") in ("qemu", "lxc") and r.get("node") == node
              and isinstance(r.get("vmid"), int)]
    names = {_sid(r): r.get("name") for r in resources if r.get("type") in ("qemu", "lxc")}
    rows = []
    for r in guests:
        sid = _sid(r)
        e = by_sid.get(sid)
        template = bool(r.get("template"))
        running = r.get("status") == "running"
        row = {"vmid": r["vmid"], "sid": sid, "type": r.get("type"), "name": r.get("name"), "template": template,
               "status": r.get("status"), "lock": r.get("lock"), "cpu": r.get("cpu"), "maxcpu": r.get("maxcpu"),
               "mem": r.get("mem"), "maxmem": r.get("maxmem"), "uptime": r.get("uptime"),
               "ha": None, "tier": None, "node_rules": [], "affinity": []}
        if e is None:
            row["on_maintenance"] = {"kind": "template"} if template else \
                {"kind": "stays_running" if running else "stays_stopped"}
            rows.append(row)
            continue
        crm = e.get("crm_state") or e.get("state")
        req = e.get("request_state")
        tier, tagged = tier_of(r.get("tags"))
        # Disarmed in resource mode 'ignore': crm_state stays 'started', Proxmox's own state says 'ignore' (Status.pm:360)
        row.update(ha={"state": e.get("state") if disarmed and e.get("state") else crm, "request_state": req}, tier={"tier": tier, "tagged": tagged},
                   node_rules=_node_rules(sid, parsed, compiled, set(cluster), names),
                   affinity=_affinity(sid, parsed, compiled, names))
        if disarmed and req in ("started", "enabled"):
            om = {"kind": "disarmed"}
        elif crm in MOVING_STATES:  # request_start_balance: Proxmox already chose the target (Manager.pm:1474, F3)
            om = {"kind": "moving", "state": crm, "target": ss[sid]["target"]}
        elif req == "ignored":
            om = {"kind": "stays_running" if running else "stays_stopped"}
        elif req not in ("started", "enabled"):
            om = {"kind": "stays_stopped"}
        elif crm not in ("started", "request_start", None):
            om = {"kind": "stays", "state": crm}  # error, fence, freeze, recovery: the HA manager does not move it
        else:
            targets = pveha.placement(compiled, sid, online, ss)
            om = {"kind": "moves", "targets": targets} if targets else {"kind": "no_target"}
            if targets and r.get("type") == "lxc":
                if why := (ct_blockers or {}).get(r["vmid"]):
                    om = {"kind": "blocked", "blockers": why}
                elif running:
                    row["restart"] = True
        row["on_maintenance"] = om
        rows.append(row)
    rows.sort(key=lambda x: (x["template"], str(x["name"] or "").lower(), x["vmid"]))
    remaining = [e["sid"] for e in services if e.get("node") == node and e.get("request_state") in ("started", "enabled")]
    return {"node": node, "maintenance": in_maintenance(ha_status, node), "guests": rows, "remaining": remaining,
            "empty": not remaining, "candidates": candidates, "armed_state": armed_state(ha_status),
            "disarmed": disarmed, "only_node": only_member(status, node, resources, ha_status)}


def blocked_text(name: str, causes: list[str]) -> str:
    """Why maintenance mode is not turned on because of this container, and what to do."""
    down = "shut it down and keep it down for the whole maintenance."
    ignored = "et its HA state to ignored (it then stays on the node and runs)."
    if causes == [UNREADABLE]:
        return f"{name}: {UNREADABLE}. If it cannot, Proxmox would {down} S{ignored}"
    fix = f"Delete the snapshots, or s{ignored}" if all(c.startswith("Snapshot ") for c in causes) else f"S{ignored}"
    return f"{name} cannot move, because {'; '.join(causes)}. Proxmox would {down} {fix}"


def quorum_after(status: list[dict], node: str) -> tuple[bool, int, int]:
    """(still quorate without `node`, nodes online afterwards, votes needed). One vote per node, as on this cluster."""
    nodes = [e for e in status if e.get("type") == "node"]
    total = next((e.get("nodes") for e in status if e.get("type") == "cluster" and isinstance(e.get("nodes"), int)),
                 len(nodes))
    online_after = sum(1 for e in nodes if e.get("online") and e.get("name") != node)
    need = total // 2 + 1
    return online_after >= need, online_after, need


def only_member(status: list[dict], node: str, resources: list[dict], ha_status: list[dict]) -> bool:
    """PWR-01: `node` is the only node: a standalone one (cluster/status has no `cluster` row) or a cluster of one. A
    member of a larger cluster without its member list (pmxcfs in local mode) answers cluster/status like a standalone
    node: so no resource and no HA row may name another node either."""
    nodes = [e for e in status if e.get("type") == "node"]
    return (len(nodes) == 1 and nodes[0].get("name") == node
            and all(type(e.get("nodes")) is int and e["nodes"] == 1 for e in status if e.get("type") == "cluster")
            and all(not e.get("node") or e["node"] == node for e in [*resources, *ha_status]))


def register(app: FastAPI, o) -> None:
    kit = o.kit
    client = o.client
    cts = Containers(o)

    def check(node: str) -> str:
        return o.node(node)

    async def part(fetch, keep=None):
        try:
            data = await fetch()
        except PveError as e:
            # UI-05 re-review R1: Proxmox's 403 (the read token lacks a privilege) is named apart from a 401 (a wrong
            # token), so the page gives a permission reason only for it. Every other error: its class, as before.
            return {"error": "PveForbidden" if isinstance(e, PveUnauthorized) and e.status == 403 else type(e).__name__}
        if not keep:
            return data
        try:
            return keep(data)
        except Exception:  # noqa: BLE001 — UI-05 review F1: one unreadable answer costs its section, not the page
            log.exception("node detail: could not read one part of the answer")
            return {"error": "Unreadable"}

    @app.get("/api/v1/nodes/{node}/detail")
    async def node_detail(node: str):
        await o.ensure_nodes()
        node = check(node)

        # UI-05 re-review 2 R2: each part checks the type of Proxmox's answer first. A list part that is not a list, or
        # a dict part that is not a dict (a string, a number, null), raises, so part() reports it as "Unreadable",
        # never as an empty table, "0 package updates pending" or a row of dashes.
        def disks(rows):
            return [{k: d.get(k) for k in DISK_KEYS if k in d} for d in _list(rows) if isinstance(d, dict)]

        def network(rows):
            return sorted(({k: n.get(k) for k in NET_KEYS if k in n} for n in _list(rows) if isinstance(n, dict)),
                          key=lambda n: str(n.get("iface")))

        def updates(rows):
            rows = [x for x in _list(rows) if isinstance(x, dict)]
            return {"count": len(rows), "packages": [{k: x.get(k) for k in UPDATE_KEYS if k in x} for x in rows][:200]}

        def subscription(r):
            r = _dict(r)
            return {k: r.get(k) for k in ("status", "level", "productname", "nextduedate", "checktime", "message") if k in r}

        def status(r):
            r = dict(_dict(r))
            if isinstance(r.get("cpuinfo"), dict):
                r["cpuinfo"] = {k: v for k, v in r["cpuinfo"].items() if k != "flags"}
            return r

        async def fetch():
            st, dk, sub, rp, up, net = await asyncio.gather(
                part(lambda: client.get(f"/nodes/{node}/status"), status),
                part(lambda: o.cache.get(f"node_disks:{node}", 300, lambda: client.get(f"/nodes/{node}/disks/list")),
                     lambda r: disks(r.value)),
                part(lambda: client.get(f"/nodes/{node}/subscription"), subscription),
                part(lambda: client.get(f"/nodes/{node}/apt/repositories"), apt_repositories),
                part(lambda: o.cache.get(f"node_updates:{node}", 300, lambda: client.get(f"/nodes/{node}/apt/update")),
                     lambda r: updates(r.value)),
                part(lambda: client.get(f"/nodes/{node}/network"), network))
            return {"status": st, "disks": dk, "subscription": sub, "repositories": rp, "updates": up, "network": net}
        return o.envelope(await o.cached(f"node_detail:{node}", 30, fetch))

    @app.get("/api/v1/nodes/{node}/rrd")
    async def node_rrd(node: str, timeframe: str = "hour"):
        await o.ensure_nodes()
        node = check(node)
        if timeframe not in TIMEFRAMES:
            raise WriteRefused(400, "bad_request", "timeframe must be hour, day or week")
        ttl = 30 if timeframe == "hour" else 300
        return o.envelope(await o.cached(f"node_rrd:{node}:{timeframe}", ttl, lambda: client.get(
            f"/nodes/{node}/rrddata", {"timeframe": timeframe, "cf": "AVERAGE"})))

    async def inputs():
        ha, rules, res, status = await asyncio.gather(
            o.cached("ha_status", 3, lambda: client.get("/cluster/ha/status/current")),
            o.cached("ha_rules", 5, lambda: client.get("/cluster/ha/rules")),
            o.cached("resources", 3, lambda: client.get("/cluster/resources")),
            o.cached("status", 5, lambda: client.get("/cluster/status")))
        return ha.value or [], rules.value or [], res.value or [], status.value or []

    async def with_containers(node, ha, rules, res, status, manager=None, *, show: bool = False) -> dict:
        """The plan, with the reads for the containers that would move (none when there is no such container). One whose snapshots do not answer
        refuses the write (409 `state_unknown`) and is only a row of the plan that is shown."""
        async def stays(vmid: int, name: str, targets: list[str]) -> list[str]:
            try:
                return await cts.stays(node, vmid, name, targets)
            except WriteRefused:
                if show:
                    return [UNREADABLE]
                raise

        plan = plan_maintenance(node, ha, rules, res, status, manager)
        to = {g["vmid"]: (g["name"] or f"CT{g['vmid']}", g["on_maintenance"]["targets"]) for g in plan["guests"]
              if g["type"] == "lxc" and g["on_maintenance"]["kind"] == "moves"}
        found = dict(zip(to, await asyncio.gather(*(stays(v, *what) for v, what in to.items()))))
        return plan_maintenance(node, ha, rules, res, status, manager, found) if any(found.values()) else plan

    @app.get("/api/v1/nodes/{node}/maintenance")
    async def maintenance_plan(node: str):
        await o.ensure_nodes()
        node = check(node)
        ha, rules, res, status = await inputs()
        manager = None
        # Targets are only in the HA manager's status: read it (the HA page's 5 s cached read, once per request, never
        # per guest) while any service in the cluster is moving: a resource-affinity partner moving between two other
        # nodes changes where this node's guests may go (review F2).
        if any((e.get("crm_state") or e.get("state")) in MOVING_STATES for e in ha_services(ha)):
            try:
                manager = (await o.cached("ha_manager", 5, lambda: client.get("/cluster/ha/status/manager_status"))).value
            except PveError:
                manager = None
        plan = await with_containers(node, ha, rules, res, status, manager, show=True)
        return {"data": plan, "fetched_at": kit.ctx.wall(),
                "stale": False}

    @app.put("/api/v1/nodes/{node}/maintenance")
    async def maintenance(request: Request, node: str, body: MaintenanceBody, who: Identity = Depends(kit.write_gate)):
        await o.ensure_nodes()
        node = check(node)

        async def run(rec):
            o.invalidate("ha_status", "ha_rules", "resources", "status")
            ha, rules, res, status = await inputs()
            if not any(e.get("type") == "node" and e.get("name") == node and e.get("online") for e in status):
                raise WriteRefused(409, "offline", f"{node} is offline")
            if body.enable:
                plan = await with_containers(node, ha, rules, res, status)
                if not plan["candidates"]:
                    raise WriteRefused(409, "no_target", "No other online node outside maintenance mode could take its "
                                                         "HA guests")
                # Proxmox moves the guests by itself once maintenance is on, and Overvisor cannot leave one out. A container that cannot
                # move is shut down once and stays down until maintenance is off, while HA tries the move every 10 s (seen on a real
                # cluster).
                if blocked := [g for g in plan["guests"] if g["on_maintenance"]["kind"] == "blocked"]:
                    raise WriteRefused(409, "migrate_blocked", " ".join(blocked_text(g["name"], g["on_maintenance"]["blockers"]) for g in blocked),
                                       blockers=[f"{g['name']}: {b}" for g in blocked for b in g["on_maintenance"]["blockers"]],
                                       sids=[g["sid"] for g in blocked])
            await o.ops.call(rec, "PUT", f"/nodes/{node}/maintenance",
                             {"maintenance-mode": "enable" if body.enable else "disable"})
            return 200, {"ok": True}
        out = await kit.audited(request, who, {"node": node}, body.model_dump(), run)
        o.invalidate("ha_status", "node_detail")
        return out

    @app.post("/api/v1/nodes/{node}/power")
    async def node_power(request: Request, node: str, body: NodePowerBody, who: Identity = Depends(kit.write_gate)):
        await o.ensure_nodes()
        node = check(node)

        async def run(rec):
            if body.confirm != node:
                raise WriteRefused(409, "confirm_mismatch", f"Type the node's name ({node}) to confirm")
            o.invalidate("ha_status", "resources", "status")
            ha, _rules, res, status = await inputs()
            if not any(e.get("type") == "node" and e.get("name") == node and e.get("online") for e in status):
                raise WriteRefused(409, "offline", f"{node} is offline")
            alone = only_member(status, node, res, ha)  # PWR-01: no other node keeps a quorum or could take the HA guests
            ok, after, need = quorum_after(status, node)
            if not ok and not alone:
                raise WriteRefused(409, "quorum", f"Without {node} only {after} node(s) stay online and the cluster needs "
                                                  f"{need} for quorum: refused")
            running = [e["sid"] for e in ha_services(ha) if e.get("node") == node
                       and e.get("request_state") in ("started", "enabled")]
            # Review L1: maintenance must have emptied the node (what the maintenance plan calls `remaining`), not
            # merely been requested; ignore_ha stays the explicit override.
            if running and not body.ignore_ha and not alone:
                if in_maintenance(ha, node):
                    raise WriteRefused(409, "still_moving",
                                       f"Maintenance mode is on but HA has not moved everything off {node} yet: "
                                       f"{', '.join(running)}. Wait until the node is empty", sids=running)
                raise WriteRefused(409, "ha_guests_running",
                                   f"Started HA guests run on {node}: {', '.join(running)}. Turn on maintenance mode "
                                   "first and wait until they have moved", sids=running)
            await o.ops.call(rec, "POST", f"/nodes/{node}/status", {"command": body.command})
            return 200, {"ok": True}
        return await kit.audited(request, who, {"node": node}, body.model_dump(exclude_none=True), run)


__all__ = ["register", "plan_maintenance", "quorum_after", "in_maintenance"]
