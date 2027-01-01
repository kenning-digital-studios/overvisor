# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPS-01 §6: the activity page's data. Overvisor's audit log (who did what, to what, with what result and task)
merged with the cluster's task history, newest first, filtered and paginated; and the same as CSV.

    GET /api/v1/activity?limit=&cursor=&user=&vmid=&node=&type=&failed=
    GET /api/v1/activity.csv?…same filters (up to 5000 rows)

- Audit rows: the "attempt" and "result" lines of one write, joined by their id. Admins only (the audit log holds
  parameters); viewers get the task history alone and the answer says so (`audit: false`).
- Task rows: `nodes/{node}/tasks` (source all: running ones too) on every online node, read token. A task that
  Overvisor started and that has an audit row is shown once, as the audit row, with the task's status.
- Pagination: `cursor` is the last row's (time, key) of the previous page; the next page has the rows strictly after
  it in (time desc, key desc) order, so rows with the same time are neither repeated nor skipped.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import Response

from .auth import shown_name
from .lxcview import log_line
from .pve import UPID_RE, PveError
from .writes import WriteRefused

CURSOR_RE = re.compile(r"^([0-9]{1,15})~([A-Za-z0-9:._@!-]{1,200})\Z")
USER_RE = re.compile(r"^[A-Za-z0-9._@!+-]{1,128}\Z")
TYPE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}\Z")
MAX_AUDIT_LINES = 200_000  # read at most this many lines per request (the newest first)
CSV_MAX = 5000

# What each audited route did, for people (route template + method → words).
ACTIONS = {
    ("POST", "/api/v1/vms/{node}/{vmid}/power"): "power",
    ("POST", "/api/v1/vms/{node}/{vmid}/snapshots"): "snapshot",
    ("POST", "/api/v1/vms/{node}/{vmid}/snapshots/{name}/rollback"): "rollback",
    ("DELETE", "/api/v1/vms/{node}/{vmid}/snapshots/{name}"): "delete snapshot",
    ("POST", "/api/v1/vms/{node}/{vmid}/backup"): "backup",
    ("POST", "/api/v1/vms/{node}/{vmid}/migrate"): "migrate",
    ("POST", "/api/v1/vms/{node}/{vmid}/move"): "move to another cluster",
    ("PUT", "/api/v1/vms/{node}/{vmid}/options"): "options",
    ("DELETE", "/api/v1/vms/{node}/{vmid}"): "delete VM",
    ("DELETE", "/api/v1/tasks/{node}/{upid}"): "stop task",
    ("POST", "/api/v1/vms/{node}/{vmid}/console"): "console ticket",
    ("WEBSOCKET", "/api/v1/vms/{node}/{vmid}/console/ws"): "console",
    ("PUT", "/api/v1/nodes/{node}/maintenance"): "maintenance mode",
    ("POST", "/api/v1/nodes/{node}/power"): "node power",
    ("POST", "/api/v1/cluster/ha/resources"): "HA add",
    ("PUT", "/api/v1/cluster/ha/resources/{sid}"): "HA change",
    ("DELETE", "/api/v1/cluster/ha/resources/{sid}"): "HA remove",
    ("POST", "/api/v1/cluster/ha/resources/{sid}/migrate"): "HA migrate",
    ("POST", "/api/v1/cluster/ha/resources/{sid}/relocate"): "HA relocate",
    ("POST", "/api/v1/cluster/ha/rules"): "HA rule create",
    ("PUT", "/api/v1/cluster/ha/rules/{rule}"): "HA rule change",
    ("DELETE", "/api/v1/cluster/ha/rules/{rule}"): "HA rule delete",
    ("POST", "/api/v1/cluster/ha/arm"): "HA arm",
    ("POST", "/api/v1/cluster/ha/disarm"): "HA disarm",
    ("POST", "/api/v1/nodes/{node}/storage/{storage}/upload"): "upload",
    ("POST", "/api/v1/nodes/{node}/storage/{storage}/download-url"): "download from URL",
    ("DELETE", "/api/v1/nodes/{node}/storage/{storage}/content"): "delete file",
    ("POST", "/api/v1/vms/{node}/restore"): "restore",
    ("POST", "/api/v1/imports"): "import VM",
    ("POST", "/api/v1/imports/batch"): "import VMs",
    ("POST", "/api/v1/imports/batch#import"): "import VM",
    ("POST", "/api/v1/imports/{job_id}/stop"): "stop import",
    # FW-01 phase 2 (app/fwwrite.py)
    ("PUT", "/api/v1/vms/{node}/{vmid}/firewall/options"): "firewall options",
    ("POST", "/api/v1/vms/{node}/{vmid}/firewall/rules"): "firewall rule add",
    ("PUT", "/api/v1/vms/{node}/{vmid}/firewall/rules/{pos}"): "firewall rule change",
    ("POST", "/api/v1/vms/{node}/{vmid}/firewall/rules/{pos}/move"): "firewall rule move",
    ("DELETE", "/api/v1/vms/{node}/{vmid}/firewall/rules/{pos}"): "firewall rule delete",
    ("POST", "/api/v1/vms/{node}/{vmid}/firewall/aliases"): "firewall alias add",
    ("PUT", "/api/v1/vms/{node}/{vmid}/firewall/aliases/{name}"): "firewall alias change",
    ("DELETE", "/api/v1/vms/{node}/{vmid}/firewall/aliases/{name}"): "firewall alias delete",
    ("POST", "/api/v1/vms/{node}/{vmid}/firewall/ipsets"): "firewall IP set add",
    ("PUT", "/api/v1/vms/{node}/{vmid}/firewall/ipsets/{name}"): "firewall IP set change",
    ("DELETE", "/api/v1/vms/{node}/{vmid}/firewall/ipsets/{name}"): "firewall IP set delete",
    ("POST", "/api/v1/vms/{node}/{vmid}/firewall/ipsets/{name}/entries"): "firewall IP set entry add",
    ("PUT", "/api/v1/vms/{node}/{vmid}/firewall/ipsets/{name}/entries"): "firewall IP set entry change",
    ("DELETE", "/api/v1/vms/{node}/{vmid}/firewall/ipsets/{name}/entries"): "firewall IP set entry delete",
    # FW-01 phase 3 (app/fwcluster.py): the objects of the cluster
    # FW-01 phase 4: the cluster's rules and options, and the way back, which no route starts (app/fwwatch.py)
    ("POST", "/api/v1/firewall/rules"): "cluster firewall rule add",
    ("PUT", "/api/v1/firewall/rules/{pos}"): "cluster firewall rule change",
    ("POST", "/api/v1/firewall/rules/{pos}/move"): "cluster firewall rule move",
    ("DELETE", "/api/v1/firewall/rules/{pos}"): "cluster firewall rule delete",
    ("PUT", "/api/v1/firewall/options"): "cluster firewall options",
    ("POST", "/api/v1/firewall/enable"): "cluster firewall on or off",
    ("TASK", "firewall_undo"): "firewall undo",
    ("POST", "/api/v1/firewall/groups"): "security group add",
    ("PUT", "/api/v1/firewall/groups/{group}"): "security group change",
    ("DELETE", "/api/v1/firewall/groups/{group}"): "security group delete",
    ("POST", "/api/v1/firewall/groups/{group}/rules"): "security group rule add",
    ("PUT", "/api/v1/firewall/groups/{group}/rules/{pos}"): "security group rule change",
    ("POST", "/api/v1/firewall/groups/{group}/rules/{pos}/move"): "security group rule move",
    ("DELETE", "/api/v1/firewall/groups/{group}/rules/{pos}"): "security group rule delete",
    ("POST", "/api/v1/firewall/aliases"): "cluster alias add",
    ("PUT", "/api/v1/firewall/aliases/{name}"): "cluster alias change",
    ("DELETE", "/api/v1/firewall/aliases/{name}"): "cluster alias delete",
    ("POST", "/api/v1/firewall/ipsets"): "cluster IP set add",
    ("PUT", "/api/v1/firewall/ipsets/{name}"): "cluster IP set change",
    ("DELETE", "/api/v1/firewall/ipsets/{name}"): "cluster IP set delete",
    ("POST", "/api/v1/firewall/ipsets/{name}/entries"): "cluster IP set entry add",
    ("PUT", "/api/v1/firewall/ipsets/{name}/entries"): "cluster IP set entry change",
    ("DELETE", "/api/v1/firewall/ipsets/{name}/entries"): "cluster IP set entry delete",
    # each person's own sign-in to Proxmox (app/personpve.py)
    ("GET", "/api/v1/pve-signin/callback"): "sign in to Proxmox",
    ("DELETE", "/api/v1/pve-signin"): "sign out of Proxmox",
    ("GET", "/api/v1/sign-out"): "sign out of Proxmox",
    ("GET", "/api/v1/fresh-signin/callback"): "fresh sign-in",
    ("POST", "/api/v1/cts/{node}/{vmid}/power"): "power",
    ("POST", "/api/v1/cts/{node}/{vmid}/snapshots"): "snapshot",
    ("POST", "/api/v1/cts/{node}/{vmid}/snapshots/{name}/rollback"): "rollback",
    ("DELETE", "/api/v1/cts/{node}/{vmid}/snapshots/{name}"): "delete snapshot",
    ("POST", "/api/v1/cts/{node}/{vmid}/backup"): "backup",
    ("POST", "/api/v1/cts/{node}/{vmid}/migrate"): "migrate",
    ("POST", "/api/v1/cts/{node}/{vmid}/clone"): "clone",
    ("DELETE", "/api/v1/cts/{node}/{vmid}"): "delete container",
    ("POST", "/api/v1/cts/{node}/restore"): "restore",
    ("POST", "/api/v1/cts/{node}/{vmid}/console"): "console ticket",
    ("WEBSOCKET", "/api/v1/cts/{node}/{vmid}/console/ws"): "console",
}


def action_of(method: str, route: str, params: dict | None) -> str:
    base = ACTIONS.get((method, route)) or f"{method} {route.removeprefix('/api/v1')}"
    p = params or {}
    if base == "power" and isinstance(p.get("action"), str):
        return f"power {p['action']}"
    if base == "node power" and isinstance(p.get("command"), str):
        return f"node {p['command']}"
    if base == "maintenance mode" and isinstance(p.get("enable"), bool):
        return "maintenance on" if p["enable"] else "maintenance off"
    return base


def epoch(iso: str) -> float | None:
    try:
        return datetime.fromisoformat(iso).timestamp()
    except (TypeError, ValueError):
        return None


def read_audit(directory, limit_lines: int = MAX_AUDIT_LINES, owns=None) -> list[dict]:
    """One row per audited write: its attempt line joined with its result line (newest files first). CLU-01: `owns`
    (Auditor.owns) keeps only this cluster's lines."""
    rows: dict[str, dict] = {}
    n = 0
    try:
        files = sorted(directory.glob("audit-????-??.jsonl"), reverse=True)
    except OSError:
        return []
    for f in files:
        try:
            lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for raw in reversed(lines):
            n += 1
            if n > limit_lines:
                break
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(e, dict) or not isinstance(e.get("id"), str) or not isinstance(e.get("time"), str):
                continue
            if owns is not None and not owns(e):
                continue
            r = rows.setdefault(e["id"], {"id": e["id"]})
            if e.get("phase") == "attempt":
                r["attempt"] = e
            elif e.get("phase") == "result":
                r["result"] = e
        if n > limit_lines:
            break
    out = []
    for r in rows.values():
        a = r.get("attempt") or r.get("result")
        res = (r.get("result") or {}).get("result") or {}
        t = epoch(a.get("time"))
        if t is None:
            continue
        target = a.get("target") if isinstance(a.get("target"), dict) else {}
        params = a.get("params") if isinstance(a.get("params"), dict) else {}
        status = res.get("status") if isinstance(res.get("status"), int) else None
        row = {
            "key": r["id"], "source": "overvisor", "time": t,
            "user": shown_name(a.get("user") or "-", a.get("oid"), a.get("iss")), "user_id": a.get("oid"), "issuer": a.get("iss"),
            "action": action_of(str(a.get("method")), str(a.get("route")), params), "route": a.get("route"),
            "method": a.get("method"), "target": target, "node": target.get("node"), "vmid": target.get("vmid"),
            "params": params, "http_status": status,
            "status": "unknown" if status is None else "ok" if status < 400 else "failed",
            "detail": log_line(res.get("error")), "upid": res.get("upid"),
        }
        for k in ("duration_s", "closed"):
            if k in res:
                row[k] = res[k]
        if "result" in r and "attempt" in r:
            done = epoch(r["result"].get("time"))
            if done is not None:
                row["finished"] = done
        out.append(row)
    return out


def task_row(t: dict, by: dict[str, str], person: str | None = None) -> dict:
    upid = t.get("upid")
    st = t.get("status")
    status = "running" if st is None and not t.get("endtime") else "ok" if st == "OK" else \
        "warning" if isinstance(st, str) and st.startswith("WARNINGS") else "failed"
    vmid = t.get("id")
    return {"key": upid, "source": "cluster", "time": float(t.get("starttime") or 0), "user": t.get("user") or "-",
            "action": t.get("type"), "task_type": t.get("type"), "node": t.get("node"),
            "vmid": int(vmid) if isinstance(vmid, str) and vmid.isdigit() else None, "target": {"id": vmid} if vmid else {},
            "status": status, "detail": st if status in ("failed", "warning") else None, "upid": upid,
            "finished": t.get("endtime"), "by": (by.get(upid) if isinstance(upid, str) else None) or person}


def order_key(r: dict) -> tuple[int, str]:
    return int(round(r["time"] * 1000)), str(r["key"])


def register(app: FastAPI, o) -> None:
    kit = o.kit
    s = o.settings

    def filters(user, vmid, node, type_, failed) -> dict:
        f: dict[str, Any] = {}
        if user:
            if not USER_RE.fullmatch(user):
                raise WriteRefused(400, "bad_request", "user: letters, digits and . _ @ ! + -")
            f["user"] = user.lower()
        if vmid:
            f["vmid"] = kit.ctx.check_vmid(vmid)
        if node:
            f["node"] = o.node(node)
        if type_:
            if not TYPE_RE.fullmatch(type_):
                raise WriteRefused(400, "bad_request", "type: letters, digits, - and _")
            f["type"] = type_.lower()
        if failed not in (None, "", "0", "1"):
            raise WriteRefused(400, "bad_request", "failed is 0 or 1")
        f["failed"] = failed == "1"
        return f

    def keep(r: dict, f: dict) -> bool:
        if "user" in f and f["user"] not in str(r.get("user", "")).lower() and f["user"] not in str(r.get("by") or "").lower():
            return False
        if "vmid" in f and r.get("vmid") != f["vmid"]:
            return False
        if "node" in f and r.get("node") != f["node"]:
            return False
        if "type" in f:
            t = f["type"]
            task_type = (r.get("task_type") or (r["upid"].split(":")[5] if isinstance(r.get("upid"), str)
                                                 and UPID_RE.fullmatch(r["upid"]) else "")).lower()
            if t != task_type and t not in str(r.get("action", "")).lower():
                return False
        if f.get("failed") and r.get("status") != "failed":
            return False
        return True

    async def tasks(f: dict, until: int | None, limit: int) -> tuple[list[dict], list[dict]]:
        await o.ensure_nodes()
        status = await o.cluster_status()
        nodes = [e["name"] for e in status if e.get("type") == "node" and e.get("online") and isinstance(e.get("name"), str)]
        if "node" in f:
            nodes = [n for n in nodes if n == f["node"]]
        params = {"limit": str(limit), "source": "all"}
        if until is not None:
            params["until"] = str(until)
        if "vmid" in f:
            params["vmid"] = str(f["vmid"])
        if f.get("failed"):
            params["errors"] = "1"
        if "type" in f and re.fullmatch(r"[a-z0-9]{2,32}", f["type"]):
            params["typefilter"] = f["type"]

        async def one(n):
            try:
                return n, await o.client.get(f"/nodes/{n}/tasks", params) or [], None
            except PveError as e:
                return n, [], type(e).__name__
        got = await asyncio.gather(*(one(n) for n in nodes))
        by = kit.ctx.upid_users
        rows = [task_row(t, by, kit.ctx.person_of(t)) for _n, ts, _e in got for t in ts if isinstance(t, dict)]
        errors = [{"node": n, "error": e} for n, _ts, e in got if e]
        return rows, errors

    async def page(request: Request, limit: int, cursor: str | None, f: dict) -> dict:
        who = kit.identity(request)
        after = None
        if cursor:
            m = CURSOR_RE.fullmatch(cursor)
            if not m:
                raise WriteRefused(400, "bad_request", "cursor is the next_cursor of the previous page")
            after = (int(m[1]), m[2])
        until = after[0] // 1000 + 1 if after else None
        task_rows, errors = await tasks(f, until, limit + 50)
        rows: list[dict] = []
        audit_upids: set[str] = set()
        if who.is_admin:
            audit = read_audit(kit.ctx.auditor.dir, owns=kit.ctx.auditor.owns)
            audit_upids = {r["upid"] for r in audit if r.get("upid")}
            task_status = {t["upid"]: t for t in task_rows if t.get("upid")}
            for r in audit:
                t = task_status.get(r.get("upid"))
                if t is not None:
                    r["task_status"] = t["status"]
                    r["task_type"] = t["task_type"]
                    if r["status"] == "ok" and t["status"] in ("running", "failed", "warning"):
                        r["status"] = t["status"]
                        r["detail"] = t.get("detail") or r.get("detail")
            rows += audit
        rows += [t for t in task_rows if not (t.get("upid") in audit_upids and kit.ctx.by_overvisor(t["user"], t["upid"]))]
        rows = [r for r in rows if keep(r, f) and (after is None or order_key(r) < after)]
        rows.sort(key=order_key, reverse=True)
        out = rows[:limit]
        nxt = None
        if len(rows) > limit and out:
            ms, key = order_key(out[-1])
            nxt = f"{ms}~{key}"
        return {"data": out, "next_cursor": nxt, "audit": who.is_admin, "errors": errors,
                "fetched_at": kit.ctx.wall(), "stale": False}

    @app.get("/api/v1/activity")
    async def activity(request: Request, limit: int = 100, cursor: str | None = None, user: str | None = None,
                       vmid: str | None = None, node: str | None = None, type: str | None = None,
                       failed: str | None = None):
        if not 1 <= limit <= 500:
            raise WriteRefused(400, "bad_request", "limit is 1 to 500")
        await o.ensure_nodes()
        return await page(request, limit, cursor, filters(user, vmid, node, type, failed))

    def cell(v: Any) -> str:
        """Plain text for a spreadsheet: a value starting with = + - @ (or a tab/CR) gets a leading ' so it is never
        run as a formula (CSV injection)."""
        text = "" if v is None else v if isinstance(v, str) else json.dumps(v, separators=(",", ":"), sort_keys=True)
        text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
        return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text

    @app.get("/api/v1/activity.csv")
    async def activity_csv(request: Request, user: str | None = None, vmid: str | None = None,
                           node: str | None = None, type: str | None = None, failed: str | None = None):
        await o.ensure_nodes()
        f = filters(user, vmid, node, type, failed)
        rows: list[dict] = []
        cursor = None
        while len(rows) < CSV_MAX:
            p = await page(request, 500, cursor, f)
            rows += p["data"]
            cursor = p["next_cursor"]
            if not cursor:
                break
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\r\n")
        w.writerow(["time_utc", "source", "user", "by", "action", "node", "vmid", "target", "status", "detail", "upid",
                    "params", "user_id", "issuer"])
        for r in rows[:CSV_MAX]:
            when = datetime.fromtimestamp(r["time"], timezone.utc).isoformat(timespec="seconds")
            w.writerow([cell(x) for x in (when, r["source"], r.get("user"), r.get("by"), r.get("action"), r.get("node"),
                                          r.get("vmid"), r.get("target"), r.get("status"), r.get("detail"),
                                          r.get("upid"), r.get("params"), r.get("user_id"), r.get("issuer"))])
        stamp = datetime.fromtimestamp(kit.ctx.wall(), timezone.utc).strftime("%Y%m%d-%H%M")
        return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="overvisor-activity-{stamp}.csv"'})
