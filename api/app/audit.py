# SPDX-License-Identifier: AGPL-3.0-or-later
"""The audit log (ACT-01): one JSON line per write attempt before Proxmox is called, and one after with the result.

Lines go to <audit_dir>/audit-YYYY-MM.jsonl (UTC month; a persistent bind mount on shop1) and to stdout. The
"attempt" line is written and flushed to disk before anything is sent to Proxmox; if that fails, the request fails
with 500 and Proxmox is never called (no unaudited writes). A failure to write the "result" line is logged to stderr
and does not undo what Proxmox already did.

Parameters are redacted with the same rule as every API payload (app/redact.py).
"""

from __future__ import annotations

import itertools
import json
import logging
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .auth import shown_name
from .redact import redact

audit_log = logging.getLogger("overvisor.audit")
ops_log = logging.getLogger("overvisor.pve")
log = logging.getLogger("overvisor.clusters")  # legacy-cluster warnings (re-review R7), with the registry check


class AuditError(Exception):
    """The audit line could not be written. The write it was for must not happen."""


def _setup() -> None:
    if not audit_log.handlers:
        h = logging.StreamHandler(sys.stdout)
        h.setFormatter(logging.Formatter("%(message)s"))
        audit_log.addHandler(h)
        audit_log.setLevel(logging.INFO)
        audit_log.propagate = False


@dataclass
class AuditRecord:
    """One write: created by Auditor.begin (the "attempt" line is on disk by then), closed by finish()."""

    auditor: "Auditor"
    id: str
    base: dict
    finished: bool = False
    upids: list[str] = field(default_factory=list)
    itself: bool = False  # Overvisor's own doing, not a person's: only app code says so, never a name or an id
    groups: frozenset[str] | None = field(default=None, repr=False)  # the person's when they asked, for app/personpve.py; in no line

    def checked(self, facts: dict) -> None:
        """FW-01 phase 4: a line between the two others, with what the change was judged by. Raises AuditError: then the change must not happen."""
        if self.finished:
            raise RuntimeError("this record is finished")
        self.auditor._write({**self.base, "phase": "checked", "time": self.auditor._now_iso(), "result": redact(facts)})

    def finish(self, status: int, upid: str | None = None, error: str | None = None, extra: dict | None = None) -> bool:
        """False: the line could not be written."""
        if self.finished:
            return True
        self.finished = True
        result: dict[str, Any] = {"status": status}
        if upid:
            result["upid"] = upid
        if error:
            result["error"] = error[:500]
        if extra:
            result.update(redact(extra))
        try:
            self.auditor._write({**self.base, "phase": "result", "time": self.auditor._now_iso(), "result": result})
        except AuditError:
            ops_log.error("audit: the result line of %s could not be written (the write itself already ran)", self.id)
            return False
        return True


LEGACY_FILE = "legacy-cluster"


def legacy_cluster(directory: str, default_id: str, known=None) -> str:
    """Review L4: the cluster that audit lines without a `cluster` field (written before CLU-01) belong to. It is fixed
    the first time CLU-01 starts, in `<state dir>/legacy-cluster`, so reordering clusters.json later does not move the
    old history to another cluster. If the file cannot be read or written, the current default cluster is used, with
    one warning (re-review R7). `known`: the registry's ids; a file naming none of them (edited by hand, or the entry
    was removed) is not followed: the old lines would belong to no cluster and vanish from /audit and /activity, so
    the default is used, with a warning."""
    path = Path(directory) / LEGACY_FILE

    def checked(value: str) -> str:
        if known is not None and value not in known:
            log.warning("%s names %r, which is not in the cluster registry; lines from before CLU-01 are shown under "
                        "the default cluster %s", path, value[:40], default_id)
            return default_id
        return value

    try:
        value = path.read_text().strip()
        if value:
            return checked(value)
    except FileNotFoundError:
        pass
    except OSError as e:
        log.warning("%s cannot be read (%s); lines from before CLU-01 are shown under the default cluster %s",
                    path, type(e).__name__, default_id)
        return default_id
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        try:
            os.write(fd, (default_id + "\n").encode())
        finally:
            os.close(fd)
    except FileExistsError:
        try:
            return checked(path.read_text().strip() or default_id)
        except OSError:
            return default_id
    except OSError as e:
        log.warning("%s cannot be written (%s); lines from before CLU-01 follow the current default cluster %s until "
                    "it can", path, type(e).__name__, default_id)
    return default_id


class Auditor:
    def __init__(self, directory: str, wall: Callable[[], float] = time.time, *, cluster: str | None = None,
                 default_cluster: str | None = None, seq=None, issuer: str = ""):
        """CLU-01: one Auditor per cluster, all writing the same files. `cluster` goes on every line it writes; lines
        written before CLU-01 have none and belong to `default_cluster` when reading. `seq` is shared between the
        clusters' auditors so two lines in the same millisecond never get the same id. `issuer` (OIDC-01): who says so,
        next to the person's id on every line; a provider's id means nothing without it. Older lines have none: Entra."""
        self.dir = Path(directory)
        self.wall = wall
        self.cluster = cluster
        self.issuer = issuer
        self.default_cluster = default_cluster or cluster
        self._seq = seq if seq is not None else itertools.count(1)
        _setup()

    def for_cluster(self, cluster: str, default_cluster: str) -> "Auditor":
        return Auditor(str(self.dir), self.wall, cluster=cluster, default_cluster=default_cluster, seq=self._seq,
                       issuer=self.issuer)

    def owns(self, entry: dict) -> bool:
        """Is this line about this auditor's cluster? (Every line, when it has no cluster: the pre-CLU-01 API.)"""
        if self.cluster is None:
            return True
        return (entry.get("cluster") or self.default_cluster) == self.cluster

    def _now_iso(self) -> str:
        return datetime.fromtimestamp(self.wall(), timezone.utc).isoformat(timespec="milliseconds")

    def _path(self) -> Path:
        return self.dir / f"audit-{datetime.fromtimestamp(self.wall(), timezone.utc):%Y-%m}.jsonl"

    def _write(self, entry: dict) -> None:
        line = json.dumps(entry, separators=(",", ":"), sort_keys=False, default=str) + "\n"
        try:
            fd = os.open(self._path(), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
            try:
                os.write(fd, line.encode())
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as e:
            raise AuditError(f"cannot write the audit log ({type(e).__name__})") from None
        audit_log.info(line.rstrip("\n"))

    def begin(self, *, user: str, oid: str, route: str, method: str, target: dict, params: dict | None,
              role_from: str = "", pve_user: str = "", fresh_at: int | None = None, itself: bool = False) -> AuditRecord:
        """Write the "attempt" line. Raises AuditError if it cannot be written. role_from: Identity.role_from. pve_user: the person's own account in
        Proxmox (name@realm), where changes are made with it. fresh_at: when the person last signed in, where the change needs that (app/freshsignin.py)."""
        rid = f"{int(self.wall() * 1000):x}-{next(self._seq)}"
        base = {"id": rid, **({"cluster": self.cluster} if self.cluster else {}), "user": user, "oid": oid,
                **({"iss": self.issuer} if self.issuer else {}), **({"role_from": role_from} if role_from else {}), **({"pve_user": pve_user} if pve_user else {}), **({} if fresh_at is None else {"fresh_at": fresh_at}), "method": method, "route": route, "target": target,
                "params": redact(params or {})}
        self._write({**base, "phase": "attempt", "time": self._now_iso()})
        return AuditRecord(self, rid, base, itself=itself)

    def read(self, limit: int = 100, before: str | None = None) -> list[dict]:
        """Newest first. `before` is an ISO time: only lines strictly older. Malformed lines are skipped. The error of a
        line is cleaned here (LXC-01, rule 10): lines from before that version hold Proxmox's text as it came."""
        from .lxcview import log_line  # not at the top: lxcview imports hardware, which imports pve_ops, which imports this module
        out: list[dict] = []
        try:
            files = sorted(self.dir.glob("audit-????-??.jsonl"), reverse=True)
        except OSError:
            return out
        for f in files:
            try:
                lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for raw in reversed(lines):
                try:
                    e = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(e, dict) or not isinstance(e.get("time"), str) or not self.owns(e):
                    continue
                if before and e["time"] >= before:
                    continue
                if isinstance(e.get("result"), dict) and "error" in e["result"]:
                    e["result"]["error"] = log_line(e["result"]["error"])
                out.append(e)
                if len(out) >= limit:
                    return out
        return out

    def users_by_upid(self) -> dict[str, str]:
        """Who started which task through Overvisor (this month and last), for the task tray after a restart."""
        found: dict[str, str] = {}
        for e in self.read(limit=5000):
            r = e.get("result") or {}
            if e.get("phase") == "result" and isinstance(r.get("upid"), str):
                found.setdefault(r["upid"], shown_name(e.get("user") or "-", e.get("oid"), e.get("iss")))
        return found
