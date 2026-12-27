# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-02: a mock Proxmox Backup Server with invented data. As it starts it is the server of
fixtures/bkp02-contract.example.json: `pbs-a` with the datastores `vault` and `copy-s3` and one sync job between them.
Tests change its lists. What each call looks like is from PBS's own types (pbs-api-types 1.0.23)."""
from __future__ import annotations

import re

import httpx

HOUR, DAY = 3600, 86400
NOW = 1794997200  # when the example is looked at: after 215's new backup, before the next sync
HOST, PORT = "10.20.0.44", 8007
TOKEN_ID = "overvisor@pbs!console"
# A made-up secret, distinctive enough to find in any output. Not a real token.
SECRET = "9b5eC7e7-0000-4bad-beef-tEsTsEcReT0003"


def upid(started: int, kind: str = "syncjob", what: str = "x") -> str:
    return f"UPID:pbs-a:00004A21:0012D5B0:00000003:{started:08X}:{kind}:{what}:root@pam:"


def run(started: int, ended: int | None = None, state: str | None = "OK") -> dict:
    """A job's last run as PBS says it: without an end it is still running."""
    if ended is None:
        return {"last-run-upid": upid(started), "last-run-endtime": None, "last-run-state": None}
    return {"last-run-upid": upid(started), "last-run-endtime": ended, "last-run-state": state}


def files(mode: str = "encrypt") -> list[dict]:
    return [{"filename": "drive-scsi0.img.fidx", "crypt-mode": mode, "size": 34359738368},
            {"filename": "qemu-server.conf.blob", "crypt-mode": mode, "size": 421},
            {"filename": "client.log.blob", "size": 912, "crypt-mode": "none"},
            {"filename": "index.json.blob", "crypt-mode": "sign-only" if mode == "encrypt" else "none", "size": 503}]


def snap(vmid: int, time: int, *, verified: str | None = None, mode: str = "encrypt", kind: str = "vm", done: bool = True) -> dict:
    s = {"backup-type": kind, "backup-id": str(vmid), "backup-time": time, "protected": False, "owner": "backup@pbs!acme-lab",
         "files": files(mode) if done else [{"filename": "qemu-server.conf.blob"}]}
    if done:
        s["size"] = 34359739284
    if mode != "none":
        s["fingerprint"] = "a1:b2:c3:d4:e5:f6:07:18"
    if verified:
        s["verification"] = {"state": verified, "upid": upid(time + HOUR, "verificationjob")}
    return s


def sync(id: str = "vault-to-s3", **over) -> dict:
    job = {"id": id, "store": "copy-s3", "remote-store": "vault", "schedule": "02:30", "owner": "root@pam", "next-run": 1795055400,
           **run(1794969000, 1794974400), **over}
    return {k: v for k, v in job.items() if v is not None}  # as PBS: a key without a value is left out


def series(vmid: int, first: int, last: int, count: int, **newest) -> list[dict]:
    """`count` backups: the first, then one a day up to the last."""
    times = [first] + [last - DAY * i for i in range(count - 2, -1, -1)] if count > 1 else [last]
    assert times == sorted(set(times)), times
    return [snap(vmid, t, verified="ok") for t in times[:-1]] + [snap(vmid, last, **newest)]


class Pbs:
    def __init__(self, token: str = f"{TOKEN_ID}:{SECRET}"):
        self.token = token
        self.calls: list[httpx.Request] = []
        self.broken: dict[str, object] = {}  # path (without /api2/json) or "" for all -> "connect" | "timeout" | status | raw data
        self.usage = [
            {"store": "copy-s3", "total": 200000000000, "used": 50000000000, "avail": 140000000000, "backend-type": "s3",
             "mount-status": "nonremovable", "gc-status": {"disk-bytes": 2400000000000}, "estimated-full-date": 0},
            {"store": "vault", "total": 12000000000000, "used": 3000000000000, "avail": 9000000000000, "backend-type": "filesystem",
             "mount-status": "nonremovable", "gc-status": {"disk-bytes": 2700000000000}, "estimated-full-date": 1893456000}]
        self.verify = [{"id": "verify-vault", "store": "vault", "schedule": "01:30", "ignore-verified": True, "next-run": 1795051800,
                        **run(1794965400, 1794967800)}]
        self.prune = [{"id": "prune-vault", "store": "vault", "schedule": "03:15", "keep-daily": 7, "next-run": 1795058100,
                       **run(1794971700, 1794971880)},
                      {"id": "copy-prune", "store": "copy-s3", "schedule": "06:10", "keep-daily": 7, "next-run": 1795068600,
                       **run(1794982200, 1794982320, "WARNINGS: 1")}]
        self.gc = [self._gc("vault", "04:45", 1795063500, 2700000000000, 1794977100, 1794978600),
                   self._gc("copy-s3", "sat 09:00", 1795251600, 2400000000000, 1794646800, 1794647700)]
        self.sync = [sync(**{"group-filter": ["exclude:group:vm/230"]})]
        self.remotes: list[dict] = []
        self.rights = {"/": ["Datastore.Audit", "Remote.Audit"]}  # of the token; as in PBS the nearest path above counts
        self.propagate: dict[str, bool] = {}  # path -> the bit beside each right there, True unless given
        t = 1794942000
        a, b, c = t - 6 * DAY, t - 5 * DAY, t - 3 * DAY  # the first backups: no guest has more than the seven that prune keeps
        self.snapshots: dict[tuple[str, str], object] = {
            ("vault", ""): [*series(205, a, t, 7, verified="ok"), *series(210, b, t + 60, 6, verified="ok"),
                           *series(215, c, 1794992400, 5), *series(220, c, t + 180, 4, verified="failed", mode="none"),
                           *series(230, a, t + 240, 7, verified="ok"),
                           *series(250, a, t + 300 - 4 * DAY, 3, verified="ok"),  # a guest that no longer exists
                           # another group of the same number, a host's backup and one that is not finished: none is guest 205's
                           snap(205, t + 900, kind="ct"), {**snap(1, t, kind="host"), "backup-id": "admin-pc"}, snap(205, t + 3600, done=False)],
            ("copy-s3", ""): [*series(205, a, t, 7), *series(210, b, t + 60 - DAY, 5), *series(215, c, t + 120, 4),
                               *series(250, a, t + 300 - 4 * DAY, 3), *series(260, a, t + 360 - 5 * DAY, 2)]}  # 260: gone from vault, too

    @staticmethod
    def _gc(store: str, schedule: str, due: int, size: int, started: int, ended: int) -> dict:
        r = run(started, ended)
        return {"store": store, "schedule": schedule, "next-run": due, "upid": r.pop("last-run-upid"), "duration": ended - started,
                "disk-bytes": size, "disk-chunks": 1000000, "removed-bytes": 0, "pending-bytes": 0, "last-run-endtime": ended,
                "last-run-state": "OK"}

    def rows(self, store: str, ns: str = "") -> list[dict]:
        return self.snapshots.setdefault((store, ns), [])

    def paths(self) -> list[str]:
        return [c.url.path.removeprefix("/api2/json") + (f"?{c.url.query.decode()}" if c.url.query else "") for c in self.calls]

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        assert request.method == "GET" and request.url.path.startswith("/api2/json/")
        path = request.url.path.removeprefix("/api2/json")
        params = dict(request.url.params)
        how = self.broken.get(f"{path}?ns={params['ns']}" if "ns" in params else path, self.broken.get(""))
        if how == "connect":
            raise httpx.ConnectError("connection refused", request=request)
        if how == "certificate":
            raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: Hostname mismatch", request=request)
        if how == "timeout":
            raise httpx.ReadTimeout("timed out", request=request)
        if isinstance(how, int):
            return httpx.Response(how, text="permission check failed")
        if isinstance(how, httpx.Response):
            return how
        if request.headers.get("authorization") != f"PBSAPIToken={self.token}":
            return httpx.Response(401, text="authentication failed")
        if isinstance(how, tuple):  # ("data", whatever)
            return httpx.Response(200, json={"data": how[1]})
        return self.answer(path, params)

    def answer(self, path: str, params: dict) -> httpx.Response:
        def ok(data):
            return httpx.Response(200, json={"data": data})
        if path == "/version":
            return ok({"version": "4.2", "release": "16", "repoid": "0123456789abcdef"})
        if path == "/admin/sync":
            want = params.get("sync-direction", "pull")  # as PBS: pull jobs only, unless asked
            return ok([s for s in self.sync if want in ("all", s.get("sync-direction", "pull"))])
        lists = {"/status/datastore-usage": self.usage, "/admin/verify": self.verify, "/admin/prune": self.prune, "/admin/gc": self.gc,
                 "/config/remote": self.remotes}
        if path in lists:
            return ok(lists[path])
        if path == "/access/permissions":
            asked = params["path"]
            assert re.fullmatch(r"(/[A-Za-z0-9_][A-Za-z0-9._-]*)+", asked) and len(asked) <= 128, asked
            at = max((p for p in self.rights if p == "/" or f"{asked}/".startswith(f"{p}/")), key=len, default=None)
            return ok({asked: {r: self.propagate.get(asked, True) for r in self.rights[at]}} if at and self.rights[at] else {})
        m = re.fullmatch(r"/admin/datastore/([^/]+)/(snapshots|namespace)", path)
        assert m, f"the mock has no {path}"
        if m[2] == "namespace":
            return ok([{"ns": ns} for store, ns in sorted(self.snapshots) if store == m[1]])
        got = self.snapshots.get((m[1], params.get("ns", "")))
        return httpx.Response(400, text="No such file or directory (os error 2)") if got is None else ok(got)
