# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-02: the Proxmox Backup Server client. Read-only by construction: its only request method is `get`, it only sends
GET, and only to the paths listed here, with every name checked against PBS's own syntax first.

The connection goes to the endpoint's IP address; the certificate is checked against `cert` from site.json and nothing
else, for the name `tls_name` (a PBS certificate seldom holds the address). There is no switch to turn that off.

After a connection that failed, or a token that was refused, the server is not asked again for HOLD seconds: every call
gets the same answer at once, so an outage costs one time-out and a wrong token does not fill PBS's log.
"""

from __future__ import annotations

import logging
import re
import ssl
import time
from typing import Any, Callable

import httpx

from .cache import Cache, Result
from .pve import current_stats
from .site import DATASTORE_RE, PBS_ID, BackupServer

HOLD = 30.0
TTL, TTL_SNAPSHOTS = 30, 120  # seconds a job list, and a list of snapshots, is kept

NS_RE = re.compile(rf"^(?=.{{0,256}}\Z)(?:(?:{PBS_ID}/){{0,6}}{PBS_ID})?\Z")  # "" is the root; PBS allows 7 levels
JOB_RE = REMOTE_RE = DATASTORE_RE  # the same syntax and length in PBS
# Every path without a value in it, and its fixed query. PBS lists pull jobs only unless it is asked for all.
FIXED: dict[str, dict[str, str]] = {
    "/version": {}, "/status/datastore-usage": {}, "/admin/sync": {"sync-direction": "all"}, "/admin/verify": {},
    "/admin/prune": {}, "/admin/gc": {}, "/config/remote": {}}
STORE_CALLS = ("snapshots", "namespace")
RIGHTS = "/access/permissions"  # what this token itself may do; PBS answers that to every token
ACL_PATH_MAX = 128  # PBS takes no longer path of rights than this

log = logging.getLogger("overvisor.pve")


class PbsError(Exception):
    """What went wrong, in words for the page: never a URL, an address, a header or PBS's own text."""


class PbsDown(PbsError):
    """The whole server: it does not answer, or it refuses the token."""


class PbsForbidden(PbsError):
    """The token has no right to this one thing."""


class PbsStatus(PbsError):
    """PBS answered this one call with an error."""


class PbsClient:
    def __init__(self, server: BackupServer, token_secret: str, tls: ssl.SSLContext, *, connect_timeout: float = 3.0,
                 read_timeout: float = 20.0, clock: Callable[[], float] = time.monotonic):
        if not isinstance(tls, ssl.SSLContext) or tls.verify_mode != ssl.CERT_REQUIRED or not tls.check_hostname:
            raise ValueError("PbsClient needs a verifying TLS context")
        self.id = server.id
        self._endpoint = server.endpoint
        self._tls_name = server.tls_name
        self._clock = clock
        self._held: tuple[float, str] | None = None
        # The secret lives only in this header value. It is never logged, formatted into an error or returned.
        self.__auth = {"Authorization": f"PBSAPIToken={server.token_id}:{token_secret}"}
        self._http = httpx.AsyncClient(
            verify=tls,
            timeout=httpx.Timeout(connect=connect_timeout, read=read_timeout, write=read_timeout, pool=read_timeout),
            limits=httpx.Limits(max_connections=4),
            follow_redirects=False,
            trust_env=False,  # no proxy or CA bundle from the environment
            headers={"Accept": "application/json", "User-Agent": "overvisor-api"},
        )

    def __repr__(self) -> str:  # never show the header
        return f"PbsClient({self.id!r})"

    async def aclose(self) -> None:
        await self._http.aclose()

    def _down(self, why: str, detail: str) -> PbsDown:
        if self._held is None or self._held[0] <= self._clock():
            log.warning("backup server %s not asked for %.0f s: %s", self.id, HOLD, detail)
        self._held = (self._clock() + HOLD, why)
        return PbsDown(why)

    @staticmethod
    def _query(path: str, ns: str) -> dict[str, str]:
        """The query of an allowed path. ValueError for anything else. `ns` is a namespace, and for RIGHTS the datastore with
        the namespace behind it."""
        if path == RIGHTS:
            store, _, rest = ns.partition("/")
            acl = f"/datastore/{ns}"
            if not DATASTORE_RE.fullmatch(store) or not NS_RE.fullmatch(rest) or ns.endswith("/") or len(acl) > ACL_PATH_MAX:
                raise ValueError("unsafe path")
            return {"path": acl}
        if path in FIXED:
            if ns:
                raise ValueError("unsafe path")
            return FIXED[path]
        parts = path.split("/")
        if len(parts) != 5 or parts[:3] != ["", "admin", "datastore"] or not DATASTORE_RE.fullmatch(parts[3]) \
                or parts[4] not in STORE_CALLS or not NS_RE.fullmatch(ns) or (ns and parts[4] != "snapshots"):
            raise ValueError("unsafe path")
        return {"ns": ns} if ns else {}

    async def get(self, path: str, ns: str = "") -> Any:
        """GET /api2/json<path> and return its `data`. The only request this client can make. `ns`: see _query."""
        query = self._query(path, ns)
        if self._held is not None and self._held[0] > self._clock():
            raise PbsDown(self._held[1])
        stats, started = current_stats.get(), time.perf_counter()
        try:
            resp = await self._http.get(f"{self._endpoint}/api2/json{path}", params=query, headers=self.__auth,
                                        extensions={"sni_hostname": self._tls_name})
        except (httpx.ReadTimeout, httpx.PoolTimeout):
            raise PbsError("The backup server did not answer in time") from None
        except httpx.HTTPError as e:
            if "CERTIFICATE_VERIFY_FAILED" in str(e):
                raise self._down("The backup server's certificate is not the expected one", "certificate check failed") from None
            raise self._down("The backup server does not answer", type(e).__name__) from None
        finally:
            if stats is not None:
                stats.upstream_ms += (time.perf_counter() - started) * 1000
                stats.calls += 1
        if resp.status_code == 401:
            raise self._down("The backup server refused the token", "HTTP 401: the token is wrong, revoked or expired")
        if resp.status_code == 403:
            raise PbsForbidden("The token has no right to read this")
        if resp.status_code != 200:
            raise PbsStatus(f"The backup server answered with an error ({resp.status_code})")
        try:
            body = resp.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or "data" not in body:
            raise PbsError("The backup server's answer was not understood")
        self._held = None
        return body["data"]


class PbsReader:
    """One backup server for every cluster that uses it: the client, and one cache of what it said."""

    def __init__(self, server: BackupServer, client: PbsClient, *, clock=time.monotonic, wall=time.time):
        self.server = server
        self.client = client
        self._clock = clock
        self._cache = Cache(clock=clock, wall=wall)
        self._failed: dict[str, tuple[float, PbsError]] = {}  # what failed -> not asked again before

    def forget_snapshots(self) -> None:
        """A backup was made: every list of snapshots from before is old, whatever its mark."""
        self._cache.invalidate(lambda key: "/snapshots?" in key)

    async def read(self, path: str, understand: Callable[[Any], Any], *, ns: str = "", ttl: float = TTL, mark: str = "") -> Result:
        """The answer as `understand` makes it (which raises PbsError when it cannot), cached. `mark`: another mark is a new
        read even within `ttl`. Each mark has its own entry: one place can be a copy for one cluster and not for another."""
        key = f"{path}?{ns} {mark}"
        for k in [k for k, (until, _) in self._failed.items() if until <= self._clock()]:
            del self._failed[k]
        if key in self._failed:
            err = self._failed[key][1]
            raise type(err)(str(err))
        self._cache.drop_expired()  # nobody asks for an old mark again

        async def fetch():
            return understand(await self.client.get(path, ns))
        try:
            return await self._cache.get(key, ttl, fetch)
        except PbsDown:
            raise  # the client holds the whole server
        except PbsError as e:
            log.warning("backup server %s: %s%s: %s", self.server.id, path, f" of namespace {ns}" if ns else "", e)
            self._failed[key] = (self._clock() + HOLD, e)
            raise
