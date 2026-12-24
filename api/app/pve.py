# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Proxmox VE client. Read-only by construction: its only request method is `get`, and it only sends GET.

Failover (LIVE-01): endpoints are tried in the configured order, skipping any marked bad. A connect error, timeout or
5xx marks an endpoint bad for 60 s and the next one is tried. 401/403 are not failover reasons: the token is wrong or
revoked, and every node would say the same, so they are raised at once. If every healthy endpoint fails, the ones
still serving a penalty are tried last (oldest penalty first), so one outage does not black out the API for a minute
after the cluster is back.
"""

from __future__ import annotations

import logging
import re
import ssl
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx

# Paths are built by app.main from fixed templates and validated values only; this is the last check.
SAFE_PATH = re.compile(r"^/[A-Za-z0-9][A-Za-z0-9/_.-]*\Z")
SAFE_PARAM = re.compile(r"^[A-Za-z0-9_-]{1,32}\Z")
# BKP-01: the one value with other characters: the schedule of a backup job, for this one path and parameter only. The form
# of Proxmox's calendar events: up to four words ("mon..fri", "*-*-1..7", "22:30", "*:0/15"), each of numbers, names or *.
SCHEDULE_PATH = "/cluster/jobs/schedule-analyze"
_VALUE = r"(?:\*|[0-9]{1,4}|[A-Za-z]{3,12})(?:\.\.(?:[0-9]{1,4}|[A-Za-z]{3,9}))?(?:/[0-9]{1,4})?"
_WORD = rf"{_VALUE}(?:[,:-]{_VALUE}){{0,30}}"
SCHEDULE_RE = re.compile(rf"^(?=[^\n]{{1,128}}\Z){_WORD}(?: {_WORD}){{0,3}}\Z")
# A Proxmox task id (UPID:node:pid:pstart:starttime:type:id:user:), used in the task routes (ACT-01).
UPID = r"UPID:[A-Za-z0-9][A-Za-z0-9-]{0,62}:[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8,9}:[0-9A-Fa-f]{8}:[A-Za-z0-9_-]{1,32}:[A-Za-z0-9._-]{0,64}:[A-Za-z0-9._@!-]{1,128}:"
UPID_RE = re.compile(rf"^{UPID}\Z")
# UI-02: the only guest-agent reads: the network interfaces (VM.GuestAgent.Audit).
AGENT_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/qemu/[1-9][0-9]{2,8}/agent/network-get-interfaces\Z")
TASK_PATH = re.compile(rf"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{{0,62}}/tasks/{UPID}(/status|/log)?\Z")


class PveError(Exception):
    """Base class. Messages are fixed strings: no URL with secrets, no header, no upstream body."""


class PveUnreachable(PveError):
    """No endpoint answered usefully (connect error, timeout or 5xx on all of them)."""


class PveUnauthorized(PveError):
    def __init__(self, status: int):
        super().__init__(f"Proxmox answered {status}")
        self.status = status


class PveHttpError(PveError):
    def __init__(self, status: int):
        super().__init__(f"Proxmox answered {status}")
        self.status = status


@dataclass
class CallStats:
    """Per-request accounting for the access log (set by the middleware, filled in here)."""

    upstream_ms: float = 0.0
    calls: int = 0
    endpoint: str | None = None
    cache: list[str] = field(default_factory=list)


current_stats: ContextVar[CallStats | None] = ContextVar("current_stats", default=None)

# Why an endpoint was skipped, for whoever reads `docker logs` (TLS or routing problems show here). One line per
# failure, with the endpoint and the error's class and text (httpx errors name the URL, never the headers).
log = logging.getLogger("overvisor.pve")


class PveClient:
    def __init__(
        self,
        endpoints: tuple[str, ...],
        token_id: str,
        token_secret: str,
        tls: ssl.SSLContext,
        *,
        connect_timeout: float = 3.0,
        read_timeout: float = 10.0,
        penalty_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        if not isinstance(tls, ssl.SSLContext) or tls.verify_mode != ssl.CERT_REQUIRED or not tls.check_hostname:
            raise ValueError("PveClient needs a verifying TLS context")
        self.endpoints = tuple(endpoints)
        self.penalty_seconds = penalty_seconds
        self._dial_timeout = connect_timeout
        self._clock = clock
        self._bad_until: dict[str, float] = {}
        self.endpoint_in_use: str | None = None
        # The secret lives only in this header value. It is never logged, formatted into an error or returned.
        self.__auth = {"Authorization": f"PVEAPIToken={token_id}={token_secret}"}
        self._http = httpx.AsyncClient(
            verify=tls,
            timeout=httpx.Timeout(connect=connect_timeout, read=read_timeout, write=read_timeout, pool=connect_timeout),
            follow_redirects=False,
            trust_env=False,  # no proxy or CA bundle from the environment
            headers={"Accept": "application/json", "User-Agent": "overvisor-api"},
        )

    def __repr__(self) -> str:  # never show the header
        return f"PveClient(endpoints={self.endpoints!r})"

    async def aclose(self) -> None:
        await self._http.aclose()

    def bad_endpoints(self) -> dict[str, float]:
        now = self._clock()
        return {e: until - now for e, until in self._bad_until.items() if until > now}

    def _order(self) -> list[str]:
        now = self._clock()
        healthy = [e for e in self.endpoints if self._bad_until.get(e, 0.0) <= now]
        penalised = sorted((e for e in self.endpoints if e not in healthy), key=lambda e: self._bad_until[e])
        return healthy + penalised

    def _mark_bad(self, endpoint: str, reason: str) -> None:
        self._bad_until[endpoint] = self._clock() + self.penalty_seconds
        log.warning("Proxmox %s skipped for %.0f s: %s", endpoint, self.penalty_seconds, reason)

    async def get(self, path: str, params: dict[str, str] | None = None) -> Any:
        """GET /api2/json<path> and return its `data`. The only request this client can make."""
        if not (SAFE_PATH.fullmatch(path) or TASK_PATH.fullmatch(path)) or ".." in path:
            raise ValueError("unsafe path")
        for k, v in (params or {}).items():
            value = SCHEDULE_RE if (path, k) == (SCHEDULE_PATH, "schedule") else SAFE_PARAM
            if not SAFE_PARAM.fullmatch(k) or not value.fullmatch(str(v)):
                raise ValueError("unsafe query parameter")
        stats = current_stats.get()
        for endpoint in self._order():
            started = time.perf_counter()
            try:
                resp = await self._http.get(f"{endpoint}/api2/json{path}", params=params, headers=self.__auth)
            except (httpx.TimeoutException, httpx.TransportError) as e:
                self._mark_bad(endpoint, f"{type(e).__name__}: {str(e)[:200]}")
                continue
            finally:
                if stats is not None:
                    stats.upstream_ms += (time.perf_counter() - started) * 1000
                    stats.calls += 1
            if resp.status_code >= 500:
                self._mark_bad(endpoint, f"HTTP {resp.status_code}")
                continue
            if resp.status_code in (401, 403):
                log.warning("Proxmox %s answered %s: the token is wrong, revoked or lacks PVEAuditor", endpoint, resp.status_code)
                raise PveUnauthorized(resp.status_code)
            if resp.status_code != 200:
                raise PveHttpError(resp.status_code)
            try:
                body = resp.json()
            except ValueError:
                self._mark_bad(endpoint, "answer is not JSON")
                continue
            self._bad_until.pop(endpoint, None)
            self.endpoint_in_use = endpoint
            if stats is not None:
                stats.endpoint = endpoint
            return body.get("data") if isinstance(body, dict) else None
        raise PveUnreachable("no Proxmox endpoint answered")

    async def agent_get(self, path: str, timeout: float = 5.0) -> tuple[Any, str | None]:
        """UI-02: GET a guest-agent read (/nodes/{node}/qemu/{vmid}/agent/<command>). Returns (data, None) or
        (None, reason). Unlike `get`, Proxmox's 5xx here is an answer about that one guest ("QEMU guest agent is not
        running", "No QEMU guest agent configured"), not a sick endpoint: it is never a failover reason and never marks
        the endpoint bad. A read timeout (the agent did not answer within `timeout` s) is the guest's too. Only a
        connection that fails moves on to the next endpoint. The reason is one of a few fixed words, never the body."""
        if not SAFE_PATH.fullmatch(path) or ".." in path or not AGENT_PATH.fullmatch(path):
            raise ValueError("unsafe path")
        stats = current_stats.get()
        for endpoint in self._order():
            started = time.perf_counter()
            try:
                resp = await self._http.get(f"{endpoint}/api2/json{path}", headers=self.__auth,
                                            timeout=httpx.Timeout(connect=self._dial_timeout, read=timeout,
                                                                  write=timeout, pool=self._dial_timeout))
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as e:
                self._mark_bad(endpoint, f"{type(e).__name__}: {str(e)[:200]}")
                continue
            except httpx.TimeoutException:
                return None, "timeout"
            except httpx.TransportError as e:
                self._mark_bad(endpoint, f"{type(e).__name__}: {str(e)[:200]}")
                continue
            finally:
                if stats is not None:
                    stats.upstream_ms += (time.perf_counter() - started) * 1000
                    stats.calls += 1
            if resp.status_code == 401:
                log.warning("Proxmox %s answered 401: the token is wrong or revoked", endpoint)
                raise PveUnauthorized(401)
            if resp.status_code == 403:
                return None, "not permitted"  # the read token lacks VM.GuestAgent.Audit on this guest
            try:
                body = resp.json()
            except ValueError:
                body = None
            if resp.status_code != 200:
                # Proxmox puts the error in the status line's reason phrase, and in `message` in newer versions.
                msg = str(body.get("message") or "") if isinstance(body, dict) else ""
                low = f"{msg} {resp.reason_phrase or ''}".lower()
                if "no qemu guest agent configured" in low:
                    return None, "not configured"
                if "guest agent is not running" in low:
                    return None, "not running"
                if "got timeout" in low or "timeout" in low:
                    return None, "timeout"
                if re.search(r"\bvm \d+ not running\b", low):
                    return None, "VM not running"
                return None, "agent error"
            self.endpoint_in_use = endpoint
            if stats is not None:
                stats.endpoint = endpoint
            return (body.get("data") if isinstance(body, dict) else None), None
        raise PveUnreachable("no Proxmox endpoint answered")
