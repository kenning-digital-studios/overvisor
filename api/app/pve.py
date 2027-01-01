# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Proxmox VE client. Read-only by construction: its only request method is `get`, and it only sends GET.

Failover (LIVE-01): endpoints are tried in the configured order, skipping any marked bad. A connect error, timeout or
5xx marks an endpoint bad for 60 s and the next one is tried. 401/403 are not failover reasons: the token is wrong or
revoked, and every node would say the same, so they are raised at once. If every healthy endpoint fails, the ones
still serving a penalty are tried last (oldest penalty first), so one outage does not black out the API for a minute
after the cluster is back.
"""

from __future__ import annotations

import asyncio
import copy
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
# NET-01: the only read whose answer has something beside `data`: `changes`, the staged difference of a node's network.
NETWORK_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/network\Z")
# SDN-01: reads of which a 5xx says nothing about the endpoint: one VNet, one zone on one node, the dry run on one node, and lists that an older
# Proxmox does not have (501).
SDN_PATH = re.compile(r"^/(?:cluster/sdn/(?:controllers|fabrics/all|route-maps/entries|prefix-lists|dry-run|vnets/[A-Za-z][A-Za-z0-9]{1,7}/(?:subnets|firewall/options))"
                      r"|nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/sdn/zones/[A-Za-z][A-Za-z0-9]{1,7}/content)\Z")
DRY_RUN_PATH = "/cluster/sdn/dry-run"
# Reads that the node itself answers, asked for every node at once: a failure is that node's, not the endpoint's. So is one of a storage's
# content or of a foreign VM in it: a damaged file or an ESXi host that is off is a 500.
NODE_READ_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/(?:apt/update|apt/versions|tasks"
                            r"|storage/[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]/(?:content|import-metadata))\Z")
# The chart of a guest or node. Its 500 is about that one chart: Proxmox has no file for it yet when the guest is some seconds old.
RRD_PATH = re.compile(r"^/nodes/[^/]+/(?:(?:qemu|lxc)/[0-9]+/)?rrddata\Z")
NO_RRD_FILE = re.compile(r"\bRRD error: .*\bno such file\b", re.I)
# The file or VM that import-metadata describes: app/imports.py takes it from Proxmox's own list. The one parameter `volume`, for this path only.
IMPORT_PATH = re.compile(r"^/nodes/[^/]+/storage/[^/]+/import-metadata\Z")
IMPORT_VOLUME = re.compile(r"^(?!.*\.\.)[^,\x00-\x1f\x7f-\x9f\u2028\u2029]{1,1024}\Z")
NODE_PARAM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}\Z")
# LXC-01: the same question about a container, which Proxmox answers itself (VM.Audit; no agent).
CT_INTERFACES_PATH = re.compile(r"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{0,62}/lxc/[1-9][0-9]{2,8}/interfaces\Z")
TASK_PATH = re.compile(rf"^/nodes/[A-Za-z0-9][A-Za-z0-9-]{{0,62}}/tasks/{UPID}(/status|/log)?\Z")
# LXC-01, rule 10: the reads whose rows have the text a task ended with (`status` in a list, `exitstatus` of one task).
TASK_TEXTS = re.compile(r"^/(?:cluster/tasks|nodes/[^/]+/tasks(?:/[^/]+/status)?)\Z")


# What a token may do on one path: a path of Proxmox's access tree, and whose rights. The read token may ask it for another token (Sys.Audit on /access).
PERMISSIONS_PATH = "/access/permissions"
PERMISSION_PARAMS = {"path": re.compile(r"^/(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*){0,5})?\Z"),
                     "userid": re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+\Z")}


def _task_texts(data: Any) -> Any:
    """Every route that shows, stores or caches a task's status gets it without the values that Proxmox may have printed in it."""
    from .lxcview import log_line  # not at the top: lxcview imports hardware, which imports pve_ops, which imports this module
    return [_task_texts(t) for t in data] if isinstance(data, list) else \
        {k: log_line(v) if k in ("status", "exitstatus") else v for k, v in data.items()} if isinstance(data, dict) else data


class PveError(Exception):
    """Base class. Messages are fixed strings: no URL with secrets, no header, no upstream body."""
    more: dict = {}  # fields that the answer has beside its own (SDN-01: `lock_left`)


class PveUnreachable(PveError):
    """No endpoint answered usefully (connect error, timeout or 5xx on all of them)."""


class PveNoAnswer(PveUnreachable):
    """This one read did not answer in the time its caller gave it. That says nothing about the endpoint, and the text that goes out (504)
    names what was asked about, not the cluster."""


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
        status_timeout: float = 5.0,
        list_timeout: float = 2.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        if not isinstance(tls, ssl.SSLContext) or tls.verify_mode != ssl.CERT_REQUIRED or not tls.check_hostname:
            raise ValueError("PveClient needs a verifying TLS context")
        self.endpoints = tuple(endpoints)
        self.penalty_seconds = penalty_seconds
        self.status_timeout = status_timeout  # LXC-01: how long a request waits for a read of one container
        self.list_timeout = list_timeout  # and for a list of the cluster without which it can go on
        self._dial_timeout = connect_timeout
        self._clock = clock
        self._bad_until: dict[str, float] = {}
        self.endpoint_in_use: str | None = None
        # The secret lives only in this header value. It is never logged, formatted into an error or returned.
        self.__auth = {"Authorization": f"PVEAPIToken={token_id}={token_secret}"}
        self._tls = tls
        self._timeout = httpx.Timeout(connect=connect_timeout, read=read_timeout, write=read_timeout, pool=connect_timeout)
        self._http = self._http_client(httpx.Limits(max_connections=100, max_keepalive_connections=20))  # httpx's own numbers

    def _http_client(self, limits: httpx.Limits) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            verify=self._tls,
            timeout=self._timeout,
            limits=limits,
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

    async def get(self, path: str, params: dict[str, str] | None = None, *, within: float | None = None) -> Any:
        """GET /api2/json<path> and return its `data`. The only request this client can make. `within`: for a read that can hang by itself while
        the endpoint is well (the state of a container that a task holds): after that many seconds PveNoAnswer, no other endpoint is asked
        and none is marked bad for it. It is one limit for the whole call: an endpoint that fails leaves the next one what is left of it."""
        body = await self._get(path, params, within=within)
        data = body.get("data") if isinstance(body, dict) else None
        return _task_texts(data) if TASK_TEXTS.fullmatch(path) else data

    async def network_get(self, path: str) -> tuple[Any, Any]:
        """NET-01: a node's interfaces with those that SDN generates: (`data`, `changes`), `changes` None when nothing is staged. A 500, or a 59x
        (the endpoint cannot reach that node), is about the one node: it never marks the endpoint bad. After a 59x the next endpoint is tried."""
        if not NETWORK_PATH.fullmatch(path):
            raise ValueError("unsafe path")
        body = await self._get(path, {"type": "include_sdn"}, about_node=True)
        return (body.get("data"), body.get("changes")) if isinstance(body, dict) else (None, None)

    async def sdn_get(self, path: str, params: dict[str, str] | None = None) -> Any:
        """SDN-01: `get` for the paths of SDN_PATH: a 500, 501 or 59x never marks the endpoint bad. After a 59x the next endpoint is tried."""
        if not SDN_PATH.fullmatch(path):
            raise ValueError("unsafe path")
        body = await self._get(path, params, about_node=True)
        return body.get("data") if isinstance(body, dict) else None

    async def node_get(self, path: str, params: dict[str, str] | None = None) -> Any:
        """`get` for the paths of NODE_READ_PATH: a node that fails or is silent never marks the endpoint bad, and the whole call has the time of one read."""
        if not NODE_READ_PATH.fullmatch(path):
            raise ValueError("unsafe path")
        body = await self._get(path, params, about_node=True, within=self._timeout.read)
        data = body.get("data") if isinstance(body, dict) else None
        return _task_texts(data) if TASK_TEXTS.fullmatch(path) else data

    async def _get(self, path: str, params: dict[str, str] | None, *, about_node: bool = False, within: float | None = None) -> Any:
        if not (SAFE_PATH.fullmatch(path) or TASK_PATH.fullmatch(path)) or ".." in path:
            raise ValueError("unsafe path")
        for k, v in (params or {}).items():
            value = SCHEDULE_RE if (path, k) == (SCHEDULE_PATH, "schedule") else NODE_PARAM if (path, k) == (DRY_RUN_PATH, "node") else \
                PERMISSION_PARAMS.get(k, SAFE_PARAM) if path == PERMISSIONS_PATH else \
                IMPORT_VOLUME if k == "volume" and IMPORT_PATH.fullmatch(path) else SAFE_PARAM
            if not SAFE_PARAM.fullmatch(k) or not value.fullmatch(str(v)):
                raise ValueError("unsafe query parameter")
        stats = current_stats.get()
        cut_off = None
        deadline = None if within is None else time.monotonic() + within
        for endpoint in self._order():
            left = None if deadline is None else deadline - time.monotonic()
            if left is not None and left <= 0:
                raise PveNoAnswer("Proxmox did not answer this read in time")
            started = time.perf_counter()
            try:
                resp = await asyncio.wait_for(self._http.get(f"{endpoint}/api2/json{path}", params=params, headers=self.__auth), left)
            except (TimeoutError, httpx.ReadTimeout) as e:
                if within is not None:
                    raise PveNoAnswer("Proxmox did not answer this read in time") from None
                self._mark_bad(endpoint, f"{type(e).__name__}: {str(e)[:200]}")
                continue
            except (httpx.TimeoutException, httpx.TransportError) as e:
                self._mark_bad(endpoint, f"{type(e).__name__}: {str(e)[:200]}")
                continue
            finally:
                if stats is not None:
                    stats.upstream_ms += (time.perf_counter() - started) * 1000
                    stats.calls += 1
            if about_node and resp.status_code >= 590:
                cut_off = resp.status_code
                continue
            chart = resp.status_code == 500 and RRD_PATH.fullmatch(path)
            if chart and NO_RRD_FILE.search(f"{resp.reason_phrase} {resp.text[:2000]}"):
                return {"data": []}
            if resp.status_code >= 500 and not (chart or about_node and resp.status_code in (500, 501)):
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
            return body
        if cut_off is not None:
            raise PveHttpError(cut_off)
        raise PveUnreachable("no Proxmox endpoint answered")

    async def agent_get(self, path: str, timeout: float = 5.0) -> tuple[Any, str | None]:
        """UI-02: GET a guest-agent read (/nodes/{node}/qemu/{vmid}/agent/<command>). Returns (data, None) or
        (None, reason). Unlike `get`, Proxmox's 5xx here is an answer about that one guest ("QEMU guest agent is not
        running", "No QEMU guest agent configured"), not a sick endpoint: it is never a failover reason and never marks
        the endpoint bad. A read timeout (the agent did not answer within `timeout` s) is the guest's too. Only a
        connection that fails moves on to the next endpoint. The reason is one of a few fixed words, never the body.
        LXC-01: also a container's interfaces (/nodes/{node}/lxc/{vmid}/interfaces), with a container's reasons. A container
        has no agent whose errors arrive as 5xx, so there only "CT <id> not running" and Proxmox's own "got timeout" are answers
        about the container. Any other error is not (a proxy's "504 Gateway Timeout", say): the next endpoint is asked, still
        without marking this one bad (it may be this one call that fails). 401 and 403 are about the token, as for a VM. Its silence is
        PveNoAnswer and not a reason: only app/ctstate.py asks this, and it does not ask such a container again.
        "read error" is the reason when no endpoint had a better answer."""
        container = CT_INTERFACES_PATH.fullmatch(path)
        read_error = False
        if not SAFE_PATH.fullmatch(path) or ".." in path or not (container or AGENT_PATH.fullmatch(path)):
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
                if container:
                    raise PveNoAnswer("Proxmox did not answer this read in time") from None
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
                if container:
                    if re.search(rf"\bct {path.split('/')[4]} not running\b", low):
                        return None, "container not running"
                    if re.search(r"\bgot timeout\b", low):
                        return None, "timeout"
                    read_error = True
                    continue
                if "no qemu guest agent configured" in low:
                    return None, "not configured"
                if "guest agent is not running" in low:
                    return None, "not running"
                if "got timeout" in low or "timeout" in low:
                    return None, "timeout"
                if re.search(r"\bvm \d+ not running\b", low):
                    return None, "VM not running"
                return None, "agent error"
            if container and not isinstance(body, dict):  # not Proxmox's answer: it says nothing about the container either
                read_error = True
                continue
            self.endpoint_in_use = endpoint
            if stats is not None:
                stats.endpoint = endpoint
            return (body.get("data") if isinstance(body, dict) else None), None
        if read_error:
            return None, "read error"
        raise PveUnreachable("no Proxmox endpoint answered")


def single(client: PveClient, endpoint: str) -> PveClient:
    """FW-01 phase 4: a client like this one, for one address only: does this one answer? What it learns is not known to the other. It keeps no connection, so every
    request opens a new one: an open connection goes on whatever the firewall's new rules say, and would tell nothing about them. Close it like the other."""
    out = copy.copy(client)
    out._http = client._http_client(httpx.Limits(max_connections=100, max_keepalive_connections=0))
    out.endpoints, out._bad_until, out.endpoint_in_use = (endpoint,), {}, None
    return out
