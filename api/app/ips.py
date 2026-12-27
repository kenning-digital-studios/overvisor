# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-02 addition: the IP addresses a VM's guest agent reports, and a container's (LXC-01). Reads, read token only.

    GET /api/v1/vms/{node}/{vmid}/ips   one guest: its interfaces (name, MAC, IPv4 and IPv6 with prefix), loopback dropped
    GET /api/v1/ips                     every running guest (not templates), for the guest list

Proxmox: GET nodes/{node}/qemu/{vmid}/agent/network-get-interfaces (VM.GuestAgent.Audit; the read token has it,
as Proxmox documents it). Each guest's answer is cached 60 s (single-flight, through the shared cache), the list
too; at most 6 agent calls are in flight, each with a 5 s timeout. A guest whose agent cannot answer gets a short
reason (not configured, not running, timeout, ...) and never fails the list. Whatever the agent says is the guest's
own data, so it is checked and bounded: names are trimmed to printable text, MACs and addresses must parse, and the
counts are capped.

A container needs no agent: Proxmox reads nodes/{node}/lxc/{vmid}/interfaces from the container's network namespace
(VM.Audit). The answer has the same shape, and the cache, the limit and the time-out are the same. It is asked through app/ctstate.py, which
does not ask a container that a task holds; the reason is "timeout" then, and that is not cached.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from fastapi import FastAPI

from .cache import Result
from .ctstate import CtStates
from .pve import PveHttpError, PveNoAnswer, PveUnreachable

TTL = 60
CONCURRENCY = 6
TIMEOUT = 5.0
MAX_IFACES = 32
MAX_ADDRS = 32
MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\Z")


@dataclass
class Kit:
    client: Any                      # the read-token PveClient
    cache: Any                       # app.cache.Cache
    check_node: Callable[[str], str]
    check_vmid: Callable[[str], int]
    guest_kind: Callable[[str, int], Awaitable[str]]
    resources: Callable[[], Awaitable[Any]]
    envelope: Callable[[Any], dict]
    wall: Callable[[], float]
    bad_request: type[Exception]
    ct_states: CtStates | None = None  # app/main.py always passes it


class Silent(Exception):
    """This container did not answer, or is not asked now. Not an answer to cache, and no reason to show old addresses."""


def _name(v: Any) -> str | None:
    if not isinstance(v, str):
        return None
    clean = "".join(ch for ch in v if unicodedata.category(ch)[0] not in ("C", "Z") or ch == " ").strip()
    return clean[:64] or None


def _loopback(name: str | None, addrs: list[dict]) -> bool:
    if name and (name == "lo" or name.lower().startswith("loopback")):
        return True
    return bool(addrs) and all(ipaddress.ip_address(a["address"]).is_loopback for a in addrs)


def interfaces(result: Any) -> list[dict]:
    """network-get-interfaces → [{name, mac, ipv4: [{address, prefix}], ipv6: [...]}], loopback dropped."""
    rows = result.get("result") if isinstance(result, dict) else result
    out = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        name = _name(r.get("name"))
        addrs = []
        for a in (r.get("ip-addresses") or [])[:MAX_ADDRS] if isinstance(r.get("ip-addresses"), list) else []:
            if not isinstance(a, dict) or not isinstance(a.get("ip-address"), str):
                continue
            raw = a["ip-address"].split("%")[0]  # Windows reports fe80::…%5 (the zone index)
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError:
                continue
            prefix = a.get("prefix")
            if not isinstance(prefix, int) or isinstance(prefix, bool) or not 0 <= prefix <= ip.max_prefixlen:
                prefix = None
            addrs.append({"address": str(ip), "prefix": prefix, "v": ip.version})
        if _loopback(name, addrs):
            continue
        mac = r.get("hardware-address")
        mac = mac.lower() if isinstance(mac, str) and MAC_RE.fullmatch(mac) and mac != "00:00:00:00:00:00" else None
        out.append({"name": name, "mac": mac,
                    "ipv4": [{"address": a["address"], "prefix": a["prefix"]} for a in addrs if a["v"] == 4],
                    "ipv6": [{"address": a["address"], "prefix": a["prefix"]} for a in addrs if a["v"] == 6]})
        if len(out) >= MAX_IFACES:
            break
    return out


def container_interfaces(rows: Any) -> list[dict]:
    """lxc/{vmid}/interfaces → the same rows. Proxmox names the fields as the guest agent does, but `prefix` is a string."""
    def address(a: Any) -> Any:
        p = a.get("prefix") if isinstance(a, dict) else None
        return {**a, "prefix": int(p)} if isinstance(p, str) and re.fullmatch(r"[0-9]{1,3}", p) else a
    return interfaces([{**r, "ip-addresses": [address(a) for a in r["ip-addresses"]]}
                       if isinstance(r, dict) and isinstance(r.get("ip-addresses"), list) else r
                       for r in (rows if isinstance(rows, list) else [])])


def register(app: FastAPI, k: Kit) -> None:
    sem = asyncio.Semaphore(CONCURRENCY)

    async def one(node: str, vmid: int, kind: str) -> dict:
        """One guest's answer through the cache (60 s, single-flight): {interfaces, reason, fetched_at, stale}.

        Review L1: the cluster being unreachable is not an answer about the guest. PveUnreachable leaves the fetch, so
        the cache serves the last good value with stale=True (LIVE-01's rule, up to 60 s past its TTL); only when there
        is none does the guest say "unreachable", and that is not cached, so the next read asks again."""
        container = kind == "lxc"

        async def fetch():
            async with sem:
                try:
                    if container:
                        data, reason = await k.ct_states.interfaces(node, vmid)
                    else:
                        path = f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces"
                        data, reason = await asyncio.wait_for(k.client.agent_get(path, TIMEOUT), TIMEOUT + 1)
                except PveNoAnswer:
                    raise Silent from None
                except asyncio.TimeoutError:
                    data, reason = None, "timeout"
                except PveHttpError:
                    data, reason = None, "unreachable"
            if container and data is None and reason is None:
                reason = "container not running"  # Proxmox finds no process of it: it stopped since the resource list was read
            return {"interfaces": [] if reason else container_interfaces(data) if container else interfaces(data), "reason": reason}
        try:
            r = await k.cache.get(f"ips:{node}:{vmid}", TTL, fetch)
        except Silent:
            return no_answer()
        except PveUnreachable:
            return {"interfaces": [], "reason": "unreachable", "fetched_at": k.wall(), "stale": False}
        return {**r.value, "fetched_at": r.fetched_at, "stale": r.stale}

    def held(row: dict) -> bool:
        """A task holds this container: Proxmox does not say its addresses before the task ends, so it is not asked and nothing is cached."""
        return row.get("type") == "lxc" and bool(row.get("lock"))

    def no_answer() -> dict:
        return {"interfaces": [], "reason": "timeout", "fetched_at": k.wall(), "stale": False}

    def state_of(res: list[dict], vmid: int) -> dict | None:
        return next((x for x in res if x.get("vmid") == vmid and x.get("type") in ("qemu", "lxc")), None)

    @app.get("/api/v1/vms/{node}/{vmid}/ips")
    async def vm_ips(node: str, vmid: str):
        node, id_ = k.check_node(node), k.check_vmid(vmid)
        kind = await k.guest_kind(node, id_)
        r = state_of((await k.resources()).value or [], id_) or {}
        if r.get("template"):
            return {"data": {"interfaces": [], "reason": "template"}, "fetched_at": k.wall(), "stale": False}
        if r.get("status") != "running":
            return {"data": {"interfaces": [], "reason": "container not running" if kind == "lxc" else "VM not running"},
                    "fetched_at": k.wall(), "stale": False}
        got = await one(node, id_, kind) if not held(r) else no_answer()
        return {"data": {"interfaces": got["interfaces"], "reason": got["reason"]}, "fetched_at": got["fetched_at"], "stale": got["stale"]}

    @app.get("/api/v1/ips")
    async def all_ips():
        async def fetch():
            res = (await k.resources()).value or []
            running = [x for x in res if x.get("type") in ("qemu", "lxc") and x.get("status") == "running" and not x.get("template")
                       and isinstance(x.get("vmid"), int) and 100 <= x["vmid"] <= 999_999_999
                       and isinstance(x.get("node"), str)]

            async def guarded(x):
                try:
                    node = k.check_node(x["node"])
                except Exception:  # a node name the API would refuse: leave that guest out, say why
                    return {"vmid": x["vmid"], "node": None, "interfaces": [], "reason": "unknown node", "fetched_at": k.wall(), "stale": False}
                return {"vmid": x["vmid"], "node": node, **(no_answer() if held(x) else await one(node, x["vmid"], x["type"]))}
            rows = await asyncio.gather(*(guarded(x) for x in running))
            return sorted(rows, key=lambda r: r["vmid"])
        r = await k.cache.get("ips:all", TTL, fetch)
        # a row served from its last good value (review L1) makes the list stale too
        return k.envelope(Result(r.value, r.fetched_at, r.stale or any(x.get("stale") for x in r.value), r.hit))
