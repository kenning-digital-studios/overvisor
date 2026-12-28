# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01: the Proxmox firewall as it is configured, and whether it filters. Reads only, read token only. The changes are in
app/fwwrite.py (a guest) and app/fwcluster.py (the cluster's objects), which use the reads of this module without the cache.

    GET /api/v1/firewall                     cluster, nodes, security groups, aliases, IP sets; of the VNets' rules only
                                             which security groups they name
    GET /api/v1/firewall/guests              every guest: its firewall option, its NICs' flags, how many rules
    GET /api/v1/firewall/objects             who uses each security group, alias and IP set of the cluster, and why it cannot be changed (app/fwuse.py)
    GET /api/v1/firewall/choices             what a rule of a security group may name
    GET /api/v1/vms/{node}/{vmid}/firewall   one VM or container in full, and whether Overvisor may change it (app/fwguard.py)
    GET /api/v1/vms/{node}/{vmid}/firewall/choices   what a rule of this guest may name: Proxmox's macros, aliases and IP sets

This module reads; app/fwstate.py decides (pure). A part that cannot be read does not fail the answer: it is null, its
state is "unknown" and `errors` names it. Only without the cluster's own options there is no answer (5xx), because then
nothing at all can be said.

What was read is cached as it came, after the usual redaction: the cluster and node part 30 s, the guests 60 s, one guest
10 s. The answers are built from it afterwards: the redaction drops every dict key that contains "key", so a NIC's `key`
would not survive it. For the same reason nothing here is a dict with a name from Proxmox (a group "keycloak") as its key.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from fastapi import FastAPI

from . import fwguard, fwstate, fwuse
from .cache import Result
from .pve import PveError, PveHttpError, PveUnauthorized, PveUnreachable
from .redact import redact

CONCURRENCY = 8  # reads of the cluster and node part at a time
GUEST_READS = 16  # reads of the guests at a time when a change is judged
GUEST_CONCURRENCY = 6  # guests of the list at a time; a guest's reads come one after the other, so at most 6 reads are in flight
# Per read of a node, and per guest for all its reads. Below the read client's own 10 s: a node or guest that hangs is its
# own problem and must not mark the endpoint bad for everything else.
TIMEOUT = 8.0
# For the whole list of guests: what has not been read by then says "timeout". nginx gives up on an answer after 45 s
# (deploy/nginx-container.conf), and then the browser would get nothing at all.
GUESTS_TIMEOUT = 25.0
# For the reads of the whole cluster before a change of one of its objects, and for the addresses of the guests that use one. What is missing then counts as
# not read, and nothing is changed. When these reads and the write take longer than nginx's 45 s, the change goes on and is checked, and the page sees a 504.
EVERYTHING_TIMEOUT = 20.0
USERS_TIMEOUT = 8.0
SAID_FOR = 60.0  # how long the guard's answer on the page is worth a word in the audit
NODE_RE = fwguard.NODE_RE
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,63}\Z")  # apidoc: the names of groups and IP sets
VNET_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{1,7}\Z")  # apidoc: pve-sdn-vnet-id
LISTED, OBJECTS = ("nets", "options", "rules"), ("aliases", "ipsets")  # what is read of a guest
UNREAD = {"error": "timeout"}  # what a guest's reads are until they have answered
GONE = {"error": "unreachable"}


Read = Callable[..., Awaitable[dict]]  # (path, shape, name, params) → {data} or {error}
Reads = list[Callable[[], Awaitable[Any]]]


@dataclass
class Kit:
    client: Any                      # the read-token PveClient
    cached: Callable[[str, str, Callable[[], Awaitable[Any]]], Awaitable[Result]]  # (key, TTL key, fetch), redacted
    check_node: Callable[[str], str]
    check_vmid: Callable[[str], int]
    guest_kind: Callable[[str, int], Awaitable[str]]
    resources: Callable[[], Awaitable[Result]]
    status: Callable[[], Awaitable[Result]]  # cluster/status
    guard: Any  # fwwrite.Guard: facts(node, kind, vmid, resources), verdict(not_whole, facts, backend, vmid, resources), unmanaged(node, kind, vmid), and
    # those for the cluster
    clock: Callable[[], float] = time.monotonic


@dataclass
class View:
    """What app/fwwrite.py and app/netview.py use of this module."""
    node: Callable[[str], Awaitable[dict]]  # a node's options and services, read now
    standing: Callable[[str, int], Awaitable[dict | None]]  # the guard's answer as the page shows it, from the cache
    fresh: Callable[[str, str, int], Awaitable[dict]]  # one guest's answer, read now, without `writable`
    guests: Callable[[], Awaitable[tuple[dict, list[Result]]]]  # every guest as it was read, from the cache (NET-01: the NICs)
    everything: Callable[[list[dict]], Awaitable["Everything"]]  # the whole cluster, read now; the rows of cluster/resources in
    users: Callable[..., Awaitable[list[tuple[fwuse.Guest, dict]]]]  # (guests, since): their Guard.user_facts, read now
    cached: Callable[[str, str, Callable[[], Awaitable[Any]]], Awaitable[Result]]  # as in Kit, for the doors
    beside: Callable[[str, list[dict], int], Awaitable[tuple[dict, list[dict], list[str]]]]  # what a node loads beside one guest's firewall, read now
    said: Callable[[list[fwuse.Thing]], str]  # the guard's last word on these objects in GET /firewall/objects


@dataclass
class Everything:
    """What a change of an object of the cluster is decided on."""
    state: fwuse.State
    cluster: dict  # the reads, as `fwstate` names them
    backend: dict | None  # fwguard.unverified
    held: dict | None  # fwuse.not_loaded: a fault keeps a node from loading what is saved
    versions: dict[str, Any]  # node → the answer of apt/versions, None when it was not read
    no_nftables: set[str]  # nodes where Proxmox knows no service proxmox-firewall
    slow: dict | None = None  # the refusal when the guests were not all read in EVERYTHING_TIMEOUT: then no guest and no door is at fault
    nodes: list[dict] = field(default_factory=list)  # the reads `state` was made from
    guests: list[dict] = field(default_factory=list)

    def with_cluster(self, cluster: dict) -> fwuse.State:
        """The state with other reads of the cluster's own lists. What was not read stays so."""
        out = fwuse.state(cluster, {"data": self.nodes}, {"data": self.guests})
        out.unread.extend(w for w in self.state.unread if w not in out.unread)
        return out


def error_word(e: BaseException) -> str:
    if isinstance(e, PveUnauthorized):
        return "not_permitted"
    if isinstance(e, PveUnreachable):
        return "unreachable"
    if isinstance(e, (asyncio.TimeoutError, TimeoutError)):
        return "timeout"
    return "pve_error"


def shaped(data: Any, shape: type, name: str | None = None) -> dict:
    """{"data": …} when the answer has the form apidoc gives it, else an error: an answer that cannot be understood was not
    read. `name`: the field that must hold a valid name (a group, an IP set, a VNet), because it goes into the next path."""
    valid = VNET_RE if name == "vnet" else NAME_RE
    ok = isinstance(data, shape)
    if ok and shape is list:
        ok = all(isinstance(r, dict) and (name is None or isinstance(r.get(name), str) and valid.fullmatch(r[name])) for r in data)
    return {"data": data} if ok else {"error": "pve_error"}


def references(rows: list[dict]) -> list[dict]:
    """…/firewall/refs: [{type: alias|ipset, scope, name, ref, comment}], `ref` as a rule names it: `dc/office`, `+guest/admins`."""
    out = []
    for r in rows:
        kind, scope, name = r.get("type"), r.get("scope"), r.get("name")
        if kind in ("alias", "ipset") and scope in ("dc", "guest", "sdn") and isinstance(name, str) and NAME_RE.fullmatch(name):
            out.append({"type": kind, "scope": scope, "name": name, "ref": f"{'+' if kind == 'ipset' else ''}{scope}/{name}",
                        "comment": fwstate.text(r.get("comment"))})
    return out


def no_nftables(node: dict) -> bool:
    return fwstate.text(((node.get("proxmox_firewall") or {}).get("data") or {}).get("unit-state")) == "not-found"


def backends(nodes: list[dict], versions: dict[str, dict]) -> dict | None:
    """fwguard.unverified for the reads of the nodes and of their apt/versions."""
    rows = []
    for n in nodes:
        name = n["node"]
        rows.append((name, fwstate.node_facts(n, fwstate.Errors())["backend"], versions.get(name, {}).get("data"), no_nftables(n)))
    return fwguard.unverified(rows)


def away(reads: list[dict]) -> bool:
    """Every read failed because no endpoint answered: that says nothing about the node or guest that was asked."""
    return bool(reads) and all(r == GONE for r in reads)


def register(app: FastAPI, k: Kit) -> View:
    sem, guest_sem = asyncio.Semaphore(CONCURRENCY), asyncio.Semaphore(GUEST_CONCURRENCY)

    async def plain(path: str, shape: type = list, name: str | None = None, params: dict | None = None) -> dict:
        try:
            return shaped(await k.client.get(path, params), shape, name)
        except PveError as e:
            return {"error": error_word(e)}

    def reader(queue: asyncio.Semaphore) -> Read:
        async def one(path: str, shape: type = list, name: str | None = None, params: dict | None = None) -> dict:
            async with queue:
                try:
                    return await asyncio.wait_for(plain(path, shape, name, params), TIMEOUT)
                except asyncio.TimeoutError:
                    return {"error": "timeout"}
        return one

    read = reader(sem)

    async def each(base: str, listed: dict, field: str, below: str = "", read: Read = read) -> list:
        """[[name, read]] of every group, IP set or VNet in a list."""
        names = [r[field] for r in listed.get("data", [])]
        return [[n, r] for n, r in zip(names, await asyncio.gather(*(read(f"{base}/{n}{below}") for n in names)))]

    async def read_cluster(read: Read = read) -> dict:
        fw = "/cluster/firewall"
        opts = shaped(await k.client.get(f"{fw}/options"), dict)  # the one read that may fail the answer
        out = {"options": opts}
        if "data" not in opts:
            raise PveHttpError(200)  # an answer, but not options
        try:
            fwstate.cluster_enabled(out)
        except ValueError:
            raise PveHttpError(200) from None
        sdn = "/cluster/sdn/vnets"
        out["rules"], out["groups"], out["aliases"], out["ipsets"], out["vnets"] = await asyncio.gather(
            read(f"{fw}/rules"), read(f"{fw}/groups", name="group"), read(f"{fw}/aliases"), read(f"{fw}/ipset", name="name"),
            read(sdn, name="vnet", params={"pending": "1"}))  # with those that wait to be deleted: they still run
        out["group_rules"], out["ipset_entries"], out["vnet_rules"] = await asyncio.gather(
            each(f"{fw}/groups", out["groups"], "group", read=read), each(f"{fw}/ipset", out["ipsets"], "name", read=read),
            each(sdn, out["vnets"], "vnet", "/firewall/rules", read))
        return out

    async def cluster() -> Result:
        return await k.cached("fw:cluster", "firewall", read_cluster)

    async def one_node(node: str, online: bool, read: Read = read) -> dict:
        if not online:
            return {"node": node, "online": False}
        base = f"/nodes/{node}"
        parts = {"options": read(f"{base}/firewall/options", dict), "rules": read(f"{base}/firewall/rules"),
                 "pve_firewall": read(f"{base}/services/pve-firewall/state", dict),
                 "proxmox_firewall": read(f"{base}/services/proxmox-firewall/state", dict)}
        got = await asyncio.gather(*parts.values())
        if away(got):
            raise PveUnreachable("no Proxmox endpoint answered")
        return {"node": node, "online": True, **dict(zip(parts, got))}

    async def last_or(gone: dict, key: str, ttl_key: str, fetch: Callable[[], Awaitable[dict]]) -> Result:
        """Through the cache, which serves the last good answer while the cluster is away. Without one: `gone`."""
        try:
            return await k.cached(key, ttl_key, fetch)
        except PveUnreachable:
            return Result(gone, float("inf"), False, False)

    async def listed() -> dict:
        """The rows of cluster/resources that belong to a node, as a read."""
        try:
            got = shaped((await k.resources()).value, list)
        except PveError as e:
            return {"error": error_word(e)}
        return {"data": [r for r in got["data"] if NODE_RE.fullmatch(str(r.get("node", "")))]} if "data" in got else got

    def online_of(rows: list[dict]) -> dict[str, bool]:
        return {r["node"]: r.get("status") == "online" for r in rows if r.get("type") == "node"}

    async def node_part(name: str, online: bool) -> Result:
        # an offline node costs nothing and is not remembered: it is asked again as soon as it is back
        if not online:
            return Result(await one_node(name, False), float("inf"), False, True)
        gone = {"node": name, "online": True, "options": GONE, "rules": GONE, "pve_firewall": GONE, "proxmox_firewall": GONE}
        return await last_or(gone, f"fw:node:{name}", "firewall", lambda: one_node(name, True))

    async def nodes() -> tuple[dict, list[Result]]:
        rows = await listed()
        if "error" in rows:
            return rows, []
        got = await asyncio.gather(*(node_part(n, up) for n, up in sorted(online_of(rows["data"]).items())))
        return {"data": [r.value for r in got]}, list(got)

    async def one_guest(r: dict, online: bool, parts: tuple[str, ...], queue: asyncio.Semaphore | Read | None = None, limit: float = GUESTS_TIMEOUT) -> dict:
        """parts: LISTED, OBJECTS or both. queue: for the reads of many guests, which end after `limit`: a semaphore lets in one guest after the other, and its reads come one after
        the other; a `Read` has the limit itself, and a guest's parts are asked at once. Then `cut_off` says that `limit` was over. The guest's own route has none: it does not
        wait behind the list, which can take GUESTS_TIMEOUT."""
        name, vmid, kind = r["node"], r["vmid"], r["type"]
        out = {"vmid": vmid, "name": r.get("name") if isinstance(r.get("name"), str) else None, "node": name, "type": kind,
               "status": r.get("status"), "template": bool(r.get("template")), "online": online}
        if not online:
            return out
        out |= {p: UNREAD for p in parts} | ({"ipset_entries": []} if "ipsets" in parts else {})
        base = f"/nodes/{name}/{kind}/{vmid}"

        async def nets(ask: Read) -> None:
            # current=1: without it Proxmox answers pending values, and the firewall uses the applied ones. The configs that
            # other pages keep in the cache are read without it, so they are of no use here.
            got = await ask(f"{base}/config", dict, params={"current": "1"})
            # only the NICs are kept: the rest of the config is not this page's
            out["nets"] = {"data": {n: v for n, v in got["data"].items() if fwstate.NET_RE.fullmatch(n)}} if "data" in got else got

        async def part(ask: Read, what: str, shape: type = list) -> None:
            out[what] = await ask(f"{base}/firewall/{what}", shape)

        async def ipsets(ask: Read) -> Reads:
            out["ipsets"] = await ask(f"{base}/firewall/ipset", name="name")
            names = [s["name"] for s in out["ipsets"].get("data", [])]
            out["ipset_entries"] = [[n, UNREAD] for n in names]

            async def entries(i: int, n: str) -> None:
                out["ipset_entries"][i] = [n, await ask(f"{base}/firewall/ipset/{n}")]
            return [lambda i=i, n=n: entries(i, n) for i, n in enumerate(names)]

        def wanted(ask: Read) -> Reads:
            return [*([lambda: nets(ask), lambda: part(ask, "options", dict), lambda: part(ask, "rules")] if "rules" in parts else []),
                    *([lambda: part(ask, "aliases"), lambda: ipsets(ask)] if "ipsets" in parts else [])]

        async def reads() -> None:
            left = wanted(plain)
            while left:
                left += await left.pop(0)() or []

        async def at_once(some: Reads, ask: Read) -> None:
            async def one(what: Callable[[], Awaitable[Any]]) -> None:
                await at_once(await what() or [], ask)
            await asyncio.gather(*map(one, some))

        if queue is not None and not isinstance(queue, asyncio.Semaphore):
            try:
                await asyncio.wait_for(at_once(wanted(queue), queue), limit)
            except asyncio.TimeoutError:
                out["cut_off"] = True
            return out

        async def queued():
            async with queue:
                await asyncio.wait_for(reads(), TIMEOUT)

        try:  # every guest of the list starts waiting at the same moment, so `limit` is the limit of them all
            await (asyncio.wait_for(reads(), TIMEOUT) if queue is None else asyncio.wait_for(queued(), limit))
        except asyncio.TimeoutError:
            pass  # what has answered stays; the rest says "timeout"
        return out

    def is_guest(r: dict) -> bool:
        return r.get("type") in ("qemu", "lxc") and isinstance(r.get("vmid"), int) and 100 <= r["vmid"] <= 999_999_999

    async def every_guest(rows: list[dict], parts: tuple[str, ...], queue: asyncio.Semaphore | Read, limit: float = GUESTS_TIMEOUT) -> list[dict]:
        up = online_of(rows)
        mine = sorted((r for r in rows if is_guest(r)), key=lambda r: r["vmid"])
        return await asyncio.gather(*(one_guest(r, up.get(r["node"], False), parts, queue, limit) for r in mine))

    async def guests(key: str = "fw:guests", parts: tuple[str, ...] = LISTED) -> tuple[dict, list[Result]]:
        rows = await listed()
        if "error" in rows:
            return rows, []
        rows = rows["data"]

        async def fetch():
            got = await every_guest(rows, parts, guest_sem)
            if away([g[p] for g in got if g["online"] for p in parts if p != "nets"]):
                raise PveUnreachable("no Proxmox endpoint answered")
            return got
        try:
            r = await k.cached(key, "firewall_guests", fetch)
        except PveUnreachable as e:
            return {"error": error_word(e)}, []
        return {"data": r.value}, [r]

    def answer(data: dict, parts: list[Result]) -> dict:
        """The envelope: as old as its oldest part."""
        return {"data": data, "fetched_at": min(p.fetched_at for p in parts), "stale": any(p.stale for p in parts)}

    async def guard_facts(node: str, kind: str, vmid: int, up: bool, rows: list[dict] | None) -> dict:
        if not up:
            return {"status": None, "addresses": None, "unread": "its node is offline", "seen": [], "container": kind == "lxc", "console": None}
        return (await k.cached(f"vm:fwguard:{node}:{vmid}", "vm", lambda: k.guard.facts(node, kind, vmid, rows))).value

    async def word(node: str, kind: str, vmid: int, no: dict | None) -> dict | None:
        """The guard's answer, and after it whether a container is one that Overvisor manages (LXC-01), as fwwrite's `guarded` does it."""
        if kind != "lxc" or (no and no["check"] != "backend_unverified"):
            return no

        async def fetch():
            return {"no": (await k.guard.unmanaged(node, kind, vmid) or {}).get("no")}
        return (await k.cached(f"vm:fwmanaged:{node}:{vmid}", "vm", fetch)).value["no"] or no

    async def guard_whole(what: str = fwguard.GUESTS) -> dict | None:
        """Is the cluster quorate and every node online, as the page knows it?"""
        if not k.guard.sources or k.guard.no_writes:
            return None
        try:
            status = (await k.status()).value
        except PveError:
            status = None
        try:
            rows = shaped((await k.resources()).value, list).get("data")  # not `listed`: a row with a node that makes no sense counts here
        except PveError:
            rows = None
        return fwguard.whole(status, rows, what)

    async def standing(node: str, vmid: int) -> dict | None:
        kind = await k.guest_kind(node, vmid)
        rows = (await listed()).get("data")
        up = online_of(rows or []).get(node, False)
        n, facts, not_whole = await asyncio.gather(node_part(node, up), guard_facts(node, kind, vmid, up, rows), guard_whole())
        return await word(node, kind, vmid, k.guard.verdict(not_whole, facts, fwstate.node_facts(n.value, fwstate.Errors())["backend"], vmid, rows))

    async def fresh(node: str, kind: str, vmid: int) -> dict:
        opts, groups, n, g = await asyncio.gather(
            read("/cluster/firewall/options", dict), read("/cluster/firewall/groups", name="group"), one_node(node, True),
            one_guest({"node": node, "vmid": vmid, "type": kind}, True, LISTED + OBJECTS))
        if "data" not in opts or away([g["options"], g["rules"]]):
            raise PveUnreachable("no answer")
        return fwstate.guest_detail(*redact([{"options": opts, "groups": groups}, n, g]))

    # ---- phase 3: the objects of the cluster ----

    # Of their own: a change does not wait behind the pages, nor the cluster's own lists behind 1000 reads of guests.
    read_now, read_guests = reader(asyncio.Semaphore(CONCURRENCY)), reader(asyncio.Semaphore(GUEST_READS))

    def versions_of(node: str, read: Read = read) -> Awaitable[dict]:
        return read(f"/nodes/{node}/apt/versions")

    async def everything(rows: list[dict]) -> Everything:
        """Read now. A row of a guest or a node that makes no sense, which the pages leave out, counts as one that was not read."""
        up = online_of(rows)
        names = sorted(n for n in up if isinstance(n, str) and NODE_RE.fullmatch(n))
        odd = [r for r in rows if r.get("type") in ("qemu", "lxc") and not (is_guest(r) and str(r.get("node")) in names)]
        try:
            c, nodes_, guests_, versions = await asyncio.wait_for(asyncio.gather(
                read_cluster(read_now), asyncio.gather(*(one_node(n, up[n], read_now) for n in names)),
                every_guest([r for r in rows if r not in odd], LISTED + OBJECTS, read_guests, EVERYTHING_TIMEOUT), asyncio.gather(*(versions_of(n, read_now) for n in names))),
                EVERYTHING_TIMEOUT + 2)
        except asyncio.TimeoutError:
            raise PveUnreachable("reading the whole cluster took too long") from None
        state = fwuse.state(c, {"data": nodes_}, {"data": guests_})
        for what, n in (("node", len(up) - len(names)), ("guest", len(odd))):
            if n:
                state.unread.append(f"{n} {what}{'' if n == 1 else 's'} in Proxmox's list that make{'s' if n == 1 else ''} no sense")
        slow = fwguard.refusal("read_too_slow", f"Reading the firewall of {len(guests_)} guest{'' if len(guests_) == 1 else 's'} took longer than {EVERYTHING_TIMEOUT:g} s. That is too long to judge a "
                               "change on.", "Try again when the nodes are less busy, or make the change in Proxmox.") if any([g.pop("cut_off", False) for g in guests_]) else None
        return Everything(state, c, backends(nodes_, dict(zip(names, versions))), fwuse.not_loaded(state), {n: v.get("data") for n, v in zip(names, versions)},
                          {n["node"] for n in nodes_ if no_nftables(n)}, slow, nodes_, guests_)

    async def beside(node: str, rows: list[dict], vmid: int) -> tuple[dict, list[dict], list[str]]:
        """What this node loads beside the firewall of guest `vmid`, read now: (the reads of the cluster, those of the node's other guests, what of the cluster could not
        be read, in words). The node's own options and rules are `one_node`'s. Another guest or the aliases (of which only `local_network` can be one) that cannot be read have no
        known fault and stop nobody: the worst that follows is a change which waits, not a node that is cut off."""
        up, fw = online_of(rows), "/cluster/firewall"
        others = [r for r in rows if r.get("node") == node and is_guest(r) and r["vmid"] != vmid]

        async def shared() -> dict:
            rules, groups, aliases = await asyncio.gather(read(f"{fw}/rules"), read(f"{fw}/groups", name="group"), read(f"{fw}/aliases"))
            return {"rules": rules, "groups": groups, "aliases": aliases, "group_rules": await each(f"{fw}/groups", groups, "group")}
        c, guests_ = await asyncio.gather(shared(), every_guest([*(r for r in rows if r.get("type") == "node"), *others], LISTED, read_guests, EVERYTHING_TIMEOUT)
                                          if up.get(node) else none())
        unread = [what for what, r in (("the rules of the cluster", c["rules"]), ("the security groups", c["groups"]),
                                       *((f"the rules of the security group {n}", r) for n, r in c["group_rules"])) if "data" not in r]
        return c, guests_, unread

    async def none() -> list:
        return []

    async def version_part(node: str) -> Result:
        async def fetch():
            got = await versions_of(node)
            if "data" not in got:
                raise PveUnreachable("not read")  # so that it is asked again, and not remembered as unread
            return got
        return await last_or(GONE, f"fwversions:{node}", "firewall_versions", fetch)

    async def users(who: list[fwuse.Guest], since: int | None = None) -> list[tuple[fwuse.Guest, dict]]:
        users_sem = asyncio.Semaphore(CONCURRENCY)

        async def one(g: fwuse.Guest) -> dict:
            async with users_sem:
                return await k.guard.user_facts(g, since)

        async def in_time(g: fwuse.Guest) -> dict:
            try:
                return await asyncio.wait_for(one(g), USERS_TIMEOUT)
            except asyncio.TimeoutError:
                return {"status": None, "addresses": None, "unread": "timeout", "seen": [], "container": g.type == "lxc"}
        return list(zip(who, await asyncio.gather(*map(in_time, who))))

    said: dict = {"at": float("-inf"), "all": "not known", "of": {}}

    def last_word(things: list[fwuse.Thing]) -> str:
        """For the audit's attempt line. An object that the page did not show, like a new one, is not known."""
        if k.clock() - said["at"] > SAID_FOR:
            return "not known"
        if said["all"] != "passes":
            return said["all"]
        words = {said["of"].get(t, "not known") for t in things}
        return next((w for w in sorted(words) if w not in ("passes", "not known")), "not known" if "not known" in words else "passes")

    async def object_parts() -> tuple[dict, list[Result]]:
        c = await cluster()
        (n, n_parts), (g, g_parts), (o, o_parts), not_whole = await asyncio.gather(nodes(), guests(), guests("fw:guest_objects", OBJECTS), guard_whole(fwguard.IT))
        rows = (await listed()).get("data")
        names = [x["node"] for x in n.get("data", []) if x["online"]]
        versions, console = await asyncio.gather(
            asyncio.gather(*map(version_part, names)), guard_console(rows))
        g = with_objects(g, o)
        errs = fwstate.Errors()
        state = fwuse.state(c.value, n, g, errs)
        blocked = k.guard.cluster_verdict(not_whole, console, rows) or backends(n.get("data", []), dict(zip(names, (v.value for v in versions)))) or (
            fwuse.not_loaded(state) if k.guard.doors_verdict() else None)  # with `admin_sources` a change that repairs it is possible (app/fwcluster.py)
        lists = [("groups", "group", "group"), ("aliases", "name", "alias"), ("ipsets", "name", "ipset")]
        things = [(where, field, r, (kind, str(r.get(field)).lower())) for where, field, kind in lists for r in c.value[where].get("data", [])]
        found = {t: fwuse.uses(state, t) for *_, t in things}
        why = {t: None if blocked else fwuse.refusal(state, t, found[t]) or (k.guard.doors_verdict() if fwuse.on_nodes(found[t]) else None) for t in found}
        asked = {g.vmid: g for t in found if not blocked and not why[t] for g in found[t].guests}
        # its own key, which a write does not forget: the guard of a write asks them again
        facts = {} if not asked else dict((await k.cached(f"fwusers:{','.join(map(str, sorted(asked)))}", "firewall_guests", lambda: pairs(asked))).value)
        out: dict = {"writable": blocked is None, "write_blocked": blocked, "groups": None, "aliases": None, "ipsets": None}
        entries = dict(c.value["ipset_entries"])
        for where, *_ in lists:
            out[where] = [] if "data" in c.value[where] else None
        for where, field, r, t in things:
            if not blocked and not why[t]:
                why[t], _ = k.guard.users_verdict([(g, facts[g.vmid]) for g in found[t].guests], console, rows)
            out[where].append({field: r.get(field), **({"entries_digest": fwstate.rows_digest(entries[r["name"]].get("data"))} if where == "ipsets" else {}),
                               "uses": {"rules": found[t].rules, "guests": [g.row for g in found[t].guests], "partial": bool(state.unread)}, "write_blocked": why[t]})
        said.update(at=k.clock(), all=blocked["check"] if blocked else "passes", of={t: no["check"] if no else "passes" for t, no in why.items()})
        return {**out, "errors": errs.rows}, [c, *n_parts, *g_parts, *o_parts]

    async def pairs(asked: dict[int, fwuse.Guest]) -> list:
        return [[g.vmid, facts] for g, facts in await users(list(asked.values()))]

    async def guard_console(rows: list[dict] | None) -> dict:
        return (await k.cached("fwconsole", "vm", lambda: k.guard.console(rows))).value

    async def choices(key: str, path: str, scope: str, node: str | None = None, vmid: int | None = None) -> dict:
        async def fetch():
            macros, refs = await asyncio.gather(read("/cluster/firewall/macros"), read(path))
            if away([macros, refs]):
                raise PveUnreachable("no Proxmox endpoint answered")
            return {"macros": macros, "refs": refs}
        r = await k.cached(key, "firewall_choices", fetch)
        errs = fwstate.Errors()
        macros = errs.take(r.value["macros"], "cluster.macros")
        refs = errs.take(r.value["refs"], scope, node, vmid)
        return answer({"macros": None if macros is None else [{"macro": m["macro"], "descr": fwstate.text(m.get("descr"))}
                                                              for m in macros if isinstance(m.get("macro"), str)],
                       "refs": None if refs is None else references(refs), "errors": errs.rows}, [r])

    def with_objects(g: dict, o: dict) -> dict:
        """The two lists of guests as one. They were read one beside the other: a guest that only the first has was made or moved meanwhile, and counts as not read."""
        more = {x["vmid"]: x for x in o.get("data", [])}
        none = {**{p: UNREAD for p in OBJECTS}, "ipset_entries": []}
        return g if "data" not in g else {"data": [{**x, **{p: more.get(x["vmid"], none)[p] for p in none}} for x in g["data"]]}

    async def lists() -> tuple[dict, dict, list[Result]]:
        """(nodes, guests, their parts). The IP sets of the guests only where a node uses nftables, for `fwstate.cannot_apply`."""
        (n, n_parts), (g, g_parts) = await asyncio.gather(nodes(), guests())
        if any(fwstate.node_facts(x, fwstate.Errors())["backend"] == fwstate.NFTABLES for x in n.get("data", [])):
            o, o_parts = await guests("fw:guest_objects", OBJECTS)
            return n, with_objects(g, o), [*n_parts, *g_parts, *o_parts]
        return n, g, [*n_parts, *g_parts]

    async def overview_parts() -> tuple[dict, list[Result]]:
        c = await cluster()
        n, g, parts = await lists()
        return fwstate.firewall(c.value, n, g), [c, *parts]

    @app.get("/api/v1/firewall")
    async def firewall():
        return answer(*await overview_parts())

    @app.get("/api/v1/firewall/objects")
    async def firewall_objects():
        return answer(*await object_parts())

    @app.get("/api/v1/firewall/choices")
    async def firewall_choices():
        return await choices("fw:choices", "/cluster/firewall/refs", "cluster.refs")

    @app.get("/api/v1/firewall/guests")
    async def firewall_guests():
        c = await cluster()
        n, g, parts = await lists()
        return answer(fwstate.guest_list(c.value, n, g), [c, *parts])

    @app.get("/api/v1/vms/{node}/{vmid}/firewall")
    async def guest_firewall(node: str, vmid: str):
        node, id_ = k.check_node(node), k.check_vmid(vmid)
        kind = await k.guest_kind(node, id_)  # 404 for a guest that is not there
        rows = (await listed()).get("data")
        up = online_of(rows or []).get(node, False)
        c = await cluster()
        n = await node_part(node, up)
        row = {"node": node, "vmid": id_, "type": kind}

        async def fetch():
            got = await one_guest(row, up, LISTED + OBJECTS)
            if up and away([got["options"], got["rules"]]):
                raise PveUnreachable("no Proxmox endpoint answered")
            return got
        gone = {**row, "online": True, "ipset_entries": [], **{p: GONE for p in ("nets", "options", "rules", "aliases", "ipsets")}}
        g, facts, not_whole = await asyncio.gather(last_or(gone, f"vm:fw:{node}:{id_}", "vm", fetch), guard_facts(node, kind, id_, up, rows), guard_whole())
        data = fwstate.guest_detail(c.value, n.value, g.value)
        blocked = await word(node, kind, id_, k.guard.verdict(not_whole, facts, data["node_backend"], id_, rows))
        return answer({**data, "writable": blocked is None, "write_blocked": blocked}, [c, n, g])

    @app.get("/api/v1/vms/{node}/{vmid}/firewall/choices")
    async def guest_firewall_choices(node: str, vmid: str):
        node, id_ = k.check_node(node), k.check_vmid(vmid)
        kind = await k.guest_kind(node, id_)
        return await choices(f"vm:fwchoices:{node}:{id_}", f"/nodes/{node}/{kind}/{id_}/firewall/refs", "guest.refs", node, id_)

    return View(node=lambda name: one_node(name, True), standing=standing, fresh=fresh, everything=everything, users=users, said=last_word,
                guests=guests, cached=k.cached, beside=beside)
