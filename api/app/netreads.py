# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 and SDN-01: what a change of a network is judged on, read now and never from the cache. app/netwrite.py (one node) and app/sdnwrite.py (all of them) use it, and share the turn: one write
of the cluster's networks at a time.

What could not be read is in the answer as an error, and the guards refuse with it. Nothing here says no by itself, except when the cluster has no such node or that node's own network could not be read."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable
from urllib.parse import urlsplit

from fastapi import Request

from . import fwguard, netcarry, netdiff, netguard, netstate, sdnstate
from .auth import Identity
from .fwguard import Network
from .fwstate import NET_RE, flag
from .fwview import error_word, shaped
from .netguard import row
from .pve import PveError, PveHttpError
from .writes import RateLimit, WriteRefused

TIMEOUT = 8.0  # per read, as in app/netview.py
READS = 8  # at a time
LOOKS_PER_MINUTE = 120
MOVES = ("qmigrate", "vzmigrate", "hamigrate", "harelocate", "migrateall", "srvreload", "reloadnetworkall")  # tasks that a reload of a network must not meet
HA_RESTS = ("stopped", "disabled", "ignored")
FIREWALL = row("busy", "Overvisor is still checking a change of the cluster's firewall. Wait until it has ended.")


@dataclass
class Seen:
    """A node's network, read now."""
    facts: netguard.Facts
    digest: str
    changes: Any  # Proxmox's difference with nothing cut out: never shown

    @property
    def read(self) -> netstate.Read:
        return self.facts.read


@dataclass
class Everything:
    """The whole cluster, read now."""
    reads: dict  # as netguard.Facts has them
    states: dict[str, bool]  # node → online
    nodes: dict[str, netstate.Read | str]
    raw: dict[str, tuple[list[dict], Any] | None]  # node → Proxmox's (`data`, `changes`)


@dataclass
class Reader:
    client: Any  # the read token
    endpoints: tuple[str, ...]
    sources: tuple[Network, ...]  # console_sources
    admins: tuple[Network, ...]  # admin_sources
    console_guest: int | str | None  # the guest that Overvisor runs on
    own: Callable[[], Any]  # fwwrite.own_addresses: where the API's own connections come from
    probes: Iterable[str]  # the endpoints that the watch can ask, each by itself
    firewall_busy: Callable[[], bool]  # a change of the firewall is being checked (app/fwwatch.py)
    key: bytes  # of the digests, as app/netview.py has it
    turn: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def get(self, path: str, shape: type = list, params: dict | None = None, call: Any = None) -> dict:
        """{"data"} or {"error"}."""
        try:
            return shaped(await asyncio.wait_for((call or self.client.get)(path, params), TIMEOUT), shape)
        except PveHttpError as e:
            return {"error": "unreachable" if e.status >= 590 else "pve_error"}
        except (PveError, asyncio.TimeoutError) as e:
            return {"error": error_word(e)}

    async def network(self, node: str) -> tuple[list[dict], Any]:
        """(`data`, `changes`), or an exception."""
        data, changes = await asyncio.wait_for(self.client.network_get(f"/nodes/{node}/network"), TIMEOUT)
        if "data" not in shaped(data, list) or not all(isinstance(r.get("iface"), str) and r["iface"] for r in data):
            raise PveHttpError(200)  # an answer, but not one that can be understood
        return data, changes

    async def everything(self, node: str | None = None) -> Everything:
        """Everything the guards ask for. What could not be read is in it as an error, which refuses. node: one that has to be in the cluster."""
        turns = asyncio.Semaphore(READS)

        async def get(*a: Any, **kw: Any) -> dict:
            async with turns:
                return await self.get(*a, **kw)

        async def one_node(n: str) -> tuple[Any, tuple[list[dict], Any] | None]:
            async with turns:
                try:
                    data, changes = await self.network(n)
                except (PveError, asyncio.TimeoutError) as e:
                    return error_word(e), None
            return netstate.understand({"data": data, "changes": changes}, self.key), (data, changes)

        async def nets(g: dict) -> dict:
            """The network cards of a guest as they are, and as they will be after its next start."""
            out = {**{x: g.get(x) for x in ("vmid", "name", "node", "type", "status")}, "template": bool(flag(g.get("template", 0)))}
            path = f"/nodes/{g['node']}/{g['type']}/{g['vmid']}/config"
            now, then = await asyncio.gather(get(path, dict, {"current": "1"}), get(path, dict))
            if "error" in now or "error" in then:
                return {**out, "nets": {"error": now.get("error") or then["error"]}}
            cards = {n: v for n, v in now["data"].items() if NET_RE.fullmatch(n)}
            waits = {f"{n} (waits)": v for n, v in then["data"].items() if NET_RE.fullmatch(n) and cards.get(n) != v}
            return {**out, "nets": {"data": {**cards, **waits}}}

        status, resources = await asyncio.gather(get("/cluster/status"), get("/cluster/resources"))
        states = netstate.node_states(status, resources)
        if node is not None and node not in states and "data" in status and "data" in resources:
            raise WriteRefused(404, "not_found", f"No node {node} in the cluster")
        online = [n for n, up in states.items() if up]
        guests = [g for g in resources.get("data", []) if g.get("type") in ("qemu", "lxc") and type(g.get("vmid")) is int and states.get(str(g.get("node")))]
        corosync, qdevice, options, storage, zones, vnets, rows, cards, dns = await asyncio.gather(
            get("/cluster/config/nodes"), get("/cluster/config/qdevice", dict), get("/cluster/options", dict), get("/storage"), get("/cluster/sdn/zones", params={"pending": "1"}),
            get("/cluster/sdn/vnets", params={"pending": "1"}), asyncio.gather(*map(one_node, online)), asyncio.gather(*map(nets, guests)), asyncio.gather(*(get(f"/nodes/{n}/dns", dict) for n in online)))
        return Everything({"status": status, "resources": resources, "corosync": corosync, "qdevice": qdevice, "options": options, "storage": storage, "zones": zones, "vnets": vnets,
                           "dns": dict(zip(online, dns)), "guests": {"data": cards} if "data" in resources else resources}, states, {n: got for n, (got, _) in zip(online, rows)}, dict(zip(online, (raw for _, raw in rows))))

    def seen(self, e: Everything, node: str) -> Seen:
        """The cluster from this node."""
        mine = e.raw.get(node)
        if mine is None:
            raise WriteRefused(409, "refused", f"The network of {node} cannot be read now.", refused=[
                row("partial", f"The network of {node} could not be read.") if e.states.get(node) else row("node_offline", f"{node} is offline.")])
        own = self.own()
        guards: dict[Network, str] = {}
        for entry, nets_ in (("firewall_guard.console_sources", self.sources), ("firewall_guard.admin_sources", self.admins), ("Overvisor's own address", [fwguard.network(str(ip)) for ip in own or ()])):
            for net in nets_:
                guards[net] = f"{guards[net]} and {entry}" if net in guards else entry
        facts = netguard.Facts(
            node=node, nodes=e.nodes, rows=[r for r in map(netdiff.plain, mine[0]) if r["iface"] != "lo"], endpoints=self.endpoints, guards=tuple(guards), guard_names=guards, console_guest=self.console_guest,
            guards_told=bool(self.sources and self.admins) and own is not None, reads=e.reads)
        return Seen(facts, facts.read.digest, mine[1])

    async def look(self, node: str) -> Seen:
        return self.seen(await self.everything(node), node)

    async def around(self, nodes: Iterable[str], sdn: bool = True) -> list[dict]:
        """What must rest while the network of these nodes is loaded again: HA, migrations, the firewall's own check, and SDN, unless it is SDN that is applied (`sdn` False). Then every node of the
        cluster loads its network, whether or not anything changes there: a reload of any one must rest too."""
        nodes = set(nodes)

        async def get(path: str, call: Any = None, params: dict | None = None) -> Any:
            try:
                return await asyncio.wait_for((call or self.client.get)(path, params), TIMEOUT)
            except (PveError, asyncio.TimeoutError) as e:
                return e
        ha, tasks = await asyncio.gather(get("/cluster/ha/status/current"), get("/cluster/tasks"))
        out: list[dict] = []

        def rows_of(got: Any, what: str) -> list[dict]:
            if isinstance(got, list) and all(isinstance(r, dict) for r in got):
                return got
            out.append(row("partial", f"{what} could not be read."))
            return []
        for r in rows_of(ha, "HA's state"):
            node = r.get("node")
            if r.get("type") == "lrm" and node in nodes and re.search(r"\(\s*active\b", str(r.get("status"))):
                out.append(row("ha", f"HA's service on {node} is still active, so its watchdog is on: a node that is cut off now is fenced. It rests some minutes after the last HA resource has left."))
            if r.get("type") != "service":
                continue
            states = {str(r.get(x)) for x in ("state", "crm_state") if r.get(x)}
            if states & {"migrate", "relocate", "request_start_balance", "recovery", "fence"}:
                out.append(row("ha", f"HA is moving {r.get('sid')} now."))
            elif node in nodes and not (states and states <= set(HA_RESTS)):
                out.append(row("ha", f"{r.get('sid')} is an HA resource and runs on {node}: a node that is cut off is fenced. Move it to another node first."))
        for t in rows_of(tasks, "The running tasks"):
            if t.get("type") in MOVES and not t.get("endtime") and not t.get("status") and (t["type"] != "srvreload" or not sdn or t.get("node") in nodes):
                out.append(row("moving", f"A task is running that this would disturb: {t['type']} {t.get('id') or ''} on {t.get('node')}."))
        if sdn:
            waits = await self.sdn_waits(get, rows_of, out)
            if waits:
                out.append(row("sdn_waits", f"Something of SDN is staged too, and would go along: {', '.join(waits)}. Apply it or take it back in Proxmox first."))
        if self.firewall_busy():
            out.append(FIREWALL)
        return netguard.unique(out)

    async def sdn_waits(self, get: Any, rows_of: Any, out: list[dict]) -> list[str]:
        """What of SDN is staged, in words."""
        zones, vnets, *others = await asyncio.gather(
            get("/cluster/sdn/zones", params={"pending": "1"}), get("/cluster/sdn/vnets", params={"pending": "1"}), *(get(path, self.client.sdn_get, params) for path, params in sdnstate.OTHERS.values()))
        waits = [f"zone {r.get('zone')}" for r in rows_of(zones, "The SDN zones") if netcarry.waits(r)]
        named = rows_of(vnets, "The VNets")
        waits += [f"VNet {r.get('vnet')}" for r in named if netcarry.waits(r)]
        ids = [str(r.get("vnet")) for r in named if re.fullmatch(r"[A-Za-z][A-Za-z0-9]{1,7}", str(r.get("vnet")))]
        if len(ids) < len(named):
            out.append(row("partial", "A VNet has a name that cannot be read, so its subnets were not read."))
        subnets = await asyncio.gather(*(get(f"/cluster/sdn/vnets/{v}/subnets", self.client.sdn_get, {"pending": "1"}) for v in ids))
        waits += [f"subnet {r.get('subnet')}" for v, got in zip(ids, subnets) for r in rows_of(got, f"The subnets of {v}") if netcarry.waits(r)]
        for kind, got in zip(sdnstate.OTHERS, others):
            if isinstance(got, PveHttpError) and got.status == 501:
                continue  # this Proxmox has no such thing
            try:
                n = sdnstate.count_waiting(kind, got)
            except (ValueError, AttributeError):
                out.append(row("partial", f"SDN's {kind} could not be read."))
                continue
            waits += [f"{n} of SDN's {kind}"] if n else []
        return waits

    def ways(self, f: netguard.Facts) -> tuple[list[str], list[str]]:
        """(the endpoints that are this node, those that are another one)"""
        ips = {str(r.get("name")): netcarry.address(r.get("ip")) for r in f.reads["status"].get("data", []) if r.get("type") == "node"}
        at: dict[str, set] = {n: {ips.get(n)} - {None} | {netcarry.address(a.split("/")[0]) for i in r.ifaces for a in i.addresses} for n, r in f.nodes.items() if isinstance(r, netstate.Read)}
        own, others = [], []
        for p in self.probes:
            ip = netcarry.address(urlsplit(p).hostname)
            on = {n for n, has in at.items() if ip is not None and ip in has}
            if on == {f.node}:
                own.append(p)
            elif on and f.node not in on:
                others.append(p)
        return own, others


def look_gate(helpers: Any) -> Callable[[Request], Awaitable[Identity]]:
    """For what changes nothing but reads a lot: an admin, with a budget of its own that all of these routes share."""
    looks = RateLimit(LOOKS_PER_MINUTE, clock=helpers.ctx.clock)

    async def look_gate(request: Request) -> Identity:
        who = helpers.identity(request)
        origin = request.headers.get("origin")
        if request.method != "GET" and request.headers.get("x-overvisor-intent") != "1":
            raise WriteRefused(403, "csrf", "Missing X-Overvisor-Intent header")
        if origin is not None and origin != helpers.ctx.settings.origin:
            raise WriteRefused(403, "csrf", "Cross-origin request refused")
        if not who.is_admin:
            raise WriteRefused(403, "forbidden", "Needs overvisor-admins")
        if not looks.allow(who.oid):
            raise WriteRefused(429, "rate_limited", "Too many checks in a minute; wait a moment")
        return who
    return look_gate


async def body_of(request: Request) -> Any:
    try:
        return await request.json()
    except ValueError:
        return None
