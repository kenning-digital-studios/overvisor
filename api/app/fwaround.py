# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: what the evaluator (app/fweval.py) must know beside the firewall's own configuration, read now and in one go with the read token. Nothing
here is taken from the pages' cache. The contract is in api/README.md.

**What is missing, or contradicts itself, is left out, and the evaluator says `unknown` for it.** There is no default for any of it:

    addresses       where Overvisor, the admins and the other nodes reach a node: its address in cluster/status, the ones that clusters.json has for it,
                    and its address in the network for migrations. Only when the node has them on an interface that is up
    local_network   Proxmox takes the first route that holds the node's address (PVE/Firewall.pm, local_network). The API does not show routes, so it is
                    the network of the one interface that holds this address; when several do, it is not known
    versions        apt/versions, as it answers now
    links           corosync's links from cluster/config/totem and cluster/config/nodes: port 5405 + the number of the link unless `mcastport` says another.
                    None when the transport is not knet
    console         firewall_guard.console_sources and the source addresses of the API's own connections. () when one of these cannot be told
    sdn_sets        the IP sets that SDN makes (`scope: sdn` in cluster/firewall/refs): one with the name of a set of the cluster takes its place
    served          for every storage in Proxmox's list that other nodes use: the node that has its address, from which addresses the others come, and the ports.
                    What a storage is on is app/netcarry.py's answer (`reached`). A name may be any node. Nothing is known about a node whose network was not read
    migration       the same for migrations and replications without encryption, on the address in their network
    vnets           is a VNet's firewall on? Also of one that waits to be deleted, which still runs

A static route to a smaller part of the node's own network, made by hand, is not seen: Proxmox would then let in less than this module says. Nor is an address
that Proxmox's list of interfaces does not have (on `lo`, of a service that moves it between nodes, of a file in interfaces.d): a storage on one counts as outside, unless corosync or
cluster/status name the address too."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Iterable
from urllib.parse import urlsplit

from . import fweval, fwguard, fwstate, netcarry, netstate
from .pve import PveError

READ_TIMEOUT = 8.0
COROSYNC_PORT = 5405
VNET_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{1,7}\Z")
ISCSI_PORT, PBS_PORT = 3260, 8007
CEPH = ("rbd", "cephfs")
CEPH_PORTS = ((3300, 3300), (6789, 6789), (6800, 7300))
MOVING_PORTS = ((60000, 60050),)
FREE_NFS = "Without vers=4 in its options NFS needs ports that are not fixed: set an option like vers=4.2 at the storage, or let in everything from the nodes that use it."
CLEAR = "Write the addresses of the nodes into clusters.json, as they are in Proxmox, and restart the API."


@dataclass
class Facts:
    around: fweval.Around
    name: str | None = None  # the cluster's, or that of a node in no cluster; what a person types
    online: list[str] = field(default_factory=list)
    unclear: dict | None = None  # a refusal: which node an address in clusters.json is cannot be told


def host(endpoint: str) -> fwguard.Address | None:
    """The address of an endpoint; None when it is a name."""
    try:
        return ipaddress.ip_address(urlsplit(endpoint).hostname or "")
    except ValueError:
        return None


def named(status: Any) -> str | None:
    """The cluster's name in cluster/status."""
    rows = [r for r in status if isinstance(r, dict)] if isinstance(status, list) else []
    found = [r.get("name") for kind in ("cluster", "node") for r in rows if r.get("type") == kind]
    return found[0] if found and isinstance(found[0], str) and found[0] else None


# ---- pure ----

Interface = ipaddress.IPv4Interface | ipaddress.IPv6Interface


def rows_of(got: Any) -> list[netcarry.Iface] | None:
    """A node's interfaces in the state that runs. None: not read, or a waiting change leaves it open."""
    if not isinstance(got, tuple) or not isinstance(got[0], list) or not all(isinstance(r, dict) and isinstance(r.get("iface"), str) for r in got[0]):
        return None
    read = netstate.understand({"data": got[0], "changes": got[1]})
    if read.difference is not None and not read.difference.complete:
        return None
    return read.ifaces


def interfaces(rows: list[netcarry.Iface] | None) -> list[Interface] | None:
    """Every address of those that are up."""
    return None if rows is None else [ipaddress.ip_interface(a) for i in rows if i.active for a in i.addresses]


def of_node(ip: Any, has: list | None, endpoints: list[fwguard.Address], migration: fwguard.Network | None, asked: bool) -> tuple[list[str], list[str]]:
    """(its addresses, its local network). ip: of cluster/status. asked: is a network for migrations set?"""
    try:
        own = ipaddress.ip_address(ip)
    except ValueError:
        return [], []
    if has is None or own not in {i.ip for i in has}:
        return [], []
    moves = [i.ip for i in has if migration is not None and i.version == migration.version and i.ip in migration]
    addresses = dict.fromkeys([own, *(e for e in endpoints if e in {i.ip for i in has}), *moves])
    around = {i.network for i in has if i.version == own.version and own in i.network and i.network.prefixlen}
    return [] if asked and not moves else [str(a) for a in addresses], [str(n) for n in around] if len(around) == 1 else []


def links(totem: Any, rows: Any, names: list[str]) -> list[fweval.Link] | None:
    """names: every node of the cluster. A node without an address on a link that others have has None there."""
    if not isinstance(totem, dict) or not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows) or totem.get("transport") not in (None, "knet"):
        return None
    of = {str(r.get("name") or r.get("node")): r for r in rows}
    if len(of) != len(rows) or set(of) != set(names):
        return None
    given = totem.get("interface") or {}
    if not isinstance(given, dict) or not all(isinstance(x, dict) for x in given.values()):
        return None
    by_number = {str(x.get("linknumber", k)): x for k, x in given.items()}
    numbers = sorted({int(m[1]) for r in rows for k in r if (m := netcarry.RING_RE.fullmatch(str(k)))} | {int(n) for n in by_number if n.isascii() and n.isdigit()})
    out = []
    for n in numbers:
        port, over = by_number.get(str(n), {}).get("mcastport"), by_number.get(str(n), {}).get("knet_transport")
        known = COROSYNC_PORT + n if port in (None, "") else int(port) if str(port).isascii() and str(port).isdigit() and 0 < int(port) < 65536 else None
        out.append(fweval.Link(n, known if over in (None, "", "udp") else None, {name: a if isinstance(a := of[name].get(f"ring{n}_addr"), str) else None for name in names}))
    return out or None


def sdn_sets(refs: Any) -> set[str] | None:
    """The names of the IP sets that SDN makes. None: not read, or a row of it makes no sense."""
    if not isinstance(refs, list) or not all(isinstance(r, dict) and all(isinstance(r.get(k), str) for k in ("type", "scope", "name")) for r in refs):
        return None
    return {r["name"] for r in refs if (r["type"], r["scope"]) == ("ipset", "sdn")}


# ---- what the nodes serve to each other ----

@dataclass
class Place:
    """Where a node is in the networks."""
    up: list[Interface]  # what it can speak from
    all: set[fwguard.Address]  # every address that is known to be its own, also on an interface that is down
    dynamic: set[int]  # 4, 6: it has an address of this version that Proxmox does not know

    def speaks_from(self, to: fwguard.Address) -> list[str]:
        """The addresses from which it may open a connection to this one: those in the narrowest network that has it, else, over a gateway, any. []: not known."""
        mine = [i for i in self.up if i.version == to.version]
        near = [i for i in mine if to in i.network]
        most = max((i.network.prefixlen for i in near), default=None)
        if near:
            return [str(i.ip) for i in near if i.network.prefixlen == most]
        return [] if to.version in self.dynamic else [str(i.ip) for i in mine]


Places = dict[str, Place | None]  # node → None: its network was not read


def _option(s: dict, name: str) -> list[str]:
    """The values of a mount option."""
    return [v for k, eq, v in (o.strip().partition("=") for o in (fwstate.text(s.get("options")) or "").split(",")) if k == name and eq]


def _port(values: list[Any], default: int) -> tuple[tuple[int, int], ...]:
    """(): it cannot be read."""
    ports = [fwstate.number(v) for v in values] or [default]
    return ((ports[0], ports[0]),) if len(ports) == 1 and ports[0] is not None and 0 < ports[0] < 65536 else ()


def ports_of(s: dict) -> tuple[str, tuple[tuple[int, int], ...], str | None]:
    """(what it is called, its TCP ports, why these may not be all). (): not known, so everything has to get in."""
    kind = fwstate.text(s.get("type")) or "?"
    odd = "Which port it uses cannot be read in its settings."
    if kind == "nfs":
        versions = [*_option(s, "vers"), *_option(s, "nfsvers")]
        words = {o.strip() for o in (fwstate.text(s.get("options")) or "").split(",")}
        if not versions or not all(re.fullmatch(r"4(\.[0-9])?", v) for v in versions):
            return "NFS", (), FREE_NFS  # Proxmox asks showmount then whether it is online, and that asks mountd (PVE/Storage/NFSPlugin.pm, check_connection)
        ports = _port(_option(s, "port"), 2049) if words.isdisjoint({"udp", "rdma"}) and set(_option(s, "proto")) <= {"tcp", "tcp6"} else ()
        return "NFS", ports, None if ports else odd
    if kind == "cifs":
        ports = _port(_option(s, "port"), 445)
        return "SMB", ports, None if ports else odd
    if kind == "pbs":
        ports = _port([s["port"]] if s.get("port") not in (None, "") else [], PBS_PORT)
        return "Proxmox Backup Server", ports, None if ports else odd
    if kind in ("iscsi", "iscsidirect", "zfs"):
        portal = (fwstate.text(s.get("portal")) or "").strip()
        m = re.fullmatch(r"(?:\[[^\[\]\s]+\]|[^\s:\[\]]+)(?::([0-9]+))?", portal)
        ports = _port([], ISCSI_PORT) if netcarry.address(portal) else _port([m[1]] if m[1] else [], ISCSI_PORT) if m else ()
        return "ZFS over iSCSI" if kind == "zfs" else "iSCSI", (*((22, 22),) * bool(ports and kind == "zfs"), *ports), None if ports else odd
    return re.sub(r"[^A-Za-z0-9_.-]", "?", kind)[:40], (), "Which ports this type uses is not known here."


def hosts_of(s: dict) -> tuple[list[fwguard.Address], list[str]]:
    """(the addresses that a storage is on, the names), without what is each node itself. Of a type that is not known here every address in its settings counts."""
    hosts = netcarry.reached(s)
    found = [a for h in hosts if (a := netcarry.address(h))]
    if s.get("type") not in KNOWN:
        found += [a for v in s.values() if isinstance(v, str) for h in netcarry.servers(v) if (a := netcarry.address(h))]
    return [a for a in dict.fromkeys(found) if not a.is_loopback], [h for h in hosts if netcarry.address(h) is None and h.lower() != "localhost"]


KNOWN = (*netcarry.LOCAL_STORAGE, *CEPH, "nfs", "cifs", "pbs", "iscsi", "iscsidirect", "zfs")


def users_of(s: dict, storages: list[dict], names: list[str]) -> set[str]:
    """The nodes on which a storage is on, or an LVM that lies on it."""
    def on(r: dict) -> set[str]:
        return {n for n in names if netcarry.here(r, n)} if fwstate.flag(r.get("disable") or 0) is not True else set()
    above = [r for r in storages if (fwstate.text(r.get("base")) or "").partition(":")[0] == s["storage"]]
    return on(s).union(*map(on, above))


def _flow(what: str, ports: tuple[tuple[int, int], ...], clients: Iterable[str], places: Places, to: fwguard.Address, doubt: str | None, seen: bool = True) -> fweval.Flow:
    """seen: the node has this address. Without one address of every client the flow has none: then it is unknown."""
    each = [p.speaks_from(to) if (p := places[c]) else [] for c in sorted(clients)]
    return fweval.Flow(what, ports, tuple(dict.fromkeys(a for x in each for a in x)) if all(each) else (), str(to) if seen else None, doubt)


def served(storages: Any, places: Places) -> dict[str, list[fweval.Flow]]:
    """Node → what it serves to the others. A node is missing when that cannot be told."""
    names = sorted(places)
    if not isinstance(storages, list) or not all(isinstance(s, dict) and isinstance(s.get("storage"), str) and isinstance(s.get("type"), str) for s in storages):
        return {}
    out: dict[str, list[fweval.Flow]] = {n: [] for n, p in places.items() if p}
    placed = {a for p in places.values() if p for a in p.all}
    ceph: list[str | None] = []  # why it is not certain that Ceph runs on these nodes; None: it is
    for s in storages:
        if s["type"] in netcarry.LOCAL_STORAGE:
            continue
        found, by_name = hosts_of(s)
        may = {n: {a.version for a in found if a not in placed and a.version in p.dynamic} for n, p in places.items() if p}  # its unknown address may be the storage's
        nowhere = not netcarry.reached(s) and not found
        if s["type"] in CEPH:  # its daemons run, and speak to each other, whether or not this storage is on
            if nowhere or not placed.isdisjoint(found):
                ceph.append(None)
            elif by_name or any(may.values()):
                ceph.append(f"Whether Ceph runs on these nodes cannot be told from its storage {s['storage']}, because {'its monitor is given by name' if by_name else 'a node has an address that Proxmox does not know'}.")
            continue
        kind, ports, doubt = ports_of(s)
        users = users_of(s, storages, names)
        for n, flows in out.items():
            others, place = users - {n}, places[n]
            if not others or not place:
                continue
            what = f"The {kind} storage {s['storage']}, which {n} serves to {', '.join(sorted(others))}"
            maybe = f"The {kind} storage {s['storage']}, which {n} may serve to {', '.join(sorted(others))}"
            flows += [_flow(what, ports, others, places, a, doubt) for a in found if a in place.all]
            if by_name or nowhere:
                why = f"Whether its server {by_name[0]} is {n} cannot be told: give the storage an address." if by_name else "Proxmox does not say where it is."
                can = {o for o in others if (p := places[o]) and not p.dynamic and {i.version for i in p.up} & {a.version for a in place.all}}
                for a in sorted(place.all, key=str):  # over IPv6 only from those that have it
                    from_ = [o for o in can if (p := places[o]) and p.speaks_from(a)]
                    flows += [_flow(maybe, ports, from_, places, a, f"{why} {doubt or ''}".strip())] if from_ else []
                if can != others:
                    flows.append(fweval.Flow(maybe, ports, (), None, why))
                may[n] |= place.dynamic
            for v in sorted(may[n]):
                far = next((a for a in found if a.version == v), None) or (ipaddress.ip_address("0.0.0.0") if v == 4 else ipaddress.ip_address("::"))
                flows.append(_flow(maybe, ports, others, places, far, f"{n} has an address that Proxmox does not know, and this storage may be on it.", False))
    if ceph:
        why = None if None in ceph else ceph[0]
        for n, flows in out.items():
            flows += _ceph(n, places, why)
    return out


def _ceph(n: str, places: Places, doubt: str | None) -> list[fweval.Flow]:
    """Between all addresses of the nodes in the networks that they share, because which one Ceph uses is not read."""
    what, mine, out = f"Ceph on {n}", places[n], []
    others = {o: p for o, p in places.items() if o != n}
    if not mine or not all(others.values()):
        return [fweval.Flow(what, CEPH_PORTS, (), None, doubt)] if others else []
    near: dict[Interface, list[str]] = {}
    alone = {o for o, p in others.items() if p and (p.dynamic or mine.dynamic)}
    for o, p in others.items():
        pairs = [(b, a) for b in mine.up for a in (p.up if p else []) if a.version == b.version and (a.ip in b.network or b.ip in a.network)]
        for b, a in pairs:
            near.setdefault(b, []).append(str(a.ip))
        if not pairs:
            alone.add(o)
    out = [fweval.Flow(what, CEPH_PORTS, tuple(dict.fromkeys(far)), str(b.ip), doubt) for b, far in near.items()]
    return [*out, fweval.Flow(f"{what}, from {', '.join(sorted(alone))}", CEPH_PORTS, (), None, doubt)] if alone else out


def migration(options: Any, places: Places, own: dict[str, list[str]]) -> dict[str, list[fweval.Flow]]:
    """Node → the migrations and replications to it that are not encrypted. own: node → its addresses, the first is that of cluster/status."""
    if not isinstance(options, dict):
        return {}
    first = options.get("migration") or ("insecure" if fwstate.flag(options.get("migration_unsecure") or 0) is not False else None)
    out: dict[str, list[fweval.Flow]] = {n: [] for n in places}
    for what, value in (("Migrations", first), ("Replications", options.get("replication"))):
        p = netcarry.props(value, "type")
        kind, cidr = p.get("type") or "secure", p.get("network")
        if kind == "secure":
            continue
        try:
            net = ipaddress.ip_network(str(cidr), strict=False) if cidr not in (None, "") else None
        except ValueError:
            return {}
        if kind != "insecure":
            return {}
        for n, place in places.items():
            to = [i.ip for i in place.up if i.version == net.version and i.ip in net] if place and net else [ipaddress.ip_address(a) for a in own.get(n, [])[:1]]
            said = f"{what} to {n} without encryption"
            others = [o for o in places if o != n]
            if others:
                out[n] += [_flow(said, MOVING_PORTS, others, places, a, None) for a in to] or [fweval.Flow(said, MOVING_PORTS, (), None)]
    return out


def around(names: list[str], status: Any, networks: dict[str, Any], versions: dict[str, Any], no_nftables: set[str], totem: Any, corosync: Any, options: Any, vnets: dict[str, bool | None],
           refs: Any, storages: Any, endpoints: tuple[str, ...], own: set[fwguard.Address] | None, sources: tuple[fwguard.Network, ...], admins: tuple[fwguard.Network, ...], overvisor: int | str | None) -> Facts:
    """From what was read; None for what was not. own: the source addresses of the API's own connections (fwwrite.own_addresses)."""
    rows = [r for r in status if isinstance(r, dict)] if isinstance(status, list) else []
    ips = {r.get("name"): r.get("ip") for r in rows if r.get("type") == "node"}
    read_ = {n: rows_of(networks.get(n)) for n in names}
    has = {n: interfaces(r) for n, r in read_.items()}
    hosts = [host(e) for e in endpoints]
    cidr = netcarry.props(options.get("migration") if isinstance(options, dict) else None, "type").get("network")
    try:
        net = ipaddress.ip_network(str(cidr), strict=False) if cidr not in (None, "") else None
    except ValueError:
        net = None
    asked = not isinstance(options, dict) or cidr not in (None, "")
    out, facts = fweval.Around(versions=versions, no_nftables=no_nftables, admins=admins, overvisor=overvisor, vnets=vnets, sdn_sets=sdn_sets(refs)), None
    for n in names:
        addresses, local = of_node(ips.get(n), has[n], [h for h in hosts if h], net, asked)
        if addresses:
            out.addresses[n] = addresses
        if local:
            out.local_network[n] = local
    out.links = links(totem, corosync, names)
    places: Places = {n: None if (r := read_[n]) is None else Place(has[n] or [], {i.ip for x in r for i in map(ipaddress.ip_interface, x.addresses)} | {
        a for v in (ips.get(n), *(link.addresses.get(n) for link in out.links or [])) if (a := netcarry.address(v))}, {v for x in r for v in x.dynamic}) for n in names}
    out.served, out.migration = served(storages, places), migration(options, places, out.addresses)
    there = {i.ip for rows_ in has.values() if rows_ for i in rows_}
    odd = [urlsplit(e).hostname or "?" for e, h in zip(endpoints, hosts) if h is None or (h not in there and None not in has.values())]
    if odd:
        facts = fwguard.refusal("endpoint_unclear", f"clusters.json has {', '.join(odd)}, and no node has this as its address. So it cannot be told from where Overvisor reaches the nodes.", CLEAR)
    if sources and own is not None and not odd:
        out.console = tuple(dict.fromkeys([*sources, *(ipaddress.ip_network(a) for a in sorted(own, key=lambda a: (a.version, int(a))))]))
    return Facts(out, named(status), sorted(str(r.get("name")) for r in rows if r.get("type") == "node" and fwstate.flag(r.get("online")) is True), facts)


# ---- the reads ----

async def _or_none(read: Awaitable[Any]) -> Any:
    try:
        return await asyncio.wait_for(read, READ_TIMEOUT)
    except (PveError, asyncio.TimeoutError):
        return None


async def _vnets(client: Any) -> dict[str, bool | None]:
    """A list that cannot be read is one VNet of which nothing is known."""
    rows = await _or_none(client.get("/cluster/sdn/vnets", {"pending": "1"}))
    if not isinstance(rows, list) or not all(isinstance(r, dict) and isinstance(r.get("vnet"), str) and VNET_RE.fullmatch(r["vnet"]) for r in rows):
        return {"?": None}
    names = sorted({r["vnet"] for r in rows})

    async def one(name: str) -> bool | None:
        got = await _or_none(client.sdn_get(f"/cluster/sdn/vnets/{name}/firewall/options"))
        return fwstate.flag(got.get("enable", 0)) if isinstance(got, dict) else None
    return dict(zip(names, await asyncio.gather(*map(one, names))))


async def read(client: Any, names: list[str]) -> dict:
    """The arguments of `around` that only this module reads. The rest comes from app/fwview.py's reads of the same moment."""
    status, totem, corosync, options, refs, storages, vnets, *networks = await asyncio.gather(
        _or_none(client.get("/cluster/status")), _or_none(client.get("/cluster/config/totem")), _or_none(client.get("/cluster/config/nodes")), _or_none(client.get("/cluster/options")),
        _or_none(client.get("/cluster/firewall/refs")), _or_none(client.get("/storage")),
        _vnets(client), *(_or_none(client.network_get(f"/nodes/{n}/network")) for n in names))
    return {"status": status, "totem": totem, "corosync": corosync, "options": options, "refs": refs, "storages": storages, "vnets": vnets, "networks": dict(zip(names, networks))}
