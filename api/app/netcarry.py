# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01: what each interface of a node carries. Pure: what was read in, chips out, no I/O.

Later phases refuse a change by what this module says, so **a chip that is missing is the serious fault**: what cannot be told is a chip `unknown` with the
reason, on every interface that it may be about. A chip is {what, detail, how, via, after, by}; api/tests/test_net01_contract.py describes it.

Running and waiting values are never mixed: everything is worked out once for what runs, once more for the staged file when there is one, and once more with
SDN's waiting values when there are any. SDN's apply takes the staged file along, so the last one has both. What only a later one gives has
`after: true`, and `how: staged` when it is a use; what only the last one gives has `by: sdn`.

- An address of the node itself is on the interface that has exactly this address. On none: unknown, on every interface.
- An address elsewhere goes out where the kernel would send it: the interface with the longest prefix that holds it. If that one has no link, the next
  one counts too; if none is left, the interfaces with the default gateway (`routed`). Without one: unknown.
- What has no address to look for (a server given by name, a list that was not read) is unknown on every interface that has or gets an address,
  because only these send traffic of the node itself. A storage's server given by name may be this node, also when the storage is not used here.
- Proxmox does not list an interface that stands only in a file of interfaces.d, not even while it runs (seen), and nothing of what stands there. So guests
  and SDN that cannot be placed are unknown on every bridge and on all that belongs to nothing, where such a bridge may be. A card, a bond or a VLAN that is up,
  belongs to nothing and has nothing that says what for is unknown by itself.
- An interface whose own address is not known (DHCP) may lead anywhere: unknown. So may each one that has an address, while an iSCSI storage is used here.
- An address that nobody could read is unknown on every interface, like one that no interface has.
- What an interface carries, those below it carry: the ports of a bridge, the slaves of a bond, the raw device of a VLAN. A slave that is down still counts.
  An interface below that is not listed makes its owner unknown, and every card, bond and VLAN that belongs to nothing. When Proxmox does not name what is below at
  all, or the type of the interface is not known, every interface is unknown.

Not known, and said on the page: routes, `post-up` lines, which further portals an iSCSI target has, multicast, services outside Proxmox.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .fwguard import Address
from .fwstate import flag, text

WHAT = ("management", "corosync", "storage", "migration", "backup", "guests", "sdn", "unknown")
HOW = ("address", "endpoint", "gateway", "serves", "subnet", "routed", "default", "config", "staged",
       "name", "not_found", "not_read", "no_route", "dynamic", "not_told")
NO_USE = "but Proxmox's network file does not say what for"  # the end of a chip `unknown`: up, and nothing else is known. app/netguard.py asks for it
NO_LEG = "migration: no interface has an address in "  # the start of another one: nobody is in the migration network. app/netguard.py asks for it too
NOT_HERE = ", which this node does not list"  # the end of a chip `unknown` that begins with ZONE: an SDN zone names a bridge that the node does not have. app/sdnguard.py asks for it
ZONE = "SDN: zone "
IMPLIED = "implied"  # no chip: another chip says it already. Kept until the end, so that the staged state does not bring it as something new
WORDS = {"not_permitted": "not permitted", "unreachable": "no answer", "timeout": "no answer in time", "pve_error": "an error from Proxmox"}
RING_RE = re.compile(r"^ring([0-9]+)_addr\Z")
LOCAL_STORAGE = ("dir", "lvm", "lvmthin", "zfspool", "btrfs")  # no server of their own; an LVM may name an iSCSI storage as its `base`
SDN_TYPES = ("vnet", "fabric")
BRIDGES = ("bridge", "OVSBridge", "vnet")
CARDS = ("eth", "bond", "vlan", "OVSBond", "OVSPort")  # what a bridge can have as its port
TYPES = ("bridge", "bond", "eth", "alias", "vlan", "fabric", "OVSBridge", "OVSBond", "OVSPort", "OVSIntPort", "vnet")


@dataclass
class Iface:
    """An interface as this module needs it."""
    name: str
    type: str = "eth"
    active: bool = True
    maybe: bool = False  # not `active`, but because nobody says whether it is
    addresses: list[str] = field(default_factory=list)  # with prefix
    gateways: list[str] = field(default_factory=list)
    dynamic: list[int] = field(default_factory=list)  # 4, 6: the address comes from DHCP or a router
    members: list[str] = field(default_factory=list)
    raw: str | None = None  # the raw device of a VLAN
    altnames: list[str] = field(default_factory=list)
    lost: list[str] = field(default_factory=list)  # a bridge or bond that it says it belongs to, and that is not listed
    odd: bool = False  # its ports or slaves are there, but in a form that is not read


def address(v: Any) -> Address | None:
    if not isinstance(v, str):
        return None
    try:
        ip = ipaddress.ip_address(v.strip().strip("[]").split("%", 1)[0])
    except ValueError:
        return None
    return ip.ipv4_mapped or ip if ip.version == 6 else ip


def servers(v: Any) -> list[str]:
    """The hosts in `server`, `portal` or `monhost`: several, with ports, brackets and Ceph's v1:/v2: in front."""
    out = []
    for part in re.split(r"[\s,;]+", v if isinstance(v, str) else ""):
        part = re.sub(r"^\[?v[12]:", "", part)
        part = re.sub(r"/\d+\]?\Z", "", part)  # Ceph's nonce
        if address(part) is None:
            m = re.match(r"^\[([0-9A-Fa-f:.%\w]+)\]?(?::\d+)?\]?\Z", part) or re.match(r"^([^\s\[\]:]+)(?::\d+)?\]?\Z", part)
            part = m[1] if m else part
        if part.strip("[]"):
            out.append(part.strip("[]"))
    return list(dict.fromkeys(out))


def reached(storage: dict) -> list[str]:
    """The hosts that a storage is on, addresses and names. app/fwaround.py asks this too: one answer to what serves which storage."""
    return [h for k in ("server", "server2", "portal", "monhost") for h in servers(storage.get(k))]


def quorum_host(device: dict) -> str | None:
    """The host of the quorum device, from cluster/config/qdevice: "10.20.0.9:5403". An IPv6 address stands there without brackets."""
    said = next((v for k, v in device.items() if str(k).lower() == "qnetd host" and isinstance(v, str)), "").strip()
    head, _, port = said.rpartition(":")
    return (head if port.isdigit() and (address(head) or ":" not in head) else said).strip("[]") or None


def props(v: Any, first: str) -> dict[str, Any]:
    """A property string ("secure,network=10.20.0.0/24") or the same as an object."""
    if isinstance(v, dict):
        return v
    out: dict[str, Any] = {}
    for part in str(v or "").split(","):
        name, eq, value = part.partition("=")
        out[name.strip() if eq else first] = value.strip() if eq else part.strip()
    return out


def words(v: Any) -> list[str]:
    return [w for w in re.split(r"[\s,;]+", v) if w] if isinstance(v, str) else []


def here(row: dict, node: str) -> bool:
    """`nodes` of a storage or a zone: without it, everywhere."""
    listed = words(row.get("nodes"))
    return not listed or node in listed


def waits(row: dict) -> bool:
    return row.get("state") in ("new", "changed", "deleted") or bool(row.get("pending"))


def view(read: dict, later: bool) -> dict:
    """A list of SDN objects read with `pending`, as it runs, or as it will run: a new object has its values only in `pending`,
    a deleted one keeps the running ones, and a setting that is taken away waits as the word "deleted". Of a new object nothing is taken away, and a VNet is
    never without a zone: there "deleted" is a name."""
    if "error" in read:
        return read
    out = []
    for r in read["data"]:
        if r.get("state") == ("deleted" if later else "new"):
            continue
        waiting = r["pending"] if later and isinstance(r.get("pending"), dict) else {}
        out.append({k: v for k, v in {**r, **waiting}.items()
                    if k != "pending" and not (k in waiting and v == "deleted" and k != "zone" and r.get("state") != "new")})
    return {"data": out}


def zone_rows(resources: dict) -> list[tuple[str, str, dict]]:
    """[(zone, node, row)] of cluster/resources: how each zone that runs is on each node. Up to 9.0 such a row had the type `sdn`, and no `zone-type`."""
    out = []
    for r in resources.get("data", []):
        zone = r.get("network") if r.get("type") == "network" and r.get("network-type") == "zone" else r.get("sdn") if r.get("type") == "sdn" else None
        if isinstance(zone, str) and isinstance(r.get("node"), str):
            out.append((zone, r["node"], r))
    return out


def running_type(row: dict, resources: dict) -> str:
    """The type of a zone that runs. Proxmox gives the saved one at the top of the row, also when the zone was deleted and made again with another type, and says
    then only that it is `changed`. What runs stands in cluster/resources; "unknown" when that has no type, or not the same one on every node."""
    if row.get("state") in ("new", "deleted") or row.get("state") in (None, "") and not row.get("pending"):  # it has only one type
        return text(row.get("type")) or "unknown"
    said = {text(r.get("zone-type")) for zone, _, r in zone_rows(resources) if zone == row.get("zone")} - {None}
    return said.pop() if len(said) == 1 else "unknown"


def zones(read: dict, resources: dict, later: bool) -> dict:
    """`view` for the zones, with the type of that side."""
    got = view(read, later)
    if later or "error" in got:
        return got
    of = {str(r.get("zone")): running_type(r, resources) for r in read["data"]}
    return {"data": [{**r, "type": of[str(r.get("zone"))]} for r in got["data"]]}


class Node:
    def __init__(self, name: str, rows: Iterable[Iface]):
        self.name = name
        self.rows = list(rows)
        self.by = {r.name: r for r in self.rows}
        self.alt = {a: r.name for r in self.rows for a in r.altnames if a not in self.by}
        self.own: dict[str, dict[tuple, tuple]] = {r.name: {} for r in self.rows}  # interface → (what, detail, how) → via
        self.vnet_bridges: dict[str, list[str]] = {}
        self.guest_at: dict[Address, set[str]] = {}  # the address of a container here → what its network card is on
        self.below: dict[str, list[tuple[str, tuple]]] = {}
        self.loose: list[tuple[str, str]] = []  # (detail, how): why something that belongs to nothing may belong somewhere after all
        self.guessed: set[tuple] = set()  # the chips of that kind

    # ---- where ----

    def mark(self, names: Iterable[str], what: str, detail: str, how: str) -> None:
        for n in names:
            self.own[n].setdefault((what, detail, how), ())

    def every(self) -> list[str]:
        return [r.name for r in self.rows]

    def speaking(self) -> list[str]:
        """The interfaces that send traffic of the node itself."""
        return [r.name for r in self.rows if r.addresses or r.gateways or r.dynamic] or self.every()

    def bridges(self) -> list[str]:
        return [r.name for r in self.rows if r.type in BRIDGES] or self.every()

    def misplaced(self, detail: str, how: str, *more: str) -> None:
        """Guests or an SDN zone on a bridge that is not known: each that is listed, or one that is not, over what seems to belong to nothing."""
        self.mark(dict.fromkeys([*self.bridges(), *more]), "unknown", detail, how)
        self.loose.append((detail, how))

    def has(self, ip: Address) -> list[str]:
        return [r.name for r in self.rows if any(address(a.split("/")[0]) == ip for a in r.addresses)]

    def towards(self, ip: Address) -> tuple[list[tuple[str, str]], list[str]]:
        """([(interface, how)], the interfaces that may also lead there)."""
        holding = []
        for r in self.rows:
            for a in r.addresses:
                net = ipaddress.ip_interface(a).network
                if net.version == ip.version and ip in net:
                    holding.append((net.prefixlen, r))
        out: dict[str, str] = {}
        for bits in sorted({b for b, _ in holding}, reverse=True):
            level = [r for b, r in holding if b == bits]
            out |= {r.name: "subnet" for r in level if r.name not in out}
            if any(r.active for r in level):
                return list(out.items()), []
        gateways = [r for r in self.rows if any((g := address(x)) and g.version == ip.version for x in r.gateways)]
        for r in gateways:
            out.setdefault(r.name, "routed")
        return list(out.items()), [r.name for r in self.rows if ip.version in r.dynamic and r.name not in out]

    def outside(self) -> None:
        for r in self.rows:
            if r.dynamic:
                self.mark([r.name], "unknown", "its own address, subnet and gateway are not known, so anything may go out there", "dynamic")

    def mine(self, what: str, detail: str, ip: Address, how: str = "address") -> bool:
        found = self.has(ip)
        self.mark(found, what, detail, how)
        if not found:
            self.mark(self.every(), "unknown", f"{what}: no interface has the address {ip}", "not_found")
        return bool(found)

    def other(self, what: str, name: str, ip: Address) -> None:
        if ip.is_loopback:
            return  # it does not leave the node
        found, maybe = self.towards(ip)
        found = [(n, h) for n, h in found if (what, f"{name}, {ip}", "serves") not in self.own[n]]
        if not found and self.has(ip):
            return  # the node's own address
        for n, how in found:
            self.mark([n], what, f"{name}, {ip}", how)
        if maybe:
            self.mark(maybe, "unknown", f"{what} {name}: {ip} may be behind this interface, whose address is assigned from outside", "dynamic")
        elif not found:
            self.mark(self.speaking(), "unknown", f"{what} {name}: no interface leads to {ip}", "no_route")

    def peers(self, what: str, link: str, hosts: dict[str, Any], own: list[str]) -> None:
        """The way to the other nodes, node → address: usually the interface with the node's own address, which has its chip already."""
        ways: dict[tuple[str, str], list[str]] = {}
        names, nowhere = [], []
        for node in sorted(hosts, key=natural):
            ip = address(hosts[node])
            if ip is None:
                names.append(node)
                continue
            found, maybe = self.towards(ip)
            for way in found:
                ways.setdefault(way, []).append(node)
            if not found and not maybe:  # `maybe`: such an interface is unknown anyway
                nowhere.append(node)
        for (n, how), to in ways.items():
            self.mark([n], what, f"{link}, to {', '.join(to)}" if link else f"to {', '.join(to)}", IMPLIED if n in own else how)
        about = f"{what} {link}" if link else what
        if names:
            self.mark(self.speaking(), "unknown", f"{about}: the address of {', '.join(names)} is a name", "name")
        if nowhere:
            self.mark(self.speaking(), "unknown", f"{about}: no interface leads to {', '.join(nowhere)}", "no_route")

    def unread(self, about: str, what: str, error: str, where: list[str]) -> None:
        self.mark(where, "unknown", self.why_unread(about, what, error), "not_read")

    @staticmethod
    def why_unread(about: str, what: str, error: str) -> str:
        return f"{about}: {what} could not be read ({WORDS.get(error, error)})"

    # ---- what ----

    def management(self, status: dict, endpoints: list[tuple[str, str]]) -> None:
        for r in self.rows:
            for g in r.gateways:
                self.mark([r.name], "management", g, "gateway")
        ip = self.node_address(status)
        if "error" in status:
            self.unread("management", "the node's address", status["error"], self.every())
        elif ip is None:
            self.mark(self.every(), "unknown", "management: Proxmox does not say the node's address", "not_told")
        else:
            self.mine("management", str(ip), ip)
        for host, where in endpoints:
            a = address(host)
            if where == "here" and a is not None:
                self.mark(self.has(a), "management", str(a), "endpoint")
            elif where == "unknown":
                self.mark(self.speaking(), "unknown", f"management: Overvisor's endpoint {host} is " + (
                    "a name" if a is None else "on no interface that was read"), "name" if a is None else "not_found")

    def node_address(self, status: dict) -> Address | None:
        for r in status.get("data", []):
            if r.get("type") == "node" and r.get("name") == self.name:
                return address(r.get("ip"))
        return None

    def corosync(self, read: dict, status: dict) -> None:
        if "error" in read:
            return self.unread("corosync", "the cluster's links", read["error"], self.every())
        row = next((r for r in read["data"] if self.name in (r.get("node"), r.get("name"))), None)
        links = sorted((int(m[1]), v) for k, v in (row or {}).items() if (m := RING_RE.match(str(k))))
        if not links:
            if read["data"] or any(r.get("type") == "cluster" for r in status.get("data", [])) or "error" in status:
                self.mark(self.every(), "unknown", "corosync: Proxmox names no link of this node", "not_told")
            return  # else a single node without a cluster
        for number, host in links:
            ip = address(host)
            if ip is None:
                self.mark(self.speaking(), "unknown", f"corosync link {number}: its address is a name, {host}", "name")
            elif not self.mine_link(number, ip):
                self.mark(self.every(), "unknown", f"corosync link {number}: no interface has the address {ip}", "not_found")
            others = {text(r.get("name")) or text(r.get("node")) or "?": r[f"ring{number}_addr"] for r in read["data"] if r is not row and r.get(f"ring{number}_addr")}
            self.peers("corosync", f"link {number}", others, self.has(ip) if ip else [])

    def quorum(self, device: dict) -> None:
        """The way to the quorum device, whose vote counts like a node's. Nothing: this cluster has none."""
        if not device.get("data"):
            return  # that it could not be read, the guard says itself
        host = quorum_host(device["data"])
        ip = address(host)
        if ip is None:
            self.mark(self.speaking(), "unknown", f"corosync: the address of the quorum device is {f'a name, {host}' if host else 'not told'}", "name" if host else "not_told")
        else:
            self.other("corosync", "the quorum device", ip)

    def mine_link(self, number: int, ip: Address) -> bool:
        found = self.has(ip)
        self.mark(found, "corosync", f"link {number}, {ip}", "address")
        return bool(found)

    def storage(self, read: dict) -> None:
        if "error" in read:
            return self.unread("storage", "the list of storages", read["error"], self.speaking())

        listed = {text(s.get("storage")): s for s in read["data"]}
        for s in read["data"]:
            name, type_ = text(s.get("storage")) or "?", s.get("type")
            what = "backup" if type_ == "pbs" else "storage"
            hosts, iscsi = reached(s), name if type_ in ("iscsi", "iscsidirect") or s.get("portal") else None
            for ip in filter(None, map(address, hosts)):  # for the other nodes too, so also when it is not on here, or disabled: that unmounts nothing
                self.mark([*self.has(ip), *self.guest_at.get(ip, ())], what, f"{name}, {ip}", "serves")
            if flag(s.get("disable")) or not here(s, self.name):
                for h in hosts:
                    if address(h) is None:  # any name may be this node's, also an alias
                        self.mark(self.speaking(), "unknown", f"{what} {name}: not used here, but this node may serve it: its server is a name, {h}", "name")
                continue
            if type_ in LOCAL_STORAGE and s.get("base"):  # an LVM on the disks of another storage, which it starts whether or not that is on here
                base = (text(s["base"]) or "").partition(":")[0]
                hosts = reached(listed.get(base, {}))
                iscsi = base if hosts else None
            if not hosts and type_ not in LOCAL_STORAGE:
                why = "Ceph's own networks are not read" if type_ in ("rbd", "cephfs") else f"Proxmox names no server for the type {text(type_)}"
                self.mark(self.speaking(), "unknown", f"{what} {name}: {why}", "not_told")
            elif not hosts and (s.get("base") or flag(s.get("shared") or 0) is not False):
                self.mark(self.speaking(), "unknown", f"{what} {name}: it is shared, and Proxmox does not say over what", "not_told")
            for h in hosts:
                ip = address(h)
                if ip is None:
                    self.mark(self.speaking(), "unknown", f"{what} {name}: its server is a name, {h}", "name")
                else:
                    self.other(what, name, ip)
            if iscsi:  # a target may announce further portals, and Proxmox logs in to them without writing them down
                self.mark(self.speaking(), "unknown", f"storage {iscsi}: may carry another path of the iSCSI storage {iscsi}", "not_told")

    def migration(self, options: dict, status: dict) -> None:
        if "error" in options:
            return self.unread("migration", "the datacenter options", options["error"], self.every())
        nets = {k: props(options["data"].get(k), "type").get("network") for k in ("migration", "replication")}
        for key, cidr in nets.items():
            label = "" if key == "migration" else "replication, "
            if cidr in (None, ""):
                if key == "replication":
                    continue  # it goes where migrations go
                ip = self.node_address(status)
                if ip is None:
                    if "error" in status:
                        self.unread("migration", "the node's address", status["error"], self.every())
                    else:
                        self.mark(self.every(), "unknown", "migration: Proxmox does not say the node's address", "not_told")
                else:
                    self.mine("migration", str(ip), ip, "default")
                    others = {str(r.get("name")): r["ip"] for r in status.get("data", []) if r.get("type") == "node" and r.get("name") != self.name and r.get("ip")}
                    self.peers("migration", "", others, self.has(ip))
                continue
            try:
                net = ipaddress.ip_network(str(cidr), strict=False)
            except ValueError:
                self.mark(self.speaking(), "unknown", f"migration: {label}{cidr} is no network", "not_told")
                continue
            found = [r.name for r in self.rows if any((a := address(x.split("/")[0])) and a.version == net.version and a in net for x in r.addresses)]
            self.mark(found, "migration", f"{label}{cidr}", "address")
            if not found:
                self.mark(self.every(), "unknown", f"{NO_LEG}{label}{cidr}", "not_found")

    def guests(self, read: dict) -> None:
        if "error" in read:
            return self.misplaced(self.why_unread("guests", "the list of guests", read["error"]), "not_read")
        used: dict[tuple[str, str | None], dict[int, bool]] = {}
        missing: dict[str, int] = {}
        for g in read["data"]:
            if g.get("node") != self.name:
                continue
            nets = g.get("nets") or {"error": "unreachable"}
            values = nets.get("data")
            if not isinstance(values, dict) or not all(isinstance(v, str) for v in values.values()):
                missing[nets.get("error", "pve_error")] = missing.get(nets.get("error", "pve_error"), 0) + 1
                continue
            for key, v in values.items():
                nic = dict(p.split("=", 1) for p in v.split(",") if "=" in p)
                if nic.get("bridge"):
                    for ip in filter(None, (address(nic.get(k, "").split("/")[0]) for k in ("ip", "ip6"))):  # a container; a VM's address is not read
                        self.guest_at.setdefault(ip, set()).update(self.places(nic["bridge"]))
                    used.setdefault((nic["bridge"], nic.get("tag")), {})[g["vmid"]] = g.get("status") == "running"
                elif g.get("type") == "qemu":  # QEMU's own NAT: it goes out as traffic of the node
                    self.mark(self.speaking(), "unknown", f"guests: {key} of {g['vmid']} has no bridge", "not_told")
        for error, n in sorted(missing.items()):
            self.misplaced(self.why_unread("guests", f"the network cards of {n} guest{'' if n == 1 else 's'}", error), "not_read")
        for (bridge, tag), found in used.items():
            count = f"{len(found)} guest{'' if len(found) == 1 else 's'}, {sum(found.values())} running"
            detail = f"VLAN {tag}: {count}" if tag else count
            on = self.places(bridge)
            if on:
                self.mark(on, "guests", detail if bridge in (*self.by, *self.alt) else f"VNet {bridge}: {detail}", "config")
            else:
                self.misplaced(f"guests: {detail} on {bridge}, which this node does not list", "not_found")

    def places(self, bridge: str) -> list[str]:
        """The interface that a guest's `bridge` is, or for a VNet that is not listed, the bridges of its zone."""
        return [bridge] if bridge in self.by else [self.alt[bridge]] if bridge in self.alt else [b for b in self.vnet_bridges.get(bridge, []) if b in self.by]

    def sdn(self, zones: dict, vnets: dict, later: bool) -> None:
        if "error" in zones:
            self.misplaced(self.why_unread("SDN", "the list of zones", zones["error"]), "not_read", *self.speaking())
        if "error" in vnets:
            self.misplaced(self.why_unread("SDN", "the list of VNets", vnets["error"]), "not_read")
        in_zone: dict[str, list[str]] = {}
        for v in vnets.get("data", []):
            if v.get("zone") not in (None, ""):
                in_zone.setdefault(str(v["zone"]), []).append(str(v.get("vnet")))
        for r in self.rows:
            if r.type == "vnet":
                zone = next((z for z, names in in_zone.items() if r.name in names), None)
                if zone or not later:
                    self.mark([r.name], "sdn", f"VNet {r.name}" + (f", zone {zone}" if zone else ""), "config")
                known = next((z for z in zones.get("data", []) if z.get("zone") == zone), None)
                if later:
                    pass  # Proxmox lists what is generated now; the change may take it away
                elif zone is not None and known and not here(known, self.name) and known.get("type") != "simple":
                    self.misplaced(f"SDN: VNet {r.name} is here although its zone {zone} is not, so what it runs on cannot be told", "not_found", *self.speaking())
                elif zone is None or "data" in zones and not known:
                    self.misplaced(f"SDN: the zone of VNet {r.name} is not listed, so what it runs on cannot be told", "not_found")
            elif r.type == "fabric":
                self.mark([r.name], "sdn", f"fabric {r.name}", "config")
                self.mark(self.every(), "unknown", f"SDN: the interfaces that the fabric {r.name} runs on are not read", "not_told")
        for z in zones.get("data", []):
            name = text(z.get("zone")) or "?"
            if not here(z, self.name):
                continue
            names = in_zone.get(name, [])
            detail = f"zone {name}" + (f" (VNet{'' if len(names) == 1 else 's'} {', '.join(sorted(names))})" if names else "")
            type_ = z.get("type")
            bridge = z.get("bridge")
            if bridge not in (None, ""):
                at = bridge if isinstance(bridge, str) and bridge in self.by else self.alt.get(text(bridge) or "")
                if at is None:
                    self.misplaced(f"{ZONE}{name} uses {text(bridge) or 'a bridge that cannot be read'}{NOT_HERE}", "not_found")
                else:
                    self.mark([at], "sdn", detail, "config")
                    for v in names:
                        self.vnet_bridges.setdefault(v, []).append(at)
            elif type_ in ("vlan", "qinq"):
                self.misplaced(f"SDN: Proxmox names no bridge for zone {name}", "not_told")
            if type_ == "vxlan":
                peers = words(z.get("peers"))
                for p in peers:
                    ip = address(p)
                    if ip is None:
                        self.mark(self.speaking(), "unknown", f"SDN: a peer of zone {name} is a name, {p}", "name")
                    elif not self.has(ip):
                        self.other("sdn", f"zone {name}", ip)
                if not peers:
                    self.mark(self.speaking(), "unknown", f"SDN: Proxmox names no peers for zone {name}", "not_told")
            elif type_ in (None, "", "unknown"):
                self.mark(self.speaking(), "unknown", f"SDN: which type of zone {name} runs is not known, so what it runs on cannot be told", "not_told")
            elif type_ not in ("vlan", "qinq", "simple"):
                self.mark(self.speaking(), "unknown", f"SDN: what zone {name} (type {text(type_)}) runs on is not read", "not_told")

    # ---- handing down ----

    def listed(self, name: str) -> tuple[str, tuple] | None:
        """(the interface, what lies between) for a name in a bridge, a bond or a VLAN. A port "eno1.20" needs no paragraph of its own."""
        if name in self.by:
            return name, ()
        if name in self.alt:
            return self.alt[name], ()
        base = name.rpartition(".")[0]
        got = self.listed(base) if base else None
        return (got[0], (name, *got[1])) if got else None

    def above(self, name: str) -> set[str]:
        """The interface, and all that run on it: none of them can be below it."""
        out = {name}
        while more := {n for n, below in self.below.items() if n not in out and any(b in out for b, _ in below)}:
            out |= more
        return out

    def build(self, running: bool) -> None:
        lost: list[tuple[str, str]] = []  # (whose, why something that belongs to nothing may belong here)
        anywhere: list[str] = []  # why any interface may
        taken: set[str] = set()
        for r in self.rows:
            names = [m for m in r.members if not (r.type == "OVSBridge" and m in self.by and self.by[m].type == "OVSIntPort")]
            if r.type == "vlan":
                names.append(r.raw or r.name.rpartition(".")[0])
            elif r.type == "alias":
                names.append(r.name.partition(":")[0])
            elif r.type == "vnet":
                names += self.vnet_bridges.get(r.name, [])
            elif r.type == "OVSIntPort":
                names += [r.raw] if r.raw else [b.name for b in self.rows if r.name in b.members]
            elif r.raw:
                names.append(r.raw)
            for n in r.lost:
                self.mark([r.name], "unknown", f"{r.name} belongs to {n}, which this node does not list", "not_found")
            if r.odd:
                self.mark([r.name], "unknown", f"the ports of {r.name} could not be read", "not_told")
                anywhere.append(f"it may be a port of {r.name}, whose ports could not be read")
            elif r.type in ("bond", "OVSBond") and not r.members:
                self.mark([r.name], "unknown", f"Proxmox does not name the slaves of {r.name}", "not_told")
                lost.append((r.name, f"it may be a slave of {r.name}, whose slaves Proxmox does not name"))
            for n in dict.fromkeys(names):
                got = self.listed(n)
                if not n:
                    self.mark([r.name], "unknown", f"Proxmox does not name the raw device of {r.name}", "not_told")
                    anywhere.append(f"it may be the raw device of {r.name}, which Proxmox does not name")
                elif got is None:
                    self.mark([r.name], "unknown", f"{r.name} runs on {n}, which this node does not list", "not_found")
                    lost.append((r.name, f"it may be {n}, which {r.name} runs on"))
                elif got[0] != r.name:
                    self.below.setdefault(r.name, []).append(got)
                    taken.add(got[0])
        free = [r for r in self.rows if (r.type in CARDS or r.type not in TYPES) and r.name not in taken]
        for owner, why in dict.fromkeys(lost):
            not_below = self.above(owner)
            self.mark([r.name for r in free if r.name not in not_below], "unknown", why, "not_found")
            self.guessed.add(("unknown", why, "not_found"))
        for detail, how in dict.fromkeys(self.loose):
            self.mark([r.name for r in free], "unknown", detail, how)
            self.guessed.add(("unknown", detail, how))
        if running:  # `active` is about now
            for r in free:
                if (r.active or r.maybe) and r.type in CARDS and not (r.addresses or r.gateways or r.dynamic or r.lost):
                    self.mark([r.name], "unknown", f"{r.name} {'is' if r.active else 'may be'} up, {NO_USE}", "not_told")
        for why in dict.fromkeys(anywhere):
            self.mark(self.every(), "unknown", why, "not_found")

    def chips(self, running: bool) -> dict[str, dict[tuple, tuple]]:
        """Interface → (what, detail, how) → via, with what is handed down. `running`: these are the rows of what runs."""
        self.build(running)
        out = {n: dict(c) for n, c in self.own.items()}
        for start, carried in self.own.items():
            todo: list[tuple[str, tuple]] = [(start, ())]
            seen = {start}
            while todo:
                at, path = todo.pop(0)
                for child, between in self.below.get(at, []):
                    if child in seen:
                        continue
                    seen.add(child)
                    via = (*path, at, *between)
                    todo.append((child, via))
                    for key in carried:
                        if key[0] == "sdn" and self.by[start].type == "vnet":
                            continue  # the bridge has the chip of the zone itself
                        have = out[child].get(key)
                        if have is None or len(via) < len(have):
                            out[child][key] = via
        # what is handed down to it counts too, so this comes last
        for name in [r.name for r in self.rows if r.type not in TYPES and out[r.name].keys() - self.guessed]:
            for n in out:
                out[n][("unknown", f"what {name} runs on cannot be told: its type is not known", "not_told")] = ()
        return out


def order(key: tuple) -> tuple:
    """The order of the chips: by what; the unknown ones by their text; else by how it is known."""
    what, detail, how = key
    return WHAT.index(what), 0 if what == "unknown" else HOW.index(how), natural(detail)


def natural(s: str) -> list:
    return [(0, int(p), "") if p.isascii() and p.isdigit() else (1, 0, p) for p in re.split(r"([0-9]+)", s) if p]


def _carried(name: str, rows: Iterable[Iface], reads: dict, endpoints: list[tuple[str, str]], running: bool, later: bool) -> dict[str, dict[tuple, tuple]]:
    """`running`: the rows are what runs, not what is staged. `later`: with what waits in SDN."""
    n = Node(name, rows)
    n.outside()
    n.management(reads["status"], list(endpoints))
    n.corosync(reads["corosync"], reads["status"])
    n.quorum(reads.get("qdevice", {}))  # only the guard of a write reads it
    n.migration(reads["options"], reads["status"])
    n.sdn(zones(reads["zones"], reads.get("resources", {}), later), view(reads["vnets"], later), later)  # before the guests: it says what a VNet runs on
    n.guests(reads["guests"])
    n.storage(reads["storage"])  # after them: a container may serve one
    return n.chips(running)


def carries(name: str, rows: Iterable[Iface], reads: dict, endpoints: list[tuple[str, str]] = (), staged: Iterable[Iface] | None = None) -> dict[str, list[dict]]:
    """Interface → its chips. `rows`: what runs; `staged`: what will run once the staged file is applied, None when nothing is staged. `reads`: status, corosync,
    options, storage, zones, vnets, guests, resources, each {"data": …} or {"error": word}. `endpoints`: Overvisor's own way to this cluster, each (host, "here" |
    "elsewhere" | "unknown")."""
    rows = list(rows)
    now = _carried(name, rows, reads, endpoints, True, False)
    # interface → (what, detail, how, via) → (after, by)
    out = {n: {(*key, via): (False, None) for key, via in c.items() if key[2] != IMPLIED} for n, c in now.items()}
    known = {n: {key[:2] for key in c} for n, c in now.items()}
    then = rows if staged is None else list(staged)
    steps = [(None, False)] if staged is not None else []
    if any(waits(r) for k in ("zones", "vnets") for r in reads[k].get("data", [])):
        steps.append(("sdn", True))
    for by, later in steps:
        for n, c in _carried(name, then, reads, endpoints, staged is None, later).items():
            had = known.setdefault(n, set())
            for key, via in c.items():
                if key[:2] not in had and key[2] != IMPLIED:
                    out.setdefault(n, {}).setdefault((*key[:2], key[2] if key[0] == "unknown" else "staged", via), (True, by))
            had |= {key[:2] for key in c}
    return {n: sorted_chips({"what": w, "detail": d, "how": h, "via": list(via), "after": after, "by": by} for (w, d, h, via), (after, by) in c.items()) for n, c in out.items()}


def sorted_chips(chips: Iterable[dict]) -> list[dict]:
    return sorted(chips, key=lambda c: (order((c["what"], c["detail"], c["how"])), c["after"]))
