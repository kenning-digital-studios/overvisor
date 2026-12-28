# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01: puts the answer of GET /api/v1/network together. Pure: what app/netview.py has read in, the answer out, no I/O and only the standard library, so that
scripts/fixtures/network.py uses it too. app/netcarry.py says what an interface carries, app/netdiff.py what runs while something is staged.

The chips say what is carried **now**: they come from the running configuration. A chip that only the staged one gives has `after: true`.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
from dataclasses import dataclass, field, replace
from typing import Any, Iterable
from urllib.parse import urlsplit

from . import netcarry, netdiff
from .fwguard import NODE_RE
from .fwstate import flag, number, text
from .netcarry import Iface, natural
from .redact import redact_text

# What is compared between the staged and the running state, in the order of the answer.
FIELDS = ("type", "autostart", "addresses", "gateway", "gateway6", "mtu", "members", "on", "vlan", "vlan_aware", "vids", "bond", "comment")
SCOPES = {"status": "cluster.status", "corosync": "cluster.corosync", "options": "cluster.options", "storage": "storage", "zones": "sdn.zones",
          "vnets": "sdn.vnets", "guests": "guests"}
UNCERTAIN = {"what": "unknown", "detail": "the staged change of this node could not be read completely, so what runs now is not certain", "how": "not_read", "via": [], "after": False, "by": None}
IFACE_RE = re.compile(r"[a-z][a-z0-9_]{1,20}(?:[:.][0-9]{1,5})?")  # as Proxmox has it; for fullmatch
CONTAINERS = ("bridge", "bond", "OVSBridge", "OVSBond")  # they have members


# ---- one interface ----

def _assigned(row: dict) -> list[int]:
    """4, 6: the address comes from DHCP or a router, so Proxmox's file does not have it."""
    return [v for v, k in ((4, "method"), (6, "method6")) if row.get(k) in ("dhcp", "auto")]


def _addresses(row: dict) -> tuple[list[str], bool]:
    """(with prefix, and "unknown" for one that is assigned; does each make sense?)"""
    out, ok = [], True
    for version, tail in ((4, ""), (6, "6")):
        cidr, address, mask = (text(row.get(k + tail)) for k in ("cidr", "address", "netmask"))
        shown = cidr or (f"{address}/{mask}" if address and mask and "/" not in address else address)
        if shown is None:
            out += [netdiff.UNKNOWN] if version in _assigned(row) else []
            continue
        try:
            shown = str(ipaddress.ip_interface(shown))
        except ValueError:
            ok = False
        out.append(shown)
    return out, ok


def comment_of(row: dict) -> str | None:
    lines = [x for k in ("comments", "comments6") if isinstance(row.get(k), str) for x in row[k].rstrip("\n").split("\n")]
    cut = redact_text("\n".join(f"#{x}" for x in lines)).split("\n")  # in one piece: a command may go on in the next line
    return "\n".join(x[1:] for x in cut).strip() or None


def shape(row: dict) -> tuple[dict, Iface]:
    """A row of Proxmox (`plain` keys) as the answer has it, without what comes from the other rows, and as app/netcarry.py needs it."""
    name, kind = row["iface"], text(row.get("type")) or "unknown"
    addresses, sound = _addresses(row)
    ports = [row.get(k) for k in ("bridge_ports", "slaves", "ovs_ports", "ovs_bonds")]
    members = [m for v in ports for m in netcarry.words(v)]
    vlan, raw = None, None
    if kind == "vlan":
        base, _, tag = name.rpartition(".")
        raw = text(row.get("vlan_raw_device")) or base or None
        vlan = {"id": number(row.get("vlan_id")) or number(tag.removeprefix("vlan")), "raw_device": raw or netdiff.UNKNOWN}
    elif row.get("ovs_tag") not in (None, ""):
        vlan = {"id": number(row["ovs_tag"]), "raw_device": None}
    gateways = [text(row.get("gateway")), text(row.get("gateway6"))]
    assigned = _assigned(row)
    told = [g or (netdiff.UNKNOWN if v in assigned else None) for v, g in zip((4, 6), gateways)]
    out = {"iface": name, "type": kind, "active": flag(row.get("active", 0)), "autostart": flag(row.get("autostart", 0)), 
           "addresses": netdiff.UNKNOWN if addresses and set(addresses) == {netdiff.UNKNOWN} else addresses, "gateway": told[0], "gateway6": told[1], "mtu": number(row.get("mtu")), "members": members, "on": [], "vlan": vlan,
           "vlan_aware": flag(row.get("bridge_vlan_aware", 0)) if kind == "bridge" or "bridge_vlan_aware" in row else None, "vids": text(row.get("bridge_vids")),
           "bond": {"mode": text(row.get("bond_mode")), "hash": text(row.get("bond_xmit_hash_policy")), "primary": text(row.get("bond_primary"))}
           if kind in ("bond", "OVSBond") else None,
           "sdn": kind in netcarry.SDN_TYPES, "comment": comment_of(row)}
    return out, Iface(name=name, type=kind, active=out["active"] is True, maybe=out["active"] is None, addresses=[a for a in addresses if _is_interface(a)], gateways=[g for g in gateways if g],
                      dynamic=assigned if sound else [4, 6], members=members, raw=text(row.get("ovs_bridge")) if kind == "OVSIntPort" else raw or text(row.get("vxlan_physdev")),
                      odd=any(not isinstance(v, str) and v not in (None, [], {}) for v in ports),
                      altnames=[a for a in row["altnames"] if isinstance(a, str)] if isinstance(row.get("altnames"), list) else [])


def _is_interface(a: str) -> bool:
    try:
        return bool(ipaddress.ip_interface(a))
    except ValueError:
        return False


def view(rows: Iterable[dict]) -> tuple[dict[str, dict], list[Iface]]:
    rows = list(rows)
    shaped_rows = [shape(r) for r in rows]
    public = {p["iface"]: p for p, _ in shaped_rows}
    alt = {a: i.name for _, i in shaped_rows for a in i.altnames if a not in public}
    for row, (_, i) in zip(rows, shaped_rows):  # a port that names its bridge or bond itself, whether or not that one lists it
        for above in {text(row.get(k)) for k in netdiff.PORTS if not (k == "ovs_bridge" and i.type == "OVSIntPort")} - {None, "none", i.name}:
            name = above if above in public else alt.get(above)
            if name is None:
                i.lost.append(above)
            elif i.name not in (alt.get(m, m) for m in public[name]["members"]):
                public[name]["members"].append(i.name)  # the same list as in the Iface
    for p in public.values():
        for m in p["members"]:
            name = m if m in public else alt.get(m)
            if name and p["iface"] not in public[name]["on"]:
                public[name]["on"] = sorted([*public[name]["on"], p["iface"]], key=natural)
    return public, [i for _, i in shaped_rows]


# ---- what a change may touch (NET-01 phase 2) ----

# The keys of Proxmox's rows that a change through Overvisor keeps or sets. Any other one makes the interface read only.
COMMON = {"iface", "type", "active", "autostart", "exists", "priority", "families", "method", "method6", "address", "cidr", "netmask", "address6", "cidr6", "netmask6",
          "mtu", "comments", "altnames"}
CHANGED = {"eth": COMMON, "bridge": COMMON | {"bridge_ports", "bridge_stp", "bridge_fd", "bridge_vlan_aware", "bridge_vids"},
           "bond": COMMON | {"slaves", "bond_mode", "bond_miimon", "bond_xmit_hash_policy", "bond_primary"}, "vlan": COMMON | {"vlan_id", "vlan_raw_device"}}
READ = {"options", "options6", "gateway", "gateway6", "comments6", "bond_master"}  # not changed, but understood (`odd_lines` looks at the options itself)
WORDS = {"options": "lines that Overvisor does not know", "options6": "lines that Overvisor does not know", "vrf": "a VRF", "ip_forward": "ip-forward", "gateway": "a gateway",
         "gateway6": "a gateway", "bond_master": "a bond that it names itself"}


def locked(row: dict) -> str | None:
    """Why Overvisor does not change this interface (`plain` keys), whatever it carries. None: every value of it is one that a change sends again."""
    name, kind = row["iface"], text(row.get("type")) or "unknown"
    if kind not in CHANGED:
        return f"Overvisor does not change interfaces of the type {kind}"
    if not IFACE_RE.fullmatch(name):
        return "Overvisor does not know names of this form"
    if kind == "vlan" and not re.fullmatch(r"\S+\.[0-9]+|vlan[0-9]+", name):
        return "it is a VLAN with a name of its own"
    if _assigned(row):
        return "its address comes from DHCP or a router"
    for k in sorted(row):
        if k not in CHANGED[kind] and row[k] not in (None, "", []):
            return f"it has {WORDS.get(k) or 'the setting ' + k}, which Overvisor does not change"
    if any(row.get(k, "manual") not in ("manual", "static") for k in ("method", "method6")) or (
            row.get("families") not in (None, ["inet"], ["inet6"], ["inet", "inet6"], ["inet6", "inet"])):
        return "its addresses are set in a way that Overvisor does not know"
    for tail in ("", "6"):
        cidr, address = row.get("cidr" + tail), row.get("address" + tail)
        if (cidr or address) and not (isinstance(cidr, str) and "/" in cidr and _is_interface(cidr) and address in (None, "", cidr.split("/")[0], cidr)):
            return "its address is in a form that Overvisor does not read"
        if row.get("method" + tail, "manual") != ("static" if cidr else "manual"):
            return "its address is in a form that Overvisor does not read"
    if row.get("mtu") not in (None, "") and number(row["mtu"]) is None:
        return "its MTU cannot be read"
    if any(not isinstance(row.get(k, ""), str) for k in ("bridge_ports", "slaves")):
        return "its ports could not be read"
    said = row.get("comments")
    if said not in (None, "") and (not isinstance(said, str) or "\n" in said.rstrip("\n") or comment_of(row) != (said.strip() or None)):
        return "its comment has several lines, or something in it that Overvisor does not show"
    return None


def odd_lines(row: dict) -> bool:
    """Has it a line of which nobody here can say what it does (`plain` keys)? Such a line may lead anywhere: a route in `post-up`, for one. Gateways, comments and the
    bond that a card names itself are understood, whether or not Overvisor changes them."""
    for k in ("options", "options6"):
        lines = row.get(k)
        if lines not in (None, "", []) and not (isinstance(lines, list) and all(isinstance(x, str) and netdiff.option_of(x)[0] == "bond_master" for x in lines)):
            return True
    return any(row.get(k) not in (None, "", []) for k in _others(row))


def _others(row: dict) -> set[str]:
    known = CHANGED.get(text(row.get("type")) or "")
    return {k for k in row if k not in known | READ} if known else {"vrf", "ip_forward"}


HINT_RE = re.compile(r"[\s,;=|&()\"']+")


def hints(row: dict, names: Iterable[str]) -> frozenset[str]:
    """The addresses, and the names of interfaces, in the lines that nobody understands: a route in one paragraph may lead out over another interface. Nothing else of the
    lines is kept, for there may be a secret in them."""
    names, out = set(names), set()
    for k in ("options", "options6", *_others(row)):
        v = row.get(k)
        for w in (w for x in (v if isinstance(v, list) else [v]) for w in HINT_RE.split(str(x))):
            if w in names:
                out.add(w)
            elif _is_interface(w) and not ipaddress.ip_interface(w).ip.is_unspecified:
                out.add(str(ipaddress.ip_interface(w).ip))
    return frozenset(out)


UNSTEADY = ("active", "exists", "altnames")  # Proxmox's web API gives these as they were when it last read the file (seen)


def digest(data: Any, changes: Any, key: bytes = b"") -> str:
    """The same for the same network of a node: SHA-256 over Proxmox's raw `data` and `changes`. Proxmox gives the rows in any order, and what
    changes by itself is left out: else a write would be refused although nobody has changed anything.
    key: a viewer sees this value, and could try out what was cut out of the text as a secret; not without the key."""
    rows = data
    if isinstance(data, list) and all(isinstance(r, dict) for r in data):
        rows = sorted(({k: v for k, v in r.items() if k not in UNSTEADY} for r in data), key=lambda r: str(r.get("iface")))
    return hmac.new(key, json.dumps([rows, changes or None], sort_keys=True, default=str).encode(), hashlib.sha256).hexdigest()


# ---- one node ----

@dataclass
class Read:
    """A node that answered: the staged state, and the running one taken out of it. It holds nothing that must not be shown."""
    shown: dict[str, dict]
    staged: list[Iface]
    running: dict[str, dict]
    ifaces: list[Iface]  # of the running state
    difference: netdiff.Staged | None  # without its rows
    changes: str | None  # the diff, with the secrets cut out
    hidden: list[int]
    locked: dict[str, str] = field(default_factory=dict)  # interface → why it is read only, whatever it carries; of both states
    digest: str | None = None
    odd: frozenset[str] = frozenset()  # the interfaces with a line that nobody understands (`odd_lines`), in one of the two states
    hints: dict[str, frozenset[str]] = field(default_factory=dict)  # one of these → the addresses and interfaces that its lines name


def _odd(*states: Iterable[dict]) -> frozenset[str]:
    return frozenset(r["iface"] for rows in states for r in rows if odd_lines(r))


def _hints(*states: list[dict]) -> dict[str, frozenset[str]]:
    names = {n for rows in states for r in rows for n in (r["iface"], *(r["altnames"] if isinstance(r.get("altnames"), list) else ())) if isinstance(n, str)}
    out: dict[str, frozenset[str]] = {}
    for r in (r for rows in states for r in rows if odd_lines(r)):
        out[r["iface"]] = out.get(r["iface"], frozenset()) | hints(r, names)
    return out


def _locks(*states: Iterable[dict]) -> dict[str, str]:
    return {r["iface"]: why for rows in states for r in rows if (why := locked(r))}


def understand(read: dict, key: bytes = b"") -> Read:
    """`changes` as Proxmox gave it: the two sides are compared before the secrets are cut out, else a changed secret would be no change."""
    rows = [r for r in map(netdiff.plain, read["data"]) if r["iface"] != "lo"]
    changes = read.get("changes")
    shown, staged = view(rows)
    mark = digest(read["data"], changes, key)
    if changes in (None, ""):
        return Read(shown, staged, shown, staged, None, None, [], _locks(rows), mark, _odd(rows), _hints(rows))
    raw = changes if isinstance(changes, str) else ""  # no text: nothing is certain
    diff, cut = netdiff.read(rows, raw), redact_text(raw)
    running, ifaces = view(diff.running)
    return Read(shown, staged, running, ifaces, replace(diff, running=[]), cut if isinstance(changes, str) else None, netdiff.hidden(raw, cut),
                _locks(diff.running, rows), mark, _odd(diff.running, rows), _hints(diff.running, rows))


def interfaces(name: str, r: Read, reads: dict, endpoints: list[tuple[str, str]]) -> tuple[list[dict], dict | None]:
    """(the interfaces of a node, `pending`)"""
    d = r.difference
    chips = netcarry.carries(name, r.ifaces, reads, endpoints, r.staged if d else None)
    if d is None:
        return [{**r.shown[n], "staged": None, "running": None, "carries": chips[n]} for n in sorted(r.shown, key=natural)], None
    unknown = {n: set(f) | ({"gateway6"} if "gateway" in f else set()) for n, f in d.unknown.items()}
    loose = any("on" in f for f in unknown.values())
    if any("members" in f for f in unknown.values()):  # then it is not certain either what the others are a member of
        for n, p in r.shown.items():
            if p["type"] not in netcarry.BRIDGES:
                unknown.setdefault(n, set()).add("on")
    if loose:  # and the other way round
        for n, p in r.shown.items():
            if p["type"] in CONTAINERS:
                unknown.setdefault(n, set()).add("members")
    out, names = [], []
    for n in sorted({*r.shown, *r.running}, key=natural):
        now, state = r.running.get(n), d.state.get(n)
        gone = n not in r.shown
        row = {**now, "active": None} if gone else r.shown[n]
        lost = unknown.get(n, set())
        running = None
        if gone:
            running = {f: netdiff.UNKNOWN for f in FIELDS if f in lost} or None
        elif now is not None:
            running = {f: netdiff.UNKNOWN if f in lost else now[f] for f in FIELDS if f in lost or now[f] != row[f]}
            state = state or ("changed" if running else None)  # as a port that a bridge loses: its own paragraph is not touched
            running = running if state else None
        have = chips.get(n, [])
        if not d.complete:
            have = netcarry.sorted_chips([*have, UNCERTAIN])
        if state:
            names.append(n)
        out.append({**row, "staged": state, "running": running, "carries": have})
    return out, {"text": r.changes, "interfaces": names, "complete": d.complete, "hidden": r.hidden}


# ---- the cluster ----

def node_states(status: dict, resources: dict) -> dict[str, bool]:
    """Node → online, from cluster/status, and from cluster/resources for what that does not name."""
    out = {r["node"]: r.get("status") == "online" for r in resources.get("data", []) if r.get("type") == "node" and _is_node(r.get("node"))}
    return out | {r["name"]: flag(r.get("online")) is True for r in status.get("data", []) if r.get("type") == "node" and _is_node(r.get("name"))}


def _is_node(v: Any) -> bool:
    return isinstance(v, str) and bool(NODE_RE.fullmatch(v))


def endpoint_places(endpoints: Iterable[str], nodes: dict[str, bool], reads: dict[str, Read], status: dict) -> dict[str, list[tuple[str, str]]]:
    """For each node that was read: where Overvisor's endpoints are, seen from it. One that is on no interface that was read may be on any node, also on one
    that has another endpoint, unless its name is a node's, or Proxmox itself says which node has the address."""
    out: dict[str, list[tuple[str, str]]] = {n: [] for n in reads}
    named = {netcarry.address(r.get("ip")) for r in status.get("data", []) if r.get("type") == "node"} - {None}
    lost = []
    for e in endpoints:
        try:
            host = urlsplit(e).hostname or ""
        except ValueError:
            host = e
        ip = netcarry.address(host)
        found = [n for n, r in reads.items() if ip is not None and any(netcarry.address(a.split("/")[0]) == ip for i in r.ifaces for a in i.addresses)]
        for n in found:
            out[n].append((host, "here"))
        if not found and (ip is None or ip not in named):
            lost.append(host)
    for host in lost:
        owner = next((n for n in nodes if host.split(".")[0].lower() == n.lower()), None)
        for n in out:
            if owner in (n, None):
                out[n].append((host, "unknown"))
    return out


def answer(reads: dict[str, dict], nodes: dict[str, dict], endpoints: Iterable[str]) -> dict:
    """What GET /api/v1/network says. reads: status, resources, corosync, options, storage, zones, vnets, guests, each {"data": …} or {"error": word};
    nodes: name → {"data", "changes"}, the same as {"read": understand(…)}, or {"error": word}, of the nodes that were asked."""
    states = node_states(reads["status"], reads["resources"])
    good = {n: r["read"] if "read" in r else understand(r) for n, r in nodes.items() if "error" not in r}
    places = endpoint_places(endpoints, states, good, reads["status"])
    errors = [{"scope": scope, "node": None, "vmid": None, "error": reads[k]["error"]} for k, scope in SCOPES.items() if "error" in reads[k]]
    errors += [{"scope": "guest.config", "node": g["node"], "vmid": g["vmid"], "error": g.get("nets", {}).get("error", "unreachable")}
               for g in reads["guests"].get("data", []) if g.get("node") in good and "data" not in g.get("nets", {})]
    out = []
    for n in sorted(states, key=natural):
        row = {"node": n, "state": "ok", "error": None, "pending": None, "interfaces": []}
        if n in good:
            row["interfaces"], row["pending"] = interfaces(n, good[n], reads, places[n])
        elif not states[n]:
            row["state"] = "offline"
        else:
            row |= {"state": "unread", "error": nodes.get(n, {}).get("error", "unreachable")}
        out.append(row)
    return {"nodes": out, "errors": errors}
