# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01: zones, VNets and subnets, what runs against what waits. Pure: what app/sdnview.py has read in, the answers out, no I/O and only the standard
library, so that scripts/fixtures/sdn.py uses it too. api/tests/test_sdn01_contract.py describes the answers.

Proxmox gives one row per object: the running values at the top, `state`, and in `pending` what waits, with the word "deleted"
for a setting that is taken away. app/netcarry.py `view` reads such rows, here as for the chips of the interfaces, so the two pages cannot disagree.
A waiting value is never given as the running one, nor the other way round, and what was not read is null, never empty.
"""

from __future__ import annotations

import re
from typing import Any

from . import netcarry, netdiff
from .fwstate import flag, number, text
from .netcarry import natural, words
from .netstate import comment_of, node_states
from .redact import CUT, redact_text

ZONE = ("bridge", "tag", "vlan_protocol", "peers", "controller", "vrf_vxlan", "exitnodes", "mtu", "nodes", "ipam", "dns", "reversedns", "dnszone", "dhcp")
VNET = ("zone", "alias", "tag", "vlanaware", "isolate_ports")
SUBNET = ("gateway", "snat", "dhcp_range", "dnszoneprefix")
LISTS, NUMBERS, FLAGS = ("peers", "exitnodes", "nodes"), ("tag", "vrf_vxlan", "mtu"), ("vlanaware", "isolate_ports", "snat")
# What a row says about itself, which is no setting: netcarry.view leaves it in.
ABOUT = {"zone": ("zone", "type"), "vnet": ("vnet", "type"), "subnet": ("id", "subnet", "type", "cidr", "network", "mask", "zone", "vnet")}
UNREAD = "unread"  # beside the settings of a subnet: whether it runs in this VNet could not be read
STATES = ("new", "changed", "deleted")
# The parts of SDN that Overvisor does not show, but an apply would apply: kind → (path, parameters)
OTHERS = {"controllers": ("/cluster/sdn/controllers", {"pending": "1"}), "fabrics": ("/cluster/sdn/fabrics/all", {"pending": "1"}),
          "route-maps": ("/cluster/sdn/route-maps/entries", {"pending": "1"}), "prefix-lists": ("/cluster/sdn/prefix-lists", {"pending": "1", "verbose": "1"})}


# ---- one object ----

def _range(v: Any) -> str:
    """One DHCP range: an object, or the same as text ("start-address=…,end-address=…")."""
    got = netcarry.props(v, "") if isinstance(v, (str, dict)) else {}
    first, last = text(got.get("start-address")), text(got.get("end-address"))
    return f"{first}-{last}" if first and last else netdiff.UNKNOWN


def value(field: str, v: Any) -> Any:
    """A setting as the answer has it. None: not set. What makes no sense is "unknown"."""
    if v in (None, "", []):
        return None
    if field == "dhcp_range":
        return [_range(r) for r in v] if isinstance(v, list) else [_range(v)]
    if field == "alias" and text(v):  # free text, which goes to every viewer: cut like the comment of an interface
        return comment_of({"comments": text(v)})
    if field in LISTS:
        return words(v) if words(v) else netdiff.UNKNOWN
    if field in FLAGS:
        on = flag(v)
        return netdiff.UNKNOWN if on is None else on
    if field in NUMBERS and (n := number(v)) is not None:
        return n
    return text(v) or netdiff.UNKNOWN


def sides(row: dict, kind: str) -> tuple[str | None, dict | None, dict | None]:
    """(state, running, pending) of a row of the kind "zone", "vnet" or "subnet"."""
    fields = {"zone": ZONE, "vnet": VNET, "subnet": SUBNET}[kind]
    state = row.get("state")
    if state not in STATES:
        state = "unknown" if state not in (None, "") else "changed" if row.get("pending") else None

    def named(keys: Any) -> list[str]:
        """The settings that Overvisor does not know."""
        return sorted(k for k in keys if k not in ABOUT[kind] and k.replace("-", "_") not in fields and k not in ("state", "digest", "pending"))

    def shown(raw: dict, keys: Any) -> dict:
        names, other = {k.replace("-", "_"): k for k in keys if k not in ABOUT[kind]}, named(keys)
        out = {f: value(f, raw.get(names[f])) for f in fields if f in names}
        return {**out, **({"other": other} if other else {})}

    now, later = (next(iter(netcarry.view({"data": [row]}, x)["data"]), None) for x in (False, True))
    running = None if now is None else {f: v for f, v in shown(now, [k for k, v in now.items() if v is not None]).items() if v is not None}
    if state in (None, "deleted"):
        return state, running, None
    waiting = row["pending"] if isinstance(row.get("pending"), dict) else {}
    gone = named(k for k in waiting if k not in (later or {}))
    pending = shown(later or {}, [k for k in waiting if k not in gone]) | ({"other_removed": gone} if gone else {})
    if state == "new":  # nothing runs, so nothing is taken away
        pending = {f: v for f, v in pending.items() if v is not None}
    return state, running, pending


def cidr_of(row: dict) -> str:
    """`cidr`, or taken from the id ("office-10.20.50.0-24")."""
    if text(row.get("cidr")):
        return row["cidr"]
    m = re.fullmatch(r"[^-]+-([0-9A-Fa-f.:]+)-(\d{1,3})", text(row.get("subnet")) or "")
    return f"{m[1]}/{m[2]}" if m else netdiff.UNKNOWN


def count_waiting(kind: str, data: Any) -> int:
    """How many objects of a kind of OTHERS wait. ValueError: the answer makes no sense."""
    lists = [data] if kind != "fabrics" else [data.get("fabrics"), data.get("nodes")] if isinstance(data, dict) else [None]
    if not all(isinstance(rows, list) and all(isinstance(r, dict) for r in rows) for rows in lists):
        raise ValueError(kind)
    return sum(r.get("state") not in (None, "") or bool(r.get("pending")) for rows in lists for r in rows)


# ---- a subnet that was made again in another VNet ----

def key_of(row: dict) -> str | None:
    """Zone and network: for Proxmox a subnet that was deleted in one VNet and made again in another one of the zone is the same object, and it lists it only
    under the VNet in which it is saved, as `changed`."""
    return text(row.get("subnet")) or text(row.get("id"))


def _changed(read: dict) -> dict[str, dict]:
    return {k: r for r in read.get("data", []) if (k := key_of(r)) and sides(r, "subnet")[0] in ("changed", "unknown")}


def _zones_of(row: dict) -> set[str]:
    return {str(r["zone"]) for x in (False, True) for r in netcarry.view({"data": [row]}, x)["data"] if r.get("zone") not in (None, "")}


def asked_again(vnets: dict, subnets: dict[str, dict]) -> list[str]:
    """The VNets whose running subnets must be read too, because only they say where a `changed` subnet runs. Normally none."""
    rows = {r["vnet"]: r for r in vnets.get("data", []) if isinstance(r.get("vnet"), str)}
    of = set().union(*(_zones_of(r) for v, r in rows.items() if _changed(subnets.get(v, {}))))
    return sorted(v for v, r in rows.items() if r.get("state") != "new" and _zones_of(r) & of)


def placed(subnets: dict[str, dict], runs: dict[str, dict]) -> dict[str, dict]:
    """The subnets of each VNet, each where it runs and where it waits. runs: VNet → its running subnets, of those in `asked_again`. A VNet that may have one
    which nobody could tell is not read."""
    out = {v: dict(r) for v, r in subnets.items()}
    for v, read in subnets.items():
        for key, row in _changed(read).items():
            at = {u for u, r in runs.items() if any(key_of(x) == key for x in r.get("data", []))}
            if v in at:
                continue
            if at or "error" not in runs.get(v, {}):  # it does not run here
                saved = netcarry.view({"data": [row]}, True)["data"][0]
                new = {k: x for k, x in saved.items() if k not in ABOUT["subnet"] and k not in ("state", "digest")}
                fresh = {**{k: x for k, x in row.items() if k in ABOUT["subnet"]}, "state": "new", "pending": new}
            else:
                fresh = {**row, UNREAD: True}
            if "data" in out[v]:  # else another subnet that nobody could place may run there
                out[v] = {"data": [fresh if r is row else r for r in out[v]["data"]]}
            for u in at:
                if "data" in out.get(u, {}):
                    there = next(x for x in runs[u]["data"] if key_of(x) == key)
                    out[u] = {"data": [*out[u]["data"], {**{k: x for k, x in there.items() if k != "pending"}, "state": "deleted", "pending": {}}]}
            if not at:
                for u, r in runs.items():
                    if u != v and "error" in r:
                        out[u] = r
    return out


# ---- where a zone runs ----

def zone_states(resources: dict) -> dict[tuple[str, str], str]:
    """(zone, node) → what Proxmox says, from cluster/resources."""
    out: dict[tuple[str, str], str] = {}
    for zone, node, r in netcarry.zone_rows(resources):
        if out.get((zone, node)) != "error":
            out[zone, node] = text(r.get("status")) or netdiff.UNKNOWN
    return out


def faulty(reads: dict) -> list[tuple[str, str]]:
    """The (zone, node) with an error on a node that is online: only there the reason is read."""
    up = node_states(reads["status"], reads["resources"])
    runs = {str(z.get("zone")) for z in netcarry.view(reads["zones"], False).get("data", [])}
    return sorted((z, n) for (z, n), s in zone_states(reads["resources"]).items() if s == "error" and up.get(n) and z in runs)


def problems(read: dict) -> list[tuple[str | None, str | None]]:
    """[(VNet, Proxmox's words)] from the content of a zone on a node."""
    rows = [(text(r.get("vnet")), text(r.get("statusmsg")), r.get("status")) for r in read.get("data", [])]
    return [(v, why.strip() if why else None) for v, why, status in rows if why or status == "error"]


def has_bridge(read: dict | None, bridge: Any) -> bool:
    """Does the node have this bridge among what runs? Also true when that is not known. Proxmox calls a zone "available" as long as none of its VNets fails."""
    if not read or "read" not in read or bridge in (None, netdiff.UNKNOWN):
        return True
    return any(bridge == i.name or bridge in i.altnames for i in read["read"].ifaces)


def places(row: dict, running: dict, reads: dict, up: dict[str, bool], nodes: dict[str, dict]) -> list[dict]:
    """Where a zone that runs is, and how it is there."""
    name = str(row.get("zone"))
    said = {n: s for (z, n), s in zone_states(reads["resources"]).items() if z == name}
    limit = running.get("nodes")
    where = {*said, *(up if limit is None else limit if isinstance(limit, list) else [])}
    out = []
    for n in sorted(where, key=natural):
        state, why = "unknown", None
        if n not in up:
            why = "not a node of this cluster" if up else None
        elif not up[n]:
            state = "offline"
        elif n not in said:
            why = None if "error" in reads["resources"] else "Proxmox reports no state"
        elif said[n] in ("available", "ok"):
            if has_bridge(nodes.get(n), running.get("bridge")):
                state = "ok"
            else:
                why = f"bridge {running['bridge']} is not listed"
        elif said[n] == "error":
            state = "error"
            why = "; ".join(dict.fromkeys(w for _, w in problems(reads["content"].get((name, n), {})) if w)) or None
        else:
            why = f"Proxmox says: {said[n]}"
        out.append({"node": n, "state": state, "reason": why})
    return out


# ---- the answers ----

def names(vnets: dict) -> list[str]:
    return [r["vnet"] for r in vnets.get("data", []) if isinstance(r.get("vnet"), str)]


def _by_vnet(guests: dict) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for g in guests.get("data", []):
        nets = g.get("nets", {}).get("data")
        cards = [v for v in nets.values() if isinstance(v, str)] if isinstance(nets, dict) else []
        for bridge in dict.fromkeys(p.partition("=")[2] for v in cards for p in v.split(",") if p.startswith("bridge=")):
            out.setdefault(bridge, []).append({"vmid": g["vmid"], "name": text(g.get("name")), "node": g.get("node"), "type": g.get("type"), "status": g.get("status")})
    return out


def _subnet(row: dict) -> dict:
    state, running, pending = sides({k: v for k, v in row.items() if k != UNREAD}, "subnet")
    if row.get(UNREAD):  # whether it runs here could not be read: only what is saved is known
        saved = sides({**row, "state": "new", "pending": netcarry.view({"data": [row]}, True)["data"][0]}, "subnet")[2] or {}
        fields = [f for f in SUBNET if f in saved or f in (running or {})] or ["gateway"]
        running, pending = dict.fromkeys(fields, netdiff.UNKNOWN), {f: saved.get(f) for f in fields}
    return {"cidr": cidr_of(row), **{f: (running or {}).get(f) for f in SUBNET}, "state": state, "running": running, "pending": pending}


def answer(reads: dict, nodes: dict[str, dict]) -> dict:
    """GET /api/v1/network/sdn. reads: status, resources, zones, vnets, guests and each kind of OTHERS ({"data": how many wait}), each {"data": …} or
    {"error": word}; subnets: VNet → read; runs: the same for the running ones of the VNets in `asked_again`; content: (zone, node) → read. nodes: name → {"read": netstate.Read} or {"error": word}, of those that were asked."""
    up = node_states(reads["status"], reads["resources"])
    zones, vnets, guests = [], [], _by_vnet(reads["guests"])
    all_subnets = placed(reads["subnets"], reads.get("runs", {}))
    for row in reads["vnets"].get("data", []):
        state, running, pending = sides(row, "vnet")
        name, now = text(row.get("vnet")) or netdiff.UNKNOWN, running or {}
        below = all_subnets.get(name, {"error": "pve_error"})
        subnets = None if "error" in below else [_subnet(s) for s in below["data"]]
        vnets.append({"vnet": name, **{f: now.get(f) for f in VNET}, "state": state, "running": running, "pending": pending,
                      "subnets": subnets if subnets is None else sorted(subnets, key=lambda s: natural(s["cidr"])),
                      "guests": None if "error" in reads["guests"] else sorted(guests.get(name, []), key=lambda g: g["vmid"]),
                      "problems": [{"node": n, "reason": why} for (z, n), read in sorted(reads["content"].items()) if z == now.get("zone")
                                   for v, why in problems(read) if v == name]})
    for row in reads["zones"].get("data", []):
        state, running, pending = sides(row, "zone")
        name = text(row.get("zone")) or netdiff.UNKNOWN
        saved = text(row.get("type")) or netdiff.UNKNOWN
        type_ = saved if state == "new" else netcarry.running_type(row, reads["resources"])
        if pending is not None and type_ != saved:
            pending = {"type": saved, **pending}
        zones.append({"zone": name, "type": type_, "state": state, "running": running, "pending": pending,
                      "nodes": [] if running is None else places(row, running, reads, up, nodes),
                      "vnets": None if "error" in reads["vnets"] else sum(v["zone"] == name for v in vnets)})
    return {"zones": None if "error" in reads["zones"] else sorted(zones, key=lambda z: natural(z["zone"])),
            "vnets": None if "error" in reads["vnets"] else sorted(vnets, key=lambda v: natural(v["vnet"])),
            "other_pending": [{"kind": k, "count": reads[k]["data"]} for k in OTHERS if reads[k].get("data")],
            "staged_nodes": sorted((n for n, r in nodes.items() if "read" in r and r["read"].difference is not None), key=natural),
            "nodes": [{"node": n, "online": up[n]} for n in sorted(up, key=natural)], "error": reads["zones"].get("error"), "errors": _errors(reads, nodes, up)}


def _errors(reads: dict, nodes: dict[str, dict], up: dict[str, bool]) -> list[dict]:
    def row(scope: str, read: dict, node: str | None = None, vmid: int | None = None) -> list[dict]:
        return [{"scope": scope, "node": node, "vmid": vmid, "error": read["error"]}] if "error" in read else []
    out = [*row("cluster.resources", reads["resources"]), *row("sdn.zones", reads["zones"]), *row("sdn.vnets", reads["vnets"])]
    for k in OTHERS:
        out += row(f"sdn.{k}", reads[k])
    for v in sorted(names(reads["vnets"]), key=natural):
        read = reads["subnets"].get(v, {"error": "pve_error"})
        out += row(f"sdn.subnets/{v}", read) or row(f"sdn.subnets/{v}", reads.get("runs", {}).get(v, {}))
    for (z, n), read in sorted(reads["content"].items()):
        out += row(f"sdn.content/{z}", read, n)
    for n in sorted(up, key=natural):  # an offline node: what is staged there and which cards its guests have is not known either
        out += row("network", nodes.get(n, {"error": "unreachable"}), n) if up[n] else row("node", {"error": "unreachable"}, n)
    if "error" not in reads["resources"]:
        out += row("guests", reads["guests"])
    for g in reads["guests"].get("data", []):
        if up.get(g.get("node")) and "data" not in g.get("nets", {}):
            out += row("guest.config", {"error": g.get("nets", {}).get("error", "unreachable")}, g["node"], g["vmid"])
    return out


# ---- the dry run ----

# FRR's lines have secrets that redact_text does not know by their word: "ip nhrp authentication SECRET", "ip rip authentication string SECRET".
AUTHENTICATION = re.compile(r"(\sauthentication\s+)(?!(?:message-digest|null|mode|key-chain)\b)\S.*")


def frr_text(raw: str) -> str:
    """FRR's configuration, or a diff of it, line for line without its secrets. A line that is commented out is cut like any other."""
    out = []
    for line in raw.split("\n"):
        m = re.match(r"([-+ ]?\s*)#", line)
        plain = f"{m[1]}!{line[m.end():]}" if m else line
        cut = redact_text(AUTHENTICATION.sub(rf"\1{CUT}", plain))
        out.append(f"{m[1]}#{cut[m.end():]}" if m else cut)
    return "\n".join(out)


def dry_run(data: Any) -> dict:
    """GET /api/v1/network/sdn/dry-run/{node}, from Proxmox's answer. ValueError: it makes no sense."""
    if not isinstance(data, dict):
        raise ValueError("no object")
    out: dict[str, Any] = {"interfaces": None, "frr": None, "hidden": {"interfaces": [], "frr": []}}
    for name, cut in (("interfaces", redact_text), ("frr", frr_text)):
        raw = data.get(f"{name}-diff")
        if raw in (None, ""):
            continue
        if not isinstance(raw, str):
            raise ValueError(name)
        out[name] = cut(raw)
        out["hidden"][name] = netdiff.hidden(raw, out[name])
    return out
