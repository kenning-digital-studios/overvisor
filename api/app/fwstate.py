# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01: does a Proxmox firewall rule really filter, and if not, why? Pure: configs in, facts out, no I/O.

The rules, as Proxmox applies them. In short:

- With the cluster option `enable` 0 (the default) nothing filters anywhere.
- A node's own firewall is on unless its option `enable` is 0. Host and cluster rules filter there, never a guest.
- A guest filters when its option `enable` is 1 and a NIC has `firewall=1`. Its node's own `enable` does not matter.
- Every node has one of two backends (host option `nftables`); its service must run. Only nftables knows `forward` rules.
- A rule is skipped when it is off or Proxmox found errors in it. A security group does nothing until a rule names it, and
  a rule that names a group which does not exist does nothing. The firewall of a VNet can name one too; what that firewall does was
  not verified, so such a rule never says that the group filters, and never that it does not.

- A node applies nothing new when one of the files it reads has a fault (app/fwload.py): what was applied last stays. Where such a fault is known, the state of the
  node and of its guests is "unknown", with `state_detail`, the faults in words, and `faults`, where each of them is. A guest whose own firewall is off is "off" all the same.

**Never "off" for something that could not be read.** Inputs that were not read are None here. A verdict is
(active, why): the certain reasons if there is one, else ["unknown"] when an input is missing, else active. So
"unknown" always means "cannot tell", and never stands next to a certain reason.

`firewall`, `guest_list` and `guest_detail` build the three answers of app/fwview.py. Their input is what was read from
Proxmox, each read as {"data": …} or {"error": "not_permitted"|"unreachable"|"timeout"|"pve_error"} (`READ` below):

    cluster  {options, rules, groups, group_rules: [[name, READ]], aliases, ipsets, ipset_entries: [[name, READ]],
             vnets, vnet_rules: [[name, READ]]}
    node     {node, online, options, rules, pve_firewall, proxmox_firewall}             an offline node: only the first two
    guest    {vmid, name, node, type, status, template, online, nets, options, rules}   the same; for guest_detail also
             aliases, ipsets, ipset_entries; for the others ipset_entries where a node uses nftables

A list or value that could not be read is null in the answer, never an empty list. A value that is there and is not what it should be
is null too, never the default.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from . import fwload
from .fwvalues import IPTABLES, NFTABLES, error_texts, flag, number, text

# In this order in every `why`.
CODES = ("rule_off", "rule_error", "cluster_off", "node_off", "guest_off", "nic_off", "group_unused", "needs_nftables",
         "service_down", "group_missing", "group_refs_off", "unknown")
SERVICE = {IPTABLES: "pve_firewall", NFTABLES: "proxmox_firewall"}
NET_RE = re.compile(r"^net([0-9]{1,3})\Z")

# The options of each level (apidoc). FLAG: 0/1. The second value is Proxmox's default; None where
# nobody verified one.
FLAG, PLAIN = "flag", "plain"
LOG_LEVELS = {"log_level_in": (PLAIN, None), "log_level_out": (PLAIN, None)}
POLICIES = {"policy_in": (PLAIN, "DROP"), "policy_out": (PLAIN, "ACCEPT")}
CLUSTER_OPTIONS = {"enable": (FLAG, False), **POLICIES, "policy_forward": (PLAIN, None), "ebtables": (FLAG, None),
                   "log_ratelimit": (PLAIN, None)}
NODE_OPTIONS = {
    "enable": (FLAG, True), "nftables": (FLAG, False), **LOG_LEVELS, "log_level_forward": (PLAIN, None),
    "ndp": (FLAG, None), "nosmurfs": (FLAG, None), "smurf_log_level": (PLAIN, None), "tcpflags": (FLAG, None),
    "tcp_flags_log_level": (PLAIN, None), "protection_synflood": (FLAG, None), "protection_synflood_rate": (PLAIN, None),
    "protection_synflood_burst": (PLAIN, None), "log_nf_conntrack": (FLAG, None), "nf_conntrack_allow_invalid": (FLAG, None),
    "nf_conntrack_helpers": (PLAIN, None), "nf_conntrack_max": (PLAIN, None),
    "nf_conntrack_tcp_timeout_established": (PLAIN, None), "nf_conntrack_tcp_timeout_syn_recv": (PLAIN, None)}
GUEST_OPTIONS = {"enable": (FLAG, False), **POLICIES, **LOG_LEVELS, "dhcp": (FLAG, None), "ipfilter": (FLAG, None),
                 "macfilter": (FLAG, None), "ndp": (FLAG, None), "radv": (FLAG, None)}


# ---- Proxmox's values ----

def options(raw: dict, known: dict[str, tuple]) -> dict:
    """{values: what applies, set: the keys that are set in Proxmox, digest}. A known value that is set and makes no sense is None,
    never the default; an unknown key that is no text or number is left out."""
    values: dict[str, Any] = {k: default for k, (_, default) in known.items()}
    is_set = []
    for k, v in raw.items():
        readable = isinstance(v, (str, int, float))
        if k == "digest" or not (readable or k in known):
            continue
        is_set.append(k)
        values[k] = flag(v) if known.get(k, (PLAIN,))[0] == FLAG else v if readable else None
    return {"values": values, "set": sorted(is_set), "digest": text(raw.get("digest"))}


def nics(nets: dict) -> list[dict]:
    """net0, net1, … of a guest's config: [{key, bridge, firewall}]. ValueError: a line that is no text, or a firewall flag that is
    not one."""
    out = []
    for key in sorted((k for k in nets if NET_RE.fullmatch(str(k))), key=lambda k: int(NET_RE.fullmatch(k)[1])):
        if not isinstance(nets[key], str):
            raise ValueError(f"{key}: not text")
        props = dict(p.split("=", 1) for p in nets[key].split(",") if "=" in p)
        on = flag(props.get("firewall", "0"))
        if on is None:
            raise ValueError(f"{key}: firewall is not a flag")
        out.append({"key": key, "bridge": props.get("bridge"), "firewall": on})
    return out


def rule(raw: dict, pos: int) -> dict:
    """One row of a rule list, without `active` and `why`. Proxmox always answers `enable` (Firewall.pm parse_fw_rule);
    in a row without it, or with something that is no flag, it is None, and `own` calls the rule unknown."""
    kind = text(raw.get("type"))
    n = number(raw.get("pos"))
    out = {"pos": pos if n is None else n, "type": kind.lower() if kind else None, "action": text(raw.get("action")),
           "enable": flag(raw.get("enable"))}
    for k in ("macro", "proto", "source", "dest", "sport", "dport", "iface"):
        out[k] = text(raw.get(k))
    return {**out, "icmp_type": text(raw.get("icmp-type")), "log": text(raw.get("log")), "comment": text(raw.get("comment")),
            "ipversion": number(raw.get("ipversion")), "digest": text(raw.get("digest")),
            "errors": error_texts(raw.get("errors"))}


# ---- verdicts ----

def verdict(certain: Iterable[str], unsure: bool) -> tuple[bool, list[str]]:
    why = [c for c in CODES if c in set(certain)]
    if why:
        return False, why
    return (False, ["unknown"]) if unsure else (True, [])


def own(raw: dict, groups: set[str] | None) -> tuple[set[str], bool]:
    """What the rule itself says: (certain reasons, cannot tell). groups: the names of the groups that exist, None when the list
    was not read. A rule that names another one does nothing: Proxmox makes an empty chain for it and marks no error. Names are
    lower case in the list and compared exactly, as Proxmox does."""
    on = flag(raw.get("enable"))
    certain = set()
    if on is False:
        certain.add("rule_off")
    if raw.get("errors"):
        certain.add("rule_error")
    kind, name = text(raw.get("type")), text(raw.get("action"))
    unsure = on is None or kind is None
    if kind and kind.lower() == "group":
        if groups is None or name is None:
            unsure = True
        elif name not in groups:
            certain.add("group_missing")
    return certain, unsure


def on_node(certain: set[str], unsure: bool, forward: bool, cluster_on: bool | None, node: dict) -> tuple[bool, list[str]]:
    """A cluster or host rule on one node. node: {host_enabled, backend, service: the backend's service runs}, each
    None when not known."""
    c = set(certain)
    if cluster_on is False:
        c.add("cluster_off")
    if node["host_enabled"] is False:
        c.add("node_off")
    if node["service"] is False:
        c.add("service_down")
    if forward and node["backend"] == IPTABLES:
        c.add("needs_nftables")
    return verdict(c, unsure or None in (cluster_on, node["host_enabled"], node["backend"], node["service"]))


def on_guest(certain: set[str], unsure: bool, forward: bool, iface: str | None, cluster_on: bool | None, node: dict,
             enabled: bool | None, nic_rows: list[dict] | None) -> tuple[bool, list[str]]:
    """A guest's rule. The node's own `enable` plays no part. With `iface`, only that NIC counts."""
    c = set(certain)
    if cluster_on is False:
        c.add("cluster_off")
    if enabled is False:
        c.add("guest_off")
    if nic_rows is not None and not any(n["firewall"] for n in nic_rows if iface is None or n["key"] == iface):
        c.add("nic_off")
    if node["service"] is False:
        c.add("service_down")
    if forward and node["backend"] == IPTABLES:
        c.add("needs_nftables")
    # A forward rule at a guest: Proxmox refuses it, and what nftables does with one in a group was not verified.
    return verdict(c, unsure or forward or nic_rows is None or None in (cluster_on, enabled, node["backend"], node["service"]))


def anywhere(certain: set[str], places: list[tuple[bool, list[str]]], complete: bool = True) -> tuple[bool, list[str]]:
    """One verdict for a rule that counts in several places: active when it is active in one of them; unknown when one of
    them is unknown, or when not all are known."""
    if certain:
        return verdict(certain, False)
    if any(active for active, _ in places):
        return True, []
    if not complete or not places or any("unknown" in why for _, why in places):
        return False, ["unknown"]
    return verdict({c for _, why in places for c in why}, False)


def node_state(failed: bool, cluster_on: bool | None, node: dict) -> str:
    if failed or cluster_on is None:
        return "unknown"
    if not cluster_on:
        return "cluster_off"
    if node["host_enabled"] is False:
        return "off"
    if None in (node["host_enabled"], node["backend"], node["service"]):
        return "unknown"
    return "active" if node["service"] else "service_down"


def guest_state(cluster_on: bool | None, node: dict, enabled: bool | None, nic_rows: list[dict] | None) -> str:
    """From what decides whether the guest filters. Its rules are not part of that: when they were not read, `rules` is null."""
    if cluster_on is None or enabled is None or nic_rows is None:
        return "unknown"
    if not cluster_on:
        return "cluster_off"
    if not enabled:
        return "off"
    if not any(n["firewall"] for n in nic_rows):
        return "nic_off"
    if None in (node["backend"], node["service"]):
        return "unknown"
    return "active" if node["service"] else "service_down"


# ---- from what was read to the answers ----

class Errors:
    """The rows of `errors`, and the one way to take the data out of a read. `scope` names what was not read: "cluster.rules",
    "cluster.groups/web", "node.options", "guest.rules"; "node" and "guest" alone: nothing of it, the node is offline."""

    def __init__(self) -> None:
        self.rows: list[dict] = []

    def add(self, scope: str, error: str, node: str | None = None, vmid: int | None = None) -> None:
        self.rows.append({"scope": scope, "node": node, "vmid": vmid, "error": error})

    def take(self, read: dict, scope: str, node: str | None = None, vmid: int | None = None) -> Any:
        if "data" in read:
            return read["data"]
        self.add(scope, read["error"], node, vmid)
        return None


def service_word(row: dict | None) -> str | None:
    return text((row or {}).get("state"))


def node_facts(n: dict, errs: Errors) -> dict:
    """One node: {node, online, options, host_enabled, backend, services, service, failed, rules: the raw rows or None}."""
    name = n["node"]
    empty = {"node": name, "online": bool(n["online"]), "options": None, "host_enabled": None, "backend": None,
             "services": None, "service": None, "failed": True, "rules": None}
    if not n["online"]:
        errs.add("node", "unreachable", name)
        return empty
    raw = errs.take(n["options"], "node.options", name)
    rows = errs.take(n["rules"], "node.rules", name)
    units = {k: errs.take(n[k], f"node.services/{k.replace('_', '-')}", name) for k in SERVICE.values()}
    words = {k: service_word(u) for k, u in units.items()}
    out = {**empty, "services": words if any(words.values()) else None, "rules": rows}
    if raw is not None:
        opts = options(raw, NODE_OPTIONS)
        nft = opts["values"]["nftables"]
        if opts["values"]["enable"] is None or nft is None:
            errs.add("node.options", "pve_error", name)
        if nft and text((units["proxmox_firewall"] or {}).get("unit-state")) == "not-found":
            nft = False  # Firewall.pm get_nftables_option: without the proxmox-firewall program iptables is used
        backend = None if nft is None else NFTABLES if nft else IPTABLES
        out |= {"options": opts, "host_enabled": opts["values"]["enable"], "backend": backend}
        word = words[SERVICE[backend]] if backend else None
        out["service"] = None if word in (None, "unknown") else word == "running"
        if backend and units[SERVICE[backend]] is not None and out["service"] is None:
            errs.add(f"node.services/{SERVICE[backend].replace('_', '-')}", "pve_error", name)  # systemd could not tell either
    out["failed"] = rows is None or None in (out["host_enabled"], out["backend"], out["service"])
    return out


def node_files(cluster: dict, node: dict, guests: Iterable[dict]) -> fwload.Files:
    """What a node reads, from the reads. guests: any; those of other nodes are left out. A list that was not read is empty."""
    def data(read: Any, empty: Any = ()) -> Any:
        return (read or {}).get("data") or empty

    def lists(reads: list) -> list[tuple[str, list[dict]]]:
        return [(n, data(r)) for n, r in reads]

    def enabled(read: Any, known: dict[str, tuple]) -> bool | None:
        return options(read["data"], known)["values"]["enable"] if "data" in (read or {}) else None
    here = []
    for g in guests:
        if g["node"] == node["node"] and g["online"]:
            try:
                nic_rows = nics(g["nets"]["data"]) if "data" in (g.get("nets") or {}) else None
            except ValueError:
                nic_rows = None
            here.append(fwload.Guest(g["vmid"], data(g["rules"]), lists(g.get("ipset_entries", [])), enabled(g.get("options"), GUEST_OPTIONS), nic_rows))
    return fwload.Files(node["node"], enabled(cluster.get("options"), CLUSTER_OPTIONS), enabled(node.get("options"), NODE_OPTIONS), data(cluster.get("rules")), data(node.get("rules")),
                        lists(cluster.get("group_rules", [])), group_names(cluster), lists(cluster.get("vnet_rules", [])), lists(cluster.get("ipset_entries", [])),
                        data(cluster.get("aliases")), here)


def load_faults(cluster: dict, node: dict, backend: str | None, guests: Iterable[dict]) -> list[fwload.Fault]:
    return fwload.faults(node_files(cluster, node, guests), backend) if node["online"] else []


def cannot_apply(cluster: dict, node: dict, backend: str | None, guests: Iterable[dict]) -> str | None:
    """The words for a node whose files have a fault that keeps it from loading them (app/fwload.py)."""
    said = fwload.words(load_faults(cluster, node, backend, guests))
    return said and f"{fwload.CANNOT_APPLY}{said}"


def with_faults(facts: dict, cluster: dict, node: dict, guests: Iterable[dict]) -> dict:
    """`node_facts` with `detail` and `faults`. With a fault nobody can say what the node applies, so whether its service runs says nothing. On iptables a service
    that does not run comes first: then nothing is loaded at all."""
    found = [] if facts["backend"] == IPTABLES and facts["service"] is False else load_faults(cluster, node, facts["backend"], guests)
    if not found:
        return {**facts, "detail": None}
    return {**facts, "detail": f"{fwload.CANNOT_APPLY}{fwload.words(found)}", "faults": [f.row for f in found], "service": None}


def _state(state: str, node: dict) -> dict:
    """`state`; `state_detail` and `faults` (fwload.Fault.row) only where there is something to say."""
    return {"state": "unknown", "state_detail": node["detail"], "faults": node.get("faults", [])} if node.get("detail") else {"state": state}


UNREAD_NODE = {"host_enabled": None, "backend": None, "service": None}


def guest_facts(g: dict, node: dict, cluster_on: bool | None, errs: Errors) -> dict:
    """One guest: {options, enabled, nics, rules: the raw rows or None, state, verified}."""
    name, vmid = g["node"], g["vmid"]
    raw = nets = rows = None
    if g["online"]:
        nets = errs.take(g["nets"], "guest.config", name, vmid)
        raw = errs.take(g["options"], "guest.options", name, vmid)
        rows = errs.take(g["rules"], "guest.rules", name, vmid)
    else:
        errs.add("guest", "unreachable", name, vmid)
    opts = enabled = nic_rows = None
    if raw is not None:
        opts = options(raw, GUEST_OPTIONS)
        enabled = opts["values"]["enable"]
        if enabled is None:
            errs.add("guest.options", "pve_error", name, vmid)
    if nets is not None:
        try:
            nic_rows = nics(nets)
        except ValueError:
            errs.add("guest.config", "pve_error", name, vmid)
    state = guest_state(cluster_on, node, enabled, nic_rows)
    off = enabled is False and state != "unknown"  # known, whatever a fault makes of the node
    return {"options": opts, "enabled": enabled, "nics": nic_rows, "rules": rows,
            **({"state": "off" if node.get("detail") else state} if off else _state(state, node)),
            "verified": node["backend"] == IPTABLES}


def _judged(r: dict, active: bool, why: list[str]) -> dict:
    return {**r, "active": active, "why": why}


def _guest_rules(rows: list[dict], f: dict, node: dict, cluster_on: bool | None, groups: set[str] | None) -> list[dict]:
    out = []
    for i, raw in enumerate(rows):
        r, (certain, unsure) = rule(raw, i), own(raw, groups)
        out.append(_judged(r, *on_guest(certain, unsure, r["type"] == "forward", r["iface"],
                                        cluster_on, node, f["enabled"], f["nics"])))
    return out


def _named(reads: list, scope: str, errs: Errors, node: str | None = None, vmid: int | None = None) -> dict[str, list | None]:
    return {name: errs.take(read, f"{scope}/{name}", node, vmid) for name, read in reads}


def _aliases(rows: list[dict] | None) -> list[dict] | None:
    return None if rows is None else [
        {"name": text(a.get("name")), "cidr": text(a.get("cidr")), "comment": text(a.get("comment")),
         "ipversion": number(a.get("ipversion")), "digest": text(a.get("digest"))} for a in rows]


def rows_digest(rows: list[dict] | None) -> str | None:
    """Proxmox puts the digest of a whole list on every row of it. An empty list has none."""
    return text(rows[0].get("digest")) if rows else None


def _ipsets(rows: list[dict] | None, entries: dict[str, list | None], digests: bool = False) -> list[dict] | None:
    """digests: with `entries_digest`, which a change of one entry needs (phase 2: only in a guest's own answer)."""
    def lines(name):
        got = entries.get(name)
        return None if got is None else [{"cidr": text(e.get("cidr")), "nomatch": flag(e.get("nomatch", 0)),
                                          "comment": text(e.get("comment")), "errors": error_texts(e.get("errors"))} for e in got]
    return None if rows is None else [{"name": s["name"], "comment": text(s.get("comment")), "digest": text(s.get("digest")),
                                       "entries": lines(s["name"]), **({"entries_digest": rows_digest(entries.get(s["name"]))} if digests else {})}
                                      for s in rows]


def cluster_enabled(cluster: dict) -> bool:
    """The cluster option `enable`. ValueError when it cannot be told: then there is no answer at all, never "off"."""
    on = options(cluster["options"]["data"], CLUSTER_OPTIONS)["values"]["enable"]
    if on is None:
        raise ValueError("the cluster option enable is not a number")
    return on


def group_names(cluster: dict) -> set[str] | None:
    return {g["group"] for g in cluster["groups"]["data"]} if "data" in cluster["groups"] else None


def firewall(cluster: dict, nodes: dict, guests: dict) -> dict:
    """GET /firewall. `nodes` and `guests` are reads too: {"data": [node, …]}, or an error when there is no list."""
    errs = Errors()
    on, names = cluster_enabled(cluster), group_names(cluster)
    cluster_rows = errs.take(cluster["rules"], "cluster.rules")
    group_rows = errs.take(cluster["groups"], "cluster.groups")
    group_rules = _named(cluster["group_rules"], "cluster.groups", errs)
    aliases = errs.take(cluster["aliases"], "cluster.aliases")
    ipsets = errs.take(cluster["ipsets"], "cluster.ipsets")
    entries = _named(cluster["ipset_entries"], "cluster.ipsets", errs)
    vnet_rows = errs.take(cluster["vnets"], "cluster.vnets")
    vnet_rules = _named(cluster["vnet_rules"], "cluster.vnets", errs)
    nodes, guests = errs.take(nodes, "nodes"), errs.take(guests, "guests")
    facts = [with_faults(node_facts(n, errs), cluster, n, guests or []) for n in nodes or []]
    by_node = {f["node"]: f for f in facts}
    refs: dict[str, list[dict]] = {}  # group → who names it

    def refer(r: dict, certain: set[str], level: str, seen: tuple, forward: tuple, node: str | None = None, vmid: int | None = None,
              vnet: str | None = None) -> None:
        """`certain`: what the rule itself says (`own`). One that is off or has an error does not use the group.
        `active` in the answer is null when it is not known, and false only when it is certain."""
        if r["type"] == "group" and r["action"]:
            refs.setdefault(r["action"], []).append({
                "level": level, "node": node, "vmid": vmid, "vnet": vnet, "pos": r["pos"],
                "active": None if "unknown" in seen[1] else seen[0], "seen": seen,
                "forward": forward, "live": not certain & {"rule_off", "rule_error"}})

    rules_out = None if cluster_rows is None else []
    for i, raw in enumerate(cluster_rows or []):
        r, (certain, unsure) = rule(raw, i), own(raw, names)
        base = certain | (set() if on else {"cluster_off"})

        def applied(forward: bool) -> list[tuple[bool, list[str]]]:
            return [on_node(certain, unsure, forward, on, f) for f in facts]
        places = applied(r["type"] == "forward")
        total = anywhere(base, places, nodes is not None)
        rules_out.append({**_judged(r, *total),
                          "applies": None if nodes is None else [
                              {"node": f["node"], "active": a, "why": w} for f, (a, w) in zip(facts, places)]})
        refer(r, certain, "cluster", total, anywhere(base, applied(True), nodes is not None))

    nodes_out = []
    for f in facts:
        judged = None if f["rules"] is None else []
        for i, raw in enumerate(f["rules"] or []):
            r, (certain, unsure) = rule(raw, i), own(raw, names)
            seen = on_node(certain, unsure, r["type"] == "forward", on, f)
            judged.append(_judged(r, *seen))
            refer(r, certain, "node", seen, on_node(certain, unsure, True, on, f), node=f["node"])
        nodes_out.append({**{k: f[k] for k in ("node", "online", "options", "host_enabled", "backend", "services")},
                          **_state(node_state(f["failed"], on, f), f), "rules": judged})

    # everything that can name a group was read
    complete = None not in (cluster_rows, nodes, guests, vnet_rows, *vnet_rules.values(), *(f["rules"] for f in facts))
    for g in guests or []:
        node = by_node.get(g["node"], UNREAD_NODE)
        gf = guest_facts(g, node, on, errs)
        complete = complete and gf["rules"] is not None
        for i, raw in enumerate(gf["rules"] or []):
            r, (certain, unsure) = rule(raw, i), own(raw, names)
            seen, fwd = (on_guest(certain, unsure, f, r["iface"], on, node, gf["enabled"], gf["nics"])
                         for f in (r["type"] == "forward", True))
            refer(r, certain, "guest", seen, fwd, node=g["node"], vmid=g["vmid"])

    for name, rows in vnet_rules.items():
        for i, raw in enumerate(rows or []):
            certain, _ = own(raw, names)
            seen = verdict(certain, True)
            refer(rule(raw, i), certain, "vnet", seen, seen, vnet=name)

    groups_out = None if group_rows is None else []
    for g in group_rows or []:
        name, used = g["group"], refs.get(g["group"], [])
        live = [u for u in used if u["live"]]
        rows = group_rules.get(name)
        judged = None if rows is None else []
        for i, raw in enumerate(rows or []):
            r, (certain, unsure) = rule(raw, i), own(raw, names)
            if not on:
                certain = certain | {"cluster_off"}
            if not live and complete:
                certain = certain | {"group_refs_off" if used else "group_unused"}
            # Only the references that are on: the reasons of the others would read as this rule's.
            seen = anywhere(certain, [u["forward" if r["type"] == "forward" else "seen"] for u in live], complete)
            judged.append(_judged(r, *((False, ["unknown"]) if unsure and seen[0] else seen)))
        groups_out.append({"group": name, "comment": text(g.get("comment")), "digest": text(g.get("digest")), "rules": judged,
                           "used_by": [{k: u[k] for k in ("level", "node", "vmid", "vnet", "pos", "active")} for u in used],
                           "used_by_partial": not complete})

    return {"cluster": {"options": options(cluster["options"]["data"], CLUSTER_OPTIONS), "enabled": on, "rules": rules_out},
            "nodes": nodes_out if nodes is not None else None, "groups": groups_out, "aliases": _aliases(aliases),
            "ipsets": _ipsets(ipsets, entries), "errors": errs.rows}


def guest_list(cluster: dict, nodes: dict, guests: dict) -> dict:
    """GET /firewall/guests."""
    errs = Errors()
    on = cluster_enabled(cluster)
    nodes, guests = errs.take(nodes, "nodes"), errs.take(guests, "guests")
    by_node = {n["node"]: with_faults(node_facts(n, errs), cluster, n, guests or []) for n in nodes or []}
    out = []
    for g in guests or []:
        f = guest_facts(g, by_node.get(g["node"], UNREAD_NODE), on, errs)
        rows = f["rules"]
        flags = [None] if rows is None else [flag(r.get("enable")) for r in rows]
        out.append({**{k: g[k] for k in ("vmid", "name", "node", "type", "status", "template")}, "enabled": f["enabled"],
                    "nics": f["nics"], "rules": None if rows is None else len(rows),
                    "rules_on": None if None in flags else sum(flags),
                    **{k: f[k] for k in ("state", "state_detail") if k in f}, "verified": f["verified"]})
    return {"guests": out if guests is not None else None, "errors": errs.rows}


def guest_detail(cluster: dict, node: dict, guest: dict) -> dict:
    """GET /vms/{node}/{vmid}/firewall. Of the node's other guests nothing is read here, so a fault in the file of one of them is not said."""
    errs = Errors()
    on = cluster_enabled(cluster)
    nf = with_faults(node_facts(node, errs), cluster, node, [guest])
    f = guest_facts(guest, nf, on, errs)
    names = group_names(cluster)
    if names is None:
        errs.take(cluster["groups"], "cluster.groups")
    at = (guest["node"], guest["vmid"])
    aliases = ipsets = None
    entries: dict[str, list | None] = {}
    if guest["online"]:
        aliases = errs.take(guest["aliases"], "guest.aliases", *at)
        ipsets = errs.take(guest["ipsets"], "guest.ipsets", *at)
        entries = _named(guest["ipset_entries"], "guest.ipsets", errs, *at)
    rules = None if f["rules"] is None else _guest_rules(f["rules"], f, nf, on, names)
    return {"kind": guest["type"], "options": f["options"], "enabled": f["enabled"], "nics": f["nics"], "rules": rules,
            "aliases": _aliases(aliases), "ipsets": _ipsets(ipsets, entries, True),
            "groups": None if rules is None else sorted({r["action"] for r in rules if r["type"] == "group" and r["action"]}),
            **{k: f[k] for k in ("state", "state_detail", "faults") if k in f}, "verified": f["verified"], "cluster_enabled": on, "node_backend": nf["backend"],
            "errors": errs.rows}
