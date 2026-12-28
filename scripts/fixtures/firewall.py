#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01: the invented firewall of `acme-lab`, and of the second example cluster `lab2`. Written by generate.py.

    python3 scripts/fixtures/firewall.py acme-lab|lab2|shared|held        print what overvisor-api answers from it

`firewall.json` and `firewall-lab2.json` hold what Proxmox answers: {paths: {path: data}, nets: {vmid: {netN: …}}, no_file: its
answers for a guest without a firewall file}. The command prints {firewall, guests, vms: {vmid: …}}, one answer per route, made with
api/app/fwstate.py, the module the API itself uses; api/tests/test_fw01_fixtures.py compares it with the routes. It is not
kept in fixtures/acme-lab/, which holds Proxmox's answers only. `doors` (phase 4) is app/fweval.py's. The cases of acme-lab, whose cluster firewall is on:

    node2      on the nftables firewall, so the cluster's forward rule filters there only
    node5      its own firewall is off (`enable: 0`); its guests still filter
    cluster    a rule that is off, and one with an error (an alias that does not exist); the same in the IP set `management`
    groups     `webservers`, used by web1 and web2; `backup-clients`, used by nobody
    web1 251, web2 252   filtering (web2 on node5)              cms1 227       filtering on node2: not verified
    db1 205              on, but its NIC has no firewall flag   helpdesk1 236  the flag, but the guest's option is off
    queue1 265           on, every rule off                     files1 224     one rule for a NIC without the flag
    stock 248            filtering, one rule names a group that does not exist

lab2 has rules at every level, and its cluster firewall is off.

shared is acme-lab with a cluster whose security groups, aliases and IP sets can be changed (phase 3): node2 is on iptables, and there are objects that
nobody or only guests use. It is the cluster of api/tests/fwlab.py; test_fw03_fixtures.py compares it with the routes. Only the browser tests' mock has it.

held is `shared` with nodes that load nothing (phase 4): a port that iptables refuses in the group `webservers`, which web1 on node1 and web2 on node5 use, and more
than 15 ports in the rule of node3; node2 is on nftables without a fault, and there is an IP set `blacklist`.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import sys
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "fixtures" / "acme-lab"
sys.path.insert(0, str(ROOT / "api"))
from app import fweval, fwguard, fwstate, fwuse  # noqa: E402  (standard library only)

EMPTY = hashlib.sha1().hexdigest()  # Proxmox's digest of nothing
LAB2 = [  # as api/tests/lab2mock.py
    {"type": "node", "node": "lab-a", "status": "online"}, {"type": "node", "node": "lab-b", "status": "online"},
    {"type": "qemu", "vmid": 201, "name": "runner1", "node": "lab-a", "status": "running"},
    {"type": "qemu", "vmid": 202, "name": "build2", "node": "lab-a", "status": "running"},
    {"type": "qemu", "vmid": 203, "name": "db1", "node": "lab-b", "status": "running"},
    {"type": "qemu", "vmid": 204, "name": "old1", "node": "lab-b", "status": "stopped"}]


def rule(kind: str, action: str, enable: int = 1, **kw) -> dict:
    return {"type": kind, "action": action, "enable": enable, **{k.replace("_", "-"): v for k, v in kw.items()}}


class Lab:
    def __init__(self, name: str, resources: list[dict], mac: Callable[[str], str], digest: Callable[[str], str], configs: dict[int, dict]):
        self.name, self.mac, self.digest = name, mac, digest
        self.nodes = sorted((r for r in resources if r["type"] == "node"), key=lambda r: r["node"])
        self.guests = sorted((r for r in resources if r["type"] in ("qemu", "lxc")), key=lambda r: r["vmid"])
        self.paths: dict[str, object] = {}
        # a container has a config of its own in the example data (LXC-01), so its NICs are those; the others' are made up here
        self.nets = {str(g["vmid"]): {k: v for k, v in configs[g["vmid"]].items() if fwstate.NET_RE.fullmatch(k)} if g["vmid"] in configs else
                     {"net0": self.nic(g)} for g in self.guests}

    def nic(self, g: dict, n: int = 0, flag: bool = False) -> str:
        label = str(g["vmid"]) + (f" net{n}" if n else "")
        head = f"name=eth{n},hwaddr={self.mac(label)}" if g["type"] == "lxc" else f"virtio={self.mac(label)}"
        return f"{head},bridge=vmbr0" + (",firewall=1" if flag else "")

    def options(self, base: str, **values) -> None:
        self.paths[f"{base}/options"] = {**values, "digest": self.digest(f"{self.name} {base} options") if values else EMPTY}

    def rows(self, path: str, rows: list[dict]) -> None:
        d = self.digest(f"{self.name} {path}") if rows else EMPTY
        self.paths[path] = [{**{k: v for k, v in r.items() if v != ""}, "digest": d} for r in rows]  # Proxmox has no empty comment

    def rules(self, path: str, *rows: dict) -> None:
        self.rows(path, [{**r, "pos": i} for i, r in enumerate(rows)])

    def cluster(self, groups: dict, aliases: list[dict], ipsets: dict) -> None:
        """groups: name → (comment, rules); ipsets: name → (comment, entries). Proxmox lists them by name."""
        fw = "/cluster/firewall"
        self.rows(f"{fw}/groups", [{"group": g, "comment": c} for g, (c, _) in sorted(groups.items())])
        for g, (_, rules) in groups.items():
            self.rules(f"{fw}/groups/{g}", *rules)
        self.rows(f"{fw}/aliases", sorted(aliases, key=lambda a: a["name"]))
        self.sets(fw, ipsets)
        self.rows("/cluster/sdn/vnets", [])  # no VNets: read only to see whether one names a group

    def sets(self, base: str, ipsets: dict) -> None:
        self.rows(f"{base}/ipset", [{"name": s, "comment": c} for s, (c, _) in sorted(ipsets.items())])
        for s, (_, entries) in ipsets.items():
            self.rows(f"{base}/ipset/{s}", entries)

    def node(self, name: str, *rules: dict, **options) -> None:
        self.options(f"/nodes/{name}/firewall", **options)
        self.rules(f"/nodes/{name}/firewall/rules", *rules)
        for unit, desc in (("pve-firewall", "Proxmox VE firewall"), ("proxmox-firewall", "Proxmox nftables firewall")):
            self.paths[f"/nodes/{name}/services/{unit}/state"] = {
                "active-state": "active", "desc": desc, "name": unit, "service": unit, "state": "running", "unit-state": "enabled"}

    def base(self, g: dict) -> str:
        return f"/nodes/{g['node']}/{g['type']}/{g['vmid']}/firewall"

    def guest(self, vmid: int, nets: dict[int, bool], *rules: dict, aliases: list[dict] = [], ipsets: dict = {}, **options) -> None:
        """nets: NIC number → has the firewall flag."""
        g = next(g for g in self.guests if g["vmid"] == vmid)
        self.nets[str(vmid)] = {f"net{n}": self.nic(g, n, flag) for n, flag in nets.items()}
        self.options(self.base(g), **options)
        self.rules(f"{self.base(g)}/rules", *rules)
        self.rows(f"{self.base(g)}/aliases", aliases)
        self.sets(self.base(g), ipsets)


PACKAGES = {"pve-firewall": "6.0.9", "proxmox-firewall": "1.2.7"}  # what every node here has
NOT_SET = fwguard.check6((), set(), None, None, None, None)  # the demonstration clusters have no `firewall_guard`


def objects(cluster: dict, nodes: dict, guests: dict, blocked: dict | None) -> dict:
    """GET /firewall/objects. blocked: why nothing at all can be changed. Without it no guest here is the one that carries Overvisor."""
    state = fwuse.state(cluster, nodes, guests)
    entries = dict(cluster["ipset_entries"])
    out: dict = {"writable": blocked is None, "write_blocked": blocked}
    for where, field, kind in (("groups", "group", "group"), ("aliases", "name", "alias"), ("ipsets", "name", "ipset")):
        out[where] = []
        for r in cluster[where]["data"]:
            thing = (kind, r[field].lower())
            u = fwuse.uses(state, thing)
            out[where].append({field: r[field], **({"entries_digest": fwstate.rows_digest(entries[r["name"]]["data"])} if kind == "ipset" else {}),
                               "uses": {"rules": u.rules, "guests": [g.row for g in u.guests], "partial": False},
                               "write_blocked": None if blocked else fwuse.refusal(state, thing, u)})  # the guard of `shared` has admin_sources too
    return {**out, "errors": []}


def doors(name: str, cluster: dict, nodes: dict, guests: dict, blocked: dict | None) -> dict:
    """GET /firewall/doors: what still reaches each node, by app/fweval.py. One corosync link on the nodes' addresses. Where nothing can be changed because the guard is
    not set, it is not known either where Overvisor and the admins come from."""
    state, options = fwuse.state(cluster, nodes, guests), cluster["options"]["data"]
    names = [n["node"] for n in nodes["data"]]
    at = {n: f"10.20.0.{(30 if name == 'lab2' else 20) + i}" for i, n in enumerate(names, 1)}
    around = fweval.Around(addresses={n: [a] for n, a in at.items()}, local_network={n: ["10.20.0.0/24"] for n in names}, links=[fweval.Link(0, 5405, at)],
                           vnets={}, sdn_sets=set(), served={n: [] for n in names}, migration={n: [] for n in names},  # no storage on a node's address, migrations are encrypted
                           versions={n: [{"Package": p, "OldVersion": v, "Version": v, "CurrentState": "Installed"} for p, v in PACKAGES.items()] for n in names},
                           **({} if blocked else {"console": (ipaddress.ip_network("10.20.0.50"),), "admins": (ipaddress.ip_network("10.20.9.0/28"),), "overvisor": fwguard.OUTSIDE}))
    on = fwstate.options(options, fwstate.CLUSTER_OPTIONS)["values"]["enable"]
    starts = [g for g in state.guests if fwstate.guest_state(True, state.facts[g.node], fwstate.options(g.options, fwstate.GUEST_OPTIONS)["values"]["enable"], g.nics) not in ("cluster_off", "off", "nic_off")]
    return {"name": name, "enabled": on, "digest": options["digest"], "writable": blocked is None, "write_blocked": blocked, "live": fweval.evaluate(state, options, around),
            "on": fweval.evaluate(state, {**options, "enable": 1}, around), "watch": None, "errors": [], "starts": {
                "guests": [g.row for g in starts],
                "closes": [g.row for g in starts if fwguard.inbound_after(g.options, g.rules, set(state.groups), state.groups, True, state.facts[g.node], g.nics)[1]]}}


def answers(raw: dict, resources: list[dict], blocked: dict | None = NOT_SET, name: str = "acme-lab") -> dict:
    """What overvisor-api makes of one lab's file."""
    paths = raw["paths"]

    def read(path: str) -> dict:
        return {"data": paths[path] if path in paths else raw["no_file"][path.rsplit("/", 1)[1]]}

    def contents(base: str, field: str) -> list:
        return [[r[field], read(f"{base}/{r[field]}")] for r in read(base)["data"]]
    fw, sdn = "/cluster/firewall", "/cluster/sdn/vnets"
    cluster = {"options": read(f"{fw}/options"), "rules": read(f"{fw}/rules"), "groups": read(f"{fw}/groups"),
               "group_rules": contents(f"{fw}/groups", "group"), "aliases": read(f"{fw}/aliases"),
               "ipsets": read(f"{fw}/ipset"), "ipset_entries": contents(f"{fw}/ipset", "name"),
               "vnets": read(sdn), "vnet_rules": [[v["vnet"], read(f"{sdn}/{v['vnet']}/firewall/rules")] for v in read(sdn)["data"]]}
    nodes = {n["node"]: {"node": n["node"], "online": n["status"] == "online", **{k: read(f"/nodes/{n['node']}/{p}") for k, p in (
        ("options", "firewall/options"), ("rules", "firewall/rules"), ("pve_firewall", "services/pve-firewall/state"),
        ("proxmox_firewall", "services/proxmox-firewall/state"))}} for n in sorted((r for r in resources if r["type"] == "node"), key=lambda r: r["node"])}
    guests = []
    for g in sorted((r for r in resources if r["type"] in ("qemu", "lxc")), key=lambda r: r["vmid"]):
        base = f"/nodes/{g['node']}/{g['type']}/{g['vmid']}/firewall"
        guests.append({**{k: g[k] for k in ("vmid", "name", "node", "type", "status")}, "template": bool(g.get("template")), "online": True,
                       "nets": {"data": raw["nets"][str(g["vmid"])]}, "options": read(f"{base}/options"), "rules": read(f"{base}/rules"),
                       "aliases": read(f"{base}/aliases"), "ipsets": read(f"{base}/ipset"), "ipset_entries": contents(f"{base}/ipset", "name")})
    return {"firewall": fwstate.firewall(cluster, {"data": list(nodes.values())}, {"data": guests}),
            "objects": objects(cluster, {"data": list(nodes.values())}, {"data": guests}, blocked),
            "doors": doors(name, cluster, {"data": list(nodes.values())}, {"data": guests}, blocked),
            "guests": fwstate.guest_list(cluster, {"data": list(nodes.values())}, {"data": guests}),
            "vms": {str(g["vmid"]): {**fwstate.guest_detail(cluster, nodes[g["node"]], g), "writable": False, "write_blocked": NOT_SET} for g in guests}}


def acme_lab(lab: Lab) -> None:
    lab.options("/cluster/firewall", enable=1, policy_in="DROP", policy_forward="ACCEPT")
    lab.rules("/cluster/firewall/rules",
              rule("in", "ACCEPT", macro="SSH", source="+dc/management", comment="Administrators"),
              rule("in", "ACCEPT", proto="tcp", dport="8006", source="dc/office", log="nolog", ipversion=4, comment="Web interface"),
              rule("forward", "ACCEPT", source="10.20.0.0/24", ipversion=4, comment="Between the guest networks"),
              rule("in", "ACCEPT", 0, proto="udp", dport="161", source="dc/monitoring", ipversion=4, comment="SNMP, not used any more"),
              rule("in", "ACCEPT", proto="tcp", dport="22", source="dc/old-office", comment="The office before the move",
                   errors={"source": "no such alias 'dc/old-office'"}))
    lab.cluster(
        groups={"webservers": ("HTTP and HTTPS from everywhere", [
                    rule("in", "ACCEPT", macro="HTTP"), rule("in", "ACCEPT", macro="HTTPS"),
                    rule("in", "ACCEPT", 0, proto="tcp", dport="8080", comment="Test port")]),
                "backup-clients": ("For the backup network", [rule("out", "ACCEPT", proto="tcp", dport="8007", dest="10.20.30.34", ipversion=4)])},
        aliases=[{"name": "office", "cidr": "10.20.9.0/24", "ipversion": 4, "comment": "Head office"},
                 {"name": "monitoring", "cidr": "10.20.0.70", "ipversion": 4}],
        ipsets={"management": ("Who may reach the nodes", [
                    {"cidr": "10.20.9.0/24", "comment": "Head office"}, {"cidr": "10.20.0.0/24"},
                    {"cidr": "10.20.0.99", "nomatch": 1, "comment": "The kiosk"},
                    {"cidr": "dc/old-office", "comment": "The office before the move", "errors": {"cidr": "no such alias 'dc/old-office'"}}]),
                "printers": ("Not used yet", [])})
    lab.node("node1", rule("in", "ACCEPT", macro="Ping", source="dc/office", ipversion=4))
    lab.node("node2", nftables=1)
    lab.node("node3", rule("in", "ACCEPT", proto="tcp", dport="9100", source="dc/monitoring", iface="vmbr0", ipversion=4, comment="Node exporter"))
    lab.node("node4", log_level_in="info")
    lab.node("node5", rule("in", "DROP", proto="tcp", dport="111", comment="No portmapper"), enable=0)
    web = [rule("group", "webservers"), rule("in", "ACCEPT", macro="Ping")]
    lab.guest(251, {0: True}, *web, enable=1, policy_in="DROP", ipfilter=1,
              aliases=[{"name": "balancer", "cidr": "10.20.0.80", "ipversion": 4}],
              ipsets={"ipfilter-net0": ("Its own addresses", [{"cidr": "10.20.0.81"}])})
    lab.guest(252, {0: True}, *web, enable=1)
    lab.guest(227, {0: True}, rule("in", "ACCEPT", macro="HTTPS"), enable=1)
    lab.guest(205, {0: False}, rule("in", "ACCEPT", proto="tcp", dport="5432", source="10.20.0.0/24", ipversion=4), enable=1)
    lab.guest(236, {0: True}, rule("in", "ACCEPT", macro="HTTPS"), policy_in="DROP")
    lab.guest(265, {0: True}, rule("in", "ACCEPT", 0, proto="tcp", dport="5672"), rule("in", "ACCEPT", 0, macro="SSH"), enable=1)
    lab.guest(224, {0: True, 1: False}, rule("in", "ACCEPT", macro="SMB", iface="net0"), rule("in", "ACCEPT", macro="SSH", iface="net1"), enable=1)
    lab.guest(248, {0: True}, rule("group", "monitoring-agents", comment="The group was deleted"), rule("in", "ACCEPT", macro="HTTPS"), enable=1)


def lab2(lab: Lab) -> None:
    lab.options("/cluster/firewall")
    lab.rules("/cluster/firewall/rules", rule("in", "ACCEPT", macro="SSH", source="+dc/management"))
    lab.cluster(groups={"runners": ("Build runners", [rule("in", "DROP", macro="SMB")])}, aliases=[],
                ipsets={"management": ("", [{"cidr": "10.20.9.0/24"}])})
    lab.node("lab-a", rule("in", "ACCEPT", macro="Ping"))
    lab.node("lab-b")
    lab.guest(201, {0: True}, rule("group", "runners"), enable=1)


def files(resources: list[dict], mac: Callable[[str], str], digest: Callable[[str], str], configs: dict[int, dict]) -> dict[str, str]:
    """File name without .json → text. configs: of the containers in `resources`."""
    out = {}
    for name, rows, fill in (("firewall", resources, acme_lab), ("firewall-lab2", LAB2, lab2)):
        lab = Lab(name, rows, mac, digest, configs)
        fill(lab)
        out[name] = {"paths": lab.paths, "nets": lab.nets,
                     "no_file": {"options": {"digest": EMPTY}, "rules": [], "aliases": [], "ipset": []}}
    return {k: json.dumps(v, indent=1) + "\n" for k, v in out.items()}


def shared(raw: dict) -> dict:
    """acme-lab's file as the cluster `shared`."""
    paths = raw["paths"]
    fw, web1 = "/cluster/firewall", "/nodes/node1/qemu/251/firewall/rules"

    def rows(path: str, new: list[dict]) -> None:
        plain = [{k: v for k, v in r.items() if k not in ("digest", "pos")} for r in new]
        digest = hashlib.sha1(json.dumps(plain).encode()).hexdigest()
        numbered = path == web1 or path.startswith(f"{fw}/groups/")
        paths[path] = [{**r, **({"pos": i} if numbered else {}), "digest": digest} for i, r in enumerate(plain)]
    paths["/nodes/node2/firewall/options"] = {"digest": EMPTY}
    rows(f"{fw}/groups", sorted([*paths[f"{fw}/groups"], {"group": "spare", "comment": "Not used"}], key=lambda g: g["group"]))
    rows(f"{fw}/groups/spare", [])
    rows(f"{fw}/aliases", [*paths[f"{fw}/aliases"], {"name": "partners", "cidr": "10.20.4.0/24", "ipversion": 4}, {"name": "spare", "cidr": "10.20.0.81", "ipversion": 4}])
    rows(f"{fw}/ipset", [*paths[f"{fw}/ipset"], {"name": "suppliers", "comment": "Suppliers"}])
    rows(f"{fw}/ipset/suppliers", [{"cidr": "10.20.0.68"}, {"cidr": "10.20.5.0/24", "comment": "Second"}, {"cidr": "2001:db8::68", "nomatch": 1}, {"cidr": "dc/partners"}])
    rows(web1, [*paths[web1], rule("in", "ACCEPT", proto="tcp", dport="8443", source="+dc/suppliers")])
    return raw


def held(raw: dict) -> dict:
    """`shared` with faults of iptables, and a sound node2 on nftables."""
    paths, fw = shared(raw)["paths"], "/cluster/firewall"
    paths["/nodes/node2/firewall/options"] = {"nftables": 1, "digest": EMPTY}
    paths[f"{fw}/rules"] = [r for r in paths[f"{fw}/rules"] if "errors" not in r]
    paths[f"{fw}/ipset/management"] = [e for e in paths[f"{fw}/ipset/management"] if "errors" not in e]
    paths[f"{fw}/ipset"] = [{"name": "blacklist", "comment": "Dropped before every rule", "digest": paths[f"{fw}/ipset"][0]["digest"]}, *paths[f"{fw}/ipset"]]
    paths[f"{fw}/ipset/blacklist"] = [{"cidr": "192.0.2.0/24", "digest": EMPTY}]
    paths[f"{fw}/groups/webservers"][2].update(enable=1, dport="08080")
    paths["/nodes/node3/firewall/rules"][0]["dport"] = "80,443,8000,8001,8002,8003,8004,8005,8006,8007,8008,8009,8010,8011,8012,ssh"
    return raw


def lab_answers(name: str) -> dict:
    """The same for a lab by name, from the files in fixtures/acme-lab/."""
    def load(file: str):
        return json.loads((OUT / f"{file}.json").read_text())
    if name == "shared":
        return answers(shared(load("firewall")), load("cluster_resources"), blocked=None)
    if name == "held":
        return answers(held(load("firewall")), load("cluster_resources"), blocked=fwguard.unverified([("node2", fwstate.NFTABLES, None, False)]))
    return answers(load("firewall"), load("cluster_resources")) if name == "acme-lab" else answers(load("firewall-lab2"), LAB2, name="lab2")


if __name__ == "__main__":
    if sys.argv[1:] not in (["acme-lab"], ["lab2"], ["shared"], ["held"]):
        sys.exit("usage: firewall.py acme-lab|lab2|shared|held")
    print(json.dumps(lab_answers(sys.argv[1]), indent=1))
