# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: worlds for the tests of app/fweval.py: a small invented cluster, random ones, and both as the evaluator gets them. The form of a world is in
tests/fwevalmodel.py."""
import copy

from app import fwaround, fweval, fwguard, fwstate, fwuse
from tests import fwevalmodel as model

NODES = ["node1", "node2", "node3"]
CONSOLE, ADMINS = ["10.20.9.5"], ["10.20.9.0/28", "192.0.2.10"]


def versions(pve="6.0.9", nft="1.2.7"):
    return [{"Package": p, "CurrentState": "Installed", "OldVersion": v, "Version": v} for p, v in (("pve-firewall", pve), ("proxmox-firewall", nft)) if v]


def rule(kind, action, **kw):
    return {"type": kind, "action": action, "enable": 1, **{k.replace("_", "-"): v for k, v in kw.items()}}


def world(version=4, nft=(), **more):
    """acme-lab: three nodes, the firewall on, nothing else set. One corosync link on port 5405, in the nodes' own net."""
    at, net = ("10.20.0.{}", "10.20.0.0/24") if version == 4 else ("2001:db8:20::{}", "2001:db8:20::/64")
    addresses = {n: at.format(i) for i, n in enumerate(NODES, 1)}
    return {"options": {"enable": 1}, "rules": [], "groups": {}, "aliases": {}, "ipsets": {}, "guests": [], "vnets": {}, "links": [{"port": 5405, "addresses": addresses}],
            "nodes": {n: {"options": {"nftables": 1} if nft is True or n in (nft or ()) else {}, "rules": [], "addresses": [a], "local": net} for n, a in addresses.items()}, **more}


def marked(w):
    """The rows as Proxmox's API gives them, with what it finds wrong."""
    w = copy.deepcopy(w)
    lists = [(w["rules"], None), *((r, None) for r in w["groups"].values()), *((n["rules"], None) for n in w["nodes"].values()), *((v["rules"], None) for v in w["vnets"].values()),
             *((g["rules"], g) for g in w["guests"])]
    found = [(r, model.errors(w, r, g)) for rows, g in lists for r in rows]
    found += [(e, model.entry_errors(w, rows, e, g)) for sets, g in [(w["ipsets"], None), *((g["ipsets"], g) for g in w["guests"])] for rows in sets.values() for e in rows]
    for row, wrong in found:
        if wrong:
            row["errors"] = wrong
    return w


def state(w):
    def node(n):
        on = {"data": {"state": "running", "unit-state": "enabled"}}
        return {"node": n, "online": True, "options": {"data": w["nodes"][n]["options"]}, "rules": {"data": w["nodes"][n]["rules"]}, "pve_firewall": on, "proxmox_firewall": on}
    guests = [fwuse.Guest(g["vmid"], g["node"], f"guest{g['vmid']}", "lxc", g["rules"], [{"name": a, "cidr": c} for a, c in g["aliases"].items()], g["ipsets"], g["options"],
                          g.get("nics", [{"key": "net0", "bridge": "vmbr0", "firewall": True}])) for g in w["guests"]]
    return fwuse.State(None, w["rules"], {n: v["rules"] for n, v in w["nodes"].items()}, {v: x["rules"] for v, x in w["vnets"].items()}, w["groups"], w["ipsets"], guests,
                       {n: fwstate.node_facts(node(n), fwstate.Errors()) for n in w["nodes"]}, [], [{"name": a, "cidr": c} for a, c in w["aliases"].items()])


def places(w):
    """What the facts know of the nodes' networks. The storages and migrations go through app/fwaround.py as the rows of Proxmox that they are in the world."""
    return {n: fwaround.Place(nets, {i.ip for i in nets}, set()) for n in w["nodes"] for nets in [model.nets_of(w, n)]}


def around(w, console=CONSOLE, admins=ADMINS, **more):
    return fweval.Around(**{"addresses": {n: v["addresses"] for n, v in w["nodes"].items()}, "local_network": {n: [v["local"]] if v["local"] else [] for n, v in w["nodes"].items()},
                            "versions": {n: versions() for n in w["nodes"]}, "links": [fweval.Link(i, x["port"], x["addresses"]) for i, x in enumerate(w["links"])],
                            "console": tuple(map(fwguard.network, console)), "admins": tuple(map(fwguard.network, admins)), "overvisor": fwguard.OUTSIDE,
                            "vnets": {v: bool(x["options"].get("enable")) for v, x in w["vnets"].items()}, "sdn_sets": set(), "served": fwaround.served(w.get("storages", []), places(w)),
                            "migration": fwaround.migration(w.get("datacenter", {}), places(w), {n: v["addresses"] for n, v in w["nodes"].items()}), **more})


def judge(w, mark=True, before=None, **more):
    """{(node, check, link): the row}"""
    w = marked(w) if mark else w
    rows = fweval.evaluate(state(w), w["options"], around(w, **more), before and state(marked(before)))
    return {(r["node"], r["check"], r.get("link")): r for r in rows}


# ---- random worlds ----

ODD_PORTS = ["022", "026", "017506", "012435", "20:026", "08006", "22,09000", "9:010", "22:22,80", "22:22", "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,ssh"]  # Proxmox takes them all
GROUPS, SETS, ALIASES = ["web", "admin", "ops"], ["office", "management", "blacklist", "lab"], ["mgmt", "local_network", "site"]


def nets(version):
    if version == 4:
        return ["10.20.0.1", "10.20.0.2", "10.20.0.3", "10.20.0.0/24", "10.20.0.0/30", "10.20.0.0/16", "10.20.9.0/24", "10.20.9.0/28", "10.20.9.5", "10.20.9.8/29", "192.0.2.10", "192.0.2.0/24", "10.20.0.0/23"]
    return ["2001:db8:20::1", "2001:db8:20::2", "2001:db8:20::3", "2001:db8:20::/64", "2001:db8:20::/126", "2001:db8::/32", "2001:db8:9::/64", "2001:db8:9::5", "2001:db8:9::/124"]


def random_rule(rng, version, place, plain):
    """plain: nothing that proxmox-firewall would stumble over, so that a node on nftables gets an answer often enough."""
    if place != "group" and rng.random() < .25:
        return {**rule("group", rng.choice(GROUPS)), "enable": int(rng.random() < .85), **({"iface": rng.choice(["vmbr0", "vmbr1"])} if rng.random() < .15 else {})}
    r = {**rule(rng.choice(["in"] * 5 + ["out"] + (["forward"] if rng.random() < .3 else [])), rng.choice(["ACCEPT", "ACCEPT", "ACCEPT", "DROP", "REJECT"])), "enable": int(rng.random() < .9)}
    if r["type"] == "forward" and r["action"] == "REJECT":
        r["action"] = "DROP"
    what = rng.random()
    if what < .25:
        r["macro"] = rng.choice(["SSH", "SSH", "PMG", "PMG", "VNC", "HTTP", "Web", "Ping", "SMB", "GRE"])
    elif what < .8:
        r["proto"] = rng.choice(["tcp"] * 5 + ["udp"] * 4 + ["6", "17", "icmp" if version == 4 else "icmpv6", "gre", "sctp", "0"])
        if r["proto"] in model.WITH_PORTS and rng.random() < .8:
            r["dport"] = rng.choice(["22", "8006", "22,8006", "22:8006", "5405", "5405:5412", "5404:5406", "80,443", "ssh", "1:65535", "8000:8010,22", *([] if plain else ["99999", rng.choice(ODD_PORTS)])])
        if r["proto"] in model.WITH_PORTS and rng.random() < .1:
            r["sport"] = rng.choice(["1024:65535", "53", "5405:5412", "0:65535"])
    for k, p in (("source", .55), ("dest", .2)):
        if rng.random() < p:
            r[k] = side(rng, version if rng.random() < .97 or plain else 10 - version, plain)
    if place != "group" and rng.random() < .1 and r["type"] != "forward":
        r["iface"] = rng.choice(["vmbr0", "vmbr1"])
    return r


def side(rng, version, plain):
    x = rng.random()
    if x < .3:
        return rng.choice(["+", "+dc/"]) + rng.choice(SETS)
    if x < .5:
        return rng.choice(["", "dc/"]) + rng.choice(ALIASES)
    if x < .53 and not plain:
        return rng.choice(["+guest/office", "+Office", "guest/mgmt", "+nothing", "nothing"])
    some = nets(version)
    if x < .6:
        return ("10.20.9.1-10.20.9.9" if version == 4 else "2001:db8:9::1-2001:db8:9::f")
    if x < .7:
        return ",".join(some[i] for i in ((0, 1), (0, 6), (6, 0))[rng.randrange(3)])
    return rng.choice(some)


def random_storages(rng, version, w):
    """What the nodes may serve to each other, or somebody else serves to them."""
    at = [str(i.ip) for n in NODES for i in model.nets_of(w, n)] + ["10.20.0.38" if version == 4 else "2001:db8:20::38"]
    out = []
    for i in range(rng.choice([1, 1, 2, 3])):
        kind, host = rng.choice(["nfs", "nfs", "nfs", "cifs", "iscsi", "zfs", "pbs", "rbd", "cephfs", "dir", "drbd"]), rng.choice([*at, *at, *at, "nas.acme.example"])
        ported = lambda port: f"[{host}]:{port}" if ":" in host else f"{host}:{port}"  # noqa: B023, E731
        s = {"storage": f"store{i}", "type": kind, **({"nodes": ",".join(rng.sample(NODES, rng.choice([1, 2])))} if rng.random() < .3 else {}), **({"disable": 1} if rng.random() < .1 else {})}
        if kind in ("nfs", "cifs", "pbs", "drbd"):
            s["server"] = host
        if kind == "nfs" and rng.random() < .8:
            s["options"] = rng.choice(["vers=4.2", "vers=4", "soft,vers=4.1", "vers=4.2,port=2050", "vers=3", "nfsvers=4.2"])
        if kind == "cifs" and rng.random() < .2:
            s["options"] = "port=1445"
        if kind == "pbs" and rng.random() < .3:
            s["port"] = 8017
        if kind in ("iscsi", "zfs"):
            s["portal"] = host if rng.random() < .5 else ported(rng.choice([3260, 3261]))
        if kind in ("rbd", "cephfs") and rng.random() < .7:
            s["monhost"] = " ".join(rng.sample(at[:-1], 2)) if rng.random() < .5 else at[-1]
        out.append(s)
        if kind == "iscsi" and rng.random() < .5:
            out.append({"storage": f"vg{i}", "type": "lvm", "base": f"store{i}:0.0.1.scsi-1", "shared": 1})
    return out


def serving(rng, w, version):
    """The same cluster with storages, migrations and sometimes a second network, and rules that somebody would write for them. It has a random stream of its own, so the
    clusters of a seed are those from before."""
    if rng.random() < .5:
        for i, n in enumerate(NODES, 1):
            a = w["nodes"][n]
            a["nets"] = [f"{a['addresses'][0]}/{24 if version == 4 else 64}", f"10.20.7.{i}/24" if version == 4 else f"2001:db8:7::{i}/64"]
    w["storages"] = random_storages(rng, version, w) if rng.random() < .8 else []
    net = {"network": rng.choice(["10.20.7.0/24", "10.20.0.0/24"] if version == 4 else ["2001:db8:7::/64", "2001:db8:20::/64"])} if "nets" in w["nodes"]["node1"] and rng.random() < .5 else {}
    w["datacenter"] = {k: {"type": rng.choice(["secure", "insecure"]), **net} for k, p in (("migration", .6), ("replication", .2)) if rng.random() < p}
    office = [rng.choice(["10.20.0.0/24", "10.20.0.0/16", "10.20.7.0/24"] if version == 4 else ["2001:db8:20::/64", "2001:db8::/32", "2001:db8:7::/64"])]
    for _ in range(rng.choice([0, 1, 1, 2, 3])):
        ports = rng.choice(["2049", "2049", "2049:2050", "111,2049", "445", "3260:3261", "22,3260", "8007", "3300,6789,6800:7300", "6800:7000", "7001:7300", "60000:60050", "60000:60020", None])
        r = rule("in", rng.choice(["ACCEPT"] * 6 + ["DROP"]), **({"proto": "tcp", "dport": ports} if ports else {}), **({"source": office[0]} if rng.random() < .8 else {}))
        w["rules"].insert(0 if rng.random() < .8 else len(w["rules"]), r)
    return w


def random_world(rng):
    version, plain = rng.choice([4, 4, 6]), rng.random() < .6
    w = world(version, nft=[n for n in NODES if rng.random() < .4])
    some = nets(version)
    w["options"] |= {k: rng.choice(["ACCEPT", "DROP", "REJECT"]) for k, p in (("policy_in", .4), ("policy_out", .1)) if rng.random() < p}
    have = [a for a in ALIASES if plain or rng.random() < .7]
    w["aliases"] = {a: rng.choice(some if plain or rng.random() < .9 else ["0.0.0.0/0", *nets(10 - version)]) for a in have if a != "local_network" or rng.random() < .4}
    if plain and "local_network" not in w["aliases"]:
        w["aliases"]["local_network"] = some[3]
    for s in SETS:
        if plain or rng.random() < .8:
            if s == "blacklist" and rng.random() < .5 and not plain:
                continue
            texts = [rng.choice([*some, *some, *w["aliases"], *(f"dc/{a}" for a in w["aliases"])]) for _ in range(rng.choice([0, 1, 1, 2, 3, 5]) if s != "blacklist" else rng.choice([0, 0, 1]))]
            texts = list(dict.fromkeys(texts)) if plain else texts
            w["ipsets"][s] = [{"cidr": t, **({"nomatch": 1} if rng.random() < .25 else {})} for t in texts]
            if not plain and rng.random() < .1:
                w["ipsets"][s].append({"cidr": rng.choice(["999.1.1.1", "nothing", "0.0.0.0/0"])})
    w["groups"] = {g: [random_rule(rng, version, "group", plain) for _ in range(rng.randint(0, 3))] for g in GROUPS if plain or rng.random() < .8}
    w["rules"] = [random_rule(rng, version, "cluster", plain) for _ in range(rng.randint(0, 6))]
    for n in w["nodes"].values():
        n["rules"] = [random_rule(rng, version, "node", plain) for _ in range(rng.choice([0, 0, 1, 2]))]
        if rng.random() < .1:
            n["options"][rng.choice(["enable", "ndp"])] = 0
    if rng.random() < .4:
        w["links"].append({"port": rng.choice([5406, 5406, 5413]), "addresses": {n: (f"10.20.7.{i}" if version == 4 else f"2001:db8:7::{i}") for i, n in enumerate(NODES, 1)}})
    if rng.random() < .1:
        w["guests"].append({"vmid": 101, "node": rng.choice(NODES), "options": {"enable": 1}, "aliases": {}, "ipsets": {}, "rules": [rule("group", rng.choice([*GROUPS, "gone"]))]})
    if rng.random() < .05:
        w["vnets"]["lab1"] = {"options": {"enable": rng.randint(0, 1)}, "rules": []}
    console, admins = (CONSOLE, ADMINS) if version == 4 else (["2001:db8:9::5"], ["2001:db8:9::/125"])
    return w, {"console": console, "admins": admins}
