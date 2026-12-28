#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""fwgolden.py: compares app/fweval.py with Proxmox's own answers, on a throwaway test cluster of three nodes.

    N='--node a=192.0.2.11/24,198.51.100.11 --node b=…/24,… --node c=…/24,…'      name=address/prefix[,address on corosync's next link…]
    scripts/fwgolden.py generate --seed 1 --count 200 $N --out ~/fwgolden      random configurations, the questions, and run.sh for the nodes
    (on each node, one after the other)  bash run.sh --this-cluster-is-throwaway       writes answers-<node>.tsv and loads-<node>.tsv
    scripts/fwgolden.py compare ~/fwgolden ~/fwgolden/{answers,loads}-*.tsv    every disagreement; exit 1 when "pass" was wrong or an answer is missing
    scripts/fwgolden.py fixture ~/fwgolden ~/fwgolden/{answers,loads}-*.tsv --out api/tests/fw04_golden.json     the same with the invented addresses of acme-lab

`fixture` leaves out the questions that `simulate` cannot answer, because it cannot read Proxmox's own rule for ports 135 to 445, and says how many. Any other missing answer is
an error.

Two things are asked. answers: does this connection get through (`pve-firewall simulate`)? loads: do iptables and ipset take what Proxmox makes of the files
(`pve-firewall compile`, then `ipset restore`, `iptables-restore --test` and `ip6tables-restore --test` in a network namespace of their own, so that the node keeps its rules)?
`simulate` compares ports as numbers and loads nothing, so it knows nothing of a port like 08080. The configurations below odd/ have one such value each, and there only
the second question is asked. Each line of an answer names the version of pve-firewall that gave it.

The nodes' real addresses are given on the command line and are only in --out, which may not be inside this repository. For the fixture everything is made again
from the seed, with acme-lab's addresses; nothing is replaced in a text.

All other addresses are from the ranges for documentation. What `simulate` cannot do is not asked: IPv6, nftables, what a node sends, lists of ports or
addresses, ranges of addresses, source ports, `nomatch` and `log`. tests/test_fw04_eval_model.py covers these against the slow model only."""
from __future__ import annotations

import argparse
import collections
import ipaddress
import json
import random
import re
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "api"))
from app import fweval, fwstate, fwuse  # noqa: E402

MARK = "# fwgolden: a random configuration for a test"  # the first line of every firewall file it writes

ANSWERS = ("ACCEPT", "DROP", "REJECT")
# pve-firewall's own rule against Windows' ports, which its simulator cannot read. A packet that comes as far as that rule has no answer
UNREADABLE = re.compile(r"ERROR unable to parse rule: --match multiport --dports 135,(139,)?445 -j PVEFW-\w+ at \S+/FirewallSimulator\.pm line \d+\.")
SETS, GROUPS, ALIASES = ("office", "management", "blacklist", "lab"), ("web", "admin", "ops"), ("site", "mgmt", "local_network")
OUTSIDE = ("192.0.2.10", "192.0.2.20", "198.51.100.5", "203.0.113.7")
NETS = ("192.0.2.0/24", "192.0.2.0/28", "192.0.2.16/28", "198.51.100.0/24", "198.51.100.0/29", "203.0.113.0/24", "192.0.0.0/16")
MACROS = ("SSH", "PMG", "VNC", "HTTP", "Web", "Ping", "DNS", "SMTP", "NTP")
PORTS = ("22", "8006", "22:8006", "5405", "5404:5412", "8000:8010", "443", "ssh", "1:65535")
FIFTEEN = ",".join(map(str, range(1, 16)))
# Proxmox takes every one of these; iptables refuses some
ODD_PORTS = ("022", "026", "017506", "012435", "08080", "08006", "443,09000", "9:010", "010:020", "22:22", "22:22,80", f"{FIFTEEN},ssh", f"{FIFTEEN}", "1:2,3:4,5:6,7:8,9:10,11:12,13:14,ssh,http", "00")
ASKED = (("tcp", 8006), ("tcp", 22), ("udp", 5405), ("tcp", 3128), ("tcp", 5950), ("tcp", 60010), ("tcp", 443), ("udp", 5404), ("udp", 5406), ("udp", 8006))


@dataclass
class Host:
    name: str
    address: str
    net: str
    links: list[str]


ACME = [Host(f"node{i}", f"10.20.0.{i}", "10.20.0.0/24", [f"10.20.0.{i}", f"10.20.7.{i}"]) for i in (1, 2, 3)]


def host(text: str) -> Host:
    try:
        name, rest = text.split("=", 1)
        first, *links = rest.split(",")
        at = ipaddress.IPv4Interface(first)
        links = [str(ipaddress.IPv4Address(x)) for x in links]
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"{text}: write name=address/prefix[,address…], IPv4 ({e})") from e
    if "/" not in first or not name.replace("-", "").isalnum() or name.startswith("-"):
        raise argparse.ArgumentTypeError(f"{text}: a node's name and an address with its prefix are needed")
    return Host(name, str(at.ip), str(at.network), [str(at.ip), *links])


def check_hosts(hosts: list[Host]) -> str | None:
    """Why the real addresses would not behave as acme-lab's do."""
    if len(hosts) != 3 or len({h.name for h in hosts}) != 3:
        return "exactly three nodes with different names are needed"
    if len({h.net for h in hosts}) != 1 or len({len(h.links) for h in hosts}) != 1:
        return "the three nodes must be in one subnet and have the same number of corosync links"
    own = ipaddress.ip_network(hosts[0].net)
    known = [ipaddress.ip_network(n) for n in NETS]
    second = [ipaddress.ip_address(a) for h in hosts for a in h.links[1:]]
    if any(own.overlaps(n) for n in known) or any(a in n for a in second for n in [own, *known]):
        return f"the nodes' addresses must not overlap with {', '.join(NETS)}, and a second link needs a subnet of its own"
    if len({a for h in hosts for a in h.links}) != sum(len(h.links) for h in hosts):
        return "an address is given twice"
    return None


# ---- one configuration ----

def rule(rng: random.Random, hosts: list[Host], level: str) -> dict:
    if level != "group" and rng.random() < .25:
        return {"type": "group", "action": rng.choice(GROUPS), "enable": int(rng.random() < .9), **({"iface": "vmbr0"} if rng.random() < .1 else {})}
    out = {"type": rng.choice(("in",) * 7 + ("out",)), "action": rng.choice(("ACCEPT",) * 3 + ("DROP", "REJECT")), "enable": int(rng.random() < .9)}
    kind = rng.random()
    if kind < .3:
        out["macro"] = rng.choice(MACROS)
    elif kind < .85:
        out["proto"] = rng.choice(("tcp",) * 4 + ("udp",) * 3 + ("icmp",))
        if out["proto"] != "icmp" and rng.random() < .8:
            out["dport"] = rng.choice(PORTS)
    for key, often in (("source", .6), ("dest", .2)):
        if rng.random() < often:
            out[key] = rng.choice((lambda: "+" + rng.choice(("", "dc/")) + rng.choice(SETS), lambda: rng.choice(("", "dc/")) + rng.choice(ALIASES), lambda: address(rng, hosts)))()
    if level != "group" and rng.random() < .08:
        out["iface"] = rng.choice(("vmbr0", "vmbr9"))
    return out


def address(rng: random.Random, hosts: list[Host]) -> str:
    pick = rng.randrange(10)
    # one draw for each, so that every address book gets the same configuration
    return rng.choice(OUTSIDE) if pick < 3 else rng.choice(NETS) if pick < 6 else hosts[rng.randrange(3)].address if pick < 8 else hosts[0].net


def case(rng: random.Random, hosts: list[Host]) -> dict:
    """Every name that a rule uses exists: what is faulty is left to the other tests."""
    options = {"enable": 1, **{k: rng.choice(("ACCEPT", "DROP", "REJECT")) for k, p in (("policy_in", .3), ("policy_out", .1)) if rng.random() < p}}
    aliases = {a: address(rng, hosts) for a in ALIASES[:2]} | {"local_network": hosts[0].net if rng.random() < .8 else rng.choice(NETS)}
    sets = {}
    for name in SETS:
        size = rng.choice((0, 0, 0, 1)) if name == "blacklist" else rng.choice((0, 1, 2, 3))
        sets[name] = [{"cidr": c} for c in dict.fromkeys(rng.choice(ALIASES[:2]) if rng.random() < .2 else address(rng, hosts) for _ in range(size))]
    return {"options": options, "aliases": aliases, "ipsets": sets, "groups": {g: [rule(rng, hosts, "group") for _ in range(rng.randint(0, 3))] for g in GROUPS},
            "rules": [rule(rng, hosts, "cluster") for _ in range(rng.randint(0, 5))],
            "nodes": {h.name: {"options": {}, "rules": [rule(rng, hosts, "node") for _ in range(rng.choice((0, 0, 1, 2)))]} for h in hosts}}


def odd(rng: random.Random, hosts: list[Host]) -> dict:
    """A configuration as `case` makes them, with one value that Proxmox takes and iptables or ipset may not."""
    config = case(rng, hosts)
    if rng.random() < .1:
        config["aliases"]["local_network"] = "0.0.0.0/0"
        return config
    bad = {"type": rng.choice(("in", "in", "out")), "action": rng.choice(("ACCEPT", "DROP")), "enable": int(rng.random() < .85), "proto": rng.choice(("tcp", "tcp", "udp")), "dport": rng.choice(ODD_PORTS)}
    place = rng.choice(("cluster", "node", "group"))
    rows = config["rules"] if place == "cluster" else config["nodes"][hosts[rng.randrange(3)].name]["rules"] if place == "node" else config["groups"][rng.choice(GROUPS)]
    rows.insert(rng.randint(0, len(rows)), bad)
    return config


def questions(rng: random.Random, hosts: list[Host], h: Host, count: int) -> list[tuple[str, str, str, int]]:
    """(source, destination, protocol, port): what a node needs first, then others."""
    others = [o for o in hosts if o is not h]
    out = [(rng.choice(OUTSIDE), h.address, "tcp", 8006), (rng.choice(OUTSIDE), h.address, "tcp", 22)]
    out += [(o.address, h.address, "tcp", p) for o in others[:1] for p in (8006, 22)]
    out += [(o.links[i], h.links[i], "udp", 5405 + i) for o in others[1:] for i in range(len(h.links))]
    while len(out) < count:
        proto, port = rng.choice(ASKED)
        out.append((rng.choice((*OUTSIDE, others[0].address, others[1].address)), h.address, proto, port))
    return list(dict.fromkeys(out))


def asker(config: dict, hosts: list[Host]) -> dict[str, fweval.Node]:
    """The evaluator for each node, with a cluster on pve-firewall as this release was checked with."""
    running = {"data": {"state": "running", "unit-state": "enabled"}}
    facts = {h.name: fwstate.node_facts({"node": h.name, "online": True, "options": {"data": config["nodes"][h.name]["options"]}, "rules": {"data": config["nodes"][h.name]["rules"]},
                                         "pve_firewall": running, "proxmox_firewall": running}, fwstate.Errors()) for h in hosts}
    state = fwuse.State(None, config["rules"], {n: v["rules"] for n, v in config["nodes"].items()}, {}, config["groups"], config["ipsets"], [], facts, [],
                        [{"name": a, "cidr": c} for a, c in config["aliases"].items()])
    links = [fweval.Link(i, 5405 + i, {h.name: h.links[i] for h in hosts}) for i in range(len(hosts[0].links))]
    checked = [{"Package": p, "CurrentState": "Installed", "OldVersion": v, "Version": v} for p, v in (("pve-firewall", "6.0.9"), ("proxmox-firewall", "1.2.7"))]
    around = fweval.Around(addresses={h.name: [h.address] for h in hosts}, local_network={h.name: [h.net] for h in hosts}, versions={h.name: checked for h in hosts}, links=links, vnets={}, sdn_sets=set())
    values = fwstate.options(config["options"], fwstate.CLUSTER_OPTIONS)["values"]
    return {h.name: fweval.Node(h.name, state, values, around, None) for h in hosts}


def expected(node: fweval.Node, question: tuple[str, str, str, int]) -> dict:
    source, dest, proto, port = question
    one, to = ([(int(ipaddress.ip_address(a)),) * 2] for a in (source, dest))
    return node.whole() or node.ask("in", fweval.Asked(4, one, to, proto, port))


def cases(seed: int, count: int, asked: int, hosts: list[Host]) -> list[dict]:
    """[{config, questions: [{node, ask, verdict, detail}]}]; the same for every address book, but for the addresses."""
    out = []
    for i in range(count):
        rng = random.Random(f"fwgolden {seed} {i}")
        config = case(rng, hosts)
        nodes, rows = asker(config, hosts), []
        for h in hosts:
            for q in questions(rng, hosts, h, asked):
                got = expected(nodes[h.name], q)
                rows.append({"node": h.name, "ask": q, "verdict": got["verdict"], "detail": got["detail"]})
        out.append({"config": config, "questions": rows})
    return out


def loads(seed: int, count: int, odds: int, hosts: list[Host]) -> list[dict]:
    """[{dir, config, node, verdict, detail}]: does the node load it? `pass`: yes. For the configurations of `cases`, and then for the odd ones."""
    made = [(f"cases/{i:04}", case(random.Random(f"fwgolden {seed} {i}"), hosts)) for i in range(count)]
    made += [(f"odd/{i:04}", odd(random.Random(f"fwgolden odd {seed} {i}"), hosts)) for i in range(odds)]
    out = []
    for at, config in made:
        for name, node in asker(config, hosts).items():
            why = node.fault()
            out.append({"dir": at, "config": config, "node": name, "verdict": "unknown" if why else "pass", "detail": why or ""})
    return out


# ---- as Proxmox's files ----

def line(r: dict) -> str:
    what = f"GROUP {r['action']}" if r["type"] == "group" else f"{r['type'].upper()} " + (f"{r['macro']}({r['action']})" if r.get("macro") else r["action"])
    return ("" if r["enable"] else "|") + what + "".join(f" {flag} {r[k]}" for k, flag in (("iface", "-i"), ("source", "-source"), ("dest", "-dest"), ("proto", "-p"), ("dport", "-dport")) if r.get(k))


def cluster_fw(c: dict) -> str:
    out = [MARK, "[OPTIONS]", *(f"{k}: {v}" for k, v in c["options"].items()), "", "[ALIASES]", *(f"{a} {n}" for a, n in c["aliases"].items())]
    for name, rows in c["ipsets"].items():
        out += ["", f"[IPSET {name}]", *(e["cidr"] for e in rows)]
    out += ["", "[RULES]", *map(line, c["rules"])]
    for name, rows in c["groups"].items():
        out += ["", f"[group {name}]", *map(line, rows)]
    return "\n".join(out) + "\n"


def host_fw(n: dict) -> str:
    return "\n".join([MARK, "[OPTIONS]", *(f"{k}: {v}" for k, v in n["options"].items()), "", "[RULES]", *map(line, n["rules"])]) + "\n"


RUN = r"""#!/bin/bash
# Written by scripts/fwgolden.py. For a THROWAWAY cluster only: it replaces the cluster's and this node's firewall files, asks, and puts them back.
# The firewall is stopped on all three nodes first (by you), so no configuration of this run is ever loaded. Run it on one node at a time. While it runs, both services are
# masked on this node, so that neither a reboot nor an update of the package starts them. If the run is killed hard, they stay masked and the next run refuses to start.
set -u -o pipefail
NODES=(@NODES@)
JOBS=${JOBS:-4}
here=$(cd "$(dirname "$0")" && pwd)
me=$(hostname -s)
cluster=/etc/pve/firewall/cluster.fw
own=/etc/pve/local/host.fw
fail() { echo "run.sh: $*" >&2; exit 1; }

[ "${1:-}" = --this-cluster-is-throwaway ] || fail "say --this-cluster-is-throwaway if it is one"
[[ " ${NODES[*]} " == *" $me "* ]] || fail "$me is not one of ${NODES[*]}"
[ "$(ls /etc/pve/nodes | wc -l)" = ${#NODES[@]} ] || fail "this cluster has other nodes than ${NODES[*]}"
for n in "${NODES[@]}"; do
  for s in pve-firewall proxmox-firewall; do
    state=$(pvesh get "/nodes/$n/services/$s/state" --output-format json) || fail "$n: the state of $s could not be read"
    [[ "$state" == *'"state":"dead"'* || "$state" == *'"state":"stopped"'* ]] || fail "$n: stop $s first: systemctl stop pve-firewall proxmox-firewall"
  done
done
for f in "$cluster" "$own" /etc/pve/nodes/*/host.fw; do
  if [ -e "$f" ] && grep -q '^# fwgolden' "$f"; then
    fail "$f holds a random configuration of a run that did not end. Put the real one back: it is in /root/fwgolden-before.* on the node of that run. Then, on that node: systemctl unmask pve-firewall proxmox-firewall"
  fi
done
version=$(dpkg-query -W -f '${Version}' pve-firewall 2>/dev/null) && [[ "$version" =~ ^[0-9][0-9A-Za-z.+~:-]*$ ]] || fail "the version of pve-firewall could not be read"
export version
keep=$(mktemp -d /root/fwgolden-before.XXXXXX) || fail "no place for the files as they were"
for f in "$cluster" "$own"; do
  if [ -e "$f" ]; then cp "$f" "$keep/$(basename "$f")" || fail "$f could not be kept"; fi
done
back() {
  for f in "$cluster" "$own"; do
    if [ -e "$keep/$(basename "$f")" ]; then cat "$keep/$(basename "$f")" > "$f"; else rm -f "$f"; fi || { echo "run.sh: PUT BACK BY HAND: $f from $keep, and then: systemctl unmask ${masked[*]}" >&2; masked=(); }
  done
  for s in "${masked[@]}"; do systemctl unmask "$s" > /dev/null 2>&1 || echo "run.sh: UNMASK BY HAND: systemctl unmask $s" >&2; done
  echo "The files are as they were (a copy is in $keep). Start the firewall again on every node when all three are done."
}
masked=()
trap back EXIT
trap 'exit 1' INT TERM
for s in pve-firewall proxmox-firewall; do
  [ "$(systemctl is-enabled "$s" 2>/dev/null)" = masked ] && continue  # it was before, and stays so
  systemctl mask "$s" > /dev/null 2>&1 || fail "$s could not be masked on $me"
  masked+=("$s")
done
for n in "${NODES[@]}"; do
  [ "$n" = "$me" ] || [[ "$(pvesh get "/nodes/$n/services/pve-firewall/state" --output-format json)" == *'"unit-state":"masked"'* ]] ||
    echo "run.sh: pve-firewall is not masked on $n. If $n starts it before this run ends, it loads a random configuration." >&2
done
mkdir -p /etc/pve/firewall

ask() {  # number, source, destination, protocol, port
  local said
  said=$(pve-firewall simulate --from outside --to host --source "$2" --dest "$3" --protocol "$4" --dport "$5" 2>&1)
  if [[ "$said" =~ ACTION:\ ([A-Z]+) ]]; then printf '%s\t%s\t%s\n' "$1" "${BASH_REMATCH[1]}" "$version"; else printf '%s\tERROR %s\t%s\n' "$1" "$(tr '\n\t' '  ' <<< "$said" | cut -c1-200)" "$version"; fi
}
export -f ask

loads() {  # LOADS, REFUSED and why, or ERROR and why: do ipset and iptables take what Proxmox makes of the files as they are now?
  local at said
  at=$(mktemp -d "$keep/load.XXXXXX") || { echo "ERROR no place"; return; }
  pve-firewall compile > "$at/all" 2> "$at/warnings" || { echo "ERROR pve-firewall compile: $(tail -n 1 "$at/warnings")"; return; }
  touch "$at"/{ipset,v4,v6}.{chains,rules}
  awk -v at="$at" '
    /^ipset cmdlist:$/ { part = "ipset"; next }
    /^iptables cmdlist:$/ { part = "v4"; next }
    /^ip6tables cmdlist:$/ { part = "v6"; next }
    /cmdlist:$/ { part = ""; next }
    part == "" { next }
    /^(create|update|exists) [^ ]+ \(/ { print ":" $2 " - [0:0]" > (at "/" part ".chains"); next }
    /^\t/ { sub(/^\t/, ""); print > (at "/" part ".rules") }' "$at/all"
  grep -q '^:PVEFW-INPUT ' "$at/v4.chains" && grep -q '^:PVEFW-INPUT ' "$at/v6.chains" && [ -s "$at/ipset.rules" ] || { echo "ERROR pve-firewall compile gave no rules"; return; }
  for v in v4 v6; do { echo '*filter'; cat "$at/$v.chains" "$at/$v.rules"; echo COMMIT; } > "$at/$v"; done
  if said=$(unshare -n bash -c 'ipset restore < "$1/ipset.rules" && iptables-restore --test < "$1/v4" && ip6tables-restore --test < "$1/v6"' _ "$at" 2>&1); then echo LOADS
  elif [[ "$said" == *unshare:* || -z "$said" ]]; then echo "ERROR no network namespace: $said"
  else echo "REFUSED $said"; fi
  rm -rf "$at"
}

out="$here/answers-$me.tsv"
loaded="$here/loads-$me.tsv"
: > "$out" && : > "$loaded" || fail "$out or $loaded cannot be written"
for dir in "$here"/cases/*/ "$here"/odd/*/; do
  [ -s "$dir/$me.fw" ] || continue
  cat "$dir/cluster.fw" > "$cluster" && cat "$dir/$me.fw" > "$own" || fail "the files of $dir could not be written"
  [ ! -s "$dir/$me.tsv" ] || xargs -P "$JOBS" -L 1 bash -c 'ask "$@"' _ < "$dir/$me.tsv" >> "$out"
  printf '%s\t%s\t%s\n' "$(basename "$(dirname "$dir")")/$(basename "$dir") $me" "$(loads | tr '\n\t' '  ' | cut -c1-200)" "$version" >> "$loaded"
done
echo "$(wc -l < "$out") answers in $out, $(grep -c ERROR "$out") of them errors"
echo "$(wc -l < "$loaded") configurations in $loaded, $(grep -c REFUSED "$loaded") refused, $(grep -c ERROR "$loaded") errors"
"""


# ---- the three modes ----

def generate(a: argparse.Namespace) -> int:
    wrong = check_hosts(a.node)
    out = Path(a.out).expanduser().resolve()
    if out == ROOT or ROOT in out.parents:
        wrong = "--out is inside this repository, and real addresses must never be there"
    elif out.exists() and any(out.iterdir()):
        wrong = f"{out} is not empty"
    if wrong:
        print(f"fwgolden: {wrong}", file=sys.stderr)
        return 2
    made, number, rows = cases(a.seed, a.count, a.questions, a.node), 0, []
    for i, c in enumerate(made):
        at = out / "cases" / f"{i:04}"
        at.mkdir(parents=True)
        (at / "cluster.fw").write_text(cluster_fw(c["config"]), encoding="utf-8")
        for name, n in c["config"]["nodes"].items():
            (at / f"{name}.fw").write_text(host_fw(n), encoding="utf-8")
        asks: dict[str, list[str]] = {}
        for q in c["questions"]:
            asks.setdefault(q["node"], []).append(" ".join(map(str, (number, *q["ask"]))))
            rows.append({"case": i, **q})
            number += 1
        for name, lines in asks.items():
            (at / f"{name}.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    odds = a.count // 4 if a.odd is None else a.odd
    load = loads(a.seed, a.count, odds, a.node)
    for r in load:
        if r["dir"].startswith("odd/"):
            at = out / r["dir"]
            at.mkdir(parents=True, exist_ok=True)
            (at / "cluster.fw").write_text(cluster_fw(r["config"]), encoding="utf-8")
            (at / f"{r['node']}.fw").write_text(host_fw(r["config"]["nodes"][r["node"]]), encoding="utf-8")
    (out / "run.json").write_text(json.dumps({"seed": a.seed, "count": a.count, "questions": a.questions, "odd": odds, "links": len(a.node[0].links), "asked": rows,
                                               "loads": [{k: r[k] for k in ("dir", "node", "verdict", "detail")} for r in load]}), encoding="utf-8")
    (out / "run.sh").write_text(RUN.replace("@NODES@", " ".join(shlex.quote(h.name) for h in a.node)), encoding="utf-8")
    print(f"{a.count} configurations and {number} questions in {out}. Expected: {said(collections.Counter(r['verdict'] for r in rows))}")
    print(f"Which of them the nodes load, and {odds} more with an odd value. Expected to be refused: {sum(r['verdict'] != 'pass' for r in load)} of {len(load)}")
    return 0


def said(count: collections.Counter) -> str:
    return ", ".join(f"{n} {k}" for k, n in sorted(count.items())) or "nothing"


def read_run(where: str) -> dict:
    return json.loads((Path(where).expanduser() / "run.json").read_text(encoding="utf-8"))


def read_answers(paths: list[str]) -> tuple[dict[int, str], dict[str, str], set[str]]:
    """(question → ACCEPT…, "directory node" → LOADS…, the versions of pve-firewall that answered; "" for a line without one)"""
    asked: dict[int, str] = {}
    loaded: dict[str, str] = {}
    versions = set()
    for p in paths:
        for text in Path(p).expanduser().read_text(encoding="utf-8").splitlines():
            key, *rest = text.split("\t")
            answer, version = (*rest, "", "")[:2]
            of: dict = asked if key.isdigit() else loaded
            if key.isdigit() or key.startswith(("cases/", "odd/")):
                at = int(key) if key.isdigit() else key
                of[at] = answer.strip() if at not in of else "ERROR answered twice"
                versions.add(version.strip())
    return asked, loaded, versions


def one_version(versions: set[str]) -> str | None:
    """Why the answers are not those of one known version."""
    if not versions or "" in versions:
        return "an answer does not say which version of pve-firewall gave it"
    return f"the nodes answered with different versions of pve-firewall: {', '.join(sorted(versions))}" if len(versions) > 1 else None


def judge(rows: list[dict], answers: dict[int, str]) -> dict[str, list[tuple[int, dict, str]]]:
    """fault: "pass" where Proxmox drops. stricter: not "pass" where Proxmox accepts. unknown: nothing was said, and Proxmox drops. none: no answer, or an error."""
    out: dict[str, list] = {"fault": [], "stricter": [], "unknown": [], "none": [], "agree": []}
    for i, r in enumerate(rows):
        answer = answers.get(i, "no answer")
        through = answer == "ACCEPT"
        kind = "none" if answer not in ANSWERS else "agree" if (r["verdict"] == "pass") == through else "fault" if r["verdict"] == "pass" else "stricter"
        out["unknown" if kind == "agree" and r["verdict"] == "unknown" else kind].append((i, r, answer))
    return out


def judge_loads(rows: list[dict], answers: dict[str, str]) -> dict[str, list[tuple[int, dict, str]]]:
    """The same for whether a node loads a configuration. fault: iptables or ipset refuses one that the evaluator takes for loaded."""
    out: dict[str, list] = {"fault": [], "stricter": [], "none": [], "agree": []}
    for i, r in enumerate(rows):
        answer = answers.get(f"{r['dir']} {r['node']}", "no answer")
        word = answer.partition(" ")[0]
        kind = "none" if word not in ("LOADS", "REFUSED") else "agree" if (r["verdict"] == "pass") == (word == "LOADS") else "fault" if r["verdict"] == "pass" else "stricter"
        out[kind].append((i, r, answer))
    return out


def compare(a: argparse.Namespace) -> int:
    run, (asked, loaded, versions) = read_run(a.run), read_answers(a.answers)
    got, load, wrong = judge(run["asked"], asked), judge_loads(run["loads"], loaded), one_version(versions)
    for kind, title in (("fault", "FAULT: expected to load, and the node refuses it"), ("none", "NO ANSWER whether it loads"), ("stricter", "stricter than Proxmox: it loads")):
        for _, r, answer in load[kind]:
            print(f"{title}: {r['dir']}, {r['node']}: {answer}. {r['detail']}")
    for kind, title in (("fault", 'FAULT: "pass", and Proxmox does not let it through'), ("none", "NO ANSWER"), ("stricter", "stricter than Proxmox")):
        for i, r, answer in got[kind]:
            source, dest, proto, port = r["ask"]
            print(f"{title}: question {i}, configuration {r['case']:04}, {r['node']}: {proto} {port} from {source} to {dest}: expected {r['verdict']}, Proxmox {answer}. {r['detail']}")
    print(f"Answered by pve-firewall {', '.join(sorted(versions))}." if not wrong else f"NOT USABLE: {wrong}")
    print(f"Loaded or refused: {said(collections.Counter({k: len(v) for k, v in load.items()}))}")
    print(f"Connections: {said(collections.Counter({k: len(v) for k, v in got.items()}))}")
    return 1 if wrong or any(x["fault"] or x["none"] or not x["agree"] for x in (got, load)) else 0


def fixture(a: argparse.Namespace) -> int:
    run, (answers, loaded, versions) = read_run(a.run), read_answers(a.answers)
    wrong = one_version(versions)
    if wrong:
        print(f"fwgolden: {wrong}", file=sys.stderr)
        return 2
    book = [Host(h.name, h.address, h.net, h.links[:run["links"]]) for h in ACME]
    if run["links"] > len(ACME[0].links):
        print("fwgolden: acme-lab has two corosync links only", file=sys.stderr)
        return 2
    made, number, left, out = cases(run["seed"], run["count"], run["questions"], book), 0, 0, []
    names = list(dict.fromkeys(r["node"] for r in run["asked"]))
    for c in made:
        rows = []
        for q in c["questions"]:
            real = run["asked"][number] if number < len(run["asked"]) else {}
            if (real.get("verdict"), names.index(real["node"]) if real else None, (real.get("ask") or [None])[-2:]) != (q["verdict"], [h.name for h in book].index(q["node"]), list(q["ask"][-2:])):
                print(f"fwgolden: question {number} is another one now. Was the generator or the evaluator changed since `generate`? Then run that again.", file=sys.stderr)
                return 2
            if UNREADABLE.match(answers.get(number, "")):
                left, number = left + 1, number + 1
                continue
            if answers.get(number) not in ANSWERS:
                print(f"fwgolden: question {number} has no answer", file=sys.stderr)
                return 2
            rows.append([q["node"], *q["ask"], answers[number]])
            number += 1
        out.append({**c["config"], "asked": rows})
    load = []
    for r, real in zip(loads(run["seed"], run["count"], run["odd"], book), run["loads"], strict=True):
        answer = loaded.get(f"{real['dir']} {real['node']}", "").partition(" ")[0]
        if (r["dir"], r["verdict"]) != (real["dir"], real["verdict"]) or answer not in ("LOADS", "REFUSED"):
            print(f"fwgolden: {real['dir']} has no answer whether {real['node']} loads it, or is another one now", file=sys.stderr)
            return 2
        load.append({"dir": r["dir"], "node": r["node"], "answer": answer, **({"config": r["config"]} if r["dir"].startswith("odd/") else {})})
    head = {"what": "Answers of `pve-firewall simulate`, written by scripts/fwgolden.py; acme-lab's addresses", "pve-firewall": versions.pop(), "links": run["links"], "left_out": left, "cases": out, "loads": load}
    Path(a.out).write_text(json.dumps(head, separators=(",", ":")).replace('{"options"', '\n{"options"').replace('{"dir"', '\n{"dir"') + "\n", encoding="utf-8")
    print(f"{len(out)} configurations, {number - left} answers and {len(load)} times whether a node loads one in {a.out}")
    print(f"{left} questions left out: `simulate` cannot read Proxmox's own rule for ports 135 to 445")
    return 0


def replay(text: str) -> dict[str, list]:
    """A fixture against the evaluator as it is today, as `judge` and `judge_loads` give it, together."""
    data = json.loads(text)
    book, rows, answers = [Host(h.name, h.address, h.net, h.links[:data["links"]]) for h in ACME], [], {}
    for i, c in enumerate(data["cases"]):
        nodes = asker(c, book)
        for name, *q, answer in c["asked"]:
            answers[len(rows)] = answer
            rows.append({"case": i, "node": name, "ask": q, **expected(nodes[name], tuple(q))})
    load = []
    for x in data["loads"]:
        why = asker(x.get("config") or data["cases"][int(x["dir"].partition("/")[2])], book)[x["node"]].fault()
        load.append({"dir": x["dir"], "node": x["node"], "verdict": "unknown" if why else "pass", "detail": why or ""})
    got = judge(rows, answers)
    for kind, more in judge_loads(load, {f"{x['dir']} {x['node']}": x["answer"] for x in data["loads"]}).items():
        got[kind] += more
    return got


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="mode", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--seed", type=int, required=True)
    g.add_argument("--count", type=int, default=200)
    g.add_argument("--questions", type=int, default=10, help="per node and configuration")
    g.add_argument("--odd", type=int, help="configurations with a value that iptables may refuse; a quarter of --count when left out")
    g.add_argument("--node", type=host, action="append", required=True)
    g.add_argument("--out", required=True)
    for name in ("compare", "fixture"):
        s = sub.add_parser(name)
        s.add_argument("run")
        s.add_argument("answers", nargs="+")
        if name == "fixture":
            s.add_argument("--out", required=True)
    a = p.parse_args(argv)
    return {"generate": generate, "compare": compare, "fixture": fixture}[a.mode](a)


if __name__ == "__main__":
    sys.exit(main())
