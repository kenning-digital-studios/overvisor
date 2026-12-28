# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4, independent review of app/fweval.py and scripts/fwgolden.py. A test with a comment above it that says what is
wrong was a strict xfail until fix round 1. The others are what was tried and holds. `Mine` is the reviewer's own small model, for what tests/fwevalmodel.py does not have: how iptables reads
a port, and when a node loads nothing at all."""
import importlib.util
import ipaddress
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

from app import fweval, fwuse
from tests import fwevallab as lab

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("fwgolden_review", ROOT / "scripts" / "fwgolden.py")
fwgolden = importlib.util.module_from_spec(spec)
sys.modules["fwgolden_review"] = fwgolden
spec.loader.exec_module(fwgolden)

rule, IP, NET = lab.rule, ipaddress.ip_address, ipaddress.ip_network
CONSOLE, ADMIN = "10.20.9.5", "10.20.9.8"
SOURCES = {"console": [CONSOLE], "admins": [ADMIN]}
OFFICE = {"management": [{"cidr": "10.20.9.0/24"}]}  # with it everybody who needs a node gets in
FIFTEEN = ",".join(map(str, range(1, 16)))


def of(w, node="node1", **more):
    """{check: verdict} of one node, the rows as Proxmox's API gives them: none of the values used here gets an `errors` from it."""
    return {c: r["verdict"] for (n, c, _), r in lab.judge(w, mark=False, **{**SOURCES, **more}).items() if n == node and c != "overvisor_guest"}


def guest(*rules, node="node1"):
    return {"vmid": 101, "node": node, "options": {"enable": 1}, "aliases": {}, "ipsets": {}, "rules": list(rules)}


# ---- 1: a port with a zero in front ----

# iptables reads a port with a zero in front as octal
@pytest.mark.parametrize("sets, action, proto, port, check", [
    ({}, "ACCEPT", "tcp", "022", "admin_ssh"),  # this is port 18
    ({}, "ACCEPT", "tcp", "0:022", "admin_ssh"),
    (OFFICE, "DROP", "tcp", "026", "admin_ssh"),  # this is port 22
    (OFFICE, "DROP", "tcp", "017506", "console"),  # this is 8006
    (OFFICE, "DROP", "udp", "012435", "corosync")])  # this is 5405
def test_a_port_with_a_leading_zero(sets, action, proto, port, check):
    assert of(lab.world(4, ipsets=sets, rules=[rule("in", action, proto=proto, dport=port)]))[check] != "pass"


def test_nftables_reads_it_as_decimal():
    """proxmox-ve-config, port.rs: a plain number."""
    assert of(lab.world(4, True, ipsets={}, rules=[rule("in", "ACCEPT", proto="tcp", dport="022")]))["admin_ssh"] == "pass"


# ---- 2: a rule that iptables refuses stops the whole node ----

# iptables-restore refuses the whole ruleset, so the node keeps what it had
@pytest.mark.parametrize("port", ["08080", "443,09000", f"{FIFTEEN},ssh"])
@pytest.mark.parametrize("where", ["cluster", "node", "group", "guest"])
def test_a_rule_that_iptables_refuses(where, port):
    bad, w = rule("in", "ACCEPT", proto="tcp", dport=port), lab.world(4, ipsets=OFFICE)
    if where == "cluster":
        w["rules"] = [bad]
    elif where == "node":
        w["nodes"]["node1"]["rules"] = [bad]
    elif where == "group":
        w |= {"groups": {"web": [bad]}, "rules": [rule("group", "web")]}
    else:
        w["guests"] = [guest(bad)]
    assert set(of(w).values()) == {"unknown"}


# Proxmox adds the alias local_network to `management` unchecked, and ipset takes no prefix 0
def test_local_network_with_prefix_0():
    assert set(of(lab.world(4, aliases={"local_network": "0.0.0.0/0"}, rules=[rule("in", "ACCEPT")])).values()) == {"unknown"}


# ---- 3: versions ----

# 6.0.x and 1.2.x are taken as one, and older ones load nothing where 6.0.9 and 1.2.7 do
@pytest.mark.parametrize("nft, pve, pfw", [(False, "6.0.7", "1.2.7"), (True, "6.0.9", "1.2.4")])
def test_an_older_version_that_loads_nothing(nft, pve, pfw):
    """pve-firewall before 6.0.8: ipset refuses 10.20.9.5/24 next to 10.20.9.0/24. proxmox-firewall before 1.2.5: nftables refuses the rule of protection_synflood."""
    w = lab.world(4, nft, aliases={"site": "10.20.9.5/24"}, ipsets={"management": [{"cidr": "10.20.9.0/24"}, *([] if nft else [{"cidr": "site"}])]})
    if nft:
        w["nodes"]["node1"]["options"]["protection_synflood"] = 1
    assert set(of(w, versions={n: lab.versions(pve, pfw) for n in lab.NODES}).values()) == {"unknown"}


# ---- what the API can hand in without a word ----

# the rules of the node were not read, and that counts as no rules
def test_the_rules_of_a_node_are_missing():
    w = lab.world(4, ipsets=OFFICE)
    s = lab.state(w)
    del s.nodes["node1"]
    s.facts["node1"] |= {"rules": None, "failed": True}  # as fwstate.node_facts says it
    assert {r["verdict"] for r in fweval.evaluate(s, w["options"], lab.around(w, **SOURCES)) if r["node"] == "node1" and r["check"] != "overvisor_guest"} == {"unknown"}


# Around.vnets has an empty default, which means that there is no VNet
def test_vnets_were_not_handed_in():
    w = lab.world(4, True, ipsets=OFFICE)
    a = lab.around(w, **SOURCES)
    a = fweval.Around(**{k: v for k, v in vars(a).items() if k != "vnets"})
    assert {r["verdict"] for r in fweval.evaluate(lab.state(w), w["options"], a) if r["check"] == "console"} == {"unknown"}


# a node that only corosync's links name has no row
def test_a_node_that_only_corosync_knows():
    w = lab.world(4, ipsets=OFFICE)
    del w["nodes"]["node3"]
    assert any(n == "node3" for n, _, _ in lab.judge(w, **SOURCES))


# every node says that the guest is on another one
def test_overvisors_guest_is_on_a_node_without_a_row():
    w = lab.world(4, ipsets=OFFICE, guests=[guest(node="node4")])
    assert {r["verdict"] for (_, c, _), r in lab.judge(w, overvisor=101, **SOURCES).items() if c == "overvisor_guest"} != {"pass"}


# no rows, and all of no rows pass
def test_nothing_was_handed_in():
    rows = fweval.evaluate(fwuse.State(), {}, fweval.Around())
    assert rows and any(r["verdict"] != "pass" for r in rows)


# ---- 5: the limit on new connections ----

# one new connection a second for each source is not `surely let through`
def test_a_synflood_limit_far_below_the_default():
    w = lab.world(4, ipsets=OFFICE)
    w["nodes"]["node1"]["options"] = {"protection_synflood": 1, "protection_synflood_rate": 1, "protection_synflood_burst": 1}
    assert of(w)["console"] != "pass"


# ---- 6: the words ----

# an ordinary rule is called one that the node cannot apply, and nothing says what to write instead
@pytest.mark.parametrize("more", [{"proto": "tcp", "dport": "smtp"}, {"proto": "ospf"}, {"proto": "icmp", "icmp-type": "host-unreachable"}])
def test_a_good_rule_is_not_called_a_fault(more):
    """Proxmox reads all three on both backends."""
    w = lab.world(4, True, ipsets=OFFICE, rules=[rule("in", "ACCEPT", **more)])
    row = lab.judge(w, mark=False, **SOURCES)[("node1", "console", None)]
    assert "cannot apply" not in row["detail"]


@pytest.mark.parametrize("nft", [False, True])
@pytest.mark.parametrize("rules, sets, fix", [
    ([], {}, [rule("in", "ACCEPT", proto="tcp", dport="8006", source=CONSOLE)]),
    ([rule("in", "DROP", source=CONSOLE)], {}, [rule("in", "ACCEPT", proto="tcp", dport="8006", source=CONSOLE)]),
    ([rule("in", "ACCEPT", proto="tcp", iface="vmbr0")], {}, [rule("in", "ACCEPT", proto="tcp", dport="8006", source=CONSOLE)])])
def test_the_rule_it_proposes_works(nft, rules, sets, fix):
    w = lab.world(4, nft, ipsets=sets, rules=rules)
    row = lab.judge(w, **SOURCES)[("node1", "console", None)]
    assert row["verdict"] == "blocked" and "IN ACCEPT -p tcp -dport 8006" in row["detail"]
    assert of({**w, "rules": fix + rules})["console"] == "pass"


# ---- 7: scripts/fwgolden.py ----

def on_a_node(tmp_path, me, cluster_fw):
    """run.sh of a small run with every path of Proxmox below tmp_path and stand-ins for its programs: (exit code, the cluster.fw it leaves)"""
    out, pve, tools = tmp_path / "run", tmp_path / "pve", tmp_path / "tools"
    hosts = [f"{n}=10.20.0.{i}/24" for i, n in enumerate(lab.NODES, 1)]
    if not out.exists():
        assert fwgolden.main(["generate", "--seed", "3", "--count", "2", *(x for h in hosts for x in ("--node", h)), "--out", str(out)]) == 0
    for d in (tools, pve / "firewall", pve / "local", *(pve / "nodes" / h.split("=")[0] for h in hosts)):
        d.mkdir(parents=True, exist_ok=True)
    for name, text in {"hostname": f"echo {me}", "pvesh": """echo '{"state":"dead"}'""", "pve-firewall": "echo ACTION: DROP",
                       # since fix round 1 it masks the services, records the version and asks iptables: none of that may reach the host of the test
                       "systemctl": "exit 0", "dpkg-query": "printf 6.0.9", "unshare": "exit 1", "ipset": "exit 1", "iptables-restore": "exit 1", "ip6tables-restore": "exit 1"}.items():
        (tools / name).write_text(f"#!/bin/bash\n{text}\n")
        (tools / name).chmod(0o755)
    left = (out / "cases" / "0000" / "cluster.fw").read_text() if cluster_fw is None else cluster_fw
    (pve / "firewall" / "cluster.fw").write_text(left)
    script = out / "test-run.sh"
    script.write_text((out / "run.sh").read_text().replace("/etc/pve", str(pve)).replace("/root/", f"{tmp_path}/"))
    got = subprocess.run(["bash", str(script), "--this-cluster-is-throwaway"], capture_output=True, text=True, env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"}, timeout=60)
    return got.returncode, (pve / "firewall" / "cluster.fw").read_text()


def test_the_run_puts_the_files_back(tmp_path):
    mine = "[OPTIONS]\nenable: 0\n"
    assert on_a_node(tmp_path, "node1", mine) == (0, mine)
    asked = sum(len(p.read_text().splitlines()) for p in (tmp_path / "run" / "cases").glob("*/node1.tsv"))
    assert asked and len((tmp_path / "run" / "answers-node1.tsv").read_text().splitlines()) == asked


# a random configuration of another node's run, or of one that was killed, is kept as `the files as they were`
def test_a_second_run_does_not_take_a_random_configuration_for_the_real_one(tmp_path):
    code, _ = on_a_node(tmp_path, "node2", None)
    assert code != 0


# the version is what somebody types, 6.0.9 when nobody does
def test_the_run_records_which_version_answered():
    assert "pveversion" in fwgolden.RUN or "dpkg-query" in fwgolden.RUN


# `unknown` and a DROP count as agreement
def test_unknown_is_no_agreement():
    rows = [{"case": 0, "node": "node1", "ask": [CONSOLE, "10.20.0.1", "tcp", 22], "verdict": "unknown", "detail": ""}]
    assert not fwgolden.judge(rows, {0: "DROP"})["agree"]


# ---- the reviewer's own model: one IPv4 packet that comes in on an iptables node ----

class Mine:
    """Written from Firewall.pm and iptables' own parser, before the evaluator was compared with it."""

    def __init__(self, w, node):
        self.w, self.node, self.sets = w, w["nodes"][node], dict(w["ipsets"])
        self.local = w["aliases"].get("local_network", self.node["local"])
        self.management = [*self.sets.get("management", []), {"cidr": self.local}]
        if "management" in self.sets:
            self.sets["management"] = self.management

    @staticmethod
    def ports(text):
        """[(first, last)] as iptables reads them, or None: it refuses them."""
        out = []
        for part in text.split(","):
            ends = [{"ssh": "22", "http": "80"}.get(x, x) for x in part.split(":")]
            try:
                out.append([int(x, 8) if x[0] == "0" and x != "0" else int(x) for x in ends])
            except ValueError:
                return None
        return None if "," in text and sum(map(len, out)) > 15 else [(p[0], p[-1]) for p in out]

    def loads(self):
        """Does iptables take all that is made for this node? A group counts when a rule that is on names it."""
        rows = [r for r in [*self.node["rules"], *self.w["rules"]] if r["enable"]]
        rows += [r for g in rows if g["type"] == "group" for r in self.w["groups"].get(g["action"], []) if r["enable"]]
        return NET(self.local).prefixlen > 0 and not any(r.get("dport") and self.ports(r["dport"]) is None for r in rows)

    def has(self, entries, ip):
        """hash:net: the narrowest network decides."""
        hit = {}
        for e in entries:
            n = NET(self.w["aliases"].get(e["cidr"].removeprefix("dc/"), e["cidr"]), strict=False)
            if ip in n:
                hit[n.prefixlen] = not e.get("nomatch")
        return bool(hit) and hit[max(hit)]

    def side(self, text, ip):
        if not text:
            return True
        name = text.removeprefix("+").removeprefix("dc/")
        if text[0] == "+":
            return self.has(self.sets[name], ip)
        return ip in NET(self.w["aliases"].get(name.lower(), name), strict=False)  # an alias is found in any case, a set and a group are not

    def decides(self, rows, p):
        src, dst, proto, port, iface = p
        for r in rows:
            if not r["enable"] or r.get("iface", iface) != iface:
                continue
            if r["type"] == "group":
                got = self.decides(self.w["groups"].get(r["action"], []), p)
                if got is not None:
                    return got
            elif r["type"] == "in" and r.get("proto", "0") in ("0", proto) and self.side(r.get("source"), src) and self.side(r.get("dest"), dst):
                if not r.get("dport") or any(a <= port <= b for a, b in self.ports(r["dport"])):
                    return r["action"] == "ACCEPT"
        return None

    def through(self, src, dst, proto, port):
        if not self.loads():
            return False  # nobody can say which rules it has
        src, dst = IP(src), IP(dst)
        if self.has(self.sets.get("blacklist", []), src):
            return False
        for iface in ("vmbr0", "vmbr1"):
            got = self.decides([*self.node["rules"], *self.w["rules"]], (src, dst, proto, port, iface))
            if got is None:
                got = (proto == "tcp" and self.has(self.management, src)) or (proto == "udp" and port in (5404, 5405)) or self.w["options"].get("policy_in") == "ACCEPT"
            if not got:
                return False
        return True


def small_world(rng, ports):
    def one(level):
        if level != "group" and rng.random() < .25:
            return {**rule("group", rng.choice(["web", "Web", "ops", "gone"])), "enable": int(rng.random() < .9)}
        r = {**rule(rng.choice(["in", "in", "in", "in", "out"]), rng.choice(["ACCEPT", "ACCEPT", "DROP", "REJECT"])), "enable": int(rng.random() < .9)}
        if rng.random() < .8:
            r["proto"] = rng.choice(["tcp", "tcp", "tcp", "udp", "0"])
            if r["proto"] != "0" and rng.random() < .8:
                r["dport"] = rng.choice(ports)
        for k, often in (("source", .6), ("dest", .15)):
            if rng.random() < often:
                r[k] = rng.choice(["+office", "+dc/management", "site", "dc/Site", CONSOLE, "10.20.9.0/28", "10.20.0.0/24", "10.20.0.0/16", "10.20.0.2"])
        if level != "group" and rng.random() < .1:
            r["iface"] = rng.choice(["vmbr0", "vmbr1"])
        return r

    def some(level, most):
        return [one(level) for _ in range(rng.randint(0, most))]

    def entries(most):
        texts = rng.sample(["site", CONSOLE, "10.20.9.0/28", "10.20.0.0/16", "10.20.0.2", "10.20.0.0/23"], rng.randint(0, most))
        return [{"cidr": t, **({"nomatch": 1} if rng.random() < .3 else {})} for t in texts]
    w = lab.world(4, groups={"web": some("group", 3), "ops": some("group", 2)}, rules=some("cluster", 5), aliases={"site": "10.20.9.0/24"},
                  ipsets={"office": entries(4), "management": entries(4), **({"blacklist": entries(1)} if rng.random() < .15 else {})})
    w["options"] |= {"policy_in": rng.choice(["DROP", "DROP", "REJECT", "ACCEPT"])}
    for n in w["nodes"].values():
        n["rules"] = some("node", 2)
    return w


def wrong_passes(ports, worlds=600):
    """(where the evaluator says pass and `Mine` does not, how many passes there were, how many of `Mine`'s it did not give)"""
    wrong, passes, stricter = [], 0, 0
    for seed in range(worlds):
        w = small_world(random.Random(f"review {seed}"), ports)
        got, own, second = lab.judge(w, mark=False, **SOURCES), "10.20.0.1", "10.20.0.2"
        mine = Mine(w, "node1")
        for check, asks in {"console": [(CONSOLE, "tcp", 8006)], "admin_web": [(ADMIN, "tcp", 8006)], "admin_ssh": [(ADMIN, "tcp", 22)],
                            "peers_ssh": [(second, "tcp", 22), ("10.20.0.3", "tcp", 22)], "corosync": [(second, "udp", 5405), ("10.20.0.3", "udp", 5405)]}.items():
            verdict = got[("node1", check, 0 if check == "corosync" else None)]["verdict"]
            through = all(mine.through(src, own, proto, port) for src, proto, port in asks)
            passes += verdict == "pass"
            stricter += through and verdict != "pass"
            if verdict == "pass" and not through:
                wrong.append((seed, check))
    return wrong, passes, stricter


PLAIN = ["22", "8006", "22,8006", "22:8006", "5405", "5404:5412", "ssh", "80,443", "8000:8010,22"]


def test_my_model_and_plain_ports():
    wrong, passes, stricter = wrong_passes(PLAIN)
    print(f"passes {passes}, stricter {stricter}")
    assert not wrong and passes > 300


# the same clusters with ports that Proxmox takes and iptables reads otherwise or refuses
def test_my_model_and_odd_ports():
    wrong, _, _ = wrong_passes([*PLAIN, "022", "026", "017506", "012435", "08006", f"{FIFTEEN},ssh"])
    assert not wrong


# `pve-firewall simulate` compares ports as numbers and loads nothing, so it answers ACCEPT for 022 and 08006 too
def test_the_questions_include_whether_iptables_takes_the_rules():
    """Without iptables-restore --test no golden answer can show that iptables reads a port as octal or refuses the ruleset."""
    assert "iptables-restore" in fwgolden.RUN
