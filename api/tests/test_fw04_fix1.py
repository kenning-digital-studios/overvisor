# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4, fix round 1: what keeps a node from loading its firewall files (app/fwload.py), and that the evaluator, the guard
of phases 2 and 3 and the page say the same about it."""
import collections
import dataclasses
import json
import os
import random
import re
import subprocess

import pytest

from app import fweval, fwguard, fwload, fwuse
from tests import fwevallab as evallab
from tests import fwevalmodel as model
from tests.fwlab import dc, make_dc  # noqa: F401  (fixtures)
from tests.test_fw02_write import RULE, VM, every, lab, make_lab  # noqa: F401
from tests.test_fw03_contract import request
from tests.test_fw03_review_model import ask, put, world
from tests.test_fw04_golden import fwgolden

rule = evallab.rule
FIFTEEN = ",".join(map(str, range(1, 16)))
BAD = {"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "08080"}
OCTAL = "has the port 08080, which iptables refuses: it reads a number with a 0 in front as octal, and that has no 8 or 9"

# ---- which ports iptables refuses: each line was tried with iptables-translate 1.8.11 ----

TAKEN = [("22", "tcp"), ("022", "tcp"), ("0", "tcp"), ("00", "tcp"), ("0:022", "tcp"), ("22:22", "tcp"), (FIFTEEN, "tcp"), ("1:2,3:4,5:6,7:8,9:10,11:12,13:14,15", "tcp"), ("08080", "dccp"), ("ssh", "tcp"), ("08080", "udp"), ("08080", "17"), ("9:010", "udp"), ("08:022", "udp"),
         ("08080", "icmp"), ("08080", None), (None, "tcp"), ("", "tcp"), ("smtp", "tcp")]
REFUSED = [("08080", "tcp"), ("5:4", "udp"), ("08080,1", "udp"), ("08080", "6"), ("08080", "sctp"), ("443,09000", "tcp"), ("8000:08010", "tcp"), ("9:010", "tcp"), ("22:22,80", "tcp"), ("5:4,80", "tcp"), ("22:22", "udplite"),
           ("08080,1", "dccp"), (f"{FIFTEEN},ssh", "tcp"), (f"{FIFTEEN},16", "tcp"), ("1:2,3:4,5:6,7:8,9:10,11:12,13:14,15,ssh", "udp")]


@pytest.mark.parametrize("ports, proto", TAKEN)
def test_ports_that_are_loaded(ports, proto):
    assert fwload.refused_ports(ports, proto) is None


@pytest.mark.parametrize("ports, proto", REFUSED)
def test_ports_that_are_refused(ports, proto):
    assert "which iptables refuses" in fwload.refused_ports(ports, proto)


@pytest.mark.parametrize("seed", range(3))
def test_the_slow_model_says_the_same_about_random_ports(seed):
    rng, said = random.Random(8800 + seed), collections.Counter()
    ends = ["0", "1", "9", "010", "22", "022", "08", "09000", "8006", "65535", "ssh", "http"]
    for _ in range(4000):
        text = ",".join(":".join(rng.choice(ends) for _ in range(rng.choice([1, 1, 1, 2]))) for _ in range(rng.choice([1, 1, 2, 3, 9, 16])))
        if any(p.count(":") and not re.fullmatch("[0-9:]+", p) for p in text.split(",")):
            continue  # Proxmox takes a name only alone
        takes = fwload.refused_ports(text, "tcp") is None
        assert takes == model.ipt_takes(text), text
        said[takes] += 1
    assert min(said.values()) > 200


# ---- when a rule counts ----

def files(**kw):
    return fwload.Files("node1", **{"cluster_on": True, "names": {"web"}, "groups": [("web", [])], **kw})


def guest(rules, **kw):
    return fwload.Guest(251, rules, **{"enabled": True, "nics": [{"key": "net0", "firewall": True}, {"key": "net1", "firewall": False}], **kw})


GROUP = {"type": "group", "action": "web", "enable": 1}
WEB = [("web", [BAD])]
COUNTS = {
    "the cluster": files(cluster=[BAD]), "the node": files(host=[BAD]), "a guest": files(guests=[guest([BAD])]), "a guest whose cards were not read": files(guests=[guest([BAD], nics=None)]),
    "a group a node names": files(groups=WEB, host=[GROUP]), "a group a guest names": files(groups=WEB, guests=[guest([GROUP])]),
    "a source port": files(cluster=[{"type": "out", "action": "DROP", "enable": 1, "proto": "sctp", "sport": "08"}]), "whether the cluster is on was not read": files(cluster_on=None, cluster=[BAD]),
    "local_network": files(aliases=[{"name": "Local_Network", "cidr": "0.0.0.0/0"}]), "local_network of IPv6": files(aliases=[{"name": "local_network", "cidr": "::/0"}]),
    "local_network on a node that is off": files(host_on=False, aliases=[{"name": "local_network", "cidr": "0.0.0.0/0"}])}
NOT = {
    "off": files(cluster=[{**BAD, "enable": 0}]), "with an error": files(cluster=[{**BAD, "errors": {"source": "no such alias"}}]), "a rule for forwarding": files(cluster=[{**BAD, "type": "forward"}]),
    "the cluster is off": files(cluster_on=False, cluster=[BAD], aliases=[{"name": "local_network", "cidr": "0.0.0.0/0"}]), "the node is off": files(host_on=False, cluster=[BAD], host=[BAD]),
    "a guest that is off": files(guests=[guest([BAD], enabled=False)]), "a guest without a filtered card": files(guests=[guest([BAD], nics=[{"key": "net0", "firewall": False}])]),
    "a rule for a card that is not filtered": files(guests=[guest([{**BAD, "iface": "net1"}])]),
    "a group that nobody names": files(groups=WEB), "a group that only a rule that is off names": files(groups=WEB, cluster=[{**GROUP, "enable": 0}]),
    "another alias": files(aliases=[{"name": "everybody", "cidr": "0.0.0.0/0"}]), "a group that is gone": files(cluster=[{**GROUP, "action": "gone"}])}


@pytest.mark.parametrize("case", COUNTS)
def test_a_fault_on_iptables(case):
    assert len(fwload.faults(COUNTS[case], "iptables")) == 1 and fwload.faults(COUNTS[case], None) == []


@pytest.mark.parametrize("case", NOT)
def test_no_fault_on_iptables(case):
    assert fwload.faults(NOT[case], "iptables") == []


def test_nftables_reads_ports_as_plain_numbers_and_every_file():
    assert fwload.faults(files(cluster=[BAD]), "nftables") == []
    off = {**BAD, "enable": 0, "errors": {"source": "no such alias"}}
    assert [f.level for f in fwload.faults(files(cluster=[off], host=[{**GROUP, "action": "gone", "enable": 0}], vnets=[("lab1", [off])]), "nftables")] == ["cluster", "vnet", "node"]


def test_errors_from_before_the_change():
    """A rule that was left out because of a name is loaded once the name is there."""
    f = files(cluster=[{**BAD, "errors": {"source": "no such alias"}}])
    assert not fwload.faults(f, "iptables") and fwload.faults(f, "iptables", marked_before=True)
    assert not fwload.faults(files(cluster=[{**BAD, "errors": {"dport": "x"}}]), "iptables", marked_before=True)


def test_the_words_and_the_row():
    f, = fwload.faults(files(groups=WEB, cluster=[GROUP]), "iptables")
    assert fwload.words([f]) == f"rule 0 of the security group web {OCTAL}"
    assert f.row == {"level": "group", "name": "web", "kind": "rule", "pos": 0, "ipset": None, "of": None, "reason": OCTAL}
    assert fwload.words([f] * 7).endswith("; and 2 more") and fwload.words([]) is None


# ---- the guard of phase 2: a guest's firewall ----

def refused(r, *words):
    assert (r.status_code, r.json().get("check")) == (409, "backend_unverified"), r.text
    assert all(w in r.json()["reason"] for w in words), r.text


def test_nothing_of_a_guest_is_changed_on_a_node_that_loads_nothing(lab):  # noqa: F811
    asked = every(lab)
    lab.paths = {"/nodes/node1/firewall/rules": [{**BAD, "pos": 0, "digest": "x"}]}
    for op, method, tail, body, _ in asked:
        r = lab.do(method, tail, body)
        refused(r, f"node1 loads no change of its firewall now: rule 0 of node1 {OCTAL}.")
    assert lab.sent() == [] and lab.audit()[-1]["result"]["guard"] == "backend_unverified"


def test_a_rule_that_brings_the_fault_onto_the_node(lab):  # noqa: F811
    """The group has the fault and nobody on this node names it yet; the change does."""
    lab.paths = {"/cluster/firewall/groups/backup-clients": [{**BAD, "pos": 0, "digest": "x"}]}
    body = {"digest": lab.digests()["rules"], "rule": {"type": "group", "action": "backup-clients", "enable": True}}
    refused(lab.do("POST", "/rules", body), "After this change node1 would load no change of its firewall any more", "security group backup-clients")
    refused(lab.do("POST", "/check", {"op": "rule_add", **body}), "After this change")
    assert lab.sent() == []
    assert lab.do("POST", "/rules", {**body, "rule": {**body["rule"], "enable": False}}).status_code == 200


def test_switching_a_firewall_on_that_holds_a_fault(lab):  # noqa: F811
    g = lab.state()
    g["options"]["enable"] = 0
    g["rules"].append(dict(BAD))
    refused(lab.do("PUT", "/options", {"digest": lab.digests()["options"], "set": {"enable": True}, "unset": []}), "After this change", "of guest 251")
    assert lab.do("PUT", "/options", {"digest": lab.digests()["options"], "set": {"dhcp": True}, "unset": []}).status_code == 200


@pytest.mark.parametrize("path, what", [("/cluster/firewall/rules", "the rules of the cluster"),
                                        ("/cluster/firewall/groups/backup-clients", "the rules of the security group backup-clients")])
def test_what_was_not_read_is_no_yes(lab, path, what):  # noqa: F811
    body = {"digest": lab.digests()["rules"], "rule": RULE}
    lab.paths = {path: 500}
    refused(lab.do("POST", "/rules", body), f"Not read: {what}.")
    lab.paths = {"/cluster/firewall/groups": 500}
    assert lab.do("POST", "/rules", body).status_code == 503  # as before: the names of the groups are needed for the rule itself
    lab.paths = {path: 500}
    lab.paths["/cluster/firewall/options"] = {"enable": 0, "digest": "x"}  # nothing is loaded, so nothing more is read
    assert lab.do("POST", "/rules", body).status_code == 200


def test_local_network_with_the_prefix_0(lab):  # noqa: F811
    body = {"digest": lab.digests()["rules"], "rule": RULE}
    lab.paths = {"/cluster/firewall/aliases": [{"name": "local_network", "cidr": "0.0.0.0/0", "digest": "x"}]}
    refused(lab.do("POST", "/rules", body), "the alias local_network of the cluster is 0.0.0.0/0")


# ---- the guard of phase 3: the objects of the cluster ----

def test_no_object_is_changed_while_a_node_loads_nothing(dc):  # noqa: F811
    dc.paths = {"/nodes/node3/firewall/rules": [{**BAD, "pos": 0, "digest": "x"}]}
    refused(request(dc, "alias_add"), "node3 loads no change of its firewall now")
    d = dc.fire(tail="/objects")
    assert d["writable"] is False and d["write_blocked"]["check"] == "backend_unverified" and dc.sent() == []


def test_a_change_after_which_a_node_loads_nothing(dc):  # noqa: F811
    """Not one of today's requests can do it: what it asks for is checked, and what reaches a node is refused before. `not_loaded` itself:"""
    w = evallab.world(4, groups={"web": [dict(BAD)]}, guests=[{"vmid": 251, "node": "node1", "options": {"enable": 1}, "aliases": {}, "ipsets": {}, "rules": [rule("group", "web")]}])
    no = fwuse.not_loaded(dataclasses.replace(evallab.state(w), cluster_on=True), True)
    assert no["check"] == "backend_unverified" and "After this change node1" in no["reason"]


def test_a_vnet_that_waits_to_be_deleted_still_counts(dc):  # noqa: F811
    """Proxmox leaves it out of the plain list, and it runs until the change is applied."""
    real = dc.over

    def over(path, params):
        if path == "/cluster/sdn/vnets":
            return 200, {"data": [{"vnet": "old1", "zone": "z", "type": "vnet", "state": "deleted"}] if str(params.get("pending")) == "1" else []}
        if path == "/cluster/sdn/vnets/old1/firewall/rules":
            return 200, {"data": [{"pos": 0, "type": "forward", "action": "ACCEPT", "enable": 1, "source": "dc/spare", "digest": "x"}]}
        return real(path, params)
    dc.up.override = over
    assert request(dc, "alias_edit").json()["check"] == "reaches_vnet" and dc.sent() == []


@pytest.mark.parametrize("seed", range(3))
def test_the_guard_only_became_stricter(dc, monkeypatch, seed):  # noqa: F811
    """`check` of random requests for random clusters, with the guard as it was and as it is. The one kind of difference: accepted before, now `backend_unverified`."""
    rng, now, kinds = random.Random(9900 + seed), fwguard.not_loaded, collections.Counter()
    for _ in range(int(os.environ.get("FW04_ROUNDS", 12))):
        w = world(rng)
        odd = {**BAD, "dport": rng.choice(["08080", "9:010", "22:22,80", f"{FIFTEEN},ssh", "022", "443"]), "enable": int(rng.random() < .8)}
        rng.choice([w["cluster"], *w["nodes"].values(), *w["dc"]["group_rules"].values(), *(g["rules"] for g in w["guests"].values())]).append(odd)
        put(dc, w)
        for _ in range(4):
            asked = ask(rng, dc.fw.dc)
            if asked is None:
                continue
            op, _, tail, body, _ = asked
            path = tail.split("/")[1:]
            body = {"op": op, **({"group" if path[0] == "groups" else "name": path[1]} if len(path) > 1 else {}), **({"pos": int(path[3])} if len(path) > 3 else {}), **body}
            got = []
            for guard in (lambda *a, **kw: None, now):
                monkeypatch.setattr(fwguard, "not_loaded", guard)
                got.append(dc.do("POST", "/check", body))
            old, new = got
            if (old.status_code, old.json()) != (new.status_code, new.json()):
                refused(new, "loads no change of its firewall now")
                kinds["accepted before" if old.status_code == 200 else f"{old.json().get('check') or old.json()['error']} before"] += 1
            else:
                kinds["the same"] += 1
    print(dict(kinds))
    assert kinds["the same"] and len(kinds) > 1 and dc.sent() == []


# ---- the page ----

def test_the_page_says_where_the_fault_is(lab):  # noqa: F811
    lab.paths = {"/nodes/node1/firewall/rules": [{**BAD, "pos": 0, "digest": "x"}]}
    lab.clock.t += 700
    lab.sign_in()
    d = lab.c.get("/api/v1/firewall").json()["data"]
    node = next(n for n in d["nodes"] if n["node"] == "node1")
    assert node["state"] == "unknown" and node["state_detail"] == f"{fwload.CANNOT_APPLY}rule 0 of node1 {OCTAL}"
    assert node["faults"] == [{"level": "node", "name": "node1", "kind": "rule", "pos": 0, "ipset": None, "of": None, "reason": OCTAL}]
    assert all("faults" not in n for n in d["nodes"] if "state_detail" not in n)
    mine = lab.fire()
    assert (mine["state"], mine["faults"]) == ("unknown", node["faults"])


def test_a_service_that_does_not_run_comes_first(lab):  # noqa: F811
    lab.paths = {"/nodes/node1/firewall/rules": [{**BAD, "pos": 0, "digest": "x"}], "/nodes/node1/services/pve-firewall/state": {"state": "dead", "unit-state": "enabled"}}
    lab.clock.t += 700
    lab.sign_in()
    node = next(n for n in lab.c.get("/api/v1/firewall").json()["data"]["nodes"] if n["node"] == "node1")
    assert node["state"] != "unknown" and "faults" not in node


# ---- the evaluator ----

def said(w, check="console", node="node1", **more):
    return evallab.judge(w, **more)[node, check, None]


@pytest.mark.parametrize("pve, nft, backend, old", [
    ("6.0.8", "1.2.7", False, "pve-firewall 6.0.8"), ("6.0.9~1", "1.2.7", False, "pve-firewall 6.0.9~1"), ("6.0.9", "1.2.6", False, None), ("6.0.10", "1.2.7", False, None), ("6.0.9-1", "1.2.7", False, None),
    ("6.0.9", "1.2.6", True, "proxmox-firewall 1.2.6"), ("6.0.8", "1.2.7", True, "pve-firewall 6.0.8"), ("6.0.9", "1.2.10", True, None)])
def test_the_lowest_versions(pve, nft, backend, old):
    w = evallab.world(4, backend, ipsets={"management": [{"cidr": "10.20.9.0/24"}]})
    row = said(w, versions={n: evallab.versions(pve, nft) for n in evallab.NODES})
    assert row["verdict"] == ("unknown" if old else "pass") and (not old or old in row["detail"] and "Update the package on node1." in row["detail"])


OFFICE = {"management": [{"cidr": "10.20.9.0/24"}], "office": []}


def test_an_ip_set_of_sdn_with_the_same_name():
    w = evallab.world(4, ipsets=OFFICE)
    row = said(w, sdn_sets={"Office"})
    assert row["verdict"] == "unknown" and "SDN makes an IP set with the name office" in row["detail"]
    assert said(w, sdn_sets=None)["verdict"] == "unknown" and said(w, sdn_sets={"lab1-all"})["verdict"] == "pass"
    assert said(evallab.world(4, True, ipsets=OFFICE), sdn_sets={"office"})["verdict"] == "pass"  # nftables names them apart


@pytest.mark.parametrize("options, verdict", [
    ({"protection_synflood": 1}, "pass"), ({"protection_synflood": 1, "protection_synflood_rate": 1}, "unknown"), ({"protection_synflood": 1, "protection_synflood_burst": 999}, "unknown"),
    ({"protection_synflood": 1, "protection_synflood_rate": 0}, "pass"), ({"protection_synflood": 1, "protection_synflood_rate": "x"}, "unknown"), ({"protection_synflood_rate": 1}, "pass"),
    ({"protection_synflood": "perhaps"}, "pass"), ({"protection_synflood": "perhaps", "protection_synflood_rate": 1}, "unknown")])
def test_the_limit_on_new_connections(options, verdict):
    w = evallab.world(4, ipsets=OFFICE)
    w["nodes"]["node1"]["options"] = options
    rows = evallab.judge(w)
    assert rows["node1", "console", None]["verdict"] == verdict and rows["node1", "corosync", 0]["verdict"] == "pass" and rows["node2", "console", None]["verdict"] == "pass"


def test_what_is_not_known_here_is_not_called_a_fault():
    for bad, words in ((rule("in", "ACCEPT", proto="tcp", dport="smtp"), "does not know the port name smtp in rule 0 of the cluster. Write the number."),
                       (rule("in", "ACCEPT", proto="ospf"), "does not know the protocol ospf in rule 0 of the cluster. Write its number."), (rule("in", "ACCEPT", macro="Fancy"), "does not know the macro Fancy in")):
        row = said(evallab.world(4, True, ipsets=OFFICE, rules=[bad]), mark=False)
        assert row["verdict"] == "unknown" and words in row["detail"] and "cannot apply" not in row["detail"]
    curly = said(evallab.world(4, True, ipsets=OFFICE, rules=[rule("in", "ACCEPT", proto="{0.x}")]), mark=False)  # goes into a text with places to fill
    assert curly["verdict"] == "unknown"


def test_one_udp_port_alone_is_only_a_doubt():
    """iptables 1.8.11 takes it: so no fault for the guard and the page, and no "pass" either until that was tried on a node."""
    w = evallab.world(4, ipsets=OFFICE, rules=[rule("in", "ACCEPT", proto="udp", dport="08080")])
    row = said(w)
    assert row["verdict"] == "unknown" and "cannot tell whether node1 loads rule 0 of the cluster" in row["detail"] and "cannot apply" not in row["detail"]
    assert fwload.faults(fwuse.files(evallab.state(w), "node1", True), "iptables") == [] and said({**w, "nodes": evallab.world(4, True)["nodes"]})["verdict"] == "pass"


def test_the_blacklist_on_nftables():
    w = evallab.world(4, True, ipsets={**OFFICE, "blacklist": [{"cidr": "10.20.9.5"}]})
    row = said(w)
    assert row["verdict"] == "blocked" and "treats the blacklist as in force on node1, although nftables does not apply it" in row["detail"]


def test_nothing_handed_in_is_nothing_known():
    assert fweval.Around().vnets is None and fweval.Around().sdn_sets is None
    rows = fweval.evaluate(fwuse.State(None, [], {}, {}, {}, {}, []), {"enable": 1}, fweval.Around())
    assert {r["check"] for r in rows} == set(fweval.CHECKS) and all(r["verdict"] == "unknown" for r in rows)


# ---- scripts/fwgolden.py: does a node load it? ----

TOOLS = {
    "hostname": "echo node1", "pvesh": """echo '{"state":"dead","unit-state":"masked"}'""", "dpkg-query": "printf 6.0.9", "unshare": 'shift; exec "$@"', "ipset": "cat > /dev/null",
    "systemctl": 'echo "$*" >> "$LOG"; [ "$1" = is-enabled ] && echo "${WAS:-enabled}"; [ "$1" != mask ] || exit "${MASK:-0}"',
    "iptables-restore": 'cat > "$LOG.v4"; ! grep -q "dports 08" "$LOG.v4" || { echo "invalid port/service" >&2; exit 2; }', "ip6tables-restore": "cat > /dev/null",
    "pve-firewall": r"""[ "$1" = simulate ] && { echo ACTION: DROP; exit; }
printf 'ipset cmdlist:\ncreate PVEFW-0-management-v4 (x)\n\tcreate PVEFW-0-management-v4 hash:net\n\niptables cmdlist:\ncreate PVEFW-INPUT (x)\n\t-A PVEFW-INPUT -j ACCEPT\n'
grep -h "^|\?[IO].*-dport 0[0-9]*[89]" "$FW" | grep -v "^|" | sed "s/.*-dport \([^ ]*\).*/\t-A PVEFW-INPUT --dports \1/"
printf '\nip6tables cmdlist:\nexists PVEFW-INPUT (x)\n\t-A PVEFW-INPUT -j ACCEPT\n\nebtables cmdlist:\ncreate PVEFW-FORWARD (x)\n\t-A PVEFW-FORWARD -j ACCEPT\n'"""}


def run_it(tmp_path, own="[OPTIONS]\nenable: 1\n", **env):
    """run.sh with every path of Proxmox below tmp_path and stand-ins for its programs: (the result, what systemctl was asked, the node's file afterwards)"""
    out, pve, tools = tmp_path / "run", tmp_path / "pve", tmp_path / "tools"
    hosts = [x for i, n in enumerate(evallab.NODES, 1) for x in ("--node", f"{n}=10.20.0.{i}/24")]
    assert fwgolden.main(["generate", "--seed", "3", "--count", "2", "--odd", "30", *hosts, "--out", str(out)]) == 0
    for d in (tools, pve / "firewall", pve / "local", *(pve / "nodes" / n for n in evallab.NODES)):
        d.mkdir(parents=True)
    (pve / "local" / "host.fw").write_text(own)
    for name, text in TOOLS.items():
        (tools / name).write_text(f"#!/bin/bash\n{text}\n")
        (tools / name).chmod(0o755)
    script = out / "test-run.sh"
    script.write_text((out / "run.sh").read_text().replace("/etc/pve", str(pve)).replace("/root/", f"{tmp_path}/"))
    log = tmp_path / "log"
    got = subprocess.run(["bash", str(script), "--this-cluster-is-throwaway"], capture_output=True, text=True, timeout=100,
                         env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}", "LOG": str(log), "FW": str(pve / "firewall" / "cluster.fw"), **env})
    return got, log.read_text().splitlines() if log.exists() else [], (pve / "local" / "host.fw").read_text()


def test_the_run_asks_iptables_too(tmp_path):
    got, asked, own = run_it(tmp_path)
    assert got.returncode == 0 and own == "[OPTIONS]\nenable: 1\n", got.stderr
    rows = [x.split("\t") for x in (tmp_path / "run" / "loads-node1.tsv").read_text().splitlines()]
    assert len(rows) == 32 and all(len(r) == 3 and r[2] == "6.0.9" for r in rows)
    words = collections.Counter(r[1].split()[0] for r in rows)
    assert set(words) == {"LOADS", "REFUSED"}, rows
    assert any(r[1].startswith("REFUSED invalid port/service") for r in rows)
    text = (tmp_path / "log.v4").read_text()  # what iptables-restore got: a table, its chains, its rules
    assert text.startswith("*filter\n:PVEFW-INPUT - [0:0]\n-A PVEFW-INPUT") and text.endswith("COMMIT\n") and "PVEFW-FORWARD" not in text and "cmdlist" not in text
    assert [x for x in asked if "is-enabled" not in x] == [f"{verb} {s}" for verb in ("mask", "unmask") for s in ("pve-firewall", "proxmox-firewall")]


def test_a_service_that_was_masked_stays_masked(tmp_path):
    got, asked, _ = run_it(tmp_path, WAS="masked")
    assert got.returncode == 0 and not any(x.startswith(("mask", "unmask")) for x in asked)


def test_a_service_that_cannot_be_masked(tmp_path):
    got, _, own = run_it(tmp_path, MASK="1")
    assert got.returncode == 1 and "could not be masked" in got.stderr and own == "[OPTIONS]\nenable: 1\n" and not (tmp_path / "run" / "answers-node1.tsv").exists()


def test_a_file_of_a_run_that_did_not_end(tmp_path):
    left = f"{fwgolden.MARK}\n[OPTIONS]\nenable: 1\n"
    got, asked, own = run_it(tmp_path, own=left)
    assert got.returncode == 1 and "did not end" in got.stderr and own == left and asked == []  # not in `back` either


def test_every_file_has_the_mark(tmp_path):
    run_it(tmp_path)
    written = list((tmp_path / "run").glob("*/*/*.fw"))
    assert len(written) == 32 * 4 and all(p.read_text().startswith(fwgolden.MARK + "\n") for p in written)


def test_a_configuration_that_is_refused_and_expected_to_load(tmp_path, capsys):
    rows = [{"dir": "odd/0000", "node": "node1", "verdict": v, "detail": ""} for v in ("pass", "unknown")]
    kind = lambda i, answer: next(k for k, v in fwgolden.judge_loads([rows[i]], {"odd/0000 node1": answer}).items() if v)  # noqa: E731
    assert [kind(0, "REFUSED x"), kind(0, "LOADS"), kind(1, "REFUSED x"), kind(1, "LOADS"), kind(0, "ERROR x"), kind(0, "")] == ["fault", "agree", "agree", "stricter", "none", "none"]


def test_answers_name_one_version():
    assert fwgolden.one_version({"6.0.9"}) is None and "does not say" in fwgolden.one_version({"6.0.9", ""}) and "different" in fwgolden.one_version({"6.0.9", "6.0.10"})


def test_the_odd_values_of_the_generator():
    """Each one of them is a port that Proxmox takes, and the evaluator says of each configuration what the slow model says."""
    hosts = [fwgolden.host(f"{n}=10.20.0.{i}/24") for i, n in enumerate(evallab.NODES, 1)]
    said_ = collections.Counter()
    for r in fwgolden.loads(1, 0, 120, hosts):
        w = {**r["config"], "guests": [], "vnets": {}, "links": [], "nodes": {h.name: {**r["config"]["nodes"][h.name], "addresses": [h.address], "local": h.net} for h in hosts}}
        assert (r["verdict"] == "unknown") == model.ipt_fault(w, r["node"]), (r, json.dumps(w))
        said_[r["verdict"]] += 1
    assert min(said_.values()) > 60
