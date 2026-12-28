# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: app/fweval.py against the slow model of tests/fwevalmodel.py on random clusters, one packet at a time. "pass" where the model drops one
packet is a fault, always. "blocked" or "unknown" where every packet gets through is counted by its reason, and that has to be one of `KINDS`: for the last
seven the world is simplified in just that point, and then the evaluator must say "pass" too.

FW04_WORLDS makes the run longer, FW04_SEED starts it elsewhere; with -rP the counts are shown."""
import collections
import copy
import json
import os
import random
import re

import pytest

from tests import fwevallab as lab
from tests import fwevalmodel as model

WORLDS, SEED = int(os.environ.get("FW04_WORLDS", 400)), int(os.environ.get("FW04_SEED", 0))
PARTS = 8
KINDS = {
    "blacklist on nftables": "the rule says blocked on both backends; proxmox-firewall 1.2.7 has no blacklist at all",
    "nftables may not read it": "a list with addresses that overlap: whether the kernel takes it was not tried, and a refusal would stop the whole node",
    "ndp": "with `ndp: 0` and rules that let ICMPv6 in all the same, neighbours are found; that is not worked out",
    "outbound": "an outbound ACCEPT for one service comes before a DROP for the same: 5.3 wants nothing filtered at all, so only an ACCEPT for everything counts",
    "twice in a set": "a network that is in an IP set with and without nomatch: the last one counts, app/fwnames.py does not rely on that",
    "interface": "through which interface a packet comes is not known, so an ACCEPT on one does not count and a DROP does",
    "protocol 0": "iptables takes it for every protocol, nftables for protocol 0: an ACCEPT with it does not count and a DROP does",
    "source port": "an ACCEPT for source ports does not count, not even for all that a client uses",
    "a name of a guest": "`+guest/x` in a rule of the cluster or a node: Proxmox leaves the rule out and says nothing; what that rests on is not relied on",
    "port as octal": "iptables reads 022 as 18: such a port is called unknown, although the slow model works it out",
    "several": "more than one of these six",
}


def every(w):
    return [w["rules"], *w["groups"].values(), *(n["rules"] for n in w["nodes"].values())]


def without_interface(w):
    """As it is for what comes in through vmbr0."""
    for rows in every(w):
        rows[:] = [{k: v for k, v in r.items() if k != "iface"} if r.get("iface") in (None, "vmbr0") else {**r, "enable": 0} for r in rows]


def without_protocol_0(w):
    for n in w["nodes"].values():
        n["nft"] = bool(n["options"].get("nftables"))
    nft = {n["nft"] for n in w["nodes"].values()}
    if len(nft) == 1:
        for rows in every(w):
            rows[:] = [r if r.get("proto") != "0" else {**r, "enable": 0} if True in nft else {k: v for k, v in r.items() if k != "proto"} for r in rows]


def without_source_port(w):
    for rows in every(w):
        rows[:] = [{k: v for k, v in r.items() if k != "sport" or v not in ("0:65535", "1024:65535")} for r in rows]


def without_guest_names(w):
    for rows in every(w):
        rows[:] = [r for r in rows if not any(str(r.get(k)).startswith("+guest/") for k in ("source", "dest"))]


def without_twice(w):
    local = w["aliases"].get("local_network", next(iter(w["nodes"].values()))["local"])
    for name, rows in w["ipsets"].items():
        good = [e for e in rows if not model.entry_errors(w, rows, e)] + ([{"cidr": local}] if name == "management" else [])
        rows[:] = {model.entry_net(w, e): {**e, "cidr": str(model.entry_net(w, e))} for e in good}.values()


def without_octal(w):
    if any(n["options"].get("nftables") for n in w["nodes"].values()):
        return
    for rows in every(w):
        for r in rows:
            for k in ("sport", "dport"):
                if r.get(k) and model.ipt_takes(r[k]):
                    r[k] = re.sub(r"\b0[0-7]+\b", lambda m: str(int(m[0], 8)), r[k])


SIMPLER = {"twice in a set": without_twice, "interface": without_interface, "protocol 0": without_protocol_0, "source port": without_source_port,
           "a name of a guest": without_guest_names, "port as octal": without_octal}


def kind(w, row, sources):
    by = row["by"] or {}
    if by.get("builtin") == "blacklist" and w["nodes"][row["node"]]["options"].get("nftables"):
        return "blacklist on nftables"
    if by.get("option") == "ndp":
        return "ndp"
    if row["verdict"] == "unknown" and "nftables may not read" in row["detail"]:
        return "nftables may not read it"
    # only this node, so that "protocol 0" has one meaning; the others stay as addresses
    w = {**w, "nodes": {n: {**v, "options": {**v["options"], "nftables": w["nodes"][row["node"]]["options"].get("nftables", 0)}} for n, v in w["nodes"].items()}}
    at = (row["node"], row["check"], row.get("link"))
    both = copy.deepcopy(w)
    for name, simpler in SIMPLER.items():
        one = copy.deepcopy(w)
        simpler(one)
        if lab.judge(one, **sources)[at]["verdict"] == "pass":
            return name
        simpler(both)
    if lab.judge(both, **sources)[at]["verdict"] == "pass":
        return "several"
    if row["check"] == "outbound":
        for rows in every(both):
            rows[:] = [r for r in rows if (r["type"], r["action"]) != ("out", "ACCEPT")]
        return "outbound" if model.check(both, row["node"], "outbound", **sources) else None  # it is the ACCEPT that lets it through
    return None


@pytest.mark.parametrize("part", range(PARTS))
def test_never_pass_where_the_model_drops(part):
    count = collections.Counter()
    for i in range(SEED + part, SEED + WORLDS, PARTS):
        w, sources = lab.random_world(random.Random(i))
        if i % 2:
            lab.serving(random.Random(f"serving {i}"), w, model.IP(w["nodes"]["node1"]["addresses"][0]).version)
        rows = lab.judge(w, **sources)
        for (node, check, link), row in rows.items():
            if check == "overvisor_guest":
                continue
            nothing = check in ("served", "peers_migration") and not getattr(model, "served" if check == "served" else "moves")(w, node)
            if nothing:  # then only what stops the whole node counts
                assert row["verdict"] == "pass" or row["detail"] == rows[(node, "peers_web", None)]["detail"], f"world {i}, {node}, {check}: {row}"
            lost = None if nothing else model.check(w, node, check, link=link, **sources)
            count[(row["verdict"], "through" if lost is None else "dropped")] += 1
            count[(check, row["verdict"], "nothing asked" if nothing else "through" if lost is None else "dropped")] += check in ("served", "peers_migration")
            where = f"world {i}, {node}, {check}: {row}\n{lost}\n{json.dumps(w)}"
            if row["verdict"] == "pass":
                assert lost is None, where
            elif lost is None and not nothing:
                why = kind(w, row, sources)
                assert why in KINDS, where
                count[(row["verdict"], why)] += 1
    print("\n".join(f"COUNT {n} {' '.join(k)}" for k, n in count.most_common()))
    assert count[("pass", "through")] > WORLDS / PARTS and count[("blocked", "dropped")] > WORLDS / PARTS  # both happen, or the comparison says nothing
