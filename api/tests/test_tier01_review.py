# SPDX-License-Identifier: AGPL-3.0-or-later
"""TIER-01: extra checks of the Overvisor side.

test_FINDING_* each prove a problem that was found and is now fixed; the others pin down behaviour that is right.
"""
import importlib.util
import random
import sys
from pathlib import Path

from app import balance as bal

G = bal.GiB
_spec = importlib.util.spec_from_file_location("tierguard_review", Path(__file__).resolve().parents[2] / "tierguard" / "tierguard.py")
tierguard = importlib.util.module_from_spec(_spec)
sys.modules["tierguard_review"] = tierguard
_spec.loader.exec_module(tierguard)


def test_tiers_and_tierguard_agree_with_strict_affinity_maintenance_and_non_ha_guests():
    """The worker's 300-case cross-check has only keep-apart rules, every node online and not in maintenance. This one
    adds strict and non-strict node-affinity rules, a node in maintenance and non-HA running guests: 2000 cases."""
    rnd = random.Random(7)
    checked = 0
    for _ in range(2000):
        names = ["a", "b", "c", "d"][: rnd.randint(2, 4)]
        maint = rnd.choice([None] + names) if rnd.random() < 0.3 else None
        nodes = [bal.NodeLoad(n, True, rnd.randint(0, 8) * G, rnd.choice([16, 32, 64]) * G, 0.1, 8, maintenance=n == maint)
                 for n in names]
        guests, vmid = [], 100
        for n in names:
            for _ in range(rnd.randint(0, 5)):
                vmid += 1
                guests.append(bal.Guest(vmid=vmid, name=f"g{vmid}", node=n, maxmem=rnd.choice([1, 2, 4, 6, 8, 12, 16]) * G,
                                        ha=rnd.random() < 0.8, tier=rnd.randint(0, 3), tier_tagged=True))
        rows = []
        if len(guests) >= 2:
            a = rnd.sample([x.vmid for x in guests], 2)
            rows.append({"type": "resource-affinity", "resources": ",".join(f"vm:{v}" for v in a), "affinity": "negative",
                         "rule": "apart"})
        if guests and rnd.random() < 0.6:
            v = rnd.choice(guests).vmid
            pick = rnd.sample(names, rnd.randint(1, len(names)))
            rows.append({"type": "node-affinity", "resources": f"vm:{v}", "rule": "na",
                         "nodes": ",".join(f"{n}:{rnd.randint(1, 2)}" for n in pick),
                         "strict": rnd.choice([0, 1])})
        failed = rnd.choice([n for n in names if n != maint] or names)
        mine = next(p for p in bal.tiers_n_plus_one(nodes, guests, bal.parse_rules(rows))["nodes"] if p["node"] == failed)
        tg_nodes = [tierguard.Node(n.name, n.name != failed and not n.maintenance, n.mem_total, n.mem_used) for n in nodes]
        tg_guests = [tierguard.Guest(sid=f"vm:{x.vmid}", name=x.name, node=x.node, maxmem=x.maxmem, running=True,
                                     tier=x.tier, tagged=True, requested="started" if x.ha else None, crm_state="started")
                     for x in guests]
        fenced = {f"vm:{x.vmid}": failed for x in guests if x.node == failed and x.ha}
        theirs = {d.sid: d for d in tierguard.plan(tg_nodes, tg_guests, fenced, tierguard.rules_from_rows(rows))}
        for r in mine["guests"]:
            d = theirs[f"vm:{r['vmid']}"]
            want = {"restarts": "place", "held": "hold", "overcommits": "alert"}[r["outcome"]]
            assert d.action == want, (rows, maint, r, d)
            if want != "hold":
                assert d.target == r.get("to"), (rows, maint, r, d)
            checked += 1
    assert checked > 3000
