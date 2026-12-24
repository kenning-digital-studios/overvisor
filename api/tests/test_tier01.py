# SPDX-License-Identifier: AGPL-3.0-or-later
"""TIER-01: failover tiers in Overvisor (the tier check in balance.py, "Held after failure", one tier tag in Options)
and the CRS settings in either form (/cluster/options crs as a string or as an object)."""
import importlib.util
import sys
from pathlib import Path

import pytest

from app import balance as bal
from app import clusterview as cv
from tests.conftest import WRITE_HEADERS

H = WRITE_HEADERS
G = bal.GiB
_spec = importlib.util.spec_from_file_location("tierguard", Path(__file__).resolve().parents[2] / "tierguard" / "tierguard.py")
tierguard = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("tierguard", tierguard)
_spec.loader.exec_module(tierguard)


# ---- CRS: both forms (PVE 9.3.1 returns an object, older ones a string) ----

LIVE_OBJECT = {"ha": "dynamic", "ha-auto-rebalance": 1, "ha-auto-rebalance-hold-duration": "30",
               "ha-auto-rebalance-margin": "10", "ha-auto-rebalance-threshold": "15", "ha-rebalance-on-start": 1}


def test_crs_object_form_as_pve_9_3_1_returns_it():
    c = cv.crs_of({"crs": LIVE_OBJECT}, {"manager_status": {"imbalance": 0.07}})
    assert c["mode"] == "dynamic"
    assert c["auto_rebalance"] == {"enabled": True, "threshold_pct": 15.0, "margin_pct": 10.0, "hold_rounds": 30.0,
                                   "method": "bruteforce"}
    assert c["rebalance_on_start"] is True
    assert c["imbalance"] == 0.07
    assert c["set"] == sorted(LIVE_OBJECT)
    assert "ha=dynamic" in c["options"] and "ha-auto-rebalance-threshold=15" in c["options"]


def test_crs_string_form():
    c = cv.crs_of({"crs": "ha=static,ha-auto-rebalance=1,ha-auto-rebalance-threshold=20,ha-auto-rebalance-margin=5,"
                          "ha-auto-rebalance-hold-duration=6,ha-auto-rebalance-method=topsis"}, {})
    assert c["mode"] == "static"
    assert c["auto_rebalance"] == {"enabled": True, "threshold_pct": 20.0, "margin_pct": 5.0, "hold_rounds": 6.0,
                                   "method": "topsis"}
    assert c["rebalance_on_start"] is False  # absent: the HA manager's default
    assert c["options"].startswith("ha=static,")


def test_crs_defaults_bare_value_and_absent():
    # BAL-01 re-review N2: apidoc's `crs` format has no default key (Proxmox refuses a bare value), so a bare part is
    # an unknown key kept as it is, the same as the settings panel reads it, and the mode is the default (basic)
    c = cv.crs_of({"crs": "dynamic"}, None)
    assert c["mode"] == "basic" and c["set"] == ["dynamic"] and c["auto_rebalance"]["enabled"] is False
    assert c["auto_rebalance"]["threshold_pct"] == 30.0 and c["auto_rebalance"]["hold_rounds"] == 3.0
    assert cv.crs_of({"crs": {}}, None)["mode"] == "basic"  # no ha key: the HA manager uses basic
    # review L3: no `crs` key in readable options → the HA manager's default, basic (not "unknown")
    unset = cv.crs_of({}, None)
    assert unset["mode"] == "basic" and unset["set"] == [] and unset["auto_rebalance"]["enabled"] is False
    assert unset["rebalance_on_start"] is False
    none = cv.crs_of(None, None)  # options could not be read: unknown
    assert none["mode"] is None and none["auto_rebalance"] is None
    assert cv.crs_of({"crs": 42}, None)["mode"] is None
    assert cv.crs_of({"crs": {"ha": "static", "ha-auto-rebalance": "bogus"}}, None)["auto_rebalance"]["enabled"] is False


def test_overview_reads_the_object_form(make):
    # tests/pvemock.py answers /cluster/options as PVE 9.3.1 does (object)
    d = make().get("/api/v1/cluster/overview").json()["data"]
    assert d["crs"]["mode"] == "dynamic"
    assert d["crs"]["auto_rebalance"]["threshold_pct"] == 15.0 and d["crs"]["auto_rebalance"]["hold_rounds"] == 30.0
    # N1-01 §D: the Balance panel's settings line is built from the same values
    assert d["balance"]["settings"] == "Auto-rebalance on · dynamic · threshold 15 % · margin 10 % · hold 30 rounds (5 min)"


def test_overview_reads_the_string_form(make, upstream):
    upstream.override = lambda path, params: (200, {"data": {"crs": "ha=static,ha-auto-rebalance=0"}}) \
        if path == "/cluster/options" else None
    d = make().get("/api/v1/cluster/overview").json()["data"]
    assert d["crs"]["mode"] == "static" and d["crs"]["auto_rebalance"]["enabled"] is False


# ---- tiers ----

def test_tier_of_agrees_with_tierguard():
    cases = ["", "prod", "tier-0", "tier-3;prod", "tier-2 tier-1", "tier-7", "TIER-2", "tier-12;tier-2", "xtier-1",
             "tier-01"]
    for c in cases:
        tags = cv.tags_of({"tags": c})
        assert bal.tier_of(tags) == tierguard.parse_tier(c), c


def nodes4(free_gib):
    """node2..node4, 32 GiB each, sized so the N+1 free memory is free_gib[name] (2 GiB reserve; nothing else running)."""
    return [bal.NodeLoad(n, True, 0, 32 * G, 0.1, 8) for n in free_gib]


def g(vmid, node, mem, tier=1, tagged=True, ha=True, **kw):
    return bal.Guest(vmid=vmid, name=f"g{vmid}", node=node, maxmem=mem * G, ha=ha, tier=tier, tier_tagged=tagged, **kw)


def test_tiers_n_plus_one_order_and_outcomes():
    nodes = [bal.NodeLoad(n, True, 0, 16 * G, 0.1, 8) for n in ("a", "b", "c")]
    guests = [g(1, "a", 6), g(2, "b", 6),  # a, b: 16 − (6 + 2) = 8 free each
              g(10, "c", 8, tier=0), g(11, "c", 6, tagged=False), g(12, "c", 6, tier=2), g(13, "c", 1, tier=3)]
    t = bal.tiers_n_plus_one(nodes, guests, bal.Rules())
    c = next(p for p in t["nodes"] if p["node"] == "c")
    out = {r["vmid"]: r for r in c["guests"]}
    assert (out[10]["outcome"], out[10]["to"]) == ("restarts", "a")
    assert (out[11]["outcome"], out[11]["to"]) == ("restarts", "b")
    assert out[12]["outcome"] == "held" and "needs 6 GiB" in out[12]["why"]
    assert out[13]["outcome"] == "held" and "tier 3" in out[13]["why"]
    assert c["tiers"]["0"]["fit"] and c["tiers"]["1"]["fit"] and not c["tiers"]["2"]["fit"] and c["tiers"]["3"]["fit"] is None
    assert c["fit_tiers"] == [0, 1] and c["ok"]
    assert [r["name"] for r in c["stay_off"]] == ["g12", "g13"]
    assert t["counts"] == {"0": 1, "1": 3, "2": 1, "3": 1}
    assert t["untagged"] == ["g11"]
    assert t["summary"].startswith("N+1 holds for tiers 0–1") and "g12, g13" in t["summary"] and "untagged" in t["summary"]


def test_tiers_n_plus_one_fails_on_a_tier1_guest_and_tier0_overcommits():
    nodes = [bal.NodeLoad(n, True, 0, 16 * G, 0.1, 8) for n in ("a", "c")]
    guests = [g(1, "a", 4), g(10, "c", 12, tier=0), g(11, "c", 2)]  # a: 10 free
    t = bal.tiers_n_plus_one(nodes, guests, bal.Rules())
    c = next(p for p in t["nodes"] if p["node"] == "c")
    out = {r["vmid"]: r for r in c["guests"]}
    assert out[10]["outcome"] == "overcommits" and out[10]["to"] == "a"
    assert out[11]["outcome"] == "held"  # the tier-0 guest took the room
    assert not c["ok"] and not t["ok"]
    assert t["summary"].startswith("N+1 fails for tiers 0–1: If c fails: g10 (tier 0, 12 GiB) starts anyway but overcommits")


def test_tiers_respect_rules_and_cannot_move():
    rules = bal.parse_rules([{"type": "node-affinity", "resources": "vm:20", "nodes": "a", "strict": 1, "rule": "pin"},
                             {"type": "resource-affinity", "resources": "vm:21,vm:1", "affinity": "negative", "rule": "apart"}])
    nodes = [bal.NodeLoad(n, True, 0, 32 * G, 0.1, 8) for n in ("a", "b", "c")]
    guests = [g(1, "a", 2), g(20, "c", 2, tier=0), g(21, "c", 2, tier=0), g(22, "c", 2, tier=1, fixed="local disk on nvme")]
    c = next(p for p in bal.tiers_n_plus_one(nodes, guests, rules)["nodes"] if p["node"] == "c")
    out = {r["vmid"]: r for r in c["guests"]}
    assert out[20]["to"] == "a" and out[21]["to"] == "b"
    assert out[22]["outcome"] == "cannot" and not c["ok"]


def test_tiers_and_tierguard_decide_the_same():
    """balance.tiers_n_plus_one and tierguard.plan (what runs on the nodes) on the same inputs: same outcome per guest."""
    import random
    rnd = random.Random(1)
    for _ in range(300):
        names = ["a", "b", "c", "d"][: rnd.randint(2, 4)]
        nodes = [bal.NodeLoad(n, True, rnd.randint(0, 8) * G, rnd.choice([16, 32, 64]) * G, 0.1, 8) for n in names]
        guests, vmid = [], 100
        for n in names:
            for _ in range(rnd.randint(0, 5)):
                vmid += 1
                guests.append(g(vmid, n, rnd.choice([1, 2, 4, 6, 8, 12, 16]), tier=rnd.randint(0, 3), ha=rnd.random() < 0.8))
        apart = [] if len(guests) < 2 else [rnd.sample([x.vmid for x in guests], 2)]
        rows = [{"type": "resource-affinity", "resources": ",".join(f"vm:{v}" for v in a), "affinity": "negative",
                 "rule": f"r{i}"} for i, a in enumerate(apart)]
        failed = rnd.choice(names)
        mine = next(p for p in bal.tiers_n_plus_one(nodes, guests, bal.parse_rules(rows))["nodes"] if p["node"] == failed)
        tg_nodes = [tierguard.Node(n.name, n.name != failed, n.mem_total, n.mem_used) for n in nodes]
        tg_guests = [tierguard.Guest(sid=f"vm:{x.vmid}", name=x.name, node=x.node, maxmem=x.maxmem, running=True,
                                     tier=x.tier, tagged=True, requested="started" if x.ha else None, crm_state="started")
                     for x in guests]
        fenced = {f"vm:{x.vmid}": failed for x in guests if x.node == failed and x.ha}
        theirs = {d.sid: d for d in tierguard.plan(tg_nodes, tg_guests, fenced,
                                                   tierguard.rules_from_rows(rows))}
        for r in mine["guests"]:
            d = theirs[f"vm:{r['vmid']}"]
            want = {"restarts": "place", "held": "hold", "overcommits": "alert"}[r["outcome"]]
            assert d.action == want, (r, d)
            assert d.target == r.get("to"), (r, d)


# ---- Held after failure ----

HELD = "tierguard: held 2026-10-09T04:40:02Z, node node2 fenced, tier 3"


def held_cluster(upstream, *, comment=HELD, state="stopped", status="stopped", vmid=281, node="node3"):
    c = upstream.cluster
    c.ha_resources = [*[h for h in c.ha_resources if h.get("sid") != f"vm:{vmid}"],
                      {"sid": f"vm:{vmid}", "type": "vm", "state": state, "comment": comment, "digest": "ab" * 20}]
    for r in c.resources:
        if r.get("vmid") == vmid:
            r["status"], r["node"] = status, node
            r["tags"] = "prod;tier-3"


def test_held_list_reads_tierguard_comments(make, upstream):
    held_cluster(upstream)
    d = make().get("/api/v1/cluster/tiers/held").json()["data"]
    assert [x["sid"] for x in d] == ["vm:281"]
    h = d[0]
    assert (h["name"], h["held_at"], h["fenced"], h["tier"], h["tier_now"], h["node"]) == \
           ("build1", "2026-10-09T04:40:02Z", "node2", 3, 3, "node3")
    assert h["mem"] == 48 * G
    assert set(h["fit"]) >= {"fits", "node", "why"}


def test_held_fit_says_why_it_does_not_fit(make, upstream):
    held_cluster(upstream)
    c = make()
    h = c.get("/api/v1/cluster/tiers/held?fresh=1").json()["data"][0]
    assert h["fit"]["need"] == 48 * G
    best = max(h["fit"]["free"], 0)
    assert h["fit"]["fits"] is (best >= 48 * G)
    next(r for r in upstream.cluster.resources if r.get("vmid") == 281)["maxmem"] = 200 * G
    h = c.get("/api/v1/cluster/tiers/held?fresh=1").json()["data"][0]
    assert h["fit"]["fits"] is False and "needs 200 GiB: starting it would overcommit" in h["fit"]["why"]


@pytest.mark.parametrize("kw", [{"state": "started"}, {"comment": "build1 sandbox"},
                                {"comment": "tierguard: held soon"}, {"comment": None}])
def test_held_list_ignores_what_is_not_held(make, upstream, kw):
    held_cluster(upstream, **kw)
    assert make().get("/api/v1/cluster/tiers/held").json()["data"] == []


def test_held_and_running_is_shown_as_fitting(make, upstream):
    held_cluster(upstream, status="running")
    h = make().get("/api/v1/cluster/tiers/held").json()["data"][0]
    assert h["fit"] == {"fits": True, "node": "node3", "why": "already running"}


def test_held_fresh_reads_proxmox_again(make, upstream):
    c = make()
    assert c.get("/api/v1/cluster/tiers/held").json()["data"] == []
    held_cluster(upstream)
    assert c.get("/api/v1/cluster/tiers/held").json()["data"] == []  # cached (5 s)
    assert [x["sid"] for x in c.get("/api/v1/cluster/tiers/held?fresh=1").json()["data"]] == ["vm:281"]


def test_held_route_for_viewers_and_per_cluster(make, upstream):
    held_cluster(upstream)
    assert make(role="viewer").get("/api/v1/clusters/acme-lab/cluster/tiers/held").status_code == 200
    assert make(role=None).get("/api/v1/cluster/tiers/held").status_code == 401


# ---- one tier tag at a time (Edit Settings → Options) ----

@pytest.fixture
def admin(make):
    return make(role="admin")


def puts(upstream):
    return [c for c in upstream.ops_calls() if c[0] == "PUT"]


def test_options_write_one_tier_tag(admin, upstream):
    r = admin.put("/api/v1/vms/node2/218/options", headers=H, json={"tags": ["prod", "docker", "tier-1"]})
    assert r.status_code == 200, r.text
    assert puts(upstream)[-1][2]["tags"] == "prod;docker;tier-1"


@pytest.mark.parametrize("tags,why", [
    (["tier-1", "tier-2"], "only one failover tier tag"),
    (["tier-1", "TIER-3"], "only one failover tier tag"),
    (["tier-4"], "tier-0, tier-1, tier-2 or tier-3"),
    (["tier-01"], "tier-0, tier-1, tier-2 or tier-3"),
])
def test_options_refuse_two_tiers_or_an_unknown_tier(admin, upstream, tags, why):
    r = admin.put("/api/v1/vms/node2/218/options", headers=H, json={"tags": tags})
    assert r.status_code == 400 and why in r.text
    assert puts(upstream) == []


def test_options_tier_like_tags_that_are_not_tiers_pass(admin, upstream):
    assert admin.put("/api/v1/vms/node2/218/options", headers=H, json={"tags": ["tier-1x", "frontier-2"]}).status_code == 200


def test_held_fit_paths():
    """Where a start puts it: its own node (no rebalance-on-start), or the CRS's choice (rebalance-on-start)."""
    nodes = [bal.NodeLoad("a", True, 0, 16 * G, 0.1, 8), bal.NodeLoad("b", True, 0, 64 * G, 0.1, 8),
             bal.NodeLoad("m", True, 0, 64 * G, 0.1, 8, maintenance=True)]
    guests = [g(1, "a", 10)]  # a: 16 − 12 = 4 free; b: 62 free
    ha = [{"sid": "vm:5", "state": "stopped", "comment": HELD.replace("tier 3", "tier 2")}]

    def res(node):
        return [{"type": "qemu", "vmid": 5, "name": "five", "node": node, "status": "stopped", "maxmem": 8 * G,
                 "tags": "tier-2"}]
    h = cv.held_from(ha, res("a"), nodes, guests, bal.Rules())[0]
    assert (h["fit"]["fits"], h["fit"]["node"]) == (False, "a")
    assert "starting it would overcommit (it fits on b: migrate it first)" in h["fit"]["why"]
    assert h["tier"] == 2 and h["tier_now"] == 2 and h["tagged"]
    h = cv.held_from(ha, res("a"), nodes, guests, bal.Rules(), rebalance_on_start=True)[0]
    assert (h["fit"]["fits"], h["fit"]["node"]) == (True, "b") and "CRS rebalance-on-start" in h["fit"]["why"]
    h = cv.held_from(ha, res("m"), nodes, guests, bal.Rules())[0]
    assert h["fit"]["fits"] is False and "m is not available to it" in h["fit"]["why"] and "migrate it to b" in h["fit"]["why"]
    strict = bal.parse_rules([{"type": "node-affinity", "resources": "vm:5", "nodes": "a", "strict": 1, "rule": "only-a"}])
    h = cv.held_from(ha, res("a"), nodes, guests, strict, rebalance_on_start=True)[0]
    assert (h["fit"]["fits"], h["fit"]["node"]) == (False, "a")  # the rule keeps it on a, which has 4 GiB
