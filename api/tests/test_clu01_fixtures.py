# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01: fixtures/clu-01-synthetic/ is what this API answers for /clusters and the cluster view on the mocked
clusters (acme-lab from the example data, lab2 from tests/lab2mock.py, `edge` unreachable). The UI's mock (e2e/mock-api.mjs)
and the prototype build serve these files, so the browser sees exactly the API's model, never a second copy of it.

    PM_WRITE_FIXTURES=1 .venv/bin/python -m pytest -q tests/test_clu01_fixtures.py    # regenerate
    .venv/bin/python -m pytest -q tests/test_clu01_fixtures.py                         # fails when they are stale
"""
import dataclasses
import json
import math
import os
import re
from pathlib import Path

import certifi
import httpx
from fastapi.testclient import TestClient

from app.clusters import ClusterEntry
from app.main import create_app
from tests import lab2mock
from tests.conftest import APP_IP, OPS_TOKEN_ID, TOKEN_ID
from tests.lab2mock import LAB2_ENDPOINTS, LAB2_HOST_RE, LAB2_SECRET, LAB2_TOKEN_ID

OUT = Path(__file__).resolve().parents[2] / "fixtures" / "clu-01-synthetic"
CAPTURE = json.loads((Path(__file__).resolve().parents[2] / "fixtures" / "acme-lab" / "metrics.json").read_text())
SYN = json.loads((Path(__file__).resolve().parents[2] / "fixtures" / "ops01-synthetic" / "mock.json").read_text())
AM_URL = "http://10.20.0.70:9093/api/v2/alerts"
EDGE_ENDPOINTS = ("https://10.30.0.31:8006",)


def longer_rrd(node: str, timeframe: str) -> list[dict]:
    """The example data hold one hour per node. A day or a week for the charts: invented, labelled synthetic, made from that
    node's hour (its means) with a daily rhythm, so the cluster view's 24 h and 7 d charts have something to show."""
    hour = CAPTURE["nodes"][node]["rrd_hour"]
    end = max(p["time"] for p in hour)
    mean = lambda k: sum(p[k] for p in hour) / len(hour)  # noqa: E731
    cpu, used, load = mean("cpu"), mean("memused"), mean("loadavg")
    step, n = (1200, 72) if timeframe == "day" else (8400, 72)
    seed = int(node[4:])
    out = []
    for i in range(n):
        t = end - (n - 1 - i) * step
        day = math.sin(2 * math.pi * ((t % 86400) / 86400) + seed)  # busier by day
        out.append({"time": t, "cpu": round(max(0.0, cpu * (1 + 0.6 * day)), 6), "maxcpu": hour[-1]["maxcpu"],
                    "memused": round(used * (1 + 0.04 * day)), "memtotal": hour[-1]["memtotal"],
                    "loadavg": round(max(0.0, load * (1 + 0.5 * day)), 3)})
    return out


def held_synthetic(cluster) -> None:
    for vmid, node in ((281, "node3"), (231, "node4")):
        sid = f"vm:{vmid}"
        cluster.ha_resources = [h for h in cluster.ha_resources if h.get("sid") != sid] + [
            {"sid": sid, "type": "vm", "state": "stopped", "digest": "0" * 40,
             "comment": f"tierguard: held 2026-10-04T18:40:0{vmid % 10}Z, node node2 fenced, tier 3"}]
        for r in cluster.resources:
            if r.get("vmid") == vmid:
                r.update(status="stopped", node=node, tags=f"{r.get('tags')};tier-3")


def generate(settings, tmp_path, clock, jwks, upstream) -> dict[str, object]:
    lab = lab2mock.Lab2()
    upstream.router.route(host__regex=LAB2_HOST_RE, port=8006).mock(side_effect=lab.handler)

    def edge(request):
        raise httpx.ConnectError("connection refused", request=request)
    upstream.router.route(host="10.30.0.31", port=8006).mock(side_effect=edge)
    upstream.router.route(host="10.20.0.70", port=9093).mock(
        side_effect=lambda r: httpx.Response(200, json=SYN["alerts_alertmanager"]))

    def crs(path, params):
        if path == "/cluster/ha/status/manager_status":
            return 200, {"data": {"manager_status": {**SYN["ha_manager"]["manager_status"], "imbalance": 0.0604}}}
        m = re.fullmatch(r"/nodes/(node\d)/rrddata", path)
        if m and params.get("timeframe") in ("day", "week"):
            return 200, {"data": longer_rrd(m[1], params["timeframe"])}
        return None
    upstream.override = crs
    tok = tmp_path / "lab2-token"
    tok.write_text(LAB2_SECRET)
    s = dataclasses.replace(settings, alerts_url=AM_URL)
    clusters = [
        ClusterEntry(id="acme-lab", name="acme-lab", site="Head office", endpoints=settings.endpoints, ca=certifi.where(),
                     read_token_id=TOKEN_ID, read_token_file=settings.token_file, ops_token_id=OPS_TOKEN_ID,
                     ops_token_file=settings.ops_token_file),
        # lab2: invented, two nodes, read-only (no ops token in the registry)
        ClusterEntry(id="lab2", name="lab2", site="Lab rack", endpoints=LAB2_ENDPOINTS, ca=certifi.where(),
                     read_token_id=LAB2_TOKEN_ID, read_token_file=str(tok)),
        # edge: invented, never answers
        ClusterEntry(id="edge", name="edge", site="Remote", endpoints=EDGE_ENDPOINTS, ca=certifi.where(),
                     read_token_id="overvisor@pve!edge", read_token_file=str(tok)),
    ]
    app = create_app(s, clusters=clusters, jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
    out: dict[str, object] = {}
    with TestClient(app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000") as c:
        c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), role='admin')}"

        def get(path):
            r = c.get(path)
            assert r.status_code == 200, (path, r.status_code, r.text[:300])
            return r.json()
        out["clusters"] = get("/api/v1/clusters")
        for cid in ("acme-lab", "lab2"):
            out[f"overview-{cid}"] = get(f"/api/v1/clusters/{cid}/cluster/overview")
            out[f"backups-{cid}"] = get(f"/api/v1/clusters/{cid}/cluster/backups")  # BKP-01
            for tf in ("hour", "day", "week"):
                out[f"rrd-{cid}-{tf}"] = get(f"/api/v1/clusters/{cid}/cluster/rrd?timeframe={tf}")
        # TIER-01, invented (labelled so in the UI's prototype note): as if tierguard had held build1 and demo1
        # (tier 3) after node2 was fenced. Last, so it changes nothing above.
        held_synthetic(upstream.cluster)
        out["held-acme-lab"] = get("/api/v1/clusters/acme-lab/cluster/tiers/held?fresh=1")
        lab2 = {}
        for name, path in (("cluster_resources", "/cluster/resources"), ("cluster_status", "/cluster/status"),
                           ("ha_status", "/cluster/ha/status"), ("ha_rules", "/cluster/ha/rules"), ("nodes", "/nodes"),
                           ("storage_cfg", "/storage/config"), ("me", "/me")):
            body = get(f"/api/v1/clusters/lab2{path}")
            lab2[name] = body["data"] if "data" in body else body
        out["lab2"] = lab2
    out["balance-states-acme-lab"] = balance_states(out["overview-acme-lab"]["data"], clock.wall())
    return out


def balance_states(view: dict, now: float) -> dict:
    """N1-01 §D: the Balance panel in each state, as app/balancestate.state builds it from acme-lab's example reads
    (resources, HA status and rules of the 08:00 example data; erp1 has auto-rebalance 0 there) with an invented imbalance
    and measured history. The UI mock swaps one of these in for the overview's balance (/__mock/balance?state=)."""
    from app import balancestate as bst
    from tests.pvemock import RESOURCES, load
    crs, nodes = view["crs"], view["balance"]["nodes"]
    ha = load("ha_status")
    ms = {"manager_status": {**SYN["ha_manager"]["manager_status"], "timestamp": now - 4}, "lrm_status": SYN["ha_manager"]["lrm_status"]}
    common = dict(now=now, quorate=True, ha_status=ha, manager=ms, ha_resources=None, rules=load("ha_rules"),
                  resources=RESOURCES, tasks=[], hostpci={290}, nodes=nodes)
    t = crs["auto_rebalance"]["threshold_pct"]
    off = {**crs, "auto_rebalance": {**crs["auto_rebalance"], "enabled": False}}
    return {
        "balanced": bst.state(crs=crs, imbalance=6.0, run={"above": False, "known": True, "last": now}, **common),
        "rebalancing": bst.state(crs=crs, imbalance=t + 3.6, run={"above": True, "start": now - 130, "known": True, "last": now}, **common),
        "uneven": bst.state(crs=crs, imbalance=t + 3.6, run={"above": True, "start": now - 540, "known": True, "last": now}, **common),
        "uneven-off": bst.state(crs=off, imbalance=t + 3.6, run={"above": True, "start": now - 540, "known": True, "last": now}, **common),
        "unknown": bst.state(crs=crs, imbalance=None, run={"above": None}, **common),
    }


def normalise(x):
    return json.loads(json.dumps(x, sort_keys=True))


def test_clu01_fixtures_are_current(settings, tmp_path, clock, jwks, upstream):
    got = {k: normalise(v) for k, v in generate(settings, tmp_path, clock, jwks, upstream).items()}
    if os.environ.get("PM_WRITE_FIXTURES") == "1":
        OUT.mkdir(parents=True, exist_ok=True)
        for k, v in got.items():
            (OUT / f"{k}.json").write_text(json.dumps(v, indent=1, sort_keys=True) + "\n")
    for k, v in got.items():
        p = OUT / f"{k}.json"
        assert p.exists(), f"{p} missing: PM_WRITE_FIXTURES=1 regenerates it"
        assert json.loads(p.read_text()) == v, f"{p.name} is stale: PM_WRITE_FIXTURES=1 regenerates it"


def test_the_fixtures_show_what_the_order_asks(settings, tmp_path, clock, jwks, upstream):
    got = generate(settings, tmp_path, clock, jwks, upstream)
    rows = {r["id"]: r for r in got["clusters"]["data"]}
    assert rows["acme-lab"]["reachable"] and rows["lab2"]["reachable"] and not rows["edge"]["reachable"]
    assert rows["lab2"]["writes"] is False and rows["lab2"]["writes_reason"].startswith("Read-only")
    h = got["overview-acme-lab"]["data"]
    assert h["crs"]["imbalance"] == 0.0604 and h["crs"]["mode"] == "dynamic"
    assert h["balance"]["state"] == "Balanced" and "score" not in h["balance"]
    states = got["balance-states-acme-lab"]
    assert {k: v["state"] for k, v in states.items()} == {"balanced": "Balanced", "rebalancing": "Rebalancing",
                                                          "uneven": "Uneven", "uneven-off": "Uneven", "unknown": "Unknown"}
    assert [b["code"] for b in states["uneven"]["blockers"]] == ["no_move"]
    assert any("render1" in line for line in states["uneven"]["blockers"][0]["limits_text"])
    assert h["alerts"]["count"] and h["backups"]["known"]
    assert LAB2_SECRET not in json.dumps(got)
