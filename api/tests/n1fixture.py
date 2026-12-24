# SPDX-License-Identifier: AGPL-3.0-or-later
"""The example cluster `acme-lab` as the balance-state tests read it.

`snapshot()` has the reads app/balancestate.py works from: /nodes, /cluster/resources (qemu rows),
/cluster/ha/resources, /cluster/ha/rules, /cluster/ha/status/manager_status, and `hostpci` (a set of vmids). Nodes,
guests and rules come from fixtures/acme-lab/ (written by scripts/fixtures/generate.py). Two things differ here:
demo1 is stopped, so that the tests have a stopped guest, and every guest has its tier tag."""
from __future__ import annotations

import json
from pathlib import Path

GiB = 1024 ** 3

LAB = Path(__file__).resolve().parents[2] / "fixtures" / "acme-lab"
STOPPED = {231}
HOSTPCI = {290}
TIERS = {205: 0, 210: 0, 251: 0, 252: 0, 245: 0, 214: 1, 218: 1, 224: 1, 248: 1, 271: 3, 272: 3, 273: 3, 281: 3}


def snapshot(**maxmem) -> dict:
    """The example cluster; snapshot(node2=48 * GiB) gives node2 that much memory."""
    rows = json.loads((LAB / "cluster_resources.json").read_text())
    nodes = sorted(({"node": r["node"], "status": "online", "maxmem": int(maxmem.get(r["node"], r["maxmem"])),
                     "type": "node", "id": r["id"]} for r in rows if r["type"] == "node"), key=lambda n: n["node"])
    guests = sorted((r for r in rows if r["type"] == "qemu" and not r.get("template")), key=lambda r: (r["node"], r["name"]))
    managed = {x["sid"] for x in json.loads((LAB / "ha_status.json").read_text()) if x["type"] == "service"}
    res, ha = [], []
    for g in guests:
        run = g["vmid"] not in STOPPED
        res.append({"id": g["id"], "type": "qemu", "vmid": g["vmid"], "name": g["name"], "node": g["node"],
                    "maxmem": g["maxmem"], "status": "running" if run else "stopped", "template": 0,
                    "tags": f"{g['tags']};tier-{TIERS.get(g['vmid'], 2)}"})
        if f"vm:{g['vmid']}" in managed:
            ha.append({"sid": f"vm:{g['vmid']}", "type": "vm", "state": "started" if run else "stopped"})
    rules = json.loads((LAB / "ha_rules.json").read_text())
    names = [n["node"] for n in nodes]
    ms = {"manager_status": {"node_status": {n: "online" for n in names}, "master_node": "node2"},
          "lrm_status": {n: {"mode": "active", "state": "active"} for n in names}}
    return {"/nodes": nodes, "/cluster/resources": res, "/cluster/ha/resources": ha, "/cluster/ha/rules": rules,
            "/cluster/ha/status/manager_status": ms, "hostpci": set(HOSTPCI)}
