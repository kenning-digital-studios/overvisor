# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01 §4: HA rule parsing and which guests can move, on today's acme-lab shape (the HA rules of
fixtures/acme-lab/ha_rules.json). N1-01 §D removed the balance formula, the every-guest N+1 and the suggestions,
and their tests with them; the per-tier N+1 is tested in tests/test_tier01.py."""
import json
from pathlib import Path

import pytest

from app import balance as bal
from app.clusterview import build_inputs, fixed_reason

ROOT = Path(__file__).resolve().parents[2] / "fixtures" / "acme-lab"


# ---- HA rules ----


def test_disabled_rules_are_ignored():
    rules = bal.parse_rules([{"type": "node-affinity", "resources": "vm:101", "nodes": "a", "strict": 1, "disable": 1}])
    assert rules.node_affinity == ()


# ---- today's acme-lab shape ----

def lab():
    resources = json.loads((ROOT / "cluster_resources.json").read_text())
    ha = json.loads((ROOT / "ha_status.json").read_text())
    rules = json.loads((ROOT / "ha_rules.json").read_text())
    storage = json.loads((ROOT / "storage_cfg.json").read_text())
    ha_ids = {int(x["sid"][3:]) for x in ha if x.get("type") == "service"}
    shared = {s["storage"] for s in storage if s.get("shared")}
    configs = {290: json.loads((ROOT / "vm290_config.json").read_text()),
               291: {"scsi0": "scratch:vm-291-disk-0,size=40G"}}
    nodes, guests = build_inputs(resources, ha_ids, configs, shared, {}, "pinned")
    return nodes, guests, bal.parse_rules(rules)


def test_acme_lab_the_three_named_rules_are_parsed():
    _, _, rules = lab()
    assert frozenset({251, 252}) in rules.apart and frozenset({224, 205}) in rules.apart
    shared = next(r for r in rules.node_affinity if 281 in r[0])
    assert shared[2] is True and set(shared[1]) == {"node1", "node2", "node3", "node4", "node5"}
    assert rules.names[shared[0]] == "san-nodes"


# ---- which guests can move ----

@pytest.mark.parametrize("config,tags,why", [
    ({"scsi0": "san-vm:vm-1-disk-0"}, set(), None),
    ({"scsi0": "san-vm:vm-1-disk-0"}, {"pinned"}, "pinned"),
    ({"hostpci0": "0000:41:00,pcie=1"}, set(), "raw PCI device"),
    ({"hostpci0": "mapping=gpu,pcie=1"}, set(), None),
    ({"usb0": "host=1234:5678"}, set(), "raw USB device"),
    ({"usb0": "mapping=dongle"}, set(), None),
    ({"usb0": "spice"}, set(), None),
    ({"scsi0": "scratch:vm-1-disk-0,size=8G"}, set(), "local disk on scratch"),
    ({"ide2": "local:iso/x.iso,media=cdrom"}, set(), None),
    ({"ide2": "none,media=cdrom"}, set(), None),
    ({"efidisk0": "local-lvm:vm-1-disk-1"}, set(), "local disk on local-lvm"),
])
def test_fixed_reason(config, tags, why):
    assert fixed_reason(config, tags, {"san-vm"}, "pinned") == why
