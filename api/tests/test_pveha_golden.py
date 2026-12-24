# SPDX-License-Identifier: AGPL-3.0-or-later
"""N1-01 review fixes F8, F9, F13, F14: app/pveha.py against Proxmox's own golden files.

pve-ha-manager 5.2.8 (c86bca4) ships src/test/rules_cfgs/*.cfg with the output Proxmox's code produced for each
(*.cfg.expect, written by src/test/test_rules_config.pl: transform() then compile() on the nodes node1..node3). The
files are copied unmodified into docs/reference/pve-ha-manager-5.2.8/rules_cfgs/. For every case the port must give the
same "Drop rule …" log, in the same order, and the same compiled node-affinity and resource-affinity tables."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from app import pveha

CFGS = Path(__file__).resolve().parents[2] / "docs" / "reference" / "pve-ha-manager-5.2.8" / "rules_cfgs"
NODES = ["node1", "node2", "node3"]  # test_rules_config.pl line 49


def parse_section_config(text: str) -> list[dict]:
    """The rules file as the API returns its rows: {rule, type, key: value}."""
    rules, cur = [], None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            cur = None if not line.strip() else cur
            continue
        m = re.match(r"^(node-affinity|resource-affinity):\s*(\S+)\s*$", line)
        if m:
            cur = {"type": m[1], "rule": m[2]}
            rules.append(cur)
            continue
        key, _, value = line.strip().partition(" ")
        cur[key] = value.strip()
    return rules


def expected(path: Path) -> tuple[list[str], dict]:
    text = path.read_text()
    log = text.split("--- Log ---\n", 1)[1].split("--- Config ---\n", 1)[0]
    compiled = json.loads(text.split("--- Compiled Config ---\n", 1)[1])
    return [x for x in log.splitlines() if x], compiled


def ours(c: pveha.Compiled) -> dict:
    return {
        "node-affinity": {sid: {"nodes": {n: {"priority": p} for n, p in nodes.items()}}
                          for sid, nodes in c.node_affinity.items()},
        "resource-affinity": {"positive": {s: dict.fromkeys(o, 1) for s, o in c.positive.items()},
                              "negative": {s: dict.fromkeys(o, 1) for s, o in c.negative.items()}},
    }


CASES = sorted(p.name for p in CFGS.glob("*.cfg"))


def test_all_fifteen_golden_cases_are_here():
    assert len(CASES) == 15


@pytest.mark.parametrize("name", CASES)
def test_the_port_matches_proxmox_on_its_own_golden_files(name):
    rules = parse_section_config((CFGS / name).read_text())
    log, compiled = expected(CFGS / (name + ".expect"))
    c = pveha.compile_rules(rules, NODES)
    assert c.dropped == log
    assert ours(c) == compiled
