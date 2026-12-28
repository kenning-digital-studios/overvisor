# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2: `node_config` in clusters.json, and the calls that app/pve_ops.py knows."""
import asyncio
import json

import pytest

from app import pve_ops
from app.clusters import parse_registry
from app.config import ConfigError

ENTRY = {"id": "acme-lab", "endpoints": ["https://10.20.0.21:8006"], "ca": "/run/ca.pem", "read_token_id": "overvisor@pve!console", "read_token_file": "/run/token",
         "ops_token_id": "overvisor-ops@pve!console", "ops_token_file": "/run/ops-token"}


def test_it_is_off_by_default():
    assert parse_registry(json.dumps([ENTRY]))[0].node_config is False
    assert parse_registry(json.dumps([{**ENTRY, "node_config": False}]))[0].node_config is False
    assert parse_registry(json.dumps([{**ENTRY, "node_config": True}]))[0].node_config is True


@pytest.mark.parametrize("value", ["true", 1, 0, None, [], {"on": True}])
def test_only_true_or_false(value):
    with pytest.raises(ConfigError, match="node_config must be true or false"):
        parse_registry(json.dumps([{**ENTRY, "node_config": value}]))


def test_it_needs_an_ops_token():
    with pytest.raises(ConfigError, match="needs an ops token"):
        parse_registry(json.dumps([{**{k: v for k, v in ENTRY.items() if not k.startswith("ops")}, "node_config": True}]))


class Ops:
    sent = None

    async def call(self, record, method, path, params=None):
        self.sent = (method, path, params)


def run(call, *args):
    ops = Ops()
    asyncio.run(call(ops, None, *args))
    return ops.sent


def test_the_calls():
    assert run(pve_ops.net_create, "node1", "eno5.40", "vlan", {"mtu": 1400}) == ("POST", "/nodes/node1/network", {"iface": "eno5.40", "type": "vlan", "mtu": 1400})
    assert run(pve_ops.net_change, "node1", "vmbr1", "bridge", {}, ["mtu", "cidr"]) == ("PUT", "/nodes/node1/network/vmbr1", {"type": "bridge", "delete": "mtu,cidr"})
    assert run(pve_ops.net_delete, "node1", "vmbr1")[:2] == ("DELETE", "/nodes/node1/network/vmbr1")
    assert run(pve_ops.net_revert, "node1")[:2] == ("DELETE", "/nodes/node1/network")
    assert run(pve_ops.net_apply, "node1")[:2] == ("PUT", "/nodes/node1/network")


@pytest.mark.parametrize("call, args", [
    (pve_ops.net_delete, ("node1", "")), (pve_ops.net_delete, ("node1", "..")), (pve_ops.net_delete, ("node1", "vmbr1/x")), (pve_ops.net_delete, ("../x", "vmbr1")),
    (pve_ops.net_change, ("node1", "", "bridge", {}, [])), (pve_ops.net_revert, ("",)), (pve_ops.net_apply, ("node1/..",)),
    (pve_ops.net_create, ("node1", "vmbr7", "OVSBridge", {})), (pve_ops.net_create, ("node1", "vmbr7", "bridge", {"gateway": "10.20.0.1"})),
    (pve_ops.net_create, ("node1", "vmbr7", "bridge", {"comments": "<% x %>"})), (pve_ops.net_create, ("node1", "vmbr7", "bridge", {"comments": "${x}"})),
    (pve_ops.net_create, ("node1", "vmbr7", "bridge", {"bridge_vlan_aware": False})), (pve_ops.net_change, ("node1", "vmbr7", "bridge", {"mtu": 1}, ["mtu"])),
    (pve_ops.net_change, ("node1", "vmbr7", "bridge", {}, ["gateway"]))])
def test_nothing_else_is_ever_sent(call, args):
    """An empty name would throw away everything that is staged, or apply it."""
    with pytest.raises(ValueError):
        run(call, *args)
