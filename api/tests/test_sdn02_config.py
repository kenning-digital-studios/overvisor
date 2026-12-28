# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: `sdn_config` in clusters.json, the calls that app/pve_ops.py knows, and the file with the lock's token."""
import asyncio
import json

import pytest

from app import pve_ops
from app.clusters import parse_registry
from app.config import ConfigError
from app.state import StateStore
from tests import apidoc

from .test_net02_config import ENTRY

TOKEN = "0193f0a2-7c11-7abc-8def-0123456789ab"
SHA = "a" * 40


def test_it_is_off_by_default_and_does_not_depend_on_the_nodes():
    def of(**more):
        e = parse_registry(json.dumps([{**ENTRY, **more}]))[0]
        return e.node_config, e.sdn_config
    assert of() == (False, False) and of(sdn_config=True) == (False, True) and of(node_config=True) == (True, False) and of(sdn_config=False) == (False, False)


@pytest.mark.parametrize("value", ["true", 1, 0, None, [], {"on": True}])
def test_only_true_or_false(value):
    with pytest.raises(ConfigError, match="sdn_config must be true or false"):
        parse_registry(json.dumps([{**ENTRY, "sdn_config": value}]))


def test_it_needs_an_ops_token():
    with pytest.raises(ConfigError, match="sdn_config needs an ops token"):
        parse_registry(json.dumps([{**{k: v for k, v in ENTRY.items() if not k.startswith("ops")}, "sdn_config": True}]))


class Ops:
    async def call(self, record, method, path, params=None):
        self.sent = (method, path, params)


def run(call, *args, **kw):
    ops = Ops()
    asyncio.run(call(ops, None, *args, **kw))
    method, path, params = ops.sent
    assert (pve_ops.SAFE_PATH.fullmatch(path) or pve_ops.SDN_SUBNET_PATH.fullmatch(path)) and ".." not in path
    assert apidoc.check_call(method, path, pve_ops.form_of(params)) == [], ops.sent
    assert "force" not in params
    return method, path, {k: v for k, v in params.items() if v is not None}


LOCK = {"lock-token": TOKEN}


def test_the_calls():
    assert run(pve_ops.sdn_lock, False) == ("POST", "/cluster/sdn/lock", {})
    assert run(pve_ops.sdn_lock, True) == ("POST", "/cluster/sdn/lock", {"allow-pending": True})
    assert run(pve_ops.sdn_unlock, TOKEN) == ("DELETE", "/cluster/sdn/lock", LOCK)
    assert run(pve_ops.sdn_create, TOKEN, "zone", "office", {"bridge": "vmbr1", "nodes": "node1,node2"}, type_="vlan") == (
        "POST", "/cluster/sdn/zones", {"zone": "office", "type": "vlan", "ipam": "pve", "bridge": "vmbr1", "nodes": "node1,node2", **LOCK})
    assert run(pve_ops.sdn_create, TOKEN, "vnet", "staff", {"tag": 10, "vlanaware": True}, zone="office") == (
        "POST", "/cluster/sdn/vnets", {"vnet": "staff", "type": "vnet", "zone": "office", "tag": 10, "vlanaware": True, **LOCK})
    for net, path in (("10.20.50.0/24", "lab-10.20.50.0-24"), ("fd00:5::/64", "lab-fd00:5::-64")):
        assert run(pve_ops.sdn_create, TOKEN, "subnet", net, {}, vnet="apps") == ("POST", "/cluster/sdn/vnets/apps/subnets", {"subnet": net, "type": "subnet", **LOCK})
        assert run(pve_ops.sdn_delete, TOKEN, "subnet", path, vnet="apps") == ("DELETE", f"/cluster/sdn/vnets/apps/subnets/{path}", LOCK)
        assert run(pve_ops.sdn_change, TOKEN, "subnet", path, {}, ["gateway", "snat"], SHA, vnet="apps") == (
            "PUT", f"/cluster/sdn/vnets/apps/subnets/{path}", {"delete": "gateway,snat", "digest": SHA, **LOCK})
    assert run(pve_ops.sdn_change, TOKEN, "zone", "office", {"mtu": 1400}, [], SHA) == ("PUT", "/cluster/sdn/zones/office", {"mtu": 1400, "digest": SHA, **LOCK})
    assert run(pve_ops.sdn_delete, TOKEN, "vnet", "staff") == ("DELETE", "/cluster/sdn/vnets/staff", LOCK)
    assert run(pve_ops.sdn_rollback, TOKEN) == ("POST", "/cluster/sdn/rollback", {**LOCK, "release-lock": True})
    assert run(pve_ops.sdn_apply, TOKEN) == ("PUT", "/cluster/sdn", {**LOCK, "release-lock": True})


@pytest.mark.parametrize("call, args, more", [
    *[(call, (t,), {}) for call in (pve_ops.sdn_unlock, pve_ops.sdn_rollback, pve_ops.sdn_apply) for t in (None, "", "x", "a b c d e f g h", f"{TOKEN}\n")],
    (pve_ops.sdn_delete, (None, "zone", "office"), {}), (pve_ops.sdn_delete, (TOKEN, "zone", ""), {}), (pve_ops.sdn_delete, (TOKEN, "zone", ".."), {}), (pve_ops.sdn_delete, (TOKEN, "zone", "a/b"), {}),
    (pve_ops.sdn_delete, (TOKEN, "controller", "evpn1"), {}), (pve_ops.sdn_delete, (TOKEN, "subnet", "lab-10.20.50.0-24"), {}), (pve_ops.sdn_delete, (TOKEN, "subnet", "../x"), {"vnet": "apps"}),
    (pve_ops.sdn_delete, (TOKEN, "vnet", "staff"), {"vnet": "apps"}), (pve_ops.sdn_delete, (TOKEN, "subnet", ""), {"vnet": "apps"}),
    (pve_ops.sdn_create, (TOKEN, "zone", "z1", {}), {"type_": "evpn"}), (pve_ops.sdn_create, (TOKEN, "zone", "z1", {}), {}), (pve_ops.sdn_create, (TOKEN, "zone", "z1", {"route": "x"}), {"type_": "simple"}),
    (pve_ops.sdn_create, (TOKEN, "vnet", "v1", {}), {}), (pve_ops.sdn_create, (TOKEN, "vnet", "v1", {"alias": "<% x %>"}), {"zone": "z1"}), (pve_ops.sdn_create, (TOKEN, "vnet", "v1", {"alias": "a\nb"}), {"zone": "z1"}),
    (pve_ops.sdn_create, (TOKEN, "vnet", "v1", {"vlanaware": False}), {"zone": "z1"}), (pve_ops.sdn_create, (TOKEN, "subnet", "x", {}), {"vnet": "v1"}),
    (pve_ops.sdn_change, (TOKEN, "zone", "z1", {}, ["ipam"], SHA), {}), (pve_ops.sdn_change, (TOKEN, "zone", "z1", {"mtu": 1400}, ["mtu"], SHA), {}), (pve_ops.sdn_change, (TOKEN, "zone", "z1", {}, [], ""), {})])
def test_nothing_else_is_ever_sent(call, args, more):
    with pytest.raises(ValueError):
        run(call, *args, **more)


def test_the_locks_token_is_kept(tmp_path):
    s = StateStore(str(tmp_path), wall=lambda: 5.0)
    assert s.sdn_lock("acme-lab") is None
    s.save_sdn_lock("acme-lab", {"token": TOKEN, "since": 5.0})
    assert s.sdn_lock("acme-lab") == {"token": TOKEN, "since": 5.0} and s.sdn_lock("lab2") is None
    s.save_sdn_lock("acme-lab", None)
    assert s.sdn_lock("acme-lab") is None
    for broken in ("", "[]", "{", '{"token": 5, "since": 1}', '{"since": 1}'):
        (tmp_path / "sdn-lock-acme-lab.json").write_text(broken)
        assert s.sdn_lock("acme-lab") == {"token": None, "since": 0}, broken  # it may be held
