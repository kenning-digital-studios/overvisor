# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 1: the independent re-review. The rows, as a real
Proxmox VE 9.3.1 answered them, through the three routes; and what the fix rounds' own tests do not notice."""
import pytest

from tests.test_fw01 import CLUSTER, Fw, data, paths
from tests.test_fw01_state import cluster, guest, node, r, view

D = "d" * 40
CIDR_ERROR = {"cidr": "value does not look like a valid IP address or CIDR network"}
Q = "/nodes/node2/qemu/218/firewall"


@pytest.fixture
def real(upstream):
    """As the real cluster answers: numbers are JSON numbers, a key without a value is absent, every row has a digest."""
    fw = upstream.override = Fw()
    rules = [
        {"pos": 0, "type": "in", "action": "ACCEPT", "enable": 1, "macro": "SSH", "source": "+management", "log": "nolog", "comment": "Admins", "digest": D},
        {"pos": 1, "type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "99999", "errors": {"dport": "invalid port '99999'"}, "digest": D},
        {"pos": 2, "type": "group", "action": "gone", "enable": 1, "digest": D},
        {"pos": 3, "type": "in", "action": "ACCEPT", "enable": 0, "source": "10.20.0.0/24", "ipversion": 4, "digest": D}]
    fw.paths |= {
        f"{CLUSTER}/options": {"digest": D, "enable": 0, "policy_in": "DROP"}, f"{CLUSTER}/rules": rules,
        f"{CLUSTER}/groups": [{"group": "web", "comment": "Web", "digest": D}], f"{CLUSTER}/groups/web": rules[:1],
        f"{CLUSTER}/aliases": [{"name": "mgmt", "cidr": "10.20.0.0/24", "comment": "Office", "ipversion": 4, "digest": D}],
        f"{CLUSTER}/ipset": [{"name": "management", "comment": "Admins", "digest": D}],
        f"{CLUSTER}/ipset/management": [{"cidr": "10.20.0.99", "comment": "Kiosk", "digest": D, "nomatch": 1},
                                        {"cidr": "999.1.1.1", "digest": D, "errors": CIDR_ERROR}],
        "/nodes/node2/firewall/options": {"digest": D}, f"{Q}/options": {"digest": D, "enable": 1}, f"{Q}/rules": rules}
    for unit in ("pve-firewall", "proxmox-firewall"):
        fw.paths[f"/nodes/node2/services/{unit}/state"] = {"state": "running", "active-state": "active", "unit-state": "enabled"}
    return fw


def test_what_a_real_cluster_answers_with_its_firewall_off(make, real, upstream):
    d = data(make().get("/api/v1/firewall"))
    assert d["errors"] == [] and d["cluster"]["enabled"] is False
    assert d["cluster"]["options"] == {"values": {"enable": False, "policy_in": "DROP", "policy_out": "ACCEPT", "policy_forward": None, "ebtables": None,
                                                  "log_ratelimit": None}, "set": ["enable", "policy_in"], "digest": D}
    rows = d["cluster"]["rules"]
    assert [x["why"] for x in rows] == [["cluster_off"], ["rule_error", "cluster_off"], ["cluster_off", "group_missing"], ["rule_off", "cluster_off"]]
    assert rows[1]["errors"] == {"dport": "invalid port '99999'"} and rows[1]["dport"] == "99999" and rows[2]["errors"] is None
    assert [x["ipversion"] for x in rows] == [None, None, None, 4] and {x["digest"] for x in rows} == {D}
    assert d["ipsets"][0]["entries"] == [{"cidr": "10.20.0.99", "nomatch": True, "comment": "Kiosk", "errors": None},
                                         {"cidr": "999.1.1.1", "nomatch": False, "comment": None, "errors": CIDR_ERROR}]
    n = next(x for x in d["nodes"] if x["node"] == "node2")
    assert (n["host_enabled"], n["backend"], n["services"], n["options"]["set"]) == (
        True, "iptables", {"pve_firewall": "running", "proxmox_firewall": "running"}, [])
    assert not [p for p in paths(upstream) if p.endswith("/refs")]  # phase 1 works out `used_by` itself


def test_the_same_cluster_with_its_firewall_on(make, real):
    real.paths[f"{CLUSTER}/options"] = {"digest": D, "enable": 1, "policy_in": "DROP"}
    c = make()
    assert [x["why"] for x in data(c.get("/api/v1/firewall"))["cluster"]["rules"]] == [[], ["rule_error"], ["group_missing"], ["rule_off"]]
    g = data(c.get("/api/v1/vms/node2/218/firewall"))
    assert (g["enabled"], g["state"]) == (True, "active") and [x["why"] for x in g["rules"]] == [[], ["rule_error"], ["group_missing"], ["rule_off"]]


def test_a_vnet_with_the_longest_name_is_read(make, real):
    """apidoc: up to 8 characters. A limit of 7 would make the whole list unread, and no other test notices it."""
    real.paths |= {"/cluster/sdn/vnets": [{"vnet": "vnet0001", "type": "vnet", "zone": "z"}], "/cluster/sdn/vnets/vnet0001/firewall/rules": []}
    d = data(make().get("/api/v1/firewall"))
    assert d["errors"] == [] and d["groups"][0]["used_by_partial"] is False


def test_a_reference_that_is_off_at_a_guest_nobody_could_read_leaves_the_group_open():
    v = view(cluster(groups={"web": [r()]}), [node()], [guest(101, rules=[r("group", "web", enable=0)]), guest(102) | {"rules": {"error": "timeout"}}])
    assert v["groups"][0]["rules"][0]["why"] == ["unknown"] and v["groups"][0]["used_by_partial"]
