# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: the evaluator's facts (app/fwaround.py). What is missing or contradicts itself is left out, and then the evaluator says `unknown`."""
import copy
import ipaddress

import pytest

from app import fwaround, fweval, fwguard

NAMES = ["node1", "node2"]
STATUS = [{"type": "cluster", "name": "acme-lab", "quorate": 1}, *({"type": "node", "name": f"node{i}", "ip": f"10.20.0.2{i}", "online": 1} for i in (1, 2))]
RINGS = [{"name": f"node{i}", "node": f"node{i}", "nodeid": str(i), "ring0_addr": f"10.20.0.2{i}"} for i in (1, 2)]
TOTEM = {"cluster_name": "acme-lab", "interface": {"0": {"linknumber": "0"}}, "version": "2"}

REFS = [{"type": "alias", "scope": "dc", "name": "office", "ref": "dc/office"}, {"type": "ipset", "scope": "dc", "name": "management", "ref": "+dc/management"},
        {"type": "ipset", "scope": "sdn", "name": "lab1-all", "ref": "+sdn/lab1-all"}]


def net(*cidrs, active=1):
    rows = [{"iface": f"vmbr{i}", "type": "bridge", "active": active, "autostart": 1, "method": "static", "method6": "manual", "address": c.split("/")[0], "netmask": c.split("/")[1], "cidr": c,
             "bridge_ports": f"eno{i}"} for i, c in enumerate(cidrs)]
    return rows, None


def around(**over):
    kw = {"names": NAMES, "status": STATUS, "networks": {f"node{i}": net(f"10.20.0.2{i}/24", f"10.20.7.2{i}/24") for i in (1, 2)}, "versions": {}, "no_nftables": set(), "totem": TOTEM,
          "corosync": RINGS, "options": {}, "vnets": {}, "refs": REFS, "storages": [], "endpoints": ("https://10.20.0.21:8006",), "own": {ipaddress.ip_address("10.20.0.50")}, "sources": (fwguard.network("10.20.9.5"),),
          "admins": (fwguard.network("10.20.9.0/28"),), "overvisor": "outside", **over}
    return fwaround.around(**copy.deepcopy(kw))


def test_all_is_there():
    got = around()
    a = got.around
    assert a.addresses == {"node1": ["10.20.0.21"], "node2": ["10.20.0.22"]} and a.local_network == {n: ["10.20.0.0/24"] for n in NAMES}
    assert a.links == [fweval.Link(0, 5405, {"node1": "10.20.0.21", "node2": "10.20.0.22"})] and [str(n) for n in a.console] == ["10.20.9.5/32", "10.20.0.50/32"]
    assert (got.name, got.online, got.unclear, [str(n) for n in a.admins], a.overvisor) == ("acme-lab", NAMES, None, ["10.20.9.0/28"], "outside")


def test_the_other_addresses_of_a_node():
    """Where clusters.json has it, and in the network for migrations."""
    a = around(endpoints=("https://10.20.7.21:8006",), options={"migration": {"type": "secure", "network": "10.20.7.0/24"}}).around
    assert a.addresses == {"node1": ["10.20.0.21", "10.20.7.21"], "node2": ["10.20.0.22", "10.20.7.22"]}


@pytest.mark.parametrize("over", [{"networks": {"node1": None, "node2": net("10.20.0.22/24")}}, {"networks": {"node1": net("10.20.0.99/24"), "node2": net("10.20.0.22/24")}},
                                  {"networks": {"node1": net("10.20.0.21/24", active=0), "node2": net("10.20.0.22/24")}}, {"networks": {"node2": net("10.20.0.22/24")}},
                                  {"networks": {"node1": ("nonsense", None), "node2": net("10.20.0.22/24")}}, {"networks": {"node1": ([{"iface": 3}], None), "node2": net("10.20.0.22/24")}},
                                  {"status": [STATUS[0], STATUS[2]]}, {"status": [STATUS[0], {**STATUS[1], "ip": None}, STATUS[2]]}, {"status": [STATUS[0], {**STATUS[1], "ip": "node1"}, STATUS[2]]}])
def test_an_address_that_is_not_sure(over):
    a = around(endpoints=("https://10.20.0.22:8006",), **over).around
    assert a.addresses == {"node2": ["10.20.0.22"]} and set(a.local_network) == {"node2"}


def test_nothing_was_read():
    got = around(status=None, networks={}, totem=None, corosync=None, options=None)
    assert (got.around.addresses, got.around.local_network, got.around.links, got.name, got.online) == ({}, {}, None, None, [])


def test_the_network_for_migrations_is_not_sure():
    """Not read, or a node has no address in it: then nobody knows from where the others come."""
    for options in (None, {"migration": {"type": "secure", "network": "10.20.99.0/24"}}, {"migration": {"type": "secure", "network": "nonsense"}}):
        assert around(options=options).around.addresses == {}, options


def test_two_interfaces_in_the_same_network():
    a = around(networks={"node1": net("10.20.0.21/24", "10.20.0.121/16"), "node2": net("10.20.0.22/24")}).around
    assert "node1" in a.addresses and a.local_network == {"node2": ["10.20.0.0/24"]}


@pytest.mark.parametrize("over", [{"totem": {**TOTEM, "transport": "udpu"}}, {"totem": None}, {"totem": []}, {"corosync": None}, {"corosync": RINGS[:1]}, {"corosync": [*RINGS, {"name": "node9", "ring0_addr": "10.20.0.29"}]},
                                  {"corosync": [RINGS[0], RINGS[0]]}, {"totem": {**TOTEM, "interface": ["0"]}}, {"totem": {**TOTEM, "interface": {"0": "x"}}}, {"corosync": []}, {"corosync": ["node1", "node2"]}])
def test_links_that_are_not_known(over):
    assert around(**over).around.links is None


def test_the_ports_of_the_links():
    rings = [{**r, "ring3_addr": f"10.20.7.2{i}"} for i, r in enumerate(RINGS, 1)]
    port = lambda more: [(x.number, x.port) for x in around(corosync=rings, totem={**TOTEM, "interface": {"0": {"linknumber": "0"}, "3": {"linknumber": "3", **more}}}).around.links]  # noqa: E731
    assert port({}) == [(0, 5405), (3, 5408)] and port({"mcastport": "5500"}) == [(0, 5405), (3, 5500)]
    assert port({"mcastport": "x"}) == port({"mcastport": "0"}) == port({"knet_transport": "sctp"}) == [(0, 5405), (3, None)]
    rings[1].pop("ring3_addr")
    assert around(corosync=rings).around.links[1].addresses == {"node1": "10.20.7.21", "node2": None}


@pytest.mark.parametrize("endpoints, odd", [(("https://pve.example.invalid:8006",), "pve.example.invalid"), (("https://10.20.0.21:8006", "https://10.20.99.1:8006"), "10.20.99.1")])
def test_an_endpoint_that_is_no_nodes(endpoints, odd):
    """A name, or a proxy: from where it reaches the nodes is not known."""
    got = around(endpoints=endpoints)
    assert got.unclear["check"] == "endpoint_unclear" and odd in got.unclear["reason"] and got.around.console == ()


def test_the_sources_are_not_known():
    assert around(own=None).around.console == () and around(sources=()).around.console == ()


def test_the_sets_of_sdn():
    """On iptables one of them takes the place of the cluster's set with the same name."""
    assert around().around.sdn_sets == {"lab1-all"} and around(refs=[]).around.sdn_sets == set()
    for odd in (None, {}, ["x"], [{**REFS[2], "name": None}], [{**REFS[2], "scope": None}], [{**REFS[2], "type": None}]):
        assert around(refs=odd).around.sdn_sets is None, odd


def test_nothing_of_it_is_from_the_pages_cache():
    """Every fact of a write is asked for again."""
    import inspect
    src = inspect.getsource(fwaround)
    assert "cached" not in src.replace("pages' cache", "") and "cache" not in inspect.getsource(fwaround.read)
