# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 3: the example cluster the tests of the cluster's security groups, aliases and IP sets work on (test_fw03_*.py).

acme-lab with every node on iptables and every guest readable, and with these objects beside its own:

    groups    webservers     used by web1 (251, node1) and web2 (252, node5); backup-clients and `spare` (no rules) by nobody
    aliases   office         named by rule 1 of the cluster and rule 0 of node1; monitoring by rule 3 of the cluster (off) and rule 0 of node3
              partners       in the IP set suppliers; spare: nobody
    IP sets   management     Proxmox's own; suppliers: rule 2 of web1 names it; printers: empty, nobody"""
import pytest

from tests import pvemock
from tests.test_fw02_write import Lab, make_lab  # noqa: F401  (a fixture)

WEB1 = {"vmid": 251, "node": "node1", "name": "web1"}
WEB2 = {"vmid": 252, "node": "node5", "name": "web2"}


class ClusterLab(Lab):
    """Paths below /api/v1/firewall. `dc`: the cluster's objects; `state(guest)`: a guest's, as in phase 2."""

    def url(self, tail, guest=None):
        return f"/api/v1/firewall{tail}" if guest is None else super().url(tail, guest)

    def do(self, method, tail, body=None, guest=None):
        return super().do(method, tail, body, guest)

    def fire(self, guest=None, tail=""):
        self.clock.t += 700  # past every TTL: the installed versions are remembered the longest
        self.sign_in()
        r = self.c.get(self.url(tail, guest))
        assert r.status_code == 200, r.text
        return r.json()["data"]

    @property
    def dc(self):
        return self.fw.dc

    def digests(self, guest=None):
        if guest is not None:
            return super().digests(guest)
        first = lambda rows: pvemock.GuestFirewalls.digest(rows) if rows else None  # noqa: E731
        return {"groups": first(self.dc["groups"]), "aliases": first(self.dc["aliases"]), "ipsets": first(self.dc["ipsets"]),
                **{f"group:{g}": first(rows) for g, rows in self.dc["group_rules"].items()}, **{f"ipset:{n}": first(rows) for n, rows in self.dc["entries"].items()}}

    def state(self, guest="node1/251"):
        node, vmid = guest.split("/")
        return self.fw.state(node, "qemu", int(vmid))


def prepare(lab) -> ClusterLab:
    lab.__class__ = ClusterLab
    if lab.fw.dc is None:
        fw = lab.up.cluster.fw = lab.fw = pvemock.GuestFirewalls(cluster=True)
        fw.fixed["/nodes/node2/firewall/options"] = {"digest": "d" * 40}  # the example's nftables node
        fw.dc["groups"].insert(1, {"group": "spare", "comment": "Not used"})  # Proxmox lists them by name
        fw.dc["group_rules"]["spare"] = []
        fw.dc["aliases"] += [{"name": "partners", "cidr": "10.20.4.0/24"}, {"name": "spare", "cidr": "10.20.0.81"}]
        fw.dc["ipsets"].append({"name": "suppliers", "comment": "Suppliers"})
        fw.dc["entries"]["suppliers"] = [{"cidr": "10.20.0.68"}, {"cidr": "10.20.5.0/24", "comment": "Second"}, {"cidr": "2001:db8::68", "nomatch": 1}, {"cidr": "dc/partners"}]
        lab.state()["rules"].append({"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "8443", "source": "+dc/suppliers"})
    return lab


@pytest.fixture
def make_dc(make_lab, monkeypatch):  # noqa: F811
    monkeypatch.setattr(pvemock, "FW_UNREADABLE", set())
    return lambda **kw: prepare(make_lab(**kw))


@pytest.fixture
def dc(make_dc):
    return make_dc()
