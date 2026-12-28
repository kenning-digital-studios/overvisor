# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: the example cluster for changing the cluster's rules, `policy_in` and `enable` (test_fw04_*.py): that of tests/fwlab.py, set up so that every
door of the evaluator is open with its firewall on.

    firewall_guard   console_sources 10.20.0.50, admin_sources 10.20.9.0/28, console_guest "outside"
    corosync         one link on the nodes' addresses 10.20.0.21 to 10.20.0.25, port 5405
    rules            0 SSH from +dc/management, 1 tcp 8006 from dc/office, 2 a forward rule, 3 off, 4 names an alias that does not exist

`shut`: the example with one door closed, as somebody may have left it in Proxmox: office is another network, and rule 0 of the cluster drops the admins' SSH."""
import ipaddress

import pytest

from app import fwwrite
from tests import pvemock
from tests.fwlab import ClusterLab, prepare
from tests.test_fw02_write import make_lab  # noqa: F401  (a fixture)

NODES = ["node1", "node2", "node3", "node4", "node5"]
ADMINS = "10.20.9.0/28"


class DoorLab(ClusterLab):
    def digests(self, guest=None):
        if guest is not None:
            return super().digests(guest)
        d = pvemock.GuestFirewalls.digest
        return {**super().digests(), "rules": d(self.dc["rules"]) if self.dc["rules"] else None, "options": d([self.dc["options"]])}

    def cut(self, *nodes, quorate=1):
        """From now on these nodes are silent, and the others call them offline."""
        for n in nodes:
            self.up.broken[f"https://10.20.0.{20 + int(n[-1])}:8006"] = "connect"
        status = [{**r, **({"quorate": quorate} if r["type"] == "cluster" else {"online": int(r["name"] not in nodes)})} for r in pvemock.load("cluster_status")]
        self.paths["/cluster/status"] = status

    def heal(self):
        self.up.broken.clear()
        self.paths.pop("/cluster/status", None)

    def watch(self):
        r = self.c.get(self.url("/watch"))
        assert r.status_code == 200, r.text
        return r.json()["data"]["watch"]


def shut(lab):
    lab.dc["rules"].insert(0, {"type": "in", "action": "DROP", "enable": 1, "proto": "tcp", "dport": "22", "source": ADMINS})
    return lab


@pytest.fixture
def make_doors(make_lab, monkeypatch):  # noqa: F811
    monkeypatch.setattr(pvemock, "FW_UNREADABLE", set())

    def make(admins=(ADMINS,), console_guest="outside", **kw):
        lab = make_lab(console_guest=console_guest, admin_sources=admins, **kw)
        prepare(lab).__class__ = DoorLab
        monkeypatch.setattr(fwwrite, "own_addresses", lambda endpoints: {ipaddress.ip_address("10.20.0.50")})
        return lab
    return make


@pytest.fixture
def doors(make_doors):
    return make_doors()

