# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: what the nodes serve to each other as storage, and migrations without encryption. The rows are those of Proxmox's /storage and
cluster/options; app/fwaround.py says what a node serves, app/fweval.py whether it gets in, and the slow model of tests/fwevalmodel.py is asked too."""
import copy
import ipaddress

import pytest

from app import fwaround
from tests import fwevallab as lab
from tests import fwevalmodel as model
from tests import test_fw04_around as facts

rule = lab.rule
NFS = {"storage": "nas3", "type": "nfs", "server": "10.20.0.3", "options": "vers=4.2"}
WIDE = ["10.20.0.{}/24", "10.20.7.{}/24"]


@pytest.fixture(params=[False, True], ids=["iptables", "nftables"])
def nft(request):
    return request.param


def world(nft, *storages, rules=(), nets=None, **more):
    w = lab.world(4, nft, rules=list(rules), storages=list(storages), **more)
    for i, n in enumerate(lab.NODES, 1):
        if nets:
            w["nodes"][n]["nets"] = [x.format(i) for x in nets]
    return w


def said(w, check="served"):
    """{node: verdict} without those that pass. Where the verdict is certain the model agrees."""
    rows = lab.judge(w)
    for n in w["nodes"]:
        lost, row = model.check(w, n, check), rows[(n, check, None)]
        assert row["verdict"] == "unknown" or (lost is None) == (row["verdict"] == "pass"), (row, lost)
        assert not (row["verdict"] == "unknown" and lost is None and not (model.served if check == "served" else model.moves)(w, n)), row
    return {n: rows[(n, check, None)]["verdict"] for n in w["nodes"] if rows[(n, check, None)]["verdict"] != "pass"}


def detail(w, node="node3", check="served"):
    return lab.judge(w)[(node, check, None)]["detail"]


def let(ports, source="10.20.0.0/24", **kw):
    return rule("in", "ACCEPT", **({"proto": "tcp", "dport": ports} if ports else {}), source=source, **kw)


# ---- what was seen on the test cluster ----

def test_the_storage_that_was_cut_off(nft):
    w = world(nft, NFS)
    assert said(w) == {"node3": "blocked"}
    assert detail(w) == ("The NFS storage nas3, which node3 serves to node1, node2. Tcp 2049 from 10.20.0.1 to 10.20.0.2 to 10.20.0.3 is not let through: the cluster's policy_in DROP. "
                         "Add the rule IN ACCEPT -p tcp -dport 2049 for these sources.")
    assert said(world(nft, NFS, rules=[let("2049")])) == {}
    assert said(world(nft, NFS, options={"enable": 0})) == {} and said(world(nft, NFS, options={"enable": 1, "policy_in": "ACCEPT"})) == {}


def test_a_rule_for_some_of_them(nft):
    w = world(nft, NFS, rules=[let("2049", "10.20.0.1")])
    assert said(w) == {"node3": "blocked"} and "from 10.20.0.2 to 10.20.0.3" in detail(w)


def test_a_drop_above_the_rule(nft):
    w = world(nft, NFS, rules=[rule("in", "DROP", proto="tcp", dport="2000:2100", source="10.20.0.2"), let("2049")])
    assert said(w) == {"node3": "blocked"} and lab.judge(w)[("node3", "served", None)]["by"] == {"level": "cluster", "pos": 0}


# ---- which storage needs which door ----

PORTS = [
    ({"type": "nfs", "server": "10.20.0.3", "options": "vers=4.2"}, "2049"),
    ({"type": "nfs", "server": "10.20.0.3", "options": "soft,nfsvers=4"}, "2049"),
    ({"type": "nfs", "server": "10.20.0.3", "options": "vers=4.1,port=2050"}, "2050"),
    ({"type": "cifs", "server": "10.20.0.3"}, "445"),
    ({"type": "cifs", "server": "10.20.0.3", "options": "port=1445"}, "1445"),
    ({"type": "iscsi", "portal": "10.20.0.3"}, "3260"),
    ({"type": "iscsidirect", "portal": "10.20.0.3:3261"}, "3261"),
    ({"type": "zfs", "portal": "10.20.0.3"}, "22,3260"),
    ({"type": "pbs", "server": "10.20.0.3"}, "8007"),
    ({"type": "pbs", "server": "10.20.0.3", "port": 8017}, "8017"),
]


@pytest.mark.parametrize("storage, ports", PORTS)
def test_the_ports_of_a_type(nft, storage, ports):
    s = {"storage": "store1", **storage}
    assert said(world(nft, s)) == {"node3": "blocked"} and said(world(nft, s, rules=[let(ports)])) == {}
    last = int(ports.split(",")[-1])
    assert said(world(nft, s, rules=[let(f"{last + 1}:65535"), let(f"1:{last - 1}")])) == {"node3": "blocked"}


@pytest.mark.parametrize("options", [None, "vers=3", "soft", "nfsvers=3", "v4.2", "vers=4.2,proto=udp", "vers=4.2,port=0", "vers=4.2,port=x", "vers=4,vers=3"])
def test_nfs_whose_ports_are_not_fixed(nft, options):
    """Only everything is enough. Proxmox asks `showmount` whether such a storage is online, and that asks a port that is another after every start."""
    s = {**NFS, "options": options}
    w = world(nft, s, rules=[let("111,2049")])
    assert lab.judge(w)[("node3", "served", None)]["verdict"] == "unknown" and "without ports" in detail(w)
    assert lab.judge(world(nft, s, rules=[let(None)]))[("node3", "served", None)]["verdict"] == "pass"


@pytest.mark.parametrize("portal", ["10.20.0.3:x", "10.20.0.3:0", "10.20.0.3:70000", "10.20.0.3:3260:1"])
def test_a_portal_that_cannot_be_read(nft, portal):
    assert fwaround.ports_of({"type": "iscsi", "portal": portal})[1] == ()


def test_another_type(nft):
    for s in ({"type": "drbd", "server": "10.20.0.3"}, {"type": "linstor", "controller": "10.20.0.3,10.20.0.9"}, {"type": "esxi", "server": "10.20.0.3"}):
        w = world(nft, {"storage": "store1", **s})
        assert lab.judge(w)[("node3", "served", None)]["verdict"] == "unknown" and "Which ports this type uses is not known here" in detail(w)
        assert lab.judge(w)[("node1", "served", None)]["verdict"] == "pass"
    assert said(world(nft, {"storage": "store1", "type": "esxi", "server": "10.20.0.99"})) == {}
    rows = lab.judge(world(nft, {"storage": "store1", "type": "drbd", "resource": "r0"}))
    assert {rows[(n, "served", None)]["verdict"] for n in lab.NODES} == {"unknown"}  # it does not say where it is


def test_what_is_nobodys_here(nft):
    for s in ({**NFS, "server": "10.20.0.99"}, {"storage": "local", "type": "dir", "path": "/var/lib/vz"}, {"storage": "vg", "type": "lvm", "vgname": "vg", "shared": 1}, {**NFS, "server": "127.0.0.1"},
              {**NFS, "server": "localhost"}):
        assert not any(fwaround.served([s], lab.places(world(nft))).values()), s
    assert detail(world(nft, {**NFS, "server": "10.20.0.99"})) == "No storage in Proxmox's list is on an address of node3."


# ---- who uses it ----

def test_only_where_it_is_on(nft):
    assert said(world(nft, {**NFS, "nodes": "node3"})) == {} and said(world(nft, {**NFS, "disable": 1})) == {}
    w = world(nft, {**NFS, "nodes": "node2,node3"})
    assert said(w) == {"node3": "blocked"} and "serves to node2." in detail(w)


def test_an_lvm_that_lies_on_it(nft):
    """Proxmox logs in to the target for the LVM, whether or not the iSCSI storage is on there."""
    target = {"storage": "san", "type": "iscsi", "portal": "10.20.0.3", "nodes": "node3"}
    assert said(world(nft, target)) == {}
    assert said(world(nft, target, {"storage": "vg", "type": "lvm", "base": "san:0.0.1.scsi-1", "nodes": "node1"})) == {"node3": "blocked"}


def test_two_storages(nft):
    w = world(nft, NFS, {"storage": "smb3", "type": "cifs", "server": "10.20.0.3"})
    assert detail(w).endswith("The same is true of: The SMB storage smb3, which node3 serves to node1, node2.")
    assert said({**w, "rules": [let("2049")]}) == said({**w, "rules": [let("445")]}) == {"node3": "blocked"} and said({**w, "rules": [let("445,2049")]}) == {}


# ---- from where to where ----

def test_the_address_in_the_storages_network_counts(nft):
    s = {**NFS, "server": "10.20.7.3"}
    assert said(world(nft, s, nets=WIDE, rules=[let("2049", "10.20.7.0/24")])) == {}
    assert said(world(nft, s, nets=WIDE, rules=[let("2049", "10.20.0.0/24")])) == {"node3": "blocked"}


def test_no_network_in_common(nft):
    """Over a gateway: which address it uses then is not known, so all of them must get in."""
    w = world(nft, {**NFS, "server": "10.20.99.3"}, nets=WIDE)
    w["nodes"]["node3"]["nets"].append("10.20.99.3/24")
    w["rules"] = [let("2049", "10.20.0.0/24")]
    assert said(w) == {"node3": "blocked"}
    w["rules"] = [let("2049", "10.20.0.0/21")]
    assert said(w) == {}


def test_a_name_may_be_any_node(nft):
    s = {**NFS, "server": "nas.acme.example"}
    rows = lab.judge(world(nft, s))
    assert {rows[(n, "served", None)]["verdict"] for n in lab.NODES} == {"unknown"} and "may serve to node2, node3" in rows[("node1", "served", None)]["detail"]
    assert said(world(nft, s, rules=[let("2049")])) == {}


def place(*nets, all_=(), dynamic=()):
    up = [ipaddress.ip_interface(n) for n in nets]
    return fwaround.Place(up, {*(i.ip for i in up), *map(ipaddress.ip_address, all_)}, set(dynamic))


def test_an_address_that_may_be_a_nodes():
    """node2 has an address from DHCP."""
    at = {"node1": place("10.20.0.1/24"), "node2": place("10.20.0.2/24", dynamic=[4])}
    got = fwaround.served([{**NFS, "server": "10.20.0.99"}], at)
    assert got["node1"] == [] and [(f.to, f.sources) for f in got["node2"]] == [(None, ("10.20.0.1",))] and "that Proxmox does not know" in got["node2"][0].doubt
    assert fwaround.served([{**NFS, "server": "10.20.0.1"}], at)["node2"] == []


def test_a_client_that_was_not_read():
    at = {"node1": place("10.20.0.1/24"), "node2": None, "node3": place("10.20.0.3/24")}
    got = fwaround.served([NFS], at)
    assert "node2" not in got and got["node3"][0].sources == ()  # then the evaluator says unknown


def test_an_address_on_an_interface_that_is_down():
    got = fwaround.served([{**NFS, "server": "10.20.7.3"}], {"node1": place("10.20.0.1/24"), "node3": place("10.20.0.3/24", all_=["10.20.7.3"])})
    assert got["node3"][0].to == "10.20.7.3"


# ---- Ceph ----

CEPH = "3300,6789,6800:7300"


@pytest.mark.parametrize("s", [{"type": "rbd", "pool": "vm"}, {"type": "cephfs"}, {"type": "rbd", "monhost": "10.20.0.1 10.20.0.2"}, {"type": "rbd", "disable": 1}, {"type": "rbd", "nodes": "node1"}])
def test_ceph_on_these_nodes(nft, s):
    """Its daemons speak to each other whether or not this storage is on."""
    w = world(nft, {"storage": "pool1", **s}, nets=WIDE)
    assert said(w) == {n: "blocked" for n in lab.NODES} and f"-dport {CEPH}" in detail(w)
    assert said({**w, "rules": [let(CEPH)]}) == {n: "blocked" for n in lab.NODES}  # not on the second network
    assert said({**w, "rules": [let(CEPH), let(CEPH, "10.20.7.0/24")]}) == {}
    assert said({**w, "rules": [let("3300,6789,6800:6999", "10.20.0.0/21"), let("7000:7300", "10.20.0.0/21")]}) == {}
    assert said({**w, "rules": [let("3300,6789,6800:6999", "10.20.0.0/21"), let("7001:7300", "10.20.0.0/21")]}) == {n: "blocked" for n in lab.NODES}


def test_ceph_somewhere_else(nft):
    assert said(world(nft, {"storage": "pool1", "type": "rbd", "monhost": "10.20.0.97,10.20.0.98"})) == {}
    rows = lab.judge(world(nft, {"storage": "pool1", "type": "rbd", "monhost": "nas.acme.example"}))
    assert {rows[(n, "served", None)]["verdict"] for n in lab.NODES} == {"unknown"}


def test_ceph_on_nodes_without_a_network_in_common():
    got = fwaround.served([{"storage": "pool1", "type": "rbd"}], {"node1": place("10.20.0.1/24"), "node2": place("10.20.8.2/24"), "node3": place("10.20.0.3/24")})
    assert [(f.sources, f.to) for f in got["node1"]] == [(("10.20.0.3",), "10.20.0.1"), ((), None)]


# ---- migrations ----

def test_migrations_without_encryption(nft):
    """iptables lets the set `management` in for them, nftables does not."""
    w = world(nft, datacenter={"migration": {"type": "insecure"}})
    assert said(w, "peers_migration") == ({n: "blocked" for n in lab.NODES} if nft else {})
    assert said({**w, "rules": [let("60000:60050")]}, "peers_migration") == {}
    assert said({**w, "rules": [rule("in", "DROP", proto="tcp", dport="60010")]}, "peers_migration") == {n: "blocked" for n in lab.NODES}
    assert said(world(nft, datacenter={"migration": {"type": "secure"}}), "peers_migration") == said(world(nft), "peers_migration") == {}


def test_migrations_in_a_network_of_their_own(nft):
    w = world(nft, nets=WIDE, datacenter={"migration": {"type": "insecure", "network": "10.20.7.0/24"}})
    assert said(w, "peers_migration") == {n: "blocked" for n in lab.NODES}
    assert said({**w, "rules": [let("60000:60050", "10.20.7.0/24")]}, "peers_migration") == {}
    w["datacenter"] = {"migration": {"type": "secure"}, "replication": {"type": "insecure", "network": "10.20.7.0/24"}}
    assert said(w, "peers_migration") == {n: "blocked" for n in lab.NODES} and "Replications to node3" in detail(w, check="peers_migration")


@pytest.mark.parametrize("options", [None, "x", {"migration": {"type": "other"}}, {"migration": {"type": "insecure", "network": "x"}}])
def test_migrations_of_which_nothing_is_known(options):
    assert fwaround.migration(options, {"node1": place("10.20.0.1/24"), "node2": place("10.20.0.2/24")}, {}) == {}


def test_the_forms_of_the_option():
    at, own = {"node1": place("10.20.0.1/24"), "node2": place("10.20.0.2/24")}, {"node1": ["10.20.0.1"], "node2": ["10.20.0.2"]}
    for value in ("insecure", "type=insecure", {"type": "insecure"}):
        assert [f.to for f in fwaround.migration({"migration": value}, at, own)["node1"]] == ["10.20.0.1"], value
    assert fwaround.migration({"migration_unsecure": 1}, at, own)["node1"] and fwaround.migration({}, at, own) == {"node1": [], "node2": []}
    for odd in ("type=plain", "type=unsecure", "type=Insecure"):  # Proxmox has two words, any other is not known
        assert fwaround.migration({"migration": odd}, at, own) == {} == fwaround.migration({"replication": odd}, at, own)
    assert fwaround.migration({"migration": "insecure,network=10.20.9.0/24"}, at, own)["node1"][0].sources == ()  # no node is in it


# ---- the facts from what Proxmox answers ----

def test_the_facts():
    got = facts.around(storages=[{**NFS, "server": "10.20.7.22"}], options={"migration": {"type": "insecure"}}).around
    assert got.served["node1"] == [] and [(f.to, f.sources, f.ports) for f in got.served["node2"]] == [("10.20.7.22", ("10.20.7.21",), ((2049, 2049),))]
    assert [(f.to, f.sources) for f in got.migration["node1"]] == [("10.20.0.21", ("10.20.0.22",))]


@pytest.mark.parametrize("storages", [None, {}, ["x"], [{"type": "nfs"}], [{"storage": "nas3"}]])
def test_a_list_that_cannot_be_read(storages):
    assert facts.around(storages=storages).around.served == {}
    row = lab.judge(world(False), served={})[("node1", "served", None)]
    assert (row["verdict"], row["detail"]) == ("unknown", "It could not be read which storages node1 serves to the other nodes.")


def test_a_node_whose_network_was_not_read():
    nets = {"node1": None, "node2": facts.net("10.20.0.22/24")}
    got = facts.around(storages=[{**NFS, "server": "10.20.0.22"}], networks=nets, endpoints=("https://10.20.0.22:8006",)).around
    assert set(got.served) == {"node2"} and got.served["node2"][0].sources == ()


def test_an_address_that_only_corosync_knows():
    """Proxmox's list of interfaces leaves out `lo` and what a file in interfaces.d has."""
    rings = [{**r, "ring1_addr": f"10.20.99.2{i}"} for i, r in enumerate(facts.RINGS, 1)]
    got = facts.around(corosync=rings, storages=[{**NFS, "server": "10.20.99.22"}]).around
    assert [f.to for f in got.served["node2"]] == ["10.20.99.22"]


def test_nothing_is_changed_in_what_was_read():
    s = [copy.deepcopy(NFS)]
    fwaround.served(s, {"node1": place("10.20.0.1/24"), "node3": place("10.20.0.3/24")})
    assert s == [NFS]
