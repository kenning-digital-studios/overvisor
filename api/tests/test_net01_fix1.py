# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 1, fix round 1: the decisions on the review, beside the reviewer's own tests (test_net01_review.py)."""
import copy
import random

import pytest

from app import netdiff
from app.netstate import answer
from app.redact import redact_text
from tests.test_net01 import URL, data, ifaces, net, nodes  # noqa: F401  (net is a fixture)
from tests.test_net01_carry import nic
from tests.test_net01_diff import hunk
from tests.test_net01_review import LAN, MAIN, SAN, SDN, VNETS, ZONE, at, eth, guest, row
from tests.test_net01_review_model import NODE, Model, network, said


def whole(rows, changes=None, ends=("https://10.20.0.21:8006",), **over):
    reads = {"status": [{"type": "cluster", "name": "acme-lab"}, {"type": "node", "name": NODE, "ip": "10.20.0.21", "online": 1}], "resources": [],
             "corosync": [{"node": NODE, "ring0_addr": "10.20.0.21"}], "options": {}, "storage": [], "zones": [], "vnets": [], "guests": []} | over
    return answer({k: {"data": v} for k, v in reads.items()}, {NODE: {"data": rows, "changes": changes}}, list(ends))["nodes"][0]


def chips(rows, name, what=None, **over):
    return [(c["what"], c["detail"], c["how"], c["after"]) for c in ifaces(whole(rows, **over))[name]["carries"] if what in (None, c["what"])]


NAS = {"storage": "nas", "type": "nfs", "server": "10.20.30.21"}


# ---- who serves a storage ----

@pytest.mark.parametrize("over", [{"nodes": "node2,node3"}, {}, {"disable": 1}], ids=["for-the-others", "here-too", "disabled"])
@pytest.mark.parametrize("s, what", [(NAS, "storage"), ({"storage": "nas", "type": "pbs", "server": "10.20.30.21"}, "backup"),
                                     ({"storage": "nas", "type": "iscsi", "portal": "10.20.30.21:3260"}, "storage"),
                                     ({"storage": "nas", "type": "rbd", "monhost": "10.20.30.22 10.20.30.21"}, "storage")], ids=["nfs", "pbs", "iscsi", "ceph"])
def test_the_node_that_serves_a_storage_carries_it(s, what, over):
    assert (what, "nas, 10.20.30.21", "serves", False) in chips([*LAN, SAN], "eno2", storage=[{**s, **over}])
    assert [c for c in chips([*LAN, SAN], "eno1", what, storage=[{**NAS, **over}]) if c[2] == "serves"] == []


def test_a_container_that_serves_a_storage():
    """A container's address is in its configuration; a VM's is not in anything that is read here."""
    box = {**nic(311, "name=eth0,bridge=vmbr0,ip=10.20.0.34/24", type_="lxc"), "node": NODE}
    got = chips(LAN, "eno1", "backup", guests=[box], storage=[{"storage": "backup-a", "type": "pbs", "server": "10.20.0.34", "nodes": "node2"}])
    assert got == [("backup", "backup-a, 10.20.0.34", "serves", False)]


# ---- further paths of an iSCSI storage ----

ISCSI = {"storage": "san-iscsi", "type": "iscsi", "portal": "10.20.30.32"}
PATH = ("unknown", "storage san-iscsi: may carry another path of the iSCSI storage san-iscsi", "not_told", False)


def test_every_interface_with_an_address_may_be_another_path_also_one_with_a_known_role():
    rows = [*LAN, SAN, eth("eno3", active=0), eth("eno4", method="dhcp"), eth("eno5", **at("10.20.31.21/24"))]
    for name in ("vmbr0", "eno1", "eno2", "eno4", "eno5"):  # eno1 below vmbr0
        assert PATH in chips(rows, name, storage=[ISCSI]), name
    assert chips(rows, "eno3", storage=[ISCSI]) == []
    for off in ({"disable": 1}, {"nodes": "node2"}):
        assert PATH not in chips(rows, "eno5", storage=[{**ISCSI, **off}])


def test_an_lvm_on_an_iscsi_storage_uses_its_portal_and_its_further_paths():
    lvm = {"storage": "san-vm", "type": "lvm", "shared": 1, "base": "san-iscsi:0.0.2.scsi-1", "vgname": "san"}
    got = chips([*LAN, SAN], "eno2", storage=[{**ISCSI, "disable": 1}, lvm])
    assert ("storage", "san-vm, 10.20.30.32", "subnet", False) in got and PATH in got
    assert any("san-vm" in d for _, d, _, _ in chips([*LAN, SAN], "eno2", "unknown", storage=[lvm]))  # its base is not listed


def test_a_local_storage_is_no_reason_for_unknown():
    assert chips([*LAN, SAN], "eno2", storage=[{"storage": "local", "type": "dir"}, {"storage": "l2", "type": "lvmthin", "shared": 0}]) == []


# ---- running and waiting values are never mixed ----

def test_a_bridge_that_a_zone_will_use_is_staged_with_the_guests_of_its_vnet():
    rows = [*SDN, eth("eno4"), row("vmbr2", "bridge", bridge_ports="eno4")]
    over = dict(zones=[{**ZONE, "state": "changed", "pending": {"bridge": "vmbr2"}}], vnets=VNETS, guests=guest("virtio=A,bridge=staff"))
    assert {(w, h, a) for w, _, h, a in chips(rows, "eno3", **over)} == {("guests", "config", False), ("sdn", "config", False)}
    assert {(w, h, a) for w, _, h, a in chips(rows, "eno4", **over)} == {("guests", "staged", True), ("sdn", "staged", True)}


def test_a_zone_that_will_run_here_too():
    over = dict(zones=[{**ZONE, "nodes": "node2", "state": "changed", "pending": {"nodes": f"node2,{NODE}"}}], vnets=VNETS)
    rows = [r for r in SDN if r["iface"] != "staff"]
    assert chips(rows, "eno3", **over) == [("sdn", "zone office (VNet staff)", "staged", True)]


def test_a_zone_that_will_be_deleted_runs_until_then():
    got = whole(SDN, zones=[{**ZONE, "state": "deleted"}], vnets=[{**VNETS[0], "state": "deleted"}], guests=guest("virtio=A,bridge=staff"))
    now = {n: {c["what"] for c in i["carries"] if not c["after"]} for n, i in ifaces(got).items()}
    assert now["eno3"] == {"guests", "sdn"} and now["staff"] == {"guests", "sdn"}


def test_a_limit_that_is_taken_away_waits_as_the_word_deleted():
    """After the apply the zone runs on every node, so here it is a use that waits; the word itself is no node and no bridge."""
    zone = {**ZONE, "nodes": "node2", "state": "changed", "pending": {"nodes": "deleted"}}
    rows = [r for r in SDN if r["iface"] != "staff"]
    assert chips(rows, "eno3", zones=[zone], vnets=VNETS) == [("sdn", "zone office (VNet staff)", "staged", True)]
    # on the node where it runs now, nothing waits
    assert chips(SDN, "eno3", zones=[{**zone, "nodes": NODE}], vnets=VNETS) == [("sdn", "zone office (VNet staff)", "config", False)]
    gone = whole(rows, zones=[{**ZONE, "state": "changed", "pending": {"bridge": "deleted"}}], vnets=VNETS)
    assert "deleted" not in repr(gone) and ("sdn", False) in {(c["what"], c["after"]) for c in ifaces(gone)["eno3"]["carries"]}


def test_a_new_vnet_has_its_zone_only_in_what_waits():
    vnets = [*VNETS, {"vnet": "guest1", "type": "vnet", "state": "new", "pending": {"zone": "office", "tag": 11}}]
    got = chips(SDN, "eno3", zones=[ZONE], vnets=vnets)
    assert got == [("sdn", "zone office (VNet staff)", "config", False), ("sdn", "zone office (VNets guest1, staff)", "staged", True)]
    new = {"zone": "lab", "type": "vlan", "state": "new", "pending": {"bridge": "vmbr1"}}
    assert ("sdn", "zone lab", "staged", True) in chips(SDN, "eno3", zones=[ZONE, new], vnets=VNETS)


def test_a_deleted_object_keeps_its_running_values():
    """`pending` is {} then."""
    over = dict(zones=[{**ZONE, "state": "deleted", "pending": {}}], vnets=[{**VNETS[0], "state": "deleted", "pending": {}}])
    assert ("sdn", "zone office (VNet staff)", "config", False) in chips(SDN, "eno3", **over)


# ---- the page's point 4: an unknown that is only true once the change is applied ----

def test_an_unknown_of_the_staged_state_says_so():
    rows = [eth("eno1"), row("vmbr0", "bridge", bridge_ports="eno1", **at("10.20.0.61/24", gateway="10.20.0.1"))]
    changes = hunk(" iface vmbr0 inet static", "-\taddress 10.20.0.21/24", "+\taddress 10.20.0.61/24", " \tgateway 10.20.0.1", " \tbridge-ports eno1", " ")
    got = ifaces(whole(rows, changes))["vmbr0"]["carries"]
    assert {c["how"] for c in got if c["what"] == "management" and not c["after"]} == {"address", "endpoint", "gateway"}
    lost = [c for c in got if c["what"] == "unknown"]
    assert lost and all(c["after"] and c["how"] == "not_found" for c in lost)


@pytest.mark.parametrize("seed", range(4))
def test_every_chip_says_whether_it_is_only_true_later(seed):
    for k in range(100):
        rows, reads, ends = network(random.Random(f"after {seed} {k}"))
        assert not any(c["after"] for i in said(rows, reads, ends).values() for c in i["carries"])  # nothing waits


# ---- what a port says itself, also while something is staged ----

def test_a_port_that_is_staged_out_of_its_bond_is_still_in_it():
    rows = [eth("eno1", options=[]), eth("eno2", options=["bond-master bond0"]), row("bond0", "bond", bond_mode="802.3ad", **MAIN)]
    got = ifaces(whole(rows, hunk(" iface eno1 inet manual", "-\tbond-master bond0", " ")))
    assert got["bond0"]["members"] == ["eno2"] and got["bond0"]["running"] == {"members": ["eno1", "eno2"]}
    assert got["eno1"]["on"] == [] and got["eno1"]["running"] == {"on": ["bond0"]}
    assert "management" in {c["what"] for c in got["eno1"]["carries"] if not c["after"]}


def test_a_port_that_is_staged_into_a_bond_is_not_in_it_yet():
    rows = [eth("eno1", active=0, options=["bond-master bond0"]), eth("eno2", options=["bond-master bond0"]), row("bond0", "bond", bond_mode="802.3ad", **MAIN)]
    got = ifaces(whole(rows, hunk(" iface eno1 inet manual", "+\tbond-master bond0", " ")))
    assert got["bond0"]["running"] == {"members": ["eno2"]}
    assert all(c["after"] and c["how"] == "staged" for c in got["eno1"]["carries"]) and got["eno1"]["carries"]


def test_a_list_that_proxmox_filled_itself_is_not_given_as_the_running_one():
    """The staged `ovs_bridge` is in the diff, and the bridge lists the port already though none of its own lines has changed."""
    rows = [row("eno1", "OVSPort", ovs_bridge="vmbr0"), row("eno2", "OVSPort"), row("vmbr0", "OVSBridge", ovs_ports="eno1", **MAIN)]
    got = whole(rows, hunk(" iface eno1 inet manual", "+\tovs_bridge vmbr0", " \tovs_type OVSPort", " "))
    assert ifaces(got)["vmbr0"]["running"]["members"] == "unknown" and got["pending"]["complete"] is False


def test_when_the_bridge_of_a_port_is_not_told_the_members_of_the_bridges_are_unknown():
    rows = [row(n, "OVSPort", ovs_bridge="vmbr1") for n in ("eno1", "eno2")] + [row(n, "OVSBridge") for n in ("vmbr0", "vmbr1")]
    got = ifaces(whole(rows, hunk("-\tovs_bridge vmbr0", "+\tovs_bridge vmbr1", " ")))
    assert {got[n]["running"]["members"] for n in ("vmbr0", "vmbr1")} == {"unknown"} and got["eno1"]["running"]["on"] == "unknown"


def test_a_port_of_a_bridge_that_is_not_listed_and_a_bond_without_slaves():
    assert any(c[0] == "unknown" for c in chips([*LAN, row("eno2", "OVSPort", ovs_bridge="vmbr9")], "eno2"))
    rows = [*LAN, eth("eno2"), row("bond7", "bond", **at("10.20.30.21/24"))]
    assert any(c[0] == "unknown" for c in chips(rows, "eno2")) and any(c[0] == "unknown" for c in chips(rows, "bond7"))


# ---- the other nodes, for corosync and migrations ----

def test_the_other_nodes_add_nothing_where_the_link_has_its_chip_already():
    corosync = [{"node": f"node{i}", "ring0_addr": f"10.20.0.{20 + i}"} for i in range(1, 6)]
    assert [c[1] for c in chips(LAN, "vmbr0", "corosync", corosync=corosync)] == ["link 0, 10.20.0.21"]
    both = chips([*LAN, eth("eno2", **at("10.20.0.41/24"))], "eno2", corosync=corosync)
    assert both == [("corosync", "link 0, to node2, node3, node4, node5", "subnet", False)]


def test_migrations_go_out_where_the_other_nodes_are():
    status = [{"type": "node", "name": NODE, "ip": "10.20.0.21", "online": 1}, {"type": "node", "name": "node2", "ip": "10.20.30.22", "online": 1}]
    assert chips([*LAN, SAN], "eno2", "migration", status=status) == [("migration", "to node2", "subnet", False)]


def test_a_staged_address_does_not_bring_a_link_that_is_there_already():
    rows = [eth("eno1"), row("vmbr0", "bridge", bridge_ports="eno1", **at("10.20.0.61/24", gateway="10.20.0.1"))]
    changes = hunk(" iface vmbr0 inet static", "-\taddress 10.20.0.21/24", "+\taddress 10.20.0.61/24", " \tgateway 10.20.0.1", " \tbridge-ports eno1", " ")
    got = whole(rows, changes, corosync=[{"node": NODE, "ring0_addr": "10.20.0.21"}, {"node": "node2", "ring0_addr": "10.20.0.22"}])
    for n in ("vmbr0", "eno1"):
        assert [(c["detail"], c["after"]) for c in ifaces(got)[n]["carries"] if c["what"] == "corosync"] == [("link 0, 10.20.0.21", False)]


@pytest.mark.parametrize("peer, how", [("node2.acme.example", "name"), ("192.0.2.9", "no_route")])
def test_a_node_whose_way_is_not_known(peer, how):
    rows = [eth("eno1", **at("10.20.0.21/24"))]
    got = chips(rows, "eno1", "unknown", corosync=[{"node": NODE, "ring0_addr": "10.20.0.21"}, {"node": "node2", "ring0_addr": peer}])
    assert [(d.split(":")[0], h) for _, d, h, _ in got] == [("corosync link 0", how)]


# ---- secrets in the lines of the diff ----

@pytest.mark.parametrize("line, want", [
    ("+\tpost-up ip route add 10.21.0.0/16 via 10.20.0.9", "+\tpost-up ip <redacted>"), ("-\tpre-down /usr/local/bin/off", "-\tpre-down /usr/local/bin/off"),
    (" \tup TOKEN=hunter2 /usr/bin/x", " \tup <redacted>"), ("+\tdown bob@10.20.0.9", "+\tdown <redacted>"), ("+\tPOST-UP a:b", "+\tPOST-UP <redacted>"),
    ("+\tpost-down   x   y", "+\tpost-down   x <redacted>"), ("+#post-up curl -u admin:hunter2 https://10.20.0.9/", "+#post-up curl <redacted>"),
    ("+#Up since May", "+#Up since May"), ("+#Bypass for the core: port 7", "+#Bypass for the core: port 7"), ("+#smb_pass=hunter2", "+#smb_pass=<redacted>"),
    ("+\tupdelay 200", "+\tupdelay 200"), ("+#see https://bob:hunter2/x@10.20.0.9/", "+#see https://<redacted>@10.20.0.9/")])
def test_what_is_left_of_a_line(line, want):
    assert redact_text(line) == want


def test_the_rest_of_a_command_on_the_next_line_is_cut_too():
    """Proxmox writes no such lines, but the running file may be written by hand."""
    got = redact_text("-\tpost-up curl \\\n+\tmtu 9000\n-\t  -u admin:hunter2 \\\n-\t  https://10.20.0.9/\n \tbridge-ports eno1 \\\n \teno2")
    assert got == "-\tpost-up curl <redacted>\n+\tmtu 9000\n-\t  <redacted>\n-\t  <redacted>\n \tbridge-ports eno1 \\\n \teno2"


# ---- a changed secret ----

SECRET = hunk(" auto eno2", " iface eno2 inet static", " \taddress 10.20.30.21/24", "-\tpost-up /usr/bin/vpn --key AAAA dev eno2", "+\tpost-up /usr/bin/vpn --key BBBB dev eno1", " ")


def test_a_changed_secret_is_told_and_shown_nowhere(make, net):
    status, body = net["/nodes/node1/network"]
    text = SECRET.replace("eno2", "eno1").replace("address 10.20.30.21/24", "address 10.20.32.21/24")
    body["changes"] = text
    body["data"][0]["options"] = ["post-up /usr/bin/vpn --key BBBB dev eno1"]
    c = make()
    got = nodes(data(c.get(URL)))["node1"]
    assert got["pending"]["interfaces"] == ["eno1"] and got["pending"]["complete"] is True
    lines = got["pending"]["text"].split("\n")
    assert [lines[k] for k in got["pending"]["hidden"]] == ["-\tpost-up /usr/bin/vpn <redacted>", "+\tpost-up /usr/bin/vpn <redacted>"]
    kept = repr(c.app.state.clusters["acme-lab"].app.state.cache.peek("network:node:node1").value)
    assert "AAAA" not in kept and "BBBB" not in kept


@pytest.mark.parametrize("old, new, hidden", [("--key AAAA", "--key BBBB", 2), ("--key AAAA", "--key AAAA", 0)], ids=["changed", "moved"])
def test_only_lines_that_differ_in_what_was_cut_are_marked(old, new, hidden):
    text = hunk(" iface eno2 inet static", f"-\tpost-up vpn {old}", " \taddress 10.20.30.21/24", f"+\tpost-up vpn {new}", " ")
    assert len(whole([*LAN, SAN], text)["pending"]["hidden"]) == hidden


def test_nothing_is_hidden_in_a_plain_change():
    text = hunk(" iface eno2 inet static", " \taddress 10.20.30.21/24", "-\tmtu 1500", " ")
    assert whole([*LAN, SAN], text)["pending"]["hidden"] == []
    assert netdiff.hidden("", "") == []


# ---- odd values never end the page, and never make a chip vanish ----

ODD = [None, "", 0, 7, True, [], ["x"], {}, {"a": 1}, "x y", "\x00"]


def test_one_odd_value_anywhere():
    """No crash, and what the interfaces carried is there or `unknown` is, when a value is replaced that is not empty itself. (`nets` is
    Overvisor's own, not Proxmox's.)"""
    r = random.Random("net01 odd")
    for _ in range(3000):
        rows, reads, ends = network(r)
        rows, reads = copy.deepcopy(rows), copy.deepcopy(reads)
        place = r.choice([x for x in (rows, *(v["data"] for v in reads.values())) if isinstance(x, list) and x])
        one = r.choice(place)
        key = r.choice([k for k in one if k not in ("iface", "vmid", "nets")] or ["zz"])
        before = said(rows, reads, ends)
        if key == "node" and "vmid" in one or key in ("name", "node", "online", "type") and one in reads["status"]["data"]:
            continue  # then it is about another node
        odd = r.choice(ODD)
        one[key] = odd
        after = said(rows, reads, ends)
        if key in ("bridge_ports", "slaves", "ovs_ports") and odd in (7, ["x"], {"a": 1}) and not isinstance(odd, bool):
            for n, i in before.items():
                have = {c["what"] for c in after[n]["carries"]}
                assert {c["what"] for c in i["carries"]} <= have or "unknown" in have, (n, key, odd)


# ---- the second model, more strictly ----

@pytest.mark.parametrize("block", range(5))
def test_what_the_second_model_finds_has_its_own_chip(block):
    """There are more `unknown` chips than before, and the reviewer's test lets one stand for every use. Here it does not count."""
    for seed in range(block * 1000, block * 1000 + 300):
        rows, reads, ends = network(random.Random(seed))
        got = said(rows, reads, ends)
        for n, whats in Model(rows, reads, ends).run().items():
            assert whats <= {c["what"] for c in got[n]["carries"]}, (seed, n)
