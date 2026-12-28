# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 1, independent review. The marks (xfail) went with fix round 1.
The rule: an interface that carries something has its chip or a chip "unknown", for what is in Proxmox's own answers."""
import asyncio
import copy
import random
import time

import httpx
import pytest

from app import netview
from app.netstate import answer
from app.redact import redact_text
from tests.test_net01 import route
from tests.test_net01_review_model import NODE, network, said

URL = "/api/v1/network"


def eth(name, **over):
    return {"iface": name, "type": "eth", "active": 1, "autostart": 1, "method": "manual", "method6": "manual", "families": ["inet"], **over}


def row(name, type_, **over):
    return {**eth(name), "type": type_, **over}


def at(cidr, **over):
    return {"cidr": cidr, "address": cidr.split("/")[0], "netmask": cidr.split("/")[1], "method": "static", **over}


MAIN = at("10.20.0.21/24", gateway="10.20.0.1")
LAN = [eth("eno1"), row("vmbr0", "bridge", bridge_ports="eno1", **MAIN)]
SAN = eth("eno2", **at("10.20.30.21/24"))


def whats(rows, changes=None, **over):
    reads = {"status": [{"type": "cluster", "name": "acme-lab"}, {"type": "node", "name": NODE, "ip": "10.20.0.21", "online": 1}], "resources": [],
             "corosync": [{"node": NODE, "ring0_addr": "10.20.0.21"}], "options": {}, "storage": [], "zones": [], "vnets": [], "guests": []} | over
    got = said(rows, {k: {"data": v} for k, v in reads.items()}, ["10.20.0.21"], changes)
    return {n: {c["what"] for c in i["carries"]} for n, i in got.items()}


def guest(nic):
    return [{"vmid": 101, "node": NODE, "type": "qemu", "status": "running", "nets": {"data": {"net0": nic}}}]


# ---- 1: storage that Proxmox marks as shared, without saying where it is ----

@pytest.mark.parametrize("storage", [
    [{"storage": "san-vm", "type": "lvm", "shared": 1, "vgname": "san"}],  # iSCSI logged in by hand, with multipath
    [{"storage": "files", "type": "dir", "shared": 1, "path": "/mnt/files"}],  # mounted by fstab
    [{"storage": "san-iscsi", "type": "iscsi", "portal": "10.20.30.32", "disable": 1},  # the LVM names it as its base all the same
     {"storage": "san-vm", "type": "lvm", "shared": 1, "base": "san-iscsi:0.0.2.scsi-1", "vgname": "san"}]], ids=["lvm", "dir", "base-disabled"])
def test_a_shared_storage_without_a_server_is_at_least_unknown(storage):
    assert whats([*LAN, SAN], storage=storage)["eno2"] & {"storage", "unknown"}


# ---- 2: SDN ----

SDN = [*LAN, eth("eno3"), row("vmbr1", "bridge", bridge_ports="eno3"), row("staff", "vnet")]
ZONE, VNETS = {"zone": "office", "type": "vlan", "bridge": "vmbr1"}, [{"vnet": "staff", "zone": "office", "type": "vnet"}]


def test_a_zone_and_its_guests_reach_the_card():
    assert whats(SDN, zones=[ZONE], vnets=VNETS, guests=guest("virtio=A,bridge=staff"))["eno3"] == {"guests", "sdn"}


@pytest.mark.parametrize("zone", [{"state": "changed", "pending": {"nodes": "node2"}}, {"nodes": "node2"}], ids=["staged", "still-generated"])
def test_a_zone_that_runs_here_is_not_dropped_because_it_shall_run_elsewhere(zone):
    got = whats(SDN, zones=[{**ZONE, **zone}], vnets=VNETS, guests=guest("virtio=A,bridge=staff"))
    assert got["eno3"] & {"guests", "unknown"} and got["vmbr1"] & {"guests", "unknown"}


# ---- 3: DHCP ----

def test_an_interface_with_dhcp_may_have_the_narrower_subnet():
    rows = [eth("eno1", **at("10.20.0.21/16", gateway="10.20.0.1")), eth("eno2", method="dhcp")]
    assert whats(rows, storage=[{"storage": "nas", "type": "nfs", "server": "10.20.30.32"}])["eno2"]


def test_an_interface_with_dhcp_may_have_the_only_default_gateway():
    assert whats([eth("eno1", **at("10.20.0.21/24")), eth("eno2", method="dhcp")])["eno2"]


# ---- 4: an interface of a type that Overvisor does not know ----

@pytest.mark.parametrize("type_", ["unknown", "vxlan"])
def test_what_a_port_of_unknown_type_runs_on_is_unknown(type_):
    rows = [*LAN, SAN, row("vxlan9", type_), row("vmbr2", "bridge", bridge_ports="vxlan9")]
    assert whats(rows, guests=guest("virtio=A,bridge=vmbr2"))["eno2"]


def test_what_a_dummy_with_the_corosync_address_runs_on_may_be_a_card_without_an_address():
    rows = [*LAN, eth("eno3"), row("dummy0", "unknown", **at("10.20.32.21/32"))]
    assert whats(rows, corosync=[{"node": NODE, "ring0_addr": "10.20.32.21"}])["eno3"]


# ---- 5: a port that names its bridge or bond itself ----

@pytest.mark.parametrize("rows", [
    [row("eno1", "OVSPort", ovs_bridge="vmbr0"), row("vmbr0", "OVSBridge", **MAIN)],
    [eth("eno1"), row("bond0", "OVSBond", ovs_bridge="vmbr0", ovs_bonds="eno1"), row("vmbr0", "OVSBridge", **MAIN)],
    [eth("eno1", options=["bond-master bond0"]), row("bond0", "bond", bond_mode="802.3ad", **MAIN)]], ids=["ovs-port", "ovs-bond", "bond-master"])
def test_a_port_that_says_itself_what_it_belongs_to(rows):
    assert whats(rows)["eno1"] & {"management", "unknown"}


# ---- 6: the way to the other nodes ----

@pytest.mark.parametrize("own, peer", [("10.20.0.41/24", "10.20.0.22"), ("10.20.30.21/24", "10.20.30.22")], ids=["same-subnet-twice", "peer-elsewhere"])
def test_corosync_goes_out_where_the_other_nodes_are(own, peer):
    corosync = [{"node": NODE, "ring0_addr": "10.20.0.21"}, {"node": "node2", "ring0_addr": peer}]
    assert whats([*LAN, eth("eno2", **at(own))], corosync=corosync)["eno2"] & {"corosync", "unknown"}


# ---- 7: secrets ----

@pytest.mark.parametrize("line", [
    "+\tpost-up mount.cifs //10.20.30.38/x /mnt -o username=u,pass=hunter2", "+\tpost-up sshpass -p hunter2 ssh 10.20.0.9", "+\tpost-up curl -u admin:hunter2 https://10.20.0.9/",
    "+\tpost-up curl https://bob:hunter2/x@10.20.0.9/", "+\tpost-up ip xfrm state add src 10.20.0.21 dst 10.20.0.9 proto esp spi 1 enc aes hunter2",
    "+\tpost-up echo hunter2 | wg set wg0 private-key /dev/stdin", "+#pass: hunter2", "+#pw=hunter2", "+#root password hunter2"])
def test_a_secret_in_another_form_is_cut_too(line):
    assert "hunter2" not in redact_text(line)


def test_a_change_of_a_secret_is_still_a_change_of_its_interface():
    diff = ("--- a\n+++ b\n@@ -1,5 +1,5 @@\n auto eno2\n iface eno2 inet static\n \taddress 10.20.30.21/24\n-\tpost-up /usr/local/bin/vpn --key AAAA dev eno2\n"
            "+\tpost-up /usr/local/bin/vpn --key BBBB dev eno1\n \n")
    reads = {k: {"data": []} for k in ("resources", "corosync", "storage", "zones", "vnets", "guests")}
    reads |= {"status": {"data": [{"type": "node", "name": NODE, "ip": "10.20.0.21", "online": 1}]}, "options": {"data": {}}}
    # as app/netview.py does it: first redacted, then read
    pending = answer(reads, {NODE: {"data": [*LAN, SAN], "changes": redact_text(diff)}}, [])["nodes"][0]["pending"]
    assert pending["interfaces"] == ["eno2"] or not pending["complete"]


# ---- 9: smaller ones ----

def test_a_vlan_without_its_raw_device_may_run_on_a_bond():
    rows = [*LAN, eth("eno2"), row("bond0", "bond", slaves="eno2"), row("vlan30", "vlan", **at("10.20.30.21/24"))]
    got = whats(rows, storage=[{"storage": "nas", "type": "nfs", "server": "10.20.30.32"}])
    assert got["bond0"] and got["eno2"]


def test_ports_in_an_odd_form_are_not_no_ports():
    assert whats([eth("eno1"), row("vmbr0", "bridge", bridge_ports=["eno1"], **MAIN)])["eno1"]


@pytest.mark.parametrize("bridge", [["vmbr1"], {"a": 1}])
def test_a_bridge_of_a_zone_in_an_odd_form_does_not_cost_the_page(bridge):
    assert whats(SDN, zones=[{**ZONE, "bridge": bridge}], vnets=VNETS)


@pytest.mark.parametrize("failed", ["status", "corosync", "options"])
def test_a_read_that_fails_does_not_tell_more_than_one_that_answers(failed):
    """An own address that no interface has is unknown on every interface. When the address could not even be read, eno3 is shown free."""
    reads = {k: {"data": []} for k in ("corosync", "storage", "zones", "vnets", "guests")}
    reads |= {"resources": {"data": [{"type": "node", "node": NODE, "status": "online"}]}, "options": {"data": {"migration": {"network": "10.20.32.0/24"}}},
              "status": {"data": [{"type": "cluster"}, {"type": "node", "name": NODE, "ip": "10.20.32.21", "online": 1}]},
              "corosync": {"data": [{"node": NODE, "ring0_addr": "10.20.32.21"}]}}
    rows = [*LAN, eth("eno3")]
    about = {"status": "management", "corosync": "corosync", "options": "migration"}[failed]
    for r in (reads, {**reads, failed: {"error": "timeout"}}):
        assert any(c["what"] == "unknown" and c["detail"].startswith(about) for c in said(rows, r, [])["eno3"]["carries"])


def test_an_endpoint_by_name_is_unknown_also_when_every_node_has_another_one():
    reads = {k: {"data": []} for k in ("resources", "corosync", "storage", "zones", "vnets", "guests")}
    reads |= {"status": {"data": [{"type": "node", "name": NODE, "ip": "10.20.0.21", "online": 1}]}, "options": {"data": {}}}
    got = answer(reads, {NODE: {"data": [*LAN, SAN], "changes": None}}, ["https://10.20.0.21:8006", "https://pve.acme.example:8006"])
    assert any("pve.acme.example" in c["detail"] for i in got["nodes"][0]["interfaces"] for c in i["carries"])


# ---- what held ----

READS = ("status", "corosync", "options", "storage", "zones", "vnets", "guests")


@pytest.mark.parametrize("failed", READS)
def test_a_failed_read_never_takes_a_chip_away_without_an_unknown(failed):
    for seed in range(400):
        rows, reads, ends = network(random.Random(seed))
        reads["resources"] = {"data": [{"type": "node", "node": NODE, "status": "online"}]}
        before, after = said(rows, reads, ends), said(rows, {**copy.deepcopy(reads), failed: {"error": "timeout"}}, ends)
        for n, i in before.items():
            have = {c["what"] for c in after[n]["carries"]}
            assert {c["what"] for c in i["carries"]} - {"unknown"} <= have or "unknown" in have, (seed, n)


def big(net_rows, guests_per_node):
    names = [f"node{i}" for i in range(1, 17)]
    status = [{"type": "cluster", "name": "acme-lab", "nodes": 16, "quorate": 1, "id": "cluster"},
              *({"type": "node", "name": n, "id": f"node/{n}", "ip": f"10.20.0.{20 + i}", "online": 1, "nodeid": i} for i, n in enumerate(names, 1))]
    vms = [{"type": "qemu", "id": f"qemu/{1000 + 100 * i + j}", "vmid": 1000 + 100 * i + j, "node": n, "status": "running", "name": f"vm{i}-{j}"}
           for i, n in enumerate(names) for j in range(guests_per_node)]
    paths = {"/cluster/status": status, "/cluster/resources": [*({"type": "node", "id": f"node/{n}", "node": n, "status": "online"} for n in names), *vms],
             "/cluster/config/nodes": [], "/cluster/options": {}, "/storage": [], "/cluster/sdn/zones": [], "/cluster/sdn/vnets": []}
    return paths | {f"/nodes/{n}/network": net_rows for n in names}


@pytest.mark.parametrize("hanging", [0, 16])
def test_the_calls_and_the_time_for_16_nodes(make, upstream, monkeypatch, hanging):
    """One read per node and seven for the cluster, then three per guest; 20 ms each. Nodes that hang cost two rounds of the time limit, not sixteen."""
    monkeypatch.setattr(netview, "TIMEOUT", 0.5)
    paths, calls, flying = big([*LAN, SAN], 10), [], [0, 0]

    async def slow(request):
        path = request.url.path[len("/api2/json"):]
        calls.append(path)
        flying[0] += 1
        flying[1] = max(flying)
        try:
            await asyncio.sleep(5 if hanging and path.endswith("/network") else 0.02)
        finally:
            flying[0] -= 1
        return httpx.Response(200, json={"data": paths.get(path, {"net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0"} if path.endswith("/config") else
                                                           [] if path.endswith("/rules") else {})})
    route(upstream, slow)
    client = make()
    started = time.monotonic()
    got = client.get(URL).json()["data"]
    took = time.monotonic() - started
    print(f"\n16 nodes, {hanging} hang: {len(calls)} calls, at most {flying[1]} at once, {took:.2f} s, {len(client.get(URL).content)} bytes; again: {len(calls)} calls in all")
    assert {n["state"] for n in got["nodes"]} == ({"unread"} if hanging else {"ok"})
    assert sum(p.endswith("/network") for p in calls) == 16
    assert len(calls) == 7 + 16 + 3 * 160 and flying[1] <= 14
    assert client.app.state.client.bad_endpoints() == {}
