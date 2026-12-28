# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 1, fix round 2: the decisions on the second review, beside the reviewer's own tests (test_net01_review2.py)."""
import random

import pytest

from app import netdiff
from app.netstate import answer, comment_of, shape
from app.redact import redact_text
from tests.test_net01 import ifaces
from tests.test_net01_diff import hunk
from tests.test_net01_fix1 import chips, whole
from tests.test_net01_review import LAN, MAIN, SAN, SDN, VNETS, ZONE, at, eth, guest, row
from tests.test_net01_review_model import NODE, network, said

NFS = {"storage": "nas", "type": "nfs", "server": "nas.acme.example"}


def details(rows, name, **over):
    return [d for w, d, _, _ in chips(rows, name, "unknown", **over)]


# ---- 1: interfaces from other files ----

def up(name, word="is"):
    return f"{name} {word} up, but Proxmox's network file does not say what for"


@pytest.mark.parametrize("over", [{}, {"autostart": 0}, {"exists": 1, "autostart": None}])
def test_a_card_that_is_up_without_a_purpose(over):
    """Seen on a real node: an address or a bridge of interfaces.d over this card is told nowhere. "auto" alone says that it comes up, not what for."""
    assert chips([*LAN, eth("eno3", **over)], "eno3") == [("unknown", up("eno3"), "not_told", False)]


@pytest.mark.parametrize("card", [eth("eno3", active=0), {k: v for k, v in eth("eno3").items() if k != "active"}], ids=["down", "not-told"])
def test_a_card_that_is_down_carries_nothing(card):
    assert chips([*LAN, card], "eno3") == []


@pytest.mark.parametrize("rows", [
    [eth("eno3", **at("10.20.40.21/24"))], [eth("eno3", method="dhcp")], [eth("eno3"), row("vmbr3", "bridge", bridge_ports="eno3")],
    [eth("eno3"), row("eno3.40", "vlan", active=0)], [eth("eno3"), row("eno3:0", "alias")], [eth("eno3"), row("vmbr3", "bridge", bridge_ports="eno3.7")]],
    ids=["address", "dhcp", "port", "vlan", "alias", "port-without-a-paragraph"])
def test_a_card_with_a_purpose(rows):
    assert up("eno3") not in details([*LAN, *rows], "eno3")


def test_a_bond_and_a_vlan_that_are_up_without_a_purpose_hand_it_down():
    rows = [*LAN, eth("eno3"), eth("eno4"), row("bond0", "bond", slaves="eno3 eno4"), row("bond0.40", "vlan")]
    for name in ("bond0.40", "bond0", "eno3", "eno4"):
        assert details(rows, name) == [up("bond0.40")], name
    assert [c["via"] for c in ifaces(whole(rows))["eno3"]["carries"]] == [["bond0.40", "bond0"]]
    assert details(rows, "vmbr0") == details(rows, "eno1") == []


def test_a_port_that_is_staged_into_a_bridge_is_unknown_now_and_nothing_new_later():
    rows = [eth("eno1"), eth("eno3"), row("vmbr0", "bridge", bridge_ports="eno1 eno3", **MAIN)]
    got = ifaces(whole(rows, hunk(" iface vmbr0 inet static", "-\tbridge-ports eno1", "+\tbridge-ports eno1 eno3", " \tbridge-stp off", " ")))["eno3"]["carries"]
    assert [(c["detail"], c["after"]) for c in got if c["what"] == "unknown"] == [(up("eno3"), False)]


def test_an_address_that_is_staged_away_does_not_make_it_unknown_later():
    rows = [*LAN, eth("eno2")]
    got = ifaces(whole(rows, hunk("-iface eno2 inet static", "-\taddress 10.20.30.21/24", "+iface eno2 inet manual", " ")))
    assert got["eno2"]["carries"] == []


def test_whether_a_removed_interface_is_up_is_not_told():
    rows = [*LAN, eth("eno2")]
    got = ifaces(whole(rows, hunk(" ", "-auto eno2.40", "-iface eno2.40 inet manual", "-", " source /etc/network/interfaces.d/*")))
    assert [c["detail"] for c in got["eno2.40"]["carries"]] == [up("eno2.40", "may be")] and got["eno2.40"]["active"] is None


FREE = [*LAN, eth("eno3", active=0), eth("eno4", active=0), eth("eno5", active=0), row("bond1", "bond", slaves="eno4", active=0), row("eno5.40", "vlan", active=0)]


@pytest.mark.parametrize("over, about", [
    ({"guests": guest("virtio=A,bridge=vmbr9")}, "guests: 1 guest, 1 running on vmbr9"),
    ({"guests": [{**guest("")[0], "nets": {"error": "timeout"}}]}, "guests: the network cards of 1 guest could not be read"),
    ({"zones": [{**ZONE, "bridge": "vmbr9"}], "vnets": VNETS}, "SDN: zone office uses vmbr9"),
    ({"zones": [{"zone": "office", "type": "vlan"}]}, "SDN: Proxmox names no bridge for zone office")])
def test_a_bridge_that_nobody_knows_may_be_over_all_that_belongs_to_nothing(over, about):
    for name in ("vmbr0", "eno1", "eno3", "bond1", "eno4", "eno5.40", "eno5"):
        assert any(d.startswith(about) for d in details(FREE, name, **over)), name
    assert details(FREE, "eno3") == []


@pytest.mark.parametrize("failed, about", [("zones", "SDN: the list of zones"), ("vnets", "SDN: the list of VNets"), ("guests", "guests: the list of guests")])
def test_a_list_that_was_not_read_may_name_such_a_bridge(failed, about):
    reads = {k: {"data": []} for k in ("resources", "corosync", "storage", "zones", "vnets", "guests")}
    reads |= {"status": {"data": [{"type": "node", "name": NODE, "ip": "10.20.0.21", "online": 1}]}, "options": {"data": {}}, failed: {"error": "timeout"}}
    got = ifaces(answer(reads, {NODE: {"data": FREE, "changes": None}}, [])["nodes"][0])
    assert all(any(c["detail"].startswith(about) for c in got[n]["carries"]) for n in ("vmbr0", "eno3", "bond1", "eno4", "eno5"))


def test_what_runs_on_a_bond_is_not_offered_as_its_slave():
    rows = [*LAN, eth("eno3", active=0), row("bond7", "bond", active=0), row("bond7.40", "vlan", active=0)]
    why = "it may be a slave of bond7, whose slaves Proxmox does not name"
    assert why in details(rows, "eno3") and why not in details(rows, "bond7") + details(rows, "bond7.40")


def test_an_interface_of_an_unknown_type_may_be_the_card_and_does_not_make_the_others_unknown():
    rows = [*LAN, SAN, row("lan0", "unknown", active=0)]
    over = {"guests": guest("virtio=A,bridge=vmbr9")}
    assert details(rows, "lan0", **over) == ["guests: 1 guest, 1 running on vmbr9, which this node does not list"]
    assert not [d for d in details(rows, "eno2", **over) if "its type is not known" in d]


# ---- 2: secrets ----

@pytest.mark.parametrize("line, want", [
    ("+#up ip link set eno1 up", "+#up ip link set eno1 up"), ("+#Up since May", "+#Up since May"), ("+# down since 2026-05-01", "+# down since 2026-05-01"),
    ("+#up /usr/bin/x hunter2", "+#up /usr/bin/x <redacted>"), ("+# #down TOKEN=hunter2 x", "+# #down <redacted>"), ("+## pre-down x hunter2", "+## pre-down x <redacted>"),
    ("+#Key uplink to the core", "+#Key uplink to the core"), ("+#wpa_psk hunter2", "+#wpa_psk <redacted>"), ("+#on lab: wpa-psk hunter2", "+#on lab: wpa-psk <redacted>"),
    ("+#eno1-uplink, the key is with Alice", "+#eno1-uplink, the key is with Alice"), ("+#smb-pass hunter2", "+#smb-pass <redacted>")])
def test_what_is_left_of_a_comment(line, want):
    assert redact_text(line) == want


@pytest.mark.parametrize("text", ["post-up\\\n curl -u admin:hunter2 x", "#post-up curl \\\n#  -u admin:hunter2 \\\n#  -k hunter2", "#up curl \\\n#  -u admin:hunter2",
                                  "wpa-psk \\\n  hunter2", "pre-up a \\\n \\\n hunter2"])
def test_a_command_that_goes_on(text):
    assert "hunter2" not in redact_text(text) and redact_text(text).count("\n") == text.count("\n")


def test_a_comment_over_several_lines_keeps_its_lines():
    assert comment_of({"comments": "Uplink\npost-up curl \\\n  -u admin:hunter2 x\nport 7\n", "comments6": "last\n"}) == "Uplink\npost-up curl <redacted>\n  <redacted>\nport 7\nlast"


def test_a_piece_of_a_diff_that_begins_in_the_middle_of_a_command():
    """A diff shows three lines around a change: the line with `post-up` may stand above them."""
    for first in ("  -u admin:hunter2 https://10.20.0.9/", " \t hunter2", " \t --key hunter2 \\\n   hunter2"):
        got = redact_text(hunk(first, "-\tmtu 1500", "+\tmtu 9000", " "))
        assert "hunter2" not in got and "-\tmtu 1500\n+\tmtu 9000" in got
    plain = hunk(" \tbridge-fd 0", "-\tmtu 1500", " ") + hunk(" \tdns-nameservers 10.20.0.1", "+\tmtu 1500") + hunk(" #Uplink", "+\tmtu 1") + hunk(" ", "+auto eno1")
    assert redact_text(plain) == plain


# ---- 3: the type ----

@pytest.mark.parametrize("name, was, now, lines", [
    ("vmbr0", "bridge", "OVSBridge", ["-\tbridge-ports eno1", "+\tovs_type OVSBridge", "+\tovs_ports eno1"]),
    ("vmbr0", "OVSBridge", "bridge", ["-\tovs_type OVSBridge", "-\tovs_ports eno1", "+\tbridge-ports eno1"]),
    ("bond0", "bond", "OVSBond", ["-\tbond-slaves eno1", "+\tovs_type OVSBond", "+\tovs_bonds eno1"]),
    ("nic7", "eth", "OVSPort", ["+\tovs_type OVSPort", "+\tovs_bridge vmbr9"]), ("lan0", "unknown", "OVSPort", ["+\tovs_type OVSPort", "+\tovs_bridge vmbr9"])])
def test_the_running_type(name, was, now, lines):
    rows = [*([] if name == "vmbr0" else LAN), row(name, now, exists=1 if name == "nic7" else None)]
    got = ifaces(whole(rows, hunk(f" iface {name} inet manual", *lines, " ")))[name]
    assert (got["running"]["type"], got["type"]) == (was, now)


def test_a_type_that_does_not_change_is_not_named():
    rows = [eth("eno1"), row("vmbr0", "OVSBridge", ovs_ports="eno1", **MAIN), row("bond0", "bond", bond_mode="802.3ad", slaves="eno2"), eth("eno2")]
    got = ifaces(whole(rows, hunk(" iface vmbr0 inet static", "-\tovs_ports eno9", "+\tovs_ports eno1", " ", " iface bond0 inet manual", "+\tbond-mode 802.3ad", " ")))
    assert got["vmbr0"]["running"] == {"members": ["eno9"]} and set(got["bond0"]["running"]) == {"bond"}


def test_the_line_of_the_type_finds_its_interface():
    """The name is not in this piece; the type is one of the things that say whose it is."""
    rows = [eth("eno1"), row("vmbr0", "OVSBridge", ovs_ports="eno1", **MAIN), row("vmbr1", "bridge", bridge_ports="")]
    got = whole(rows, hunk(" \tovs_type OVSBridge", "-\tmtu 1500", " "))
    assert got["pending"]["interfaces"] == ["vmbr0"] and got["pending"]["complete"] is True


def test_a_diff_that_cannot_be_read_says_nothing_of_the_type_either():
    assert ifaces(whole(LAN, "nonsense"))["vmbr0"]["running"]["type"] == netdiff.UNKNOWN


# ---- 4: a storage's server by name ----

@pytest.mark.parametrize("over", [{"nodes": "node2"}, {"disable": 1}])
@pytest.mark.parametrize("s, what, host", [(NFS, "storage", "nas.acme.example"), ({**NFS, "type": "pbs"}, "backup", "nas.acme.example"),
                                           ({"storage": "nas", "type": "iscsi", "portal": "san1:3260"}, "storage", "san1"),
                                           ({"storage": "nas", "type": "rbd", "monhost": "10.20.0.9 ceph1"}, "storage", "ceph1")])
def test_any_name_may_be_this_nodes_also_where_the_storage_is_not_on(s, what, host, over):
    want = f"{what} nas: not used here, but this node may serve it: its server is a name, {host}"
    for name in ("eno2", "vmbr0", "eno1"):
        assert details([*LAN, SAN], name, storage=[{**s, **over}]) == [want]
    assert details([*LAN, SAN, eth("eno3", active=0)], "eno3", storage=[{**s, **over}]) == []


def test_where_the_storage_is_used_the_reason_is_the_one_of_before():
    assert details([*LAN, SAN], "eno2", storage=[NFS]) == ["storage nas: its server is a name, nas.acme.example"]


# ---- 5: DHCP ----

def test_what_dhcp_gives_is_unknown_and_not_none():
    got = ifaces(whole([*LAN, eth("eno2", method="dhcp"), eth("eno3", method6="auto")]))
    assert (got["eno2"]["addresses"], got["eno2"]["gateway"], got["eno2"]["gateway6"]) == ("unknown", "unknown", None)
    assert (got["eno3"]["addresses"], got["eno3"]["gateway"], got["eno3"]["gateway6"]) == ("unknown", None, "unknown")
    assert got["eno2"]["running"] is None and got["vmbr0"]["addresses"] == ["10.20.0.21/24"]


def test_a_known_address_stays_beside_one_that_is_assigned():
    p, i = shape(eth("eno2", **at("10.20.30.21/24"), method6="dhcp"))
    assert p["addresses"] == ["10.20.30.21/24", "unknown"] and (p["gateway"], p["gateway6"]) == (None, "unknown")
    assert i.addresses == ["10.20.30.21/24"] and i.gateways == [] and i.dynamic == [6]


@pytest.mark.parametrize("to_dhcp", [True, False])
def test_dhcp_and_a_fixed_address_while_one_of_them_is_staged(to_dhcp):
    fixed, dhcp = ["iface eno2 inet static", "\taddress 10.20.30.21/24"], ["iface eno2 inet dhcp"]
    old, new = (fixed, dhcp) if to_dhcp else (dhcp, fixed)
    now = eth("eno2", method="dhcp") if to_dhcp else SAN
    got = ifaces(whole([*LAN, now], hunk(*(f"-{x}" for x in old), *(f"+{x}" for x in new), " ")))["eno2"]
    sides = [(["10.20.30.21/24"], None), ("unknown", "unknown")]
    assert (got["running"]["addresses"], got["running"]["gateway"]) == sides[not to_dhcp] and (got["addresses"], got["gateway"]) == sides[to_dhcp]


# ---- smaller: what waits in SDN ----

def by(node):
    return {n: {(c["what"], c["detail"]): c["by"] for c in i["carries"] if c["after"]} for n, i in ifaces(node).items()}


def test_what_only_sdns_apply_brings_says_so():
    rows = [r for r in SDN if r["iface"] != "staff"]
    zone = {**ZONE, "nodes": "node2", "state": "changed", "pending": {"nodes": "deleted"}}
    got = whole(rows, zones=[zone], vnets=VNETS)
    assert got["pending"] is None and by(got)["eno3"] == {("sdn", "zone office (VNet staff)"): "sdn"}


def test_the_staged_file_and_sdn_are_told_apart():
    """eno4 is staged into vmbr1; the zone waits to go there. The apply of the node brings the guests of vmbr1, the one of SDN the zone."""
    rows = [*LAN, eth("eno3"), eth("eno4", active=0), row("vmbr1", "bridge", bridge_ports="eno3 eno4")]
    changes = hunk(" iface vmbr1 inet manual", "-\tbridge-ports eno3", "+\tbridge-ports eno3 eno4", " \tbridge-stp off", " ")
    zone = {**ZONE, "bridge": "vmbr0", "state": "changed", "pending": {"bridge": "vmbr1"}}
    got = by(whole(rows, changes, zones=[zone], vnets=VNETS, guests=guest("virtio=A,bridge=vmbr1")))
    assert got["eno4"] == {("guests", "1 guest, 1 running"): None, ("sdn", "zone office (VNet staff)"): "sdn"}
    assert got["eno3"] == {("sdn", "zone office (VNet staff)"): "sdn"}


def test_a_zone_that_runs_until_sdn_is_applied_comes_to_a_card_that_the_node_takes_in():
    """The node's change alone, as long as SDN is not applied, is a state of its own."""
    rows = [*LAN, eth("eno3"), eth("eno4", active=0), row("vmbr1", "bridge", bridge_ports="eno3 eno4")]
    changes = hunk(" iface vmbr1 inet manual", "-\tbridge-ports eno3", "+\tbridge-ports eno3 eno4", " \tbridge-stp off", " ")
    got = by(whole(rows, changes, zones=[{**ZONE, "state": "deleted", "pending": {}}], vnets=VNETS))
    assert got["eno4"] == {("sdn", "zone office (VNet staff)"): None}


def test_a_chip_of_now_needs_no_apply():
    assert all(c["by"] is None for i in whole([*LAN, SAN], storage=[NFS])["interfaces"] for c in i["carries"])


# ---- smaller: a VLAN without a raw device ----

def test_a_vlan_whose_raw_device_is_not_named_says_unknown():
    got = ifaces(whole([*LAN, row("vlan30", "vlan"), row("in0", "OVSIntPort", ovs_tag="9", ovs_bridge="vmbr9")]))
    assert got["vlan30"]["vlan"] == {"id": 30, "raw_device": "unknown"} and got["in0"]["vlan"] == {"id": 9, "raw_device": None}


# ---- the whole answer ----

@pytest.mark.parametrize("seed", range(4))
def test_two_ways_down_that_only_wait_are_both_told(seed):
    """A chip that waits has one `how` for every way of knowing it, so two of them may differ in `via` only: none is lost, and none is there twice."""
    for k in range(150):
        rows, reads, ends = network(random.Random(f"fix2 {seed} {k}"))
        for z in reads["zones"]["data"]:
            z |= {"state": "new", "pending": {f: z.pop(f) for f in ("bridge", "peers", "nodes") if f in z}}
        for name, i in said(rows, reads, ends).items():
            seen = [(c["what"], c["detail"], c["how"], *c["via"]) for c in i["carries"]]
            assert len(seen) == len(set(seen)), (seed, k, name)
            assert all(c["by"] == ("sdn" if c["after"] else None) for c in i["carries"])
