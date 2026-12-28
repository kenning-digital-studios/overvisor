# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 1: the contract of `GET /api/v1/network/sdn` and `GET /api/v1/network/sdn/dry-run/{node}`, written
by hand before the code. fixtures/clu-01-synthetic/sdn-acme-lab.json and sdn-lab2.json hold the whole answers of this file as JSON, for the page.

    answer      {zones: [zone]|null, vnets: [vnet]|null, other_pending: [{kind, count}], staged_nodes: [name], nodes: [{node, online}], error, errors: [{scope, node, vmid, error}]}
                zones, vnets        null: not read, which is never an empty list
                other_pending       kind controllers|fabrics|route-maps|prefix-lists: how many wait. One that could not be read is in `errors`
                staged_nodes        with a staged change of their own network. One that could not be read, or is offline, is in `errors`
                nodes               every node of the cluster
                error               null, or why the list of zones could not be read: not_permitted|unreachable|timeout|pve_error
                errors              everything that could not be read, as in GET /api/v1/network
    zone        {zone, type, state, running, pending, nodes: [{node, state, reason}], vnets}
                type                the one that runs; "unknown" while something waits and cluster/resources does not say it. Of a new zone the one that waits.
                                    `pending` has a `type` only when the saved one is another
                nodes               where it runs now: state ok|error|offline|unknown; reason: Proxmox's own words for an error, else null, or why it is unknown, also
                                    "bridge vmbr9 is not listed": Proxmox calls the zone available, but the node has no such bridge
                vnets               how many VNets run in it now; null when the list of VNets was not read
    vnet        {vnet, zone, alias, tag, vlanaware, isolate_ports, state, running, pending, subnets: [subnet]|null, guests: [guest]|null, problems: [{node, reason}]}
                guests              {vmid, name, node, type, status}: those with a network card on it. null: the list of guests was not read
                problems            from a zone with an error only
    subnet      {cidr, gateway, snat, dhcp_range: ["first-last"], dnszoneprefix, state, running, pending}. One that was deleted in one VNet and made again in
                another one is `deleted` in the first and `new` in the second
    state       null (nothing waits) | new | changed | deleted | unknown (Proxmox says something else)
    running     what runs: only the fields that are set. null: it does not run. The same fields beside it (`zone` to `isolate_ports`, `gateway` to
                `dnszoneprefix`) are these values again, null when not set or when it does not run
    pending     null, or for `changed` {field: the waiting value}, null for a field that will be taken away; for `new` all its values
    other       in running and pending, only when there are some: the names of the settings that Overvisor does not know; `other_removed` in pending: those of
                them that will be taken away
    alias       without the secrets in it, like the comment of an interface. When it changes only in what is cut, `pending` still has it
    dry run     {interfaces, frr, hidden: {interfaces: [line], frr: [line]}}: the two differences as text with the secrets cut out; null: no difference. hidden: the lines,
                counted from 0, that look like a line on the other side only because of what was cut

A value that makes no sense is "unknown". An answer has no other key than these.
"""
import copy
import json

import pytest

from tests.pvemock import ROOT, load
from tests.test_net01_contract import LAB2 as NET2, data, lab2, network_paths  # noqa: F401  (lab2 is a fixture)

ACME, LAB2, NETWORK = load("sdn"), load("sdn-lab2"), load("network")
URL = "/api/v1/network/sdn"


def zone(name, type_, where=(), vnets=0, state=None, pending=None, **running):
    return {"zone": name, "type": type_, "state": state, "running": running or None, "pending": pending, "nodes": list(where), "vnets": vnets}


def at(node, state="ok", reason=None):
    return {"node": node, "state": state, "reason": reason}


VNET = ("zone", "alias", "tag", "vlanaware", "isolate_ports")
SUBNET = ("gateway", "snat", "dhcp_range", "dnszoneprefix")


def vnet(name, subnets=(), guests=(), problems=(), state=None, pending=None, **running):
    return {"vnet": name, **{f: running.get(f) for f in VNET}, "state": state, "running": running or None, "pending": pending,
            "subnets": None if subnets is None else list(subnets), "guests": None if guests is None else list(guests), "problems": list(problems)}


def subnet(cidr, state=None, pending=None, running=True, **values):
    return {"cidr": cidr, **{f: values.get(f) for f in SUBNET}, "state": state, "running": values if running else None, "pending": pending}


def guest(vmid, name, node, status="running", type_="qemu"):
    return {"vmid": vmid, "name": name, "node": node, "type": type_, "status": status}


def lost(scope, error, node=None, vmid=None):
    return {"scope": scope, "node": node, "vmid": vmid, "error": error}


# ---- acme-lab ----

ACME_ANSWER = {
    "zones": [
        zone("dmz", "vlan", [at("node3")], 1, "changed", {"nodes": None}, bridge="vmbr0", nodes=["node3"], ipam="pve"),
        zone("internal", "simple", [*(at(f"node{i}") for i in range(1, 5)), at("node5", "offline")], 1, mtu=1500, ipam="pve", dhcp="dnsmasq"),
        zone("lab", "vlan", [at("node4", "error", "missing vmbr7")], 1, bridge="vmbr7", nodes=["node4"], ipam="pve"),
        zone("office", "vlan", [at("node1"), at("node2")], 2, bridge="vmbr0", nodes=["node1", "node2"], ipam="pve"),
        zone("tunnel", "vxlan", state="new", pending={"peers": ["10.20.0.21", "10.20.0.22"], "mtu": 1450, "nodes": ["node1", "node2"], "ipam": "pve"})],
    "vnets": [
        vnet("apps", [subnet("10.20.50.0/24", gateway="10.20.50.1", snat=True, dhcp_range=["10.20.50.100-10.20.50.199"]),
                      subnet("10.20.51.0/24", "new", {"gateway": "10.20.51.1"}, running=False)],
             [guest(251, "web1", "node1"), guest(261, "cache1", "node1")], zone="internal", alias="Application servers"),
        vnet("bench", [], [guest(271, "kube1", "node4")], [{"node": "node4", "reason": "missing vmbr7"}], zone="lab", tag=40, vlanaware=True),
        vnet("print", state="new", pending={"zone": "office", "alias": "Printers", "tag": 60, "isolate_ports": True}),
        vnet("staff", [], [guest(218, "shop1", "node2"), guest(245, "mail1", "node2")], zone="office", alias="Office", tag=10),
        vnet("visitor", [], [guest(231, "demo1", "node3")], state="deleted", zone="dmz", alias="Visitors", tag=30),
        vnet("voice", [], [guest(258, "phone1", "node2")], state="changed", pending={"alias": None, "tag": 21}, zone="office", alias="Phones", tag=20)],
    "other_pending": [{"kind": "controllers", "count": 1}], "staged_nodes": ["node3"],
    "nodes": [{"node": f"node{i}", "online": i != 5} for i in range(1, 6)], "error": None, "errors": [lost("node", "unreachable", "node5")]}
LAB_NODES = [{"node": "lab-a", "online": True}, {"node": "lab-b", "online": True}]
LAB2_ANSWER = {"zones": [], "vnets": [], "other_pending": [], "staged_nodes": [], "nodes": LAB_NODES, "error": None, "errors": []}


# ---- lab2 with one VLAN zone on lab-a: every read that can fail ----

def zone_row(name, node, status="available"):
    return {"id": f"network/{node}/zone/{name}", "type": "network", "network": name, "network-type": "zone", "zone-type": "vlan", "node": node, "status": status}


ZONES, VNETS = "/cluster/sdn/zones", "/cluster/sdn/vnets"
SDN = {**LAB2["paths"],
       ZONES: [{"zone": "office", "type": "vlan", "bridge": "vmbr0", "nodes": "lab-a"}],
       VNETS: [{"vnet": "staff", "zone": "office", "type": "vnet", "tag": 10}],
       "/cluster/sdn/vnets/staff/subnets": [],
       "/nodes/lab-a/qemu/201/config": {"net0": "virtio=BC:24:11:00:02:01,bridge=staff"}}
BROKEN = {**SDN, "/nodes/lab-a/sdn/zones/office/content": [{"vnet": "staff", "status": "error", "statusmsg": "missing vmbr0"}]}
OFFICE = zone("office", "vlan", [at("lab-a")], 1, bridge="vmbr0", nodes=["lab-a"])
STAFF = vnet("staff", [], [guest(201, "runner1", "lab-a")], zone="office", tag=10)


def sdn_answer(*errors, zones=(OFFICE,), vnets=(STAFF,), other=(), staged=(), error=None):
    return {"zones": None if zones is None else list(zones), "vnets": None if vnets is None else list(vnets), "other_pending": list(other),
            "staged_nodes": list(staged), "nodes": LAB_NODES, "error": error, "errors": list(errors)}


# case → (what Proxmox answers: path → data or status; the rows of zones in cluster/resources; the whole answer)
UP, DOWN = [zone_row("office", "lab-a")], [zone_row("office", "lab-a", "error")]
CASES = {
    "one zone": (SDN, UP, sdn_answer()),
    "a zone that does not work": (BROKEN, DOWN, sdn_answer(zones=[{**OFFICE, "nodes": [at("lab-a", "error", "missing vmbr0")]}],
                                                          vnets=[{**STAFF, "problems": [{"node": "lab-a", "reason": "missing vmbr0"}]}])),
    "its reason is not read": ({**BROKEN, "/nodes/lab-a/sdn/zones/office/content": 595}, DOWN, sdn_answer(
        lost("sdn.content/office", "unreachable", "lab-a"), zones=[{**OFFICE, "nodes": [at("lab-a", "error")]}])),
    "zones, not permitted": ({**SDN, ZONES: 403}, UP, sdn_answer(lost("sdn.zones", "not_permitted"), zones=None, error="not_permitted")),
    "zones, no sense": ({**SDN, ZONES: ["office"]}, UP, sdn_answer(lost("sdn.zones", "pve_error"), zones=None, error="pve_error")),
    "VNets": ({**SDN, VNETS: 403}, UP, sdn_answer(lost("sdn.vnets", "not_permitted"), zones=[{**OFFICE, "vnets": None}], vnets=None)),
    "subnets": ({**SDN, "/cluster/sdn/vnets/staff/subnets": 500}, UP, sdn_answer(lost("sdn.subnets/staff", "pve_error"), vnets=[{**STAFF, "subnets": None}])),
    "the others": ({**SDN, "/cluster/sdn/controllers": 403, "/cluster/sdn/fabrics/all": [], "/cluster/sdn/route-maps/entries": 500, "/cluster/sdn/prefix-lists": 403}, UP,
                   sdn_answer(lost("sdn.controllers", "not_permitted"), lost("sdn.fabrics", "pve_error"), lost("sdn.route-maps", "pve_error"),
                              lost("sdn.prefix-lists", "not_permitted"))),
    "an older Proxmox without route maps": ({**SDN, "/cluster/sdn/route-maps/entries": 501, "/cluster/sdn/prefix-lists": 501}, UP, sdn_answer()),
    "every other kind waits": ({**SDN, "/cluster/sdn/controllers": [{"controller": "evpn1", "type": "evpn", "asn": 65000, "state": "changed", "pending": {"asn": 65001}}],
                                "/cluster/sdn/fabrics/all": {"fabrics": [{"id": "ring", "state": "new", "pending": {"protocol": "ospf"}}, {"id": "old"}],
                                                             "nodes": [{"node_id": "lab-a", "fabric_id": "ring", "state": "new", "pending": {}}]},
                                "/cluster/sdn/route-maps/entries": [{"route-map-id": "out", "order": 1, "state": "deleted", "pending": {}}, {"route-map-id": "out", "order": 2}],
                                "/cluster/sdn/prefix-lists": [{"id": "lan", "state": "new", "pending": {}}]}, UP,
                               sdn_answer(other=[{"kind": "controllers", "count": 1}, {"kind": "fabrics", "count": 2}, {"kind": "route-maps", "count": 1},
                                                 {"kind": "prefix-lists", "count": 1}])),
    "a node's network": ({**SDN, "/nodes/lab-b/network": 595}, UP, sdn_answer(lost("network", "unreachable", "lab-b"))),
    "a guest": ({**SDN, "/nodes/lab-a/qemu/201/config": 403}, UP, sdn_answer(lost("guest.config", "not_permitted", "lab-a", 201), vnets=[{**STAFF, "guests": []}])),
    "the resources": (SDN, 403, sdn_answer(lost("cluster.resources", "not_permitted"), zones=[{**OFFICE, "nodes": [at("lab-a", "unknown")]}],
                                           vnets=[{**STAFF, "guests": None}])),
    "no state of the zone": (SDN, [], sdn_answer(zones=[{**OFFICE, "nodes": [at("lab-a", "unknown", "Proxmox reports no state")]}])),
}


@pytest.fixture
def sdn2(lab2):  # noqa: F811
    """ask(paths, rows of zones or a status, url) → the response of lab2's route."""
    from tests import lab2mock

    def ask(paths, rows=(), tail="/sdn"):
        resources = rows if isinstance(rows, int) else [*lab2mock.RESOURCES, *rows]
        lab2.over.update({**paths, "/cluster/resources": resources})
        return lab2.client.get(f"/api/v1/clusters/lab2/network{tail}")
    return ask


def acme(upstream, more=None):
    """acme-lab's Proxmox with its SDN: path → (status, body), to be changed by a test."""
    from tests.pvemock import RESOURCES
    paths = {**network_paths(NETWORK), **{p: (200, {"data": d}) for p, d in ACME["paths"].items()},
             "/cluster/resources": (200, {"data": [*RESOURCES, *ACME["resources"]]}), **(more or {})}
    dry = {n: (200, {"data": d}) for n, d in ACME["dry_run"].items()}
    guests = {f"/{v}/config": nets for v, nets in ACME["nets"].items()}

    def override(path, params):
        if path in paths:
            return copy.deepcopy(paths[path])
        if path == "/cluster/sdn/dry-run":
            return copy.deepcopy(dry.get(params["node"], (595, {"data": None})))
        nets = next((v for tail, v in guests.items() if path.endswith(tail)), None)
        return (200, {"data": dict(nets)}) if nets else None
    upstream.override = override
    return paths


def test_acme_lab(make, upstream):
    acme(upstream)
    assert data(make().get(URL)) == ACME_ANSWER


def test_lab2(sdn2):
    assert data(sdn2(LAB2["paths"])) == LAB2_ANSWER


@pytest.mark.parametrize("case", CASES)
def test_every_read(sdn2, case):
    paths, rows, want = CASES[case]
    assert data(sdn2(paths, rows)) == want


@pytest.mark.parametrize("node", ["node1", "node3", "node4"])
def test_the_dry_run(make, upstream, node):
    acme(upstream)
    raw = ACME["dry_run"][node]
    assert data(make().get(f"{URL}/dry-run/{node}")) == {"interfaces": raw["interfaces-diff"], "frr": raw["frr-diff"], "hidden": {"interfaces": [], "frr": []}}


def test_the_files_for_the_page_are_these_answers():
    def file(lab):
        return json.loads((ROOT / "fixtures" / "clu-01-synthetic" / f"sdn-{lab}.json").read_text())
    assert file("acme-lab")["sdn"] == ACME_ANSWER and file("lab2")["sdn"] == LAB2_ANSWER
    assert set(file("acme-lab")["dry_run"]) == set(ACME["dry_run"]) and file("lab2")["dry_run"]["lab-a"]["interfaces"] is None
    assert NET2["changes"] == {}
