# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 1: the contract of `GET /api/v1/network`, written by hand before the code. For the page's tests:
fixtures/clu-01-synthetic/network-acme-lab.json and network-lab2.json hold the two whole answers of this file as JSON.

    answer      {nodes: [node], errors: [{scope, node, vmid, error}]}        errors: what else could not be read; the chips it costs are "unknown"
    node        {node, state: ok|offline|unread, error: null|not_permitted|unreachable|timeout|pve_error, pending, interfaces: [interface]}
    pending     null, or {text, interfaces: [name], complete, hidden: [line]}: Proxmox's diff as text (secrets cut out), the interfaces with a `staged` below,
                false when a part of the diff could not be assigned to one interface, and the lines of `text`, counted from 0, that look like a line on
                the other side only because of what was cut
    interface   {iface, type, active, autostart, addresses, gateway, gateway6, mtu, members: [name], on: [name], vlan: null|{id, raw_device}, vlan_aware,
                vids, bond: null|{mode, hash, primary}, sdn, comment, staged: null|new|changed|removed, running, carries: [chip]}
    addresses   [cidr]; "unknown" when they come from DHCP or a router, and an entry "unknown" beside a known one when that is so for one family only.
                `gateway` and `gateway6` are "unknown" then too
    raw_device  a name, null for a tag that has none (a port of Open vSwitch), "unknown" for a VLAN when Proxmox does not name it
    running     null, or for `staged: changed` {field: its running value} for each field that the staged change alters, `type` too; "unknown" when the diff does
                not tell it. The fields beside it are then the staged values. A removed interface is shown with its running values
    chip        {what, detail, how, via, after, by}
        what    management|corosync|storage|migration|backup|guests|sdn|unknown
        detail  text to show. For `unknown`: "<what about>: <reason>"
        how     address (it has the address) | endpoint | gateway | serves (it has the address of a storage's server) | subnet | routed (through the default gateway) | default (migration without a network
                of its own) | config (named in Proxmox's configuration) | staged (only once the staged change is applied);
                for `unknown`: name | not_found | not_read | no_route | dynamic | not_told
        via     [] when the interface has it itself, else the path from the one that has it: ["vmbr0", "bond0"] for a slave of bond0 under vmbr0
        after   true: not so now, only once the staged change (or what waits in SDN) is applied. A use then has `how: staged`
        by      "sdn" when `after` is true and it needs SDN's apply; else null

null: not set, or (`active`, `autostart`) not known. The chips say what is carried now, by the running configuration. An answer has no other key than these.
"""
import copy
import json
import re

import certifi
import httpx
import pytest
from fastapi.testclient import TestClient

from app.clusters import ClusterEntry
from app.main import create_app
from tests import lab2mock
from tests.conftest import APP_IP, TOKEN_ID
from tests.pvemock import ROOT, load

ACME, LAB2 = load("network"), load("network-lab2")
FIREWALL2 = load("firewall-lab2")


def chip(what, detail, how, *via):
    return {"what": what, "detail": detail, "how": how, "via": list(via), "after": how == "staged", "by": None}


def below(chips, *path):
    """The same chips on a port, a slave or a raw device: `path` is what lies between."""
    return [{**c, "via": [*c["via"], *path]} for c in chips]


def iface(name, type_, chips=(), **over):
    return {"iface": name, "type": type_, "active": True, "autostart": True, "addresses": [], "gateway": None, "gateway6": None, "mtu": None, "members": [],
            "on": [], "vlan": None, "vlan_aware": False if type_ == "bridge" else None, "vids": None, "bond": None, "sdn": False, "comment": None,
            "staged": None, "running": None, "carries": list(chips), **over}


def node(name, *interfaces, **over):
    return {"node": name, "state": "ok", "error": None, "pending": None, "interfaces": list(interfaces), **over}


# ---- acme-lab: bond, VLAN-aware bridge, storage VLAN, second link, a staged change, an offline node ----

# the target may have further portals, over any interface that has an address
PATH = chip("unknown", "storage san-iscsi: may carry another path of the iSCSI storage san-iscsi", "not_told")


def acme_node(n, guests, endpoint=True, extra=(), **over):
    host = 20 + n
    address = f"10.20.0.{host}"
    lan = [chip("management", address, "address"), *([chip("management", address, "endpoint")] if endpoint else []), chip("management", "10.20.0.1", "gateway"),
           chip("corosync", f"link 0, {address}", "address"), chip("storage", "files-smb, 10.20.0.38", "subnet"), chip("guests", guests, "config")]
    san = [chip("storage", "san-iscsi, 10.20.30.32", "subnet"), chip("storage", "san-vm, 10.20.30.32", "subnet"),
           *(chip("backup", f"{s}, 10.20.30.34", "subnet") for s in ("backup-a", "backup-a-enc", "backup-b-enc"))]
    move = [chip("migration", "10.20.31.0/24", "address")]

    def lowest(*path):
        a, b, c = below(lan, "vmbr0", *path), below(san, "bond0.30", *path), below(move, "bond0.31", *path)
        return [*a[:-1], *b[:2], *c, *b[2:], a[-1], *below([PATH], "vmbr0", *path)]  # in the order of `what`, then by `how`, then by text
    slave = {"mtu": 9000, "on": ["bond0"]}
    rows = [
        iface("bond0", "bond", lowest(), mtu=9000, members=["ens1f0", "ens1f1"], on=["vmbr0"], bond={"mode": "802.3ad", "hash": "layer3+4", "primary": None}),
        iface("bond0.30", "vlan", [*san, PATH], mtu=9000, addresses=[f"10.20.30.{host}/24"], vlan={"id": 30, "raw_device": "bond0"}, comment="Storage"),
        iface("bond0.31", "vlan", [*move, PATH], mtu=9000, addresses=[f"10.20.31.{host}/24"], vlan={"id": 31, "raw_device": "bond0"}, comment="Migration"),
        iface("eno1", "eth", [chip("corosync", f"link 1, 10.20.32.{host}", "address"), PATH], addresses=[f"10.20.32.{host}/24"], comment="Second cluster link"),
        iface("ens1f0", "eth", lowest("bond0"), **slave), iface("ens1f1", "eth", lowest("bond0"), **slave),
        iface("vmbr0", "bridge", [*lan, PATH], addresses=[f"{address}/24"], gateway="10.20.0.1", members=["bond0"], vlan_aware=True, vids="10 20 32 33"), *extra]
    for r in rows:
        r.update(over.pop(r["iface"], {}))
    return node(f"node{n}", *rows, **over)


ACME_ANSWER = {"nodes": [
    acme_node(1, "11 guests, 9 running"),
    acme_node(2, "4 guests, 4 running"),
    acme_node(3, "4 guests, 4 running", endpoint=False,
              pending={"text": ACME["changes"]["node3"], "interfaces": ["bond0.40", "eno1", "vmbr9"], "complete": True, "hidden": []},
              eno1={"mtu": 9000, "staged": "changed", "running": {"mtu": None}},
              extra=[iface("vmbr9", "bridge", active=None, comment="Test, not used", staged="removed")]),
    acme_node(4, "6 guests, 4 running", ens1f0={"active": False},  # a slave without a link still carries what its bond carries
              extra=[iface("vmbr1", "bridge", comment="Only between guests")]),
    node("node5", state="offline")], "errors": []}
ACME_ANSWER["nodes"][2]["interfaces"].insert(3, iface(
    "bond0.40", "vlan", active=False, addresses=["10.20.40.23/24"], mtu=9000, vlan={"id": 40, "raw_device": "bond0"}, comment="Backup, from January", staged="new",
    carries=[{**PATH, "after": True}]))  # it will have an address


# ---- lab2: one plain bridge, and a storage by name ----

NFS_NAME = chip("unknown", "storage nfs1: its server is a name, nas1.acme.example", "name")
MANAGEMENT = {n: [chip("management", a, "address"), chip("management", a, "endpoint"), chip("management", "10.20.0.1", "gateway")]
              for n, a in (("lab-a", "10.20.0.31"), ("lab-b", "10.20.0.32"))}
CARRIED = {n: {"management": MANAGEMENT[n], "corosync": [chip("corosync", f"link 0, {a}", "address")], "storage": [], "migration": [chip("migration", a, "default")],
               "backup": [], "guests": [chip("guests", g, "config")], "sdn": [], "unknown": [NFS_NAME]}
           for n, a, g in (("lab-a", "10.20.0.31", "2 guests, 2 running"), ("lab-b", "10.20.0.32", "2 guests, 1 running"))}


def lab2_node(name, vmbr0=None, extra=(), everywhere=(), **chips):
    """chips: what → the chips that differ from the usual ones. everywhere: unknown on each interface by itself, not handed down."""
    own = [c for w, usual in CARRIED[name].items() for c in chips.get(w, usual)]
    address = MANAGEMENT[name][0]["detail"]
    lower = [c if c in everywhere else below([c], "vmbr0")[0] for c in own]
    return node(name, iface("eno1", "eth", lower, autostart=False, on=["vmbr0"]),
                iface("vmbr0", "bridge", own, **{"addresses": [f"{address}/24"], "gateway": "10.20.0.1", "members": ["eno1"], **(vmbr0 or {})}), *extra)


def lab2_answer(*errors, **chips):
    """chips: as in lab2_node; a function gets the usual ones of its node."""
    def of(name):
        return lab2_node(name, **{w: c(CARRIED[name].get(w)) if callable(c) else c for w, c in chips.items()})
    return {"nodes": [of("lab-a"), of("lab-b")],
            "errors": [{"scope": s, "node": n, "vmid": v, "error": e} for s, n, v, e in errors]}


LAB2_ANSWER = lab2_answer()


def everywhere(*lost):
    """What is unknown on every interface, and the usual unknown."""
    return {"everywhere": lambda _: list(lost), "unknown": [*lost, NFS_NAME]}


def unread(about, what, why="not permitted"):
    return chip("unknown", f"{about}: {what} could not be read ({why})", "not_read")


# One example for each read that can fail: the path, what Proxmox says, and the whole answer.
FAILED = {
    "status": ("/cluster/status", 403, lab2_answer(
        ("cluster.status", None, None, "not_permitted"), management=lambda usual: usual[1:], migration=[],  # the endpoint and the gateway are still known
        **everywhere(unread("management", "the node's address"), unread("migration", "the node's address")))),
    "corosync": ("/cluster/config/nodes", 403, lab2_answer(
        ("cluster.corosync", None, None, "not_permitted"), corosync=[], **everywhere(unread("corosync", "the cluster's links")))),
    "options": ("/cluster/options", 403, lab2_answer(
        ("cluster.options", None, None, "not_permitted"), migration=[], **everywhere(unread("migration", "the datacenter options")))),
    "storage": ("/storage", 403, lab2_answer(
        ("storage", None, None, "not_permitted"), unknown=[unread("storage", "the list of storages")])),
    "zones": ("/cluster/sdn/zones", 403, lab2_answer(
        ("sdn.zones", None, None, "not_permitted"), unknown=[unread("SDN", "the list of zones"), NFS_NAME])),
    "vnets": ("/cluster/sdn/vnets", 403, lab2_answer(
        ("sdn.vnets", None, None, "not_permitted"), unknown=[unread("SDN", "the list of VNets"), NFS_NAME])),
    "guests": ("/cluster/resources", 403, lab2_answer(
        ("guests", None, None, "not_permitted"), guests=[], unknown=[unread("guests", "the list of guests"), NFS_NAME])),
    "a guest": ("/nodes/lab-a/qemu/202/config", 403, {
        "nodes": [lab2_node("lab-a", guests=[chip("guests", "1 guest, 1 running", "config")],
                            unknown=[unread("guests", "the network cards of 1 guest"), NFS_NAME]), LAB2_ANSWER["nodes"][1]],
        "errors": [{"scope": "guest.config", "node": "lab-a", "vmid": 202, "error": "not_permitted"}]}),
    "a node, not permitted": ("/nodes/lab-a/network", 403, {
        "nodes": [node("lab-a", state="unread", error="not_permitted"), LAB2_ANSWER["nodes"][1]], "errors": []}),
    "a node, cut off": ("/nodes/lab-a/network", 595, {  # its name is in cluster/status, and that says online
        "nodes": [node("lab-a", state="unread", error="unreachable"), LAB2_ANSWER["nodes"][1]], "errors": []}),
    "a node, error": ("/nodes/lab-a/network", 500, {
        "nodes": [node("lab-a", state="unread", error="pve_error"), LAB2_ANSWER["nodes"][1]], "errors": []}),
    "a node, no sense": ("/nodes/lab-a/network", [{"type": "bridge"}], {
        "nodes": [node("lab-a", state="unread", error="pve_error"), LAB2_ANSWER["nodes"][1]], "errors": []}),
}

# SDN: a VLAN zone on vmbr0 with one VNet. runner1 (201) has its network card in the VNet, build2 (202) in VLAN 20 of vmbr0.
SDN_PATHS = {
    "/cluster/sdn/zones": [{"zone": "office", "type": "vlan", "bridge": "vmbr0", "nodes": "lab-a", "digest": "d" * 40}],
    "/cluster/sdn/vnets": [{"vnet": "staff", "zone": "office", "type": "vnet", "tag": 10, "digest": "d" * 40}],
    "/nodes/lab-a/network": [*LAB2["paths"]["/nodes/lab-a/network"], {"iface": "staff", "type": "vnet", "active": 1, "autostart": 1, "method": "manual"}],
    "/nodes/lab-a/qemu/201/config": {"net0": "virtio=BC:24:11:00:02:01,bridge=staff"},
    "/nodes/lab-a/qemu/202/config": {"net0": "virtio=BC:24:11:00:02:02,bridge=vmbr0,tag=20"}}
SDN_ANSWER = {"nodes": [
    lab2_node("lab-a", guests=[chip("guests", "1 guest, 1 running", "config", "staff"), chip("guests", "VLAN 20: 1 guest, 1 running", "config")],
              sdn=[chip("sdn", "zone office (VNet staff)", "config")],
              extra=[iface("staff", "vnet", [chip("guests", "1 guest, 1 running", "config"), chip("sdn", "VNet staff, zone office", "config")], sdn=True)]),
    LAB2_ANSWER["nodes"][1]], "errors": []}
SDN_ANSWER["nodes"][0]["interfaces"].insert(1, SDN_ANSWER["nodes"][0]["interfaces"].pop())


# ---- the real answers ----

def data(resp):
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body) == {"data", "fetched_at", "stale"} and body["stale"] is False
    # the SDN tests use this too; what `edit` says in its answer is in test_sdn02_write.py
    path = resp.request.url.path
    return without_edit(body["data"]) if path.endswith("/network") else without_sdn_edit(body["data"]) if path.endswith("/network/sdn") else body["data"]


def without_sdn_edit(answer):
    """The same for SDN-01 phase 2: `edit` at the top and in each object, and beside that of a subnet its `id`. Here only their shape, and that nothing can be changed without sdn_config."""
    e = answer.pop("edit")
    assert set(e) == {"can", "code", "why", "digest", "lock_left", "lock_command"} and e["code"] == "off" and e["can"] is False and e["why"] and e["lock_left"] is e["lock_command"] is None
    scopes = {x["scope"].partition("/")[0] for x in answer["errors"]}
    known = not scopes & {"sdn.zones", "sdn.vnets", "sdn.subnets", "sdn.controllers", "sdn.fabrics", "sdn.route-maps", "sdn.prefix-lists"}
    assert bool(re.fullmatch(r"[0-9a-f]{64}", e["digest"] or "")) == known or scopes & {"sdn.subnets"}  # subnets: also when only the running ones were not read
    subnets = [s for v in answer["vnets"] or [] for s in v["subnets"] or []]
    for o in [*(answer["zones"] or []), *(answer["vnets"] or []), *subnets]:
        assert o.pop("edit") == {"can": False, "code": "off", "why": e["why"], "delete": False, "delete_code": "off", "delete_why": e["why"]}
    for s in subnets:
        name = s.pop("id")
        assert name is None or re.fullmatch(r"[A-Za-z0-9]{2,8}-[0-9a-f.:]+-[0-9]+", name)
    return answer


def without_edit(answer):
    """Phase 2 adds `edit` (what it says: test_net02_write.py). Its digest has a key of the process, so it is in no file. Here only its shape, and that nothing can be changed
    without node_config; everything else is compared as before."""
    for n in answer["nodes"]:
        e = n.pop("edit")
        assert set(e) == {"can", "code", "why", "digest"} and e["code"] == "off" and e["can"] is False and e["why"]
        assert (n["state"] == "ok") == bool(re.fullmatch(r"[0-9a-f]{64}", e["digest"] or ""))
        for i in n["interfaces"] or []:
            assert i.pop("edit") == {"can": False, "code": "off", "why": e["why"], "delete": False, "delete_code": "off", "delete_why": e["why"]}
    return answer


def network_paths(raw):
    """path → (status, body), as Proxmox answers: `changes` beside `data` while something is staged."""
    changes = {f"/nodes/{n}/network": {"changes": t} for n, t in raw["changes"].items()}
    return {p: (200, {"data": d, **changes.get(p, {})}) for p, d in raw["paths"].items()}


@pytest.fixture
def lab2(settings, clock, jwks, upstream, tmp_path):
    """ask(path → data or status, or a function of the parameters that gives one) → the response of lab2's route."""
    lab, over = lab2mock.Lab2(), {}
    paths = network_paths(LAB2)

    def handler(request):
        path = request.url.path[len("/api2/json"):]
        if path in over:
            v = over[path](request.url.params) if callable(over[path]) else over[path]
            return httpx.Response(v, json={"data": None}) if isinstance(v, int) else httpx.Response(200, json={"data": v})
        if path in paths:
            return httpx.Response(paths[path][0], json=copy.deepcopy(paths[path][1]))
        if "/firewall/" in path:
            got = FIREWALL2["paths"].get(path, FIREWALL2["no_file"].get(path.rsplit("/", 1)[1]))
            return httpx.Response(200, json={"data": got})
        if path.endswith("/config"):
            return httpx.Response(200, json={"data": FIREWALL2["nets"][path.split("/")[-2]]})
        return lab.handler(request)
    upstream.router.route(host__regex=lab2mock.LAB2_HOST_RE, port=8006).mock(side_effect=handler)
    token = tmp_path / "lab2-token"
    token.write_text(lab2mock.LAB2_SECRET)
    clusters = [ClusterEntry(id="acme-lab", name="acme-lab", site="Head office", endpoints=settings.endpoints, ca=certifi.where(),
                             read_token_id=TOKEN_ID, read_token_file=settings.token_file),
                ClusterEntry(id="lab2", name="lab2", site="Lab rack", endpoints=lab2mock.LAB2_ENDPOINTS, ca=certifi.where(),
                             read_token_id=lab2mock.LAB2_TOKEN_ID, read_token_file=str(token))]
    # /cluster/status is what tells lab2's identity: it is read once before a test breaks it
    app = create_app(settings, clusters=clusters, jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
    with TestClient(app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000") as c:
        c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), role='viewer')}"
        assert c.get("/api/v1/clusters/lab2/cluster/status").status_code == 200
        clock.t += 6  # that answer is kept for 5 s

        def ask(broken=None):
            over.update(broken or {})
            return c.get("/api/v1/clusters/lab2/network")
        ask.client, ask.over = c, over
        yield ask


def test_acme_lab(make, upstream):
    paths = network_paths(ACME)
    upstream.override = lambda path, params: copy.deepcopy(paths.get(path))
    assert data(make().get("/api/v1/network")) == ACME_ANSWER


def test_lab2(lab2):
    assert data(lab2()) == LAB2_ANSWER


@pytest.mark.parametrize("case", FAILED)
def test_a_read_that_fails(lab2, case):
    path, how, want = FAILED[case]
    assert data(lab2({path: how})) == want


def test_sdn(lab2):
    assert data(lab2(SDN_PATHS)) == SDN_ANSWER


@pytest.mark.parametrize("lab, want", [("acme-lab", ACME_ANSWER), ("lab2", LAB2_ANSWER)], ids=["acme-lab", "lab2"])
def test_the_files_for_the_ui_are_these_answers(lab, want):
    assert json.loads((ROOT / "fixtures" / "clu-01-synthetic" / f"network-{lab}.json").read_text()) == want
