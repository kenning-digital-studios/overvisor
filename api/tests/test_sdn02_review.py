# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: what the independent review found, each repaired since (it was a strict expected failure), and what it tried and found right."""
from __future__ import annotations

import pathlib

import httpx
import pytest

from app import sdnguard

from .net02lab import device, rows_of
from .sdn02lab import Config, apply, ask, aware, dry_run, file_of, subnet, vnet, world, zone
from .test_net02_write import make_lab as _make_net_lab  # noqa: F401
from .test_sdn02_guard import guest, guests
from .test_sdn02_write import lab, make_lab  # noqa: F401

NODES = ("node1", "node2", "node3")
LOCK = ("DELETE", "/lock")


# ---- the lock ----

# the token of a lock that Overvisor still holds is forgotten
@pytest.mark.parametrize("how", ["lose", 599])
def test_the_token_of_a_left_lock_survives_a_lost_answer(lab, how):  # noqa: F811
    lab.px.fail[LOCK] = [500] * 3
    assert "lock_left" in lab.new().json() and lab.lock["token"] == lab.px.lock
    lab.px.fail[LOCK], lab.px.fail["POST", "/lock"] = [500], [how]  # Proxmox is still slow
    r = lab.new(id="more", values={"zone": "office", "tag": 21})  # no other lock is asked for (this was 504 when the finding was written)
    assert (r.status_code, r.json()["error"]) == (409, "locked") and r.json()["lock_left"] and r.json()["lock_command"] == r.json()["command"]
    assert lab.px.lock is not None
    assert lab.lock["token"] == lab.px.lock  # else nobody can release it without force


# a write whose answer is lost does not say that the lock is left too
@pytest.mark.parametrize("how", ["lose", 595])
def test_a_lost_write_says_that_the_lock_is_left(lab, how):  # noqa: F811
    lab.px.fail["POST", "/vnets"], lab.px.fail[LOCK] = [how], [500] * 3
    r = lab.new()
    assert r.status_code == 504 and lab.px.lock is not None
    assert "lock_left" in r.json(), r.text


# nobody tries again to release the lock, unless Overvisor changes SDN once more or starts
def test_the_lock_is_released_when_the_watch_has_ended(lab):  # noqa: F811
    assert lab.new().status_code == 200
    d = lab.waits()["digest"]
    lab.px.fail["PUT", "/sdn"], lab.px.fail[LOCK] = ["lose"], [500] * 3  # it never reached Proxmox
    assert lab.go("POST", "/apply", {"digest": d, "confirm": "acme-lab"}).status_code == 504
    assert lab.until("failed", "applied")["state"] == "failed"
    assert lab.px.lock is None


# ---- what goes along ----

# settings that Overvisor does not show go along, and nobody is told
def test_a_waiting_setting_that_is_not_shown_is_named():
    now = Config([zone("lab", "simple")], [vnet("apps", "lab")], [subnet("lab", "apps", "10.20.50.0/24", "10.20.50.1")])
    then = now.copy()
    then.zones["lab"]["dhcp"] = "dnsmasq"
    then.subnets["lab-10.20.50.0-24"]["dhcp-range"] = [{"start-address": "10.20.50.100", "end-address": "10.20.50.200"}]
    _, no, warn = apply(world(now, then), now, then)
    assert "dhcp" in " ".join(r["text"] for r in (*no, *warn)).lower()


# the table of what waits shows such an object as changed, with the same values before and after
def test_the_table_of_what_waits_says_what_changes(lab):  # noqa: F811
    then = lab.px.then.copy()
    then.zones["lab"]["dhcp"] = "dnsmasq"
    lab.px.then = then
    r = lab.waits()
    it = next(o for o in r["objects"] if o["id"] == "lab")
    assert it["state"] == "changed"
    assert it["before"] != it["after"] or "dhcp" in str(it), it


# ---- the way back by hand ----

# the line `hwaddress` is not among those to take out: it stays and belongs to the paragraph above
def test_the_way_back_leaves_no_line_behind():
    now = Config([zone("office"), zone("lab", "simple")], [vnet("acct", "office", 10)])
    then = Config([zone("office"), zone("lab", "simple")], [vnet("acct", "office", 10), vnet("apps", "lab")], [subnet("lab", "apps", "10.20.50.0/24", "10.20.50.1")])
    lines = next(s["lines"] for s in sdnguard.recovery(world(now, then))[0]["steps"] if s["lines"])
    text = file_of(then, "node1", rows_of(1))
    mine = [x.strip() for x in next(p for p in text.split("\n\n") if "iface apps" in p).split("\n") if x.strip()]
    named = [x[1:].strip() for x in lines if x.startswith("+")]
    left = [x for x in mine if x not in named and not any(n.split()[0] == x.split()[0] for n in named)]
    assert left == []


# after the way back by hand Overvisor cannot apply the undoing: the file has it already
def test_the_undoing_can_be_applied_after_the_way_back():
    now, then = Config([zone("office")], [vnet("staff", "office", 10)]), Config([zone("office")])
    got, no, _ = apply(world(now, then), now, then, dry={"node2": None})  # node2's file was repaired by hand
    assert got == [], no


# ---- the watch ----

# a node whose own address did not answer before the apply is said to be cut off by it
def test_an_endpoint_that_was_silent_before(lab, upstream):  # noqa: F811
    real = lab.px.__call__

    def hook(request):
        if request.url.host == "10.20.0.22":
            raise httpx.ConnectError("refused", request=request)
        return real(request)
    upstream.hook = hook
    assert lab.new().status_code == 200
    if lab.put_in_force().status_code == 200:  # or it is refused, or said: also right
        w = lab.until("applied", "failed", "no_answer")
        assert w["state"] != "no_answer" or "that did before" not in w["detail"], w["detail"]


# `applied` does not say that nobody saw the reload of a node end
def test_the_task_of_a_node_is_never_seen(lab):  # noqa: F811
    del lab.px.reload["node3"]
    assert lab.new().status_code == 200 and lab.put_in_force().status_code == 200
    w = lab.until("applied", "failed")
    assert "node3" in w["detail"], w["detail"]


# ---- ordinary work ----

# a VXLAN zone with a node that is no peer can be staged, and then never applied
def test_a_node_that_is_no_peer():
    peers = "10.20.0.21,10.20.0.22"
    now, then = Config([zone("tun", "vxlan", peers=peers)]), Config([zone("tun", "vxlan", peers=peers)], [vnet("far", "tun", 5000)])
    staged, _, warn = ask(world(now), "create", "vnet", "far", zone="tun", tag=5000)
    assert staged == [] and [r["code"] for r in warn] == ["not_a_peer"], "it is refused at once: also right"
    got, no, _ = apply(world(now, then), now, then)
    assert got == [], no


# the lines of the way back have a * in place of an address
def test_no_star_in_the_way_back():
    then = Config([zone("tun", "vxlan", peers="10.20.0.21,10.20.0.22")], [vnet("far", "tun", 5000)])
    assert not any("*" in x for r in sdnguard.recovery(world(then, Config())) for s in r["steps"] for x in s["lines"])


# the usual names of VNets and zones are refused
@pytest.mark.parametrize("kind, name", [("vnet", "vlan30"), ("vnet", "vlan100"), ("vnet", "br10"), ("zone", "vlan10"), ("zone", "vxlan1")])
def test_a_usual_name_is_free(kind, name):
    w = world(Config([zone("office")]))
    more = dict(zone="office", tag=30) if kind == "vnet" else dict(type_="vlan")
    assert ask(w, "create", kind, name, **more)[0] == []


# ---- who uses a VNet ----

# a VNet goes although an interface of a node, and a guest on it, stand on it
@pytest.mark.parametrize("extra, more", [
    ([device("staff", "vnet"), device("staff.5", "vlan", cidr="10.99.0.1/24")], {}),
    ([device("staff", "vnet"), device("vmbr5", "bridge", bridge_ports="staff.5")], guests(guest(net="virtio=X,bridge=vmbr5")))], ids=["vlan", "bridge"])
def test_an_interface_of_a_node_stands_on_the_vnet(extra, more):
    w = world(Config([zone("office")], [vnet("staff", "office", 10, vlanaware=1)]), rows={"node1": [*rows_of(1), *extra]}, **more)
    assert "in_use" in ask(w, "delete", "vnet", "staff")[0]


# ---- tried, and right ----
@pytest.mark.parametrize("file, switch", [("overvisor-token.sh", "--sdn-config"), ("Set-OvervisorOpsToken.ps1", "SdnConfig")])
def test_the_scripts_have_the_switch(file, switch):
    """It was missing, and is there now: the answer of the API and api/README.md name it."""
    assert switch in (pathlib.Path(__file__).parents[2] / "scripts" / file).read_text(encoding="utf-8")


@pytest.mark.parametrize("is_aware", [False, True])
def test_a_free_tag_on_the_bridge_of_the_management(is_aware):
    rows = {n: aware(rows_of(int(n[-1])), "vmbr0") if is_aware else rows_of(int(n[-1])) for n in NODES}
    none, just, full = Config(), Config([zone("office", bridge="vmbr0")]), Config([zone("office", bridge="vmbr0")], [vnet("staff", "office", 30)])
    assert ask(world(none, rows=rows), "create", "zone", "office", type_="vlan", bridge="vmbr0")[0] == [] and ask(world(none, just, rows=rows), "create", "vnet", "staff", zone="office", tag=30)[0] == []
    assert ask(world(full, rows=rows), "change", "vnet", "staff", alias="Staff")[0] == [] and ask(world(full, rows=rows), "delete", "vnet", "staff")[0] == []
    for a, b in ((none, full), (full, none)):
        w = world(a, b, rows=rows)
        w.raw = rows
        assert apply(w, a, b)[0] == []


@pytest.mark.parametrize("extra", [
    [{**device("mgmt", "vlan", cidr="10.40.0.3/24"), "vlan-raw-device": "vmbr1", "vlan-id": "30"}], [device("eno4.30", "vlan"), device("vmbr6", "bridge", bridge_ports="eno4.30")],
    [device("vmbr7", "bridge", cidr="10.41.0.3/24", bridge_ports="vmbr1.30")]], ids=["another name", "below a bridge", "a port without a paragraph"])
def test_the_taken_tag_on_one_node_only(extra):
    rows = {"node3": [*rows_of(3), *extra]}
    one, all_ = Config([zone("office")]), Config([zone("office", nodes="node1")], [vnet("staff", "office", 30)])
    assert ask(world(one, rows=rows), "create", "vnet", "staff", zone="office", tag=30)[0] == ["tag_taken"]
    assert "tag_taken" in ask(world(all_, rows=rows), "change", "zone", "office", nodes=["node1", "node3"])[0]
    assert "tag_taken" in ask(world(Config([zone("office", bridge="vmbr0")], [vnet("staff", "office", 30)]), rows=rows), "change", "zone", "office", bridge="vmbr1")[0]
    assert ask(world(all_, rows=rows), "change", "vnet", "staff", alias="x")[0] == []


def test_two_subnets_of_somebody_else_overlap():
    then = Config([zone("lab", "simple")], [vnet("apps", "lab"), vnet("db", "lab")], [subnet("lab", "apps", "10.50.0.0/16", "10.50.0.1"), subnet("lab", "db", "10.50.1.0/24", "10.50.1.1")])
    assert "address_pulls" in apply(world(Config(), then), Config(), then)[0]


def test_force_is_in_no_call():
    code = (pathlib.Path(__file__).parents[1] / "app" / "pve_ops.py").read_text(encoding="utf-8")
    assert '"force"' not in code[code.index("SDN-01 phase 2"):]


def test_a_dry_run_that_leaves_out_a_waiting_subnet_is_told():
    now, then = Config([zone("lab", "simple")], [vnet("apps", "lab")]), Config([zone("lab", "simple")], [vnet("apps", "lab")], [subnet("lab", "apps", "10.20.50.0/24", "10.20.50.1")])
    assert dry_run(now, then, "node1", rows_of(1)) is None
    got, _, warn = apply(world(now, then), now, then)
    assert got == [] and "not_in_dry_run" in {r["code"] for r in warn}
