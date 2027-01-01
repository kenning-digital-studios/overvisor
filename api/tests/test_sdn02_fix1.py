# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2, the fix round: what was seen on the real test cluster and the decisions on the review, beside the tests of test_sdn02_review.py."""
from __future__ import annotations

import asyncio
import time

import httpx
import pytest

from app import netguard, sdnguard, sdnmodel, sdnwatch
from app.pve_ops import without_place

from .net02lab import device, facts, reads, rows_of
from .net02lab import ask as ask_node
from .sdn02lab import Config, apply, ask, dries, file_of, subnet, vnet, world, zone
from .test_net02_write import make_lab as _make_net_lab  # noqa: F401
from .test_sdn02_guard import base, guest, guests, then_of
from .test_sdn02_watch import World, run
from .test_sdn02_write import lab, make_lab  # noqa: F401

NODES = ("node1", "node2", "node3")
LOCK = ("DELETE", "/lock")
MORE = {"id": "more", "values": {"zone": "office", "tag": 21}}


def soon(check, why=""):
    for _ in range(300):
        if check():
            return
        time.sleep(0.01)
    raise AssertionError(why)


# ---- the lock (1, 2) ----

@pytest.mark.parametrize("path, how, status", [("/vnets", "lose", 504), ("/vnets", 595, 504), ("/vnets", 400, 502), ("/vnets", 500, 502), ("/vnets", 403, 403)])
def test_every_error_says_that_the_lock_is_left(lab, path, how, status):  # noqa: F811
    lab.px.fail["POST", path], lab.px.fail[LOCK] = [how], [500] * 3
    r = lab.new()
    assert r.status_code == status and "--force" in r.json()["lock_command"] and "still holds" in r.json()["lock_left"], r.text
    assert lab.lock["token"] == lab.px.lock and lab.audit()[-1]["result"]["lock_left"] is True


def test_a_refusal_says_it_too_and_the_page_has_it(lab):  # noqa: F811
    assert (lab.page()["edit"]["lock_left"], lab.page()["edit"]["lock_command"]) == (None, None)
    lab.px.fail[LOCK] = [500] * 3
    r = lab.new(id="voice", values={"zone": "office", "tag": 10})
    assert r.json()["error"] == "refused" and r.json()["lock_left"]
    edit = lab.page()["edit"]
    assert "still holds" in edit["lock_left"] and "--force" in edit["lock_command"] and (edit["can"], edit["code"], edit["why"]) == (False, "locked", edit["lock_left"])
    assert lab.new(**MORE).status_code == 200 and lab.page()["edit"]["lock_left"] is None


def test_nothing_is_sent_while_an_old_lock_cannot_be_released(lab):  # noqa: F811
    lab.px.fail[LOCK] = [500] * 4
    assert lab.new().status_code == 200
    n = len(lab.px.writes)
    r = lab.new(**MORE)
    assert r.json()["error"] == "locked" and [w[:2] for w in lab.px.writes[n:]] == [("DELETE", "/cluster/sdn/lock")] and "more" not in lab.px.then.vnets
    assert lab.lock["token"] == lab.px.lock


def test_a_token_that_dies_before_the_lock_is_released(lab):  # noqa: F811
    """The change is saved. The answer, the page and the audit say that the lock is left, and how to release it by hand."""
    lab.px.fail[LOCK] = [401] * 3
    r = lab.new()
    assert r.status_code == 200 and "still holds" in r.json()["lock_left"] and "pvesh delete /cluster/sdn/lock" in r.json()["lock_command"]
    assert "pvesh delete /cluster/sdn/lock" in lab.page()["edit"]["lock_command"] and lab.audit()[-1]["result"]["lock_left"] is True


def test_a_lock_of_which_nobody_knows_is_on_the_page(lab):  # noqa: F811
    lab.px.fail["POST", "/lock"] = ["done"]
    assert lab.new().json()["error"] == "lock_unknown"
    edit = lab.page()["edit"]
    assert "may" in edit["lock_left"] and edit["lock_command"] and (edit["can"], edit["code"]) == (True, None)  # the next write finds out


def test_the_lock_is_tried_again_in_the_background(lab):  # noqa: F811
    waits = []

    async def pause(seconds):
        waits.append(seconds)
        await asyncio.sleep(0.01)
    lab.app.state.sdn_lock.k.pause = pause
    lab.px.fail[LOCK] = [500] * 6
    assert "lock_left" in lab.new().json()
    soon(lambda: lab.px.lock is None and lab.lock is None)
    soon(lambda: not lab.app.state.sdn_lock.keeping)
    lines = [x for x in lab.audit() if x["route"] == "sdn_unlock"]
    assert [x["phase"] for x in lines] == ["attempt", "result"] and lines[1]["result"]["status"] == 200 and set(waits) == {30.0} and len(waits) >= 4  # one record for all of the tries


def test_the_token_is_kept_when_the_file_cannot_be_written(lab, monkeypatch):  # noqa: F811
    from app.state import StateError
    real, calls = lab.store.__class__.save_sdn_lock, []

    def full(self, cluster, record):
        calls.append(record)
        if len(calls) == 2:
            raise StateError("full")
        return real(self, cluster, record)
    monkeypatch.setattr(lab.store.__class__, "save_sdn_lock", full)
    lab.px.fail[LOCK] = [500] * 3
    r = lab.new()
    assert r.json()["error"] == "state_failed" and r.json()["lock_left"] and lab.px.lock is not None
    assert lab.new(**MORE).status_code == 200 and lab.px.lock is None and lab.lock is None


def test_proxmoxs_words_without_the_place_in_its_code(lab):  # noqa: F811
    assert without_place("invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 438..") == "invalid lock token provided!"
    assert without_place("no file at /etc/pve/x line 3") == "no file at /etc/pve/x line 3" and without_place(None) is None
    lab.px.lock = "somebody"
    die = lab.px.die
    lab.px.die = lambda message, status=500: die(f"{message} at /usr/share/perl5/PVE/Network/SDN.pm line 438..", status)
    r = lab.new()
    assert "already locked" in r.json()["detail"] and "perl5" not in r.text and "line 438" not in str(lab.audit())


# ---- what is asked for ----

@pytest.mark.parametrize("kind, id_", [("vnet", "far-away"), ("vnet", "x"), ("vnet", "9lives"), ("zone", "much2long"), ("zone", "a b")])
def test_check_refuses_a_malformed_name_as_the_write_does(lab, kind, id_):  # noqa: F811
    values = {"zone": "office", "tag": 30} if kind == "vnet" else {"bridge": "vmbr1"}
    more = {"type": "vlan"} if kind == "zone" else {}
    r = lab.go("POST", "/check", {"digest": lab.digest(), "op": "create", "kind": kind, "id": id_, "values": values, **more})
    assert r.status_code == 422 and list(r.json()["errors"]) == ["id"], r.text
    assert lab.new(f"/{kind}s", id=id_, values=values, **more).status_code == 422 and lab.px.writes == []


# ---- what goes along (3) ----

def both(change):
    now, then = then_of(change)
    return now, then, apply(world(now, then), now, then)


@pytest.mark.parametrize("change, name", [
    (lambda c: c.zones["lab"].update(dhcp="dnsmasq"), "dhcp"), (lambda c: c.zones["office"].update(dns="names"), "dns"), (lambda c: c.zones["office"].pop("ipam"), "ipam"), (lambda c: c.zones["office"].update(ipam="nb1"), "ipam"),
    (lambda c: c.subnets["lab-10.20.50.0-24"].update({"dhcp-range": [{"start-address": "10.20.50.9", "end-address": "10.20.50.19"}]}), "dhcp-range"),
    (lambda c: c.zones.update(more=zone("more", "simple", dhcp="dnsmasq")), "dhcp")])
def test_settings_of_dhcp_dns_and_ipam_are_not_applied(change, name):
    got, no, _ = both(change)[2]
    assert got == ["not_offered"] and f": {name}." in no[0]["text"], no


def test_another_setting_is_said():
    now, then, (got, no, warn) = both(lambda c: c.zones["office"].update({"bridge-disable-mac-learning": 1}))
    assert got == [] and [r["code"] for r in warn] == ["also_waits"] and "bridge-disable-mac-learning" in warn[0]["text"], no
    w = world(now, then)
    assert sdnmodel.unseen(w.running, w.staged, "zone", "office") == ["bridge-disable-mac-learning"] and sdnmodel.unseen(w.running, w.staged, "zone", "lab") == []


@pytest.mark.parametrize("much", [False, True])
def test_the_settings_of_a_deleted_object_go_with_it(much):
    """Decided so: they do not count as waiting."""
    now = Config([zone("lab", "simple", dhcp="dnsmasq", dns="names", ipam="nb1"), zone("office")], [vnet("apps", "lab"), vnet("staff", "office", 10)],
                 [{**subnet("lab", "apps", "10.20.50.0/24", "10.20.50.1"), "dhcp-range": [{"start-address": "10.20.50.9", "end-address": "10.20.50.19"}]}])
    then = now.copy()
    then.subnets.clear()
    if much:
        then.vnets.pop("apps"), then.zones.pop("lab")
    got, no, warn = apply(world(now, then), now, then)
    assert got == [] and "also_waits" not in [r["code"] for r in warn], no
    then.zones["office"]["dhcp"] = "dnsmasq"  # that of one that stays does
    assert apply(world(now, then), now, then)[0] == ["not_offered"]


def test_what_was_there_before_does_not_wait():
    now, then = Config([zone("lab", "simple", dhcp="dnsmasq")]), Config([zone("lab", "simple", dhcp="dnsmasq")], [vnet("apps", "lab")])
    assert apply(world(now, then), now, then)[0] == []


# ---- the way back (4, 5) ----

def lines(now, then, node="node1"):
    w = world(now, then)
    return next(r for r in sdnguard.recovery(w, dries(w, now, then)) if r["node"] == node)["steps"][1]["lines"]


def edited(text, them):
    """As somebody at the console does what the step says."""
    parts = {p.split("\n")[0]: p.split("\n")[1:] for p in text.split("\nauto ")[1:]}
    at, new = None, {x[len("+auto "):] for x in them if x.startswith("+auto ")}
    for x in them:
        if x[1:].startswith("auto "):
            at = x[6:]
            if x[0] == "-":
                parts[at] = [f"iface {at}"]
        elif x.startswith("  iface "):
            at = x[8:]
        elif x[0] == "+" and at not in new:
            parts[at].remove(x[1:])
        elif x[0] == "-" and not x[1:].startswith("iface "):
            parts[at].insert(1, x[1:])
    return {n: sorted(y for y in p if y.strip()) for n, p in parts.items() if n not in new}


CHANGES = {
    "a new VNet in a Simple zone": lambda c: (c.vnets.update(blue=vnet("blue", "lab")), c.subnets.update({"lab-10.20.61.0-24": subnet("lab", "blue", "10.20.61.0/24", "10.20.61.1", snat=1)})),
    "one goes": lambda c: (c.vnets.pop("apps"), c.subnets.clear()), "a subnet": lambda c: c.subnets.update({"lab-10.20.61.0-24": subnet("lab", "apps", "10.20.61.0/24", "10.20.61.1", snat=1)}),
    "a tunnel": lambda c: (c.zones.update(tun=zone("tun", "vxlan", peers="10.20.0.21,10.20.0.22")), c.vnets.update(far=vnet("far", "tun", 5000))), "a tag": lambda c: c.vnets["staff"].update(tag=12),
    "an alias": lambda c: c.vnets["apps"].update(alias="Apps"),
    # the text of a difference gives the last lines of a new paragraph to the one above it when they are the same
    "a VNet between two others": lambda c: c.vnets.update(rooms=vnet("rooms", "lab"), books=vnet("books", "lab"))}


@pytest.mark.parametrize("name", CHANGES)
def test_who_follows_the_lines_has_the_old_file_again(name):
    now, then = then_of(CHANGES[name])
    for i, node in enumerate(NODES, 1):
        them = lines(now, then, node)
        assert not any("*" in x or "…" in x for x in them), them
        assert edited(file_of(then, node, rows_of(i), 2), them) == edited(file_of(now, node, rows_of(i)), []), (node, them)


# ---- the order of the lines ----

def in_the_file(text, name):
    return next(p for p in text.split("\n\n") if p.startswith(f"auto {name}\n")).rstrip("\n").split("\n")


@pytest.mark.parametrize("name, vnet_", [("a new VNet in a Simple zone", "blue"), ("a VNet between two others", "books"), ("a tunnel", "vxlan_far"), ("one goes", "apps")])
def test_a_whole_paragraph_has_the_order_of_the_file(name, vnet_):
    now, then = then_of(CHANGES[name])
    for i, node in enumerate(NODES, 1):
        sign, side, version = ("-", now, 1) if name == "one goes" else ("+", then, 2)
        want, them = [sign + x for x in in_the_file(file_of(side, node, rows_of(i), version), vnet_)], lines(now, then, node)
        at = them.index(want[0])
        assert them[at:at + len(want)] == want
        assert at + len(want) == len(them) or them[at + len(want)].startswith((f"{sign}auto ", "  iface "))


def test_the_address_comes_right_after_iface_and_ip_forward_last():
    now, then = then_of(lambda c: (c.vnets.update(blue=vnet("blue", "lab", alias="Blue")), c.subnets.update({"lab-10.20.61.0-24": subnet("lab", "blue", "10.20.61.0/24", "10.20.61.1")})))
    them = lines(now, then)
    at = them.index("+iface blue")
    assert them[at + 1] == "+\taddress 10.20.61.1/24" and them[at + 2].startswith("+\thwaddress ") and them[-2:] == ["+\talias Blue", "+\tip-forward on"]


def test_in_a_paragraph_that_stays_the_old_line_stands_before_the_new_one_at_its_place():
    now, then = then_of(lambda c: (c.vnets["apps"].update(alias="Apps"), c.subnets["lab-10.20.50.0-24"].update(gateway="10.20.50.2")))
    them = lines(now, then)
    assert [x for x in them if "address" in x or "alias" in x] == ["-\taddress 10.20.50.1/24", "+\taddress 10.20.50.2/24", "+\talias Apps"] and them[0] == "  iface apps", them


def test_the_hardware_address_is_that_of_the_dry_run():
    now, then = then_of(CHANGES["a new VNet in a Simple zone"])
    assert "+\thwaddress BC:24:11:AA:BB:CC" in lines(now, then)


def test_the_last_step_says_where_to_undo_it():
    now, then = then_of(CHANGES["a tag"])
    text = sdnguard.recovery(world(now, then))[0]["steps"][-1]["text"]
    assert "undo the change in Proxmox" in text and "apply it there" in text


def test_a_file_that_was_repaired_by_hand():
    now, then = Config([zone("office")], [vnet("staff", "office", 10)]), Config([zone("office")])
    w = world(now, then)
    dry = dries(w, now, then, dry={"node2": None})
    no, warn = sdnguard.staged(w, dry)
    assert no == [] and [r["text"] for r in warn if r["code"] == "has_already"] == ["The file of node2 has already what waits: nothing changes in it."]
    assert [r["node"] for r in sdnguard.recovery(w, dry)] == ["node1", "node3"]


# ---- VXLAN (6) ----

@pytest.mark.parametrize("mtu", [None, "9000"])
def test_a_node_that_is_no_peer_gets_the_tunnel_with_its_own_address(mtu):
    rows = {n: [{**r, **({"mtu": mtu} if mtu and r["iface"] in ("vmbr0", "bond0", "eno1", "eno2") else {})} for r in rows_of(int(n[-1]))] for n in NODES}
    now = Config([zone("tun", "vxlan", peers="10.20.0.21,10.20.0.22")])
    then = now.copy()
    then.vnets["far"] = vnet("far", "tun", 5000)
    w = world(now, then, rows=rows)
    w.raw = rows
    assert apply(w, now, then)[0] == []
    them = next(r for r in sdnguard.recovery(w, dries(w, now, then)) if r["node"] == "node3")["steps"][1]["lines"]
    assert "+\tvxlan-local-tunnelip 10.20.0.23" in them and f"+\tmtu {8950 if mtu else 1450}" in them


# ---- names (7) ----

@pytest.mark.parametrize("name", ["vlan30", "br10", "vxlan1", "vrf2", "dummy0"])
def test_a_usual_name_that_a_node_has_is_taken(name):
    rows = {"node3": [*rows_of(3), device(name, "bridge")]}
    w = world(base(), rows=rows)
    assert ask(w, "create", "vnet", name, zone="office", tag=30)[0] == ["exists"] and ask(w, "create", "zone", name, type_="simple")[0] == []


@pytest.mark.parametrize("name", ["eno1", "bond0", "vmbr5", "tap100", "lo", "docker0"])
def test_a_name_of_a_card_stays_refused(name):
    assert "exists" in ask(world(base()), "create", "vnet", name, zone="office", tag=30)[0]


# ---- who stands on a VNet (8) ----

ON_TOP = [device("staff.5", "vlan"), device("vmbr5", "bridge", bridge_ports="staff.5")]


def test_a_node_leaves_the_zone_while_a_bridge_stands_on_the_vnet():
    w = world(base(), rows={"node2": [*rows_of(2), *ON_TOP]}, **guests(guest(node="node2", net="virtio=X,bridge=vmbr5")))
    got, no, _ = ask(w, "change", "zone", "office", nodes=["node1", "node3"])
    assert got == ["in_use"] and any("lab102" in r["text"] and r["text"].startswith("On node2") for r in no), no
    assert ask(w, "change", "zone", "office", nodes=["node1", "node2"])[0] == []


def test_an_apply_that_takes_it_is_refused_too():
    now, then = then_of(lambda c: c.vnets.pop("staff"))
    rows = {"node2": [*rows_of(2), *ON_TOP]}
    w = world(now, then, rows=rows)
    w.raw = {n: rows.get(n) or rows_of(int(n[-1])) for n in NODES}
    assert "in_use" in apply(w, now, then)[0]


# ---- a zone with a bridge that is missing ----

def broken(*more, **zbad):
    c = base()
    c.zones["zbad"] = zone("zbad", bridge="vmbr9", **zbad)
    c.vnets["lost"] = vnet("lost", "zbad", 70)
    for r in more:
        c.vnets[r["vnet"]] = r
    return c


def test_a_broken_zone_does_not_stop_a_new_vnet():
    c = broken()
    w = world(c)
    assert ask(w, "create", "vnet", "voice", zone="office", tag=20)[0] == [] and ask(w, "create", "vnet", "blue", zone="lab")[0] == []
    then = c.copy()
    then.vnets["blue"] = vnet("blue", "lab")
    assert ask(world(c, then), "create", "subnet", "lab-10.20.61.0-24", vnet_="blue", cidr="10.20.61.0/24", gateway="10.20.61.1")[0] == []
    then.subnets["lab-10.20.61.0-24"] = subnet("lab", "blue", "10.20.61.0/24", "10.20.61.1")
    assert apply(world(c, then), c, then)[0] == []


def test_a_broken_zone_can_be_repaired_and_taken_away():
    c = broken()
    for change in (lambda x: x.zones["zbad"].update(bridge="vmbr1"), lambda x: x.vnets.pop("lost"), lambda x: (x.vnets.pop("lost"), x.zones.pop("zbad"))):
        then = c.copy()
        change(then)
        got, no, _ = apply(world(c, then), c, then)
        assert got == [], no
    w = world(c)
    assert ask(w, "change", "zone", "zbad", bridge="vmbr1")[0] == [] and ask(w, "delete", "vnet", "lost")[0] == []
    rows = {"node1": [*rows_of(1), device("vmbr9", "bridge")]}
    assert ask(world(c, rows=rows), "change", "zone", "zbad", nodes=["node1"])[0] == []


def test_everything_else_keeps_the_refusal():
    c = broken()
    assert "carries" in ask(world(c), "change", "vnet", "staff", tag=12)[0]  # what runs, in a zone that works
    assert "carries" in ask(world(c), "change", "vnet", "lost", alias="x")[0] and "carries" in ask(world(c), "change", "zone", "zbad", mtu=1400)[0]
    used = world(c, **guests(guest(net="virtio=X,bridge=lost")))
    assert {"carries", "in_use"} <= set(ask(used, "delete", "vnet", "lost")[0]) and "carries" in ask(used, "change", "zone", "zbad", bridge="vmbr1")[0]
    stands = world(c, rows={"node1": [*rows_of(1), device("lost.5", "vlan")]})
    assert "carries" in ask(stands, "change", "zone", "zbad", bridge="vmbr1")[0]


def test_a_new_vnet_that_takes_a_way_is_still_refused():
    now, then = base(), base()
    then.vnets["blue"] = vnet("blue", "lab")
    then.subnets["lab-10.20.8.0-24"] = subnet("lab", "blue", "10.20.8.0/24", "10.20.8.1")  # where Overvisor is
    assert {"address_pulls"} <= set(apply(world(now, then), now, then)[0])


# ---- the warning about guests ----

@pytest.mark.parametrize("kind, id_, values, said", [
    ("vnet", "staff", {"alias": "Staff"}, False), ("vnet", "staff", {"tag": 12}, True), ("vnet", "staff", {"isolate_ports": True}, True), ("vnet", "staff", {"vlanaware": True}, True),
    ("zone", "office", {"mtu": 1400}, True), ("zone", "office", {"bridge": "vmbr0"}, True), ("zone", "office", {"nodes": ["node1", "node2"]}, False)])
def test_guests_are_named_only_when_their_network_changes(kind, id_, values, said):
    w = world(base(), **guests(guest()))
    assert ("guests" in [r["code"] for r in ask(w, "change", kind, id_, **values)[2]]) is said


def test_a_subnet_that_changes_is_said_to_its_guests():
    w = world(base(), **guests(guest(net="virtio=X,bridge=apps")))
    assert "guests" in [r["code"] for r in ask(w, "change", "subnet", "lab-10.20.50.0-24", vnet_="apps", gateway=None)[2]]


# ---- DNS servers ----

DNS = {"dns": {"node1": {"data": {"search": "acme-lab.example", "dns1": "10.20.61.53", "dns2": "127.0.0.1"}}, "node2": {"data": {"dns1": "10.20.61.53"}}, "node3": {"data": {}}}}


def test_a_dns_server_is_a_needed_address():
    got, no, _ = ask(world(base(), **DNS), "create", "subnet", "x", vnet_="apps", cidr="10.20.61.0/24", gateway="10.20.61.1")
    assert got == ["address_pulls"] and "the DNS server of node1, node2 (10.20.61.53)" in no[0]["text"], no
    assert "address_taken" in ask(world(base(), **DNS), "create", "subnet", "x", vnet_="apps", cidr="10.20.61.0/24", gateway="10.20.61.53")[0]
    got, _, _ = ask_node(facts(**DNS), "create", "eno5.40", "vlan", cidr="10.20.61.7/24")
    assert "address_pulls" in got
    unread = {"dns": {**DNS["dns"], "node3": {"error": "timeout"}}}
    assert ask(world(base(), **unread), "change", "vnet", "staff", alias="x")[0] == ["partial"] and netguard.whole(facts(**unread))[0]["code"] == "partial"
    assert "dns" not in reads()


def test_every_node_is_asked_for_its_dns_servers(lab):  # noqa: F811
    lab.px.other["/nodes/node3/dns"] = {"dns1": "10.20.61.53"}
    r = lab.go("POST", "/check", {"digest": lab.digest(), "op": "create", "kind": "subnet", "vnet": "apps", "values": {"cidr": "10.20.61.0/24", "gateway": "10.20.61.1"}}).json()
    assert [x["code"] for x in r["refused"]] == ["address_pulls"]
    lab.px.status_of["/nodes/node3/dns"] = 500
    assert {x["code"] for x in lab.go("POST", "/check", {"digest": lab.digest(), "op": "delete", "kind": "vnet", "id": "staff"}).json()["refused"]} == {"partial"}


# ---- ways that are silent before (10) ----

def deaf(lab, upstream, *ends):  # noqa: F811
    """Nobody can connect to these addresses; the nodes themselves are fine."""
    real = lab.px.__call__

    def hook(request):
        if request.url.host in ends:
            raise httpx.ConnectError("refused", request=request)
        return real(request)
    upstream.hook = hook


def test_a_silent_way_is_named_and_left_out(lab, upstream):  # noqa: F811
    deaf(lab, upstream, "10.20.0.22")
    assert lab.new().status_code == 200
    warn = [r["text"] for r in lab.waits()["warnings"] if r["code"] == "way_silent"]
    assert len(warn) == 1 and "https://10.20.0.22:8006, the address of node2," in warn[0]
    assert lab.put_in_force().status_code == 200
    w = lab.until("applied", "failed", "no_answer")
    assert w["state"] == "applied" and warn[0] in w["detail"] and "has no address" not in w["detail"], w["detail"]


def test_the_same_for_the_network_of_a_node(make_lab, upstream):  # noqa: F811
    from .test_net02_write import Lab
    lab = make_lab()  # noqa: F811
    lab.__class__ = Lab
    deaf(lab, upstream, "10.20.0.23")
    lab.px.staged["node3"] = [*rows_of(3), device("eno5.40", "vlan", active=0)]
    warn = [r["text"] for r in lab.staged()["warnings"] if r["code"] == "way_silent"]
    assert len(warn) == 1 and "the address of node3," in warn[0]


def test_a_node_that_answers_by_no_way_is_not_applied(lab, monkeypatch):  # noqa: F811
    assert lab.new().status_code == 200
    real = lab.px.__class__.__call__

    def silent(px, request):
        return px.answer(595) if request.url.path.endswith("/nodes/node2/status") else real(px, request)
    monkeypatch.setattr(lab.px.__class__, "__call__", silent)
    w = lab.waits()
    assert [r["code"] for r in w["refused"]] == ["partial"] and "node2 answers by none" in w["refused"][0]["text"]
    r = lab.put_in_force()
    assert r.json()["error"] == "refused" and lab.px.lock is None and not any(m == "PUT" for m, _, _ in lab.px.writes)


# ---- a task that nobody saw (11) ----

def test_a_task_that_is_in_no_list_is_waited_for():
    w = World(reload={"node3": []})
    got = run(w, "applied", "failed", "no_answer").r
    assert got["state"] == "applied" and "node3" in got["detail"] and "Nobody saw" in got["detail"] and w.at() >= sdnwatch.RUNS_WITHIN
    late = World(reload={"node3": [(50, ""), (55, "OK")]})
    got = run(late, "applied", "failed", "no_answer").r
    assert got["state"] == "applied" and "Nobody saw" not in got["detail"] and 55 <= late.at() < 90


def test_an_error_of_a_task_has_no_place():
    w = run(World(reload={"node2": [(1, ""), (3, "it failed at /usr/share/perl5/PVE/X.pm line 3.")]}), "failed")
    assert "it failed" in w.r["detail"] and "perl5" not in w.r["detail"]


def test_which_ways_answer(make_lab, upstream):  # noqa: F811
    from .test_net02_write import Lab
    lab = make_lab(sdn=False)  # noqa: F811
    lab.__class__ = Lab
    deaf(lab, upstream, "10.20.0.23")
    ways, silent, none = lab.c.portal.call(lab.watch.answering, {"node3": (["https://10.20.0.23:8006"], ["https://10.20.0.21:8006", "https://10.20.0.22:8006"])})
    assert ways == {"node3": {"own": [], "others": ["https://10.20.0.21:8006", "https://10.20.0.22:8006"]}} and [r["code"] for r in silent] == ["way_silent"] and none == []
    ways, _, none = lab.c.portal.call(lab.watch.answering, {"node3": (["https://10.20.0.23:8006"], [])})
    assert ways == {"node3": {"own": [], "others": []}} and [r["code"] for r in none] == ["partial"]


# ---- a code beside each text, and what was not read (the page's report) ----

@pytest.mark.parametrize("make, code", [({"sdn": False}, "off"), ({"writes": False}, "writes_not_configured")])
def test_the_code_of_a_page_that_is_off(make_lab, make, code):  # noqa: F811
    page = make_lab(**make).page()
    assert page["edit"]["code"] == code and {z["edit"]["code"] for z in page["zones"]} == {z["edit"]["delete_code"] for z in page["zones"]} == {code}


def test_the_codes_of_the_menus():
    c = base()
    data = lambda: {"zones": [{"zone": "office"}], "vnets": [{"vnet": "apps", "subnets": [{"cidr": "10.20.50.0/24"}]}]}  # noqa: E731
    said = lambda *a, **k: sdnguard.with_edit(data(), *a, **k)  # noqa: E731
    assert said(world(c), None, None)["edit"]["code"] == "partial" and said(world(c), "abc", ("busy", "Wait."), "Held.")["edit"]["code"] == "busy"
    assert said(world(c), "abc", None, "Held.")["zones"][0]["edit"] == {"can": False, "code": "locked", "why": "Held.", "delete": False, "delete_code": "locked", "delete_why": "Held."}
    then = c.copy()
    then.subnets.clear()
    assert said(world(c, then), "abc", None)["vnets"][0]["subnets"][0]["edit"]["code"] == "read_only"
    w = world(c)
    w.states["node2"] = False
    assert said(w, "abc", None, "Held.")["edit"]["code"] == "node_offline"  # `lock_left` says the other


def test_a_node_whose_dry_run_was_not_read(lab):  # noqa: F811
    assert lab.new().status_code == 200
    assert {n["node"]: n["read"] for n in lab.waits()["nodes"]} == dict.fromkeys(NODES, True)
    lab.px.status_of["/cluster/sdn/dry-run"] = 500
    w = lab.waits()
    assert all(n["read"] is False and n["interfaces"] is None and n["changes"] is True for n in w["nodes"]) and "partial" in {r["code"] for r in w["refused"]}  # changes: what Overvisor expects
