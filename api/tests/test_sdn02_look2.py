# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: the second look at the API: what was found, repaired in the second fix round, and what was tried and found right."""
from __future__ import annotations

import asyncio
import random
import re
import threading
import time

import httpx
import pytest

from app import sdnguard, sdnmodel
from app.audit import AuditError

from . import test_sdn02_walk as first
from .net02lab import NODES, card, device, facts, rows_of
from .net02lab import ask as ask_node
from .sdn02lab import Config, apply, ask, aware, diff, file_of, vnet, world, zone
from .sdnwaymodel import Net, load, rows_with
from .test_net02_write import make_lab as _make_net_lab  # noqa: F401
from .test_sdn02_fix1 import ON_TOP, broken, soon
from .test_sdn02_guard import base, guest, guests
from .test_sdn02_write import TOKEN, lab, make_lab  # noqa: F401

LOCK = ("DELETE", "/lock")


def on_every_node(*extra, is_aware=False):
    """extra: node's number → one more interface."""
    return {f"node{i}": [*(aware(rows_of(i)) if is_aware else rows_of(i)), *(x(i) for x in extra)] for i in (1, 2, 3)}


# ---- 1: the outer VLAN of a QinQ zone ----

RING = {"corosync": {"data": [{"node": f"node{i}", "name": f"node{i}", "ring0_addr": f"10.20.40.2{i}"} for i in (1, 2, 3)]}}


def ring(name):
    return lambda i: device(name, "vlan", cidr=f"10.20.40.2{i}/24")


@pytest.mark.parametrize("how", ["check", "apply"])
@pytest.mark.parametrize("is_aware, name", [(True, "vmbr1.30"), (False, "eno4.30"), (False, "vmbr1.30")])
def test_the_first_vnet_of_a_qinq_zone_whose_number_is_taken(is_aware, name, how):
    rows, now = on_every_node(ring(name), is_aware=is_aware), Config([zone("cust", "qinq", tag=30)])  # without a VNet Proxmox writes nothing for it, so it does no harm yet
    then = now.copy()
    then.vnets["cust1"] = vnet("cust1", "cust", 10)
    w = world(now, then if how == "apply" else None, rows=rows, **RING)
    w.raw = rows
    got = apply(w, now, then)[0] if how == "apply" else ask(w, "create", "vnet", "cust1", zone="cust", tag=10)[0]
    assert "tag_taken" in got


def test_corosync_is_not_taken_through_the_api(lab):  # noqa: F811
    lab.px.now = lab.px.then = Config([zone("cust", "qinq", tag=30)])
    lab.px.running = lab.px.staged = on_every_node(ring("vmbr1.30"), is_aware=True)
    lab.px.reads |= RING
    r = lab.new(id="cust1", values={"zone": "cust", "tag": 10})
    if r.status_code == 200:
        r = lab.put_in_force()
    assert r.status_code == 409


def test_the_number_is_asked_for_when_the_zone_itself_changes():
    rows = on_every_node(ring("vmbr1.30"), is_aware=True)
    assert "tag_taken" in ask(world(rows=rows), "create", "zone", "cust", type_="qinq", tag=30)[0]
    w = world(Config([zone("cust", "qinq", tag=31)]), rows=rows)
    assert "tag_taken" in ask(w, "change", "zone", "cust", tag=30)[0] and ask(w, "create", "vnet", "cust1", zone="cust", tag=10)[0] == []


@pytest.mark.parametrize("name", ["vmbr1.30", "eno4.30"])
def test_a_node_does_not_get_a_vlan_that_an_empty_qinq_zone_has(name):
    """So Overvisor alone does not lead to a VLAN that both have: the zone or the VLAN was made in Proxmox or by hand."""
    f = facts(zones={"data": [zone("cust", "qinq", tag=30)]})
    assert "carries" in ask_node(f, "create", name, "vlan", raw_device=name.split(".")[0], id=30, cidr="10.20.40.21/24")[0]


# ---- 2: the VLAN protocol of a whole bridge ----

@pytest.mark.parametrize("how", ["check", "apply"])
def test_a_bridge_gets_its_vlan_protocol_back(how):
    rows, now = on_every_node(ring("vmbr1.30"), is_aware=True), Config([zone("cust", "qinq", tag=200, **{"vlan-protocol": "802.1ad"})], [vnet("cust1", "cust", 10)])  # made in Proxmox: here it is refused
    then = now.copy()
    then.vnets.clear()
    text = [file_of(c, "node3", rows["node3"]) for c in (now, then)]
    up = load(rows["node3"], {"eno4"})
    assert [Net(rows_with(rows["node3"], t), up).way("10.20.40.21")[1] for t in text] == [{("eno4", ("802.1ad", 30))}, {("eno4", (30,))}]  # corosync's own frames change
    w = world(now, then if how == "apply" else None, rows=rows, **RING)
    w.raw = rows
    _, no, warn = apply(w, now, then) if how == "apply" else ask(w, "delete", "vnet", "cust1")
    assert "bridge_protocol" in {r["code"] for r in (*no, *warn)}


def test_such_a_zone_is_not_made_here_and_leaves_no_node():
    w = world(rows=on_every_node(is_aware=True))
    now = Config([zone("cust", "qinq", tag=200, **{"vlan-protocol": "802.1ad"})], [vnet("cust1", "cust", 10)])
    assert "bridge_protocol" in ask(world(now, rows=on_every_node(is_aware=True)), "change", "zone", "cust", nodes=["node1", "node2"])[0]
    assert "bridge_protocol" in ask(w, "create", "zone", "cust", type_="qinq", tag=200, vlan_protocol="802.1ad")[0]


# ---- 3: a VNet that somebody else moves ----

@pytest.mark.parametrize("above", [False, True], ids=["a guest on it", "a guest on a bridge above it"])
def test_a_vnet_that_moves_away_from_its_guest(above):
    now = base()
    now.zones["far"] = zone("far", "simple", nodes="node1")
    then = now.copy()
    then.vnets["staff"] = vnet("staff", "far")
    rows = {"node2": [*rows_of(2), *(ON_TOP if above else [])]}
    w = world(now, then, rows=rows, **guests(guest(node="node2", net=f"virtio=X,bridge={'vmbr5' if above else 'staff'}")))
    w.raw = {n: rows.get(n) or rows_of(int(n[-1])) for n in NODES}
    got, _, _ = apply(w, now, then)
    assert "in_use" in got


# ---- 4, 5: refusals that a zone with an error brings, and that nothing needs ----

ONE_HAS_IT = {"node1": [*rows_of(1), device("vmbr9", "bridge", bridge_ports="eno5")]}


def test_a_zone_is_limited_to_the_node_where_it_works():
    w = world(broken(), rows=ONE_HAS_IT, **guests(guest(net="virtio=X,bridge=lost")))
    got, no, _ = ask(w, "change", "zone", "zbad", nodes=["node1"])
    assert got == [], no


def test_a_guest_where_the_zone_goes_away_still_refuses():
    w = world(broken(), rows=ONE_HAS_IT, **guests(guest(node="node2", net="virtio=X,bridge=lost")))
    assert "in_use" in ask(w, "change", "zone", "zbad", nodes=["node1"])[0]


@pytest.mark.parametrize("ask_for", [("change", "vnet", "apps", {"alias": "Apps"}), ("create", "subnet", "lab-10.20.61.0-24", {"vnet_": "apps", "cidr": "10.20.61.0/24", "gateway": "10.20.61.1"}),
                                     ("delete", "subnet", "lab-10.20.50.0-24", {"vnet_": "apps"})], ids=["alias", "new subnet", "delete"])
def test_a_simple_zone_is_not_stopped_by_another_zones_bridge(ask_for):
    op, kind, id_, more = ask_for
    got, no, _ = ask(world(broken()), op, kind, id_, **more)
    assert got == [], no


# ---- 6: after the way back by hand ----

@pytest.mark.parametrize("now", [Config([zone("office")], [vnet("staff", "office", 12)]), Config([zone("office")])], ids=["a tag", "a deletion"])
def test_the_undoing_is_refused_with_the_reason_when_a_file_is_right_already(now):
    """It stays refused, and the text says why and where to go. Only what takes lines away can be applied."""
    then = Config([zone("office")], [vnet("staff", "office", 10)])
    got, no, _ = apply(world(now, then), now, then, dry={"node2": None})
    assert got == ["not_understood"] and len(no) == 1, no
    assert "node2" in no[0]["text"] and "repaired by hand" in no[0]["text"] and "apply in Proxmox" in no[0]["text"]


# ---- 7: a way that goes silent after the dialog ----

def test_a_way_that_goes_silent_between_the_dialog_and_the_apply(lab, upstream):  # noqa: F811
    assert lab.new().status_code == 200
    w = lab.waits()
    assert w["warnings"] == []

    def hook(request):
        if request.url.host == "10.20.0.22":
            raise httpx.ConnectError("refused", request=request)
        return lab.px(request)
    upstream.hook = hook
    r = lab.go("POST", "/apply", {"digest": w["digest"], "confirm": "acme-lab"})
    lab.until("applied", "failed", "no_answer") if r.status_code == 200 else None
    assert r.status_code == 409 or "10.20.0.22" in r.text


# ---- 8: guests above a VNet ----

def test_guests_on_a_bridge_above_the_vnet_are_named():
    w = world(base(), rows={"node2": [*rows_of(2), *ON_TOP]}, **guests(guest(node="node2", net="virtio=X,bridge=vmbr5")))
    assert "lab102" in " ".join(r["text"] for r in ask(w, "change", "vnet", "staff", tag=12)[2])


# ---- 9: a DNS server in a subnet that is there already ----

@pytest.mark.parametrize("where", ["a node's VLAN", "a gateway of SDN"])
def test_another_address_in_the_subnet_of_the_dns_server(where):
    if where == "a gateway of SDN":
        w = world(base(), dns={n: {"data": {"dns1": "10.20.50.53"}} for n in NODES})
        got, no, _ = ask(w, "change", "subnet", "lab-10.20.50.0-24", vnet_="apps", gateway="10.20.50.254")
    else:
        more = {"running": [*rows_of(1), device("eno5.61", "vlan", cidr="10.20.61.5/24")]}
        assert ask_node(facts(**more), "change", "eno5.61", cidr="10.20.61.6/24")[0] == []  # as before the fix round
        got, no, _ = ask_node(facts(dns={"node1": {"data": {"dns1": "10.20.61.53"}}}, **more), "change", "eno5.61", cidr="10.20.61.6/24")
    assert got == [], no


# ---- 10: the lock at the start ----

def test_a_lock_is_tried_again_after_a_bad_start(lab, monkeypatch):  # noqa: F811
    lock, real, calls = lab.app.state.sdn_lock, lab.app.state.sdn_lock.k.auditor.begin, []
    lab.store.save_sdn_lock("acme-lab", {"token": TOKEN, "since": 1})
    lab.px.lock = TOKEN

    async def pause(_s):
        await asyncio.sleep(0.005)

    def begin(**k):
        calls.append(k)
        if len(calls) == 1:
            raise AuditError("full")
        return real(**k)
    lock.k.pause = pause
    monkeypatch.setattr(lock.k.auditor, "begin", begin)

    async def start():
        try:
            await lock.resume()
        except AuditError:
            pass  # main.py only logs it
    lab.c.portal.call(start)
    left = lab.page()["edit"]["lock_left"]  # None: the next try has released it before the page was read
    assert left is None or "every 30 seconds" in left
    time.sleep(0.3)
    assert lab.px.lock is None


# ---- 11: the missing bridge comes by hand ----

def test_the_zone_whose_bridge_has_come_is_named():
    now = broken()
    then = now.copy()
    then.vnets["blue"] = vnet("blue", "lab")
    rows = {f"node{i}": [*rows_of(i), device("vmbr9", "bridge", bridge_ports="eno5")] for i in (1, 2, 3)}
    dry = {n: diff(file_of(now, n, rows_of(int(n[-1]))), file_of(then, n, rows[n])) for n in NODES}  # Proxmox wrote its files before the bridge came
    w = world(now, then, rows=rows)
    got, no, _ = apply(w, now, then, dry=dry)
    assert "not_understood" in got  # right: nobody has judged what would come
    assert "zbad" in " ".join(r["text"] for r in no)


# ---- tried, and right: the lock ----

@pytest.mark.parametrize("seed", range(12))
def test_no_lock_is_forgotten_and_nobody_elses_is_touched(make_lab, seed):  # noqa: F811
    """Writes, rollbacks, applies, tries in the background, restarts and somebody else, with failures and lost answers of every call."""
    r, px, ours = random.Random(seed), make_lab.px, set()
    real = px.write

    async def pause(_s):
        await asyncio.sleep(3600)  # the tries are made below

    def start():
        new = make_lab()
        new.app.state.sdn_lock.k.pause = pause
        return new

    def write(request, node, path):
        got = real(request, node, path)
        if request.method == "POST" and path.endswith("/lock") and got.status_code == 200:
            ours.add(got.json()["data"])  # Overvisor has read it
        return got
    px.write, lab = write, start()  # noqa: F811
    for i in range(20):
        for key in (LOCK, ("POST", "/lock"), ("POST", "/vnets"), ("PUT", "/sdn"), ("POST", "/rollback")):
            px.fail[key] = [r.choice((None, 500, "lose", "done", 595)) for _ in range(r.randrange(5))] if r.random() < 0.45 else []
        act, before, answer = r.random(), px.lock, None
        if act < 0.2 and px.lock is None:
            px.lock = f"somebody{i}"
            continue
        if act < 0.3 and str(px.lock).startswith("somebody"):
            px.lock = None
            continue
        if act < 0.45:
            lab.c.portal.call(lab.app.state.sdn_lock.again)
        elif act < 0.55:
            lab = start()
        elif act < 0.8:
            answer = lab.new(id=f"v{i}x", values={"zone": "lab"})
        elif act < 0.9:
            answer = lab.go("DELETE", "/staged", {"digest": lab.waits()["digest"], "confirm": "acme-lab"})
        else:
            lab.put_in_force()
            if lab.app.state.net_watch.r:
                lab.until("applied", "failed", "no_answer")
        if str(before).startswith("somebody"):
            assert px.lock == before, (i, act)
        if px.lock in ours:
            assert lab.app.state.sdn_lock.held() == lab.lock["token"] == px.lock and lab.page()["edit"]["lock_left"], (i, act)
            assert answer is None or "lock_left" in answer.json(), (i, answer.text)
    px.fail.clear()
    lab.c.portal.call(lab.app.state.sdn_lock.again)
    assert px.lock not in ours and all("force" not in form for _, _, form in px.writes)


def test_many_tries_and_writes_at_once(lab):  # noqa: F811
    lab.px.fail[LOCK] = [500] * 3
    assert "lock_left" in lab.new().json()
    d, said = lab.digest(), []

    async def many():
        await asyncio.gather(*(lab.app.state.sdn_lock.again() for _ in range(5)))
    jobs = [threading.Thread(target=lambda: lab.c.portal.call(many)) for _ in range(3)]
    jobs += [threading.Thread(target=lambda i=i: said.append(lab.new(digest=d, id=f"w{i}x", values={"zone": "lab"}).status_code)) for i in range(3)]
    [t.start() for t in jobs], [t.join() for t in jobs]
    assert sorted(said) == [200, 409, 409] and lab.px.lock is None and lab.lock is None
    soon(lambda: not [x for x in lab.audit() if x["route"] == "sdn_unlock" and x["phase"] == "attempt"] or lab.app.state.sdn_lock.held() is None)


# ---- tried, and right: what the relaxed rules let pass ----

@pytest.mark.parametrize("type_", ["bridge", "unknown", "vnet"])
@pytest.mark.parametrize("config, name", [(base, "staff"), (broken, "lost")])
def test_a_vnet_that_has_a_nodes_own_address_does_not_go(config, name, type_):
    w = world(config(), rows=on_every_node(lambda i: device(name, type_, cidr=f"10.20.40.2{i}/24")), **RING)
    assert "carries" in ask(w, "delete", "vnet", name)[0]


def test_a_repair_goes_with_a_new_vnet_and_past_no_taken_number():
    c = broken()
    then = c.copy()
    then.zones["zbad"]["bridge"], then.vnets["more"] = "vmbr1", vnet("more", "zbad", 71)
    assert apply(world(c, then), c, then)[0] == []
    assert "tag_taken" in ask(world(c, rows=on_every_node(ring("vmbr1.70"))), "change", "zone", "zbad", bridge="vmbr1")[0]
    assert "no_bridge" in ask(world(c, rows=ONE_HAS_IT), "create", "vnet", "voice", zone="zbad", tag=71)[0]


# ---- the walk, with zones that have errors ----

BRIDGES = ("vmbr0", "vmbr1", "vmbr9")


def network(r, n):
    """As in test_sdn02_walk.py, but not every node has vmbr1 and vmbr9, and vmbr9 or its card may carry corosync or the storage. On some a bridge of the node stands on a VNet."""
    rows = {x["iface"]: x for x in first.network(r, n)}
    if r.random() < 0.25 and n != 1 and not any(k.startswith("vmbr1.") for k in rows):
        del rows["vmbr1"]
    if r.random() < 0.5:
        rows |= {"vmbr9": device("vmbr9", "bridge", bridge_ports="eno7", **(first.AWARE if r.random() < 0.5 else {})), "eno7": card("eno7", 1)}
        for third in (10, 30):
            if r.random() < 0.4:
                for k in [k for k, x in rows.items() if (x.get("cidr") or "").startswith(f"10.20.{third}.")]:
                    rows[k] = card(k, 1)
                    if "." in k:
                        del rows[k]
                name = f"{r.choice(('vmbr9', 'eno7'))}.{third}"
                rows[name] = device(name, "vlan", cidr=f"10.20.{third}.{20 + n}/24")
    if r.random() < 0.2:
        rows["vmbr5"] = device("vmbr5", "bridge", bridge_ports=f"net{r.randrange(8)}.5")
    return list(rows.values())


def has(rows, n, bridge):
    return any(x["iface"] == bridge for x in rows[n])


def faults(c, rows):
    return sorted((z["zone"], n) for z in c.zones.values() if z.get("bridge") and any(v["zone"] == z["zone"] for v in c.vnets.values())
                  for n in NODES if n in (z.get("nodes") or n).split(",") and not has(rows, n, z["bridge"]))


def step(r, c, rows, wrong):
    if wrong and r.random() < 0.45:
        old = c.zones.get(r.choice(wrong)[0])
        there = [v for v, x in c.vnets.items() if old and x["zone"] == old["zone"]]
        if there and r.random() < 0.2:
            return "delete", "vnet", r.choice(there), None
        if old:
            good = [n for n in NODES if has(rows, n, old["bridge"])]
            new = {"nodes": ",".join(good)} if good and r.random() < 0.7 else {"bridge": r.choice([b for b in BRIDGES if b != old["bridge"]])}
            return "change", "zone", old["zone"], {**old, **new}
    free = [v for v, x in c.vnets.items() if not any(s["vnet"] == v for s in c.subnets.values())]
    if r.random() < 0.12 and free and len(c.zones) > 1:  # somebody moves a VNet, which Proxmox takes when it has no subnet
        old = c.vnets[r.choice(free)]
        others = [z for z in c.zones.values() if z["zone"] != old["zone"]]
        to = r.choice([z for z in others if z.get("nodes")] or others)
        return "change", "vnet", old["vnet"], vnet(old["vnet"], to["zone"], None if to["type"] == "simple" else old.get("tag") or r.choice(first.TAGS))
    empty = [z["zone"] for z in c.zones.values() if z["type"] == "qinq" and not any(v["zone"] == z["zone"] for v in c.vnets.values())]
    id_ = f"net{r.randrange(8)}"
    if r.random() < 0.15 and empty and id_ not in c.vnets:  # the first VNet of a QinQ zone
        return "create", "vnet", id_, vnet(id_, r.choice(empty), r.choice(first.TAGS))
    on_bridge = [z for z in c.zones.values() if z.get("bridge")]
    if r.random() < 0.25 and on_bridge:
        old = r.choice(on_bridge)
        return "change", "zone", old["zone"], {**{k: v for k, v in old.items() if k != "nodes"}, "bridge": r.choice(BRIDGES), **({"nodes": ",".join(sorted(r.sample(NODES, r.choice((1, 2)))))} if r.random() < 0.6 else {})}
    s = first.step(r, c)
    return (*s[:3], {**s[3], "bridge": r.choice(BRIDGES)}) if s and s[0] == "create" and s[3].get("bridge") else s


def start(r, rows):
    """What is there at the start, which nobody has judged: made in Proxmox or by hand. Zones may have errors, and it takes no way, but it may be a trap: an empty QinQ zone with the number of a node's own VLAN,
    or a zone that has given a whole bridge another VLAN protocol."""
    now, up = Config(), {n: load(x, {y["iface"] for y in x if y.get("active")}) for n, x in rows.items()}

    def ways(c, n):
        text = re.sub(r"\tbridge-vlan-protocol .*\n", "", file_of(c, n, rows[n]))  # the protocol is there from the start, so nothing is lost by it
        return first.ways(rows[n], load(rows_with(rows[n], text), up[n]), text, n, None, ())
    plain = {n: ways(now, n) for n in NODES}

    def add(new):
        nonlocal now
        if first.whole(new) and all(ways(new, n) == plain[n] for n in NODES):
            now = new
    if r.random() < 0.5:
        now.zones["trap"] = zone("trap", "qinq", bridge=r.choice(("vmbr0", "vmbr1")), tag=r.choice((10, 30)))
    if r.random() < 0.3:
        new = now.copy()
        new.zones["ad"], new.vnets["adnet"] = zone("ad", "qinq", bridge=r.choice(("vmbr0", "vmbr1")), tag=r.choice((50, 60)), **{"vlan-protocol": "802.1ad"}), vnet("adnet", "ad", 10)
        add(new)
    for _ in range(12):
        if s := step(r, now, rows, ()):
            add(first.with_step(now, s))
    return now, {n: load(rows_with(rows[n], file_of(now, n, rows[n])), up[n]) for n in NODES}


def walk(seed):
    """[allowed applies, refused ones, allowed ones after which fewer zones have an error], and what was lost."""
    r, count, bad = random.Random(seed), [0, 0, 0], []
    for _ in range(10):
        rows, tag = {n: network(r, int(n[-1])) for n in NODES}, r.choice((None, 30, 20))
        them = [{"vmid": 101, "name": "console01", "node": "node1", "type": "qemu", "status": "running", "template": False, "nets": {"data": {"net0": "virtio=X,bridge=vmbr1" + (f",tag={tag}" if tag else "")}}}]
        now, up = start(r, rows)
        if on := r.choice((None, "vmbr5", *now.vnets)):
            here = [n for n in NODES if on in {x["iface"] for x in rows_with(rows[n], file_of(now, n, rows[n]))}]
            them.append(guest(node=r.choice(here or NODES), net=f"virtio=X,bridge={on}"))
        more = {"guests": {"data": them}, "corosync": {"data": [{"node": n, "name": n, "ring0_addr": f"10.20.10.2{n[-1]}"} for n in NODES]}, "console_guest": 101}

        def ways(c, n, at, vnets=()):
            text = file_of(c, n, rows[n])
            return first.ways(rows[n], at, text, n, tag, vnets), Net(rows_with(rows[n], text), at).rows
        for _ in range(10):
            then, wrong = now, faults(now, rows)
            for _ in range(r.randrange(1, 4)):
                s = step(r, then, rows, wrong)
                if s and first.whole(new := first.with_step(then, s)):
                    w = world(now, then, rows=rows, **more)
                    w.faults = wrong
                    if r.random() < 0.3 or not sdnguard.change(w, *s[:3], first.side(new))[0]:
                        then = new
            if then == now:
                continue
            w = world(now, then, rows=rows, **more)
            w.raw, w.faults = rows, wrong
            if apply(w, now, then)[0]:
                count[1] += 1
                continue
            count[0] += 1
            count[2] += len(faults(then, rows)) < len(wrong)
            same = {v for v, x in now.vnets.items() if then.vnets.get(v) == x and then.zones[x["zone"]] == now.zones[x["zone"]]}
            for n in NODES:
                loaded = load(rows_with(rows[n], file_of(then, n, rows[n])), up[n])
                (a, had), (b, have) = ways(now, n, up[n], same), ways(then, n, loaded, same)
                gone = [k for k in a if a[k] != b.get(k) and a[k] != frozenset() and not (isinstance(a[k], tuple) and not a[k][0][1])]  # one that did not work before cannot be lost
                gone += [f"{on} of a guest" for g in them[1:] if g["node"] == n and on in had and on not in have]
                if gone:
                    bad.append((seed, n, gone, sdnmodel.touched(w.running, w.staged)))
                up[n] = loaded
            now = then
    return count, bad


@pytest.mark.parametrize("seed", range(7000, 7006))
def test_no_allowed_apply_loses_a_way_when_zones_have_errors(seed):
    (allowed, refused, _), bad = walk(seed)
    assert bad == [] and allowed >= 20 and refused >= 4, (allowed, refused, bad)


def test_the_walk_repairs_zones():
    assert sum(walk(seed)[0][2] for seed in range(7006, 7010)) >= 1


def without(monkeypatch, name, rows):
    """A guard that lacks one repair. rows: (kind, new, old, a row of the refusal) → is it one of that repair?"""
    real = getattr(sdnguard.Judge, name)

    def less(self, *a, **k):
        kind, new = (a[1], a[2]) if name == "on_node" else (a[1], a[3])
        old = [s.vnets[new.id] for s in self.before if new.id in s.vnets] if kind == "vnet" and new else []
        return [x for x in real(self, *a, **k) if not rows(kind, new, old, x)]
    monkeypatch.setattr(sdnguard.Judge, name, less)


@pytest.mark.parametrize("n", [1, 2, 3])
def test_the_walk_finds_each_of_these_holes(monkeypatch, n):
    if n == 1:
        without(monkeypatch, "on_node", lambda kind, new, old, x: kind == "vnet" and x["code"] == "tag_taken" and x["text"].startswith("zone "))
    elif n == 2:
        monkeypatch.setattr(sdnguard.Judge, "protocol_goes", lambda *a: [])
    else:
        without(monkeypatch, "users", lambda kind, new, old, x: kind == "vnet" and x["code"] == "in_use" and any(o.values["zone"] != new.values["zone"] for o in old))
    assert any(walk(seed)[1] for seed in range(7000, 7006))
