# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2, the fix round. The findings of the review have their tests in test_net02_review.py; here is what goes further."""
import asyncio
import json

import pytest

from app import netcarry, netguard, netstate, netwatch, netwrite
from app.fwwatch import Watch as FirewallWatch
from app.state import StateError, StateStore
from app.writes import WriteRefused

from .net02lab import ask, changed, changes, device, facts, net, reads, rows_of
from .test_net02_review import guest, on_top
from .test_net02_watch import OTHER, OWN, STEPS, UPID, Store, World, run, until, watch
from .test_net02_write import BRIDGE, VL, VLAN, codes, lab, make_lab, staged_by_hand  # noqa: F401  (fixtures)

ADMINS = net("10.20.9.0/24")


def asked(f, *a, **kw):
    """(the refusals' codes, the warnings' codes, every text)"""
    got, no, warn = ask(f, *a, **kw)
    return got, {r["code"] for r in warn}, " ".join(r["text"] for r in [*no, *warn])


# ---- a new network between the nodes ----

def other(n, *more, **kw):
    return netstate.understand({"data": [*rows_of(n), *more], "changes": None}, **kw)


def test_a_new_network_can_be_made_on_the_second_node_too():
    f = facts(others={"node2": other(2, device("eno5.40", "vlan", cidr="10.20.40.22/24"))})
    got, warn, text = asked(f, "create", "eno5.40", "vlan", cidr="10.20.40.21/24")
    assert got == [] and "other_nodes" in warn and "eno5.40 on node2 (10.20.40.22)" in text
    assert "address_taken" in asked(f, "create", "eno5.40", "vlan", cidr="10.20.40.22/24")[0]  # but not the same address
    f = facts(others={"node2": other(2, device("eno5.40", "vlan", cidr="10.20.40.22/24"))}, options={"data": {"migration": {"network": "10.20.40.0/24"}}})
    assert "address_pulls" not in asked(f, "create", "eno5.40", "vlan", cidr="10.20.40.21/24")[0]


@pytest.mark.parametrize("row, more", [
    (device("eno5.40", "vlan", cidr="10.20.40.22/24"), {"storage": {"data": [{"storage": "nas", "type": "nfs", "server": "10.20.40.5"}]}}),
    (device("eno5.40", "vlan", cidr="10.20.40.22/24"), {"corosync": {"data": [{"node": f"node{i}", "name": f"node{i}", "ring0_addr": f"10.20.0.{20 + i}", **({"ring1_addr": "10.20.40.22"} if i == 2 else {})}
                                                                                 for i in (1, 2, 3)]}}),
    (device("eno5.40", "vlan", cidr="10.20.40.22/24", options=["post-up true"]), {}),
    (device("vmbr7", "bridge", cidr="10.20.40.22/24"), {"guests": {"data": [{"vmid": 102, "node": "node2", "type": "qemu", "status": "running", "nets": {"data": {"net0": "virtio=A,bridge=vmbr7"}}}]}})],
    ids=["storage", "corosync", "a line nobody knows", "guests"])
def test_an_address_of_another_node_that_is_needed_refuses_the_subnet(row, more):
    assert "address_pulls" in asked(facts(others={"node2": other(2, row)}, **more), "create", "eno5.41", "vlan", id=41, cidr="10.20.40.200/24")[0]


# ---- up, and nobody knows what for ----

def test_what_was_made_here_can_be_taken_away_here():
    f = facts(running=on_top(device("eno5.40", "vlan")))
    for op, name, more in (("delete", "eno5.40", {}), ("change", "eno5.40", {"mtu": 1400}), ("change", "eno5", {"comment": "x"})):
        got, warn, _ = asked(f, op, name, **more)
        assert got == [] and "no_use" in warn, (op, name)
    f = facts(running=on_top(device("bond7", "bond", slaves="eno5 eno6")))
    assert asked(f, "delete", "bond7")[0] == [] and asked(f, "create", "vmbr7", "bridge", ports=["bond7"])[0] == []
    page = netguard.menus(f, netguard.chips_of(f))
    assert page["bond7"]["can"] and page["bond7"]["delete"]
    # what is up already, and is staged to go: Proxmox does not say any more whether it is up
    base = on_top(device("eno5.40", "vlan"))
    f = facts(running=base, staged=rows_of(1))
    assert netguard.staged(f, changes(base, rows_of(1)))[0] == []


def test_a_card_that_is_up_stays_unknown():
    """While something of the node is on no listed interface; test_net02_fix2.py has the rest."""
    assert "carries" in asked(facts(running=changed(rows_of(1), "eno5", active=1), storage={"data": [{"storage": "nas", "type": "nfs", "server": "nas.example"}]}), "change", "eno5", mtu=9000)[0]


# ---- lines that nobody knows ----

def test_a_line_nobody_knows_counts_up_and_down_the_stack():
    odd = changed(on_top(device("vmbr3", "bridge", bridge_ports="eno5"), device("vmbr3.60", "vlan", cidr="10.20.60.21/24")), "eno5", options=["up ip rule add from 10.20.60.0/24"])
    f = facts(running=odd)
    for name in ("vmbr3", "vmbr3.60"):
        got, _, text = asked(f, "change", name, comment="x")
        assert "carries" in got and "eno5 has a line that Overvisor does not know" in text
    assert "carries" in asked(f, "create", "vmbr3.61", "vlan", raw_device="vmbr3", id=61)[0]
    assert "carries" not in asked(f, "change", "eno6", comment="x")[0]
    assert "carries" in asked(facts(running=odd, staged=changed(odd, "eno5", options=[])), "change", "vmbr3", comment="x")[0]  # it still runs
    menus = netguard.menus(f, netguard.chips_of(f))
    assert not menus["vmbr3"]["can"] and menus["eno6"]["can"]


@pytest.mark.parametrize("more, odd", [({}, False), ({"options": ["bond-master bond0"]}, False), ({"options": ["bond-master bond0", "up true"]}, True), ({"options6": ["up true"]}, True), ({"vrf": "v"}, True),
                                       ({"ip-forward": 0}, True), ({"gateway": "10.20.9.1"}, False), ({"comments": "a\nb\n"}, False), ({"uplink-id": 1}, True), ({"options": "x"}, True)])
def test_which_lines_nobody_knows(more, odd):
    from app.netdiff import plain
    assert netstate.odd_lines(plain(device("eno5", "eth", **more))) is odd
    if more.keys() & {"options", "vrf", "ip-forward"}:
        assert netstate.odd_lines(plain(device("vmbr9", "OVSBridge", **more))) is odd


# ---- the names of the guard's entries ----

def test_the_text_names_the_entry_of_the_guard():
    f = facts(running=on_top(device("eno6.50", "vlan", cidr="10.20.9.21/24")), guards=[ADMINS])
    f.guard_names = {ADMINS: "firewall_guard.admin_sources"}
    text = asked(facts(running=on_top(device("eno6.50", "vlan", cidr="10.20.9.21/24")), guards=[ADMINS]), "delete", "eno6.50")[2]
    assert "admin_sources in clusters.json" in text
    text = " ".join(r["text"] for r in ask(f, "change", "eno6", mtu=1500)[1])
    assert "10.20.9.0/24" in text and "firewall_guard.admin_sources" in text and "eno6.50" in text


def test_the_entry_is_named_by_the_route_too(lab):
    lab.px.running["node3"] = lab.px.staged["node3"] = [*rows_of(3), device("eno6.50", "vlan", cidr="10.20.9.23/24")]
    r = lab.send("DELETE", "/node3/interfaces/eno6.50", {"digest": lab.digest()})
    assert codes(r) == {"carries"} and "firewall_guard.admin_sources" in r.json()["detail"]


# ---- the guest that Overvisor runs on ----

def test_the_guest_that_overvisor_runs_on():
    on = lambda **kw: asked(facts(**kw), "change", "eno4", mtu=1500)  # noqa: E731  (below vmbr1, on which guest 101 is)
    assert "console_guest" in on(console_guest=101)[0]
    got, warn, text = on()
    assert got == [] and "console_guest_unknown" in warn and "It is not stated on which guest Overvisor runs" in text
    got, warn, _ = on(console_guest="outside")
    assert got == [] and warn == {"guests"}
    assert asked(facts(console_guest=101), "change", "eno5", mtu=1500)[0] == []
    assert "console_guest_unknown" not in asked(facts(), "change", "eno5", mtu=1500)[1]  # nobody is on it


@pytest.mark.parametrize("more", [{"guests": {"data": []}}, {"guests": guest("virtio=A,bridge=vmbr1", "stopped")}, {"guests": guest("virtio=A,bridge=vmbr1", template=True)}])
def test_a_statement_that_cannot_be_right_refuses(more):
    assert "console_guest" in asked(facts(console_guest=101, **more), "change", "eno5", mtu=1500)[0]


def test_an_apply_asks_for_the_guest_of_overvisor():
    base = rows_of(1)
    after = changed(base, "vmbr1", mtu=1400)
    for g, there in ((101, True), ("outside", False), (None, False)):
        assert ("console_guest" in {r["code"] for r in netguard.staged(facts(running=base, staged=after, console_guest=g), changes(base, after))[0]}) is there


# ---- the watch and its end ----

def test_a_task_whose_end_is_read_late_starts_the_count_again():
    """Its state cannot be read at first. After ten seconds rounds count without it, until it is read: then three more."""
    world = World(task=((0, "OK"),))
    real = world.probe

    def probe(endpoint):
        p, get = real(endpoint), None
        get = p.get

        async def late(path, params=None):
            if path.endswith("/status") and "/tasks/" in path and world.at() < 14:
                raise OSError("595")
            return await get(path, params)
        p.get = late
        return p
    world.probe = probe
    run(world, "applied")
    assert world.at() >= 18


def test_a_round_that_was_good_before_the_end_does_not_count():
    world = World(task=((0, "running"), (5, "OK")))
    run(world, "applied")
    assert 10 <= world.at() <= 12


def gone_node(store=None):
    return World(down={OWN: [(1, 9999)], OTHER: [(1, 9999)]}), store or Store()


def test_an_admin_ends_the_watch():
    async def go():
        world, store = gone_node()
        w = watch(world, store)
        for r in (None, "running"):
            if r:
                w.start()
            with pytest.raises(WriteRefused) as e:
                w.stop("node3", "someone")
            assert (e.value.status, e.value.error) == (409, "not_waiting")
        await until(w, "no_answer")
        with pytest.raises(WriteRefused) as e:
            w.stop("node1", "someone")
        assert e.value.error == "confirm_mismatch" and w.busy
        store.broken = True
        with pytest.raises(WriteRefused) as e:
            w.stop("node3", "someone")
        assert e.value.error == "state_failed" and w.busy
        store.broken = False
        w.stop("node3", "someone")
        assert not w.busy and w.public()["state"] == "ended" and w.public()["recovery"] == STEPS and "Changes on other nodes are possible again" in w.public()["detail"]
        world.down.clear()
        n = None
        for _ in range(500):  # nobody asks any more, and the round that was under way writes nothing
            await asyncio.sleep(0)
            n = n or (len(world.asked) if all(t.done() for t in w.tasks) else None)
        assert n == len(world.asked) and w.public()["state"] == "ended" and store.saved["state"] == "ended"
        again = watch(world, store)
        again.resume()
        assert not again.busy and again.public()["state"] == "ended" and not again.tasks
    asyncio.run(go())


def test_ending_it_during_the_last_round_stays_ended():
    async def go():
        world, store = gone_node()
        w = watch(world, store)
        w.start()
        await until(w, "no_answer")
        held = asyncio.Event()

        async def staged(through):
            await held.wait()
            return ""
        w.still_staged = staged
        world.down.clear()
        for _ in range(500):
            await asyncio.sleep(0)
        w.stop("node3", "someone")
        held.set()
        for _ in range(50):
            await asyncio.sleep(0)
        assert w.public()["state"] == store.saved["state"] == "ended"
    asyncio.run(go())


@pytest.mark.parametrize("key", sorted(netwatch.KEYS))
def test_a_record_without_one_of_its_keys_blocks(key):
    async def go():
        store = Store()
        w = watch(World(), store)
        w.start(UPID)
        [t.cancel() for t in w.tasks]
        assert netwatch.sound(store.saved)
        del store.saved[key]
        again = watch(World(), store)
        again.resume()
        assert again.busy and again.blocked and not again.tasks
    asyncio.run(go())


@pytest.mark.parametrize("text", ["", "[]", "null", "{", "\udcff"])
def test_the_file_itself(tmp_path, text):
    store = StateStore(str(tmp_path), wall=lambda: 0)
    assert store.net_watch("acme-lab") is None
    (tmp_path / "net-watch-acme-lab.json").write_bytes(text.encode(errors="surrogateescape"))
    with pytest.raises(StateError):
        store.net_watch("acme-lab")


def test_a_record_that_cannot_be_read_blocks_every_write_and_says_where_it_is(make_lab, state_dir):
    path = state_dir / "net-watch-acme-lab.json"
    path.write_text("{")
    lab = make_lab()
    d = {"digest": lab.digest()}
    for method, where, body in (("POST", "/node3/interfaces", {**d, **VLAN}), ("PUT", "/node3/interfaces/eno5", {**d, "values": {"mtu": 9000, "autostart": False, "comment": None}}),
                                ("DELETE", "/node3/interfaces/vmbr2", d), ("DELETE", "/node3/staged", {**d, "confirm": "node3"}), ("POST", "/node3/apply", {**d, "confirm": "node3"})):
        r = lab.send(method, where, body)
        assert (r.status_code, r.json()["error"]) == (409, "busy") and str(path) in r.json()["detail"], where
    got = lab.send("GET", "/watch").json()
    assert got["watch"] is None and str(path) in got["blocked"] and lab.px.writes == [] and path.read_text() == "{"
    assert lab.send("POST", "/watch/end", {"confirm": "node3"}).json()["error"] == "not_waiting"
    assert str(path) in lab.page()["node3"]["edit"]["why"]


def test_the_route_that_ends_a_watch(lab):
    assert lab.send("POST", "/watch/end", {"confirm": "node3"}).json()["error"] == "not_waiting"
    lab.create()
    lab.px.cuts_off = True
    lab.apply()
    lab.until("no_answer")
    lab.sign_in()
    n = len(lab.px.writes)
    for body, status, error in (({}, 422, "invalid"), ({"confirm": 3}, 422, "invalid"), ({"confirm": "node3", "x": 1}, 422, "invalid"), ({"confirm": "node1"}, 409, "confirm_mismatch")):
        r = lab.send("POST", "/watch/end", body)
        assert (r.status_code, r.json()["error"]) == (status, error), body
    assert lab.watch.busy
    r = lab.send("POST", "/watch/end", {"confirm": "node3"})
    assert r.status_code == 200 and r.json()["ok"] and r.json()["watch"]["state"] == "ended" and r.json()["watch"]["recovery"], r.text
    line = lab.audit()[-1]
    assert line["phase"] == "result" and lab.audit()[-2]["route"].endswith("/watch/end") and lab.audit()[-2]["target"]["node"] == "node3"
    assert len(lab.px.writes) == n  # nothing went to Proxmox
    # as long as the dead node is in the cluster, the guard still wants every node online; without it the others can be changed
    r = lab.create("node1", values=VL)
    assert codes(r) & {"partial", "node_offline"}
    lab.px.reads["status"]["data"] = [{**r, "nodes": 2} if r["type"] == "cluster" else r for r in lab.px.reads["status"]["data"] if r["name"] != "node3"]
    lab.px.reads["resources"]["data"] = [r for r in lab.px.reads["resources"]["data"] if r["node"] != "node3"]
    assert lab.create("node1", values=VL).status_code == 200


def test_who_may_end_it(make_lab):
    assert make_lab(role="viewer").send("POST", "/watch/end", {"confirm": "node3"}).status_code == 403


def test_ending_it_needs_the_switch(make_lab):
    assert make_lab(on=False).send("POST", "/watch/end", {"confirm": "node3"}).json()["error"] == "node_config_off"


# ---- the firewall waits while a network is checked ----

@pytest.mark.parametrize("state", ["armed", "running", "no_answer"])
def test_the_firewall_waits_while_a_network_is_checked(lab, state):
    lab.watch.r = {"node": "node3", "state": state}
    send = lambda method, path, body: lab.c.request(method, f"/api/v1/firewall{path}", json=body)  # noqa: E731
    group = {"digest": "0" * 40, "name": "web"}
    r = send("POST", "/groups", group)
    assert (r.status_code, r.json()["error"]) == (409, "busy") and "node3" in r.json()["detail"], r.text
    off = send("POST", "/enable", {"digest": "0" * 40, "enable": False, "confirm": "acme-lab"})
    assert off.json().get("error") != "busy", off.text
    lab.watch.r = {"node": "node3", "state": "applied", "since": 0}
    assert send("POST", "/groups", group).json().get("error") != "busy"


def test_a_firewall_change_that_begins_during_the_reads_stops_the_apply(lab, monkeypatch):
    staged_by_hand(lab)
    answers = iter([False, True])
    monkeypatch.setattr(FirewallWatch, "busy", property(lambda self: next(answers, True)))
    body = {"digest": lab.digest(), "confirm": "node3"}
    assert codes(lab.send("POST", "/node3/apply", body)) == {"busy"} and lab.px.writes == [] and not lab.watch.busy


# ---- the digest after a conflict ----

def test_after_a_conflict_the_page_gets_the_present_digest(lab):
    old = lab.digest()
    lab.px.staged["node3"] = changed(lab.px.staged["node3"], "vmbr1", mtu=1400)
    assert lab.c.get("/api/v1/network").json()["data"]["nodes"][2]["edit"]["digest"] == old  # still the copy
    assert lab.send("POST", "/node3/check", {"digest": old, "op": "delete", "iface": "vmbr2"}).json()["error"] == "changed"
    new = lab.c.get("/api/v1/network").json()["data"]["nodes"][2]["edit"]["digest"]
    assert new != old and lab.send("POST", "/node3/interfaces", {"digest": new, **VLAN}).status_code == 200


# ---- lines of the file that nobody changed, and a storage that is off ----

@pytest.mark.parametrize("text", ["-auto lo\n", "+auto lo\n", " iface lo inet6 loopback\n+\taddress 2001:db8::5/128\n"])
def test_lo_in_other_forms(text):
    assert "not_understood" in {r["code"] for r in netguard.strange(f"@@ -1,3 +1,3 @@\n{text}")}


def test_lo_that_only_stands_beside_a_change():
    assert netguard.strange("@@ -1,4 +1,4 @@\n auto lo\n iface lo inet loopback\n \n-iface eno5 inet manual\n+iface eno5 inet manual\n") == []


def test_a_line_that_debian_wrote_is_explained():
    no = netguard.strange("@@ -1,2 +1,2 @@\n-allow-hotplug eno5\n+auto eno5\n iface eno5 inet manual\n")
    assert [r["code"] for r in no] == ["not_understood"] and "apply that once in Proxmox" in no[0]["text"]


def test_the_page_does_not_show_a_storage_that_is_off():
    """Only the guard counts it."""
    r = reads(storage={"data": [{"storage": "nas", "type": "nfs", "server": "10.20.30.5", "disable": 1}]})
    now = netstate.view(rows_of(1))[1]
    assert not any(c["what"] == "storage" for c in netcarry.carries("node1", now, r)["eno3"])


def test_what_proxmox_rewrites():
    from app.netdiff import plain
    rows = lambda **kw: [plain(x) for x in changed(on_top(device("bond7", "bond", active=0, slaves="eno5 eno6"), device("vmbr6", "bridge", active=0)), **kw)]  # noqa: E731
    who = lambda got: got and got[0]["text"].split(" when ")[0]  # noqa: E731
    assert who(netguard.rewrites(rows(name="x"), "vmbr2", None)) == "Proxmox would also change eno5, eno6"
    assert netguard.rewrites(rows(name="x"), "bond7", {"slaves": ["eno5", "eno6"]}) == []  # that is the change itself
    assert netguard.rewrites(rows(name="x"), "bond7", None) == []
    for more in ({"name": "eno4", "broadcast": "10.20.9.255"}, {"name": "vmbr6", "bridge-disable-mac-learning": 1}):
        assert more["name"] in who(netguard.rewrites([r for r in rows(**more) if r["iface"] != "bond7"], "vmbr2", None))


def test_a_file_that_would_be_rewritten_is_not_staged(lab):
    lab.px.running["node3"] = lab.px.staged["node3"] = changed(rows_of(3), "eno1", autostart=0)
    assert codes(lab.create()) == {"rewrites"} and lab.px.writes == []


# ---- secrets in the audit ----

@pytest.mark.parametrize("values", [{"comment": "wpa-psk hunter2"}, {"comment": "password: hunter2"}, {"secret": "hunter2"}, {"password=hunter2": 1}, {"mtu": {"password": "hunter2"}}, {"ports": [{"a": "hunter2"}]},
                                    {"raw_device": "password hunter2"}])
def test_the_audit_cuts_what_was_not_checked_yet(lab, values):
    r = lab.send("PUT", "/node3/interfaces/eno5", {"digest": lab.digest(), "values": values})
    assert r.status_code == 422 and "hunter2" not in str(lab.audit())


def test_the_audit_keeps_the_values():
    body = {"digest": "x", "values": {"mtu": 1400, "autostart": True, "comment": "Second floor", "ports": ["eno5"], "cidr": "10.20.40.5/24", "vids": None}}
    assert netwrite.for_audit(body) == body and netwrite.for_audit({"digest": "x"}) == {"digest": "x"}


# ---- the same VLAN twice, and what guests lose ----

def test_the_same_vlan_twice_only_when_it_is_new():
    two = on_top(device("eno5.40", "vlan"), device("vlan40", "vlan", **{"vlan-raw-device": "eno5", "vlan-id": "40"}))
    assert "exists" not in asked(facts(running=two), "change", "vlan40", comment="x")[0]
    assert "exists" not in asked(facts(running=two), "delete", "vlan40")[0]
    port = on_top(device("vmbr3", "bridge", bridge_ports="eno5.40"), device("vlan40", "vlan", **{"vlan-raw-device": "eno6", "vlan-id": "40"}))
    assert "exists" in asked(facts(running=port), "change", "vlan40", raw_device="eno5")[0]  # a port needs no paragraph of its own


def test_a_stopped_guest_on_a_name_is_no_reason():
    assert asked(facts(guests=guest("virtio=A,bridge=vmbr7", "stopped")), "create", "vmbr7", "bridge")[0].count("exists") == 0


AWARE = on_top(device("vmbr4", "bridge", bridge_ports="eno5 eno6", bridge_vlan_aware=1, bridge_vids="2-4094"))


@pytest.mark.parametrize("name, more, net0, word", [
    ("vmbr1", {"ports": []}, "bridge=vmbr1", "loses the way out"), ("vmbr1", {"ports": ["eno7"]}, "bridge=vmbr1", "may lose the way out"), ("vmbr4", {"ports": ["eno5"]}, "bridge=vmbr4", "may lose the way out"),
    ("vmbr4", {"vids": "10-20"}, "bridge=vmbr4,tag=30", "loses the way out"), ("vmbr4", {"vids": "10-20"}, "bridge=vmbr4,trunks=15;30", "loses the way out"),
    ("vmbr4", {"vids": "10-20"}, "bridge=vmbr4,tag=15", None), ("vmbr1", {"comment": "x"}, "bridge=vmbr1", None), ("vmbr1", {"mtu": 1400}, "bridge=vmbr1", None)])
def test_what_guests_lose_for_good(name, more, net0, word):
    _, warn, text = asked(facts(running=AWARE, guests=guest(f"virtio=A,{net0}")), "change", name, **more)
    assert ("guests_cut_off" in warn) is bool(word) and ("guests" in warn) is not bool(word) and (word or "is on it") in text and "web01 (101)" in text
    assert "while it changes" not in text


def test_a_new_vlan_that_takes_a_guests_number():
    f = facts(guests=guest("virtio=A,bridge=vmbr1,tag=30"))
    assert "guests_cut_off" in asked(f, "create", "eno4.30", "vlan", raw_device="eno4", id=30)[1]
    assert "guests_cut_off" not in asked(f, "create", "eno4.31", "vlan", raw_device="eno4", id=31)[1]


# ---- the quorum device, and HA that rests ----

@pytest.mark.parametrize("said, host", [("10.20.40.9:5403", "10.20.40.9"), ("2001:db8::9:5403", "2001:db8::9"), ("[2001:db8::9]:5403", "2001:db8::9"), ("qnet.example:5403", "qnet.example"), ("10.20.40.9", "10.20.40.9"),
                                        ("", None)])
def test_the_host_of_the_quorum_device(said, host):
    assert netcarry.quorum_host({"QNetd host": said, "State": "Connected"}) == host


def test_the_way_to_the_quorum_device_is_corosyncs():
    rows = on_top(device("eno5.40", "vlan", cidr="10.20.40.21/24"))
    there = {"qdevice": {"data": {"QNetd host": "10.20.40.9:5403"}}}
    assert asked(facts(running=rows), "change", "eno5", mtu=1500)[0] == []
    got, _, text = asked(facts(running=rows, **there), "change", "eno5", mtu=1500)
    assert got == ["carries"] and "corosync: the quorum device, 10.20.40.9" in text
    assert "address_pulls" in asked(facts(**there), "create", "eno5.40", "vlan", cidr="10.20.40.21/24")[0]
    assert "address_taken" in asked(facts(qdevice={"data": {"State": "Connected"}}), "create", "eno5.40", "vlan", cidr="10.20.40.21/24")[0]


def test_a_quorum_device_that_cannot_be_read(lab):
    d = lab.digest()
    lab.px.status_of["/cluster/config/qdevice"] = 500
    assert codes(lab.send("POST", "/node3/interfaces", {"digest": d, **VLAN})) == {"partial"}


@pytest.mark.parametrize("rows", [[{"type": "lrm", "node": "node3", "status": "node3 (idle, Sun Dec 27 10:00:00 2026)"}], [{"type": "lrm", "node": "node1", "status": "node1 (active, Sun Dec 27 10:00:00 2026)"}]])
def test_ha_that_rests(lab, rows):
    staged_by_hand(lab)
    lab.px.other["/cluster/ha/status/current"] = rows
    assert lab.apply().status_code == 200
    lab.until("applied")


# ---- short prefixes, and the second port ----

@pytest.mark.parametrize("version, cidr, ok", [(4, "10.20.40.5/7", False), (4, "10.20.40.5/8", True), (6, "2001:db8::5/15", False), (6, "2001:db8::5/16", True)])
def test_short_prefixes(version, cidr, ok):
    check = netwrite._host(version, "")
    if ok:
        assert check(cidr) == cidr
    else:
        with pytest.raises(ValueError, match="at least"):
            check(cidr)


def test_a_second_way_into_the_same_network():
    warned = lambda f, *a, **kw: "loop" in asked(f, *a, **kw)[1]  # noqa: E731
    assert warned(facts(), "change", "vmbr1", ports=["eno4", "eno5"]) and warned(facts(), "create", "vmbr7", "bridge", ports=["eno5", "eno6"])
    assert not warned(facts(), "create", "vmbr7", "bridge", ports=["eno5"]) and not warned(facts(), "create", "bond7", "bond", slaves=["eno5", "eno6"])
    assert not warned(facts(running=AWARE), "change", "vmbr4", comment="x")  # it has both already


# ---- a guest with a VLAN, and a bridge that becomes VLAN aware or stops being it ----

@pytest.mark.parametrize("name, aware, net0, status, there", [
    ("vmbr4", False, "bridge=vmbr4,tag=20", "running", True), ("vmbr1", True, "bridge=vmbr1,tag=20", "running", True), ("vmbr4", False, "bridge=vmbr4,trunks=20;30", "running", True),
    ("vmbr4", False, "bridge=vmbr4", "running", False), ("vmbr1", True, "bridge=vmbr1,tag=20", "stopped", False), ("vmbr4", True, "bridge=vmbr4,tag=20", "running", False),
    ("vmbr4", False, "bridge=vmbr1,tag=20", "running", False)])
def test_vlan_aware_with_a_running_guest_that_has_a_vlan(name, aware, net0, status, there):
    f = facts(running=AWARE, guests=guest(f"virtio=A,{net0}", status))
    got, _, text = asked(f, "change", name, vlan_aware=aware, vids=None)
    assert ("tagged_guests" in got) is there and (not there or "web01 (101)" in text)


def test_an_apply_of_vlan_aware_that_somebody_else_staged():
    base = rows_of(1)
    after = changed(base, "vmbr1", bridge_vlan_aware=1, bridge_vids="2-4094")
    f = facts(running=base, staged=after, guests=guest("virtio=A,bridge=vmbr1,tag=20"))
    assert "tagged_guests" in {r["code"] for r in netguard.staged(f, changes(base, after))[0]}
    assert "tagged_guests" not in asked(f, "change", "vmbr1", vlan_aware=False, vids=None)[0]  # back to what runs


@pytest.mark.parametrize("zone", [{"zone": "zbad", "type": "vlan", "bridge": "vmbr7"}, {"zone": "zbad", "type": "vlan", "state": "new", "pending": {"type": "vlan", "bridge": "vmbr7"}}])
def test_a_name_that_a_zone_waits_for(zone):
    got, _, text = asked(facts(zones={"data": [zone]}), "create", "vmbr7", "bridge")
    assert "in_use" in got and "SDN zone zbad uses this name" in text
    assert "in_use" not in asked(facts(zones={"data": [{**zone, "nodes": "node2"}]}), "create", "vmbr7", "bridge")[0]


def test_the_values_in_check_have_the_keys_of_values(lab):
    v = {"mtu": 1400, "autostart": True, "comment": None, "cidr": None, "cidr6": None, "ports": ["eno4"], "vlan_aware": False, "vids": None}
    c = lab.send("POST", "/node3/check", {"digest": lab.digest(), "op": "change", "iface": "vmbr1", "type": "bridge", "values": v}).json()
    assert c["ok"] and c["before"].keys() == c["after"].keys() == v.keys() == BRIDGE.keys()
    assert json.dumps(c)
