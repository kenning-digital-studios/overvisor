# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 1, API half: the independent review. Every test here states what was asked for; those that fail show a finding of
that review (the finding's number is in the name)."""
import asyncio
import logging
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from app import fwstate, fwview
from tests import pvemock
from tests.conftest import SECRET
from tests.test_fw01 import CLUSTER, Fw, data, listed, paths, r
from tests.test_fw01_state import UNREAD, cluster, guest, node, ok, view

NGINX_READ_TIMEOUT = 45  # deploy/nginx-container.conf, proxy_read_timeout of /api/


@pytest.fixture
def fw(upstream):
    upstream.override = Fw()
    return upstream.override


def slow(upstream, hangs):
    """The mocked cluster, where every path `hangs` says yes to answers only after a long time."""
    real = upstream.handler

    async def handler(request):
        if hangs(request.url.path):
            await asyncio.sleep(30)
        return real(request)
    upstream.router.routes.clear()
    upstream.router.route(host__regex=r"^10\.20\.0\.2[1-5]$", port=8006).mock(side_effect=handler)


def many(n, on="node3"):
    return [x for x in pvemock.RESOURCES if x["type"] == "node"] + [
        {"id": f"qemu/{v}", "type": "qemu", "vmid": v, "name": f"g{v}", "node": on, "status": "running"} for v in range(1000, 1000 + n)]


# ---- 1: guests of a node that hangs ----

def test_f1_a_node_that_hangs_does_not_cost_the_whole_answer(make, fw, upstream, monkeypatch):
    """60 guests on a node that is listed as online and does not answer. Scaled: 8 s per guest is 0.2 s here, nginx's 45 s is 1.125 s."""
    limit = NGINX_READ_TIMEOUT * 0.2 / fwview.TIMEOUT
    monkeypatch.setattr(fwview, "GUESTS_TIMEOUT", fwview.GUESTS_TIMEOUT * 0.2 / fwview.TIMEOUT)
    monkeypatch.setattr(fwview, "TIMEOUT", 0.2)
    fw.paths["/cluster/resources"] = many(60)
    slow(upstream, lambda p: "/nodes/node3/" in p)
    c = make()
    started = time.monotonic()
    d = data(c.get("/api/v1/firewall"))
    took = time.monotonic() - started
    assert d["nodes"][0]["state"] == "active"  # the answer itself is right
    assert took < limit, f"{took:.2f} s, nginx gives up after {limit:.2f} s: {took / 0.2 * 8:.0f} s in real time"


# ---- 2: a group that a VNet's firewall uses ----

def test_f2_a_group_that_a_vnet_uses_is_not_called_unused(make, fw):
    """apidoc: cluster/sdn/vnets/{vnet}/firewall/rules takes type `group`. Nobody reads those rules, so nobody knows."""
    fw.paths |= {"/cluster/sdn/vnets": [{"vnet": "vnet1", "zone": "zone1", "type": "vnet"}],
                 "/cluster/sdn/vnets/vnet1/firewall/rules": listed(r("group", "keycloak"))}
    d = data(make().get("/api/v1/firewall"))
    assert "group_unused" not in d["groups"][0]["rules"][0]["why"]


# ---- 3: a value that is there and makes no sense ----

@pytest.mark.parametrize("bad", [None, [], {}])
def test_f3_a_cluster_enable_that_makes_no_sense_is_not_off(make, fw, bad):
    fw.paths[f"{CLUSTER}/options"] = {"enable": bad, "digest": "c"}
    assert make().get("/api/v1/firewall").status_code == 502


@pytest.mark.parametrize("bad", [None, [], {}])
def test_f3_a_guest_enable_that_makes_no_sense_is_not_off(bad):
    g = fwstate.guest_list(cluster(), ok([node()]), ok([guest(enable=bad)]))["guests"][0]
    assert (g["enabled"], g["state"]) == (None, "unknown")


@pytest.mark.parametrize("key", ["enable", "nftables"])
def test_f3_a_node_option_that_makes_no_sense_is_not_its_default(key):
    n = view(cluster(), [node(options={key: None})])["nodes"][0]
    assert n["state"] == "unknown"


def test_f3_a_nic_that_makes_no_sense_is_not_without_the_flag():
    g = fwstate.guest_list(cluster(), ok([node()]), ok([guest(nets={"net0": None})]))["guests"][0]
    assert g["state"] == "unknown"


# ---- 4: a guest that moves while it is read ----

@pytest.mark.xfail(strict=True, reason="F4: revision 4 leaves it to a later order, api/app/pve.py belongs to LXC-01")
def test_f4_a_guest_that_moved_does_not_make_every_endpoint_bad(make, fw, upstream):
    """Proxmox answers 500 for the config of a guest that is no longer on the node. That says nothing about the endpoint."""
    fw.paths["/nodes/node2/qemu/218/config"] = 500
    c = make()
    g = next(g for g in data(c.get("/api/v1/firewall/guests"))["guests"] if g["vmid"] == 218)
    assert g["state"] == "unknown"
    asked = [p for p in paths(upstream) if p == "/nodes/node2/qemu/218/config"]
    assert len(asked) == 1, f"asked {len(asked)} times, endpoints now skipped: {len(c.app.state.client.bad_endpoints())}"


# ---- how many calls ----

def test_the_number_of_calls_for_300_guests(make, fw, upstream):
    fw.paths["/cluster/resources"] = many(300)
    for v in range(1000, 1300):
        fw.guest(v, "node3", enable=1, rules=listed(r()))
    c = make()
    data(c.get("/api/v1/firewall"))
    data(c.get("/api/v1/firewall/guests"))
    guests = [p for p in paths(upstream) if "/qemu/" in p]
    assert len(guests) == 900 and len([p for p in paths(upstream) if "/qemu/" not in p]) <= 40


# ---- the known differences from the contract as it was at the review ----

def test_known_applies_is_null_when_the_nodes_were_not_read():
    v = fwstate.firewall(cluster(rules=[r()]), UNREAD, ok([]))
    assert v["cluster"]["rules"][0]["applies"] is None


@pytest.mark.parametrize("read_all", [True, False])
def test_known_used_by_partial(read_all):
    g = guest() if read_all else guest() | {"rules": UNREAD}
    assert view(cluster(groups={"web": [r()]}), [node()], [g])["groups"][0].get("used_by_partial") is (not read_all)


def test_known_the_fixture_has_an_ip_set_entry_with_errors():
    sets = [rows for path, rows in pvemock.FIREWALL["paths"].items() if "/firewall/ipset/" in path]
    assert any(e.get("errors") for rows in sets for e in rows)


# ---- 5: "group_unused" next to another reason ----

def test_f5_a_group_that_a_live_rule_names_is_not_called_unused():
    """Guest 101 names the group with a rule that is on (its firewall is off), guest 102 with one that is off. The group is used."""
    v = view(cluster(groups={"web": [r()]}), [node()], [guest(101, enable=0, rules=[r("group", "web")]), guest(102, rules=[r("group", "web", enable=0)])])
    assert v["groups"][0]["rules"][0]["why"] == ["guest_off"]


# ---- 1 again: one guest's page behind the read of all guests ----

def test_f1_one_guest_does_not_wait_for_all_the_others(make, fw, upstream, monkeypatch):
    """The page of a guest on a healthy node, opened while the list is read and node3 hangs. Scaled as above."""
    limit = NGINX_READ_TIMEOUT * 0.2 / fwview.TIMEOUT
    monkeypatch.setattr(fwview, "TIMEOUT", 0.2)
    fw.paths["/cluster/resources"] = many(60) + [x for x in pvemock.RESOURCES if x.get("vmid") == 218]
    slow(upstream, lambda p: "/nodes/node3/" in p)
    c = make()
    with ThreadPoolExecutor(1) as pool:
        everything = pool.submit(c.get, "/api/v1/firewall/guests")
        time.sleep(0.1)
        started = time.monotonic()
        d = data(c.get("/api/v1/vms/node2/218/firewall"))
        took = time.monotonic() - started
        everything.result()
    assert d["state"] == "active" and took < limit, f"{took:.2f} s, {took / 0.2 * 8:.0f} s in real time"


# ---- 6: right today, and no test of the work would notice a change (the surviving mutants) ----

def test_f6_a_rule_without_a_type_is_unknown():
    raw = {k: v for k, v in r().items() if k != "type"}
    assert view(cluster(), [node(rules=[raw])])["nodes"][0]["rules"][0]["why"] == ["unknown"]


def test_f6_a_cluster_rule_without_any_node_is_not_active():
    assert view(cluster(rules=[r()]), [])["cluster"]["rules"][0]["why"] == ["unknown"]


def test_f6_a_group_is_not_unused_when_only_the_nodes_were_not_read():
    v = fwstate.firewall(cluster(groups={"web": [r()]}), UNREAD, ok([]))
    assert v["groups"][0]["rules"][0]["why"] == ["unknown"]


def test_f6_an_inactive_reference_does_not_settle_it_while_a_guest_was_not_read():
    v = view(cluster(groups={"web": [r()]}), [node()], [guest(101, enable=0, rules=[r("group", "web")]), guest(102) | {"rules": UNREAD}])
    assert v["groups"][0]["rules"][0]["why"] == ["unknown"]


@pytest.mark.parametrize("word", ["failed", "exited", "auto-restart", "stop-sigterm"])
def test_f6_only_running_is_running(word):
    assert view(cluster(), [node(pve=word)])["nodes"][0]["state"] == "service_down"


def test_f6_a_reference_with_an_error_does_not_use_the_group():
    v = view(cluster(groups={"web": [r()]}), [node()], [guest(rules=[r("group", "web") | {"errors": {"dest": "x"}}])])
    assert v["groups"][0]["rules"][0]["why"] == ["group_refs_off"]  # it was group_unused


def test_f6_a_rule_of_a_group_whose_enable_was_not_told_is_unknown():
    raw = {k: v for k, v in r().items() if k != "enable"}
    v = view(cluster(groups={"web": [raw]}), [node()], [guest(rules=[r("group", "web")])])
    assert v["groups"][0]["rules"][0]["why"] == ["unknown"]


def test_f6_a_forward_rule_in_a_group_that_a_host_rule_names():
    v = view(cluster(groups={"fwd": [r("forward")]}), [node(rules=[r("group", "fwd")])])
    assert v["groups"][0]["rules"][0]["why"] == ["needs_nftables"]


def test_f6_an_enable_that_is_no_flag_has_a_row_in_errors():
    v = view(cluster(), [node(options={"enable": "perhaps"})], [guest(enable="perhaps")])
    assert v["nodes"][0]["state"] == "unknown" and [(e["scope"], e["error"]) for e in v["errors"]] == [
        ("node.options", "pve_error"), ("guest.options", "pve_error")]


def test_f6_the_page_of_a_guest_says_that_the_groups_were_not_read():
    d = fwstate.guest_detail(cluster() | {"groups": UNREAD}, node(), guest())
    assert [(e["scope"], e["error"]) for e in d["errors"]] == [("cluster.groups", "timeout")]


def test_f6_a_node_whose_status_is_unknown_is_not_asked(make, fw, upstream):
    fw.paths["/cluster/resources"] = [{**x, "status": "unknown"} if x["id"] == "node/node2" else x for x in pvemock.RESOURCES]
    n = data(make().get("/api/v1/firewall"))["nodes"][1]
    assert (n["state"], n["online"]) == ("unknown", False) and not [p for p in paths(upstream) if p.startswith("/nodes/node2/")]


def test_f6_an_answer_with_one_stale_part_is_stale(make, fw, clock):
    c = make()
    c.get("/api/v1/firewall")
    clock.t += 31
    for path in list(fw.paths):
        if path.startswith("/nodes/node3/"):
            fw.paths[path] = 500
    assert c.get("/api/v1/firewall").json()["stale"] is True


# ---- what the review looked for and did not find ----

def test_nothing_of_the_browsers_request_reaches_proxmox(make, fw, upstream):
    c = make()
    for route in ("/api/v1/firewall", "/api/v1/firewall/guests", "/api/v1/vms/node2/218/firewall"):
        data(c.get(route + "?force=1&path=/access/users&current=0"))
    assert {tuple(call.url.params.items()) for call in upstream.calls} == {(), (("current", "1"),), (("pending", "1"),)}
    assert {call.url.path for call in upstream.calls if "pending" in call.url.params} == {"/api2/json/cluster/sdn/vnets"}  # with those that wait to be deleted
    assert all(call.url.params.get("current") is None or call.url.path.endswith("/config") for call in upstream.calls)
    for bad in ("node2%2F..%2Fnode1/218", "node2/218%2Fconfig", "node2/-1", "node2/%31%0a"):
        assert c.get(f"/api/v1/vms/{bad}/firewall").status_code in (400, 404)


def test_no_secret_in_the_cache_or_the_logs(make, fw, caplog, request):
    c = make()
    loggers = [logging.getLogger(n) for n in ("overvisor.access", "overvisor.pve", "overvisor.clusters")]
    for log in loggers:  # they do not propagate once the app has set them up, so caplog alone may see nothing
        log.addHandler(caplog.handler)
        request.addfinalizer(lambda log=log: log.removeHandler(caplog.handler))
    fw.paths["/nodes/node2/qemu/218/firewall/rules"] = 403  # so that the client has something to log
    for route in ("/api/v1/firewall", "/api/v1/firewall/guests", "/api/v1/vms/node2/218/firewall"):
        data(c.get(route))
    cache = next(x.cell_contents for x in fwview_cached(c).__closure__ if type(x.cell_contents).__name__ == "Cache")
    kept = repr({k: e.value for k, e in cache._entries.items() if k.startswith(("fw:", "vm:fw:"))})
    assert "firewall=1" in kept and "s3cret" not in kept and SECRET not in kept
    assert "answered 403" in caplog.text and "/api/v1/" in caplog.text
    assert SECRET not in caplog.text and "s3cret" not in caplog.text


def fwview_cached(c):
    """The `cached` that main.py gives to fwview."""
    app = c.app.state.clusters["acme-lab"].app
    route = next(x for x in app.routes if getattr(x, "path", "") == "/api/v1/firewall/guests")
    cluster_read = next(x.cell_contents for x in route.endpoint.__closure__ if getattr(x.cell_contents, "__name__", "") == "cluster")
    kit = next(x.cell_contents for x in cluster_read.__closure__ if isinstance(x.cell_contents, fwview.Kit))
    return kit.cached
