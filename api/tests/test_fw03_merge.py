# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 3 on top of the merge with `main`: the decisions on it. A container that gives no answer, or an error in
place of its addresses, is "cannot tell" also for an object of the cluster that it uses; the guard goes by nothing from before the request; an update that waits
stops nothing; and a node that only one of Proxmox's two lists has was not read."""
import asyncio
import ipaddress
import random

import httpx
import pytest

from app import fwguard, fwstate, fwview, fwwrite
from app.cache import Cache
from app.ctstate import CtStates
from tests import pvemock
from tests.fwlab import dc, make_dc  # noqa: F401  (fixtures)
from tests.test_fw02_fix1 import last
from tests.test_fw02_fix4 import cluster
from tests.test_fw02_rereview import ONLINE, rows
from tests.test_fw02_write import CT, INTERFACES, STATUS, VM, lab, make_lab, refused  # noqa: F401
from tests.test_fw03_contract import REQUESTS, request, versions
from tests.test_fw_main_int_fix import OURS, SILENT, Slow, turns

NO_ANSWERS = [500, 403, 401, {"data": 1}, "garbage", [], httpx.ConnectError("x"), [{"name": "lo", "ip-addresses": [], "inet": "127.0.0.1/8"}],
              [{"name": "eth0", "ip-addresses": [], "inet6": "fe80::1/64"}]]  # the last two: read, and nothing in it that tells who it is
# what the container uses → a change of that object
USED = {"alias": ("alias_edit", {"rename": None}), "set": ("ipset_edit", {"rename": None}), "group": ("rule_add", {})}
TAIL = {"group": "/groups/spare/rules"}


def uses(lab, kind):  # noqa: F811
    """Container 250 names the object, and no other guest does."""
    lab.fw.state("node5", "lxc", 250)["rules"].append({"type": "group", "action": "spare", "enable": 1} if kind == "group" else
                                                      {"type": "in", "action": "ACCEPT", "enable": 1, "source": "dc/spare" if kind == "alias" else "+dc/printers"})


def change(lab, kind, check=False):  # noqa: F811
    op, over = USED[kind]
    return request(lab, op, check, TAIL.get(kind), {**over, "digest": None} if kind == "group" else over)


def blocked(lab, kind):  # noqa: F811
    """The refusal the page shows for that object."""
    d = lab.fire(tail="/objects")
    where, field, name = {"alias": ("aliases", "name", "spare"), "set": ("ipsets", "name", "printers"), "group": ("groups", "group", "spare")}[kind]
    return next(x["write_blocked"] for x in d[where] if x[field] == name)


def verdict(lab):  # noqa: F811
    return tuple(last(lab).get(k) for k in ("status", "guard", "basis"))


# ---- row 1: a silent container that uses the object ----

@pytest.mark.parametrize("kind", USED)
@pytest.mark.parametrize("path", [STATUS[CT], INTERFACES[CT]])
@pytest.mark.parametrize("stated", [None, "outside", 251])
def test_a_silent_container_that_uses_it(make_dc, kind, path, stated):  # noqa: F811
    lab = make_dc(console_guest=stated)  # noqa: F811
    uses(lab, kind)
    assert change(lab, kind, check=True).status_code == 200
    lab.paths = {path: SILENT}
    for check in (True, False, True, False):  # the first asks and gets no answer, the others do not ask
        r = change(lab, kind, check)
        assert (r.status_code, r.json()["error"], r.json()["check"]) == (409, "lockout_guard", "console_guest_unknown"), r.text
        assert r.json()["reason"].startswith("Guest 250 (proxy1) uses it. Overvisor cannot tell whether it runs on this container: Proxmox gives no answer about it now")
        assert r.json()["fix"] == "Try again in a moment, or change it in Proxmox."
    assert lab.sent() == [] and verdict(lab) == (409, "console_guest_unknown", "addresses")
    assert blocked(lab, kind)["check"] == "console_guest_unknown"
    lab.paths = {}
    lab.clock.t += 60
    assert change(lab, kind).status_code == 200 and len(lab.sent()) == 1


def test_the_refusal_names_the_task(make_dc):  # noqa: F811
    lab = make_dc(console_guest="outside")  # noqa: F811
    uses(lab, "alias")
    lab.up.cluster.new_task("node5", "vzdump", 250)
    lab.paths = {INTERFACES[CT]: SILENT}
    change(lab, "alias")
    lab.paths = {}
    r = change(lab, "alias").json()
    assert "a running task holds it (Backup)" in r["reason"] and r["fix"] == "Wait until the task has ended, then try again, or change it in Proxmox."


def test_a_silent_container_that_does_not_use_it_stops_nothing(make_dc):  # noqa: F811
    lab = make_dc()  # noqa: F811
    lab.paths = {STATUS[CT]: SILENT, INTERFACES[CT]: SILENT}
    for kind in USED:
        assert change(lab, kind).status_code == 200


@pytest.mark.parametrize("op", REQUESTS)
def test_the_stated_container_is_silent(make_dc, op):  # noqa: F811
    """Decided to be this check: whether the statement is wrong was not read. For a guest's firewall it stays `console_guest_missing`."""
    lab = make_dc(console_guest=250)  # noqa: F811
    assert request(lab, op, check=True).status_code == 200
    lab.paths = {STATUS[CT]: SILENT}
    for check in (True, False):
        r = request(lab, op, check)
        assert (r.status_code, r.json()["check"]) == (409, "console_guest_unknown") and "guest 250" in r.json()["reason"] and "Proxmox gives no answer" in r.json()["reason"]
    assert lab.sent() == [] and verdict(lab) == (409, "console_guest_unknown", "stated")
    d = lab.fire(tail="/objects")
    assert d["writable"] is False and d["write_blocked"]["check"] == "console_guest_unknown"
    assert refused(lab, VM) == "console_guest_missing"


def test_the_stated_container_is_wrong_for_another_reason(make_dc):  # noqa: F811
    lab = make_dc(console_guest=250)  # noqa: F811
    for answer in (500, {"status": "stopped"}):
        lab.paths = {STATUS[CT]: answer}
        assert request(lab, "alias_add").json()["check"] == "console_guest_missing"


def test_a_container_that_takes_longer_than_all_of_them_may(make_dc, monkeypatch):  # noqa: F811
    """The limit for the addresses of all guests that use the object ends before the one of this container: that is no answer in time too. For a VM nothing changes."""
    monkeypatch.setattr(fwview, "USERS_TIMEOUT", 0.05)
    real, slow = fwwrite.Guard.user_facts, [250]

    async def user_facts(self, guest, *a, **kw):
        if guest.vmid in slow:
            await asyncio.sleep(5)
        return await real(self, guest, *a, **kw)
    monkeypatch.setattr(fwwrite.Guard, "user_facts", user_facts)
    lab = make_dc(console_guest="outside")  # noqa: F811
    uses(lab, "alias")
    assert change(lab, "alias").json()["check"] == "console_guest_unknown" and lab.sent() == []
    slow[:] = [251]
    assert request(lab, "rule_delete").status_code == 200


# ---- row 1: nothing from before the request ----

def test_the_reads_of_a_request_name_its_beginning(make_dc, monkeypatch):  # noqa: F811
    seen, states = [], []
    for what in ("status", "interfaces"):
        def spy(self, node, vmid, *, since=0, real=getattr(CtStates, what)):
            states.append(self)
            seen.append(since)
            return real(self, node, vmid, since=since)
        monkeypatch.setattr(CtStates, what, spy)
    lab = make_dc(console_guest=250)  # noqa: F811
    g = lab.fw.state("node5", "lxc", 312)
    g["rules"].append({"type": "in", "action": "ACCEPT", "enable": 1, "source": "dc/spare"})
    lab.paths = {"/nodes/node5/lxc/312/status/current": {"status": "running"}, "/nodes/node5/lxc/312/interfaces": [{"name": "eth0", "ip-addresses": [], "inet": "10.20.0.99/24"}]}
    next(r for r in lab.up.cluster.resources if r.get("vmid") == 312).update(node="node5", status="running")
    change(lab, "alias", check=True)
    assert states and states[0].sent
    for _ in range(3):
        seen.clear()
        before = states[0].sent
        assert change(lab, "alias", check=True).status_code == 200
        assert seen == [before] * 3  # the stated container's state, and the using one's state and addresses


def test_an_open_read_from_before_does_not_decide(monkeypatch):
    """A page has asked for the container's state while it was stopped. A change that comes then must not pass on that answer."""
    monkeypatch.setattr(fwwrite, "own_addresses", lambda e: {ipaddress.ip_address("172.31.255.4")})

    class Guest:
        vmid, node, type, name = 250, "node5", "lxc", "proxy1"

    async def run():
        client = Slow()
        states = CtStates(client, Cache(), lambda: 0.0)
        guard = fwwrite.Guard(client, (), (fwguard.network("10.20.0.99"),), None, None, states)  # the container's address is Overvisor's
        client.hold = asyncio.Event()
        page = asyncio.ensure_future(states.status("node5", 250))
        await turns()
        since = guard.now()
        client.state = "running"
        ask = asyncio.ensure_future(guard.user_facts(Guest, since))
        await turns()
        client.hold.set()
        assert (await page)["status"] == "stopped"
        no, _ = guard.users_verdict([(Guest, await ask)], await guard.console([], since), [])
        assert no["check"] == "console_guest" and client.most == 1
    asyncio.run(run())


# ---- row 2: an error in place of a running container's addresses ----

@pytest.mark.parametrize("stated", [None, "outside", 251])
@pytest.mark.parametrize("answer", NO_ANSWERS)
def test_a_container_whose_addresses_cannot_be_read(make_dc, stated, answer):  # noqa: F811
    lab = make_dc(console_guest=stated)  # noqa: F811
    uses(lab, "alias")
    lab.paths = {INTERFACES[CT]: answer}
    assert refused(lab, CT) == "console_guest_unknown"
    no = lab.do("GET", "", guest=CT).json()["data"]["write_blocked"]
    assert no["reason"].startswith("Overvisor cannot tell whether it runs on this container. Its addresses could not be read: ")
    assert no["fix"] == "Try again in a moment, or change this guest's firewall in Proxmox."  # neither an agent nor the statement helps
    r = change(lab, "alias").json()
    assert r["check"] == "console_guest_unknown" and r["reason"].startswith("Guest 250 (proxy1) uses it. ") and r["fix"] == "Try again in a moment, or change it in Proxmox."
    lab.paths[STATUS[CT]] = 500  # nor is its state known
    assert refused(lab, CT) == change(lab, "alias").json()["check"] == "console_guest_unknown" and lab.sent() == []
    lab.paths[STATUS[CT]] = {"status": "stopped"}
    assert refused(lab, CT) is None and change(lab, "alias").status_code == 200


@pytest.mark.parametrize("answer", [500, 403, {"data": 1}, "garbage", SILENT])
def test_a_vm_stays_as_it_is(make_dc, answer):  # noqa: F811
    for stated, want in ((None, "console_guest_unknown"), ("outside", None)):
        lab = make_dc(console_guest=stated)  # noqa: F811
        lab.paths = {INTERFACES[VM]: answer}
        r = request(lab, "rule_delete", check=True)
        assert refused(lab, VM) == want == (r.json()["check"] if r.status_code == 409 else None)


# ---- row 3: an update that waits ----

@pytest.mark.parametrize("package", fwguard.CHECKED)
def test_an_update_that_waits_stops_nothing(dc, package):  # noqa: F811
    for new in ("99.0", "6.0.10", "1.2.8"):
        dc.paths = {f"/nodes/{n}/apt/versions": [{**r, "Version": new} if r["Package"] == package else r for r in versions()] for n in pvemock.NODES}
        assert request(dc, "group_edit", check=True).status_code == 200
        d = dc.fire(tail="/objects")
        assert d["writable"] is True and d["write_blocked"] is None


@pytest.mark.parametrize("package, checked", fwguard.CHECKED.items())
def test_the_installed_version_decides(package, checked):
    def says(rows, gone=False):
        no = fwguard.unverified([("node1", fwstate.IPTABLES, rows, gone)])
        return no and no["reason"]
    good = [{"Package": p, "CurrentState": "Installed", "OldVersion": f"{v}.9", "Version": f"{v}.9"} for p, v in fwguard.CHECKED.items()]

    def row(**kw):
        return [{k: v for k, v in {**r, **kw}.items() if v is not None} if r["Package"] == package else r for r in good]
    for gone in (False, True):  # that Proxmox knows no service proxmox-firewall there does not help: the package is installed
        assert says(row(Version="99.0"), gone) is None
        assert says(row(OldVersion="99.0"), gone) == f"node1 has {package} 99.0. This version of Overvisor was checked with {checked} only."
        for odd in (None, 7, "", "x y", "6.0.9\n"):
            assert says(row(OldVersion=odd), gone) == says(row(OldVersion=odd, Version="99.0"), gone) == says(row(Version=odd), gone) == f"The version of {package} on node1 could not be read.", (odd, gone)
        assert says(row(Version="99.0") + row()[:1] + row()[1:], gone).startswith("The version of")  # twice in the list


# ---- row 4: a node that only one of the two lists has ----

STATUS_PATH = "/cluster/status"


def test_a_node_that_the_list_of_guests_and_nodes_does_not_name():
    for i, gone in enumerate(ONLINE):
        no = fwguard.whole(rows(), ONLINE[:i] + ONLINE[i + 1:])
        assert no == fwguard.refusal("cluster_not_whole", f"The cluster has the node {gone['node']}, but Proxmox does not list it with the nodes and guests.",
                                     "If it has just joined, wait a moment and try again. Else check the cluster's state in Proxmox.")
    assert fwguard.whole(rows(), ONLINE) is None
    said = fwguard.whole(rows(), ONLINE[2:])["reason"]
    assert ONLINE[0]["node"] in said and ONLINE[1]["node"] not in said  # the first one is enough
    assert fwguard.whole(rows(), [r for r in ONLINE[1:]] + [{"type": "qemu", "vmid": 100, "node": ONLINE[0]["node"]}]) is not None  # a guest there is no row of the node


def test_a_name_that_makes_no_sense_is_not_repeated():
    status = cluster(6) + [{"type": "node", "name": "node_6", "online": 1}]
    assert fwguard.whole(status, ONLINE)["reason"] == "It could not be read whether the cluster is quorate and every node is online."


@pytest.mark.parametrize("which", ["resources", "status"])
@pytest.mark.parametrize("node", pvemock.NODES[:2])
def test_it_stops_every_change(dc, which, node):  # noqa: F811
    """The new node in both lists is a sound cluster; in one of them it was not read."""
    more = "node6"
    assert request(dc, "alias_add", check=True).status_code == 200 and refused(dc, VM) is None
    if which == "status":  # a node of the cluster that cluster/resources leaves out, without a guest that would betray it
        dc.paths = {STATUS_PATH: [{**x, **({"nodes": 6} if x["type"] == "cluster" else {})} for x in pvemock.answer(STATUS_PATH, {})[1]["data"]] + [{"type": "node", "name": more, "online": 1, "id": more}]}
    else:
        dc.up.cluster.resources.append({"type": "node", "node": more, "status": "online", "id": f"node/{more}"})
    for op in REQUESTS:
        for check in (True, False):
            r = request(dc, op, check)
            assert (r.status_code, r.json()["check"]) == (409, "cluster_not_whole") and more in r.json()["reason"], r.text
    assert refused(dc, VM) == refused(dc, CT) == "cluster_not_whole" and dc.sent() == []
    d = dc.fire(tail="/objects")
    assert d["writable"] is False and more in d["write_blocked"]["reason"]


def test_random_lists_of_nodes():
    """Sound means: both name the same nodes."""
    rnd, seen = random.Random(610), {True: 0, False: 0}
    names = [f"node{i}" for i in range(1, 6)]
    for _ in range(5000):
        a, b = ([n for n in names if rnd.random() < .85] for _ in range(2))
        if not a:
            continue
        status = [{"type": "cluster", "quorate": 1, "nodes": len(a)}] + [{"type": "node", "name": n, "online": 1} for n in a]
        ok = fwguard.whole(status, [{"type": "node", "node": n, "status": "online"} for n in b]) is None
        assert ok is (set(a) == set(b))
        seen[ok] += 1
    assert min(seen.values()) > 500


def test_ours_is_found_before_anything_that_cannot_be_told(make_dc):  # noqa: F811
    lab = make_dc(console_guest="outside")  # noqa: F811
    uses(lab, "alias")
    lab.paths = {INTERFACES[CT]: [{"name": "eth0", "inet": f"{OURS}/24"}]}  # no list `ip-addresses`: not an answer as a whole, but that address is in it
    assert change(lab, "alias").json()["check"] == "console_guest" == refused(lab, CT)
