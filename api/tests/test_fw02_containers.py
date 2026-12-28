# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 beside LXC-01: a container's firewall follows the rules of every other change to a container: only a managed one is changed, its state is
read by app/ctstate.py alone, and the last check before a call knows the firewall's calls and no more."""

import asyncio
import json

import httpx
import pytest

from app.cache import Cache
from tests import pvemock
from tests.test_fw02_write import CT, INTERFACES, STATUS, answer_of, check_body, every_shape, lab, make_lab  # noqa: F401

CONFIG = "/nodes/node5/lxc/250/config"
GOOD = {"hostname": "proxy1", "unprivileged": 1, "rootfs": "san-vm:vm-250-disk-0,size=8G", "net0": "name=eth0,bridge=vmbr0,type=veth"}


def reads(lab, path):  # noqa: F811
    return sum(c.url.path == f"/api2/json{path}" for c in lab.up.calls)


def answers(lab, guest=CT):  # noqa: F811
    """Every write, and the same asked of `check`."""
    return [r for op, method, tail, body, _ in every_shape("a" * 40)
            for r in (lab.do(method, tail, body, guest), lab.do("POST", "/check", check_body(op, tail, body), guest))]


@pytest.mark.parametrize("more, code", [({"unprivileged": 0}, "privileged"), ({"hookscript": "local:snippets/x"}, "hookscript"), ({"dev0": "/dev/fuse"}, "device"),
                                        ({"features": "nesting=1,fuse=1"}, "feature"), ({"mp0": "/srv,mp=/srv"}, "bind_mount"),
                                        ({"lxc": [["lxc.environment", "SECRET=canary"]]}, "raw_lxc")])
def test_a_container_that_is_not_managed_is_read_only(lab, more, code):  # noqa: F811
    lab.paths = {CONFIG: {**GOOD, **more}}
    for r in answers(lab):
        assert (r.status_code, r.json()["error"], r.json()["blocks"][0]["code"]) == (409, "not_managed", code)
        assert "canary" not in r.text
    assert lab.sent() == []
    results = [x["result"] for x in lab.audit() if x["phase"] == "result"]
    assert len(results) == 14 and all(x["status"] == 409 and x["guard"] == "not_managed" for x in results) and "canary" not in json.dumps(lab.audit())
    lab.clock.t += 100
    d = lab.c.get(lab.url("", CT)).json()["data"]
    assert d["writable"] is False and d["write_blocked"]["check"] == "not_managed" and d["rules"] is not None and "canary" not in json.dumps(d)


@pytest.mark.parametrize("answer", [500, "garbage"])
def test_a_config_that_cannot_be_read_changes_nothing(lab, answer):  # noqa: F811
    lab.paths = {CONFIG: answer}
    assert {(r.status_code, r.json()["error"]) for r in answers(lab)} == {(409, "not_managed")} and lab.sent() == []


def test_overvisors_own_container_is_named_first(lab):  # noqa: F811
    """Also when it is not managed: the more serious reason."""
    lab.paths = {CONFIG: {**GOOD, "unprivileged": 0}, INTERFACES[CT]: answer_of(CT, "10.20.0.50")}
    assert {(r.json()["error"], r.json()["check"]) for r in answers(lab)} == {("lockout_guard", "console_guest")} and lab.sent() == []


@pytest.mark.parametrize("path", [STATUS[CT], INTERFACES[CT]])
def test_a_container_that_is_silent_is_asked_once(lab, path):  # noqa: F811
    """app/ctstate.py: each such read keeps one of the node's few API workers busy until the task ends."""
    lab.paths = {path: httpx.ReadTimeout("x")}
    before = reads(lab, path)
    assert {r.json().get("check") for r in answers(lab)[:6]} == {"console_guest_unknown"} and lab.sent() == []
    assert 1 <= reads(lab, path) - before <= 14  # 28 requests, 5 s apart (`Lab.do`): one read for each mark of 10 s
    now = reads(lab, path)
    for _ in range(3):  # the clock stands still
        r = lab.c.post(lab.url("/check", CT), json={"op": "options", "digest": "a", "set": {"dhcp": True}})
        assert r.json()["check"] == "console_guest_unknown"
    assert reads(lab, path) - now <= 1


@pytest.mark.parametrize("vmid, node", [(r["vmid"], r["node"]) for r in pvemock.RESOURCES if r["type"] == "lxc"])
def test_the_example_containers_have_a_firewall_answer(make_lab, vmid, node):  # noqa: F811
    lab = make_lab()  # noqa: F811
    r = lab.c.get(f"/api/v1/vms/{node}/{vmid}/firewall")
    d = r.json()["data"]
    assert r.status_code == 200 and d["kind"] == "lxc" and d["nics"][0]["key"] == "net0"
    assert (d["write_blocked"] or {}).get("check") == ("not_managed" if vmid == 315 else "backend_unverified" if node == "node2" else None)


def test_an_old_value_that_is_served_for_patience_is_not_stored_again():
    """The two changes of app/cache.py together: `patience` (LXC-01) takes the old value while the fetch goes on; `invalidate` (FW-01) forgets that
    fetch, so what it read before the change is not kept."""
    async def run():
        t = [0.0]
        cache, gate = Cache(clock=lambda: t[0], wall=lambda: t[0]), asyncio.Event()

        async def value(v):
            return v

        async def slow():
            await gate.wait()
            return "read before the change"
        await cache.get("k", 5, lambda: value("old"))
        t[0] = 6
        r = await cache.get("k", 5, slow, patience=0.01)
        assert (r.value, r.stale) == ("old", True)
        cache.invalidate(lambda k: True)
        gate.set()
        await asyncio.sleep(0.01)
        assert (await cache.get("k", 5, lambda: value("new"))).value == "new"
    asyncio.run(run())
