# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 2, the final review: the same change a second time, through the API. The
strict xfail that is left shows a limit that is accepted (api/README.md, Limits); the others went with their fixes."""
import asyncio
import json
from urllib.parse import parse_qsl

import httpx
import pytest

from app import fwguard
from app.cache import Cache
from tests.test_fw02_fix1 import rows
from tests.test_fw02_fix4 import saves_then
from tests.test_fw02_rereview import ONLINE
from tests.test_fw02_write import RULE, check_body, every, lab, make_lab  # noqa: F401

ROUTES = range(14)
ADDS_A_RULE = 1
WORDS = "unable to write file: input/output error"


def answers(lab, status, message=WORDS, saves=True):  # noqa: F811
    """Proxmox makes the change (or not) and answers this status, in words that are not those of a stale digest."""
    def hook(q):
        if q.method == "GET":
            return None
        form = dict(parse_qsl(q.content.decode(), keep_blank_values=True)) if q.method in ("POST", "PUT") else dict(q.url.params)
        assert not saves or lab.up.cluster.write(q.method, q.url.path.removeprefix("/api2/json"), form)[0] == 200
        return httpx.Response(status, json={"data": None, "message": message})
    lab.up.hook = hook


# ---- 1. Proxmox saved the write and answered 500 ----

@pytest.mark.parametrize("i", ROUTES)
def test_a_500_after_a_saved_write_is_not_called_unsaved(lab, i):  # noqa: F811
    _, method, tail, body, _ = every(lab)[i]
    before = json.dumps(lab.state())
    answers(lab, 500)
    got = lab.do(method, tail, body)
    if json.dumps(lab.state()) == before or len(lab.sent()) != 1:
        pytest.skip("the test itself is wrong: nothing was saved")  # a skip is no xfail: it would be seen
    assert got.json()["error"] == "write_uncertain" and "Nothing was saved" not in got.text, got.text


@pytest.mark.parametrize("i", ROUTES)
def test_a_500_that_saved_nothing_is_a_refusal(lab, i):  # noqa: F811
    """The other half, an error after which nothing was saved: this must stay."""
    _, method, tail, body, _ = every(lab)[i]
    answers(lab, 500, saves=False)
    got = lab.do(method, tail, body)
    assert (got.status_code, got.json()["error"], got.json()["upstream_status"]) == (502, "pve_refused", 500)


# ---- 2. the same request once more ----

@pytest.mark.parametrize("answer", [500, 502, 596, httpx.ReadTimeout, httpx.RemoteProtocolError])
@pytest.mark.parametrize("i", ROUTES)
def test_the_same_request_again_is_never_made_twice(lab, i, answer):  # noqa: F811
    """A browser or a proxy that sends the request again, a page that kept its old rows, another tab: they send the old digest."""
    op, method, tail, body, _ = every(lab)[i]
    saves_then(lab, answer) if answer != 500 else answers(lab, 500)
    lab.do(method, tail, body)
    lab.up.hook, saved = None, json.dumps(lab.state())
    for _ in range(2):
        got = lab.do(method, tail, body)
        assert got.status_code in (400, 404, 409), got.text
        assert lab.do("POST", "/check", check_body(op, tail, body)).status_code in (400, 404, 409)
    assert len(lab.sent()) == 1 and json.dumps(lab.state()) == saved


def with_new_digest(lab, i, body):  # noqa: F811
    d = lab.digests()
    part = {0: "options", 5: "aliases", 6: "aliases", 7: "aliases", 8: "ipsets", 9: "ipsets", 10: "ipsets", 11: "ipset:members", 12: "ipset:members", 13: "ipset:members"}.get(i, "rules")
    return {**body, "digest": d[part]}


@pytest.mark.parametrize("i", [i for i in ROUTES if i not in (ADDS_A_RULE, 3, 4)])
def test_with_the_new_digest_most_changes_cannot_be_made_twice(lab, i):  # noqa: F811
    """After the page has read again the digest is the new one. Then a name that is taken, or that is gone, refuses; or the same value is set again."""
    _, method, tail, body, _ = every(lab)[i]
    assert lab.do(method, tail, body).status_code == 200
    saved = json.dumps(lab.state())
    lab.do(method, tail, with_new_digest(lab, i, body))
    assert json.dumps(lab.state()) == saved


def test_a_new_rule_that_is_rule_0_already_is_not_added_again(lab):  # noqa: F811
    """The one change that the new digest lets through twice (a move and a deletion name a position, and the page keeps those apart)."""
    _, method, tail, body, _ = every(lab)[ADDS_A_RULE]
    assert lab.do(method, tail, body).status_code == 200
    lab.do(method, tail, with_new_digest(lab, ADDS_A_RULE, body))
    assert len([r for r in lab.state()["rules"] if r.get("dport") == RULE["dport"]]) == 1


@pytest.mark.xfail(strict=True, reason="finding 3: a write that Proxmox makes after the API has stopped waiting")
def test_a_slow_proxmox_saves_after_the_page_has_read_again(lab):  # noqa: F811
    """No answer within 30 s; the page reads again and sees no new rule; the person adds it again; then Proxmox makes the first one too."""
    _, method, tail, body, _ = every(lab)[ADDS_A_RULE]
    late = []

    def hook(q):
        if q.method != "GET" and not late:
            late.append(dict(parse_qsl(q.content.decode())))
            raise httpx.ReadTimeout("x", request=q)
    lab.up.hook = hook
    assert lab.do(method, tail, body).json()["error"] == "write_uncertain"
    seen = lab.fire()  # read after the outcome, and without the rule
    assert not [r for r in seen["rules"] if r["dport"] == RULE["dport"]]
    assert lab.do(method, tail, with_new_digest(lab, ADDS_A_RULE, body)).status_code == 200
    lab.up.cluster.write("POST", "/nodes/node1/qemu/251/firewall/rules", late[0])
    assert len([r for r in lab.state()["rules"] if r.get("dport") == RULE["dport"]]) == 1


# ---- 3. a guest that is left over from a node that was removed ----

@pytest.mark.parametrize("row", [{"type": "qemu", "vmid": 252, "node": "node9"}, {"type": "lxc", "vmid": 260, "node": "node9"}, {"type": "node", "node": "node9", "status": "online"}])
def test_a_node_without_a_row_is_named(row):
    no = fwguard.whole(rows(), [*ONLINE, row])
    assert no["check"] == "cluster_not_whole" and "node9" in no["reason"] and "node9" in no["fix"]


# ---- 4. a read that is under way while the write is saved ----

def test_a_read_after_the_write_does_not_get_an_answer_from_before_it():
    """Another tab's poll reads the firewall while a write is saved and its answer lost. The API drops its copy; then the page reads again."""
    async def story():
        cache, state, go = Cache(), ["old"], asyncio.Event()

        async def fetch():
            seen = state[0]
            await go.wait()
            return seen
        poll = asyncio.create_task(cache.get("vm:fw:node1:251", 10, fetch))
        for _ in range(5):
            await asyncio.sleep(0)
        state[0] = "new"
        cache.invalidate(lambda key: key.startswith("vm:"))
        page = asyncio.create_task(cache.get("vm:fw:node1:251", 10, fetch))
        await asyncio.sleep(0)
        go.set()
        await poll
        return (await page).value, (await cache.get("vm:fw:node1:251", 10, fetch)).value
    assert asyncio.run(story()) == ("new", "new")
