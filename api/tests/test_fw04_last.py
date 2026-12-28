# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4, last round: a silent address while the cluster's firewall is off, what the way back does when the cluster's lists cannot be read, and the questions
that `pve-firewall simulate` cannot answer."""
import asyncio
import json
import time

import httpx
import pytest

from app import fwwatch
from tests.fwlab4 import doors, make_doors  # noqa: F401  (fixtures)
from tests.test_fw02_write import make_lab  # noqa: F401
from tests.test_fw04_contract import REACHING, REQUESTS, SAVED, SILENT, guard, request, same
from tests.test_fw04_golden import answers, fwgolden, run  # noqa: F401  (`run`: a fixture)
from tests.test_fw04_recheck import with_node
from tests.test_fw04_watch import change, state, undone_heals, wait  # noqa: F401  (`state`: a fixture)

NODE4 = "https://10.20.0.24:8006"


# ---- a silent address ----

@pytest.fixture
def quiet(doors):  # noqa: F811
    """The firewall is off, and one address in clusters.json does not answer."""
    doors.dc["options"]["enable"] = 0
    doors.up.broken[NODE4] = "connect"
    return doors


@pytest.mark.parametrize("op, tail, over", [*((op, None, None) for op in REQUESTS if op != "enable"), REACHING[0][:3]])
def test_a_silent_address_while_the_firewall_is_off(quiet, op, tail, over):
    """Nothing is checked afterwards then, so nothing would be taken back because of it. The same for an object that the nodes use."""
    r = request(quiet, op, True, tail, over)
    assert r.status_code == 200 and quiet.sent() == [], r.text
    r = request(quiet, op, tail=tail, over=over)
    assert (r.status_code, r.json()) == (200, {**SAVED, "watch": None}), r.text
    assert len(quiet.sent()) == 1 and quiet.watch() is None


def test_turning_on_with_a_silent_address(quiet):
    for check in (True, False):
        same(request(quiet, "enable", check, over={"enable": True}), 409, guard(SILENT))
    assert quiet.sent() == [] and quiet.watch() is None


@pytest.mark.parametrize("on", [0, 1])
def test_the_page_offers_what_would_be_saved(quiet, on):
    quiet.dc["options"]["enable"] = on
    d = quiet.fire(tail="/doors")
    assert (d["writable"], d["write_blocked"]) == ((False, SILENT) if on else (True, None))


# ---- the lists before the way back ----

def hanging(monkeypatch, asked):
    """At the address that is asked first the check's own read of the aliases never ends."""
    get = httpx.AsyncClient.get

    async def slow(self, url, **kw):
        host = httpx.URL(url).host
        if str(url).endswith("/cluster/firewall/aliases") and self._transport_for_url(httpx.URL(url))._pool._max_keepalive_connections == 0:
            asked.append(host)
            if host == asked[0]:
                await asyncio.sleep(30)
        return await get(self, url, **kw)
    monkeypatch.setattr(httpx.AsyncClient, "get", slow)


def test_the_next_address_is_asked_at_the_next_try(doors, monkeypatch):  # noqa: F811
    """One address for each try, but not always the same one: the first with quorum never tells its lists."""
    for k, v in (("STEP", 0.01), ("WAIT", 0.01), ("LOOK_TIMEOUT", 0.3)):
        monkeypatch.setattr(fwwatch, k, v)
    asked = []
    hanging(monkeypatch, asked)
    change(doors)
    undone_heals(doors)
    doors.cut("node4")
    assert wait(doors, "undone", "undo_failed", "changed")["state"] == "undone"
    assert len(asked) == len(set(asked)) == 2, asked


def reads(monkeypatch, answer):
    """(what `lists` gave, how many reads were begun, the most at once, seconds); answer: the number of the read → how long it takes, or an exception."""
    async def what(node, watch):
        begun, open_, most = 0, 0, 0

        async def get(path):
            nonlocal begun, open_, most
            begun, open_ = begun + 1, open_ + 1
            most = max(most, open_)
            try:
                took = answer(begun)
                if isinstance(took, Exception):
                    raise took
                await asyncio.sleep(took)
                return {} if path.endswith("/options") else node.LISTED if path.endswith(("/groups", "/ipset")) else []
            finally:
                open_ -= 1
        monkeypatch.setattr(watch.k.probes[node.url], "get", get)
        start = time.monotonic()
        got = await watch.lists(node.url)
        took = time.monotonic() - start
        await asyncio.sleep(0.1)  # whatever was left behind goes on now
        return got, begun, most, took
    return with_node(what)


def test_at_most_eight_reads_at_a_time(monkeypatch):
    got, begun, most, _ = reads(monkeypatch, lambda n: 0.002)
    assert got is not None and len(got["entries"]) == 40 and (begun, most) == (85, fwwatch.READS)


def test_after_a_read_that_failed_no_other_is_begun(monkeypatch):
    """Else a node that is in trouble would be asked for all the rest, although nobody waits for it."""
    got, begun, _, _ = reads(monkeypatch, lambda n: RuntimeError("x") if n == 6 else 0.01)
    assert got is None and begun <= 5 + fwwatch.READS


def test_all_lists_together_have_an_end(monkeypatch):
    """Turning off waits for this turn, so it may not take as long as there are lists."""
    monkeypatch.setattr(fwwatch, "LISTS_FOR", 0.1)
    got, begun, _, took = reads(monkeypatch, lambda n: 0.04)
    assert got is None and took < 0.5 and begun < 40


# ---- the fixture with Proxmox's own answers ----

UNREADABLE = "ERROR unable to parse rule: --match multiport --dports {} -j PVEFW-reject at /usr/share/perl5/PVE/FirewallSimulator.pm line 276. Test packet:   from    : outside   to      : host"


def say(run, said):  # noqa: F811
    """Other answers to these questions; None: none at all. Gives the arguments of `fixture`."""
    for p in run.glob("answers-*.tsv"):
        rows = [t.split("\t") for t in p.read_text(encoding="utf-8").splitlines()]
        p.write_text("".join("\t".join([n, said.get(int(n), a), v]) + "\n" for n, a, v in rows if said.get(int(n), a) is not None), encoding="utf-8")
    return ["fixture", str(run), *answers(run), "--out", str(run / "fixture.json")]


def test_a_question_that_simulate_cannot_answer_is_left_out(run, capsys):  # noqa: F811
    asked = json.loads((run / "run.json").read_text())["asked"]
    assert fwgolden.main(say(run, {3: UNREADABLE.format("135,139,445"), 8: UNREADABLE.format("135,445")})) == 0
    assert "2 questions left out" in capsys.readouterr().out
    text = (run / "fixture.json").read_text()
    kept = [q for c in json.loads(text)["cases"] for q in c["asked"]]
    assert len(kept) == len(asked) - 2 and [q[-2] for q in kept] == [r["ask"][-1] for i, r in enumerate(asked) if i not in (3, 8)]
    assert not fwgolden.replay(text)["fault"] and not fwgolden.replay(text)["none"] and "ERROR" not in text


@pytest.mark.parametrize("answer", [
    None, "ERROR ", "ERROR answered twice", "ERROR timeout", UNREADABLE.format("22,8006"), UNREADABLE.format("135,139,445").replace("unable to parse rule", "no such chain"),
    "ERROR first this. " + UNREADABLE.format("135,445")])
def test_any_other_missing_answer_is_refused(run, capsys, answer):  # noqa: F811
    assert fwgolden.main(say(run, {8: UNREADABLE.format("135,445"), 3: answer})) == 2
    assert "question 3 has no answer" in capsys.readouterr().err and not (run / "fixture.json").exists()
