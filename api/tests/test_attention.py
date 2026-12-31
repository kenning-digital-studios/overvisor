# SPDX-License-Identifier: AGPL-3.0-or-later
"""GET /api/v1/attention. The two faults to look for: something that could not be read and looks fine, and an answer that tells of a cluster without a role."""
import asyncio
import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI

from app import attention as att
from app.clusterview import summarize
from app.jobs import Chain, Job, JobRunner, Step
from app.pve import PveHttpError, PveUnauthorized, PveUnreachable
from app.state import StateStore
from tests import entra
from tests.test_access_attack import CLUSTERS, alert, ask, estate, knows  # noqa: F401  the fixture
from tests.test_cluster_roles import HOME_VIEW, LAB_VIEW, two  # noqa: F401  the fixture

ROOT = Path(__file__).resolve().parents[2]
CASES = json.loads((ROOT / "src" / "lib" / "attention.cases.json").read_text())
EXAMPLE = json.loads((ROOT / "api" / "tests" / "attention.example.json").read_text())
URL = "/api/v1/attention"
NOW = 1_791_188_200
HOSTILE = "<img src=x onerror=alert(1)>\n\x1b[31m\u202egnp" + "A" * 5000


# ---- the cases that the page's tests read too ----

@pytest.mark.parametrize("c", CASES["storage"])
def test_how_full_a_storage_is(c):
    assert att.storage_state(c["used"], c["total"]) == c["state"]


@pytest.mark.parametrize("c", CASES["behind"])
def test_which_version_is_behind(c):
    assert att.behind(c["versions"]) == c["behind"]


@pytest.mark.parametrize("c", CASES["lists"])
def test_the_age_of_the_package_lists(c):
    assert att.list_state(c["at"], c["ok"], c["now"]) == c["state"]


# ---- the shape ----

def shaped(d: dict) -> None:
    assert set(d) == {"data", "fetched_at", "stale"} and set(d["data"]) == {"items", "more", "checked"}
    for i in d["data"]["items"]:
        assert set(i) == {"cluster", "kind", "level", "text", "where", "since", "to"} and i["kind"] in att.KINDS and i["level"] in ("act", "watch")
        w = i["where"]
        assert set(w) == {"type", "name", "vmid", "count"} and w["type"] in ("cluster", "node", "guest", "storage") and w["name"] and type(w["count"]) is int
        assert w["vmid"] is None or type(w["vmid"]) is int
        assert i["text"].isprintable() and w["name"].isprintable() and len(i["text"]) <= 400 and len(w["name"]) <= 400
        assert i["to"] is None or i["to"].startswith(f"/c/{i['cluster']}")
        assert i["since"] is None or i["since"] > 0
    for c in d["data"]["checked"]:
        assert set(c) == {"cluster", "source", "state", "at", "why"} and c["source"] in att.SOURCES and c["state"] in ("ok", "old", "unknown", "off")
        assert c["why"] or c["state"] == "ok", c
    seen = list(dict.fromkeys(c["cluster"] for c in d["data"]["checked"]))
    assert [(c["cluster"], c["source"]) for c in d["data"]["checked"]] == [(c, s) for c in seen for s in att.SOURCES]


def test_the_example_has_the_shape():
    shaped(EXAMPLE)


# ---- the summary's sources ----

NODES = [{"type": "node", "node": f"node{n}", "status": "online", "maxcpu": 4, "cpu": 0.1, "mem": 1, "maxmem": 8} for n in (1, 2, 3)]
GUESTS = [{"type": "qemu", "vmid": 205, "name": "shop1", "node": "node1", "status": "running"}, {"type": "lxc", "vmid": 242, "name": "jobs1", "node": "node2", "status": "running"}]
STORE = {"type": "storage", "storage": "local-zfs", "node": "node1", "status": "available", "shared": 0, "plugintype": "zfspool", "disk": 10, "maxdisk": 100}
MEMBERS = [{"type": "node", "name": f"node{n}", "online": 1} for n in (1, 2, 3)]
QUORUM = [{"type": "cluster", "name": "acme-lab", "quorate": 1}, *MEMBERS]
HA = {"type": "quorum", "id": "quorum", "node": "node1", "status": "OK", "quorate": 1}  # also where HA was never used
SET_UP = [{"storage": "local-zfs", "type": "zfspool", "content": "images", "nodes": "node1"}]
QUIET = {"data": [], "configured": True, "fetched_at": NOW, "stale": False}


def facts(resources=None, status=QUORUM, ha=(), errors=None, alerts=QUIET, cfg=None):
    r = [*NODES, *GUESTS, STORE] if resources is None else resources
    ha = [HA, *ha] if isinstance(ha, tuple) else ha
    cfg = [{"storage": x["storage"], "shared": x["shared"], "type": x["plugintype"], "nodes": x["node"]} for x in r if x["type"] == "storage"] if cfg is None else cfg
    return att.facts("acme-lab", "acme-lab", summarize(r, status, ha or []), r, status, ha, cfg, errors or {}, alerts, NOW)


def kinds(p):
    return [(i["kind"], i["level"], i["where"]["name"]) for i in p.items]


def test_a_healthy_cluster_has_no_row_and_nothing_unread():
    for name, p in facts().items():
        assert (p.items, p.unread, p.state) == ([], None, "ok"), name


OFF = [{**NODES[0], "status": "offline"}, *NODES[1:]]
CEPH = {**STORE, "storage": "ceph", "shared": 1, "plugintype": "rbd"}


@pytest.mark.parametrize("resources,status,cfg", [
    pytest.param([*NODES, STORE], QUORUM, SET_UP, id="a storage of some nodes"),
    pytest.param([*NODES, STORE], QUORUM, [*SET_UP, {"storage": "old", "type": "nfs", "shared": 1, "disable": 1}, {"storage": "dir1", "type": "dir", "disable": 1}], id="a disabled storage"),
    pytest.param([NODES[0], STORE], MEMBERS[:1], SET_UP, id="one node without a cluster row"),
    pytest.param([*NODES, STORE, CEPH], QUORUM, [*SET_UP, {"storage": "ceph", "type": "rbd", "shared": 1}], id="a shared storage that one node gave")])
def test_a_healthy_cluster_of_another_kind(resources, status, cfg):
    for name, p in facts(resources, status, cfg=cfg).items():
        assert (p.items, p.unread, p.state) == ([], None, "ok"), name


@pytest.mark.parametrize("rest", [[], [{**STORE, "status": "unknown", "disk": None, "maxdisk": None}]])
def test_the_storages_of_a_node_that_is_off_are_not_missing(rest):
    f = facts([*OFF, *({**STORE, "node": n} for n in ("node2", "node3")), *rest], cfg=[{"storage": "local-zfs", "type": "zfspool"}])
    assert (f["storage"].items, f["storage"].unread) == ([], None) and kinds(f["cluster"]) == [("node_offline", "act", "node1")] and f["cluster"].unread is None


def test_what_is_missing_in_one_of_two_answers():
    f = facts([*NODES, STORE], cfg=[{"storage": "local-zfs", "type": "zfspool"}, {"storage": "ceph", "type": "rbd", "shared": 1}])
    assert f["storage"].unread == "Could not be read: ceph, local-zfs on node2, local-zfs on node3"
    assert "could not be read" in facts(errors={"storage": "PveHttpError"})["storage"].unread
    for status in (QUORUM[:-1], [*QUORUM, {"type": "node", "name": "node4"}]):
        assert "two lists of nodes: node" in facts(status=status)["cluster"].unread
    for status in (MEMBERS, [{"type": "cluster", "name": "acme-lab"}, *MEMBERS], None, []):
        p = facts(status=status)["cluster"]
        assert p.items == [] and "quorum could not be read" in p.unread


def test_quorum():
    assert kinds(facts(status=[{**QUORUM[0], "quorate": 0}, *MEMBERS])["cluster"]) == [("no_quorum", "act", "acme-lab")]
    p = facts(status=[], errors={"status": "PveHttpError"})["cluster"]
    assert p.items == [] and "quorum could not be read" in p.unread


def test_a_node_that_is_off():
    off = [{**NODES[0], "status": "offline"}, *NODES[1:], *GUESTS, STORE]
    p = facts(off)["cluster"]
    assert kinds(p) == [("node_offline", "act", "node1")] and p.items[0]["to"] == "/c/acme-lab/nodes/node1" and p.unread is None
    assert facts(off, ha=({"type": "lrm", "node": "node1", "status": "node1 (maintenance mode, ...)"},))["cluster"].items == []
    assert len(facts(off, ha=({"type": "lrm", "node": "node2", "status": "node2 (maintenance mode, ...)"},))["cluster"].items) == 1
    p = facts(off, ha=[], errors={"ha_status": "PveUnreachable"})["cluster"]
    assert "maintenance is not known" in p.items[0]["text"] and "HA could not be read" in p.unread
    p = facts([{**NODES[0], "status": "unknown"}, *NODES[1:], STORE])["cluster"]
    assert "state is not known" in p.items[0]["text"]
    assert facts([STORE])["cluster"].unread == "No node is listed"


def test_ha_errors():
    svc = lambda sid, state: {"type": "service", "sid": sid, "state": state, "node": "node1"}  # noqa: E731
    p = facts(ha=(svc("vm:205", "error"), svc("ct:242", "fence"), svc("vm:999", "error"), svc("vm:206", "started")))["cluster"]
    assert [(i["where"]["name"], i["where"]["vmid"], i["to"]) for i in p.items] == [
        ("shop1", 205, "/c/acme-lab/guests/205"), ("jobs1", 242, "/c/acme-lab/guests/242"), ("vm:999", 999, "/c/acme-lab/ha")]


def al(name, target=None, severity="warning", since="2026-10-05T08:00:00Z", **more):
    return {"name": name, "severity": severity, "since": since, "summary": f"{name} is firing", "vuln": False, "labels": {}, "target": target, **more}


SHOP, JOBS, NODE2 = {"kind": "guest", "vmid": 205, "name": "shop1", "node": "node1"}, {"kind": "guest", "vmid": 242, "name": "jobs1", "node": "node2"}, {"kind": "node", "node": "node2"}


def alerts(*rows, **more):
    return facts(alerts={**QUIET, "data": list(rows), **more})


def test_alerts():
    p = alerts(al("HostDown", SHOP, "critical"), al("DiskSlow", NODE2), al("Odd"), al("Old", vuln=True))["alerts"]
    assert [(i["text"], i["level"], i["where"]["type"], i["where"]["name"], i["to"]) for i in p.items] == [
        ("HostDown: HostDown is firing", "act", "guest", "shop1", "/c/acme-lab/guests/205"), ("DiskSlow: DiskSlow is firing", "watch", "node", "node2", "/c/acme-lab/nodes/node2"),
        ("Odd: Odd is firing", "watch", "cluster", "acme-lab", "/c/acme-lab")]
    assert p.items[0]["since"] == 1_791_187_200


def test_two_alerts_of_one_name_are_one_row():
    i, = alerts(al("HostDown", SHOP), al("HostDown", JOBS, "critical", "2026-10-05T07:00:00Z"))["alerts"].items
    assert (i["level"], i["where"], i["since"], i["to"]) == ("act", {"type": "guest", "name": "shop1, jobs1", "vmid": None, "count": 2}, 1_791_183_600, "/c/acme-lab")
    assert i["text"].startswith("HostDown (2 alerts)")
    i, = alerts(al("HostDown", SHOP), al("HostDown", NODE2))["alerts"].items
    assert i["where"]["type"] == "cluster" and i["where"]["count"] == 2


def test_a_time_that_cannot_be_right_is_left_out():
    for since in ("2036-01-01T00:00:00Z", "0001-01-01T00:00:00Z", "yesterday", None):
        assert alerts(al("HostDown", SHOP, since=since))["alerts"].items[0]["since"] is None, since


def test_alerts_without_a_target_only_for_who_sees_all():
    f = alerts(al("HostDown", SHOP), al("HostDown"), al("Odd"))
    assert [i["where"]["count"] for i in f["alerts"].items] == [2, 1] and f["alerts"].note is None
    i, = f["limited"].items
    assert (i["where"]["count"], i["text"]) == (1, "HostDown: HostDown is firing") and f["limited"].note == att.HIDDEN
    assert alerts()["limited"].note == att.HIDDEN, "whether there are any is not told"


def test_alerts_that_are_off_or_not_read():
    assert alerts(configured=False)["alerts"].checked("x", "alerts")["state"] == "off"
    assert "unreachable" in alerts(error="Alertmanager unreachable")["alerts"].unread
    assert facts(alerts={"data": None, "error": "TypeError"})["alerts"].unread
    assert alerts(stale=True)["alerts"].checked("x", "alerts")["state"] == "old"
    assert "could not be read" in alerts(al("Odd"), unmatched=True)["alerts"].unread


def test_n1_is_a_row_of_its_own():
    one = al("ClusterNPlusOneNotMet", severity="critical", labels={"failed_node": "node2", "guest": "shop1", "vmid": "205", "tier": "1", "reason": "no room"})
    i, = alerts(one)["alerts"].items
    assert (i["kind"], i["level"], i["text"]) == ("n1", "watch", "If node2 fails: shop1 (tier 1) has nowhere to restart (no room)")
    got = alerts(one, one, al("ClusterNPlusOneCheckFailed"))["alerts"].items
    assert [(i["kind"], i["where"]["count"]) for i in got] == [("n1", 2), ("n1", 1)] and "broken" in got[1]["text"]


def test_storage():
    def store(name, node, used, shared=0, plugin="zfspool", **more):
        return {**STORE, "storage": name, "node": node, "disk": used, "shared": shared, "plugintype": plugin, **more}
    p = facts([*NODES, store("local", "node1", 80), store("local", "node2", 90), store("local", "node3", 79), store("ceph", "node1", 85, 1, "rbd"), store("ceph", "node2", 85, 1, "rbd"),
               store("pbs-a", "node1", 95, 0, "pbs"), store("pbs-a", "node2", 95, 0, "pbs")])["storage"]
    assert sorted((i["where"]["name"], i["level"], i["to"]) for i in p.items) == [
        ("ceph", "watch", "/c/acme-lab/storage?name=ceph"), ("local on node1", "watch", "/c/acme-lab/storage?name=local&node=node1"),
        ("local on node2", "act", "/c/acme-lab/storage?name=local&node=node2"), ("pbs-a", "act", "/c/acme-lab/storage?name=pbs-a")]
    assert p.unread is None


@pytest.mark.parametrize("bad", [{"status": "unknown"}, {"disk": None}, {"maxdisk": None}])
def test_a_storage_that_was_not_read(bad):
    p = facts([*NODES, {**STORE, **bad}])["storage"]
    assert p.items == [] and p.unread == "Could not be read: local-zfs on node1"
    shared = {**STORE, "storage": "ceph", "shared": 1}
    assert facts([*NODES, shared, {**shared, "node": "node2", **bad}])["storage"].unread is None, "another node gave it"
    assert facts([*NODES, {**shared, **bad}])["storage"].unread == "Could not be read: ceph"


def test_no_storage_or_one_without_a_size():
    assert facts([*NODES])["storage"].unread == "No storage is listed"
    p = facts([*NODES, {**STORE, "disk": 0, "maxdisk": 0}])["storage"]
    assert p.unread is None and p.note == "Without a size: local-zfs"


def test_an_error_in_one_part_costs_that_part_only():
    f = facts([{**NODES[0], "status": "offline"}, STORE], alerts={**QUIET, "data": [al("HostDown", SHOP)]}, ha=(7,))
    assert f["cluster"].unread == att.BROKEN and len(f["alerts"].items) == 1 and f["storage"].unread is None
    f = facts(alerts={**QUIET, "data": [{"name": "x"}]})
    assert f["alerts"].unread == att.BROKEN and f["cluster"].unread is None and f["storage"].unread is None


# ---- the slow sources ----

def guest(vmid, name, verified="ok", ctime=NOW - 3600):
    return {"vmid": vmid, "name": name, "last": {"ctime": ctime, "verified": verified}}


def backups(stale=(), guests=(), known=True, errors=(), jobs_known=True, why=None):
    return att.judge_backups("acme-lab", {"guests": list(guests), "errors": list(errors), "jobs_known": jobs_known, "jobs_why": None}, {"known": known, "stale": list(stale), "why": why}, NOW)


def test_backups():
    assert backups(guests=[guest(205, "shop1"), guest(206, "web1", None)]) == att.Part()
    i, = backups([{"vmid": 205, "name": "shop1", "last": NOW - 200_000}]).items
    assert (i["text"], i["where"]["vmid"], i["since"], i["to"], i["level"]) == ("The newest backup is late", 205, NOW - 200_000, "/c/acme-lab/backups?show=late", "watch")
    i, = backups([{"vmid": 205, "name": None, "last": None}, {"vmid": 206, "name": "web1", "last": NOW - 5}]).items
    assert (i["text"], i["where"], i["since"]) == ("2 guests have no current backup, 1 of them none at all", {"type": "guest", "name": "205, web1", "vmid": None, "count": 2}, None)
    late, bad = backups([{"vmid": 205, "name": "shop1", "last": 5}], [guest(205, "shop1", "failed")]).items
    assert late["kind"] == bad["kind"] == "backup" and "verification" in bad["text"] and bad["to"] == "/c/acme-lab/backups?show=unverified" and bad["since"] == NOW - 3600


def test_backups_that_were_not_read():
    assert backups(known=False, why="No backup storage could be read").unread == "No backup storage could be read"
    p = backups([{"vmid": 205, "name": "shop1", "last": 5}], errors=[{"storage": "nfs1", "error": "No node that has it is online"}])
    assert len(p.items) == 1 and p.unread == "nfs1: No node that has it is online"
    assert "jobs could not be read" in backups(jobs_known=False).unread


def node(name="node1", *, pve="9.3.1", count=0, kernel="current", at=NOW - 3600, ok=True, online=True, updates=None):
    return {"node": name, "online": online, "pve": pve, "updates": updates or {"count": count}, "kernel": {"state": kernel}, "refreshed": {"at": at, "ok": ok}}


def judged(*nodes):
    return att.judge_updates("acme-lab", list(nodes), NOW)


def test_updates():
    assert judged(node(), node("node2")) == att.Part()
    p = judged(node(kernel="newer_installed", count=3), node("node2", at=NOW - 49 * 3600), node("node3", ok=False, count=1))
    assert [(i["kind"], i["where"]["name"], i["where"]["count"], i["to"]) for i in p.items] == [
        ("reboot", "node1", 1, "/c/acme-lab/nodes?view=updates"), ("updates", "node1, node3", 2, "/c/acme-lab/nodes?view=updates"), ("lists_old", "node3, node2", 2, "/c/acme-lab/nodes?view=updates")]
    assert p.items[2]["since"] == NOW - 49 * 3600 and "failed on node3" in p.items[2]["text"] and "older than 48 h on node2" in p.items[2]["text"] and p.unread is None
    i, = judged(node(pve="9.2.4"), node("node2")).items
    assert i["kind"] == "updates" and i["where"]["name"] == "node1" and "Older Proxmox VE" in i["text"]


@pytest.mark.parametrize("bad,why", [({"online": False}, "node1 is offline"), ({"updates": {"error": "PveForbidden"}}, "node1: packages: not permitted"), ({"kernel": "unknown"}, "node1: kernel not known"),
                                     ({"at": None, "ok": None}, "node1: last refresh not known"), ({"at": NOW + 301}, "node1: last refresh not known"), ({"pve": None}, "node1: version not known")])
def test_updates_that_were_not_read(bad, why):
    p = judged(node(**bad), node("node2", count=1))
    assert p.unread == why and [i["where"]["name"] for i in p.items] == ["node2"]
    assert judged().unread


# ---- Overvisor's own jobs ----

def runner(tmp_path, *jobs, wall=lambda: NOW):
    r = JobRunner(StateStore(str(tmp_path), wall), wall, poll_seconds=1, task_timeout=1, read_status=None)
    r.jobs.update({j.id: j for j in jobs})
    return r


def job(jid="a" * 16, status="failed", ended=NOW - 60, created=NOW - 600, **more):
    return Job(**{"id": jid, "kind": "deploy", "title": "Deploy web1", "user": "ann@acme.example", "oid": "x", "node": "node1", "created": created, "ended": ended, "status": status,
                  "chains": [Chain(301, "web1", "node1", [Step("clone", "Clone", started=created)])], **more})


def test_jobs(tmp_path):
    judge = lambda *jobs, sees=lambda c: True: att.judge_jobs("acme-lab", runner(tmp_path, *jobs), NOW, sees)  # noqa: E731
    i, = judge(job()).items
    assert (i["text"], i["since"], i["to"], i["where"]["vmid"]) == ("Failed: Deploy web1", NOW - 60, "/c/acme-lab/jobs/" + "a" * 16, 301) and "ann" not in json.dumps(i)
    assert judge(*(job(status=s) for s in ("ok", "warnings", "running", "stopped"))).items == []
    assert judge(job(ended=NOW - 86_401)).items == [] and len(judge(job(ended=NOW - 86_400, created=NOW - 200_000)).items) == 1
    i, = judge(job(status="interrupted", ended=None)).items
    assert i["text"].startswith("Interrupted") and i["since"] is None
    move = job(kind="move-cluster", title="Move web1 to lab3", source={"name": "web1", "target": {"cluster": "lab3"}})
    assert judge(move).items[0]["text"] == "Failed: Move web1 to lab3"
    assert judge(move, sees=lambda c: c != "lab3").items[0]["text"] == "Failed: Move web1 to another cluster"


def test_a_job_interrupted_long_after_it_began_and_a_file_that_cannot_be_read(tmp_path):
    StateStore(str(tmp_path), lambda: NOW).save_jobs([job(status="running", ended=None, created=NOW - 200_000).saved()])
    assert len(att.judge_jobs("acme-lab", runner(tmp_path), NOW, lambda c: True).items) == 1
    (tmp_path / "jobs.json").write_text("{")
    assert "could not be read" in att.judge_jobs("acme-lab", runner(tmp_path), NOW, lambda c: True).unread


# ---- the background reads ----

class Bench:
    """A Reader over invented clusters. `plan`: per cluster what its update read does."""

    def __init__(self, *cids):
        self.t, self.asked, self.now, self.most, self.plan = 1000.0, [], 0, 0, {}
        self.runtimes = {c: SimpleNamespace(state="ok", ops=None, entry=SimpleNamespace(has_ops=False),
                                            app=SimpleNamespace(state=SimpleNamespace(ops01=SimpleNamespace(extra={"node_updates": self._of(c)})))) for c in cids}
        self.reader = att.Reader(self.runtimes, clock=lambda: self.t, wall=lambda: NOW + self.t, spawn=asyncio.ensure_future)

    def _of(self, cid):
        async def read():
            self.asked.append(cid)
            self.now += 1
            self.most = max(self.most, self.now)
            try:
                await asyncio.sleep(0)
                if do := self.plan.get(cid):
                    await do()
                return {"data": {"nodes": [node(count=1)]}, "fetched_at": NOW + self.t, "stale": False}
            finally:
                self.now -= 1
        return read

    def part(self, cid="lab2"):
        return self.reader.part(cid, "updates").checked(cid, "updates")


async def landed(reader) -> None:
    """Wait for the background reads."""
    if reader.flights:
        await asyncio.wait(reader.flights.values(), timeout=20)


def test_one_flight_for_each_cluster_and_none_while_nobody_looks():
    async def run():
        b = Bench("acme-lab", "lab2", "lab3")
        assert b.part()["why"] == att.NOT_YET and b.part()["state"] == "unknown"
        for _ in range(10):
            b.reader.look(["acme-lab", "lab2"])
        await landed(b.reader)
        assert b.asked == ["acme-lab", "lab2"] and b.part()["state"] == "ok"
        b.t += 299
        b.reader.look(["lab2"])
        assert b.reader.flights["lab2"].done()
        b.t += 1  # acme-lab is due too, but nobody looks at it
        b.reader.look(["lab2"])
        await landed(b.reader)
        assert b.asked == ["acme-lab", "lab2", "lab2"]
        b.t += 900
        assert b.part()["state"] == "ok"
        b.t += 1
        assert b.part()["state"] == "old" and b.part()["at"] and len(b.asked) == 3
    asyncio.run(run())


def test_the_backups_and_the_updates_of_a_cluster_are_read_one_after_the_other():
    async def run():
        b, order = Bench("lab2"), []

        async def backups():
            order.append("backups begin")
            await asyncio.sleep(0.02)
            order.append("backups end")
            raise PveUnreachable("x")

        async def updates():
            order.append("updates")
        rt = b.runtimes["lab2"]
        rt.ops, rt.app.state.view, b.plan["lab2"] = object(), SimpleNamespace(backups=backups), updates
        b.reader.look(["lab2"])
        await landed(b.reader)
        assert order == ["backups begin", "backups end", "updates"]
    asyncio.run(run())


@pytest.mark.parametrize("error,why", [(PveUnreachable("x"), "No answer"), (PveUnauthorized(403), "Proxmox refused the token"), (PveHttpError(500), "Proxmox answered with an error"),
                                       (ValueError("secret"), att.BROKEN), (None, "No answer")])
def test_a_read_that_fails_or_hangs(monkeypatch, error, why):
    monkeypatch.setattr(att, "READ_LIMIT", 0.05)

    async def run():
        b, answers = Bench("lab2", "lab3"), asyncio.Event()

        async def bad():
            if error:
                raise error
            await answers.wait()
        b.reader.look(["lab2"])
        await landed(b.reader)
        good = b.part()
        b.plan["lab2"] = bad
        b.t += 300
        b.reader.look(["lab2", "lab3"])
        await asyncio.sleep(0.1)
        assert b.part() == {**good, "state": "unknown", "why": why} and len(b.reader.part("lab2", "updates").items) == 1, "the last good rows and their time stay"
        assert b.part("lab3")["state"] == "ok"
        for _ in range(5):
            b.t += 59
            b.reader.look(["lab2"])
        assert b.asked.count("lab2") == 2, "a failure is not tried again sooner"
        answers.set()
        await landed(b.reader)
        assert error or b.part()["state"] == "ok", "an answer that comes after the limit counts"
    asyncio.run(run())


# ---- the route, roles and speed ----

def settle(c) -> None:
    """Wait for the background reads."""
    c.portal.call(landed, c.app.state.attention)


def get(c, who) -> dict:
    r = ask(c, "GET", URL, who)
    assert r.status == 200, r.text
    d = r.json()
    shaped(d)
    return d


def states(d, cid) -> dict:
    return {c["source"]: c["state"] for c in d["data"]["checked"] if c["cluster"] == cid}


def test_the_route_end_to_end(two):
    c = two.open(entra.VIEW, HOME_VIEW, LAB_VIEW)
    first = c.get(URL).json()
    shaped(first)
    assert states(first, "acme-lab")["updates"] == "unknown"
    settle(c)
    d = c.get(URL).json()
    shaped(d)
    order = c.get("/api/v1/clusters").json()["attention"]
    assert list(dict.fromkeys(x["cluster"] for x in d["data"]["checked"])) == order and {x["cluster"] for x in d["data"]["checked"]} == {"acme-lab", "lab2"}
    assert states(d, "acme-lab")["cluster"] == "ok" and states(d, "acme-lab")["alerts"] == "off" and states(d, "acme-lab")["jobs"] == "ok"
    assert next(x for x in d["data"]["checked"] if (x["cluster"], x["source"]) == ("acme-lab", "backups"))["at"]
    levels = [i["level"] for i in d["data"]["items"]]
    assert levels == sorted(levels)
    assert {r.method for r in (*two.upstream.calls, *two.lab.calls)} == {"GET"}
    assert "attention" not in c.get("/api/v1/clusters").json()["data"][0]["summary"] and "attention" not in c.get("/api/v1/cluster/overview").json()["data"]


def test_only_get_and_only_with_a_token(two):
    c = two.open(entra.VIEW, HOME_VIEW)
    assert c.post(URL, json={}).status_code == 405
    assert c.get(URL, headers={"Authorization": ""}).status_code == 401
    two.as_(c, entra.VIEW)
    assert c.get(URL).status_code == 403


def test_a_person_with_one_of_three_clusters(estate):
    c, one, every = estate.open(), estate.person(sees=["acme-lab"], n=1), estate.person(sees=CLUSTERS, n=2)
    whole = get(c, every)
    settle(c)
    whole = get(c, every)
    assert {x["cluster"] for x in whole["data"]["checked"]} == set(CLUSTERS)
    assert {"DoorOpen", "DiskFull"} <= {i["text"].split(":")[0] for i in whole["data"]["items"]} and any(i["kind"] == "n1" for i in whole["data"]["items"])
    text = ask(c, "GET", URL, one).text
    assert not {h: k for h in ("lab2", "lab3") if (k := knows(text, h))}, text
    d = json.loads(text)
    assert [x["cluster"] for x in d["data"]["checked"]] == ["acme-lab"] * 6 and d["data"]["more"] == 0
    assert [i["text"].split(":")[0] for i in d["data"]["items"] if i["kind"] in ("alert", "n1")] == ["DiskFull"]
    assert next(x for x in d["data"]["checked"] if x["source"] == "alerts")["why"] == att.HIDDEN
    assert get(c, estate.person(sees=["lab2"], n=1))["data"]["checked"][0]["cluster"] == "lab2", "the same person, other roles in the next token"
    assert ask(c, "GET", URL, estate.person(n=1)).status == 403


@pytest.mark.parametrize("seen", CLUSTERS)
def test_a_hidden_cluster_is_not_asked_and_its_state_changes_nothing(estate, seen):
    c, who, hidden = estate.open(), estate.person(sees=[seen]), [x for x in CLUSTERS if x != seen]
    get(c, who)
    settle(c)
    before = get(c, who)
    assert not [x for h in hidden for x in estate.calls(h)] and estate.calls(seen)
    for h in hidden:
        estate.sides[h].data["/cluster/resources"] = lambda p: time.sleep(0.5) or []
    get(c, estate.person(sees=hidden, n=2))
    began = time.perf_counter()
    assert get(c, who)["data"] == before["data"] and time.perf_counter() - began < 0.4


@pytest.mark.parametrize("trouble", ["down", "misconfigured", "duplicate"])
def test_a_cluster_in_trouble(estate, trouble):
    rows = estate.rows()
    if trouble == "down":
        for path in ("/cluster/status", "/cluster/resources"):
            estate.sides["lab3"].data[path] = lambda p: (_ for _ in ()).throw(httpx.ConnectError("no"))
    elif trouble == "misconfigured":
        rows[2]["read_token_file"] = f"{estate.tmp}/missing"
    else:
        for cid in ("acme-lab", "lab3"):
            estate.sides[cid].data["/cluster/status"] = [{"type": "cluster", "name": "x", "cluster-id": "0123456789abcdef", "quorate": 1, "nodes": 1}]
    c = estate.open(rows)
    d = get(c, estate.person(sees=CLUSTERS))
    i, = [i for i in d["data"]["items"] if i["cluster"] == "lab3"]
    assert (i["kind"], i["level"], i["to"]) == ("unreachable" if trouble == "down" else trouble, "act", None)
    assert {s: x for s, x in states(d, "lab3").items() if s != "jobs"} == dict.fromkeys(("cluster", "alerts", "storage", "backups", "updates"), "unknown")
    assert "/missing" not in json.dumps(d["data"]) and states(d, "lab2")["alerts"] == "ok"
    settle(c)
    assert not any("/apt/" in str(x) for x in estate.calls("lab3")), "nothing slow is asked of it"
    if trouble == "duplicate":
        text = ask(c, "GET", URL, estate.person(sees=["lab3"])).text
        assert "another cluster" in text and not knows(text, "acme-lab")


def test_a_cluster_that_is_not_compared_yet(estate, monkeypatch):
    c = estate.open()
    status = {"duplicate_check": "pending", "duplicate_check_blocks": True, "duplicate_check_detail": "lab2: not read yet"}
    for blocks in (True, False):
        async def one(cid, blocks=blocks):
            f = {k: att.Part([att.item(cid, "no_quorum", "act", "No quorum", "cluster", cid, None)]) for k in ("cluster",)} | {k: att.Part() for k in ("alerts", "limited", "storage")}
            return {"id": cid, "name": cid, "state": "ok", "reachable": True, **status, "duplicate_check_blocks": blocks}, {"attention": f, "fetched_at": NOW, "stale": False}
        app = FastAPI()
        att.register_root(app, c.app.state.clusters, listing=lambda p: ({"lab2": None}, one), order=lambda r: r["id"], roles=c.app.state.roles, clock=lambda: 0.0, wall=lambda: NOW,
                          spawn=lambda coro: (coro.close(), asyncio.get_running_loop().create_future())[1])
        endpoint = next(r.endpoint for r in app.routes if r.path == URL)
        monkeypatch.setattr(c.app.state.roles, "sees_all", lambda p: True)
        d = c.portal.call(endpoint, SimpleNamespace(state=SimpleNamespace(person=None)))
        shaped(d)
        assert len(d["data"]["items"]) == (0 if blocks else 1)
        cluster = d["data"]["checked"][0]
        assert cluster["state"] == "unknown" and "not read yet" in cluster["why"]
        assert bool(app.state.attention.flights) is not blocks


def test_a_slow_cluster_and_slow_updates_do_not_hold_the_answer(estate):
    c, who = estate.open(), estate.person(sees=CLUSTERS)
    get(c, who)
    settle(c)
    calls = []

    async def forever():
        calls.append(1)
        await asyncio.sleep(30)
    c.app.state.clusters["acme-lab"].app.state.ops01.extra["node_updates"] = forever
    view = c.app.state.clusters["lab3"].app.state.view

    async def silent():
        await asyncio.sleep(30)
    view.summary = silent
    estate.clock.t += 301
    who = estate.person(sees=CLUSTERS)
    with ThreadPoolExecutor(10) as pool:
        began = time.perf_counter()
        got = list(pool.map(lambda _: get(c, who), range(10)))
        assert time.perf_counter() - began < 4, "2 s for the clusters that are not the first one, as /clusters"
    assert calls == [1]
    for d in got:
        assert states(d, "lab3")["cluster"] == "old" and "Slow" in next(x for x in d["data"]["checked"] if x["cluster"] == "lab3")["why"] and d["stale"] is True
        assert states(d, "lab2")["alerts"] == "ok"
    began = time.perf_counter()
    get(c, estate.person(sees=["acme-lab"]))
    assert time.perf_counter() - began < 0.5


def test_one_summary_that_breaks_costs_its_cluster_only(estate):
    c = estate.open()

    async def broken():
        raise KeyError("x")
    c.app.state.clusters["acme-lab"].app.state.view.summary = broken
    d = get(c, estate.person(sees=CLUSTERS))
    assert states(d, "acme-lab")["cluster"] == "unknown" and states(d, "acme-lab")["alerts"] == "unknown" and states(d, "lab2")["alerts"] == "ok"


def test_hostile_names_are_one_line_of_text_and_the_rows_have_an_end(estate):
    estate.alerts = [alert(f"{n:03}{HOSTILE}", instance="web1") for n in range(250)]
    estate.sides["acme-lab"].data["/cluster/resources"].append({**STORE, "storage": HOSTILE, "node": "node1", "disk": 95})
    c = estate.open()
    d = get(c, estate.person(sees=CLUSTERS))
    assert len(d["data"]["items"]) == 200 and d["data"]["more"] >= 51
    assert "\\u001b" not in json.dumps(d) and "\\u202e" not in json.dumps(d)


def test_alerts_whose_guests_could_not_be_read(estate):
    """Without the list of guests no alert has a target, and a cluster that is not the first one would silently show none."""
    c = estate.open()
    o = c.app.state.clusters["lab2"].app.state.ops01
    real = o.cached

    async def cached(key, *a, **kw):
        if key == "resources":
            raise PveUnreachable("x")
        return await real(key, *a, **kw)
    o.cached = cached
    d = get(c, estate.person(sees=CLUSTERS))
    assert states(d, "lab2")["alerts"] == "unknown" and states(d, "acme-lab")["alerts"] == "ok"
