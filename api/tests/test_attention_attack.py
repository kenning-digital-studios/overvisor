# SPDX-License-Identifier: AGPL-3.0-or-later
"""GET /api/v1/attention, attacked: a cluster where all is read and fine, and then one thing at a time that is wrong or missing."""
import asyncio
import time
from pathlib import Path

import httpx
import pytest

from app import attention as att
from app.cache import Cache
from tests.test_access_attack import CLUSTERS, alert, ask, estate, knows  # noqa: F401  the fixture
from tests.test_attention import NOW, URL, Bench, get, landed, settle, states

HOSTS = ("vault-a", "vault-b")


def store(name: str, node: str, **more) -> dict:
    return {"type": "storage", "storage": name, "node": node, "status": "available", "shared": 0, "plugintype": "dir", "disk": 10, "maxdisk": 100, **more}


def healthy(s) -> None:
    """Every read of that cluster is answered, and nothing is wrong."""
    s.data.update({
        "/cluster/status": [{"type": "cluster", "name": "lab3", "quorate": 1, "nodes": 2, "cluster-id": "c3"}] + [{"type": "node", "name": n, "online": 1, "ip": s.nodes[n]} for n in HOSTS],
        "/cluster/resources": [{"type": "node", "node": n, "status": "online", "maxcpu": 4, "cpu": 0.1, "mem": 1, "maxmem": 8} for n in HOSTS]
        + [{"type": "qemu", "vmid": 200, "name": "safe1", "node": HOSTS[0], "status": "running"}] + [store("local", n) for n in HOSTS] + [store("nfs1", n, shared=1, plugintype="nfs") for n in HOSTS],
        "/cluster/ha/status/current": [{"type": "quorum", "id": "quorum", "node": HOSTS[0], "status": "OK", "quorate": 1}] + [{"type": "lrm", "id": f"lrm:{n}", "node": n, "status": f"{n} (idle, now)"} for n in HOSTS],
        "/storage": [{"storage": "local", "type": "dir", "content": "images"}, {"storage": "nfs1", "type": "nfs", "content": "backup", "shared": 1}],
        "/cluster/backup": [], "/cluster/backup-info/not-backed-up": [], "/cluster/tasks": [], "/cluster/options": {}})
    for n in HOSTS:
        s.data |= {f"/nodes/{n}/status": s.data["/nodes/vault-a/status"], f"/nodes/{n}/rrddata": [], f"/nodes/{n}/apt/update": [], f"/nodes/{n}/apt/versions": [
            {"Package": "proxmox-ve", "RunningKernel": "7.0.14-37-pve", "CurrentState": "Installed"}, {"Package": "proxmox-kernel-7.0.14-37-pve-signed", "CurrentState": "Installed"},
            {"Package": "pve-manager", "OldVersion": "9.3.1", "Version": "9.3.1", "CurrentState": "Installed"}],
            f"/nodes/{n}/storage/nfs1/content": [{"volid": "nfs1:backup/vzdump-qemu-200-x.vma.zst", "content": "backup", "vmid": 200, "ctime": NOW - 3600, "size": 1000, "format": "vma.zst"}],
            f"/nodes/{n}/tasks": lambda p, n=n: [{"type": "aptupdate", "endtime": NOW - 3600, "status": "OK", "node": n}] if p.get("typefilter") == "aptupdate" else []}


def green(d: dict) -> bool:
    return not d["data"]["items"] and all(c["state"] in ("ok", "off") for c in d["data"]["checked"])


@pytest.fixture
def solo(estate):
    healthy(estate.sides["lab3"])
    estate.alerts = []

    def go(change=None):
        if change:
            change(estate.sides["lab3"])
        c, who = estate.open(estate.rows()[2:]), estate.person(sees=["lab3"])
        get(c, who)
        settle(c)
        return c, get(c, who)
    return go


def without(path, gone):
    return lambda s: s.data.update({path: [r for r in s.data[path] if not gone(r)]})


def says(path, answer):
    return lambda s: s.data.update({path: answer})


# ---- what is wrong or was not read is not fine ----

def test_a_healthy_cluster_is_green(solo):
    assert green(solo()[1])


def test_a_healthy_cluster_that_never_used_ha_is_green(solo):
    assert green(solo(lambda s: s.data.update({"/cluster/ha/status/current": s.data["/cluster/ha/status/current"][:1]}))[1])


def test_a_cluster_that_stops_answering_is_not_fine(solo, estate):
    c, _ = solo()

    def silent(params):
        raise httpx.ConnectError("no")
    s = estate.sides["lab3"]
    s.data = dict.fromkeys([*s.data, "/cluster/status"], silent)
    for _ in range(2):
        estate.clock.t += 31
        d = get(c, estate.person(sees=["lab3"]))
        card = ask(c, "GET", "/api/v1/clusters", estate.person(sees=["lab3"])).json()["data"][0]["summary"]
        assert card["stale"] is True and card["fetched_at"] == d["data"]["checked"][0]["at"] <= NOW + 1
        assert not green(d), f"nothing answers since {estate.clock.wall() - NOW:.0f} s; cluster read at +{d['data']['checked'][0]['at'] - NOW:.0f} s"


@pytest.mark.parametrize("change", [
    pytest.param(without("/cluster/resources", lambda r: r.get("node") == "vault-b"), id="a node"),
    pytest.param(without("/cluster/resources", lambda r: r.get("storage") == "local" and r["node"] == "vault-b"), id="a storage of one node"),
    pytest.param(without("/cluster/resources", lambda r: r.get("storage") == "nfs1"), id="a shared storage"),
    pytest.param(without("/cluster/status", lambda r: r["type"] == "cluster"), id="the quorum"),
    pytest.param(without("/cluster/status", lambda r: r.get("name") == "vault-b"), id="a node of the status"),
    pytest.param(says("/cluster/ha/status/current", []), id="all of HA"),
    pytest.param(says("/cluster/ha/status/current", ["x"]), id="HA in another form"),
    pytest.param(says("/cluster/backup", None), id="the backup jobs"),
    pytest.param(says("/storage", []), id="the storage settings"), pytest.param(says("/nodes/vault-a/apt/update", None), id="packages"),
    pytest.param(says("/nodes/vault-a/apt/versions", []), id="versions"), pytest.param(says("/nodes/vault-a/tasks", []), id="the refresh"),
    pytest.param(says("/nodes/vault-a/storage/nfs1/content", None), id="the backups")])
def test_an_answer_with_a_part_missing_is_not_fine(solo, change):
    assert not green(solo(change)[1])


@pytest.mark.parametrize("answer", [{}, {"status": "success", "data": [{"labels": {"alertname": "HostDown"}}]}, [1], [{"labels": {"alertname": "HostDown", "severity": "critical"}}]])
def test_an_alertmanager_answer_of_another_form_is_not_fine(solo, estate, answer):
    estate.alerts = answer
    assert states(solo()[1], "lab3")["alerts"] == "unknown"


@pytest.mark.parametrize("text", ["null", '{"jobs": []}', '[{"id": "aaaaaaaaaaaaaaaa", "status": "failed", "chains": 7}]'])
def test_a_jobs_file_of_another_form_is_not_fine(solo, estate, text):
    for name in ("jobs.json", "jobs-lab3.json"):
        (Path(estate.settings.state_dir) / name).write_text(text)
    assert states(solo()[1], "lab3")["jobs"] == "unknown"
    assert (Path(estate.settings.state_dir) / "jobs-lab3.json").read_text() == text, "reading does not write"


@pytest.mark.parametrize("jump", [-7200, 7200])
def test_a_clock_that_jumps_makes_the_slow_reads_old(solo, estate, jump):
    c, _ = solo()
    r = c.app.state.attention
    wall = r.wall
    r.wall = lambda: wall() + jump
    assert r.part("lab3", "updates").state == "old"


# ---- roles ----

def test_a_role_taken_away_or_given_holds_from_the_next_request(estate):
    c = estate.open()
    for sees in (CLUSTERS, ["lab2"], ["lab3"], CLUSTERS, ["lab2"]):
        got = ask(c, "GET", URL, estate.person(sees=sees))
        assert {x["cluster"] for x in got.json()["data"]["checked"]} == set(sees)
        assert not {h for h in CLUSTERS if h not in sees and knows(got.text, h)}
        settle(c)


def test_an_n1_alert_that_comes_from_a_guest_here_names_nothing_of_a_hidden_cluster(estate):
    estate.alerts = [alert("ClusterNPlusOneNotMet", instance="web1:9100", failed_node="vault-a", guest="safe1", vmid="200", tier="1", reason="no room")]
    c, one, every = estate.open(), estate.person(sees=["acme-lab"]), estate.person(sees=CLUSTERS, n=2)
    for url in (URL, "/api/v1/clusters", "/api/v1/clusters/acme-lab/cluster/overview", "/api/v1/clusters/acme-lab/alerts"):
        text = ask(c, "GET", url, one).text
        assert "N+1 is not met" in text or url.endswith("alerts"), url
        assert not knows(text, "lab3") and "elsewhere" not in text, url
        assert knows(ask(c, "GET", url, every).text, "lab3"), url


@pytest.mark.parametrize("labels,shown", [({}, True), ({"failed_node": "vault-a"}, False), ({"guest": "safe1"}, False), ({"vmid": "999"}, False)])
def test_the_names_of_an_n1_alert_are_shown_when_node_and_guest_are_here(estate, labels, shown):
    estate.alerts = [alert("ClusterNPlusOneNotMet", **{"instance": "web1:9100", "failed_node": "node2", "guest": "web1", "vmid": "200", "reason": "no room", **labels})]
    c, who = estate.open(), estate.person(sees=["acme-lab"])
    line, = ask(c, "GET", "/api/v1/clusters", who).json()["data"][0]["summary"]["n1_alerts"]["lines"]
    row, = [i for i in get(c, who)["data"]["items"] if i["kind"] == "n1"]
    assert line["text"] == row["text"] == ("If node2 fails: web1 has nowhere to restart (no room)" if shown else "N+1 is not met")


def test_a_hidden_cluster_that_hangs_does_not_show_in_the_parts_of_another():
    async def run():
        seen = []
        for hangs in (False, True):
            b = Bench("acme-lab", "lab2")

            async def hang():
                await asyncio.sleep(60)
            b.plan["acme-lab"] = hang if hangs else None
            b.reader.look(["acme-lab"])  # somebody else
            await asyncio.sleep(0)
            b.reader.look(["lab2"])
            await asyncio.sleep(0.05)
            seen.append(b.part("lab2")["state"])
            b.reader.flights["acme-lab"].cancel()
        assert seen[0] == seen[1], seen
    asyncio.run(run())


# ---- load ----

def test_who_asks_every_second_causes_no_more_reads(solo, estate):
    c, _ = solo()
    estate.forget()
    for _ in range(25):
        estate.clock.t += 1
        get(c, estate.person(sees=["lab3"]))
    assert estate.calls("lab3") == []


def test_clusters_that_hang_cost_the_others_nothing():
    """20 clusters, five of which do not answer: the others are read while these still hang."""
    async def run():
        ids = [f"lab{n}" for n in range(20)]
        b, answers = Bench(*ids), asyncio.Event()
        b.plan = dict.fromkeys(ids[:5], answers.wait)
        b.reader.look(ids)
        await asyncio.wait([b.reader.flights[c] for c in ids[5:]], timeout=5)
        assert [b.part(c)["state"] for c in ids] == ["unknown"] * 5 + ["ok"] * 15
        assert not any(b.reader.flights[c].done() for c in ids[:5])
        answers.set()
        await landed(b.reader)
    asyncio.run(run())


def test_one_read_at_a_time_for_a_cluster_also_after_the_limit(monkeypatch):
    """The cache goes on with a fetch whose caller has left: the cluster's turn ends with the fetch, not with the limit."""
    monkeypatch.setattr(att, "READ_LIMIT", 0.02)

    async def run():
        b, going, most, answers = Bench("lab2"), [], [], asyncio.Event()

        async def fetch():
            going.append(1)
            most.append(len(going))
            await answers.wait()
            going.pop()
            return {"data": {"nodes": []}, "fetched_at": NOW}

        async def read():
            return (await Cache().get("x", 300, fetch)).value  # a cache of its own each time: nothing else keeps two reads apart
        b.runtimes["lab2"].app.state.ops01.extra["node_updates"] = read
        for _ in range(3):
            b.reader.look(["lab2"])
            await asyncio.sleep(0.05)
            b.t += 301
        assert b.part()["why"] == "No answer" and most == [1]
        answers.set()
        await landed(b.reader)
        b.reader.look(["lab2"])
        await landed(b.reader)
        assert most == [1, 1], "and then it is read again"
    asyncio.run(run())


def test_nothing_is_left_running_at_the_end(estate):
    c = estate.open()

    async def forever():
        await asyncio.sleep(600)
    for rt in c.app.state.clusters.values():
        rt.app.state.ops01.extra["node_updates"] = forever
    get(c, estate.person(sees=CLUSTERS))
    flights = list(c.app.state.attention.flights.values())
    began = time.perf_counter()
    estate.made.remove(c)
    c.__exit__(None, None, None)
    assert flights and all(f.done() for f in flights) and time.perf_counter() - began < 5


@pytest.mark.parametrize("count,more", [(200, 0), (201, 1)])
def test_200_and_201_rows(solo, estate, count, more):
    estate.alerts = [alert(f"Alert{n}", instance="safe1") for n in range(count)]
    d = get(solo()[0], estate.person(sees=["lab3"]))["data"]
    assert (len(d["items"]), d["more"]) == (200, more)
