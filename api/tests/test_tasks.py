# SPDX-License-Identifier: AGPL-3.0-or-later
"""ACT-01: the task routes (read token) and stopping a task Overvisor started (ops token, audited)."""
import pytest

from tests import entra
from tests.conftest import OPS_TOKEN_ID, SECRET, TOKEN_ID, WRITE_HEADERS as H


def start(c, vmid=214, node="node4", action="start"):
    r = c.post(f"/api/v1/vms/{node}/{vmid}/power", json={"action": action}, headers=H)
    assert r.status_code == 202, r.text
    return r.json()["upid"]


def test_task_list_puts_overvisor_tasks_first_and_names_the_user(make, upstream, clock):
    c = make(role="admin")
    other = upstream.cluster.new_task("node2", "vzdump", "", user="root@pam", start=int(clock.wall()) - 100)
    upid = start(c)
    rows = c.get("/api/v1/tasks").json()["data"]
    assert [r["upid"] for r in rows] == [upid, other]
    assert rows[0]["overvisor"] is True and rows[0]["by"] == entra.USER and "status" not in rows[0]  # running
    assert rows[1]["overvisor"] is False and "by" not in rows[1]


def test_task_list_since(make, upstream, clock):
    c = make(role="viewer")
    upstream.cluster.new_task("node2", "qmstart", "218", user="root@pam", start=int(clock.wall()) - 7200)
    assert c.get("/api/v1/tasks").json()["data"] == []  # default: the last hour
    assert len(c.get(f"/api/v1/tasks?since={int(clock.wall()) - 10000}").json()["data"]) == 1
    assert c.get("/api/v1/tasks?since=0").status_code == 400
    assert c.get("/api/v1/tasks?since=abc").status_code == 400


def test_task_status_until_done_and_the_log(make, upstream):
    c = make(role="admin")
    upid = start(c)
    s1 = c.get(f"/api/v1/tasks/node4/{upid}").json()["data"]
    assert s1["status"] == "running" and s1["by"] == entra.USER and s1["overvisor"] is True
    s2 = c.get(f"/api/v1/tasks/node4/{upid}").json()["data"]
    assert (s2["status"], s2["exitstatus"]) == ("stopped", "OK")
    log = c.get(f"/api/v1/tasks/node4/{upid}/log").json()["data"]
    assert log[-1] == {"n": 3, "t": "TASK OK"}
    assert c.get(f"/api/v1/tasks/node4/{upid}/log?start=2").json()["data"] == [{"n": 3, "t": "TASK OK"}]
    task_reads = [r for r in upstream.calls if "/tasks/" in r.url.path]
    assert task_reads and {r.method for r in task_reads} == {"GET"}
    assert {r.headers["authorization"] for r in task_reads} == {f"PVEAPIToken={TOKEN_ID}={SECRET}"}


def test_a_finished_task_refreshes_the_cached_guest(make, upstream):
    c = make(role="admin")
    c.get("/api/v1/vms/node4/214")  # cached for 10 s
    upid = start(c)
    n = lambda: len([r for r in upstream.calls if r.url.path.endswith("/qemu/214/config")])  # noqa: E731
    before = n()
    c.get("/api/v1/vms/node4/214")
    assert n() == before + 1  # the write itself dropped the cache entry
    c.get("/api/v1/vms/node4/214")
    assert n() == before + 1  # cached again
    c.get(f"/api/v1/tasks/node4/{upid}")  # running
    c.get(f"/api/v1/tasks/node4/{upid}")  # stopped: drops it once
    c.get("/api/v1/vms/node4/214")
    assert n() == before + 2
    c.get(f"/api/v1/tasks/node4/{upid}")
    c.get("/api/v1/vms/node4/214")
    assert n() == before + 2


@pytest.mark.parametrize("upid", ["UPID:node2:x", "not-a-upid", "UPID:node2:00001001:00003001:6AC37711:qmstart:214:root@pam:"])
def test_bad_or_foreign_node_upids_are_400(make, upstream, upid):
    c = make(role="admin")
    assert c.get(f"/api/v1/tasks/node4/{upid}").status_code == 400
    assert c.get(f"/api/v1/tasks/node4/{upid}/log").status_code == 400
    assert not [r for r in upstream.calls if "/tasks/" in r.url.path]


def test_stop_a_task_overvisor_started(make, upstream, audit_dir):
    c = make(role="admin")
    upid = start(c)
    r = c.delete(f"/api/v1/tasks/node4/{upid}", headers=H)
    assert (r.status_code, r.json()) == (200, {"ok": True})
    assert upstream.ops_calls()[-1] == ("DELETE", f"/nodes/node4/tasks/{upid}", {})
    assert upstream.writes[-1].headers["authorization"].startswith(f"PVEAPIToken={OPS_TOKEN_ID}=")
    assert '"route":"/api/v1/tasks/{node}/{upid}"' in (audit_dir / "audit-2026-10.jsonl").read_text()


def test_other_users_tasks_cannot_be_stopped(make, upstream):
    c = make(role="admin")
    upid = upstream.cluster.new_task("node2", "vzdump", "", user="root@pam")
    r = c.delete(f"/api/v1/tasks/node2/{upid}", headers=H)
    assert r.status_code == 403 and "Overvisor started" in r.json()["detail"]
    assert upstream.writes == []


def test_stopping_needs_admin_and_csrf(make, upstream):
    admin = make(role="admin")
    upid = start(admin)
    n = len(upstream.writes)
    assert make(role="viewer").delete(f"/api/v1/tasks/node4/{upid}", headers=H).status_code == 403
    assert admin.delete(f"/api/v1/tasks/node4/{upid}").status_code == 403
    assert len(upstream.writes) == n


def test_viewers_may_read_tasks(make, upstream):
    admin = make(role="admin")
    upid = start(admin)
    v = make(role="viewer")
    assert v.get("/api/v1/tasks").status_code == 200
    assert v.get(f"/api/v1/tasks/node4/{upid}").status_code == 200
    assert v.get(f"/api/v1/tasks/node4/{upid}/log").status_code == 200


def test_who_started_a_task_survives_a_restart(make, upstream, settings):
    upid = start(make(role="admin"))
    fresh = make(role="viewer")  # a new app, reading the audit log at start
    row = next(r for r in fresh.get("/api/v1/tasks").json()["data"] if r["upid"] == upid)
    assert row["by"] == entra.USER
