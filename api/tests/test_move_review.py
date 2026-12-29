# SPDX-License-Identifier: AGPL-3.0-or-later
"""Moving a VM to another cluster: cases in which a text or a command would be wrong for the copy that is in use."""
import time
from dataclasses import replace

import pytest

from app.lxcview import log_line
from app.moves import Side, verdict
from tests.movelab import CONFIG, INCOMING_ID, MOVE, THERE, VM, Fail, check_of, lab  # noqa: F401
from tests.test_move_write import BODY, HERE, KEPT, MOVED, POST, RUNS, TO, UPID, at, ends, job_of, put

BACK = "UPID:lab-a:00001234:00005678:6761A0B1:qmigrate:200:overvisor-ops@pve!console:"


def both_ways(lab):
    """Two clusters that both take VMs, and what each needs in the other role."""
    home, there = lab.entries()
    a, b = lab.src.data, lab.dst.data
    for path in ("/cluster/nextid", "/access/permissions", "/cluster/sdn/vnets", "/cluster/firewall/groups", "/cluster/firewall/aliases", "/cluster/firewall/ipset"):
        a[path] = b[path]
    for path in ("storage", "network", "capabilities/qemu/machines"):
        a[f"/nodes/node1/{path}"] = b[f"/nodes/lab-a/{path}"]
    b["/cluster/replication"], b["/nodes/lab-a/query-url-metadata"] = [], a["/nodes/node1/query-url-metadata"]
    for path in ("snapshot", "pending", "firewall/rules", "firewall/aliases", "firewall/ipset"):
        b[f"{THERE}/{path}"] = a[f"{VM}/{path}"]
    return lab.open(entries=[replace(home, incoming_token_id=INCOMING_ID, incoming_token_file=str(lab.incoming)), there])


def test_a_vm_that_came_back_is_not_called_an_original(lab):
    """There and back, both times "keep". Then an ordinary offline migration inside acme-lab locks the VM ("migrate"): it is the newer copy."""
    tc = both_ways(lab)
    ends(lab, KEPT, {"status": "stopped"})
    put(lab.src, VM, "node1", {"status": "stopped"})
    assert job_of(tc, tc.post(MOVE, json={**BODY, "online": False}))["source"]["outcome"]["state"] == "moved"
    put(lab.src, VM, "node1", None)  # the original is deleted in the shell, as the page says

    def back(params):
        put(lab.dst, THERE, "lab-a", KEPT)
        put(lab.src, VM, "node1", {"status": "stopped"})
        lab.dst.data[f"/nodes/lab-a/tasks/{BACK}/status"] = {"status": "stopped", "exitstatus": "OK"}
        return BACK
    lab.dst.data[f"POST {THERE}/remote_migrate"] = back
    r = tc.post("/api/v1/clusters/lab2/vms/lab-a/200/move", json={**BODY, "cluster": "acme-lab", "node": "node1", "online": False})
    assert r.status_code == 202, r.text
    path = f"/api/v1/clusters/lab2/jobs/{r.json()['job']}"
    for _ in range(500):
        if (job := tc.get(path).json()["data"])["status"] != "running":
            break
    if job["source"]["outcome"]["state"] != "moved":
        pytest.fail(str(job))
    put(lab.dst, THERE, "lab-a", {"status": "stopped"})  # the first of the two commands: qm unlock
    put(lab.src, VM, "node1", KEPT)  # an ordinary migration inside acme-lab
    assert tc.get(MOVED).json() == {"data": None}


def test_a_running_vm_is_no_original(lab):
    tc = lab.open()
    ends(lab, KEPT, RUNS)
    job_of(tc, tc.post(MOVE, json=BODY))
    put(lab.src, VM, "node1", {**RUNS, "lock": "migrate"})
    assert (tc.get(MOVED).json()["data"] or {}).get("remove") is None


def test_the_task_was_ok_and_the_target_does_not_show_the_vm(lab):
    """Proxmox says OK and the original is stopped and locked, so the VM is there. Its cluster does not list it: no VM.Audit on it, or a node that is cut off answers."""
    ends(lab, KEPT, None)
    tc = lab.open()
    out = job_of(tc, tc.post(MOVE, json=BODY))["source"]["outcome"]
    assert not out["text"].startswith("Not moved") and out["commands"] == [], out


def test_no_command_deletes_a_guest_that_may_be_another_one():
    held = Side(there=True, same=None, status="stopped", lock="migrate", node="x")  # such as the kept original of another VM, which has no uid
    assert not [x for c in verdict(HERE, TO, at("running", "running"), held, online=True, delete=False, ended=True)[2] for x in c["lines"] if "destroy" in x]


@pytest.mark.parametrize("status", [596, 599])
def test_a_proxy_that_lost_the_node_is_not_a_refusal(lab, status):
    lab.src.data[POST] = Fail(status, "Connection timed out")
    r = lab.open().post(MOVE, json=BODY)
    assert r.json()["error"] == "write_uncertain", r.text


def test_the_cpu_type_max_depends_on_the_node(lab):
    lab.src.data[f"{VM}/config"]["cpu"] = "max"
    lab.dst.data["/nodes/lab-a/status"]["cpuinfo"] = {"model": "Example CPU 2"}
    assert check_of(lab.plan(), "cpu")["state"] != "ok"


def test_a_twin_without_an_identity_is_not_known(lab):
    put(lab.dst, "/nodes/lab-b/qemu/300", "lab-b", {"status": "stopped"}, {"name": "web1", "digest": "c" * 40})
    lab.dst.data["/cluster/resources"] = [r for r in lab.dst.data["/cluster/resources"] if r["type"] == "node"] + [{"type": "qemu", "vmid": 300, "name": "web1", "node": "lab-b", "status": "stopped"}]
    got = check_of(lab.plan(), "identity")
    assert got["state"] != "ok", got


def test_a_config_in_a_log_line_that_was_cut_off():
    line = """ERROR: error - tunnel command '{"cmd":"config","conf":"description: {'a': {'b'}'}\\ncipassword: $5$salt$hash\\nsshkeys: ssh-ed"""
    assert "$5$" not in log_line(line)


def test_a_long_line_of_a_task_log_does_not_hold_the_api():
    started = time.perf_counter()
    log_line("a" * 32_000)
    assert time.perf_counter() - started < 0.5  # the time goes with the square of the length
