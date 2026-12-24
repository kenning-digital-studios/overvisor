# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-04 re-review: pins for the three F1 mutants the fix branch's API suite let
survive. All pass; they guard behaviour that is already right, against pve-ha-manager 5.2.8 (c86bca4)."""
from app.nodes import plan_maintenance
from tests.test_ui04_review import lrm, plan, status, svc, vm


def fencing(state, mode="ignore"):
    """API2/HA/Status.pm:249-261: the fencing entry while a disarm is requested or done."""
    return {"id": "fencing", "type": "fencing", "node": "node2", "armed-state": state, "resource_mode": mode,
            "status": f"{state}, resource mode: {mode} (CRM watchdog active)"}


def test_disarming_already_ignores_maintenance_requests():
    """Manager.pm:828 sets $ms->{disarm} = {state => 'disarming'} on the request; Helpers.pm:76 check_enable_maintenance
    tests only that $ms->{disarm} exists, so a maintenance request is ignored from 'disarming' on, not only once
    'disarmed'. (Kills the mutant `state == "disarmed"`.)"""
    g = plan("node1", [svc("vm:1", "node1")], [], extra_ha=[fencing("disarming")])["vm:1"]
    assert g["on_maintenance"] == {"kind": "disarmed"}


def test_disarmed_in_ignore_mode_the_chip_shows_proxmoxs_ignore():
    """Status.pm:359-363: with a disarm in mode 'ignore', status/current shows state 'ignore' while crm_state stays
    'started'. The chip shows Proxmox's state. (Kills the mutant that always shows crm_state.)"""
    s = svc("vm:1", "node1")
    s["state"] = "ignore"
    g = plan("node1", [s], [], extra_ha=[fencing("disarmed")])["vm:1"]
    assert g["ha"]["state"] == "ignore"


def test_the_plan_carries_the_armed_state_and_the_disarmed_flag():
    """The dialog and the maintenance-progress line read `disarmed` from the plan. (Kills `"disarmed": False`.)"""
    def run(extra):
        return plan_maintenance("node1", lrm() + extra + [svc("vm:1", "node1")], [], [vm(1, "node1")], status())
    d = run([fencing("disarmed")])
    assert d["disarmed"] is True and d["armed_state"] == "disarmed"
    for state in ("armed", "standby"):
        d = run([{"id": "fencing", "type": "fencing", "node": "node2", "armed-state": state}])
        assert d["disarmed"] is False and d["armed_state"] == state
    d = run([])
    assert d["disarmed"] is False and d["armed_state"] is None
