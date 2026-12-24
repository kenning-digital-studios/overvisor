# SPDX-License-Identifier: AGPL-3.0-or-later
"""More tests for tierguard. test_regression_*: a fault that was fixed must not come back. test_evidence_*: behaviour the
design relies on (they kill mutants, see review_mutants.py).

    python3 -m unittest discover -s tierguard/tests -p 'test_tier01_review.py' -v
"""
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_tierguard import G, FakeBackend, cluster, tg  # noqa: E402
import test_install  # noqa: E402


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lines = []

    def tearDown(self):
        self.tmp.cleanup()

    def guard(self, b):
        return tg.Guard(b, self.tmp.name, self.lines.append)


class MovesOnDuringPoll(FakeBackend):
    """The CRM advances between tierguard's read of manager_status (start of the poll) and its write: the change is
    applied when tierguard calls pvesh (cluster_resources), which on a node takes ~0.5 s and may take up to its 30 s
    timeout."""

    def __init__(self, change, **kw):
        super().__init__(**kw)
        self.change = change

    def cluster_resources(self, fresh=True):
        res = super().cluster_resources(fresh)
        if self.change:
            self.change(self)
            self.change = None
        return res


class Findings(_Base):
    def test_regression_F1_no_hold_after_the_service_already_left_fence(self):
        """Fixed (review fixes; was test_FINDING_*, assertion unchanged).

        F1: the hold decision uses the manager_status read at the start of the poll and is never re-checked before
        `ha-manager set`. Here the CRM finishes the fence while tierguard waits for pvesh: vm:3 is recovered to b and
        `started`. tierguard still writes --state stopped, so the CRM sends request_stop for a guest it just started
        (the work order: "do not stop a running guest in this version")."""
        def recovered(b):
            b.ms["node_status"]["c"] = "unknown"
            b.ms["service_status"]["vm:3"] = {"state": "started", "node": "b"}
            b.ms["service_status"]["vm:4"] = {"state": "started", "node": "a"}
        b = MovesOnDuringPoll(recovered)
        cluster(b, fence=True)
        self.guard(b).poll()
        self.assertEqual(b.writes, [], "wrote a hold for a service that had already been recovered and started")

    def test_regression_F1_no_hold_after_this_node_stopped_being_master(self):
        """Fixed (review fixes; was test_FINDING_*, assertion unchanged).

        F1: the master check is made once per poll, before pvesh; the write comes after it. A master change in
        between (e.g. the CRM on this node voluntarily released the lock, CRM.pm:372-381) leaves the old master's
        copy writing."""
        def moved(b):
            b.ms["master_node"] = "b"
        b = MovesOnDuringPoll(moved)
        cluster(b, fence=True)
        self.guard(b).poll()
        self.assertEqual(b.writes, [], "a copy that is no longer master wrote a hold")

    def test_regression_F2_a_stale_manager_status_is_not_acted_on(self):
        """Fixed (review fixes; was test_FINDING_*, assertion unchanged).

        F2: manager_status carries the CRM's `timestamp` (Manager.pm:315, written every round, ~10 s). tierguard
        never looks at it, so a file nobody has written for 10 minutes (no CRM is master; or a node whose pmxcfs has
        not resynced after it rejoined) is acted on as if it were current. Scenario R12 shows the copy calling itself
        master from the old file before its CRM had the lock again."""
        b = FakeBackend()
        cluster(b, fence=True)
        b.ms["timestamp"] = int(b.t) - 600
        self.guard(b).poll()
        self.assertEqual(b.writes, [], "acted on a manager_status that is 10 minutes old")

    def test_regression_F3_crash_between_hold_and_save_keeps_the_original_comment(self):
        """Fixed (review fixes; was test_FINDING_*, assertion unchanged).

        F3: held.json is written after the poll (Guard.save), not before the write. A crash or SIGKILL between
        `ha-manager set --state stopped --comment …` and save() loses the original comment for good: when the guest is
        started later, tierguard does not know it held it, and the 'tierguard: held …' comment stays on the running
        guest (overvisor no longer lists it, since it is not requested stopped)."""
        b = FakeBackend()
        cluster(b, fence=True)
        self.guard(b).poll()  # writes the hold, then "crashes" before save()
        self.assertEqual(b.ha["vm:3"]["state"], "stopped")
        b.ms["service_status"]["vm:3"] = {"state": "stopped", "node": "a"}
        b.ms["node_status"]["c"] = "unknown"
        b.ha["vm:3"]["state"] = "started"  # an operator starts it
        g2 = self.guard(b)
        g2.poll()
        self.assertEqual(b.ha["vm:3"].get("comment"), "sandbox", "the original comment is lost")


class DefaultModeFinding(unittest.TestCase):
    def test_regression_F9_without_its_defaults_file_the_service_does_not_enforce(self):
        """Fixed (review fixes; was test_FINDING_*, assertion unchanged).

        F9 (low): the unit runs `tierguard.py run $TIERGUARD_ARGS` with `EnvironmentFile=-/etc/default/tierguard`.
        If that file is missing or its line is mistyped, TIERGUARD_ARGS is empty and `run` with no flag ENFORCES. The
        safe default is the other way round: dry run unless --enforce is given."""
        captured = {}
        orig = tg.cmd_run
        tg.cmd_run = lambda a: captured.setdefault("dry_run", a.dry_run) and 0
        try:
            tg.main(["run"])
        finally:
            tg.cmd_run = orig
        self.assertTrue(captured["dry_run"], "`tierguard.py run` with no flags enforces")


class _Install(unittest.TestCase):
    """test_install.InstallScript's fake root, without re-running its tests."""
    setUp = test_install.InstallScript.setUp
    tearDown = test_install.InstallScript.tearDown
    run_sh = test_install.InstallScript.run_sh


class UninstallFinding(_Install):
    def test_regression_F5_uninstall_refuses_while_guests_are_held(self):
        """Fixed (review fixes; was test_FINDING_*, assertion unchanged).

        F5: --uninstall with held guests removes the service and exits 0. The guests stay requested `stopped` with
        tierguard's comment; nothing will restore their comments any more. It should refuse (or need --force) while
        held.json lists guests, and say how to start them / restore the comments."""
        self.assertEqual(self.run_sh("--dry-run").returncode, 0)
        (self.root / "var/lib/tierguard").mkdir(parents=True, exist_ok=True)
        (self.root / "var/lib/tierguard/held.json").write_text(
            '{"held": {"vm:528": {"name": "app1", "prev_comment": "x", "comment": "tierguard: held"}}}')
        r = self.run_sh("--uninstall")
        self.assertNotEqual(r.returncode, 0, "uninstalled while vm:528 is still held:\n" + r.stdout)


class Evidence(_Base):
    def test_evidence_tier0_never_held_whatever_the_tags(self):
        rnd = random.Random(1)
        t0 = ["tier-0", "TIER-0", "Tier-0", " tier-0 ", "tier-00"]
        other = ["tier-3", "tier-1", "tier-2", "tier-9", "tier-", "tier-0x", "xtier-0", "prod", "", "tier--0",
                 "tier-3;", "TIER-3"]
        for _ in range(3000):
            toks = [rnd.choice(other) for _ in range(rnd.randint(0, 4))] + [rnd.choice(t0)]
            rnd.shuffle(toks)
            sep = rnd.choice([";", ",", " ", "; "])
            tags = sep.join(toks) if rnd.random() < 0.8 else toks
            tier, tagged = tg.parse_tier(tags)
            self.assertEqual((tier, tagged), (0, True), tags)
            # no room anywhere: a tier-0 guest is placed or alerted, never held
            out = tg.plan([tg.Node("a", True, 4 * G, 4 * G)],
                          [tg.Guest("vm:1", "x", "c", 64 * G, True, tier, tagged, "started", "fence")],
                          {"vm:1": "c"}, tg.Rules())
            self.assertNotEqual(out[0].action, "hold", tags)

    def test_evidence_untagged_and_garbage_is_tier1(self):
        for tags in ("", None, [], "prod;tier-", "tier-7", "tier-0x", "xtier-0", "tier--0", "tier_0", "tier0"):
            self.assertEqual(tg.parse_tier(tags), (1, False), tags)

    def test_evidence_guard_never_writes_to_a_tier0_guest_without_room(self):
        b = FakeBackend()
        cluster(b, fence=True)
        for r in b.res:
            if r.get("vmid") == 4:
                r["tags"], r["maxmem"] = "Tier-0;tier-3", 64 * G
        g = self.guard(b)
        g.poll()
        self.assertNotIn("vm:4", [w[0] for w in b.writes])
        self.assertEqual(g.m.tier0_unplaceable, 1)

    def test_evidence_repeated_polls_and_restart_write_once(self):
        b = FakeBackend()
        cluster(b, fence=True)
        g = self.guard(b)
        for _ in range(5):
            g.poll()
            g.save()
        g2 = self.guard(b)
        for _ in range(5):
            g2.poll()
        self.assertEqual([w[0] for w in b.writes], ["vm:3"])

    def test_evidence_requested_stopped_or_disabled_in_fence_is_untouched(self):
        b = FakeBackend()
        cluster(b, fence=True)
        b.ha["vm:3"] = {"state": "stopped", "comment": "op"}
        b.ha["vm:4"] = {"state": "disabled", "comment": None}
        for r in b.res:
            if r.get("vmid") == 4:
                r["tags"] = "tier-3"
        g = self.guard(b)
        g.poll()
        g.save()
        g.poll()
        self.assertEqual(b.writes, [])

    def test_evidence_guest_removed_from_ha_while_held_is_forgotten_without_a_write(self):
        b = FakeBackend()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        n = len(b.writes)
        del b.ha["vm:3"]
        g.poll()
        self.assertEqual(len(b.writes), n)
        self.assertNotIn("vm:3", g.state["held"])

    def test_evidence_release_comment_write_comes_from_a_non_master(self):
        """Low finding F6: the comment restore is written by the copy that held the guest, master or not (README says
        so). It is a comment-only write, but it is the one write a non-master makes."""
        b = FakeBackend()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        b.ms["master_node"] = "b"
        b.ms["node_status"]["c"] = "unknown"
        b.ms["service_status"]["vm:3"] = {"state": "stopped", "node": "a"}
        b.ha["vm:3"]["state"] = "started"
        g.poll()
        self.assertEqual(g.m.is_master, 0)
        self.assertEqual(b.writes[-1], ("vm:3", None, "sandbox", False))

    def test_evidence_corrupt_held_json_fails_closed(self):
        b = FakeBackend()
        cluster(b, fence=True)
        Path(self.tmp.name, "held.json").write_text('{"held": ["vm:3"], "decisions": {}}')
        with self.assertRaises(TypeError):
            self.guard(b).poll()  # cmd_run catches it, counts an error, and tries again in 2 s: forever
        Path(self.tmp.name, "held.json").write_text('{"metrics": {"bogus": 1}}')
        with self.assertRaises(TypeError):
            self.guard(b)  # the service exits at start; systemd restarts it every 5 s
        Path(self.tmp.name, "held.json").write_text('{"held": {"vm:3": {"na')
        self.guard(b).poll()  # truncated: treated as empty (held list lost, see F3)
        self.assertEqual([w[0] for w in b.writes], ["vm:3"])

    def test_evidence_dry_run_never_writes_even_with_a_held_json_from_enforce(self):
        b = FakeBackend()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        g.save()
        b.writes.clear()
        b.ha["vm:3"]["state"] = "started"  # released while dry-run
        d = FakeBackend(dry_run=True)
        cluster(d, fence=True)
        d.ha = b.ha
        gd = self.guard(d)
        gd.poll()
        self.assertEqual(d.writes, [])

    def test_evidence_maintenance_node_is_not_a_survivor(self):
        b = FakeBackend()
        cluster(b, fence=True)
        b.ms["node_status"]["b"] = "maintenance"
        for r in b.res:
            if r.get("vmid") == 4:
                r["maxmem"] = 10 * G  # fits on b (16-3-2), not on a (16-4-2-... a runs vm:1)
            if r.get("vmid") == 1:
                r["maxmem"] = 6 * G
        g = self.guard(b)
        g.poll()
        self.assertIn("vm:4", [w[0] for w in b.writes])


class InstallEvidence(_Install):
    def test_evidence_install_check_uninstall_never_call_ha_manager_or_pvesh_set(self):
        for name in ("ha-manager", "pvesh"):
            (self.bin / name).write_text(f'#!/bin/bash\necho "{name} $*" >> "$TIERGUARD_ROOT/calls"\nexit 0\n')
        for args in (["--dry-run"], ["--check"], ["--enforce"], ["--uninstall"]):
            self.run_sh(*args)
        calls = (self.root / "calls").read_text() if (self.root / "calls").exists() else ""
        self.assertNotIn("ha-manager", calls)
        self.assertNotIn("pvesh set", calls)

    def test_evidence_unit_hardening(self):
        unit = (test_install.HERE.parent / "tierguard.service").read_text()
        for k in ("NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectHome=yes"):
            self.assertIn(k, unit)
        # F8 fixed (review fixes): this test pinned the gap (no ProtectSystem, no CapabilityBoundingSet); it now pins
        # the hardening. The textfile dir comes from install.sh's drop-in (test_install).
        for k in ("ProtectSystem=strict", "ReadWritePaths=/var/lib/tierguard /etc/pve", "CapabilityBoundingSet=",
                  "RestrictAddressFamilies=AF_UNIX", "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
                  "ProtectKernelLogs=yes"):
            self.assertIn(k, unit)
        self.assertNotIn("PrivateDevices=", unit)  # pmxcfs IPC uses /dev/shm


if __name__ == "__main__":
    unittest.main()
