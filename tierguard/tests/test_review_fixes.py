# SPDX-License-Identifier: AGPL-3.0-or-later
"""TIER-01 review fixes: unit tests for F1-F3, F6, F7, F9 and F10 (forget-prior-decisions) beyond the review's own
FINDING tests (test_tier01_review.py), which pass unchanged.

    python3 -m unittest discover -s tierguard/tests -v
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_tierguard import G, FakeBackend, cluster, tg  # noqa: E402


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lines = []

    def tearDown(self):
        self.tmp.cleanup()

    def guard(self, b, **kw):
        return tg.Guard(b, self.tmp.name, self.lines.append, **kw)

    def held_file(self):
        return json.loads(Path(self.tmp.name, "held.json").read_text())


class F1Recheck(_Base):
    def test_the_hold_carries_the_digest_of_the_resources_cfg_read_just_before(self):
        b = FakeBackend()
        cluster(b, fence=True)
        before = b.digest()
        self.guard(b).poll()
        self.assertEqual([w[0] for w in b.writes], ["vm:3"])
        self.assertEqual(b.digests, [before])

    def test_a_change_to_resources_cfg_after_the_reread_makes_the_write_fail_not_overwrite(self):
        class OperatorEdits(FakeBackend):
            def ha_config(self):
                out = super().ha_config()
                if not getattr(self, "edited", False) and self.ms["service_status"]["vm:3"]["state"] == "fence":
                    self.reads = getattr(self, "reads", 0) + 1
                    if self.reads == 2:  # the re-read just before the hold; the operator writes right after it
                        self.edited = True
                        self.ha["vm:3"]["comment"] = "operator note"
                return out
        b = OperatorEdits()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        self.assertEqual(b.writes, [])
        self.assertEqual(b.ha["vm:3"], {"state": "started", "comment": "operator note"})
        self.assertEqual(g.m.errors, 1)
        self.assertNotIn("vm:3", g.state["held"])  # the write-ahead record is dropped: the write did not land
        self.assertTrue(any("detected modified configuration" in ln for ln in self.lines))
        g.poll()  # retried from a fresh read: held now, with the operator's comment kept as the previous one
        self.assertEqual(b.ha["vm:3"]["state"], "stopped")
        self.assertEqual(g.state["held"]["vm:3"]["prev_comment"], "operator note")

    def test_requested_stopped_by_an_operator_during_the_gap_is_not_written(self):
        class Moves(FakeBackend):
            def cluster_resources(self, fresh=True):
                self.ha["vm:3"] = {"state": "stopped", "comment": "op"}
                return super().cluster_resources(fresh)
        b = Moves()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        self.assertEqual(b.writes, [])
        self.assertEqual(g.m.recheck_skips, 1)
        self.assertTrue(any(ln.startswith("skip: vm:3 (three) not held: it is requested stopped now") for ln in self.lines))

    def test_quorum_lost_or_status_stale_during_the_gap_is_not_written(self):
        for change in (lambda b: setattr(b, "q", False), lambda b: b.ms.update(timestamp=int(b.t) - 120)):
            class Moves(FakeBackend):
                def cluster_resources(self, fresh=True):
                    change(self)
                    return super().cluster_resources(fresh)
            b = Moves()
            cluster(b, fence=True)
            g = tg.Guard(b, tempfile.mkdtemp(dir=self.tmp.name), self.lines.append)
            g.poll()
            self.assertEqual(b.writes, [])
            self.assertEqual(g.m.recheck_skips, 1)

    def test_skipped_decision_is_taken_again_next_poll(self):
        """A skip only forgets the decision: when the service is still eligible next poll (e.g. quorum was gone for a
        moment at the re-read), it is decided again and held then."""
        class Blip(FakeBackend):
            n = 0
            drop = False

            def quorate(self):
                if self.drop:  # quorum gone at the re-read of the first poll only
                    self.drop = False
                    return False
                return True

            def cluster_resources(self, fresh=True):
                Blip.n += 1
                self.drop = Blip.n == 1
                return super().cluster_resources(fresh)
        b = Blip()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        self.assertEqual(b.writes, [])
        g.poll()
        self.assertEqual([w[0] for w in b.writes], ["vm:3"])


class F2Fresh(_Base):
    def test_age_limit_is_configurable_and_counted(self):
        b = FakeBackend()
        cluster(b, fence=True)
        b.ms["timestamp"] = int(b.t) - 45
        g = self.guard(b)
        g.poll()
        g.poll()
        self.assertEqual(b.writes, [])
        self.assertEqual((g.m.errors, g.m.status_stale, g.m.status_age, g.m.is_master), (2, 1, 45, 0))
        self.assertEqual(len([ln for ln in self.lines if "manager_status is 45 s old (limit 30 s)" in ln]), 1)
        g2 = tg.Guard(b, tempfile.mkdtemp(dir=self.tmp.name), self.lines.append, max_status_age=60)
        g2.poll()
        self.assertEqual([w[0] for w in b.writes], ["vm:3"])

    def test_missing_timestamp_is_stale(self):
        b = FakeBackend()
        cluster(b, fence=True)
        del b.ms["timestamp"]
        g = self.guard(b)
        g.poll()
        self.assertEqual((b.writes, g.m.status_age, g.m.errors), ([], -1.0, 1))

    def test_fresh_again_acts_and_says_so(self):
        b = FakeBackend()
        cluster(b, fence=True)
        b.ms["timestamp"] = int(b.t) - 600
        g = self.guard(b)
        g.poll()
        b.ms["timestamp"] = int(b.t) - 5
        g.poll()
        self.assertEqual([w[0] for w in b.writes], ["vm:3"])
        self.assertTrue(any(ln.startswith("manager_status is fresh again (5 s old)") for ln in self.lines))

    def test_no_quorum_is_not_an_error(self):
        b = FakeBackend()
        cluster(b, fence=True)
        b.q = False
        g = self.guard(b)
        g.poll()
        self.assertEqual((g.m.errors, g.m.status_stale), (0, 0))


class F3WriteAhead(_Base):
    def test_held_json_has_the_intent_and_prev_comment_before_ha_manager_runs(self):
        seen = {}
        tmp = self.tmp.name

        class Spy(FakeBackend):
            def set_resource(self, sid, **kw):
                seen.update(json.loads(Path(tmp, "held.json").read_text())["held"])
                return super().set_resource(sid, **kw)
        b = Spy()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        self.assertEqual(seen["vm:3"]["prev_comment"], "sandbox")
        self.assertTrue(seen["vm:3"]["pending"])
        self.assertFalse(g.state["held"]["vm:3"]["pending"])

    def test_save_fsyncs_the_file_and_the_directory(self):
        b = FakeBackend()
        cluster(b, fence=True)
        g = self.guard(b)
        with mock.patch.object(tg.os, "fsync", wraps=os.fsync) as fs:
            g.save()
        self.assertEqual(fs.call_count, 2)

    def test_hold_is_not_written_when_held_json_cannot_be_written(self):
        b = FakeBackend()
        cluster(b, fence=True)
        g = self.guard(b)
        with mock.patch.object(g, "save", side_effect=OSError("disk full")):
            g.poll()
        self.assertEqual(b.writes, [])
        self.assertEqual(g.m.errors, 1)
        self.assertNotIn("vm:3", g.state["held"])

    def test_restart_with_a_record_that_never_reached_resources_cfg_drops_it(self):
        b = FakeBackend()
        cluster(b, fence=True)
        b.ha["vm:3"] = {"state": "stopped", "comment": "op stop"}  # e.g. tierguard was killed before ha-manager ran
        Path(self.tmp.name, "held.json").write_text(json.dumps({"held": {"vm:3": {
            "name": "three", "comment": "tierguard: held X", "prev_comment": "sandbox", "pending": True}}}))
        g = self.guard(b)
        g.poll()
        self.assertEqual(b.writes, [])
        self.assertEqual(g.state["held"], {})
        self.assertTrue(any("never reached resources.cfg; dropped" in ln for ln in self.lines))

    def test_restart_with_a_record_that_landed_keeps_it_and_later_restores(self):
        b = FakeBackend()
        cluster(b, fence=True)
        b.ha["vm:3"] = {"state": "stopped", "comment": "tierguard: held X"}
        Path(self.tmp.name, "held.json").write_text(json.dumps({"held": {"vm:3": {
            "name": "three", "comment": "tierguard: held X", "prev_comment": "sandbox", "pending": True}}}))
        g = self.guard(b)
        g.poll()
        g.save()
        self.assertEqual(self.held_file()["held"]["vm:3"]["pending"], False)
        b.ms["node_status"]["c"] = "unknown"  # the failure is over; then an operator starts it
        b.ms["service_status"]["vm:3"] = {"state": "stopped", "node": "a"}
        b.ha["vm:3"]["state"] = "started"
        g.poll()
        self.assertEqual(b.ha["vm:3"]["comment"], "sandbox")

    def test_failed_write_that_landed_anyway_is_kept(self):
        class TimesOut(FakeBackend):
            def set_resource(self, sid, **kw):
                super().set_resource(sid, **kw)
                raise RuntimeError("timeout after the write")
        b = TimesOut()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        self.assertEqual(g.state["held"]["vm:3"]["prev_comment"], "sandbox")
        g.poll()  # reconcile confirms it; not held twice (requested stopped now)
        self.assertFalse(g.state["held"]["vm:3"]["pending"])
        self.assertEqual(len(b.writes), 1)


class F6ReleaseRecheck(_Base):
    def _held_then_started(self, cls=FakeBackend):
        b = cls()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        b.ms["node_status"]["c"] = "unknown"
        b.ms["service_status"]["vm:3"] = {"state": "stopped", "node": "a"}
        b.ha["vm:3"]["state"] = "started"
        return b, g

    def test_restore_carries_the_digest(self):
        b, g = self._held_then_started()
        d = b.digest()
        g.poll()
        self.assertEqual(b.writes[-1], ("vm:3", None, "sandbox", False))
        self.assertEqual(b.digests[-1], d)

    def test_restore_waits_without_quorum_at_the_reread(self):
        class LosesQuorum(FakeBackend):
            calls = 0

            def quorate(self):
                if self.ha.get("vm:3", {}).get("state") == "started" and self.ha["vm:3"]["comment"] != "sandbox":
                    LosesQuorum.calls += 1
                    if LosesQuorum.calls == 2:  # the re-read in the release
                        return False
                return self.q
        b, g = self._held_then_started(LosesQuorum)
        n = len(b.writes)
        g.poll()
        self.assertEqual(len(b.writes), n)
        self.assertIn("vm:3", g.state["held"])
        g.poll()
        self.assertEqual(b.writes[-1], ("vm:3", None, "sandbox", False))

    def test_comment_changed_between_read_and_restore_is_left_alone(self):
        class Edits(FakeBackend):
            armed = False

            def ha_config(self):
                out = super().ha_config()
                if self.armed:  # the poll's first read sees tierguard's comment; the admin edits right after it
                    self.armed = False
                    self.ha["vm:3"]["comment"] = "mine"
                return out
        b, g = self._held_then_started(Edits)
        b.armed = True
        n = len(b.writes)
        g.poll()
        self.assertEqual(len(b.writes), n)
        self.assertEqual(b.ha["vm:3"]["comment"], "mine")
        self.assertNotIn("vm:3", g.state["held"])


class F7PlannedShutdown(_Base):
    def _recovered_without_window(self, lrm_mode):
        b = FakeBackend()
        cluster(b, fence=False)
        b.lrm["c"] = lrm_mode
        g = self.guard(b)
        g.poll()
        b.ms["service_status"]["vm:3"] = {"state": "started", "node": "b"}
        for r in b.res:
            if r.get("vmid") == 3:
                r["node"] = "b"
        g.poll()
        return b, g

    def test_lrm_in_shutdown_mode_is_planned_not_late(self):
        b, g = self._recovered_without_window("shutdown")
        self.assertEqual((g.m.late_recoveries, g.m.planned_shutdown_recoveries), (0, 1))
        self.assertTrue(any(ln.startswith("planned: vm:3 (three, tier 3) recovered from c to b") for ln in self.lines))
        self.assertEqual(b.writes, [])

    def test_lrm_active_is_late(self):
        _b, g = self._recovered_without_window("active")
        self.assertEqual((g.m.late_recoveries, g.m.planned_shutdown_recoveries), (1, 0))

    def test_shutdown_mode_seen_while_down_is_remembered(self):
        b = FakeBackend()
        cluster(b, fence=False)
        b.lrm["c"] = "shutdown"
        g = self.guard(b)
        g.poll()
        b.lrm["c"] = "active"  # e.g. the node booted again before the next poll
        b.ms["service_status"]["vm:3"] = {"state": "started", "node": "b"}
        g.poll()
        self.assertEqual((g.m.late_recoveries, g.m.planned_shutdown_recoveries), (0, 1))


class F9Defaults(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.p = os.path.join(self.tmp.name, "tierguard")

    def tearDown(self):
        self.tmp.cleanup()

    def w(self, text):
        Path(self.p).write_text(text)

    def test_parser(self):
        self.assertTrue(tg._run_parser().parse_args([]).dry_run)
        self.assertTrue(tg._run_parser().parse_args(["--dry-run"]).dry_run)
        self.assertFalse(tg._run_parser().parse_args(["--enforce"]).dry_run)
        with self.assertRaises(SystemExit):
            tg.main(["run", "--enforce", "--dry-run"])

    def test_good_files(self):
        self.w('# x\nTIERGUARD_ARGS="--enforce --metrics-file /var/lib/prometheus/node-exporter/tierguard.prom"\n')
        self.assertIsNone(tg.check_defaults(self.p, dry_run=False))
        self.w('TIERGUARD_ARGS="--dry-run --metrics-file /x.prom"\n')
        self.assertIsNone(tg.check_defaults(self.p, dry_run=True))
        self.assertIsNone(tg.check_defaults("", dry_run=False))

    def test_bad_files(self):
        self.assertIn("is missing", tg.check_defaults(self.p, dry_run=True))
        for text, why in [
            ("", "0 times"),
            ('TIERGUARD_ARGS="--enforce"\nTIERGUARD_ARGS="--dry-run"\n', "2 times"),
            ("TIERGUARD_ARGS=--enforce\n", "one double-quoted value"),
            ('TIERGUARD_ARGS="--enforce\n', "one double-quoted value"),
            ('TIERGUARD_ARGS="--enfroce"\n', "does not parse"),
            ('TIERGUARD_ARGS="--metrics-file /x.prom"\n', "exactly one of --enforce / --dry-run"),
            ('TIERGUARD_ARGS="--interval"\n', "does not parse"),
        ]:
            self.w(text)
            self.assertIn(why, tg.check_defaults(self.p, dry_run=False) or "", text)
        self.w('TIERGUARD_ARGS="--dry-run"\n')
        self.assertIn("says --dry-run but tierguard was started with --enforce", tg.check_defaults(self.p, dry_run=False))
        self.w('TIERGUARD_ARGS="--enforce"\n')
        self.assertIn("says --enforce but tierguard was started without --enforce", tg.check_defaults(self.p, dry_run=True))

    def test_cmd_run_forces_dry_run_and_says_so_loudly(self):
        made, out = {}, []

        class Stop(Exception):
            pass

        def fake_backend(node, dry_run):
            made["dry_run"] = dry_run
            raise Stop
        with mock.patch.object(tg, "RealBackend", fake_backend), mock.patch.object(tg, "_log", out.append):
            for args in (["run", "--enforce", "--node", "n", "--defaults-file", self.p],
                         ["run", "--node", "n", "--defaults-file", ""]):
                with self.assertRaises(Stop):
                    tg.main(args)
                self.assertTrue(made["dry_run"], args)
        self.assertTrue(any(ln.startswith("WARNING: CONFIG INVALID:") and "is missing" in ln and "DRY RUN" in ln
                            for ln in out))
        self.w('TIERGUARD_ARGS="--enforce"\n')
        with mock.patch.object(tg, "RealBackend", fake_backend), mock.patch.object(tg, "_log", out.append):
            with self.assertRaises(Stop):
                tg.main(["run", "--enforce", "--node", "n", "--defaults-file", self.p])
        self.assertFalse(made["dry_run"])

    def test_metric(self):
        self.assertIn("tierguard_config_valid 0\n", tg.Metrics(config_valid=0).text())
        self.assertIn("tierguard_config_valid 1\n", tg.Metrics().text())


class F10PriorDecisions(_Base):
    def test_two_nodes_fenced_in_one_failure_keep_the_first_placement(self):
        """c fails with vm:4 (tier 1, 6 GiB): placed on a (8 GiB free → 2). While c is still in fence, d fails with
        vm:5 (tier 1, 7 GiB). vm:4's placement stands (HA will start it on a), so vm:5 does not fit and is held.
        Re-planning from scratch would place the larger vm:5 first and count vm:4 nowhere (mutant
        forget-prior-decisions)."""
        b = FakeBackend()
        b.ms = {"master_node": "a", "timestamp": int(b.t),
                "node_status": {"a": "online", "c": "fence", "d": "online"},
                "service_status": {"vm:4": {"state": "fence", "node": "c"}, "vm:5": {"state": "started", "node": "d"}}}
        b.ha = {"vm:4": {"state": "started", "comment": None}, "vm:5": {"state": "started", "comment": None}}
        b.res = [{"type": "node", "node": "a", "status": "online", "maxmem": 10 * G, "mem": 1 * G},
                 {"type": "node", "node": "c", "status": "offline", "maxmem": 16 * G, "mem": 0},
                 {"type": "node", "node": "d", "status": "online", "maxmem": 16 * G, "mem": 8 * G},
                 {"type": "qemu", "vmid": 4, "name": "four", "node": "c", "status": "running", "maxmem": 6 * G,
                  "tags": "tier-1"},
                 {"type": "qemu", "vmid": 5, "name": "five", "node": "d", "status": "running", "maxmem": 7 * G,
                  "tags": "tier-1"}]
        g = self.guard(b)
        g.poll()
        self.assertEqual(g.state["decisions"]["vm:4"]["target"], "a")
        b.ms["node_status"]["d"] = "fence"
        b.ms["service_status"]["vm:5"]["state"] = "fence"
        b.res[2]["status"] = "offline"
        g.poll()
        self.assertEqual(g.state["decisions"]["vm:5"]["action"], "hold")
        self.assertEqual([w[0] for w in b.writes], ["vm:5"])


if __name__ == "__main__":
    unittest.main()
