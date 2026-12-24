# SPDX-License-Identifier: AGPL-3.0-or-later
"""TIER-01: tierguard's unit tests (standard library unittest; pytest runs them too).

    python3 -m unittest discover -s tierguard/tests -v
"""
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("tierguard", HERE.parent / "tierguard.py")
tg = importlib.util.module_from_spec(spec)
sys.modules["tierguard"] = tg
spec.loader.exec_module(tg)

G = tg.GiB


def node(name, total=32, used=4, online=True):
    return tg.Node(name, online, total * G, used * G)


def guest(sid, node_, mem, tier=1, tagged=True, requested="started", running=True, crm="started", name=None):
    return tg.Guest(sid=sid, name=name or sid.replace(":", ""), node=node_, maxmem=mem * G, running=running, tier=tier,
                    tagged=tagged, requested=requested, crm_state=crm)


class ParseTier(unittest.TestCase):
    def test_tags(self):
        self.assertEqual(tg.parse_tier("prod;tier-2;ubuntu"), (2, True))
        self.assertEqual(tg.parse_tier("prod ubuntu"), (1, False))
        self.assertEqual(tg.parse_tier(""), (1, False))
        self.assertEqual(tg.parse_tier(["tier-0"]), (0, True))
        self.assertEqual(tg.parse_tier("TIER-3"), (3, True))

    def test_several_take_the_most_important_and_ignore_out_of_range(self):
        self.assertEqual(tg.parse_tier("tier-3;tier-1"), (1, True))
        self.assertEqual(tg.parse_tier("tier-7"), (1, False))
        self.assertEqual(tg.parse_tier("tier-12;tier-2"), (2, True))
        self.assertEqual(tg.parse_tier("mytier-1;tier-1x"), (1, False))


class SectionConfig(unittest.TestCase):
    RES = """vm: 502
\tcomment DB01
\tstate started

vm: 528
\tstate stopped

ct: 600
\tstate enabled

vm: 300
"""
    RULES = """resource-affinity: gw-apart
\tresources vm:512,vm:522
\taffinity negative

node-affinity: db-home
\tnodes node1:2,node2,node3
\tresources vm:502
\tstrict 1

resource-affinity: off
\tresources vm:1,vm:2
\taffinity negative
\tdisable 1

resource-affinity: together
\tresources vm:5,vm:6
\taffinity positive
"""

    def test_resources(self):
        r = tg.resources_from_cfg(self.RES)
        self.assertEqual(r["vm:502"], {"state": "started", "comment": "DB01"})
        self.assertEqual(r["vm:528"]["state"], "stopped")
        self.assertEqual(r["ct:600"]["state"], "started")  # enabled is an alias
        self.assertEqual(r["vm:300"]["state"], "started")  # Proxmox's default

    def test_rules(self):
        r = tg.rules_from_rows(tg.parse_section_config(self.RULES))
        self.assertEqual(r.apart, (frozenset({"vm:512", "vm:522"}),))
        self.assertEqual(r.node_affinity, ((frozenset({"vm:502"}), {"node1": 2, "node2": 0, "node3": 0}, True),))


class Eligible(unittest.TestCase):
    def test_only_fence_on_a_fence_node_or_recovery(self):
        ms = {"node_status": {"a": "online", "b": "fence", "c": "unknown", "d": "unknown"},
              "service_status": {
                  "vm:1": {"state": "fence", "node": "b"},
                  "vm:2": {"state": "started", "node": "c"},  # unknown node: NEVER (the node can come back)
                  "vm:3": {"state": "recovery", "node": "d"},  # fence succeeded, node back to unknown: safe
                  "vm:4": {"state": "fence", "node": "c"},  # inconsistent: service fence but node not fence: no
                  "vm:5": {"state": "started", "node": "b"},
                  "vm:6": {"state": "request_stop", "node": "c"},
                  "fa:7": {"state": "fence", "node": "b"},
              }}
        self.assertEqual(tg.eligible(ms), {"vm:1": "b", "vm:3": "d"})

    def test_empty(self):
        self.assertEqual(tg.eligible({}), {})
        self.assertEqual(tg.eligible({"node_status": {"a": "unknown"}, "service_status": {"vm:1": {"state": "started", "node": "a"}}}), {})


class Plan(unittest.TestCase):
    def test_tier_order_largest_first_most_free(self):
        nodes = [node("a", 16, 0), node("b", 16, 0), node("c", online=False)]
        guests = [guest("vm:1", "a", 6), guest("vm:2", "b", 6),
                  guest("vm:10", "c", 8, tier=0), guest("vm:11", "c", 6, tier=1, tagged=False),
                  guest("vm:12", "c", 6, tier=2), guest("vm:13", "c", 1, tier=3)]
        fenced = {"vm:10": "c", "vm:11": "c", "vm:12": "c", "vm:13": "c"}
        out = {d.sid: d for d in tg.plan(nodes, guests, fenced, tg.Rules())}
        self.assertEqual((out["vm:10"].action, out["vm:10"].target), ("place", "a"))  # tie 8/8: by name
        self.assertEqual((out["vm:11"].action, out["vm:11"].target), ("place", "b"))
        self.assertEqual(out["vm:12"].action, "hold")
        self.assertIn("needs 6 GiB, the most free is 2 GiB on b", out["vm:12"].reason)
        self.assertEqual(out["vm:13"].action, "hold")  # tier 3 always, even though 1 GiB would fit
        self.assertIn("tier 3", out["vm:13"].reason)
        self.assertEqual([d.sid for d in tg.plan(nodes, guests, fenced, tg.Rules())], ["vm:10", "vm:11", "vm:12", "vm:13"])

    def test_largest_first_within_a_tier(self):
        nodes = [node("a", 12, 0), node("c", online=False)]
        guests = [guest("vm:1", "c", 2, tier=2), guest("vm:2", "c", 8, tier=2), guest("vm:3", "c", 4, tier=2)]
        out = {d.sid: d.action for d in tg.plan(nodes, guests, {"vm:1": "c", "vm:2": "c", "vm:3": "c"}, tg.Rules())}
        # 10 GiB free: 8 first (2 left), then 4 does not fit, then 2 fits
        self.assertEqual(out, {"vm:2": "place", "vm:3": "hold", "vm:1": "place"})

    def test_tier0_is_never_held_and_still_counts(self):
        nodes = [node("a", 8, 0), node("c", online=False)]
        guests = [guest("vm:1", "c", 10, tier=0), guest("vm:2", "c", 2, tier=1)]
        out = {d.sid: d for d in tg.plan(nodes, guests, {"vm:1": "c", "vm:2": "c"}, tg.Rules())}
        self.assertEqual((out["vm:1"].action, out["vm:1"].target), ("alert", "a"))
        self.assertIn("never held", out["vm:1"].reason)
        self.assertEqual(out["vm:2"].action, "hold")  # the tier-0 guest took the room (HA starts it anyway)

    def test_reserve_and_memory_in_use(self):
        # free = total − max(configured + 2 GiB, used): a: 32 − max(20+2, 30) = 2
        nodes = [node("a", 32, 30), node("c", online=False)]
        guests = [guest("vm:1", "a", 20), guest("vm:9", "c", 3)]
        self.assertEqual(tg.free_memory(nodes, guests)["a"], 2 * G)
        self.assertEqual(tg.plan(nodes, guests, {"vm:9": "c"}, tg.Rules())[0].action, "hold")

    def test_stopped_guests_do_not_count_but_requested_started_do(self):
        nodes = [node("a", 16, 0), node("c", online=False)]
        guests = [guest("vm:1", "a", 8, requested=None, running=False),  # stopped, not HA: free
                  guest("vm:2", "a", 4, requested="started", running=False),  # recovered, about to start: counts
                  guest("vm:9", "c", 6)]
        self.assertEqual(tg.free_memory(nodes, guests)["a"], 10 * G)
        self.assertEqual(tg.plan(nodes, guests, {"vm:9": "c"}, tg.Rules())[0].action, "place")

    def test_only_requested_started_guests_are_decided(self):
        nodes = [node("a"), node("c", online=False)]
        guests = [guest("vm:1", "c", 2, requested="stopped"), guest("vm:2", "c", 2, requested="ignored"),
                  guest("vm:3", "c", 2, tier=3)]
        self.assertEqual([d.sid for d in tg.plan(nodes, guests, {"vm:1": "c", "vm:2": "c", "vm:3": "c"}, tg.Rules())],
                         ["vm:3"])

    def test_maintenance_and_down_nodes_are_not_survivors(self):
        nodes = [node("a", online=False), node("m", 64, 0, online=False), node("b", 8, 0), node("c", online=False)]
        out = tg.plan(nodes, [guest("vm:9", "c", 7)], {"vm:9": "c"}, tg.Rules())
        self.assertEqual(out[0].action, "hold")  # b has 6 free; m (maintenance: not online for the CRM) is no target

    def test_strict_node_affinity_priority_groups(self):
        rules = tg.rules_from_rows(tg.parse_section_config(
            "node-affinity: dc\n\tnodes c:2,a:1,b:1\n\tresources vm:9\n\tstrict 1\n"))
        nodes = [node("a", 16, 0), node("b", 32, 0), node("d", 64, 0), node("c", online=False)]
        out = tg.plan(nodes, [guest("vm:9", "c", 4, tier=0)], {"vm:9": "c"}, rules)
        self.assertEqual(out[0].target, "b")  # the priority-1 group (a, b), most free there; never d
        rules2 = tg.rules_from_rows(tg.parse_section_config("node-affinity: dc\n\tnodes c\n\tresources vm:9\n\tstrict 1\n"))
        out = tg.plan(nodes, [guest("vm:9", "c", 4, tier=1)], {"vm:9": "c"}, rules2)
        self.assertEqual(out[0].action, "hold")
        self.assertIn("strict node affinity rule allows no survivor", out[0].reason)

    def test_non_strict_affinity_falls_back_to_any_node(self):
        rules = tg.rules_from_rows(tg.parse_section_config("node-affinity: x\n\tnodes c\n\tresources vm:9\n"))
        nodes = [node("a", 16, 0), node("c", online=False)]
        self.assertEqual(tg.plan(nodes, [guest("vm:9", "c", 4)], {"vm:9": "c"}, rules)[0].target, "a")

    def test_keep_apart(self):
        rules = tg.rules_from_rows(tg.parse_section_config(
            "resource-affinity: apart\n\tresources vm:1,vm:2\n\taffinity negative\n"
            "resource-affinity: apart2\n\tresources vm:3,vm:4\n\taffinity negative\n"))
        nodes = [node("a", 64, 0), node("b", 16, 0), node("c", online=False)]
        guests = [guest("vm:1", "a", 2), guest("vm:2", "c", 2, tier=0), guest("vm:3", "c", 2, tier=0),
                  guest("vm:4", "c", 2, tier=1)]
        out = {d.sid: d for d in tg.plan(nodes, guests, {"vm:2": "c", "vm:3": "c", "vm:4": "c"}, rules)}
        self.assertEqual(out["vm:2"].target, "b")  # a holds vm:1
        self.assertEqual(out["vm:3"].target, "a")
        self.assertEqual(out["vm:4"].target, "b")  # apart from vm:3, which is now planned on a
        nodes2 = [node("a", 64, 0), node("c", online=False)]
        out2 = {d.sid: d for d in tg.plan(nodes2, guests, {"vm:2": "c"}, rules)}
        self.assertEqual(out2["vm:2"].action, "alert")  # tier 0, nowhere allowed: not held
        self.assertIn("keep-apart", out2["vm:2"].reason)

    def test_prior_decisions_are_kept_and_count(self):
        nodes = [node("a", 12, 0), node("c", online=False)]
        guests = [guest("vm:1", "c", 6), guest("vm:2", "c", 6)]
        prior = {"vm:1": {"sid": "vm:1", "name": "vm1", "tier": 1, "tagged": True, "mem": 6 * G, "action": "place",
                          "node": "c", "target": "a", "reason": "x"}}
        out = {d.sid: d for d in tg.plan(nodes, guests, {"vm:1": "c", "vm:2": "c"}, tg.Rules(), prior=prior)}
        self.assertEqual(out["vm:1"].reason, "x")
        self.assertEqual(out["vm:2"].action, "hold")  # 10 free − 6 planned = 4 < 6

    def test_no_survivor(self):
        out = tg.plan([node("c", online=False)], [guest("vm:1", "c", 1, tier=2)], {"vm:1": "c"}, tg.Rules())
        self.assertEqual((out[0].action, out[0].reason), ("hold", "tier 2 does not fit: no survivor is online"))


class FakeBackend:
    def __init__(self, node="a", dry_run=False):
        self.node, self.dry_run = node, dry_run
        self.t = 1_765_000_000.0
        self.q = True
        self.ms = {}
        self.ha = {}
        self.res = []
        self.rules_text = ""
        self.writes = []
        self.digests = []  # the --digest each write carried (review F1)
        self.fail = False
        self.lrm = {}  # {node: LRM mode} (review F7)

    def now(self):
        return self.t

    def quorate(self):
        return self.q

    def manager_status(self):
        return json.loads(json.dumps(self.ms))

    def ha_resources(self):
        return json.loads(json.dumps(self.ha))

    def digest(self):
        """Stands in for the SHA-1 of resources.cfg that `ha-manager set --digest` compares."""
        return hashlib.sha1(json.dumps(self.ha, sort_keys=True).encode()).hexdigest()

    def ha_config(self):
        return self.ha_resources(), self.digest()

    def lrm_mode(self, node):
        return self.lrm.get(node)

    def rules(self):
        return tg.rules_from_rows(tg.parse_section_config(self.rules_text))

    def cluster_resources(self, fresh=True):
        return self.res

    def set_resource(self, sid, *, state=None, comment=None, delete_comment=False, digest=None):
        if self.fail:
            raise RuntimeError("ha-manager: no quorum")
        if digest is not None and digest != self.digest():  # PVE::SectionConfig::assert_if_modified
            raise RuntimeError("detected modified configuration - file changed by other user? Try again.")
        self.writes.append((sid, state, comment, delete_comment))
        self.digests.append(digest)
        if state:
            self.ha[sid]["state"] = state
        if comment is not None:
            self.ha[sid]["comment"] = comment
        if delete_comment:
            self.ha[sid].pop("comment", None)


def cluster(b: FakeBackend, *, fence: bool, master="a", vm3_state="fence"):
    """a, b survive (16 GiB); c failed with vm:3 (tier 3, 2 GiB) and vm:4 (tier 1, 4 GiB)."""
    b.ms = {"master_node": master, "timestamp": int(b.t),  # the CRM writes it every round (review F2)
            "node_status": {"a": "online", "b": "online", "c": "fence" if fence else "unknown"},
            "service_status": {"vm:1": {"state": "started", "node": "a"},
                               "vm:3": {"state": vm3_state if fence else "started", "node": "c"},
                               "vm:4": {"state": vm3_state if fence else "started", "node": "c"}}}
    b.ha = {"vm:1": {"state": "started", "comment": None}, "vm:3": {"state": "started", "comment": "sandbox"},
            "vm:4": {"state": "started", "comment": None}}
    b.res = [{"type": "node", "node": n, "status": "online" if n != "c" else "offline", "maxmem": 16 * G, "mem": 3 * G}
             for n in "abc"] + [
        {"type": "qemu", "vmid": 1, "name": "one", "node": "a", "status": "running", "maxmem": 4 * G, "tags": "tier-0"},
        {"type": "qemu", "vmid": 3, "name": "three", "node": "c", "status": "running", "maxmem": 2 * G, "tags": "tier-3"},
        {"type": "qemu", "vmid": 4, "name": "four", "node": "c", "status": "running", "maxmem": 4 * G, "tags": ""}]


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lines = []

    def tearDown(self):
        self.tmp.cleanup()

    def guard(self, b):
        return tg.Guard(b, self.tmp.name, self.lines.append)

    def test_unknown_is_never_acted_on(self):
        b = FakeBackend()
        cluster(b, fence=False)
        g = self.guard(b)
        g.poll()
        self.assertEqual(b.writes, [])
        self.assertEqual(g.m.fence_active, 0)

    def test_fence_holds_tier3_once_and_records_it(self):
        b = FakeBackend()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        g.save()
        self.assertEqual(b.writes, [("vm:3", "stopped", "tierguard: held 2025-12-06T05:46:40Z, node c fenced, tier 3", False)])
        held = json.loads((Path(self.tmp.name) / "held.json").read_text())["held"]
        self.assertEqual(held["vm:3"]["prev_comment"], "sandbox")
        self.assertEqual(held["vm:3"]["prev_state"], "started")
        self.assertEqual(g.m.held, 1)
        self.assertEqual(g.m.holds, 1)
        self.assertTrue(any(ln.startswith("hold: vm:3 (three, tier 3, 2 GiB) node c fenced") for ln in self.lines))
        self.assertTrue(any(ln.startswith("decide: vm:4 (four, tier 1 untagged, 4 GiB)") for ln in self.lines))
        # idempotent: the next polls write nothing (vm:3 is requested stopped now; decisions are kept)
        g2 = self.guard(b)
        g2.poll()
        g2.poll()
        self.assertEqual(len(b.writes), 1)

    def test_recovery_state_is_also_safe(self):
        b = FakeBackend()
        cluster(b, fence=True, vm3_state="recovery")
        b.ms["node_status"]["c"] = "unknown"  # after a successful fence the node is unknown again
        g = self.guard(b)
        g.poll()
        self.assertEqual([w[0] for w in b.writes], ["vm:3"])

    def test_only_the_master_acts(self):
        b = FakeBackend(node="b")
        cluster(b, fence=True, master="a")
        g = self.guard(b)
        g.poll()
        self.assertEqual(b.writes, [])
        self.assertEqual(g.m.is_master, 0)
        self.assertEqual(g.m.fence_active, 2)

    def test_master_change_is_logged_once(self):
        b = FakeBackend(node="a")
        cluster(b, fence=False, master="a")
        g = self.guard(b)
        g.poll()
        g.poll()
        g.save()
        self.assertEqual([ln for ln in self.lines if ln.startswith("master:")], ["master: a is the CRM master now: this copy acts"])
        b.ms["master_node"] = "b"
        g2 = self.guard(b)  # a restart keeps the last value (held.json)
        g2.poll()
        self.assertEqual([ln for ln in self.lines if ln.startswith("master:")][-1], "master: a is not the CRM master (b): this copy only watches")

    def test_no_quorum_no_decision_no_write(self):
        b = FakeBackend()
        cluster(b, fence=True)
        b.q = False
        g = self.guard(b)
        g.poll()
        self.assertEqual(b.writes, [])
        self.assertEqual((g.m.quorate, g.m.is_master), (0, 0))

    def test_dry_run_changes_nothing(self):
        b = FakeBackend(dry_run=True)
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        g.save()
        self.assertEqual(b.writes, [])
        self.assertFalse((Path(self.tmp.name) / "held.json").exists())
        self.assertTrue(any(ln.startswith("DRY-RUN would hold: vm:3") for ln in self.lines))
        self.assertEqual(g.m.dry_run, 1)

    def test_failed_write_is_counted_and_retried(self):
        b = FakeBackend()
        cluster(b, fence=True)
        b.fail = True
        g = self.guard(b)
        g.poll()
        self.assertEqual(g.m.errors, 1)
        self.assertNotIn("vm:3", g.state["held"])
        b.fail = False
        g.poll()
        self.assertEqual([w[0] for w in b.writes], ["vm:3"])

    def test_release_restores_the_comment(self):
        b = FakeBackend()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        # the failure is over; somebody starts vm:3 again (overvisor's Start: requested state started)
        cluster(b, fence=False)
        b.ms["node_status"]["c"] = "unknown"
        b.ha["vm:3"] = {"state": "started", "comment": "tierguard: held 2025-12-06T05:46:40Z, node c fenced, tier 3"}
        g.poll()
        self.assertEqual(b.writes[-1], ("vm:3", None, "sandbox", False))
        self.assertEqual(g.state["held"], {})
        self.assertTrue(any(ln.startswith("released: vm:3") for ln in self.lines))

    def test_release_without_previous_comment_deletes_it_and_leaves_an_edited_comment(self):
        b = FakeBackend()
        cluster(b, fence=True)
        b.ha["vm:3"]["comment"] = None
        g = self.guard(b)
        g.poll()
        b.ha["vm:3"]["state"] = "started"
        g.poll()
        self.assertEqual(b.writes[-1], ("vm:3", None, None, True))
        # an admin changed the comment meanwhile: it is not overwritten
        b2 = FakeBackend()
        cluster(b2, fence=True)
        g2 = tg.Guard(b2, tempfile.mkdtemp(dir=self.tmp.name), self.lines.append)
        g2.poll()
        b2.ha["vm:3"] = {"state": "started", "comment": "mine now"}
        g2.poll()
        self.assertEqual(len(b2.writes), 1)

    def test_still_held_is_kept(self):
        b = FakeBackend()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        cluster(b, fence=False)
        b.ha["vm:3"]["state"] = "stopped"
        g.poll()
        self.assertIn("vm:3", g.state["held"])

    def test_never_touches_guests_it_did_not_hold(self):
        b = FakeBackend()
        cluster(b, fence=True)
        b.ha["vm:1"] = {"state": "stopped", "comment": "tierguard: held 2020-01-01T00:00:00Z, node x fenced, tier 3"}
        g = self.guard(b)
        g.poll()
        b.ha["vm:1"]["state"] = "started"
        g.poll()
        self.assertEqual([w[0] for w in b.writes], ["vm:3"])

    def test_late_recovery_of_tier3_is_counted_not_stopped(self):
        b = FakeBackend()
        cluster(b, fence=False)
        g = self.guard(b)
        g.poll()  # a, master, sees vm:3 started on c (c unknown)
        # the CRM fenced c and recovered both in one round (the failed node was the old master): never saw fence
        b.ms["service_status"]["vm:3"] = {"state": "started", "node": "b"}
        b.ms["service_status"]["vm:4"] = {"state": "started", "node": "a"}
        for r in b.res:
            if r.get("vmid") == 3:
                r["node"] = "b"
            if r.get("vmid") == 4:
                r["node"] = "a"
        g.poll()
        self.assertEqual(b.writes, [])
        self.assertEqual(g.m.late_recoveries, 1)
        self.assertTrue(any(ln.startswith("late: vm:3 (three, tier 3) recovered from c to b") for ln in self.lines))
        self.assertTrue(any(ln.startswith("recovered: vm:4 (four, tier 1 untagged) recovered from c to a") for ln in self.lines))

    def test_migration_is_not_late(self):
        b = FakeBackend()
        cluster(b, fence=False)
        b.ms["node_status"]["c"] = "online"
        g = self.guard(b)
        g.poll()
        b.ms["service_status"]["vm:3"] = {"state": "started", "node": "b"}
        g.poll()
        self.assertEqual(g.m.late_recoveries, 0)

    def test_overcommit_metric(self):
        b = FakeBackend()
        cluster(b, fence=False)
        b.res[0]["maxmem"] = 5 * G  # a: 4 GiB guest + 2 GiB reserve > 5
        g = self.guard(b)
        g.poll()
        self.assertEqual(g.m.overcommitted_nodes, 1)
        self.assertTrue(any(ln.startswith("overcommitted: a short by 1 GiB") for ln in self.lines))

    def test_tier0_unplaceable_metric(self):
        b = FakeBackend()
        cluster(b, fence=True)
        four = next(r for r in b.res if r.get("vmid") == 4)
        four["tags"], four["maxmem"] = "tier-0", 40 * G
        g = self.guard(b)
        g.poll()
        self.assertEqual(g.m.tier0_unplaceable, 1)
        self.assertTrue(any(ln.startswith("ALERT: vm:4 (four, tier 0, 40 GiB)") for ln in self.lines))
        self.assertNotIn("vm:4", [w[0] for w in b.writes])

    def test_metrics_text(self):
        m = tg.Metrics(last_poll=1.5, is_master=1, held=2)
        t = m.text()
        self.assertIn("tierguard_is_master 1\n", t)
        self.assertIn("tierguard_held_guests 2\n", t)
        self.assertIn("tierguard_last_poll_timestamp_seconds 1.500\n", t)
        self.assertIn("# TYPE tierguard_late_recoveries_total counter", t)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "tierguard.prom")
            tg.write_metrics(p, m)
            self.assertEqual(Path(p).read_text(), t)
            tg.write_metrics(os.path.join(d, "missing", "x.prom"), m)  # no textfile dir: silently off

    def test_counters_survive_a_restart(self):
        b = FakeBackend()
        cluster(b, fence=True)
        g = self.guard(b)
        g.poll()
        g.save()
        self.assertEqual(self.guard(b).m.holds, 1)


class SimStep(unittest.TestCase):
    def test_sim_step_round_trip(self):
        import io
        import contextlib
        snap = {"time": 100, "quorate": True,
                "manager_status": {"master_node": "node1", "timestamp": 95,  # fresh (review F2)
                                   "node_status": {"node1": "online", "node2": "fence"},
                                   "service_status": {"vm:5": {"state": "fence", "node": "node2"}}},
                "ha_resources": {"vm:5": {"state": "started"}}, "rules_cfg": "",
                "cluster_resources": [{"type": "node", "node": "node1", "status": "online", "maxmem": 8 * G, "mem": 0},
                                      {"type": "qemu", "vmid": 5, "name": "five", "node": "node2", "status": "running",
                                       "maxmem": G, "tags": "tier-3"}]}
        with tempfile.TemporaryDirectory() as d:
            out = io.StringIO()
            old = sys.stdin
            sys.stdin = io.StringIO(json.dumps(snap))
            try:
                with contextlib.redirect_stdout(out):
                    tg.main(["sim-step", "--node", "node1", "--state-dir", d])
            finally:
                sys.stdin = old
            res = json.loads(out.getvalue())
        self.assertEqual(res["actions"], [{"sid": "vm:5", "state": "stopped", "delete_comment": False,
                                           "comment": "tierguard: held 1970-01-01T00:01:40Z, node node2 fenced, tier 3"}])


if __name__ == "__main__":
    unittest.main()
