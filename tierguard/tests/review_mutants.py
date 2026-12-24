#!/usr/bin/python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mutation run against tierguard.py: do the tests notice a broken line? (A tool, not a test module.)

Each mutant is one exact text replacement in a copy of tierguard/. For each: the unit tests
(python3 -m unittest discover -s tests) and every simulator scenario (sim/run.sh with SKIP_UPSTREAM=1) run on the copy.
A mutant is killed when either fails. Reported twice: against the basic tests and scenarios (01-07), and with
all of them (R08-R14, test_tier01_review.py, test_review_fixes.py).

    python3 tierguard/tests/review_mutants.py SIM_WORKDIR OUTDIR [name ...]

SIM_WORKDIR: a directory where tierguard/sim/run.sh already cloned pve-ha-manager, pve-common and pve-cluster. Each
mutant runs in its own copy of it (OUTDIR/<name>/work), four at a time.
"""
import concurrent.futures as cf
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TG = os.path.dirname(HERE)

MUTANTS = [
    # (name, what it breaks, old, new)
    ("act-on-unknown", "act on a service whose node is only `unknown`",
     'if (st == "fence" and ns.get(node) == "fence") or st == "recovery":',
     'if (st == "fence" and ns.get(node) == "fence") or st == "recovery" or ns.get(node) == "unknown":'),
    ("skip-master-check", "every quorate copy acts",
     "is_master = quorate and fresh and master == self.b.node", "is_master = quorate and fresh"),
    ("skip-quorum-check", "a copy without quorum decides and writes",
     "quorate = b.quorate()\n", "quorate = True\n"),
    ("hold-tier0", "a tier-0 guest that does not fit is held",
     "if g.tier <= NEVER_HOLD:", "if False:"),
    ("hold-tier0-always", "tier 0 treated like tier 3",
     "if g.tier >= HOLD_ALWAYS:", "if g.tier >= HOLD_ALWAYS or g.tier == 0:"),
    ("forget-comment-ownership", "release restores the comment even if someone changed it",
     'ours = h is not None and h.get("comment") == e.get("comment")', "ours = h is not None"),
    ("release-while-still-held", "release runs while the guest is still requested stopped",
     'if h["state"] == "stopped":\n                continue', 'if False:\n                continue'),
    ("ignore-requested-state", "hold guests already requested stopped/disabled (overwrites their comment)",
     'if s in by_sid and s not in prior and by_sid[s].requested == "started"]',
     'if s in by_sid and s not in prior]'),
    ("ignore-requested-state-both", "as above, and the write-time recheck removed too",
     'if s in by_sid and s not in prior and by_sid[s].requested == "started"]',
     'if s in by_sid and s not in prior]'),
    ("dry-run-writes", "--dry-run writes holds",
     "if b.dry_run:\n                        self.log(f\"DRY-RUN", "if False:\n                        self.log(f\"DRY-RUN"),
    ("dry-run-release-writes", "--dry-run restores comments",
     "if ours and not b.dry_run:", "if ours:"),
    ("tier-case-sensitive", "Tier-0 / TIER-0 not recognised (untagged = tier 1, can be held)",
     "m = TIER_RE.match(str(t).strip().lower())", "m = TIER_RE.match(str(t).strip())"),
    ("two-tags-take-max", "tier-0;tier-3 counts as tier 3 (held)",
     "return (min(found), True) if found else (DEFAULT_TIER, False)",
     "return (max(found), True) if found else (DEFAULT_TIER, False)"),
    ("tier3-not-always-held", "tier 3 is restarted when it fits",
     "if g.tier >= HOLD_ALWAYS:", "if g.tier > HOLD_ALWAYS:"),
    ("no-reserve", "the 2 GiB per-node reserve is ignored",
     "alloc.get(n.name, 0.0) + reserve, n.mem_used", "alloc.get(n.name, 0.0), n.mem_used"),
    ("ignore-node-affinity", "strict node-affinity rules ignored",
     "        allowed &= group\n", "        pass\n"),
    ("ignore-keep-apart", "negative resource-affinity ignored",
     "g.sid in grp and any(where.get(o) == n for o in grp if o != g.sid) for grp in rules.apart)}",
     "False for grp in rules.apart)}"),
    ("no-retry-after-error", "a failed hold is never retried",
     "            del decisions[d.sid]\n            self.log(f\"error: hold {d.sid} failed",
     "            self.log(f\"error: hold {d.sid} failed"),
    ("maintenance-is-survivor", "a node in maintenance counts as a survivor",
     'online=ns.get(r["node"]) == "online" and', 'online=ns.get(r["node"]) in ("online", "maintenance") and'),
    ("recovery-not-acted", "only `fence`, not `recovery`",
     'or st == "recovery":', ':'),
    ("forget-prior-decisions", "re-plan every poll from scratch",
     "out = plan(nodes, guests, fenced, rules, prior=decisions)",
     "out = plan(nodes, guests, fenced, rules, prior={})"),
    # --- review fixes: one mutant per fix, each undoing it
    ("F1-no-write-recheck", "the hold is written from the poll's first read (no re-read before the write)",
     "        why, h, digest = self.recheck_hold(d)\n",
     "        why, digest = None, None\n        h = self._ha_config()[0].get(d.sid) or {}\n"),
    ("F1-recheck-ignores-crm-state", "the re-read checks master and requested state but not fence/recovery",
     "        if now_fenced.get(d.sid) != d.node:\n", "        if False:\n"),
    ("F1-recheck-ignores-master", "the re-read does not check that this node is still the master",
     "        if not v.is_master:\n            return f\"this node may no longer act",
     "        if False:\n            return f\"this node may no longer act"),
    ("F1-no-digest", "the hold is written without --digest",
     'b.set_resource(d.sid, state="stopped", comment=comment, digest=digest)',
     'b.set_resource(d.sid, state="stopped", comment=comment)'),
    ("F2-ignore-status-age", "a manager_status of any age is acted on",
     "fresh = age is not None and abs(age) <= self.max_status_age", "fresh = True"),
    ("F3-no-write-ahead", "held.json is written only after the poll (as before the fix)",
     "            self.save()  # write-ahead", "            pass  # write-ahead"),
    ("F3-no-fsync", "held.json is not fsynced",
     "                os.fsync(f.fileno())\n", "                pass\n"),
    ("F3-pending-trusted", "a write-ahead record is kept even if its hold never reached resources.cfg",
     "                if not ours:\n                    self.log(f\"reconcile:", "                if False:\n                    self.log(f\"reconcile:"),
    ("F6-release-without-recheck", "the comment restore is not re-read and carries no digest",
     "                why, digest = self.recheck_release(sid, e)\n", "                why, digest = None, None\n"),
    ("F7-late-on-planned-shutdown", "a planned shutdown is counted as late",
     'if would_hold and (modes.get(old[1]) or self.lrm_mode(old[1])) == "shutdown":', "if False:"),
    ("F9-enforce-by-default", "`run` without flags enforces",
     "    r.set_defaults(dry_run=True)\n", "    r.set_defaults(dry_run=False)\n"),
    ("F9-ignore-defaults-file", "a missing or malformed /etc/default/tierguard does not force dry run",
     "    dry_run = a.dry_run or bool(bad)\n", "    dry_run = a.dry_run\n"),
]
# the second ignore-requested-state mutant also removes the write-time recheck
EXTRA = {"ignore-requested-state-both": [('if g is None or g.requested != "started" or d.sid not in fenced:',
                                          "if g is None or d.sid not in fenced:"),
                                         # review fixes: the re-read before the write checks it too
                                         ('        if h.get("state") != "started":\n            return f"it is requested',
                                          '        if False:\n            return f"it is requested')],
         # review fixes: the restore's re-read checks these too; the mutants remove both checks
         "forget-comment-ownership": [('        if h.get("comment") != entry.get("comment"):\n',
                                       "        if False:\n")],
         "release-while-still-held": [('        if h.get("state") == "stopped":\n            return "it is requested stopped again"',
                                       '        if False:\n            return "it is requested stopped again"')],
         "skip-master-check": []}


def run(name, old, new, simwork, outdir):
    d = os.path.join(outdir, name)
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(TG, os.path.join(d, "tierguard"), ignore=shutil.ignore_patterns("status", "__pycache__"))
    p = os.path.join(d, "tierguard", "tierguard.py")
    src = open(p).read()
    for o, n in [(old, new)] + EXTRA.get(name, []):
        if src.count(o) != 1:
            return {"name": name, "error": f"pattern found {src.count(o)} times: {o!r}"}
        src = src.replace(o, n)
    open(p, "w").write(src)
    tdir = os.path.join(d, "tierguard", "tests")
    # the basic unit tests, then the others
    u = subprocess.run([sys.executable, "-m", "unittest", "test_tierguard", "test_install"], cwd=tdir,
                       capture_output=True, text=True)
    unit_failed = [ln for ln in u.stderr.splitlines() if ln.startswith(("FAIL:", "ERROR:"))]
    rv = subprocess.run([sys.executable, "-m", "unittest", "test_tier01_review", "test_review_fixes"], cwd=tdir,
                        capture_output=True, text=True)
    review_failed = [ln for ln in rv.stderr.splitlines() if ln.startswith(("FAIL:", "ERROR:"))]
    work = os.path.join(d, "work")
    shutil.copytree(simwork, work, symlinks=True)
    s = subprocess.run(["bash", os.path.join(d, "tierguard", "sim", "run.sh"), work], capture_output=True, text=True,
                       env={**os.environ, "SKIP_UPSTREAM": "1"})
    scen_failed = [ln.split()[1] for ln in s.stdout.splitlines() if ln.startswith("FAIL ")]
    shutil.rmtree(work, ignore_errors=True)
    return {"name": name, "unit_rc": u.returncode, "unit_failed": unit_failed, "review_failed": review_failed,
            "sim_rc": s.returncode,
            "scenarios_failed": scen_failed, "sim_tail": s.stdout.splitlines()[-1:] + s.stderr.splitlines()[-3:]}


def main():
    simwork, outdir = sys.argv[1], sys.argv[2]
    want = set(sys.argv[3:])
    os.makedirs(outdir, exist_ok=True)
    todo = [m for m in MUTANTS if not want or m[0] in want]
    with cf.ThreadPoolExecutor(4) as ex:
        futs = [ex.submit(run, n, o, w, simwork, outdir) for n, _why, o, w in todo]
        res = [f.result() for f in futs]
    why = {m[0]: m[1] for m in MUTANTS}
    for r in res:
        r["breaks"] = why[r["name"]]
        if "error" in r:
            r["verdict"] = "ERROR"
        else:
            basic_scen = [x for x in r["scenarios_failed"] if x[:1].isdigit()]  # 01-07 (not R*, F*)
            r["basic_verdict"] = "killed" if (r["unit_rc"] or basic_scen) else "SURVIVED"
            r["verdict"] = "killed" if (r["unit_rc"] or r["scenarios_failed"] or r["review_failed"]) else "SURVIVED"
        print(f"basic:{r.get('basic_verdict', 'ERROR'):9} all:{r['verdict']:9} {r['name']:28} "
              f"unit:{len(r.get('unit_failed', []))} other-unit:{len(r.get('review_failed', []))} "
              f"scenarios:{','.join(r.get('scenarios_failed', [])) or '-'}  {r.get('error', '')}")
    with open(os.path.join(outdir, "mutants.json"), "w") as f:
        json.dump(res, f, indent=1)


if __name__ == "__main__":
    main()
