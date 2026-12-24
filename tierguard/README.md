# tierguard

Failover priority tiers for Proxmox VE HA. Proxmox HA has no admission control: when a node is fenced, every HA guest
requested `started` is recovered to a survivor and started, however full the survivors are. tierguard decides, while
the CRM is fencing a node, which of its guests fit on the survivors, in tier order, and sets the requested state of the
rest to `stopped`. HA then recovers those to a survivor (the config moves) and leaves them off.

**It does this only with `--enforce`.** In dry run, the default, it only logs what it would do, and HA restarts every guest
("Modes" below).

| Tag | After a node failure, with `--enforce` |
|---|---|
| `tier-0` | always restarted; never held (if it does not fit: log, metric `tierguard_tier0_unplaceable`, alert) |
| `tier-1` (also: an HA guest with no tier tag, "untagged") | restarted if it fits |
| `tier-2` | restarted if it fits after tiers 0 and 1 |
| `tier-3` | never restarted by HA after a failure: held |

Placement model (pure function `plan()`, tested in `tests/test_tierguard.py`): survivors are the nodes the CRM has
`online` (not maintenance, unknown, fence); free memory per survivor = total − max(configured memory of its running or
requested-started guests + 2 GiB, memory used now); the fenced node's guests requested `started` go in tier order,
largest first within a tier, onto the allowed survivor with the most free memory. Allowed = strict node-affinity (the
highest-priority group that has a survivor, as HA chooses) and negative resource affinity (keep apart). tierguard's
placement is only a capacity model: the CRM still picks the node itself.

## Safety boundary

tierguard acts on a service only while the CRM has it in service state `fence` on a node whose node state is `fence`,
or in `recovery`. Never on `unknown`: a node can come back from `unknown`, and if the guest's requested state had been
set to `stopped`, the CRM would send `request_stop` and that node's LRM would stop the running guest. From `fence`
there is no way back: pve-ha-manager keeps the node in `fence` until the CRM holds the node's agent lock, and an LRM
whose node or services are in `fence` drops its lock and lets the watchdog reset the node. Source lines and simulator
runs: the comments in `tierguard.py` and `sim/results/`.

## What it covers, and what it does not (review F4, F7)

- **Covered: a node that fails while it is NOT the CRM master.** The CRM puts it in `fence` for about 80 s before it
  recovers its guests (simulator and upstream logs), and tierguard on the master holds in that window.
- **Not covered: the failure of the CRM master's own node.** The new master is elected only after the old master's
  lock expires; by then the failed node's agent lock has expired too, so the new master fences and recovers in one
  round. There is no `fence` window, so **tierguard holds nothing for that node**: every guest on it is restarted as
  without tierguard. tierguard on the new master then logs `late:` and counts `tierguard_late_recoveries_total` for a
  tier-3 guest (or one recovered onto an overcommitted survivor); it does not stop it. The CRM master is
  not chosen: it moves when the master node reboots, is upgraded or its CRM restarts, to whichever CRM takes the lock first. So which node is unprotected changes over time; check
  `ha-manager status` (`master` line) or the metric `tierguard_is_master`.
- **Not covered: planned shutdowns.** With the default `shutdown_policy` (conditional) a shutdown fails over: the LRM
  stops its guests and releases its lock, and the CRM recovers in one round (no window). tierguard sees that the
  node's LRM was in `shutdown` mode (its `/etc/pve/nodes/<node>/lrm_status`, LRM.pm:150-152) and logs `planned:` and
  counts `tierguard_planned_shutdown_recoveries_total` instead of `late:`. **Put a node in maintenance mode before a
  planned shutdown** (`ha-manager crm-command node-maintenance enable <node>`): its guests migrate away first. A reboot
  under the default policy freezes the guests and moves nothing.

Expected benefit, honestly: in a cluster of N nodes, tierguard holds for a failure of any of the N-1 nodes that are not
the CRM master at that moment. For the master's node it only reports. It never stops a running guest.

## How a hold is made safe (review F1, F2, F3, F6)

- Only the copy on the CRM master (`master_node` in `/etc/pve/ha/manager_status`) decides, only in the quorate
  partition, and only when manager_status is fresh: its `timestamp` (written by the CRM every round) is less than
  `--max-status-age` (30 s) old. A stale file is an error (`tierguard_errors_total`, `tierguard_manager_status_stale`)
  and nothing is done.
- **Immediately before every write** it reads quorum, manager_status and resources.cfg again. It writes only if this
  node is still the CRM master (fresh, quorate), the service is still `fence` on a `fence` node or `recovery` from the
  same node, and it is still requested `started`. Otherwise it logs `skip:` and counts `tierguard_recheck_skips_total`.
  The write passes `--digest` with the digest of the resources.cfg just read, so a change to resources.cfg in between
  makes the write fail instead of overwriting it. (The digest does not cover the CRM's recovery itself, which moves
  the guest's config file, not resources.cfg; the remaining gap is the run time of `ha-manager set`, about a second,
  instead of a whole poll including pvesh.)
- A hold is `ha-manager set <sid> --state stopped --comment "tierguard: held <UTC>, node <n> fenced, tier <t>" --digest …`.
  Before it runs, the intent and the previous state and comment are written to `/var/lib/tierguard/held.json`
  (fsync of the file and its directory). On every poll, and so at start, held.json is reconciled with resources.cfg:
  a recorded hold whose comment is not in resources.cfg never landed and is dropped; one whose comment is there is
  kept. A crash at any point loses nothing.
- When a held guest is started again (Overvisor's Start in "Held after failure", or `ha-manager set <sid> --state
  started`), the copy that held it restores the previous comment (master or not), through the same re-read and
  `--digest` check: only while quorate, only if the guest is still requested something other than `stopped` and still
  carries tierguard's comment. If that node is down, the comment stays until it is back: harmless, the guest runs and
  the held list shows only guests requested `stopped`.
- It never starts anything and never touches a guest it did not hold. Every copy logs `master: …` once when it becomes
  or stops being the CRM master.

## Modes (review F9)

**Dry run is the default.** Only `tierguard.py run --enforce` writes. The unit passes `$TIERGUARD_ARGS` from
`/etc/default/tierguard` (written by `install.sh`). If that file is missing or malformed (not exactly one
`TIERGUARD_ARGS="…"` line, flags that do not parse, neither or both of `--enforce`/`--dry-run`, or a mode that differs
from the command line), tierguard runs in dry run, logs `WARNING: CONFIG INVALID: …` at start and sets
`tierguard_config_valid 0`.

## Files

- `tierguard.py`: the service (Python 3 standard library), `run [--enforce]`, `status`, `sim-step`
- `tierguard.service` (hardened: `ProtectSystem=strict`, writable only `/var/lib/tierguard`, `/etc/pve` and the
  textfile dir via `install.sh`'s drop-in; `CapabilityBoundingSet`, `RestrictAddressFamilies=AF_UNIX`,
  `ProtectKernel*`), `install.sh` (`--dry-run`, `--enforce`, `--check [--expect MODE]`, `--uninstall [--force]`:
  refuses while held.json lists guests and prints the start and comment-restore commands)
- `tests/`: unit tests (`python3 -m unittest discover -s tierguard/tests`) and the install script's test
- `sim/`: the scenarios run in pve-ha-manager 5.2.8's own simulator (`sim/run.sh`), their results in `sim/results/`

## Metrics (node_exporter textfile collector)

`tierguard_last_poll_timestamp_seconds`, `tierguard_is_master`, `tierguard_quorate`, `tierguard_held_guests`,
`tierguard_tier0_unplaceable`, `tierguard_fence_active`, `tierguard_overcommitted_nodes`,
`tierguard_late_recoveries_total`, `tierguard_holds_total`, `tierguard_errors_total`, `tierguard_dry_run`,
`tierguard_manager_status_age_seconds`, `tierguard_manager_status_stale`, `tierguard_recheck_skips_total`,
`tierguard_planned_shutdown_recoveries_total`, `tierguard_config_valid`, `tierguard_info{version}`. Suggested alert rules:
docs/DEPLOY.md §20.5.
