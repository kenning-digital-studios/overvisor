# overvisor-api

The backend of Overvisor. Reads since LIVE-01, writes since ACT-01. It holds the two Proxmox API tokens, so the
browser never does, and it answers a fixed list of routes. Each read route maps to one `FleetReader` method of the
front end (`src/data/types.js`); each write route to one function of `src/data/ops.js`. It is not a Proxmox proxy: no
client path or query string is ever forwarded.

```
browser ─▶ host nginx ─▶ oauth2-proxy ─▶ app nginx /api/ ─▶ overvisor-api:8000 ─▶ Proxmox :8006
                         ID token in              172.31.255.3            172.31.255.4         reads:  overvisor@pve!console
                         Authorization                                                       writes: overvisor-ops@pve!console
                                     172.31.255.2
```

## Sign-in and roles (ACT-01)

oauth2-proxy passes the **ID token** as `Authorization: Bearer …` (`pass_authorization_header`), and the app
nginx forwards it on `/api/` only. The API checks it on every request except `/healthz`. With Entra (`OVERVISOR_SIGNIN=entra`, the default):

- RS256 signature against Entra's keys (`https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys`, cached 1 h,
  fetched again for an unknown `kid`). At most one fetch attempt per 60 s, failed or not. While fetching fails, the
  cached keys stay in use for up to 24 h after the last successful fetch; after that every token is 401 "signing keys
  unavailable" until Entra answers again;
- `iss` = `https://login.microsoftonline.com/<tenant>/v2.0`, `aud` = the app's client id, `exp` and `nbf` with 60 s
  leeway; `oid` must be present.

Missing or invalid → **401** `{"error":"unauthenticated","detail":<reason>}` for every route. Identity comes from the
token (`oid`, `preferred_username`, `name`, `groups`), never from `X-Forwarded-Email`, which nginx no longer forwards.

Roles come from the `groups` claim: **viewer** = `OVERVISOR_VIEW_GROUP` (overvisor-users), **admin** =
`OVERVISOR_ADMIN_GROUP` (overvisor-admins). Reads need a role (403 "Needs overvisor-users" otherwise); `/me`
needs only a valid token; writes need admin. A token with `_claim_names` (group overage, more than 200 groups) has
no groups: the API logs one warning and does not call Graph.

ID tokens live about an hour. oauth2-proxy has a refresh token (scope `offline_access`) and renews the session every 50
minutes (`cookie_refresh`). When it cannot, the API answers 401 "token expired" and the UI offers **Sign in again** (`/oauth2/start?rd=<page>`), which goes through
the provider silently while its session lasts.

**Another OpenID Connect provider** (OIDC-01, `OVERVISOR_SIGNIN=oidc`): the keys come from the issuer's discovery document (https, no
redirects, the same issuer in it, at most 256 KB and 10 s), cached the same way; RS256, PS256 or ES256, as the key allows; the id is
`sub`. Roles come from two group names, compared exactly, or from a list of addresses that count only with `email_verified`. Then `/me` has
`email_claim` (`verified`, `accepted`, `not stated`, `unverified`, `missing`) instead of `groups_claim`. The list is read for every token. When the
provider has a sign-out address, `/me` gives `sign_out`: `/api/v1/sign-out`, which deletes our session cookies and goes there. `/me` says in
`no_role` why somebody has none. Audit lines carry the issuer as `iss`; older lines have none.

## Clusters (CLU-01)

The API serves one or more Proxmox clusters, listed in `/etc/overvisor/clusters.json` (`OVERVISOR_CLUSTERS_FILE`,
mounted read-only; format and checks in `app/clusters.py`). Without the file (compose mounts `/dev/null` by default)
there is one cluster, named by `OVERVISOR_CLUSTER_ID`, built from the `PVE_*` variables.

- Every route below lives under **`/api/v1/clusters/{cid}/…`** (`/api/v1/clusters/acme-lab/vms/node2/218`). Each cluster
  has its own endpoints and failover, CA, read and ops tokens, caches, single-flight, rate limits, guest-agent cache and
  jobs file (`jobs-<cid>.json`; the default cluster keeps `jobs.json`). A request is only ever sent with the token of
  the cluster in its path, to that cluster's endpoints (`tests/test_clu01.py` pairs every upstream request's token with
  its endpoint).
- **Deprecated**: the old un-prefixed routes (`/api/v1/vms/…`, `/api/v1/cluster/resources`, …) are aliases for the
  default cluster (the first entry). The UI no longer uses them; they stay, tested, until the next breaking change.
- An unknown `cid` answers 404 `unknown_cluster`; a cluster whose token or CA file cannot be read at start answers 503
  `cluster_misconfigured` (the others still work); a second entry for the same Proxmox cluster (same `cluster-id` in
  `/cluster/status`, checked on start) answers 409 `duplicate_cluster` and is logged.
- A cluster without `ops_*` is read-only: writes answer 503 `writes_not_configured` with
  `"Read-only: no ops token for <cid> in clusters.json"`, and `/me` says so in `writes_reason`.
- Audit lines and access-log lines carry `cluster`. `/audit` and `/activity` of a cluster show its own lines (lines
  from before CLU-01, without the field, belong to the default cluster).
- Alerts: a non-default cluster shows only the alerts whose target matches one of its nodes or guests; the rest
  belong to the default cluster.

| Route | What | Cache |
|---|---|---|
| `GET /api/v1/clusters` | The registry and a live summary per cluster: `{data: [{id, name, site, default, state (ok\|misconfigured\|duplicate), reachable, writes, writes_reason, error, summary: {quorate, nodes, guests, cpu, memory, storage, alerts, versions, balance: {state, colour, detail}}}], default, attention, order}`. `attention` is the ids sorted by attention needed (unreachable/misconfigured/duplicate, no quorum, alerts, N+1 failing, balance). The default cluster's summary has 8 s; the others have **2 s in all** (re-review R5): one that has not answered by then is shown from its last summary (`slow: true`, `summary.stale: true`) or, with none yet, as `reachable: null, error: "slow", pending: true`, and its summary goes on in the background (8 s; an unreachable answer holds it "unreachable" for 30 s). Non-default rows carry `duplicate_check` (`done` \| `pending`, with `duplicate_check_detail`; re-review R3), the default `n/a` | the summary's parts (5–60 s) |
| `GET /api/v1/clusters/{cid}/cluster/overview` | The cluster view: quorum, versions (`mixed`), CRS mode and options, HA master, aggregates (nodes, CPU weighted by cores, memory, storage: shared once, local per node, PBS separately; guests running/stopped/templates/HA/HA errors), alerts, late backups (the Backups page's own count, below), the nodes table, and the balance state below | 30 s |
| `GET /api/v1/clusters/{cid}/cluster/rrd?timeframe=hour\|day\|week` | Every online node's `rrddata`, combined per time bucket: `{cluster: [{time, cpu (weighted by cores), cpu_used, cores, mem, memused, memtotal, nodes}], nodes: {<node>: [{time, cpu, mem, load, …}]}}` | 60 s (hour), 300 s |
| `GET /api/v1/clusters/{cid}/cluster/backup-copies` | Where every guest's backups are, from Proxmox Backup Server: the places, the state of each copy, the server's jobs. Any signed-in user | jobs 30 s, lists of snapshots 120 s |
| `GET /api/v1/clusters/{cid}/cluster/backups` | The Backups page: every guest's backups, the backup jobs with their last run, backups of deleted guests (below). Any signed-in user | 30 s; the backup listing 300 s, shared with the overview |

**Balance** (`app/balancestate.py`): what Proxmox's own balancer (CRS) is doing, never a rating of ours. `balance` in the
overview is Balanced, Rebalancing, Uneven or Unknown, from the HA manager's imbalance figure and the CRS threshold,
margin and hold duration; Uneven comes with the reasons and what would fix them.

**Backups** (`app/backupview.py`, BKP-01, BKP-05), read only:

    { known, why, hours,                       known: false = the backups could not be listed; then late, count and last say nothing
      guests:  [{ vmid, name, node, type, template, count, late, last, jobs: [job id], covered: bool|null,
                  late_why: text|null, late_job: job id|null, due: epoch|null }],
      deleted: [{ vmid, name|null, count, last, node, storage }],          kept backups of guests that no longer exist
      jobs:    [{ id, comment, enabled, schedule, next_run, storage, mode, all, pool, node, exclude, guests: [vmid],
                  last: { state: ok|failed|running|unknown, started, ended, upid, why } }],
      jobs_known, jobs_why, errors: [{ storage, error }] }
    last of a guest: null or { ctime, size, verified: ok|failed|null, encrypted, volid, location }

- **Late** (`lateness` in `app/clusterview.py`): a guest is late when a run of an enabled job that selects it passed it by. One such job is enough:
  - the job's last run has ended, well or not, and the guest has no backup since that run started; or
  - a run was due more than 15 minutes ago and did not start, and the guest has no backup since then. A backup made by hand stands for
    that run, but not for the next one that was due.
  A backup up to 10 minutes older than the run counts, because clocks differ.
  `due` is when that run started or was due, `late_job` is the job's id, and `late_why` says what happened, without the job's name; of several, the
  earliest. When not every backup storage could be read, or not every part of the run is known, `late_why` says that no backup *was found*.
  A run that is known to have failed is said to have failed without a backup of the guest only if the guest's own node answered: else its part may still go on.
- **A run that is not known in full**: when a node could not be asked, its history was cut or how a part ended is not recorded, the run still counts if its start
  and end are known, and the fallback counts too, for all guests of the job. The same holds when a later run may be the job's. The job's `last` is "unknown" all
  the same, or "failed" when a part is known to have failed.
- **While a run goes on** it says nothing new: the job is judged by its run before it, if the task history has that run and it has ended, and by the runs
  that were due between the two. A backup task that waits for another one does not name its job yet; if it can be this job's, the run counts as going
  on. When a run still goes on 15 minutes after the job's next run was due, the fallback counts too. A later change of the schedule, or pausing the job and
  enabling it again, does not undo that. After a restart of the API nobody saw such a change: then the fallback counts also for a run that has gone on for more than
  36 hours and began at no time of the oldest schedule that the API knows. The run before is judged as it was before this one started, so the answer does not change with the start.
- **A changed schedule**: Proxmox counts a job's next run from the time its schedule or `enabled` was changed, and does not say when that was. So
  the API remembers, in memory, what it saw of each job. A due time from before a change that it saw is no missed run. `late_why` says "It was due at … and did
  not run" only if the job was already seen with this schedule at that time and every node could be asked, else "No run of this job was found since …". After a restart, a last run that did not
  begin at a time of the present schedule shows that the schedule was changed. Where a run may have been missed before a change, the fallback counts.
- **The fallback**: a guest is late when it has no backup from the last `hours` (36). It decides alone when no enabled job selects the guest, when the jobs
  could not be read, and when none of its jobs has a run with a known start and end. It counts on top of the rule when that holds for one of the guest's jobs, when
  a run is not known in full, or when it is not known whether a later run is missing. `late_why`, `late_job` and `due` are then null.
- A guest without any backup is "never backed up", not late: `late` is true, `last`, `late_why`, `late_job` and `due` are null. Templates are never late.
- The overview's `backups` is this page's own cached judgement: `{known, stale: [{vmid, name, node, last}], count, hours, why?}`. `stale` has every guest with `late` true.
- The envelope's `fetched_at` is the time of the backup listing, which is kept longer (300 s) than the answer. A finished backup, an
  upload or a deleted volume makes both be read again, and so does a job's run that ended after the listing was read.
- A backup dated more than 10 minutes in the future (a wrong clock) does not count for `late`, though it can be `last`. A PBS snapshot
  for which PBS gives no size (Proxmox then answers 1) is not finished or is broken: it is left out everywhere, also of the overview.
- `covered` is Proxmox's own answer (`cluster/backup-info/not-backed-up`); null when it could not be read (`jobs_why` says so).
  **Proxmox counts a disabled job as covering its guests.** Our `jobs` and `guests` lists do not, so `covered: true` with
  `jobs: []` means that only a disabled job names the guest. A disabled job has no `next_run` here, though Proxmox gives one.
- `last` of a job is its last **scheduled** run. A job starts one `vzdump` task per node, and neither the task nor its log names
  the job; the log's first lines hold the vzdump command with all of the job's options. A run is tied to a job only if those
  options, all of them, fit exactly one job. One failed node makes the run failed. "ok" needs every node accounted for; anything less is
  "unknown" with the reason: jobs with the same settings, a job changed since its run, a log that can't be read, a node
  that is offline or does not answer, a later scheduled run that fits no job and was for the same guests or for a pool without guests
  now, or a run that is not in the history any more. A known failure stays "failed" when such a later run exists, and names it.
- A job that fails before its task starts leaves no task. So Proxmox is asked when the run after the last one was due
  (`cluster/jobs/schedule-analyze`). If that is more than 15 minutes past and no run was found, or if a run may have been missed before a change of the schedule, "ok" becomes "unknown"; a failure stays
  "failed" and says it too. The same holds when the schedule cannot be checked, and for a disabled job.
  Proxmox reckons in the time zone of the node that answers: if the nodes' zones differ, a missing run is noticed some hours early or late.
- Runs are read from `nodes/{node}/tasks?typefilter=vzdump` of every online node: the newest 100 backup tasks, cached 30 s. Their
  logs (first 20 lines) are read newest first until the last run of every enabled job is found (and the run before it, while one goes on), at most 400; each log is read once.
  After three failed logs of a node, or one that no endpoint answers, its logs are not asked for again for 5 minutes.
- Proxmox drops old tasks, those that ended first. So each online node without a part of the run must still hold a task that ended
  before the run began; otherwise a failed part could be missing, and the state is "unknown". If its backup tasks do not show
  one, `nodes/{node}/tasks?source=archive&until=<start>&limit=20` asks for one of any type (read token, with each new answer, mostly one
  read per node).
- Two limits, in which "ok" can be wrong and nothing in Proxmox shows it: a job was changed and another job now has exactly its former
  settings; or a node on which a part of the run failed has left the cluster. The page says so under Jobs.
- The name of a deleted guest is taken from its backup's notes only when they are a plain name or fit a job's notes template.

**Backup copies** (`app/backupcopies.py`, `app/pbs.py`, BKP-02): see [its own section](#backup-copies-bkp-02).

**Failover** (`app/balance.py`, pure): the per-tier N+1 (would the guests of tiers 0 and 1 fit on the surviving nodes,
under the HA rules?) and the guests held after a failure.

| Route | What |
|---|---|
| `GET /api/v1/clusters/{cid}/cluster/balance/settings` | Proxmox CRS (`crs` of `/cluster/options`: each key's set/value/effective, unknown keys, digest, notes), the schema and the live imbalance; `can_edit_crs`, `why_not`. Any signed-in user |
| `PUT /api/v1/clusters/{cid}/cluster/balance/crs` | `{digest, mode?, auto_rebalance?, threshold?, margin?, hold_duration?, method?, rebalance_on_start?}`: the current value plus these changes (unknown keys kept), with the ops token (`PUT /cluster/options crs=…`, Sys.Modify on `/`); 409 `changed` when the digest is not the current value's. Admin, audited |

## Routes

CLU-01: the paths below are relative to `/api/v1/clusters/{cid}`; written here in their old (deprecated alias) form.

Every answer is `{"data": …, "fetched_at": <epoch s>, "stale": <bool>}`. `/meta` and `/healthz` are the exceptions.

| Route | Proxmox call(s) | Cache TTL |
|---|---|---|
| `GET /api/v1/cluster/resources` | `/cluster/resources` | 5 s |
| `GET /api/v1/cluster/status` | `/cluster/status` (also refreshes the list of valid node names) | 5 s |
| `GET /api/v1/cluster/ha/status` | `/cluster/ha/status/current` | 5 s |
| `GET /api/v1/cluster/ha/rules` | `/cluster/ha/rules` | 5 s |
| `GET /api/v1/nodes` | `/nodes`, reduced to `node status cpu maxcpu mem maxmem uptime` and sorted | 5 s |
| `GET /api/v1/storage/config` | `/storage` | 15 s |
| `GET /api/v1/nodes/{node}/storage` | `/nodes/{node}/storage` | 15 s |
| `GET /api/v1/vms/{node}/{vmid}` | `{qemu\|lxc}/{vmid}/config`, `status/current` and `snapshot` → `{config, status, snapshots}`; a container's answer also has `ct` ("Containers" below) | 10 s |
| `GET /api/v1/vms/{node}/{vmid}/rrd?timeframe=hour\|day\|week` | `…/rrddata?timeframe=…&cf=AVERAGE` | 30 s (hour), 300 s (day, week) |
| `GET /api/v1/live` | `/cluster/resources`, plus `status/current` and hour `rrddata` for every running guest, and `/nodes/{n}/status` and hour `rrddata` for every online node; shaped like `fixtures/acme-lab/metrics.json` | 30 s |
| `GET /api/v1/remotes` | none: `[]` until PDM | |
| `GET /api/v1/meta` | `/version` (60 s); `{version, ref, source_url, endpoint_in_use, pve_version, fetched_at, stale}`. `fetched_at` is the age of `/cluster/resources` | |
| `GET /api/v1/site` | none: the browser's part of `site.json` (name, time zone, `source_url`, tag meanings and colours, which addresses are never a VM's own, the usual template) and `default_cluster`. No sign-in ids, no alert address | |
| `GET /healthz` | none: `{"ok": true}`. Liveness only; `/api/v1/meta` is the deep check | |
| `GET /api/v1/me` | none: `{user, name, roles, writes, groups_claim or email_claim, no_role?, sign_out?, writes_reason?}` | |
| `GET /api/v1/sign-out` | none: deletes the session cookies and answers 302 to the provider's sign-out address (OIDC-01). Without a valid token, or (from the app's nginx) when the API is down: 302 to `/oauth2/sign_out`, which ends our session | |
| `GET /api/v1/tasks?since=` | `/cluster/tasks`, since (default now − 1 h, at most 7 days back); Overvisor's tasks first, with `overvisor: true` and `by` (the admin who started it, from the audit log) | 3 s |
| `GET /api/v1/tasks/{node}/{upid}` | `/nodes/{node}/tasks/{upid}/status`; a task that has just ended drops the cached guest data | |
| `GET /api/v1/tasks/{node}/{upid}/log?start=` | `…/log?start=&limit=500` → `[{n, t}]`. `(value hidden)` stands for a value and all that follows it: after a raw LXC option (`lxc.<name>`) or `env` with `:` or `=`, and after `unable to parse config:` or `unable to parse value of '<key>' -`, in every task and for everyone. The same holds for every other text of a task: `status`, `exitstatus`, `detail` of `/activity` and its CSV, a job step's `detail`, the reason on the Backups page, and Proxmox's text when it refuses a write: in the 502 answer (`detail` and `errors`), in the audit file and in `error` of `/audit`. An audit line from an earlier version keeps its text in the file; `/audit` and `/activity` hide the value when they read it, except where that version had taken out a line break or a colour code, so that `env` or `lxc.<name>` no longer begins a word | |
| `GET /api/v1/audit?limit=&before=` | none: the audit log, newest first (admin only) | |
| `GET /api/v1/vms/{node}/{vmid}/pending` | `{qemu\|lxc}/{vmid}/pending`; the values of `cipassword` and of a container's `env`, raw `lxc.*` entries and unknown options are never returned | 10 s |
| `GET /api/v1/nodes/{node}/storage?content=images\|iso\|…` | `/nodes/{node}/storage?content=` | 15 s |
| `GET /api/v1/nodes/{node}/storage/{storage}/isos` | `…/storage/{storage}/content?content=iso`; only well-formed `<storage>:iso/<file>.iso` volumes of that storage | 30 s |
| `GET /api/v1/nodes/{node}/capabilities/cpu\|cpu-flags\|machines` | `/nodes/{node}/capabilities/qemu/…` | 300 s |
| `GET /api/v1/nodes/{node}/bridges` | `/nodes/{node}/network?type=any_bridge`, reduced to `iface type active bridge_vlan_aware bridge_vids comments cidr`; only `bridge`/`OVSBridge` rows with a valid name | 60 s |
| `GET /api/v1/mappings/pci\|usb?node=` | `/cluster/mapping/{pci,usb}` (with `check-node` when `node` is given) | 60 s |
| `GET /api/v1/vms/{node}/{vmid}/ips` | UI-02: `qemu/{vmid}/agent/network-get-interfaces` (read token, its own 5 s timeout; an agent error never marks the endpoint bad) → `{interfaces: [{name, mac, ipv4: [{address, prefix}], ipv6: […]}], reason}`; loopback dropped, names and counts bounded; `reason` is `not configured`, `not running`, `timeout`, `not permitted`, `VM not running`, `template`, `unreachable` or `agent error` and never fails the request. A container: `lxc/{vmid}/interfaces`, the same shape; `reason` is `container not running`, `template`, `timeout`, `not permitted`, `unreachable` or `read error`; only `CT <id> not running` and `got timeout` in Proxmox's answer, or no answer within the 5 s, are the container's; any other error but 401 and 403 goes on to the next endpoint. `unreachable` is not cached | 60 s, single-flight |
| `GET /api/v1/ips` | UI-02: the same for every running VM and container of `cluster/resources`, at most 6 of these calls at a time; one row per guest `{vmid, node, interfaces, reason}`, a guest's failure is its reason | 60 s, single-flight |

## Containers (LXC-01)

The actions are under "Container actions" below. `GET /vms/{node}/{vmid}` answers for one with `{config, status, snapshots, ct}`:

- `config` is what runs now: it is read with `current=1`. Without that parameter Proxmox answers the config with the pending
  changes already applied; the API reads that one too, for the policy only.
- The values of `env` and of raw `lxc.*` entries can hold secrets. They are taken out before the answer is cached: `config` has
  neither key, `ct.env_names` and `ct.lxc_keys` have the names, and `/pending` says only `{key, set, pending_set}` for them.
- The value of an option that the policy (below) has no name for is not returned either: in `config` it is `null`, and in `/pending` it
  has the same short row. An option whose name cannot be read (other characters than letters, digits, `_`, `.` and `-`) is in neither;
  the policy's reason says that there is one. An unknown option whose name contains `token`, `key`, `secret` or `password` (the rule for every
  config, `app/redact.py`) is not in `config` at all, not even as `null`; the policy's reason names it.
- `/pending` leaves out the rows `digest`, `meta` and `parent`, which Proxmox lists for a container and which are not settings.
- `/pending` of a container has a field `digest` beside `data`: the digest of the config that the list was made from (Proxmox's row `digest`), `null` when Proxmox gave none. A VM's answer has no such field.
- `ct` (`app/lxcview.py`) is the running config, read into fields:

| Field | |
|---|---|
| `managed`, `blocks: [{code, key, text, pending}]` | the policy below; `text` says the fact and where to change it; `pending`: only the pending config has it |
| `unprivileged`, `nesting`, `features` | `features`: every other one that is on |
| `volumes: [{key, kind, storage, volume, mp, size, backup, ro, idmap, options}]` | `rootfs` and `mp[n]`. `kind` is `volume`, `bind` or `device`. `volume` is the part after `<storage>:`, or the whole path when there is no storage. `size` in bytes. `backup`: vzdump saves it (always for `rootfs`, never for a bind or device mount). `options`: the mount options, and every other property as `name=value` |
| `unused: [{key, storage, volume}]` | |
| `nets: [{key, name, bridge, hwaddr, ip, gw, ip6, gw6, tag, firewall, mtu, rate, link_down}]` | |
| `env_names`, `lxc_keys` | names only |

**The policy** (`app/lxcpolicy.py`, the one place): a container is managed when it is unprivileged, has no hook script, no `dev[n]`,
no raw `lxc.*` entry and no feature but `nesting`, and `rootfs` and every `mp[n]` are volumes on a storage, in the running config
and in the one with the pending changes. The codes are `privileged`, `feature` (one block for each), `hookscript`, `device`,
`raw_lxc` (one for each name), `bind_mount` and `device_mount`. It is fail closed:

- `rootfs` must be there; `hookscript`, `dev[n]` and the feature `mount` count when they are there, whatever their value; `fuse`,
  `keyctl`, `mknod` and `force_rw_sys` are off with the plain value 0 and count with any other; `nesting` must be a plain boolean; a
  property given twice counts; `lxc` must be a list.
- The options, and the properties of a root disk, mount point (its mount options too), network (`type` only `veth`) and unused volume,
  are an allowlist made from the API reference of Proxmox VE 9.3.1.
  Any other key is a reason, also a known one in other upper and lower case. So a container that uses an option of a newer Proxmox is
  not managed until the option is added to `app/lxcpolicy.py`.
- What has no code of its own: an unknown option and a network that cannot be read are `raw_lxc`; a known one in other letters has that
  option's code; a root disk, mount point or unused volume that is missing or cannot be read is `bind_mount`. The text says what it is.

## Write routes (ACT-01)

Admin only. Each one: checks the request (below), re-reads what it guards from Proxmox with the read token, writes the
audit line, sends **one** request with the ops token, writes the result line, and drops the cached reads of that guest.
Routes that start a Proxmox task answer **202** `{"upid", "node"}`; the UI follows the task through the task routes.
Bodies are strict pydantic models (unknown keys, wrong types and coercions are 400); the formats come from apidoc
(`docs/reference/pve-9.3.1-apidoc.js.gz`) and pve-common. Every format check matches the whole value
(`re.fullmatch` / `\Z`; Python's `$` would let a trailing newline through), in the path, the query and the body.
Every string in a body, keys and nested values included, is refused if it holds a character `app/inputs.py` refuses:
any control character (C0, DEL and C1, so NEL U+0085 too), format character (zero-width, bidi overrides, BOM), line
or paragraph separator (U+2028, U+2029) or space other than the plain space (no-break, ideographic, …). Only
`description` may also hold tab, newline and carriage return. The 400 names the character (`U+2028 (LINE SEPARATOR)
is not allowed …`). The ops client checks the same again before sending, and SSH keys (pasted or saved) are held to it
too. One rule, one module (PROV-01 review M1); `src/lib/inputs.js` is its twin for the forms, and
`src/lib/inputs.cases.json` is checked against both.

**SSH keys and cloud-init values: one rule for every route** (`app/inputs.py`, since PROV-01's L2): deploy's
`cloudinit` and VM-01's `PUT …/hardware` cloud-init fields (and `/me/sshkeys`) all call it, and `src/lib/inputs.js`
is the forms' twin. A key is `type base64 [comment]`: an allowed type; base64 of 40–8000 characters that decodes and
names the same type inside; a comment of at most 200 **printable ASCII** characters (VM-01's rule). At most 8 keys, none
twice. `ciuser` is a Linux user name (`[a-z_][a-z0-9_-]{0,31}`, lower case). `nameserver`: 1–3 IP addresses, no
IPv6 scope ID (`%eth0`). `searchdomain`: 1–6 DNS names. Errors name the rule, never the value.

| Route | Body | Proxmox call | Guard rails |
|---|---|---|---|
| `POST /api/v1/vms/{node}/{vmid}/power` | `action` start/shutdown/reboot/stop/reset/suspend/resume, `timeout?` (start, shutdown, reboot, stop; 0–3600), `force_stop?` (shutdown), `confirm?`, `restart?` (never sent on) | `POST qemu/{vmid}/status/{action}` | stop, reset: `confirm` = the current name; start, shutdown, stop of a guest in HA: "Restarts" below |
| `POST …/snapshots` | `name` (pve-configid, 2–40, not `current`), `description?` ≤ 8192, `vmstate?` | `POST qemu/{vmid}/snapshot` | |
| `POST …/snapshots/{name}/rollback` | `start?`, `confirm`, `restart?` (never sent on) | `POST …/snapshot/{name}/rollback` | `confirm` = the current name; with `start`, in HA: "Restarts" below |
| `DELETE …/snapshots/{name}` | none | `DELETE …/snapshot/{name}` | |
| `POST …/backup` | `storage`, `mode` snapshot/suspend/stop, `notes?` (one line ≤ 1024), `protected?`, `confirm?` | `POST nodes/{node}/vzdump` with `vmid`, `remove=0`, `notes-template` | storage takes backups, is enabled and on that node; `mode: stop` on a running VM: `confirm` = the current name. Never sent: `tmpdir`, `dumpdir`, `script`, `job-id`, `prune-backups` |
| `GET …/migrate?target=` | | `GET qemu/{vmid}/migrate` → Proxmox's answer plus `blockers` and `along` ("Restarts" below) | read only, **not audited** (the access log has it). Admin; an `Origin` other than ours is 403; no intent header needed (a GET); its own limit of 30 a minute per user (429). Sent with the ops token, because apidoc requires VM.Migrate for this GET and the read token (PVEAuditor) lacks it; `PveOpsClient.migrate_precondition` can send only this GET |
| `POST …/migrate` | `target`, `online?`, `with_local_disks?`, `targetstorage?` (storage or `{source: target}`), `restart?` (never sent on) | the precondition GET, then `POST qemu/{vmid}/migrate` | blockers → 409 `migrate_blocked` with the list; a running container that HA moves along: "Restarts" below |
| `PUT …/options` | any of `name` (dns-name), `tags[]` (pve-tag, ≤ 32), `description`, `onboot`, `startup {order, up, down}`, `protection`; `digest?` | `PUT qemu/{vmid}/config` (synchronous, 200 `{"ok": true}`); empty tags/description and null startup → `delete=` | at least one change; the name cannot be removed; a template takes only `name`, `tags`, `description` and `protection` (409 `template`; VM-01) |
| `DELETE /api/v1/vms/{node}/{vmid}` | `purge`, `destroy_unreferenced_disks` (both required), `confirm`, `restart?` (never sent on) | `DELETE qemu/{vmid}` | refused while `protection=1`; `confirm` = the current name; a guest in HA: "Restarts" below |
| `DELETE /api/v1/tasks/{node}/{upid}` | none | `DELETE nodes/{node}/tasks/{upid}` | only tasks Overvisor's token started |

### VM-01: hardware, disks, cloud-init, pending

| Route | Body | Proxmox call | Guard rails |
|---|---|---|---|
| `PUT …/hardware` | `changes {key: value}`, `delete [keys]`, `add_disks [NewDisk]`, `digest` (**required**), `confirm?` | `POST qemu/{vmid}/config` with only those keys, `delete=`, `digest`; 202 task or 200 `{"ok", "added"}` | one strict model per key family (below); unknown key 400. Template 409 `template`. Digest differs from the fresh config, or Proxmox refuses it: 409 `conflict`. Bridges, mappings (with a device on this node), CPU models and flags, machine types, ISOs and storages are checked against the live lists. cores × sockets ≤ node CPUs, memory ≤ node memory, balloon ≤ memory. Boot order only names devices that exist. Removing the boot disk or the last NIC: `confirm` = the current name. A key holding a raw host device: 409 `raw_device` |
| `PUT …/disks/{disk}/resize` | `grow_gb` 1–65536, `digest?` | `PUT qemu/{vmid}/resize` `size=+NG` | grow only (Proxmox cannot shrink) |
| `POST …/disks/{disk}/move` | `storage`, `delete_source`, `digest?` | `POST qemu/{vmid}/move_disk` | target takes images, enabled, on that node, not the same |
| `POST …/disks/{disk}/detach` | `digest?`, `confirm?` | `POST qemu/{vmid}/config` `delete={disk}` | the volume is kept as `unusedN`; the boot disk needs `confirm` |
| `DELETE …/disks/{unusedN}` | `confirm` | `PUT qemu/{vmid}/unlink` `idlist=…&force=1` (200) | only `unusedN`; refused while `protection=1`; `confirm` = the current name always |
| `POST …/cloudinit/regenerate` | none | `PUT qemu/{vmid}/cloudinit` (200) | needs a cloud-init drive |
| `POST …/pending/revert` | `keys [..]` | `POST qemu/{vmid}/config` `revert=` | every key must be pending |

Key families in `changes` (formats from apidoc; the API builds the property strings, so a comma in a value cannot add
an option): `cores sockets vcpus cpulimit cpuunits affinity numa cpu{type, flags}`; `memory balloon shares`;
`scsiN virtioN sataN ideN` as `{media: disk, cache?, discard?, iothread?, ssd?, backup?}` (options only; the volume and
size are kept), `{media: cdrom, iso|null}` or `{media: cloudinit, storage}`; `efidisk0 {storage, efitype,
pre_enrolled_keys}`, `tpmstate0 {storage, version}` (new only); `netN {model, bridge, macaddr?, tag?, firewall?,
link_down?, mtu?, rate?, queues?, trunks?}` (the MAC is kept when not given); `boot {order}`; `bios machine{type,
viommu?} ostype scsihw vga{type, memory?} serialN (socket only) agent{…} hotplug tablet`; `hostpciN {mapping, pcie?,
rombar?, x_vga?}` (mapping only), `usbN {mapping, usb3?}` or `{spice: true}`; cloud-init `ciuser cipassword citype
ciupgrade sshkeys[] ipconfigN{ip, gw, ip6, gw6} nameserver[] searchdomain[]`. NewDisk: `{bus, storage, size_gb,
format?, cache?, discard?, iothread?, ssd?, backup?}`.

**`cipassword` is write-only**: it goes to Proxmox and nowhere else. The audit line has `"write_only_set":
["cipassword"]` instead; responses, refusals and logs never hold it (a Proxmox refusal is scrubbed of it); the
pending route returns `{"key": "cipassword", "set": true}` without a value. `GET /vms/{node}/{vmid}` drops the value
(redaction) and adds `"cipassword_set": true` to the config when one is set, so the UI can say so and offer Remove.

**Control characters** (ACT-01 rule, widened by the VM-01 review): every string in a body is refused if it holds a
Unicode control character (Cc: C0, DEL and C1, which includes NEL U+0085) or a line/paragraph separator (U+2028,
U+2029); the multi-line notes may hold only tab, newline and carriage return of those. The ops client checks the
same again. SSH key comments are printable ASCII. `ipconfig` addresses are digits, hex, `:` and `.` with an optional
`/prefix`: no IPv6 scope ID. A built property-string value can never hold `,` or `=` (400).

**Raw host devices** (`hostpci0: 0000:41:00,pcie=1` on render1): only root@pam may set or change a host PCI address or
USB id. A change or delete of a key that holds one is 409 `raw_device`; saving any other key never touches it,
because only the keys in `changes`/`delete` are sent. `args` is not a key the API accepts.

For every guest route under `/vms/…`: a container is 400 (it has its own routes, "Container actions" below); a VMID that is now on another node is 409 `moved`
`{"detail": "VM 218 moved to node4", "node": "node4"}`; an unknown VMID is 404.

**Before any write route runs** (in this order, and before the body is parsed: a FastAPI dependency): `X-Overvisor-Intent: 1` header (403 `csrf`); `Origin`, when present,
equals `OVERVISOR_ORIGIN` (403 `csrf`); admin role (403 "Needs overvisor-admins"); the ops token is configured
(503 `writes_not_configured`); at most 30 writes a minute per user (429 `rate_limited`). Then the body (400). The body is at most 64 KB
(413; a chunked body is 411), as in the app nginx. These refusals are in the access log, not the audit log: nothing was
attempted.

**No retry after send.** The ops client tries the next endpoint only when the connection could not be made (connect
error or connect timeout). Once the request may have reached Proxmox (read timeout 30 s, a dropped connection), it is
not sent again: 504 `write_uncertain`, "check the task list before retrying". Writes are never cached. The one
exception is a **401**: Proxmox refused the token, so it did nothing. The API then reads the token file again and
sends the request once more only if the file holds a different secret.

**The ops token file is read before every request**, so a remint by `scripts/Set-OvervisorOpsToken.ps1` (which
rewrites the file in place, keeping the inode the bind mount points at) is used from the next write on, without a
restart. An empty or unreadable file keeps the secret in use. If the file was missing when the API started, writes
stay off (503) until it is restarted.

**Proxmox refusals** come back as 502 `pve_refused` with Proxmox's message (clipped, token scrubbed) and its per-field
`errors` if any.

## Create, template, deploy (PROV-01)

Same gate, same audit path as the write routes above (intent header, `Origin`, admin, writes configured, 30 a minute;
then the body; strict models, `fullmatch` formats, no control characters). Code: `app/prov.py`, `app/jobs.py`,
`app/state.py`. The planning functions are mirrored in `src/lib/prov.js`; `src/lib/prov.cases.json` holds cases both
pytest and vitest check, so the UI's preview, the e2e mock and the API agree.

| Route | Body | Proxmox calls | Guard rails |
|---|---|---|---|
| `POST /api/v1/vms/plan` | as `POST /vms` | none (reads only) | the plan gate: intent, `Origin`, admin, 120 a minute; answers `{vmid, node, placement, params, warnings, steps, template_build, call}`: exactly what `POST /vms` would send. PROV-02 warnings: Windows on VirtIO SCSI/block/net without `virtio_iso` (naming the virtio-win ISO found on the node's ISO storages, or none); `convert_now` (a template never runs) |
| `POST /api/v1/vms` | `node` (a node or `auto`), `vmid?`, `name` (DNS label), `ostype`, `iso?` (`<storage>:iso/<file>.iso`), `cores`, `sockets`, `cpu` (model only, no flags), `memory`, `balloon?`, `disks[]` (VM-01's `NewDisk`: bus, storage, size_gb, format?, cache?, discard? `on`/`ignore`, iothread?, ssd?, backup?), `nets[]` (VM-01's `NetValue`: model, bridge, tag?, firewall?, link_down?, macaddr?, mtu? (VirtIO only), queues?, rate?, trunks?), `efidisk?` (VM-01's `EfiDisk`; pre-enrolled keys only with `4m`; no `ms-cert` is sent: Proxmox sets that marker itself, and a body with `ms_cert` is refused), `tpm?` (`TpmState`), `bios`, `machine` (apidoc's x86 pattern), `scsihw`, `efidisk?`, `tpm?`, `agent`, `start_after`, `as_template`, `convert_now?` (PROV-02, with `as_template` only), `virtio_iso?` (PROV-02: a `virtio-win*.iso` volume, ide0), `pool?`, `tags?`, `description?` | `POST nodes/{node}/qemu`. PROV-02: `as_template` alone makes a **template-build VM** (tags: the form's without `template`, plus `template-build`; no template step; answers the task with `template_build: true`): install it, generalise it, then Convert to template. With `convert_now`, `POST …/qemu/{vmid}/template` follows in one job (PROV-01's behaviour). Boot order: the first disk, the install ISO (ide2), net0; never the drivers CD | name unique in the cluster; `vmid` free (`cluster/nextid?vmid=`); every storage holds images (the ISO's: iso) on the chosen node; an ISO on a node-local storage limits the nodes to those that have it; bridges exist there; memory ≤ the node's; `pool` exists; no `args`, `hookscript`, `cipassword` or any other key |
| `POST /api/v1/vms/{node}/{vmid}/template` | `confirm` (the current name) | `POST …/qemu/{vmid}/template` (202 `{upid, node}`). PROV-02 (review R4): for a VM tagged `template-build` the answer also has `job`: a `convert-template` job waits for the task and only when it ended OK PUTs `tags` (template-build → `template`) with the digest of the config read then (its own audit lines, `…#tags`); a refused call or a failed task leaves the tag | stopped; not already a template; a digest refusal fails the tag step, nothing overwritten |
| `POST /api/v1/vms/{node}/{vmid}/convert-to-vm/plan` | none | none (reads only) | PROV-02, plan gate. `{vmid, node, name, possible, blockers[], advice, volumes, checked, call: {method: PUT, path, params}}`; 409 `not_template`, 409 `running` |
| `POST /api/v1/vms/{node}/{vmid}/convert-to-vm` | `confirm` (the template's current name) | `PUT …/qemu/{vmid}/config` `delete=template` (+ `tags` without `template`, or `delete=template,tags`), `digest` (compare-and-set). Synchronous: 200 `{ok, node, vmid, call}` | PROV-02. Proxmox has no "untemplate": `template` is a general option. A QEMU template; stopped; **every volume** (disks, efidisk0, tpmstate0, unusedN; CD-ROMs aside) is the VM's own `vm-<vmid>-…` with no `base-` part, i.e. a storage without base images (LVM thick: 903's case); not locked (review R1: `lock` in its config); **no guest config** in the cluster uses a `base-<vmid>-` volume (every QEMU and LXC config is read, current (`current=1`) and with pending changes; rootfs/mpN/unusedN for containers; one that cannot be read refuses too; the write scans again right before the PUT). Else 409 `not_convertible` with `reasons` and `advice` ("Deploy from template with a full clone"). Digest refused: 409 `conflict` |
| `GET /api/v1/templates` | | `cluster/resources`, each template's config | summary per template: OS, disks and sizes, volumes, NICs, cloud-init drive yes/no, `ciuser`, `ci_pass_set` / `ci_ssh_set` (whether, never what), `created` (the config's `meta` ctime: Proxmox keeps no "last changed") |
| `GET /api/v1/nextid`, `/pools` | | read token | for the forms; bridges and ISOs come from VM-01's read routes (`/nodes/{node}/bridges`, `…/storage/{storage}/isos`, above) |
| `POST /api/v1/templates/{node}/{vmid}/deploy/plan` | as deploy | none | plan gate; `{template, vms: [{vmid, name, node, placement, ipconfig0}], calls, steps, warnings, linked_possible, linked_blockers, template_local}` |
| `POST /api/v1/templates/{node}/{vmid}/deploy` | `count` 1–10, `names[]` **or** `name_pattern` (with `{n}` once) and `first?`, `target_node` (node or `auto`), `full`, `storage?` (full only), `pool?`, `cloudinit?` {user?, sshkeys[] ≤ 8, ipconfig0? {mode: dhcp} or {mode: static, ip: a.b.c.d/p, gw}, nameserver?, searchdomain?}, `resize?` {disk, grow_gb}, `cores?`, `memory?`, `start_after`, `ha?` {state?, rule?} | per VM, one after another: `POST …/clone`, `POST …/config`, `PUT …/resize`, `POST cluster/ha/resources` (+ `PUT cluster/ha/rules/{rule}`), `POST …/status/start` (not when HA-managed: requested state `started` starts it, and the step follows the HA manager's `qmstart` on whichever node HA picked: OK only when it ends OK, failed on HA `error`, a warning "not confirmed" after 5 min) | the source is a template on that node; names unique; cloud-init only with a cloud-init drive; linked only when every disk's storage can hold linked clones, else 400 `linked_impossible` with `reasons`; a template on local storage clones only on its node; static addresses count up per VM, must be host addresses and not the gateway, and inside the bridge's subnet when it is known (untagged NIC on a bridge with an address), else a warning; `ha.rule` names no `ct:` and no keep-together rule joins it to one, else 409 `container_rule` (looked at again just before the rule is changed); there is no password field: `cipassword` is never sent |
| `GET /api/v1/jobs?since=`, `GET /api/v1/jobs/{id}` | | | any signed-in user; a job without the person's oid |
| `GET /api/v1/me/sshkeys`, `POST` {label, sshkey}, `DELETE /api/v1/me/sshkeys/{id}` | | none | the signed-in person's own list (≤ 20); public keys of an allowed type whose blob names the same type; the audit records the SHA256 fingerprint, not the key; a key saved earlier that fails today's character rule is listed with `problem` (deletable, not selectable) |

**Jobs.** A create-as-template or a deploy answers 202 `{job, …}` at once and runs as a job: steps in order, each step
one Proxmox call with **its own audit attempt and result line** (route `…#clone`, `#configure`, …; target with the job
id), then the API waits for that task to end (polling its status every 2 s, at most 2 h) before the next. A failed step
stops its VM's chain; in a deploy, the VMs after it are skipped (they would clone the same template). Clones of one
template never run at the same time. Before each clone the name and VM ID are checked again; an ID taken meanwhile
moves to the next free one (the step says so). A write that may have reached Proxmox without an answer is not sent
again. Jobs are kept in memory and in `jobs.json` on the state volume (newest 100); a job that was running when the
API restarted is `interrupted`. The UI shows a job as one tray entry with its steps and a progress page `/jobs/{id}`.

**State volume** (`OVERVISOR_STATE_DIR`): `sshkeys-<oid>.json` per person, `jobs.json` (the default cluster's jobs)
and `jobs-<cid>.json` (each other cluster's, CLU-01), written atomically (temp file, fsync, rename, 0640). If it is
missing or not writable, saved keys answer 500 `state_failed` and jobs run but are not kept across a restart.
`legacy-cluster` (CLU-01 review L4) is written once, at the first start with CLU-01 (0640, never rewritten): it names the
cluster that audit lines from before CLU-01 (they have no `cluster` field) belong to, so reordering `clusters.json`
later does not move that history. If it cannot be written, the API logs one warning per start and uses the current
default cluster; if it names no entry of the registry, the API logs a warning and uses the default cluster too.
`cluster-ids.json` (CLU-01 verification V1, W2) holds each registry entry's last-read Proxmox cluster-id with a
fingerprint of the entry it was read through (`{"acme-lab": {"id": "abcd…", "entry": "<sha256 of the sorted endpoints
and the CA file's SHA-256>"}, …}`, 0640, rewritten atomically when a read finds a new value). A persisted id whose
entry has changed since (other endpoints or another CA), or one written without a fingerprint (before W2), is ignored
with a warning, so a corrected entry never claims the id it had before. While an earlier entry
does not answer, a later one is compared with that entry's recorded cluster-id (a match is refused 409
`duplicate_cluster`), so an unreachable cluster never blocks the others. Only an earlier entry that has never been read
makes a later one wait, and only for `IDENTITY_DEADLINE` (20 s) after start-up; after that the later one is served and
`/api/v1/clusters` shows `"duplicate_check": "pending"` with `"duplicate_check_blocks": false`. A decision made on a
recorded id is re-made when that entry answers. If the file cannot be written, the API logs a warning and the check
uses only what it reads in this run; entries naming no registry entry, or not a cluster-id, are ignored with a warning.

## Create a container (LXC-01 phase 4)

`app/lxccreate.py`. Gate, audit and the last check are those of the other container routes. No Proxmox privilege is new.

| Route | Body | Sent | Checks |
|---|---|---|---|
| `POST /api/v1/cts/plan` | as the next one | none (reads only) | the plan gate (intent, `Origin`, admin, 120 a minute); not audited |
| `POST /api/v1/cts` | below | `POST nodes/{node}/lxc` in the request; then a job | the name, the pool, the template on that node now, the storages, the bridge, the ID |
| `GET /api/v1/nodes/{node}/appliances` | | `GET nodes/{node}/aplinfo` | any signed-in user; read token; kept 300 s |
| `POST /api/v1/nodes/{node}/storage/{storage}/appliances` | `template` | `POST nodes/{node}/aplinfo` with `storage` and `template` | the storage takes `vztmpl`; the name is in the list as it is now, else 404; not there yet, else 409 `exists`; not being downloaded on that node now, else 409 `busy` (below) |
| `POST /api/v1/cts/{node}/{vmid}/template` | `confirm` (the name), `digest` | `POST lxc/{vmid}/template` | "A container becomes a template" below |

**The body of a create.** Every other key is 400 `bad_request`, also `unprivileged`.

| Key | Value |
|---|---|
| `node` | a node, or `auto` (the most free memory among the nodes that have what it needs, as for a VM) |
| `vmid?` | 100 to 999999999; left out: the next free one |
| `hostname` | one DNS label |
| `ostemplate` | `<storage>:vztmpl/<file>`, from `GET …/storage/{storage}/content?content=vztmpl` |
| `rootfs` | `{storage, size_gb}`, 1 to 65536 |
| `cores`, `memory`, `swap` | 1 to 8192; 16 to 16777216 MiB; 0 to 16777216 MiB. All three are required |
| `net0?` | the network of "Changes to a container": `name`, `bridge`, `ip?`, `gw?`, `ip6?`, `gw6?`, `tag?`, `firewall?`, `mtu?`, `rate?`, `link_down?`, `hwaddr?` |
| `nameserver?`, `searchdomain?` | lists, 1 to 3 addresses, 1 to 6 domains. Without both, Proxmox takes the node's |
| `sshkeys?` | up to 8 public keys, together at most 8192 characters |
| `password?` | 8 to 128 characters and at most 256 bytes of UTF-8 (an accented letter has 2, an emoji 4), no control characters |
| `nesting?`, `onboot?`, `ha?`, `start?` | booleans, false when left out |
| `tags?`, `pool?` | a list; an existing pool |

**Always sent:** `unprivileged=1` and `start=0`. `lxcpolicy.CREATABLE` is the whole list of names, and `check_call` reads the finished call once more.

**The plan** answers `{vmid, node, placement, params, warnings, steps, sign_in: {keys, password}, call: {method, path, params}}`. The password is no part of it, only whether there is one, so a client need not send it here.
Warnings: more memory than the node has free; neither a key nor a password (nobody can sign in: the API does not refuse it); in HA with a root disk that is not shared.

**The create** answers 202 `{upid, node, vmid, job, placement, warnings}`. The job (`kind: create-container`) has the steps `create` (waits for the task `vzcreate`), `check` (reads the config and applies the policy: when Overvisor would not manage what was
made, the job ends there with the reasons), `ha` (requested state `started` with `start`, else `stopped`) and `start` (the checks of the power route; with HA, the HA manager's `vzstart`). The last two are there only when they were asked for. A step whose write would
move other running containers fails and says so: nobody is there to accept it, so it is done on the container's page. When a step fails the container stays as it is.

**Refusals:** 409 `name_taken`; 409 `vmid_taken`; 400 `no_node` (also when the chosen node lacks something; `detail` says what); 400 `bad_request` (an unknown node or pool, a template that is not there); 502 `pve_refused` with a sentence of ours, never
Proxmox's message: it can repeat a parameter. The same goes for the end of the create task; its log in Proxmox says more.
**When the call brings no task, `detail` names the container that was asked for**, because with automatic values nobody else knows it: 504 `write_uncertain` ("… It was the create of container 330 on node2, which may be there now: Overvisor has not checked it."),
and 502 `pve_refused` and `pve_unauthorized` ("… (container 330 on node2)"). The result line of the audit log has the chosen node and ID in `target` for each of them; the attempt line, written before the plan, has what the request said.

**The password** (`app/shacrypt.py`): the first line of the handler makes `$6$<16 random characters>$<hash>` of it, with 5000 rounds and without `rounds=`, which Proxmox would not take for a hash. The audit line has `sign_in: "password: set"`.
`tests/test_lxc04_password.py` looks for the password and the hash in every place it could be, also when Proxmox repeats its parameters.

**A second download of a file that is still being downloaded** is 409 `busy` ("… is being downloaded on node2 now: wait for that task to end"). It looks at the running `download` tasks of the node (`nodes/{node}/tasks`, `source=active`), whoever
started them; such a task has the file's name as its ID and names no storage, so a download of the same file to another storage of that node waits too. This comes first, before the attempt line of the audit log. When the tasks cannot be read nothing is
sent: 503 `cluster_unreachable`, 502 `pve_unauthorized` or `pve_error`, each with a `detail` that says so. A second request that comes while Overvisor is still starting the first one gets the same 409 `busy`.

**When a download has ended**, the next read of that storage's content asks Proxmox again. That goes by the task's status (`GET /tasks/{node}/{upid}`, which a page that follows the task reads). Overvisor remembers the storage of each download it started;
for any other one (somebody else's, or from before a restart of the API) the lists of all storages are read again.

**A container becomes a template.** Refusals in this order: 400 `digest_required`; the guard; 409 `template` (it is one); 409 `conflict` with `digest`; 409 `state_unknown` (locked) and `wrong_state` (it runs); 409 `has_snapshots`; 409 `wrong_state` (HA's requested state is
`started`); 409 `confirm_mismatch`. The answer is 200 `{ok: true, task: "vztemplate"}` **without a `upid`**: Proxmox starts that task and does not return its ID, so the conversion can still fail after the answer. A page looks for the task in the task list (`GET /tasks`) or reads the container again. There is no way back.

## OPS-01 routes

Reads (viewer role; read token unless noted):

| Route | Proxmox | Cache |
|---|---|---|
| `GET /api/v1/nodes/{node}/detail` | `nodes/{node}/status` (CPU flags dropped), `disks/list` (300 s), `subscription` (status, level, product, due date, check time, message only: never the key or server id), `apt/repositories` (summary), `apt/update` (300 s; the pending list), `network` | 30 s |
| `GET /api/v1/nodes/{node}/rrd?timeframe=` | `nodes/{node}/rrddata?cf=AVERAGE` | 30 s / 300 s |
| `GET /api/v1/nodes/{node}/maintenance` | HA status, rules, resources, cluster status → `{maintenance, moves[{sid, name, target, why}], stays, not_ha, remaining, empty, candidates, only_node}`: a prediction of what maintenance mode does | 3–5 s inputs |
| `GET /api/v1/cluster/ha/resources`, `GET /api/v1/cluster/ha/manager` | `cluster/ha/resources`, `cluster/ha/status/manager_status` | 5 s |
| `GET /api/v1/nodes/{node}/storage/{storage}/content?content=iso\|vztmpl\|backup` | `nodes/{node}/storage/{storage}/content` (shaped; verification state only) | 15 s |
| `GET /api/v1/vms/{node}/{vmid}/backups` | the content of every enabled backup storage the node sees, for that VMID, the archives of the guest's own kind only (an ID can have been a container's before it was a VM's). The kind comes from `cluster/resources`. When it is not known, the archives of both kinds are listed, each row with its kind in `subtype` (`qemu` or `lxc`), and `errors` has a row `{storage: "guest list", error}`: `GuestNotListed` when no guest has the ID, else the error of reading the list, which does not fail this route → `{backups, errors, elsewhere}` (`elsewhere`: other nodes' own backup storages, which this does not read) | 60 s |
| `GET /api/v1/activity?limit=&cursor=&user=&vmid=&node=&type=&failed=1` | the audit log (admins only; attempt and result joined) merged with `nodes/{n}/tasks` of every node, newest first; `cursor` is `<ms>~<key>`, so rows with the same time are neither lost nor repeated | |
| `GET /api/v1/activity.csv?…` | the same, at most 5000 rows, with the columns `user_id` and `issuer` at the end; cells starting with `= + - @` get a leading `'` | |
| `GET /api/v1/alerts` | `OVERVISOR_ALERTS_URL` (the monitoring's Alertmanager v2): active, not silenced or inhibited, Watchdog dropped; vulnerability alerts (alertgroup `vulns` / digest `vuln`) flagged `vuln: true` with no target; the rest matched by the `instance` host to a guest name, then a node name, else `target: null` (cluster-level) → `{data, configured, error?}`; unreachable is an empty list with `error`, never a page error | 15 s |

Writes (every one through the same gate as ACT-01's: intent header and Origin, admin, ops token, rate limit, before
the body is read; then audited before and after; then the guard rails):

| Route | Body | Proxmox | Guard rails |
|---|---|---|---|
| `POST /api/v1/vms/{node}/{vmid}/console` | none | `POST qemu/{vmid}/vncproxy websocket=1` at **that node's own endpoint** (vncproxy and vncwebsocket have no proxyto) | VM running; returns `{port, ticket, expires_in: 30}`: `ticket` is ours (32 random bytes), single use, bound to the user (their id), node, VMID and port. The vncticket and the VNC password stay in the API |
| `WEBSOCKET /api/v1/vms/{node}/{vmid}/console/ws?port=&ticket=` | | `GET qemu/{vmid}/vncwebsocket` (wss, ops token, the node's endpoint, CA-verified) | peer, Origin, token, admin and ops token checked by the route itself (middleware does not run for websockets); exactly `port` and `ticket` in the query. The API does the VNC authentication with Proxmox (QEMU's password is the vncticket) and offers the browser RFB 3.8 security type None. Audited: "console opened", then "console closed" with the duration and who closed it. 30 min without keyboard or mouse input closes it (code 4000); a client message of an unknown RFB type closes it at once, unforwarded (code 4001) |
| `PUT /api/v1/nodes/{node}/maintenance` | `enable` | `PUT nodes/{node}/maintenance maintenance-mode=enable\|disable` | node online; enabling needs another online node outside maintenance (409 `no_target`) and no HA container that cannot move (409 `migrate_blocked` with `blockers`, `sids`) |
| `POST /api/v1/nodes/{node}/power` | `command` reboot/shutdown, `confirm` (the node name), `ignore_ha?` | `POST nodes/{node}/status` | node online; the rest of the cluster keeps quorum (409 `quorum`); no started HA guest on it unless `ignore_ha`: outside maintenance 409 `ha_guests_running`, in maintenance until HA has moved them all 409 `still_moving` (both with `sids`). On an only node (`only_node` in the maintenance plan) the quorum check and the HA-guest check do not apply |
| `POST /api/v1/cluster/ha/resources` | `sid` (`vm:<id>` or `ct:<id>`), `state` started/stopped/disabled/ignored, `max_restart`, `max_relocate` (0–10), `failback`, `auto_rebalance`, `comment`, `confirm?`, `restart?` | `POST cluster/ha/resources` | the guest exists, is what `sid` says and not a template, not HA-managed yet; `ct:` in this route and the next ones: the guard of "Container actions" (409 `not_managed`), also for each `ct:` in a rule; `state` stopped/disabled on a running VM: `confirm` = its current name; "Restarts" below, as for the three next routes |
| `PUT /api/v1/cluster/ha/resources/{sid}` | the same fields (at least one), `digest?`, `confirm?`, `restart?` | `PUT cluster/ha/resources/{sid}` | `state` stopped/disabled on a running VM: `confirm` = its current name |
| `DELETE /api/v1/cluster/ha/resources/{sid}` | `purge`, `restart?` | `DELETE …?purge=` | |
| `POST …/{sid}/migrate`, `…/relocate` | `node`, `with_conntrack_state?` (migrate, VM), `restart?` | `POST cluster/ha/resources/{sid}/migrate\|relocate` | not already there; Proxmox's `blocking-resources` → 409 `ha_blocked` with the list. A `ct:` always gets `relocate`, after the check of `…/cts/…/migrate` (409 `migrate_blocked`, `restart_required`), and the answer has `restart`; one that HA ignores (its requested state, or HA disarmed in mode `ignore`) is 409 `ha_ignored`. A **VM** that takes a running container along ("Restarts" below): the same two refusals, with `sids` or `containers`, and `restart: true` in the answer |
| `POST /api/v1/cluster/ha/rules`, `PUT …/{rule}`, `DELETE …/{rule}` | `rule`, `type` node-affinity (`resources`, `nodes[{node, priority}]`, `strict`, `affinity`) or resource-affinity (`resources`, `affinity`), `disable`, `comment`, `digest?`, `restart?`; DELETE: none, or `restart` | `cluster/ha/rules` | type cannot change; a rule cannot be renamed; each `ct:` in the request or in the rule as it is: the guard, and "Restarts" below |
| `POST /api/v1/cluster/ha/arm`, `POST …/disarm` | arm: `restart?`; disarm: `resource_mode` freeze/ignore, `confirm` (the cluster name) | `cluster/ha/status/arm-ha`, `…/disarm-ha` | |
| `POST /api/v1/nodes/{node}/storage/{storage}/upload?content=&filename=&checksum=&checksum_algorithm=` | **the file itself** (Content-Length, ≤ 16 GiB; chunked is 411) | `POST nodes/{node}/storage/{storage}/upload` as multipart, streamed chunk by chunk, sent to the node's own endpoint when known | storage holds that content and is on that node; the name is not taken (409 `exists`); a short body is 400 `upload_incomplete`. 256 MB measured at 2.6 MB peak Python memory (tests/test_upload.py) |
| `POST /api/v1/nodes/{node}/storage/{storage}/download-url` | `url` (https only, no credentials, not a private/local address or name; a numeric host is read as glibc's inet_aton reads it and must be a canonical public dotted quad, port 443 or above 1023), `filename`, `content`, `checksum` + `checksum_algorithm` (**required for ISOs**) | `POST nodes/{node}/storage/{storage}/download-url` | as upload |
| `DELETE /api/v1/nodes/{node}/storage/{storage}/content` | `volume` (`<storage>:iso/…` or `:vztmpl/…` only), `confirm` (the file name) | `DELETE nodes/{node}/storage/{storage}/content/{volume}` (percent-encoded) | the file exists |
| `POST /api/v1/vms/{node}/restore` | `archive` (a VM backup volume; a container's is 409 `container_backup`), `vmid`, `storage?`, `unique` (default true), `start`, `overwrite`, `confirm?` | `POST nodes/{node}/qemu` with `archive`, `force=1` when overwriting | the backup exists and is seen from that node; a new id must be free (409 `exists`); over a VM: it is on that node, stopped, not protected, and its current name is typed |

### Container actions (LXC-01 phase 2, `app/lxc.py`)

The gate, the audit lines and the 202 answer are those of the VM routes. **The guard** comes first, on fresh data: the container is on that node (else
404 or 409 `moved`), and its running config and the one with the pending changes pass the policy, else 409 `not_managed` with
`blocks: [{code, key, text, pending}]`. A refused request sends nothing that changes Proxmox. `lxc/…` below is `nodes/{node}/lxc/…`. Whether
it runs is read from its own `status/current`.

**A container that a task holds** (a rollback, for example) does not answer `status/current` and `interfaces` before the task ends, and at times not `snapshot` either, while its config answers at
once, mostly without a `lock`. So the config is read first. With a `lock` the first two are not asked. Otherwise `status/current`, `snapshot` and the configs of the page get 5 s each, whatever the number of endpoints: then no other endpoint is asked, and
none is marked bad.

**It is not asked again while the task runs** (`app/ctstate.py`): each open read of its state occupies one of the node's few API workers until the task ends, also after Overvisor has given it up, and a few of them silence the node
for its other containers. For each container there is one open read of `status/current` or `interfaces` at a time, which all requests share. One without an answer marks the container, and so does a rollback of a running container that
Overvisor sends, or a running `vzrollback` in the cluster's task list (`/cluster/tasks`, looked at when somebody asks, every 5 s at most and with a limit of 2 s). While it is marked, neither read is sent for it by any route. The mark goes
when the list shows no running task of the container (an open console does not count), after 10 s at the earliest; after 60 s when the list cannot be read.

While it is held:
- `GET /vms/{node}/{vmid}` lists what is missing in `unanswered` (absent when nothing is): `"snapshots"`, with `snapshots: null` (`[]` means there are none), and `"status"`, with the `status` of the cluster's list, the `lock` if there
  is one, and null for every live value. `held_by` next to it is the task that holds the container, when the list knows it:
  `{type, upid, user, starttime}`. When the config itself does not answer: 504 `container_no_answer`, which names the container. `/live` leaves the container out; its addresses have the reason `timeout`;
- what needs the snapshot list is 409 `state_unknown` when that does not answer: rollback, delete of a snapshot, clone from one, the migrate check and the move, and every move by HA that would take the container along. The
  maintenance plan shows the container as `blocked`, and turning the mode on is refused;
- a write that depends on whether it runs is 409 `state_unknown` ("ct-web1 is held by a running task (Rollback): wait for it to end"; without a known task the lock is named, or only that Proxmox did not answer), and so is one after which HA would move it. A container
  that HA would move along with another guest is a blocker with the same sentence. The console goes by the cluster's list.

| Route | Body | Sent | Checks after the guard |
|---|---|---|---|
| `POST /api/v1/cts/{node}/{vmid}/power` | `action` start/shutdown/reboot/stop, `timeout?` 1–3600 (shutdown, reboot), `confirm` (stop), `restart?` (never sent on) | `POST lxc/{vmid}/status/{action}` | 409 `template`; 409 `wrong_state`; in HA: "Restarts" below |
| `POST …/snapshots` | `name`, `description?` | `POST lxc/{vmid}/snapshot` | |
| `POST …/snapshots/{name}/rollback` | `confirm`, `restart` | `POST …/rollback`, `start=1` when it runs | the policy on the snapshot's config; running without `restart: true`: 409 `restart_required`; running and in HA: "Restarts" below; the answer has `restarts` |
| `DELETE …/snapshots/{name}` | none | `DELETE lxc/{vmid}/snapshot/{name}` | the snapshot is in the list, else 404 |
| `POST …/backup` | `storage`, `mode`, `notes?`, `protected`, `confirm` (mode stop, running) | `POST nodes/{node}/vzdump` | the storage takes backups |
| `GET …/migrate?target=` | | `GET lxc/{vmid}/migrate` | the answer is below |
| `POST …/migrate` | `target`, `restart`, `timeout` 1–3600 (180) | `POST lxc/{vmid}/migrate` with `restart=1` and `timeout` when it runs. HA-managed (and not ignored by HA): `POST cluster/ha/resources/ct:{vmid}/relocate`, 200 `{requested_node, blocking, comigrated, restart}` | 409 `migrate_blocked` with `blockers`; running without `restart: true`: 409 `restart_required` |
| `POST …/clone` | `newid`, `hostname`, `full`, `snapname?`, `storage?` (full only), `description?` | `POST lxc/{vmid}/clone` | not a template: 409 `full_required` without `full`; running: 409 `snapshot_required` without `snapname`; 409 `id_taken`; the policy on the snapshot's config |
| `DELETE /api/v1/cts/{node}/{vmid}` | `purge`, `destroy_unreferenced_disks`, `confirm`, `restart?` (never sent on) | `DELETE lxc/{vmid}` | 409 `wrong_state` when it runs; 409 `protected`; in HA: "Restarts" below |
| `POST /api/v1/cts/{node}/restore` | `volid`, `vmid`, `storage`, `confirm?` | `GET nodes/{node}/vzdump/extractconfig`, then `POST nodes/{node}/lxc` with `restore=1`, `unprivileged=1`, and `force=1` over an existing container | the backup is there; the policy on its config (names only in the answer); over a container: on this node, managed, stopped, not protected, name typed, the same `uid` in `meta` (409 `other_guest`); a VM has the ID: 409 `id_is_vm`. A config over 256 KiB, or an option over 16 KiB, is 409 `not_managed`. When Proxmox refuses the restore, `detail` is a sentence of ours: its own can quote the config |
| `POST …/console`, `WS …/console/ws` | none | `POST lxc/{vmid}/vncproxy`, `GET …/vncwebsocket` | 409 `wrong_state` when it does not run; the answer adds `cmode`. A ticket opens only the kind of guest it was made for |

`GET …/migrate` answers `{running, restart, timeout_default, ha, allowed_nodes, not_allowed_nodes: {node: reason}, local_volumes, along, blockers}`.
`local_volumes` has **every** volume of the container and its snapshots, `{key, volid, storage, storage_type, shared, snapshots}`: Proxmox's answer lists
none for a container, so they come from the config, the snapshots and the storages. `ha` is false when HA ignores the container. Blockers, in this order:
the target is its own node, or Proxmox does not list it as allowed (also when it lists none); the target does not have a storage that holds a volume; a bind
or device mount without `shared=1`; a snapshot on a volume of a storage that is not shared and is neither `zfspool` nor `btrfs` (an unknown type counts as
such); the same for each running container that HA would move along. Proxmox would find most of them only after it has shut the container down.

**Restarts.** A running container restarts when Proxmox or HA moves it. What causes that needs `restart: true`, else 409 `restart_required`, which has
`containers: [{sid, name}]` (not when a rollback restarts only the container itself). `migrate_blocked` comes first. Five cases beside the container's own rollback:
- `POST …/migrate` and the HA moves of a `ct:`.
- A **VM's** move, `POST /vms/…/migrate` or through HA, when Proxmox's check lists a running `ct:` in `dependent-ha-resources` (the HA routes ask it only when a
  resource-affinity rule names a container). 409 `migrate_blocked` has `sids`.
- **Every other HA write**: rules, adding, changing and removing a resource, arming. `app/hamoves.py` compares the HA configuration before and after it. A container counts when HA
  keeps it started after the write, its own node is not among the nodes HA would choose for it (`pveha.choices`, the port of `select_service_node`, with the merged rules,
  `failback` and `maintenance_node`, the node it left for maintenance), these are not the same nodes as before, and it runs. Its storages are compared with those nodes. A write that moves no container asks nothing.
  It reads the HA resources and rules, and only if a container could be concerned the HA status, the HA manager's status, the nodes and the guests, all with the read token. A
  failed read refuses the write.
- **Power and delete of any guest in HA**, on its own page: the same question. `start` is judged as the requested state `started`, `shutdown` and `stop` as `stopped`, a delete as
  the removal from HA (with `purge` from the rules too). Not for a guest that HA ignores (power) or does not have, nor for reboot, reset, suspend and resume. The guest's own refusals
  and the typed name come first.
- **A rollback with a start afterwards** (`start: true` of a VM; a container that runs) of a guest in HA: the question of `start`. A container's own restart is asked for in the same 409: `containers` is there only when HA
  moves others too, with the container itself first. One `restart: true` accepts all of it.

`along` in both migrate checks: `[{sid, name, running}]`, every guest that HA moves with this one and that is not on `target` yet. `running` is true when the state
cannot be read. `[]` without `target`, and for a guest that HA does not manage.

**Maintenance.** In the plan, a running HA container that would move has `restart: true`. One that cannot move has
`on_maintenance: {kind: "blocked", blockers: [reason]}`, also when Overvisor does not manage it. Proxmox moves the HA guests by itself once maintenance mode is on, so
Overvisor cannot leave one out, and Proxmox would keep the blocked one down for the whole maintenance: the mode is not turned on while there is one.
HA does not look at storages when it chooses, so a storage that only some of the possible nodes have blocks too; a node rule for the container narrows them.
**Balance:** a container is named in a fix only when no VM can be, with "(container: restarts)", and only when it is known that nothing blocks its move.
"Lower the margin" says when HA may pick a container.

### Changes to a container

`app/lxcedit.py`, under `/api/v1/cts/{node}/{vmid}`. The guard as above, then 409 `template` (but for the name, tags, notes and protection), 409 `conflict` with the current `digest`, and
409 `not_managed` when the policy would refuse the config as it would be after the change. Each sends one call with the digest of the config that was checked. When Proxmox gives a config without a digest, nothing is
sent: 409 `conflict` without `digest`. Every body takes `digest`, and a client should always send it: without it, `unused0` can be another volume by now than the one it showed.

| Route | Body | Sent | Checks after that |
|---|---|---|---|
| `PUT …/options` | `hostname`, `tags`, `description`, `onboot`, `startup`, `protection`, `digest?` | `PUT lxc/{vmid}/config` | |
| `PUT …/resources` | `changes`, `delete`, `add_volumes`, `digest`, `confirm?` | the same | 400 `digest_required`; `confirm` when the last network goes; bridges and storages of the node; 409 `slot_in_use`; names and mount paths once each; the path of a new volume is free now and after the next start |
| `PUT …/volumes/{key}/resize` | `grow_gb`, `digest?` | `PUT lxc/{vmid}/resize`, `size=+nG` | grows only |
| `POST …/volumes/{key}/move` | `storage`, `delete_source`, `digest?` | `POST lxc/{vmid}/move_volume` | 409 `wrong_state` when it runs; 409 `has_snapshots` with `delete_source`; the storage takes `rootdir` |
| `POST …/volumes/{mpN}/detach` | `confirm`, `digest?` | `PUT config`, `delete=mpN` | |
| `POST …/volumes/{unusedN}/attach` | `key`, `mp`, options, `digest?` | `PUT config`, `mpN` with the volume from the config | 409 `slot_in_use`; the path is free now and after the next start |
| `DELETE …/volumes/{unusedN}` | `confirm`, `digest?` | `PUT config`, `delete=unusedN` | |
| `POST …/pending/revert` | `keys`, `digest?` | `PUT config`, `revert` | 409 `not_pending`; only keys that these routes change |

- **Keys of `changes`:** `cores`, `cpulimit`, `cpuunits`, `memory`, `swap`, `nameserver` and `searchdomain` (lists), `timezone`, `tty`, `console`, `nesting`, `net[n]`, `rootfs`, `mp[n]`.
  A network is written whole; its MAC address stays unless `hwaddr` is given, and so do `trunks` and `host-managed`. A volume keeps every option that is left out. `nesting` changes that one flag in `features`.
  `cmode` is shown (in the config, and by `POST …/console`) and never set.
- **Volumes:** 409 `protected`; 409 `idmap` for one with its own ID mapping; 409 `wrong_state` for one that waits to be removed (or, except for its options, to be added).
- **`quota`** of a volume: `true` is 400 `bad_request` (an unprivileged container with it does not start); `false` or `null` takes it off; left out, it stays as it is.
- **`pending`** in the answer of resources, detach, attach and revert has the rows of `GET /vms/{node}/{vmid}/pending`, read after the call: what waits for a restart is Proxmox's word. `null`: that read failed.
- **A refusal by Proxmox** is one of our sentences; a conflict, protection, a lock and the two refusals of a move get the code of our own check.

`app/lxcpolicy.py` `CALLS` is the fixed list of calls and parameters that `PveOpsClient.call` lets through for a container; for a change of its settings `check_call` reads the values too.
The same check refuses every path with an empty, `.` or `..` segment.

## Backup copies (BKP-02)

`GET /api/v1/clusters/{cid}/cluster/backup-copies`, any signed-in user, read only. The example of the whole answer is
`fixtures/bkp02-contract.example.json`; the tests' mock server gives exactly that. The setting is `backup_servers` in `site.json`
([docs/CONFIG.md](../docs/CONFIG.md)).

    { configured, why,                       false = no backup server holds a storage of this cluster; then all lists are empty and deleted is null
      servers:   [{ id, name, known, why, version,        known: false = it could not be read; then datastores and syncs are empty
                    datastores: [{ store, backend, disk: { used, total, avail }, stored: { bytes, at }|null,
                                   verify: [job], prune: [job], gc: { schedule, next_run, last } }],
                    syncs: [{ id, from: end, to: end, direction: pull|push, schedule, next_run, last,
                              limits: { group_filter, max_depth, encrypted_only, verified_only } }] }],
      locations: [{ key, server, store, ns, role: primary|copy, label, storages, via, from }],
      guests:    [{ vmid, copies: [{ location, count, first, last, verified: ok|failed|null, encrypted: bool|null,
                                     state, behind, why }] }],
      deleted:   [{ type: vm|ct, vmid, copies: [as for a guest] }] | null,       kept backups of guests that no longer exist; null = not known
      errors:    [{ location|null, error }] }
    job: { id, schedule, next_run, last };  last: { state: ok|warnings|failed|running|unknown, started, ended, why }
    end: { remote, server, store, ns }       remote: PBS's name of it, null = this server; server: the id of the backup server that is meant,
                                             null = a remote that is not set up in site.json

- **The state of a copy.** P is the guest's newest backup in the first place of the chain, the primary one, and S the sync job. The first line that fits counts
  (for a copy with several sources see below):

  | State | When |
  |---|---|
  | `synced` | P itself is in the copy |
  | `excluded` | S's `max-depth`, `group-filter`, `encrypted-only` or `verified-only` leaves it out |
  | `syncing` | S is running |
  | `missing` | the copy has nothing of the guest, and a run that started after its first backup has ended |
  | `behind` | a run that started after P has ended, whatever its result; or none has started since (or ever) and `next_run` is more than 900 s past |
  | `waiting` | no run has started since P, and the next one is not overdue |
  | `unknown` | anything else, with `why`. Also for a job without a recorded run that is not overdue: PBS may have lost the record |

- **A copy of a copy** is compared with the primary place; `from` names the copy it is filled from. If that copy is `unknown` for a guest, or its job leaves
  the guest out, the same holds for the next one, unless P is there.
- **A copy with several sources of this cluster.** P is then the guest's newest backup in any of them. If P is in the copy, it is `synced`. If not, each source
  is judged with its own jobs and the worst state counts (`missing`, `behind`, `unknown`, `waiting`, `syncing`, `excluded`); `why` begins with the source's label.
  A source whose newest backup is older than the copy's newest is not judged: PBS would not copy it any more. A source that could not be read makes
  the copy `unknown`, unless another one is worse. `via` and `from` name the first source; `syncs` has all jobs. For a copy of a copy, a backup that a
  storage wrote into the copy on the way counts too, if it is newer than those in the primary places; if that copy could not be read, it is a source
  that could not be read.
- **A storage of the cluster on the copy itself.** What it wrote there counts as well: when the copy's newest backup is newer than those of all sources, P is
  that one, and the copy is `synced`. One that is dated in the future does not count.
- **A copy that something else fills too.** When a sync job also writes into it from a place that no storage of this cluster is on, a guest of the same
  number there cannot be told apart. The copy is `unknown` for every guest that this job's group filter lets through, even when a backup of P's time is
  there, and `errors` names the job. `count`, `first`, `last`, `verified` and `encrypted` are null: they could be the other guest's.
- `encrypted-only` and `verified-only` choose snapshot by snapshot. If P is left out, the newest backup that S does copy must be in the copy;
  if not, the state is that one's. A P that is only not verified yet is `waiting`: it may be verified before S runs.
  So is a P whose verification began after S's last run, if the newest backup which that run could take is in the copy.
- A filter that is a regular expression counts only if its syntax is one whose meaning is known here: letters, digits, `.`, `\d \w \D \W`, simple classes, groups,
  `|`, `^`, `$` and repeats, at most 200 characters. The API matches it itself, all ways at once and with counted steps (`MAX_STEPS`, for all filters of a job against one
  guest). Any other one, and one that would take more steps, makes the guest `unknown`.
- `behind` counts the sources' backups that are newer than the copy's newest one, without those of a source that is `excluded`. It is null for `unknown` and `excluded`.
  Unless the copy is `synced` it is at least 1: P is missing, also when the copy holds something newer than P that no storage of the cluster wrote there.
- `count` null means that the list could not be read, or that what is in it may be another guest's; `why`, or `errors` for a primary place, says which. A primary place and its copies
  in which nothing is found of a guest have no entry for it, so a guest that was never backed up has `copies: []`.
- **`deleted`** (BKP-08): every group (`vm/250`, `ct/250`) that is in one of `locations` and whose number no guest of this cluster has, by the number alone as in
  `deleted` of `/cluster/backups`; sorted by number, then type. The copies are those of a guest, by the same rules, with one more state:

  | State | When |
  |---|---|
  | `not_in_source` | the copy holds the guest, and every place that it is made from (for a copy of a copy, on the whole way) was read and holds nothing of it. `behind` and `why` are null |

  - Only the ways that a sync job takes are looked at: two copies made from the same place can both be `not_in_source`, Proxmox can list a backup on a storage that no
    backup server is behind, and a job can copy a copy on to a place that is not listed, because no storage is on that copy (only `syncs` shows the job). So the state does not say that this is the only backup. A guest in `guests` never has it.
  - **`null` means not known:** Proxmox's list of the guests could not be read, is an old answer, has no row at all or a guest without a number. A list that is missing must not turn every guest into a deleted
    one. A row with a number counts as a guest, whatever its type. It is null too when nothing was found but a server or a place could not be read. `[]` means that there is none in the places that were read, and all were. A list with entries can lack some when a place could not
    be read: `servers[].known` is false for a whole server, and `errors` names a place, or the server when no place on it is known.
  - A group that is only in copies that something else fills too may be another cluster's guest. It is left out, also when the list is empty then; `errors` names the copy.
- **Places.** A primary place is what the cluster's pbs storages point at. A copy is the target of a sync job from there, on the same server or
  on another one that is set up. A sync without `max-depth` also copies the namespaces below its own. A datastore that is both
  a storage and a sync target counts as a copy. A copy that the token may not read is not listed; `errors` names it.
- **`errors` is only about this cluster's places**, and about a server that could not be read and on which no place is known (`location` is then its id): it may hold copies. A sync job between other places is in `syncs` and nowhere else. A push to a server that is not set up has no
  entry: its `to.server` is null. A pull from a remote that is not recognised (`addresses` in `site.json`) has one if it writes into one of these places, or if it
  reads a datastore and namespace of the same name as one of them that is on another server: it may be that place. Missing sizes and a missing
  garbage collection are named only for the datastores of these places; for any other, the `why` of `gc.last` says that PBS says nothing about it.
- **Whose backup.** Type and number (`vm/205`) count only inside this cluster's own places: two clusters may use one number in different
  namespaces. Clusters that share a namespace cannot be told apart. A backup without a size is not finished and is left out.
- `encrypted` follows PBS's own rule, from the files' `crypt-mode`. A signed backup has a key's `fingerprint` too and is not encrypted.
- `disk` of an `s3` datastore is its local cache, not the bucket. `stored` is what garbage collection counted (`disk-bytes`) and when; it is
  null unless the last collection went to its end (`ok` or `warnings`).
- `last.state`: `warnings` is PBS's `WARNINGS: n`: a part of the work was not done. `why` gives the reason of `warnings`, `failed` and `unknown`
  in our words. PBS's own text stays on the server: it can hold names and addresses. It is `unknown` for a job without a run, too. While a job runs, PBS does not say how the run before it ended.
- `limits` does not hold `transfer-last`: it never leaves out the newest backup, only older ones.
- **Reads** (`app/pbs.py`): `/version`, `/status/datastore-usage`, `/admin/sync?sync-direction=all` (PBS lists only pull jobs otherwise), `/admin/verify`,
  `/admin/prune`, `/admin/gc`, `/config/remote` (only when a sync job has a remote), `/access/permissions?path=/datastore/<store>[/<ns>]` (the token's own rights; PBS
  answers that to every token), and per datastore `snapshots` and, when that fails for a
  namespace, `namespace`. One part of the jobs that cannot be read or understood makes the server `known: false`, because a missing list would look like
  "no jobs". PBS leaves out what a token may not see without saying so. Therefore a datastore without
  `Datastore.Audit` makes the server `known: false` too, if the token can see the datastore or a storage of the cluster uses it. The right must propagate; for a namespace of its own that is
  not needed. A namespace without it counts like a 403. PBS lists a removable datastore that is not mounted to every token: it is asked about only if a storage of the
  cluster or a sync job uses it.
- PBS leaves a datastore out of `/admin/gc` when it cannot read its state. See `errors` above.
- The snapshots of a copy are read again as soon as a run of its job has started or ended, so an old list is never held against a finished sync.
- A server that does not answer or refuses the token is not asked again for 30 s; nor is a single list that failed.

## Audit log

`OVERVISOR_AUDIT_DIR/audit-YYYY-MM.jsonl` (UTC month; on the Docker host: `/var/lib/overvisor/audit`, owner 10098, 0750),
and the same lines on stdout (logger `overvisor.audit`). Two lines per write: `attempt` before Proxmox is called,
then the result (the same fields plus `result`: status, and `upid` or `error`), linked by `id`:

```json
{"id":"…","user":"admin@…","oid":"…","method":"POST","route":"/api/v1/vms/{node}/{vmid}/power","target":{"node":"node4","vmid":214},"params":{"action":"shutdown"},"phase":"attempt","time":"2026-10-06T00:02:11.120+00:00"}
{"id":"…","user":"admin@…","oid":"…","method":"POST","route":"/api/v1/vms/{node}/{vmid}/power","target":{"node":"node4","vmid":214},"params":{"action":"shutdown"},"phase":"result","time":"2026-10-06T00:02:11.410+00:00","result":{"status":202,"upid":"UPID:node4:…"}}
```

Parameters go through the redaction rule below. If the attempt line cannot be written (disk full, permissions), the
route answers 500 `audit_failed` and Proxmox is not called. A failed result line is reported on stderr. Guard-rail
refusals after the attempt line (409 confirm mismatch, protected, moved) are audited with their result.

Notes on the routes:
- **Guest type.** For `/vms/…` the guest's type (qemu or lxc) and node come from `/cluster/resources`. A VMID that is
  not on that node answers 404 and is never sent to Proxmox.
- **`/live` details.** At most 8 Proxmox calls run at a time. A guest or node that Proxmox cannot answer for is left
  out, and the UI falls back to the resource list. The per-disk and per-NIC counters, QEMU feature flags and CPU flag
  list are dropped, as in the fixture build.

Status codes:

| Code | Body | When |
|---|---|---|
| 400 | `bad_request` | Bad node, VMID, timeframe or body (`detail` lists `{field, msg}`, never the values). Nothing is sent to Proxmox. |
| 400 | `digest_required` | A change of a container's resources, or of HA settings, without the `digest` of what it is based on. Nothing is sent to Proxmox. |
| 401 | `unauthenticated` | Missing, invalid or expired ID token. |
| 403 | `forbidden`, `csrf` | A caller other than the app container; no role; a write without admin; a write without the intent header or from another origin. |
| 404 | `not_found` | No such guest on that node. |
| 405 | | A method other than GET, POST, PUT or DELETE (the app nginx answers it first). |
| 409 | `moved`, `confirm_mismatch`, `protected`, `migrate_blocked` | Write guard rails. |
| 409 | `busy` | This container template is being downloaded on that node already. |
| 409 | `not_managed`, `wrong_state`, `state_unknown`, `template`, `restart_required`, `ha_ignored`, `container_rule`, `full_required`, `snapshot_required`, `id_taken`, `id_is_vm`, `other_guest`, `container_backup`, `conflict`, `slot_in_use`, `idmap`, `has_snapshots`, `not_pending` | The same for containers ("Container actions"). |
| 411, 413 | `length_required`, `too_large` | Chunked body; body over 64 KB. |
| 429 | `rate_limited` | More than 30 writes a minute by one user. |
| 500 | `audit_failed` | The audit line could not be written; Proxmox was not called. |
| 502 | `pve_refused` | Proxmox refused a write (its message in `detail`). |
| 503 | `writes_not_configured` | No ops token file. |
| 504 | `write_uncertain` | A write was sent and no answer came back; it was not repeated. For the create of a container `detail` also names its node and ID. |
| 504 | `container_no_answer` | Proxmox did not answer for the config of this container within 5 s, and nothing usable is cached. The cluster is not down. |
| 502 | `pve_unauthorized` (+ `upstream_status`) | Proxmox answered 401 or 403: the token is wrong or revoked. |
| 502 | `pve_error` | Any other 4xx from Proxmox. |
| 503 | `cluster_unreachable` | No endpoint answered, and nothing usable is cached. |
| 503 | `identity_not_checked` | CLU-01 re-review R3: a non-default cluster before its own cluster-id, and that of every registry entry before it, has been read and compared (so a duplicate entry is never served). A request starts that check (once per cluster, shared) and waits up to the read timeout for it; the default cluster never answers this. |

## Configuration (environment)

| Variable | Default | |
|---|---|---|
| `PVE_ENDPOINTS` | (required) | Comma list of `https://host:port`. Must be https, with no path. |
| `PVE_TOKEN_ID` | (required) | `user@realm!name`, e.g. `overvisor@pve!console`. |
| `PVE_TOKEN_FILE` | `/run/secrets/pve_token` | The raw secret, no newline. Read once at start. |
| `PVE_CA_FILE` | `/run/secrets/pve-root-ca.pem` | The cluster CA. Every node certificate is verified against it. |
| `OVERVISOR_GATE_APP_IP` | `172.31.255.3` | The only client address allowed. `/healthz` is also allowed from 127.0.0.1. |
| `APP_VERSION`, `GIT_REF` | empty | Reported by `/meta`. Set from the image's build args. |
| `OVERVISOR_SIGNIN` | `entra` | or `oidc`. The settings of each kind are in [docs/CONFIG.md](../docs/CONFIG.md); one of the other kind stops the start. |
| `OVERVISOR_TENANT_ID` | (Entra: required) | Entra tenant (GUID); or `sign_in.tenant_id` in `site.json`. |
| `OVERVISOR_CLIENT_ID` | (required) | The application's client id: the ID token's `aud`. |
| `OVERVISOR_VIEW_GROUP` | (required, or the list) | Entra: object id of overvisor-users. Others: the group's name. |
| `OVERVISOR_ADMIN_GROUP` | (required, or the list) | The same for overvisor-admins. Must differ from the view group. |
| `OVERVISOR_SIGNIN_EMAILS_FILE` | none | `oidc` only: the list of addresses (in `.env`: `OVERVISOR_SIGNIN_EMAILS_DIR`, its directory). |
| `OVERVISOR_ORIGIN` | (required) | `https://` and the console's host name: the only `Origin` a write may come from. |
| `PVE_OPS_TOKEN_ID` | `overvisor-ops@pve!console` | The write token. Must differ from `PVE_TOKEN_ID`. |
| `PVE_OPS_TOKEN_FILE` | `/run/secrets/pve_ops_token` | Its secret. Missing or unreadable at start: the API starts, writes answer 503, `/me` says `writes: false`. Read again before every write. |
| `OVERVISOR_AUDIT_DIR` | `/var/lib/overvisor-api/audit` | Where the audit files go. |
| `OVERVISOR_STATE_DIR` | `/var/lib/overvisor-api/state` | PROV-01: saved SSH public keys and jobs. |
| `OVERVISOR_SITE_FILE` | `/etc/overvisor/site.json` | GEN-01: tags, time zone, `source_url` and the rest of this deployment's policy ([docs/CONFIG.md](../docs/CONFIG.md)). Required. |
| `OVERVISOR_CLUSTERS_FILE` | `/etc/overvisor/clusters.json` | CLU-01: the cluster registry. Absent or empty: one cluster from the `PVE_*` variables. |
| `OVERVISOR_CLUSTER_ID`, `OVERVISOR_CLUSTER_NAME` | (required without a registry), the id | That cluster's id, in every URL and audit line, and its name. |
| `OVERVISOR_SITE` | none | CLU-01: the site shown for the cluster built from the environment. |
| `OVERVISOR_ALERTS_URL` | `alerts_url` in `site.json`, else alerts off | OPS-01: Alertmanager `…/api/v2/alerts`; http(s), no credentials, no query. Fetched with a plain GET, no token. Set but empty: alerts off. |

A bad or missing value stops the process at start, with a message that names the variable or file but never the
secret.

## Behaviour

- **Failover.** Endpoints are tried in order. A connect error, a timeout (connect 3 s, read 10 s), a 5xx or a
  non-JSON answer marks an endpoint bad for 60 s, and the next one is tried. 401 and 403 are not failover reasons:
  they go straight to the caller. When every healthy endpoint fails, the penalised ones are tried last, oldest
  penalty first. Each skip is logged to stderr with its reason.
- **Cache.** Per-route TTLs (table above). One fetch per key at a time (single-flight): callers waiting on the same
  key share it, and a caller that disconnects does not cancel it. If the cluster is unreachable, the last value is
  served with `"stale": true` for up to 60 s after it expired. After that the route answers 503. A 401 or 403 is
  never hidden behind stale data.
- **Access log.** One JSON line per request on stdout. Fields: time, user and oid (from the verified ID token), auth
  (`ok` or the refusal reason), client, method, route, path, status, ms, upstream_ms, upstream_calls, endpoint and
  cache (hit, miss or stale). Headers are never logged wholesale; the token never.

## The redaction rule

`app/redact.py`, applied to every payload before it is cached. Any key at any depth whose name matches
`/(password|passwd|secret|token|key|cipassword)/i` is dropped. `keyboard` and `sshkeys` are kept, because public
keys are not secrets. Over the test data in `fixtures/acme-lab/`, the rule removes `cipassword` (VM 290's config) and the
PBS storage's `encryption-key` and `pbs-masterkey`. Nothing else is removed (`tests/test_redact.py`).

## Guarantees

- **Reads stay read-only.** The read client (`app/pve.py`) has a single request method, `get`, and uses the read token.
- **Writes go through one door.** Write methods exist only in `app/pve_ops.py`, whose one public method, `call`, needs
  an open audit record. `tests/test_static.py` fails the build if a write-method call appears anywhere else in `api/`
  outside the tests, if `pve_ops.py` grows another public method, or if any of its calls bypasses the audited wrapper.
- **Fixed paths.** Paths sent to Proxmox come from fixed templates and validated values: node names from the
  cluster's own list (a strict name pattern until it is known), VMIDs 100–999999999, and the three timeframes. As a last
  check, the client refuses any path or parameter outside a strict character set.
- **No generic route.** The routes are exactly the lists above (`test_static.py` compares the app's route table).
- **TLS is always verified.** `CERT_REQUIRED` with hostname checking, against `PVE_CA_FILE`. There is no setting,
  variable or code path that turns verification off. The client refuses a context that does not verify, and the tests
  grep the source for the usual ways to disable it.
- **Who may call.** The tokens never leave the process: no log, error, `/meta` or response contains them. The tests
  capture every log at DEBUG and every response, and check. Only the app container's gate address may call
  (middleware, 403 otherwise). uvicorn runs with `--no-proxy-headers`, so the address is the TCP peer and cannot be
  spoofed with `X-Forwarded-For`.

## Route check (DEPLOY-01)

`python -m app.routecheck` builds this code's route table offline (a throwaway configuration: no token, no host file,
no network) and reads the app image's `api-calls.json` (the path families the UI bundle calls, written at build time by
`scripts/api-calls.mjs`) on stdin. It prints `{"ok", "routes", "calls", "unmatched"}` and exits 1 when the bundle calls a
path that has no route, which would get 404 "unmatched". `scripts/smoke.sh` runs it inside the running
`overvisor-api` on every deploy:

```sh
docker exec overvisor cat /usr/share/nginx/html/api-calls.json | docker exec -i overvisor-api python -m app.routecheck
```

The deploy and smoke scripts' own tests live here too (`tests/test_deploy_script.py`, `test_smoke_script.py`,
`test_deploy_manifest.py`). They run `scripts/deploy.sh` and `scripts/smoke.sh` against stub git, docker, sudo, nginx,
curl and stat (`tests/deployharness.py`, `tests/deploy_fixtures/stub.py`); nothing real is called.

## Develop and test

Python 3.13 in the image. The tests also pass on 3.14.

```sh
cd api
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

The tests mock Proxmox with respx and answer from `fixtures/acme-lab/` (`tests/pvemock.py`, which also keeps a task table
for the write routes), and sign their own ID tokens with throwaway RSA keys against a fake JWKS (`tests/entra.py`). No
request leaves the process.

To update a pin, edit `requirements.in` and run `pip-compile --generate-hashes --allow-unsafe --strip-extras -o
requirements.txt requirements.in`. Then compile `requirements-dev.in` the same way.
