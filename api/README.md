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

## Roles per cluster

Optional, per cluster in `clusters.json`:

    "access": {"view": ["<group>", …], "admin": ["<group>", …]}

The groups are named as the sign-in names them: Entra's object ids (capitals do not count), another provider's group names (compared exactly).

| Person | Cluster without `access` | Cluster with `access` |
|---|---|---|
| in the global admin group (`OVERVISOR_ADMIN_GROUP`) | admin | admin |
| in the global view group (`OVERVISOR_VIEW_GROUP`) | viewer | nothing, unless a group of `access` says so |
| in a group of `access.view` / `access.admin` | as the global groups say | viewer / admin; in both: admin |

**Without `access` in any entry every answer and every log line is as before**: all that follows holds only when at least one entry has it ("limited" below).

- **Refusals to start**, each naming the cluster: `access` is not an object with exactly the two keys `view` and `admin`; one of them is not a list of 0 to 20 different
  names (Entra: different also without regard to capitals); no group in either; with Entra, a name that is not a GUID; with another provider, one that is not a group's name
  (the rule of `OVERVISOR_ADMIN_GROUP`: no comma, quote, `$`, `#`, `` ` `` or backslash); `access` together with the list of e-mail addresses. The global view group may be named:
  in `view` it says "everybody who signs in". One group may be in both lists.
- **In the code**: `verify()` gives a `Person`, which has no role. Only `Person.on(access)` gives an `Identity`, with the roles on that one cluster. `ClusterRoute` makes it, where it
  also chooses the cluster's app, so the cluster that is asked and the one that the role is for cannot differ. The console's websocket does it once more by itself.
- A change of a group counts from the next ID token (about 50 minutes, or after signing in again). A change of the file counts after a restart of the API.

**What is answered when limited:**

| Request | Answer |
|---|---|
| anything under `/api/v1/clusters/{cid}/…`, `/me` too, without a role on `{cid}` | 404 `{"error": "not_found", "detail": "unknown cluster"}`, byte for byte that of a cluster that does not exist. It comes before every other text about the cluster (misconfigured, duplicate, not identified) and without a call to Proxmox |
| an old route without a cluster, without a role on the default cluster | the same 404 |
| a write, or another route for admins, as a viewer of that cluster | 403 `forbidden`, `"Needs admin on <name of the cluster>"` (not limited: `"Needs overvisor-admins"`). Also `why_not` of `/cluster/balance/settings` |
| anything, by a person with no role on any cluster | 403 `"Needs overvisor-users"` as before, whatever the cluster; `/api/v1/clusters/{cid}/me`: the 404 above, for every `{cid}`. The old `/api/v1/me` is the one that says why: 200 `{user, name, roles: [], writes: false, groups_claim, no_role, sign_out?}`, never with `writes_reason` |
| the console's websocket without a role on the cluster | closed before it is accepted, as for an unknown cluster (the browser sees HTTP 403), also with a ticket |

- **`GET /api/v1/clusters`**: only the clusters on which the person has a role. Every row has `role`: `"admin"` or `"viewer"`. `default` (an id, and the boolean of each row) is the first
  cluster that this person sees; `order` and `attention` name only those that are seen. A text that would name another entry says "another cluster" (`error`, `duplicate_check_detail`; the same in
  409 `duplicate_cluster` and 503 `identity_not_checked`). **For a person in the global admin group every row also has `access`**: `null` (all who sign in), or
  `{"view": [...], "admin": [...]}` as the file has it. No other person gets this key, and nobody when not limited:

      {"data": [{"id": "acme-lab", "name": "acme-lab", "role": "admin", "access": null, "default": true, …},
                {"id": "lab2", "name": "lab2", "role": "admin", "access": {"view": ["lab2-viewers"], "admin": []}, "default": false, …}],
       "default": "acme-lab", "order": ["acme-lab", "lab2"], "attention": […], …}

  With [`group_names`](../docs/CONFIG.md#group_names) in `site.json` the answer also has `group_names`, `{"<group>": "Name"}`, for the groups in these `access` that have a name. For display only: `access` keeps the groups as they are.
- **`GET /api/v1/site`**: `default_cluster` is the first cluster that this person sees. (A person who sees none gets the 403 above; should it ever be answered, it is `null`.)
- **Moving a VM**: the target must be a cluster on which the person is **admin**. `move/targets` lists only those. `move/plan` and `move` answer for any other one, a viewer's too, what they answer
  for a cluster that is not in clusters.json: 400 `bad_request`, `"cluster: another cluster of clusters.json"`. The check runs again right before the write. `moved` has `there` and `remove` only with a role on the target,
  else both are null and the target is not asked. **Known and kept:** who sees a cluster sees where its VMs were moved (the target's name, node and number, and how the move ended): in the job, in `moved`, in the
  audit log and in Proxmox's own task log.
- **Alerts** that match no guest and no node: only for a person who sees every cluster of the list. For anybody else they are left out of `GET /alerts`, of `alerts` and `n1_alerts` in `/cluster/overview`, and of
  `alerts` (the number) and `n1_alerts` in `/clusters`. `GET /alerts` and `alerts` in `/cluster/overview` then have `hidden: true`, on every cluster; the key is absent otherwise.
  In `/clusters` every row with a `summary` then has `alerts_hidden: true` (beside `summary`), for the same people and just as absent otherwise. Both say that such alerts are not shown to this person, not that there are any now.
- **`GET /cluster/backup-copies`**: a backup server can hold the datastores of several clusters. For a person who does not see every cluster `servers[].datastores` has only those that are in `locations`, and `servers[].syncs` only
  the jobs with both ends there; `verify` and `prune` only the jobs whose namespace holds one of them. An error about another place has `location: null`. The texts that can name another place are fixed ones: `errors[].error`, a server's `why` and a copy's `why`. The states and numbers stay.
- **A refused move** (`move_blocked`): the audit log gets the ids of the checks that stand in the way, `"move_blocked: space, vmid"` (also `storages`, `bridges`: no place was given for one), not their texts. The person who asked gets the texts.
- **A slash too many** at the end of a path is 404, no redirect: that led to the first cluster's route. This holds without `access` too.
- **Log lines**: `role_from` in the audit log (so in `/audit` too) and the access log: `"global"` or `"access"`. Access lines without a role on a cluster have none.

## Each person's own sign-in to Proxmox

`app/personpve.py`. Optional, per cluster in `clusters.json`: `"person_signin": "<realm>"`, the name of an OpenID realm of that Proxmox cluster, and `"person_signin_hours"`
(1 to 12, default 8). Without it the routes say `off`. **With it, every change on that cluster is made with the person's own ticket.**

| Route | What |
|---|---|
| `GET /clusters/{cid}/pve-signin` | `mode`, `realm`, `signed_in`, `as`, `since`, `until`, `problem`, `rights` (by area: `all`, `some`, `none`, and what is `missing`). Asks Proxmox only with the person's own ticket |
| `GET /clusters/{cid}/pve-signin/may?on=` | which privileges the person has on one path: `vms/<id>`, `storage/<id>`, `nodes/<name>` or `cluster`; anything else is 400. `data`: `{"path": "/vms/104", "privileges": [names]}`, or `null` when it is not known (no sign-in, no or an unusable answer). Kept 60 s for that sign-in |
| `POST /clusters/{cid}/pve-signin` `{"back": "/c/<cid>/…"}` | begins, answers `{"go": "<the provider's address>"}`. 409 `off`, `no_user_name`; 429; 502 `other_provider`, `pve_refused`; 503 `cluster_unreachable`, `too_many_signins` |
| `DELETE /clusters/{cid}/pve-signin` | forgets the ticket, answers as `GET` |
| `GET /pve-signin/callback` (root) | ends the sign-in on the node that began it; always 303, to the kept `back`, or to `/` when it is nothing that this person began. What went wrong is the `problem` of the next `GET` |

Every role on the cluster may use them. `tests/personpve.example.json` has an answer for each state, and `tests/cln.example.json` those of `may`.

- **`may` is a help for the page's buttons, never the guard.** Proxmox judges every change itself. Proxmox gives each privilege with 1 or 0, which says whether it
  holds below the path too: both count as there.
- **The provider** must be Overvisor's own (with Entra: the same tenant). The user in Proxmox's answer must be exactly `<preferred_username>@<realm>`, or the ticket is dropped.
  While another person (issuer and id) holds a ticket for that user on that cluster, the sign-in is refused.
- **The ticket** is in memory only, by issuer, person and cluster. A restart forgets it. It goes at sign-out, `DELETE`, other groups or roles in the ID token, a 401, `until`, and other settings of
  the cluster. It is renewed when it is used after an hour; one that is not used for two hours is over. While a cluster has the setting, `/me` always gives `sign_out`, so that signing out passes by here.
- **`SignIns.ticket(person, cid)`** gives the ticket, renewed when needed, or the reason why there is none. Nothing falls back to a shared token.
- **Audit**: the "attempt" line is written before Proxmox is asked to end the sign-in, which may create the user there; signing out of Proxmox has its lines too.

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
- An unknown `cid`, or one on which the person has no role ("Roles per cluster"), answers 404 `not_found` "unknown cluster"; a cluster whose token or CA file cannot be read at start answers 503
  `cluster_misconfigured` (the others still work); a second entry for the same Proxmox cluster (same `cluster-id` in
  `/cluster/status`, checked on start) answers 409 `duplicate_cluster` and is logged.
- A cluster without `ops_*` is read-only: writes answer 503 `writes_not_configured` with
  `"Read-only: no ops token for <cid> in clusters.json"`, and `/me` says so in `writes_reason`. Not so with `person_signin`: there the token may be left out.
- Audit lines and access-log lines carry `cluster`. `/audit` and `/activity` of a cluster show its own lines (lines
  from before CLU-01, without the field, belong to the default cluster).
- Alerts: a non-default cluster shows only the alerts whose target matches one of its nodes or guests; the rest
  belong to the default cluster.

| Route | What | Cache |
|---|---|---|
| `GET /api/v1/clusters` | The registry and a live summary per cluster: `{data: [{id, name, site, default, state (ok\|misconfigured\|duplicate), reachable, writes, writes_reason, error, summary: {quorate, nodes, guests, cpu, memory, storage, alerts, versions, balance: {state, colour, detail}}}], default, attention, order}`. `attention` is the ids sorted by attention needed (unreachable/misconfigured/duplicate, no quorum, alerts, N+1 failing, balance). The default cluster's summary has 8 s; the others have **2 s in all** (re-review R5): one that has not answered by then is shown from its last summary (`slow: true`, `summary.stale: true`) or, with none yet, as `reachable: null, error: "slow", pending: true`, and its summary goes on in the background (8 s; an unreachable answer holds it "unreachable" for 30 s). Non-default rows carry `duplicate_check` (`done` \| `pending`, with `duplicate_check_detail`; re-review R3), the default `n/a` | the summary's parts (5–60 s) |
| `GET /api/v1/attention` | What needs attention over all clusters that the person sees (below). Any signed-in user | that of `/clusters`; backups and updates: read in the background, at most every 5 min |
| `GET /api/v1/clusters/{cid}/cluster/overview` | The cluster view: quorum, versions (`mixed`), CRS mode and options, HA master, aggregates (nodes, CPU weighted by cores, memory, storage: shared once, local per node, PBS separately; guests running/stopped/templates/HA/HA errors), alerts, late backups (the Backups page's own count, below), the nodes table, and the balance state below | 30 s |
| `GET /api/v1/clusters/{cid}/cluster/rrd?timeframe=hour\|day\|week` | Every online node's `rrddata`, combined per time bucket: `{cluster: [{time, cpu (weighted by cores), cpu_used, cores, mem, memused, memtotal, nodes}], nodes: {<node>: [{time, cpu, mem, load, …}]}}` | 60 s (hour), 300 s |
| `GET /api/v1/clusters/{cid}/cluster/backup-copies` | Where every guest's backups are, from Proxmox Backup Server: the places, the state of each copy, the server's jobs. Any signed-in user | jobs 30 s, lists of snapshots 120 s, or until a backup task of Overvisor has ended |
| `GET /api/v1/clusters/{cid}/cluster/backups` | The Backups page: every guest's backups, the backup jobs with their last run, backups of deleted guests (below). Any signed-in user | 30 s; the backup listing 300 s, shared with the overview |

**What needs attention** (`app/attention.py`; root, like `/clusters`; an example of the whole answer is `tests/attention.example.json`):

    {"data": {"items": [{"cluster", "kind", "level": "act"|"watch", "text", "where": {"type": "cluster"|"node"|"guest"|"storage", "name", "vmid": int|null, "count": int},
                         "since": epoch|null, "to": "/c/acme-lab/…"|null}],
              "more": int, "checked": [{"cluster", "source", "state": "ok"|"old"|"unknown"|"off", "at": epoch|null, "why": str|null}]}, "fetched_at", "stale"}

- **Rows.** `act`: `unreachable`, `misconfigured`, `duplicate` (`to` is null: there is no page), `no_quorum`, `node_offline` (not in maintenance), `ha_error` (`error`, `fence` or `recovery`, as the card counts),
  `alert` of severity `critical` or `page`, `storage_full` from 90 %. `watch`: other alerts, `n1`, `storage_full` from 80 %, `backup` (late or never; a failed verification is a second row), `reboot`, `updates` (packages wait,
  or a node runs an older Proxmox VE than another), `lists_old` (older than 48 h, or the last refresh failed), `job` (failed or interrupted in the last 24 h; not one that a person stopped).
  Alerts of one name are one row for each cluster, vulnerability alerts are none, and the N+1 alerts are the `n1` row.
- **Order**: act first, then the clusters as in `attention` of `/clusters`, then the kind, then the name. At most 200 rows; `more` is the number of those left out.
- `to` has the filter for exactly what the row counts: `/backups?show=late` or `?show=unverified`, `/storage?name=<storage>`, with `&node=<node>` when it is a local one.
- **Half an answer is `unknown`:** a node that only one of `/cluster/status` and `/cluster/resources` lists, more than one node without the quorum row, no quorum row of HA, or a storage of `/storage` that an online node should have
  and does not list. Not a disabled storage, a node outside its `nodes`, or the local storages of a node that is offline.
- `where.count` is the number of alerts, guests, nodes or jobs behind the row, and `name` the first five names. `text` says all that is needed and is one line of plain text, cut and without control characters, but it can hold
  names from Proxmox and Alertmanager: show it as text only. `since` only where a source gives a time.
- **`checked`** has every cluster of the list with the six sources `cluster`, `alerts`, `storage`, `backups`, `updates` and `jobs`. `unknown`: it, or a part of it, could not be read; `why` says what, and rows that were found are there all the
  same. `old`: the last answer of a cluster that is slow or does not answer now (`at` is when it was read), or backups and updates older than 15 min. `off`: not set up. **"Nothing needs attention" is true only when all are `ok` or `off`.** A backup storage without a size is `unknown`, "Size not known: …": Proxmox hides it when the storage's account may not see it. An `ok` can have a `why` too: another storage without a size, or
  that alerts without a target are not shown to this person (said to everyone who does not see all clusters, whether there are any or not).
- **Speed.** `cluster`, `alerts` and `storage` come out of the summary of `/clusters`, with its waiting times. `backups` and `updates` never hold the answer up: a request starts their read when the last one began 5 min ago or more, one read for all
  viewers, each cluster on its own, only when somebody with a role there asks. Within a cluster one is read after the other. One that has not ended after 60 s is `unknown`, "No answer", until it does; no other read of that cluster begins
  before. Until the first one ends: `unknown`, "Not read yet". A failed read is not repeated sooner.
- **Roles** are checked at the request. A cluster without a role is not in the answer, not asked and not waited for. The title of a move to such a cluster says "another cluster".
- The limits of a storage, which version is behind and the age of the lists are the page's rules (`src/lib/health.js`, `src/lib/updates.js`); `src/lib/attention.cases.json` holds cases that both sides must answer alike.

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
    only on a cluster where people sign in to Proxmox themselves (`person_signin`):
      unread: [{ storage, state: sign_in|part, text }]    and in each guest   unknown: text|null
    last of a guest: null or { ctime, size, verified: ok|failed|null, encrypted, volid, location }

- **Where people sign in to Proxmox themselves** (`app/backuplists.py`) the ops token reads no backup. A storage on a backup server of `site.json` is read from that
  server, for everybody, if all backups there belong to the storage's user. Any other storage is read with the ticket of the person who looks, and shown to that person
  only. `unread` names each storage that was not read (`sign_in`) or may not be shown whole (`part`: Proxmox leaves out what an account may not see without saying so).
  A guest that would be late while something was not read is not `late`: `unknown` says why. `errors` are reads that failed. The same `unread` is in
  `GET /vms/{node}/{vmid}/backups` (in `data`), in `GET /nodes/{node}/storage/{storage}/content?content=backup` (beside `data`) and in the overview's `backups`, where
  `unknown` is the number of such guests. `/attention` reads without anybody's sign-in: `ok` when every guest is fine by the backup servers, else `unknown`.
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
| `GET /api/v1/vms/{node}/{vmid}/rrd?timeframe=hour\|day\|week` | `…/rrddata?timeframe=…&cf=AVERAGE`. `[]` while Proxmox has no data yet (its 500 "No such file"). No 500 of a chart marks the endpoint bad | 30 s (hour), 300 s (day, week) |
| `GET /api/v1/live` | `/cluster/resources`, plus `status/current` and hour `rrddata` for every running guest, and `/nodes/{n}/status` and hour `rrddata` for every online node; shaped like `fixtures/acme-lab/metrics.json` | 30 s |
| `GET /api/v1/remotes` | none: `[]` until PDM | |
| `GET /api/v1/meta` | `/version` (60 s); `{version, ref, source_url, endpoint_in_use, pve_version, fetched_at, stale}`. `fetched_at` is the age of `/cluster/resources` | |
| `GET /api/v1/site` | none: the browser's part of `site.json` (name, time zone, `source_url`, tag meanings and colours, which addresses are never a VM's own, the usual template) and `default_cluster`. No sign-in ids, no alert address | |
| `GET /healthz` | none: `{"ok": true}`. Liveness only; `/api/v1/meta` is the deep check | |
| `GET /api/v1/me` | none: `{user, name, roles, writes, groups_claim or email_claim, no_role?, sign_out?, writes_reason?}` | |
| `GET /api/v1/sign-out` | none: deletes the session cookies and answers 302 to the provider's sign-out address (OIDC-01). Without a valid token, or (from the app's nginx) when the API is down: 302 to `/oauth2/sign_out`, which ends our session | |
| `GET /api/v1/tasks?since=` | `/cluster/tasks`, since (default now − 1 h, at most 7 days back); Overvisor's tasks first, with `overvisor: true` and `by` (the admin who started it, from the audit log) | 3 s |
| `GET /api/v1/tasks/{node}/{upid}` | `/nodes/{node}/tasks/{upid}/status`; a task that has just ended drops the cached guest data | |
| `GET /api/v1/tasks/{node}/{upid}/log?start=` | `…/log?start=&limit=500` → `[{n, t}]`. `(value hidden)` stands for a value and all that follows it: after a raw LXC option (`lxc.<name>`) or `env` with `:` or `=`, and after `unable to parse config:` or `unable to parse value of '<key>' -`, in every task and for everyone. The same holds for every other text of a task: `status`, `exitstatus`, `detail` of `/activity` and its CSV, a job step's `detail`, the reason on the Backups page, and Proxmox's text when it refuses a write: in the 502 answer (`detail` and `errors`), in the audit file and in `error` of `/audit`. An audit line from an earlier version keeps its text in the file; `/audit` and `/activity` hide the value when they read it, except where that version had taken out a line break or a colour code, so that `env` or `lxc.<name>` no longer begins a word. In the same places the JSON of a `tunnel command '{…}'` is shown as `{…}` (a failed move to another cluster writes the VM's whole config there), and an API token's secret as `(value hidden)` | |
| `GET /api/v1/audit?limit=&before=` | none: the audit log, newest first (admin only) | |
| `GET /api/v1/vms/{node}/{vmid}/pending` | `{qemu\|lxc}/{vmid}/pending`; the values of `cipassword` and of a container's `env`, raw `lxc.*` entries and unknown options are never returned | 10 s |
| `GET /api/v1/nodes/{node}/storage?content=images\|iso\|…` | `/nodes/{node}/storage?content=` | 15 s |
| `GET /api/v1/nodes/{node}/storage/{storage}/isos` | `…/storage/{storage}/content?content=iso`; only well-formed `<storage>:iso/<file>.iso` volumes of that storage | 30 s |
| `GET /api/v1/nodes/{node}/capabilities/cpu\|cpu-flags\|machines` | `/nodes/{node}/capabilities/qemu/…` | 300 s |
| `GET /api/v1/nodes/{node}/bridges` | `/nodes/{node}/network?type=any_bridge`, reduced to `iface type active bridge_vlan_aware bridge_vids comments cidr`; only `bridge`/`OVSBridge` rows with a valid name | 60 s |
| `GET /api/v1/mappings/pci\|usb?node=` | `/cluster/mapping/{pci,usb}` (with `check-node` when `node` is given) | 60 s |
| `GET /api/v1/vms/{node}/{vmid}/ips` | UI-02: `qemu/{vmid}/agent/network-get-interfaces` (read token, its own 5 s timeout; an agent error never marks the endpoint bad) → `{interfaces: [{name, mac, ipv4: [{address, prefix}], ipv6: […]}], reason}`; loopback dropped, names and counts bounded; `reason` is `not configured`, `not running`, `timeout`, `not permitted`, `VM not running`, `template`, `unreachable` or `agent error` and never fails the request. A container: `lxc/{vmid}/interfaces`, the same shape; `reason` is `container not running`, `template`, `timeout`, `not permitted`, `unreachable` or `read error`; only `CT <id> not running` and `got timeout` in Proxmox's answer, or no answer within the 5 s, are the container's; any other error but 401 and 403 goes on to the next endpoint. `unreachable` is not cached | 60 s, single-flight |
| `GET /api/v1/ips` | UI-02: the same for every running VM and container of `cluster/resources`, at most 6 of these calls at a time; one row per guest `{vmid, node, interfaces, reason}`, a guest's failure is its reason | 60 s, single-flight |

## A person's own sign-in to Proxmox

Per cluster in `clusters.json`: `"person_signin": "<realm>"`, the name of an OpenID realm in Proxmox, and `"person_signin_hours"` (1 to 12, default 8).
Without `person_signin` the state says `off` and the other routes do nothing. With it, every change is made with the person's own ticket (below). Setting it up:
[docs/INSTALL.md](../docs/INSTALL.md).

**Changes on a cluster with `person_signin`:**

- The request to Proxmox carries the ticket's cookie and `CSRFPreventionToken`, never `Authorization`. No ticket, an ended one or a 401: the change is not sent or
  ends there, and is not retried with a token.
- A changing route, for a person who may make the change here but has no good ticket: 409 `{"code": "pve_signin", "detail": "Sign in to Proxmox on <cluster> first"}`,
  before the audit line, before any call and before an upload's body is read. Dry runs and checks that only read need no ticket.
- Proxmox's 403 comes back as 403 `pve_forbidden`, "Your Proxmox account may not do this: <its text>".
- A job keeps the person, never the ticket. A job has `mine` (the asker started it). Without a ticket a step is `waiting` ("Waits until <person> signs in to Proxmox"), goes on after that person signs in
  again, and fails after 1 hour. Stop works while it waits.
- `vncproxy`, `termproxy` and their websocket use the same ticket. The end of the ticket does not close an open console.
- The ops token is sent only for the list in [docs/SECURITY.md](../docs/SECURITY.md) "What still uses the write token": the firewall undo and SDN's lock. Its
  one read is `GET /access/permissions?path=`, about itself, directly before a change that may need one of the two. `ops_token_id` / `ops_token_file` may be left out; then firewall changes (they need the undo) and taking SDN's lock are refused with the reason.
- Backups on a connected backup server are read from it (`backup_servers`), in the same shape as from Proxmox. Other backup storages are read with the asking
  person's ticket, and cached for that person only. Such a list is whole only with VM.Backup on `/vms` and below and Datastore.AllocateSpace on the storage.
  A storage that was not read is named; no guest is called late or fine from it. `GET /attention` reads backup servers only.
- The check before a migration, the reach check of a move and the reads inside a restore use the person's ticket: without one, 409 `pve_signin`.
- The audit lines of a change have `pve_user`. Activity and Tasks show a Proxmox task of `name@realm` as that person's, once.
- One Proxmox account, one person: the first (issuer, id) to sign in as an account is kept in the state directory; another is refused.

| Route | Who | What |
|---|---|---|
| `GET /api/v1/clusters/{cid}/pve-signin` | any role on the cluster | the state; asks Proxmox only with the person's own ticket |
| `POST /api/v1/clusters/{cid}/pve-signin`, `{"back": "/c/…"}`, with the headers of a write | any role on the cluster | `POST /access/openid/auth-url` on one endpoint; answers `{"go": "https://…"}`, on the origin of Overvisor's own provider |
| `GET /api/v1/pve-signin/callback?code=…&state=…` (not under a cluster) | the person who began | `POST /access/openid/login` on the same endpoint; always 303 to the `back` that was kept |
| `DELETE /api/v1/clusters/{cid}/pve-signin`, with the headers of a write | the person | forgets the ticket |

**Changes** on such a cluster (`app/pve_ops.py`, `_auth`):

- Without a ticket a changing route answers 409 `{"error": "pve_signin", "code": "pve_signin", "detail"}` before the audit line, any request and an upload's body. Checks and plans that need only the read token need none.
- Proxmox's 403 is 403 `pve_forbidden` with its words; its 401 ends the ticket and is 409 `pve_signin`. Nothing is sent again with the ops token.
- The ops token makes one read, `PveOpsClient.own_rights`, for `WriteContext.undo_problem` only: not kept, and in no check or plan. Else it is left for `TOKEN_MAY` (taking back a firewall change, unlocking SDN) in Overvisor's own audit lines. `ops_token_id` and
  `ops_token_file` may be left out. Then, or when Proxmox (asked with that token itself, directly before the change) gives no answer or does not say that it has the privilege, a change of the
  cluster's firewall that may need an undo is refused with 409 `lockout_guard`, check `no_way_back`, and every change of SDN with 409 `no_own_token`. All else works.
- The check before a migration (`GET …/migrate`), the plan of a move to another cluster and the reads inside a restore go with the person's ticket: 409 `pve_signin` without one.
- A job's step without a ticket is `waiting`, for at most an hour; it goes on when the same person signs in. `POST /api/v1/imports/{job_id}/stop` stops any job that waits so.
- `mine` in a job, `pve_user` in an audit line. `state/pve-accounts.json` keeps which person each Proxmox account belongs to; only a person at the machine takes a line out.
- A new changing route needs a line in `tests/personpve.cases.json` (`tests/test_personpve_sweep.py`).

The state is `{"data": {"mode": "off"|"on", "realm", "signed_in", "as", "since", "until", "problem", "rights", "changes": "person"|null}, "fetched_at", "stale"}`. `rights` is a list of
`{area, path, state: "all"|"some"|"none", missing}`, or null when not signed in or not readable (then `problem` says why).
`all`: nothing is missing at the area's path and at every path below it that Proxmox lists. `missing` has at most 6 entries and then "and N more"; one that is
missing below names its path ("VM.Allocate on /vms/200"). An area's path that is not in Proxmox's list is asked for by itself (`?path=`). A sign-in and a sign-out each
write their two audit lines. The ticket is in no answer, log or audit line.

## A fresh sign-in before risky changes

Optional, for the whole installation: `OVERVISOR_STEP_UP` = `off` (default), `fresh` or `acrs`. Setting it up: [docs/INSTALL.md](../docs/INSTALL.md); what it protects from: [docs/SECURITY.md](../docs/SECURITY.md).

| Route (not under a cluster) | What |
|---|---|
| `GET /api/v1/fresh-signin` | `{mode, until, problem}`, for this person in this browser. `mode`: `off`, `fresh`, `acrs`, or `unusable` when the settings have a mistake. `until`: epoch seconds or null. `problem`: a sentence to show, or null |
| `POST /api/v1/fresh-signin` `{"back": "/c/<cid>/signed-in"}`, with the headers of a write | begins, answers `{"go": "<the provider's address>"}`. 409 `off`; 403 `csrf`; 429 `rate_limited`; 503 `fresh_signin_unusable`, `provider_unreachable` |
| `GET /api/v1/fresh-signin/callback` | ends it; always 303, to the kept `back`, or to `/` when nobody began it in this browser. Whether it worked, only the next `GET` says |

`tests/freshsignin.example.json` has an answer for each case.

- **The flow**: authorization code with PKCE S256, `state` and `nonce`, good once and for 5 minutes, one under way per person. `fresh` sends `prompt=login` and `max_age=0`; `acrs` asks for the context in the `claims` parameter, for the ID token.
- **The ID token** passes the checks of every request, then: `nonce`, the same issuer and person as the session, `auth_time` (a whole number, at most 60 s ahead and 10 minutes old), and with `acrs` exactly the context that is set.
- **Good until** `auth_time` + 10 minutes. The browser has a random value in a `__Host-` cookie (`SameSite=Strict`), the API its hash, in memory. A second, short cookie (`SameSite=Lax`) ties the callback to the browser that began.
- **A risky change without it**: 409 `{"error": "fresh_signin", "code": "fresh_signin", "detail"}`, before 409 `pve_signin`, the audit line, any request to Proxmox and an upload's body. With a mistake in the settings: 503 `fresh_signin_unusable`. Checks, plans and dry runs do not ask.
  A job asks once, at its start.
- **Every changing route is on one of two lists**, risky or not. A new one must be put on one of them, or a test fails.
- **Network cards**: `PUT …/hardware`, `PUT …/resources` and both `…/pending/revert` are on the second list, but ask by their body: a `net[n]` that is added, deleted or reverted, or whose `firewall`, `bridge`, `tag` or `trunks`
  differ from the config. So they ask after 409 `pve_signin` and may read the config first; still before the audit line and any change. A config that cannot be read, or has another `digest` than the body: asked.
- **Audit**: an attempt line before the code is exchanged, and its result; `fresh_at` on the lines of a risky change.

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

## The firewall (FW-01)

Reads only, with the read token. `app/fwview.py` reads, `app/fwstate.py` decides (pure: configs in, facts out). Any signed-in user. The
paths are relative to `/api/v1/clusters/{cid}`. What can be changed: a guest's firewall, and the
cluster's security groups, aliases, IP sets, rules, `policy_in` and `enable`. See the three sections after this one.

| Route | Proxmox call(s) | Cache TTL |
|---|---|---|
| `GET /firewall` | `cluster/firewall/options`, `rules`, `groups`, `groups/{g}`, `aliases`, `ipset`, `ipset/{name}`; `cluster/sdn/vnets?pending=1` and per VNet `firewall/rules` (only to see which security groups they name); per online node `firewall/options`, `firewall/rules`, `services/pve-firewall/state`, `services/proxmox-firewall/state`; and the guest reads below (who uses a security group) | 30 s |
| `GET /firewall/guests` | per guest `config?current=1` (only the NICs are kept), `firewall/options`, `firewall/rules`; at most 6 guest reads at a time, 8 s per guest, 25 s for all of them | 60 s |
| `GET /vms/{node}/{vmid}/firewall` | the guest's `config?current=1`, `firewall/options`, `rules`, `aliases`, `ipset`, `ipset/{name}`; VMs and containers. It never waits behind the read of all guests. With `firewall_guard` set also the guest's `status/current` and its addresses (guest agent; container: `interfaces`, both through `app/ctstate.py`), `cluster/status` (5 s), and of a container both configs for the policy, for `writable` | 10 s |
| `GET /vms/{node}/{vmid}/firewall/choices` | `cluster/firewall/macros`, the guest's `firewall/refs` | 60 s |
| `GET /firewall/objects` | those of `GET /firewall`; per guest `firewall/aliases`, `ipset`, `ipset/{name}`; per online node `apt/versions` (10 min); for `write_blocked` the reads of the lockout guard | 30 s |
| `GET /firewall/choices` | `cluster/firewall/macros`, `cluster/firewall/refs` | 60 s |
| `GET /firewall/doors` | those of `GET /firewall/objects`, all asked now; `cluster/status`, `cluster/options`, `cluster/config/totem`, `cluster/config/nodes`, `cluster/firewall/refs`, `storage`; per node `network`; per VNet `firewall/options`; `cluster/status` once from every address in clusters.json | 30 s |
| `GET /firewall/watch` | none, also while no node answers | none |

Where a node uses nftables, `GET /firewall` and `GET /firewall/guests` also read the guests' IP sets (`state_detail` below).

The first three share their reads, so `fetched_at` is the age of the oldest part. The NIC flags are the ones that are applied (`current=1`): a changed
flag that is still pending does not filter yet, so it does not count. The configs other pages have cached hold pending values and are not used.

    rule   = { pos, type: in|out|forward|group, action, enable: bool|null, macro, proto, source, dest, sport, dport, iface, icmp_type, log,
               comment, ipversion, digest, errors: {param: text}|null, active: bool, why: [code] }
    opts   = { values: {…}, set: [keys that are set in Proxmox], digest }        values: a default nobody verified is null
    /firewall        { cluster: { options: opts, enabled, rules: [rule + applies: [{node, active, why}]|null] },
                       nodes:   [{ node, online, options, host_enabled, backend: iptables|nftables|null, services: {pve_firewall,
                                   proxmox_firewall}|null, state: active|off|cluster_off|service_down|unknown, rules: [rule] }],
                       groups:  [{ group, comment, digest, rules, used_by: [{level: cluster|node|guest|vnet, node, vmid, vnet, pos,
                                   active: bool|null}], used_by_partial: bool }],
                       aliases: [{ name, cidr, comment, ipversion, digest }],
                       ipsets:  [{ name, comment, digest, entries: [{cidr, nomatch: bool|null, comment, errors: {param: text}|null}] }], errors }
    /firewall/guests { guests: [{ vmid, name, node, type, status, template, enabled, nics: [{key, bridge, firewall}], rules, rules_on,
                       state: active|off|cluster_off|nic_off|service_down|unknown, verified }], errors }      rules: how many
    /vms/…/firewall  { kind, options, enabled, nics, rules: [rule], aliases, ipsets, groups: [names used], state, verified,
                       cluster_enabled, node_backend, errors, writable: bool, write_blocked: {check, reason, fix}|null }
                       (here each IP set also has entries_digest)
    …/firewall/choices { macros: [{macro, descr}]|null, refs: [{type: alias|ipset, scope: dc|guest|sdn, name, ref, comment}]|null, errors }
    /firewall/objects { writable: bool, write_blocked, groups: [{group} + use], aliases: [{name} + use], ipsets: [{name, entries_digest} + use], errors }
                       use = { uses: { rules: [{level: builtin|cluster|node|vnet, node, vnet, pos, via: [{kind, name}]}],
                                       guests: [{vmid, node, name}], partial: bool }, write_blocked: {check, reason, fix}|null }
    /firewall/choices as the guest's
    errors           [{ scope, node, vmid, error: not_permitted|unreachable|timeout|pve_error }]

- **Never "off" for something that could not be read.** Whatever was not read is `null` (also a whole list: `[]` means that there is
  nothing), its `state` is `unknown` and `errors` has a row. A partial answer is 200. Only without the cluster's own options, or when their
  `enable` makes no sense, the answer is a 5xx.
- `scope` names the part: `nodes`, `guests` (the lists themselves), `cluster.rules`, `cluster.groups`, `cluster.groups/<name>`,
  `cluster.aliases`, `cluster.ipsets`, `cluster.ipsets/<name>`, `cluster.vnets`, `cluster.vnets/<name>`; `node` (offline: nothing of it was asked), `node.options`, `node.rules`,
  `node.services/pve-firewall` or `…/proxmox-firewall`; `guest` (its node is offline), `guest.config`, `.options`, `.rules`, `.aliases`,
  `.ipsets`, `.ipsets/<name>`.
- `why` holds every certain reason, in this order: `rule_off`, `rule_error`, `cluster_off`, `node_off`, `guest_off`, `nic_off`,
  `group_unused`, `needs_nftables`, `service_down`, `group_missing`, `group_refs_off`. `unknown` stands alone: nothing certain speaks against the rule, but not everything
  could be read.
- **A value that is there and is not what it should be is `null`, never the default.** An option that decides (`enable`, `nftables`) then makes its
  level `unknown`; of the cluster's `enable` it makes a 502. A rule's `enable` of `null` makes the rule `unknown` and `rules_on` `null`. A NIC line
  that is no text makes `nics` `null` and gives a row `guest.config`.
- A cluster rule is active when it is active on one node, a group's rule when one reference is. If neither is, `why` collects the
  reasons of the places. `applies` is `null` when the list of nodes was not read.
- A group's rule: `group_unused` when no rule names the group; `group_refs_off` when rules name it and every one is off or has an error; else only
  the reasons of the naming rules that are on.
- `used_by_partial`: something that can name a group (the cluster's rules, a node, a guest, a VNet) was not read. The group is then never "unused".
- A VNet's rules count for `used_by` only. What a VNet's firewall does was not checked: its reference has `active: null`, and a group that
  only a VNet uses is `unknown`. The rules themselves are not in any answer.
- A guest's `state` comes from the cluster, its options, its NICs and its node's service. Rules that were not read are `rules: null` with a row in
  `errors`; they do not change the state.
- After 25 s the read of all guests ends. Guests not read by then say `timeout`; the answer is kept for its 60 s like any other.
- A node with `nftables: 1` whose `proxmox-firewall` unit is `not-found` counts as **iptables**: without that program Proxmox ignores the option.
- `group_missing`: the rule names a security group that does not exist. It does nothing, and Proxmox does not mark it. When the list of
  groups could not be read, such a rule is `unknown`.
- An IP set entry with `errors` is one that Proxmox skips.
- `state` with the cluster firewall off is `cluster_off`, also for a guest or node that is switched off itself; `enabled` and
  `host_enabled` say that.
- **`state_detail`** is there only when an online node uses nftables and a file it reads has a fault that Proxmox marks (`errors` on a rule or an IP set entry) or a rule
  that names a missing group: "this node's firewall cannot apply its files: …" with the first five and a count. Such a node keeps what it applied last, so its `state` and
  that of its guests is `unknown`, whatever else is known; but a guest whose own firewall is off is `off`, without `state_detail`: no version of its files filters it. Its files: the cluster's, its own, its VNets' and its guests'. A guest's own answer
  (`/vms/…/firewall`) does not read the node's other guests, so a fault in one of their files shows in the two lists only.
- `services` holds Proxmox's own words for the service's state (`running`, `dead`, `failed`, …). `verified` is false for a guest on an nftables node:
  what that backend does with guests was not checked.

### Changing a guest's firewall (FW-01 phase 2)

`app/fwwrite.py` (routes), `app/fwguard.py` (the lockout guard and the inbound verdict, pure), `app/fwnames.py` (what the names in rules stand for, pure), the `fw_*` functions of `app/pve_ops.py` (one per
Proxmox call). VMs and containers; admin only, ops token, through `write_gate`, audited. Paths below `/vms/{node}/{vmid}/firewall`; a DELETE
has a body. `api/tests/test_fw02_contract.py` holds an example answer per route and status.

| Route | Body | Proxmox call |
|---|---|---|
| `PUT /options` | `digest`, `set: {enable, policy_in, policy_out, dhcp, macfilter, ndp, radv}`, `unset: [names]`, `confirm?` | `PUT …/firewall/options` |
| `POST /rules` | `digest`, `rule`, `confirm?` | `POST …/rules`; the new rule is rule 0 |
| `PUT /rules/{pos}` | `digest`, `rule` (the whole rule), `confirm?` | `PUT …/rules/{pos}` |
| `POST /rules/{pos}/move` | `digest`, `to`: the position it has afterwards, `confirm?` | `PUT …/rules/{pos}` with `moveto` |
| `DELETE /rules/{pos}` | `digest`, `confirm?` | `DELETE …/rules/{pos}` |
| `POST /aliases` | `digest`, `name`, `cidr`, `comment?`, `confirm?` | `POST …/aliases` |
| `PUT`, `DELETE /aliases/{name}` | `digest`; `cidr`, `comment?`, `rename?`, `confirm?`; or `confirm`: its name | the same on `…/aliases/{name}` |
| `POST /ipsets` | `digest`, `name`, `comment?` | `POST …/ipset` |
| `PUT /ipsets/{name}` | `digest`, `comment?`, `rename?`, `confirm?` | `POST …/ipset` with `rename` |
| `DELETE /ipsets/{name}` | `digest`, `confirm`: its name | `DELETE …/ipset/{name}`, never with `force` |
| `POST`, `PUT`, `DELETE /ipsets/{name}/entries` | `digest`, `cidr`, `confirm?`; not for DELETE `nomatch?`, `comment?` | `POST …/ipset/{name}`; the others on `…/ipset/{name}/{cidr}` |
| `POST /check` | `op`, that route's body and `pos` or `name` from its path | none; not audited; 120 a minute |

`op`: `options`, `rule_add`, `rule_edit`, `rule_move`, `rule_delete`, `alias_add`, `alias_edit`, `alias_delete`, `ipset_add`, `ipset_edit`, `ipset_delete`,
`entry_add`, `entry_edit`, `entry_delete`. A write answers `{ok, firewall}`: the guest's fresh `GET`, or `null` when it was saved and could not be read
back. A new rule that is equal in every field to rule 0 is refused, 400 `invalid`: "the same rule is rule 0 already". `check` answers `{ok, confirm_needed, was_closed, inbound_after: {policy_in, accept_rules: [pos], closed_by: {pos, group}|null, filters_now, why, unfiltered_nics: [key]|null}}` or the refusal of the write.

- **`digest`** is that of the list the change is about: options, rules, aliases, IP sets, or `entries_digest`. `null` where an empty list was seen. It
  is compared with a fresh read (409 `changed`) and sent along where Proxmox takes one.
- **A PUT replaces the whole object:** a field that is left out or null is removed. Only a rule's `icmp_type` stays; it cannot be set here.
- **`confirm` is the guest's name** when, after the change, its firewall is on and nothing opens it for a new inbound connection, unless it surely accepted
  none before either (`was_closed`, from the same fresh read; false when that cannot be told). The rules are taken in
  Proxmox's order, a group's rules in the place of the rule that names it. An inbound ACCEPT opens when it is on, has no error and is not for a NIC
  the guest does not have; the first inbound DROP or REJECT without any condition (macro, protocol, source, destination, port, ICMP type,
  interface) ends that, also for a policy of ACCEPT. `accept_rules` are the rules that open; `closed_by` is the rule that ends it when nothing
  opens before it (`group`: the security group it is in, or null), and null when only the policy closes the guest. A source or destination is no
  condition when its addresses, networks and ranges together are all of IPv4 or all of IPv6 (`0.0.0.0/0`, `::/0`, `0.0.0.0-255.255.255.255`,
  `0.0.0.0/1,128.0.0.0/1`), nor is an interface when it is the guest's only NIC. What stays a condition: see Limits.
  **Names count as what they stand for** (`app/fwnames.py`), before the change and after it: an alias is its address, an IP set what its entries match (the narrowest entry decides, `nomatch` takes out).
  So the name is also asked for when an alias, an entry or a new name of an IP set closes the guest; an alias that stands for `0.0.0.0/0` is every address; a rule whose IP set is empty opens nothing and is not in
  `accept_rules`. When an inbound rule that is on names an object of the cluster, the cluster's aliases and those IP sets are read for it; when that fails the answer is 502 and nothing is sent.
- **The lockout guard** (409 `lockout_guard` with `check`, `reason`, `fix`): `guard_not_set` (no `firewall_guard.console_sources` in `clusters.json`),
  `cluster_not_whole` (not quorate, a node is offline in `cluster/status` or `cluster/resources`, or that could not be read; also when the answers contradict themselves: `nodes` is not the
  number of node rows, a node comes twice, a node or a guest of `cluster/resources` is on a node without a row, or a node of `cluster/status` is not in `cluster/resources`; `reason` names the count, the guest or the node, and `fix` says what to do about it), `console_guest` (a running guest with an address in it, or with the address this API connects from), `console_guest_unknown` (a running guest whose
  addresses could not be read, or this API's own address is not known because an endpoint is given by name; also a container whose addresses were not read for any reason, see below), `backend_unverified` (its node uses nftables, or that is not known, or a fault in one of its files keeps that node from loading any change, `app/fwload.py`). There is no way around it. While a node is
  down no guest's firewall can be changed here. `write_blocked` is the same answer, up to 10 s old, or `writes_not_configured`.
- **A container that Overvisor does not manage** (the policy under "Containers") is read only: 409 `not_managed` with `blocks`, as for every other change to a container; `write_blocked.check` is `not_managed` on
  the page. A config that cannot be read counts as not managed, with `blocks: []`. The guard's own refusals about Overvisor and the cluster come first, the node's backend after it. In the audit's result line `guard` is `not_managed`.
  The last check before a call (`lxcpolicy.check_call`) has the firewall's calls for a container with their parameters.
- **`firewall_guard.console_guest`** in `clusters.json` (optional) states where Overvisor runs: a guest's number, or `"outside"` (on no guest of this cluster). With it:
  a statement that cannot be right refuses every write of the cluster, `console_guest_missing`: a number that no guest of a fresh list has, or a guest that is stopped, is a template, is a VM whose `qmpstatus` is not
  `running` (paused), or whose status could not be read (`status/current` of that guest is read for every write, but for a container that is silent, see below); the stated guest itself is refused, `console_guest`; a running VM whose addresses cannot be read passes, but not a
  container. That is the only thing it loosens: `console_sources` is still required, an address of
  Overvisor on another guest is still `console_guest` (also when it stands in an answer that is otherwise garbage), and so do all other checks still hold.
- **A container that is silent** cannot be told, with `console_guest` or without. Silent means that its `status/current` or its addresses did not answer within 5 s, or that it is not asked: `app/ctstate.py` asks a
  container that was silent once not again until the cluster's task list shows no running task for it (at the earliest after 10 s; after 60 s when that list cannot be read), however long the task runs and also when Proxmox would answer again. Until then its
  firewall is refused, `console_guest_unknown`, and when it is the container that `console_guest` names, **every** firewall of the cluster, `console_guest_missing`. `reason` names the task when it is known, else it says that Proxmox gives no answer. An error, an
  answer that cannot be read and one without an address (only loopback or link-local) are no silence, but refuse a container that is not stopped just the same, `console_guest_unknown`: it needs no guest agent to be asked. The guard uses nothing that was sent to Proxmox before the request: it waits for a read of the container that is open already, then sends its own.
- **400 `invalid`** has `errors: {field: text}`; the text never repeats a value. Names (group, macro, reference, NIC) are checked against fresh reads.
- **`ipfilter` is shown and not changed:** the option, and the IP sets `ipfilter-net<n>`, which limit the addresses that NIC may send from as soon as they
  exist. Creating one, renaming to or from such a name, deleting one and changing its entries are 400 `invalid`. Its comment can be changed. The same for a guest's alias that an entry of such a set names: no other address, no
  new name, no deletion. Nor does an alias get a name that such an entry uses, as a new one or by renaming: a bare `office` there means the cluster's alias until the guest has its own.
- **409**: `changed`; `locked`; `moved`; `in_use` (also for a new alias or IP set, or a new name of one, that a rule of the guest, or for an alias an entry of its IP sets, names without a scope while it is the cluster's, or for an IP set SDN's: it would mean the guest's from then on) with `used_by: [{rule}|{ipset, cidr}]` (delete or rename; also an alias's address of the other IP version while a rule names the alias, then with those rules only: Proxmox leaves out a rule that mixes IPv4 and IPv6); `not_empty`; `confirm_needed` with
  `was_closed` and `inbound_after` (nothing inbound would be accepted: `confirm` is the guest's name); `confirm_mismatch` (deleting an alias or IP set).
- **504 `write_uncertain`**: the write may be saved. The connection broke after it was sent, or Proxmox answered 502, 503, 504 or 595 to 599 (then with
  `upstream_status`; on these routes only): no digest is looked at, so it is never `changed`. Also when Proxmox answered 500, or another status that is no 4xx, in
  other words than those of a stale digest, and the digest read again is not the one from before the write or cannot be read; `detail` then has Proxmox's
  words. With the digest from before it is 502 `pve_refused`: nothing was saved. The next `GET` reads the guest's firewall afresh.
- The audit's attempt line has the guard's standing answer as `params.guard` (up to 10 s old). The result line has `guard`: the fresh verdict on which the change
  was made or refused, `passes` or the check's name, also when something later refused or failed; `not reached` when it ended before that. Beside it `basis`: `stated` when `console_guest` decided whether Overvisor runs on
  this guest, `addresses` when the guest's status and addresses did; not there when that question was not what decided.
- A write, and a `check` that answers `changed`, drop the API's copy of the guest's firewall: the next `GET` reads it again.
- **`unfiltered_nics`**: the guest's NICs without `firewall=1`, `null` when the NICs could not be read. The firewall does not filter them, so everything still arrives there. The 409
  `confirm_needed` names them. They do not change when the name is asked for. With `cluster_off`, `nic_off` or `unknown` in `why` its words begin "Once its firewall filters": until then everything may arrive.
- Proxmox applies a saved change within about 10 seconds, so the page shows the new rules before they filter.
- **Limits.** Writes of one guest wait for each other in the memory of one API process; the image starts one (`Dockerfile`, `--workers 1`). With two,
  Proxmox's digest still refuses the second edit, move or deletion, but both could add their rule, alias, set or entry.
  **The guest's name is not asked for** because of a DROP or REJECT that has a condition, also when the condition matches everything in practice: ports (`1:65535`), a protocol, a macro, an
  ICMP type, an IP set of SDN (its entries are not read), addresses that leave out even one, or an interface when the guest has more than one NIC. Nor because of several
  such rules that only together close the guest, like one per NIC.
  **A new rule can be added twice** when Proxmox saves it only after this API has stopped waiting (30 s, `write_uncertain`), the firewall was read again before
  that, and the person adds it once more: Proxmox has no digest for adding a rule. The same when the browser page is reloaded while the write is under way,
  which forgets that it is. The two rules stand one above the other and do what one does. Every other change is refused by its digest or its name.
  **Nobody is asked when something else closes the guest**: a NIC that is removed, or a security group that is changed in Proxmox. The next change does not ask either: the guest is closed already.
  **Reads of one key can run beside each other**: each `invalidate` that a reader follows starts a new one, and the forgotten one runs to its end. The limits on writes and checks bound how many.

### Changing the cluster's security groups, aliases and IP sets (FW-01 phase 3)

`app/fwcluster.py` (routes, plans), `app/fwuse.py` (who uses an object, pure), `app/fwguard.py`. The path of a write is phase 2's, from `app/fwwrite.py`: the same gate, audit,
digests, refusals and `check`. Paths below `/firewall`; `api/tests/test_fw03_contract.py` holds an example answer per route and refusal.

| Route | Body | Proxmox call, below `cluster/firewall` |
|---|---|---|
| `POST /groups` | `digest`, `name`, `comment?` | `POST groups` |
| `PUT /groups/{group}` | `digest`, `comment?` | `POST groups` with `rename`: the same name. A group cannot be renamed here |
| `DELETE /groups/{group}` | `digest`, `confirm`: its name | `DELETE groups/{group}` |
| `POST /groups/{group}/rules`; `PUT`, `DELETE …/{pos}`; `POST …/{pos}/move` | as for a guest | the same on `groups/{group}` |
| `/aliases`, `/ipsets`, `/ipsets/{name}/entries` | as for a guest | the same on `aliases`, `ipset` |
| `POST /check` | `op`, that route's body and `group`, `pos` or `name` from its path | none; shares the 120 a minute with the guests' `check` |

`op`: `group_add`, `group_edit`, `group_delete` and a guest's without `options`. A write answers `{ok, firewall, objects}`, the last two always `null`: it does not wait for the page's
data, and the page asks for it itself. A change that reaches the nodes also has `watch` (the next section). `check` answers `{ok, confirm_needed, guests: [{vmid, node, name}], closes: [the same]}`: who uses the object, and who accepts nothing new any more.

- **What reaches a node** is judged by phase 4 (the next section) and refused without `firewall_guard.admin_sources`. An object reaches a node when a rule of the cluster or of a node names it, directly, through a security group or through an IP set; whether the
  rule is on does not matter. `management`, `blacklist` and `local_network` always do, for every kind of object, and so does an alias inside one of these IP sets.
- **The lockout guard** (409 `lockout_guard`), in this order: `guard_not_set`, `cluster_not_whole`, `console_guest_missing`, `writes_not_configured` as for a guest, but `console_guest_unknown` when `console_guest` names a container that is silent; `backend_unverified` (a node uses
  nftables or that is not known, or the installed `pve-firewall` is not 6.0.x or `proxmox-firewall` not 1.2.x. The installed one is `OldVersion` in `apt/versions`; an update that waits, `Version`, changes nothing; or a fault, like the port `08080`, keeps a node from loading any change of its firewall, `app/fwload.py`: with `admin_sources` a change that
  repairs it is let through); `usage_unknown` (some rule or IP set of the cluster, a node, a VNet or a guest could
  not be read, or a node in Proxmox's list has a name that makes no sense, whatever the object); `reaches_vnet`; `console_guest`, `console_guest_unknown` for each guest that uses the object. No way around it. All of it is read afresh for every write and `check`.
- **Names** are compared without regard to case. A bare name in a guest's rule or IP set is the guest's own object when it has one; in a security group's rule it is always the cluster's.
- **A security group's rule** is `in` or `out` and has no interface. A rule that has one in Proxmox can be moved and deleted, not edited: without the interface it would match more.
- **`confirm` is the object's name**, for every deletion and when the change closes a guest that may have accepted something: 409 `confirm_needed` with `closes`. The names in the rules count as what they stand for, as for a guest.
- **409** `in_use` (also for a new IP set that a rule names without a scope while it is one of SDN's: Proxmox takes the cluster's first) has `used_by: [{level: cluster, rule}|{level: node, node, rule}|{group, rule}|{ipset, cidr}|{vmid, node, name, rule}|{vmid, node, name, ipset, cidr}]`; `not_empty` of a group `rules`: how many.
- A write of the cluster's objects waits for every write of a guest that is under way, and the other way round.
- **Limits.** What Proxmox or another program changes between these reads and the write is not seen. A guest or VNet that the read token may not see is not in Proxmox's lists, so its use is not
  known and not reported (`docs/PVE-PRIVILEGES.md`). What counts as closing a guest has the limits named above.

### Changing what reaches the nodes (FW-01 phase 4)

`app/fwdoors.py` (plans, the judgement), `app/fweval.py` (the evaluator, pure), `app/fwaround.py` (its facts), `app/fwwatch.py` (the second check and the way back); the routes are in
`app/fwcluster.py`, and the path of a write is that of phases 2 and 3. `api/tests/test_fw04_contract.py` holds an example answer per route, refusal and state.

| Route, below `/firewall` | Body |
|---|---|
| `POST /rules`; `PUT`, `DELETE /rules/{pos}`; `POST /rules/{pos}/move` | as for a security group, without `confirm`. `iface` is refused: it would have to exist on every node. A `forward` rule can be moved and deleted, not edited |
| `PUT /options` | `digest`, `policy_in`: `ACCEPT`, `DROP`, `REJECT`, or `null` for not set |
| `POST /enable` | `digest`, `enable`, `confirm`: the cluster's name |
| `POST /check` | `op`: also `cluster_rule_add`, `cluster_rule_edit`, `cluster_rule_move`, `cluster_rule_delete`, `cluster_options`, `enable` |

- **A change is sent only when every check of the evaluator says `pass` for every node** on the configuration after it. `blocked` and `unknown` are both 409 `lockout_guard`, with `node`, `check`,
  `link`, `verdict`, `by` and `doors` (every row that is not `pass`). There is no force. The same for phase 3's objects when a rule of the cluster or of a node, or Proxmox itself, uses them.
- **While a door is shut already**, only a change that opens all of them is let through, and turning the firewall off. That needs nothing but the digest and the typed name.
- **More refusals** (`check`): `guard_not_set` without `admin_sources`; `endpoint_unclear`: an address in clusters.json is a name, or no node has it; `endpoint_silent`: one does not answer
  (not while the cluster's firewall is off and stays off: then nothing is checked afterwards);
  `ha_moving` (turning on); `no_way_back`: what the change replaces holds a value that Overvisor does not send. 409 `watch_running`: the change before this one is still being checked. 409 `busy`: the network of a node was applied and it is not known yet that the node answers ("Changing the network of the nodes"); turning the firewall off is let through. 500
  `state_failed`: the way back could not be written to the state volume, so nothing was sent.
- **The facts are read for every change**, in one go, never from a page's cache. What is missing or contradicts itself is left out, and the evaluator says `unknown`.
- **The audit** has a line `checked` between `attempt` and `result`, written before the call: how many checks passed.
- **The second check.** After a saved change every address in clusters.json is asked for `cluster/status` every 3 s for 30 s. Each must answer, be quorate and see the same nodes online. After two
  failures in a row the exact opposite is sent, once, with the digest of the list as it is then, and only while the list is exactly what the change made of it. The answer of the change says
  `watch: {state: running, …}`; `GET /firewall/watch` says how it goes on, with the steps for a console when Overvisor cannot do it. Turning the firewall off is not checked: it closes no door.
- **It survives a restart.** `firewall-watch-<cid>.json` on the state volume is written before the change is sent. After more than 10 minutes without the API nothing is taken back.
- **Limits.** Not seen: a static route on a node, what changes between the reads and the write, and whether the admins reach SSH after the change (the second check asks port 8006 from Overvisor only).

## Node networks and SDN (NET-01, SDN-01)

What is read, with the read token, by any signed-in user. What changes a node's network, and what changes SDN, is in the next two sections. `app/netview.py` and `app/sdnview.py` read; `app/netstate.py`, `app/netdiff.py`, `app/netcarry.py`
and `app/sdnstate.py` are pure. The answers are described, key by key, in `tests/test_net01_contract.py` and `tests/test_sdn01_contract.py`.

| Route | Proxmox call(s) | Cache TTL |
|---|---|---|
| `GET /network` | per online node `nodes/{node}/network?type=include_sdn`; `cluster/status`, `cluster/resources`, `cluster/config/nodes`, `cluster/options`, `storage`, `cluster/sdn/zones` and `vnets` (`pending=1`); the guest reads of `GET /firewall/guests` | 30 s |
| `GET /network/sdn` | those that it needs of `GET /network`; per VNet `subnets` (`pending=1`, and `running=1` where that leaves a question); for a zone with an error `nodes/{node}/sdn/zones/{zone}/content`; `cluster/sdn/controllers`, `fabrics/all`, `route-maps/entries`, `prefix-lists`, only to count what waits | 30 s |
| `GET /network/sdn/dry-run/{node}` | `cluster/sdn/dry-run?node=`, only when somebody asks for it | 5 s |

- **A waiting value is never given as the running one**, nor the other way round. What could not be read is `null` or `unknown` and has a row in `errors`.
- **Secrets** are cut out of interfaces files, comments, aliases and FRR's configuration, and the place is marked `<redacted>`. Of a line that runs a command only the command's name is left.
- **Not known:** routes, what a command in the file does, interfaces that stand only in `interfaces.d`, further portals of an iSCSI target.

## Changing the network of the nodes (NET-01)

`GET /network` reads every node's interfaces and says what each one carries (`app/netview.py` reads, `app/netstate.py`, `app/netcarry.py` and `app/netdiff.py` decide; read token, any signed-in
user, 30 s). Everything below changes something, or prepares a change. This is the contract.

**Off by default.** It needs `"node_config": true` in the cluster's entry of clusters.json, and the role OvervisorNode (Sys.Modify on `/nodes`) for the ops token:
`scripts/overvisor-token.sh ops --node-config` with the usual options. Without the key every route that writes answers 403 `node_config_off`; without the role Proxmox's 403 is shown as 403
`node_privilege`. Admins only. That holds for every route below but two: `GET /network/{node}/staged` answers any admin without the key too, and `GET /network/watch` everybody.

Proxmox has two steps. A change is **staged** in a second file; **applying** puts everything that is staged on the node in force, whoever staged it. There is no way back from an apply: a node that is
cut off is repaired on its own console.

| Route | Body | Answer |
|---|---|---|
| `POST /network/{node}/check` | `{digest, op: create\|change\|delete, iface?, type?, values?}` | `{ok, refused, warnings, before, after, name}`; sends nothing |
| `POST /network/{node}/interfaces` | `{digest, type, iface?, values}` | `{ok, digest, staged: [interface]}` |
| `PUT /network/{node}/interfaces/{iface}` | `{digest, values}` | the same |
| `DELETE /network/{node}/interfaces/{iface}` | `{digest}` | the same |
| `GET /network/{node}/staged` | | `{digest, text, interfaces, refused, warnings, recovery: [{text, command, lines}], silent_ways, nothing}`, for admins |
| `DELETE /network/{node}/staged` | `{digest, confirm}` | `{ok}`; throws away everything that is staged, also what somebody else staged |
| `POST /network/{node}/apply` | `{digest, confirm, silent_ways?}` | `{ok, watch}` |
| `GET /network/watch` | | `{watch: null \| {kind, node, nodes, silent, state, started, since, by, detail, recovery}}`, for a viewer too (`kind: sdn`: see "Changing SDN"). `state`: `running`, `applied`, `no_answer`, `failed`, `ended`. Beside `watch: null` there is `blocked: text` when the record of the last apply cannot be read, and only then |
| `POST /network/watch/end` | `{confirm}` | `{ok, watch}`; stops waiting for a node that does not answer. Only in the state `no_answer`, else 409 `not_waiting`. `confirm` is the name of that node. The state is `ended` then |

- `digest` is `edit.digest` of the node in `GET /network`: SHA-256 over Proxmox's raw answer, with a key of this process, because a viewer sees it and must not be able to try out what was cut out of the
  text. After a restart an old one is `changed`. `confirm` is the node's name. `active`, `exists` and `altnames` are not in it: Proxmox's web API gives them as they were when it last read the file, so they
  change by themselves. For the same reason nothing is allowed because an interface is said to be down. An interface that is said to be up and is not is not judged, and comes up with the apply.
- `values` are complete. Only for something new may `mtu`, `comment`, `cidr`, `cidr6`, `vids`, `hash` and `primary` be left out. Unknown fields and wrong values are 422 `invalid` with `errors: {field: text}`.
- `before` and `after` of `check` have the keys of `values`. `before` is `{}` for something new, `after` is `{}` for a deletion, and both are `{}` when the refusal is `read_only` or `exists` and nothing else was judged.
- `refused` and `warnings` are lists of `{code, text}`. The guard (`app/netguard.py`, pure) looks at what runs, what is staged and what would be staged afterwards, and says no when it cannot tell:

| Code | Refused because |
|---|---|
| `carries` | the interface, or one below or above it, carries management, corosync (also the way to the quorum device), storage (also one that is disabled or for other nodes), backup, SDN or something unknown; or it has a line that Overvisor does not know; or its subnet holds the gateway or another node's address, or overlaps `console_sources` or `admin_sources`; or it has an address, and `firewall_guard` does not name both of these. A line that Overvisor does not know counts also for the interface that it names, or in whose subnet an address in it is. **Apply:** the same for an interface that nobody changes and that the apply would only bring up. A network card that belongs to nothing: see `no_use` |
| `console_guest` | the guest that Overvisor runs on is on it (`firewall_guard.console_guest`). Also when that guest is not in the cluster, is a template or does not run, for then nobody knows where Overvisor is. Also when its way out goes, see `guests_cut_off` |
| `member_busy` | a new port or slave has an address, a gateway or a VLAN on it, belongs to another interface, or carries anything. A bridge takes cards, bonds and VLANs (`vmbr1` on `bond0.20`), but no VLAN that stands on the bridge itself; a bond takes cards only. Also for a new VLAN on a card that becomes a port or slave with the same apply: apply one of them first |
| `address_taken`, `address_pulls` | a new address is taken, or its subnet holds an address that the node needs or overlaps another subnet of the node. Another node's address is needed unless its interface carries nothing, or only migrations: then only the same address is refused, and so is that of a container. The nodes' DNS servers (`nodes/{node}/dns`) are needed too, but one that is in a subnet of this interface already, in what runs and in what is staged, refuses only its own address. Also when `firewall_guard` does not name both `console_sources` and `admin_sources` |
| `in_use` | something to be deleted is used by an interface, a guest, a template or an SDN zone; or an SDN zone uses the name of something new already, and the apply would bring that zone up too |
| `tagged_guests` | "VLAN aware" of a bridge goes on or off while a running guest on it has a VLAN: the guest would stay in its old helper bridge, or land in the untagged network. With the guests' names. Stopped guests do not count |
| `mtu` | larger than below it, or smaller than above it; no MTU counts as 1500 |
| `read_only`, `exists` | the interface has a setting that Overvisor does not change; the name is taken, or a guest runs on a bridge of that name that Proxmox does not list, or another VLAN has the same number on the same card |
| `rewrites` | Proxmox would also change other interfaces, which the text names, because it writes the whole file anew. Not for what is staged already |
| `partial`, `node_offline`, `no_quorum` | something could not be read, or the cluster is not whole. **Apply:** also when no address in clusters.json is one of a node, or when the node answers by none of them now, for then nobody could be asked afterwards |
| `not_understood`, `hidden` | apply only: the difference has a line that no change of an interface explains, also an `auto` line of an interface that Proxmox does not list; or a secret |
| `ha`, `moving`, `sdn_waits`, `nothing`, `busy` | apply only: an HA resource that is not stopped, disabled or ignored is on the node, HA moves one anywhere, or the node's HA service is still `active` (its watchdog is on); a migration runs in the cluster, or another reload on the node; something of SDN is staged; nothing is staged; the firewall's check still runs. `busy` also in `check` |

| Code | Warning |
|---|---|
| `guests` | guests are on it; with their names. They keep their network while it changes (tried), so the text does not say that they lose it |
| `guests_cut_off` | guests on it lose, or may lose, their way out of the node for good: a port of their bridge goes, what the bridge stands on changes, another VLAN takes the number of theirs, or "VLAN aware" or `vids` changes and does not let their VLAN through. A VLAN that the bridge does not let through now either is not lost by a change of something else. With their names |
| `console_guest_unknown` | there are guests on it, and `console_guest` does not say on which one Overvisor runs |
| `migration` | it carries migrations; or no interface of the node has an address in the migration network yet |
| `comes_up` | an interface that is down now and that the apply brings up too |
| `other_nodes` | the subnet of the new address has an address of another node in it that carries nothing important |
| `no_use` | a card, VLAN or bond is up, and Proxmox knows no use of it. An address that somebody set by hand is not seen. **For a card this is the refusal `carries` (or `member_busy`), also when it is said to be down,** unless every address of management, corosync, storage and backup of this node is found on a listed interface: the node's own addresses on it, a server in its subnet or behind its gateway. A server given by name, any iSCSI storage, and a storage for which Proxmox names no server (Ceph on the nodes themselves: `rbd` or `cephfs` without `monhost`) refuse; the text says which |
| `autostart_off` | it does not start with the node any more, and guests or other interfaces use it; with their names |
| `way_silent` | `staged` only: one of the ways by which Overvisor asks the node after an apply does not answer now already. The text names it. It is left out afterwards, else the node would be said to be cut off by the apply, and `detail` of the watch names it. See `silent_ways` |
| `loop` | a second card, bond or VLAN goes into a bridge: two ways into the same network make a loop, and Overvisor cannot see where a card is plugged in |

- **`silent_ways: [text]`** of `staged` are the ways behind the warnings `way_silent`, `[]` when all answer. **The apply sends back the list of the very answer that the person saw**, unchanged. It asks all ways once more: when one is silent
  that is not in the list, nothing is applied and the answer is 409 `changed`, whose text names the way. A body without `silent_ways` counts as `[]`. A way that answers again is no reason to refuse.
- `recovery`: in `lines` a line with `+` or `-` in front is changed, and a line that begins with two spaces only shows the place. The step's text says it: "The lines without a sign show the place." What came up with the apply
  although nobody changed it has a step of its own after `ifreload -a`: "eno5.50 came up too: take it down.", `ifdown eno5.50`.
- What a check or a write reads, fresh each time: the reads of `GET /network`, `cluster/config/qdevice`, and `nodes/{node}/dns` of each node; `staged` and `apply` also `nodes/{node}/status` by each address in clusters.json, `cluster/ha/status/current`, `cluster/tasks` and what waits in SDN. Throwing away reads the node's network only. `check` and `staged` have a budget of their own: 120 a minute for each person, then 429.
- The menus come from `edit` in `GET /network`: of a node `{can, code, why, digest}`, of an interface `{can, code, why, delete, delete_code, delete_why}`; the codes are under "Changing SDN". They come from the page's own reads. They do not know the guard's addresses, `console_guest`, the quorum device and storages that are off, so they may say yes where `check` says no.
- Every write and every 409 makes the API forget its copy of `GET /network`: the next read has the present digest.
- Status codes: 409 `changed` (somebody else was quicker), `refused` (with the list), `busy` (an apply is being watched, or the record of the last one cannot be read: the text names the file), `not_waiting`, `confirm_mismatch`; 502 `staged_differs` with `differs` (something else was staged at the
  same moment; nothing is taken back); 504 `write_uncertain` (no answer; it is not sent again); 500 `state_failed` (the record of the apply, or that it is not waited for, could not be written: nothing was sent); 503 `writes_not_configured` (no ops token).

**After an apply** `app/netwatch.py` asks the node itself (`nodes/{node}/status`), through another node and by its own address, over a new connection each time. `applied`: both answered three times in a row
after the end of the task was read (10 seconds after the call when it is not known) and nothing is staged any more; a task that says "OK" is not enough. `no_answer`: 60 seconds without that; it is asked on until it
answers, or until an admin ends it (`ended`: nobody is asked any more, and the recovery steps stay). `failed`: the task failed and the node answers, or the change is still staged, or the task still runs after 10 minutes, or the node is not in the cluster any more. While it is `running` or
`no_answer` no node of the cluster takes a change of its network, and the cluster's firewall takes none either (409 `busy`), but it can be turned off. The record is `net-watch-{cluster}.json` in the state directory, written before the call, and survives a restart. A day after it has ended `watch` is `null` again, and the next apply replaces it at once: the recovery steps go with it.

## Changing SDN (SDN-01)

Zones of type Simple, VLAN, QinQ and VXLAN, their VNets and subnets. This is the contract. `app/sdnwrite.py` has the routes, `app/sdnguard.py` (pure) says no, `app/sdnwatch.py`
looks afterwards whether every node answers.

**Off by default.** It needs `"sdn_config": true` in the cluster's entry of clusters.json, and the role OvervisorSdn (SDN.Allocate on `/sdn`) for the ops token: `scripts/overvisor-token.sh ops --sdn-config` with the usual
options. Without the key every route that writes, and `check`, answers 403 `sdn_config_off`; without the role Proxmox's 403 is shown as 403 `sdn_privilege` with `command`. It does not depend on `node_config`. Admins only.

Proxmox has two steps here too. A change is **staged** for the whole cluster; **applying** puts everything that is staged in force, whoever staged it, and **every node loads its network again, all at the same time**. There is no way
back from an apply. A rollback throws away what is staged and undoes nothing that was applied.

| Route | Body | Answer |
|---|---|---|
| `GET /network/sdn` | | as before, and `edit: {can, code, why, digest, lock_left, lock_command}`; in each zone and VNet `edit: {can, code, why, delete, delete_code, delete_why}` (the codes: below); in each subnet such an `edit` too and, beside it, `id`: its name for the path ("office-10.20.50.0-24") |
| `POST /network/sdn/check` | `{digest, op: create\|change\|delete, kind: zone\|vnet\|subnet, id?, vnet?, type?, values?}` | `{ok, refused, warnings, before, after, keeps, id}`; writes nothing |
| `POST /network/sdn/zones` | `{digest, id, type, values}` | `{ok, digest}` |
| `POST /network/sdn/vnets` | `{digest, id, values}` | the same |
| `POST /network/sdn/vnets/{vnet}/subnets` | `{digest, values}` | the same |
| `PUT /network/sdn/zones/{id}`, `/network/sdn/vnets/{id}`, `/network/sdn/vnets/{vnet}/subnets/{id}` | `{digest, values}` | the same |
| `DELETE`, the same three | `{digest}` | the same |
| `GET /network/sdn/staged` | | `{digest, objects, nodes, refused, warnings, recovery, silent_ways, nothing}`, for admins, read now |
| `DELETE /network/sdn/staged` | `{digest, confirm}` | `{ok}`; the rollback: throws away everything that waits in SDN, also what somebody else staged |
| `POST /network/sdn/apply` | `{digest, confirm, silent_ways?}` | `{ok, watch}` |
| `GET /network/watch`, `POST /network/watch/end` | | see below: one watch per cluster, for a node's network and for SDN |

- `digest` is `edit.digest` of `GET /network/sdn`: over Proxmox's lists of zones, VNets, subnets, controllers, fabrics, route maps and prefix lists with what waits, with a key of this process. `null` when one of them could not be read; then
  nothing can be changed. `confirm` is the **cluster's id**. A write's answer has the new digest.
- **`lock_left: text` and `lock_command: text`** stand together in **every** answer of a write, `ok: true` or an error of any status, after which Overvisor could not release Proxmox's lock: nobody can change SDN then, in Proxmox neither. They say nothing about
  whether the write was made. `lock_command` is the line for a node's console. Overvisor tries again every 30 seconds, before its next write, at the end of the watch and when it starts. In `GET /network/sdn` they are in `edit`, `null` while no lock is
  left; also for a lock of which Overvisor got no answer and so does not know whether it holds it (the text says which). While Overvisor holds one, `edit.can` is false with the code `locked`; while it does not know, `can` stays true, for the next write finds out.
- **`code` stands beside each `why`**, in `edit` of `GET /network/sdn` and of `GET /network`, `delete_code` beside `delete_why`; `null` when the text is. Show the text, decide by the code:

  | `code` | |
  |---|---|
  | `off` | `sdn_config` or `node_config` is not set for this cluster |
  | `writes_not_configured` | the ops token is not installed |
  | `busy` | an apply is being watched, or the record of the last one cannot be read |
  | `locked` | SDN only: Overvisor still holds Proxmox's lock; with `lock_left` |
  | `node_offline`, `no_quorum`, `partial` | a node is offline, the cluster is not quorate, something could not be read |
  | `read_only` | this object is not changed here, or it waits to be deleted |
  | `in_use`, `carries` and the other codes of `refused` | this object: as in `check` |

  Whether the ops token has the role is not known here: only a write says it (403 `sdn_privilege`, `node_privilege`).

**Values.** Complete, closed shapes; an unknown field or a wrong value is 422 `invalid` with `errors: {field: text}`. Only for something new may a field that can be `null` or `false` be left out.

| | Fields |
|---|---|
| zone, each type | `nodes: [name]\|null` (null: all; never empty), `mtu: 1280 to 65520\|null` |
| `simple` | nothing more |
| `vlan` | `bridge` |
| `qinq` | `bridge`, `tag` 2 to 4094, `vlan_protocol: "802.1q"\|"802.1ad"\|null` |
| `vxlan` | `peers: [address]`, at least two |
| VNet | `zone`, `tag: int\|null` (VLAN, QinQ: 1 to 4094, required; VXLAN: 1 to 16777215, required; Simple: null), `alias: str\|null` (1 to 256 of letters, digits, `_`, space and `()*+,-./:;<=>?@[]^`), `vlanaware`, `isolate_ports` |
| subnet | `cidr` (a network, at least /8 or /16, at most /30 or /126), `gateway: address in it\|null`, `snat` (only with a gateway, only in a Simple zone) |

- The id of a zone or VNet: 2 to 8 letters and digits, a letter first; another one is 422 with `errors: {id}`, in `check` as in the write. That of a subnet is made by Overvisor, `<zone>-<net>-<prefix>`; `check` answers it as `id`, and a create does not send it. Id, type, a VNet's `zone` and a subnet's `cidr` never change:
  they are sent as they are, else 422.
- `before` and `after` have the keys of `values`; `{}` for something that is not there on that side. `before` is what is staged now, else what runs. Both are `{}` when nothing but the request itself was judged (`read_only`, `exists`).
- `keeps`: Proxmox's names of the settings of this object that Overvisor does not know or change (`dhcp`, `dns`, `vxlan-port`). They are not sent and stay as they are.
- `staged`: `objects: [{kind, id, vnet, state: new|changed|deleted, before, after, also}]` (`before` is what runs; `also: [name]`: Proxmox's names of the settings that wait on this object and that Overvisor does not show, such as `dhcp` or
  `dhcp-range`, usually `[]`, and always for an object that is deleted, for they go with it. `before` and `after` can be the same then). **For a zone `before` and `after` also have `type`** (`simple`, `vlan`, `qinq`, `vxlan`, or another word of Proxmox;
  `unknown` when it cannot be told): somebody may have deleted a zone in Proxmox and made it again with another type, which is `changed`. In `check` they do not have it, for Overvisor does not change it; `nodes: [{node, read, interfaces, changes, not_shown}]`, every node. `read: false`: its dry run could not be read, so `interfaces` is `null` and `changes` is only what Overvisor itself expects there; `refused` has a `partial` then. `interfaces` is the text of Proxmox's dry run with its secrets cut out,
  or null. **Proxmox's dry run leaves out subnets that wait**: what an apply would write for them stands in `not_shown: [text]`, and `changes` is true for them too. `recovery: [{node, steps: [{text, command, lines}]}]`, for each node with `changes`;
  the lines as for a node's network, in the words of this node's own dry run. A line of which only the node knows the value, while its dry run could not be read, ends with `…`. With `nothing: true` all lists are empty, and only then. `silent_ways`: as for the network of a node.

`refused` and `warnings` are lists of `{code, text}`. The guard judges every node on which the zone is, in what runs, in what is staged and in what would be staged then:

| Code | Refused because |
|---|---|
| `tag_taken` | the VLAN of the VNet, or the outer one of a QinQ zone, is in use on a node: an interface has the name that Proxmox would use (`vmbr0.30`, `vmbr0v30`, `eno1.30`), or a VLAN with this number is on the bridge or on what it stands on, or a running guest on a bridge that is not VLAN aware has this tag, or another VNet or QinQ zone has it on the same bridge. Also VLAN 1 on a VLAN-aware bridge, a number that another VNet of the same QinQ zone has (the outer number is asked for with each new or changed VNet too, for an empty zone writes nothing on a node and its first VNet brings the number there), and the number of another VXLAN VNet. **A node whose management is on `vmbr0.30` would lose it to the VNet.** Also when a name would be longer than Linux takes |
| `bridge_protocol` | a QinQ zone with a `vlan_protocol` on a VLAN-aware bridge: Proxmox then changes the protocol of the **whole** bridge, and every other VLAN on it stops working. Leave it null. Also when such a zone, made in Proxmox, would go from a node: its last VNet is deleted or moved, or its nodes, bridge or protocol change. The protocol of the bridge would change back |
| `address_taken`, `address_pulls` | the gateway of a subnet in a Simple zone becomes an address of every node of the zone. It is taken, or its subnet holds an address that a node needs, or overlaps another subnet of a node or of SDN. The nodes' DNS servers are needed addresses too, but one that is in a subnet of this VNet already refuses only its own address. Also when `firewall_guard` does not name both `console_sources` and `admin_sources` |
| `carries` | the way to management, corosync, a storage or a backup server is over this VNet, or would change; or what the VNet carries is not known. The second is not asked of a VNet that does not run yet. Nor is it a refusal that a zone names a bridge that the node does not have, when the bridge or the nodes of such a zone are changed, or when it, its VNets or their subnets are deleted, and no guest and no interface of a node uses them. When only the nodes of such a zone change, those on the nodes that keep it do not count. And such a zone is no reason to refuse a change of a VNet or a subnet in a Simple zone, which has no bridge |
| `no_bridge` | a node of the zone does not list the bridge, or it is no Linux bridge |
| `in_use` | a zone with VNets, a VNet with subnets; a VNet that a guest or template has a network card on, or whose zone leaves the node of such a guest, or that somebody has moved in Proxmox to a zone that is not on that node; a VNet that goes, or leaves a node, while an interface of that node stands on it (a VLAN `staff.5`, a bridge with that port; with the guests on it); a firewall rule, an alias or an IP set names the VNet or its subnet, or the VNet has firewall rules of its own |
| `tagged_guests` | "VLAN aware" of a VNet goes on or off while a running guest on it has a VLAN |
| `mtu` | larger than the bridge's on a node; VXLAN: larger than the smallest network card's minus 50 |
| `exists` | the name is taken, or a VNet has one that belongs to a network card, a bridge or Linux (`vmbr0`, `eno1`; `vlan30` and `br10` are free when no node has such an interface; a zone may have any), or something of this name still runs and waits to be deleted |
| `read_only` | an EVPN zone and what is in it; an object that waits to be deleted; a VXLAN zone on a fabric; a QinQ VNet without a tag; a value that Overvisor cannot read; a zone with a setting of which Overvisor does not know what it does on a node (a VRF of its own, static routes, a multicast address), and what is in it |
| `not_possible` | Proxmox does not take it: a VLAN-aware VNet with subnets |
| `console_guest` | the guest that Overvisor runs on is on the VNet, or on a bridge that gets a VLAN with its number; or `firewall_guard.console_guest` names one that cannot be it |
| `partial`, `node_offline`, `no_quorum` | something could not be read, or the cluster is not whole. **Apply:** also when a node answers by none of the addresses in clusters.json now |
| `not_offered` | apply and rollback: controllers, fabrics, route maps or prefix lists wait, or something of an EVPN zone. Apply also when there is an EVPN zone at all, and when a setting of DHCP, DNS or IPAM waits (`dhcp`, `dhcp-range`, `dhcp-dns-server`, `dns`, `reversedns`, `dnszone`, `dnszoneprefix`, `ipam`): the text names object and setting. Those of an object that is deleted go with it and do not count |
| `node_staged` | apply only: a node has a staged change of its own network, which would go along |
| `not_understood`, `hidden` | apply only: a node's dry run has a line that what waits does not explain, or lacks one that it should have; or a line with a secret. Two cases have a text of their own, one row in place of the lines: the dry run says that nothing changes, though something should (the file was repaired by hand); and a zone's missing bridge has come, so that Proxmox writes the zone with this apply. Both say to apply in Proxmox |
| `ha`, `moving`, `nothing`, `busy` | apply only (`busy` also in `check`): as for the network of a node, for every node with a difference |

| Code | Warning |
|---|---|
| `guests` | guests are on the VNet, or on a bridge of a node that stands on it, whose network changes; with their names. Not for another alias, nor when only the nodes of the zone change |
| `forwarding` | the nodes named here get the gateway's address and forward traffic for the subnet from then on, with SNAT when it is on; or they have the address already and only SNAT starts |
| `snat_off` | SNAT of a subnet that runs is turned off: "SNAT for 10.20.50.0/24 stops: its guests may lose their way out." |
| `not_a_peer` | nodes of a VXLAN zone that have none of its peers' addresses. They get the tunnel too, with the address by which they reach the peers, but the peers do not know them |
| `zone_error` | a zone has an error now and is not touched |
| `not_in_dry_run` | what the apply writes and Proxmox's dry run does not show; one row for all nodes with the same number of lines |
| `also_waits` | `staged` only: a setting waits that Overvisor does not show and that is none of DHCP, DNS and IPAM; with object and setting |
| `has_already` | `staged` only: what waits only takes lines away and the file of this node does not have them any more, so nothing changes in it (`changes: false`, no `recovery`): as after the way back by hand, when the change was undone in Proxmox too |
| `way_silent` | `staged` only: as for the network of a node, for each of the nodes; with `silent_ways` |
| `console_guest_unknown`, `migration`, `comes_up`, `other_nodes` | as for the network of a node |

**The lock.** Each write takes Proxmox's lock on SDN, reads everything again under it, compares, judges, writes, reads what was saved and releases the lock, also after an error. Its token is in `sdn-lock-{cluster}.json` in the state directory before it is used.
Overvisor never sends `force`. Status codes beside those of a node's network (409 `changed`, `refused`, `busy`, `confirm_mismatch`; 502 `staged_differs` with `differs`; 504 `write_uncertain`; 500 `state_failed`):

| Status, `error` | |
|---|---|
| 409 `locked` | somebody else holds the lock; `detail` has Proxmox's words, without the place in Proxmox's code. Or Overvisor holds one of an earlier write that it still cannot release: then `lock_left`, `lock_command` and the same as `command`. When it may be a lock of Overvisor's own whose token was lost, `command` has the line for a node's console: `pvesh delete /cluster/sdn/lock --force 1` |
| 504 `lock_unknown` | no answer came to the request for the lock: nothing was changed, but the lock may be held now. With `command` |

**The watch.** `GET /network/watch` answers `{watch: null | {kind: node|sdn, node, nodes, silent, state, started, since, by, detail, recovery}}`. For `kind: sdn` `node` is null, `nodes` are all nodes of the cluster, `silent` those that did not answer
in the last round, and `recovery` is `[{node, steps}]`; for `kind: node` `nodes` has that one node and `recovery` is the list of steps, as before. SDN is `applied` when every node has answered three rounds in a row after the tasks have ended
(`reloadnetworkall`, and `srvreload` of each node), nothing waits any more, no node's dry run has a difference, and every zone is good on every node where it runs. Up to 90 seconds are given for that; then `failed` names node and reason ("missing vmbr9"). A task that is in no list is waited for as long;
`detail` of `applied` names the nodes whose loading nobody saw end, and the ways that were silent before the apply and so were not asked. A zone
that had an error before and was not touched does not count, but `applied` names it with its nodes ("The zone zbad still has an error on node3, as before") and then does not say that every zone runs. Zones with the same reason are named together.
When a node had not answered and then answers without what was applied, as after a repair by hand, `failed` begins with "Every node answers again. node3 does not have what was applied: undo it in Proxmox (step 6)", with the number of the last step in its `recovery`. `POST /network/watch/end` takes the cluster's id as `confirm` for `kind: sdn`. While it is `running` or `no_answer` no network of a node and nothing of SDN is changed, and of the cluster's firewall nothing but turning it off.

## Write routes (ACT-01)

Admin only. Each one: checks the request (below), re-reads what it guards from Proxmox with the read token, writes the
audit line, sends **one** request with the ops token (with `person_signin`: the person's ticket), writes the result line, and drops the cached reads of that guest.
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
| `GET …/migrate?target=` | | `GET qemu/{vmid}/migrate` → Proxmox's answer plus `blockers` and `along` ("Restarts" below) | read only, **not audited** (the access log has it). Admin; an `Origin` other than ours is 403; no intent header needed (a GET); its own limit of 30 a minute per user (429). Sent with the ops token (with `person_signin`: the person's ticket), because apidoc requires VM.Migrate for this GET and the read token (PVEAuditor) lacks it; `PveOpsClient.migrate_precondition` can send only this GET |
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
equals `OVERVISOR_ORIGIN` (403 `csrf`); admin role on this cluster (403 "Needs overvisor-admins", or "Needs admin on <cluster>": "Roles per cluster"); the ops token is configured
(503 `writes_not_configured`; not asked with `person_signin`); with `person_signin`, the person has a ticket (409 `pve_signin`); at most 30 writes a minute per user (429 `rate_limited`). Then the body (400). The body is at most 64 KB
(413; a chunked body is 411), as in the app nginx. These refusals are in the access log, not the audit log: nothing was
attempted.

**No retry after send.** The ops client tries the next endpoint only when the connection could not be made (connect
error or connect timeout). Once the request may have reached Proxmox (read timeout 30 s, a dropped connection), it is
not sent again: 504 `write_uncertain`, "check the task list before retrying". Writes are never cached. The one
exception is a **401** to the ops token (never to a person's ticket): Proxmox refused the token, so it did nothing. The API then reads the token file again and
sends the request once more only if the file holds a different secret.

**The ops token file is read before every request**, so a remint by `scripts/Set-OvervisorOpsToken.ps1` (which
rewrites the file in place, keeping the inode the bind mount points at) is used from the next write on, without a
restart. An empty or unreadable file keeps the secret in use. If the file was missing when the API started, writes
stay off (503) until it is restarted.

**Proxmox refusals** come back as 502 `pve_refused` with Proxmox's message (clipped, token scrubbed) and its per-field
`errors` if any. With `person_signin` a 403 of Proxmox stays 403 `pve_forbidden` (above).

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
API restarted is `interrupted`; an import that a person stopped is `stopped`. The UI shows a job as one tray entry with its steps and a progress page `/jobs/{id}`.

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

## Import a VM from elsewhere

Proxmox reads and converts an OVA, a disk image or a VM of an ESXi host (a storage of type `esxi`). Code: `app/imports.py`.

**`GET /api/v1/nodes/{node}/storage/{storage}/import?volume=<volume ID>`** (viewer, read token, not cached): the storage's list `content?content=import`, then `import-metadata` of that volume
(asked without the storage's name), and for an OVA the node's storages with content `images`.

    {volid, name, kind: ova|disk|esxi, format, size, seen, vm: null|{name, ostype, cores, sockets, memory, bios, scsihw}, disks: [{key, file, size}],
     nets: [{key, model, mac}], needs_working, working: [{storage, avail, shared}], problems: [{code, level: stop|warn, text, fix}], host?}

- `host`, only for `kind: esxi`: `{server, unchecked_certificate}` from the settings of the storage, never the user name. `unchecked_certificate` is true with `skip-cert-verification`.
- **The answer of Proxmox comes out of the file, so it is not trusted.** Only the keys above are read. A number is a number in range, a name one of a list; what is not becomes a default and the problem
  `unknown_value`. Other texts lose control and invisible characters and are cut. A disk must be in this OVA (`<volume>/<name>`, one name of Proxmox's characters) or on this ESXi host (`.vmdk`), without `,` and `..`; any other is
  left out with `disk_unsupported`. A `.vmx` file names its disks itself: one in another folder than the VM's gets a warning (`other`), as it may be another VM's. Its volume ID is never in the answer.
- `volume` must stand in the storage's list at that moment, else 404.
- `vm` is null for a plain disk image, and for a file with the problem `not_readable`. The disk's `size` of a `.qcow2` or `.vmdk` image is null: the list has only the size of the file. `model` of a card is `unknown`
  when it is not one of Proxmox's.
- The order of `disks`: the boot disk, then by controller and number. Proxmox's answer has no order.
- `seen` is the SHA-256 of the checked description with the volume IDs of its disks, and the file's size and time. The node's storages are not in it.
- Problems with `level: stop`: `no_working_storage`, `guest_running`, `no_disk`, `not_readable`. With `warn`: `disk_unsupported`, `disk_size_unknown`, `efi_state_lost`, `cdrom_ignored`, `nvme_unsupported`,
  `serial_ignored`, `lsi_uefi` (the page shows it only while LSI is chosen), `name_changed`, `unknown_value`, `other` (a warning of Proxmox that Overvisor does not know, as text).
- Both reads, and the list of the Import tab (`content?content=import`), go through `node_get`: Proxmox answers 500 for a damaged file or an ESXi host that is off, and that must not mark the endpoint bad. The node silent or
  not reached: 502 `pve_error`; for the list the text names the storage.

**`POST /api/v1/imports/plan`** (the plan gate, as `/vms/plan`) and **`POST /api/v1/imports`** (the write gate; audited) take the same body; unknown keys are refused:

    {node, storage, volume, seen, name, vmid?, ostype, cores, sockets, memory, bios, controller: virtio-scsi|sata|pvscsi|lsi, target, working?,
     disks: [{key, storage?, take?}], nets: [{key: net0…net7, bridge, vlan?, model: virtio|e1000e|e1000|vmxnet3, keep_mac?}], pool?, tags?, agent}

- **No path and no volume of a disk comes from the browser.** Both routes read the description again, compare `seen` (409 `import_changed`) and take the disks from there. `disks` names every disk of the description by its
  key; with `take: false` it is left out. The new keys follow the controller (`scsi0`…, `sata0`…; SATA holds 6). The VM starts from the first disk that is taken.
- **Sent**: `POST nodes/{node}/qemu` with the parameters of the create form (`create_params`; CPU `x86-64-v2-AES`), and here `<bus>N=<storage>:0,import-from=<volume>`, `netN`, `boot` and for an OVA `import-working-storage`.
  UEFI: `q35` and a new `efidisk0` on `target`, without enrolled keys, so Secure Boot is off; Windows 11 then gets a TPM 2.0. BIOS: `pc`. Never `start`, `live-restore`, `args`, `hostpci`, `hookscript`, `archive`.
  The create form (`POST /vms`) still refuses `import-from`.
- **Checked**: node online, its memory and bridges, name and VM ID free, pool, `target` and every disk's storage active on the node with content `images`, `working` file-based (may be left out when there is only one), and the
  space: the full sizes on the targets, the largest disk on the working storage, both when that is the same one, against what Proxmox calls available (`avail`, not total minus used).
- **The plan answers** `{node, vmid, bytes, working_bytes, warnings, params, call}`. **The import answers** 202 `{upid, node, vmid, job, warnings}`; the job (kind `import`, one step) follows the task without a limit of time. If the
  task fails, the step says whether a VM is left: only a VM on that node with that name is called so, as somebody else can have the ID by then. Nothing is removed, and the source file stays.
- When Proxmox's proxy loses the node (502, 503, 504, 596 to 599), or there is no answer: 504 `write_uncertain` with the VM ID and the node, and it is not sent again. One MAC address cannot be kept for two cards (400).
- **Refusals**: 400 `bad_request`, `no_node`; 404 `not_found` (the file is gone); 409 `import_changed`, `name_taken`, `vmid_taken`, `no_space` (with `storage`, `needed`, `avail`), `not_importable` (with `code`: that of the problem).
- **A VM of an ESXi host** (`.vmx`, only on a storage of type `esxi`) takes the same body without `working`. One that runs is refused with `guest_running`; Proxmox keeps the state for 30 s, so one that was started a moment ago can pass.
  The write token needs Datastore.Allocate on that storage (docs/PVE-PRIVILEGES.md, "Import from an ESXi host"). Without it: 502 `pve_unauthorized`, and the text says so.
- The audit line's target has `node`, `volume`, `name`, and after the call `vmid` and `job`. In its `params` a disk's or card's `key` is called `slot`, because the log takes out every field named like a credential.

**`POST /api/v1/imports/batch`** (the write gate; audited): `{items: [<body of /imports>, …]}`, 1 to 20 VMs of one ESXi storage for one node; the whole request may have 64 KB.

- **All are planned first.** If one is refused, nothing starts, and the answer is that of `/imports` with `index` (from 0) and the VM's name before the text. A field of a wrong form is named as everywhere: `items.2.cores`. No volume, VM ID, name or kept
  MAC address may be there twice. The space is checked for the sum on each storage. VM IDs that are null are given one after another; one that a running job has for a VM that it has not begun is not given again.
- **202 `{job, vms: [{vmid, name, node, warnings}]}`**: one job, kind `import`, with one chain for each VM, one after another. Just before each one the whole plan is made again, so a VM that changed, runs or no longer fits is refused then.
  A failure does not stop the next ones. When it is not known whether an import still runs (no answer to the call, or none about the task), the rest is skipped: nothing is begun beside it.
- **`POST /api/v1/imports/{job}/stop`** (the write gate; audited): the VMs that wait are skipped with "stopped by <who>", the running one goes on. 200 `{job, skipped: <number>}`; 404 when it is no import of this cluster; 409 `nothing_to_stop`.
  If no VM of it failed, the job ends as `stopped`, with `source`: `{stopped_by, outcome: {text: "Stopped by <who>: 1 of 3 VMs imported"}}`; else as `failed`. A job with a VM that was skipped for another reason is `failed`, as
  for a deployment. `jobs.json` has a stopped job as `failed` with that `source`, so an older API reads and shows it as before.
- Audit: a line for the request with `names`, `vmids` and `job`, one for each call to Proxmox (route `…/batch#import`), and one for the stop with the names that were left out.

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
| `GET /api/v1/nodes/updates` | per online node `nodes/{node}/apt/update`, `apt/versions` and `tasks?typefilter=aptupdate&limit=1`; HA and cluster status → `{nodes: [{node, online, maintenance, pve, updates, kernel, refreshed}], mixed}`, see below | 300 s per node and part; `apt/update` is shared with the node's detail |
| `GET /api/v1/nodes/{node}/rrd?timeframe=` | `nodes/{node}/rrddata?cf=AVERAGE` | 30 s / 300 s |
| `GET /api/v1/nodes/{node}/maintenance` | HA status, rules, resources, cluster status → `{maintenance, moves[{sid, name, target, why}], stays, not_ha, remaining, empty, candidates, only_node}`: a prediction of what maintenance mode does | 3–5 s inputs |
| `GET /api/v1/cluster/ha/resources`, `GET /api/v1/cluster/ha/manager` | `cluster/ha/resources`, `cluster/ha/status/manager_status` | 5 s |
| `GET /api/v1/nodes/{node}/storage/{storage}/content?content=iso\|vztmpl\|backup` | `nodes/{node}/storage/{storage}/content` (shaped; verification state only) | 15 s |
| `GET /api/v1/vms/{node}/{vmid}/backups` | the content of every enabled backup storage the node sees, for that VMID, the archives of the guest's own kind only (an ID can have been a container's before it was a VM's). The kind comes from `cluster/resources`. When it is not known, the archives of both kinds are listed, each row with its kind in `subtype` (`qemu` or `lxc`), and `errors` has a row `{storage: "guest list", error}`: `GuestNotListed` when no guest has the ID, else the error of reading the list, which does not fail this route → `{backups, errors, elsewhere}` (`elsewhere`: other nodes' own backup storages, which this does not read) | 60 s |
| `GET /api/v1/activity?limit=&cursor=&user=&vmid=&node=&type=&failed=1` | the audit log (admins only; attempt and result joined) merged with `nodes/{n}/tasks` of every node, newest first; `cursor` is `<ms>~<key>`, so rows with the same time are neither lost nor repeated | |
| `GET /api/v1/activity.csv?…` | the same, at most 5000 rows, with the columns `user_id` and `issuer` at the end; cells starting with `= + - @` get a leading `'` | |
| `GET /api/v1/alerts` | `OVERVISOR_ALERTS_URL` (the monitoring's Alertmanager v2): active, not silenced or inhibited, Watchdog dropped; vulnerability alerts (alertgroup `vulns` / digest `vuln`) flagged `vuln: true` with no target; the rest matched by the `instance` host to a guest name, then a node name, else `target: null` (cluster-level) → `{data, configured, error?, unmatched?}`; unreachable, or an answer that is no list of alerts, is an empty list with `error`, never a page error; for a person who does not see every cluster an alert whose `failed_node`, `guest` or `vmid` is not in this cluster comes without its texts and those labels; `unmatched: true`: the guests and nodes could not be read, so no alert has a target | 15 s |

**`GET /api/v1/nodes/updates`** (`app/updates.py`): each part of each node is read on its own, for at most the client's read timeout (`node_get`: a node that fails never marks the endpoint bad), so a fault costs one cell.
- `updates`: `{count, packages}` with `Package`, `OldVersion`, `Version` and `Origin` of the first 200, or `{error}`: `Offline`, `PveForbidden` (403), `PveNoAnswer` (too slow), `Unreadable` (not a list of packages), else the error's class. Never a count of 0 for an answer that was not understood.
- `kernel`: `{running, newest_installed, state}`. `running` is `RunningKernel` of `proxmox-ve`; the installed ones are the packages `proxmox-kernel-<release>-pve[-signed]` and `pve-kernel-…`, compared as numbers. `state` is
  `newer_installed`, `current`, or `unknown`: also when the newest installed one is older than the running one, or a kernel package was not understood. It does not say whether a restart is needed: Proxmox does not tell.
- `pve`: the installed `pve-manager`, or null. `mixed`: two known versions differ. `maintenance`: null when the HA status could not be read.
- `refreshed`: `{at, ok}` of the last `aptupdate` task that ended; both null when there is none or it could not be read, `ok` null when it ended with warnings. A refresh outside Proxmox leaves no task.
- `fetched_at` is that of the oldest part; `stale` is true when any part is.

Writes (every one through the same gate as ACT-01's: intent header and Origin, admin, ops token, with `person_signin` a ticket, rate limit, before
the body is read; then audited before and after; then the guard rails):

| Route | Body | Proxmox | Guard rails |
|---|---|---|---|
| `POST /api/v1/vms/{node}/{vmid}/console` | none | `POST qemu/{vmid}/vncproxy websocket=1` at **that node's own endpoint** (vncproxy and vncwebsocket have no proxyto) | VM running; returns `{port, ticket, expires_in: 30}`: `ticket` is ours (32 random bytes), single use, bound to the user (their id), node, VMID and port. The vncticket and the VNC password stay in the API |
| `WEBSOCKET /api/v1/vms/{node}/{vmid}/console/ws?port=&ticket=` | | `GET qemu/{vmid}/vncwebsocket` (wss, ops token or the person's ticket, the node's endpoint, CA-verified) | peer, Origin, token, admin and ops token checked by the route itself (middleware does not run for websockets); exactly `port` and `ticket` in the query. The API does the VNC authentication with Proxmox (QEMU's password is the vncticket) and offers the browser RFB 3.8 security type None. Audited: "console opened", then "console closed" with the duration and who closed it. 30 min without keyboard or mouse input closes it (code 4000); a client message of an unknown RFB type closes it at once, unforwarded (code 4001) |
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

## Move a VM to another cluster

`app/moves.py`. VMs only. Paths are relative to `/api/v1/clusters/{cid}`, where `{cid}` is the cluster that the VM is in now. Proxmox does the move (`remote_migrate`
on the VM's node). It needs a third token of the **target** cluster, named by `incoming_token_id` and `incoming_token_file` of its entry in clusters.json (both or
neither; another token than its read and ops token). Without them no VM can be moved into that cluster; that is the default. The browser names a cluster, a node, a VM ID,
storages and bridges, and nothing else: a host, URL, fingerprint or token in a body is an unknown key (400).

| Route | Who | Answer |
|---|---|---|
| `GET /vms/{node}/{vmid}/move/targets` | admin, writes configured (the gate of the migrate check) | the other clusters and their nodes |
| `POST /vms/{node}/{vmid}/move/plan` | admin, intent header; a budget of its own, 120 a minute; changes nothing, not audited | the plan and its checks |
| `POST /vms/{node}/{vmid}/move` | the write gate, audited | 202 `{job, upid, node}` |
| `GET /vms/{node}/{vmid}/moved` | any signed-in user | where the VM went, or null |

### targets

    {"data": {"clusters": [{"id": "lab2", "name": "lab2", "site": "Lab", "ready": true, "reason": null,
                            "nodes": [{"node": "lab-a", "ready": true, "reason": null}, {"node": "lab-b", "ready": false, "reason": "Offline"}]}]}}

Every other cluster of clusters.json on which the person is admin, in its order. `nodes` is empty when the cluster was not asked or did not answer. Reasons of a cluster: `No incoming token in clusters.json`,
`Its incoming token file is missing or unusable`, `Misconfigured`, `The same Proxmox cluster as <id>`, `Not reachable`, `Not identified yet`, `None of its nodes is ready`. Of a node: `Offline`, `Its address is not in clusters.json`.

### plan

Body: `{"cluster", "node", "vmid"?: int, "storages"?: {source: target}, "bridges"?: {source: target}, "online"?: bool}`.

    {"data": {
      "source": {"node": "node1", "vmid": 200, "name": "web1", "running": true,
                 "disks": [{"key": "scsi0", "storage": "san-vm", "size": 34359738368}],       size: bytes, null when the config has none (a cloud-init drive: then 4 MiB)
                 "nics": [{"key": "net0", "bridge": "vmbr0", "tag": 20}]},                    bridge, tag: null when there is none
      "target": {"cluster": "lab2", "node": "lab-a", "vmid": 200,
                 "storages": [{"storage": "local-lvm", "type": "lvmthin", "avail": 322122547200}],   those that take disks of VMs
                 "bridges": [{"bridge": "vmbr0", "kind": "bridge"}, {"bridge": "vnet1", "kind": "vnet"}]},
      "storages": {"san-vm": null}, "bridges": {"vmbr0": "vmbr0"},
      "online": true,
      "checks": [{"id": "reach", "state": "ok", "text": "node1 reaches lab-a (10.20.0.31) on port 8006", "fix": null}, …],
      "ready": false, "digest": "<the config's SHA1>"}}

- `disks` has every volume that goes along: disks, the EFI disk, TPM state, the cloud-init drive and unused disks. `storages` and `bridges` have one entry for each storage and
  bridge that the VM uses. One that was not sent gets the same name when the target has it, else null; one that the target does not have is null too. Null: the user must choose.
  A key that the VM does not use is 400.
- `vmid`: what was sent. Else the VM's own number when it is free on the target, else the target's next free one.
- `online`: what was sent, else whether the VM runs; always false for a stopped VM.
- `ready`: no check is `blocked` or `unknown`, and no map entry is null. `warn` does not stop a move.

**Checks.** Every one is in the list, in this order, with `state` `ok`, `blocked`, `warn` or `unknown`, a `text` and, where there is one, a `fix`. A read that fails, or an answer that
cannot be understood, is `unknown` with the reason, never `ok`.

| id | blocked when |
|---|---|
| `reach` | the VM's node cannot connect to the target node's address |
| `certificate` | the target's certificate does not verify with the CA in clusters.json |
| `rights` | the incoming token lacks a privilege for this VM ID, these storages and these bridges (named with their paths). The secret itself is not tried |
| `node` | the address belongs to another node, the target has no quorum, or its pve-manager is older than that of the VM's node |
| `vmid` | the number is taken on the target |
| `running` | the VM runs and `online` is false |
| `lock` | the VM is locked |
| `ha`, `replication`, `snapshots` | HA manages it; a replication job; any snapshot |
| `iso` | an ISO, or the node's own CD drive, is in a drive |
| `devices` | hostpci, usb, parallel, a serial port of the node, virtiofs (mapped or not), or a disk that is a device of the node |
| `rootonly` | `args` or `hookscript`; `startup`, which needs Sys.Modify on `/`; `unknown` for an option of which it is not known whether the token may set it |
| `tags` | the VM has tags, and the target registers one of them or lets users set only some (`registered-tags`, `user-tag-access` of its `cluster/options`, read only for a VM with tags) |
| `cicustom`, `cpu_custom` | custom cloud-init files; a custom CPU model |
| `linked` | a linked clone, or a template |
| `space` | the disks need more than a target storage has free, less what the moves that go on have still to copy to it (Overvisor's own, since its last start) |
| `cpu` | live, the CPU type is `host` or `max`, and the two nodes have different CPUs |
| `machine` | live, and the target node does not have the machine version that the VM runs with |
| `identity` | a guest with the same name or number on the target has the same identity: the original of an earlier move. `warn` when nothing in its config identifies it |
| `groups` | (`warn`) the VM's firewall names a security group, alias or IP set that the target does not have |
| `pending` | (`warn`) changes that wait for a restart will be lost |
| `memory` | (`warn`) the VM has more memory than the target node has free |

### move

Body: `{"cluster", "node", "vmid", "storages", "bridges", "online", "digest", "after": "keep"|"delete", "confirm"?}`, all but `confirm` required. `confirm` is the VM's name, needed for
`delete`. The API makes the whole plan again from fresh reads, then sends one request with the fingerprint of the certificate that it has just verified.

202 `{"job", "upid", "node"}`. Refusals beside those of every write: 409 `conflict` (the config changed since the plan, or the VM was started or stopped), `move_blocked` with `checks` and
`unmapped` (`{"storages": [...], "bridges": [...]}`: those without a target), `busy` (this VM, or this number on the target, is being moved), `confirm_mismatch`, `protected` (delete with protection on). Also for the plan: 400 for the VM's
own cluster or one that is not in clusters.json, 409 `target_not_ready` with the reason in `detail`. When Proxmox's proxy lost the VM's node (502 to 504, 596 to 599), the move may have begun: 504
`write_uncertain` with `upstream_status`.

**The job** has the kind `move-cluster` and one chain with the steps `check`, `move` and `confirm`. `move` has no time limit. `confirm` reads both clusters, and only it says that the VM moved.
`source` of the job:

    {"vmid": 200, "node": "node1", "name": "web1", "online": true, "after": "keep",
     "target": {"cluster": "lab2", "name": "lab2", "node": "lab-a", "vmid": 200},
     "interrupted": "…",                                        where to look after a restart of the API; the steps say it then
     "outcome": null while it runs, then
       {"state": "leftover", "text": "Not moved. …", "commands": [{"cluster": "lab2", "node": "lab-a", "lines": ["qm unlock 200", "qm stop 200", "qm destroy 200 --purge"]}]}}

| `state` | what both sides said | chain |
|---|---|---|
| `moved` | the VM is on the target, unlocked, and runs if it was a live move; the original is stopped and locked, or gone when delete was asked | `ok`, `warnings` when the task had some or failed |
| `not_deleted` | the same, but the original is still there although delete was asked | `warnings` |
| `both` | **both copies run** | `failed` |
| `original` | nothing is on the target, and the task did not succeed; the original is there | `failed` |
| `leftover` | a part is left on the target, which never ran; the original is there | `failed` |
| `unclear` | anything else, told as it is; also when the task succeeded and the target does not show the VM | `failed` |
| `unknown` | a side could not be read, or the end of the task is not known | `failed` |

`text` is also the `detail` of the step `confirm`. `commands` are for a shell on the node named (a token cannot unlock a VM); empty when there is nothing that is safe to say. Commands that delete
the copy on the target are only given when the task has ended, the original is there, and the copy on the target never ran and is known to be this VM or still waits for its data. After a restart of the API the job is `interrupted`, the detail says
where to look, and nothing says that the VM moved.

### moved

    {"data": null | {"node": "node1", "vmid": 200, "uid": "…", "to": {"cluster": "lab2", "name": "lab2", "node": "lab-a", "vmid": 200}, "time": 1791187200, "user": "…",
                     "there": true, "remove": ["qm unlock 200", "qm destroy 200 --purge"]}}

Not null only while the VM is stopped, locked by a migration, and its config is the one that the move left (its digest is in the record; a record without one answers null). When the VM moves back, the
record is removed. `there`: is that VM on the target now; null when that cannot be read. `remove`: the commands that delete the original, on
its node; null unless `there` is true, because it may be the last copy. Both are null for a person without a role on the target. The records are in `moves-<cid>.json` on the state volume, the newest 200.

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
and the same lines on stdout (logger `overvisor.audit`). Two lines per write (three when it reaches the nodes' firewall, see there): `attempt` before Proxmox is called,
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
| 404 | `not_found` | No such guest on that node; "unknown cluster": no such cluster, or none on which this person has a role. |
| 405 | | A method other than GET, POST, PUT or DELETE (the app nginx answers it first). |
| 409 | `moved`, `confirm_mismatch`, `protected`, `migrate_blocked` | Write guard rails. |
| 403 | `pve_forbidden` | With `person_signin`: Proxmox refused the person's account. |
| 409 | `fresh_signin` | With `OVERVISOR_STEP_UP`: a risky change without a sign-in from the last 10 minutes. |
| 503 | `fresh_signin_unusable` | The same, when its settings have a mistake. |
| 409 | `pve_signin` | A change on a cluster with `person_signin` without a good ticket. |
| 409 | `busy` | This container template is being downloaded on that node already. |
| 409 | `not_managed`, `wrong_state`, `state_unknown`, `template`, `restart_required`, `ha_ignored`, `container_rule`, `full_required`, `snapshot_required`, `id_taken`, `id_is_vm`, `other_guest`, `container_backup`, `conflict`, `slot_in_use`, `idmap`, `has_snapshots`, `not_pending` | The same for containers ("Container actions"). |
| 411, 413 | `length_required`, `too_large` | Chunked body; body over 64 KB. |
| 429 | `rate_limited` | More than 30 writes a minute by one user. |
| 500 | `audit_failed` | The audit line could not be written; Proxmox was not called. |
| 502 | `pve_refused` | Proxmox refused a write (its message in `detail`). |
| 503 | `writes_not_configured` | No ops token file. |
| 504 | `write_uncertain` (+ `upstream_status`) | A write was sent and no answer came back, or for a guest's firewall (FW-01, with the status) one that does not say whether it was saved; it was not repeated. For the create of a container `detail` also names its node and ID. |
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
| `OVERVISOR_STEP_UP`, `OVERVISOR_STEP_UP_CONTEXT` | `off`, none | A fresh sign-in before risky changes; the context (`c1` to `c99`) only with `acrs`. A mistake does not stop the start: risky changes are refused. The secret is read from `/run/secrets/signin_client_secret`. |
| `PVE_OPS_TOKEN_ID` | `overvisor-ops@pve!console` | The write token. Must differ from `PVE_TOKEN_ID`. |
| `PVE_OPS_TOKEN_FILE` | `/run/secrets/pve_ops_token` | Its secret. Missing or unreadable at start: the API starts, writes answer 503, `/me` says `writes: false`. Read again before every write. |
| `OVERVISOR_AUDIT_DIR` | `/var/lib/overvisor-api/audit` | Where the audit files go. |
| `OVERVISOR_STATE_DIR` | `/var/lib/overvisor-api/state` | PROV-01: saved SSH public keys and jobs. FW-01: `firewall-watch-<cid>.json`. |
| `OVERVISOR_SITE_FILE` | `/etc/overvisor/site.json` | GEN-01: tags, time zone, `source_url` and the rest of this deployment's policy ([docs/CONFIG.md](../docs/CONFIG.md)). Required. |
| `OVERVISOR_CLUSTERS_FILE` | `/etc/overvisor/clusters.json` | CLU-01: the cluster registry. Absent or empty: one cluster from the `PVE_*` variables. |
| `OVERVISOR_CLUSTER_ID`, `OVERVISOR_CLUSTER_NAME` | (required without a registry), the id | That cluster's id, in every URL and audit line, and its name. |
| `OVERVISOR_SITE` | none | CLU-01: the site shown for the cluster built from the environment. |
| `OVERVISOR_ALERTS_URL` | `alerts_url` in `site.json`, else alerts off | OPS-01: Alertmanager `…/api/v2/alerts`; http(s), no credentials, no query. Fetched with a plain GET, no token. Set but empty: alerts off. |

Except for `OVERVISOR_STEP_UP…`, a bad or missing value stops the process at start, with a message that names the variable or file but never the
secret.

## Behaviour

- **Failover.** Endpoints are tried in order. A connect error, a timeout (connect 3 s, read 10 s), a 5xx or a
  non-JSON answer marks an endpoint bad for 60 s, and the next one is tried. 401 and 403 are not failover reasons:
  they go straight to the caller. When every healthy endpoint fails, the penalised ones are tried last, oldest
  penalty first. Each skip is logged to stderr with its reason.
- **Cache.** Per-route TTLs (table above). One fetch per key at a time (single-flight): callers waiting on the same
  key share it, and a caller that disconnects does not cancel it. What a write drops is forgotten also while it is being fetched: that fetch ends for
  those who waited already, is not stored, and who asks after the write gets a new one. If the cluster is unreachable, the last value is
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
- **Writes go through one door.** Write methods exist only in `app/pve_ops.py`, whose public methods that change
  something all need an open audit record. `tests/test_static.py` fails the build if a write-method call appears anywhere else in `api/`
  outside the tests, if `pve_ops.py` grows another public method, or if any of its calls bypasses the audited wrapper.
- **Fixed paths.** Paths sent to Proxmox come from fixed templates and validated values: node names from the
  cluster's own list (a strict name pattern until it is known), VMIDs 100–999999999, and the three timeframes. As a last
  check, the client refuses any path or parameter outside a strict character set.
- **No generic route.** The routes are exactly the lists above (`test_static.py` compares the app's route table).
- **TLS is always verified.** `CERT_REQUIRED` with hostname checking, against `PVE_CA_FILE`. There is no setting,
  variable or code path that turns verification off. The client refuses a context that does not verify, and the tests
  grep the source for the usual ways to disable it.
- **Who may call.** The tokens never leave the process, with one exception: the incoming token of a target cluster goes to the
  VM's own cluster in the one request that starts a move (above). No log, error, `/meta` or response contains any of them. The tests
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
