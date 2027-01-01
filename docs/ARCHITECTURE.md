# Architecture

```
                 your network                      │ Docker host                                        │ Proxmox
                                                   │                                                    │
 ┌─────────┐  https  ┌───────────────┐   http      │ ┌──────────────┐  http   ┌──────────────┐          │
 │ browser │────────▶│ reverse proxy │─────────────┼▶│ oauth2-proxy │────────▶│ overvisor    │          │
 └─────────┘    ①    │ (TLS)         │  loopback   │ │ sign-in      │   ②     │ static app,  │          │
      ▲              └───────────────┘             │ └──────┬───────┘         │ nginx        │          │
      │                                            │        │                 └──────┬───────┘          │
      │ sign-in                                    │        │ https                  │ /api/ only       │
      ▼                                            │        ▼                        ▼ ③                │
 ┌──────────────────────────┐                      │  the sign-in provider   ┌──────────────┐  https   │ ┌──────────┐
 │ Entra ID or another      │◀─────────────────────┼─────────────────────────│ overvisor-   │────④─────┼▶│ clusters │
 │ OpenID Connect provider  │   signing keys       │                         │ api          │          │ │ :8006    │
 └──────────────────────────┘                      │                         └──┬────────┬──┘          │ └──────────┘
                                                   │                     tokens │        │ audit log    │
                                                   │                     (files)│        │ state        │
```

| Part | What it is | Runs as |
|---|---|---|
| reverse proxy | yours; ends TLS | – |
| `oauth2-proxy` | the unmodified upstream image; signs people in with the provider (Entra ID or any OpenID Connect provider) and keeps the session cookie | uid 65532 |
| `overvisor` | nginx with the built React app; forwards `/api/` | uid 101 |
| `overvisor-api` | Python (FastAPI); the only part that talks to Proxmox, and to Proxmox Backup Server if one is set up | uid 10098 |
| `tierguard` | optional, on the Proxmox nodes; independent of the rest | root, sandboxed by systemd |

The three containers have a read-only file system, no capabilities and a memory limit. They share a private network, the
"gate". Only the API has the Proxmox tokens.

## Trust boundaries

1. **Browser → reverse proxy.** Everything from the browser is untrusted. The browser never gets a Proxmox token or ticket, and
   never names an address. One text it gets can name an address: the check before a move to another cluster.
2. **oauth2-proxy → app.** Only `/healthz` is reachable without a session. oauth2-proxy adds the person's ID token
   to each request. The app's nginx forwards `/api/` only for requests from oauth2-proxy's own address.
3. **App → API.** The API accepts connections from the app container's address only, and still trusts nobody because of
   where they come from: it checks the ID token's signature, issuer, audience and lifetime on every request, and reads
   the person and their groups from it.
4. **API → Proxmox.** Always HTTPS, checked against the cluster's own CA. There is no switch to turn the check off.
5. **API → Proxmox Backup Server** (optional). The same, checked against that server's own certificate or CA and its name.

## The tokens

| Token | Role in Proxmox | Used for |
|---|---|---|
| read, `overvisor@pve!console` | PVEAuditor on `/` | every read |
| write, `overvisor-ops@pve!console` | three small roles ([PVE-PRIVILEGES.md](PVE-PRIVILEGES.md)) | changes, the VM console, and two reads PVEAuditor may not do. With `person_signin` only the firewall undo and SDN's lock, and it may be left out (below) |
| incoming, `overvisor-incoming@pve!move`, optional | four small roles | moving a VM of another cluster into this one |

They are files that only uid 10098 can read. Every cluster has its own, and a token is only ever sent to the
endpoints of its own cluster, with one exception: the incoming token goes to a node of the cluster that a VM is moved from,
which hands it to its own cluster ([SECURITY.md](SECURITY.md)). Without a write token a cluster is read-only.

A backup server has a token of its own, which can only look: `overvisor@pbs!console`. The API has no way to write to a backup server.

## A person's own sign-in to Proxmox

Optional, per cluster (`person_signin`, the name of an OpenID realm in Proxmox). The API asks one node for the provider's address, the browser goes there
with an application that is Proxmox's own, and returns to `/api/v1/pve-signin/callback`. The API ends the sign-in on the same node and keeps the ticket
in its memory, for that person and cluster. The browser never gets the ticket. [SECURITY.md](SECURITY.md) has how long it lives.

On such a cluster every change and console uses that ticket, not the write token. The client that writes (`pve_ops.py`) chooses by the audit record: a person's
record gets that person's ticket, Overvisor's own record the write token. A route asks for the ticket before the audit line; a job asks before each step and
waits without one. The write token is left for taking back a firewall change that locked a node out and for releasing SDN's lock, and
for one read, of its own rights, before such a change. It may be left out ([SECURITY.md](SECURITY.md)). Backups on a connected backup server are read from that server; all others with the ticket of the person who looks.

## A fresh sign-in before risky changes

Optional, for all clusters (`OVERVISOR_STEP_UP`). Before a change on a fixed list, the API wants proof that the person signed in at the provider in the last 10 minutes. It runs a sign-in of its own for that, with the same application as
oauth2-proxy and in a small window: the browser goes to the provider and returns to `/api/v1/fresh-signin/callback`, and the API fetches the ID token from the provider itself. It checks the token with the code that checks every request, then its
`auth_time`. It keeps no token, only a hash in memory of a random value that this browser holds in a cookie. The session of oauth2-proxy is not touched.

The question comes after the checks of role and origin, and before the one for the Proxmox sign-in, the audit line and any request to Proxmox. For a guest's network card it depends on the body and the present config, so it comes after those two, but before the audit line and the change. [SECURITY.md](SECURITY.md) has the list and the limits.

## Copies of the backups

Proxmox VE knows that a guest was backed up, but not whether that backup was copied elsewhere. Proxmox Backup Server knows. With
`backup_servers` in `site.json` the API finds the datastores that a cluster's storages use, follows the sync jobs from there, and
compares the snapshots on both sides:

1. The newest backup itself is in the copy: **synced**.
2. It is not, and the sync job has not started since the backup was made: **waiting**. If that run is more than 15 minutes overdue: **behind**.
3. A sync has run since and it is still not there: **behind**, or **missing** when the copy has nothing of the guest.
4. The job's own options leave the guest out: **excluded**.
5. Anything that could not be read or was not understood: **unknown**, with the reason. Never "synced".

A copy of a copy is compared with the first place, not with the copy before it. A copy that a job from elsewhere fills too is
**unknown** for the guests which that job may bring: another cluster's guest can have the same number.

Only times that the backup server names are used. A backup server is read once for all clusters that use it.

## A change, step by step

1. The browser sends one of a fixed list of requests, for example "shut down VM 224 on node1".
2. The API checks the ID token, the `Origin` and a header that no other site can send, the admin group, and a limit of
   30 changes a minute.
3. It checks every value against a strict format, then reads the current state from Proxmox. A VM that has moved, is
   protected or has changed meanwhile stops the request.
4. It writes an "attempt" line to the audit log. If that fails, it stops.
5. It sends **one** request to Proxmox, with the write token or, on a cluster with `person_signin`, with the person's ticket. It never repeats a write whose answer did not come.
6. It writes a "result" line and gives the browser the Proxmox task to follow.

For a container there are two more checks in step 3. Does Overvisor manage it at all (`lxcpolicy.py`), which counts for a change of its firewall too? The same question is asked about the config of a
snapshot or a backup that the request would bring in, and, for a change of its settings (`lxcedit.py`), about the config as it would be afterwards. And was the restart of a running one accepted, wherever the change
causes it? For a change of the HA settings, and for the start, stop or deletion of any guest that HA manages and its rollback with a start afterwards, `hamoves.py` works that out from the
HA configuration as it is and as it would be.

A change of a firewall passes the lockout guard in step 3 ([SECURITY.md](SECURITY.md)). When it can reach a node, two things are added. Before step 5 the API writes the change and its opposite to
the state directory and reads the cluster's lists once more. After step 6 a task of the API, not of the request, asks every node for 30 seconds and sends the opposite if one is cut
off. It goes on after a restart of the API. The page asks for its state every 2 seconds while it runs, else every 15, and has the steps for the nodes' consoles itself, because it may not reach the API
again.

A change of a node's network has two steps, as in Proxmox: staging and applying. Before each write everything is read again and `netguard.py` judges it; right before the call the node's network is read once more. Before an apply the API writes a record
with the steps for the node's console to the state directory. Then a task of the API asks the node every 2 seconds whether it still answers, after 60 seconds without success every 10. It sends nothing to repair, and goes on after a restart. The page asks and keeps the steps in the same way as for the firewall.

A move to another cluster (`moves.py`) reads both clusters and checks what Proxmox would refuse only after the copy. Then it sends one `remote_migrate` to the VM's cluster; Proxmox copies the VM itself. When the
task has ended, both clusters are read again, and only that says whether the VM moved.

There is no generic proxy: no path or query string from the browser is ever passed on to Proxmox.

## Several clusters

`clusters.json` lists them. Each has its own endpoints, CA, tokens, caches and limits, under
`/api/v1/clusters/<id>/…`. The API reads each cluster's own identity and refuses to serve the same cluster twice.

## Where things are

| Directory | Contents |
|---|---|
| `src/` | the app: `pages`, `components`, `lib` (logic without UI), `data` (the interface to the API, and its demonstration twin) |
| `api/app/` | the API; `pve.py` reads, `pve_ops.py` writes, `pbs.py` reads backup servers, `writes.py` the checks before a change to a VM, `lxc.py` and `lxcpolicy.py` those for a container, `lxcedit.py` the changes to its settings, `moves.py` a move to another cluster, `imports.py` the description of an imported file and the import, `lxccreate.py` a new one and the templates (`shacrypt.py` the hash of its password), `ctstate.py` the only reads of a container's state, `audit.py` the log; `fwview.py` reads the firewall and `fwstate.py` decides, without any I/O, whether a rule really filters; `fwwrite.py` changes a guest's firewall and `fwguard.py` decides, without any I/O, whether it may; the other modules of the firewall, the networks and SDN are in the table below |
| `deploy/` | nginx and oauth2-proxy configuration, `manual-steps.json`, examples |
| `scripts/` | deploying, tokens, checks |
| `fixtures/` | the invented cluster for tests and the demonstration; never in a real build |
| `e2e/` | browser tests |
| `tierguard/` | the failover service, with tests in Proxmox's own HA simulator |

The firewall, the networks and SDN in `api/app/`. "Pure" means without any I/O:

| Module | What it does |
|---|---|
| `fwcluster.py` | changes the cluster's security groups, aliases, IP sets, rules, input policy and on/off |
| `fwuse.py` | pure; who uses such an object: rules of the cluster, a node, a VNet or a guest |
| `fwnames.py` | pure; writes the aliases and IP sets in a rule out to addresses |
| `fwdoors.py` | is every node still reachable after a change: plans, the judgement, the table "Access to nodes" |
| `fweval.py`, `fwmacros.py` | pure; decides whether a firewall configuration cuts off a node; Proxmox's macros |
| `fwaround.py` | the facts for it beside the firewall: addresses, corosync's links, versions, and which node serves which storage to whom |
| `fwwatch.py` | the check after a change, and the one way back |
| `fwload.py`, `fwvalues.py` | pure; what keeps a node from loading its firewall files, for the guard, the evaluator and the page; Proxmox's booleans, numbers and texts |
| `netview.py`, `netstate.py`, `netdiff.py` | the nodes' networks: the reads; the answer (pure); what runs while something is staged (pure) |
| `netcarry.py` | pure; what an interface carries, for what runs, for the staged file and for SDN's waiting values; also the one place that reads a storage's hosts |
| `netwrite.py` | changes a node's network: the routes, the values, the order of a write |
| `netguard.py` | pure; whether an interface may be changed and what is staged be applied; the steps for the console |
| `netwatch.py` | after an apply: does the node still answer? |
| `sdnview.py`, `sdnstate.py` | SDN: the reads, from the same cache as the networks; running and waiting values put together (pure) |
| `netreads.py` | the fresh reads for each change of a node's network or of SDN, what must rest during an apply, and the one turn that all these changes share |
| `sdnwrite.py` | changes SDN: the routes, the values, the order of a write, Proxmox's lock |
| `sdnmodel.py` | pure; what Proxmox writes on each node for the zones, VNets and subnets, whether a dry run says the same, and the lines for the way back |
| `sdnguard.py` | pure; whether an object of SDN may be changed and what waits be applied, with the judgement of `netguard.py` for each node; the steps for the consoles |
| `sdnwatch.py` | after an apply of SDN: does every node still answer, and does every zone work? The record and the end are those of `netwatch.py`: one watch per cluster for both |

In `src/`, `components/fw`, `components/net` and `components/sdn` are the tabs of **Network**. `sides` in `lib/network.js` is the only place that tells a staged value from a
running one, for the networks and for SDN. `lib/netforms.js` has the values of the network dialogs and the words for the API's refusals, and `lib/sdnforms.js` what the SDN dialogs send. `WriteDialog`, `ApplyDialog` and `StagedPanel` in `components/net` serve the tabs **Nodes** and **SDN**. `lib/fwwatch.js` asks how a check goes, for the firewall and, through
`lib/netwatch.js`, for an apply. A write whose answer was lost is waited for up to 60 seconds, and a check that began before it does not count as its result.

`e2e/network-real.spec.js` and `e2e/sdn-real.spec.js` drive the page against the real API with a simulated Proxmox, and compare the answers of the tests' stand-in with it. They are skipped, not failed, when there is no Python with the API's test packages (`PW_PYTHON`, or `api/.venv`).

## State

The API keeps no database. It has the audit log, saved SSH public keys, the progress of running jobs, the identity
of each cluster, and for each cluster the last change of what reaches its nodes with its opposite (`firewall-watch-<cluster>.json`), the last apply of a node's network or of SDN with the steps for the consoles (`net-watch-<cluster>.json`) and Proxmox's lock on SDN while Overvisor holds it (`sdn-lock-<cluster>.json`), for each cluster the originals that were kept after a move (`moves-<cluster>.json`, the newest 200), with `person_signin` which person has which Proxmox account (`pve-accounts.json`), all as files in two directories. Everything else is read from Proxmox and cached for seconds.
