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

1. **Browser → reverse proxy.** Everything from the browser is untrusted. The browser never gets a Proxmox token, ticket
   or address.
2. **oauth2-proxy → app.** Only `/healthz` is reachable without a session. oauth2-proxy adds the person's ID token
   to each request. The app's nginx forwards `/api/` only for requests from oauth2-proxy's own address.
3. **App → API.** The API accepts connections from the app container's address only, and still trusts nobody because of
   where they come from: it checks the ID token's signature, issuer, audience and lifetime on every request, and reads
   the person and their groups from it.
4. **API → Proxmox.** Always HTTPS, checked against the cluster's own CA. There is no switch to turn the check off.
5. **API → Proxmox Backup Server** (optional). The same, checked against that server's own certificate or CA and its name.

## The two tokens

| Token | Role in Proxmox | Used for |
|---|---|---|
| read, `overvisor@pve!console` | PVEAuditor on `/` | every read |
| write, `overvisor-ops@pve!console` | three small roles ([PVE-PRIVILEGES.md](PVE-PRIVILEGES.md)) | changes, the VM console, and two reads PVEAuditor may not do |

They are files that only uid 10098 can read. Every cluster has its own pair, and a token is only ever sent to the
endpoints of its own cluster. Without a write token a cluster is read-only.

A backup server has a token of its own, which can only look: `overvisor@pbs!console`. The API has no way to write to a backup server.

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
5. It sends **one** request to Proxmox. It never repeats a write whose answer did not come.
6. It writes a "result" line and gives the browser the Proxmox task to follow.

For a container there are two more checks in step 3. Does Overvisor manage it at all (`lxcpolicy.py`)? The same question is asked about the config of a
snapshot or a backup that the request would bring in, and, for a change of its settings (`lxcedit.py`), about the config as it would be afterwards. And was the restart of a running one accepted, wherever the change
causes it? For a change of the HA settings, and for the start, stop or deletion of any guest that HA manages and its rollback with a start afterwards, `hamoves.py` works that out from the
HA configuration as it is and as it would be.

There is no generic proxy: no path or query string from the browser is ever passed on to Proxmox.

## Several clusters

`clusters.json` lists them. Each has its own endpoints, CA, tokens, caches and limits, under
`/api/v1/clusters/<id>/…`. The API reads each cluster's own identity and refuses to serve the same cluster twice.

## Where things are

| Directory | Contents |
|---|---|
| `src/` | the app: `pages`, `components`, `lib` (logic without UI), `data` (the interface to the API, and its demonstration twin) |
| `api/app/` | the API; `pve.py` reads, `pve_ops.py` writes, `pbs.py` reads backup servers, `writes.py` the checks before a change to a VM, `lxc.py` and `lxcpolicy.py` those for a container, `lxcedit.py` the changes to its settings, `lxccreate.py` a new one and the templates (`shacrypt.py` the hash of its password), `ctstate.py` the only reads of a container's state, `audit.py` the log |
| `deploy/` | nginx and oauth2-proxy configuration, `manual-steps.json`, examples |
| `scripts/` | deploying, tokens, checks |
| `fixtures/` | the invented cluster for tests and the demonstration; never in a real build |
| `e2e/` | browser tests |
| `tierguard/` | the failover service, with tests in Proxmox's own HA simulator |

## State

The API keeps no database. It has the audit log, saved SSH public keys, the progress of running jobs and the identity
of each cluster, all as files in two directories. Everything else is read from Proxmox and cached for seconds.
