# Proxmox Backup Server privileges of the read identity

The tables come from reading the source of Proxmox Backup Server. **Tried on a real server**, 4.2.16, with two datastores, one of them on S3 storage, and
a sync job between them: `scripts/New-OvervisorPbsToken.ps1` made the user and the token, its check passed, the Backups page agreed with
the backup server, and `-Remove` left nothing behind. **Not tried on a real server:** `scripts/overvisor-token.sh pbs`, and a sync from or to a remote, so
neither the role RemoteAudit.

Which privilege each call to a backup server needs, on which ACL path, and what a token without it gets.
`scripts/overvisor-token.sh pbs` and `scripts/New-OvervisorPbsToken.ps1` set exactly the ACL lines below and check the
token's effective privileges against them.

Identity: user `overvisor@pbs` (no password), token `overvisor@pbs!console`. Overvisor only reads from a backup server.

## ACLs

| Path | Role | Propagate | Why |
|---|---|---|---|
| `/datastore/<name>`, one line per datastore that Overvisor may see | DatastoreAudit | yes | every call below except `/version`, `/access/permissions` and `/config/remote`; propagated, because each namespace is a path of its own |
| `/remote/<id>`, one line per remote that a sync job of those datastores uses | RemoteAudit | yes | without it that sync job is missing from the lists. A pull job is checked on `/remote/<id>`, a push job on `/remote/<id>/<datastore>/<namespace>` |

- **Each line is set twice, for the user and for the token.** A token can do only what its user can do as well.
- Nothing is set on `/`, `/system` or `/access`: no call needs it.
- `DatastoreAudit` holds only Datastore.Audit, and `RemoteAudit` only Remote.Audit. The role `Audit` would also give Sys.Audit, which
  no call needs. Neither role can read the contents of a backup (Datastore.Read) or change anything.
- RemoteAudit shows a remote's address, user name and fingerprint, never its password.
- The scripts read the datastores and the sync jobs when they run. **Run them again after adding a datastore, a remote or a sync job.**

## Calls

"Filtered" means that the answer is 200 and what the token may not see is left out without a word. **That is the dangerous case: a
missing privilege looks like "there are no jobs".** This is why the scripts check the token's privileges, name every
sync job that it will not see, and why an empty list is not proof that there is nothing. The API asks for the token's
privileges as well: when Datastore.Audit is missing, or does not propagate, on a datastore that the token can see at all or that a storage uses, it shows the
whole server as unknown and names the datastore. A removable datastore that is not mounted does not count, unless a storage or a sync
job uses it.

| Call | Any one of these is enough | Path | Without it |
|---|---|---|---|
| `GET /version` | none, any valid token | | |
| `GET /access/permissions` | none: a token may ask for its own privileges | | |
| `GET /status/datastore-usage` | **Datastore.Audit**, Datastore.Backup | `/datastore/<store>` | filtered. With rights on one namespace only, the datastore is listed without figures. A removable datastore that is not mounted is listed for everybody |
| `GET /admin/sync`, `GET /config/sync` | **Datastore.Audit** | `/datastore/<store>[/<namespace>]` of the job | filtered |
| … and, for a job between two local datastores | **Datastore.Audit** | `/datastore/<source>` | filtered |
| … and, for a pull from a remote | **Remote.Audit** | `/remote/<remote>` | filtered |
| … and, for a push to a remote | **Remote.Audit** | `/remote/<remote>/<store>[/<namespace>]` | filtered |
| `GET /config/remote` | **Remote.Audit** | `/remote/<remote>` | filtered |
| `GET /admin/verify` | **Datastore.Audit**, Datastore.Verify | `/datastore/<store>[/<namespace>]` of the job | filtered |
| `GET /admin/prune` | **Datastore.Audit**, Datastore.Modify | `/datastore/<store>[/<namespace>]` of the job | filtered |
| `GET /admin/gc` | **Datastore.Audit**, Datastore.Backup | `/datastore/<store>` | filtered. A datastore whose state cannot be read is left out too, whatever the token may do |
| `GET /admin/datastore/<store>/snapshots`, `…/groups` | **Datastore.Audit** for all; Datastore.Backup for the token's own | `/datastore/<store>[/<namespace>]` | error 403, `permission check failed - missing …`. With Datastore.Backup only: filtered to its own backups |
| `GET /admin/datastore/<store>/namespace` | **Datastore.Audit**, Datastore.Backup, Datastore.Modify, Datastore.Read | each namespace | filtered; error 403 when nothing is left |

`/admin/sync` and `/config/sync` also leave out every **push** job unless the call says `sync-direction=all`. That is not a matter of
privileges. Nor is this: the snapshot list leaves out a group whose owner the backup server cannot read.

## Where this is in the source

`proxmox-backup` at commit `3658e48486c8f1d3a811c8c7b14f3815714758b9` (4.2.16-3) and `proxmox` at commit
`52a15eddd8646f0771bc6b0b0cb73e1cfaa4153e`, both at [git.proxmox.com](https://git.proxmox.com). `NOTICE` names an earlier commit of
`proxmox-backup`, `6dec5f38a6396c5a160048fe96e7c0e6b7f06d14` (4.2.16-1), from which `api/app/backupcopies.py` is derived in part. Everything under `src` and
`pbs-config` is the same in both.

| What | File and lines |
|---|---|
| `/version` | `src/api2/version.rs:10-17` |
| `/access/permissions` | `src/api2/access/mod.rs:187-225` |
| `/status/datastore-usage` | `src/api2/status/mod.rs:36-85` |
| `/admin/sync` | `src/api2/admin/sync.rs:80-123` |
| `/config/sync`, and the check of a sync job that both use | `src/api2/config/sync.rs:200-234`, `21-55` |
| pull jobs only, unless told otherwise | `src/api2/admin/sync.rs:31-57`, `95` |
| `/config/remote` | `src/api2/config/remote.rs:27-59` |
| `/admin/verify` | `src/api2/admin/verify.rs:40-61` |
| `/admin/prune` | `src/api2/admin/prune.rs:39-61` |
| `/admin/gc`, and its list of datastores | `src/api2/admin/gc.rs:31-61`, `src/api2/admin/datastore.rs:1334-1349` |
| `…/groups` and `…/snapshots` | `src/api2/admin/datastore.rs:124-156` and `503-560`, `src/backup/hierarchy.rs:44-69` |
| `…/namespace` | `src/api2/admin/namespace.rs:87-129`, `src/backup/hierarchy.rs:154-155` |
| a token has at most its user's privileges | `pbs-config/src/cached_user_info.rs:174-181` |
| the roles | `proxmox`: `pbs-api-types/src/acl.rs:106-108`, `145-146`, `151-152` |

## Removing it

`scripts/overvisor-token.sh pbs --remove` (`-Remove`) deletes the ACL lines, the token and the user, in this order, and then
checks that none is left. Deleting only the user is not enough: Proxmox Backup Server then deletes its tokens and their
ACL lines, but keeps the user's own (`src/api2/access/user.rs:385-401`). Versions before 3.4 kept the token's lines too.

## Without the scripts

On the backup server, as root:

```bash
proxmox-backup-manager user create overvisor@pbs
proxmox-backup-manager user generate-token overvisor@pbs console        # shows the secret once
for id in overvisor@pbs 'overvisor@pbs!console'; do
  proxmox-backup-manager acl update /datastore/vault DatastoreAudit --auth-id "$id"      # and the other datastores
  proxmox-backup-manager acl update /remote/far-away RemoteAudit --auth-id "$id"        # only if a sync job uses a remote
done
proxmox-backup-manager user permissions 'overvisor@pbs!console'
```
