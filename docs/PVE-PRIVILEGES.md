# Proxmox privileges of the write identity

Which privilege each Overvisor write route needs, on which ACL path, taken from the `permissions` of every route in
`docs/reference/pve-9.3.1-apidoc.js.gz` (Proxmox VE 9.3.1). `scripts/overvisor-token.sh ops` and `scripts/Set-OvervisorOpsToken.ps1` create
the roles and ACLs below; their last step prints the token's effective privileges and checks them against this list. Codes such
as ACT-01 name the change that added a route.

Identity: user `overvisor-ops@pve` (no password), token `overvisor-ops@pve!console` (privsep 1, the same ACLs as the
user). The read token `overvisor@pve!console` is unchanged and keeps serving every read.

## Roles

| Role | Privileges |
|---|---|
| `OvervisorOps` | VM.Audit, VM.PowerMgmt, VM.Snapshot, VM.Snapshot.Rollback, VM.Backup, VM.Migrate, VM.Allocate, VM.Clone, VM.Config.CPU, VM.Config.Memory, VM.Config.Disk, VM.Config.Network, VM.Config.CDROM, VM.Config.HWType, VM.Config.Options, VM.Config.Cloudinit, VM.Console, Datastore.Audit, Datastore.AllocateSpace, Datastore.AllocateTemplate, SDN.Use, Mapping.Use, Pool.Audit, Sys.Audit, Sys.PowerMgmt, Sys.AccessNetwork |
| `OvervisorCluster` | Sys.Audit, Sys.Console, Sys.Modify |
| `OvervisorIsoAdmin` | Datastore.Allocate |

`OvervisorIsoAdmin` is a role of its own because Datastore.Allocate is wanted only on the ISO and template storages, a
privilege can only be granted through a role, and the built-in
`PVEDatastoreAdmin` carries more than that (its contents are not in apidoc, so they can't be checked here). A
one-privilege role is exact.

Every privilege not in these three lists is left out, in particular Permissions.Modify, User.Modify, Group.Allocate
and the Realm.* privileges, and no ACL is placed on `/access` or below it. The script sets each role's list exactly
(it removes anything added by hand) and removes ACL lines for this user or token that are not in the table below.

## ACLs

| Path | Role | Propagate | Why |
|---|---|---|---|
| `/vms` | OvervisorOps | yes | every `/vms/{vmid}` check below |
| `/storage/<name>`, one line per storage whose content includes images, rootdir, iso, vztmpl, backup, import or snippets | OvervisorOps | yes | disk allocation, backups, ISO/template upload and download |
| `/storage/<name>` for each storage with iso or vztmpl content (for example `local`) | OvervisorIsoAdmin | yes | deleting ISOs and templates (OPS-01) |
| `/sdn/zones/localnetwork` | OvervisorOps | yes | SDN.Use on the bridges a NIC uses (create, clone, edit network) |
| `/mapping` | OvervisorOps | yes | Mapping.Use on `/mapping/pci/<id>` and `/mapping/usb/<id>` |
| `/nodes` | OvervisorOps | yes | Sys.PowerMgmt (node reboot/shutdown), Sys.AccessNetwork (download-url), Sys.Audit (disks, other users' tasks) |
| `/` | OvervisorCluster | **no** | HA (Sys.Console on `/`), maintenance mode and SMART (Sys.Modify and Sys.Audit on `/`) |

Storages with content `none` get nothing. The script reads the storage list when it runs: run it again after adding a
storage.

A role on a path grants all of its privileges there, so the token's effective list shows, for example, VM.Allocate on
`/storage/local`. Proxmox only checks the path each route names, so those extra pairs do nothing.

## ACT-01 routes

| Overvisor route | Proxmox call | Privilege (apidoc) | Path |
|---|---|---|---|
| `POST /vms/{node}/{vmid}/power` start, shutdown, reboot, stop, reset, suspend, resume | `POST nodes/{node}/qemu/{vmid}/status/{action}` | VM.PowerMgmt | `/vms/{vmid}` |
| (suspend with `todisk`, not offered) | same | + VM.Config.Disk, Datastore.AllocateSpace on the vmstate storage | |
| `POST /vms/{node}/{vmid}/snapshots` | `POST …/qemu/{vmid}/snapshot` | VM.Snapshot | `/vms/{vmid}` |
| `POST /vms/{node}/{vmid}/snapshots/{name}/rollback` | `POST …/snapshot/{snapname}/rollback` | VM.Snapshot **or** VM.Snapshot.Rollback (`any`) | `/vms/{vmid}` |
| `DELETE /vms/{node}/{vmid}/snapshots/{name}` | `DELETE …/snapshot/{snapname}` | VM.Snapshot | `/vms/{vmid}` |
| `POST /vms/{node}/{vmid}/backup` | `POST nodes/{node}/vzdump` | VM.Backup; Datastore.AllocateSpace on the backup storage | `/vms/{vmid}`, `/storage/<backup storage>` |
| (vzdump `prune-backups`: not sent; `remove=0` is) | | Datastore.Allocate | `/storage/<backup storage>` |
| (vzdump `stop`, `bwlimit`, `ionice`, `performance`: not offered) | | Sys.Modify | `/nodes/{node}`, `/` |
| (vzdump `tmpdir`, `dumpdir`, `script`, `job-id`: never sent) | | root@pam only | |
| `GET /vms/{node}/{vmid}/migrate?target=` | `GET …/qemu/{vmid}/migrate` | VM.Migrate | `/vms/{vmid}` (read only, but the ops token: PVEAuditor has no VM.Migrate; not audited, see api/README) |
| `POST /vms/{node}/{vmid}/migrate` | `POST …/qemu/{vmid}/migrate` | VM.Migrate | `/vms/{vmid}` |
| `PUT /vms/{node}/{vmid}/options` | `PUT …/qemu/{vmid}/config` | any one of VM.Config.* (name, tags, description, onboot, startup, protection are VM.Config.Options) | `/vms/{vmid}` |
| `DELETE /vms/{node}/{vmid}` | `DELETE nodes/{node}/qemu/{vmid}` | VM.Allocate | `/vms/{vmid}` |
| `GET /tasks`, `GET /tasks/{node}/{upid}`, `…/log` | `GET cluster/tasks`, `GET nodes/{node}/tasks/{upid}/status`, `…/log` | read token; Sys.Audit on the node when not the owner | `/nodes/{node}` |
| `DELETE /tasks/{node}/{upid}` (only Overvisor's own) | `DELETE nodes/{node}/tasks/{upid}` | none for the owner; Sys.Modify otherwise (not granted on `/nodes`) | |

Guard-rail reads (fresh `cluster/resources`, `qemu/{vmid}/config` for the typed name and protection, `storage/{s}`) use
the read token.

## VM-01 routes (hardware)

Checked against apidoc 9.3.1 (`docs/reference/pve-9.3.1-apidoc.js.gz`). Writes use the ops token
(OvervisorOps); the choice lists and pending use the read token (PVEAuditor).

| Overvisor route | Proxmox call | Token | Privilege (apidoc) |
|---|---|---|---|
| `PUT /vms/{node}/{vmid}/hardware` | `POST nodes/{node}/qemu/{vmid}/config` (only the changed keys, `delete=`, `digest`) | ops | any one of the eight VM.Config.* on `/vms/{vmid}` (`any`), then one per key in qemu-server (table below) |
| `PUT …/disks/{disk}/resize` | `PUT …/qemu/{vmid}/resize` `size=+NG` | ops | VM.Config.Disk |
| `POST …/disks/{disk}/move` | `POST …/qemu/{vmid}/move_disk` | ops | VM.Config.Disk; Datastore.AllocateSpace on the target storage |
| `POST …/disks/{disk}/detach` | `POST …/qemu/{vmid}/config` `delete={disk}` (becomes `unusedN`) | ops | VM.Config.Disk |
| `DELETE …/disks/{unusedN}` | `PUT …/qemu/{vmid}/unlink` `idlist=unusedN&force=1` | ops | VM.Config.Disk |
| `POST …/cloudinit/regenerate` | `PUT …/qemu/{vmid}/cloudinit` | ops | VM.Config.Cloudinit |
| `POST …/pending/revert` | `POST …/qemu/{vmid}/config` `revert=` | ops | as `config` |
| `GET …/pending` | `GET …/qemu/{vmid}/pending` | read | VM.Audit on `/vms/{vmid}` |
| `GET /nodes/{node}/capabilities/cpu`, `cpu-flags`, `machines` | `GET nodes/{node}/capabilities/qemu/…` | read | any user (custom CPU models: Mapping.Audit on `/mapping/cpu/<name>` or Sys.Audit on `/nodes`) |
| `GET /nodes/{node}/bridges` | `GET nodes/{node}/network?type=any_bridge` | read | any user |
| `GET /mappings/{pci,usb}` | `GET cluster/mapping/{pci,usb}` | read | lists only entries with Mapping.Audit, Use or Modify on `/mapping/{pci,usb}/<id>`: **check that the read token's role has Mapping.Audit there** (apidoc cannot say what PVEAuditor holds; if it does not, the lists are empty and the UI says no mapping has a device on the node) |
| `GET /nodes/{node}/storage?content=` | `GET nodes/{node}/storage?content=` | read | lists entries with Datastore.Audit or AllocateSpace |
| `GET /nodes/{node}/storage/{s}/isos` | `GET nodes/{node}/storage/{s}/content?content=iso` | read | Datastore.Audit or AllocateSpace on `/storage/{s}` |

Raw `hostpci*`/`usb*` entries (a host PCI address or USB id, no `mapping=`) and `args` are root@pam only in Proxmox;
Overvisor never sends them (400 for an unknown key, 409 `raw_device` for a change to a key that holds one).

| Proxmox call | Privilege | Path |
|---|---|---|
| `PUT/POST nodes/{node}/qemu/{vmid}/config` | any one of VM.Config.Disk, CDROM, CPU, Memory, Network, HWType, Options, Cloudinit to enter; Proxmox then checks one per key. apidoc does not list that mapping (it is in qemu-server's permission check, not the schema); the role has all eight, so every key family VM-01 edits is covered | `/vms/{vmid}` |
| new disk `<storage>:<size>` | + Datastore.AllocateSpace | `/storage/<storage>` |
| ISO on a CD-ROM | + Datastore.Audit (volume read access) | `/storage/<storage>` |
| `net*` on a bridge | + SDN.Use | `/sdn/zones/localnetwork/<bridge>` |
| `hostpci*` / `usb*` with `mapping=` | + Mapping.Use | `/mapping/pci/<id>`, `/mapping/usb/<id>` |
| `PUT …/qemu/{vmid}/resize` | VM.Config.Disk | `/vms/{vmid}` |
| `POST …/qemu/{vmid}/move_disk` | VM.Config.Disk; Datastore.AllocateSpace on the target | `/vms/{vmid}`, `/storage/<target>` |
| `PUT …/qemu/{vmid}/unlink` (destroy `unusedN`) | VM.Config.Disk | `/vms/{vmid}` |
| `PUT …/qemu/{vmid}/cloudinit` (regenerate) | VM.Config.Cloudinit | `/vms/{vmid}` |
| `GET …/qemu/{vmid}/pending` | VM.Audit | `/vms/{vmid}` |
| `GET cluster/mapping/pci|usb` | lists entries with Mapping.Use (or Modify/Audit) | `/mapping/...` |
| `GET nodes/{node}/capabilities/qemu/cpu`, `…/machines`, `nodes/{node}/network` | any user (custom CPU models: Sys.Audit on `/nodes`) | |

## PROV-01 routes (create, template, deploy)

| Proxmox call | Privilege | Path |
|---|---|---|
| `GET cluster/nextid` | any user | |
| `POST nodes/{node}/qemu` | VM.Allocate; Datastore.AllocateSpace on every disk storage; SDN.Use on every bridge | `/vms/{vmid}` (or `/pool/{pool}`), `/storage/<s>`, `/sdn/zones/localnetwork/<bridge>` |
| `POST …/qemu/{vmid}/template` | VM.Allocate | `/vms/{vmid}` |
| `POST …/qemu/{vmid}/clone` | VM.Clone on the source **and** VM.Allocate on the new id (or `/pool/{pool}` when `pool` is set); Datastore.AllocateSpace; SDN.Use | `/vms/{vmid}`, `/vms/{newid}`, `/storage/<s>`, `/sdn/...` |
| `POST …/qemu/{vmid}/config` (deploy: ciuser, sshkeys, ipconfig0, nameserver, searchdomain, cores, memory) | any one VM.Config.* to enter; per key VM.Config.Cloudinit, CPU, Memory (all in OvervisorOps) | `/vms/{newid}` |
| `PUT …/qemu/{vmid}/resize` (deploy: grow a disk) | VM.Config.Disk | `/vms/{newid}` |
| `POST …/qemu/{vmid}/status/start` (start after, not HA-managed) | VM.PowerMgmt | `/vms/{newid}` |
| `POST cluster/ha/resources` (HA add after deploy) | Sys.Console | `/` |
| `PUT cluster/ha/rules/{rule}` (add the new VM to a rule; full `resources` list plus `digest`) | Sys.Console | `/` |
| reads for the forms, with the **read** token: `GET pools`, `GET nodes/{node}/qemu/{vmid}/config` of templates (bridges and ISOs: VM-01's reads above) | any user (pools: Pool.Audit per pool; config: VM.Audit), all in PVEAuditor on `/` | |

`pool` (PROV-01): apidoc's check for clone is `VM.Allocate on /vms/{newid}` **or** on `/pool/{pool}`, and for create
"on /vms/{vmid} or on the VM pool". The ops role already has VM.Allocate on `/vms` (propagated), so the first branch
passes without a `/pool` ACL. Whether Proxmox then checks anything more to put the new VM into the pool is not in apidoc.
`GET /pools` lists only pools with Pool.Audit on `/pool/<pool>` (the read token's PVEAuditor on `/` covers it).

## PROV-02 routes (Convert to VM, template-build)

| Overvisor route | Proxmox call | Token | Privilege (apidoc / qemu-server) | Path |
|---|---|---|---|---|
| `POST /vms/{node}/{vmid}/convert-to-vm` | `PUT nodes/{node}/qemu/{vmid}/config` with `delete=template`, `tags` (or `delete=template,tags`) and `digest` | ops | any one VM.Config.* to enter; `template` and `tags` are in qemu-server's `$generaloptions`, so per key VM.Config.Options (in OvervisorOps) | `/vms/{vmid}` |
| `POST /vms/{node}/{vmid}/convert-to-vm/plan` and the write's re-scan before the PUT | `GET nodes/{n}/qemu/{id}/config` and `GET nodes/{n}/lxc/{id}/config`, each with and without `current=1`, for **every** guest in the cluster (linked-clone scan) | read | VM.Audit on `/vms/{id}` for each guest (PVEAuditor on `/`) |  |
| `POST /vms/{node}/{vmid}/template` on a `template-build` VM | `POST …/qemu/{vmid}/template`, then (a job step, after the task ended OK) `PUT …/qemu/{vmid}/config` `tags` + `digest` | ops | VM.Allocate; then VM.Config.Options | `/vms/{vmid}` |
| Tag as template (re-review RR3: a template left with `template-build`) | the existing `PUT /vms/{node}/{vmid}/options` route: `PUT …/qemu/{vmid}/config` `tags` + `digest` | ops | VM.Config.Options | `/vms/{vmid}` |

Nothing changes on the cluster: OvervisorOps already has VM.Config.Options and VM.Allocate on `/vms`, and the read
token's PVEAuditor on `/` reads every guest config.

## OPS-01 routes (console, nodes, storage content, restore, HA)

| Proxmox call | Privilege | Path |
|---|---|---|
| `POST …/qemu/{vmid}/vncproxy`, `GET …/vncwebsocket` | VM.Console | `/vms/{vmid}` |
| `PUT nodes/{node}/maintenance` | Sys.Modify | **`/`** |
| `POST nodes/{node}/status` (reboot, shutdown) | Sys.PowerMgmt | `/nodes/{node}` |
| `GET nodes/{node}/disks/list` | Sys.Audit | `/` or `/nodes/{node}` |
| `GET nodes/{node}/disks/smart` | Sys.Audit | **`/`** |
| `GET nodes/{node}/storage/{s}/content` | Datastore.Audit or AllocateSpace | `/storage/{s}` |
| `POST nodes/{node}/storage/{s}/upload` | Datastore.AllocateTemplate | `/storage/{s}` |
| `POST nodes/{node}/storage/{s}/download-url` | Datastore.AllocateTemplate **and** (Sys.AccessNetwork on `/nodes/{node}` or Sys.Audit + Sys.Modify on `/`) | `/storage/{s}`, `/nodes/{node}` |
| `DELETE nodes/{node}/storage/{s}/content/{volume}` | Datastore.Allocate (ISO/template); for a backup volume Datastore.AllocateSpace plus VM.Backup on the VM | `/storage/{s}` |
| `POST nodes/{node}/qemu` with `archive` (restore) | VM.Backup when the VM exists, else VM.Allocate; Datastore.AllocateSpace | `/vms/{vmid}`, `/storage/<s>` |
| `GET cluster/ha/resources`, `cluster/ha/rules`, `cluster/ha/status/current` | Sys.Audit | `/` |
| `POST/PUT/DELETE cluster/ha/resources[/{sid}]`, `…/{sid}/migrate`, `…/{sid}/relocate` | Sys.Console | `/` |
| `POST/PUT/DELETE cluster/ha/rules[/{rule}]` | Sys.Console | `/` |
| `POST cluster/ha/status/arm-ha`, `…/disarm-ha` | Sys.Console | `/` |

## BAL-01 routes (balancing settings)

No new role, privilege or ACL: `OvervisorCluster` on `/` already carries both.

| Overvisor route | Proxmox call | Token | Privilege (apidoc) | ACL path |
|---|---|---|---|---|
| `GET /api/v1/cluster/balance/settings` | `GET cluster/options`, `cluster/ha/status/current`, `…/manager_status` | read | Sys.Audit | `/` |
| `PUT /api/v1/cluster/balance/crs` | `PUT cluster/options` with `crs=…` only (or `delete=crs`) | ops | **Sys.Modify** | **`/`** |
| `PUT /api/v1/cluster/ha/resources/{sid}` with `auto_rebalance` | `PUT cluster/ha/resources/{sid}` `auto-rebalance` | ops | Sys.Console | `/` |
| `GET /api/v1/cluster/overview` (Balance panel, N1-01) | also `cluster/ha/resources`, `cluster/tasks`, and `…/manager_status` every 10 s | read | Sys.Audit | `/` |

N1-01 removed `PUT /api/v1/cluster/balance/params` and `POST …/preview` (Overvisor's rating). The last automatic
move would need `GET nodes/{node}/syslog` or `…/journal`, which need **Sys.Syslog** on `/nodes/{node}` (apidoc); neither
role has it and N1-01 did not add it, so the panel does not show that line.

`PUT cluster/options` has no `digest` parameter in apidoc 9.3.1, so the compare-and-set is Overvisor's own (api/app/
balsettings.py): the form sends the digest of the `crs` value it was built from, and the API reads it again inside the
audit record and refuses (409) when it differs. The route sends only `crs`: every other datacenter option stays out of
reach of the UI (there are fixed routes only).

## UI-02 reads (the guest's IP addresses)

UI-02 adds no write route. Its two new routes are reads with the **read** token, the same validation and roles as every
other read; the API asks each running VM's guest agent at most once a minute (cached 60 s, at most 6 agent calls at a
time, 5 s each).

| Overvisor route | Proxmox call | Token | Privilege (apidoc) | ACL path |
|---|---|---|---|---|
| `GET /api/v1/vms/{node}/{vmid}/ips` | `GET nodes/{node}/qemu/{vmid}/agent/network-get-interfaces` | read | VM.GuestAgent.Audit or VM.GuestAgent.Unrestricted (`any`) | `/vms/{vmid}` |
| `GET /api/v1/ips` | the same, once per running VM (from `cluster/resources`) | read | as above | `/vms/{vmid}` |

**The read token's role must hold VM.GuestAgent.Audit on `/vms`**; PVEAuditor does in Proxmox VE 9.3. Without it every guest answers 403: the API reports `not permitted` per guest,
the Guests list and the Overview say so, and nothing else fails. No write privilege is involved, and the agent calls
that change the guest (`exec`, `file-write`, `set-user-password`, …) are not on Overvisor's fixed route list.

## UI-02b: backup listings use the ops token (read only)

With the read token, `GET nodes/{node}/storage/{s}/content?content=backup` returns an empty list. Proxmox lists a backup volume only to
a token with **VM.Backup** on the guest's `/vms/{vmid}` **and Datastore.AllocateSpace** on `/storage/{s}` (or
Datastore.Allocate); PVEAuditor, the read token's role, has neither. The ops token has both (`OvervisorOps` on `/vms`
and on every backup storage), so no privilege is added anywhere.

| Overvisor route | Proxmox call | Token | Audited |
|---|---|---|---|
| `GET /api/v1/vms/{node}/{vmid}/backups` | `GET nodes/{node}/storage/{s}/content?content=backup&vmid=`, one per backup location | **ops** | no (a read) |
| `GET /api/v1/nodes/{node}/storage/{s}/content?content=backup` | `GET nodes/{node}/storage/{s}/content?content=backup` | **ops** | no |
| `POST /api/v1/vms/{node}/restore` (its archive check) | the same GET, fresh, inside the audited restore | **ops** | the restore is; the GET is not |

Only that GET, only with `content=backup`: `PveOpsClient.backup_content` (app/pve_ops.py) builds the path from a fixed
pattern and the parameters itself, and `tests/test_static.py` checks it is the only ops-token call besides the
migrate check that does not go through the audited `call`. Answers are cached 60 s, single-flight (one call per
storage and VM at a time, whatever the number of viewers). Without an ops token the API falls back to the read token
and says why the list is empty.

Storages with the same type, server, port, datastore and namespace are one backup location: the API reads the location once and lists each
snapshot once. Whether a storage has an encryption key is read from the storage config with the read token (only the
presence of `encryption-key`; the value is never read out or shown, and the redaction drops it anyway). A restore of an
encrypted snapshot through a storage without a key is refused (409 `no_encryption_key`) before anything is sent.

## BKP-01: the Backups page (read only)

No new role, privilege or ACL, and no write.

| Overvisor route | Proxmox call | Token | Privilege (apidoc) | ACL path |
|---|---|---|---|---|
| `GET /api/v1/cluster/backups` | `GET cluster/backup`, `GET cluster/backup-info/not-backed-up` | read | Sys.Audit | `/` |
| | `GET nodes/{node}/tasks?typefilter=vzdump&source=all&limit=100`, every online node | read | any user; other users' tasks with Sys.Audit | `/nodes/{node}` |
| | `GET nodes/{node}/tasks?source=archive&until=…&limit=20`, whether the node's history goes back to a run | read | as above | `/nodes/{node}` |
| | `GET nodes/{node}/tasks/{upid}/log`, the first 20 lines of scheduled vzdump tasks | read | Sys.Audit when not the owner | `/nodes/{node}` |
| | `GET cluster/jobs/schedule-analyze?schedule=…&starttime=…&iterations=1`, when a job was due next | read | none: any signed-in user | |
| | `GET nodes/{node}/storage/{s}/content?content=backup` | **ops** | as in UI-02b above; the same cached read as the Cluster page's | `/vms/{vmid}`, `/storage/{s}` |

`schedule` is the one value that may hold characters other than letters, digits, `_` and `-`. The read client accepts it for that path and
parameter only, and only in the form of a Proxmox schedule (`SCHEDULE_RE` in `api/app/pve.py`).

`not-backed-up` leaves out guests on which the token has no VM.Audit; the read token's PVEAuditor on `/` has it for all.

## LXC-01, phase 1: the container page (read only)

No new role, privilege or ACL, and no write. Every call uses the read token, except the list of backups, which uses the ops token.

| Overvisor route | Proxmox call | Privilege (apidoc) | ACL path |
|---|---|---|---|
| `GET /vms/{node}/{vmid}` of a container | `GET nodes/{node}/lxc/{vmid}/config`, with and without `current=1`; `…/status/current`; `…/snapshot` | VM.Audit | `/vms/{vmid}` |
| `GET /vms/{node}/{vmid}/pending` of a container | `GET nodes/{node}/lxc/{vmid}/pending` | VM.Audit | `/vms/{vmid}` |
| `GET /vms/{node}/{vmid}/ips` of a container, and `GET /ips` | `GET nodes/{node}/lxc/{vmid}/interfaces`: for each running container at most one round over the endpoints a minute (the next endpoint is asked only when one fails). When none can be reached, the answer is not kept and the next read asks again | VM.Audit | `/vms/{vmid}` |
| `GET /vms/{node}/{vmid}/rrd`, `GET /live` | `GET nodes/{node}/lxc/{vmid}/rrddata`, `…/status/current` (as before) | VM.Audit | `/vms/{vmid}` |
| `GET /vms/{node}/{vmid}/backups` of a container | `GET nodes/{node}/storage/{s}/content?content=backup&vmid=`, one per backup location, with the **ops** token as for VMs (UI-02b above) | VM.Backup; Datastore.AllocateSpace | `/vms/{vmid}`; `/storage/{s}` |

Before a container's `status/current` or `interfaces` is read, `GET cluster/tasks` with the read token, every 5 s at most: a container that a task holds is not asked (`app/ctstate.py`).
Sys.Audit on `/nodes/{node}`, as for `GET /tasks`: without it Overvisor would not see the tasks of others.

A container needs no guest agent and no VM.GuestAgent privilege: Proxmox itself reads the addresses.

## LXC-01, phase 2: actions for containers

No new role, privilege or ACL. Reads before a write (`config` twice, `status/current`, `snapshot`, `snapshot/{name}/config`, `/storage`,
`cluster/resources`, `cluster/status`, `cluster/ha/resources`, `cluster/ha/rules`, `cluster/ha/status/current`) use the read token. In the table `lxc/…` is `nodes/{node}/lxc/…`.

| Overvisor route | Proxmox call (ops token) | Privilege (apidoc) | ACL path |
|---|---|---|---|
| `POST /cts/{node}/{vmid}/power` | `POST lxc/{vmid}/status/{start,shutdown,reboot,stop}` | VM.PowerMgmt | `/vms/{vmid}` |
| `POST /cts/{node}/{vmid}/snapshots`, `DELETE …/{name}` | `POST lxc/{vmid}/snapshot`, `DELETE …/{name}` | VM.Snapshot | `/vms/{vmid}` |
| `POST …/snapshots/{name}/rollback` | `POST lxc/{vmid}/snapshot/{name}/rollback` | VM.Snapshot or VM.Snapshot.Rollback | `/vms/{vmid}` |
| `POST /cts/{node}/{vmid}/backup` | `POST nodes/{node}/vzdump` | VM.Backup; Datastore.AllocateSpace | `/vms/{vmid}`; `/storage/{s}` |
| `GET`, `POST /cts/{node}/{vmid}/migrate` | `GET`, `POST lxc/{vmid}/migrate` | VM.Migrate | `/vms/{vmid}` |
| the same for an HA-managed container; `…/cluster/ha/resources/ct:{vmid}/…` | `cluster/ha/resources/ct:{vmid}/relocate`; `cluster/ha/resources…` | Sys.Console | `/` |
| `…/cluster/ha/resources/vm:{vmid}/migrate`, `…/relocate`, only when an HA rule keeps guests together and names a container | also `GET nodes/{node}/qemu/{vmid}/migrate`: which guests HA moves along | VM.Migrate | `/vms/{vmid}` |
| every other HA write (`…/cluster/ha/resources…`, `…/rules…`, `…/arm`) | also `GET cluster/ha/resources`, `cluster/ha/rules`, `cluster/ha/status/current`, `cluster/ha/status/manager_status`, `cluster/status`, `cluster/resources` and the container's config, state and snapshots, with the **read token**: which containers HA would move | Sys.Audit; VM.Audit | `/`; `/vms/{vmid}` |
| `start`, `shutdown` and `stop` in `POST /vms/…/power` and `POST /cts/…/power`, `DELETE /vms/{node}/{vmid}` and `DELETE /cts/{node}/{vmid}`, and `POST …/snapshots/{name}/rollback` of either when the guest is started afterwards | also `GET cluster/ha/resources`, and the other reads of the row above only when the guest is in HA, with the **read token** | as above | as above |
| `POST /cts/{node}/{vmid}/clone` | `POST lxc/{vmid}/clone` | VM.Clone; VM.Allocate; Datastore.AllocateSpace; SDN.Use | `/vms/{vmid}`; `/vms/{newid}`; each storage used; each bridge |
| `DELETE /cts/{node}/{vmid}` | `DELETE lxc/{vmid}` | VM.Allocate | `/vms/{vmid}` |
| `POST /cts/{node}/restore`, the check | `GET nodes/{node}/storage/{s}/content`; `GET nodes/{node}/vzdump/extractconfig` | VM.Backup and Datastore.AllocateSpace | `/vms/{vmid of the backup}`; `/storage/{s}` |
| the restore | `POST nodes/{node}/lxc` with `restore=1`, `unprivileged=1` | VM.Allocate; Datastore.AllocateSpace; SDN.Use | `/vms/{vmid}`; `/storage/{s}`; each bridge |
| `POST`, `WS /cts/{node}/{vmid}/console` | `POST lxc/{vmid}/vncproxy`, `GET …/vncwebsocket` | VM.Console | `/vms/{vmid}` |

## LXC-01, phase 3: changes to a container

No new role, privilege or ACL. Reads before a write (`config` twice and `status/current` for every route, the state not while a task holds the container; `snapshot` for a move that deletes the source; `pending`, `/storage`,
`nodes/{node}/network?type=any_bridge`) and the `pending` read after it use the read token.

| Overvisor route | Proxmox call (ops token) | Privilege (apidoc and pve-container) | ACL path |
|---|---|---|---|
| `PUT /cts/{node}/{vmid}/options`, `POST …/pending/revert` | `PUT lxc/{vmid}/config` | VM.Config.Options; to revert, the privilege of the option | `/vms/{vmid}` |
| `PUT …/resources`: cores, CPU limit and units; memory and swap | the same | VM.Config.CPU; VM.Config.Memory | `/vms/{vmid}` |
| networks, name, DNS | the same | VM.Config.Network; SDN.Use | `/vms/{vmid}`; each bridge |
| `nesting` | the same, `features` with every other flag as it was. Proxmox refuses any other difference | VM.Allocate, and the container is unprivileged | `/vms/{vmid}` |
| time zone, consoles | the same | VM.Config.Options | `/vms/{vmid}` |
| options of a volume, a new one, attach, detach, `DELETE …/volumes/{unusedN}` | the same | VM.Config.Disk; Datastore.AllocateSpace for a new one | `/vms/{vmid}`; `/storage/{s}` |
| `PUT …/volumes/{key}/resize` | `PUT lxc/{vmid}/resize` | VM.Config.Disk | `/vms/{vmid}` |
| `POST …/volumes/{key}/move` | `POST lxc/{vmid}/move_volume` | VM.Config.Disk; Datastore.AllocateSpace | `/vms/{vmid}`; `/storage/{s}` |

**What a stolen token could do with these.** The same privileges let it set `env`, `entrypoint`, `ostype`, `arch` and `lock` directly in Proxmox (tried on a test cluster), and `cmode`.
Overvisor's list of calls has none of them. What only root may set (a hook script, a device, a bind mount, a raw `lxc.*` entry, another feature), Proxmox refuses. Beside that, apidoc asks for Sys.Modify on `/` to create a privileged container, and `OvervisorCluster` holds it
(for maintenance mode). So the token could create one directly in Proxmox. Overvisor cannot: its last check before a call refuses to make a
container without `unprivileged=1`. A restore or a clone made with the token directly in Proxmox also brings back what only root may set
(`docs/SECURITY.md`, "What remains").

## LXC-01, phase 4: create a container

No new role, privilege or ACL. All reads use the read token:

- **the plan and the create:** `cluster/resources`, `/pools`, `/storage`, `cluster/nextid`, `cluster/ha/status/current`, `nodes/{node}/network?type=any_bridge`, `nodes/{node}/storage/{s}/content?content=vztmpl`;
- **the job after the create:** `nodes/{node}/tasks/{upid}/status`, and the made container's `config` twice. Its steps "Add to HA" and "Start" read what these actions read in phase 2: `cluster/resources`, `config`, `status/current`,
  `cluster/ha/resources`, and to add it `cluster/ha/rules`, `cluster/ha/status/manager_status` and `cluster/status`. A start through HA is found in `cluster/tasks`, with `cluster/ha/status/current` until it is there;
- **the download:** `nodes/{node}/tasks?source=active&typefilter=download` (Sys.Audit on `/nodes/{node}`, held by the read token's role: without it a token sees only its own tasks), `/storage`, `nodes/{node}/aplinfo`, `nodes/{node}/storage/{s}/content?content=vztmpl`;
- **the conversion:** `cluster/resources`, `config` twice, `status/current` (while a task holds the container `cluster/tasks` instead), `lxc/{vmid}/snapshot`, `cluster/ha/resources`.

| Overvisor route | Proxmox call | Token | Privilege (apidoc) | ACL path |
|---|---|---|---|---|
| `POST /cts/plan` | reads only | read | as above | |
| `POST /cts` | `POST nodes/{node}/lxc` | ops | VM.Allocate; Datastore.AllocateSpace; SDN.Use | `/vms/{vmid}`; the root disk's `/storage/{s}`; the bridge |
| its steps "Add to HA" and "Start" | `POST cluster/ha/resources`; `POST lxc/{vmid}/status/start` | ops | Sys.Console; VM.PowerMgmt | `/`; `/vms/{vmid}` |
| `GET /nodes/{node}/appliances` | `GET nodes/{node}/aplinfo` | read | none: any signed-in user | |
| `POST /nodes/{node}/storage/{storage}/appliances` | `POST nodes/{node}/aplinfo` | ops | Datastore.AllocateTemplate (held since OPS-01) | `/storage/{storage}` |
| `POST /cts/{node}/{vmid}/template` | `POST lxc/{vmid}/template` | ops | VM.Allocate | `/vms/{vmid}` |

**Why Proxmox is no second gate for `unprivileged`.** Proxmox asks for Sys.Modify on `/` before it makes a privileged container. Overvisor's token holds that, because maintenance mode,
SMART and the balancing settings need it. Tried on a test cluster: with this token `unprivileged=0` is accepted and a privileged container is made.
So only Overvisor's own code stands in between: the request has no field for it, the call always holds `unprivileged=1`, the last check before every call (`lxcpolicy.check_call`) refuses a
create without it, and what was made is read back before it is started or added to HA. The same holds for `entrypoint`, `env`, `ostype`, `arch`, `cmode`, `lock`, `debug` and `template`, which Proxmox accepts from the
token too. Only a hook script, a device, a bind mount and the features other than `nesting` are refused by Proxmox as well.

## What `OvervisorCluster` on `/` also allows

Granted on `/` with propagate off, the three privileges apply to checks on the path `/` itself and nothing below it. From
apidoc, those are, besides HA, maintenance mode and SMART:

- Sys.Modify on `/`: `PUT /cluster/options` (datacenter options), `PUT /nodes/{node}/config` (node description, wake-on-LAN,
  ACME domains), `POST /cluster/backup` (backup jobs), `PUT /cluster/firewall/options`, vzdump `bwlimit`/`ionice`/`performance`.
- Not allowed, because they check `/nodes/{node}` or `/access`: node shell (`termproxy`, `vncshell`: Sys.Console on
  `/nodes/{node}`), node network, DNS, time, services and apt (Sys.Modify on `/nodes/{node}`), roles, users and ACLs.

Overvisor exposes none of the routes in the first list, except `PUT /cluster/options` with the one parameter `crs` (BAL-01), but
the token could call them. That is the accepted cost of managing HA and maintenance mode from Overvisor.

## Privileges in the expected list that no write route strictly needs

- **VM.Snapshot.Rollback**: rollback accepts VM.Snapshot alone (`any`). Kept; harmless.
- **Pool.Audit**: only pool listing (pickers); no write route checks it.
- **Sys.Audit** in OvervisorOps: lets the token read other users' task status and logs on `/nodes/{node}`, and see
  custom CPU models; the API reads tasks with the read token, so it is not strictly needed.
