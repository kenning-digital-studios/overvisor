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
| `OvervisorNode`, **optional, off by default** | Sys.Modify |
| `OvervisorSdn`, **optional, off by default** | SDN.Allocate |

`OvervisorIsoAdmin` is a role of its own because Datastore.Allocate is wanted only on the ISO and template storages, a
privilege can only be granted through a role, and the built-in
`PVEDatastoreAdmin` carries more than that (its contents are not in apidoc, so they can't be checked here). A
one-privilege role is exact.

`OvervisorNode` is there only after a run with `--node-config` (PowerShell: `-NodeConfig`). It lets admins change the network of the nodes, and it lets whoever
stole the token do more than that: see "What `OvervisorNode` on `/nodes` also allows" below. **A later run without the switch takes it away again**, and says so.

`OvervisorSdn` is the same for SDN: only after a run with `--sdn-config` (PowerShell: `-SdnConfig`), and a later run without that switch takes it away. It lets admins change zones, VNets and subnets and
apply them on every node. What else it allows is in "What `OvervisorSdn` on `/sdn` also allows" below. The two switches do not depend on each other: whoever wants both roles gives both, on every run.

Every privilege not in these lists is left out, in particular Permissions.Modify, User.Modify, Group.Allocate
and the Realm.* privileges, and no ACL is placed on `/access` or below it. The script sets each role's list exactly
(it removes anything added by hand) and removes ACL lines for this user or token that are not in the table below.

## ACLs

| Path | Role | Propagate | Why |
|---|---|---|---|
| `/vms` | OvervisorOps | yes | every `/vms/{vmid}` check below |
| `/storage/<name>`, one line per storage whose content includes images, rootdir, iso, vztmpl, backup, import or snippets | OvervisorOps | yes | disk allocation, backups, ISO/template upload and download |
| `/storage/<name>` for each storage with iso or vztmpl content (for example `local`) | OvervisorIsoAdmin | yes | deleting ISOs and templates (OPS-01), and import files on these storages |
| `/sdn/zones/localnetwork` | OvervisorOps | yes | SDN.Use on the bridges a NIC uses (create, clone, edit network) |
| `/mapping` | OvervisorOps | yes | Mapping.Use on `/mapping/pci/<id>` and `/mapping/usb/<id>` |
| `/nodes` | OvervisorOps | yes | Sys.PowerMgmt (node reboot/shutdown), Sys.AccessNetwork (download-url), Sys.Audit (disks, other users' tasks) |
| `/nodes` | OvervisorNode, only with `--node-config` | yes | Sys.Modify on every node: staging, throwing away and applying a change of its network (NET-01) |
| `/sdn` | OvervisorSdn, only with `--sdn-config` | yes | SDN.Allocate on all of SDN: its lock, staging, throwing away and applying (SDN-01) |
| `/storage/<ESXi storage>`, **optional, by hand** | OvervisorIsoAdmin | yes | import of VMs from that ESXi host (see "Import from an ESXi host") |
| `/` | OvervisorCluster | **no** | HA (Sys.Console on `/`), maintenance mode and SMART (Sys.Modify and Sys.Audit on `/`) |

Storages with content `none` get nothing. The script reads the storage list when it runs: run it again after adding a
storage.

A role on a path grants all of its privileges there, so the token's effective list shows, for example, VM.Allocate on
`/storage/local`. Proxmox only checks the path each route names, so those extra pairs do nothing.

## A person's own sign-in

Optional ([INSTALL.md](INSTALL.md) "Each person's own sign-in to Proxmox"). **Overvisor's tokens need no new privilege**: the API begins and ends the
sign-in without a token, and reads the person's rights (`GET /access/permissions`) and renews with the person's own ticket. The write token asks for its own
rights the same way before a change of the cluster's firewall or of SDN; that needs no privilege. The people get theirs through a
group `<group id>-<realm>`, with the same roles on the same paths as `overvisor-ops@pve` has (or had, before you took them away), and nothing more.

On such a cluster every change and console uses **the person's ticket**, not the write token. Where this file says that a change uses the "ops" token, the
same privilege is then checked for the person.

Everywhere below, a read or write of the "ops" token is made with the person's ticket on such a cluster, except for the two rows marked "token" here.

### What the write token still needs on such a cluster

| Call | Sent with | Privilege | ACL path |
|---|---|---|---|
| taking back a firewall change that locked a node out | **token** | Sys.Modify | `/` |
| releasing SDN's lock (only with `sdn_config`) | **token** | SDN.Allocate | `/sdn` |
| what backups hold, outside a connected backup server | the person's ticket | VM.Backup; Datastore.AllocateSpace | `/vms/{vmid}`; `/storage/<backup storage>` |
| the configuration inside a backup, before a container is restored | the person's ticket | VM.Backup; Datastore.AllocateSpace | `/vms/{vmid}`; `/storage/<backup storage>` |
| the check before a migration | the person's ticket | VM.Migrate | `/vms/{vmid}` |
| can a node reach the other cluster (before a move) | the person's ticket | Sys.AccessNetwork | `/nodes/{node}` |
| backups on a connected backup server | the backup server's read-only token | [PBS-PRIVILEGES.md](PBS-PRIVILEGES.md) | on that server |
| `target-endpoint` of a move | the target's incoming token | its own roles ("Moving a VM to another cluster") | on the target |

So the token needs **no** privilege where you change no firewall and no SDN, and can be deleted. Where you do, it needs only this, set up by hand
([INSTALL.md](INSTALL.md) "Take the shared token's rights away"):

| Role | Privileges | Path | Propagate | When |
|---|---|---|---|---|
| `OvervisorUndo` | Sys.Modify | `/` | no | firewall changes |
| `OvervisorSdn` | SDN.Allocate | `/sdn` | yes | `sdn_config` |

`Sys.Modify` on `/` also allows everything in "What `OvervisorCluster` on `/` also allows" below, apart from what needs Sys.Console. The token scripts give all
their roles back when they are run again.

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
| `DELETE /tasks/{node}/{upid}` (only Overvisor's own) | `DELETE nodes/{node}/tasks/{upid}` | none for the owner; Sys.Modify otherwise (granted on `/nodes` only with `OvervisorNode`) | |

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

### The updates of the nodes (read only)

No new role, privilege or ACL. `GET /api/v1/nodes/updates` reads with the **read** token:

| Proxmox call | Privilege (apidoc) | ACL path |
|---|---|---|
| `GET nodes/{node}/apt/update`, `GET nodes/{node}/apt/versions` | Sys.Audit | `/nodes/{node}` |
| `GET nodes/{node}/tasks?typefilter=aptupdate&limit=1` | Sys.Audit, to see tasks of other users | `/nodes/{node}` |
| `GET cluster/status`, `GET cluster/ha/status/current` | Sys.Audit | `/` |

## Import of VMs

Import from a file needs no new role, privilege or ACL. Import from an ESXi host needs one optional ACL, below.

### What is read

Both routes are for viewers and use the **read** token.

| Overvisor route | Proxmox call | Privilege (apidoc) | Path |
|---|---|---|---|
| `GET /nodes/{node}/storage/{s}/content?content=import` | `GET nodes/{node}/storage/{s}/content?content=import` | Datastore.Audit or AllocateSpace | `/storage/{s}` |
| `GET /nodes/{node}/storage/{s}/import?volume=` | the list above; for an OVA or ESXi VM `GET nodes/{node}/storage/{s}/import-metadata?volume=` | read access to the volume (apidoc names no privilege; PVEAuditor's Datastore.Audit) | `/storage/{s}` |
| | for an OVA also `GET nodes/{node}/storage?content=images`, to name the working storages | Datastore.Audit or AllocateSpace | `/storage/<s>` |

### Planning and importing

For admins. The plan changes nothing and reads with the read token; the import makes the same checks again and then makes one change with the ops token.

| Overvisor route | Proxmox call | Token | Privilege (apidoc) | Path |
|---|---|---|---|---|
| `POST /imports/plan`, `POST /imports` | the calls above; `GET cluster/resources`, `cluster/ha/status/current`, `storage`, `pools`, `cluster/nextid`, `nodes/{node}/storage`, `nodes/{node}/network` | read | those of PVEAuditor on `/` | |
| `POST /imports` | `POST nodes/{node}/qemu` with `import-from` in each disk, and `import-working-storage` for an OVA | ops | VM.Allocate | `/vms/{vmid}` (or `/pool/{pool}`) |
| | the file it reads | ops | Datastore.Audit or AllocateSpace | `/storage/<source>` |
| | the new disks (also the EFI disk and the TPM) and the unpacked OVA | ops | Datastore.AllocateSpace | `/storage/<target>`, `/storage/<working>` |
| | each network card | ops | SDN.Use | `/sdn/zones/localnetwork/<bridge>` |

The VM is not started, and Overvisor removes nothing when it fails.

### Import from an ESXi host

Optional, only for who wants to import from an ESXi host. A disk of a VM on an ESXi host belongs to no VM, and Proxmox asks for **Datastore.Allocate on
that storage** to import it. The token scripts do not grant it there. Without it Proxmox refuses the import, and Overvisor says so.

Give the existing role `OvervisorIsoAdmin` on that one storage, to the write user **and** its token (with privsep the token has only what both were given).
As root on one node of the cluster, with the storage's name instead of `esx-lab`:

```bash
pveum acl modify /storage/esx-lab --roles OvervisorIsoAdmin --users overvisor-ops@pve --propagate 1
pveum acl modify /storage/esx-lab --roles OvervisorIsoAdmin --tokens 'overvisor-ops@pve!console' --propagate 1
```

To take it back:

```bash
pveum acl delete /storage/esx-lab --roles OvervisorIsoAdmin --users overvisor-ops@pve
pveum acl delete /storage/esx-lab --roles OvervisorIsoAdmin --tokens 'overvisor-ops@pve!console'
```

**A later `ops` run of the token scripts takes this permission away again**, and says `remove ACL` for it: they remove every ACL line of this user and
token that they did not plan. After such a run, give it again with the two commands above.

With it, the write token, also a stolen one, has Datastore.Allocate on that storage. In apidoc this also lets it read the storage's settings and ask to
delete volumes on it. It does not let it add, change or remove a storage: that needs the privilege on `/storage`, which Overvisor does not have.

| Overvisor route | Proxmox call | Token | Privilege | Path |
|---|---|---|---|---|
| `GET /nodes/{node}/storage/{s}/import?volume=` | also `GET storage`, for the host's address and whether its certificate is checked | read | Datastore.Audit | `/storage/{s}` |
| `POST /imports`, `POST /imports/batch` | `POST nodes/{node}/qemu` with `import-from` in each disk | ops | **Datastore.Allocate**, and the others of the table above | `/storage/<ESXi storage>` |
| `POST /imports/{job}/stop` | none | | | |

### Files

| Overvisor route (`content=import`) | Proxmox call | Token | Privilege (apidoc) | Path |
|---|---|---|---|---|
| `POST /nodes/{node}/storage/{s}/upload` | `POST nodes/{node}/storage/{s}/upload` | ops | Datastore.AllocateTemplate | `/storage/{s}` |
| `POST /nodes/{node}/storage/{s}/download-url` | `POST nodes/{node}/storage/{s}/download-url` | ops | Datastore.AllocateTemplate and Sys.AccessNetwork | `/storage/{s}`, `/nodes/{node}` |
| `DELETE /nodes/{node}/storage/{s}/content` | `DELETE nodes/{node}/storage/{s}/content/{volume}` | ops | Datastore.Allocate | `/storage/{s}` |

Datastore.Allocate is in `OvervisorIsoAdmin`, which the token scripts grant only on storages that hold `iso` or `vztmpl`. On a storage that holds `import`
but neither, Proxmox refuses the deletion: delete the file on the node, or keep import files on a storage that also holds ISO images or templates.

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

## Needs attention on the Clusters page (read only)

No new role, privilege, ACL or token, no new Proxmox call, and no write. `GET /api/v1/attention` puts together what other pages already read:

| What the list shows | Where it comes from | Token |
|---|---|---|
| a cluster that cannot be used or has no quorum, offline nodes, HA errors, full storage | the summary of the clusters that the Clusters page already reads | read |
| alerts, N+1 not met | Alertmanager, no Proxmox call | |
| late, missing and unverified backups | the reads of the Backups page ("BKP-01" above) | read; **ops** for the backup listing ("UI-02b") |
| restarts and updates that wait, old package lists | the reads of "The updates of the nodes" above | read |
| failed and interrupted jobs | Overvisor's own job list, no Proxmox call | |

What is new is when two of them run: the backup and update reads are also made in the background, only for a cluster that somebody with a role there asks the list
about, at most every 5 minutes for a cluster, each cluster on its own and once for all viewers. Without an ops token the list says that the backups are not
checked (`off`).

## FW-01: the firewall

No new role, privilege or ACL. Everything is read with the **read** token. What is changed, with the **ops** token, is in the three sections below: a guest's firewall, the
cluster's security groups, aliases and IP sets, and the cluster's rules, `policy_in` and `enable`.

| Overvisor route | Proxmox call | Privilege (apidoc) | ACL path |
|---|---|---|---|
| `GET /api/v1/firewall` | `GET cluster/firewall/options`, `rules`, `groups/{group}`, `aliases`, `ipset`, `ipset/{name}` | Sys.Audit | `/` |
| | `GET cluster/firewall/groups` | any user | |
| | `GET cluster/sdn/vnets?pending=1`, `cluster/sdn/vnets/{vnet}/firewall/rules`: only to see which security groups a VNet's rules name | SDN.Audit | `/sdn/zones/{zone}/{vnet}` |
| | `GET nodes/{node}/firewall/options`, `rules` | Sys.Audit | `/nodes/{node}` |
| | `GET nodes/{node}/services/pve-firewall/state`, `…/proxmox-firewall/state` | Sys.Audit | `/nodes/{node}` |
| `GET /api/v1/firewall/guests` (its reads also serve `GET /api/v1/firewall`: who uses a security group) | `GET nodes/{node}/{qemu,lxc}/{vmid}/config?current=1`, `…/firewall/options`, `…/firewall/rules` | VM.Audit | `/vms/{vmid}` |
| `GET /api/v1/vms/{node}/{vmid}/firewall` | the same, and `…/firewall/aliases`, `…/firewall/ipset`, `…/firewall/ipset/{name}` | VM.Audit | `/vms/{vmid}` |
| the same, and every change, when the lockout guard is set up: which guest is this? | `GET nodes/{node}/{qemu,lxc}/{vmid}/status/current`, `nodes/{node}/lxc/{vmid}/interfaces` | VM.Audit | `/vms/{vmid}` |
| | `GET nodes/{node}/qemu/{vmid}/agent/network-get-interfaces` | VM.GuestAgent.Audit | `/vms/{vmid}` |
| | a container: `GET nodes/{node}/lxc/{vmid}/config`, with and without `current=1` (does Overvisor manage it?), and before its state is read `GET cluster/tasks` (LXC-01 below) | VM.Audit; Sys.Audit | `/vms/{vmid}`; `/nodes/{node}` |
| | `GET cluster/status`: quorate, and every node online? | Sys.Audit | `/` |
| `GET /api/v1/vms/{node}/{vmid}/firewall/choices` | `GET cluster/firewall/macros` | any user | |
| | `GET nodes/{node}/{qemu,lxc}/{vmid}/firewall/refs` | VM.Audit | `/vms/{vmid}` |
| `GET /api/v1/firewall/objects`, and every change of the cluster's objects | those of the first, second and third route, and `GET nodes/{node}/apt/versions`: which firewall version is installed | Sys.Audit | `/nodes/{node}` |
| `GET /api/v1/firewall/choices` | `GET cluster/firewall/macros` | any user | |
| | `GET cluster/firewall/refs` | Sys.Audit | `/` |

Without one of these privileges the part is shown as "unknown" with the reason `not_permitted`, never as "off". Only without
`cluster/firewall/options` there is no answer. The firewall log is not read: it needs Sys.Syslog, which neither token has.

**The exceptions are VM.Audit and SDN.Audit.** The guests come from `cluster/resources`, and Proxmox leaves a guest out of that list when
the token has no VM.Audit on it. Such a guest is missing from the firewall pages without a row in `errors`, and a security group that only
it uses is called "not used". The list of VNets leaves out a VNet without SDN.Audit in the same way. The read token has both on `/`, so this
happens only where an ACL further down (`/vms/{vmid}`, `/pool/…`, `/sdn/…`) takes them away.

### Changing a guest's firewall (phase 2)

With the **ops** token. All of it needs **VM.Config.Network** on `/vms/{vmid}`, which `OvervisorOps` has had since VM-01. The same calls for VMs
(`qemu`) and containers (`lxc`).

| Overvisor route (below `/api/v1/vms/{node}/{vmid}/firewall`) | Proxmox call (below `nodes/{node}/{qemu,lxc}/{vmid}/firewall`) |
|---|---|
| `PUT /options` | `PUT options` |
| `POST /rules`; `PUT`, `DELETE /rules/{pos}`; `POST /rules/{pos}/move` | `POST rules`; `PUT`, `DELETE rules/{pos}`; `PUT rules/{pos}` with `moveto` |
| `POST /aliases`; `PUT`, `DELETE /aliases/{name}` | `POST aliases`; `PUT`, `DELETE aliases/{name}` |
| `POST /ipsets`; `PUT`, `DELETE /ipsets/{name}` | `POST ipset` (with `rename` for the PUT); `DELETE ipset/{name}` |
| `POST`, `PUT`, `DELETE /ipsets/{name}/entries` | `POST ipset/{name}`; `PUT`, `DELETE ipset/{name}/{cidr}` |
| `POST /check` | none |

Never sent: `force`, `pos` in a body, `log_ratelimit`, `icmp-type`. The checks before a call are in `api/README.md`. The same privilege also covers
a change that Overvisor refuses, such as one to the guest that carries it: the lockout guard is Overvisor's, not Proxmox's.

### Changing the cluster's security groups, aliases and IP sets (phase 3)

With the **ops** token. All of it needs **Sys.Modify** on `/`, which `OvervisorCluster` already has.

| Overvisor route (below `/api/v1/firewall`) | Proxmox call (below `cluster/firewall`) |
|---|---|
| `POST /groups`; `PUT`, `DELETE /groups/{group}` | `POST groups` (with `rename`, the same name, for the PUT); `DELETE groups/{group}` |
| `POST /groups/{group}/rules`; `PUT`, `DELETE …/{pos}`; `POST …/{pos}/move` | `POST groups/{group}`; `PUT`, `DELETE groups/{group}/{pos}`; `PUT groups/{group}/{pos}` with `moveto` |
| `/aliases`, `/ipsets`, `/ipsets/{name}/entries` | as for a guest, on `aliases` and `ipset` |
| `POST /check` | none |

Everything below `nodes/{node}/firewall` is never written.

### Changing what reaches the nodes (phase 4)

No new role, privilege or ACL. The writes, with the **ops** token, need **Sys.Modify** on `/`, as above:

| Overvisor route (below `/api/v1/firewall`) | Proxmox call (below `cluster/firewall`) |
|---|---|
| `POST /rules`; `PUT`, `DELETE /rules/{pos}`; `POST /rules/{pos}/move` | `POST rules`; `PUT`, `DELETE rules/{pos}`; `PUT rules/{pos}` with `moveto` |
| `PUT /options` | `PUT options` with `policy_in`, or `delete=policy_in` |
| `POST /enable` | `PUT options` with `enable` |
| the way back, without a route (`app/fwwatch.py`) | the opposite of the change before it, once |

The reads, with the **read** token, for `GET /firewall/doors` and for every such change:

| Proxmox call | Privilege (apidoc) | ACL path |
|---|---|---|
| `GET cluster/status`, `cluster/options`, `cluster/config/totem`, `cluster/config/nodes`, `cluster/firewall/refs`; to turn the firewall on also `cluster/ha/status/current` | Sys.Audit | `/` |
| `GET storage`: which node serves which storage | Datastore.Audit (else the storage is not in the list) | `/storage/{s}` |
| `GET nodes/{node}/network` | any user | |
| `GET nodes/{node}/apt/versions` | Sys.Audit | `/nodes/{node}` |
| `GET cluster/sdn/vnets?pending=1`, `cluster/sdn/vnets/{vnet}/firewall/options` | SDN.Audit | `/sdn/zones/{zone}/{vnet}` |

A VNet that the read token may not see is not in Proxmox's list, so a VNet's firewall there is not known and not reported. What is refused after which a door could be closed is refused by
Overvisor, not by Proxmox.

## NET-01 and SDN-01: node networks and SDN

### What is read

No new role, privilege or ACL. Every call uses the **read** token; PVEAuditor on `/` has all of it.

| Overvisor route | Proxmox call | Privilege (apidoc) | ACL path |
|---|---|---|---|
| `GET /api/v1/network` | `GET nodes/{node}/network?type=include_sdn` | any user | |
| | `GET cluster/status`, `cluster/config/nodes`, `cluster/options` | Sys.Audit | `/` |
| | `GET cluster/resources`, `storage`: lists that leave out what the token may not see | VM.Audit; Datastore.Audit | `/vms/{vmid}`; `/storage/{s}` |
| | `GET cluster/sdn/zones?pending=1`, `cluster/sdn/vnets?pending=1`: the same | SDN.Audit | `/sdn/zones/{zone}`; `/sdn/zones/{zone}/{vnet}` |
| | the guests' network cards: the guest reads of `GET /api/v1/firewall/guests` | VM.Audit | `/vms/{vmid}` |
| `GET /api/v1/network/sdn` | the same, and `GET cluster/sdn/vnets/{vnet}/subnets` | SDN.Audit | `/sdn/zones/{zone}/{vnet}` |
| | `GET nodes/{node}/sdn/zones/{zone}/content`: why a zone has an error | SDN.Audit | `/sdn/zones/{zone}` |
| | `GET cluster/sdn/controllers`, `fabrics/all`, `route-maps/entries`, `prefix-lists`: only how many wait to be applied | SDN.Audit; for a fabric's nodes also Sys.Audit | below `/sdn`; `/nodes/{node}` |
| `GET /api/v1/network/sdn/dry-run/{node}` | `GET cluster/sdn/dry-run?node=` | Sys.Audit | `/nodes/{node}` |

What such a list leaves out is missing without a row in `errors`, as for the firewall above.

### Changing the network of a node (optional)

Only with `"node_config": true` in the cluster's entry ([CONFIG.md](CONFIG.md)) and the role `OvervisorNode`. These are all writes; they use the **ops** token and need
**Sys.Modify** on `/nodes/{node}`:

| Overvisor route (below `/api/v1/network/{node}`) | Proxmox call |
|---|---|
| `POST /interfaces` | `POST nodes/{node}/network` |
| `PUT`, `DELETE /interfaces/{iface}` | `PUT`, `DELETE nodes/{node}/network/{iface}` |
| `DELETE /staged` | `DELETE nodes/{node}/network` |
| `POST /apply` | `PUT nodes/{node}/network`, sent through another node when `clusters.json` has one |

`POST /check` and `POST /network/watch/end` send Proxmox no write.

A check, a change, `GET /staged` and an apply first read again what `GET /api/v1/network` reads. In addition, with the **read** token:

| For | Proxmox call | Privilege (apidoc) | ACL path |
|---|---|---|---|
| all of them, but throwing away | `GET cluster/config/qdevice` | Sys.Audit | `/` |
| | `GET nodes/{node}/dns` of every node: its DNS servers are addresses that it needs | Sys.Audit | `/nodes/{node}` |
| `GET /staged`, apply | `GET cluster/ha/status/current` | Sys.Audit | `/` |
| | `GET nodes/{node}/status` by each address in `clusters.json`: which of them answer now | Sys.Audit | `/nodes/{node}` |
| | `GET cluster/tasks` | any user; other users' tasks with Sys.Audit | `/nodes/{node}` |
| | what waits in SDN: `cluster/sdn/vnets/{vnet}/subnets`, `controllers`, `fabrics/all`, `route-maps/entries`, `prefix-lists` | as in the table above | |
| after an apply (`app/netwatch.py`) | `GET nodes/{node}/status`, `nodes/{node}/tasks/{upid}/status` and `/log` | Sys.Audit | `/nodes/{node}` |
| | `GET cluster/status`, `nodes/{node}/network` | as in the table above | |

Without the role Proxmox answers 403 to the first write. Overvisor then says that the ops token may not change nodes, and names the command.

### Changing SDN (optional)

Only with `"sdn_config": true` in the cluster's entry ([CONFIG.md](CONFIG.md)) and the role `OvervisorSdn`. These are all writes; they use the **ops** token and need **SDN.Allocate**:

| Overvisor route (below `/api/v1/network/sdn`) | Proxmox call | ACL path (apidoc) |
|---|---|---|
| each of the routes below, before its own call | `POST cluster/sdn/lock` | `/sdn` |
| each of them, afterwards; apply and throwing away release it with their own call | `DELETE cluster/sdn/lock` with the token of the lock, never with `force` | `/sdn` |
| `POST /zones` | `POST cluster/sdn/zones` | `/sdn/zones` |
| `PUT`, `DELETE /zones/{id}` | `PUT`, `DELETE cluster/sdn/zones/{zone}` | `/sdn/zones/{zone}` |
| `POST /vnets` | `POST cluster/sdn/vnets` | `/sdn/zones/{zone}` |
| `PUT`, `DELETE /vnets/{id}` | `PUT`, `DELETE cluster/sdn/vnets/{vnet}` | `/sdn/zones/{zone}/{vnet}` |
| `POST /vnets/{vnet}/subnets`; `PUT`, `DELETE …/{id}` | the same below `cluster/sdn/vnets/{vnet}/subnets` | `/sdn/zones/{zone}/{vnet}` |
| `DELETE /staged` | `POST cluster/sdn/rollback` | `/sdn` |
| `POST /apply` | `PUT cluster/sdn` | `/sdn` |

`POST /check` and `POST /network/watch/end` send Proxmox no write.

A check, a change, `GET /staged` and an apply first read again what `GET /api/v1/network` and `GET /api/v1/network/sdn` read, for every node, with `cluster/config/qdevice` and `nodes/{node}/dns` as above. In addition, with the **read** token:

| For | Proxmox call | Privilege (apidoc) | ACL path |
|---|---|---|---|
| a deletion, and `GET /staged` and apply when something waits to be deleted | the firewall of the cluster, its nodes, VNets and guests, as for `GET /api/v1/firewall`: does a rule name it? | as there | |
| `GET /staged`, apply | `GET cluster/sdn/dry-run?node=` for every node | Sys.Audit | `/nodes/{node}` |
| | `GET cluster/ha/status/current`, `cluster/tasks`, `nodes/{node}/status` | as in the table above | |
| after an apply (`app/sdnwatch.py`) | `GET nodes/{node}/status` of every node, `cluster/status`, `cluster/tasks`, `nodes/{node}/tasks/{upid}/log`, and SDN once more: zones, VNets, subnets, the dry runs, and `nodes/{node}/sdn/zones/{zone}/content` | as in the tables above | |

Without the role Proxmox answers 403 to the request for the lock. Overvisor then says that the ops token may not change SDN, and names the command.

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
- Also Sys.Modify on `/`, whichever node the call names: metric servers, ACME plugins, node maintenance, **initialising disks and creating or destroying ZFS,
  LVM and directory storage** (`/nodes/{node}/disks/…`), and **Ceph** services, OSDs, file systems and pools (`/nodes/{node}/ceph/…`, `/cluster/ceph/…`).
  Notification targets need Mapping.Modify on `/mapping/notifications` too.
- Not allowed, because they check `/nodes/{node}` or `/access`: node shell (`termproxy`, `vncshell`: Sys.Console on
  `/nodes/{node}`), node network, DNS, time, services and apt (Sys.Modify on `/nodes/{node}`: only with `OvervisorNode`, next section), roles, users and ACLs.

Overvisor exposes none of the routes in the first list, except `PUT /cluster/options` with the one parameter `crs` (BAL-01) and
`PUT /cluster/firewall/options` with `policy_in` or `enable` (FW-01), but the token could call them. The same privilege covers the cluster's firewall rules, security groups, aliases and IP sets. That is the accepted cost of managing HA and maintenance mode from Overvisor.

## What `OvervisorNode` on `/nodes` also allows

Proxmox has no privilege for the network of a node alone: it asks for Sys.Modify on `/nodes/{node}`, and that is good for more. From apidoc, somebody who has stolen the ops token
of a cluster with this role can do all of this directly in Proxmox, on **every** node, without Overvisor and its guard:

- **change and apply any network**, also so that a node, the storage or the whole cluster is cut off;
- stop, start, restart and reload the node's system services;
- change the node's own firewall: its rules, and its options, also off;
- change DNS, `/etc/hosts` and the time zone;
- upload, order, renew, revoke and delete the certificate of the web interface;
- add one of Proxmox's standard package repositories, turn repositories on and off, refresh the package lists, read changelogs;
- set, check and delete the subscription key;
- stop other users' tasks, and stop running backups (`stop` of vzdump).

It gives no shell on a node (Sys.Console on `/nodes/{node}`), installs no package, and changes no role, user or ACL. It also counts for the nodes of SDN's
fabrics and for static routes in a zone. These ask for SDN.Allocate as well, which the token has only with `OvervisorSdn`: see "Both optional roles together" below.

Overvisor has a route for the network only, and for no other point of this list. If that is too much for you, leave the role out: everything else in Overvisor works without it, and the networks
are still shown. To take it away: `scripts/overvisor-token.sh ops` with your usual options and without `--node-config`, and take `node_config` out of `clusters.json`. The role itself stays in
Proxmox and is given to nobody; `pveum role delete OvervisorNode` removes it.

## What `OvervisorSdn` on `/sdn` also allows

Proxmox has no privilege for zones, VNets and subnets alone: SDN.Allocate on `/sdn` is good for all of SDN. From apidoc, somebody who has stolen the ops token of a cluster with this role can do all of this
directly in Proxmox, without Overvisor and its guard:

- **change and apply any zone, VNet and subnet, EVPN too.** An apply loads the network of every node at the same time. A VNet with a VLAN number that a node uses for itself takes that node off the network, so **this role is enough to cut off every node at once**, and with them the guests;
- **make, change and delete controllers, fabrics, route maps and prefix lists**, so the routing that SDN does for the cluster;
- change the firewall of every VNet: its rules, and its options, also off;
- make, change and delete the entries of external IPAM and DNS servers, and read their settings. apidoc does not say whether the stored key of such a server is among what is read: take it that it is;
- give out and take back addresses of guests in the IPAM;
- throw away what others have staged, and take SDN's lock or release somebody else's with `force`.

It gives no shell on a node, changes no node outside of SDN, no guest's settings, and no role, user or ACL.

Overvisor has routes for zones of the types Simple, VLAN, QinQ and VXLAN, their VNets and subnets, and for no other point of this list. EVPN, fabrics, controllers, route maps, prefix lists, external IPAM and DNS it only
reads or does not show at all. If that is too much for you, leave the role out: SDN is still shown. To take it away: `scripts/overvisor-token.sh ops` with your usual options and without `--sdn-config`, and take
`sdn_config` out of `clusters.json`. The role itself stays in Proxmox and is given to nobody; `pveum role delete OvervisorSdn` removes it.

### Both optional roles together

Some calls ask for SDN.Allocate below `/sdn` **and** Sys.Modify on `/nodes/{node}`. With only one of the two roles Proxmox refuses them; with both, a stolen ops token can also

- put a node into a fabric, change it there and take it out (`cluster/sdn/fabrics/node/…`): Proxmox then sets up the fabric's interfaces and routing on that node;
- give a zone static routes, change them and take them away, and change the nodes of such a zone.

So together the roles allow more than the sum of each alone. Overvisor has no route for either point. Give both only where you change both from Overvisor.

## Moving a VM to another cluster

Only for clusters that VMs may be moved **into**. `scripts/overvisor-token.sh incoming` makes a third identity there: user `overvisor-incoming@pve` (no password), token
`overvisor-incoming@pve!move` (privsep 1, the same ACLs as the user). There is no PowerShell script for it. **This token leaves the API**: see "Moving a VM to another cluster" in
[SECURITY.md](SECURITY.md).

| Role | Privileges | Path | Propagate |
|---|---|---|---|
| `OvervisorIncoming` | Sys.Incoming, Sys.Audit | `/` | **no** |
| `OvervisorIncomingGuests` | VM.Allocate, VM.Config.Disk, VM.Config.CPU, VM.Config.Memory, VM.Config.Network, VM.Config.HWType, VM.Config.Options, VM.Config.CDROM, VM.Config.Cloudinit | `/vms` | yes |
| `OvervisorIncomingStorage` | Datastore.AllocateSpace | `/storage/<name>`, one for each `--storage` | yes |
| `OvervisorIncomingNet` | SDN.Use | `/sdn/zones/localnetwork` and `/sdn/zones/<name>` for each `--zone` | yes |

No other right. The script sets each role's list exactly and removes every other ACL line of this user or token, and says so. Give every `--storage` and `--zone` on every run. At the end it compares the
token's effective privileges with this table, path by path.

What the source cluster and Overvisor need. The reads of the last column are all with a read token:

| Overvisor route | Proxmox call | Token | Privilege (apidoc) |
|---|---|---|---|
| `GET /vms/{node}/{vmid}/move/targets` | on each other cluster `GET cluster/status` | that cluster's read | Sys.Audit on `/` |
| `POST …/move/plan` | on the target `cluster/status`, `cluster/nextid`, `cluster/resources`, `cluster/sdn/vnets`, `cluster/firewall/{groups,aliases,ipset}`, `nodes/{node}/{status,storage,network}`, `nodes/{node}/capabilities/qemu/machines`, the configs of guests with the same number or name, and `cluster/options` for a VM with tags | target's read | those of PVEAuditor on `/` |
| | on the target `GET access/permissions?userid=` of the incoming token | target's read | Sys.Audit on `/access` (PVEAuditor on `/` has it) |
| | on the source the VM's `config`, `status/current`, `snapshot`, `pending` and firewall, `cluster/replication`, `cluster/status`, `nodes/{node}/status` | source's read | those of PVEAuditor on `/` |
| | on the source `GET nodes/{node}/query-url-metadata`, only for an address in `clusters.json` | source's ops | Sys.AccessNetwork on `/nodes/{node}` |
| `POST …/move` | the plan again, then `POST nodes/{node}/qemu/{vmid}/remote_migrate` | source's ops | VM.Audit, VM.Config.Disk, VM.Migrate on `/vms/{vmid}`; VM.Allocate too to delete the original; VM.Config.Cloudinit too with `cipassword` |
| its job, and `GET …/moved` | the guest list, the VM's `config` and `status/current`, on both clusters | both read | those of PVEAuditor on `/` |

The role `OvervisorOps` has all that the source needs. The new API call is the only one that carries the incoming token.

## Privileges in the expected list that no write route strictly needs

- **VM.Snapshot.Rollback**: rollback accepts VM.Snapshot alone (`any`). Kept; harmless.
- **Pool.Audit**: only pool listing (pickers); no write route checks it.
- **Sys.Audit** in OvervisorOps: lets the token read other users' task status and logs on `/nodes/{node}`, and see
  custom CPU models; the API reads tasks with the read token, so it is not strictly needed.
