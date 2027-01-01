# Upgrading

1. Find your version in the footer. `2026.12.24-1` is the first public version (with another `APP_TZ` the day can differ by one; its top bar has
   no **Backups** tab). Any later number is a newer version. Read the entries above yours.
2. Do the steps they name.
3. `scripts/deploy.sh <ref>`. It checks the steps again and changes nothing while one is missing.
4. If something is wrong afterwards: `scripts/deploy.sh --rollback`. An older version does not start with a key in `clusters.json` or `site.json`
   that it does not know. The script checks that first: it names each such key and stops before it changes anything, also when it cannot read a file.
   **Read "Going back" below before you take `access` out.**

A version is named after the day of its newest change, in UTC unless you set `APP_TZ`: `2026.12.24-1` is the first of 24 December 2026.

## `2027.01.01-4`: small corrections

Nothing to do. No Proxmox privilege, token, `.env` line or reverse proxy setting has to change.

- On a cluster with `person_signin`, a button for something that your Proxmox account may not do is disabled, and says which privilege is missing.
- **"Needs attention" can newly say "unknown" for storage**: a backup storage whose size Proxmox hides is now named there ("Size not known"). Nothing is broken:
  Proxmox Backup Server gives no size to a user who has rights on one namespace only.
- A guest that is some seconds old shows "No data yet" in place of an error, and a new backup shows as soon as its task has ended.
- `overvisor-token.sh` with 1Password asks for one approval in an ordinary run.

**Optional:** names for the groups in the table **Access**, `group_names` in `site.json` ([CONFIG.md](CONFIG.md#group_names)).

**Going back:** an older version does not start with `group_names` in `site.json`. `scripts/deploy.sh --rollback` names the key and stops before it changes anything. Take
it out (only the names are lost), then run it again.

## `2027.01.01-3`: tests only

Nothing to do.

## `2027.01.01-2`: a fresh sign-in before risky changes

Nothing to do, nothing changes. No Proxmox privilege, token or reverse proxy setting has to change.

**Optional**, for all clusters: Overvisor can ask for a new sign-in before somebody deletes or restores something, moves a VM to another cluster, or changes a firewall, a node's network, SDN or the network of a guest's card
([INSTALL.md](INSTALL.md) "A fresh sign-in before risky changes"). It needs a second redirect address and the claim `auth_time` at your provider, a copy of the client secret for the API, and two lines in
`.env`. With Entra ID P1 it can ask for a passkey (INSTALL.md "Passkeys with Entra ID P1"). That way was not tried against a real tenant.

**Going back:** `scripts/deploy.sh --rollback`. An older version ignores the `OVERVISOR_STEP_UP…` lines in `.env` and **does not ask for the fresh sign-in**. Delete the API's copy of the client secret if you do not come back.

## `2027.01.01-1`: the shared token can go

**A cluster without `person_signin`: nothing to do, nothing changes.** No new setting and no nginx change for anybody.

**A cluster with `person_signin`** no longer reads anything with Overvisor's shared write token. From the upgrade on:

- **Backups on a connected backup server** (`backup_servers`) are shown as before, if every guest backup there belongs to the storage's own
  user. One backup of another owner in the same namespace is enough, and the storage needs the sign-in as below. Give each cluster its own namespace, or change
  the owner of old backups.
- **Backups anywhere else** (a directory, another backup server) are shown only to a person who is signed in to Proxmox, as far as their account may see
  them. The page names a storage that was not read. **"Needs attention" says "unknown"** for a cluster whose guests it cannot judge this way.
- The check before a migration and a restore ask for the sign-in.
- **A cluster that was read-only can now be changed.** Without `ops_token_id` and `ops_token_file`, or with a missing token file, it had no changes. Now admins
  change it with their own Proxmox accounts. To keep it read-only, give the people's group in Proxmox no roles that change things.
- Before a change of the cluster's firewall or of SDN, Overvisor checks that its own token works, and refuses the change if not.

**Then, if you want, take the shared token's rights away** ([INSTALL.md](INSTALL.md) "Take the shared token's rights away"). Nothing does it by itself.
Without firewall or SDN changes the token can be deleted. With them it keeps `Sys.Modify` on `/`, which is more than the undo needs
([SECURITY.md](SECURITY.md) "What a stolen write token can do").

**Going back** to `2026.12.31-4`: if you took rights away, **give them back first** (INSTALL.md "Give the rights back"), and put `ops_token_id` and
`ops_token_file` back into `clusters.json`. The older version needs them for backups, and does not start with `node_config` or `sdn_config` without them.
Then `scripts/deploy.sh --rollback`.

## `2026.12.31-4`: changes under your own name

**A cluster without `person_signin`: nothing to do, nothing changes.** No setting, token, Proxmox privilege or nginx change for anybody.

**A cluster that already has `person_signin`** now makes every change with the person's own Proxmox account. Before: Overvisor's own account.

- **Everybody signs in to Proxmox before their first change.** A bar on the cluster's pages says so.
- **Before you upgrade,** check that each person who makes changes there gets **Full** on the **Proxmox account** card. What their Proxmox group lacks, Proxmox
  now refuses. Run the permission loop of [INSTALL.md](INSTALL.md) "In Proxmox" again.
- A running job may wait for a sign-in. It fails after 1 hour without one.
- The first person who signs in as a Proxmox account keeps it ([SECURITY.md](SECURITY.md)). This is the one new state file.
- **In this version, leave `overvisor-ops@pve` its privileges.** It still reads backups with them. The next version lets you take them away (above).
- After the upgrade, do the check in [INSTALL.md](INSTALL.md) "Check the changes".

**Going back** to `2026.12.31-3`: `scripts/deploy.sh --rollback`. Changes are made with Overvisor's own account again, at once. No key has to come out of
`clusters.json`. This works only while `overvisor-ops@pve` still has its privileges.

## `2026.12.31-3`: sign in to Proxmox as yourself

Nothing to do. No setting, token, Proxmox privilege or container has to change.

**Optional**, per cluster: people can sign in to Proxmox as themselves from the cluster page and see their rights there
([INSTALL.md](INSTALL.md) "Each person's own sign-in to Proxmox"). It needs an application of its own at the provider and a realm, a group and permissions in
Proxmox. Changes are still made with Overvisor's own account.

**Going back:** an older version does not start with `person_signin` or `person_signin_hours` in `clusters.json`. Take both keys out first;
`scripts/deploy.sh --rollback` names them and stops before it changes anything. The realm, group and application may stay.

## `2026.12.31-2`: the page of an older job

Nothing to do. The page of a job that ended more than an hour ago stayed at "Loading…"; it now shows the job.

## `2026.12.31-1`: Needs attention

Nothing to do. No setting, Proxmox privilege, token or container changes, and `scripts/deploy.sh --rollback` works as before.

- The **Clusters** page has a table **Needs attention** above the cards: what is wrong in the clusters you see, with **Act** before **Watch**. A row opens the page where
  it can be fixed. It lists clusters that cannot be used or have no quorum, offline nodes, HA errors, alerts, N+1 not met, full storage (from 80 %), late, missing
  and unverified backups, nodes that wait for a restart or for updates or run an older Proxmox VE, old package lists, and Overvisor's own jobs that failed in the last 24 hours. The order of
  the cards follows the list.
- Under the table the page says what was not checked. The green **Nothing needs attention** is shown only when every source that is set up was read, and never to a person who does not see every
  cluster.
- While somebody looks at the list, the API reads the backups and updates of the clusters in the background, at most every 5 minutes for a cluster
  ([PVE-PRIVILEGES.md](PVE-PRIVILEGES.md) "Needs attention").

## `2026.12.30-4`: small fixes to the import of VMs

- Nothing to do.
- The fix of the smoke test for a cluster with `access` is in `2026.12.30-3`.

## `2026.12.30-3`: import of VMs

Nothing to do. `.env`, `site.json`, `clusters.json`, the tokens and the Proxmox privileges stay as they are. Only import from an ESXi host needs an
optional step, below.

- On the **Storage** page, a storage with the content type **Import** has an **Import** tab among its contents. It lists OVA files, disk images (`.qcow2`, `.raw`, `.vmdk`) and the
  VMs of an ESXi host that Proxmox has as storage. **Details** shows what an OVA or ESXi VM holds and the problems that an import of it would have.
- Admins can upload such a file there, fetch it from a URL, delete it, and **Import** an OVA, a disk image or a VM of an ESXi host as a new VM, which is
  not started. Up to 20 VMs of one ESXi host can be imported in one job, one after another.
- No tab? No storage has that content type: tick **Import** in the storage's content in Proxmox ([INSTALL.md](INSTALL.md) "Import of VMs").
- Deleting an import file works only on a storage that also holds ISO images or container templates.

If a cluster has `access`, `scripts/deploy.sh --check` of `2026.12.30-2` says that two smoke tests failed (`API: websocket upgrade`, status 404). Nothing is
wrong with the console: the test did not know that such a cluster tells nobody without a sign-in that it is there. This version's test does.

### Optional: a working storage, for OVA files

To import an OVA, Proxmox unpacks its disks on a **working storage**: one on the node that is file based (a directory, NFS or CIFS) and holds **Disk
image**. A plain disk image needs none. A node after a default installation of Proxmox has no such storage. To make `local` one:

1. In Proxmox: **Datacenter**, **Storage**, `local`, **Edit**. In **Content**, tick **Disk image** in addition to what is ticked. Proxmox then also
   offers `local` for the disks of other VMs.
2. It needs free space for the largest disk of the OVA, at its full size.

The token needs nothing new for `local`. After you give content to a storage that had none, run `scripts/overvisor-token.sh ops` again.

### Optional: import from an ESXi host

1. As root on one node, add the host as a storage: [INSTALL.md](INSTALL.md) "Connect an ESXi host". Tested: Proxmox reading a host with the free edition of
   ESXi 8.0 U3e.
2. To import, give the write token Datastore.Allocate on that storage, with the two commands in [PVE-PRIVILEGES.md](PVE-PRIVILEGES.md) "Import from an ESXi
   host". A later `ops` run of the token script takes it away again.

Going back needs nothing: an older version does not import from ESXi. Take the permission back if you no longer want it.

## `2026.12.30-2`: roles per cluster

Nothing to do. `.env`, `site.json`, `clusters.json`, the tokens and the Proxmox privileges stay as they are, and until a cluster has `access`, who sees and changes what is as before.

### Optional: limit who sees a cluster

A cluster in `clusters.json` can name the groups that may see it (`view`) and change it (`admin`): [CONFIG.md](CONFIG.md) "`access`". Read "Roles per cluster" in
[SECURITY.md](SECURITY.md) first: it says what this protects and what not.

1. Make the groups at the sign-in provider ([INSTALL.md](INSTALL.md) step 3c). Their members must **also** be in the group that may sign in.
2. Add the key to the cluster's entry, for example `"access": {"view": ["<group>"], "admin": []}`. Without `clusters.json` there is nothing to add it to: see [DEPLOY.md](DEPLOY.md) §18.
3. `docker compose up -d --force-recreate overvisor-api`, then `docker logs overvisor-api` shows that it started. A mistake in `access` stops the start, and the line says which.

From then on, a member of the global view group sees such a cluster only through a group of its `access`. The global admin group stays admin on every cluster.

### Going back

A version from before this one does not start with `access`. Taking the key out lets **every viewer** see that cluster, and those who were admins only through `access.admin`
are viewers. `scripts/deploy.sh --rollback` stops and says so. To keep the limit, stay on this version. If you must go back, first remove from the sign-in group
whoever must not see that cluster, or take the cluster out of `clusters.json` for that time.

## `2026.12.30-1`: the updates of all nodes

Nothing to do. `.env`, `site.json`, `clusters.json`, the tokens and the Proxmox privileges stay as they are.

- **Nodes** has a second view, **Updates**: the packages that wait on every node, its kernel, and when its package lists were last refreshed. It only
  reads: Overvisor installs nothing and restarts nothing here.
- "Reboot pending" means that a newer kernel is installed than the one that runs. A node whose kernel you pinned shows it too, because Proxmox does not
  tell Overvisor about the pin. Other reasons to restart, like new microcode, are not shown.

## `2026.12.29-2`: newer development packages

Nothing to do. The app is the same as in `2026.12.29-1`; only packages that build and test it are newer (vite, smol-toml, Playwright), because of
security alerts. If you work on the code: run `npm ci && npx playwright install chromium` once.

## `2026.12.29-1`: moving a VM to another cluster

Nothing to do. `.env`, `site.json`, `clusters.json`, the tokens and the Proxmox privileges stay as they are.

- Task logs hide more: the configuration of a VM that a failed move to another cluster writes there, and tokens.
- A job that was cut off by a restart of the API is now shown as interrupted, not as done.

### Optional: to move VMs to another cluster

The **Migrate** dialog of a VM has a tab **Another cluster**. No VM can be moved until the target cluster has an incoming token. **That token is sent to a node of the cluster that the VM comes from**:
read "Moving a VM to another cluster" in `docs/SECURITY.md` first.

1. Both clusters are in `clusters.json` (`docs/DEPLOY.md` §18), and the one that the VM is in has the write token.
2. Update Overvisor to this version. An older one does not know the two keys and does not start with them.
3. From the checkout of the new version, for the target cluster. Use the options of your first run (also `--secret-store`, `--default-cluster` or `--standalone`, if you had them), and name the storages that disks may go to, and
   with `--zone` the SDN zones. Look at the dry run first:

   ```bash
   scripts/overvisor-token.sh incoming --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host deploy@dockerhost --storage local-lvm --dry-run
   scripts/overvisor-token.sh incoming --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host deploy@dockerhost --storage local-lvm
   ```

4. Add the two printed lines to the target's entry in `clusters.json`, then `docker compose up -d --force-recreate overvisor-api`.

## `2026.12.28-1`: the firewall, and the networks of nodes and SDN

`.env`, `site.json`, `clusters.json` and the tokens stay as they are. No Proxmox privilege is added by itself. Two are optional: Sys.Modify on `/nodes`, only if admins are to change the network of
the nodes, and SDN.Allocate on `/sdn`, only if they are to change SDN. For everything else the two tokens can do it already.

### The page **Network**

It has three tabs and appears by itself: no setting, token or privilege is needed to look.

| Tab | Shows | Can be changed |
|---|---|---|
| **Firewall** | the Proxmox firewall of the cluster, its nodes and guests, whether each rule really filters, and what still reaches each node | yes, see below |
| **Nodes** | every node's network interfaces, what each one carries, and changes that are staged in Proxmox | read only until you turn it on, see "Optional: to change the network of the nodes" |
| **SDN** | zones, VNets and subnets, their state on each node, the guests on them, and what waits to be applied | read only until you turn it on, see "Optional: to change SDN" |

Guests also have a **Firewall** tab and nodes a **Firewall** section. What could not be read or was not checked is shown as unknown.

**The read token** needs Sys.Audit, VM.Audit, SDN.Audit and Datastore.Audit on `/`. PVEAuditor has them. If an ACL of yours takes one of the last three away
further down, those guests, VNets or storages are missing, mostly without a message (`docs/PVE-PRIVILEGES.md`).

### Optional: to change firewalls

Every firewall stays read only until you do this. One thing works without it: an admin can turn the cluster's firewall off.

1. If the cluster is set up in `.env`, move it to `clusters.json` first (`docs/DEPLOY.md` §18). The setting exists only there.
2. After the update, add `firewall_guard` to the cluster (`docs/CONFIG.md`). Not before: the older version does not know the key and does not start.

   | You set | Admins can also change |
   |---|---|
   | `console_sources` | the firewall of VMs and containers; the cluster's security groups, aliases and IP sets that only guests use |
   | `console_sources`, `admin_sources` and `console_guest` | the cluster's rules, its input policy, turning its firewall on, and the groups, aliases and IP sets that reach a node |

3. Restart the API: `docker compose up -d --force-recreate overvisor-api`.

The write token needs VM.Config.Network on `/vms` for the first row's guests, and Sys.Modify on `/` for everything of the cluster. The roles that the
token script made have both.

**Before you turn on the cluster's firewall:**

- Have a console of every node at hand that does not need its network, and read "The lockout guard" in `docs/SECURITY.md`: it says what the guard
  does not see, and the steps by hand.
- If Overvisor runs on a guest of the cluster, turn that guest's own firewall off in Proxmox. Else Overvisor refuses to turn on the cluster's firewall.
- Write rules for what the nodes offer to others and Overvisor cannot know, such as monitoring or an NFS share mounted by hand.
- If a node serves an NFS storage to the others, set `vers=4.2` in the storage's options. Without version 4 Overvisor refuses, unless everything from the
  nodes that use it is let in.

### Optional: to change the network of the nodes

The tab **Nodes** stays read only until the ops token has the role `OvervisorNode` **and** the cluster has the key `node_config`. Do it only if you want to change Linux VLANs, bridges
and bonds from Overvisor. Read these first:

- "What `OvervisorNode` on `/nodes` also allows" in `docs/PVE-PRIVILEGES.md`: the role is good for more than the network if the token is stolen;
- "Changing the network of a node" in `docs/SECURITY.md`: there is no automatic way back. Have a console of every node at hand that does not need its network.

1. If the cluster is set up in `.env`, move it to `clusters.json` first (`docs/DEPLOY.md` §18).
2. Update Overvisor. The older version's script does not know the switch, and the older version does not start with the key.
3. From the checkout of the new version, give the ops token the role. Use the options of your first run (also `--secret-store`, `--default-cluster` or `--standalone`, if you had them) and add the switch. Look at the dry run first:

   ```bash
   scripts/overvisor-token.sh ops --node-config --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host deploy@dockerhost --dry-run
   scripts/overvisor-token.sh ops --node-config --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host deploy@dockerhost
   ```

   A token that is in place stays as it is. New are the role `OvervisorNode` and its two ACL lines on `/nodes`, for the user and for the token. With PowerShell: `Set-OvervisorOpsToken.ps1 -NodeConfig`.
4. In `/etc/overvisor/clusters.json` set in the cluster's entry (`docs/CONFIG.md`): `"node_config": true`, and in `firewall_guard` both `console_sources` and `admin_sources`; `console_guest` too when
   Overvisor runs on a guest of this cluster.
5. Restart the API: `docker compose up -d --force-recreate overvisor-api`. On **Network**, tab **Nodes**, an admin now has a menu at each node and interface.

**A later run of the script without `--node-config` takes the role away again**, for example after you have added a storage. It says so. Changes are then refused with the command that gives it back.

Good to know:

- Much stays refused, on purpose: everything that management, corosync, storage, backup or SDN runs over. A node with one network card gets little from it.
- Everything needs all nodes online and a cluster with quorum. An apply also needs a node without HA resources: move them away first, then wait some minutes, until HA's service on the node rests.
- Lines in `/etc/network/interfaces` that somebody wrote by hand and never loaded come into force with the next apply. If one of them would take a way that the node needs, no change
  of this node can be applied from Overvisor until the line is taken out.
- A page that was open during the restart of the API may once say that the network was changed in the meantime. Repeat the change.
- `/var/lib/overvisor/state/net-watch-<cluster>.json` is new, written by the first apply. When it cannot be read, no network of a node is changed, and of the cluster's firewall nothing but turning it off:
  see whether every node answers, delete the file, restart the API.

### Optional: to change SDN

The tab **SDN** stays read only until the ops token has the role `OvervisorSdn` **and** the cluster has the key `sdn_config`. Do it only if you want to change zones (Simple, VLAN, QinQ, VXLAN), VNets and subnets from
Overvisor. EVPN, fabrics, controllers, route maps, external IPAM and DNS stay read only in any case. Read these first:

- "What `OvervisorSdn` on `/sdn` also allows" in `docs/PVE-PRIVILEGES.md`: the role covers all of SDN if the token is stolen, and with `OvervisorNode` beside it more than the two alone;
- "Changing SDN" in `docs/SECURITY.md`: **an apply loads the network of every node at the same time, and there is no automatic way back.** Have a console of every node at hand that does not need its network.

1. If the cluster is set up in `.env`, move it to `clusters.json` first (`docs/DEPLOY.md` §18).
2. Update Overvisor. The older version's script does not know the switch, and the older version does not start with the key.
3. From the checkout of the new version, give the ops token the role. Use the options of your first run (also `--secret-store`, `--default-cluster` or `--standalone`, if you had them) and add the switch. **If the cluster has `node_config`, add `--node-config` too: without it this run takes that role away.** Look at the dry run first:

   ```bash
   scripts/overvisor-token.sh ops --sdn-config --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host deploy@dockerhost --dry-run
   scripts/overvisor-token.sh ops --sdn-config --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host deploy@dockerhost
   ```

   A token that is in place stays as it is. New are the role `OvervisorSdn` and its two ACL lines on `/sdn`, for the user and for the token. With PowerShell: `Set-OvervisorOpsToken.ps1 -SdnConfig`, and `-NodeConfig` beside it if the cluster has that role.
4. In `/etc/overvisor/clusters.json` set in the cluster's entry (`docs/CONFIG.md`): `"sdn_config": true`, and in `firewall_guard` both `console_sources` and `admin_sources`; `console_guest` too when
   Overvisor runs on a guest of this cluster.
5. Restart the API: `docker compose up -d --force-recreate overvisor-api`. On **Network**, tab **SDN**, an admin now has a menu for the tab and one at each zone, VNet and subnet.

**A later run of the script without `--sdn-config` takes the role away again**, for example after you have added a storage. It says so. Changes are then refused with the command that gives it back.

Good to know:

- Everything needs all nodes online and a cluster with quorum. An apply also needs that no HA resource runs on a node where something changes. In a cluster with HA resources on every node you can stage changes, and must apply them in Proxmox.
- An apply takes along everything that waits in SDN, whoever staged it. A node with a staged change of its own network keeps it back, and so do an EVPN zone in the cluster and waiting settings of DHCP, DNS or IPAM.
- A gateway of a subnet in a Simple zone becomes an address of every node of the zone, and these nodes then forward traffic for the subnet. Overvisor says so before it is staged.
- The role does not let Overvisor put guests on a new VNet: for that Proxmox asks for SDN.Use on it, and the token has SDN.Use on the zone `localnetwork` only. Set the guest's network card in Proxmox.
- If the page says that Overvisor still holds Proxmox's lock on SDN, nobody can change SDN, in Proxmox neither. It tries again every 30 seconds. The command for a console is in "Proxmox's lock on SDN" in `docs/SECURITY.md`.
- `net-watch-<cluster>.json` (above) is also the record of an apply of SDN: when it cannot be read, SDN is not changed either.
- Where `node_config` is on, the DNS servers of the nodes now count as addresses that a node needs. When those of one node cannot be read, no network of a node and nothing of SDN is changed.

To turn it off again and stay on this version: take `sdn_config` out of `clusters.json`, restart the API as in step 5, then run the script as in step 3 without `--sdn-config`. **Keep `--node-config` if the cluster has `node_config`.**
See first that nothing of SDN waits and that no lock is left.

### Going back

1. Wait until **Network** no longer says that it checks the last change of the firewall, or that a node or SDN is applied or does not answer. On the tab **SDN**, see that no lock on SDN is left: an older version does not release it. An older version finishes neither check, takes nothing back, and has no steps for the console.
2. Take `firewall_guard`, `node_config` and `sdn_config` out of `clusters.json`: an older version refuses to start with a key that it does not know. `scripts/deploy.sh --rollback` does **not** check this.
3. If you gave the role `OvervisorNode` or `OvervisorSdn`, run `scripts/overvisor-token.sh ops` with your usual options and without `--node-config` and `--sdn-config`: an older version has no use for them.
4. `scripts/deploy.sh --rollback`.

Three files per cluster are new in `/var/lib/overvisor/state/`: `firewall-watch-<cluster>.json`, written by the first change of what reaches the nodes, `net-watch-<cluster>.json`, written by the first apply of a network or of SDN, and `sdn-lock-<cluster>.json`, written by the first change of SDN. All
can stay; an older version does not look at them. Changes of the firewall, of the networks and of SDN are in Proxmox and stay as well. So does a change that is staged and not applied: apply it or revert it in Proxmox.

Good to know:

- Overvisor never changes the firewall of the guest it runs on, as far as it can tell. It must know the addresses of a running guest for that: a
  VM without the QEMU guest agent can only be changed while it is stopped, or in Proxmox, unless `console_guest` is set. A running container whose
  addresses cannot be read is refused in any case.
- While a node of the cluster is offline nothing can be changed but turning the cluster's firewall off.
- With the nftables firewall on a node, its guests cannot be changed, nor any security group, alias or IP set of the cluster.
- A fault in a firewall file, such as the port `08080`, can keep a node from loading any later change. The page names the rule. Until it is repaired, the firewall of
  that node's guests and the cluster's groups, aliases and IP sets cannot be changed; with all three keys set, a change that repairs it can be made here, else in Proxmox.
- The firewall of a container that is shown and not changed (`2026.12.27-2`, below) is not changed either.
- The rules and options of a single node, the firewall of a VNet, and the cluster's output and forward policy stay read only.
- Everyone who can sign in sees the firewall rules, security groups, aliases and IP sets, the nodes' networks and SDN, with their comments. Look through them for
  secrets.

## `2026.12.27-2`: containers, and backups of deleted guests

`.env`, `site.json`, `clusters.json` and the tokens stay as they are. No Proxmox privilege is added.

**One step: the reverse proxy.** The console of a container has its own address, `/api/v1/…/cts/<node>/<id>/console/ws`, and the proxy must pass its
websocket on. Until then everything works except that console.

| You use | Do this |
|---|---|
| the nginx example, unchanged | `scripts/deploy.sh <ref>` stops at `lxc01-host-nginx-ct-console`. `scripts/deploy.sh <ref> --install-host-files` installs the new file and deploys. The old one is kept in `/root` |
| your own copy, named in `OVERVISOR_NGINX_SITE_FILE` | the deploy stops at the same step. In your copy change `vms` to `(vms\|cts)` in the `location` line that ends in `/console/ws$`, as in `deploy/nginx-overvisor.conf`. Then deploy with `--install-host-files` |
| the example, changed on the host only | the first row's command would replace your changes. Make your own copy with them and the new line, name it in `.env`, then as in the second row |
| another reverse proxy (`none`) | **the deploy does not tell you.** Let the rule for the console's websocket match `/cts/` as well as `/vms/` (`docs/DEPLOY.md` §8) |

Good to know:

- Containers have a page, and an admin can start, stop, snapshot, back up, move, clone, delete and restore them and open their console.
  Privileged ones, and those with settings that only root may make, are shown and not changed.
- A container cannot move live: a running one restarts, also when high availability moves it. Overvisor asks before.
- An admin can create containers, download Proxmox's templates for them, and make a template of a container. Nothing to do for it.
- With a backup server connected, the Backups page shows for deleted guests, too, where their backups are, and lists those that only a copy still holds. Nothing to do for it.
- A clone of a container keeps its fixed IP address. Change it on the clone's page before it starts; the clone form says so.
- **Not tried on a real server:** the container console through nginx, containers on ZFS, Btrfs or Ceph storage, and the backups of
  deleted guests on copies. After the update, open the console of one container.
- Going back to `2026.12.27-1` needs no step. `scripts/deploy.sh --rollback` also puts back the nginx file that the deploy replaced.

## `2026.12.27-1`: backup copies, and late backups judged by the job

**Nothing to do, unless you want to see backup copies.** `.env`, `site.json`, `clusters.json` and the tokens stay as they are.

To see for every guest whether its copy on a second datastore or server is current, connect your Proxmox Backup Server **after** the
update: `docs/DEPLOY.md` §21. It creates a user that can only read there, writes a token and a certificate on the Docker host, and needs one line in
`.env` and one entry in `site.json`.

**Before going back** to an older version, take the whole `backup_servers` line out of `site.json`, an empty list too: an older version does not
know the key and refuses to start. `scripts/deploy.sh --rollback` checks this first. The line in `.env` and the files can stay.

Good to know:

- **Other guests can be shown as late after the update**, on the Backups page and in the cluster's tile. A guest is now late when a run of its backup job ended,
  or was due and did not start, without a backup of it. The 36 hours count only where no job can say. See `docs/DEPLOY.md` §17.
- The backup copies were tried on a new installation of a build from shortly before this version, with the same code for them, and a real
  Proxmox Backup Server 4.2.16: two datastores, one of them on S3 storage, and a sync job between them. `scripts/New-OvervisorPbsToken.ps1` made
  the user and the token there and removed them again, and the Backups page agreed with the backup server. **Not tried on a real server:**
  `scripts/overvisor-token.sh pbs`, a sync from or to a remote, a second backup server, a copy that is behind or missing, a failed job, the
  update of a running installation, and going back.

## `2026.12.24-3` to `2026.12.26-2`: small changes

- `2026.12.26-2`: nothing to do. Reboot and Shut down work on a cluster with one node.
- `2026.12.26-1`: nothing to do. Migrate on a VM's page is no longer refused for every target on Proxmox VE 9.3.
- `2026.12.25-1`: nothing to do. New logo.
- `2026.12.24-3`: nothing to do. The live timer no longer moves the top bar.

## `2026.12.24-2`: Backups page, sign-in with any OpenID Connect provider

`.env`, `site.json`, `clusters.json` and the tokens stay as they are, and the Entra settings do not change. This update, and going
back, was tried on a real host with a real Entra tenant and a real cluster. Still, sign in once right after the update, and use
`scripts/deploy.sh --rollback` if that fails.

**One step: the reverse proxy.** It now adds security headers to the sign-in pages and takes no parameters and no forms for signing out. Until then
a link that somebody else made could write a person's ID token into your proxy's log.

| You use | Do this |
|---|---|
| the nginx example, unchanged | `scripts/deploy.sh <ref>` shows the difference and stops. `scripts/deploy.sh <ref> --install-host-files` installs the new file and deploys. The old one is kept in `/root` |
| your own copy, named in `OVERVISOR_NGINX_SITE_FILE` | **The deploy does not tell you**, because it compares with your copy. Copy these from `deploy/nginx-overvisor.conf` into it by hand: the five `map` blocks, the three new `add_header` lines, the two `if` lines, and in each of the three `location` blocks with `proxy_pass` the lines that empty `X-Auth-Request-Redirect` and `X-Forwarded-Uri`. Then deploy with `--install-host-files` |
| the example, changed on the host only | the first row's command would replace your changes. Make your own copy with them and the new lines, name it in `.env`, then as in the second row |
| another reverse proxy (`none`) | **the deploy does not tell you.** Set the last two rules of the list in `docs/DEPLOY.md` §8: the headers of the sign-in pages, and signing out (GET only, no query, two client headers emptied) |

Good to know:

- Backups are listed with the write token. A cluster without one shows its backup jobs, and every guest's backups as unknown.
- Everyone who can sign in sees the comments of the backup jobs. Look through them for secrets.
- The CSV of the activity page has two more columns at the end, `user_id` and `issuer`.
- To let accounts without an e-mail address sign in, see `OVERVISOR_ENTRA_SIGNIN_CLAIM` in `docs/CONFIG.md`.
- To change to another provider: `docs/INSTALL.md` step 3b, then take the Entra lines out of `.env`, set the new ones, write the new client
  secret (step 7) and run `docker compose up -d`. Everybody signs in again, and SSH public keys that people saved do not move with them:
  the new provider has other ids for the same people.

## `2026.12.24-1`: first public version

There is nothing to upgrade from. For a new installation follow `docs/INSTALL.md`.
