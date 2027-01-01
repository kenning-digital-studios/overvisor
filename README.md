<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/lockup-horizontal-on-dark.svg">
    <img src="docs/brand/lockup-horizontal.svg" alt="Overvisor" width="360">
  </picture>
</h1>

Overvisor is a web console for Proxmox VE clusters. It shows the state of your clusters on one page and lets the people you choose
change things, with every change checked, limited and written to an audit log. Users sign in with Microsoft Entra ID or any
OpenID Connect provider (Google, Authentik, Keycloak, Pocket ID …). Nobody needs a Proxmox account, unless you have people make changes under their own.

![The cluster view of the demonstration cluster](docs/screenshots/clu01-cluster-view-light.png)

**What it does**

- Clusters, nodes, guests and storage at a glance: load, health, backups, alerts, and whether the cluster survives the
  loss of a node.
- One list of what needs attention in all your clusters, the urgent first: offline nodes, HA errors, alerts, full storage, late backups, waiting updates and
  failed jobs. A click leads to the place where it is fixed, and what could not be read is named, never shown as fine.
- Virtual machines: start, stop, snapshot, back up, restore, migrate, edit the hardware, open the console.
- Move a virtual machine to another cluster, live or stopped, with the checks before anything is copied. Off until the target cluster has a token for it.
- Containers (LXC): create, edit, start, stop, snapshot, back up, restore, clone, move and delete them, and open their console. Unprivileged
  ones only: privileged containers, and those with settings that only root may make, are shown and not changed.
- Create VMs and templates, and deploy up to ten VMs from a template with cloud-init.
- High availability: resources, rules, balancing and maintenance mode.
- The updates of all nodes in one table: the packages that wait, a newer kernel that waits for a restart, and how old the package lists are.
- Import from VMware: upload an OVA or a disk image (`.vmdk`, `.qcow2`, `.raw`), or connect an ESXi host in Proxmox. See what a VM holds and what would be
  a problem, and import it as a new VM; from an ESXi host also several in one job.
- One page for backups: guests that are late, never backed up or in no backup job, the jobs and their last runs, and the
  backups kept of deleted guests.
- Optional, per cluster: each person also signs in to Proxmox as themselves, and changes are then made with their own account. Proxmox checks their rights and names them in its task log.
  Without it, changes are made with Overvisor's own account. With it, that account's rights can be taken away (firewall and SDN changes keep a small part of them).
- Optional: a fresh sign-in before risky changes (delete, restore, move to another cluster, networks and firewalls), so that a stolen session or a screen left open is not enough.
- One page for the Proxmox firewall: which rules really filter, why the others do not, and what still reaches each node. Change the firewall of a
  guest or of the cluster (rules, security groups, aliases, IP sets), with a guard against locking yourself out.
- The network of every node: each interface, what it carries (management, corosync, storage, guests), and changes that are staged in
  Proxmox but not applied. If you turn it on, admins can change Linux VLANs, bridges and bonds, with a guard against cutting off a node and the steps for its console.
- SDN: zones, VNets and subnets, whether they work on every node, and which guests use them. If you turn it on, admins can change them (Simple, VLAN, QinQ and VXLAN) and apply that on all nodes, with a guard against a
  VLAN or an address that a node needs itself. EVPN, fabrics and controllers stay read only.
- An optional service, `tierguard`, can hold back the least important guests when a node fails and the others are full. It
  does so only when you switch it to `--enforce`; by default it only logs what it would do.

**What it does not do.** It does not replace the Proxmox UI. It does not manage Proxmox users, permissions,
Ceph or the firewall rules of a single node, and of SDN it does not change EVPN, fabrics, controllers, external IPAM or DNS. The containers it creates are unprivileged and made from a template, never privileged ones.
The reason is in [`docs/SECURITY.md`](docs/SECURITY.md).

It is made for Proxmox VE 9.3. What has been tried:

- **Microsoft Entra ID and a real cluster:** version `2026.12.24-2` was installed on a clean machine as an update of the first public version, and used
  with a real Entra tenant and a real cluster of four nodes. Going back to the first version was tried too.
- **Sign-in with other providers:** run for real with Keycloak. Google, Authentik and Pocket ID are set up from their documentation and not
  tried yet.
- **The Backups page:** compared with Proxmox's own lists on that cluster, whose backups are on one Proxmox Backup Server; every guest
  agreed. All backup jobs there had succeeded, so a failed run and backups on other kinds of storage were tested with invented data only. If
  Proxmox's task logs differ from what we expect, a job's last run shows as "Unknown".
- **Containers:** on a test cluster of two nodes with Alpine Linux templates, on LVM-thin and directory storage: every action above, from the
  page. Not tried yet: the console through nginx, and ZFS, Btrfs and Ceph storage.
- **The firewall, the networks of nodes and SDN:** on a test cluster of three nodes with one container, through the API; the changes of node networks and SDN from
  the page too. A node was cut off on purpose several times and repaired with the steps that the page shows. Not tried yet: virtual machines on
  the changed networks, bonds of more than one real card, clusters with many nodes, and browsers other than Chromium.

Please open an issue if something differs for you.

## Try it

You need Node.js 22. The demonstration uses an invented cluster, `acme-lab`, and talks to no server.

```sh
git clone https://github.com/kenning-digital-studios/overvisor
cd overvisor
npm ci
npm run dev            # http://localhost:5173
```

## Install it

You need a Linux host with Docker, a reverse proxy with a certificate, Microsoft Entra ID or any OpenID Connect provider for
signing in, and root access to one Proxmox node to create the API tokens. Follow [`docs/INSTALL.md`](docs/INSTALL.md), step by step.

**AI agents** start there too, at [For AI agents](docs/INSTALL.md#for-ai-agents).

| Document | What is in it |
|---|---|
| [`docs/INSTALL.md`](docs/INSTALL.md) | installing it for the first time |
| [`docs/DEPLOY.md`](docs/DEPLOY.md) | the reference: other layouts, deploying a new version, going back |
| [`docs/CONFIG.md`](docs/CONFIG.md) | every setting |
| [`docs/UPGRADING.md`](docs/UPGRADING.md) | what to do for each new version |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | the parts, and where the trust boundaries are |
| [`docs/SECURITY.md`](docs/SECURITY.md) | threats, what the API refuses, the audit log, reporting a problem |
| [`docs/PVE-PRIVILEGES.md`](docs/PVE-PRIVILEGES.md) | the exact Proxmox privileges and why each is needed |
| [`docs/PBS-PRIVILEGES.md`](docs/PBS-PRIVILEGES.md) | the same for a Proxmox Backup Server, which is optional |
| [`api/README.md`](api/README.md) | the API's routes |
| [`tierguard/README.md`](tierguard/README.md) | failover tiers |
| [`docs/BRAND.md`](docs/BRAND.md) | logo, colours and fonts |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | how to help, tests, sign-off |

## Licence

Overvisor is licensed under the GNU Affero General Public License, version 3 or later: see [`LICENSE`](LICENSE). The
copyright notice is in [`NOTICE`](NOTICE). The licence gives no right to use the Overvisor name or logo as the name or logo of
another product: [`docs/BRAND.md`](docs/BRAND.md).

If you change Overvisor and let others use it over a network, you must offer them your source code (section 13 of the
licence). Set `source_url` in `site.json` to where it is; the console shows the link in its footer.

Parts of the failover and balancing logic are derived from Proxmox's pve-ha-manager, the check of backup copies from proxmox-backup, and the check of
firewall rules from pve-firewall and proxmox-firewall. [`NOTICE`](NOTICE) says which, and
[`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md) lists all other software it uses.

Proxmox is a registered trademark of Proxmox Server Solutions GmbH. This project is not affiliated with or endorsed by
Proxmox Server Solutions GmbH.
