# Settings

A deployment has three files, and none of them contains a secret:

| File | What | Example |
|---|---|---|
| `.env`, next to `docker-compose.yml` | addresses, ids and paths | `.env.example` |
| `site.json` | what your tags mean, the time zone, the link to the source | `deploy/examples/site.json` |
| `clusters.json` | the clusters; optional | `deploy/examples/clusters.json` |

The secrets are files of their own (`docs/DEPLOY.md` §4, §12.1, §13.1). The API checks every setting when it starts. If one
is missing or wrong, it stops and names it (one exception: [the fresh sign-in](#a-fresh-sign-in-before-risky-changes)). After a change of `.env` run `docker compose up -d`; after a change of
`site.json` or `clusters.json`, `docker compose up -d --force-recreate overvisor-api`.

## `.env`

### Required

| Setting | Meaning |
|---|---|
| `OVERVISOR_PUBLIC_HOST` | the host name people open. The sign-in address, the cookie and the only `Origin` that may make changes come from it |
| `OVERVISOR_OAUTH2_CLIENT_ID` | the application's client id at the sign-in provider |
| `OVERVISOR_SITE_FILE` | path of `site.json` on the host |

### Sign-in

One provider per installation. A setting that does not belong to the chosen kind stops the API with a message that names it.

| Setting | Meaning |
|---|---|
| `OVERVISOR_SIGNIN` | `entra` (default) or `oidc`, for any OpenID Connect provider |

**With `entra`**, all but the last are required:

| Setting | Meaning |
|---|---|
| `OVERVISOR_TENANT_ID` | your Entra tenant. Not `common`, `organizations` or `consumers`: they mean everybody |
| `OVERVISOR_OAUTH2_ALLOWED_GROUP` | object id of the group that may sign in and look. Admins must be in it too |
| `OVERVISOR_ADMIN_GROUP` | object id of the group that may also change things. Must be another group |
| `OVERVISOR_SIGNIN_DOMAINS` | e-mail domains that may sign in, separated by commas, no spaces. Real domain names only: `*` or an empty value would let in every address, so it is refused |
| `OVERVISOR_ENTRA_SIGNIN_CLAIM` | where that domain is read: `email` (default), or `preferred_username`, the sign-in name, for accounts without an e-mail address |

**With `oidc`** the issuer is required, and either both groups or the list of addresses:

| Setting | Meaning |
|---|---|
| `OVERVISOR_OIDC_ISSUER` | the provider's `https://` address, exactly as its `/.well-known/openid-configuration` writes it under `issuer`, with or without the last `/` |
| `OVERVISOR_OAUTH2_ALLOWED_GROUP` | name of the group that may look, compared letter by letter |
| `OVERVISOR_ADMIN_GROUP` | name of the group that may also change things. Must be another group. Being in this one is enough |
| `OVERVISOR_SIGNIN_EMAILS_DIR` | instead of the groups: a directory on the host (root, 0755) with the list `emails.csv` (root, 0644): `address,viewer` or `address,admin` on each line, `#` for a comment line. A change counts from the next request; [INSTALL.md](INSTALL.md) step 12 says how to make one. While the list has a mistake, nobody gets in |
| `OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED` | only with the list. `yes` accepts addresses of a provider that never says whether they are verified. Read [SECURITY.md](SECURITY.md) first. Default: `no` |
| `OVERVISOR_OIDC_NAME` | the provider's name on the sign-in button. Default: `OpenID Connect` |
| `OVERVISOR_OIDC_SCOPES` | scopes besides `openid email profile`, separated by a space |
| `OVERVISOR_OIDC_GROUPS_CLAIM` | the claim with the list of groups in the ID token, or the path to it, such as `realm_access.roles`. Default: `groups` |
| `OVERVISOR_OIDC_REFRESH` | how often the session is renewed, `1m` to `50m`. Must be shorter than the provider's ID tokens live. Default: `50m` |
| `OVERVISOR_OIDC_CA_FILE` | path on the host of a CA certificate (PEM, mode 0644) for a provider with a private one. Then only this CA is trusted for it. The certificate must have the `keyUsage` extension; without it oauth2-proxy works, but the API answers everybody with 401, "signing keys unavailable". Default: the public ones |

Where a message or this documentation says `overvisor-users` or `overvisor-admins`, it means your two groups or the two kinds of people on the list.
These two are the **global** groups. Whoever is in the admin group is admin on every cluster. The view group is who may sign in, and sees every cluster
that has no [`access`](#access) in `clusters.json`. A cluster with `access` is seen only by the global admins and the groups it names. With such a
cluster a message can also say "Needs admin on" and the cluster's name.

### A fresh sign-in before risky changes

Optional, for all clusters. [INSTALL.md](INSTALL.md) "A fresh sign-in before risky changes" says how to set it up. After a change: `docker compose up -d`.

| Setting | Meaning |
|---|---|
| `OVERVISOR_STEP_UP` | `off` (default), `fresh`: a sign-in at the provider from the last 10 minutes, or `acrs`: the same, and it must fulfil an authentication context of Entra (Entra ID P1) |
| `OVERVISOR_STEP_UP_CONTEXT` | only with `acrs`, and needed there: the context's id, `c1` to `c99` |
| `OVERVISOR_STEP_UP_SECRET_FILE` | needed with `fresh` and `acrs`: path on the host of a file with the client secret of the sign-in application, `10098:10098`, mode 0400. The API sees it as `/run/secrets/signin_client_secret`. Default: `/dev/null`, no secret |

A mistake here does not stop the API, unlike in the other settings: risky changes are refused with the reason, the log names it at the start, and everything else works.

### The cluster: one of these

| Setting | Meaning |
|---|---|
| `OVERVISOR_CLUSTERS_FILE` | path of `clusters.json` on the host. If it is set, the settings below are not used |
| `OVERVISOR_CLUSTER_ID` | id of the one cluster: a small letter, then small letters, digits and `-`. It is in every address and audit line, so do not change it later |
| `PVE_ENDPOINTS` | its nodes, `https://10.20.0.21:8006`, separated by commas. The API moves to the next when one does not answer |
| `OVERVISOR_CLUSTER_NAME` | the name to show. Default: the id |
| `OVERVISOR_SITE` | where it is, for example `Head office`. Default: nothing |
| `PVE_TOKEN_ID` | default `overvisor@pve!console` |
| `PVE_OPS_TOKEN_ID` | default `overvisor-ops@pve!console` |

### Files on the host

| Setting | Default | Meaning |
|---|---|---|
| `OVERVISOR_OAUTH2_SECRETS_DIR` | `/etc/overvisor/oauth2` | `client_secret` and `cookie_secret` |
| `OVERVISOR_PVE_SECRETS_DIR` | `/etc/overvisor/pve` | the clusters' token and CA files. The container sees it as `/run/secrets/pve` |
| `OVERVISOR_PVE_READ_TOKEN` | `<that directory>/token` | the one cluster's read token. `/dev/null` with a clusters file |
| `OVERVISOR_PVE_CA` | `<that directory>/pve-root-ca.pem` | the one cluster's CA. `/dev/null` with a clusters file |
| `OVERVISOR_PVE_OPS_TOKEN` | `/etc/overvisor/pve/ops-token` | the one cluster's write token. `/dev/null` with a clusters file, or for no writes |
| `OVERVISOR_PBS_SECRETS_DIR` | not set | the backup servers' tokens and certificates, only with `backup_servers` in `site.json`: `/etc/overvisor/pbs`. The container sees it as `/run/secrets/pbs` |
| `OVERVISOR_AUDIT_HOST_DIR` | `/var/lib/overvisor/audit` | the audit log |
| `OVERVISOR_STATE_HOST_DIR` | `/var/lib/overvisor/state` | saved SSH public keys, jobs, and the check after the last change of what reaches the nodes |

### Network

| Setting | Default |
|---|---|
| `OVERVISOR_GATE_SUBNET` | `172.31.255.0/29` |
| `OVERVISOR_GATE_GATEWAY` | `172.31.255.1` |
| `OVERVISOR_GATE_PROXY_IP` | `172.31.255.2` (oauth2-proxy; built into the app image) |
| `OVERVISOR_GATE_APP_IP` | `172.31.255.3` |
| `OVERVISOR_GATE_API_IP` | `172.31.255.4` |

Change all five together, then rebuild.

### Other

| Setting | Meaning |
|---|---|
| `OVERVISOR_ALERTS_URL` | an Alertmanager, `http://host:9093/api/v2/alerts`, without a password in it. If the line is there it wins over `site.json`, also when it is empty (no alerts) |
| `APP_VERSION`, `GIT_REF` | written by `scripts/build-env.sh` |
| `APP_TZ` | time zone of the date in the version number, for example `Europe/Paris`. Default UTC |

### Only for `scripts/deploy.sh` and `scripts/smoke.sh`

| Setting | Meaning |
|---|---|
| `OVERVISOR_DEPLOY_HOST` | refuse to run on a host with another short name |
| `OVERVISOR_DEPLOY_USER` | refuse to run as another user. Root is always refused |
| `OVERVISOR_NGINX_SITE_FILE` | your own nginx site file, compared with the installed one. `none`: no nginx on this host. Not set: `deploy/nginx-overvisor.conf` with your host name |
| `OVERVISOR_PROXY_ADDR` | IP address of the reverse proxy for the smoke test. Default `127.0.0.1` |

The checkout is `/opt/overvisor`, or `PM_DEPLOY_DIR` in the environment.

## `site.json`

Unknown keys are refused, so a typing mistake cannot pass unnoticed.

| Key | Required | Meaning |
|---|---|---|
| `source_url` | yes | where users get the source code of the version you run (AGPL, section 13). `{ref}` becomes the commit and `{version}` the version. It is shown in the footer and in `/api/v1/meta`. For an unchanged version: `https://github.com/kenning-digital-studios/overvisor/tree/{ref}` |
| `tags.pinned` | yes | the tag of guests that must not be moved, or `null` |
| `tags.critical` | yes | the tag of guests that are marked as critical, or `null` |
| `tags.template` | yes | the tag of templates, or `null` |
| `tags.gpu` | | the tag of guests with a graphics card |
| `tags.colors` | | colour of other tags: `red`, `amber`, `green`, `violet`, `blue` or `neutral` |
| `name` | | the name to show. Default `Overvisor` |
| `timezone` | | time zone of all times shown, for example `Europe/Paris`. Default `Etc/UTC` |
| `backup_locations` | | `[{"name": "Offsite", "storages": ["pbs-a", "pbs-b"]}]`: storages that are one place under one name |
| `backup_servers` | | your Proxmox Backup Servers, to show where the copies of the backups are. See below. Default: none |
| `primary_ip.skip_interfaces` | | guest interfaces that never hold "the" address, like `docker*`. Replaces the built-in list |
| `primary_ip.skip_ranges` | | the same for IPv4 networks |
| `group_names` | | names for the groups in [`access`](#access), for display only. See below. Default: none, a page shows the group as the token names it |
| `deploy.default_template` | | VM id that "Deploy from template" starts with |
| `alerts_url` | | as `OVERVISOR_ALERTS_URL` |
| `sign_in`, `origin` | | the sign-in ids and `https://<public host>`. **Leave them out with the supplied compose file**: it takes them from `.env`. If both are set they must be equal, or the API does not start |

The three tags are required because a wrong guess would be silent: write `null` if you have no such tag.

### `group_names`

```json
"group_names": {"00000000-0000-0000-0000-000000000002": "Lab viewers"}
```

With Entra the groups of `access` are object ids. A name given here is shown in their place in the table **Access**, with the id as its title. **It is never compared and gives
no role**, and only global admins get it. At most 200 groups, and 200 characters for each name; control characters are taken out. Two groups can have the same name.
A change counts after `docker compose up -d --force-recreate overvisor-api`. An older version does not start with this key.

### `backup_servers`

Without it the console knows only what Proxmox VE says about backups. With it the API also reads Proxmox Backup Server (PBS): which
copies of every guest's backups exist, whether each is current, and how the verify, prune, sync and garbage collection jobs
ended. It only reads. PBS must be version 3.3 or newer.

It needs `OVERVISOR_PBS_SECRETS_DIR` in `.env` too: that directory on the host is `/run/secrets/pbs` in the container, where `cert` and `token_file`
point. `docs/DEPLOY.md` §21 has the steps. A version from before backup servers refuses this key, also with an empty list.

```json
"backup_servers": [
  {
    "id": "pbs-a",
    "name": "Backup server A",
    "endpoint": "https://10.20.0.44:8007",
    "tls_name": "pbs-a.acme.example",
    "cert": "/run/secrets/pbs/pbs-a/cert.pem",
    "token_id": "overvisor@pbs!console",
    "token_file": "/run/secrets/pbs/pbs-a/token",
    "addresses": ["10.30.0.44"],
    "labels": { "copy-s3": "Offsite" }
  }
]
```

| Key | Required | Meaning |
|---|---|---|
| `id` | yes | a small letter, then small letters, digits and `-` |
| `name` | yes | the name to show |
| `endpoint` | yes | the server's IP address and port, as the API reaches it. The port is 8007 if left out |
| `tls_name` | yes | a name that is in the server's certificate. A PBS certificate seldom has the IP address in it |
| `cert` | yes | path **in the container** of the server's own certificate, or of the CA that signed it. Nothing else is trusted |
| `token_id`, `token_file` | yes | the API token, and the path in the container of the file with its secret |
| `addresses` | | other addresses or names of the same server that your Proxmox storages, or the remotes of another PBS, use |
| `labels` | | a name to show for a datastore |

A storage of a cluster belongs to a server when its `server` is the endpoint's address or one of `addresses`, and its port is the
endpoint's. Names are not looked up. If the page says that no storage is on a backup server, compare the `server` lines in the
cluster's `/etc/pve/storage.cfg` with `addresses`.

The user and the token both need the role `DatastoreAudit` on every datastore that your storages use, and on the source and the target of
every sync job. The API asks PBS for the token's rights. When `Datastore.Audit` is missing on a datastore that the token can see at
all, or that a storage uses, the whole server is shown as unknown and the reason names the datastore: PBS would hide jobs and backups without
saying so. The permission must propagate (PBS's default), or PBS hides the namespaces. A removable datastore that is not mounted needs no
right, unless a storage or a sync job uses it. Two things the API cannot find out, because PBS tells the token nothing about them: a sync job whose other
datastore the token has no right to at all, and one whose remote it may not see (`RemoteAudit` on `/remote/<name>`).

If `errors` says that a sync job copies from a remote that is not known, add the address by which that remote is entered in PBS to the
`addresses` of the server it means.

The API does not start when the token file or the certificate is missing. When the server is down or refuses the token, only the
copies are unknown; the rest of the console works. List a second PBS too if it pulls from the first one or is pushed to:
the copies on it can be judged only if the API can read it.

## `clusters.json`

A list; the first cluster is the default one.

| Key | Required | Meaning |
|---|---|---|
| `id` | yes | as `OVERVISOR_CLUSTER_ID` |
| `name`, `site` | | as above |
| `endpoints` | yes | list of the nodes' addresses |
| `ca` | yes | path of the CA file **in the container**: `/run/secrets/pve/<id>/pve-root-ca.pem` |
| `read_token_id`, `read_token_file` | yes | `overvisor@pve!console`, `/run/secrets/pve/<id>/token` |
| `ops_token_id`, `ops_token_file` | | the write token, `/run/secrets/pve/<id>/ops-token`. Without them the cluster is read-only and its backups cannot be listed. With `person_signin` they may be left out: see [`person_signin`](#person_signin) |
| `incoming_token_id`, `incoming_token_file` | | a third token, with which VMs of the other clusters are moved **into** this one: `overvisor-incoming@pve!move`, `/run/secrets/pve/<id>/incoming-token`. Both or neither; not the read or ops token. Without them no VM can be moved into this cluster. See below |
| `alerts_url` | | another Alertmanager for this cluster; `""` for none |
| `firewall_guard` | | what the lockout guards of the firewall, of the nodes' networks and of SDN must know. See below. Default: none, and firewalls are read only |
| `node_config` | | `true` or `false` (default): may admins change the network of the nodes? See below |
| `sdn_config` | | `true` or `false` (default): may admins change SDN's zones, VNets and subnets? See below |
| `person_signin`, `person_signin_hours` | | each person signs in to Proxmox as themselves. See below. Default: none |
| `access` | | the groups that may see and change this cluster. See below. Default: none, the two global groups decide |

The token scripts print a finished entry, without `firewall_guard`. `node_config` is in it only after a run with `--node-config`, `sdn_config` only after one with `--sdn-config`.

### `person_signin`

```json
"person_signin": "entra",
"person_signin_hours": 8
```

`person_signin` is the name of an OpenID realm in Proxmox; `person_signin_hours` is 1 to 12 (default 8). Setting it up: [INSTALL.md](INSTALL.md) "Each
person's own sign-in to Proxmox". Every change on that cluster is then made with the person's own account.

`ops_token_id` and `ops_token_file` may then be left out. Changes, backups and the VM console work under the person's name. Without the token, firewall
changes and SDN changes are refused. INSTALL.md "Take the shared token's rights away" says how to get there.

### `access`

```json
"access": {"view": ["<group>"], "admin": ["<group>"]}
```

The groups are named as the sign-in names them: with Entra their **Object ID** (capitals do not count), with another provider the group's name, compared
letter by letter.

| Person | Cluster without `access` | Cluster with `access` |
|---|---|---|
| in the global admin group | admin | admin |
| in the global view group only | viewer | nothing, unless a group of `access` says so |
| in a group of `access.view` or `access.admin` | as the global groups say | viewer or admin; in both: admin |

- **The sign-in does not change.** It lets in the two global groups only, so a member of a group of `access` must also be in one of them: normally the
  view group. Whoever must not be admin everywhere must not be in the global admin group.
- To say "everybody who signs in may look, and these may change", name the global view group in `view`.
- A person who has no role on a cluster gets the same answer as for a cluster that does not exist. Moving a VM needs admin on both clusters. Alerts that belong to
  no guest or node are shown only to people who see every cluster.
- Both keys, `view` and `admin`, each a list of 0 to 20 different names, with at least one group in all and no other key. With Entra each name is a GUID. It cannot
  be used with a list of e-mail addresses (`OVERVISOR_SIGNIN_EMAILS_DIR`). Anything else stops the API at start, and the log names the cluster and the key.
- A change of the file counts after `docker compose up -d --force-recreate overvisor-api`. A change of a person's groups counts with their next ID token
  (about 50 minutes, or after signing in again).
- The token scripts do not print this key. There is no page to edit it: groups are managed at the provider, the file by root on the host.

[SECURITY.md](SECURITY.md) "Roles per cluster" says what this protects.

### `incoming_token_id` and `incoming_token_file`

**The token leaves the API:** read "Moving a VM to another cluster" in [SECURITY.md](SECURITY.md) first. On the cluster that VMs may move into, run

```bash
scripts/overvisor-token.sh incoming --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host deploy@dockerhost --storage local-lvm
```

with a `--storage` for every storage that disks may go to, and a `--zone` for every SDN zone whose VNets the cards may use. It prints the two lines. For the default cluster add `--default-cluster`, as for `ops`: its file is then
`/run/secrets/pve/incoming-token`.

A move needs both clusters in `clusters.json`, the write token on the cluster that the VM is in, the target node's address in the target's `endpoints`, and a connection from the VM's node to that address and port.

A version from before these two keys does not start with them: take them out before you go back.

### `firewall_guard`

Without it nobody can change a firewall in Overvisor; only turning the cluster's firewall off is possible. There is no such setting in `.env`: a
cluster that is set up there has to move to `clusters.json` first (`docs/DEPLOY.md` §18).

```json
"firewall_guard": {
  "console_sources": ["10.20.0.50"],
  "admin_sources": ["10.20.9.0/24"],
  "console_guest": 104
}
```

| Key | Allowed values | Default | Meaning |
|---|---|---|---|
| `console_sources` | list of 1 to 16 addresses or networks | none | the address the nodes see Overvisor under, **and** the addresses of the machine it runs on if they differ |
| `admin_sources` | the same | none | from where admins reach the nodes on ports 8006 and 22 |
| `console_guest` | the number of a guest (100 to 999999999), or `"outside"` | none | the guest of this cluster that Overvisor runs on; `"outside"`: on none of them |

Addresses are IPv4 or IPv6, never names. A network starts at its first address, like `10.20.9.0/24`. An unknown key, an empty object or any other
value stops the start.

| What an admin can change | Needs |
|---|---|
| the firewall of a guest; security groups, aliases and IP sets of the cluster that only guests use | `console_sources` |
| the cluster's rules, its input policy, turning its firewall on; and every group, alias or IP set that a rule of the cluster or a node, or Proxmox itself, uses | all three keys |
| turning the cluster's firewall off | none of them |
| the network of a node, with `node_config` | `console_sources` and `admin_sources`; `console_guest` when Overvisor runs on a guest of the cluster. See `node_config` |
| SDN, with `sdn_config` | for a subnet with a gateway in a Simple zone `console_sources` and `admin_sources`; `console_guest` when Overvisor runs on a guest of the cluster. See `sdn_config` |

All of it needs the write token too. With `person_signin` the token is only for the undo, and the person's account makes the change.

**`console_guest`** also lets running VMs be changed whose addresses cannot be read (no guest agent). It does not do so for containers: they need no
agent, so a running container whose addresses cannot be read is always refused. If no guest has the number, or that guest is stopped or paused, is a
template or its status cannot be read, no firewall of the cluster can be changed, no network of a node, and nothing of SDN. For a container that includes the time a task holds it: once it gave
no answer, it is not asked again until its task has ended, a long backup included. **A wrong number of a running guest, or a wrong `"outside"`, is
noticed only if the guest Overvisor really runs on reports one of its addresses; otherwise its firewall can be changed.** Correct it when Overvisor
moves, and restart the API.

**`endpoints` counts here as well.** For a change of what reaches the nodes, each must be an address that a node really has, not one behind NAT. After
the change every one of them is asked for 30 seconds: a node that reboots in that time makes Overvisor take the change back. While one does not
answer, such a change is refused, unless the cluster's firewall is off and stays off.

### `node_config`

```json
"node_config": true
```

With `true`, admins can make, change and delete Linux VLANs, bridges and bonds of the nodes, change the MTU, start and comment of a network card, and apply that. Left out or `false`: the tab **Nodes** only
shows. Any other value stops the start. It exists only in `clusters.json`: a cluster that is set up in `.env` has to move there first (`docs/DEPLOY.md` §18).

**There is no automatic way back from an apply.** Read "Changing the network of a node" in [SECURITY.md](SECURITY.md) before you turn it on.

| It needs | Without it |
|---|---|
| `ops_token_id` and `ops_token_file` (not with `person_signin`) | the API does not start |
| the role `OvervisorNode` for that token: `scripts/overvisor-token.sh ops --node-config` with your usual options. It allows more on a node than the network ([PVE-PRIVILEGES.md](PVE-PRIVILEGES.md)) | the menus are there, and the first change is refused with that command |
| `console_sources` **and** `admin_sources` in `firewall_guard` | no interface that has an address, or that carries one with an address, can be changed or deleted, and no new address can be set: Overvisor cannot tell whether it is the way to itself or to an admin |
| `console_guest`, when Overvisor runs on a guest of this cluster | nothing protects the bridge that this guest is on. Overvisor only warns that it does not know its own guest |
| in `endpoints` the address of at least one node, better of several | an apply is refused when no endpoint is an address of a node. Through a second one Overvisor still learns something when the first is cut off |

Name `admin_sources` as narrowly as you can: an interface whose subnet overlaps one of these networks cannot be changed here. The text of the refusal names the entry.

### `sdn_config`

```json
"sdn_config": true
```

With `true`, admins can make, change and delete zones of the types Simple, VLAN, QinQ and VXLAN, their VNets and subnets, apply that, and throw away what waits. Left out or `false`: the tab **SDN** only shows. Any other
value stops the start. It exists only in `clusters.json`, like `node_config`, and the two do not depend on each other. EVPN zones, fabrics, controllers, route maps, external IPAM and DNS are never changed here.

**An apply loads the network of every node at the same time, and there is no automatic way back.** Read "Changing SDN" in [SECURITY.md](SECURITY.md) before you turn it on.

| It needs | Without it |
|---|---|
| `ops_token_id` and `ops_token_file` (with `person_signin`: only for releasing SDN's lock) | the API does not start; with `person_signin`, SDN changes are refused |
| the role `OvervisorSdn` for that token: `scripts/overvisor-token.sh ops --sdn-config` with your usual options. It allows all of SDN, not only what Overvisor offers ([PVE-PRIVILEGES.md](PVE-PRIVILEGES.md)) | the menus are there, and the first change is refused with that command |
| `console_sources` **and** `admin_sources` in `firewall_guard` | no subnet of a Simple zone can get a gateway: that becomes an address of every node of the zone, and Overvisor cannot tell whether it cuts off itself or an admin |
| `console_guest`, when Overvisor runs on a guest of this cluster | nothing protects the VNet or the VLAN that this guest is on. Overvisor only warns, when guests are on what changes, that it does not know its own |
| in `endpoints` the address of at least one node, better of several | an apply is refused when a node answers through none of them. With several, Overvisor still learns something when one node is cut off |

While a zone names a bridge that a node does not have, changes of other zones that have VNets there, and of running VNets in VLAN, QinQ and VXLAN zones, are refused. Repair or delete that zone first.
