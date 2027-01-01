# Security

## Reporting a problem

Please report a security problem privately, with
[GitHub's private vulnerability reporting](https://github.com/kenning-digital-studios/overvisor/security/advisories/new)
(the repository's **Security** tab, **Report a vulnerability**). Do not open a public issue. Say which version you use (it is in the console's footer) and how to
reproduce it.

Only the newest version gets fixes.

## What is protected

Overvisor holds a token that can start, stop, change and delete virtual machines. The aims are, in this order:

1. nobody changes anything without being a signed-in member of the admin group;
2. the tokens never leave the API container, with one exception that you have to set up: "Moving a VM to another cluster" below;
3. a mistake or a break-in reaches no further than it must;
4. every change can be traced to a person.

## Threats and answers

| Threat | Answer |
|---|---|
| Somebody without an account | Every request except `/healthz` needs a session of the sign-in provider. The API checks the signed ID token again on each request |
| A signed-in person without the right | Reading needs the viewer group and changing needs the admin group, per cluster where `access` says so ("Roles per cluster" below). The API decides; hidden buttons are only a convenience |
| Another web site using an admin's session | A change needs our `Origin` and a header that a foreign site cannot send. The cookie is `SameSite=Lax` and `HttpOnly` |
| A stolen session | It ends after 12 hours; the ID token lives about an hour and is renewed by the provider. Removing a person from the group takes effect with the next token; from the list of addresses, with the next request. If you turn it on, risky changes also need a sign-in from the last 10 minutes ("A fresh sign-in before risky changes" below) |
| Manipulated input | Every route has a strict format; unknown fields, control characters and invisible characters are refused. The API builds Proxmox's parameters itself, so a value cannot add an option |
| A break-in into the web container | It has no token. Its nginx may only call the API, which still demands a valid ID token |
| A break-in into the API container | The attacker has all its tokens: see "What remains" |
| A false Proxmox server | Certificates are checked against the cluster's own CA, always |
| A false backup server | Its certificate is checked against the one file you gave for it, and for the name you gave, before the token is sent. Always |
| Secrets in logs | Tokens and passwords are never logged. A cloud-init password is write-only: it is sent to Proxmox and never shown again |
| Two people changing one VM | The change carries the digest of what the person saw; if the VM has changed, it is refused |
| A flood of changes | 30 a minute per person |

## What the sign-in trusts

oauth2-proxy signs people in and keeps the session. The API trusts none of that: it checks the provider's signed ID token on every request.

| | Entra | another OpenID Connect provider |
|---|---|---|
| **Signature** | RS256, with the tenant's published keys | RS256, PS256 or ES256, with the keys its discovery document names. The key's type decides, not the token. Never a shared secret or "none" |
| **Issuer** | one tenant | exactly `OVERVISOR_OIDC_ISSUER`; https only, no redirects, limited size and time |
| **Token for us** | audience and, with several audiences, the authorized party | the same, and stricter: an authorized party, when named, is always this application |
| **Who a person is** | `oid` | `sub`, which means something only together with the issuer. The audit log records both |
| **Who may do what** | two groups, by object id | two groups, by exact name; or a list of e-mail addresses |
| **E-mail address** | only its domain is checked, by oauth2-proxy, as a second barrier. The groups decide | with groups it decides nothing. With the list it decides everything, see below |

"Everyone who can sign in" is not possible with either kind: without groups or a list nothing starts.

**With a list of addresses** an address counts only if the token says `email_verified: true` (Google may write it as text). Otherwise somebody
could type an admin's address into their own account at the provider and become that admin. A token that says `false` is always refused.
Some providers never send the claim. `OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED=yes` accepts those, and is safe only where an
administrator, not the person, sets the addresses. It is refused for Microsoft. No other claim replaces a missing address,
because people can often choose their user name.

**Google** vouches for today's holder of an address only with `gmail.com` addresses and accounts of a Google Workspace. For any other address the claim
stays `true` when the mailbox goes to somebody else, so the person who had it before may still get in. List only addresses of these two kinds.

So with a list, `email_verified` is all that stands between a person who can edit their own address and the admin role, and a provider that
always writes `true` defeats it. `docs/INSTALL.md` step 3b says for each provider how the claim is made and what must be switched off. The
list also does not remember the person behind an address: an address given to somebody new brings its role along. **Groups are the safer
choice wherever the provider has them.**

The API reads the list for every request, so taking somebody off it, or making an admin a viewer, counts at once. A list with a mistake lets
nobody in. A VM console that is already open is not cut off.

**Names** can be chosen by people at many providers. So the activity page, the tasks and the CSV show the provider's id next to the name (not
with Entra), and an address that is not verified is never shown as a name.

**Signing out** also ends the provider's session when it has an address for that. The API sends people there, with their ID token, and only to
the address in the provider's discovery document. oauth2-proxy may send nobody to another host: it would write the ID token into any
such link, also one that somebody else made. So do not set `OAUTH2_PROXY_WHITELIST_DOMAINS`. Without a valid token, or when the API is down,
it ends our own session only. A link on any other site can sign a person out, here and at the provider: a nuisance that leaks nothing, and we accept it.

**Withdrawn keys**: what the provider no longer publishes is no longer trusted, at the latest an hour later.

**Group names** are weaker than Entra's ids: whoever may create or rename groups at the provider can make an admin group.

## A person's own sign-in to Proxmox

Only on a cluster with `person_signin` ([INSTALL.md](INSTALL.md)). There **every change is made with the person's own ticket**: Proxmox checks that
person's rights and writes their name in its task log. Without a good ticket the change is not sent. A cluster without the setting makes its changes with
Overvisor's own write token.

**This protects against a stolen write token only after you cut its rights down** ([INSTALL.md](INSTALL.md) "Take the shared token's rights away"). Until
then the token keeps what it had, and whoever steals it can use all of it directly in Proxmox. "What a stolen write token can do" below compares.

| What | Where | How long |
|---|---|---|
| the person's Proxmox ticket and its CSRF token | the API's memory only: never in the browser, a file, a log, the audit log or an error | until `person_signin_hours` after the sign-in (8, at most 12) |
| a sign-in under way | the same | 5 minutes, used once |
| the realm's client secret | `/etc/pve/domains.cfg` on every node, readable for root and the web service (`www-data`) | until you replace it |
| the user in Proxmox | `user.cfg`, made at the first sign-in | until you delete it |

**What ends it:** signing out of Overvisor, **Sign out of Proxmox**, losing the role on the cluster, other groups in the ID token, Proxmox refusing the
ticket, the hours above, a change of the cluster's settings and a restart of the API. After one hour it is renewed when it is used, and while a job of that
person runs, so a job can keep it until the hours above are over, with nobody there.
Forgetting a ticket does not cancel it in Proxmox: a ticket is good for 2 hours from when it was made.

- **The API keeps a ticket only for the person who signed in**: the user in Proxmox's answer must be that person's sign-in name. It never uses another
  person's ticket, and never a token in place of a ticket for a person's change.
- **A stolen ticket** can do in Proxmox all that the person can, from anywhere that reaches port 8006, and it can get itself a new ticket again and again,
  without the provider. A renewed ticket does not end the old one. So after a theft: **disable the user in Proxmox**
  (`pveum user modify '<sign-in name>@<realm>' --enable 0`), which stops every ticket of that user at once, **wait 2 hours**, and only then enable it
  (`--enable 1`). Enabled earlier, every ticket younger than 2 hours works again.
- **Removing somebody at the provider** stops new sign-ins, not a ticket that exists. Disable the user in Proxmox too. A change of groups reaches Proxmox at
  the next sign-in.
- **Whoever controls the API container** can also use the tickets it holds, besides its tokens.
- **The redirect address is Overvisor's only.** The nodes' addresses are not registered, so nobody signs in to Proxmox's own page with this application.
  Whoever may change the application at the provider can change that.
- **One Proxmox account, one person.** The first person (issuer and id at the provider) who signs in as a user of Proxmox on a cluster is kept in Overvisor's
  state. Another id with the same user name is refused: "This Proxmox account belongs to another sign-in". If the file cannot be read, everybody is refused.
  To clear it, see "A Proxmox account that goes to somebody else" below. The provider must still give each name to one person only ([INSTALL.md](INSTALL.md)).
- **A single guest where the person has `NoAccess` is not seen**: Proxmox leaves it out of its answer about rights, so "Guests" can say "Full" although that
  guest is closed to them. The same holds for a single node, storage, bridge or device. Proxmox itself still refuses.
- **`/me` tells every signed-in person that some cluster has this setting** (it names the API's sign-out address), also a person without a role on that
  cluster; it does not say which one or how many.
- **The callback's address holds `code` and `state`.** The API logs neither, and the access log of the console's nginx has that line without them. The host's nginx
  (or another reverse proxy) and oauth2-proxy still log both, and the console's nginx does in its error log when the API does not answer. The API takes a
  state only once, within 5 minutes.
- **Proxmox's own logs** name the person; the address is Overvisor's, not theirs. A change that is no task is only in `/var/log/pveproxy/access.log`.
  Overvisor's audit log is the full one, and its lines of such a change also have `pve_user`.
- **A disabled button is a help, not a guard.** The page asks which privileges the person has on a guest, storage or node, with that person's own ticket, and the API keeps the
  answer for at most a minute, for that sign-in alone. When it is not known, the button stays enabled.
- **Proxmox decides what a person may do**, after Overvisor's own role check. A person who loses rights in the middle of a job gets a failed step.
- **An open console** stays open when the ticket ends. It ends no later than it did before.
- **`root@pam` is the way in when the provider is down** and is outside all of this. Protect it with a second factor.

### What still uses the write token

On a cluster with `person_signin` the API sends the write token only for this fixed list. The API checks it, by method and path, where it puts the token on.
It makes one read there, about itself: directly before a change of the cluster's firewall or of SDN, Overvisor asks Proxmox with the token which rights
that token has. This proves its secret and its right together. If the answer fails or the right is missing, the change is refused. The answer is not kept.

| What | Why not the person's ticket |
|---|---|
| taking back a change that locked a node out: only of the cluster's firewall | it must work when the person is gone. The audit line names Overvisor, and "for <person>" where one started it |
| releasing SDN's lock | the same |
| reading its own rights, before such a change | only the token itself can show that its secret still works |

If the token stops working between that read and the undo, the undo fails: the page and the audit log say so, with the steps by hand.

Without `firewall_guard` and `sdn_config` it is never sent. The write token may be left out of such a cluster's entry. Then firewall changes and SDN changes
are refused, because nothing could take them back or release the lock. A token that is set but refused by Proxmox (deleted, or without rights) breaks nothing else.

Overvisor takes back nothing else by itself. A change of a node's network or of SDN that locked a node out is taken back by a person: see "By hand, on the
node's console" and "By hand, on the console of each node" below.

A move to another cluster also sends the **target's incoming token**, as before ("Moving a VM to another cluster" below). That is not the write token.

**The reads that the read token may not do** go with the person's ticket: the configuration inside a backup, the check before a migration, the check that
another cluster can be reached, and the list of backups. No ticket: the page asks for the sign-in.

### Which backups are shown

- **On a connected backup server** (`backup_servers`): read from that server, with its read-only token. No sign-in is needed **when
  every guest backup in that datastore and namespace belongs to the storage's own user** or its tokens. A single one of another owner, also of an unrelated
  guest, makes the whole storage one of the next kind. So give each cluster its own namespace, or change the owner of old backups.
- **Anywhere else** (a directory, another Proxmox Backup Server): read with the ticket of the person who looks, for that person only. Proxmox leaves out,
  without saying so, what an account may not see. So such a list counts as whole only with `VM.Backup` on `/vms` and everything below it, and
  `Datastore.AllocateSpace` on that storage. Otherwise the page says that not all is shown.
- A storage that was not read is named. Nothing is concluded from it: a guest is not called late because of it, and not called fine either. "Needs
  attention" reads the backup servers only, so it can say "unknown" for a cluster with other backup storages.

### What a stolen write token can do

With the rights that the token scripts give ([PVE-PRIVILEGES.md](PVE-PRIVILEGES.md)), whoever steals the token can use it directly in Proxmox:

| | What a stolen token can do |
|---|---|
| **before** you cut the rights down | start, stop, create, change and **delete** every guest; open their consoles; **delete backups**; restart and shut down nodes; change the firewall; and more with `OvervisorNode` and `OvervisorSdn` |
| **after**, without firewall or SDN changes | nothing. There is no token, or one without any right |
| **after**, with firewall changes | what `Sys.Modify` on `/` allows: see below. It can not touch a guest, a console or a single backup |
| **after**, with `sdn_config` | also all of SDN, which alone is enough to cut off every node ([PVE-PRIVILEGES.md](PVE-PRIVILEGES.md)) |

**`Sys.Modify` on `/` is much more than the undo needs.** Proxmox has no smaller privilege for the cluster's firewall. From Proxmox's list of its API, the
same privilege also allows:

- cluster options (datacenter options);
- metric servers, so cluster data can be sent somewhere else;
- backup jobs: create, change and delete them;
- node settings (description, wake-on-LAN, ACME domains), ACME plugins and node maintenance;
- **disks of the nodes: initialise a disk, and create or destroy ZFS, LVM and directory storage**;
- **Ceph: its services, OSDs, file systems and pools. Destroying a pool destroys the disks of the guests on it**;
- the whole firewall of the cluster, without the lockout guard.

Notification targets (mail, Gotify, webhooks) also need `Mapping.Modify` on `/mapping/notifications`. The token does not get that.

If you do not change firewalls from Overvisor, do not keep this right.

### Jobs that wait

A job keeps who started it, never the ticket. Each step asks for the ticket when it needs it. Without one (it ended, or the person signed out)
the step shows "Waits until <person> signs in to Proxmox". It goes on by itself after that same person signs in again, and fails after 1 hour. **Stop**
works while it waits. What Proxmox already runs goes on in Proxmox. A restart of the API ends a waiting job as "interrupted". A move
between two clusters needs the sign-in on the source only: what happens on the target is done with the target's incoming token.

While a step waits, its VM can be deleted and its number given to another one. So after every wait Overvisor reads again which guest has the number. If it is
another one, or gone, or cannot be read, the step fails with "VM <n> is not the one this job made any more: nothing was changed", and the job ends there.

### A Proxmox account that goes to somebody else

This is needed when a user name is given to a new person, or when the application at the provider was replaced and the ids changed. First make sure that the
new person should have the old account and its rights. Overvisor keeps this in `pve-accounts.json`, by cluster and account. On the Docker host, with your
cluster's id and the account's name:

```bash
cd /opt/overvisor && docker compose stop overvisor-api
sudo python3 - acme-lab admin@acme.example@entra <<'EOF'
import json, sys
file = "/var/lib/overvisor/state/pve-accounts.json"
with open(file, "r+") as f:
    all = json.load(f)
    print("taken out:", all[sys.argv[1]].pop(sys.argv[2]))
    f.seek(0); json.dump(all, f); f.truncate()
EOF
docker compose start overvisor-api
```

## A fresh sign-in before risky changes

Optional, for all clusters (`OVERVISOR_STEP_UP`, [INSTALL.md](INSTALL.md)). Before a risky change the API wants a sign-in at the provider from the last 10 minutes.
**The proof is the provider's signed ID token**, never what the browser says: a person can change the address that asks for a new sign-in, but cannot forge `auth_time`, the time in the token.

**Which changes:** deleting a VM, container, disk, snapshot or file on a storage; restore and rollback; a move to another cluster; every change of a firewall, of a node's network and of SDN;
and, for a guest's network card, adding or removing it, throwing away its pending change, or changing its firewall switch, bridge, VLAN tag or trunks.
The rest of a guest's hardware does not ask (memory, cores, disks, a card's MAC address, rate limit or link). If the card as it is now cannot be read, the API asks.
**Never** for keeping, taking back or discarding a change, or for releasing SDN's lock: a sign-in must not stand between you and a node that was cut off. Plans and checks do not ask. A job asks once, at its start.

**What is checked:** all that is checked for every request ("What the sign-in trusts" above), and also: the token was made for this one sign-in (`nonce`), it is the same person at the same provider,
and `auth_time` is not older than 10 minutes. With `acrs` it must also name the authentication context you set. A missing claim is a refusal.

| It protects from | It does not protect from |
|---|---|
| a stolen session, used in another browser | somebody who uses **the same browser** within the 10 minutes |
| a screen left open, after the 10 minutes | a browser that fills in the password by itself, or a key left in the computer |
| a provider that lets people through silently: the old time in the token is refused | malware on the person's computer, and a person who is watched or talked into signing in |
| | **Proxmox's own page**, and a stolen token or Proxmox ticket used there |
| | all changes that are not on the list: stop a guest, change its hardware other than a card's network, open its console |
| | somebody who controls the API container, or the provider |

- **How long:** until 10 minutes after the sign-in at the provider, for this person in this browser. The browser holds a random value in a cookie that scripts cannot read; the API holds only its hash, in memory.
  It ends earlier with a sign-out, other groups or another role, and a restart of the API. An older session of the same person, from before a change of groups, does not end it and cannot use it.
- **Nothing of the provider is kept:** no token is stored, logged or sent to the browser. `code` and `state` are in the callback's address, which your reverse proxy and oauth2-proxy may log; the app's nginx does not, in either of its logs. Both can be used only once, within 5 minutes, and only in the
  browser that began; the code also needs the client secret and a value that only the API has.
- **The API now holds the sign-in application's client secret**, which only oauth2-proxy had before. Whoever gets it can pose as Overvisor to the provider. That alone signs nobody in. It can do more if the application has rights of its own there, so give it
  none (Entra: no *application* permissions). After a break-in into the API container, renew this secret too, in both places ([INSTALL.md](INSTALL.md)).
- **A wrong setting closes, it does not open:** the risky changes are refused with the reason, and all else works. When the provider is down they are refused too. Somebody with access to the Docker host can switch the check off.
- **The audit log** has two lines for each fresh sign-in (who, which kind, when they signed in), and each risky change has `fresh_at`. If the line cannot be written, the sign-in does not count.
- **With `acrs`, the rule at Entra is the protection.** Microsoft can issue the claim also when no policy protects the context. Then `acrs` proves nothing more than a recent sign-in. The same holds for people who are left out of the rule, such as
  emergency accounts. Overvisor cannot see whether there is a rule. Whoever may change Conditional Access can take it away.
- **The way with Entra ID P1 was not tried against a real tenant.** It follows Microsoft's documentation, which leaves some points open: INSTALL.md "What Microsoft's pages do not say".

## Roles per cluster

By default the two global groups decide for every cluster. A cluster with `access` in `clusters.json` ([CONFIG.md](CONFIG.md)) is seen and changed only by the
groups it names and by the global admin group.

**What it protects.** The API decides this on every request and on the console's websocket, not the page. To a person without a role, such a cluster answers like one
that does not exist, without asking Proxmox. It is left out of the list of clusters and of the other clusters' texts, and it cannot be the target of a move. No
signed-in person can give themselves more: the groups are managed at the provider, the file by root on the host.

**What it does not do:**

- **It is no separation between people on ONE cluster.** Everyone who may look at a cluster sees all of its guests, notes, firewall rules and networks, and every
  admin of it can change all of them. There are no roles for single guests or pools.
- **The global admin group is admin everywhere**, and so is whoever controls the sign-in provider, the Docker host or the API container. The tokens of all
  clusters are in one container.
- **A moved VM shows where it went.** Who sees a cluster sees the name of the cluster a VM was moved to, the node and the number: in the job, on the VM, in the audit
  log and in Proxmox's own task log.
- **Names are how alerts are sorted.** An alert goes to a cluster by the name of the guest or node in it. Two clusters with a node or guest of the same name can
  show each other's alerts about it. Alerts that match no guest or node are shown only to people who see every cluster.
- **What two clusters share, both show.** The content of a storage that both use is listed in both, as Proxmox does. Two clusters that write into the same namespace
  of a backup server cannot be told apart there: a guest of the hidden one can appear under the deleted guests, with its number and times. Give each cluster its own namespace.
  The name of a backup server that cannot be read is shown on every cluster.
- **A change of groups is not immediate**: it counts with the next ID token, about 50 minutes at most. A console that is open stays open.
- **It is only there while this version runs.** An older one does not start with `access`, and taking the key out opens the cluster to every viewer
  ([UPGRADING.md](UPGRADING.md)).

With Entra, a person who is in too many groups for the token has no role at all, see [DEPLOY.md](DEPLOY.md) §1.

## Needs attention: who sees what

The list on the Clusters page gathers what the pages of each cluster show. It needs a sign-in, and viewers and admins of a cluster see the same rows.

- **A cluster on which you have no role is not in it** and is not mentioned: no row, no "checked" line, no part of a number. Your answer does not ask it and
  does not wait for it. The API decides this, not the page.
- **No cluster waits for another.** The backups and updates are read in the background, each cluster on its own, and only when somebody with a role there looks. A cluster
  you do not see does not make yours later.
- **Alerts that match no guest and no node** are only for people who see every cluster, as everywhere else. The others are told that these are left out,
  and never get the green mark. An alert that comes from a host of your cluster but names a node or a guest that is not in it is shown to them without its text and those names, here, on the
  cards, on the cluster's page and in `GET /api/v1/alerts`.
- **The limits of "Roles per cluster" hold here too:** alerts are sorted by the names of guests and nodes, and what two clusters share (a storage, a namespace of a
  backup server) can show in the rows of both. The row of a move to a cluster you do not see does not name it; the job that the row opens does.
- **Not read is not fine.** A part that could not be read is shown as unknown with the reason, one that was last read too long ago as old. The green mark needs
  every part to be read or not set up (no Alertmanager address, no ops token for backups). Read the line under the table: what is not set up is not checked. With
  `person_signin` only backup servers are read for this list ("Which backups are shown" above).
- **Texts from Proxmox, Alertmanager and guests are untrusted.** They are shown as text only.

## What the API refuses

Whatever the person's rights, there is no route for:

- Proxmox users, groups, permissions, realms and API tokens;
- a shell on a node, and commands or files inside a guest;
- changing DNS, time, services or packages of a node;
- changing the network of a node, **unless you turn it on** for a cluster (`node_config`). Then admins can change Linux VLANs, bridges and bonds, and the MTU, start and comment of a network card. Never offered are a gateway, static routes,
  DHCP, Open vSwitch, and lines that run a command. See "Changing the network of a node" below;
- changing SDN, **unless you turn it on** for a cluster (`sdn_config`). Then admins can change zones of the types Simple, VLAN, QinQ and VXLAN, their VNets and subnets. EVPN zones, fabrics, controllers, route maps, DHCP, and external
  IPAM and DNS are never changed. See "Changing SDN" below;
- changing the firewall of a single node or a VNet, or what the cluster's firewall does with outgoing and forwarded traffic by default. Admins can change the firewall
  of a guest, and the cluster's security groups, aliases, IP sets, rules and input policy, and turn its firewall on and off. The lockout guard (below) refuses what
  could cut off a node or Overvisor. The firewall of a container that is only read (the last point here) is not changed either;
- raw host devices (`hostpci`, `usb` without a mapping) and `args` of a VM;
- creating a privileged container, and every option of one that is not named under "Containers" below;
- anything but reading a container that is privileged, has a hook script, a device, a raw `lxc.*` option, a bind or device mount, a feature
  other than `nesting`, or an option that Overvisor does not know.

It also refuses to delete a protected VM, and asks for the name to be typed before a deletion, a hard stop, a rollback
and other steps that lose data.

**Containers.** For any other container an admin can start, stop, snapshot, back up, move, clone, delete and restore it, open its
console, and change its HA settings, resources, networks, volumes, options and firewall. The rule above is checked on fresh data before each of these, and:

- **A snapshot or a backup cannot bring something forbidden in.** A rollback and a clone from a snapshot are judged by the config the snapshot
  holds, a restore by the config inside the backup. Every restored container is unprivileged. A backup of a privileged one is refused.
- **What such a config says stays in the API.** A refused restore names the options, never a value or a path. No text of it is in an answer,
  the audit log or a log, and when Proxmox refuses the restore, its message is replaced by a sentence of Overvisor.
- **A change of a container's configuration** sets a fixed list of options: name, tags, notes, start at boot, start order, protection; cores, CPU limit and units,
  memory, swap, DNS, time zone, console on or off and number of terminals, `nesting`; networks; the options, size and place of volumes. Proxmox lets the identity that makes the change set more, `env`,
  `entrypoint`, `cmode`, `ostype`, `arch` and `lock` among them: that list is the only thing that stops it, and it is checked again just before the call.
  - The rule above is applied to the container as it is **and as it would be after the change**. If either is not allowed, nothing is sent.
  - A volume is named by its place (`mp0`, `unused1`), never by its ID, a path or a device. A new one is a storage and a size.
  - A value that is built of parts (a network, a volume, the features) is put together by Overvisor, and no part can hold a comma or a line break, so none can bring a
    second option along. The notes can hold both; they are sent as one option of their own.
  - A change is refused when somebody else changed the configuration since the page was read, if the request says which configuration that was (its digest). For resources it has to. For
    the other changes it can; without it, the change is made to the configuration as it is now. A change between Overvisor's check and the call is always refused.
  - Detaching or deleting a volume and removing the last network need the typed name. While protection is on, no volume is changed.
  - Every other feature and every setting that Overvisor does not know stays as it is. A volume with its own ID mapping is shown and not changed.
  - `quota` is never set on a volume, only taken off: Proxmox accepts it, and then an unprivileged container does not start.
  - When Proxmox refuses a change, its message is replaced by a sentence of Overvisor, because it can repeat a value.
- **A new container is always unprivileged.** That is not a choice in the request but a constant, and it is checked again just before the call, because Proxmox would make a privileged one for
  Overvisor's token. It gets a name, a template, a root disk, CPU, memory, swap, one network, DNS, SSH keys, a password, `nesting`, start at boot, tags and a pool, and nothing else. It is created stopped. Overvisor then
  reads its configuration, and starts it or adds it to HA only if the rule above allows it.
  - The template must be on a storage of that node at that moment. A download takes a name from Proxmox's own list: there is no field for an address.
  - **The root password** is turned into a salted hash (SHA-512, 5000 rounds, the usual form of `/etc/shadow`) as the first step, and Proxmox gets only the hash. Neither the password nor the hash is in a log, the audit log (it says
    `password: set`), an error, the cache, a job or an answer. When Proxmox refuses the container, or its task fails, the message is replaced by a sentence of Overvisor, because it can repeat a value. The hash is as strong as the password:
    5000 rounds slow guessing down only a little. An SSH key is the better choice.
- **A container becomes a template** only when it is stopped, has no snapshots and HA is not told to run it, with its name typed. There is no way back.
- **A restore over an existing container** needs that container stopped, not protected, its name typed, and a backup of the same container
  (Proxmox VE 9.3 gives each guest an identity). A backup without an identity restores to a free ID only.
- **A container cannot move live.** Moving a running one shuts it down and starts it on the other node. The request has to say that this is
  accepted, else nothing is sent. That holds for:
  - a move of the container, by itself or through high availability (HA), also for the other containers that HA moves with it;
  - a move of a VM, from its own page or the HA page, when HA rules keep a running container with it;
  - every change of the HA settings after which HA would choose another node for a running container: creating, changing or deleting a rule (also one
    that names only VMs, when a container has to stay with one of them), adding a guest to HA, changing or removing it there, and arming HA. A change
    that moves no container asks nothing. A container that maintenance mode moved, and that something has kept from going back, counts as moving when the change frees it;
  - starting, stopping, shutting down or deleting a guest that HA manages, on its own page, when HA then moves a running container: one that has to stay with
    it, or that it kept away. The same goes for rolling such a guest back and starting it afterwards;
  - a rollback, which also stops it.

  Maintenance mode needs no such word: its plan says which containers restart.
- **A move that would fail after the shutdown is refused** when Overvisor can see it: a snapshot on a storage that cannot move it, a storage that
  the other node does not have, a directory or device of the node, or no answer about them. This holds for all of the moves above. Maintenance mode is not
  turned on while such a container runs under HA on the node, because Proxmox would keep it down until the end.
- **A VM is not deployed into an HA rule that places a container**, by name or through a keep-together rule. Adding it on the HA page asks as above.
- **While a task holds a container, Proxmox may not say whether it runs or which snapshots it has.** What depends on that is refused, and nothing is sent, also when HA
  would move the container along with another guest and the restart was accepted. Its page shows the rest and says what is missing and, when it is known, which task holds it.
- **Overvisor does not ask such a container again and again.** Each question about its state occupies one of the node's few API workers until the task ends, and some of them silence
  the node for all of its containers. So there is one open question for each container, and after one without an answer none until the task has ended;
  without a known task it is asked again after 10 s, or 60 s when the task list cannot be read. This holds for what Overvisor asks; another program with a token can still do it.
  The lockout guard of the firewall goes by this too: until such a container is asked again, its firewall is not changed, and if it is the one that `console_guest` names, no
  firewall of the cluster is.
- **What remains: HA also moves guests by itself, and then nobody is asked.** It does so after a failure, to balance the load, and **back to their node when
  maintenance mode ends**: a running container restarts a second time then. Overvisor judges a change by where the guests and nodes are at that moment, so:
  - it does not see a container that moves only because another guest has moved first, or later when an offline node that its rule prefers comes back;
  - it can refuse too much: for a new rule that keeps containers on different nodes together it counts each of them as moving, also the one that the others would come
    to. When that one cannot move, the rule is refused; move the others to its node first, then make the rule;
  - a rule that somebody else makes while a dialog is open is not named in the dialog. The request is checked again and refused when a container cannot move, but the
    restart that was accepted there counts for it too: it is a yes to the change, not to the names.
- **One last check** sits before every call to Proxmox: the path must be exactly the one that is sent. For a container there is a fixed list of calls and
  of the parameters each may have.

`docs/PVE-PRIVILEGES.md` lists what the write token could do in Proxmox if it were stolen. On a cluster with `person_signin` you can cut that down ("What a
stolen write token can do" above). `Permissions.Modify` and `User.Modify` are never among it.

## Files that are imported

An OVA, a disk image or a VM on an ESXi host can come from anywhere. Overvisor treats the file and everything in it as untrusted.

- **Overvisor does not open the file.** It does not unpack or parse it: it asks Proxmox for a description of it. Proxmox reads the file, so a flaw in how
  Proxmox reads it is not something Overvisor can stop. Keep Proxmox up to date, and take files only from a source you trust.
- **A file is named from Proxmox's own list.** The volume in a request must be in that storage's list at that moment.
- **From the description only known keys are passed on.** Each text is checked and cut, each number and choice checked; the rest is dropped. The page shows all of it as
  text only, never as HTML or a link. A warning that Overvisor does not know is shown as it is, as text.
- **Viewers see it.** Names of VMs, disks and files in a description can say more than you expect.
- **An ESXi host** is added in Proxmox, by root ([INSTALL.md](INSTALL.md) "Connect an ESXi host"). Overvisor has no field for its address or password
  and never sees the password. It shows the host's address, not the user name, also to viewers. With `skip-cert-verification` Proxmox does not check the
  host's certificate, so somebody in between could pose as the host; the page says **Certificate not checked**.
- **Import from ESXi needs a permission that is off by default**: Datastore.Allocate on that one storage
  ([PVE-PRIVILEGES.md](PVE-PRIVILEGES.md) "Import from an ESXi host"). Take it back after the move.
- **Bringing a file in** is for admins and follows the rules for ISO images: a fixed form of name with `.ova`, `.qcow2`, `.raw` or `.vmdk`; a URL is https, with a
  public-looking host, and needs a checksum; a deletion needs the name typed.
- **An import never takes a disk path from the browser.** The request names the volume and the choices. The API reads the description again and takes the disks
  from there; if it differs from the one that was planned, nothing is sent. Where a disk is read from must begin with that volume and hold only characters that
  Proxmox allows, without `..` or a comma. Target and working storage and bridge must be on the node at that moment.
- **Only a fixed set of VM settings is sent.** A file cannot bring `args`, a host device or a hook script along, and the VM is not started.
- **What is on the disks is not checked.** An imported VM runs whatever it held before. Look at its network cards before you start it; if you do not trust it, give
  it a bridge that reaches nothing. New MAC addresses are the default.

## The lockout guard

A wrong firewall rule can cut off a node, the cluster or Overvisor. So every change of a firewall is judged first, on what Proxmox says at that moment. "Blocked" and
"cannot tell" are both a refusal, and there is no way to force it. `firewall_guard` in `clusters.json` tells the guard what it cannot find out
([CONFIG.md](CONFIG.md)); without it nothing but turning the cluster's firewall off is possible.

- **Every change** but turning the cluster's firewall off needs a cluster with quorum and all nodes online. It is refused for the guest that Overvisor runs on, and for a security group, alias or IP set
  which that guest uses.
- **A change of what reaches the nodes** is sent only if afterwards, on every node, all of these still get in: Overvisor and the other nodes on port 8006, the admins on ports 8006 and
  22, the other nodes on port 22, corosync on every link, storage that the nodes serve to each other, and migrations without encryption. Nothing that a node sends may be
  filtered, and if Overvisor runs on a guest of the cluster, that guest's own firewall must be off. The guard knows `pve-firewall` from 6.0.9 and `proxmox-firewall` from 1.2.7; older ones are refused once the cluster's firewall is on.
- **After such a change** Overvisor asks every address in `clusters.json` every 3 seconds for 30 seconds: does it answer, does the cluster have quorum, are the same nodes online? It also
  judges everything again, until it has once found all of it open. If one of the two fails twice in a row, it sends the exact opposite, once. The audit log
  shows that as the user `overvisor`.
- **Turning the cluster's firewall off** is possible whenever Proxmox accepts a change. It closes nothing, so it is neither judged nor checked afterwards.
- **While the cluster's firewall is off and stays off**, a change of its rules is judged and not checked afterwards, because no node loads it.

### What it does not promise

**It protects against mistakes, not against an attacker, and only as well as it is told.** It believes the addresses a running guest reports and what `firewall_guard`
says. If Overvisor moves or gets another address, change it there.

- **A running guest whose addresses cannot be read** is refused. For a VM, `console_guest` lifts that; for a container nothing does. If `console_guest` names the wrong running
  guest, or says `outside` wrongly, the firewall of Overvisor's own guest can be changed.
- **It does not know your reverse proxy or sign-in provider.** Closing the firewall of the guest they run on locks you out too. When a change leaves an
  ordinary guest without any new incoming connection, it only asks for a typed name, and not in every case.
- **It cannot see** rules that somebody made outside Proxmox's firewall, a static route on a node, addresses that Proxmox does not list (in `interfaces.d`, or moved between nodes by a service),
  shares mounted by hand, Ceph that no storage in Proxmox names, SDN tunnels between nodes, and services of your own such as monitoring, time, UPS or a quorum device. Write rules for
  these before you turn the firewall on: every node then drops what no rule allows.
- **It cannot try** SSH, the admins' addresses, or whether corosync gets in after a restart: its open connections go on, whatever the rules say. These rest on the
  judgement before the change alone.
- **It does not see** what somebody changes in Proxmox at the same moment in the file of a node or a guest, before the call; nor what is changed there later, after the check.
- **A node may be cut off until the check has noticed it and the change is taken back.** That is usually well under a minute. The check itself takes 30 seconds, and up to 60 more
  while it cannot be read whether everything is open; the nodes load a change up to 10 seconds after it is saved. What fails only after the check is not noticed.

**Nothing is taken back** when

- no address in `clusters.json` answers and has quorum. Proxmox takes no change then. Overvisor goes on trying for 30 minutes and then stops;
- not everything was open before the change, so that the opposite would close something;
- somebody has changed the same rules since, or another part of the cluster's firewall so that the opposite may close something;
- taking it back would not open what is closed;
- the API stood still for more than 10 minutes during the check;
- Proxmox refused the opposite, or did not answer to it: it is never sent twice;
- the audit log cannot be written.

The page **Network** says so, with the steps below for the change in question. It may be out of reach itself, so know them before.

### By hand, on the nodes' consoles

Use consoles that do not need the nodes' network.

1. On every node, stop its firewall: `systemctl stop pve-firewall proxmox-firewall`
2. Only if the cluster still has no quorum, on one node: `pvecm expected 1`
3. In Proxmox, Datacenter → Firewall, take the change back. After turning the firewall on: Options, set Firewall to No.
4. On every node, start its firewall again: `systemctl start pve-firewall proxmox-firewall`

If something was closed already before the last change, do not undo that change in step 3. Find the rule that stops the connection and correct it.

## Changing the network of a node

Off by default. It needs `node_config` in `clusters.json` ([CONFIG.md](CONFIG.md)) and a role of its own for the write token, because Proxmox's privilege for it allows more than the network
([PVE-PRIVILEGES.md](PVE-PRIVILEGES.md)). Without both, the networks are only shown.

**There is no automatic way back.** Proxmox has none, and Overvisor cannot reach a node that is cut off. So the guard says no whenever it cannot tell, and there is no way to force it. A change has two steps: it
is **staged**, which does nothing yet, and **applied**. The guard judges both, on what Proxmox says at that moment: what runs, what is staged, and what would be staged afterwards.

**Refused is**

- every change of an interface that carries management, corosync, storage, backup or SDN, or of which that cannot be told; also when only something below or above it does: the bridge on a card, the card below a bridge;
- every change of an interface whose subnet holds the gateway, another node, or an address of `console_sources` or `admin_sources`. If `clusters.json` does not name both, of every interface that has an address;
- a new address that is taken, or whose subnet would pull away traffic that the node needs, such as that to a DNS server of a node;
- a port or slave that is in use, and deleting what an interface, a guest, a template or an SDN zone uses;
- what takes the bridge, or the way out, from the guest that `console_guest` names;
- turning "VLAN aware" on or off while a running guest there has a VLAN;
- an interface with a line or a setting that Overvisor does not know, and a change after which Proxmox would write other interfaces differently too;
- every change and every apply while a node is offline, the cluster has no quorum, or something could not be read. Only throwing away what is staged stays possible.

**To apply**, the node's name is typed, and the difference must be exactly the one that was shown. All of it is judged, whoever staged it, and also what only comes up with it. It is refused
while an HA resource runs on the node or its HA service is still active, HA moves something, a guest migrates, something of SDN is staged, a change of the cluster's firewall is checked, or an apply of SDN is watched.

**After an apply** Overvisor asks the node itself, by its own address and through another node, where `clusters.json` has these. It says "Applied" only when the node has answered three times in a row and nothing is staged any more: Proxmox's own "OK" is not enough, because a node
that is cut off says it too. After 60 seconds without that it says "No answer", shows the steps for the console, and keeps asking. Until the node answers, no other network of the cluster is changed, and of the cluster's firewall
nothing but turning it off. An admin can end the waiting; that sends nothing to Proxmox and is in the audit log.

### What the network guard does not promise

- **Guests can lose their network.** The guard protects the nodes and Overvisor. For guests it mostly just warns, with their names.
- **Two people at the same moment.** Proxmox does not notice when two people change the same node. Overvisor compares before each write, but what somebody else stages between that look and the write is not
  seen. After staging it looks again and says so. Between the last look and an apply there is no such second look: what is staged in that moment is applied too, unjudged.
- **Up and down are as Proxmox last read the file.** So nothing is allowed because an interface is said to be down. But an interface that is said to be up and is not is not judged, and comes up with the apply.
- **Lines written by hand.** An apply loads the whole of `/etc/network/interfaces`, also lines that somebody wrote there and never loaded. Proxmox does not say that they were not loaded. What stands only in
  `/etc/network/interfaces.d` it does not list at all, and it does not say what a command in the file does.
- **Addresses set by hand** on the console are not seen. A card that belongs to nothing may carry one. It can be used only when every address that the node needs is found elsewhere:
  the node's own ones on an interface that Proxmox lists, and each storage, backup server and quorum device in the subnet of one or behind its gateway. Then there is only a warning. A server given by name, any iSCSI storage, and a storage without a named server, such as Ceph on the nodes, keep it refused.
- **Loops.** Overvisor cannot see where a card is plugged in. A second port in a bridge can make a loop that takes the whole network down. It warns.
- **It does not know** routes, multicast, Ceph's own networks, the servers for time, logs, metrics and sign-in, and services of your own that use an interface.
- **It believes `clusters.json`.** A wrong `console_guest` or an old address there protects the wrong thing.

### By hand, on the node's console

Overvisor shows these steps before the apply, with the lines of this change. It keeps them while the node does not answer and for a day after that, or until the next apply in the cluster. **Copy them to a place outside Overvisor before you apply**: Overvisor may be out of reach itself. Use a console that does not need the node's network. Proxmox does not keep the file from before.

1. Keep a copy of the new file: `cp /etc/network/interfaces /root/interfaces.new-state`
2. In `/etc/network/interfaces` take out the lines that Overvisor shows with a `+`, and put back those with a `-`, without the sign, in the same place.
3. Load it: `ifreload -a`
4. If Overvisor names an interface that came up too, take it down: `ifdown <interface>`
5. Does the gateway answer? `ping -c 3 <gateway>`
6. Is the node back in the cluster? `pvecm status`

## Changing SDN

Off by default. It needs `sdn_config` in `clusters.json` ([CONFIG.md](CONFIG.md)) and a role of its own for the write token, because Proxmox's privilege for it covers all of SDN ([PVE-PRIVILEGES.md](PVE-PRIVILEGES.md)).
Without both, SDN is only shown.

**An apply loads the network of every node, all at the same time, and there is no automatic way back.** Proxmox has none, and Overvisor cannot reach a node that is cut off. One wrong VNet can take every node off the network at once,
and Proxmox does not check for that. So here too the guard says no whenever it cannot tell, and there is no way to force it. A change is **staged** first, for the whole cluster, which does nothing yet. The guard judges it on
every node that the zone is on, and judges everything that waits once more before an apply, whoever staged it.

**Refused is**

- **a VLAN number that is taken.** For a VNet with VLAN 30 on `vmbr0` Proxmox puts the interface `vmbr0.30` into the VNet's bridge. If a node has its own address on `vmbr0.30`, for example for management, that address is gone after the apply,
  on every node at once, and the tasks end with "OK". So Overvisor refuses the number when a node of the zone has an interface with one of the names that Proxmox would use, or this VLAN on the bridge or on a card below it, when another VNet has the number on the same bridge,
  or when a running guest uses it on a bridge that is not VLAN aware. The same holds for the outer VLAN of a QinQ zone. VLAN 1 on a VLAN-aware bridge is refused too;
- a gateway of a subnet in a Simple zone, which becomes an address of every node of the zone, when it is taken, or when its subnet holds an address that a node needs or overlaps another one. If `clusters.json` does not name both `console_sources` and `admin_sources`, every new one;
- a change of what carries management, corosync, storage or backup, or of which that cannot be told;
- deleting a VNet, or taking its zone from a node, while a guest, a template or an interface of a node uses it; deleting one that a firewall rule, an alias or an IP set names; deleting a zone with VNets or a VNet with subnets;
- a zone whose bridge a node does not have, or with a larger MTU than the network below it takes;
- a change that gives a VLAN-aware bridge another VLAN protocol, which a QinQ zone can do;
- turning "VLAN aware" of a VNet on or off while a running guest there has a VLAN;
- what is on the way of the guest that `console_guest` names;
- everything in an EVPN zone, and a zone, VNet or subnet with a setting of which Overvisor does not know what it does on a node;
- every change and every apply while a node is offline, the cluster has no quorum, or something could not be read.

**To apply**, the cluster's id is typed. The dry run of every node has been shown, and each line of it must be explained by what waits. An apply is refused as well

- while a node has a staged change of its own network, which would go along;
- when one of the ways by which Overvisor asks the nodes has gone silent since the dialog was opened;
- while something waits that Overvisor does not show: a controller, a fabric, a route map or prefix list, or a setting of DHCP, DNS or IPAM; and in a cluster with an EVPN zone always;
- while an HA resource runs, or HA's service is active, on a node where something changes; while HA moves something, a guest migrates, another task loads a network, or a change of the cluster's firewall is checked.

**Throwing away** what waits also throws away what somebody else staged. It undoes nothing that was applied. It stays possible while a node is offline, but not while something waits of what Overvisor does not change.

**After an apply** Overvisor asks every node, by its own address and through another node, where `clusters.json` has these. It says "Applied" only when every node has answered three times in a row, nothing waits any more, and every zone that was good or new
works on every node that it is on: the "OK" of Proxmox's task is not enough. A zone that had an error before is named. After 60 seconds without an answer it says "No answer", with the nodes and the steps for each console, and keeps asking. Until all nodes answer,
no network of a node and nothing of SDN is changed, and of the cluster's firewall nothing but turning it off. An admin can end the waiting; that sends nothing to Proxmox and is in the audit log.

### Proxmox's lock on SDN

Proxmox lets one change SDN at a time. Overvisor takes this lock for each change, reads and judges everything again under it, and releases it. So what somebody else stages in between is refused by Proxmox. While a change runs, the token of the lock is in
`/var/lib/overvisor/state/sdn-lock-<cluster>.json`.

If the lock cannot be released, because a node or Proxmox does not answer, **nobody can change SDN, in Proxmox neither.** The tab **SDN** says so, and Overvisor tries again every 30 seconds, before its next change and when it starts. It never breaks a lock with force, for it may be somebody else's. If it stays,
make sure that nobody is changing SDN, then on the console of one node:

```bash
pvesh delete /cluster/sdn/lock --force 1
```

This takes away the lock and nothing else; what waits stays. If Overvisor stops in the moment between Proxmox's answer and its note, or that note is lost, it does not know the token. The next change is then refused, with this command.

### What the SDN guard does not promise

- **It sees what Proxmox lists.** An interface that stands only in another file of `/etc/network/interfaces.d`, or was made by hand on the console, is not listed. A VNet can take the VLAN of such an interface.
- **It does not know every address that a node needs.** It knows the nodes, corosync and its quorum device, storages, backup servers, gateways, the nodes' DNS servers, its own addresses and those of the admins. It does not know the servers for time, logs, metrics and
  sign-in, nor your own services. A subnet over one of them is allowed.
- **Guests can lose their network.** For guests whose VNet stays it only warns, with their names.
- **A node's own network can change in the last moment.** The lock holds for SDN, not for the nodes. Overvisor compares each node's network once more right before the apply; what somebody stages there after that goes along, unjudged.
- **"Applied" is no test of the VNets.** It means that the nodes answer and Proxmox calls the zones good. Whether a switch lets a VLAN through, and whether guests reach each other, nobody has tried. Loops over VXLAN are not looked for.
- **It believes `clusters.json`**, as for the network of a node.
- **The write token itself can do more** than Overvisor offers: see "What remains" below.

### By hand, on the console of each node

Overvisor shows these steps before the apply, for each node where something changes and with that node's own lines. It keeps them while a node does not answer and for a day after that, or until the next apply in the cluster. **Copy them to a place outside Overvisor before you apply**, best with "Copy the steps of every node".
Have a console at hand of every node that does not need its network. On each node that does not answer:

1. Keep a copy of the new file: `cp /etc/network/interfaces.d/sdn /root/sdn.new-state`
2. In `/etc/network/interfaces.d/sdn` take out the lines that Overvisor shows with a `+`, and put back those with a `-`, without the sign, in the paragraph that stands above them. Where the line with `iface` has a `+` itself, take out its whole paragraph.
3. Load it: `ifreload -a`
4. If Overvisor names an interface that came up too, take it down: `ifdown <interface>`
5. Does the gateway answer? `ping -c 3 <gateway>`
6. Is the node back in the cluster? `pvecm status`

Then, when every node is back, once for the cluster: **undo the change in Proxmox**, under Datacenter, SDN, and apply it there. Without it the next apply writes the file again. Overvisor may refuse to apply the undoing. Its own check of the apply ends with "Failed" and names the nodes that do not have what was applied: that is right after a repair by hand.

If a node does not answer for which there are no steps, the apply changed nothing in its file. It loaded its network again all the same, so look at it on its console.

## Moving a VM to another cluster

Off by default. A VM can be moved into a cluster only when its entry in `clusters.json` has `incoming_token_id` and `incoming_token_file` ([CONFIG.md](CONFIG.md)). Proxmox itself copies the VM, from its node to the target.

**This is the one token that leaves the API.** To start a move, the API sends the target cluster's incoming token to a node of the VM's cluster, inside that one request. Root on that node can read it, and another node of that cluster can pass the request on and see the token too. Proxmox does not
limit the token to this move or in time. Whoever has it can, on the target cluster:

- create guests;
- **delete any stopped guest**, also a protected one, because it can turn the protection off;
- change the settings of every guest: its hardware, disks, network cards and their firewall, and what cloud-init does at the next start;
- take space on the storages that the token was given.

It cannot start or stop a guest, open a console or take a backup. (A guest that it marks to start at boot starts when its node does.) The list of its privileges is in [PVE-PRIVILEGES.md](PVE-PRIVILEGES.md). So set it only for clusters that VMs may move into, and only from clusters
whose root users you trust with this. To take it away, on a node of the target: `pveum user token remove overvisor-incoming@pve move`, and take the two keys out of `clusters.json`.

- The token is in no log, audit line, error, job or state file of Overvisor, and the browser never gets it.
- The browser names a cluster, a node, a VM ID, storages and bridges. It never sends a host, an address, a fingerprint or a token. The text of a check can name the target node's address.
- The address is one of `clusters.json`. The API connects to it first and checks its certificate against that cluster's CA. The node that copies gets the fingerprint of that certificate. No verified certificate, no move.
- Only admins can move a VM. Deleting the original afterwards needs the VM's name typed, and is refused while protection is on.
- **Task logs.** When a move fails, Proxmox writes the VM's whole configuration into the task's log: the hash of the cloud-init password, the notes, the SSH keys. Overvisor hides it, in every task text that it shows. Proxmox's
  own log still holds it.
- **A kept original** is stopped and locked in the source cluster. Delete it only in the shell of the node that its page names: the other cluster's VM can have the same number.

## The backup server's token

`backup_servers` in `site.json` is optional. Its token needs the right to look at datastores, and no more: whoever steals such a token can
see which backups exist, how large they are and when they were made, but cannot read, change or delete one. The API's
client for backup servers can only send GET, and only to a short list of fixed paths (`api/app/pbs.py`). What it takes from the answers
is picked field by field. The browser gets the server's id, name and labels, its jobs and the state of the copies. It never gets the
address, the certificate's name, the token's name or a path.

The API asks the backup server what the token may do. Without `Datastore.Audit` on a datastore PBS does not refuse, it leaves things
out, so the console then shows that server as unknown and says why. The backup server's own error texts are not passed on, because they can hold names and addresses.

A server that refuses the token or does not answer is asked again after 30 seconds at the earliest.

## The audit log

`/var/lib/overvisor/audit/audit-<year>-<month>.jsonl`, and the same lines on the container's output. There are two lines per
change, "attempt" and "result", and for a change of what reaches the nodes a third between them, "checked", with the lockout guard's verdicts. They hold: time, person (name, the provider's stable id for them, and the provider), cluster, route, target, parameters without
secrets, the Proxmox task and the outcome. If the attempt cannot be written, the change does not happen. A change that Overvisor takes back by itself has the user `overvisor`.

The API can write these files and so could somebody who controls it. Send the container's output to a log server if you
need a copy that cannot be changed. Proxmox's own task log shows the same changes as `overvisor-ops@pve!console`, or, on a cluster with
`person_signin`, under the person's own name.

The log contains names of people. Decide how long you keep it; Overvisor never deletes it.

## What remains

- **The API container is the thing to protect.** Whoever controls it can do with the VMs what the write token can, and what the people whose tickets it holds can.
  With `person_signin`, cut the write token down, or it can do as much as before ("What a stolen write token can do" above). The points below about a stolen
  write token are about a token that still has its rights.
  Revoke the tokens on a Proxmox node: `pveum user token remove overvisor-ops@pve console` and `pveum user token
  remove overvisor@pve console`, and on a cluster that VMs may move into `pveum user token remove overvisor-incoming@pve move`. Their permissions stay behind; the **Check** under "Removing it" in `docs/INSTALL.md` finds and clears them.
- **Root on the Docker host**, and members of its `docker` group, can read the tokens.
- **Everyone who may look at a cluster can read its guests and settings** (every cluster, unless `access` limits it), also the notes of VMs, the comments of backup jobs, and the
  firewall: the rules, security groups, aliases and IP sets of the cluster, its nodes and its guests, with their comments. These can
  name the addresses the nodes are managed from, and they show what is open. Keep secrets out of notes and comments. Only admins can
  read the audit log.
- **They also see the networks of the nodes and SDN**: interfaces, addresses, comments, staged changes, which interface carries management, cluster, storage and backup traffic, and what applying SDN
  would change in a node's network and FRR files. Passwords and keys are cut out of these texts. Of a line that runs a command (`post-up` and
  others) only the command's name is shown, also when the line is switched off. Free text in a comment or a VNet's alias cannot be checked completely: keep passwords out of it.
- **Admins are trusted.** There is no second person who must approve a change.
- **A firewall can still lock you out**, and so can a node's network or SDN: see "What it does not promise", "What the network guard does not promise" and "What the SDN guard does not promise" above.
- **A stolen write token is not bound by the lockout guard.** It can change the firewall of the cluster and of every guest directly in Proxmox.
- **With the role `OvervisorNode` a stolen write token can do more on every node**: change and apply any network without the guard, and so cut the nodes off; stop system services; turn off a node's
  firewall; change DNS, `/etc/hosts`, the web certificate and the package repositories. The list is in [PVE-PRIVILEGES.md](PVE-PRIVILEGES.md). It gets no shell from it. Give the role only where you change networks from Overvisor.
- **With the role `OvervisorSdn` a stolen write token can change and apply all of SDN**, also EVPN, fabrics, controllers and the firewall of the VNets, without the guard. That alone is enough to cut off every node at the same moment. With both roles it can also put nodes into a fabric
  and set static routes. The lists are in [PVE-PRIVILEGES.md](PVE-PRIVILEGES.md).
- **A stolen write token is not bound by the rules for containers.** It holds VM.Allocate on `/vms` and Sys.Modify on `/`, and that is what
  Proxmox asks for to create a privileged container, whose root is root on the node in many respects. Overvisor's own route makes unprivileged ones only; the
  token used directly against Proxmox does not need one. Proxmox keeps hook scripts, devices, bind mounts and features other than `nesting`
  for root alone **only when a container is changed directly**. A restore or a clone made in Proxmox itself with this token brings such settings
  back: on a test cluster a restore brought back `keyctl`, `fuse` and a hook script, which runs on the node as root. So whoever has the token, and a
  backup or a container with such settings, can get them running. Overvisor refuses both.
- **A container's root console**: with `cmode` set to `shell`, the console of a container is a root shell without sign-in.
  Overvisor shows the console mode and cannot set it.
- **The write token has a few privileges on `/`** that high availability and maintenance mode need and that also allow
  datacenter options to be changed. Overvisor has a route for one of those options only.
- **The loopback port 8098** shows the app without sign-in, but no data.
- **The sign-in provider is trusted.** Whoever controls it, or an account in its admin group, is an admin here. Ask for a second factor
  there: Conditional Access with Entra ([INSTALL.md](INSTALL.md) "Passkeys with Entra ID P1"), 2-Step Verification with Google, passkeys or one-time codes with the others.
- **A guest's own console** is as open as the guest leaves it: Overvisor opens it for admins only.

## Advice for running it

- Keep it on an internal network or a VPN.
- Watch for new versions of Overvisor and deploy them: the base images are pinned, so newer ones come only with a new version.
  For operating system fixes in between, `docker compose build --no-cache`, then `docker compose up -d`.
- Start without a write token. Add it when you need it.
- Use `scripts/deploy.sh --check` now and then: it reports changed owners and modes of the secret files.
