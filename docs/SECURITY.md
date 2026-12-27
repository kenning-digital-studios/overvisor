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
2. the tokens never leave the API container;
3. a mistake or a break-in reaches no further than it must;
4. every change can be traced to a person.

## Threats and answers

| Threat | Answer |
|---|---|
| Somebody without an account | Every request except `/healthz` needs a session of the sign-in provider. The API checks the signed ID token again on each request |
| A signed-in person without the right | Reading needs the viewer group and changing needs the admin group. The API decides; hidden buttons are only a convenience |
| Another web site using an admin's session | A change needs our `Origin` and a header that a foreign site cannot send. The cookie is `SameSite=Lax` and `HttpOnly` |
| A stolen session | It ends after 12 hours; the ID token lives about an hour and is renewed by the provider. Removing a person from the group takes effect with the next token; from the list of addresses, with the next request |
| Manipulated input | Every route has a strict format; unknown fields, control characters and invisible characters are refused. The API builds Proxmox's parameters itself, so a value cannot add an option |
| A break-in into the web container | It has no token. Its nginx may only call the API, which still demands a valid ID token |
| A break-in into the API container | The attacker has both tokens: see "What remains" |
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

## What the API refuses

Whatever the person's rights, there is no route for:

- Proxmox users, groups, permissions, realms and API tokens;
- a shell on a node, and commands or files inside a guest;
- the network, firewall, DNS, time, services or packages of a node;
- raw host devices (`hostpci`, `usb` without a mapping) and `args` of a VM;
- creating a privileged container, and every option of one that is not named under "Containers" below;
- anything but reading a container that is privileged, has a hook script, a device, a raw `lxc.*` option, a bind or device mount, a feature
  other than `nesting`, or an option that Overvisor does not know.

It also refuses to delete a protected VM, and asks for the name to be typed before a deletion, a hard stop, a rollback
and other steps that lose data.

**Containers.** For any other container an admin can start, stop, snapshot, back up, move, clone, delete and restore it, open its
console, and change its HA settings, resources, networks, volumes and options. The rule above is checked on fresh data before each of these, and:

- **A snapshot or a backup cannot bring something forbidden in.** A rollback and a clone from a snapshot are judged by the config the snapshot
  holds, a restore by the config inside the backup. Every restored container is unprivileged. A backup of a privileged one is refused.
- **What such a config says stays in the API.** A refused restore names the options, never a value or a path. No text of it is in an answer,
  the audit log or a log, and when Proxmox refuses the restore, its message is replaced by a sentence of Overvisor.
- **A change of a container's configuration** sets a fixed list of options: name, tags, notes, start at boot, start order, protection; cores, CPU limit and units,
  memory, swap, DNS, time zone, console on or off and number of terminals, `nesting`; networks; the options, size and place of volumes. Proxmox lets Overvisor's token set more, `env`,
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
- **What remains: HA also moves guests by itself, and then nobody is asked.** It does so after a failure, to balance the load, and **back to their node when
  maintenance mode ends**: a running container restarts a second time then. Overvisor judges a change by where the guests and nodes are at that moment, so:
  - it does not see a container that moves only because another guest has moved first, or later when an offline node that its rule prefers comes back;
  - it can refuse too much: for a new rule that keeps containers on different nodes together it counts each of them as moving, also the one that the others would come
    to. When that one cannot move, the rule is refused; move the others to its node first, then make the rule;
  - a rule that somebody else makes while a dialog is open is not named in the dialog. The request is checked again and refused when a container cannot move, but the
    restart that was accepted there counts for it too: it is a yes to the change, not to the names.
- **One last check** sits before every call to Proxmox: the path must be exactly the one that is sent. For a container there is a fixed list of calls and
  of the parameters each may have.

`docs/PVE-PRIVILEGES.md` lists what the write token could do in Proxmox if it were stolen. `Permissions.Modify` and
`User.Modify` are not among it.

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
change, "attempt" and "result": time, person (name, the provider's stable id for them, and the provider), cluster, route, target, parameters without
secrets, the Proxmox task and the outcome. If the attempt cannot be written, the change does not happen.

The API can write these files and so could somebody who controls it. Send the container's output to a log server if you
need a copy that cannot be changed. Proxmox's own task log shows the same changes as `overvisor-ops@pve!console`.

The log contains names of people. Decide how long you keep it; Overvisor never deletes it.

## What remains

- **The API container is the thing to protect.** Whoever controls it can do with the VMs what the write token can.
  Revoke the tokens on a Proxmox node: `pveum user token remove overvisor-ops@pve console` and `pveum user token
  remove overvisor@pve console`. Their permissions stay behind; the **Check** under "Removing it" in `docs/INSTALL.md` finds and clears them.
- **Root on the Docker host**, and members of its `docker` group, can read the tokens.
- **Everyone who may look can read every cluster's guests and settings**, also the notes of VMs and the comments of backup jobs. Keep
  secrets out of them. Only admins can read the audit log.
- **Admins are trusted.** There is no second person who must approve a change.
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
  there: Conditional Access with Entra, 2-Step Verification with Google, passkeys or one-time codes with the others.
- **A guest's own console** is as open as the guest leaves it: Overvisor opens it for admins only.

## Advice for running it

- Keep it on an internal network or a VPN.
- Watch for new versions of Overvisor and deploy them: the base images are pinned, so newer ones come only with a new version.
  For operating system fixes in between, `docker compose build --no-cache`, then `docker compose up -d`.
- Start without a write token. Add it when you need it.
- Use `scripts/deploy.sh --check` now and then: it reports changed owners and modes of the secret files.
