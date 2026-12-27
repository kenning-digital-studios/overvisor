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
- creating or changing containers.

It also refuses to delete a protected VM, and asks for the name to be typed before a deletion, a hard stop, a rollback
and other steps that lose data.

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
