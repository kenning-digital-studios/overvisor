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
| Somebody without an account | Every request except `/healthz` needs an Entra session. The API checks the signed ID token again on each request |
| A signed-in person without the right | Reading needs the viewer group and changing needs the admin group. The API decides; hidden buttons are only a convenience |
| Another web site using an admin's session | A change needs our `Origin` and a header that a foreign site cannot send. The cookie is `SameSite=Lax` and `HttpOnly` |
| A stolen session | It ends after 12 hours; the ID token lives about an hour and is renewed by Entra. Removing a person from the group takes effect with the next token |
| Manipulated input | Every route has a strict format; unknown fields, control characters and invisible characters are refused. The API builds Proxmox's parameters itself, so a value cannot add an option |
| A break-in into the web container | It has no token. Its nginx may only call the API, which still demands a valid ID token |
| A break-in into the API container | The attacker has both tokens: see "What remains" |
| A false Proxmox server | Certificates are checked against the cluster's own CA, always |
| Secrets in logs | Tokens and passwords are never logged. A cloud-init password is write-only: it is sent to Proxmox and never shown again |
| Two people changing one VM | The change carries the digest of what the person saw; if the VM has changed, it is refused |
| A flood of changes | 30 a minute per person |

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

## The audit log

`/var/lib/overvisor/audit/audit-<year>-<month>.jsonl`, and the same lines on the container's output. There are two lines per
change, "attempt" and "result": time, person (name and Entra object id), cluster, route, target, parameters without
secrets, the Proxmox task and the outcome. If the attempt cannot be written, the change does not happen.

The API can write these files and so could somebody who controls it. Send the container's output to a log server if you
need a copy that cannot be changed. Proxmox's own task log shows the same changes as `overvisor-ops@pve!console`.

The log contains names of people. Decide how long you keep it; Overvisor never deletes it.

## What remains

- **The API container is the thing to protect.** Whoever controls it can do with the VMs what the write token can.
  Revoke the tokens on a Proxmox node: `pveum user token remove overvisor-ops@pve console` and `pveum user token
  remove overvisor@pve console`.
- **Root on the Docker host**, and members of its `docker` group, can read the tokens.
- **Admins are trusted.** There is no second person who must approve a change.
- **The write token has a few privileges on `/`** that high availability and maintenance mode need and that also allow
  datacenter options to be changed. Overvisor has a route for one of those options only.
- **The loopback port 8098** shows the app without sign-in, but no data.
- **Entra** decides who may sign in. Use Conditional Access for a second factor.
- **A guest's own console** is as open as the guest leaves it: Overvisor opens it for admins only.

## Advice for running it

- Keep it on an internal network or a VPN.
- Watch for new versions of Overvisor and deploy them: the base images are pinned, so newer ones come only with a new version.
  For operating system fixes in between, `docker compose build --no-cache`, then `docker compose up -d`.
- Start without a write token. Add it when you need it.
- Use `scripts/deploy.sh --check` now and then: it reports changed owners and modes of the secret files.
