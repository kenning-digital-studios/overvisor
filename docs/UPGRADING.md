# Upgrading

1. Find your version in the footer. `2026.12.24-1` is the first public version (with another `APP_TZ` the day can differ by one; its top bar has
   no **Backups** tab). Any later number is a newer version. Read the entries above yours.
2. Do the steps they name.
3. `scripts/deploy.sh <ref>`. It checks the steps again and changes nothing while one is missing.
4. If something is wrong afterwards: `scripts/deploy.sh --rollback`. If `site.json` has the key `backup_servers` and the older version does not
   know it (before `2026.12.27-1`), take that whole line out first, an empty list too. The script stops and says so before it changes anything.

A version is named after the day of its newest change, in UTC unless you set `APP_TZ`: `2026.12.24-1` is the first of 24 December 2026.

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
