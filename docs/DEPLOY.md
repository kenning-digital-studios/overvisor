# Deploying Overvisor

Overvisor runs as three containers on one Docker host, behind a TLS reverse proxy. It works on any Linux host with
Docker and behind any reverse proxy. nginx on the same host is the worked example here. Users sign in with Microsoft
Entra ID or any OpenID Connect provider.

```
browser ──443──▶ reverse proxy (TLS)
                 └─▶ 127.0.0.1:4183  oauth2-proxy (sign-in)                          172.31.255.2
                                     └─▶ overvisor:8080 (static app, nginx)          172.31.255.3
                                         └─ /api/ ─▶ overvisor-api:8000              172.31.255.4
                                                     ├─▶ your Proxmox nodes :8006 (TLS, the cluster's own CA)
                                                     └─▶ optional: your backup server :8007 (TLS, its own certificate)
Docker host only: 127.0.0.1:8098 ─▶ overvisor:8080   (no sign-in; for checks; /api/ answers 403)
```

`docs/ARCHITECTURE.md` explains the parts, `docs/CONFIG.md` every setting and `docs/SECURITY.md` what is protected and
how. The examples use invented names: the organisation `acme.example`, the cluster `acme-lab`, the network
`10.20.0.0/24`, the Docker host `dockerhost` and the user `deploy`. Replace them with yours. Values in `<angle brackets>`
are for you to fill in.

**Installing for the first time?** Follow [`docs/INSTALL.md`](INSTALL.md): one path from nothing to a working console, in
order. This document is the reference behind it, for other layouts and for everything after the first day. A new version
is one command, `scripts/deploy.sh <ref>` (§10), and so is going back (§11).

The sections from §12 on belong to one part of the product each. Every host-side step in them is also an entry in
`deploy/manual-steps.json`, which `scripts/deploy.sh` checks before it changes anything.

## 1. The sign-in provider

**Another provider than Entra** (Google, Authentik, Keycloak, Pocket ID …): `docs/INSTALL.md` step 3b has the settings of each, and
`docs/CONFIG.md` what they mean. The rest of this section is for Microsoft Entra ID.

1. **Groups:** create two security groups, for example `overvisor-users` (may look) and `overvisor-admins` (may also
   change things). Note each **Object ID**. Put admins in both groups.
2. **App registration:** single tenant. Redirect URI: platform **Web**, `https://overvisor.acme.example/oauth2/callback`.
   Note the **Application (client) ID** and the **Directory (tenant) ID**.
3. **Token configuration:** add a groups claim → **Security groups**, and under *ID* token choose **Group ID**. If
   people are in very many groups, choose "Groups assigned to the application" instead: Entra leaves the claim out of a
   token above about 200 groups, and the API then treats the person as having none, on every cluster. With that choice
   **every group that Overvisor should see must also be assigned to the application** (point 5), also each group of a
   cluster's `access` (`docs/CONFIG.md`).
4. **Certificates & secrets:** create a client secret. Its **Value** goes straight into the file of §4. Put the expiry
   date in a calendar.
5. **Enterprise applications** → the app → Properties: set **Assignment required** to **Yes**, and add both groups under
   Users and groups. Assigning groups needs Entra ID P1 or P2; without it assign the people, who must still be in the groups.
6. An account without an e-mail address cannot sign in, unless `OVERVISOR_ENTRA_SIGNIN_CLAIM=preferred_username` is set (`docs/CONFIG.md`).

## 2. DNS and certificate

Point a name, here `overvisor.acme.example`, at the reverse proxy and get a certificate for it. Overvisor is an
administration tool: keep it on an internal network or a VPN.

## 3. Get the code

Use a full clone, not a shallow one (the version number is counted from the history), owned by the ordinary user who
will deploy. That user must be able to run `docker` and `sudo -n`.

```bash
sudo install -d -o deploy -g deploy /opt/overvisor
git clone https://github.com/kenning-digital-studios/overvisor /opt/overvisor
cd /opt/overvisor && git status --short        # clean
```

`/opt/overvisor` is the scripts' default. For another directory set `PM_DEPLOY_DIR=<dir>` when you run them.

## 4. Sign-in secrets

`/etc/overvisor/oauth2/`: the directory is 0700 and the files 0400, all owned by uid 65532, the user oauth2-proxy runs
as. Neither value is printed, typed on a command line or put in `.env`.

```bash
sudo install -d -o root -g root -m 0755 /etc/overvisor /etc/overvisor/pve     # also needed by the token scripts (§12)
sudo install -d -m 0700 -o 65532 -g 65532 /etc/overvisor/oauth2

# client secret: paste it at the silent prompt, then Enter
sudo bash -c 'umask 077; IFS= read -rsp "client secret: " s; echo; printf %s "$s" > /etc/overvisor/oauth2/client_secret'

# cookie secret: 32 random bytes, never shown
sudo sh -c 'umask 077; head -c 32 /dev/urandom | base64 | tr -d "\n" | tr "+/" "-_" > /etc/overvisor/oauth2/cookie_secret'

sudo chown 65532:65532 /etc/overvisor/oauth2/client_secret /etc/overvisor/oauth2/cookie_secret
sudo chmod 0400 /etc/overvisor/oauth2/client_secret /etc/overvisor/oauth2/cookie_secret
sudo ls -ln /etc/overvisor/oauth2       # both: -r-------- 65532 65532
```

**With another provider than Entra**, two more things are possible, described in `docs/CONFIG.md`. Neither is secret: a directory with the
list of addresses (`OVERVISOR_SIGNIN_EMAILS_DIR`, `root:root 0755`, the list in it 0644) and the provider's private CA (`OVERVISOR_OIDC_CA_FILE`, `root:root 0644`).

To replace the client secret later, write the file again and run `docker compose restart oauth2-proxy`. A new cookie
secret signs everyone out.

**With a fresh sign-in before risky changes** (`OVERVISOR_STEP_UP` is `fresh` or `acrs`), the API has its own copy of the client secret, in the file that
`OVERVISOR_STEP_UP_SECRET_FILE` names. Make it now, and again each time you replace the client secret. With the old one, people can sign in, but every risky change is refused:

```bash
sudo install -o 10098 -g 10098 -m 0400 /etc/overvisor/oauth2/client_secret /etc/overvisor/signin-client-secret
docker compose up -d --force-recreate oauth2-proxy overvisor-api   # not at the first installation: §7 starts them
```

## 5. `.env` and `site.json`

```bash
cd /opt/overvisor
cp .env.example .env && chmod 600 .env
sudo install -o root -g root -m 0644 deploy/examples/site.json /etc/overvisor/site.json
sudoedit /etc/overvisor/site.json
```

Fill in the "required" lines of `.env`. This is the example for Entra; `docs/CONFIG.md` has the lines for another provider:

```
OVERVISOR_PUBLIC_HOST=overvisor.acme.example
OVERVISOR_TENANT_ID=<tenant id, §1.2>
OVERVISOR_OAUTH2_CLIENT_ID=<client id, §1.2>
OVERVISOR_OAUTH2_ALLOWED_GROUP=<object id of overvisor-users>
OVERVISOR_ADMIN_GROUP=<object id of overvisor-admins>
OVERVISOR_SIGNIN_DOMAINS=acme.example
OVERVISOR_SITE_FILE=/etc/overvisor/site.json
```

**The cluster**, one of two ways:

- **a clusters file**, for any number of clusters: §18. The token scripts write its files. Recommended for a new
  installation;
- **one cluster in `.env`**: `OVERVISOR_CLUSTER_ID=acme-lab` and `PVE_ENDPOINTS=https://10.20.0.21:8006,…`.

**`site.json`** must say which tags have a meaning in your cluster and where the source code of your version is
(`source_url`). Remove the `sign_in`, `origin` and `alerts_url` keys of the example: with this compose file those values
come from `.env`, and the API refuses to start if the two differ. `docs/CONFIG.md` describes every key.

**`source_url` is a licence duty.** Overvisor is under the AGPL-3.0-or-later. Its section 13 says that whoever runs a
modified version for users over a network must offer those users its source. The console shows the link in its footer.
For an unchanged version use `https://github.com/kenning-digital-studios/overvisor/tree/{ref}`.
If you changed anything, point it at your own repository, at a place your users can open.

Finally write the version into `.env`: `scripts/build-env.sh`. It keeps every `OVERVISOR_*`, `PVE_*` and `APP_TZ` line,
drops comments, and saves the old file as `.env.previous`. **Never run `scripts/build-env.sh > .env`**: the shell empties
the file first.

## 6. Checks before the first start

```bash
cd /opt/overvisor
ss -ltn | grep -E ':(4183|8098)\b' || echo "4183 and 8098 are free"
ip -4 route | python3 -c 'import ipaddress as i, sys
want = i.ip_network("172.31.255.0/29"); used = [r.split()[0] for r in sys.stdin if r[:1].isdigit()]
hit = [u for u in used if i.ip_network(u, strict=False).overlaps(want)]
print("TAKEN: 172.31.255.0/29 overlaps", *hit) if hit else print("ok: 172.31.255.0/29 is free")'
docker network inspect $(docker network ls -q) --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}'
docker compose config -q && echo "compose config ok"
```

The containers share a small network, `172.31.255.0/29`. If your host uses that range, or a larger one
around it (`TAKEN`; `docker compose up` would say `Pool overlaps with other one on this address space`), set all five
`OVERVISOR_GATE_*` lines in `.env` together. The proxy address is built into the app image, so rebuild after a change.

## 7. Build and start

```bash
cd /opt/overvisor
docker compose pull oauth2-proxy
docker compose build
docker compose up -d
docker compose ps                          # all three running, (healthy) after about 30 s
curl -fsS http://127.0.0.1:8098/healthz; echo      # {"ok":true,"version":"…","ref":"…"}
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' http://127.0.0.1:4183/oauth2/start     # 302 to the provider
```

If a container restarts in a loop, `docker logs <name>` names the reason:

| Container | Usual cause |
|---|---|
| `overvisor-oauth2` | a missing or unreadable secret file, a wrong tenant id or issuer, no outbound HTTPS to the sign-in provider |
| `overvisor-api` | a missing setting, `site.json` or token file; the message names it |
| `overvisor` | an nginx configuration error |

`docker compose up` refuses to start with "bind source path does not exist" when a directory or token file is missing.
That is on purpose: Docker would otherwise create an empty directory in its place.

## 8. The reverse proxy

It must send everything for the public host name to `http://127.0.0.1:4183` (oauth2-proxy), with TLS, and set `Host`,
`X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto: https` and `X-Forwarded-Host`. Five things need care:

- **the console's websocket**, `/api/v1/…/vms/<node>/<id>/console/ws`, and `/api/v1/…/cts/<node>/<id>/console/ws` for a container: pass `Upgrade` and `Connection: upgrade`, and allow
  reads to be quiet for 2000 s;
- **uploads**, `/api/v1/…/nodes/<node>/storage/<storage>/upload`: allow bodies of 16 GiB and do not buffer them to disk;
- **headers**: session cookies can be large, so allow 32 KB header buffers in both directions;
- **oauth2-proxy's own pages** (sign in, "Sign-in did not work") come without security headers. When an answer has no
  `Content-Security-Policy`, add `default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`,
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. Never replace the app's own policy;
- **signing out**, `/oauth2/sign_out`: answer every method except GET with 405, and drop the query (302 to the address without it). On every
  request, empty the headers `X-Auth-Request-Redirect` and `X-Forwarded-Uri` that the client sent. oauth2-proxy would otherwise write the ID
  token into an address that somebody else chose, and so into your log.

Never point it at `127.0.0.1:8098`: that port has no sign-in.

**nginx on the Docker host.** `deploy/nginx-overvisor.conf` is a complete site file for `overvisor.acme.example`. Put
your name in and install it:

```bash
cd /opt/overvisor
sed 's/overvisor\.acme\.example/<your host name>/g' deploy/nginx-overvisor.conf | sudo tee /etc/nginx/sites-available/overvisor >/dev/null
sudo ln -s /etc/nginx/sites-available/overvisor /etc/nginx/sites-enabled/overvisor
sudo nginx -t && sudo systemctl reload nginx
```

It expects the certificate in `/etc/letsencrypt/live/<your host name>/`. `scripts/deploy.sh` compares the installed file
with that example, your host name filled in. If yours must differ, keep your own copy on the host and name it in `.env`:
`OVERVISOR_NGINX_SITE_FILE=<path>`.

**Another reverse proxy** (Caddy, Traefik, HAProxy, nginx on another host): set `OVERVISOR_NGINX_SITE_FILE=none`. If it
runs on another host, also set `OVERVISOR_PROXY_ADDR=<its address>`, so that the smoke test goes through it.
oauth2-proxy listens on the Docker host's loopback address only: a proxy on another host needs a tunnel or a changed
port binding, and that hop must be encrypted. oauth2-proxy trusts forwarded headers only from
`OVERVISOR_GATE_GATEWAY`.

## 9. Verify

```bash
curl -s https://overvisor.acme.example/healthz; echo                                                # {"ok":true,…}
curl -s -o /dev/null -w '%{http_code}\n' https://overvisor.acme.example/api/v1/me                   # 401
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' https://overvisor.acme.example/oauth2/start # 302 to the provider
scripts/deploy.sh --check                                                                           # CHECK_OK
```

In a private browser window:

1. Sign in as a member of `overvisor-users`. The console opens and the header shows **Live**.
2. Open `/api/v1/me`. It shows your name, `roles`, and `writes`. An admin has `["viewer", "admin"]`.
3. Try an account in neither group. The provider or oauth2-proxy must refuse it.
4. Sign out with the link in the header.

| `/api/v1/me` shows | Cause |
|---|---|
| `"roles": []`, `"groups_claim": "missing"` | the ID token has no groups claim: §1.3, then sign out and in |
| `"email_claim"` is not `"verified"` | with a list of addresses: the provider sends no address, or does not say that it is verified (`docs/SECURITY.md`) |
| `"groups_claim": "overage"` | too many groups: §1.3, "Groups assigned to the application" |
| `"roles": ["viewer"]` for an admin | not in the admin group, or `OVERVISOR_ADMIN_GROUP` is wrong |
| `"writes": false` | `writes_reason` says why; usually the write token (§13.1) |
| 401 "wrong audience" | `OVERVISOR_OAUTH2_CLIENT_ID` is another app registration |
| 401 "signing keys unavailable" | the API cannot reach the provider; `docker logs overvisor-api` says why |

## 10. Deploy a new version: `scripts/deploy.sh`

Run it on the Docker host as the user who owns the checkout, never as root.

```bash
cd /opt/overvisor
scripts/deploy.sh --check                    # read-only, at any time
scripts/deploy.sh <commit, tag or branch on origin/main>
```

Read `docs/UPGRADING.md` first. The script does the following in this order. It stops at the first failure with one line that
says why (`STOP (<step>): …`) and one with the command that fixes it (`fix: …`).

1. **preflight**: the host and user (when `.env` names them), `sudo -n`, docker, a clean working tree, `git fetch`. The ref
   must be on origin/main (`--allow-branch` allows another). Only one run at a time.
2. **release**: every entry of the new version's `deploy/manual-steps.json`, with its read-only check. New steps are marked
   `NEW`. Nothing has been changed when this step stops. `--confirm <step-id>` accepts a step you checked by hand.
3. **drift**: the installed nginx site file is compared with its reference (§8). A difference stops the deploy and is
   shown. `--install-host-files` installs the reference (backup in `/root`, `nginx -t`, reload);
   `--confirm drift:/etc/nginx/sites-available/overvisor` accepts the difference. Then the owners and modes of the secret files and
   directories, by `stat` only: no secret is read.
4. **rollback point**: the running version, its images and any replaced host file are recorded.
5. **build**: check out, `scripts/build-env.sh`, `docker compose build`. Both images must carry the new commit and this
   run's id, so an old image can never be started by mistake.
6. **up**: `docker compose up -d`, then wait until all three containers are healthy.
7. **smoke**: `scripts/smoke.sh`. If it fails, the script prints the rollback command. It does not roll back by itself.
8. **record**: one line in `/var/lib/overvisor/deploys.jsonl` and a short summary.

The last line of the output and of the log is `DEPLOY_OK <version> <ref>` or `DEPLOY_FAILED <step>` (`CHECK_OK`,
`CHECK_FAILED` with `--check`). Logs are in `~/overvisor-deploys/`; `latest.log` is the newest. A long build can run
detached:

```bash
setsid nohup scripts/deploy.sh <ref> >/dev/null 2>&1 &
tail -n 1 ~/overvisor-deploys/latest.log
```

If a run installed a host file and stopped before step 4, it prints the commands that undo it, and `--rollback` refuses
until that is done.

**The smoke test** needs no sign-in. It checks the version and commit on the loopback port and through the reverse
proxy, that `/api/` answers 401 without a session and 403 on the loopback port, that websocket and upload paths work at
every hop, and that every API path the app calls exists. It can run alone: `scripts/smoke.sh`.

## 11. Rollback

```bash
cd /opt/overvisor
scripts/deploy.sh --rollback
```

It goes back to the version before the last deploy: commit, images and replaced host files. Then it runs the smoke test.
It refuses when the kept images do not belong to the recorded commit.

**Keys an older version does not know:** it does not start with such a key in `clusters.json` or `site.json`. The script reads which keys it knows from that
version's own code. It stops before it changes anything, names each key (and for `clusters.json` the cluster), and also stops when a file is not valid JSON or
cannot be read with `sudo`. Keep a copy of the file, take the keys out, run it again. For `backup_servers` take the whole line out, an empty list too.
**Taking `access` out lets every viewer see that cluster** (`docs/UPGRADING.md`).

The last line is `ROLLBACK_OK …` or `ROLLBACK_FAILED <step>`.

**Take the site offline:** `docker compose down`, and remove the site from the reverse proxy.

## 12. Reading Proxmox

The API reads with a token of the user `overvisor@pve`, which has the role PVEAuditor on `/`. It accepts only
certificates signed by the cluster's own CA.

### 12.1 The read token and the CA

The scripts need `/etc/overvisor` and `/etc/overvisor/pve` on the Docker host (`root:root 0755`); if they are not there yet:

```bash
sudo install -d -o root -g root -m 0755 /etc/overvisor /etc/overvisor/pve
```

Run on any machine that can `ssh` as root to one Proxmox node, and to the Docker host as a user with `sudo -n`:

```bash
scripts/overvisor-token.sh read --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host deploy@dockerhost --dry-run
scripts/overvisor-token.sh read --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host deploy@dockerhost
```

It creates the user and the token, writes the files below on the Docker host and prints the cluster's entry for
`clusters.json`. `--app-host local` is for running on the Docker host itself. See "Token scripts" below.

```
/etc/overvisor/pve/acme-lab/token             10098:10098 0400   the token's secret, never printed
/etc/overvisor/pve/acme-lab/pve-root-ca.pem   0:0 0444           the cluster's CA certificate (public)
```

The API runs as uid 10098.

Then tell compose about the files, in `.env`. With a **clusters file** (§18) the API finds them itself, and the three
settings for a single cluster are turned off:

```
OVERVISOR_PVE_READ_TOKEN=/dev/null
OVERVISOR_PVE_CA=/dev/null
OVERVISOR_PVE_OPS_TOKEN=/dev/null
```

With **one cluster in `.env`** they name the files:

```
OVERVISOR_PVE_READ_TOKEN=/etc/overvisor/pve/acme-lab/token
OVERVISOR_PVE_CA=/etc/overvisor/pve/acme-lab/pve-root-ca.pem
OVERVISOR_PVE_OPS_TOKEN=/etc/overvisor/pve/acme-lab/ops-token
```

Without these lines compose uses `/etc/overvisor/pve/token`, `/etc/overvisor/pve/pve-root-ca.pem` and
`/etc/overvisor/pve/ops-token`, the layout of early versions.

### 12.2 Token scripts

`scripts/overvisor-token.sh read|ops` (bash) and `scripts/New-OvervisorReadToken.ps1` /
`scripts/Set-OvervisorOpsToken.ps1` (PowerShell 7) do the same. Use whichever suits you. The third pair, for a backup server,
is in §21.1.

| bash | PowerShell | Meaning |
|---|---|---|
| `--cluster-id` | `-ClusterId` | the id in URLs, logs and `clusters.json`; choose it once |
| `--pve-host root@…` | `-PveHost` | one node of that cluster |
| `--app-host user@…` or `local` | `-DockerHost` | the Docker host |
| `--dry-run` | `-DryRun` | check and print, change nothing |
| `--standalone` | `-Standalone` | the node is not in a cluster |
| `--secret-store file` (default) or `onepassword` | `-SecretStore File`, `OnePassword` | also keep the secret in a 1Password vault (`--vault`, `-Vault`; needs `op`). `overvisor-token.sh` calls `op` once in a first run and once in a later check; replacing a token takes two or three calls. A first run does not look for an older item: archive one with the same title first, else there are two and the next run stops |
| `--base-dir`, `--app-dir` | `-BaseDir`, `-AppDir` | default `/etc/overvisor`, `/opt/overvisor` |
| `--default-cluster`, `--default-cluster-uuid` | `-DefaultCluster`, `-DefaultClusterUuid` | only for the early layout: the cluster whose files are directly in `/etc/overvisor/pve` |

The PowerShell scripts can also read these from a JSON settings file (`-ConfigFile`, or `OVERVISOR_TOKEN_CONFIG`).

What they guarantee:

- A second run changes nothing, unless something has drifted. They make a new token when the file is missing (or differs from the vault's), and remove
  the old one in Proxmox first. After that, **restart the API** if a file was newly created: `docker compose restart overvisor-api`.
- They record each cluster's identity in `/etc/overvisor/pve/.records/` (root only) and refuse a node of another cluster under
  the same id. This prevents a token for one cluster ending up in another cluster's file.
- `/etc/overvisor` and `/etc/overvisor/pve` must be `root:root 0755`. They refuse otherwise, and never write through a
  symlink, a FIFO or a file with a second link.
- The secret goes from Proxmox to the file through pipes. It is never printed and never on a command line.

**Without the scripts**, on a Proxmox node:

```bash
pveum user add overvisor@pve
pveum user token add overvisor@pve console --privsep 1        # shows the secret once
pveum acl modify / --users overvisor@pve --roles PVEAuditor
pveum acl modify / --tokens 'overvisor@pve!console' --roles PVEAuditor
```

With `--privsep 1` the token has only what both the user and the token were given. Put the secret into the file with the
owner and mode above and no newline. The write token needs the exact roles of `docs/PVE-PRIVILEGES.md`.

### 12.3 When reading does not work

| Symptom | Cause |
|---|---|
| **Cluster unreachable** in the header | `docker logs overvisor-api 2>&1 \| grep skipped` names each endpoint and its error. `CERTIFICATE_VERIFY_FAILED`: the node's port 8006 uses a certificate of its own, the address is not in the node's certificate, or the CA file is another cluster's; `docs/INSTALL.md`, step 6, says what to do. `ConnectTimeout`: a firewall between the Docker host and port 8006 |
| **Not authorised** | the token is wrong, revoked or expired, or the user lost PVEAuditor |
| **Stale** | the cluster stopped answering less than 60 s ago; it clears by itself |
| **Signed out** | the session ended (12 h); reload |
| every `/api/` call is 403 in the browser | the app image was built with another `OVERVISOR_GATE_PROXY_IP`: rebuild `overvisor` |

## 13. Changing things in Proxmox

Changes use a second token, `overvisor-ops@pve!console`, with the roles in `docs/PVE-PRIVILEGES.md` and nothing more.
Without it everything is read-only, backups cannot be listed (§17), and the console says why.

### 13.1 The write token

```bash
scripts/overvisor-token.sh ops --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host deploy@dockerhost --dry-run
scripts/overvisor-token.sh ops --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host deploy@dockerhost
```

It creates three roles, the user, its ACLs and the token, and writes `/etc/overvisor/pve/acme-lab/ops-token`
(10098:10098, 0400).
The last step compares the token's privileges with the expected list and must say **PASS**.

To run without writes, skip this. With one cluster in `.env`, also set `OVERVISOR_PVE_OPS_TOKEN=/dev/null`.

### 13.2 The audit log and the admin group

Every change is written to the audit log before it is sent to Proxmox. If the log cannot be written, nothing is sent.

```bash
sudo install -d -o 10098 -g 10098 -m 0750 /var/lib/overvisor/audit
```

`OVERVISOR_ADMIN_GROUP` in `.env` is the group whose members may change things (or `admin` in the list of addresses). The files are
`audit-<year>-<month>.jsonl`. Overvisor never deletes them: include them in your backups and decide how long to keep them.

### 13.3 When a change does not work

| Symptom | Cause |
|---|---|
| buttons disabled, "Needs overvisor-admins" | the person is not in the admin group |
| 503 "writes not configured" | the ops token file: missing, wrong owner or mode |
| 502 "Permission check failed" | the token lacks a privilege: run §13.1 again and read its PASS or FAIL |
| 502 `pve_unauthorized` after the token script ran | the API still has the old file: `docker compose restart overvisor-api` |
| 500 `audit_failed` | the audit directory is missing or not owned by 10098. Nothing was sent |
| 504 `write_uncertain` | It is not known whether Proxmox made the change. It was not repeated. First look at the guest's firewall for a firewall write, at the task list for any other |

## 14. PCI and USB devices

VMs get host devices through Proxmox **resource mappings** (Datacenter → Resource Mappings). Overvisor offers only
mappings, never raw device addresses, because Proxmox lets only `root@pam` set those.

### 14.1 If a mapping is not offered

The read token must be able to list it, and it needs an entry for the VM's node. On a Proxmox node:
`pveum user token permissions overvisor@pve console --path /mapping` must show `Mapping.Audit`.

## 15. Creating VMs and templates

New VM, New template and Deploy from template use the write token. The API keeps saved SSH public keys and the progress
of running jobs in a state directory.

### 15.1 The state directory

```bash
sudo install -d -o 10098 -g 10098 -m 0750 /var/lib/overvisor/state
```

A job marked `interrupted` was running when the API restarted: look at the VM in Proxmox, and finish or delete it.

## 16. Console, uploads and alerts

The console of a VM or a container and uploads of ISO, template and import files need the websocket and upload rules of the reverse proxy (§8). With host nginx
the two `location ~` blocks of `deploy/nginx-overvisor.conf` are those rules, and `scripts/deploy.sh` checks them in the
running configuration. Uploads are streamed. The target Proxmox node needs room for the file in `/var/tmp`.

Alerts are optional: set `OVERVISOR_ALERTS_URL` to an Alertmanager, `http://10.20.0.70:9093/api/v2/alerts`. It is only
read.

## 17. Guest addresses and backups

There is nothing to set up. Guest IP addresses come from the QEMU guest agent, at most once a minute per VM. Backups are
listed with the write token, because Proxmox shows them only to a token with VM.Backup. Without it they are shown as unknown, with
the reason; the backup jobs are still there.

The **Backups** page of a cluster shows, with the problems first:

- every guest, in the columns Guest, Last backup, Age, Copies, Restore points and Jobs. A guest is late when a run of a job that covers it
  ended, or was due and did not start, without a backup of it; the page gives the reason. Where no job covers the
  guest, or the last run of one is not known, a fixed limit counts too: no backup from the last 36 hours. The cluster page counts
  the same guests. Templates never count as late;
- the guests that no backup job covers, as Proxmox reports them. Proxmox also calls a guest covered when only a disabled job
  names it; the page says so for those guests;
- the backup jobs, to look at. Change them in Proxmox, Datacenter → Backup. The last scheduled run is "Unknown" when Proxmox's
  records do not show for certain which job a run belongs to, or when a later run was due and none was found; backups started
  by hand are not counted. Everyone who can sign in sees the jobs' comments, so keep secrets out of them;
- the backups kept of guests that are deleted. **Restore…** makes a new VM from the newest one (administrators only; not for
  containers). If two clusters keep their backups in the same PBS datastore and namespace, the other cluster's guests appear here
  too, and a guest with the same id in both looks backed up when only the other one is. Give each cluster its own namespace.

"OK" can be wrong if a job was changed, or a node left the cluster, since the run: Proxmox keeps no record that would show it.
What could not be read is shown as unknown, never as fresh.

Copies that a Proxmox Backup Server makes in a second place are shown once it is connected: §21. Deleted guests of which only
such a copy is left are listed then too, without **Restore…**.

## 18. Several clusters

`/etc/overvisor/clusters.json` lists the clusters (`docs/CONFIG.md`, example in `deploy/examples/clusters.json`). It
holds paths and token ids, never a secret. The first entry is the default cluster.

### Move to clusters.json

1. Run the token scripts for the cluster (§12.1, §13.1). They print its entry.
2. Write the entry, inside `[ ]`, to `/etc/overvisor/clusters.json`, `root:root 0644`. Fill in `site`, and list several nodes
   in `endpoints`: the API moves to the next when one is down. **Keep the id** if you had the cluster in `.env`: it is in
   every bookmark and audit line.
3. In `.env`, add `OVERVISOR_CLUSTERS_FILE=/etc/overvisor/clusters.json` and the three `/dev/null` lines of §12.1.
4. `docker compose up -d overvisor-api`, then `docker logs overvisor-api 2>&1 | grep clusters` shows `acme-lab=ok`.

### Add a second cluster

1. Run the token scripts with the new `--cluster-id` and one of its nodes.
2. Append the printed entry to `/etc/overvisor/clusters.json`.
3. `docker compose up -d --force-recreate overvisor-api`. The log lists each cluster as `ok`, `misconfigured` (a file cannot be read; the
   others still work) or `duplicate` (the same Proxmox cluster twice; refused).

The Docker host must reach the new nodes on port 8006.

To limit who sees a cluster, give its entry the optional key `access` (`docs/CONFIG.md`, and `docs/SECURITY.md` "Roles per cluster"), then recreate the API
as in point 3.

## 19. One-command deploy

`scripts/deploy.sh` runs as an ordinary user. The checkout, its `.git` and `.env` must belong to that user:
`sudo chown -R deploy: /opt/overvisor`. `--check` reports it if they do not.

Optional lines in `.env` make it refuse to run in the wrong place: `OVERVISOR_DEPLOY_HOST` (the short host name) and
`OVERVISOR_DEPLOY_USER`.

It keeps its records in `/var/lib/overvisor/deploys.jsonl`, `/root/overvisor.prev_ref`,
`/root/overvisor.prev_installed` and `/root/<file>.bak-<time>`.

**Changing deploy steps in a fork:** see "Changes that need a step on the host" in `CONTRIBUTING.md`.

## 20. Failover tiers: tierguard

Overvisor shows a failover tier for every HA guest, from its tag `tier-0` to `tier-3`, and checks per tier whether the
cluster survives the loss of a node. **tierguard** is optional. It is a small service on the Proxmox nodes that acts on the
tiers: when a node fails and the others are too full, it holds back the least important guests. **It does that only when it
runs with `--enforce`.** In dry run, its default, it only logs what it would do, and HA restarts every guest. Overvisor cannot
see which mode it runs in, because Proxmox's API does not show it. `tierguard/README.md` explains exactly what it covers, and
what it does not.

### 20.1 The tags

Tag HA guests in Overvisor (Edit settings → Options → Failover tier) or in Proxmox. A guest without a tag counts as tier 1.
Tagging alone changes nothing in HA, and nothing after a node failure while tierguard is missing or in dry run.

### 20.2 Install tierguard on each node

Start in dry run on every node. It then logs what it would do and changes nothing.

```bash
scp -r tierguard root@node1:/root/tierguard
ssh root@node1
cd /root/tierguard
./install.sh --dry-run
./install.sh --check --expect dry-run      # PASS lines
journalctl -u tierguard -n 20
```

**Verify the hardened unit on the first node.** These commands run `pvesh` and `ha-manager` in the service's sandbox. They
change nothing: the wrong `--digest` makes `ha-manager` refuse. Use any HA guest's id for `vm:100`.

```bash
P="-p ProtectSystem=strict -p ReadWritePaths=/var/lib/tierguard -p ReadWritePaths=/etc/pve -p ProtectHome=yes \
   -p PrivateTmp=yes -p NoNewPrivileges=yes -p RestrictAddressFamilies=AF_UNIX \
   -p 'CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN' \
   -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectKernelLogs=yes -p ProtectControlGroups=yes"
eval systemd-run --pipe --wait --quiet $P pvesh get /cluster/resources --output-format json | head -c 200; echo
eval systemd-run --pipe --wait --quiet $P ha-manager set vm:100 --comment probe --digest 0000000000000000000000000000000000000000
```

The second must answer "detected modified configuration". "Read-only file system", "Permission denied" or "Address family not supported" means that the
sandbox is too tight on your version: stay in dry run and report it.

Leave it in dry run for some days, and through a planned reboot if you can. Then, on every node:

```bash
./install.sh --enforce && ./install.sh --check --expect enforce
```

`./install.sh --uninstall` removes it. It refuses while the node still holds guests and prints the commands that release them.

### 20.3 Before a planned shutdown

Put the node in maintenance mode first (`ha-manager crm-command node-maintenance enable node1`). tierguard cannot hold anything
back in a planned shutdown.

### 20.4 After a node failure

1. With `--enforce`, the cluster page lists the held guests under **Held after failure**. In dry run nothing is held and the
   list stays empty. On the HA master, `journalctl -u tierguard --since -1h` has one line per
   decision.
2. If the failed node was the HA master itself, tierguard held nothing and logs `late:`. Shut down less important guests by
   hand if the others are short of memory.
3. Start a held guest with **Start…** when there is room. tierguard then restores its previous comment.

### 20.5 Alerts

tierguard writes metrics for node_exporter's textfile collector. Suggested Prometheus rules:

```yaml
- alert: TierguardTier0Unplaceable
  expr: max(tierguard_tier0_unplaceable) > 0
  annotations: {summary: "A tier-0 guest did not fit after a node failure. It started anyway and overcommits a node"}
- alert: TierguardLateRecovery
  expr: increase(tierguard_late_recoveries_total[15m]) > 0
  annotations: {summary: "HA recovered a guest that tierguard would have held: the failed node was the HA master"}
- alert: TierguardConfigInvalid
  expr: min(tierguard_config_valid) == 0
  annotations: {summary: "/etc/default/tierguard is missing or malformed: tierguard is in dry run on that node"}
- alert: TierguardStatusStale
  expr: max(tierguard_manager_status_stale) > 0
  for: 2m
  annotations: {summary: "The HA manager status is older than 30 s: tierguard does nothing"}
- alert: TierguardHeld
  expr: max(tierguard_held_guests) > 0
  for: 5m
  annotations: {summary: "Guests are held after a node failure: start them in Overvisor when there is room"}
- alert: TierguardNotPolling
  expr: time() - max by (instance) (tierguard_last_poll_timestamp_seconds) > 60
- alert: TierguardNoMaster
  expr: sum(tierguard_is_master) != 1
  for: 2m
- alert: TierguardErrors
  expr: increase(tierguard_errors_total[10m]) > 0
```

## 21. Backup copies: connect a Proxmox Backup Server

Optional. Proxmox knows only the backups in its own storages. When your Proxmox Backup Server copies them on, with a sync job
to a second datastore or another server, only the backup server knows. Connected, the **Backups** page shows which copies
each guest has, whether they are current, and how the verify, prune, garbage collection and sync jobs ended. Overvisor only
reads. Without this section nothing changes.

It takes three things, and `scripts/deploy.sh --check` reports it when only some of them are there:

1. the token and the certificate, in `/etc/overvisor/pbs/<server-id>/` (§21.1);
2. `OVERVISOR_PBS_SECRETS_DIR` in `.env` and `backup_servers` in `site.json` (§21.2);
3. the way from the Docker host to port 8007 of the backup server.

**Deploy a version that knows backup servers first.** An older one refuses to start with `backup_servers` in `site.json`. For the same
reason, take the whole `backup_servers` line out before you go back to an older version; an empty list is refused too (§11).

The backup copies were tried on a new installation of a build from shortly before this version, with the same code for them, and a real
Proxmox Backup Server 4.2.16: two datastores, one of them on S3 storage, and a sync job between them. `scripts/New-OvervisorPbsToken.ps1` made
the user and the token there and removed them again, and the Backups page agreed with the backup server. **Not tried on a real server:**
`scripts/overvisor-token.sh pbs`, a sync from or to a remote, a second backup server, a copy that is behind or missing, a failed job, the
update of a running installation, and going back.

### 21.1 The token and the certificate

Run on any machine that can `ssh` as root to the backup server, and to the Docker host as a user with `sudo -n`. `--server-id` is a short
name of your choice, and `--app-host local` is for running on the Docker host itself:

```bash
scripts/overvisor-token.sh pbs --server-id pbs-a --pbs-host root@10.20.0.44 --app-host deploy@dockerhost --dry-run
scripts/overvisor-token.sh pbs --server-id pbs-a --pbs-host root@10.20.0.44 --app-host deploy@dockerhost
```

It creates the user `overvisor@pbs` with the token `overvisor@pbs!console`, which can only read (`docs/PBS-PRIVILEGES.md`), and must print
`PASS`. It writes these on the Docker host and then prints the entry for `site.json`:

```
/etc/overvisor/pbs                         0:0 0755
/etc/overvisor/pbs/<server-id>             0:0 0755
/etc/overvisor/pbs/<server-id>/cert.pem    0:0 0444           the backup server's certificate (public)
/etc/overvisor/pbs/<server-id>/token       10098:10098 0400   the token's secret, never printed
```

If the two directories are there and stricter than 0755, it opens them to 0755: the API could not enter them.

| bash | PowerShell: `scripts/New-OvervisorPbsToken.ps1` | Meaning |
|---|---|---|
| `--server-id` | `-ServerId` | the `id` in `site.json`; choose it once |
| `--pbs-host root@…` | `-PbsHost` | the backup server |
| `--app-host user@…` or `local` | `-AppHost` | the Docker host |
| `--datastore`, once per datastore | `-Datastore vault,copy-s3` | what Overvisor may see. Default: all the server has |
| `--rotate` | `-Rotate` | replace the token. Without it an existing token is never touched |
| `--remove` | `-Remove` | delete the user, the token and their permissions on the backup server (§21.4) |

`--dry-run`, `--secret-store`, `--vault`, `--base-dir` and `--app-dir` are those of §12.2.

Run it again after adding a datastore, a remote or a sync job, and after the certificate was renewed. **If you chose the datastores
with `--datastore`, name the same ones every time:** without it the token gets the right to see all of them. Then restart the API:
`docker compose restart overvisor-api`.

### 21.2 The settings

1. Put the printed entry into `/etc/overvisor/site.json`, inside `"backup_servers": [ ]` (`docs/CONFIG.md`).
   - `endpoint`: the backup server's IP address. A name is refused. If you gave the script a name, put the address in place of
     `<its IP address>`: with a `<` left anywhere, a name here, or a port in `addresses` the API does not start, and `scripts/deploy.sh`
     stops before it changes anything.
   - `addresses`: printed empty, `[]`. Add what the Proxmox storages call this server, in quotes, if that is something else, for example its address in a storage network. On a
     node, `pvesm status` lists the storages, and the `server` value of each one of type `pbs` in `/etc/pve/storage.cfg` belongs here. **If it is
     missing, the guests' copies cannot be found.**
2. In `.env`: `OVERVISOR_PBS_SECRETS_DIR=/etc/overvisor/pbs`.
3. `docker compose up -d --force-recreate overvisor-api`, then `scripts/deploy.sh --check`: `bkp04-pbs-connection` must be `ok`, and the smoke
   test then has one check more.

### 21.3 When it does not work

| Symptom | Cause |
|---|---|
| `overvisor-api` restarts | `docker logs overvisor-api` names the setting or file. A version without backup servers says that `backup_servers` is an unknown key |
| the backup server is shown as not reachable | the way to port 8007, or the certificate was renewed: run §21.1 again, with the same `--datastore` options as before |
| the token is refused | it was replaced or deleted on the backup server: run §21.1 with `--rotate`, and with the same `--datastore` options as before. If that run says that the backup server has no such token, it was deleted: remove `token` in `/etc/overvisor/pbs/<server-id>/` on the docker host and run it again |
| the backup server is unknown, and the reason names datastores | the token lacks Datastore.Audit there, or has it without propagation, and a storage or a sync job uses them, or they are mounted and the token sees them. Run §21.1 again; if you use `--datastore`, name the same ones as before and the ones in the reason, no others |
| a datastore or a sync job is missing | the backup server leaves out what the token may not see, without an error. If you left it out with `--datastore`, that is right and nothing is to be done. Otherwise run §21.1 again: it names every sync job that stays hidden |
| a removable datastore is not mounted, and no storage or sync job uses it | nothing to be done, and the token needs no right on it |
| the token script stopped while it replaced the token | it says whether the old token is gone. If it is, or may be, Overvisor cannot read the backup server until the script succeeds: do what it says and run it again |

### 21.4 Disconnect it

1. Take the entry out of `site.json`. If it was the last one, take out the whole `backup_servers` line, because a version from before backup servers refuses an
   empty list too, and `OVERVISOR_PBS_SECRETS_DIR` in `.env`. Then `docker compose up -d --force-recreate overvisor-api`.
2. The command of §21.1 with `--remove`. It works with an expired certificate too. If it says that the
   saved certificate is another one, and the new one has expired: make sure that it is the right server, delete `cert.pem` in
   `/etc/overvisor/pbs/<server-id>/`, and run it again. It also deletes the permissions that Proxmox Backup Server leaves behind when only the user is deleted.
3. `sudo rm -r /etc/overvisor/pbs/<server-id>`.

## Appendix A. Manual redeploy: only if the script itself is broken

Nothing here checks that the host steps are done.

```bash
cd /opt/overvisor
git rev-parse HEAD | sudo tee /root/overvisor.prev_ref
docker image tag overvisor:latest overvisor:previous
docker image tag overvisor-api:latest overvisor-api:previous
git fetch origin && git checkout <ref> && git status --short             # clean
scripts/build-env.sh
docker compose config -q && docker compose build && docker compose up -d
curl -fsS http://127.0.0.1:8098/healthz; echo                            # the new version and ref
scripts/smoke.sh
```

After a change of `deploy/oauth2-proxy.cfg`: `docker compose up -d --force-recreate oauth2-proxy`.

## Appendix B. Manual rollback: only if the script itself is broken

```bash
cd /opt/overvisor
# clusters.json and site.json: no key that this version does not know (§11). Without "access" every viewer sees that cluster
git checkout "$(sudo cat /root/overvisor.prev_ref)"
docker image tag overvisor:previous overvisor:latest
docker image tag overvisor-api:previous overvisor-api:latest
scripts/build-env.sh
docker compose up -d --no-build --remove-orphans
curl -fsS http://127.0.0.1:8098/healthz; echo
sudo cat /root/overvisor.prev_installed      # host files the last deploy replaced: <file> TAB <backup>
sudo sh -c 'cat /root/overvisor.installed-*' # the same, from a run that stopped before its rollback point
```
