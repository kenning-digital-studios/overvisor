#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# overvisor-token.sh: creates overvisor's Proxmox identities on one cluster, or on a Proxmox Backup Server, and puts
# their token files on the docker host. The bash equivalent of New-OvervisorReadToken.ps1 (read),
# Set-OvervisorOpsToken.ps1 (ops) and New-OvervisorPbsToken.ps1 (pbs): the same steps, names, files, records and
# refusals, so the two can be mixed.
#
#   scripts/overvisor-token.sh read --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host admin@10.20.0.68 --dry-run
#   scripts/overvisor-token.sh ops  --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host admin@10.20.0.68 --dry-run
#   scripts/overvisor-token.sh pbs  --server-id pbs-a --pbs-host root@10.20.0.44 --app-host admin@10.20.0.68 --dry-run
#   scripts/overvisor-token.sh incoming --cluster-id acme-lab --pve-host root@10.20.0.21 --app-host admin@10.20.0.68 --storage local-lvm --dry-run
#
#   read   user overvisor@pve and token overvisor@pve!console with PVEAuditor on / (read only); the cluster CA and
#          the token go to <base-dir>/pve/<cluster-id>/; prints the clusters.json entry
#   ops    roles OvervisorOps, OvervisorCluster and OvervisorIsoAdmin (docs/PVE-PRIVILEGES.md), user
#          overvisor-ops@pve and token overvisor-ops@pve!console; prints the clusters.json lines for writes
#   pbs    user overvisor@pbs and token overvisor@pbs!console on a Proxmox Backup Server (read only; the ACL lines of
#          docs/PBS-PRIVILEGES.md); its certificate and the token go to <base-dir>/pbs/<server-id>/; prints the
#          site.json entry
#   incoming  only on a cluster that VMs of the other clusters may be moved INTO: roles OvervisorIncoming,
#          OvervisorIncomingGuests, OvervisorIncomingStorage and OvervisorIncomingNet, user overvisor-incoming@pve and token
#          overvisor-incoming@pve!move; prints the clusters.json lines. This token is sent to a node of the cluster that a
#          VM comes from. With it one can create guests here and delete any stopped one (docs/SECURITY.md)
#
# options of read, ops and incoming:
#   --cluster-id ID       a slug, [a-z][a-z0-9-]{1,30}: the "id" in clusters.json. Required
#   --pve-host U@H        a node of the cluster, over ssh as root (BatchMode: a key, no password prompt). Required
#   --app-host U@H|local  the docker host that runs overvisor, over ssh with sudo -n; "local": this computer. Required
#                         (this and the next five: also for pbs)
#   --dry-run             every read and check against the real hosts, no change; prints what a run would do
#   --secret-store S      file (default): only the file on the docker host; onepassword: also a 1Password item (op CLI)
#   --vault V             the 1Password vault; required with onepassword
#   --base-dir DIR        default /etc/overvisor
#   --app-dir DIR         default /opt/overvisor (only named in advice)
#   --standalone          the Proxmox host is a standalone node (no cluster)
#   --default-cluster ID  the cluster on the compose file's single-file mounts (<base-dir>/pve/token …), if there is one
#   --default-cluster-uuid UUID   its cluster-id (/cluster/status), known before its record exists
#   --node-config         ops only, off by default: also the role OvervisorNode (Sys.Modify) on /nodes, so that admins can
#                         change the network of the nodes (node_config in clusters.json). Whoever stole the ops token
#                         could then change more on a node than the network: docs/PVE-PRIVILEGES.md. A later run without
#                         this option takes it away again
#   --sdn-config          ops only, off by default: also the role OvervisorSdn (SDN.Allocate) on /sdn, so that admins can
#                         change zones, VNets and subnets and apply them on every node (sdn_config in clusters.json).
#                         A later run without this option takes it away again. It does not depend on --node-config
#   --force               read only: remint the default cluster's read token (the running API's token file goes stale)
#
# options of incoming. Give all of them on every run: what a run does not name is taken away again
#   --storage NAME        a storage that moved disks may go to; more than once for several. At least one
#   --zone NAME           an SDN zone whose VNets moved network cards may use; more than once for several. The
#                         bridges of the nodes (the zone localnetwork) are always allowed
#
# options of pbs:
#   --server-id ID        a slug, [a-z][a-z0-9-]{1,30}: the "id" in site.json's backup_servers. Required
#   --pbs-host U@H        the backup server, over ssh as root (BatchMode: a key, no password prompt). Required
#   --datastore NAME      a datastore overvisor may see; more than once for several. Default: all the server has
#   --rotate              replace the token (without it an existing token is never touched)
#   --remove              delete the token, the user and their ACL lines on the backup server
#
# Each step reads first and changes only what differs; a second run changes nothing. The secret is never on a command
# line, never printed and never written anywhere but its destinations; it goes over stdin and is checked by sha256.
# (Never "<<<" for it: bash before 5.1 keeps that in a temporary file.)
# If anything fails after a token was minted, that token is removed again.
# Before any change the script checks that <base-dir> and <base-dir>/pve are root's alone, and that the Proxmox host
# belongs to the cluster you named (the cluster-id records in <base-dir>/pve/.records): a copied command line with the
# wrong --pve-host must not remint another cluster's token. pbs checks <base-dir>/pbs the same way, and tells backup
# servers apart by their certificate.
# Needs bash 4.4+, ssh, python3, sha256sum and base64 here; sudo, python3 and coreutils on the docker host.
set -euo pipefail
set +x   # a traced run would print the secret

die() { printf 'overvisor-token.sh: %s\n' "$*" >&2; exit 1; }
usage() { printf 'overvisor-token.sh: %s (see --help)\n' "$*" >&2; exit 2; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }

KIND="" CLUSTER_ID="" PVE_HOST="" APP_HOST="" DRY_RUN=0 STANDALONE=0 STORE=file VAULT="" BASE=/etc/overvisor
APP_DIR=/opt/overvisor DEFAULT_CLUSTER="" DEFAULT_UUID="" FORCE=0 NODE_CONFIG=0 SDN_CONFIG=0
SERVER_ID="" PBS_HOST="" STORES=() ROTATE=0 REMOVE=0 STORAGES=() ZONES=()
case "${1:-}" in read|ops|pbs|incoming) KIND=$1; shift ;; -h|--help) ;; *) usage "say read, ops, pbs or incoming first" ;; esac
while [ $# -gt 0 ]; do
  case "$KIND:$1" in
    pbs:--cluster-id|pbs:--pve-host|pbs:--standalone|pbs:--force|pbs:--default-cluster|pbs:--default-cluster-uuid) usage "$1 is not for pbs" ;;
    read:--node-config|pbs:--node-config|read:--sdn-config|pbs:--sdn-config|incoming:--node-config|incoming:--sdn-config) usage "$1 is for ops" ;;
    read:--storage|ops:--storage|pbs:--storage|read:--zone|ops:--zone|pbs:--zone) usage "$1 is for incoming" ;;
    incoming:--server-id|incoming:--pbs-host|incoming:--datastore|incoming:--rotate|incoming:--remove) usage "$1 is for pbs" ;;
    read:--server-id|read:--pbs-host|read:--datastore|read:--rotate|read:--remove) usage "$1 is for pbs" ;;
    ops:--server-id|ops:--pbs-host|ops:--datastore|ops:--rotate|ops:--remove) usage "$1 is for pbs" ;;
  esac
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --standalone) STANDALONE=1; shift ;;
    --force) FORCE=1; shift ;;
    --node-config) NODE_CONFIG=1; shift ;;
    --sdn-config) SDN_CONFIG=1; shift ;;
    --rotate) ROTATE=1; shift ;;
    --remove) REMOVE=1; shift ;;
    -h|--help) sed -n '3,/^set -euo/{/^set -euo/d;p}' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    --cluster-id|--pve-host|--app-host|--secret-store|--vault|--base-dir|--app-dir|--default-cluster|--default-cluster-uuid|--server-id|--pbs-host|--datastore|--storage|--zone)
      [ $# -ge 2 ] || usage "$1 needs a value"
      case "$1" in
        --cluster-id) CLUSTER_ID=$2 ;; --pve-host) PVE_HOST=$2 ;; --app-host) APP_HOST=$2 ;; --secret-store) STORE=$2 ;;
        --vault) VAULT=$2 ;; --base-dir) BASE=$2 ;; --app-dir) APP_DIR=$2 ;; --default-cluster) DEFAULT_CLUSTER=$2 ;;
        --default-cluster-uuid) DEFAULT_UUID=$2 ;;
        --server-id) SERVER_ID=$2 ;; --pbs-host) PBS_HOST=$2 ;; --datastore) STORES+=("$2") ;;
        --storage) STORAGES+=("$2") ;; --zone) ZONES+=("$2") ;;
      esac
      shift 2 ;;
    *) usage "unknown option $1" ;;
  esac
done

# ---- every refusal here comes before the first call to a host
export LC_ALL=C
re_slug='^[a-z][a-z0-9-]{1,30}$' re_host='^[A-Za-z0-9_][A-Za-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9.:-]*$'
re_dir='^(/[A-Za-z0-9_][A-Za-z0-9._-]*)+$' re_id='^[A-Za-z0-9][A-Za-z0-9:._-]{0,79}$'
check_slug() {
  [[ $2 =~ $re_slug ]] || usage "$1 '$2' is not a slug ([a-z][a-z0-9-]{1,30})"
  case "$2" in cluster-id|token|ops-token|incoming-token) usage "$1 '$2' is reserved (a file name in $BASE/pve)" ;; esac
}
re_store='^[A-Za-z0-9_][A-Za-z0-9._-]{2,31}$'
if [ "$KIND" = pbs ]; then
  [ -n "$SERVER_ID" ] || usage "--server-id is required"
  [[ $SERVER_ID =~ $re_slug ]] || usage "--server-id '$SERVER_ID' is not a slug ([a-z][a-z0-9-]{1,30})"
  [ -n "$PBS_HOST" ] || usage "--pbs-host is required (root@<the backup server>)"
  [[ $PBS_HOST =~ $re_host ]] || usage "--pbs-host '$PBS_HOST' is not user@host"
  for s in "${STORES[@]+"${STORES[@]}"}"; do [[ $s =~ $re_store ]] || usage "--datastore '$s' is not a datastore name"; done
  [ $ROTATE = 0 ] || [ $REMOVE = 0 ] || usage "--rotate and --remove exclude each other"
  [ $REMOVE = 0 ] || [ ${#STORES[@]} = 0 ] || usage "--datastore is not for --remove, which removes everything"
else
  [ -n "$CLUSTER_ID" ] || usage "--cluster-id is required"
  check_slug --cluster-id "$CLUSTER_ID"
  [ -n "$PVE_HOST" ] || usage "--pve-host is required (root@<a node of the cluster>)"
  [[ $PVE_HOST =~ $re_host ]] || usage "--pve-host '$PVE_HOST' is not user@host"
fi
if [ "$KIND" = incoming ]; then
  [ ${#STORAGES[@]} != 0 ] || usage "--storage is required: a storage that moved disks may go to"
  for s in "${STORAGES[@]}"; do [[ $s =~ ^[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]$ ]] || usage "--storage '$s' is not a storage name"; done
  for s in "${ZONES[@]+"${ZONES[@]}"}"; do [[ $s =~ ^[A-Za-z][A-Za-z0-9_-]{0,31}$ ]] || usage "--zone '$s' is not a zone name"; done
fi
[ -z "$DEFAULT_CLUSTER" ] || check_slug --default-cluster "$DEFAULT_CLUSTER"
[ -n "$APP_HOST" ] || usage "--app-host is required (user@<the docker host>, or local)"
[ "$APP_HOST" = local ] || [[ $APP_HOST =~ $re_host ]] || usage "--app-host '$APP_HOST' is not user@host or local"
[[ $BASE =~ $re_dir ]] || usage "--base-dir '$BASE' is not a plain absolute path"
[[ $APP_DIR =~ $re_dir ]] || usage "--app-dir '$APP_DIR' is not a plain absolute path"
case "$STORE" in file) ;; onepassword) [ -n "$VAULT" ] || usage "--secret-store onepassword needs --vault" ;;
  *) usage "--secret-store '$STORE' is not file or onepassword" ;; esac
if [ -n "$DEFAULT_UUID" ]; then
  [ -n "$DEFAULT_CLUSTER" ] || usage "--default-cluster-uuid needs --default-cluster"
  [[ $DEFAULT_UUID =~ $re_id ]] || usage "--default-cluster-uuid '$DEFAULT_UUID' is not a cluster-id"
fi
for c in ssh python3 sha256sum base64; do command -v "$c" >/dev/null || die "$c is missing on this computer"; done
[ "$STORE" = file ] || command -v op >/dev/null || die "op (the 1Password CLI) is missing on this computer"

IS_DEFAULT=0; [ -z "$DEFAULT_CLUSTER" ] || [ "$CLUSTER_ID" != "$DEFAULT_CLUSTER" ] || IS_DEFAULT=1
TOKEN_NAME=console
DIR="$BASE/pve/$CLUSTER_ID" OWN_DIR=1
if [ "$KIND" = pbs ]; then
  PVE_HOST=$PBS_HOST PVE_USER=overvisor@pbs DIR="$BASE/pbs/$SERVER_ID"
  TOKEN_FILE="$DIR/token" ITEM="overvisor-pbs-token-$SERVER_ID" CONTAINER_FILE="/run/secrets/pbs/$SERVER_ID/token"
elif [ "$KIND" = read ]; then
  [ $IS_DEFAULT = 0 ] || [ $FORCE = 1 ] || die "$CLUSTER_ID's read token already exists (mounted from $BASE/pve/token); nothing to do. --force would REMINT that token and break the running API's reads until $BASE/pve/token is replaced."
  PVE_USER=overvisor@pve
  TOKEN_FILE="$DIR/token" ITEM="overvisor-pve-read-token-$CLUSTER_ID" CONTAINER_FILE="/run/secrets/pve/$CLUSTER_ID/token"
elif [ "$KIND" = incoming ]; then
  [ $FORCE = 0 ] || usage "--force is for read"
  PVE_USER=overvisor-incoming@pve TOKEN_NAME=move
  TOKEN_FILE="$DIR/incoming-token" ITEM="overvisor-pve-incoming-token-$CLUSTER_ID" CONTAINER_FILE="/run/secrets/pve/$CLUSTER_ID/incoming-token"
  # the default cluster has no directory of its own, and must not get one: its absence is what stops an ops run that
  # forgets --default-cluster from reminting the token of the running API
  if [ $IS_DEFAULT = 1 ]; then
    DIR="$BASE/pve" OWN_DIR=0 TOKEN_FILE="$BASE/pve/incoming-token" ITEM=overvisor-pve-incoming-token CONTAINER_FILE=/run/secrets/pve/incoming-token
  fi
else
  [ $FORCE = 0 ] || usage "--force is for read"
  PVE_USER=overvisor-ops@pve
  TOKEN_FILE="$DIR/ops-token" ITEM="overvisor-pve-ops-token-$CLUSTER_ID" CONTAINER_FILE="/run/secrets/pve/$CLUSTER_ID/ops-token"
  if [ $IS_DEFAULT = 1 ]; then
    DIR="$BASE/pve" OWN_DIR=0 TOKEN_FILE="$BASE/pve/ops-token" ITEM=overvisor-pve-ops-token CONTAINER_FILE=/run/secrets/pve_ops_token
  fi
fi
TOKEN_ID="$PVE_USER!$TOKEN_NAME"
CA_FILE="$DIR/pve-root-ca.pem"
# op must use your own account (the desktop app), not a service account set for other tools
unset OP_SERVICE_ACCOUNT_TOKEN

# Roles for `ops`, exactly (docs/PVE-PRIVILEGES.md; the same lists as in Set-OvervisorOpsToken.ps1, tested).
ROLE_NAMES=(OvervisorOps OvervisorCluster OvervisorIsoAdmin)
declare -A ROLES=(
  [OvervisorOps]="VM.Audit VM.PowerMgmt VM.Snapshot VM.Snapshot.Rollback VM.Backup VM.Migrate VM.Allocate VM.Clone VM.Config.CPU VM.Config.Memory VM.Config.Disk VM.Config.Network VM.Config.CDROM VM.Config.HWType VM.Config.Options VM.Config.Cloudinit VM.Console Datastore.Audit Datastore.AllocateSpace Datastore.AllocateTemplate SDN.Use Mapping.Use Pool.Audit Sys.Audit Sys.PowerMgmt Sys.AccessNetwork"
  [OvervisorCluster]="Sys.Audit Sys.Console Sys.Modify"
  [OvervisorIsoAdmin]="Datastore.Allocate"
)
# NET-01 and SDN-01, phase 2: only when they were asked for
if [ $NODE_CONFIG = 1 ]; then ROLE_NAMES+=(OvervisorNode); ROLES[OvervisorNode]="Sys.Modify"; fi
if [ $SDN_CONFIG = 1 ]; then ROLE_NAMES+=(OvervisorSdn); ROLES[OvervisorSdn]="SDN.Allocate"; fi
# Roles for `incoming`, exactly: what Proxmox asks of the token that a move into this cluster is made with
if [ "$KIND" = incoming ]; then
  ROLE_NAMES=(OvervisorIncoming OvervisorIncomingGuests OvervisorIncomingStorage OvervisorIncomingNet)
  ROLES=(
    [OvervisorIncoming]="Sys.Incoming Sys.Audit"
    [OvervisorIncomingGuests]="VM.Allocate VM.Config.Disk VM.Config.CPU VM.Config.Memory VM.Config.Network VM.Config.HWType VM.Config.Options VM.Config.CDROM VM.Config.Cloudinit"
    [OvervisorIncomingStorage]="Datastore.AllocateSpace"
    [OvervisorIncomingNet]="SDN.Use"
  )
fi

# ---- running things -------------------------------------------------------------------------------------------------
quote() {  # one word for a remote POSIX shell
  if [[ $1 =~ ^[A-Za-z0-9_./:=,@%+-]+$ ]]; then printf '%s' "$1"
  else printf "'%s'" "${1//\'/\'\\\'\'}"; fi
}
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=15)
pve() {  # pve <word>…: one command on the Proxmox host (pbs: on the backup server). Its stdout can hold a secret, so callers never print it.
  local cmd="" w
  for w in "$@"; do cmd+="${cmd:+ }$(quote "$w")"; done
  "${SSH[@]}" "$PVE_HOST" "$cmd" </dev/null
}
app() {  # app <command string>: on the docker host; stdin is passed on
  if [ "$APP_HOST" = local ]; then sh -c "$1"; else "${SSH[@]}" "$APP_HOST" "$1"; fi
}
js() { python3 -I -c 'import json, sys
d = json.load(sys.stdin)
a = sys.argv[1:]
'"$1" "${@:2}"; }   # js <python using d and a> [args…]: reads JSON on stdin
sha() { sha256sum | cut -d' ' -f1; }

CHANGES=0
step() {  # step <description> <command…>: do one change, or only announce it
  CHANGES=$((CHANGES + 1))
  if [ $DRY_RUN = 1 ]; then printf '  would: %s\n' "$1"; return 0; fi
  printf '  doing: %s\n' "$1"
  "${@:2}"
}

# ---- programs run as root on the docker host --------------------------------------------------------------------------
# Byte-identical to the ones in the PowerShell scripts, where they are explained (api/tests/test_token_sh.py compares
# them): they never follow a symlink that the API's uid (10098) may have planted. No single quote in them.
RECORD_READ_PY='import errno, glob, os, stat, sys
base = "/etc/overvisor/pve"
me = os.geteuid()
def check(f):
    if os.path.islink(os.path.dirname(f)) or os.path.islink(f):
        return b"!symlink"
    try:
        before = os.lstat(f)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(before.st_mode):
        return b"!not-regular"
    try:
        fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOENT, errno.ENXIO, errno.ENOTDIR):
            return b"!changed-while-read"
        raise
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino) or not stat.S_ISREG(st.st_mode):
            return b"!changed-while-read"
        if st.st_uid != me or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o444:
            return b"!not-root-0444"
        if st.st_size > 200:
            return b"!too-large"
        data = os.read(fd, 201)
        if len(data) > 200:
            return b"!too-large"
        return b"ok " + data.replace(b"\n", b" ")
    finally:
        os.close(fd)
for f in [base + "/cluster-id"] + sorted(glob.glob(base + "/*/cluster-id")) + sorted(glob.glob(base + "/.records/*/cluster-id")):
    try:
        r = check(f)
    except OSError:
        r = b"!unreadable"
    if r is not None:
        sys.stdout.buffer.write(os.fsencode(f) + b" " + r + b"\n")'
TRUST_SH='for d in /etc/overvisor /etc/overvisor/pve /etc/overvisor/pve/.records; do if [ -L "$d" ]; then echo "$d symlink"; elif [ -d "$d" ]; then echo "$d $(stat -c %u:%a "$d")"; elif [ -e "$d" ]; then echo "$d not-a-directory"; else echo "$d missing"; fi; done'
FILE_INSPECT_PY='import errno, hashlib, os, stat, sys
path = sys.argv[1]
def state():
    if os.path.islink(os.path.dirname(path)):
        return "!symlink"
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return "missing"
    if stat.S_ISLNK(before.st_mode):
        return "!symlink"
    if not stat.S_ISREG(before.st_mode):
        return "!not-regular"
    if before.st_nlink != 1:
        return "!links"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOENT, errno.ENXIO, errno.ENOTDIR):
            return "!changed-while-read"
        raise
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return "!changed-while-read"
        h = hashlib.sha256()
        n = 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            n += len(b)
            if n > 1048576:
                return "!too-large"
            h.update(b)
        return "%d:%d:%o %s" % (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), h.hexdigest())
    finally:
        os.close(fd)
sys.stdout.write(state() + "\n")'
FILE_WRITE_PY='import base64, errno, hashlib, os, stat, sys
act, path = sys.argv[1], sys.argv[2]
uid, gid, mode = int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5], 8)
def refuse(why):
    sys.stderr.write(path + " " + why + "; root does not write, chown or chmod through it. Nothing was written to it.\n")
    sys.exit(3)
if act not in ("install", "install-new", "chown"):
    refuse("was not touched: unknown action " + act)
if os.path.islink(os.path.dirname(path)):
    refuse("is in a directory that is a symlink")
data = None
if act != "chown":
    data = base64.b64decode(sys.stdin.buffer.read())
flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
try:
    before = os.lstat(path)
except FileNotFoundError:
    before = None
if act == "install-new":
    if before is not None:
        refuse("exists, but it did not when it was inspected")
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | flags, 0o600)
    except FileExistsError:
        refuse("appeared while it was created")
else:
    if before is None:
        refuse("does not exist (it did when it was inspected)")
    if stat.S_ISLNK(before.st_mode):
        refuse("is a symlink")
    if not stat.S_ISREG(before.st_mode):
        refuse("is not a regular file")
    if before.st_nlink != 1:
        refuse("has %d links" % before.st_nlink)
    try:
        fd = os.open(path, (os.O_RDONLY if data is None else os.O_RDWR) | flags)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOENT, errno.ENXIO, errno.ENOTDIR):
            refuse("changed while it was opened")
        raise
    st = os.fstat(fd)
    if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        refuse("changed while it was opened")
os.fchown(fd, uid, gid)
os.fchmod(fd, mode)
if data is not None:
    os.ftruncate(fd, 0)
    n = 0
    while n < len(data):
        n += os.pwrite(fd, data[n:], n)
    os.fsync(fd)
h = hashlib.sha256()
off = 0
while True:
    b = os.pread(fd, 65536, off)
    if not b:
        break
    h.update(b)
    off += len(b)
st = os.fstat(fd)
os.close(fd)
sys.stdout.write("%d:%d:%o:%d %s\n" % (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), st.st_nlink, h.hexdigest()))'
base() { printf '%s' "${1//\/etc\/overvisor/$BASE}"; }

inspect_file() {  # prints "" (missing) or "uid:gid:mode sha256"; refuses anything but a regular file with one link
  local line
  line="$(app "sudo -n timeout 30 python3 -I -c '$FILE_INSPECT_PY' $1" </dev/null)" || die "docker host: cannot inspect $1"
  [ "$line" != missing ] || return 0
  [[ $line =~ ^[0-9]+:[0-9]+:[0-7]{1,4}\ [0-9a-f]{64}$ ]] && { printf '%s\n' "$line"; return 0; }
  local after="cd $APP_DIR && docker compose up -d --force-recreate overvisor-api"
  die "docker host: $1 is not a regular file with one link (${line#!}). Root does not read or write it through a link; nothing was written to it. Look at what put it there (sudo ls -la ${1%/*}), remove it (sudo rm $1) and run again. The API reads its files at start, so then run on the docker host: $after"
}
# write_file <install|install-new|chown> <path> <uid> <gid> <mode>: content on stdin; checks what the program reads back
write_file() {
  local act=$1 path=$2 uid=$3 gid=$4 mode=$5 want=$6 back
  if [ "$act" = chown ]; then back="$(app "sudo -n timeout 30 python3 -I -c '$FILE_WRITE_PY' $act $path $uid $gid $mode" </dev/null)" || return 1
  else back="$(base64 -w0 | app "sudo -n timeout 30 python3 -I -c '$FILE_WRITE_PY' $act $path $uid $gid $mode")" || return 1; fi
  [ "${back%% *}" = "$uid:$gid:${mode#0}:1" ] || { echo "docker host: $path is ${back%% *}, expected $uid:$gid:${mode#0}:1" >&2; return 1; }
  [ "$act" = chown ] || [ "${back##* }" = "$want" ] || { echo "docker host: $path does not hold what was written (sha256 differs)" >&2; return 1; }
}

# ---- 0. access, and is --pve-host really that cluster? ----------------------------------------------------------------
# Prints ERR <why>, or: ID, CA (standalone), WARN lines, ONDISK <cid>, LEGACY <cid> <path> <values>. The rules are those of
# Get-RecordedClusterIds and Resolve-ClusterIdentity in the PowerShell scripts.
IDENTITY_PY='
import base64, hashlib, json, re, sys
base, me, host, standalone, default, uuid, status, records, pem = sys.argv[1:10]
standalone = standalone == "1"
SLUG = "[a-z][a-z0-9-]{1,30}"
def stop(why):
    print("ERR " + why + " Nothing was changed.")
    sys.exit(0)
st = json.loads(status)
cl = [x for x in st if x.get("type") == "cluster"]
nodes = [x for x in st if x.get("type") == "node"]
local = [x for x in nodes if str(x.get("local", 0)) == "1"]
node = (local or (nodes if len(nodes) == 1 else [{}]))[0].get("name", "")
name = cl[0].get("name", "") if cl else ""
cid = str(cl[0].get("cluster-id") or "") if cl else ""
ids, cas, ondisk, legacy, seen = {}, {}, [], {}, {}
if default and uuid:
    ids[default] = uuid
b = re.escape(base + "/pve")
for line in (x.strip() for x in records.splitlines()):
    if not line:
        continue
    m = re.fullmatch("(%s/\\S*cluster-id) !([a-z0-9-]+)" % b, line)
    if m:
        stop("docker host: %s is not a regular root-owned 0444 cluster-id record (%s). Look at it there (sudo ls -l)." % m.groups())
    m = re.fullmatch(r"%s/(?:\.records/(%s)/|(%s)/)?cluster-id ok (\S+)(?: (\S+))?" % (b, SLUG, SLUG), line)
    if not m or not re.fullmatch("[A-Za-z0-9][A-Za-z0-9:._-]{0,79}", m[3]) or (m[4] and (not re.fullmatch("ca-sha256:[0-9a-f]{64}", m[4]) or not m[3].startswith("standalone:"))):
        stop("docker host: a cluster-id record under %s/pve cannot be read (its content is not shown). Fix it by hand." % base)
    path, k, val = line.split(" ", 1)[0], m[1] or m[2] or default, m[3]
    if not k:
        stop("docker host: %s is the record of a cluster on the single-file mounts, but no --default-cluster is given." % path)
    key = (val, m[4])
    if seen.get(k, key) != key:
        stop("the docker host holds two different cluster-id records for %s. Keep %s/pve/.records/%s/cluster-id, remove the other by hand." % (k, base, k))
    if uuid and k == default and val != uuid:
        stop("docker host: %s records a cluster-id for %s that is not --default-cluster-uuid." % (path, k))
    seen[k], ids[k] = key, val
    if m[4]:
        cas[k] = m[4]
    if m[1]:
        ondisk.append(k)
    else:
        legacy[k] = path
mine, ca = ids.get(me), None
if cid:
    ident = cid
    if standalone:
        print("WARN --standalone is ignored: %s reports cluster-id %s." % (host, cid))
else:
    if cl:
        stop("%s reports a cluster without a cluster-id. Check --pve-host." % host)
    if not standalone:
        if mine:
            stop("%s reports no cluster-id, but %s is recorded as %s. Check --pve-host." % (host, me, mine))
        stop("%s reports no cluster-id (a standalone node?). For a standalone node run again with --standalone." % host)
    if not node:
        stop("%s reports neither a cluster-id nor its own node name." % host)
    ident = "standalone:" + node
    m = re.search("-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s]+?)-----END CERTIFICATE-----", pem)
    try:
        ca = "ca-sha256:" + hashlib.sha256(base64.b64decode(re.sub("\\s", "", m[1]), validate=True)).hexdigest()
    except Exception:
        stop("%s: /etc/pve/pve-root-ca.pem holds no usable certificate, so this standalone node cannot be identified." % host)
if not re.fullmatch("[A-Za-z0-9][A-Za-z0-9:._-]{0,79}", ident):
    stop("%s reports an unexpected cluster-id." % host)
OLD = "the record of %s is in an old form (node name only) that cannot tell two standalone hosts apart. If %s is that host, remove the record by hand and run again."
for other, rec in ids.items():
    if other == me:
        continue
    if ca:
        if cas.get(other) == ca:
            stop("%s is the standalone node recorded as %s, not %s. Check --pve-host and --cluster-id." % (host, other, me))
        if other not in cas and rec == ident:
            stop(OLD % (other, host))
    elif rec == ident:
        stop("%s is a node of %s (cluster-id %s, recorded on the docker host), not of %s. Check --pve-host and --cluster-id." % (host, other, ident, me))
if mine:
    if ca and mine == ident and me not in cas:
        stop(OLD % (me, host))
    if mine != ident or cas.get(me) != ca:
        stop("%s is not a node of %s (it reports %s; %s is recorded as %s). Check --pve-host." % (host, me, ca or ident, me, cas.get(me) or mine))
if name and name != me:
    print("WARN The Proxmox cluster is named %s but --cluster-id is %s. Check that this is the cluster you mean." % (name, me))
print("ID " + ident)
if ca:
    print("CA " + ca)
for k in ondisk:
    print("ONDISK " + k)
for k, path in legacy.items():
    print("LEGACY %s %s %s" % (k, path, ids[k] + (" " + cas[k] if k in cas else "")))
'
IDENTITY="" ID_CA="" ONDISK=" " LEGACY=() STATUS_JSON="" CA_PEM=""

preflight() {
  local v out d state tag rest seen=0
  echo "0. Checking access"
  v="$(pve pveversion)" || die "$PVE_HOST: ssh or pveversion failed"
  case "$v" in *pve-manager/9.*) ;; *) warn "$PVE_HOST reports '$v'; this script was written against Proxmox VE 9.3.1" ;; esac
  echo "  cluster $CLUSTER_ID, $PVE_HOST: $v"
  out="$(app "sudo -n timeout 30 sh -c '$(base "$TRUST_SH")'" </dev/null)" || die "docker host: cannot check $BASE/pve (ssh, or sudo -n?)"
  while read -r d state; do
    [ -n "$d" ] || continue
    case "$d" in "$BASE"|"$BASE/pve"|"$BASE/pve/.records") ;; *) continue ;; esac
    [ "$d" = "$BASE/pve/.records" ] || seen=$((seen + 1))
    if [[ $state =~ ^0:([0-7]{3,4})$ ]] && [ $(( 8#${BASH_REMATCH[1]} & 8#022 )) = 0 ]; then continue; fi
    [ "$d $state" != "$BASE/pve/.records missing" ] || continue
    case "$state" in
      [0-9]*) rest="sudo chown root:root $d; sudo chmod 0755 $d" ;;
      missing) rest="sudo install -d -o root -g root -m 0755 $d" ;;
      *) rest="make it a real directory by hand; look first: sudo ls -la ${d%/*}" ;;
    esac
    die "docker host: $d is $state (uid:mode), but it must be a directory that only root can write (root:root 0755). Nothing was changed. Fix it there ($rest) and run again."
  done <<< "$out"
  [ $seen = 2 ] || die "docker host: could not check $BASE and $BASE/pve. Nothing was changed."
  echo "  docker host: sudo works; $BASE and $BASE/pve are directories only root can write"

  STATUS_JSON="$(pve pvesh get /cluster/status --output-format json)" || die "$PVE_HOST: pvesh get /cluster/status failed"
  CA_PEM="$(pve cat /etc/pve/pve-root-ca.pem)" || die "$PVE_HOST: cannot read /etc/pve/pve-root-ca.pem"
  out="$(app "sudo -n timeout 30 python3 -I -c '$(base "$RECORD_READ_PY")'" </dev/null)" || die "docker host: cannot read the cluster-id records"
  out="$(python3 -I -c "$IDENTITY_PY" "$BASE" "$CLUSTER_ID" "$PVE_HOST" "$STANDALONE" "$DEFAULT_CLUSTER" "$DEFAULT_UUID" \
        "$STATUS_JSON" "$out" "$CA_PEM")" || die "cannot tell which cluster $PVE_HOST belongs to. Nothing was changed."
  while read -r tag rest; do
    case "$tag" in
      ERR) die "$rest" ;; WARN) warn "$rest" ;; ID) IDENTITY=$rest ;; CA) ID_CA=$rest ;;
      ONDISK) ONDISK+="$rest " ;; LEGACY) LEGACY+=("$rest") ;;
    esac
  done <<< "$out"
  [ -n "$IDENTITY" ] || die "cannot tell which cluster $PVE_HOST belongs to. Nothing was changed."
  echo "  Proxmox cluster-id: $IDENTITY"
}

# ---- Proxmox: roles, user, ACLs ---------------------------------------------------------------------------------------
sorted_csv() { tr ' ,;' '\n\n\n' | sed '/^$/d' | sort -u | paste -sd, -; }

set_roles() {
  local have name want cur
  echo "1. Roles"
  have="$(pve pveum role list --output-format json)" || die "pveum role list failed"
  for name in "${ROLE_NAMES[@]}"; do
    want="$(sorted_csv <<< "${ROLES[$name]}")"
    cur="$(js 'print(next(("=" + str(r.get("privs") or "") for r in d if r.get("roleid") == a[0]), ""))' "$name" <<< "$have")"
    if [ -z "$cur" ]; then step "create role $name" pve pveum role add "$name" --privs "$want"
    elif [ "$(sorted_csv <<< "${cur#=}")" != "$want" ]; then
      step "set role $name exactly (it has: ${cur#=})" pve pveum role modify "$name" --privs "$want"
    else echo "  ok: role $name"; fi
  done
}

USER_EXISTS=0
set_user() {
  local users what=read
  [ "$KIND" = read ] || what=write
  [ "$KIND" != incoming ] || what=incoming
  echo "2. User"
  users="$(pve pveum user list --output-format json)" || die "pveum user list failed"
  if [ "$(js 'print(int(any(u.get("userid") == a[0] for u in d)))' "$PVE_USER" <<< "$users")" = 1 ]; then
    echo "  ok: user $PVE_USER"; USER_EXISTS=1; return
  fi
  step "create user $PVE_USER (no password)" pve pveum user add "$PVE_USER" --comment "overvisor $what identity, created $(date +%F)"
  [ $DRY_RUN = 1 ] || USER_EXISTS=1
}

PLAN=()   # "path role propagate"
make_plan() {
  local storages line
  if [ "$KIND" = read ]; then PLAN=("/ PVEAuditor 1"); return; fi
  if [ "$KIND" = incoming ]; then make_incoming_plan; return; fi
  storages="$(pve pvesh get /storage --output-format json)" || die "pvesh get /storage failed"
  PLAN=("/vms OvervisorOps 1")
  storages="$(js '
import re
used, iso = [], []
for s in d:
    n = str(s.get("storage", ""))
    if not re.fullmatch("[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]", n):
        sys.exit("unexpected storage name")
    c = set(re.split(r"[,;\s]+", str(s.get("content") or "")))
    if c & {"images", "rootdir", "iso", "vztmpl", "backup", "import", "snippets"}: used.append(n)
    if c & {"iso", "vztmpl"}: iso.append(n)
for n in sorted(used): print("/storage/%s OvervisorOps 1" % n)
for n in sorted(iso): print("/storage/%s OvervisorIsoAdmin 1" % n)' <<< "$storages")" || die "$PVE_HOST: unexpected storage list"
  while read -r line; do [ -z "$line" ] || PLAN+=("$line"); done <<< "$storages"
  PLAN+=("/sdn/zones/localnetwork OvervisorOps 1" "/mapping OvervisorOps 1" "/nodes OvervisorOps 1" "/ OvervisorCluster 0")
  [ $NODE_CONFIG = 0 ] || PLAN+=("/nodes OvervisorNode 1")
  [ $SDN_CONFIG = 0 ] || PLAN+=("/sdn OvervisorSdn 1")
}

make_incoming_plan() {  # the storages and zones that were named must be there: a typing mistake stops before any change
  local list want out line
  list="$(pve pvesh get /storage --output-format json)" || die "pvesh get /storage failed"
  want="$(IFS=,; printf '%s' "${STORAGES[*]}")"
  out="$(js '
import re
have = {str(s.get("storage", "")): set(re.split(r"[,;\s]+", str(s.get("content") or ""))) for s in d}
for n in sorted(set(a[0].split(","))):
    if n not in have: sys.exit("the cluster has no storage " + n)
    if "images" not in have[n]: sys.exit("storage " + n + " does not take disks of VMs (content images)")
    print("/storage/%s OvervisorIncomingStorage 1" % n)' "$want" <<< "$list")" || die "$PVE_HOST: cannot use these --storage. Nothing was changed."
  PLAN=("/ OvervisorIncoming 0" "/vms OvervisorIncomingGuests 1")
  while read -r line; do [ -z "$line" ] || PLAN+=("$line"); done <<< "$out"
  PLAN+=("/sdn/zones/localnetwork OvervisorIncomingNet 1")
  [ ${#ZONES[@]} != 0 ] || return 0
  list="$(pve pvesh get /cluster/sdn/zones --output-format json)" || die "pvesh get /cluster/sdn/zones failed"
  want="$(IFS=,; printf '%s' "${ZONES[*]}")"
  out="$(js '
have = {str(z.get("zone", "")) for z in d}
for n in sorted(set(a[0].split(",")) - {"localnetwork"}):
    if n not in have: sys.exit("the cluster has no SDN zone " + n)
    print("/sdn/zones/%s OvervisorIncomingNet 1" % n)' "$want" <<< "$list")" || die "$PVE_HOST: cannot use these --zone. Nothing was changed."
  while read -r line; do [ -z "$line" ] || PLAN+=("$line"); done <<< "$out"
}

# No pipe into grep -q here: grep stops at its match, printf then ends with SIGPIPE, and under pipefail a line of the plan
# counts as "not in the plan" and is removed.
in_plan() {  # in_plan <path> <role>
  local p
  for p in "${PLAN[@]}"; do [[ $p != "$1 $2 "* ]] || return 0; done
  return 1
}

set_acls() {  # set_acls user|token <subject> <exists>: exactly the plan
  local kind=$1 subject=$2 exists=$3 all="" mine="" p path role prop flag
  flag="--${kind}s"
  if [ "$exists" = 1 ]; then
    all="$(pve pveum acl list --output-format json)" || die "pveum acl list failed"
    mine="$(js 'for x in d:
    if x.get("type") == a[0] and x.get("ugid") == a[1]: print(x["path"], x["roleid"], int(x.get("propagate") or 0))' "$kind" "$subject" <<< "$all")"
  fi
  for p in "${PLAN[@]}"; do
    read -r path role prop <<< "$p"
    if grep -qxF -- "$p" <<< "$mine"; then echo "  ok: $path $role ($kind)"; continue; fi
    step "ACL $path $role propagate=$prop for $kind $subject" pve pveum acl modify "$path" --roles "$role" "$flag" "$subject" --propagate "$prop"
  done
  while read -r path role prop; do
    [ -n "$path" ] || continue
    ! in_plan "$path" "$role" || continue
    [ "$role" != OvervisorNode ] || echo "  without --node-config this run takes the role $role away from $kind $subject: Overvisor cannot change the network of the nodes then"
    [ "$role" != OvervisorSdn ] || echo "  without --sdn-config this run takes the role $role away from $kind $subject: Overvisor cannot change SDN then"
    [ "$role" != OvervisorIncomingStorage ] || echo "  this run does not name the storage of $path: no disk can be moved there any more"
    [ "$role" != OvervisorIncomingNet ] || echo "  this run does not name the zone of $path: no network card can be moved there any more"
    step "remove ACL $path $role for $kind $subject (not in the plan)" pve pveum acl delete "$path" --roles "$role" "$flag" "$subject"
  done <<< "$mine"
}

# ---- docker host: directory, CA ---------------------------------------------------------------------------------------
DIR_EXISTS=0
set_dir() {
  local s
  [ $OWN_DIR = 1 ] || { DIR_EXISTS=1; return 0; }
  echo "3. docker host directory $DIR"
  s="$(app "sudo -n sh -c 'if [ -d $DIR ]; then stat -c %u:%g:%a $DIR; else echo missing; fi'" </dev/null)" || die "docker host: cannot inspect $DIR"
  if [ "$s" = missing ]; then
    case "$ONDISK" in *" $CLUSTER_ID "*) [ $IS_DEFAULT = 1 ] || die "docker host: $CLUSTER_ID has a cluster-id record but no directory $DIR. Is it the cluster on the single-file mounts ($BASE/pve/token)? Then run again with --default-cluster $CLUSTER_ID: without it the running API would lose its token. Nothing was changed. If its directory was removed on purpose, remove $BASE/pve/.records/$CLUSTER_ID too." ;; esac
    step "create directory $DIR (10098:10098 0750)" run_app "sudo -n install -d -o 10098 -g 10098 -m 0750 $DIR"
    [ $DRY_RUN = 1 ] || DIR_EXISTS=1
  else
    DIR_EXISTS=1
    if [ "$s" != 10098:10098:750 ]; then
      step "fix owner/mode of directory $DIR (is $s)" run_app "sudo -n chown 10098:10098 $DIR && sudo -n chmod 0750 $DIR"
    else echo "  ok: $DIR (10098:10098 0750)"; fi
  fi
}
run_app() { app "$1" </dev/null || die "docker host: command failed"; }
put_ca() { printf '%s\n' "$CA_PEM" | write_file "$1" "$CA_FILE" 0 0 0444 "$2" || die "could not write $CA_FILE"; }

FINGERPRINT=""
set_ca() {
  local have="" want
  echo "4. Cluster CA"
  FINGERPRINT="$(python3 -I -c 'import hashlib, ssl, sys
h = hashlib.sha256(ssl.PEM_cert_to_DER_cert(sys.argv[1].strip())).hexdigest().upper()
print(":".join(h[i:i + 2] for i in range(0, 64, 2)))' "$CA_PEM" 2>/dev/null)" || die "$PVE_HOST: /etc/pve/pve-root-ca.pem holds no PEM certificate"
  echo "  SHA-256 fingerprint: $FINGERPRINT"
  want="$(printf '%s\n' "$CA_PEM" | sha)"
  if [ $DIR_EXISTS = 1 ]; then have="$(inspect_file "$CA_FILE")" || exit 1; fi
  if [ -z "$have" ]; then step "copy the CA to $CA_FILE (0:0 0444)" put_ca install-new "$want"
  elif [ "${have##* }" != "$want" ]; then step "replace $CA_FILE (it holds a different certificate)" put_ca install "$want"
  elif [ "${have%% *}" != 0:0:444 ]; then step "fix owner/mode of $CA_FILE (is ${have%% *})" write_file chown "$CA_FILE" 0 0 0444 ""
  else echo "  ok: $CA_FILE (same sha256, 0:0 0444)"; fi
}

# ---- the token --------------------------------------------------------------------------------------------------------
# Every op call can bring up 1Password's approval prompt, so a run makes one: it reads the item, or it creates it. Only
# replacing a token whose item exists takes more.
op_json_hash() {  # item JSON on stdin: sha256 of its credential, nothing when op does not show a token secret
  python3 -I -c 'import hashlib, json, re, sys
try:
    t = sys.stdin.read()
    d = json.JSONDecoder().raw_decode(t[t.index("{"):])[0]
    v = next(str(f.get("value", "")) for f in d["fields"] if "credential" in (f.get("id"), f.get("label")))
except Exception:
    v = ""
if re.fullmatch("[0-9a-fA-F-]{36}", v): print(hashlib.sha256(v.encode()).hexdigest())'
}
OP_ITEM=0 OP_HASH=""
op_unread() {  # a first run does not read: that would be a second prompt
  echo "  1Password is not asked whether $VAULT has an item $ITEM already. If one is left from an earlier installation, archive it first: a second one with this title would stop the next run."
}
op_read() {  # sets OP_ITEM and OP_HASH; not for a subshell
  local out
  echo "  1Password: reading item $ITEM (approve the prompt if one appears)"
  if ! out="$(op item get "$ITEM" --vault "$VAULT" --format json --reveal 2>&1)"; then
    # only this answer means "missing": a dismissed prompt or a wrong vault must never remint a token that is in use
    [[ $out =~ isn.t\ an\ item ]] || die "1Password: op item get failed, the token was not touched: $out"
    return 0
  fi
  OP_ITEM=1
  OP_HASH="$(printf '%s' "$out" | op_json_hash)"
  [ -n "$OP_HASH" ] || die "1Password: item $ITEM exists, but op does not show a token secret in its credential field. Check the item, and that op is 2.30 or later (item get --reveal); if the item is no use, archive it and run again."
}
op_store() {  # op_store <sha256>: the secret on stdin; replaces the item that op_read found
  local out have
  echo "  1Password: storing item $ITEM (approve the prompt if one appears)"
  [ $OP_ITEM = 0 ] || op item delete "$ITEM" --vault "$VAULT" --archive </dev/null >/dev/null || die "op item delete --archive failed"
  out="$(write_op_item)" || die "op item create failed"
  have="$(printf '%s' "$out" | op_json_hash)"
  if [ -z "$have" ]; then
    warn "1Password stored the item $VAULT/$ITEM, but its answer does not show the secret, so the two could not be compared. The token stays. Check by hand that this prints $1: op item get '$ITEM' --vault '$VAULT' --fields label=credential --reveal | tr -d '\n' | sha256sum"
    return 0
  fi
  [ "$have" = "$1" ] || die "the 1Password item does not hold the token (sha256 differs)"
  echo "  ok: 1Password $VAULT/$ITEM holds the token (sha256 matches)"
}
write_op_item() {  # the secret on stdin
  local url="https://${PVE_HOST#*@}:8006" what="Proxmox $KIND token for cluster $CLUSTER_ID" revoke="pveum user token remove"
  [ "$KIND" != pbs ] || { url="https://${PBS_HOST#*@}:8007"; what="token for the backup server $SERVER_ID"; revoke="proxmox-backup-manager user delete-token"; }
  python3 -I -c '
import json, sys
title, token_id, url, notes = sys.argv[1:]
print(json.dumps({"title": title, "category": "API_CREDENTIAL", "fields": [
    {"id": "username", "type": "STRING", "label": "username", "value": token_id},
    {"id": "credential", "type": "CONCEALED", "label": "credential", "value": sys.stdin.read()},
    {"id": "hostname", "type": "STRING", "label": "hostname", "value": url},
    {"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain", "value": notes}]}))' \
    "$ITEM" "$TOKEN_ID" "$url" \
    "overvisor's $what, minted $(date +%F) by overvisor-token.sh. On the docker host at $TOKEN_FILE. Revoke: ssh $PVE_HOST $revoke $PVE_USER $TOKEN_NAME" \
    | op item create --vault "$VAULT" --format json --reveal -
}

MINTED=0 REMOVED_OLD=0 ASKED_OLD=0
undo_mint() {  # EXIT trap while a token is being made: the script stopped half way
  local rc=$?
  trap - EXIT
  if [ $MINTED = 1 ]; then
    if pve pveum user token remove "$PVE_USER" "$TOKEN_NAME" >/dev/null 2>&1; then warn "The token step failed after minting; token $TOKEN_ID was removed again. $TOKEN_FILE (or the 1Password item) may hold that dead secret: run the script again."
    else warn "The token step failed after minting and token $TOKEN_ID could NOT be removed. By hand: ssh $PVE_HOST pveum user token remove $PVE_USER $TOKEN_NAME"; fi
  elif [ $REMOVED_OLD = 1 ]; then
    warn "The token step failed after the old token was removed and before a new one existed: overvisor's ${KIND}s of $CLUSTER_ID fail until this script succeeds. Run it again."
  fi
  [ $rc -ne 0 ] || rc=1
  exit $rc
}

mint() {  # mint <token exists> <file exists>
  local json secret want
  trap undo_mint EXIT
  trap 'exit 130' INT TERM HUP
  if [ "$1" = 1 ]; then pve pveum user token remove "$PVE_USER" "$TOKEN_NAME" >/dev/null || die "could not remove the old token"; REMOVED_OLD=1; fi
  # from here on the token may exist even if the answer is lost
  MINTED=1
  json="$(pve pveum user token add "$PVE_USER" "$TOKEN_NAME" --privsep 1 --comment "overvisor ${KIND}, $(date +%F)" --output-format json)" || die "pveum user token add failed"
  secret="$(printf '%s' "$json" | js 'import re
s = str(d.get("value", ""))
if d.get("full-tokenid") != a[0] or not re.fullmatch("[0-9a-fA-F-]{36}", s): sys.exit("Proxmox returned an unexpected token")
print(s)' "$TOKEN_ID")" || die "Proxmox returned an unexpected token"
  json=""
  want="$(printf '%s' "$secret" | sha)"
  printf '%s' "$secret" | write_file "$([ "$2" = 1 ] && echo install || echo install-new)" "$TOKEN_FILE" 10098 10098 0400 "$want" || die "could not write $TOKEN_FILE"
  echo "  ok: $TOKEN_FILE on the docker host holds the token (sha256 matches), 10098:10098 0400"
  if [ "$STORE" = onepassword ]; then op_store "$want" < <(printf '%s' "$secret"); fi
  secret=""
  trap - EXIT INT TERM HUP
}

TOKEN_EXISTS=0
set_token() {
  local tokens state=missing file="" fhash="" reason="" verb=mint
  echo "5. Token"
  if [ $USER_EXISTS = 1 ]; then
    tokens="$(pve pveum user token list "$PVE_USER" --output-format json)" || die "pveum user token list failed"
    state="$(js 'print(next(("privsep" if str(t.get("privsep")) == "1" else "noprivsep" for t in d if t.get("tokenid") == a[0]), "missing"))' "$TOKEN_NAME" <<< "$tokens")"
  fi
  if [ $DIR_EXISTS = 1 ]; then file="$(inspect_file "$TOKEN_FILE")" || exit 1; fi
  fhash="${file##* }"
  # no token and no file: a first run, nothing to compare
  if [ "$STORE" = onepassword ]; then if [ "$state$file" != missing ]; then op_read; else op_unread; fi; fi
  if [ "$state" = missing ]; then reason="the token does not exist"
  elif [ "$state" = noprivsep ]; then reason="the token exists without privilege separation"
  elif [ -z "$file" ]; then reason="the token exists but $TOKEN_FILE is missing (its secret cannot be read back)"
  elif [ "$STORE" = onepassword ] && [ -z "$OP_HASH" ]; then reason="the token exists but the 1Password item is missing (its secret cannot be read back)"
  elif [ "$STORE" = onepassword ] && [ "$OP_HASH" != "$fhash" ]; then reason="$TOKEN_FILE and the 1Password item hold different secrets"; fi
  if [ -z "$reason" ]; then
    TOKEN_EXISTS=1
    if [ "$STORE" = onepassword ]; then echo "  ok: token exists, privsep 1; $TOKEN_FILE and the 1Password item hold the same secret (sha256)"
    else echo "  ok: token exists, privsep 1, and so does $TOKEN_FILE (Proxmox never shows a secret again, so the two cannot be compared; if the API refuses the token, remove the file and run again)"; fi
    [ "${file%% *}" = 10098:10098:400 ] || step "fix owner/mode of $TOKEN_FILE (is ${file%% *})" write_file chown "$TOKEN_FILE" 10098 10098 0400 ""
    return
  fi
  [ "$state" = missing ] || verb=remint
  step "$verb token $TOKEN_ID (privsep 1): $reason" mint "$([ "$state" = missing ] && echo 0 || echo 1)" "$([ -n "$file" ] && echo 1 || echo 0)"
  [ $DRY_RUN = 1 ] || TOKEN_EXISTS=1
}

# ---- what can the token do? -------------------------------------------------------------------------------------------
check_permissions() {
  local perm want="" r p
  echo "6. Effective privileges of the token"
  for p in "${PLAN[@]}"; do read -r _ r _ <<< "$p"; want+=" ${ROLES[$r]:-}"; done
  want="$(sorted_csv <<< "$want")"
  if [ $TOKEN_EXISTS = 0 ]; then echo "  the token does not exist yet (dry run)"; return 0; fi
  perm="$(pve pveum user token permissions "$PVE_USER" "$TOKEN_NAME" --output-format json)" || die "pveum user token permissions failed"
  if [ "$KIND" = incoming ]; then check_incoming "$perm"; return; fi
  js '
kind, want = a[0], set(x for x in a[1].split(",") if x)
have = {p for v in d.values() for p in v}
for p in sorted(have): print("    " + p)
bad = []
if kind == "read":
    w = sorted(p for p in have if not p.endswith(".Audit"))
    m = sorted({"Datastore.Audit", "Sys.Audit", "VM.Audit"} - have)
    if w: bad.append("write privileges (not allowed on the read token): " + ", ".join(w))
    for p in sorted({"Mapping.Audit", "VM.GuestAgent.Audit"} - have):
        print("  WARNING: the read token lacks %s (docs/PVE-PRIVILEGES.md)" % p)
else:
    # what this dry run would give or take away: today the token does not have it yet, or still has it
    turn = {"SDN.Allocate"} if a[2] == "1" else set()
    for p in sorted((want ^ have) & turn): print("  after a real run the token %s: %s" % ("also has" if p in want else "does not have any more", p))
    m = sorted(want - have - turn)
    x = sorted(have - want - turn)
    if x: bad.append("not expected: " + ", ".join(x))
    acc = sorted(k for k, v in d.items() if v and (k == "/access" or k.startswith("/access/")))
    if acc: bad.append("privileges on /access: " + ", ".join(acc))
if m: bad.append("missing: " + ", ".join(m))
for b in bad: print("  " + b)
print("  FAIL" if bad else "  PASS: %d privileges" % len(have))
sys.exit(1 if bad else 0)' "$KIND" "$want" "$DRY_RUN" <<< "$perm"
}

check_incoming() {  # check_incoming <permissions>: path by path, because this token leaves the API
  local args=() p path role prop priv
  for p in "${PLAN[@]}"; do
    read -r path role prop <<< "$p"
    for priv in ${ROLES[$role]}; do args+=("$path $priv $prop"); done
  done
  js '
dry = a[0] == "1"
want = [x.split() for x in a[1:]]
have = sorted((path, p) for path, v in d.items() for p in v)
for path, p in have: print("    %s %s" % (path, p))
extra = [(path, p) for path, p in have
         if not any(p == w and (path == q or prop == "1" and path.startswith(q + "/")) for q, w, prop in want)]
missing = [(q, w) for q, w, prop in want if w not in (d.get(q) or {})]
if dry and (extra or missing):
    # a dry run changes nothing, so the token still is as it was
    for path, p in missing: print("  after a real run the token also has: %s on %s" % (p, path))
    for path, p in extra: print("  after a real run the token does not have any more: %s on %s" % (p, path))
    extra, missing = [], []
for path, p in extra: print("  not expected: %s on %s" % (p, path))
for path, p in missing: print("  missing: %s on %s" % (p, path))
print("  FAIL" if extra or missing else "  PASS: %d privileges" % len(have))
sys.exit(1 if extra or missing else 0)' "$DRY_RUN" "${args[@]}" <<< "$1"
}

# ---- cluster-id records -----------------------------------------------------------------------------------------------
write_record() {  # write_record <cid> <values>: as Write-ClusterRecordFile in the PowerShell scripts
  local d="$BASE/pve/.records/$1" vals=$2 got
  [[ $vals =~ ^[A-Za-z0-9][A-Za-z0-9:._-]{0,79}(\ ca-sha256:[0-9a-f]{64})?$ ]] || die "refusing to record '$vals'"
  run_app "sudo -n install -d -o 0 -g 0 -m 0755 $BASE/pve/.records $d"
  run_app "sudo -n sh -c 'cd $d && if [ -L cluster-id ]; then echo \"cluster-id is a symlink\" >&2; exit 3; fi && if [ \"\$(pwd -P)\" != \"$d\" ] || [ \"\$(stat -c %u .)\" != \"\$(id -u)\" ] || [ -n \"\$(find . -maxdepth 0 \\( -perm /002 -o \\( -perm /020 ! -gid \$(id -g) \\) \\))\" ]; then echo \"$d is not a directory only root can write\" >&2; exit 4; fi && if [ -e cluster-id ] && { [ ! -f cluster-id ] || [ \"\$(stat -c %u:%h cluster-id)\" != \"\$(id -u):1\" ]; }; then echo \"cluster-id is not a regular root-owned file\" >&2; exit 5; fi && if [ -n \"\$(find . -mindepth 1 ! -name cluster-id ! \\( -name .cluster-id.\\?\\?\\?\\?\\?\\? -type f -uid \$(id -u) \\) -print)\" ]; then echo \"unexpected entries in $d\" >&2; exit 6; fi && t=\$(mktemp .cluster-id.XXXXXX) && printf \"%s\\n\" $vals > \"\$t\" && chmod 0444 \"\$t\" && mv -T \"\$t\" cluster-id'"
  got="$(app "sudo -n sh -c 'cd $d && if [ -L cluster-id ] || [ ! -f cluster-id ]; then echo not-regular; else stat -c %u:%g:%a:%h cluster-id; cat cluster-id; fi'" </dev/null | paste -sd' ' -)"
  [ "$got" = "0:0:444:1 $vals" ] || die "docker host: $d/cluster-id does not hold the record after writing it. The token is in place; run the script again."
}
move_record() { case "$ONDISK" in *" $1 "*) ;; *) write_record "$1" "$3" ;; esac; run_app "sudo -n rm -f $2"; }

set_record() {
  local l cid path vals known=0
  echo "7. Cluster-id record on the docker host"
  for l in "${LEGACY[@]+"${LEGACY[@]}"}"; do
    read -r cid path vals <<< "$l"
    step "move the cluster-id record of $cid from $path to $BASE/pve/.records/$cid/cluster-id" move_record "$cid" "$path" "$vals"
    [ "$cid" != "$CLUSTER_ID" ] || known=1
  done
  case "$ONDISK" in *" $CLUSTER_ID "*) known=1 ;; esac
  if [ $known = 1 ]; then echo "  ok: recorded as $IDENTITY"; return; fi
  step "record cluster-id $IDENTITY for $CLUSTER_ID ($BASE/pve/.records/$CLUSTER_ID/cluster-id, 0:0 0444)" write_record "$CLUSTER_ID" "$IDENTITY${ID_CA:+ $ID_CA}"
}

show_entry() {
  echo
  if [ "$KIND" = ops ]; then
    echo "Add to the entry with \"id\": \"$CLUSTER_ID\" in $BASE/clusters.json on the docker host:"
    printf '  "ops_token_id": "%s",\n  "ops_token_file": "%s"%s\n' "$TOKEN_ID" "$CONTAINER_FILE" "$([ $NODE_CONFIG = 0 ] || printf ',\n  "node_config": true')$([ $SDN_CONFIG = 0 ] || printf ',\n  "sdn_config": true')"
    return
  fi
  if [ "$KIND" = incoming ]; then
    echo "Add to the entry with \"id\": \"$CLUSTER_ID\" in $BASE/clusters.json on the docker host:"
    printf '  "incoming_token_id": "%s",\n  "incoming_token_file": "%s"\n' "$TOKEN_ID" "$CONTAINER_FILE"
    echo "VMs of the other clusters can then be moved into $CLUSTER_ID. Then on the docker host: cd $APP_DIR && docker compose up -d --force-recreate overvisor-api"
    return
  fi
  echo "Add this entry to $BASE/clusters.json on the docker host (fill in \"site\"):"
  js 'import ipaddress
cl = next((x for x in d if x.get("type") == "cluster"), None)
nodes = sorted((x for x in d if x.get("type") == "node"), key=lambda x: (int(x.get("nodeid") or 0), str(x.get("name"))))
def url(ip):
    i = ipaddress.ip_address(ip)
    return "https://%s:8006" % ("[%s]" % i if i.version == 6 else i)
print(json.dumps({"id": a[0], "name": (cl or nodes[0]).get("name"), "site": "<fill in>", "endpoints": [url(n["ip"]) for n in nodes],
                  "ca": "/run/secrets/pve/%s/pve-root-ca.pem" % a[0], "read_token_id": a[1], "read_token_file": a[2]}, indent=2))' \
    "$CLUSTER_ID" "$TOKEN_ID" "$CONTAINER_FILE" <<< "$STATUS_JSON"
  echo "CA SHA-256 fingerprint: $FINGERPRINT"
  echo "For writes, run: scripts/overvisor-token.sh ops with the same options"
}

# ---- a Proxmox Backup Server (pbs) ------------------------------------------------------------------------------------
# Everything is read and every refusal made before the first change. The directories are root's alone, so nothing but
# root can put a link there; the files are written by the same programs as above all the same.
PBM=proxmox-backup-manager
PBS_CERT=/etc/proxmox-backup/proxy.pem
CERT_FILE="$DIR/cert.pem"
PBS_DIRS_SH='for d in /etc/overvisor /etc/overvisor/pbs /etc/overvisor/pbs/*; do if [ -L "$d" ]; then echo "$d symlink"; elif [ -d "$d" ]; then echo "$d $(stat -c %u:%a "$d")"; elif [ -e "$d" ]; then echo "$d not-a-directory"; else echo "$d missing"; fi; done'
pbm() { pve "$PBM" "$@"; }
pbm_json() { pbm "$@" --output-format json || die "$PBS_HOST: $PBM $1 $2 failed"; }

# Prints ERR <why>, or WARN lines and "ACL <path> <role>": the lines of docs/PBS-PRIVILEGES.md for these datastores and
# for the remotes that their sync jobs use. A job with an end that the token may not see is left out of the answers of
# the backup server without a word, so it is named here.
PBS_PLAN_PY='
import json, re, sys
stores, jobs = json.loads(sys.argv[1]), json.loads(sys.argv[2])
want = [x for x in sys.argv[3].split(",") if x]
def stop(why):
    print("ERR " + why)
    sys.exit(0)
SAFE = "[A-Za-z0-9_][A-Za-z0-9._-]{1,63}"
have = sorted(str(d.get("name", "")) for d in stores)
if not all(re.fullmatch(SAFE, n) for n in have):
    stop("the backup server reports an unexpected datastore name.")
if not have:
    stop("the backup server has no datastore.")
for n in want:
    if n not in have:
        stop("the backup server has no datastore %s (it has: %s)." % (n, ", ".join(have)))
see, remotes = set(want or have), set()
for j in sorted(jobs, key=lambda j: str(j.get("id"))):
    jid, store, remote, other = (str(j.get(k) or "") for k in ("id", "store", "remote", "remote-store"))
    if not all(re.fullmatch(SAFE, x) for x in [jid, store] + ([remote] if remote else [])):
        stop("the backup server reports an unexpected sync job.")
    ends = {store} if remote else {store, other}
    if not ends & see:
        continue
    if ends - see:
        print("WARN sync job %s also uses datastore %s, which is not in the list: overvisor will not see that job." % (jid, ", ".join(sorted(ends - see))))
    elif remote:
        remotes.add(remote)
for n in sorted(see):
    print("ACL /datastore/%s DatastoreAudit" % n)
for n in sorted(remotes):
    print("ACL /remote/%s RemoteAudit" % n)
'
# The certificate file on stdin. Prints ERR <why>, or TLS <name>, FP <sha-256>, EXPIRES <date>, WARN lines and then the
# first certificate as PEM (the server certificate; what follows it in the file is its chain). Argument 1 (--remove):
# one that cannot be used any more is only a warning, because taking the access away needs no valid certificate.
PBS_CERT_PY='
import hashlib, re, ssl, sys, tempfile, time
removing = sys.argv[1] == "1"
def stop(why):
    print("ERR " + why)
    sys.exit(0)
def unusable(why):
    if not removing:
        stop(why)
    print("WARN the backup server " + why)
text = sys.stdin.read()
m = re.search("-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\\s]+?-----END CERTIFICATE-----", text)
if not m:
    stop("holds no certificate.")
try:
    der = ssl.PEM_cert_to_DER_cert(m[0])
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:
        f.write(pem)
        f.flush()
        c = ssl._ssl._test_decode_cert(f.name)
    start, end = ssl.cert_time_to_seconds(c["notBefore"]), ssl.cert_time_to_seconds(c["notAfter"])
except Exception:
    stop("holds a certificate that cannot be read.")
day = lambda t: "%04d-%02d-%02d" % time.gmtime(t)[:3]
now = time.time()
if end <= now:
    unusable("holds a certificate that expired on %s. Renew it on the backup server first." % day(end))
if start > now:
    unusable("holds a certificate that is valid only from %s. Check the clocks." % day(start))
label = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
names = [v.lower() for k, v in c.get("subjectAltName", ()) if k == "DNS"]
names = [n for n in names if n != "localhost" and re.fullmatch("%s([.]%s)*" % (label, label), n)]
cn = [v.lower() for rdn in c["subject"] for k, v in rdn if k == "commonName"]
if not names:
    unusable("holds a certificate without a host name of its own (only localhost, addresses or wildcards), so there is no name to check it against.")
pick = [n for n in cn if n in names and "." in n] + [n for n in names if "." in n] + names
print("TLS " + (pick + ["(none)"])[0])
h = hashlib.sha256(der).hexdigest().upper()
print("FP " + ":".join(h[i:i + 2] for i in range(0, 64, 2)))
print("EXPIRES " + day(end))
if not removing and end - now < 30 * 86400:
    print("WARN the certificate expires on %s. After renewing it run this script again." % day(end))
if not removing and c["subject"] != c["issuer"]:
    print("WARN the certificate is not self-signed. overvisor accepts exactly this one: run this script again after every renewal.")
print(pem, end="")
'

PBS_ACLS="" PBS_USER=0 PBS_TOKEN=0 CERT_PEM="" CERT_HAVE="" CERT_WANT="" TLS_NAME="" CERT_NOTE="" DIRS_MISSING=() DIRS_CLOSED=() TOKEN_HAVE=""

pbs_acl_lines() {  # pbs_acl_lines <user or token>: its "path role propagate" lines
  js 'for x in d:
    if x.get("ugid_type") == "user" and x.get("ugid") == a[0]: print(x["path"], x["roleid"], int(bool(x.get("propagate"))))' "$1" <<< "$PBS_ACLS"
}

pbs_read_dirs() {  # the directories, and that no other server id holds this certificate
  local out d state rest others=() o h
  out="$(app "sudo -n timeout 30 sh -c '$(base "$PBS_DIRS_SH")'" </dev/null)" || die "docker host: cannot check $BASE/pbs (ssh, or sudo -n?)"
  grep -q "^$BASE " <<< "$out" || die "docker host: could not check $BASE. Nothing was changed."
  while read -r d state; do
    case "$d" in
      "$BASE"|"$BASE/pbs"|"$DIR") ;;
      "$BASE/pbs/"*) [[ ${d##*/} =~ $re_slug && $state =~ ^0:[0-7]{3,4}$ ]] && others+=("$d"); continue ;;
      *) continue ;;
    esac
    if [[ $state =~ ^0:([0-7]{3,4})$ ]] && [ $(( 8#${BASH_REMATCH[1]} & 8#022 )) = 0 ]; then
      # stricter than 0755: safe, but the API (uid 10098) cannot get to its files
      [ "$d" = "$BASE" ] || [ $(( 8#${BASH_REMATCH[1]} & 8#755 )) = $(( 8#755 )) ] || DIRS_CLOSED+=("$d")
      continue
    fi
    if [ "$state" = missing ] && [ "$d" != "$BASE" ]; then continue; fi
    case "$state" in
      [0-9]*) rest="sudo chown root:root $d; sudo chmod 0755 $d" ;;
      missing) rest="sudo install -d -o root -g root -m 0755 $d" ;;
      *) rest="make it a real directory by hand; look first: sudo ls -la ${d%/*}" ;;
    esac
    die "docker host: $d is $state (uid:mode), but it must be a directory that only root can write (root:root 0755). Nothing was changed. Fix it there ($rest) and run again."
  done <<< "$out"
  for d in "$BASE/pbs" "$DIR"; do grep -q "^$d 0:" <<< "$out" || DIRS_MISSING+=("$d"); done
  echo "  docker host: sudo works; only root can write $BASE"
  for o in "${others[@]+"${others[@]}"}"; do
    h="$(inspect_file "$o/cert.pem")" || exit 1
    [ "${h##* }" != "$CERT_WANT" ] || die "$PBS_HOST is the backup server that is set up as ${o##*/} ($o/cert.pem holds its certificate), not $SERVER_ID. Nothing was changed. Check --pbs-host and --server-id."
  done
}

pbs_preflight() {
  local v out tag rest
  echo "0. Checking access"
  v="$(pbm versions)" || die "$PBS_HOST: ssh or $PBM failed"
  v="$(paste -sd' ' - <<< "$v" | tr -s ' ')"
  [[ $v =~ proxmox-backup-server\ 4\. ]] || warn "$PBS_HOST reports '$v'; this script was written against Proxmox Backup Server 4.2"
  echo "  backup server $SERVER_ID, $PBS_HOST: $v"
  out="$(pve cat "$PBS_CERT")" || die "$PBS_HOST: cannot read $PBS_CERT"
  out="$(python3 -I -c "$PBS_CERT_PY" $REMOVE <<< "$out")" || die "cannot check the certificate of $PBS_HOST"
  while read -r tag rest; do
    case "$tag" in
      ERR) die "$PBS_HOST: $PBS_CERT $rest Nothing was changed." ;; WARN) warn "$rest" ;; TLS) TLS_NAME=$rest ;;
      FP) CERT_NOTE=$rest ;; EXPIRES) CERT_NOTE+=", valid until $rest" ;; esac
  done <<< "$out"
  [ -n "$TLS_NAME" ] || die "cannot check the certificate of $PBS_HOST"
  CERT_PEM="$(sed -n '/^-----BEGIN/,$p' <<< "$out")"
  CERT_WANT="$(printf '%s\n' "$CERT_PEM" | sha)"
  echo "  certificate: name $TLS_NAME, SHA-256 $CERT_NOTE"
  pbs_read_dirs
  CERT_HAVE="$(inspect_file "$CERT_FILE")" || exit 1
  rest=""
  if [ -n "$CERT_HAVE" ] && [ "${CERT_HAVE##* }" != "$CERT_WANT" ] && [ $((ROTATE + REMOVE)) != 0 ]; then
    # without --remove an unusable certificate stops the run, so that way out alone would be a dead end
    [ $REMOVE = 0 ] || rest=" If that run refuses the new certificate too (expired, for example), make sure that $PBS_HOST is the right server, delete the saved certificate on the docker host (sudo rm $CERT_FILE) and run --remove again."
    die "$CERT_FILE on the docker host holds another certificate than $PBS_HOST. Nothing was changed. If the certificate was renewed, run this script once without --rotate or --remove first; otherwise check --pbs-host.$rest"
  fi
  out="$(pbm_json user list)" || exit 1
  PBS_USER="$(js 'print(int(any(u.get("userid") == a[0] for u in d)))' "$PVE_USER" <<< "$out")"
  if [ "$(js 'print(next((int(u.get("enable") is False or (u.get("expire") or 0) > 0) for u in d if u.get("userid") == a[0]), 0))' "$PVE_USER" <<< "$out")" = 1 ]; then
    warn "user $PVE_USER is disabled or has an expiry date on the backup server; its token stops working with it"
  fi
  PBS_ACLS="$(pbm_json acl list)" || exit 1
  if [ "$PBS_USER" = 1 ]; then
    out="$(pbm_json user list-tokens "$PVE_USER")" || exit 1
    PBS_TOKEN="$(js 'print(int(any(t.get("token-name") == a[0] for t in d)))' "$TOKEN_NAME" <<< "$out")"
    rest="$(js 'print(", ".join(sorted(str(t.get("token-name")) for t in d if t.get("token-name") != a[0])))' "$TOKEN_NAME" <<< "$out")"
    [ $REMOVE = 0 ] || [ -z "$rest" ] || die "$PVE_USER has other tokens too ($rest), which would be deleted with it. Nothing was changed. Delete those first if nothing uses them."
    if [ "$(js 'print(next((int(t.get("enable") is False or (t.get("expire") or 0) > 0) for t in d if t.get("token-name") == a[0]), 0))' "$TOKEN_NAME" <<< "$out")" = 1 ]; then
      warn "token $TOKEN_ID is disabled or has an expiry date on the backup server"
    fi
  fi
}

pbs_make_plan() {
  local stores jobs out tag rest want
  stores="$(pbm_json datastore list)" || exit 1
  # without --sync-direction all the push jobs are left out
  jobs="$(pbm_json sync-job list --sync-direction all)" || exit 1
  want="$(IFS=,; printf '%s' "${STORES[*]+"${STORES[*]}"}")"
  out="$(python3 -I -c "$PBS_PLAN_PY" "$stores" "$jobs" "$want")" || die "$PBS_HOST: cannot read the datastores and sync jobs"
  while read -r tag rest; do
    case "$tag" in ERR) die "$PBS_HOST: $rest Nothing was changed." ;; WARN) warn "$rest" ;; ACL) PLAN+=("$rest 1") ;; esac
  done <<< "$out"
  [ ${#PLAN[@]} -gt 0 ] || die "$PBS_HOST: cannot read the datastores and sync jobs"
}

pbs_check_token() {  # may this run go on with the token as it is? (before any change)
  TOKEN_HAVE="$(inspect_file "$TOKEN_FILE")" || exit 1
  if [ "$STORE" = onepassword ]; then if [ "$PBS_TOKEN$TOKEN_HAVE" != 0 ]; then op_read; else op_unread; fi; fi
  if [ "$PBS_TOKEN" = 0 ]; then
    [ -z "$TOKEN_HAVE" ] || die "$TOKEN_FILE exists on the docker host, but $PBS_HOST has no token $TOKEN_ID. Is it another backup server? Nothing was changed. Check --pbs-host; if the token was deleted there or the server was installed anew, remove $TOKEN_FILE and $CERT_FILE on the docker host and run again."
    return 0
  fi
  [ $ROTATE = 0 ] || return 0
  [ -n "$TOKEN_HAVE" ] || die "$TOKEN_ID exists on $PBS_HOST, but $TOKEN_FILE does not on the docker host, and a secret cannot be read back. Nothing was changed: another overvisor may use that token. If none does, run again with --rotate, which replaces it."
  if [ "$STORE" = onepassword ]; then
    [ "$OP_HASH" = "${TOKEN_HAVE##* }" ] || die "$TOKEN_ID exists on $PBS_HOST, but the 1Password item $ITEM is missing or holds another secret than $TOKEN_FILE. Nothing was changed. Run again with --rotate to replace the token in both."
  fi
}

pbs_set_acls() {  # pbs_set_acls user|token <subject>: exactly the plan
  local kind=$1 subject=$2 mine p path role prop
  mine="$(pbs_acl_lines "$subject")"
  for p in "${PLAN[@]}"; do
    read -r path role prop <<< "$p"
    if grep -qxF -- "$p" <<< "$mine"; then echo "  ok: $path $role ($kind)"; continue; fi
    step "ACL $path $role for $kind $subject" pbm acl update "$path" "$role" --auth-id "$subject" --propagate true
  done
  while read -r path role prop; do
    [ -n "$path" ] || continue
    ! in_plan "$path" "$role" || continue
    step "remove ACL $path $role for $kind $subject (not in the plan)" pbm acl update "$path" "$role" --auth-id "$subject" --delete true
  done <<< "$mine"
}

pbs_put_cert() { printf '%s\n' "$CERT_PEM" | write_file "$1" "$CERT_FILE" 0 0 0444 "$CERT_WANT" || die "could not write $CERT_FILE"; }
pbs_set_cert() {
  echo "4. The backup server's certificate"
  if [ -z "$CERT_HAVE" ]; then step "copy the certificate to $CERT_FILE (0:0 0444)" pbs_put_cert install-new
  elif [ "${CERT_HAVE##* }" != "$CERT_WANT" ]; then
    warn "$CERT_FILE holds another certificate than $PBS_HOST. Go on only if it was renewed: SHA-256 ${CERT_NOTE%%,*}"
    step "replace $CERT_FILE" pbs_put_cert install
  elif [ "${CERT_HAVE%% *}" != 0:0:444 ]; then step "fix owner/mode of $CERT_FILE (is ${CERT_HAVE%% *})" write_file chown "$CERT_FILE" 0 0 0444 ""
  else echo "  ok: $CERT_FILE (same sha256, 0:0 0444)"; fi
}

pbs_token_gone() {  # does the backup server say that there is no such token? (no answer: false)
  local out
  out="$(pbm user list-tokens "$PVE_USER" --output-format json 2>/dev/null)" || return 1
  [ "$(js 'print(int(any(t.get("token-name") == a[0] for t in d)))' "$TOKEN_NAME" <<< "$out" 2>/dev/null)" = 0 ]
}

pbs_undo_mint() {  # EXIT trap while a token is being made: the script stopped half way
  local rc=$? lost=""
  trap - EXIT
  if [ $ASKED_OLD = 1 ] && [ $((MINTED + REMOVED_OLD)) = 0 ]; then   # the answer to the deletion was lost
    if pbs_token_gone; then REMOVED_OLD=1
    else warn "The token step failed while the old token was being deleted, and it may be gone: then overvisor cannot read $SERVER_ID until this script succeeds. Run it again with --rotate. If that run says that there is no such token, remove $TOKEN_FILE on the docker host and run it again."; fi
  fi
  [ $REMOVED_OLD = 0 ] || lost=" The old token was deleted: overvisor cannot read $SERVER_ID until this script succeeds."
  if [ $((MINTED + REMOVED_OLD)) != 0 ]; then
    if [ $MINTED = 1 ] && pbm user delete-token "$PVE_USER" "$TOKEN_NAME" >/dev/null 2>&1; then warn "The token step failed after minting; token $TOKEN_ID was removed again.$lost Remove $TOKEN_FILE on the docker host if it is there (its secret is dead) and run the script again."
    elif [ $MINTED = 0 ] || pbs_token_gone; then warn "The token step failed before there was a new token.$lost Remove $TOKEN_FILE on the docker host if it is there (its secret is dead) and run the script again."
    else warn "The token step failed after minting and token $TOKEN_ID could NOT be removed. By hand: ssh $PBS_HOST $PBM user delete-token $PVE_USER $TOKEN_NAME.$lost"; fi
  fi
  [ $rc -ne 0 ] || rc=1
  exit $rc
}

pbs_mint() {
  local json secret want
  trap pbs_undo_mint EXIT
  trap 'exit 130' INT TERM HUP
  if [ "$PBS_TOKEN" = 1 ]; then
    ASKED_OLD=1   # from here on the old token may be gone even if the answer is lost
    pbm user delete-token "$PVE_USER" "$TOKEN_NAME" >/dev/null || die "could not remove the old token"
    REMOVED_OLD=1
  fi
  # from here on the token may exist even if the answer is lost
  MINTED=1
  json="$(pbm user generate-token "$PVE_USER" "$TOKEN_NAME" --comment "overvisor, $(date +%F)" 2>/dev/null)" || die "$PBM user generate-token failed"
  # it prints "Result: {...}" and has no --output-format
  secret="$(printf '%s' "$json" | python3 -I -c 'import json, re, sys
try:
    t = sys.stdin.read()
    d = json.JSONDecoder().raw_decode(t[t.index("{"):])[0]
    s = str(d["value"])
    ok = d["tokenid"] == sys.argv[1] and re.fullmatch("[0-9a-fA-F-]{36}", s)
except Exception:
    ok = False
if not ok: sys.exit(1)
print(s)' "$TOKEN_ID")" || die "the backup server returned an unexpected token"
  json=""
  want="$(printf '%s' "$secret" | sha)"
  printf '%s' "$secret" | write_file "$([ -n "$TOKEN_HAVE" ] && echo install || echo install-new)" "$TOKEN_FILE" 10098 10098 0400 "$want" || die "could not write $TOKEN_FILE"
  echo "  ok: $TOKEN_FILE on the docker host holds the token (sha256 matches), 10098:10098 0400"
  if [ "$STORE" = onepassword ]; then op_store "$want" < <(printf '%s' "$secret"); fi
  secret=""
  trap - EXIT INT TERM HUP
}

pbs_set_token() {
  echo "5. Token"
  if [ "$PBS_TOKEN" = 1 ] && [ $ROTATE = 0 ]; then
    echo "  ok: token $TOKEN_ID exists, and so does $TOKEN_FILE (the backup server never shows a secret again, so the two cannot be compared; if the API is refused, run again with --rotate)"
    [ "${TOKEN_HAVE%% *}" = 10098:10098:400 ] || step "fix owner/mode of $TOKEN_FILE (is ${TOKEN_HAVE%% *})" write_file chown "$TOKEN_FILE" 10098 10098 0400 ""
    return
  fi
  step "$([ "$PBS_TOKEN" = 1 ] && echo "replace" || echo "create") token $TOKEN_ID" pbs_mint
  if [ $DRY_RUN = 0 ]; then PBS_TOKEN=1; fi
}

pbs_check_permissions() {
  local perm
  echo "7. Effective privileges of the token"
  if [ "$PBS_TOKEN" = 0 ] || [ $DRY_RUN = 1 ]; then echo "  not checked in a dry run"; return 0; fi
  perm="$(pbm_json user permissions "$TOKEN_ID")" || exit 1
  js '
want = {p.split()[0]: {"DatastoreAudit": "Datastore.Audit", "RemoteAudit": "Remote.Audit"}[p.split()[1]] for p in a}
bad, n = [], 0
for path, privs in sorted(d.items()):
    for p in sorted(privs):
        ok = any(p == w and (path == q or path.startswith(q + "/")) for q, w in want.items())
        n += ok
        print("    %s %s" % (path, p))
        if not ok: bad.append("not expected: %s on %s" % (p, path))
for path, p in sorted(want.items()):
    if not (d.get(path) or {}).get(p): bad.append("missing: %s on %s" % (p, path))
for b in bad: print("  " + b)
print("  FAIL" if bad else "  PASS: %d privileges, all read-only" % n)
sys.exit(1 if bad else 0)' "${PLAN[@]}" <<< "$perm"
}

pbs_show_entry() {
  local entry
  echo
  echo "Add this entry to \"backup_servers\": [ ] in $BASE/site.json on the docker host:"
  entry="$(python3 -I -c '
import ipaddress, json, sys
sid, host, tls, token, path = sys.argv[1:]
try:
    ip = ipaddress.ip_address(host)
    host = "[%s]" % ip if ip.version == 6 else str(ip)
except ValueError:
    host = "<its IP address>"
print(json.dumps({"id": sid, "name": sid, "endpoint": "https://%s:8007" % host, "tls_name": tls,
                  "cert": "/run/secrets/pbs/%s/cert.pem" % sid, "token_id": token, "token_file": path,
                  "addresses": []}, indent=2))' "$SERVER_ID" "${PBS_HOST#*@}" "$TLS_NAME" "$TOKEN_ID" "$CONTAINER_FILE")"
  printf '%s\n' "$entry"
  [[ $entry != *"<its IP address>"* ]] || echo "endpoint: put the backup server's IP address in. The API does not start with a name there."
  echo "addresses: what the Proxmox storages call this server. On a node, pvesm status lists the storages; the \"server\" value of each pbs one in /etc/pve/storage.cfg goes here, in quotes, unless it is the endpoint's address. Without it the guests' copies cannot be found."
  echo "In $APP_DIR/.env: OVERVISOR_PBS_SECRETS_DIR=$BASE/pbs"
  echo "Then on the docker host: cd $APP_DIR && docker compose up -d --force-recreate overvisor-api"
}

pbs_remove() {
  local who path role prop left
  echo "1. ACL lines"
  # Deleting the user leaves its own ACL lines behind (and before 3.4 the token's too), so they go first, by name.
  while read -r who path role prop; do
    [ -n "$who" ] || continue
    step "remove ACL $path $role of $who" pbm acl update "$path" "$role" --auth-id "$who" --delete true
  done <<< "$(js 'for x in d:
    if x.get("ugid_type") == "user" and (x.get("ugid") == a[0] or str(x.get("ugid")).startswith(a[0] + "!")): print(x["ugid"], x["path"], x["roleid"], 1)' "$PVE_USER" <<< "$PBS_ACLS")"
  echo "2. Token and user"
  if [ "$PBS_TOKEN" = 1 ]; then step "delete token $TOKEN_ID" pbm user delete-token "$PVE_USER" "$TOKEN_NAME"; else echo "  ok: no token $TOKEN_ID"; fi
  if [ "$PBS_USER" = 1 ]; then step "delete user $PVE_USER" pbm user remove "$PVE_USER"; else echo "  ok: no user $PVE_USER"; fi
  if [ $DRY_RUN = 0 ]; then
    PBS_ACLS="$(pbm_json acl list)" || exit 1
    left="$(js 'print(sum(1 for x in d if str(x.get("ugid")).split("!")[0] == a[0]))' "$PVE_USER" <<< "$PBS_ACLS")"
    [ "$left" = 0 ] || die "$PBS_HOST still has $left ACL line(s) of $PVE_USER: $PBM acl list"
    left="$(pbm_json user list)" || exit 1
    [ "$(js 'print(int(any(u.get("userid") == a[0] for u in d)))' "$PVE_USER" <<< "$left")" = 0 ] || die "$PBS_HOST still has the user $PVE_USER"
    echo "  ok: nothing of $PVE_USER is left on the backup server"
  fi
}

main_pbs() {
  local d pass=1
  [ $DRY_RUN = 0 ] || echo "DRY RUN: reads and checks only; nothing is changed."
  echo "Backup server $SERVER_ID via $PBS_HOST; docker host $APP_HOST, file $TOKEN_FILE$([ "$STORE" = file ] || echo "; 1Password item $VAULT/$ITEM")"
  pbs_preflight
  if [ $REMOVE = 1 ]; then pbs_remove
  else
    pbs_make_plan
    pbs_check_token
    echo "1. User"
    if [ "$PBS_USER" = 1 ]; then echo "  ok: user $PVE_USER"
    else step "create user $PVE_USER (no password)" pbm user create "$PVE_USER" --comment "overvisor read identity, created $(date +%F)"; fi
    echo "2. ACLs of the user"
    pbs_set_acls user "$PVE_USER"
    echo "3. docker host directory $DIR"
    for d in "${DIRS_MISSING[@]+"${DIRS_MISSING[@]}"}"; do step "create directory $d (0:0 0755)" run_app "sudo -n install -d -o 0 -g 0 -m 0755 $d"; done
    for d in "${DIRS_CLOSED[@]+"${DIRS_CLOSED[@]}"}"; do step "set directory $d to 0:0 0755 (the API could not enter it)" run_app "sudo -n install -d -o 0 -g 0 -m 0755 $d"; done
    [ $((${#DIRS_MISSING[@]} + ${#DIRS_CLOSED[@]})) != 0 ] || echo "  ok: only root can write it"
    pbs_set_cert
    pbs_set_token
    echo "6. ACLs of the token"
    # a new token has none: deleting the old one took its lines along
    if [ $DRY_RUN = 0 ]; then PBS_ACLS="$(pbm_json acl list)" || exit 1
    elif [ $ROTATE = 1 ]; then PBS_ACLS="[]"; fi
    pbs_set_acls token "$TOKEN_ID"
    pbs_check_permissions || pass=0
  fi
  echo
  if [ $CHANGES = 0 ]; then echo "Nothing to change."
  elif [ $DRY_RUN = 1 ]; then echo "$CHANGES change(s) would be made."
  else echo "$CHANGES change(s) made."; fi
  [ $pass = 1 ] || die "the token's effective privileges are not what they must be (see above)"
  if [ $REMOVE = 0 ]; then pbs_show_entry; return; fi
  echo "On the docker host, by hand: take $SERVER_ID out of \"backup_servers\" in $BASE/site.json (and, if it was the last one, OVERVISOR_PBS_SECRETS_DIR out of $APP_DIR/.env), run docker compose up -d --force-recreate overvisor-api in $APP_DIR, then sudo rm -r $DIR"
  [ "$STORE" = file ] || echo "The 1Password item $VAULT/$ITEM holds a dead secret: archive it."
}

main() {
  local pass=1
  [ $DRY_RUN = 0 ] || echo "DRY RUN: reads and checks only; nothing is changed."
  echo "Cluster $CLUSTER_ID via $PVE_HOST; docker host $APP_HOST, file $TOKEN_FILE$([ "$STORE" = file ] || echo "; 1Password item $VAULT/$ITEM")"
  [ $IS_DEFAULT = 0 ] || [ "$KIND" != read ] || warn "$CLUSTER_ID with --force: a remint makes $BASE/pve/token (the running API) stale."
  preflight
  make_plan
  [ "$KIND" = read ] || set_roles
  set_user
  set_acls user "$PVE_USER" $USER_EXISTS
  set_dir
  [ "$KIND" != read ] || set_ca
  set_token
  set_acls token "$TOKEN_ID" $TOKEN_EXISTS
  check_permissions || pass=0
  [ $pass = 0 ] || set_record
  echo
  if [ $CHANGES = 0 ]; then echo "Nothing to change."
  elif [ $DRY_RUN = 1 ]; then echo "$CHANGES change(s) would be made."
  else echo "$CHANGES change(s) made."; fi
  [ $pass = 1 ] || die "the token's effective privileges are not what they must be (see above)"
  show_entry
}
if [ "$KIND" = pbs ]; then main_pbs; else main; fi
