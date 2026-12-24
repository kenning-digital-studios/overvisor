# SPDX-License-Identifier: AGPL-3.0-or-later
# deploy-lib.sh: the helpers a deploy/manual-steps.json check may use (DEPLOY-01). Sourced by scripts/deploy.sh (the
# copy from the release being deployed) before each check runs in `bash -c`. Every helper is read-only, and none reads
# a secret: files are looked at by stat (type, owner, mode), nginx by `nginx -T` (configuration only), .env by its
# lines (ids and paths, never a secret; the secrets are files, DEPLOY.md §4, §12.1).
#
#   path_ok <path>                  stat matches its host_paths entry in manual-steps.json (type, owner, mode); the
#                                   path is where compose takes it from (.env OVERVISOR_*_DIR etc., review M3)
#   env_has <NAME>                  .env has NAME=<non-empty>
#   env_valid <NAME> host|domains   .env has NAME, and it is one host name, or a list of domains (never "*")
#   signin_is entra|oidc            the kind of sign-in: .env's OVERVISOR_SIGNIN, entra when there is no such line
#   env_has_for entra|oidc <NAME>   env_has, but only with that kind of sign-in
#   signin_configured               .env has what that kind needs, and names who may sign in (OIDC-01)
#   cluster_configured              .env has OVERVISOR_CLUSTERS_FILE, or OVERVISOR_CLUSTER_ID and PVE_ENDPOINTS
#   env_is <NAME> <value>           .env has NAME=<value>
#   env_file_ok <NAME> '<type>|<uid:gid>|<mode>'   the file .env's NAME points at has that stat
#   env_file_ok_if_set <NAME> '…'   the same, or .env has no NAME
#   host_nginx_routes legacy|cluster|legacy,cluster   host nginx routes the console websocket and upload paths as such
#   host_nginx_has_site             host nginx has a server for OVERVISOR_PUBLIC_HOST on 443
#                                   (both pass when .env has OVERVISOR_NGINX_SITE_FILE=none: another reverse proxy)
#   checkout_writable               the live checkout, its .git and .env belong to the deploying user (git, build-env.sh)
#
# Environment (set by deploy.sh): PM_DEPLOY_DIR (the live deployment, /opt/overvisor: its .env and checkout, also
# when deploy.sh --check runs from another clone; PM_REPO is the same, for helpers of older releases), PM_MANIFEST
# (manual-steps.json of the release), PM_TOOL (deploytool.py of the release), PM_SUDO (default "sudo -n"),
# PM_PUBLIC_HOST (default: OVERVISOR_PUBLIC_HOST in the live .env).

: "${PM_SUDO:=sudo -n}"
: "${PM_DEPLOY_DIR:=${PM_REPO:-/opt/overvisor}}"
: "${PM_PUBLIC_HOST:=$(python3 "$PM_TOOL" env-get "$PM_DEPLOY_DIR/.env" OVERVISOR_PUBLIC_HOST 2>/dev/null || true)}"

pm_stat() {  # "%F|%u:%g|%a" of a path, by stat only (sudo: /etc/overvisor is not readable by the deploying user)
  $PM_SUDO stat -c '%F|%u:%g|%a' -- "$1" 2>/dev/null || echo "missing"
}

path_ok() {
  local actual got why shown
  actual="$(python3 "$PM_TOOL" resolve-path "$PM_MANIFEST" "$1" --env "$PM_DEPLOY_DIR/.env")" || return 1
  case "$actual" in
    -*) echo "  $1: not used (${actual#-?})" >&2; return 0 ;;
  esac
  shown="$1"; [ "$actual" = "$1" ] || shown="$actual ($1)"
  got="$(pm_stat "$actual")"
  why="$(python3 "$PM_TOOL" path-check "$PM_MANIFEST" "$1" "$got")" && return 0
  echo "  $shown: $why" >&2
  return 1
}

env_readable() {  # the live .env can be read (review M4: an unreadable .env is not "no such line")
  [ -r "$PM_DEPLOY_DIR/.env" ] && return 0
  if [ -e "$PM_DEPLOY_DIR/.env" ]; then echo "  $PM_DEPLOY_DIR/.env is not readable by $(id -un)" >&2
  else echo "  there is no $PM_DEPLOY_DIR/.env" >&2; fi
  return 1
}

pm_env() {  # the value of one line of the live .env, or fail
  python3 "$PM_TOOL" env-get "$PM_DEPLOY_DIR/.env" "$1"
}

env_has() {
  local v
  env_readable || return 1
  v="$(pm_env "$1")" && [ -n "$v" ] && return 0
  echo "  $PM_DEPLOY_DIR/.env: no $1=<value>" >&2
  return 1
}

env_valid() {
  local v why
  env_has "$1" || return 1
  v="$(pm_env "$1")"
  why="$(python3 "$PM_TOOL" check-value "$2" "$v")" && return 0
  echo "  $PM_DEPLOY_DIR/.env: $1: $why" >&2
  return 1
}

signin_is() {
  local v
  v="$(pm_env OVERVISOR_SIGNIN)" || v=""
  [ "${v:-entra}" = "$1" ]
}

env_has_for() {
  ! signin_is "$1" || env_has "$2"
}

signin_configured() {
  local v
  env_has OVERVISOR_OAUTH2_CLIENT_ID || return 1
  if signin_is entra; then
    env_has OVERVISOR_TENANT_ID && env_valid OVERVISOR_SIGNIN_DOMAINS domains && env_has OVERVISOR_OAUTH2_ALLOWED_GROUP \
      && env_has OVERVISOR_ADMIN_GROUP
    return
  fi
  signin_is oidc || { echo "  $PM_DEPLOY_DIR/.env: OVERVISOR_SIGNIN must be entra or oidc" >&2; return 1; }
  env_has OVERVISOR_OIDC_ISSUER || return 1
  v="$(pm_env OVERVISOR_SIGNIN_EMAILS_DIR)" && [ -n "$v" ] && return 0
  env_has OVERVISOR_OAUTH2_ALLOWED_GROUP && env_has OVERVISOR_ADMIN_GROUP
}

cluster_configured() {
  local v
  v="$(pm_env OVERVISOR_CLUSTERS_FILE)" && [ -n "$v" ] && return 0
  env_has OVERVISOR_CLUSTER_ID && env_has PVE_ENDPOINTS
}

no_host_nginx() {  # another reverse proxy: the host nginx helpers have nothing to look at (docs/DEPLOY.md §8)
  env_is OVERVISOR_NGINX_SITE_FILE none && echo "  host nginx: not used (OVERVISOR_NGINX_SITE_FILE=none)" >&2
}

env_is() {
  local v
  [ -r "$PM_DEPLOY_DIR/.env" ] || return 1
  v="$(pm_env "$1")" && [ "$v" = "$2" ]
}

env_file_ok() {
  local p got
  env_readable || return 1
  p="$(pm_env "$1")" || { echo "  $PM_DEPLOY_DIR/.env: no $1" >&2; return 1; }
  got="$(pm_stat "$p")"
  case "$got" in
    "$2") return 0 ;;
    regular\ empty\ file\|*) [ "regular file|${got#*|}" = "$2" ] && return 0 ;;
  esac
  echo "  $p ($1): $got, should be $2" >&2
  return 1
}

env_file_ok_if_set() {
  local v
  env_readable || return 1
  v="$(pm_env "$1")" && [ -n "$v" ] || return 0
  env_file_ok "$1" "$2"
}

host_nginx_routes() {
  local out rc=0
  no_host_nginx && return 0
  out="$($PM_SUDO nginx -T 2>/dev/null | python3 "$PM_TOOL" nginx-routes --server host --forms "$1" --host-name "$PM_PUBLIC_HOST")" || rc=$?
  printf '%s\n' "$out" | sed 's/^/  /' >&2
  return $rc
}

host_nginx_has_site() {
  local out rc=0
  no_host_nginx && return 0
  out="$($PM_SUDO nginx -T 2>/dev/null | python3 "$PM_TOOL" nginx-routes --server host --kinds "" --host-name "$PM_PUBLIC_HOST")" || rc=$?
  printf '%s\n' "$out" | sed 's/^/  /' >&2
  return $rc
}

checkout_writable() {
  local u p bad=0
  u="$(id -un)"
  for p in "$PM_DEPLOY_DIR" "$PM_DEPLOY_DIR/.git"; do
    [ -w "$p" ] || { echo "  $p is not writable by $u (fix: sudo chown -R $u: $PM_DEPLOY_DIR)" >&2; bad=1; }
  done
  [ -r "$PM_DEPLOY_DIR/.env" ] && [ -w "$PM_DEPLOY_DIR/.env" ] \
    || { echo "  $PM_DEPLOY_DIR/.env is not readable and writable by $u (fix: sudo chown $u: $PM_DEPLOY_DIR/.env)" >&2; bad=1; }
  return $bad
}
