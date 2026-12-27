#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# smoke.sh [--version V] [--ref R] [--cluster ID] [--legacy-ok]      DEPLOY-01, on the Docker host as the deploying user.
# Called by scripts/deploy.sh after `up` (and by --check and --rollback); also runnable alone. Without a sign-in it
# proves that the running release answers on every hop, for the paths a release changes:
#
#   1. /healthz, on the loopback port and through host nginx + oauth2-proxy: the expected version and ref.
#   2. No session: /api/v1/me and /api/v1/clusters through host nginx answer 401; the loopback port's /api 403.
#   3. Console websocket and upload, old and cluster-scoped URL forms, at every hop:
#      host nginx    the live `nginx -T` location regexes evaluated against sample paths (scripts/deploytool.py:
#                    nginx's own matching order): this is what proves the console and upload locations. Plus live
#                    requests: a 2 MiB upload (more than nginx's default 1m) must reach oauth2-proxy, shown by
#                    oauth2-proxy's own request line (401, no session), never 413 from host nginx. The status the
#                    client sees is not used: oauth2-proxy answers 401 at once and closes, and host nginx, still
#                    streaming the body (proxy_request_buffering off), may then log a broken pipe and answer 502.
#                    A websocket upgrade gets 401 from oauth2-proxy (it answers 401 to any /api/ request without a
#                    session, so this only shows the site answers; the nginx -T check covers the Upgrade headers).
#      app nginx     the container's `nginx -T`, the same evaluation.
#      the API       from inside the gate network as oauth2-proxy (docker exec overvisor-oauth2 wget, the address the
#                    app nginx allows): the upgrade must reach the console websocket handler and be refused for auth
#                    (its access line: route …/console/ws, status 401), never 404 "unmatched". The handshake must be
#                    valid (Sec-WebSocket-Key: 16 bytes, base64), or uvicorn answers 400 before the app sees it. The
#                    2 MiB upload must be refused for auth (401), never 413: this proves the size gates (app nginx and
#                    the API's) let an upload through; the API refuses auth before routing, so its line says
#                    "unmatched" (check 4 proves the upload route exists).
#   4. Every API path family the built bundle calls (its api-calls.json) exists in the running API's route table
#      (`python -m app.routecheck` inside overvisor-api).
#   5. With a backup server configured (OVERVISOR_PBS_SECRETS_DIR in .env): /api/v1/cluster/backup-copies answers a caller
#      without a session like every other API path (401), and check 4 counts its route even if the bundle does not call it.
#
# --version/--ref default to APP_VERSION/GIT_REF in the live .env (PM_DEPLOY_DIR, default /opt/overvisor), the public
# host name is its OVERVISOR_PUBLIC_HOST, and the cluster-scoped samples use --cluster (default: OVERVISOR_CLUSTER_ID,
# else the first cluster in the clusters file). "Host nginx" is any reverse proxy on this host; with one on another host
# set OVERVISOR_PROXY_ADDR to its address, and without host nginx OVERVISOR_NGINX_SITE_FILE=none (its `nginx -T`
# check is then skipped, the live requests are not). --legacy-ok (deploy.sh --check): a running build from before
# DEPLOY-01 has no api-calls.json or app.routecheck; check 4 is then skipped with a note instead of failing.
# Exit 0 and a last line "SMOKE_OK <n> checks" when everything passed, else exit 1 and "SMOKE_FAILED <n> of <m>".
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="${PM_DEPLOY_DIR:-${PM_REPO:-/opt/overvisor}}"
tool="${PM_TOOL:-$here/deploytool.py}"
SUDO="${PM_SUDO:-sudo -n}"
env_get() { python3 "$tool" env-get "$repo/.env" "$1" 2>/dev/null || true; }
public="${PM_PUBLIC_HOST:-$(env_get OVERVISOR_PUBLIC_HOST)}"
public_addr="${PM_PUBLIC_ADDR:-$(env_get OVERVISOR_PROXY_ADDR)}"
public_addr="${public_addr:-127.0.0.1}"
loopback="${PM_LOOPBACK:-http://127.0.0.1:8098}"
gate_app="${PM_GATE_APP_URL:-http://overvisor:8080}"
upload_bytes="${PM_SMOKE_UPLOAD_BYTES:-2097152}"
version="" ref="" cluster="${PM_SMOKE_CLUSTER:-}" legacy_ok=0

while [ $# -gt 0 ]; do
  case "$1" in
    --version) version="$2"; shift 2 ;;
    --ref) ref="$2"; shift 2 ;;
    --cluster) cluster="$2"; shift 2 ;;
    --legacy-ok) legacy_ok=1; shift ;;
    -h|--help) sed -n '2,/^set -uo/{/^set -uo/d;p}' "$0"; exit 0 ;;
    *) echo "smoke.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
[ -n "$version" ] || version="$(python3 "$tool" env-get "$repo/.env" APP_VERSION 2>/dev/null || true)"
[ -n "$cluster" ] || cluster="$(python3 "$tool" cluster-id --env "$repo/.env" 2>/dev/null || true)"
for need in "public:OVERVISOR_PUBLIC_HOST" "cluster:OVERVISOR_CLUSTER_ID (or a clusters file this user can read, or --cluster)"; do
  v="${need%%:*}"
  [ -n "${!v}" ] || { echo "FAIL $repo/.env has no ${need#*:}"; echo "SMOKE_FAILED 1 of 1"; exit 1; }
done
[ -n "$ref" ] || ref="$(python3 "$tool" env-get "$repo/.env" GIT_REF 2>/dev/null || true)"

total=0 failed=0 failures=()
ok()   { total=$((total + 1)); printf 'ok   %s\n' "$1"; }
fail() { total=$((total + 1)); failed=$((failed + 1)); failures+=("$1"); printf 'FAIL %s\n' "$1"; }
skip() { printf 'skip %s\n' "$1"; }

pub() {  # curl through host nginx (its certificate, its locations), without DNS: --resolve to this host
  curl -sS --max-time 20 --resolve "$public:443:$public_addr" "$@"
}

echo "smoke: expecting version ${version:-?} ref ${ref:-?} (cluster $cluster)"

# ---- 1. healthz
h="$(curl -fsS --max-time 10 "$loopback/healthz" 2>&1)"; rc=$?
if [ $rc -ne 0 ]; then fail "loopback /healthz: curl failed ($h)"
elif why="$(printf '%s' "$h" | python3 "$tool" healthz --version "$version" --ref "$ref")"; then ok "loopback /healthz: $why"
else fail "loopback /healthz: $why"; fi

h="$(pub -f "https://$public/healthz" 2>&1)"; rc=$?
if [ $rc -ne 0 ]; then fail "https://$public/healthz through host nginx: curl failed ($h)"
elif why="$(printf '%s' "$h" | python3 "$tool" healthz --version "$version" --ref "$ref")"; then ok "https://$public/healthz through host nginx and oauth2-proxy: $why"
else fail "https://$public/healthz: $why"; fi

# ---- 2. no session
for p in /api/v1/me /api/v1/clusters; do
  code="$(pub -o /dev/null -w '%{http_code}' "https://$public$p" 2>/dev/null)"
  if [ "$code" = 401 ]; then ok "no session: $p -> 401"; else fail "no session: $p -> ${code:-no answer}, expected 401"; fi
done
pbs_dir="$(env_get OVERVISOR_PBS_SECRETS_DIR)" copies=/cluster/backup-copies
if [ -n "$pbs_dir" ] && [ "$pbs_dir" != /dev/null ]; then
  code="$(pub -o /dev/null -w '%{http_code}' "https://$public/api/v1$copies" 2>/dev/null)"
  if [ "$code" = 401 ]; then ok "no session: /api/v1$copies -> 401"; else fail "no session: /api/v1$copies -> ${code:-no answer}, expected 401"; fi
else copies=""; fi
code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$loopback/api/v1/me" 2>/dev/null)"
if [ "$code" = 403 ]; then ok "loopback /api/v1/me -> 403"; else fail "loopback /api/v1/me -> ${code:-no answer}, expected 403"; fi

# ---- 3a. nginx location evaluation (host, app container)
if [ "$(env_get OVERVISOR_NGINX_SITE_FILE)" = none ]; then
  skip "host nginx routes: OVERVISOR_NGINX_SITE_FILE=none (another reverse proxy; the live requests below go through it)"
elif out="$($SUDO nginx -T 2>/dev/null | python3 "$tool" nginx-routes --server host --cluster "$cluster" --host-name "$public")"; then
  ok "host nginx routes console and upload paths (old and cluster-scoped)"; printf '%s\n' "$out" | sed 's/^/     /'
else
  fail "host nginx: a console or upload path is not routed as such (DEPLOY.md §16/§18; deploy.sh --install-host-files installs the repo copy)"
  printf '%s\n' "$out" | sed 's/^/     /'
fi
if out="$(docker exec overvisor nginx -T 2>/dev/null | python3 "$tool" nginx-routes --server container --cluster "$cluster")"; then
  ok "app nginx routes console and upload paths (old and cluster-scoped)"; printf '%s\n' "$out" | sed 's/^/     /'
else
  fail "app nginx (the image's deploy/nginx-container.conf): a console or upload path is not routed as such"
  printf '%s\n' "$out" | sed 's/^/     /'
fi

# ---- 3b. live requests. Unique paths per run, so the log lines found are this run's.
n=$(( $(date +%s) % 800000000 + 100000000 ))$$
ws_rest="/vms/smoke/$n/console/ws"
up_rest="/nodes/smoke/storage/s$n/upload"
# RFC 6455: the key is 16 random bytes in base64 (24 characters). Anything else is a 400 from uvicorn's handshake,
# before the app (and its access log) sees the request. This one is base64("overvisor-smoke1").
ws_key="b3ZlcnZpc29yLXNtb2tlMQ=="
declare -A form_base=([old]="/api/v1" [cluster]="/api/v1/clusters/$cluster") up_code=()
since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

for form in old cluster; do
  ws="${form_base[$form]}$ws_rest"; up="${form_base[$form]}$up_rest"
  up_code[$form]="$(head -c "$upload_bytes" /dev/zero | pub -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/octet-stream' --data-binary @- "https://$public$up" 2>/dev/null)"
  code="$(pub -o /dev/null -w '%{http_code}' -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
          -H "Sec-WebSocket-Key: $ws_key" -H "Origin: https://$public" "https://$public$ws" 2>/dev/null)"
  if [ "$code" = 401 ]; then ok "host nginx: websocket upgrade ($form form) -> 401 from oauth2-proxy (the site answers; the Upgrade headers are the nginx -T check's)"
  else fail "host nginx: websocket upgrade ($form form) -> ${code:-no answer}, expected 401"; fi

  # As oauth2-proxy (the only address the app nginx lets through to /api/): app nginx -> overvisor-api.
  docker exec overvisor-oauth2 wget -q -O /dev/null -T 10 --header 'Connection: Upgrade' --header 'Upgrade: websocket' \
    --header 'Sec-WebSocket-Version: 13' --header "Sec-WebSocket-Key: $ws_key" --header "Origin: https://$public" \
    "$gate_app$ws" >/dev/null 2>&1 || true
  head -c "$upload_bytes" /dev/zero | docker exec -i overvisor-oauth2 wget -q -O /dev/null -T 30 \
    --header 'Content-Type: application/octet-stream' --post-file=/dev/stdin "$gate_app$up" >/dev/null 2>&1 || true
done
sleep "${PM_SMOKE_LOG_WAIT:-1}"
plog="$(docker logs --since "$since" overvisor-oauth2 2>&1)"
log="$(docker logs --since "$since" overvisor-api 2>&1)"
for form in old cluster; do
  ws="${form_base[$form]}$ws_rest"; up="${form_base[$form]}$up_rest"
  code="${up_code[$form]:-}"
  if [ "$code" = 413 ]; then
    fail "host nginx: 2 MiB upload ($form form) -> 413: host nginx's upload location does not match $up (DEPLOY.md §18)"
  elif why="$(printf '%s\n' "$plog" | python3 "$tool" proxy-log --path "$up" --status 401)"; then
    ok "host nginx: 2 MiB upload ($form form) passed host nginx's size limit and reached oauth2-proxy: $why (client saw ${code:-no answer})"
  else
    fail "host nginx: 2 MiB upload ($form form) -> ${code:-no answer}: $why"
  fi
  if why="$(printf '%s\n' "$log" | python3 "$tool" api-log --path "$ws" --route '/api/v1/vms/{node}/{vmid}/console/ws' --status 401)"; then
    ok "API: websocket upgrade ($form form) reached the console handler, refused for auth: $why"
  else fail "API: websocket upgrade ($form form) $ws: $why"; fi
  if why="$(printf '%s\n' "$log" | python3 "$tool" api-log --path "$up" --status 401)"; then
    ok "API: 2 MiB upload ($form form) passed the size gates, refused for auth: $why"
  else fail "API: 2 MiB upload ($form form) $up: $why (413 or no line: the app nginx or the API refused the size first)"; fi
done

# ---- 4. route families of the bundle vs the API's route table
calls="$(docker exec overvisor cat /usr/share/nginx/html/api-calls.json 2>/dev/null)"; rc=$?
if [ $rc -ne 0 ] || [ -z "$calls" ]; then
  if [ $legacy_ok = 1 ]; then skip "route families: the running app image has no api-calls.json (built before DEPLOY-01)"
  else fail "route families: no /usr/share/nginx/html/api-calls.json in the running app image"; fi
else
  [ -z "$copies" ] || calls="$(printf '%s' "$calls" | python3 -c 'import json, sys
d = json.load(sys.stdin)
d["calls"] = sorted({*d["calls"], sys.argv[1]})
print(json.dumps(d))' "$copies" 2>/dev/null)" || calls=""
  out="$(printf '%s' "$calls" | docker exec -i overvisor-api python -m app.routecheck 2>&1)"; rc=$?
  if [ $rc -eq 0 ]; then ok "route families: every API path the bundle calls has a route ($out)"
  elif [ $legacy_ok = 1 ] && [[ $out == *"No module named app.routecheck"* ]]; then
    skip "route families: the running API image has no app.routecheck (built before DEPLOY-01)"
  else fail "route families: the bundle calls paths the API has no route for: $out"; fi
fi

echo
if [ $failed -eq 0 ]; then
  echo "SMOKE_OK $total checks"
  exit 0
fi
echo "smoke: failed:"
printf '  - %s\n' "${failures[@]}"
echo "SMOKE_FAILED $failed of $total"
exit 1
