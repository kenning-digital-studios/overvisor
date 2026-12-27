#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# TIER-01: install, check or remove tierguard on ONE Proxmox VE node (run as root on the node, from a copy of the
# tierguard/ directory). Every node of the cluster gets it; only the copy on the CRM master acts.
#
#   ./install.sh --dry-run        install and start in dry-run mode (logs decisions, changes nothing)   <- first
#   ./install.sh --enforce        install (or switch) to enforcing mode (holds guests)                   <- with go
#   ./install.sh --check [--expect dry-run|enforce]    read-only: is it installed, current, running, polling?
#   ./install.sh --uninstall [--force]   stop, disable, remove. Refuses while held.json lists held guests (prints
#                                 the commands to start them and restore their comments) unless --force.
#
# Files: /usr/local/lib/tierguard/tierguard.py, /etc/systemd/system/tierguard.service (+ tierguard.service.d/
# textfile.conf: ReadWritePaths for the textfile dir), /etc/default/tierguard, /var/lib/tierguard/ (held.json),
# metrics <node_exporter textfile dir>/tierguard.prom.
# tierguard itself runs in dry run unless /etc/default/tierguard says --enforce and is well-formed (review F9).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
R=${TIERGUARD_ROOT:-}   # tests only (tierguard/tests/test_install.py): a fake root with fake systemctl/pvesh/ha-manager
LIB=$R/usr/local/lib/tierguard
UNIT=$R/etc/systemd/system/tierguard.service
DROPIN=$R/etc/systemd/system/tierguard.service.d
DEFAULTS=$R/etc/default/tierguard
STATE=$R/var/lib/tierguard
PVE_DIR=$R/etc/pve

textfile_dir() {
  # the running node_exporter's --collector.textfile.directory, else Debian's default
  local d=""
  local pid
  pid=$(pgrep -o -f 'node[-_]exporter' 2>/dev/null || true)
  if [ -n "$pid" ] && [ -r "/proc/$pid/cmdline" ]; then
    d=$(tr '\0' '\n' < "/proc/$pid/cmdline" | sed -n 's/^--collector\.textfile\.directory=//p' | sed -n 1p)
  fi
  if [ -z "$d" ] && [ -r "$R/etc/default/prometheus-node-exporter" ]; then
    d=$(sed -n 's/.*--collector\.textfile\.directory[= ]\([^ "]*\).*/\1/p' "$R/etc/default/prometheus-node-exporter" | sed -n 1p)
  fi
  echo "${d:-$R/var/lib/prometheus/node-exporter}"
}

need_root() { [ -n "$R" ] || [ "$(id -u)" = 0 ] || { echo "run as root on the PVE node" >&2; exit 2; }; }

preflight() {
  command -v pvesh >/dev/null && command -v ha-manager >/dev/null || { echo "not a Proxmox VE node (pvesh/ha-manager missing)" >&2; exit 2; }
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || { echo "python3 >= 3.9 needed" >&2; exit 2; }
  python3 "$HERE/tierguard.py" --help >/dev/null
}

install_mode() {
  local mode=$1 args
  need_root
  preflight
  local tf
  tf=$(textfile_dir)
  [ "$mode" = dry-run ] && args="--dry-run" || args="--enforce"
  install -d -m 0755 "$LIB"
  install -m 0755 "$HERE/tierguard.py" "$LIB/tierguard.py"
  install -m 0644 "$HERE/README.md" "$LIB/README.md"
  install -d -m 0755 "$(dirname "$UNIT")" "$(dirname "$DEFAULTS")"
  install -m 0644 "$HERE/tierguard.service" "$UNIT"
  # ProtectSystem=strict makes everything read-only: the textfile dir (per node) is made writable here (review F8)
  install -d -m 0755 "$DROPIN"
  printf '# written by install.sh: the node_exporter textfile directory tierguard writes its metrics to\n[Service]\nReadWritePaths=-%s\n' "${tf#$R}" > "$DROPIN/textfile.conf"
  install -d -m 0700 "$STATE"
  cat > "$DEFAULTS" <<EOF
# tierguard (TIER-01). Mode: $mode. Written by install.sh $(date -u +%FT%TZ).
TIERGUARD_ARGS="$args --metrics-file $tf/tierguard.prom"
EOF
  [ -d "$tf" ] || echo "note: $tf does not exist: no metrics until node_exporter's textfile directory is there"
  systemctl daemon-reload
  systemctl enable tierguard.service >/dev/null
  systemctl restart tierguard.service
  [ -n "$R" ] || sleep 3
  systemctl --no-pager --lines=5 status tierguard.service || true
  echo "installed in $mode mode; check: $0 --check --expect $mode"
}

check() {
  local expect=${1:-} fail=0
  ok() { echo "PASS  $*"; }
  bad() { echo "FAIL  $*"; fail=1; }
  [ -f "$LIB/tierguard.py" ] && ok "installed: $LIB/tierguard.py" || bad "not installed: $LIB/tierguard.py"
  if [ -f "$LIB/tierguard.py" ] && [ -f "$HERE/tierguard.py" ]; then
    cmp -s "$LIB/tierguard.py" "$HERE/tierguard.py" && ok "current: same as $HERE/tierguard.py" \
      || bad "differs from $HERE/tierguard.py (reinstall)"
  fi
  [ -f "$UNIT" ] && cmp -s "$UNIT" "$HERE/tierguard.service" && ok "unit current: $UNIT" || bad "unit missing or differs: $UNIT"
  [ -f "$DROPIN/textfile.conf" ] && ok "drop-in: $DROPIN/textfile.conf ($(sed -n 's/^ReadWritePaths=//p' "$DROPIN/textfile.conf"))" \
    || bad "drop-in missing: $DROPIN/textfile.conf (reinstall)"
  systemctl is-enabled --quiet tierguard.service 2>/dev/null && ok "enabled" || bad "not enabled"
  systemctl is-active --quiet tierguard.service 2>/dev/null && ok "running" || bad "not running"
  local args mode
  args=$(sed -n 's/^TIERGUARD_ARGS="\(.*\)"/\1/p' "$DEFAULTS" 2>/dev/null || true)
  local e=0 d=0
  case " $args " in *" --enforce "*) e=1 ;; esac
  case " $args " in *" --dry-run "*) d=1 ;; esac
  if [ $e = 1 ] && [ $d = 1 ]; then mode=invalid
  elif [ $e = 1 ]; then mode=enforce
  else mode=dry-run   # --dry-run, or no flag: tierguard's default (review F9)
  fi
  [ -f "$DEFAULTS" ] || mode=unknown
  if [ -n "$expect" ]; then
    [ "$mode" = "$expect" ] && ok "mode: $mode" || bad "mode: $mode, expected $expect"
  else
    echo "INFO  mode: $mode"
  fi
  local prom
  prom=$(echo "$args" | sed -n 's/.*--metrics-file \([^ ]*\).*/\1/p')
  prom=${prom:-$(textfile_dir)/tierguard.prom}
  if [ -f "$prom" ]; then
    local last now
    last=$(sed -n 's/^tierguard_last_poll_timestamp_seconds \([0-9.]*\)$/\1/p' "$prom" | cut -d. -f1)
    now=$(date +%s)
    [ -n "$last" ] && [ $((now - last)) -lt 30 ] && ok "polling: last poll $((now - last)) s ago ($prom)" \
      || bad "metrics stale or unreadable: $prom"
    echo "INFO  $(grep -E '^tierguard_(is_master|quorate|held_guests|fence_active|errors_total|dry_run) ' "$prom" | tr '\n' ' ')"
  else
    bad "no metrics file: $prom"
  fi
  [ -r "$PVE_DIR/ha/manager_status" ] && ok "reads /etc/pve/ha/manager_status" || bad "cannot read /etc/pve/ha/manager_status"
  journalctl -u tierguard.service -n 3 --no-pager -o cat 2>/dev/null | sed 's/^/INFO  journal: /' || true
  return $fail
}

held_report() {
  # prints the guests held.json lists and, for each, the exact commands; exit status 1 when it lists any
  [ -s "$STATE/held.json" ] || return 0
  python3 - "$STATE/held.json" <<'PY'
import json, shlex, sys
try:
    held = json.load(open(sys.argv[1])).get("held") or {}
except (ValueError, AttributeError) as e:
    print(f"cannot read {sys.argv[1]}: {e}: check it by hand")
    sys.exit(1)
if not isinstance(held, dict) or not held:
    sys.exit(0)
print(f"{sys.argv[1]} lists {len(held)} guest(s) this node holds (requested state stopped, tierguard's comment):")
for sid, h in sorted(held.items()):
    prev = h.get("prev_comment")
    print(f"  {sid} {h.get('name')}: held {h.get('at')}, node {h.get('node')} fenced, tier {h.get('tier')}; "
          f"previous comment: {prev!r}")
    print(f"    start it (when it fits; overvisor's Held after failure checks that):  ha-manager set {sid} --state started")
    restore = f"--comment {shlex.quote(prev)}" if prev else "--delete comment"
    print(f"    restore its comment (if it is still {h.get('comment')!r}):  ha-manager set {sid} {restore}")
sys.exit(1)
PY
}

uninstall() {
  local force=${1:-}
  need_root
  if ! held_report; then
    if [ "$force" != --force ]; then
      echo "refusing to uninstall: once tierguard is gone nothing restores these comments. Start the guests and" \
           "restore the comments with the commands above (or wait until they are started), or run" \
           "$0 --uninstall --force to remove it anyway (held.json is kept)." >&2
      exit 3
    fi
    echo "--force: uninstalling anyway; $STATE/held.json is kept, the guests above stay held"
  fi
  systemctl disable --now tierguard.service 2>/dev/null || true
  rm -f "$UNIT" "$DEFAULTS" "$(textfile_dir)/tierguard.prom"
  rm -rf "$LIB" "$DROPIN"
  systemctl daemon-reload
  echo "removed"
}

case "${1:-}" in
  --dry-run) install_mode dry-run ;;
  --enforce) install_mode enforce ;;
  --check) shift; if [ "${1:-}" = --expect ]; then check "${2:-}"; else check; fi ;;
  --uninstall) uninstall "${2:-}" ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
