#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# TIER-01: run tierguard's scenarios in pve-ha-manager's own simulator (the real CRM/LRM/fencing code) and check them.
#
#   tierguard/sim/run.sh [WORKDIR] [scenario ...]      # default WORKDIR: $TMPDIR/tierguard-sim
#
# Fetches (git, public) pve-ha-manager at the 5.2.8 release commit, and pve-common and pve-cluster for the Perl
# libraries it loads. On a PVE node (libpve-common-perl, libpve-cluster-perl installed) those come from the system and
# the shims are not used; elsewhere (no compiler, no PVE packages) tierguard/sim/shims/ stands in for the CPAN
# and XS modules that are loaded but not called on the simulator's path: each stub dies if called; JSON, Clone,
# URI::Escape, HTTP::Status (constants) and Devel::Cycle (find_cycle reports none) are small working replacements.
# Before the scenarios it runs upstream's own ha-tester suite with the same setup and reports how many tests match
# their expected logs, so a shim that changed the HA code's behaviour would show up there.
#
# Writes <scenario>/status/ (the simulator's), and results/<scenario>.txt + results/<scenario>.check next to this file.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${1:-${TMPDIR:-/tmp}/tierguard-sim}
shift || true
HA_COMMIT=c86bca477f4e10763c470526ca33f8e2d656593b   # "bump version to 5.2.8" (pve-ha-manager 5.2.8, PVE 9.3.1)
mkdir -p "$WORK"
cd "$WORK"
[ -d pve-ha-manager ] || git clone -q https://git.proxmox.com/git/pve-ha-manager.git
git -C pve-ha-manager checkout -q "$HA_COMMIT"
if ! perl -MPVE::Tools -MPVE::Cluster -e1 2>/dev/null; then
  [ -d pve-common ] || git clone -q --depth 50 https://git.proxmox.com/git/pve-common.git
  [ -d pve-cluster ] || git clone -q --depth 50 https://git.proxmox.com/git/pve-cluster.git
  ( cd pve-cluster/src/PVE/Cluster && [ -f IPCConst.pm ] || awk -f IPCConst.pm.awk ../../pmxcfs/cfs-ipc-ops.h > IPCConst.pm )
  export PERL5LIB="$HERE/shims:$WORK/pve-common/src:$WORK/pve-cluster/src"
  echo "PVE Perl libraries from git (pve-common $(git -C pve-common rev-parse --short HEAD), pve-cluster $(git -C pve-cluster rev-parse --short HEAD)) + shims"
fi
cd pve-ha-manager/src/test
mkdir -p "$HERE/results"
if [ "${SKIP_UPSTREAM:-0}" != 1 ]; then
  perl ha-tester.pl -c --no-test-output > "$HERE/results/upstream-ha-tester.txt" 2>&1 || true
  sed -i -E 's/^((---|\+\+\+) [^\t]+)\t.*/\1/' "$HERE/results/upstream-ha-tester.txt"   # no file times in the results
  run=$(grep -c '^run:' "$HERE/results/upstream-ha-tester.txt" || true)
  failed=$(sed -n '/failed/,$p' "$HERE/results/upstream-ha-tester.txt" | grep -c '^  test' || true)
  other=$(for t in $(sed -n '/failed/,$p' "$HERE/results/upstream-ha-tester.txt" | grep '^  test'); do
            grep -qE '"ha" *: *"(static|dynamic)"' "$t/datacenter.cfg" 2>/dev/null || echo "$t"; done)
  echo "upstream ha-tester: $run run, $((run - failed)) match their expected logs, $failed differ" \
       "(static/dynamic CRS: needs libpve-rs-perl's scheduler; others: ${other:-none})"
fi
fail=0
for s in "${@:-$HERE/scenarios/*}"; do
  for d in $s; do
    [ -d "$d" ] || d="$HERE/scenarios/$d"
    n=$(basename "$d")
    rm -rf "$d/status"
    perl -I../ "$HERE/tierguard-tester.pl" "$d" "$HERE/../tierguard.py" > "$HERE/results/$n.txt" 2>&1
    if python3 "$HERE/check.py" "$d" "$HERE/results/$n.txt" > "$HERE/results/$n.check"; then r=PASS; else r=FAIL; fail=1; fi
    echo "$r $n"
    sed 's/^/    /' "$HERE/results/$n.check"
  done
done
exit $fail
