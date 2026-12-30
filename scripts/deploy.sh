#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# deploy.sh: the one way to deploy overvisor on its Docker host (DEPLOY-01). Run as the deploying user (not root) in the
# checkout; it uses `sudo -n` only where it must (host files, /root, nginx, stat of secret files).
#
#   scripts/deploy.sh <ref>          deploy a commit or branch that is on origin/main
#   scripts/deploy.sh --check        read-only: manual-step checks + drift + owners/modes + smoke against what runs now
#   scripts/deploy.sh --rollback     back to the recorded previous ref and images (and host files the last deploy
#                                    installed), then smoke. Stops first, changing nothing, when clusters.json or site.json
#                                    has a key that the previous version does not know, or cannot be read
# options:
#   --confirm <id>                   accept a failing manual-step check you have checked by hand (repeatable);
#                                    drift:<host path> accepts a drifted host file as it is
#   --install-host-files             install drifted host files the repo owns (backup in /root, nginx -t, reload)
#   --allow-branch                   deploy a ref that is not on origin/main
#   --log <file>                     log file (default ~/overvisor-deploys/<mode>-<UTC time>.log; latest.log links it)
#
# Order (DEPLOY-01 §1), stopping at the first failure with one line saying why and the command that fixes it:
#   1 preflight  2 release (manual steps)  3 drift (host files, owners and modes)  4 rollback point
#   5 build (build-env.sh, compose config, compose build in the foreground; both images must carry the target ref and
#     this run's id)  6 up (changed services; oauth2-proxy only if its image or cfg changed), wait for healthy
#   7 smoke (scripts/smoke.sh; on failure the rollback command is printed, nothing is rolled back)
#   8 record (/var/lib/overvisor/deploys.jsonl, a markdown summary)
# The last line of the output and of the log is DEPLOY_OK <version> <ref> or DEPLOY_FAILED <step>
# (--check: CHECK_OK / CHECK_FAILED <steps>; --rollback: ROLLBACK_OK <version> <ref> / ROLLBACK_FAILED <step>).
# Safe to run detached (the caller's setsid/nohup) and to poll: it writes its own log and that last line there.
#
# The tests (api/tests/test_deploy_script.py) run it with stub git/docker/sudo/nginx/curl/stat on PATH and these
# overrides; on a real host at most PM_DEPLOY_DIR is set:
#   PM_REPO (the checkout this script runs from; default: this script's ..), PM_DEPLOY_DIR (the live deployment:
#   its .env and checkout; default /opt/overvisor), PM_HOST_ROOT (prefix for the host files this script writes or
#   compares), PM_LOG_DIR, PM_HEALTH_TIMEOUT (s), PM_POLL (s).
#
# From the live .env (docs/CONFIG.md, all optional): OVERVISOR_DEPLOY_HOST and OVERVISOR_DEPLOY_USER (refuse to run
# anywhere else or as anyone else; unset: any host, any user but root) and OVERVISOR_NGINX_SITE_FILE (this deployment's
# own nginx site file on this host, compared with the installed one; "none": no host nginx; unset: the repo's example
# deploy/nginx-overvisor.conf with OVERVISOR_PUBLIC_HOST in it).
#
# --check may run from any clone (e.g. a branch before it is merged): the release data (manual-steps.json, host file
# copies, smoke.sh) come from that clone's HEAD, everything about the live deployment (.env, the checkout's owner)
# from PM_DEPLOY_DIR, and the smoke test runs against what runs now. A deploy and a rollback run in PM_DEPLOY_DIR.
set -Eeuo pipefail

main() {
  local here
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  REPO="${PM_REPO:-$(cd "$here/.." && pwd)}"
  DEPLOY_DIR="${PM_DEPLOY_DIR:-/opt/overvisor}"
  HR="${PM_HOST_ROOT:-}"
  SUDO="sudo -n"
  LOG_DIR="${PM_LOG_DIR:-$HOME/overvisor-deploys}"
  HEALTH_TIMEOUT="${PM_HEALTH_TIMEOUT:-180}"
  POLL="${PM_POLL:-5}"
  LOOPBACK="${PM_LOOPBACK:-http://127.0.0.1:8098}"
  PREV_REF=/root/overvisor.prev_ref
  PREV_INSTALLED=/root/overvisor.prev_installed
  RECORD=/var/lib/overvisor/deploys.jsonl
  CONTAINERS=(overvisor overvisor-oauth2 overvisor-api)
  IMAGES=(overvisor overvisor-api)

  MODE="" REF="" INSTALL=0 ALLOW_BRANCH=0 LOG="" CONFIRMS=()
  STEPS_OK=() STEPS_CONFIRMED=() STEPS_DEFERRED=() STEPS_FAILED=() DRIFT_RESULT=() INSTALLED=() BUILT=()
  RUNNING="" TARGET="" VERSION="" SMOKE_LOG="" SMOKE_RESULT="" OAUTH2_RECREATED="" RECORD_ON_FAIL="" FINAL_OK=""
  ROLLBACK_POINT=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --check) set_mode check; shift ;;
      --rollback) set_mode rollback; shift ;;
      --confirm) [ $# -ge 2 ] || usage "--confirm needs a step id"; CONFIRMS+=("$2"); shift 2 ;;
      --install-host-files) INSTALL=1; shift ;;
      --allow-branch) ALLOW_BRANCH=1; shift ;;
      --log) [ $# -ge 2 ] || usage "--log needs a file"; LOG="$2"; shift 2 ;;
      -h|--help) sed -n '2,/^set -Eeuo/{/^set -Eeuo/d;p}' "$0"; exit 0 ;;
      -*) usage "unknown option $1" ;;
      *) [ -z "$REF" ] || usage "one ref only"; set_mode deploy; REF="$1"; shift ;;
    esac
  done
  [ -n "$MODE" ] || usage "give a ref, --check or --rollback"
  [ "$MODE" != check ] || [ $INSTALL = 0 ] || usage "--check is read-only: no --install-host-files"
  [ "$MODE" = deploy ] || [ $ALLOW_BRANCH = 0 ] || usage "--allow-branch is for deploying a ref"

  case "$MODE" in deploy) OK_WORD=DEPLOY_OK FAIL_WORD=DEPLOY_FAILED ;;
                  check) OK_WORD=CHECK_OK FAIL_WORD=CHECK_FAILED ;;
                  rollback) OK_WORD=ROLLBACK_OK FAIL_WORD=ROLLBACK_FAILED ;; esac
  RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
  # host files this run installs before step 4 records its rollback point (review N1): never $PREV_INSTALLED
  PENDING_INSTALLED="/root/overvisor.installed-$RUN_ID"
  take_lock
  setup_log
  STEP=preflight
  trap 'on_exit $?' EXIT
  # a command that fails outside any check (set -e) still gets a reason line; not inside $(...), where the caller
  # handles the failure (x="$(...)" || ...)
  trap '[ "$BASH_SUBSHELL" -gt 0 ] || echo "STOP ($STEP): unexpected failure at line $LINENO: $BASH_COMMAND"' ERR
  STAGE="$(mktemp -d "${TMPDIR:-/tmp}/overvisor-deploy.XXXXXX")"
  STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  # this script's own helpers, copied before anything checks out another ref (a rollback to a release from before
  # DEPLOY-01 has no scripts/deploytool.py or smoke.sh in the checkout: review H1)
  mkdir "$STAGE/self"
  cat "$here/deploytool.py" > "$STAGE/self/deploytool.py"
  cat "$here/smoke.sh" > "$STAGE/self/smoke.sh"
  TOOL="$STAGE/self/deploytool.py"
  echo "deploy.sh $MODE ${REF:-} at $STARTED (run $RUN_ID, log $LOG)"
  cd "$REPO"

  case "$MODE" in
    deploy) do_deploy ;;
    check) do_check ;;
    rollback) do_rollback ;;
  esac
}

set_mode() { [ -z "$MODE" ] || [ "$MODE" = "$1" ] || usage "one of <ref>, --check, --rollback"; MODE="$1"; }
usage() { echo "deploy.sh: $1 (see scripts/deploy.sh --help)" >&2; exit 2; }
hp() { printf '%s%s' "$HR" "$1"; }   # a host path, under PM_HOST_ROOT in the tests

# The lock comes first (review M2): a second run started while one is running changes nothing, not even latest.log,
# and fetches nothing; it says so on its own output and ends with the FAILED line. The same lines go to a log of their
# own, refused-<mode>-<run>.log (review N2): a run started detached (DEPLOY.md §10) and refused would otherwise leave
# no trace, and latest.log keeps showing the run that holds the lock.
take_lock() {
  mkdir -p "$LOG_DIR"
  exec 9>>"$LOG_DIR/.lock"
  if ! flock -n 9; then
    local refused="$LOG_DIR/refused-$MODE-$RUN_ID.log"
    {
      echo "deploy.sh $MODE ${REF:-} at $(date -u +%Y-%m-%dT%H:%M:%SZ) (run $RUN_ID, log $refused)"
      echo "STOP (preflight): another deploy is running (lock $LOG_DIR/.lock); nothing was done, latest.log still shows it"
      echo "  fix: wait for it: tail -f $LOG_DIR/latest.log"
      echo "$FAIL_WORD preflight"
    } | tee -a "$refused" 2>/dev/null || true
    exit 1
  fi
}

setup_log() {
  [ -n "$LOG" ] || LOG="$LOG_DIR/$MODE-$RUN_ID.log"
  case "$LOG" in /*) ;; *) LOG="$PWD/$LOG" ;; esac
  mkdir -p "$(dirname "$LOG")"
  : >> "$LOG"
  ln -sfn "$LOG" "$LOG_DIR/latest.log" 2>/dev/null || true
  exec > >(tee -a "$LOG") 2>&1
  TEE_PID=$!
}

# stop <one-line reason> [fix command]: the reason, the fix, and (via the EXIT trap) the FAILED line.
stop() {
  echo
  echo "STOP ($STEP): $1"
  [ -z "${2:-}" ] || echo "  fix: $2"
  exit 1
}

on_exit() {
  local rc=$1
  set +e
  local last
  if [ $rc -eq 0 ] && [ -n "${FINAL_OK:-}" ]; then
    last="$FINAL_OK"
  else
    [ -z "${RECORD_ON_FAIL:-}" ] || write_record failed
    last="$FAIL_WORD ${FAILED_STEPS:-$STEP}"
  fi
  if [ $rc -ne 0 ] && [ -n "${STAGE:-}" ] && [ -s "$STAGE/installed.tsv" ]; then
    echo
    echo "note: this run changed host files and did not finish:"
    print_undo < "$STAGE/installed.tsv"
    if [ -n "${ROLLBACK_POINT:-}" ]; then
      echo "  $PREV_INSTALLED lists them, so scripts/deploy.sh --rollback restores them too"
    else
      # review N1: before step 4, prev_ref and the :previous images are still the last deploy's
      echo "  this run stopped before its rollback point (step 4): undo them with the commands above, NOT with"
      echo "  scripts/deploy.sh --rollback, which would also take the site back to the release before the one running now"
      echo "  (it refuses while $PENDING_INSTALLED exists). When they are undone: sudo rm $PENDING_INSTALLED"
      echo "  (a later deploy that gets past step 4 takes that list into its own rollback point instead)"
    fi
  fi
  [ -z "${STAGE:-}" ] || rm -rf "$STAGE"
  exec 9>&-
  echo "$last"
  # the tee behind stdout must see EOF before the caller polls the log for the last line
  exec 1>&- 2>&-
  [ -z "${TEE_PID:-}" ] || wait "$TEE_PID" 2>/dev/null
}

# host<TAB>backup lines on stdin -> one undo command per installed host file
print_undo() {
  local host backup
  while IFS=$'\t' read -r host backup; do
    [ -n "$host" ] || continue
    if [ "$backup" = "-" ]; then echo "  $host (new; undo: sudo rm $host && sudo nginx -t && sudo systemctl reload nginx)"
    else echo "  $host (backup $backup; undo: sudo cp -p $backup $host && sudo nginx -t && sudo systemctl reload nginx)"; fi
  done
}

# The lists of runs that installed host files and stopped before their rollback point (review N1), as host paths.
pending_lists() {
  $SUDO find "$(hp /root)" -maxdepth 1 -type f -name 'overvisor.installed-*' 2>/dev/null | sed "s|^$HR||" | sort || true
}

section() { STEP="$1"; echo; echo "== $1: $2"; }
confirmed() { local c; for c in "${CONFIRMS[@]+"${CONFIRMS[@]}"}"; do [ "$c" = "$1" ] && return 0; done; return 1; }

# ------------------------------------------------------------------ 1. preflight

preflight() {
  local need_clean=$1 fetch=$2 h u err
  section preflight "host, user, sudo, working tree, origin, lock"
  command -v python3 >/dev/null || stop "python3 is missing" "sudo apt-get install python3"
  local want_host want_user
  want_host="$(python3 "$TOOL" env-get "$DEPLOY_DIR/.env" OVERVISOR_DEPLOY_HOST)" || want_host=""
  want_user="$(python3 "$TOOL" env-get "$DEPLOY_DIR/.env" OVERVISOR_DEPLOY_USER)" || want_user=""
  h="$(hostname -s 2>/dev/null || hostname)"
  [ -z "$want_host" ] || [ "$h" = "$want_host" ] || stop "this is $h, not $want_host" "run it on $want_host, in $DEPLOY_DIR"
  u="$(id -un)"
  [ -z "$want_user" ] || [ "$u" = "$want_user" ] || stop "running as $u, not $want_user (never as root: git must use $want_user's access to the remote)" "run it as $want_user without sudo"
  [ "$u" != root ] || stop "running as root (git and docker run as the user who owns the checkout)" "run it as that user, without sudo"
  $SUDO true 2>/dev/null || stop "sudo -n does not work for $u" "sudo -v (or fix $u's sudoers entry), then run again"
  docker version >/dev/null 2>&1 || stop "$u cannot use docker" "sudo usermod -aG docker $u, then log in again"
  if [ "$MODE" != check ]; then
    # a deploy changes the live checkout: this must be it, and the deploying user must own it (checked before any git
    # command: git refuses a checkout owned by someone else, "dubious ownership", review M4)
    [ "$(cd "$REPO" && pwd -P)" = "$(cd "$DEPLOY_DIR" 2>/dev/null && pwd -P)" ] \
      || stop "a deploy or rollback runs in the live checkout $DEPLOY_DIR, not $REPO" "cd $DEPLOY_DIR && scripts/deploy.sh ${REF:---$MODE}"
    local p
    for p in "$REPO" "$REPO/.git"; do
      [ -w "$p" ] || stop "$p is not writable by $u (DEPLOY.md §3 cloned it with sudo)" "sudo chown -R $u: $REPO"
    done
    if [ -e "$REPO/.env" ] && ! { [ -r "$REPO/.env" ] && [ -w "$REPO/.env" ]; }; then
      stop "$REPO/.env is not readable and writable by $u" "sudo chown $u: $REPO/.env && chmod 600 $REPO/.env"
    fi
  fi
  if ! err="$(git rev-parse --git-dir 2>&1 >/dev/null)"; then
    case "$err" in
      *"dubious ownership"*) stop "git refuses $REPO for $u: detected dubious ownership (the checkout belongs to another user)" \
                               "sudo chown -R $u: $REPO (not git config safe.directory: the deploy writes .git and .env)" ;;
      *) stop "$REPO is not a git checkout ($err)" "cd $DEPLOY_DIR" ;;
    esac
  fi
  if [ "$need_clean" = 1 ]; then
    local dirty
    dirty="$(git --no-optional-locks status --porcelain)"   # never rewrites .git/index (review N3)
    [ -z "$dirty" ] || stop "the working tree is not clean: $(printf '%s' "$dirty" | sed -n 1,3p | tr '\n' ' ')" "git status; commit nothing here: git stash -u or git checkout -- <file>"
  fi
  if [ "$fetch" = 1 ]; then
    git fetch --quiet origin || stop "git fetch origin failed" "check $u's access to the remote (git remote -v), then: git fetch origin"
  fi
  echo "ok   $h, $u, sudo -n, $( [ "$need_clean" = 1 ] && echo "clean tree, " )lock held"
}

running_ref() {
  # what runs now: the app's /healthz, else the app image's revision label
  local h r
  if h="$(curl -fsS --max-time 10 "$LOOPBACK/healthz" 2>/dev/null)"; then
    r="$(printf '%s' "$h" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ref",""))' 2>/dev/null || true)"
    [ -z "$r" ] || { echo "$r"; return; }
  fi
  r="$(docker image inspect overvisor:latest 2>/dev/null | python3 "$TOOL" image-info | cut -f2)" || true
  [ "$r" = "-" ] && r=""
  echo "$r"
}

resolve_target() {
  local t
  if t="$(git rev-parse --verify -q "refs/remotes/origin/$REF^{commit}")"; then :
  elif t="$(git rev-parse --verify -q "$REF^{commit}")"; then :
  else stop "ref $REF does not resolve (after git fetch origin)" "git log --oneline -10 origin/main; deploy a commit or branch that exists"; fi
  TARGET="$t"
  if ! git merge-base --is-ancestor "$TARGET" refs/remotes/origin/main; then
    [ $ALLOW_BRANCH = 1 ] || stop "$REF ($TARGET) is not on origin/main" "merge it to main first, or add --allow-branch for a deliberate branch deploy"
    echo "note: $TARGET is not on origin/main (--allow-branch)"
  fi
  echo "ok   target $REF = $TARGET"
}

# ------------------------------------------------------------------ 2. the release's manual steps

stage_release() {  # the release's data and helpers, from the target commit (not the checkout)
  local rev=$1
  mkdir -p "$STAGE/rel"
  if git cat-file -e "$rev:deploy/manual-steps.json" 2>/dev/null; then
    git show "$rev:deploy/manual-steps.json" > "$STAGE/rel/manual-steps.json"
    git show "$rev:scripts/deploy-lib.sh" > "$STAGE/rel/deploy-lib.sh"
    git show "$rev:scripts/deploytool.py" > "$STAGE/rel/deploytool.py"
    REL_FROM="$rev"
  else
    # a release from before DEPLOY-01 (--check against an old build): the checkout's copy
    cp deploy/manual-steps.json scripts/deploy-lib.sh scripts/deploytool.py "$STAGE/rel/"
    REL_FROM="$(git rev-parse HEAD) (checkout; $rev has no manual-steps.json)"
  fi
  MANIFEST="$STAGE/rel/manual-steps.json"
  RTOOL="$STAGE/rel/deploytool.py"
  python3 "$RTOOL" steps "$MANIFEST" > "$STAGE/steps.tsv" || stop "manual-steps.json of $rev is invalid" "fix deploy/manual-steps.json in the repo"
  stage_running_steps
}

# No pipe into grep -q here: grep stops at its match, and under pipefail the writer's SIGPIPE then counts as "not found".
has_step() {  # has_step <steps.tsv> <id>
  local id
  while IFS=$'\t' read -r id _; do [ "$id" != "$2" ] || return 0; done < "$1"
  return 1
}

is_new_step() {  # new in this release: absent from the running release's manifest; for a running release from before
                 # manual-steps.json existed, introduced (a date) after the running ref was committed
  local id=$1 intro=$2
  [ -n "$RUNNING" ] || return 0
  git cat-file -e "$RUNNING^{commit}" 2>/dev/null || return 0
  if [ -f "$STAGE/running-steps.tsv" ]; then
    has_step "$STAGE/running-steps.tsv" "$id" && return 1
    return 0
  fi
  [[ ! "$(TZ=UTC git show -s --format=%cd --date=format-local:%Y-%m-%d "$RUNNING")" < "$intro" ]] && return 1
  return 0
}

stage_running_steps() {
  rm -f "$STAGE/running-steps.tsv"
  [ -n "$RUNNING" ] && git cat-file -e "$RUNNING:deploy/manual-steps.json" 2>/dev/null || return 0
  git show "$RUNNING:deploy/manual-steps.json" > "$STAGE/running-manifest.json"
  python3 "$RTOOL" steps "$STAGE/running-manifest.json" > "$STAGE/running-steps.tsv" 2>/dev/null || rm -f "$STAGE/running-steps.tsv"
}

run_check() {  # run one step's check: bash, the release's helpers, read-only; its stderr explains a failure
  local check=$1
  # PM_REPO is the live deployment (its .env and checkout) for every release's helpers, also when --check runs from
  # another clone; PM_DEPLOY_DIR is the same, by its own name
  PM_REPO="$DEPLOY_DIR" PM_DEPLOY_DIR="$DEPLOY_DIR" PM_MANIFEST="$MANIFEST" PM_TOOL="$RTOOL" PM_SUDO="$SUDO" \
    timeout 120 bash -c ". \"$STAGE/rel/deploy-lib.sh\"; $check" 2>&1 </dev/null
}

check_steps() {
  local mode=$1 id wo intro docs hostfile desc check out new blocking=() deferred=() n=0 nnew=0
  section release "manual steps of the release (deploy/manual-steps.json of ${REL_FROM:0:12})"
  echo "running now: ${RUNNING:-unknown}"
  STEPS_OK=() STEPS_CONFIRMED=() STEPS_DEFERRED=() STEPS_FAILED=()
  while IFS=$'\t' read -r -u 3 id wo intro docs hostfile desc check; do
    n=$((n + 1)); new=""
    if is_new_step "$id" "$intro"; then new="NEW "; nnew=$((nnew + 1)); fi
    echo "- ${new}$id ($wo, DEPLOY.md $docs): $desc"
    echo "    check: $check"
    if out="$(run_check "$check")"; then
      echo "    ok"
      STEPS_OK+=("$id")
    else
      [ -z "$out" ] || printf '%s\n' "$out" | sed 's/^/    /'
      if confirmed "$id"; then
        echo "    FAILED, accepted: --confirm $id"
        STEPS_CONFIRMED+=("$id")
      elif [ "$mode" = deploy ] && [ "$hostfile" != "-" ] && [ $INSTALL = 1 ]; then
        echo "    FAILED, to be fixed by --install-host-files ($hostfile), checked again after the install"
        STEPS_DEFERRED+=("$id"); deferred+=("$id")
      else
        echo "    FAILED"
        STEPS_FAILED+=("$id"); blocking+=("$id|$docs|$hostfile")
      fi
    fi
  done 3< "$STAGE/steps.tsv"
  echo "$n steps, $nnew new since what runs now; ok ${#STEPS_OK[@]}, confirmed ${#STEPS_CONFIRMED[@]}, deferred ${#STEPS_DEFERRED[@]}, failed ${#STEPS_FAILED[@]}"
  if [ ${#blocking[@]} -gt 0 ] && [ "$mode" = deploy ]; then
    local first="${blocking[0]}" bid bdocs bfile
    IFS='|' read -r bid bdocs bfile <<< "$first"
    if [ "$bfile" != "-" ]; then
      stop "manual step $bid is not done (DEPLOY.md $bdocs); nothing has been changed" \
           "the drift step below shows the diff: scripts/deploy.sh $REF --install-host-files replaces the whole file $bfile (backup in /root, nginx -t, reload); for a deliberate live change, fix it by hand and add --confirm $bid"
    fi
    stop "manual step $bid is not done (DEPLOY.md $bdocs); nothing has been changed" \
         "do DEPLOY.md $bdocs on this host, then run again; if you checked it by hand: --confirm $bid"
  fi
  [ ${#blocking[@]} -eq 0 ]
}

check_confirm_ids() {
  local c
  for c in "${CONFIRMS[@]+"${CONFIRMS[@]}"}"; do
    case "$c" in drift:*) continue ;; esac
    has_step "$STAGE/steps.tsv" "$c" || stop "--confirm $c: no such step in manual-steps.json" "use one of: $(cut -f1 "$STAGE/steps.tsv" | tr '\n' ' ')"
  done
}

# ------------------------------------------------------------------ 3. drift and owners/modes

check_drift() {
  local mode=$1 rev=$2 repo_path host owner fmode reload source from bad=0
  section drift "host files the repo owns (exact compare) and owners/modes by stat"
  DRIFT_RESULT=() INSTALLED=()
  : > "$STAGE/installed.tsv"
  while IFS=$'\t' read -r -u 3 repo_path host owner fmode reload source; do
    from="$repo_path"
    case "$source" in
      none)
        echo "ok   $host: not used (.env says none)"
        DRIFT_RESULT+=("$host=unused")
        continue ;;
      template)
        git show "$rev:$repo_path" > "$STAGE/example" 2>/dev/null || cp "$repo_path" "$STAGE/example"
        python3 "$RTOOL" render "$MANIFEST" "$repo_path" --env "$DEPLOY_DIR/.env" < "$STAGE/example" > "$STAGE/ref.copy" \
          || { no_reference "$mode" "cannot fill in $repo_path for this deployment (above)" "set OVERVISOR_PUBLIC_HOST in $DEPLOY_DIR/.env"; bad=1; continue; } ;;
      *)
        from="$source"
        cat "$source" > "$STAGE/ref.copy" || { no_reference "$mode" "cannot read $source, this deployment's own copy of $host" \
          "check OVERVISOR_NGINX_SITE_FILE in $DEPLOY_DIR/.env and that $(id -un) can read the file"; bad=1; continue; } ;;
    esac
    if [ -f "$(hp "$host")" ] && diff -q "$(hp "$host")" "$STAGE/ref.copy" >/dev/null 2>&1; then
      echo "ok   $host = $from"
      DRIFT_RESULT+=("$host=same")
      continue
    fi
    echo "DRIFT $host differs from $from (- host, + repo):"
    diff -u --label "$host" --label "$from" "$(hp "$host")" "$STAGE/ref.copy" 2>&1 | sed 's/^/    /' || true
    if [ "$mode" = deploy ] && [ $INSTALL = 1 ]; then
      install_host_file "$from" "$host" "$owner" "$fmode" "$reload"
      DRIFT_RESULT+=("$host=installed")
    elif confirmed "drift:$host"; then
      echo "     accepted as it is: --confirm drift:$host"
      DRIFT_RESULT+=("$host=accepted")
    else
      DRIFT_RESULT+=("$host=drift")
      bad=1
      [ "$mode" = deploy ] && stop "$host has drifted from the repo's $from (diff above); nothing has been changed" \
        "read the diff. A deliberate live change: put it into $from, or accept it with --confirm drift:$host. The repo copy is right: scripts/deploy.sh $REF --install-host-files (replaces the whole file; backup in /root, nginx -t, reload)"
    fi
  done 3< <(python3 "$RTOOL" host-files "$MANIFEST" --env "$DEPLOY_DIR/.env")
  [ "$mode" = deploy ] && recheck_deferred
  check_paths "$mode" || bad=1
  return $bad
}

no_reference() {  # no copy to compare a host file with: a deploy stops, --check reports it and goes on
  [ "$1" = check ] || stop "$2" "$3"
  echo "FAIL $2 (fix: $3)"
}

install_host_file() {
  local repo_path=$1 host=$2 owner=$3 fmode=$4 reload=$5 ts backup
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  backup="/root/$(basename "$host").bak-$ts"
  if [ -e "$(hp "$host")" ]; then
    $SUDO cp -p "$(hp "$host")" "$(hp "$backup")" || stop "could not back up $host to $backup" "check sudo -n cp"
    echo "     backup: $backup"
  else
    backup="-"
  fi
  # recorded before the change (review M1): --rollback restores it and a stop from here on writes a deploy record
  printf '%s\t%s\n' "$host" "$backup" >> "$STAGE/installed.tsv"
  save_installed
  RECORD_ON_FAIL=1
  INSTALLED+=("$host")
  if ! { $SUDO cp "$STAGE/ref.copy" "$(hp "$host")" && $SUDO chown "$owner" "$(hp "$host")" && $SUDO chmod "$fmode" "$(hp "$host")"; }; then
    undo_install "$host" "$backup"
    stop "could not install $repo_path as $host; the old file is back (from $backup)" "sudo -n cp works? sudo -n true; then deploy again"
  fi
  echo "     installed $repo_path as $host ($owner $fmode)"
  if [ "$reload" = nginx ]; then
    if ! $SUDO nginx -t; then
      undo_install "$host" "$backup"
      stop "nginx -t failed with the new $host; the old file is back (from $backup) and nginx was not reloaded" \
           "fix $repo_path (or the host's other nginx config), then deploy again"
    fi
    if ! $SUDO systemctl reload nginx; then
      undo_install "$host" "$backup"
      stop "systemctl reload nginx failed after installing $host; the old file is back (nginx still runs the old configuration)" \
           "sudo systemctl status nginx"
    fi
    echo "     nginx -t ok, nginx reloaded"
  fi
}

# This run's installs, recorded in /root before each change (review M1). Until step 4 they go to the run's own
# $PENDING_INSTALLED, never to $PREV_INSTALLED: that still belongs to the last deploy's rollback point, which is what
# --rollback restores (review N1). Step 4 takes them into $PREV_INSTALLED.
save_installed() {
  if [ -s "$STAGE/installed.tsv" ]; then
    $SUDO cp "$STAGE/installed.tsv" "$(hp "$PENDING_INSTALLED")" || stop "could not write $PENDING_INSTALLED" "sudo -n cp"
  else
    $SUDO rm -f "$(hp "$PENDING_INSTALLED")" || true
  fi
}

undo_install() {  # put the old file back and forget the install
  local host=$1 backup=$2
  if [ "$backup" != "-" ]; then $SUDO cp -p "$(hp "$backup")" "$(hp "$host")"; else $SUDO rm -f "$(hp "$host")"; fi
  sed -i '$d' "$STAGE/installed.tsv"
  unset 'INSTALLED[-1]'
  save_installed
  [ -s "$STAGE/installed.tsv" ] || RECORD_ON_FAIL="${RECORD_ARMED:-}"
}

recheck_deferred() {
  local id check out
  for id in "${STEPS_DEFERRED[@]+"${STEPS_DEFERRED[@]}"}"; do
    check="$(awk -F'\t' -v id="$id" '$1 == id { print $7 }' "$STAGE/steps.tsv")"
    if out="$(run_check "$check")"; then
      echo "ok   $id passes after the install"
      STEPS_OK+=("$id")
    else
      printf '%s\n' "$out" | sed 's/^/    /'
      stop "manual step $id still fails after --install-host-files" "do it by hand (see its DEPLOY.md section), then run again"
    fi
  done
}

check_paths() {
  local mode=$1 p actual note got why bad=0 id check shown
  while IFS=$'\t' read -r -u 3 p actual note; do
    if [ "$actual" = "-" ]; then
      echo "ok   $p: not used ($note)"
      continue
    fi
    shown="$p"; [ "$actual" = "$p" ] || shown="$actual ($p, $note)"
    got="$($SUDO stat -c '%F|%u:%g|%a' -- "$actual" 2>/dev/null || echo missing)"
    if why="$(python3 "$RTOOL" path-check "$MANIFEST" "$p" "$got")"; then
      echo "ok   $shown ($got)"
      continue
    fi
    for id in "${STEPS_CONFIRMED[@]+"${STEPS_CONFIRMED[@]}"}"; do
      check="$(awk -F'\t' -v id="$id" '$1 == id { print $7 }' "$STAGE/steps.tsv")"
      case "$check" in *"$p"*) echo "accepted $p: $why (--confirm $id)"; continue 2 ;; esac
    done
    echo "FAIL $shown: $why"
    bad=1
    [ "$mode" = deploy ] && stop "$shown: $why" "$(python3 "$RTOOL" fix-command "$MANIFEST" "$p" --actual "$actual")"
  done 3< <(python3 "$RTOOL" host-paths "$MANIFEST" --env "$DEPLOY_DIR/.env")
  return $bad
}

# ------------------------------------------------------------------ 4. rollback point

record_rollback_point() {
  section rollback-point "previous ref, images and installed host files"
  [ -n "$RUNNING" ] || stop "cannot tell which ref runs now (no /healthz, no image label), so there is no rollback point" \
    "docker compose ps; curl $LOOPBACK/healthz. Fix the running deployment first (DEPLOY.md appendix A)"
  printf '%s\n' "$RUNNING" | $SUDO tee "$(hp "$PREV_REF")" >/dev/null || stop "could not write $PREV_REF" "sudo -n tee $PREV_REF"
  # the host files this rollback point restores: this run's, then those of earlier runs that installed some and
  # stopped before their own step 4 (newest first), so a rollback leaves each as it was under $RUNNING (review N1)
  local pending l
  pending="$(pending_lists)"
  : > "$STAGE/rollback-installed.tsv"
  [ ! -s "$STAGE/installed.tsv" ] || cat "$STAGE/installed.tsv" >> "$STAGE/rollback-installed.tsv"
  for l in $(printf '%s\n' "$pending" | sort -r); do
    [ "$l" != "$PENDING_INSTALLED" ] || continue
    $SUDO cat "$(hp "$l")" >> "$STAGE/rollback-installed.tsv" || stop "could not read $l" "sudo cat $l"
    echo "note: $l (a run that stopped before its rollback point) is now part of this rollback point"
  done
  $SUDO cp "$STAGE/rollback-installed.tsv" "$(hp "$PREV_INSTALLED")" || stop "could not write $PREV_INSTALLED" "sudo -n cp"
  ROLLBACK_POINT=1
  for l in $pending; do $SUDO rm -f "$(hp "$l")" || stop "could not remove $l" "sudo rm $l"; done
  # :previous is the image each container runs now, not :latest (review H2: after a failed build :latest can be a
  # half build that never ran)
  local img id
  for img in "${IMAGES[@]}"; do
    id="$(docker inspect "$img" 2>/dev/null | python3 "$TOOL" container-info | cut -f1)" || id=""
    if [ -n "$id" ] && [ "$id" != "-" ]; then
      docker image tag "$id" "$img:previous" || stop "docker image tag $id $img:previous failed" "docker image ls $img"
      echo "ok   $img:previous = $id (what container $img runs)"
    elif docker image inspect "$img:latest" >/dev/null 2>&1; then
      docker image tag "$img:latest" "$img:previous" || stop "docker image tag $img:latest $img:previous failed" "docker image ls $img"
      echo "note: container $img is not running; $img:previous = $img:latest"
    else
      echo "note: no $img container or image yet (first deploy of that image)"
    fi
  done
  echo "ok   $PREV_REF = $RUNNING; installed host files: $(wc -l < "$STAGE/rollback-installed.tsv")"
}

# ------------------------------------------------------------------ 5. build

build_images() {
  section build "checkout, build-env.sh, compose config, compose build (foreground)"
  git checkout --quiet --detach "$TARGET" || stop "git checkout $TARGET failed" "git status"
  scripts/build-env.sh || stop "scripts/build-env.sh failed" "read its message above; .env.previous holds the old .env"
  VERSION="$(python3 "$TOOL" env-get .env APP_VERSION)" || stop ".env has no APP_VERSION after build-env.sh" "cp .env.previous .env"
  local env_ref
  env_ref="$(python3 "$TOOL" env-get .env GIT_REF)" || true
  [ "$env_ref" = "$TARGET" ] || stop ".env GIT_REF is $env_ref, not $TARGET" "scripts/build-env.sh (without a redirect)"
  docker compose config -q || stop "docker compose config failed" "the OVERVISOR_* lines in .env (DEPLOY.md §5, §13.2)"
  export DEPLOY_RUN_ID="$RUN_ID"
  local before=()
  local img id
  for img in "${IMAGES[@]}"; do
    id="$(docker image inspect "$img:latest" 2>/dev/null | python3 "$TOOL" image-info | cut -f1)" || id="-"
    before+=("$img=$id")
  done
  echo "building $VERSION $TARGET (run $RUN_ID); images before: ${before[*]}"
  docker compose build || stop "docker compose build failed (output above)" "fix the build; nothing was started"
  verify_images
}

verify_images() {
  local img info id rev ver run created
  BUILT=()
  for img in "${IMAGES[@]}"; do
    info="$(docker image inspect "$img:latest" 2>/dev/null | python3 "$TOOL" image-info)" || stop "$img:latest does not exist after the build" "docker compose build"
    IFS=$'\t' read -r id rev ver run created <<< "$info"
    echo "     $img:latest $id revision=$rev run=$run created=$created"
    [ "$rev" = "$TARGET" ] || stop "$img:latest carries ref $rev, not $TARGET: the build did not produce it; nothing was started" \
      "docker compose build (in the foreground), then run deploy.sh again"
    [ "$run" = "$RUN_ID" ] || stop "$img:latest was not built by this run (its deploy-run label is $run, created $created); nothing was started" \
      "docker compose build (in the foreground), then run deploy.sh again"
    BUILT+=("$img=$id")
  done
  echo "ok   both images carry $TARGET and this run's id"
}

# ------------------------------------------------------------------ 6. up

oauth2_cfg_changed() {
  local from=$1 to=$2
  [ -n "$from" ] && git cat-file -e "$from^{commit}" 2>/dev/null || return 0
  ! git diff --quiet "$from" "$to" -- deploy/oauth2-proxy.cfg deploy/oauth2-templates
}

start_services() {
  local from=$1 to=$2 nobuild=${3:-}
  section up "docker compose up -d (changed services), wait for healthy"
  docker compose up -d $nobuild --remove-orphans || stop "docker compose up -d failed" "docker compose ps; docker compose logs --tail 50"
  if oauth2_cfg_changed "$from" "$to"; then
    echo "deploy/oauth2-proxy.cfg or its pages differ between ${from:-?} and $to: recreating oauth2-proxy"
    docker compose up -d $nobuild --force-recreate oauth2-proxy || stop "recreating oauth2-proxy failed" "docker compose logs oauth2-proxy"
    OAUTH2_RECREATED=yes
  else
    echo "oauth2-proxy: image and cfg unchanged, left as it is (compose recreates it itself if its image changed)"
    OAUTH2_RECREATED=no
  fi
  wait_healthy
}

wait_healthy() {
  local deadline=$(( $(date +%s) + HEALTH_TIMEOUT )) c info img status health pending
  while :; do
    pending=""
    for c in "${CONTAINERS[@]}"; do
      info="$(docker inspect "$c" 2>/dev/null | python3 "$TOOL" container-info)" || info=$'-\tmissing\t-'
      IFS=$'\t' read -r img status health <<< "$info"
      [ "$status" = running ] && [ "$health" = healthy ] || pending+=" $c($status/$health)"
    done
    [ -n "$pending" ] || break
    [ "$(date +%s)" -lt "$deadline" ] || stop "not healthy after ${HEALTH_TIMEOUT}s:$pending" "docker compose ps; docker logs --tail 50 <container>; rollback: scripts/deploy.sh --rollback"
    sleep "$POLL"
  done
  echo "ok   ${CONTAINERS[*]} running and healthy"
}

verify_running_images() {
  local pair img want got
  for pair in "${BUILT[@]}"; do
    img="${pair%%=*}"; want="${pair#*=}"
    got="$(docker inspect "$img" 2>/dev/null | python3 "$TOOL" container-info | cut -f1)" || got="-"
    [ "$got" = "$want" ] || stop "container $img runs image $got, not $want ($img:latest, the image this run expects)" \
      "docker compose up -d --force-recreate $img; rollback: scripts/deploy.sh --rollback"
  done
  echo "ok   the containers run the expected images (${BUILT[*]})"
}

# ------------------------------------------------------------------ 7. smoke, 8. record

run_smoke() {  # run_smoke <version> <ref> [--legacy-ok] [<ref whose smoke.sh to use>]
  local version=$1 ref=$2 legacy=${3:-} from=${4:-} dir="$STAGE/self"
  if [ -n "$from" ] && git cat-file -e "$from:scripts/smoke.sh" 2>/dev/null && git cat-file -e "$from:scripts/deploytool.py" 2>/dev/null; then
    dir="$STAGE/smoke"
    mkdir -p "$dir"
    git show "$from:scripts/smoke.sh" > "$dir/smoke.sh"
    git show "$from:scripts/deploytool.py" > "$dir/deploytool.py"
  elif [ -n "$from" ]; then
    legacy="--legacy-ok"   # a release from before DEPLOY-01: this script's smoke.sh, without the checks it cannot pass
  fi
  section smoke "smoke.sh --version $version --ref $ref $legacy"
  SMOKE_LOG="$STAGE/smoke.out"
  local rc=0
  PM_REPO="$DEPLOY_DIR" PM_DEPLOY_DIR="$DEPLOY_DIR" PM_TOOL="$dir/deploytool.py" \
    bash "$dir/smoke.sh" --version "$version" --ref "$ref" $legacy 2>&1 | tee "$SMOKE_LOG" || rc=$?
  SMOKE_RESULT="$(tail -n 1 "$SMOKE_LOG")"
  return $rc
}

smoke_json() {
  python3 - "$SMOKE_LOG" <<'EOF' 2>/dev/null || echo '{}'
import json, sys
lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
print(json.dumps({"ok": [l[5:] for l in lines if l.startswith("ok   ")][:60],
                  "failed": [l[5:] for l in lines if l.startswith("FAIL ")][:60],
                  "skipped": [l[5:] for l in lines if l.startswith("skip ")][:20],
                  "result": lines[-1] if lines else ""}))
EOF
}

write_record() {
  local result=$1 line
  RECORD_ON_FAIL=""
  line="$(python3 "$TOOL" record kind="$MODE" result="$result" ref="${TARGET:-}" version="${VERSION:-}" \
    prev_ref="${RUNNING:-}" run="$RUN_ID" failed_step="$( [ "$result" = ok ] || echo "$STEP")" \
    "steps_auto_checked[]=$(IFS=,; echo "${STEPS_OK[*]-}")" "steps_confirmed[]=$(IFS=,; echo "${STEPS_CONFIRMED[*]-}")" \
    "host_files_installed[]=$(IFS=,; echo "${INSTALLED[*]-}")" "drift[]=$(IFS=,; echo "${DRIFT_RESULT[*]-}")" \
    "oauth2_recreated=${OAUTH2_RECREATED:-}" "smoke{}=$( [ -n "${SMOKE_LOG:-}" ] && [ -f "${SMOKE_LOG:-}" ] && smoke_json || echo '{}')" \
    started="$STARTED" ended="$(date -u +%Y-%m-%dT%H:%M:%SZ)" user="$(id -un)" host="$(hostname -s 2>/dev/null || hostname)")"
  printf '%s\n' "$line" | $SUDO tee -a "$(hp "$RECORD")" >/dev/null && echo "record: appended to $RECORD" \
    || echo "warning: could not append to $RECORD"
}

summary() {
  echo
  echo "### overvisor $MODE $( [ "$MODE" = rollback ] && echo "to" ) ${VERSION:-} (${TARGET:0:7}), $(date -u +%Y-%m-%d) by $(id -un) with scripts/deploy.sh"
  echo
  echo "- Ref: \`$TARGET\` (previous: \`${RUNNING:-unknown}\`)"
  echo "- Manual steps: ${#STEPS_OK[@]} auto-checked ok$( [ ${#STEPS_CONFIRMED[@]} -eq 0 ] || echo ", confirmed by hand: ${STEPS_CONFIRMED[*]}")"
  echo "- Host files: $(IFS=', '; echo "${DRIFT_RESULT[*]-none}")"
  echo "- oauth2-proxy recreated: ${OAUTH2_RECREATED:-no}"
  echo "- Smoke: ${SMOKE_RESULT:-not run}"
  echo "- Log: \`$LOG\`; record: \`$RECORD\`"
}

# ------------------------------------------------------------------ modes

do_deploy() {
  preflight 1 1
  resolve_target
  RUNNING="$(running_ref)"
  stage_release "$TARGET"
  check_confirm_ids
  check_steps deploy
  check_drift deploy "$TARGET"
  record_rollback_point
  RECORD_ON_FAIL=1 RECORD_ARMED=1
  build_images
  start_services "$RUNNING" "$TARGET"
  verify_running_images
  if ! run_smoke "$VERSION" "$TARGET" "" "$TARGET"; then
    STEP=smoke
    echo
    echo "Smoke failed (above). Nothing was rolled back. To go back to ${RUNNING}:"
    echo "  scripts/deploy.sh --rollback"
    exit 1
  fi
  section record "deploy record and summary"
  write_record ok
  summary
  FINAL_OK="$OK_WORD $VERSION $TARGET"
}

do_check() {
  local failed=()
  preflight 0 0
  RUNNING="$(running_ref)"
  # the release data of this checkout (the live one, or a clone of a branch to check before it is merged); the
  # live deployment's .env and owner from DEPLOY_DIR; smoke against what runs now
  TARGET="$(git rev-parse HEAD)"
  echo "note: release data from $REPO at ${TARGET:0:12}; live deployment $DEPLOY_DIR; running ${RUNNING:-unknown}"
  stage_release "$TARGET"
  check_confirm_ids
  check_steps check || failed+=(release)
  check_drift check "$TARGET" || failed+=(drift)
  VERSION="$(curl -fsS --max-time 10 "$LOOPBACK/healthz" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("version",""))' 2>/dev/null || true)"
  run_smoke "${VERSION:-}" "${RUNNING:-}" --legacy-ok || failed+=(smoke)
  if [ ${#failed[@]} -gt 0 ]; then
    FAILED_STEPS="${failed[*]}"
    exit 1
  fi
  FINAL_OK="$OK_WORD ${VERSION:-?} ${RUNNING:-?}"
}

do_rollback() {
  preflight 1 0
  RUNNING="$(running_ref)"
  section rollback "previous ref and images from the last deploy's rollback point"
  local prev img info pending l
  # review N1: host files installed by a run that stopped before its rollback point are not this rollback's to undo
  pending="$(pending_lists)"
  if [ -n "$pending" ]; then
    echo "host files installed by a deploy that stopped before its rollback point (step 4):"
    for l in $pending; do $SUDO cat "$(hp "$l")" | print_undo; done
    stop "a deploy installed host files and stopped before its rollback point ($(echo $pending)); --rollback would not undo them by itself and would also take the site back to the release before the one running now; nothing has been changed" \
      "undo them with the commands above, then sudo rm $(echo $pending); run --rollback again only to go back to the previous release"
  fi
  prev="$($SUDO cat "$(hp "$PREV_REF")" 2>/dev/null | sed -n 1p)" || true
  [ -n "$prev" ] || stop "no $PREV_REF: no deploy recorded a rollback point" "DEPLOY.md appendix B (manual rollback)"
  git cat-file -e "$prev^{commit}" 2>/dev/null || stop "previous ref $prev is not in this checkout" "git fetch origin"
  local rev
  for img in "${IMAGES[@]}"; do
    info="$(docker image inspect "$img:previous" 2>/dev/null | python3 "$TOOL" image-info)" \
      || stop "$img:previous does not exist" "docker image ls $img; DEPLOY.md appendix B"
    rev="$(printf '%s' "$info" | cut -f2)"
    [ "$rev" = "$prev" ] || stop "$img:previous carries ref $rev, not $prev ($PREV_REF): the rollback point does not match; nothing has been changed" \
      "docker image ls $img; DEPLOY.md appendix B (manual rollback)"
  done
  older_version_starts "$prev"
  TARGET="$prev"
  stage_release "$TARGET"
  git checkout --quiet --detach "$prev" || stop "git checkout $prev failed" "git status"
  scripts/build-env.sh || stop "scripts/build-env.sh failed" "cp .env.previous .env"
  for img in "${IMAGES[@]}"; do
    docker image tag "$img:previous" "$img:latest" || stop "docker image tag $img:previous $img:latest failed" "docker image ls $img"
    echo "ok   $img:latest = $img:previous"
  done
  info="$(docker image inspect overvisor:latest | python3 "$TOOL" image-info)"
  VERSION="$(printf '%s' "$info" | cut -f3)"
  restore_host_files
  RECORD_ON_FAIL=1
  BUILT=()
  for img in "${IMAGES[@]}"; do
    BUILT+=("$img=$(docker image inspect "$img:latest" | python3 "$TOOL" image-info | cut -f1)")
  done
  start_services "$RUNNING" "$prev" --no-build
  verify_running_images
  if ! run_smoke "$VERSION" "$prev" "" "$prev"; then
    STEP=smoke
    echo "Smoke failed after the rollback (above). DEPLOY.md appendix B has the manual steps and how to take the site off the LAN."
    exit 1
  fi
  STEPS_OK=() STEPS_CONFIRMED=()
  write_record ok
  summary
  FINAL_OK="$OK_WORD $VERSION $prev"
}

# The API refuses a key of clusters.json or site.json that it does not know, and then does not start. The way out that is
# at hand, taking the key out, can open what the key closed (`access`). So stop here, before the first change. Which keys
# the version to go back to knows is read from its own code (api/app/clusters.py and site.py, at the commit that both
# :previous images carry): the text is parsed, never run, and no list of keys is kept here. Looked at: each cluster's keys,
# those of its firewall_guard, and the top-level keys of site.json. A file that cannot be read, or one whose keys cannot
# be told, stops too. The files are copied with sudo, as the API can read a file in a folder that is closed to this user;
# they never hold a secret, and only the names of keys and clusters are printed.
older_version_starts() {
  local prev=$1 kind file path reader rc found="" line
  for kind in clusters site; do
    file="$kind.json" reader="api/app/$kind.py"
    path="$(python3 "$TOOL" env-get "$DEPLOY_DIR/.env" "OVERVISOR_${kind^^}_FILE")" || path=""
    # no clusters file: the one cluster comes from .env
    [ "$kind" != clusters ] || { [ -n "$path" ] && [ "$path" != /dev/null ]; } || continue
    rm -f "$STAGE/reader.py" "$STAGE/$file"
    if git cat-file -e "$prev:$reader" 2>/dev/null; then
      git show "$prev:$reader" > "$STAGE/reader.py" || stop "cannot read $reader of $prev, so it is not known which keys it accepts; nothing has been changed" "git fsck; git fetch origin"
    fi
    [ -z "$path" ] || $SUDO cat "$path" > "$STAGE/$file" 2>/dev/null || rm -f "$STAGE/$file"
    rc=0
    line="$(python3 - "$kind" "$STAGE/$file" "$STAGE/reader.py" "${path:-$file (.env has no OVERVISOR_${kind^^}_FILE)}" <<'EOF'
import ast, json, sys

kind, data_file, reader_file, shown = sys.argv[1:]

def end(code, text=""):
    if text:
        print(text)
    sys.exit(code)

try:
    with open(reader_file, encoding="utf-8") as f:
        tree = ast.parse(f.read())
except FileNotFoundError:
    tree = None  # a version from before this file: it knows none of its keys

def literal(body, name):
    for node in body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            value = ast.literal_eval(node.value)
            if isinstance(value, (set, tuple, list)) and all(isinstance(x, str) for x in value):
                return set(value)
    end(4, "cannot tell which keys of %s.json it accepts (no list %s in its api/app/%s.py)" % (kind, name, kind))

try:
    with open(data_file, "rb") as f:
        raw = f.read()
except OSError:
    end(0) if tree is None else end(3, "cannot read %s" % shown)  # a version without a reader never opens it
if kind == "clusters" and not raw.strip():
    end(0)  # an empty file is "no file"
try:
    data = json.loads(raw.decode("utf-8"))
    rows = data if kind == "clusters" else [data]
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise ValueError
except ValueError:
    end(5, "%s is not %s, so no version starts with it" % (shown, "a JSON list of clusters" if kind == "clusters" else "a JSON object"))

known = set() if tree is None else literal(tree.body, "KEYS")
guard = None
found = []
for i, row in enumerate(rows):
    cid = row.get("id")
    who = "" if kind == "site" else "cluster %s: " % (json.dumps(cid[:40]) if isinstance(cid, str) else "number %d" % (i + 1))
    unknown = sorted(set(row) - known)
    inner = row.get("firewall_guard")
    if kind == "clusters" and "firewall_guard" in known and isinstance(inner, dict):
        if guard is None:
            body = next((n.body for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_firewall_guard"), [])
            guard = literal(body, "names")
        unknown += ["firewall_guard." + k for k in sorted(set(inner) - guard)]
    for key in unknown:
        hint = ""
        if key == "access":
            hint = " (taking it out lets every viewer see that cluster, and its own admins are admins there no more)"
        elif key == "backup_servers":
            hint = " (take the whole line out, up to its closing ]: an empty list is refused too)"
        found.append("  %s: %sthe key %s%s" % (shown, who, json.dumps(key[:60]), hint))
if found:
    end(6, "\n".join(found))
EOF
)" || rc=$?
    case $rc in
      0) ;;
      3) stop "$line, so it is not known whether the version to go back to ($prev) starts with it; nothing has been changed" \
           "check the line OVERVISOR_${kind^^}_FILE in $DEPLOY_DIR/.env and that the file is there (sudo cat it), then: scripts/deploy.sh --rollback" ;;
      5) stop "$line; nothing has been changed" \
           "python3 -m json.tool $path shows where (a comma left before the last } or ] is a common one); correct it, then: scripts/deploy.sh --rollback" ;;
      6) found+="$line"$'\n' ;;
      *) stop "the version to go back to ($prev): ${line:-$file could not be compared with its code}; nothing has been changed" \
           "DEPLOY.md appendix B (manual rollback)" ;;
    esac
  done
  [ -n "$found" ] || return 0
  echo "keys that the version to go back to does not know:"
  printf '%s' "$found"
  case "$found" in *'the key "access"'*)
    echo "WARNING: \"access\" limits who sees a cluster. Without it every viewer sees that cluster. To keep the limit, do not go back." ;;
  esac
  stop "the version to go back to ($prev) does not know the keys above: it would not start; nothing has been changed" \
    "keep a copy of each file, take those keys out (read the notes beside them first), then: scripts/deploy.sh --rollback"
}

restore_host_files() {
  local host backup n=0
  DRIFT_RESULT=() INSTALLED=()
  if ! $SUDO test -s "$(hp "$PREV_INSTALLED")"; then
    echo "no host files were installed by the last deploy"
    return 0
  fi
  while IFS=$'\t' read -r -u 3 host backup; do
    [ -n "$host" ] || continue
    if [ "$backup" = "-" ]; then
      $SUDO rm -f "$(hp "$host")"
      echo "ok   removed $host (it did not exist before the last deploy)"
    else
      $SUDO cp -p "$(hp "$backup")" "$(hp "$host")" || stop "could not restore $host from $backup" "sudo cp -p $backup $host"
      echo "ok   restored $host from $backup"
    fi
    DRIFT_RESULT+=("$host=restored"); n=$((n + 1))
  done 3< <($SUDO cat "$(hp "$PREV_INSTALLED")")
  if [ $n -gt 0 ]; then
    $SUDO nginx -t || stop "nginx -t fails with the restored host files" "sudo nginx -t; fix by hand (backups in /root)"
    $SUDO systemctl reload nginx || stop "systemctl reload nginx failed" "sudo systemctl status nginx"
    echo "ok   nginx -t, reloaded"
  fi
  $SUDO mv "$(hp "$PREV_INSTALLED")" "$(hp "$PREV_INSTALLED").restored-$RUN_ID"
}

main "$@"
exit
