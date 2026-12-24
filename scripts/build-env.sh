#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# build-env.sh [--print]   writes the build arguments for `docker compose build` into .env (repo root):
#   APP_VERSION=<CalVer YYYY.MM.DD-N>   the footer's rule (vite.config.js): the date of the newest commit
#                                       (in the time zone APP_TZ, default UTC) that changes the app (anything outside docs/), N = how many such commits that day
#   GIT_REF=<full commit of HEAD>
# Every OVERVISOR_*, PVE_* and APP_TZ line already in .env is kept as it was, so it is safe to run before every
# build. APP_TZ in the environment wins over the line. The old .env is kept as .env.previous. Other lines are dropped (named on stderr).
#   --print   print the new .env to stdout instead of writing it
# Do NOT run `build-env.sh > .env`: the shell empties .env before this script can read the OVERVISOR_* lines.
# Usage on the Docker host (docs/DEPLOY.md):  scripts/build-env.sh && docker compose build && docker compose up -d
set -eu
cd "$(dirname "$0")/.."
env_file=.env

if [ -e "$env_file" ] && [ /dev/stdout -ef "$env_file" ]; then
  echo "build-env.sh: stdout is $env_file; the redirect has already emptied it. Restore it from $env_file.previous" >&2
  echo "  (cp $env_file.previous $env_file) and run scripts/build-env.sh without a redirect." >&2
  exit 1
fi
if ! git rev-parse --verify -q HEAD >/dev/null 2>&1; then
  echo "build-env.sh: not a git checkout; cannot compute APP_VERSION" >&2; exit 1
fi
if [ "$(git rev-parse --is-shallow-repository)" = "true" ]; then
  echo "build-env.sh: shallow clone; N would be wrong. Run: git fetch --unshallow" >&2; exit 1
fi
if [ -n "$(git --no-optional-locks status --porcelain --untracked-files=no)" ]; then   # never rewrites .git/index
  echo "build-env.sh: warning: uncommitted changes; the image will not match GIT_REF" >&2
fi

ref="$(git rev-parse HEAD)"
# Same commits as vite.config.js: the newest 200 commits reachable from HEAD that touch anything outside docs/.
tz="${APP_TZ:-$( [ ! -f "$env_file" ] || sed -n 's/^APP_TZ=//p' "$env_file" | tail -n 1)}"
days="$(TZ="${tz:-UTC}" git log --format=%cd --date=format-local:%Y.%m.%d -n 200 HEAD -- . ':(exclude)docs')"
day="$(printf '%s\n' "$days" | head -n 1)"
[ -n "$day" ] || { echo "build-env.sh: no app commits found" >&2; exit 1; }
n="$(printf '%s\n' "$days" | grep -cx "$day")"
version="$day-$n"
printf '%s\n' "$version" | grep -Eqx '[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[1-9][0-9]*' || { echo "build-env.sh: bad version $version" >&2; exit 1; }

tmp="$(mktemp "${env_file}.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
{
  echo "# Written by scripts/build-env.sh; OVERVISOR_*, PVE_* and APP_TZ lines are kept across runs."
  echo "APP_VERSION=$version"
  echo "GIT_REF=$ref"
  if [ -f "$env_file" ]; then
    grep -E '^(OVERVISOR|PVE)_[A-Z0-9_]+=' "$env_file" || true
    grep '^APP_TZ=' "$env_file" || true
    grep -vE '^((OVERVISOR|PVE)_[A-Z0-9_]+|APP_TZ|APP_VERSION|GIT_REF)=|^[[:space:]]*(#|$)' "$env_file" | sed 's/=.*//; s/^/build-env.sh: dropped line for /' >&2 || true
  fi
} > "$tmp"

if [ "${1:-}" = "--print" ]; then
  cat "$tmp"
  exit 0
fi
chmod 600 "$tmp"
[ -f "$env_file" ] && cp -p "$env_file" "$env_file.previous"
mv "$tmp" "$env_file"
trap - EXIT
echo "build-env.sh: wrote $env_file (APP_VERSION=$version, GIT_REF=$ref)" >&2
