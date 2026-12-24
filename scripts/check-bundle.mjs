#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// check-bundle.mjs <dist>   fails (exit 1) if a built app carries fixture data (LIVE-01).
// Run by the Dockerfile after `VITE_ADAPTER=pve npm run build`, and by src/lib/bundle.test.js on a fresh pve build.
// Checks: no capture or fixtures chunk, no JSON file other than healthz.json and api-calls.json, and none of the strings that only the
// captures contain (a node address, a backup server's user, a fingerprint, a VM's MAC address, the capture's time), nor a
// cloud-init password value: `cipassword` followed by a non-empty string literal (a real or redacted password from the
// captures). VM-01: the plain key `cipassword` is allowed, because the Cloud-Init form sends it.
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'

export const FORBIDDEN = ['10.20.30.34', 'backup@pbs', 'fingerprint', 'BC:24:11:A0:D7:A9', '2026-10-05 10:00']
export const FORBIDDEN_PATTERNS = [/["'`]?cipassword["'`]?\s*[:=]\s*["'`][^"'`]/]
const FORBIDDEN_NAMES = [/capture/i, /fixture/i]
// healthz.json (DEP-01) and api-calls.json (DEPLOY-01: the API paths the bundle calls) are the only JSON files.
const ALLOWED_JSON = ['healthz.json', 'api-calls.json']

function* files(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) yield* files(p)
    else yield p
  }
}

/** @param {string} dist @returns {string[]} problems, empty when clean */
export function checkBundle(dist) {
  const problems = []
  let count = 0
  for (const p of files(dist)) {
    count++
    const rel = relative(dist, p)
    if (FORBIDDEN_NAMES.some((re) => re.test(rel))) problems.push(`${rel}: fixture chunk`)
    if (rel.endsWith('.json') && !ALLOWED_JSON.includes(rel)) problems.push(`${rel}: JSON file in the bundle`)
    if (/\.(woff2?|png|ico)$/.test(rel)) continue
    const text = readFileSync(p, 'latin1')
    for (const s of FORBIDDEN) if (text.includes(s)) problems.push(`${rel}: contains "${s}"`)
    for (const re of FORBIDDEN_PATTERNS) if (re.test(text)) problems.push(`${rel}: matches ${re}`)
  }
  if (count === 0) problems.push(`${dist}: empty`)
  return problems
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const dist = process.argv[2] ?? 'dist'
  const problems = checkBundle(dist)
  if (problems.length) {
    console.error(`check-bundle: ${dist} carries fixture data:\n  ${problems.join('\n  ')}`)
    process.exit(1)
  }
  console.error(`check-bundle: ${dist} is clean (no fixture data)`)
}
