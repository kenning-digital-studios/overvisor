// SPDX-License-Identifier: AGPL-3.0-or-later
// node scripts/api-calls.mjs [file…]   DEPLOY-01: the API path families the UI calls, from its two API clients.
// Prints {"calls": [...]} (sorted, unique). The build writes the same list into dist/api-calls.json (vite.config.js),
// so the image carries exactly what its bundle calls; scripts/smoke.sh pipes that file into the running API's
// `python -m app.routecheck`, which fails when a family has no route (the call would get 404 "unmatched").
//
// A family is a path relative to the cluster base (`${baseOf()}` in the clients, /api/v1/clusters/<cid>), with every
// run-time value written {} and the query string dropped: `/vms/${node_(node)}/${vmid_(vmid)}/power` → /vms/{}/{}/power,
// `/nodes/${node_(node)}/rrd${qs(...)}` → /nodes/{}/rrd. Read with Rollup's own parser (a real AST, not a regex).
import { readFileSync } from 'node:fs'
import { parseAst } from 'rollup/parseAst'

/** Every module that calls overvisor-api. A new API client must be added here (src/lib/apicalls.test.js checks). */
export const API_CLIENTS = ['src/data/pve.js', 'src/data/ops.js']

const BASE = '\u0000BASE\u0000'
const PARAM = '\u0000P\u0000'

function* walk(node) {
  if (!node || typeof node.type !== 'string') return
  yield node
  for (const [k, v] of Object.entries(node)) {
    if (k === 'start' || k === 'end') continue
    if (Array.isArray(v)) for (const c of v) yield* walk(c)
    else if (v && typeof v === 'object' && typeof v.type === 'string') yield* walk(v)
  }
}

const isBaseCall = (e) => e?.type === 'CallExpression' && e.callee?.type === 'Identifier' && e.callee.name === 'baseOf'

/** @param {string} raw @returns {string|null} the family, or null when the string is not an API path */
export function family(raw) {
  let s = raw
  const b = s.lastIndexOf(BASE)
  if (b >= 0) s = s.slice(b + BASE.length)
  else if (s.startsWith('/api/v1/')) s = s.slice('/api/v1'.length)
  else if (!s.startsWith('/')) return null
  s = s.split('?')[0]
  if (!/^\/[a-z]/.test(s) || s.startsWith('/fixtures/')) return null
  const out = []
  for (const seg of s.split('/').slice(1)) {
    const p = seg.indexOf(PARAM)
    if (p === 0) { out.push('{}'); continue }
    if (p > 0) { out.push(seg.slice(0, p)); break } // `rrd${qs(...)}`, `jobs${since…}`: what follows is the query
    if (seg === '') break
    out.push(seg)
  }
  return `/${out.join('/')}`
}

/** @param {string} code one module's source @returns {string[]} its API families */
export function apiCalls(code) {
  const found = new Set()
  for (const n of walk(parseAst(code))) {
    let raw = null
    if (n.type === 'Literal' && typeof n.value === 'string') raw = n.value
    else if (n.type === 'TemplateLiteral') {
      raw = n.quasis.map((q, i) => (q.value.cooked ?? q.value.raw) + (i < n.expressions.length ? (isBaseCall(n.expressions[i]) ? BASE : PARAM) : '')).join('')
    }
    if (raw === null) continue
    // `${scheme}//${host}${baseOf()}/vms/…`: a template that is a whole URL counts from the base on.
    if (!raw.startsWith('/') && !raw.includes(BASE)) continue
    const f = family(raw)
    if (f) found.add(f)
  }
  return [...found].sort()
}

/** @param {string[]} files @param {(p: string) => string} read */
export function collect(files = API_CLIENTS, read = (p) => readFileSync(p, 'utf8')) {
  const all = new Set()
  for (const f of files) for (const c of apiCalls(read(f))) all.add(c)
  return [...all].sort()
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const files = process.argv.slice(2)
  process.stdout.write(`${JSON.stringify({ calls: collect(files.length ? files : API_CLIENTS) })}\n`)
}
