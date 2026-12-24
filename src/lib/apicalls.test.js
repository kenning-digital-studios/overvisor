// SPDX-License-Identifier: AGPL-3.0-or-later
// DEPLOY-01: the API path families the UI calls (scripts/api-calls.mjs, written into the bundle as api-calls.json and
// checked by scripts/smoke.sh against the running API's route table).
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseAst } from 'rollup/parseAst'
import { describe, expect, it } from 'vitest'
import { API_CLIENTS, apiCalls, collect } from '../../scripts/api-calls.mjs'

const root = fileURLToPath(new URL('../..', import.meta.url))

describe('apiCalls', () => {
  it('turns the clients\' templates into families: values {}, the query dropped, from the base on', () => {
    const code = `
      const call = () => 0, baseOf = () => '', node_ = (x) => x, vmid_ = (x) => x, qs = () => ''
      call('POST', \`/vms/\${node_(n)}/\${vmid_(v)}/power\`)
      call('GET', \`/nodes/\${node_(n)}/rrd\${qs({ timeframe })}\`)
      call('GET', \`/jobs\${since ? \`?since=\${since}\` : ''}\`)
      call('GET', '/cluster/resources')
      const u = \`\${scheme}//\${host}\${baseOf()}/vms/\${node_(n)}/\${vmid_(v)}/console/ws\${qs({ port })}\`
      fetch('/api/v1/clusters', {})
      const notApi = 'hello', alsoNot = \`x\${y}\`, fixture = '/fixtures/acme-lab/'
    `
    expect(apiCalls(code)).toEqual(['/cluster/resources', '/clusters', '/jobs', '/nodes/{}/rrd', '/vms/{}/{}/console/ws', '/vms/{}/{}/power'])
  })

  it('finds the console websocket and the upload, the paths DEPLOY-01 is about', () => {
    const calls = collect(API_CLIENTS, (p) => readFileSync(join(root, p), 'utf8'))
    expect(calls).toContain('/vms/{}/{}/console/ws')
    expect(calls).toContain('/nodes/{}/storage/{}/upload')
    expect(calls).toContain('/me')
    expect(calls.length).toBeGreaterThan(50)
    expect(calls.every((c) => /^\/[a-z]/.test(c) && !c.includes('?'))).toBe(true)
  })
})

// A module that builds API URLs outside the two clients would escape the list: it must be added to API_CLIENTS.
describe('API_CLIENTS covers every module that calls overvisor-api', () => {
  function* files(dir) {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name)
      if (statSync(p).isDirectory()) { if (name !== 'vendor') yield* files(p) } else if (/\.(js|jsx)$/.test(name) && !name.includes('.test.')) yield p
    }
  }
  function* walk(n) {
    if (!n || typeof n.type !== 'string') return
    yield n
    for (const [k, v] of Object.entries(n)) {
      if (k === 'start' || k === 'end') continue
      if (Array.isArray(v)) for (const c of v) yield* walk(c)
      else if (v && typeof v === 'object') yield* walk(v)
    }
  }
  it('only the clients (and lib/cluster.js, which defines the base) use /api/v1 or apiBase()', () => {
    const offenders = []
    for (const p of files(join(root, 'src'))) {
      const rel = relative(root, p)
      if (API_CLIENTS.includes(rel) || rel === 'src/lib/cluster.js' || rel.endsWith('.jsx')) continue
      const ast = parseAst(readFileSync(p, 'utf8'))
      for (const n of walk(ast)) {
        const s = n.type === 'Literal' && typeof n.value === 'string' ? n.value
          : n.type === 'TemplateElement' ? n.value.cooked ?? n.value.raw : null
        if (s && s.includes('/api/v1')) offenders.push(`${rel}: "${s}"`)
        if (n.type === 'CallExpression' && n.callee?.type === 'Identifier' && n.callee.name === 'apiBase') offenders.push(`${rel}: apiBase()`)
      }
    }
    expect(offenders).toEqual([])
  })

  it('.jsx components do not build API URLs either', () => {
    const offenders = []
    for (const p of files(join(root, 'src'))) {
      if (!p.endsWith('.jsx')) continue
      const code = readFileSync(p, 'utf8').replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, '')
      if (/['"`]\/api\/v1|apiBase\(/.test(code)) offenders.push(relative(root, p))
    }
    expect(offenders).toEqual([])
  })
})
