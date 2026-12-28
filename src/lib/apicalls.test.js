// SPDX-License-Identifier: AGPL-3.0-or-later
// DEPLOY-01: the API path families the UI calls (scripts/api-calls.mjs, written into the bundle as api-calls.json and
// checked by scripts/smoke.sh against the running API's route table).
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseAst } from 'rollup/parseAst'
import { describe, expect, it } from 'vitest'
import { createFirewallWriter, createNetworkWriter, createSdnWriter } from '../data/pve'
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

// FW-01: the firewall of a guest and that of the cluster have the same kinds of change below two bases. A path that is put together at run time is not in the source, so
// the list would lack it: what the writer really sends is compared with the list.
describe('the firewall\'s changes', () => {
  const calls = collect(API_CLIENTS, (p) => readFileSync(join(root, p), 'utf8'))
  const lists = (own) => [...['', '/{}'].flatMap((x) => [`/aliases${x}`, `/ipsets${x}`]), '/ipsets/{}/entries', '/check', ...own]
  const at = { pos: 1, name: 'office' }
  const ofList = ['add', 'edit', 'delete'].flatMap((v) => ['alias', 'ipset', 'entry'].map((k) => [`${k}_${v}`, at]))
  const ofRule = (kind, more = {}) => ['add', 'edit', 'move', 'delete'].map((v) => [`${kind}_${v}`, { ...at, ...more }])
  const SITES = [
    ['a guest', '/vms/{}/{}/firewall', (w) => (verb, op, x) => w[verb]('node1', 251, op, x, {}), [['options', {}], ...ofRule('rule'), ...ofList], ['/options', '/rules', '/rules/{}', '/rules/{}/move']],
    ['the cluster', '/firewall', (w) => (verb, op, x) => w.cluster[verb](op, x, {}),
      [['cluster_options', {}], ['enable', {}], ...ofRule('cluster_rule'), ...['add', 'edit', 'delete'].map((v) => [`group_${v}`, { group: 'web' }]), ...ofRule('rule', { group: 'web' }), ...ofList],
      ['/options', '/enable', '/rules', '/rules/{}', '/rules/{}/move', '/groups', '/groups/{}', '/groups/{}/rules', '/groups/{}/rules/{}', '/groups/{}/rules/{}/move']],
  ]
  it.each(SITES)('of %s: every path that is sent is in the list, from the base on', async (_name, base, site, changes, own) => {
    const sent = new Set()
    const send = site(createFirewallWriter({ base: '', fetch: async (path) => { sent.add(path.replace('/node1/251/', '/{}/{}/').replace(/\/(office|web|1)(?=\/|$)/g, '/{}')); return new Response('{"ok":true}') } }))
    for (const [op, x] of changes) { await send('change', op, x); await send('check', op, x) }
    expect([...sent].sort()).toEqual(lists(own).map((p) => base + p).sort())
    expect(calls).toEqual(expect.arrayContaining([...sent]))
  })
  it('and none without its base', () => {
    expect(calls.filter((c) => /^\/(aliases|ipsets|groups|rules|options|enable|check)(\/|$)/.test(c))).toEqual([])
  })
})

// NET-01: the same for the changes to a node's network.
describe('the changes to a node\'s network', () => {
  it('every path that is sent is in the list', async () => {
    const calls = collect(API_CLIENTS, (p) => readFileSync(join(root, p), 'utf8'))
    const sent = new Set()
    const w = createNetworkWriter({ base: '', fetch: async (path, o) => { sent.add(`${o.method} ${path.replace('/node1/', '/{}/').replace('/vmbr1', '/{}')}`); return new Response('{"ok":true}') } })
    await w.check('node1', {})
    for (const op of ['create', 'change', 'delete']) await w.write('node1', op, 'vmbr1', {})
    await w.throwAway('node1', {})
    await w.apply('node1', {})
    await w.stopWaiting({})
    expect([...sent].sort()).toEqual(['DELETE /network/{}/interfaces/{}', 'DELETE /network/{}/staged', 'POST /network/watch/end', 'POST /network/{}/apply', 'POST /network/{}/check', 'POST /network/{}/interfaces', 'PUT /network/{}/interfaces/{}'])
    expect(calls).toEqual(expect.arrayContaining([...sent].map((x) => x.split(' ')[1])))
    expect(calls).toEqual(expect.arrayContaining(['/network', '/network/watch', '/network/{}/staged']))
  })
})

// SDN-01: the same for the changes to SDN.
describe('the changes to SDN', () => {
  it('every path that is sent is in the list', async () => {
    const calls = collect(API_CLIENTS, (p) => readFileSync(join(root, p), 'utf8'))
    const sent = new Set()
    const w = createSdnWriter({ base: '', fetch: async (path, o) => { sent.add(`${o.method} ${path.replace('office-10.20.60.0-24', '{}').replace(/\/(office|staff)(?=\/|$)/g, '/{}')}`); return new Response('{"ok":true}') } })
    await w.check({})
    for (const op of ['create', 'change', 'delete']) for (const [kind, at] of [['zone', { id: 'office' }], ['vnet', { id: 'staff' }], ['subnet', { id: 'office-10.20.60.0-24', vnet: 'staff' }]]) await w.write(op, kind, at, {})
    await w.throwAway({})
    await w.apply({})
    expect([...sent].sort()).toEqual(['DELETE /network/sdn/staged', 'DELETE /network/sdn/vnets/{}', 'DELETE /network/sdn/vnets/{}/subnets/{}', 'DELETE /network/sdn/zones/{}', 'POST /network/sdn/apply', 'POST /network/sdn/check',
      'POST /network/sdn/vnets', 'POST /network/sdn/vnets/{}/subnets', 'POST /network/sdn/zones', 'PUT /network/sdn/vnets/{}', 'PUT /network/sdn/vnets/{}/subnets/{}', 'PUT /network/sdn/zones/{}'])
    expect(calls).toEqual(expect.arrayContaining([...[...sent].map((x) => x.split(' ')[1]), '/network/sdn', '/network/sdn/staged']))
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
