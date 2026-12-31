// SPDX-License-Identifier: AGPL-3.0-or-later
// Each person's own sign-in to Proxmox, from the API's own example answers. A session starts with `off`; /__mock/personpve?case=<name>[&until=<seconds from now>]
// chooses another answer. The sign-in goes to https on the mock's own host and port, where only http is served: a test sends that address to
// /__mock/provider, a page that comes straight back to the callback with the state (and with ?deny=1 as a sign-in that Proxmox refuses).
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

export const HOSTILE = '<img src=x onerror="window.hit=1"> \u202Egnp.exe'
const FAULTS = {
  older: { status: 404, body: { detail: 'Not Found' } },
  failed: { status: 500, body: { error: 'internal' } },
  garbled: { status: 200, body: { data: [] } },
}

export function createPersonPve({ root, port, fetchedAt }) {
  const EXAMPLE = JSON.parse(readFileSync(join(root, 'api/tests/personpve.example.json'), 'utf8'))
  const under = new Map() // state -> { S, back }
  const st = (S) => (S.personPve ??= { name: 'off', until: 8 * 3600 })

  function answer(p) {
    const e = structuredClone(EXAMPLE[p.name] ?? EXAMPLE.signed_in_some)
    if (p.name === 'hostile') {
      Object.assign(e.data, { as: `${HOSTILE}${'W'.repeat(300)}`, problem: `${HOSTILE} ${'W'.repeat(2000)}` })
      e.data.rights = [{ area: HOSTILE, path: `/vms/${'W'.repeat(300)}`, state: 'some', missing: [HOSTILE, 'W'.repeat(300)] }, { area: 'Guests', path: '/vms', state: 'constructor', missing: null }]
    }
    if (e.data.signed_in) Object.assign(e.data, { since: Math.floor(p.end - 8 * 3600), until: Math.floor(p.end) })
    return { ...e, fetched_at: fetchedAt() }
  }
  const become = (S, name, until = 8 * 3600) => Object.assign(st(S), { name, end: Date.now() / 1000 + until })

  /** { status, body, wait? } or { location }; undefined: not one of these routes. */
  function handle(S, req, url, body) {
    if (url.pathname === '/api/v1/pve-signin/callback') {
      const begun = under.get(url.searchParams.get('state'))
      under.delete(url.searchParams.get('state'))
      if (!begun) return { location: '/' }
      become(begun.S, url.searchParams.has('code') ? 'signed_in_some' : 'problem_sign_in')
      return { location: begun.back }
    }
    const cid = /^\/api\/v1\/clusters\/([a-z][a-z0-9-]{1,30})\/pve-signin$/.exec(url.pathname)?.[1]
    if (!cid) return undefined
    const p = st(S)
    if (req.method === 'GET') {
      if (FAULTS[p.name]) return FAULTS[p.name]
      if (p.name.startsWith('signed_in') && Date.now() / 1000 >= p.end) become(S, 'not_signed_in')
      return { status: 200, body: answer(p), wait: p.wait }
    }
    if (req.headers['x-overvisor-intent'] !== '1') return { status: 403, body: { error: 'csrf', detail: 'Missing X-Overvisor-Intent header' } }
    S.writes.push({ method: req.method, path: url.pathname, body })
    if (p.refuse) return { status: 502, body: { error: 'upstream', detail: p.refuse } }
    if (req.method === 'DELETE') { become(S, 'not_signed_in'); return { status: 200, body: answer(p) } }
    const state = Math.random().toString(36).slice(2)
    under.set(state, { S, back: body.back })
    return { status: 200, body: { go: `${p.scheme ?? 'https'}://127.0.0.1:${port}/__mock/provider?state=${state}${p.deny ? '&deny=1' : ''}` } }
  }

  const provider = (query) => `<!doctype html><title>Example provider</title><script>location.replace(${JSON.stringify(
    `http://127.0.0.1:${port}/api/v1/pve-signin/callback?state=${encodeURIComponent(query.get('state') ?? '')}${query.has('deny') ? '' : '&code=example'}`).replaceAll('<', '\\u003c')})</script>`

  /** ?case=, until=, wait= (ms), refuse= (the text of a refused write), scheme= (of the address), deny=1 */
  function hook(S, query) {
    const name = query.get('case') ?? st(S).name
    if (!EXAMPLE[name]?.data && !FAULTS[name] && name !== 'hostile') throw new Error(`no such case: ${name}`)
    become(S, name, Number(query.get('until') ?? 8 * 3600))
    return Object.assign(st(S), { wait: Number(query.get('wait') ?? 0), refuse: query.get('refuse'), scheme: query.get('scheme'), deny: query.has('deny') })
  }
  return { handle, hook, provider }
}
