// SPDX-License-Identifier: AGPL-3.0-or-later
// Each person's own sign-in to Proxmox, from the API's own example answers. A session starts with `off`; /__mock/personpve?case=<name>[&until=<seconds from now>]
// chooses another answer. The sign-in goes to https on the mock's own host and port, where only http is served: a test sends that address to
// /__mock/provider, a page that comes straight back to the callback with the state (and with ?deny=1 as a sign-in that Proxmox refuses).
// Changes that need the sign-in: ?changes=1 refuses acme-lab's while nobody is signed in, with the API's own answers (personpve.changes.example.json);
// &forbid=1: signed in, and Proxmox refuses them; &hold=1: the provider's page waits for a click; &job=mine|other: a job that waits for the sign-in.
// &backups=not_read|nothing_read&then=part|whole: the answers about backups before and after the sign-in (personpve.backups.example.json); the checks before a move then need it too.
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
  const CHANGES = JSON.parse(readFileSync(join(root, 'api/tests/personpve.changes.example.json'), 'utf8'))
  const BACKUPS = JSON.parse(readFileSync(join(root, 'api/tests/personpve.backups.example.json'), 'utf8'))
  const under = new Map() // state -> { S, back }
  const st = (S) => (S.personPve ??= { name: 'off', until: 8 * 3600 })

  function answer(p) {
    const e = structuredClone(EXAMPLE[p.name] ?? EXAMPLE.signed_in_some)
    if (p.name === 'hostile') {
      Object.assign(e.data, { as: `${HOSTILE}${'W'.repeat(300)}`, problem: `${HOSTILE} ${'W'.repeat(2000)}` })
      e.data.rights = [{ area: HOSTILE, path: `/vms/${'W'.repeat(300)}`, state: 'some', missing: [HOSTILE, 'W'.repeat(300)] }, { area: 'Guests', path: '/vms', state: 'constructor', missing: null }]
    }
    if (e.data.signed_in) Object.assign(e.data, { since: Math.floor(p.end - 8 * 3600), until: Math.floor(p.end) })
    if (p.changes) e.data.changes = 'person'
    else delete e.data.changes // as an API that makes changes with the shared account
    return { ...e, fetched_at: fetchedAt() }
  }
  const become = (S, name, until = 8 * 3600) => {
    Object.assign(st(S), { name, end: Date.now() / 1000 + until })
    const job = name.startsWith('signed_in') && st(S).job
    if (job) { // its next look finds the ticket: it goes on and ends
      for (const s of job.chains[0].steps) Object.assign(s, { status: 'ok', detail: null, ended: Date.now() / 1000 })
      job.chains[0].status = job.status = 'ok'
      job.ended = Date.now() / 1000
    }
  }
  // What changes nothing in Proxmox needs no ticket.
  const READS = /\/(?:check|plan|pve-signin|watch\/end|imports\/[^/]+\/stop)$|\/me\/sshkeys/
  /** The refusal of a change, or null: asked before anything else is done with it. */
  function refused(S, req, url) {
    const p = st(S)
    const check = p.backups && /\/migrate$|\/move\/plan$/.test(url.pathname) && (req.method === 'GET' || url.pathname.endsWith('plan'))
    if (check && url.pathname.startsWith('/api/v1/clusters/acme-lab/')) return p.name.startsWith('signed_in') ? null : BACKUPS.no_ticket
    if (!p.changes || req.method === 'GET' || !/^\/api\/v1\/clusters\/acme-lab\//.test(url.pathname) || READS.test(url.pathname)) return null
    const no = !p.name.startsWith('signed_in') ? CHANGES.refused_no_signin : p.forbid ? CHANGES.refused_by_proxmox : null
    ;(p.tried ??= []).push({ method: req.method, path: url.pathname, refused: no?.body.error ?? null })
    return no
  }

  /** The lists of backups on a cluster where each person reads them; undefined: not one of them. */
  function backups(S, req, url) {
    const p = st(S)
    const path = /^\/api\/v1\/clusters\/acme-lab(\/.*)$/.exec(url.pathname)?.[1]
    if (!p.backups || !path || req.method !== 'GET') return undefined
    const now = p.name.startsWith('signed_in') ? p.then : p.backups
    const list = now === 'nothing_read' ? 'not_read' : now // the example has these two lists for one storage each
    const body = path === '/cluster/backups' ? BACKUPS.backups_page[now]
      : /^\/(?:vms|cts)\/[^/]+\/\d+\/backups$/.test(path) ? BACKUPS.guest_backups[list]
        : /\/storage\/[^/]+\/content$/.test(path) && url.searchParams.get('content') === 'backup' ? BACKUPS.restore_list[list] : null
    return body ? { status: 200, body } : undefined
  }
  /** The overview's answer with the tile about backups of this person. */
  function overview(S, body) {
    const p = st(S)
    if (p.backups && body.data) body = { ...body, data: { ...body.data, backups: BACKUPS.overview_backups[p.name.startsWith('signed_in') ? p.then : p.backups] } }
    return body
  }

  /** { status, body, wait? } or { location }; undefined: not one of these routes. */
  function handle(S, req, url, body) {
    if (url.pathname === '/api/v1/pve-signin/callback') {
      const begun = under.get(url.searchParams.get('state'))
      under.delete(url.searchParams.get('state'))
      if (!begun) return { location: '/' }
      become(begun.S, url.searchParams.has('code') ? 'signed_in_some' : 'problem_sign_in')
      return { location: begun.back }
    }
    const waits = st(S).job
    if (waits && url.pathname.endsWith(`/imports/${waits.id}/stop`)) { // any job can be stopped while it waits
      S.writes.push({ method: req.method, path: url.pathname })
      for (const s of waits.chains[0].steps) if (s.status !== 'ok') Object.assign(s, { status: 'skipped', detail: 'Not run: stopped by admin@acme.example' })
      Object.assign(waits, { status: 'stopped', ended: Date.now() / 1000 })
      waits.chains[0].status = 'skipped'
      return { status: 200, body: { job: waits.id, skipped: 1 } }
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
    return { status: 200, body: { go: `${p.scheme ?? 'https'}://127.0.0.1:${port}/__mock/provider?state=${state}${p.deny ? '&deny=1' : ''}${p.hold ? '&hold=1' : ''}` } }
  }

  const provider = (query) => `<!doctype html><title>Example provider</title><button id="go">Continue</button><script>const go = () => location.replace(${JSON.stringify(
    `http://127.0.0.1:${port}/api/v1/pve-signin/callback?state=${encodeURIComponent(query.get('state') ?? '')}${query.has('deny') ? '' : '&code=example'}`).replaceAll('<', '\\u003c')}); ${query.has('hold') ? 'document.getElementById("go").onclick = go' : 'go()'}</script>`

  /** ?case=, until=, wait= (ms), refuse= (the text of a refused write), scheme= (of the address), deny=1 */
  function hook(S, query) {
    const name = query.get('case') ?? st(S).name
    if (!EXAMPLE[name]?.data && !FAULTS[name] && name !== 'hostile') throw new Error(`no such case: ${name}`)
    let job = null
    if (query.has('job')) {
      job = { ...structuredClone(CHANGES.job_waiting.data), created: Date.now() / 1000, mine: query.get('job') === 'mine' }
      S.jobs.set(job.id, job)
    }
    become(S, name, Number(query.get('until') ?? 8 * 3600))
    return Object.assign(st(S), { wait: Number(query.get('wait') ?? 0), refuse: query.get('refuse'), scheme: query.get('scheme'), deny: query.has('deny'), hold: query.has('hold'), forbid: query.has('forbid'), changes: query.has('changes'), backups: query.get('backups'), then: query.get('then') ?? 'whole', job, tried: [] })
  }
  return { backups, handle, hook, overview, provider, refused }
}
