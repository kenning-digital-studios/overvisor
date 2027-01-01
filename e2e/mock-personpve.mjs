// SPDX-License-Identifier: AGPL-3.0-or-later
// Each person's own sign-in to Proxmox, from the API's own example answers. A session starts with `off`; /__mock/personpve?case=<name>[&until=<seconds from now>]
// chooses another answer. The sign-in goes to https on the mock's own host and port, where only http is served: a test sends that address to
// /__mock/provider, a page that comes straight back to the callback with the state (and with ?deny=1 as a sign-in that Proxmox refuses).
// Changes that need the sign-in: ?changes=1 refuses acme-lab's while nobody is signed in, with the API's own answers (personpve.changes.example.json);
// &forbid=1: signed in, and Proxmox refuses them; &hold=1: the provider's page waits for a click; &job=mine|other: a job that waits for the sign-in.
// The fresh sign-in to Overvisor before a risky change (freshsignin.example.json) goes to the same provider: /__mock/freshsignin?mode=fresh|acrs|unusable, and how it ends:
// &fail=<one of callback.failures>, &refuse=<one of post>, &hold=1, &all=1: every change is risky.
// &backups=not_read|nothing_read&then=part|whole: the answers about backups before and after the sign-in (personpve.backups.example.json); the checks before a move then need it too.
// &may=few|all|none|failed|slow: what the account may do on one object (GET …/pve-signin/may, cln.example.json); `few` are the example's own privileges. `all` without it.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { NEEDS } from '../src/lib/may.js'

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
  const FRESH = JSON.parse(readFileSync(join(root, 'api/tests/freshsignin.example.json'), 'utf8'))
  const MAY = JSON.parse(readFileSync(join(root, 'api/tests/cln.example.json'), 'utf8')).may
  const KINDS = { vms: 'guest', storage: 'storage', nodes: 'node', cluster: 'cluster' }
  const ALL = [...new Set(Object.values(NEEDS).flatMap((t) => Object.values(t)).flatMap((n) => n ?? []).flatMap((p) => p.split('|')))]
  /** What the account may do on one object, or how the API says that it is not known. */
  function may(S, url) {
    const p = st(S), on = url.searchParams.get('on') ?? ''
    if (!/^(?:vms\/\d+|storage\/[\w.-]+|nodes\/[\w-]+|cluster)$/.test(on)) return { status: 400, body: MAY.wrong_form }
    if (p.may === 'failed') return { status: 502, body: { error: 'pve_error' } }
    if (!p.name.startsWith('signed_in')) return { status: 200, body: { ...MAY.not_signed_in, fetched_at: fetchedAt() } }
    const example = MAY[KINDS[on.split('/')[0]]]
    const privileges = p.may === 'few' ? example.data.privileges : p.may === 'none' ? [] : ALL
    return { status: 200, body: { ...example, data: { path: on === 'cluster' ? '/' : `/${on}`, privileges }, fetched_at: fetchedAt() }, wait: p.may === 'slow' ? 60_000 : 0 }
  }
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

  // As the API's list: what deletes, restores, moves away, or changes a firewall or a network; never what ends a change under watch.
  const RISKY = [/^DELETE .*\/(?:vms|cts)\/[^/]+\/\d+(?:\/(?:disks|volumes|snapshots)\/[^/]+)?$/, /^DELETE .*\/content$/, /^POST .*\/(?:restore|rollback|\d+\/move)$/, /^(?:POST|PUT|DELETE) .*\/(?:firewall|network)\//]
  /** A guest's network card. The API compares it with the one that is there; here every change of one asks. */
  const card = (url, body) => /\/(?:hardware|resources|pending\/revert)$/.test(url.pathname) && [...Object.keys(body?.changes ?? {}), ...(body?.delete ?? []), ...(body?.keys ?? [])].some((k) => /^net\d+$/.test(k))
  const NEVER = /\/(?:check|plan|watch(?:\/.*)?|staged|lock)$/
  const freshOf = (S) => (S.freshSignin ??= { mode: 'off', until: null, problem: null })
  /** A risky change without a fresh sign-in, or null. */
  function stale(S, req, url, body) {
    const f = freshOf(S)
    if (f.mode === 'off' || req.method === 'GET' || !url.pathname.startsWith('/api/v1/clusters/') || /\/pve-signin$/.test(url.pathname) || NEVER.test(url.pathname)) return null
    if (!f.all && !card(url, body) && !RISKY.some((r) => r.test(`${req.method} ${url.pathname}`))) return null
    const no = f.mode === 'unusable' ? FRESH.change_refused.unusable : f.until > Date.now() / 1000 ? null : FRESH.change_refused.sign_in_again
    f.tried.push({ method: req.method, path: url.pathname, refused: no?.body.error ?? null })
    return no
  }
  const freshHook = (S, q) => (q.has('mode') ? Object.assign(freshOf(S), { mode: q.get('mode'), until: null, problem: q.get('mode') === 'unusable' ? FRESH.get.unusable.problem : null, fail: q.get('fail'), refuse: q.get('refuse'), hold: q.has('hold'), all: q.has('all'), tried: [] }) : freshOf(S))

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
    if (url.pathname === '/api/v1/fresh-signin/callback') {
      const begun = under.get(url.searchParams.get('state'))
      under.delete(url.searchParams.get('state'))
      if (!begun) return { location: '/' }
      const f = freshOf(begun.S)
      if (f.fail) f.problem = FRESH.callback.failures[f.fail].problem
      else Object.assign(f, { until: Math.floor(Date.now() / 1000) + 600, problem: null })
      return { location: begun.back }
    }
    if (url.pathname === '/api/v1/fresh-signin') {
      const f = freshOf(S)
      if (req.method === 'GET') return { status: 200, body: { mode: f.mode, until: f.until, problem: f.problem } }
      const no = req.headers['x-overvisor-intent'] !== '1' ? 'csrf' : f.mode === 'off' ? 'off' : f.refuse
      if (no) return FRESH.post[no]
      f.problem = null
      return { status: 200, body: { go: toProvider(S, body.back, f.hold, '&to=fresh-signin') } }
    }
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
    if (/^\/api\/v1\/clusters\/[a-z][a-z0-9-]{1,30}\/pve-signin\/may$/.test(url.pathname) && req.method === 'GET') return may(S, url)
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
    return { status: 200, body: { go: toProvider(S, body.back, p.hold, p.deny ? '&deny=1' : '', p.scheme ?? 'https') } }
  }
  function toProvider(S, back, hold, more, scheme = 'https') {
    const state = Math.random().toString(36).slice(2)
    under.set(state, { S, back })
    return `${scheme}://127.0.0.1:${port}/__mock/provider?state=${state}${more}${hold ? '&hold=1' : ''}`
  }

  const provider = (query) => `<!doctype html><title>Example provider</title><button id="go">Continue</button><script>const go = () => location.replace(${JSON.stringify(
    `http://127.0.0.1:${port}/api/v1/${query.get('to') === 'fresh-signin' ? 'fresh-signin' : 'pve-signin'}/callback?state=${encodeURIComponent(query.get('state') ?? '')}${query.has('deny') ? '' : '&code=example'}`).replaceAll('<', '\\u003c')}); ${query.has('hold') ? 'document.getElementById("go").onclick = go' : 'go()'}</script>`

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
    return Object.assign(st(S), { wait: Number(query.get('wait') ?? 0), refuse: query.get('refuse'), scheme: query.get('scheme'), deny: query.has('deny'), hold: query.has('hold'), forbid: query.has('forbid'), changes: query.has('changes'), backups: query.get('backups'), may: query.get('may') ?? 'all', then: query.get('then') ?? 'whole', job, tried: [] })
  }
  return { backups, freshHook, handle, hook, overview, provider, refused, stale }
}
