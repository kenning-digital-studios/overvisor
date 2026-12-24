// SPDX-License-Identifier: AGPL-3.0-or-later
// BAL-01: the balancing settings routes of api/app/balsettings.py, in miniature, for the UI tests. Per session: the CRS
// value (the object as Proxmox returns it, plus one unknown key to show it is kept).
// N1-01 §D: the rating parameters and preview are gone; the overview's balance is the API's own output, and
// /__mock/balance?state=balanced|rebalancing|uneven|uneven-off|unknown swaps in one of the states the API built from
// acme-lab's reads (fixtures/clu-01-synthetic/balance-states-acme-lab.json, written by api/tests/test_clu01_fixtures.py).
// Hooks: /__mock/crs?threshold=25 (someone else changed the CRS meanwhile).
import { createHash } from 'node:crypto'

const LIVE = { ha: 'dynamic', 'ha-auto-rebalance': 1, 'ha-auto-rebalance-threshold': 15, 'ha-auto-rebalance-hold-duration': 30, 'ha-auto-rebalance-margin': 10, 'ha-rebalance-on-start': 1 }
const SCHEMA = {
  ha: { type: 'enum', enum: ['basic', 'static', 'dynamic'], default: 'basic' },
  'ha-auto-rebalance': { type: 'boolean', default: false },
  'ha-auto-rebalance-threshold': { type: 'number', minimum: 0, maximum: 100, default: 30, requires: 'ha-auto-rebalance' },
  'ha-auto-rebalance-margin': { type: 'number', minimum: 0, maximum: 100, default: 10, requires: 'ha-auto-rebalance' },
  'ha-auto-rebalance-hold-duration': { type: 'number', minimum: 0, maximum: 360, maximum_is_ours: true, default: 3, requires: 'ha-auto-rebalance' },
  'ha-auto-rebalance-method': { type: 'enum', enum: ['bruteforce', 'topsis'], default: 'bruteforce', requires: 'ha-auto-rebalance' },
  'ha-rebalance-on-start': { type: 'boolean', default: false },
}
const FIELDS = { mode: 'ha', auto_rebalance: 'ha-auto-rebalance', threshold: 'ha-auto-rebalance-threshold', margin: 'ha-auto-rebalance-margin', hold_duration: 'ha-auto-rebalance-hold-duration', method: 'ha-auto-rebalance-method', rebalance_on_start: 'ha-rebalance-on-start' }
const sha = (x) => createHash('sha256').update(x).digest('hex')
const str = (v) => (typeof v === 'boolean' ? (v ? '1' : '0') : String(v))

export function createBal01({ fetchedAt, ME, STATES }) {
  const st = (S) => (S.bal ??= { crs: Object.fromEntries(Object.entries({ ...LIVE, 'ha-future-knob': 7 }).map(([k, v]) => [k, str(v)])) })
  const digest = (raw) => sha(JSON.stringify(Object.entries(raw).sort()))
  const typed = (k, t) => {
    if (t == null) return null
    const s = SCHEMA[k]
    if (s.type === 'boolean') return t === '1'
    if (s.type === 'number') return Number(t)
    return s.enum.includes(t) ? t : null
  }
  const values = (raw) => Object.fromEntries(Object.keys(SCHEMA).map((k) => {
    const v = typed(k, raw[k])
    return [k, { set: k in raw, value: v, effective: v ?? SCHEMA[k].default, text: raw[k] ?? null }]
  }))
  const serialize = (raw) => [...Object.keys(SCHEMA).filter((k) => k in raw), ...Object.keys(raw).filter((k) => !(k in SCHEMA))].map((k) => `${k}=${raw[k]}`).join(',')
  const notes = (raw) => {
    const v = Object.fromEntries(Object.entries(values(raw)).map(([k, x]) => [k, x.effective]))
    const out = []
    if (v.ha === 'basic' && v['ha-auto-rebalance']) out.push({ level: 'warn', code: 'basic_no_balancer', text: 'Basic mode has no balancer' })
    return out
  }
  const crsPublic = (raw) => ({ string: serialize(raw), values: values(raw), digest: digest(raw), notes: notes(raw), unknown: Object.fromEntries(Object.entries(raw).filter(([k]) => !(k in SCHEMA))) })
  const ok = (data) => ({ status: 200, body: { data, fetched_at: fetchedAt(), stale: false } })
  const refuse = (status, error, detail, extra = {}) => ({ status, body: { error, detail, ...extra } })
  const gate = (S, req, needWrites) => {
    const me = ME[S.role]
    if (req.headers['x-overvisor-intent'] !== '1') return refuse(403, 'csrf', 'Missing X-Overvisor-Intent header')
    if (!me.roles.includes('admin')) return refuse(403, 'forbidden', 'Needs overvisor-admins')
    if (needWrites && !me.writes) return refuse(503, 'writes_not_configured', me.writes_reason ?? 'Writes not configured: the ops token is not installed')
    return null
  }
  /** The overview (and acme-lab's card in /clusters) with the session's balance state swapped in (/__mock/balance?state=). */
  const overview = (S, body) => {
    const pick = S.balanceState && STATES[S.balanceState]
    if (pick && Array.isArray(body?.data)) {
      return { ...body, data: body.data.map((c) => (c.id === 'acme-lab' && c.summary?.balance
        ? { ...c, summary: { ...c.summary, balance: { state: pick.state, colour: pick.colour, detail: pick.detail } } } : c)) }
    }
    if (!pick || !body?.data?.balance) return body
    return { ...body, data: { ...body.data, balance: { ...pick, nodes: body.data.balance.nodes } } }
  }

  /** null when the path is not one of these routes. */
  function handle(S, req, path, body) {
    if (!path.startsWith('/cluster/balance/')) return null
    const me = ME[S.role]
    if (!me.roles.length) return refuse(403, 'forbidden', 'Needs overvisor-users')
    const b = st(S)
    if (path === '/cluster/balance/settings' && req.method === 'GET') {
      const admin = me.roles.includes('admin')
      return ok({ crs: crsPublic(b.crs), crs_error: null, schema: SCHEMA, round_s: 10, imbalance: { pct: 6.0, source: 'HA manager status (master line)' },
        can_edit_crs: admin && me.writes,
        why_not: admin && me.writes ? null : !admin ? 'Needs overvisor-admins' : (me.writes_reason ?? 'Writes not configured: the ops token is not installed') })
    }
    if (path === '/cluster/balance/crs' && req.method === 'PUT') {
      const no = gate(S, req, true)
      if (no) return no
      if (body?.digest !== digest(b.crs)) return refuse(409, 'changed', 'The CRS settings changed since you opened them (in Overvisor or Proxmox). Nothing was saved: look at the current values and try again.', { current: crsPublic(b.crs) })
      const before = serialize(b.crs)
      const next = { ...b.crs }
      for (const [f, k] of Object.entries(FIELDS)) {
        if (body[f] === undefined || body[f] === null) continue
        if (f === 'method' && body[f] === 'default') delete next[k]
        else next[k] = str(body[f])
      }
      for (const k of Object.keys(SCHEMA)) if (SCHEMA[k].requires && k in next && !(SCHEMA[k].requires in next)) next[SCHEMA[k].requires] = '0'
      S.writes.push({ method: 'PUT', path, body })
      b.crs = next
      return { status: 200, body: { ok: true, before, after: serialize(next), added: [], crs: crsPublic(next) } }
    }
    return refuse(405, 'method_not_allowed', 'Method Not Allowed')
  }

  /** /__mock/crs?threshold=25: someone else changed the CRS settings. */
  function touch(S, query) {
    const b = st(S)
    if (query.get('threshold')) b.crs = { ...b.crs, 'ha-auto-rebalance-threshold': query.get('threshold') }
    return { crs: serialize(b.crs) }
  }

  return { handle, overview, touch }
}
