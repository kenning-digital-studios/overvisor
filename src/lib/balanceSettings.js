// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// BAL-01: the Balancing settings panel's logic (src/components/cluster/BalanceSettings.jsx), kept pure for the unit
// tests. The API (api/app/balsettings.py) checks everything again; these rules only let the form say what is wrong
// before it sends.

/** The crs keys the form edits, with its own field names (the API's CrsChange). */
export const CRS_FIELDS = /** @type {const} */ ([
  ['mode', 'ha'],
  ['auto_rebalance', 'ha-auto-rebalance'],
  ['threshold', 'ha-auto-rebalance-threshold'],
  ['margin', 'ha-auto-rebalance-margin'],
  ['hold_duration', 'ha-auto-rebalance-hold-duration'],
  ['method', 'ha-auto-rebalance-method'],
  ['rebalance_on_start', 'ha-rebalance-on-start'],
])

export const CRS_LABELS = {
  mode: 'Scheduler mode', auto_rebalance: 'Automatic rebalancing', threshold: 'Threshold', margin: 'Improvement margin',
  hold_duration: 'Hold duration', method: 'Method', rebalance_on_start: 'Rebalance on start',
}

export const MODES = [
  { id: 'basic', label: 'Basic', help: 'counts guests per node only' },
  { id: 'static', label: 'Static', help: 'configured CPU and memory of the guests' },
  { id: 'dynamic', label: 'Dynamic', help: 'configured and actual CPU and memory use' },
]
export const METHODS = [
  { id: 'default', label: 'Proxmox default (bruteforce)' },
  { id: 'bruteforce', label: 'Bruteforce' },
  { id: 'topsis', label: 'TOPSIS' },
]

/**
 * The form's starting values from GET /cluster/balance/settings `crs`: what Proxmox uses now. `start` keeps the
 * numbers' starting text, so crsErrors holds only the fields the user changes to the form's rules (review F5).
 */
export function crsForm(crs) {
  const v = crs?.values ?? {}
  const eff = (k) => v[k]?.effective
  const f = {
    mode: eff('ha') ?? 'basic',
    auto_rebalance: !!eff('ha-auto-rebalance'),
    threshold: String(eff('ha-auto-rebalance-threshold') ?? 30),
    margin: String(eff('ha-auto-rebalance-margin') ?? 10),
    hold_duration: String(eff('ha-auto-rebalance-hold-duration') ?? 3),
    method: v['ha-auto-rebalance-method']?.set && v['ha-auto-rebalance-method']?.value ? v['ha-auto-rebalance-method'].value : 'default',
    rebalance_on_start: !!eff('ha-rebalance-on-start'),
  }
  return { ...f, start: { threshold: f.threshold, margin: f.margin, hold_duration: f.hold_duration } }
}

/** True when a number field still holds its starting value (crsChanges sends nothing for it). */
const untouched = (f, k) => {
  const s = String(f[k]).trim()
  return f.start != null && s !== '' && Number(s) === Number(f.start[k])
}

const NUM_RE = /^\d{1,3}(?:\.\d)?$/
const INT_RE = /^\d{1,4}$/

/**
 * Field → message for values the API would refuse. Only fields the user changed: one Proxmox holds that is valid in
 * its schema but outside the form's stricter rules (threshold 12.25, hold 400) is sent back untouched, so it must not
 * block saving another field (review F5). @param {ReturnType<typeof crsForm>} f @param {number} holdMax
 */
export function crsErrors(f, holdMax = 360) {
  /** @type {Record<string, string>} */
  const e = {}
  for (const k of ['threshold', 'margin']) {
    const s = String(f[k]).trim()
    if (untouched(f, k)) continue
    if (!NUM_RE.test(s) || Number(s) > 100) e[k] = '0–100 %, at most one decimal'
  }
  const h = String(f.hold_duration).trim()
  if (!untouched(f, 'hold_duration') && (!INT_RE.test(h) || Number(h) > holdMax)) e.hold_duration = `0–${holdMax} rounds, whole rounds`
  return e
}

/** The changed fields only, as the API's body wants them (numbers as numbers). Empty: nothing changed. */
export function crsChanges(crs, f) {
  const start = crsForm(crs)
  /** @type {Record<string, any>} */
  const out = {}
  for (const [k] of CRS_FIELDS) {
    const a = start[k]
    const b = f[k]
    if (k === 'threshold' || k === 'margin' || k === 'hold_duration') {
      if (Number(a) !== Number(String(b).trim())) out[k] = Number(String(b).trim())
    } else if (a !== b) out[k] = b
  }
  return out
}

const show = (k, v) => {
  if (v == null) return '—'
  if (k === 'mode') return String(v)
  if (k === 'auto_rebalance' || k === 'rebalance_on_start') return v ? 'on' : 'off'
  if (k === 'threshold' || k === 'margin') return `${v} %`
  if (k === 'hold_duration') return `${v} rounds`
  if (k === 'method') return v === 'default' ? 'Proxmox default' : String(v)
  return String(v)
}

/** Rows for the confirm dialog: { field, label, before, after }. */
export function crsBeforeAfter(crs, changes) {
  const start = crsForm(crs)
  return Object.entries(changes).map(([k, v]) => ({ field: k, label: CRS_LABELS[k] ?? k, before: show(k, start[k]), after: show(k, v) }))
}

/** "≈ 30 s", "≈ 5 min" for a number of HA rounds (one round ≈ roundS seconds). */
export function holdText(rounds, roundS = 10) {
  const n = Number(rounds)
  if (!Number.isFinite(n) || n < 0) return ''
  const s = n * roundS
  if (s < 60) return `≈ ${s} s`
  const m = Math.round((s / 60) * 10) / 10
  return `≈ ${m} min`
}

/** The notes shown under the form, for the values in it now (the API's crs_notes, for the live form). */
export function crsNotes(f) {
  const notes = []
  if (f.mode === 'basic' && f.auto_rebalance) notes.push({ level: 'warn', code: 'basic_no_balancer', text: 'Basic mode has no balancer: automatic rebalancing needs static or dynamic mode, so it does nothing while the mode is basic.' })
  if (f.auto_rebalance && Number(f.threshold) === 0 && Number(f.margin) === 0) notes.push({ level: 'warn', code: 'zero_threshold_margin', text: 'Threshold and margin are both 0: Proxmox issues no rebalancing move at all and logs a warning.' })
  return notes
}

/** "7.1 % now, acts above 15 %" (or why it does not act). @param {{ pct: number|null }} imb */
export function imbalanceText(imb, f) {
  const now = imb?.pct == null ? 'not reported now' : `${fmt1(imb.pct)} % now`
  if (!f.auto_rebalance) return `${now}; automatic rebalancing is off`
  if (f.mode === 'basic') return `${now}; basic mode does not rebalance`
  const t = Number(f.threshold)
  if (imb?.pct != null && imb.pct > t) return `${now}, above the ${fmt1(t)} % threshold: Proxmox acts after ${f.hold_duration} rounds above it`
  return `${now}, acts above ${fmt1(t)} %`
}

const fmt1 = (x) => (Math.round(Number(x) * 10) / 10).toString()
