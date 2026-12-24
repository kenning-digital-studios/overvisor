// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05: the node page's repository rows, from GET /nodes/{node}/detail `repositories` (api/app/nodes.py
// apt_repositories): one row per configured entry in Proxmox's order, then a row per warning that matches no entry,
// then a row per file Proxmox could not parse. Facts only: every warning and error text is Proxmox's.
// Review F2: the API cuts long lists and sends their totals; what a cut leaves out is counted ("3 more not shown").

export const basename = (path) => (typeof path === 'string' ? path.split('/').filter(Boolean).pop() ?? path : null)

/** "Suites: use the name of the stable distribution instead of 'stable'!": Proxmox's message with its property. With
 * no message, Proxmox's kind stands in for it (review L3), so a warning is never an empty cell. */
export function warningText(w) {
  const prop = typeof w?.property === 'string' && w.property ? w.property : null
  const msg = typeof w?.message === 'string' && w.message ? w.message : typeof w?.kind === 'string' && w.kind ? w.kind : 'warning'
  return prop ? `${prop}: ${msg}` : msg
}

const list = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : [])
const arr = (v) => (Array.isArray(v) ? v.filter((x) => x && typeof x === 'object') : [])
/** How many a cut left out: the API's total minus what it sent (0 when the total is missing or not larger). */
export const hidden = (total, shown) => (Number.isInteger(total) && total > shown ? total - shown : 0)
export const moreText = (n, what = '') => `${n} more ${what ? `${what} ` : ''}not shown`
const ix = (v) => (Number.isInteger(v) ? v : null)

export function repoRows(repositories) {
  const r = repositories && typeof repositories === 'object' ? repositories : {}
  const ents = arr(r.entries)
  const entries = ents.map((e) => {
    const types = list(e.types)
    const uris = list(e.uris)
    const suites = list(e.suites)
    const components = list(e.components)
    const warnings = arr(e.warnings).map(warningText)
    return {
      kind: 'entry', key: `e:${e.path}:${e.index}`, path: e.path ?? null, file: basename(e.path), index: ix(e.index), origin: e.origin ?? null,
      types, uris, suites, components, warnings,
      more: { types: hidden(e.types_total, types.length), uris: hidden(e.uris_total, uris.length), suites: hidden(e.suites_total, suites.length), components: hidden(e.components_total, components.length), warnings: hidden(e.warnings_total, warnings.length) },
      enabled: e.enabled === 1 || e.enabled === true ? true : e.enabled === 0 || e.enabled === false ? false : null,
    }
  })
  const um = arr(r.unmatched)
  const unmatched = um.map((w, i) => ({
    kind: 'unmatched', key: `w:${i}`, path: w.path ?? null, file: basename(w.path), index: ix(w.index), origin: null, types: [], uris: [], suites: [], components: [],
    more: { types: 0, uris: 0, suites: 0, components: 0, warnings: 0 }, enabled: null, warnings: [warningText(w)],
  }))
  const er = arr(r.errors)
  const errors = er.map((x, i) => ({ kind: 'error', key: `x:${i}`, path: x.path ?? null, file: basename(x.path), error: x.error ?? null }))
  const more = (key, n, what) => (n ? [{ kind: 'more', key, count: n, text: moreText(n, what) }] : [])
  return [
    ...entries, ...more('m:e', hidden(r.entries_total, ents.length), 'repositories'),
    ...unmatched, ...more('m:w', hidden(r.unmatched_total, um.length), 'warnings'),
    ...errors, ...more('m:x', hidden(r.errors_total, er.length), 'errors'),
  ]
}
