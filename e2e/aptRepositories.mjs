// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05: api/app/nodes.py apt_repositories, ported for the e2e mock (review L4): the same bounds, totals and type
// checks. fixtures/ui05-apt-golden.json holds inputs and the Python output; api/tests/test_ui05_fixes.py checks the
// Python against it and src/components/ui05-fixes.test.js this port, so the two cannot drift apart unnoticed.
export const REPO_MAX = 200
export const REPO_LIST_MAX = 20
const WARN = ['warning', 'ignore-pre-upgrade-warning']
const isDict = (x) => x !== null && typeof x === 'object' && !Array.isArray(x)
const str = (v) => (typeof v === 'string' ? v : null)
const strs = (v) => { const xs = Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []; return [xs.slice(0, REPO_LIST_MAX), xs.length] }
function index(v) {
  if (typeof v === 'number' && Number.isInteger(v)) return v >= -(2 ** 31) && v < 2 ** 31 ? v : null
  if (typeof v === 'string' && /^[0-9]{1,9}$/.test(v)) return Number(v)
  return null
}

export function aptRepositories(r) {
  r = isDict(r) ? r : {}
  const infos = Array.isArray(r.infos) ? r.infos.filter(isDict) : []
  const key = (p, i) => JSON.stringify([p, i])
  const origins = new Map()
  const warnings = []
  for (const i of infos) {
    const path = str(i.path)
    const k = key(path, index(i.index))
    const kind = str(i.kind)
    if (kind === 'origin' && str(i.message) !== null && path !== null) { if (!origins.has(k)) origins.set(k, i.message) }
    else if (WARN.includes(kind)) warnings.push({ k, path, index: index(i.index), w: { kind, message: str(i.message), property: str(i.property) } })
  }
  const byKey = new Map()
  for (const w of warnings) { if (!byKey.has(w.k)) byKey.set(w.k, []); byKey.get(w.k).push(w.w) }
  const seen = new Set()
  const entries = []
  let total = 0
  for (const f of Array.isArray(r.files) ? r.files : []) {
    if (!isDict(f) || str(f.path) === null) continue
    const repos = Array.isArray(f.repositories) ? f.repositories : []
    repos.forEach((e, idx) => {
      if (!isDict(e)) return
      total += 1
      if (entries.length >= REPO_MAX) return
      const k = key(f.path, idx)
      seen.add(k)
      const opts = Array.isArray(e.Options) ? e.Options.filter(isDict) : []
      const so = opts.find((o) => (str(o.Key) ?? '').toLowerCase() === 'signed-by')
      const signed = so ? strs(so.Values)[0] : []
      const en = e.Enabled
      const [types, uris, suites, comps] = ['Types', 'URIs', 'Suites', 'Components'].map((n) => strs(e[n]))
      const ws = byKey.get(k) ?? []
      entries.push({
        path: f.path, index: idx, file_type: str(f['file-type']) || str(e.FileType) || null,
        enabled: en === true || en === 1 ? 1 : en === false || en === 0 ? 0 : null,
        types: types[0], types_total: types[1], uris: uris[0], uris_total: uris[1],
        suites: suites[0], suites_total: suites[1], components: comps[0], components_total: comps[1],
        signed_by: signed.join(' ') || null, origin: origins.get(k) ?? null,
        warnings: ws.slice(0, REPO_LIST_MAX), warnings_total: ws.length,
      })
    })
  }
  const unmatched = warnings.filter((w) => !seen.has(w.k)).map((w) => ({ path: w.path, index: w.index, ...w.w }))
  const errors = (Array.isArray(r.errors) ? r.errors.filter(isDict) : []).map((x) => ({ path: str(x.path), error: str(x.error) }))
  return { entries, entries_total: total, errors: errors.slice(0, REPO_MAX), errors_total: errors.length,
    unmatched: unmatched.slice(0, REPO_MAX), unmatched_total: unmatched.length }
}
