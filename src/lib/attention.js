// SPDX-License-Identifier: AGPL-3.0-or-later
// What the Clusters page says about GET /api/v1/attention. Pure, so every state is tested without a browser. Two rules: what was not read is
// said and never looks fine, and nothing is shown of a cluster that is not in this person's list of clusters.
import { cp, splitClusterPath } from './cluster'
import { byAttention, clusterHealth, clusterProblem, opens } from './clusters'

export const SOURCES = ['cluster', 'alerts', 'storage', 'backups', 'updates', 'jobs']
export const FIRST = 8
const STATES = ['ok', 'old', 'unknown', 'off']
const MOST_TEXT = 240
const MOST_NAME = 80

/** A text from Proxmox, Alertmanager or a guest: one line, without control, direction and invisible characters, and cut. */
export function plain(v, most = MOST_NAME) {
  if (typeof v !== 'string') return ''
  const s = [...v.replace(/\s+/g, ' ').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cs}]/gu, '').trim()]
  return s.length > most ? `${s.slice(0, most - 1).join('')}…` : s.join('')
}

const time = (v) => (Number.isFinite(v) && v > 0 && v < 1e11 ? v : null)
const whole = (v) => (Number.isInteger(v) && v >= 0 ? v : null)

// The pages that a row can open (src/App.jsx).
const PAGE = /^(?:|\/(?:guests|storage|backups|nodes|ha|activity|network)|\/guests\/\d{3,9}(?:\/[a-z]+)?|\/nodes\/[A-Za-z0-9][A-Za-z0-9-]{0,62}|\/jobs\/[0-9a-f]{16})$/
/** The path of a page of that cluster, or null: then the row is no link. */
export function pathOf(to, cid) {
  if (typeof to !== 'string' || !/^\/[!-~]*$/.test(to)) return null
  const at = splitClusterPath(cp(to, cid).replace(/[?#].*$/, ''))
  return at?.cid === cid && PAGE.test(at.rest) ? cp(to, cid) : null
}

const PLURAL = { guest: 'guests', node: 'nodes', storage: 'storages' }
function placeOf(w) {
  const name = plain(w?.name, MOST_TEXT) // of more than one: their names
  const vmid = whole(w?.vmid)
  const count = whole(w?.count) ?? 1
  const type = Object.hasOwn(PLURAL, w?.type ?? '') ? w.type : 'cluster'
  if (type === 'cluster') return count > 1 ? `Cluster (${count})` : 'Cluster'
  if (!name && vmid === null) return count > 1 ? `${count} ${PLURAL[type]}` : '—'
  return !name ? `Guest ${vmid}` : vmid === null || name === String(vmid) ? name : `${name} (${vmid})`
}

/** What the cluster's card says is wrong in this source, or null. */
function onCard(c, source) {
  const s = c.summary
  if (source === 'cluster' && clusterHealth(c) !== 'ok') return clusterProblem(c) ?? (clusterHealth(c) === 'down' ? 'No quorum' : 'Not known')
  if (source === 'cluster' && s?.guests?.ha_errors > 0) return `HA errors: ${s.guests.ha_errors}`
  return source === 'alerts' && s?.alerts > 0 ? `${s.alerts} firing` : null
}

/**
 * The list as the page shows it.
 * @param {any} body the answer @param {any} registry the answer of GET /clusters
 */
export function attentionList(body, registry) {
  const clusters = byAttention(registry)
  const byId = new Map(clusters.map((c) => [c.id, c]))
  const rows = body.data.items.filter((i) => byId.has(i.cluster)).map((i) => {
    const c = byId.get(i.cluster)
    return {
      cluster: c.id, name: c.name, level: i.level === 'act' ? 'act' : 'watch', text: plain(i.text, MOST_TEXT) || 'Not described', where: placeOf(i.where),
      since: time(i.since), to: opens(c) ? pathOf(i.to, c.id) : null,
    }
  })
  // This answer is newer than the list of clusters, or the other way round. Said without a name, and never fine
  const dropped = [...body.data.items, ...body.data.checked].some((x) => !byId.has(x?.cluster))
  const said = new Map(body.data.checked.map((x) => [`${x?.cluster}/${x?.source}`, x]))
  const parts = clusters.flatMap((c) => SOURCES.map((source) => {
    const x = said.get(`${c.id}/${source}`)
    const state = STATES.includes(x?.state) ? x.state : 'unknown'
    // The card can show a trouble that this answer does not name: then the two were not read at the same time, and neither is taken for fine
    const shown = state === 'ok' && !rows.some((r) => r.cluster === c.id) && onCard(c, source)
    if (shown) return { c, source, state: 'unknown', at: null, why: shown }
    return { c, source, state, at: time(x?.at), why: plain(x?.why) || null }
  }))
  const of = (state) => parts.filter((p) => p.state === state)
  const levels = new Map(clusters.map((c) => [c.id, { act: 0, watch: 0 }]))
  for (const r of rows) levels.get(r.cluster)[r.level] += 1
  // The cards: first the clusters as the list names them, then the others as GET /clusters has them
  const order = [...new Set(rows.map((r) => r.cluster))]
  const ats = parts.filter((p) => p.state === 'ok' && p.at !== null).map((p) => p.at)
  const hidden = clusters.some((c) => c.alerts_hidden)
  return {
    rows, levels, hidden, dropped, unknown: of('unknown'), old: of('old'), off: of('off'),
    clusters: [...order.map((id) => byId.get(id)), ...clusters.filter((c) => !order.includes(c.id))],
    // The number of all rows, where more were found than are sent. Not when a row was left out here: it would tell of that cluster
    total: rows.length < body.data.items.length ? rows.length : rows.length + (whole(body.data.more) ?? 0),
    at: time(body.fetched_at), oldest: ats.length ? Math.min(...ats) : null, stale: body.stale === true,
    fine: clusters.length > 0 && !rows.length && !hidden && !dropped && body.stale !== true && parts.every((p) => p.state === 'ok' || p.state === 'off'),
  }
}

/** "lab2 backups, updates (no answer); edge (no answer)": by cluster and reason; a cluster of which nothing was read is only named. @param {any[]} parts @param {(p: any) => string|null} [note] */
export function partsText(parts, note = (p) => p.why) {
  const by = new Map()
  for (const p of parts) {
    const key = JSON.stringify([p.c.id, note(p)])
    by.set(key, [...(by.get(key) ?? []), p])
  }
  let last = null
  return [...by.values()].map((ps) => {
    const { c } = ps[0]
    const why = note(ps[0]) ? ` (${note(ps[0])})` : ''
    const head = c === last ? ', ' : `${last ? '; ' : ''}${c.name}${ps.length === SOURCES.length ? '' : ' '}`
    last = c
    return `${head}${ps.length === SOURCES.length ? '' : ps.map((p) => p.source).join(', ')}${why}`
  }).join('')
}
