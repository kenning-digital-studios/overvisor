// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01: the cluster registry with a live summary per cluster (GET /api/v1/clusters), shared by the switcher, the
// balance chip, the Clusters page, the all-clusters guest list and the search. One request at a time, every 30 s
// while something shows it (the API caches each cluster's summary for 30 s too).
import { useSyncExternalStore } from 'react'
import { IS_LIVE, getClusters } from '../data'
import { askedNow, currentCluster, forgetStored, foundClusters, isLost, loseCluster, onClusterLost, setDefaultCluster } from './cluster'
import { onInvalidate } from './invalidate'

export const CLUSTERS_REFRESH_MS = 30_000
export const ADMIN_GROUP_NAME = 'overvisor-admins'

let state = { data: /** @type {any} */ (null), error: /** @type {any} */ (null), at: 0 }
let inflight = null
let timer = null
const listeners = new Set()
const emit = () => listeners.forEach((l) => l())

/** Without the clusters that this person no longer sees. */
function visible(body) {
  const seen = (cid) => !isLost(cid)
  if (!body?.data?.some((c) => isLost(c.id))) return body
  return { ...body, data: body.data.filter((c) => seen(c.id)), attention: body.attention?.filter(seen), order: body.order?.filter(seen), default: seen(body.default) ? body.default : null }
}

export function refreshClusters() {
  if (inflight) return inflight
  const asked = askedNow()
  inflight = getClusters().then(
    (answer) => {
      inflight = null
      const had = state.data?.data ?? []
      const ids = (answer?.data ?? []).map((c) => c.id)
      foundClusters(ids, asked)
      const body = visible(answer)
      state = { data: body, error: null, at: Date.now() }
      setDefaultCluster(body?.default ?? null)
      if (IS_LIVE) forgetStored((cid) => ids.includes(cid))
      for (const c of had) if (!ids.includes(c.id)) loseCluster(c.id)
      emit()
    },
    (error) => {
      inflight = null
      // refused: this person has no role on any cluster now. Any other failure keeps the last list.
      const refused = error?.kind === 'forbidden' && (!state.data || limited(state.data.data))
      const had = refused ? state.data?.data ?? [] : []
      state = { data: refused ? null : state.data, error: refused || !state.data ? error : null, at: Date.now() }
      if (refused) forgetStored(() => false)
      for (const c of had) loseCluster(c.id)
      emit()
    },
  )
  return inflight
}
// The row goes at once, then the list is read again: only an answer asked for after the loss can bring it back.
onClusterLost(() => {
  state = { ...state, data: visible(state.data) }
  emit()
  if (listeners.size) Promise.resolve(inflight).then(() => refreshClusters())
})

function subscribe(fn) {
  listeners.add(fn)
  if (!state.data && !inflight) refreshClusters()
  if (!timer && IS_LIVE && typeof window !== 'undefined') {
    timer = window.setInterval(() => { if (!document.hidden) refreshClusters() }, CLUSTERS_REFRESH_MS)
    onInvalidate(() => { refreshClusters() })
  }
  return () => listeners.delete(fn)
}

const snapshot = () => state

/** @returns {{ data: any, error: any, loading: boolean, list: any[] }} */
export function useClusters() {
  const s = useSyncExternalStore(subscribe, snapshot)
  return { data: s.data, error: s.error, loading: !s.data && !s.error, list: s.data?.data ?? [] }
}

// Roles per cluster: each row then has the person's `role` there. Without them every cluster has the same groups, and nothing says a role but the header.
const limited = (rows) => !!rows?.some((c) => c.role)
const ROLE = { admin: 'Admin', viewer: 'Viewer' }
/** "Admin" or "Viewer" on a registry row's cluster; null: there are no roles per cluster. */
export const roleOn = (c) => (Object.hasOwn(ROLE, c?.role ?? '') ? ROLE[c.role] : null)
/** Has this person the same role on every cluster of the list? */
export const sameRole = (list) => new Set(list.map(roleOn)).size <= 1
/** What a viewer of a cluster needs to change it, after "Needs". */
export function adminNeed(cid = currentCluster()) {
  const row = state.data?.data.find((c) => c.id === cid)
  return row?.role ? `admin on ${row.name}` : ADMIN_GROUP_NAME
}
/** Is there a page of that cluster for this person? Until the list is read: yes. */
export const seesCluster = (cid) => !state.data || state.data.data.some((c) => c.id === cid)

/** Does the API keep something back because this person does not see every cluster? */
export const keptBack = () => !!state.data?.data.some((c) => c.alerts_hidden)

/** Status of a registry row for its dot: ok | warn | down. */
export function clusterHealth(c) {
  if (!c) return 'unknown'
  if (c.state === 'duplicate' || c.state === 'misconfigured') return 'warn'
  if (c.error === 'slow' && !c.summary) return 'unknown'
  if (!c.reachable) return 'down'
  if (c.duplicate_check === 'pending') return 'warn'
  if (c.summary && !c.summary.quorate) return 'down'
  return 'ok'
}

/** One sentence for a registry row that cannot be shown. */
export function clusterProblem(c) {
  if (!c) return null
  if (c.state === 'duplicate') return `Duplicate: ${c.error}`
  if (c.state === 'misconfigured') return 'Misconfigured: its token or CA file cannot be read'
  if (c.error === 'slow' && !c.summary) return 'Slow: no answer within 2 s; it is shown when it answers'
  if (!c.reachable) return 'Unreachable: no endpoint answered'
  // CLU-01 re-review R3: the API serves it only once its cluster-id has been compared with the entries before it
  if (c.duplicate_check === 'pending') return `Duplicate check pending: ${c.duplicate_check_detail ?? 'its cluster-id has not been compared yet'}`
  return null
}

/** Can this cluster's pages be opened? Not while the API refuses it for a pending duplicate check. */
export const opens = (c) => c.state === 'ok' && !!c.reachable && !(c.duplicate_check === 'pending' && c.duplicate_check_blocks !== false)

/** The rows in the order the Clusters page shows them: most attention needed first. */
export function byAttention(body) {
  const rows = body?.data ?? []
  const order = body?.attention ?? rows.map((r) => r.id)
  return [...rows].sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id))
}

/** For tests. */
export function _resetClusters() { state = { data: null, error: null, at: 0 }; inflight = null }
