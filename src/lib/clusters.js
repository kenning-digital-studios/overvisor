// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01: the cluster registry with a live summary per cluster (GET /api/v1/clusters), shared by the switcher, the
// balance chip, the Clusters page, the all-clusters guest list and the search. One request at a time, every 30 s
// while something shows it (the API caches each cluster's summary for 30 s too).
import { useSyncExternalStore } from 'react'
import { IS_LIVE, getClusters } from '../data'
import { setDefaultCluster } from './cluster'
import { onInvalidate } from './invalidate'

export const CLUSTERS_REFRESH_MS = 30_000

let state = { data: /** @type {any} */ (null), error: /** @type {any} */ (null), at: 0 }
let inflight = null
let timer = null
const listeners = new Set()
const emit = () => listeners.forEach((l) => l())

export function refreshClusters() {
  inflight ??= getClusters().then(
    (body) => {
      if (body?.default) setDefaultCluster(body.default)
      state = { data: body, error: null, at: Date.now() }
      inflight = null
      emit()
    },
    (error) => { state = { ...state, error: state.data ? null : error, at: Date.now() }; inflight = null; emit() },
  )
  return inflight
}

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

/** The rows in the order the Clusters page shows them: most attention needed first. */
export function byAttention(body) {
  const rows = body?.data ?? []
  const order = body?.attention ?? rows.map((r) => r.id)
  return [...rows].sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id))
}

/** For tests. */
export function _resetClusters() { state = { data: null, error: null, at: 0 }; inflight = null }
