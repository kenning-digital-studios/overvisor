// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01: which cluster the UI is looking at. The URL says it (/c/<cid>/…); the cluster scope (components/
// ClusterScope.jsx) sets it here before its pages render, so the data layer (src/data) prefixes every API call with
// /api/v1/clusters/<cid> and every in-app link with /c/<cid>. Switching cluster remounts the scope, so per-cluster
// state (fleet, tray, session, IPs) starts fresh.

export const CLUSTER_ID_RE = /^[a-z][a-z0-9-]{1,30}$/

/** The first registry entry (the API's default cluster), from /site or /clusters; null until one has answered. */
let defaultCluster = null
let current = null
const listeners = new Set()

export const currentCluster = () => current ?? defaultCluster
export const getDefaultCluster = () => defaultCluster
/** @param {string|null} cid null: this person sees no cluster */
export function setDefaultCluster(cid) {
  if (cid === null || CLUSTER_ID_RE.test(cid)) defaultCluster = cid
}
/** @param {string|null} cid */
export function setCurrentCluster(cid) {
  if (cid !== null && !CLUSTER_ID_RE.test(cid)) throw new TypeError(`invalid cluster ${JSON.stringify(cid)}`)
  if (cid === current) return
  current = cid
  // The scope sets the cluster while it renders (before its pages read anything); the per-cluster stores hear of it
  // just after, so none of them updates a component in the middle of a render. Every store also checks the cluster
  // again when an answer arrives.
  queueMicrotask(() => { if (current === cid) listeners.forEach((l) => l(cid)) })
}
export function onClusterChange(fn) {
  listeners.add(fn)
  return () => listeners.delete(fn)
}

// The clusters that this person no longer sees (the API answers as if there were none by that name): every store forgets what it has of one.
let clock = 0
const lost = /** @type {Map<string, number>} */ (new Map())
const lossListeners = new Set()
/** A number for "now": what was asked for before a cluster was lost says nothing about it after that. */
export const askedNow = () => ++clock
/** @param {string|null} cid */
export const isLost = (cid) => cid !== null && lost.has(cid)
/** @param {(cid: string) => void} fn */
export function onClusterLost(fn) {
  lossListeners.add(fn)
  return () => lossListeners.delete(fn)
}
/** @param {string|null} cid */
export function loseCluster(cid) {
  if (cid === null || lost.has(cid)) return
  lost.set(cid, ++clock)
  if (defaultCluster === cid) defaultCluster = null
  forgetStored((c) => c !== cid)
  lossListeners.forEach((l) => l(cid))
}
/** A list that was asked for at `asked` has these clusters: those lost before that are there again. @param {string[]} ids @param {number} asked */
export function foundClusters(ids, asked) {
  for (const cid of ids) if (lost.has(cid) && lost.get(cid) < asked) lost.delete(cid)
}
/** What this browser keeps of a cluster has the cluster in its key (pm:<what>:<cid>:v1). @param {(cid: string) => boolean} keep */
export function forgetStored(keep) {
  try {
    for (const key of Object.keys(localStorage)) {
      const m = /^pm:(?:fw|net)-watch-(?:closed|going):([a-z][a-z0-9-]{1,30}):v\d+$/.exec(key)
      if (m && !keep(m[1])) localStorage.removeItem(key)
    }
  } catch { /* storage is blocked: nothing was kept */ }
}
/** The API's answer for a cluster that is not there, or not for this person. @param {number} status @param {any} body */
export const saysUnknown = (status, body) => status === 404 && body?.detail === 'unknown cluster'

/** The API base for a cluster; before the default cluster's id is known, the API's own alias for it. @param {string|null} [cid] */
export function apiBase(cid = currentCluster()) {
  if (cid === null) return '/api/v1'
  if (!CLUSTER_ID_RE.test(cid)) throw new TypeError(`invalid cluster ${JSON.stringify(cid)}`)
  return `/api/v1/clusters/${cid}`
}

// The in-app pages that belong to one cluster. Everything else (/, /clusters, /c/…) is left alone.
const SCOPED = /^\/(guests|storage|network|backups|nodes|ha|activity|new|deploy|jobs|console)(?=[/?#]|$)/

/**
 * A cluster-scoped path: "/guests/210" → "/c/acme-lab/guests/210". Paths already under /c/, and pages that are not
 * per cluster, are returned unchanged.
 * @param {string} path @param {string} [cid]
 */
export function cp(path, cid = currentCluster()) {
  if (cid === null || typeof path !== 'string' || !SCOPED.test(path)) return path
  return `/c/${cid}${path}`
}

/** "/c/lab2/guests/201?x" → { cid: 'lab2', rest: '/guests/201?x' }; anything else → null. @param {string} path */
export function splitClusterPath(path) {
  const m = /^\/c\/([a-z][a-z0-9-]{1,30})(\/.*)?$/.exec(path)
  return m ? { cid: m[1], rest: m[2] ?? '' } : null
}

/** Old URL (before CLU-01) → the default cluster's. Null when it is not one of the cluster pages. @param {string} path */
export function legacyRedirect(path) {
  return SCOPED.test(path) && defaultCluster ? `/c/${defaultCluster}${path}` : null
}

/** For tests. */
export function _resetCluster(cid = null) { current = null; defaultCluster = cid; lost.clear() }
