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
/** @param {string} cid */
export function setDefaultCluster(cid) {
  if (CLUSTER_ID_RE.test(cid)) defaultCluster = cid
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
export function _resetCluster(cid = null) { current = null; defaultCluster = cid }
