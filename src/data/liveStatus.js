// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// What the UI knows about the live connection: the pve adapter reports every answer here, the header shows it.
//   loading       nothing answered yet
//   live          the API answered with fresh data
//   stale         the API serves its last data because the cluster is unreachable (up to 60 s)
//   unreachable   the API answered 503: the cluster is unreachable and nothing recent is cached
//   unauthorized  Proxmox refused the token (401/403), or the API refused this caller
//   signed_out    the sign-in session ended (oauth2-proxy redirected the request to the provider)
//   error         anything else (the message says what)

/** @typedef {'loading'|'live'|'stale'|'unreachable'|'unauthorized'|'signed_out'|'error'} LiveState */
/** @typedef {{ state: LiveState, fetchedAt: number|null, message: string|null }} LiveStatus */

/** @type {LiveStatus} */
let current = { state: 'loading', fetchedAt: null, message: null }
const listeners = new Set()

export const getLiveStatus = () => current

/** @param {() => void} fn */
export function subscribeLiveStatus(fn) {
  listeners.add(fn)
  return () => listeners.delete(fn)
}

/** @param {Partial<LiveStatus>} patch */
export function reportLiveStatus(patch) {
  const next = { ...current, ...patch }
  if (next.state === current.state && next.fetchedAt === current.fetchedAt && next.message === current.message) return
  current = next
  for (const fn of listeners) fn()
}

/** For tests. */
export function resetLiveStatus() {
  current = { state: 'loading', fetchedAt: null, message: null }
  for (const fn of listeners) fn()
}
