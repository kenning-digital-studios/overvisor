// SPDX-License-Identifier: AGPL-3.0-or-later
// Who is signed in and what they may do (ACT-01), from GET /api/v1/me. Fetched once per page load and every 5 min.
import { useSyncExternalStore } from 'react'
import { IS_LIVE, opsFor } from '../data'
import { SIGN_OUT } from '../data/ops'
import { currentCluster, getDefaultCluster, onClusterChange } from './cluster'

/** @typedef {import('../data/types').Me} Me */

// CLU-01: /me is per cluster (who you are is the same everywhere; whether this cluster takes changes is not: a cluster
// without an ops token says "Read-only: …"). One answer per cluster, the one being looked at is the one shown.
const byCluster = /** @type {Map<string, { me: Me|null, error: any }>} */ (new Map())
let started = false
const listeners = new Set()
const emit = () => listeners.forEach((l) => l())
const EMPTY = { me: null, error: null }

function load(cid = currentCluster()) {
  opsFor(cid).getMe().then((m) => { byCluster.set(cid, { me: m, error: null }); emit() },
    (e) => { byCluster.set(cid, { me: byCluster.get(cid)?.me ?? null, error: e }); emit() })
}

function subscribe(fn) {
  listeners.add(fn)
  if (!started) {
    started = true
    load()
    onClusterChange((cid) => { if (cid && !byCluster.has(cid)) load(cid); emit() })
    if (IS_LIVE && typeof window !== 'undefined') window.setInterval(() => load(), 5 * 60_000)
  }
  return () => listeners.delete(fn)
}

// null: asked before the default cluster's id was known. That answer is the default cluster's, so no other cluster may
// use it: what this person may change can differ from one cluster to the next.
const snapshot = () => {
  const cid = currentCluster()
  return byCluster.get(cid) ?? (cid === null || cid === getDefaultCluster() ? byCluster.get(null) : undefined) ?? EMPTY
}

/** @returns {{ me: Me|null, error: any }} */
export function useMe() {
  return useSyncExternalStore(subscribe, snapshot)
}

export const ADMIN_GROUP_NAME = 'overvisor-admins'

/**
 * May this person change things right now, and if not, why (one short sentence for a tooltip).
 * @param {Me|null} m
 * @returns {{ allowed: boolean, reason: string|null }}
 */
export function writeGate(m) {
  if (!m) return { allowed: false, reason: 'Checking your access…' }
  if (m.user === null) return { allowed: false, reason: m.writes_reason ?? 'No cluster to change' }
  if (!m.roles.includes('admin')) return { allowed: false, reason: `Needs ${ADMIN_GROUP_NAME}` }
  if (!m.writes) return { allowed: false, reason: m.writes_reason ?? 'Writes not configured' }
  return { allowed: true, reason: null }
}

/** Why the forms behind "New" do not open, or null. Without an ops token nothing can be created by anyone. A viewer of a
 * cluster that can be changed may look at the forms (PROV-01), which then say "Needs overvisor-admins" themselves. */
export function newReason(m) {
  const gate = writeGate(m)
  if (gate.allowed || (m && m.user !== null && m.writes)) return null
  return m?.writes_reason ?? gate.reason
}

/** What the figures say about alerts: { value, sub }. Without an Alertmanager, or when it did not answer, nobody knows
 * whether something fires. */
export function alertFigure({ configured, error, count }) {
  if (configured === false) return { value: 'Not set up', sub: 'Set OVERVISOR_ALERTS_URL' }
  if (error || count == null) return { value: 'Unknown', sub: error ? 'Alertmanager not reachable' : null }
  return { value: count === 0 ? 'None' : `${count} firing`, sub: null }
}

/** "Admin", "Viewer", or "No role" for the header. */
export function roleLabel(m) {
  if (!m || m.user === null) return null
  return m.roles.includes('admin') ? 'Admin' : m.roles.includes('viewer') ? 'Viewer' : 'No role'
}

/**
 * OIDC-01: where "Sign out" goes. The API's own address also ends the provider's session; nothing else is taken.
 * @param {Me|null} m
 */
export function signOutHref(m) {
  return m?.sign_out === SIGN_OUT ? SIGN_OUT : '/oauth2/sign_out'
}

/** For tests: forget the cached answer. */
export function _resetSession() { byCluster.clear(); started = false }
