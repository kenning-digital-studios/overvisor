// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: writes to a guest's firewall, or to the objects of a cluster, that are under way, and those whose outcome is not known. Kept outside the page: a dialog can be
// closed and the tab left while a write is under way. After an unknown outcome nothing may be changed until the firewall has been read again:
// on rows from before it, the same change could be made a second time.
import { useEffect, useReducer } from 'react'
import { currentCluster, onClusterLost } from './cluster'

/** @typedef {{ seq: number, at: number|null, title: string }} Unknown  seq: when, among the reads; at: the state that was on the page then */
let seq = 0
const kept = /** @type {Map<string, { saving: number, unknown: Unknown|null, at: number|null }>} */ (new Map())
onClusterLost((cid) => { for (const key of [...kept.keys()]) if (key.startsWith(`${cid}/`)) kept.delete(key) })
const listeners = new Set()
const emit = () => [...listeners].forEach((l) => l())
/** By its number and not by its node: a guest can move meanwhile. @param {number} vmid */
export const guestKey = (vmid) => `${currentCluster()}/${vmid}`
/** The security groups, aliases and IP sets of the cluster together: a write of one is unsure until all were read again. */
export const clusterKey = () => `${currentCluster()}/cluster`
/** @param {string} key */
export const stateOf = (key) => { if (!kept.has(key)) kept.set(key, { saving: 0, unknown: null, at: null }); return kept.get(key) }

/** A read of the firewall; `asked` in the answer says when it began. @param {string} key @param {() => Promise<any>} read */
export async function reading(key, read) {
  const asked = ++seq
  const d = await read()
  stateOf(key).at = d.at ?? null
  return { ...d, asked }
}

/** A write begins. What comes back is called when it has ended (only the first call counts): with a title when it is not known whether it was saved. @param {string} key @returns {(unknown?: string|null) => void} */
export function writing(key) {
  const g = stateOf(key)
  g.saving += 1
  emit()
  let ended = false
  return (unknown = null) => {
    if (ended) return
    ended = true
    g.saving -= 1
    if (unknown) g.unknown = { seq: ++seq, at: g.at, title: unknown }
    emit()
  }
}

/** Is this a state read after that outcome? The API's copy from before it is not, and neither is an old state that it gives while Proxmox does not answer. @param {Unknown} u @param {any} d */
export const readSince = (u, d) => d.asked > u.seq && !d.stale && (d.at == null || d.at !== u.at)

/**
 * What stands in the way because of an outcome that is not known: for the page, and for a dialog that was opened on the rows from before it.
 * @param {Unknown|null} u @param {any} d as last read @param {any} [seen] what the open dialog was opened on @returns {{ page: { reason: string, fix: string }[], dialog: { reason: string, fix: string }[] }}
 */
export function unsure(u, d, seen) {
  const page = u && !readSince(u, d) ? [{ reason: `${u.title}. The firewall was not read again after that.`, fix: 'Reload the page.' }] : []
  const dialog = !page.length && u && seen && !readSince(u, seen) ? [{ reason: `${u.title}.`, fix: 'Close this and look at the current values.' }] : page
  return { page, dialog }
}

/** @param {string} key @returns {{ saving: number, unknown: Unknown|null }} */
export function useWrites(key) {
  const [, again] = useReducer((n) => n + 1, 0)
  useEffect(() => { listeners.add(again); again(); return () => { listeners.delete(again) } }, [])
  return stateOf(key)
}
