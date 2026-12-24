// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05 re-review R1: each part of GET /nodes/{node}/detail is either its data or {error} (api/app/nodes.py part():
// the PveError class, "PveForbidden" for Proxmox's 403, or "Unreadable" when the answer could not be read). A section
// shows an error as "Not available (<error>)", never as empty data, and gives a permission reason only for a 403.

/** The part's error, or null when it is data. */
export const partError = (part) => (part && typeof part === 'object' && !Array.isArray(part) && typeof part.error === 'string' ? part.error : null)

/** A list part: 'error' | 'loading' | 'missing' (no error, no list) | 'data'. */
export function listState(part, loading) {
  if (partError(part)) return 'error'
  if (Array.isArray(part)) return 'data'
  return loading ? 'loading' : 'missing'
}

/** The Disks permission reason: only when Proxmox refused the read (403), never for a parse failure or an outage. */
export const disksHint = (error) => (error === 'PveForbidden' ? 'SMART needs Sys.Audit on /' : null)

export const notAvailableText = (error, what = null, hint = null) =>
  `${what ? `${what} not available` : 'Not available'}${error ? ` (${error}${hint ? `; ${hint}` : ''})` : ''}.`

/** UI-05 re-review 2 R3: the chart points of an RRD answer, or an error when the answer is not a list (the charts show
 * their own error; the page stays). No answer yet is no points. */
export function rrdPoints(data) {
  if (data == null) return { points: [], error: null }
  if (!Array.isArray(data)) return { points: [], error: 'Unreadable' }
  return { points: data.filter((p) => p && typeof p === 'object').map((p) => ({ ...p, mem: p.memused, maxmem: p.memtotal })), error: null }
}
