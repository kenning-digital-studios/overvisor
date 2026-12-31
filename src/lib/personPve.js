// SPDX-License-Identifier: AGPL-3.0-or-later
// The person's own sign-in to Proxmox on one cluster, as the cluster page shows it (GET …/pve-signin). Pure, so every state is tested without a browser.
import { plain } from './attention'

const MOST_PROBLEM = 600
const RIGHTS = { all: { tone: 'good', label: 'Full' }, some: { tone: 'warn', label: 'Partly' }, none: { tone: 'none', label: 'None' } }
const time = (v) => (Number.isFinite(v) && v > 0 && v < 1e11 ? v : null)

/** The answer of the API is one that this page understands. @param {any} body */
export const understood = (body) => body.data?.mode === 'off' || (body.data?.mode === 'on' && typeof body.data.signed_in === 'boolean')

/**
 * What the card shows; null: no card. The ticket's end counts by the API's clock (`at`), carried on with this browser's from when the answer came (`got`, ms).
 * @param {null | { data: any, at: number|null, got: number }} answer @param {number} now ms
 */
export function accountOf(answer, now) {
  if (!answer || answer.data.mode === 'off') return null
  const d = answer.data
  const until = time(d.until)
  const ends = until === null ? null : answer.got + (until - (answer.at ?? answer.got / 1000)) * 1000
  const signedIn = d.signed_in && (ends === null || now < ends)
  return {
    signedIn,
    as: plain(d.as) || '—',
    until,
    ends: signedIn ? ends : null,
    problem: plain(d.problem, MOST_PROBLEM) || null,
    rights: signedIn && Array.isArray(d.rights) ? d.rights.map((r) => ({
      area: plain(r?.area) || '—',
      path: plain(r?.path),
      status: Object.hasOwn(RIGHTS, r?.state ?? '') ? RIGHTS[r.state] : { tone: 'unknown', label: 'Unknown' },
      missing: Array.isArray(r?.missing) ? r.missing.map((m) => plain(m)).filter(Boolean) : [],
    })) : null,
  }
}

/** Where the sign-in goes: only an https address without a user in it. @param {any} go */
export function signinAddress(go) {
  let u = null
  try { u = new URL(go) } catch { /* below */ }
  if (typeof go !== 'string' || u?.protocol !== 'https:' || u.username || u.password) throw new Error('The address of the sign-in provider is not a plain https address, so it was not opened')
  return u.href
}
