// SPDX-License-Identifier: AGPL-3.0-or-later
// The rows of Nodes, Updates (GET /nodes/updates, api/app/updates.py). What was not read or not understood is "Not known", never "Up to date", "Current" or
// a fresh list. "Up to date" also needs a list that was refreshed lately: an old list knows no new packages.
import { formatDuration } from './format'
import { partError } from './nodeDetail'

export const FRESH_S = 48 * 3600
const CLOCKS_S = 300 // two clocks may differ this much; a refresh further in the future is not understood
const UNKNOWN = { tone: 'unknown', label: 'Not known' }
const WHY = { PveForbidden: 'Not permitted', PveNoAnswer: 'No answer', PveUnreachable: 'No answer', Unreadable: 'Answer not understood' }

const text = (v) => (typeof v === 'string' && v ? v : null)
/** `7.0.14-37-pve` or `9.3.1` as numbers; null when it is something else. */
const numbers = (v) => (/^\d+(\.\d+)*(-\d+)?(-pve)?$/.test(v ?? '') ? v.replace(/-pve$/, '').split(/[.-]/).map(Number) : null)
function compare(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) - (b[i] ?? 0)
  return 0
}

/** The versions that are not the newest one, when they differ. One that cannot be compared leaves open which node is behind: then all of them. */
export function behind(versions) {
  const all = [...new Set(versions.filter(Boolean))]
  if (all.length < 2 || !all.every(numbers)) return all.length < 2 ? [] : all
  const newest = all.reduce((a, b) => (compare(numbers(a), numbers(b)) >= 0 ? a : b))
  return all.filter((v) => v !== newest)
}

function refreshedCell(r, now) {
  const at = Number.isFinite(r?.at) && r.at > 0 && r.at - now <= CLOCKS_S ? r.at : null
  if (at === null || typeof r.ok !== 'boolean') return { chip: UNKNOWN, age: null, fresh: false }
  const s = Math.max(0, now - at)
  const age = `${formatDuration(s)} ago`
  if (!r.ok) return { chip: { tone: 'bad', label: 'Refresh failed' }, age, fresh: false }
  return s > FRESH_S ? { chip: { tone: 'warn', label: age }, age: null, fresh: false } : { chip: null, age, fresh: true }
}

function updatesCell(u, fresh) {
  const error = partError(u)
  if (error || !Number.isInteger(u?.count) || u.count < 0 || !Array.isArray(u.packages)) return { chip: UNKNOWN, why: error ? WHY[error] ?? 'Proxmox answered with an error' : WHY.Unreadable }
  if (u.count) return { count: u.count, packages: u.packages }
  return { label: fresh ? 'Up to date' : 'None listed' }
}

const short = (release) => release.replace(/-pve$/, '')
function kernelCell(k) {
  const running = text(k?.running), newest = text(k?.newest_installed)
  if (k?.state === 'newer_installed' && running && newest) return { running: null, chip: { tone: 'warn', label: 'Reboot pending' }, note: `${short(running)} → ${short(newest)}` }
  if (k?.state === 'current' && running) return { running: short(running), chip: null, note: 'Current' }
  return { running: running && short(running), chip: UNKNOWN, note: null }
}

/** @param {any} d the answer @param {number} now epoch seconds */
export function updateRows(d, now) {
  const old = behind(d.nodes.map((n) => text(n.pve)))
  return d.nodes.map((n) => {
    const head = { node: n.node, online: n.online === true, maintenance: typeof n.maintenance === 'boolean' ? n.maintenance : null }
    if (!head.online) return head
    const refreshed = refreshedCell(n.refreshed, now)
    const pve = text(n.pve)
    return { ...head, pve, mixed: pve !== null && old.includes(pve), updates: updatesCell(n.updates, refreshed.fresh), kernel: kernelCell(n.kernel), refreshed }
  })
}
