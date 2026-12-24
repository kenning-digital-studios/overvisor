// SPDX-License-Identifier: AGPL-3.0-or-later
// Number formatting. Sizes use binary units (KiB, MiB, GiB, TiB) with one decimal, as Proxmox reports bytes.
const UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']

export function formatBytes(n) {
  if (n == null || !Number.isFinite(n)) return '—'
  if (n === 0) return '0 B'
  let v = Math.abs(n)
  let i = 0
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024
    i++
  }
  // 1023.96 GiB would round to "1024.0 GiB": step up a unit instead.
  if (i < UNITS.length - 1 && Number(v.toFixed(1)) >= 1024) {
    v /= 1024
    i++
  }
  return `${n < 0 ? '-' : ''}${i === 0 ? Math.round(v) : v.toFixed(1)} ${UNITS[i]}`
}

export const formatRate = (bytesPerSec) => (bytesPerSec == null ? '—' : `${formatBytes(bytesPerSec)}/s`)

/** fraction 0..1 -> "18.9%" */
/** Is this value a number to read ("41.9%", "10.1 GiB"), set in the monospace font, or words with a number in them? */
export const isMetric = (v) => typeof v === 'number' || /^[\d.,]+ ?(%|[KMGTP]?i?B)?$/.test(v)

export function formatPct(fraction) {
  if (fraction == null || !Number.isFinite(fraction)) return '—'
  return `${(fraction * 100).toFixed(1)}%`
}

/** seconds -> "1 d 12 h 58 m" (minutes dropped past a week) */
export function formatDuration(seconds) {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return '—'
  const d = Math.floor(seconds / 86400)
  const h = Math.floor((seconds % 86400) / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  if (d >= 7) return `${d} d ${h} h`
  if (d > 0) return `${d} d ${h} h ${m} m`
  if (h > 0) return `${h} h ${m} m`
  return `${m} m`
}

/** "prod;docker;ubuntu" -> ['prod','docker','ubuntu'] */
export const splitTags = (tags) => (tags ? String(tags).split(/[;,\s]+/).filter(Boolean) : [])
