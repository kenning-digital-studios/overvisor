// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01: a small inline SVG line for the aggregate cards and the node rows: one series, 0–1 (or 0–max), no axes.
// The numbers next to it carry the meaning; the line only shows the shape of the last hour.
import { useId } from 'react'

/**
 * @param {{ points: Array<number|null>, max?: number, className?: string, label?: string, tone?: 'cyan'|'violet'|'amber' }} props
 */
export default function Spark({ points, max, className = 'h-6 w-24', label, tone = 'cyan' }) {
  const id = useId()
  const vals = (points ?? []).map((v) => (typeof v === 'number' && Number.isFinite(v) ? v : null))
  const real = vals.filter((v) => v !== null)
  if (real.length < 2) return <span className={`${className} inline-block`} aria-hidden="true" />
  const top = max ?? Math.max(...real, 1e-9)
  const w = 100
  const h = 24
  const step = w / (vals.length - 1)
  let d = ''
  vals.forEach((v, i) => {
    if (v === null) return
    const x = (i * step).toFixed(2)
    const y = (h - 1 - (Math.min(v, top) / top) * (h - 2)).toFixed(2)
    d += `${d && vals[i - 1] !== null ? 'L' : 'M'}${x},${y}`
  })
  const stroke = { cyan: 'stroke-cyan-line dark:stroke-cyan', violet: 'stroke-violet-600 dark:stroke-violet-400', amber: 'stroke-amber-600 dark:stroke-amber-400' }[tone]
  const fill = { cyan: 'fill-cyan/15', violet: 'fill-violet-500/15', amber: 'fill-amber-500/15' }[tone]
  const first = vals.findIndex((v) => v !== null)
  const last = vals.length - 1 - [...vals].reverse().findIndex((v) => v !== null)
  return (
    <svg viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" className={className} role={label ? 'img' : undefined} aria-label={label} aria-hidden={label ? undefined : true}>
      {label && <title id={id}>{label}</title>}
      <path d={`${d}L${(last * step).toFixed(2)},${h}L${(first * step).toFixed(2)},${h}Z`} className={fill} stroke="none" />
      <path d={d} className={stroke} fill="none" strokeWidth="1.5" vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
    </svg>
  )
}
