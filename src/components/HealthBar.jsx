// SPDX-License-Identifier: AGPL-3.0-or-later
// One bar for every resource in the app (SCR-03): length = utilisation, colour = health state.
// `health` is a result from src/lib/health.js: { state, value, reasons, text, hatched }.
import { createContext, useContext, useEffect, useState } from 'react'
import { STATE_LABEL } from '../lib/health'
import { formatPct } from '../lib/format'
import Tooltip from './Tooltip'

export const STATE_BAR = {
  normal: 'bg-cyan-deep/80 dark:bg-cyan/80', // calm: telemetry cyan, less than full strength
  watch: 'bg-amber-500 dark:bg-amber-400',
  act: 'bg-rose-600 dark:bg-rose-500',
  unknown: 'bg-slate-400 dark:bg-slate-500',
}
export const STATE_TEXT = {
  normal: '',
  watch: 'text-amber-800 dark:text-amber-300',
  act: 'font-semibold text-rose-700 dark:text-rose-300',
  unknown: 'text-slate-600 dark:text-slate-400',
}
export const STATE_PILL = {
  normal: 'bg-slate-100 text-slate-700 ring-slate-300 dark:bg-white/5 dark:text-slate-300 dark:ring-white/15',
  watch: 'bg-amber-50 text-amber-900 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30',
  act: 'bg-rose-50 text-rose-800 ring-rose-600/25 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30',
  unknown: 'bg-slate-100 text-slate-700 ring-slate-300 dark:bg-white/5 dark:text-slate-300 dark:ring-white/15',
}

// Bars grow to their value once per page load (not on every filter change), never with reduced motion.
export const AnimateBars = createContext(false)

/** "93.8%, Normal" / "62.0%, Watch (no pressure data)" for aria-valuetext and short labels. */
export function stateWords(h) {
  if (!h) return 'no value'
  const v = h.value == null ? 'no value' : formatPct(h.value)
  return `${v}, ${STATE_LABEL[h.state]}${h.hatched && h.state !== 'unknown' ? ' (no pressure data)' : ''}`
}

export default function HealthBar({ health, label, className = 'h-1.5 w-16', testid, tip = true }) {
  const animate = useContext(AnimateBars)
  const [grown, setGrown] = useState(!animate)
  useEffect(() => {
    if (grown) return undefined
    let b
    const a = requestAnimationFrame(() => { b = requestAnimationFrame(() => setGrown(true)) })
    return () => { cancelAnimationFrame(a); cancelAnimationFrame(b) }
  }, [grown])
  const h = health ?? { state: 'unknown', value: null, hatched: true, text: `${label}: no value.` }
  const pct = h.value == null ? 0 : Math.min(100, Math.max(0, h.value * 100))
  const meter = (
    <span role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pct * 10) / 10}
      aria-valuetext={stateWords(h)} data-state={h.state} data-hatched={h.hatched || undefined} data-testid={testid}
      className={`relative block shrink-0 overflow-hidden rounded-full bg-slate-200 dark:bg-white/10 ${h.hatched ? 'hatched-track' : ''} ${className}`}>
      <span className={`block h-full rounded-full ${STATE_BAR[h.state]} ${h.hatched ? 'hatched' : ''} transition-[width] duration-700 ease-out motion-reduce:transition-none`}
        style={{ width: `${grown ? pct : 0}%` }} />
    </span>
  )
  return tip ? <Tooltip content={h.text}>{meter}</Tooltip> : meter
}

/** Bar plus the number, coloured by state; "—" when there is no value. */
export function HealthCell({ health, label, testid, numberTestid }) {
  if (!health || health.value == null) return <span className="text-slate-600 dark:text-slate-400">—</span>
  return (
    <span className="inline-flex items-center justify-end gap-2">
      <HealthBar health={health} label={label} testid={testid} />
      <span data-testid={numberTestid} className={`w-12 text-right font-mono tabular-nums ${STATE_TEXT[health.state]}`}>{formatPct(health.value)}</span>
    </span>
  )
}

/** Small focusable pill naming a state, with the full reason in its tooltip. */
export function StatePill({ health, label, testid }) {
  if (!health) return null
  return (
    <Tooltip content={health.text}>
      <span tabIndex={0} data-testid={testid} data-state={health.state} aria-label={`${label}: ${STATE_LABEL[health.state]}`}
        className={`inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cobalt dark:focus-visible:ring-cobalt-soft ${STATE_PILL[health.state]} ${health.hatched ? 'hatched-soft' : ''}`}>
        {label}: {STATE_LABEL[health.state]}
      </span>
    </Tooltip>
  )
}
