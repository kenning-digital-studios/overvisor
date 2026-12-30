// SPDX-License-Identifier: AGPL-3.0-or-later
// Small shared pieces. Colours are chosen for WCAG AA contrast in both themes.
import { CheckCircle2, CircleSlash, AlertTriangle, PauseCircle, StopCircle, Wrench } from 'lucide-react'
import { formatPct } from '../lib/format'
import { storageState } from '../lib/health'
import { getSite } from '../lib/site'
import HealthBar, { STATE_TEXT } from './HealthBar'
import { IS_LIVE } from '../data'

/** What the UI says for a field the data does not have: the example data name themselves; a live cluster says Unknown. */
export const NOT_IN_DATA = IS_LIVE ? 'Unknown' : 'Not in prototype data'

export const focusRing = 'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cobalt focus-visible:ring-offset-2 focus-visible:ring-offset-white dark:focus-visible:ring-cobalt-soft dark:focus-visible:ring-offset-night'

// 150 ms colour/shadow transitions on hover and focus; none for people who ask for reduced motion.
export const ease = 'transition-colors duration-150 motion-reduce:transition-none'

export const btn = `inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium ring-1 ring-inset ${ease} ${focusRing}`
export const btnNeutral = `${btn} bg-white text-slate-800 ring-slate-300 hover:bg-slate-50 dark:bg-raised dark:text-slate-100 dark:ring-white/10 dark:hover:bg-slate-600`
export const btnPrimary = `${btn} bg-cobalt text-white ring-cobalt hover:bg-cobalt-deep`
export const btnDisabled = 'aria-disabled:cursor-not-allowed aria-disabled:opacity-60 aria-disabled:hover:bg-inherit'

// Surfaces (lib/brand.js). Dark: night behind, Deep Slate cards with a hairline border, inputs hollowed out of them.
export const card = 'rounded-xl bg-white shadow-sm ring-1 ring-slate-200 dark:bg-surface dark:shadow-black/40 dark:ring-white/[0.08]'
export const muted = 'text-slate-600 dark:text-slate-400'
export const input = `rounded-lg bg-white px-3 py-1.5 text-sm ring-1 ring-inset ring-slate-300 placeholder:text-slate-500 dark:bg-well dark:ring-white/15 dark:placeholder:text-slate-400 ${focusRing}`
export const hairline = 'border-slate-200 dark:border-white/[0.08]'

/** Storage capacity bar: capacity bands (Watch from 80 %, Act from 90 %) in the shared state colours. */
export function UsageBar({ fraction, label, used, total }) {
  if (fraction == null) return <span className={muted}>—</span>
  const h = storageState({ used: used ?? fraction, total: total ?? 1 })
  return (
    <span className="flex min-w-0 items-center gap-2">
      <HealthBar health={h} label={label ?? 'Usage'} className="h-2 min-w-[2rem] flex-1" testid="usage-bar" />
      <span className={`w-14 shrink-0 text-right font-mono tabular-nums ${STATE_TEXT[h.state]}`}>{formatPct(fraction)}</span>
    </span>
  )
}

const STATUS = {
  running: { label: 'Running', icon: CheckCircle2, cls: 'bg-emerald-50 text-emerald-800 ring-emerald-600/30 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/30' },
  stopped: { label: 'Stopped', icon: StopCircle, cls: 'bg-slate-100 text-slate-700 ring-slate-500/30 dark:bg-white/5 dark:text-slate-300 dark:ring-slate-400/30' },
  paused: { label: 'Paused', icon: PauseCircle, cls: 'bg-amber-50 text-amber-800 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30' },
  active: { label: 'Active', icon: CheckCircle2, cls: 'bg-emerald-50 text-emerald-800 ring-emerald-600/30 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/30' },
  partial: { label: 'Partly inactive', icon: AlertTriangle, cls: 'bg-amber-50 text-amber-800 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30' },
  inactive: { label: 'Inactive', icon: CircleSlash, cls: 'bg-rose-50 text-rose-800 ring-rose-600/30 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30' },
  missing: { label: 'Not reported', icon: CircleSlash, cls: 'bg-rose-50 text-rose-800 ring-rose-600/30 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30' },
  disabled: { label: 'Disabled', icon: CircleSlash, cls: 'bg-slate-100 text-slate-700 ring-slate-500/30 dark:bg-white/5 dark:text-slate-300 dark:ring-slate-400/30' },
}

export function StatusBadge({ status, label }) {
  const s = STATUS[status] ?? { label: status, icon: AlertTriangle, cls: STATUS.stopped.cls }
  const Icon = s.icon
  return (
    <span className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${s.cls}`}>
      <Icon aria-hidden="true" className="h-3.5 w-3.5" />
      {label ?? s.label}
    </span>
  )
}

export function MaintenanceBadge() {
  return (
    <span data-testid="maintenance-badge" className="inline-flex items-center gap-1 rounded-full bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-900 ring-1 ring-inset ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30">
      <Wrench aria-hidden="true" className="h-3.5 w-3.5" />Maintenance
    </span>
  )
}

// Semantic tag colours, the same hues in both themes (AA contrast in each).
const TAG_TONES = {
  red: 'bg-rose-50 text-rose-800 ring-rose-600/25 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30',
  amber: 'bg-amber-50 text-amber-900 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30',
  green: 'bg-emerald-50 text-emerald-800 ring-emerald-600/25 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/30',
  violet: 'bg-violet-50 text-violet-800 ring-violet-600/25 dark:bg-violet-500/10 dark:text-violet-300 dark:ring-violet-400/30',
  blue: 'bg-blue-50 text-blue-800 ring-blue-600/25 dark:bg-blue-500/10 dark:text-blue-300 dark:ring-blue-400/30',
  neutral: 'bg-slate-100 text-slate-700 ring-slate-300 dark:bg-white/5 dark:text-slate-300 dark:ring-white/15',
}
/** The critical tag is red; the others as the site says (site.json tags.colors). */
export const tagTone = (tag) => {
  const { critical, colors } = getSite().tags
  const t = String(tag).toLowerCase()
  return t === critical ? 'red' : Object.hasOwn(colors, t) && Object.hasOwn(TAG_TONES, colors[t]) ? colors[t] : 'neutral'
}

export function Tag({ children }) {
  return <span data-tone={tagTone(children)} className={`inline-flex items-center rounded-md px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset ${TAG_TONES[tagTone(children)]}`}>{children}</span>
}

/** `className`: its least height; a chart's box that is lower than 8rem needs another one, or this sticks out of it. */
export function NotInData({ children = NOT_IN_DATA, className = 'min-h-[8rem]' }) {
  return (
    <div className={`flex h-full ${className} items-center justify-center rounded-lg border border-dashed border-slate-300 p-4 text-center text-sm dark:border-white/15 ${muted}`}>
      {children}
    </div>
  )
}

export function PageError({ error }) {
  return (
    <div role="alert" className="rounded-xl bg-rose-50 p-4 text-rose-900 ring-1 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-100 dark:ring-rose-400/30">
      Could not load data: {String(error?.message ?? error)}
    </div>
  )
}

export const Loading = () => <p className={muted} role="status">Loading…</p>
