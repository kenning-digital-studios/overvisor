// SPDX-License-Identifier: AGPL-3.0-or-later
// N1-01 §D: the cluster's balance state as a chip: Proxmox's balancer under its current CRS settings (Balanced green,
// Rebalancing neutral, Uneven amber, Unknown neutral; api/app/balancestate.py). Text, not colour alone, carries the
// meaning. Overvisor's own score and grade were removed.
import { Scale } from 'lucide-react'
import { Link } from '../../lib/router'
import { ease, focusRing } from '../ui'

export const GRADE_TONE = {
  green: 'bg-emerald-50 text-emerald-800 ring-emerald-600/30 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/30',
  amber: 'bg-amber-50 text-amber-900 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30',
  red: 'bg-rose-50 text-rose-800 ring-rose-600/30 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30',
  neutral: 'bg-slate-100 text-slate-700 ring-slate-300 dark:bg-white/5 dark:text-slate-300 dark:ring-white/15',
}
export const GRADE_DOT = { green: 'bg-emerald-500', amber: 'bg-amber-500', red: 'bg-rose-500', neutral: 'bg-slate-400' }

/**
 * What the chip shows, and its accessible name. The name always contains the visible text as one phrase (WCAG 2.5.3,
 * label in name: CLU-01 re-review N1) and adds the detail the short form leaves out.
 * @param {{ state: string, detail?: string|null }|null|undefined} balance
 * @param {{ compact?: boolean }} [opts] compact: the top bar (the state word only)
 */
export function gradeText(balance, { compact = false } = {}) {
  if (!balance?.state) return { visible: 'Balance unknown', label: 'Balance unknown: not read yet' }
  const { state, detail } = balance
  const visible = compact ? state : `Balance · ${state}`
  return { visible, label: `${compact ? `Balance ${state}` : visible}${detail ? `: ${detail}` : ''}` }
}

/** @param {{ balance: { state: string, colour: string, detail?: string|null }|null|undefined, to?: string, compact?: boolean, testid?: string }} props */
export default function GradeChip({ balance, to, compact = false, testid = 'grade-chip' }) {
  const colour = balance?.colour ?? 'neutral'
  const { visible, label } = gradeText(balance, { compact })
  const cls = `inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-semibold tabular-nums ring-1 ring-inset ${GRADE_TONE[colour] ?? GRADE_TONE.neutral}`
  const inner = <><Scale aria-hidden="true" className="h-3.5 w-3.5" /><span>{visible}</span></>
  if (!to) return <span className={cls} data-testid={testid} data-state={balance?.state} aria-label={label}>{inner}</span>
  return <Link to={to} className={`${cls} ${ease} ${focusRing} hover:brightness-95`} data-testid={testid} data-state={balance?.state} aria-label={label}>{inner}</Link>
}
