// SPDX-License-Identifier: AGPL-3.0-or-later
// TIER-01: the failover tier of a guest, as a small chip ("T0" … "T3", "T1?" untagged) with what it means.
import Tooltip from './Tooltip'
import { focusRing } from './ui'
import { TIER_TEXT, tierLabel } from '../lib/tiers'

const TONE = {
  0: 'bg-rose-50 text-rose-800 ring-rose-600/25 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30',
  1: 'bg-cobalt-tint text-cobalt-deep ring-cobalt/25 dark:bg-cobalt-soft/10 dark:text-cobalt-pale dark:ring-cobalt-soft/30',
  2: 'bg-slate-100 text-slate-700 ring-slate-300 dark:bg-white/5 dark:text-slate-300 dark:ring-white/15',
  3: 'bg-white text-slate-600 ring-slate-300 dark:bg-transparent dark:text-slate-400 dark:ring-white/20',
}

/** @param {{ t: {tier:number, tagged:boolean}, long?: boolean, testid?: string }} props */
export default function TierBadge({ t, long = false, testid = 'tier-badge' }) {
  const label = tierLabel(t)
  const tip = `${label}: after a node failure, ${TIER_TEXT[t.tier]}.${t.tagged ? '' : ' No tier tag: HA guests without one count as tier 1.'}`
  return (
    <Tooltip content={tip}>
      <span tabIndex={0} aria-label={tip} data-testid={testid} data-tier={t.tier} data-tagged={t.tagged ? 'true' : 'false'}
        className={`inline-flex items-center whitespace-nowrap rounded-md px-1.5 py-0.5 text-xs font-medium tabular-nums ring-1 ring-inset ${t.tagged ? '' : 'italic '}${TONE[t.tier]} ${focusRing}`}>
        {long ? label : `T${t.tier}${t.tagged ? '' : ' untagged'}`}
      </span>
    </Tooltip>
  )
}
