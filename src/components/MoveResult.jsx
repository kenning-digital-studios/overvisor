// SPDX-License-Identifier: AGPL-3.0-or-later
// How a move to another cluster ended, as the API read it on both sides, and the commands for a node's shell that it gives.
import { Link } from '../lib/router'
import { currentCluster } from '../lib/cluster'
import { seesCluster } from '../lib/clusters'
import { outcomeTone } from '../lib/moves'
import { focusRing } from './ui'

const TONE = {
  ok: 'bg-emerald-50 text-emerald-950 ring-emerald-300 dark:bg-emerald-500/10 dark:text-emerald-100 dark:ring-emerald-400/30',
  warn: 'bg-amber-50 text-amber-950 ring-amber-300 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30',
  error: 'bg-rose-50 text-rose-950 ring-rose-300 dark:bg-rose-500/10 dark:text-rose-100 dark:ring-rose-400/30',
}
const link = `rounded font-medium underline underline-offset-2 ${focusRing}`

/** The same VM ID can be on both clusters, so the node and its cluster are always beside the commands. */
export function Commands({ label = 'Shell of', node, cluster, lines, testid = 'move-commands' }) {
  return (
    <div className="space-y-1 text-sm" data-testid={testid}>
      <p>{label} <span className="font-mono font-medium">{node}</span>, cluster <span className="font-medium">{cluster}</span></p>
      <pre className="whitespace-pre-wrap rounded-lg bg-slate-950 px-3 py-2 font-mono text-xs leading-5 text-slate-100 ring-1 ring-white/10">{lines.join('\n')}</pre>
    </div>
  )
}

/** The end of a job of the kind move-cluster; nothing while it runs, or when the API did not see the end. */
export function MoveOutcome({ job }) {
  const { outcome, target, vmid, name, after } = job.source ?? {}
  if (!outcome || !target) return null
  const tone = outcomeTone(outcome.state)
  return (
    <section role={tone === 'error' ? 'alert' : 'status'} data-testid="move-outcome" data-state={outcome.state} className={`space-y-3 rounded-xl p-4 ring-1 ${TONE[tone]}`}>
      <p className={outcome.state === 'both' ? 'text-lg font-semibold' : 'font-medium'}>{outcome.text}</p>
      <p className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
        {outcome.state !== 'original' && seesCluster(target.cluster) && <Link to={`/c/${target.cluster}/guests/${target.vmid}`} className={link} data-testid="move-open-target">{name} on {target.name}</Link>}
        {!(outcome.state === 'moved' && after === 'delete') && <Link to={`/guests/${vmid}`} className={link} data-testid="move-open-original">{name} on {currentCluster()}</Link>}
      </p>
      {(outcome.commands ?? []).map((c) => <Commands key={`${c.cluster}-${c.node}`} {...c} />)}
    </section>
  )
}
