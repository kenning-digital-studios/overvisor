// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01: the cluster switcher at the left of the top bar ("acme-lab ▾"): every cluster with its status dot, then
// "All clusters". UI-02's menu, with no tooltips on the items; a cluster that cannot be
// shown says why under its name.
import { LayoutGrid, Server } from 'lucide-react'
import { useNavigate } from '../../lib/router'
import { clusterHealth, clusterProblem, roleOn, useClusters } from '../../lib/clusters'
import Menu from '../Menu'
import { ease, focusRing } from '../ui'

const DOT = { ok: 'bg-emerald-500', warn: 'bg-amber-500', down: 'bg-rose-500', unknown: 'bg-slate-400' }
const DOT_TEXT = { ok: 'reachable', warn: 'needs attention', down: 'unreachable', unknown: 'status unknown' }

/** A status dot sized like a menu icon. @param {{ health: string }} props */
export function StatusDot({ health, className = 'h-4 w-4' }) {
  return (
    <span className={`inline-flex shrink-0 items-center justify-center ${className}`} data-health={health}>
      <span className={`h-2.5 w-2.5 rounded-full ${DOT[health] ?? DOT.unknown}`} />
      <span className="sr-only">{DOT_TEXT[health] ?? DOT_TEXT.unknown}</span>
    </span>
  )
}

/** @param {{ cid: string|null }} props  null: the Clusters page (no cluster chosen) */
export default function ClusterSwitcher({ cid }) {
  const { list } = useClusters()
  const navigate = useNavigate()
  const current = list.find((c) => c.id === cid)
  const health = cid ? clusterHealth(current) : null
  const entries = [
    {
      group: 'Clusters', testid: 'switcher-clusters', items: list.map((c) => {
        const h = clusterHealth(c)
        const state = c.summary?.balance?.state
        return {
          id: `c-${c.id}`, label: c.name, testid: 'switcher-item', data: { 'data-cluster': c.id, 'data-health': h },
          icon: (p) => <StatusDot health={h} {...p} />,
          sub: clusterProblem(c) ?? [c.site, state ? `balance ${state}` : null].filter(Boolean).join(' · '),
          hint: [roleOn(c), c.id === cid ? '✓' : null].filter(Boolean).join(' ') || undefined,
          onSelect: () => navigate(`/c/${c.id}`),
        }
      }),
    },
    { separator: true },
    { id: 'all', label: 'All clusters', icon: LayoutGrid, testid: 'switcher-all', sub: `${list.length} cluster${list.length === 1 ? '' : 's'}, by attention needed`, onSelect: () => navigate('/clusters') },
  ]
  return (
    <Menu label={current?.name ?? cid ?? 'All clusters'} menuLabel="Clusters" testid="cluster-switcher" width="w-72" inline entries={entries}
      buttonClassName={`inline-flex max-w-[14rem] items-center gap-1.5 rounded-lg px-2 py-1 text-sm font-semibold text-slate-800 ring-1 ring-inset ring-slate-300 hover:bg-slate-100 dark:text-slate-100 dark:ring-white/15 dark:hover:bg-white/5 ${ease} ${focusRing}`}
      icon={cid ? (p) => <StatusDot health={health ?? 'unknown'} {...p} /> : Server} />
  )
}

