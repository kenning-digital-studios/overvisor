// SPDX-License-Identifier: AGPL-3.0-or-later
// Nodes (OPS-01 §2): every node with its state, load, guests, HA (LRM) state and maintenance mode.
import { Wrench } from 'lucide-react'
import { Link, useOutletContext } from '../lib/router'
import { AlertBadge } from '../components/Alerts'
import HealthBar, { STATE_TEXT } from '../components/HealthBar'
import { Loading, PageError, StatusBadge, card, focusRing, muted } from '../components/ui'
import { formatBytes, formatDuration, formatPct } from '../lib/format'
import { STATE_LABEL } from '../lib/health'

/** The LRM entry for a node, and whether it is in maintenance mode. */
export function lrmOf(haStatus, node) {
  const lrm = haStatus.find((h) => h.type === 'lrm' && h.node === node)
  const text = String(lrm?.status ?? '')
  const maintenance = !!lrm && (!!lrm['maintenance-requested'] || /maintenance/i.test(text))
  const state = /\((\w+)/.exec(text)?.[1] ?? null // "node2 (active, watchdog active, …)"
  return { lrm, maintenance, state }
}

export function MaintenanceBadge() {
  return (
    <span data-testid="maintenance-badge" className="inline-flex items-center gap-1 rounded-full bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-900 ring-1 ring-inset ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30">
      <Wrench aria-hidden="true" className="h-3.5 w-3.5" />Maintenance
    </span>
  )
}

export default function Nodes() {
  const fleet = useOutletContext()
  if (fleet.error) return <PageError error={fleet.error} />
  if (fleet.loading || !fleet.data) return <Loading />
  const { nodes, guests, haStatus, health } = fleet.data
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-semibold">Nodes</h1>
      <ul className="grid gap-4 md:grid-cols-2 2xl:grid-cols-4" data-testid="node-cards">
        {nodes.map((n) => {
          const mine = guests.filter((g) => g.node === n.node && !g.template)
          const running = mine.filter((g) => g.status === 'running').length
          const { maintenance, state } = lrmOf(haStatus, n.node)
          const ha = haStatus.filter((h) => h.type === 'service' && h.node === n.node).length
          const h = health.byNode?.get?.(n.node)
          return (
            <li key={n.node} className={`p-4 ${card}`} data-testid="node-card" data-node={n.node}>
              <div className="flex flex-wrap items-center gap-2">
                <Link to={`/nodes/${n.node}`} className={`font-mono text-lg font-semibold hover:underline ${focusRing} rounded`}>{n.node}</Link>
                <StatusBadge status={n.status === 'online' ? 'running' : 'stopped'} label={n.status === 'online' ? 'Online' : 'Offline'} />
                {maintenance && <MaintenanceBadge />}
                <AlertBadge node={n.node} />
              </div>
              <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
                <div><dt className={`text-xs uppercase ${muted}`}>CPU</dt><dd className="font-mono text-[13px] tabular-nums">{n.cpu != null ? formatPct(n.cpu) : '—'} of {n.maxcpu ?? '?'}</dd></div>
                <div><dt className={`text-xs uppercase ${muted}`}>Memory</dt><dd className="font-mono text-[13px] tabular-nums">{formatBytes(n.mem)} / {formatBytes(n.maxmem)}</dd></div>
                <div><dt className={`text-xs uppercase ${muted}`}>Guests</dt><dd>{running} running of {mine.length}</dd></div>
                <div><dt className={`text-xs uppercase ${muted}`}>HA</dt><dd>{ha} resources · LRM {state ?? 'unknown'}</dd></div>
                <div className="col-span-2"><dt className={`text-xs uppercase ${muted}`}>Uptime</dt><dd>{n.status === 'online' ? formatDuration(n.uptime) : '—'}</dd></div>
                {h?.mem && (
                  <div className="col-span-2">
                    <dt className={`text-xs uppercase ${muted}`}>Memory health</dt>
                    <dd className="flex items-center gap-2"><HealthBar health={h.mem} label="Memory health" className="h-2 flex-1" /><span className={`text-sm font-semibold ${STATE_TEXT[h.mem.state]}`}>{STATE_LABEL[h.mem.state]}</span></dd>
                  </div>
                )}
              </dl>
            </li>
          )
        })}
      </ul>
    </div>
  )
}
