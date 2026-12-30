// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01 §2: the Clusters page (home with more than one cluster): one card per cluster, the one needing attention
// most first (unreachable, misconfigured or duplicate, then no quorum, firing alerts and HA errors, then Proxmox's
// balance state: Uneven, Unknown, Rebalancing, Balanced; api/app/clusterview.py attention). A cluster that cannot be shown says why; it never hides the others.
import { AlertTriangle, ChevronRight, Lock, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { Link } from 'react-router-dom'
import GradeChip from '../components/cluster/Grade'
import { N1Alerts } from '../components/cluster/N1Alerts'
import AccessTable from '../components/cluster/AccessTable'
import RoleTag from '../components/cluster/RoleTag'
import { StatusDot } from '../components/cluster/ClusterSwitcher'
import { Loading, PageError, btnNeutral, card, ease, focusRing, muted } from '../components/ui'
import { byAttention, clusterHealth, clusterProblem, refreshClusters, roleOn, useClusters } from '../lib/clusters'
import { formatBytes, formatPct, isMetric } from '../lib/format'
import { formatTimestamp } from '../lib/time'
import { alertFigure } from '../lib/session'

const frac = (u, t) => (t ? u / t : null)

function Figure({ label, value, sub, testid, subWraps = false }) {
  return (
    <div className="min-w-0" data-testid={testid}>
      <dt className={`text-[11px] font-medium uppercase tracking-wide ${muted}`}>{label}</dt>
      <dd className={`truncate text-sm font-semibold tabular-nums ${isMetric(value) ? 'font-mono' : ''}`}>{value}</dd>
      {sub && <dd className={`${subWraps ? '[overflow-wrap:anywhere]' : 'truncate'} text-xs ${muted}`}>{sub}</dd>}
    </div>
  )
}

function ClusterCard({ c }) {
  const s = c.summary
  const health = clusterHealth(c)
  const problem = clusterProblem(c)
  // re-review R3 / verification V1: no link while the API refuses it for a pending duplicate check
  const open = c.state === 'ok' && c.reachable && !(c.duplicate_check === 'pending' && c.duplicate_check_blocks !== false)
  const body = (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <StatusDot health={health} />
        <h2 className="text-lg font-semibold">{c.name}</h2>
        <span className={`text-sm ${muted}`}>{c.site}</span>
        {c.default && <span className={`rounded-full px-1.5 text-[11px] font-medium ring-1 ring-inset ring-slate-300 dark:ring-white/15 ${muted}`}>default</span>}
        <RoleTag role={roleOn(c)} testid="card-role" />
        <span className="ml-auto flex items-center gap-2">
          {s?.balance && <GradeChip balance={s.balance} testid="card-grade" />}
          {open && <ChevronRight aria-hidden="true" className={`h-4 w-4 ${muted}`} />}
        </span>
      </div>
      {problem && (
        <p className="mt-2 flex items-start gap-1.5 text-sm text-rose-800 dark:text-rose-300" data-testid="card-problem">
          <AlertTriangle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{problem}{c.error && c.state !== 'duplicate' && c.error !== 'slow' ? ` (${c.error})` : ''}</span>
        </p>
      )}
      {s && (
        <dl className="mt-3 grid grid-cols-3 gap-x-4 gap-y-2 sm:grid-cols-6">
          <Figure label="Quorum" testid="card-quorum" value={
            <span className={`inline-flex items-center gap-1 ${s.quorate ? 'text-emerald-700 dark:text-emerald-300' : 'text-rose-700 dark:text-rose-300'}`}>
              {s.quorate ? <ShieldCheck aria-hidden="true" className="h-4 w-4" /> : <ShieldAlert aria-hidden="true" className="h-4 w-4" />}{s.quorate ? 'Quorate' : 'No quorum'}
            </span>} sub={`${s.nodes.online} of ${s.nodes.total} nodes online`} />
          <Figure label="CPU" testid="card-cpu" value={formatPct(s.cpu.fraction)} sub={`${s.cpu.cores} cores`} />
          <Figure label="Memory" testid="card-mem" value={formatPct(frac(s.memory.used, s.memory.total))} sub={`${formatBytes(s.memory.used)} of ${formatBytes(s.memory.total)}`} />
          <Figure label="Guests" testid="card-guests" value={`${s.guests.running} running`} sub={`${s.guests.stopped} stopped · ${s.guests.ha} HA${s.guests.ha_errors ? ` · ${s.guests.ha_errors} HA errors` : ''}`} />
          <Figure label="Alerts" testid="card-alerts" subWraps {...alertFigure({ configured: s.alerts_configured, error: s.alerts_error, count: s.alerts, hidden: c.alerts_hidden === true })} />
          <Figure label="Shared storage" testid="card-storage" value={formatPct(frac(s.storage.shared.used, s.storage.shared.total))} sub={`${formatBytes(s.storage.shared.used)} of ${formatBytes(s.storage.shared.total)}`} />
        </dl>
      )}
      {s?.n1_alerts?.lines?.length > 0 && <div className="mt-2"><N1Alerts n1={s.n1_alerts} links={false} testid="card-n1-alerts" /></div>}
      <div className={`mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs ${muted}`}>
        {s?.versions?.length > 0 && <span>Proxmox VE {s.versions.join(', ')}{s.versions.length > 1 ? ' (mixed)' : ''}</span>}
        {c.writes === false && open && (
          <span className="inline-flex items-center gap-1 font-medium text-amber-800 dark:text-amber-300" data-testid="card-readonly">
            <Lock aria-hidden="true" className="h-3.5 w-3.5" />{c.writes_reason ?? 'Read-only'}
          </span>
        )}
        {s?.stale && <span>{c.slow ? 'Slow to answer; ' : ''}Stale: last good answer {formatTimestamp(s.fetched_at)}</span>}
      </div>
    </>
  )
  const cls = `block p-4 ${card}`
  return (
    <li data-testid="cluster-card" data-cluster={c.id} data-health={health}>
      {open
        ? <Link to={`/c/${c.id}`} className={`${cls} ${ease} ${focusRing} hover:ring-slate-300 dark:hover:ring-white/20`} aria-label={`${c.name}, open the cluster view`}>{body}</Link>
        : <div className={cls}>{body}</div>}
    </li>
  )
}

export default function Clusters() {
  const { data, error } = useClusters()
  if (error && !data) return <PageError error={error} />
  if (!data) return <Loading />
  const rows = byAttention(data)
  const problems = rows.filter((r) => clusterHealth(r) !== 'ok').length
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h1 className="text-2xl font-semibold">Clusters</h1>
        <p className={`text-sm ${muted}`} data-testid="clusters-sub">
          {rows.length} cluster{rows.length === 1 ? '' : 's'}{problems ? `, ${problems} need${problems === 1 ? 's' : ''} attention` : ''} · most attention needed first
        </p>
        <button type="button" className={`ml-auto ${btnNeutral}`} onClick={() => refreshClusters()} data-testid="clusters-refresh">
          <RefreshCw aria-hidden="true" className="h-4 w-4" />Refresh
        </button>
      </div>
      <ul className="grid gap-4 lg:grid-cols-2" data-testid="cluster-cards">
        {rows.map((c) => <ClusterCard key={c.id} c={c} />)}
      </ul>
      <AccessTable rows={data.data} />
    </div>
  )
}
