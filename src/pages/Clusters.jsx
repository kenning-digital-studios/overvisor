// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01 §2: the Clusters page (home with more than one cluster): one card per cluster, the one needing attention
// most first (unreachable, misconfigured or duplicate, then no quorum, firing alerts and HA errors, then Proxmox's
// balance state: Uneven, Unknown, Rebalancing, Balanced; api/app/clusterview.py attention). Above them the list of what
// needs attention, which then also orders and counts the cards. A cluster that cannot be shown says why; it never hides the others.
import { useEffect, useMemo, useRef, useState } from 'react'
import { AlertTriangle, ChevronRight, Lock, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { Link } from 'react-router-dom'
import GradeChip from '../components/cluster/Grade'
import { N1Alerts } from '../components/cluster/N1Alerts'
import Attention, { LevelChip } from '../components/cluster/Attention'
import AccessTable from '../components/cluster/AccessTable'
import RoleTag from '../components/cluster/RoleTag'
import { StatusDot } from '../components/cluster/ClusterSwitcher'
import { Loading, PageError, btnNeutral, card, ease, focusRing, muted } from '../components/ui'
import { CLUSTERS_REFRESH_MS, byAttention, clusterHealth, clusterProblem, opens, refreshClusters, roleOn, useClusters } from '../lib/clusters'
import { IS_LIVE, getAttention } from '../data'
import { attentionList } from '../lib/attention'
import { formatBytes, formatPct, isMetric } from '../lib/format'
import { formatTimestamp } from '../lib/time'
import { alertFigure } from '../lib/session'
import { usePolling } from '../lib/usePolling'

// The last list, for coming back to this page: shown at once with its own time, then read again. After a minute it is no longer taken for fine.
let kept = /** @type {{ body: any, at: number }|null} */ (null)
const KEPT_FINE_MS = 60_000
const keptBody = () => kept && (Date.now() - kept.at > KEPT_FINE_MS ? { ...kept.body, stale: true } : kept.body)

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

/** `levels`: how many rows of the list above are this cluster's; without a list there is no number. */
function ClusterCard({ c, levels }) {
  const s = c.summary
  const health = clusterHealth(c)
  const problem = clusterProblem(c)
  const open = opens(c)
  const body = (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <StatusDot health={health} />
        <h2 className="text-lg font-semibold">{c.name}</h2>
        <span className={`text-sm ${muted}`}>{c.site}</span>
        {c.default && <span className={`rounded-full px-1.5 text-[11px] font-medium ring-1 ring-inset ring-slate-300 dark:ring-white/15 ${muted}`}>default</span>}
        <RoleTag role={roleOn(c)} testid="card-role" />
        <span className="ml-auto flex flex-wrap items-center justify-end gap-2">
          {levels?.act > 0 && <span data-testid="card-act"><LevelChip level="act" n={levels.act} /></span>}
          {levels?.watch > 0 && <span data-testid="card-watch"><LevelChip level="watch" n={levels.watch} /></span>}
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

/** The rows in their order, but in the one on screen while the pointer or the focus is on the cards: none moves away under it. */
function useSteadyOrder(rows) {
  const ref = useRef(/** @type {HTMLUListElement|null} */ (null))
  const shown = useRef(/** @type {string[]} */ ([]))
  const [, look] = useState(0)
  const el = ref.current
  const at = (c) => { const i = shown.current.indexOf(c.id); return i < 0 ? Infinity : i }
  const steady = el && (el.matches(':hover') || el.contains(document.activeElement)) ? [...rows].sort((a, b) => (at(a) === at(b) ? 0 : at(a) - at(b))) : rows
  useEffect(() => { shown.current = steady.map((c) => c.id) })
  const release = (e) => { if (!e.currentTarget.contains(e.relatedTarget)) look((n) => n + 1) }
  return { steady, props: { ref, onPointerLeave: () => look((n) => n + 1), onBlur: release } }
}

export default function Clusters() {
  const { data, error } = useClusters()
  const [again, setAgain] = useState(0)
  const q = usePolling(getAttention, [], IS_LIVE ? CLUSTERS_REFRESH_MS : null, again)
  useEffect(() => { if (q.data) kept = { body: q.data, at: Date.now() } }, [q.data])
  const list = useMemo(() => {
    const body = q.data ?? keptBody()
    return body && data ? attentionList(body, data) : null
  }, [q.data, data])
  const dropped = list?.dropped === true
  useEffect(() => { if (dropped) refreshClusters() }, [dropped]) // once: the next time only after a list that fits
  const rows = list?.clusters ?? byAttention(data)
  const { steady, props } = useSteadyOrder(rows)
  if (error && !data) return <PageError error={error} />
  if (!data) return <Loading />
  const problems = rows.filter((r) => (list ? list.rows.some((x) => x.cluster === r.id) : clusterHealth(r) !== 'ok')).length
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h1 className="text-2xl font-semibold">Clusters</h1>
        <p className={`text-sm ${muted}`} data-testid="clusters-sub">
          {rows.length} cluster{rows.length === 1 ? '' : 's'}{problems ? `, ${problems} need${problems === 1 ? 's' : ''} attention` : ''} · most attention needed first
        </p>
        <button type="button" className={`ml-auto ${btnNeutral}`} onClick={() => { refreshClusters(); setAgain((n) => n + 1) }} data-testid="clusters-refresh">
          <RefreshCw aria-hidden="true" className="h-4 w-4" />Refresh
        </button>
      </div>
      <Attention list={list} loading={q.loading} error={q.lastError} />
      <ul className="grid gap-4 lg:grid-cols-2" data-testid="cluster-cards" {...props}>
        {steady.map((c) => <ClusterCard key={c.id} c={c} levels={list?.levels.get(c.id)} />)}
      </ul>
      <AccessTable rows={data.data} names={data.group_names} />
    </div>
  )
}
