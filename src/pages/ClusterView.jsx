// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01 §3–4: one cluster at a glance (/c/<cid>): who runs it (quorum, versions, CRS, HA master), the sums of its
// nodes with their last hour, its CPU and memory over 1 h / 24 h / 7 d, every node with its own small charts and a
// menu, the monitoring's failover alerts, and Proxmox's balance state under its CRS settings (N1-01 §D). Built to fit one
// 1920×1080 screen for a small cluster; everything here comes from GET /cluster/overview and /cluster/rrd (api/app/clusterview.py).
import {
  Activity as ActivityIcon, AlertTriangle, Archive, Cpu, Database, HardDrive, Layers, MemoryStick,
  PauseCircle, Power, RotateCw, Scale, Server, ShieldCheck, SlidersHorizontal, Wrench,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip as RTooltip, XAxis, YAxis } from 'recharts'
import { IS_LIVE, getClusterOverview, getClusterRrd, getTiersHeld, ops } from '../data'
import BalanceSettings from '../components/cluster/BalanceSettings'
import InlineConfirm from '../components/InlineConfirm'
import TierBadge from '../components/TierBadge'
import { useRunTask } from '../components/VmActions'
import { invalidate } from '../lib/invalidate'
import GradeChip, { GRADE_DOT, gradeText } from '../components/cluster/Grade'
import { N1Alerts } from '../components/cluster/N1Alerts'
import Spark from '../components/cluster/Spark'
import { useWriteGate } from '../components/Gated'
import Menu from '../components/Menu'
import SidePanel from '../components/SidePanel'
import { Loading, PageError, StatusBadge, card, ease, focusRing, hairline, muted } from '../components/ui'
import { useClusters } from '../lib/clusters'
import { currentCluster } from '../lib/cluster'
import { formatBytes, formatDuration, formatPct, isMetric } from '../lib/format'
import { Link, useNavigate } from '../lib/router'
import { formatClock, formatDay, formatTimestamp } from '../lib/time'
import { CHART } from '../lib/brand'
import { useIsDark } from '../lib/theme'
import { usePolling } from '../lib/usePolling'

const REFRESH_MS = IS_LIVE ? 30_000 : null
const TIMEFRAMES = [{ id: 'hour', label: '1 h' }, { id: 'day', label: '24 h' }, { id: 'week', label: '7 d' }]
const AXIS = { fontSize: 11, fill: 'currentColor' }
const frac = (u, t) => (t ? u / t : null)
const pct1 = (f) => (f == null ? '—' : `${(f * 100).toFixed(1)}%`)

// ---- the aggregate cards ----

function Agg({ icon: Icon, label, value, sub, spark, testid, tone }) {
  return (
    <section className={`flex min-w-0 flex-col gap-0.5 px-3 py-2.5 ${card}`} aria-label={label} data-testid={testid}>
      <span className={`flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wide ${muted}`}>
        <Icon aria-hidden="true" className="h-3.5 w-3.5" />{label}
      </span>
      <span className={`text-xl font-semibold sm:truncate tabular-nums ${isMetric(value) ? 'font-mono' : ''} ${tone ?? ''}`}>{value}</span>
      {sub && <span className={`truncate text-xs ${muted}`}>{sub}</span>}
      {spark}
    </section>
  )
}

function Aggregates({ o, hour }) {
  const pts = hour?.cluster ?? []
  const cpuSpark = pts.map((p) => p.cpu)
  const memSpark = pts.map((p) => p.mem)
  const st = o.storage
  const nodesSpark = pts.map((p) => p.nodes)
  const g = o.guests
  const b = o.backups
  const a = o.alerts
  return (
    <div className="grid grid-cols-[repeat(2,minmax(0,1fr))] gap-3 sm:grid-cols-[repeat(4,minmax(0,1fr))] xl:grid-cols-[repeat(7,minmax(0,1fr))]" data-testid="cluster-aggregates">
      <Agg icon={Server} label="Nodes" testid="agg-nodes" value={`${o.nodes.online} of ${o.nodes.total} online`}
        tone={o.nodes.online < o.nodes.total ? 'text-rose-700 dark:text-rose-300' : undefined}
        sub={`${o.nodes_table.filter((n) => n.ha?.maintenance).length || 'none'} in maintenance`}
        spark={<Spark points={nodesSpark} max={o.nodes.total} className="mt-1 h-5 w-full" label="Nodes reporting, last hour" />} />
      <Agg icon={Cpu} label="CPU" testid="agg-cpu" value={pct1(o.cpu.fraction)} sub={`${o.cpu.used.toFixed(1)} of ${o.cpu.cores} cores busy (weighted)`}
        spark={<Spark points={cpuSpark} className="mt-1 h-5 w-full" label="Cluster CPU, last hour" />} />
      <Agg icon={MemoryStick} label="Memory" testid="agg-mem" value={formatPct(frac(o.memory.used, o.memory.total))} sub={`${formatBytes(o.memory.used)} of ${formatBytes(o.memory.total)}`}
        spark={<Spark points={memSpark} max={1} tone="violet" className="mt-1 h-5 w-full" label="Cluster memory, last hour" />} />
      <Agg icon={HardDrive} label="Storage" testid="agg-storage" value={`${formatPct(frac(st.shared.used, st.shared.total))} shared`}
        sub={`${formatBytes(st.shared.used)} of ${formatBytes(st.shared.total)} shared (counted once)`}
        spark={<dl className={`mt-1 grid grid-cols-2 gap-x-2 text-[11px] ${muted}`}>
          <div className="truncate"><dt className="inline">Local </dt><dd className="inline font-mono tabular-nums">{formatPct(frac(st.local.used, st.local.total))} of {formatBytes(st.local.total)}</dd></div>
          <div className="truncate"><dt className="inline">PBS </dt><dd className="inline font-mono tabular-nums">{st.pbs.total ? `${formatPct(frac(st.pbs.used, st.pbs.total))} of ${formatBytes(st.pbs.total)}` : 'none'}</dd></div>
        </dl>} />
      <Agg icon={Layers} label="Guests" testid="agg-guests" value={`${g.running} running`}
        sub={`${g.stopped} stopped · ${g.templates} templates · ${g.ha} HA`}
        spark={g.ha_errors.length
          ? <span className="mt-1 truncate text-xs font-medium text-rose-700 dark:text-rose-300" data-testid="agg-ha-errors">HA errors: {g.ha_errors.map((e) => e.sid ?? e).join(', ')}</span>
          : <span className={`mt-1 text-xs ${muted}`}>No HA errors</span>} />
      <Agg icon={AlertTriangle} label="Alerts" testid="agg-alerts"
        value={!a.configured ? 'Not set up' : a.error ? 'Unknown' : a.count === 0 ? 'None' : `${a.count} firing`}
        tone={a.count > 0 ? 'text-amber-700 dark:text-amber-300' : undefined}
        sub={a.error ? 'Alertmanager not reachable' : a.firing?.[0] ? `${a.firing[0].name}${a.firing.length > 1 ? ` +${a.firing.length - 1}` : ''}` : a.vuln ? `${a.vuln} vulnerability findings` : 'Nothing firing'} />
      <Agg icon={Archive} label="Backups" testid="agg-backups"
        value={!b.known ? 'Unknown' : b.count === 0 ? 'All fresh' : `${b.count} not backed up`}
        tone={b.count > 0 ? 'text-amber-700 dark:text-amber-300' : undefined}
        sub={b.known ? `within ${b.hours} h · ${b.count ? b.stale.slice(0, 3).map((x) => x.name).join(', ') + (b.count > 3 ? '…' : '') : 'every guest'}` : (b.why ?? 'No backup storage could be read')} />
    </div>
  )
}

// ---- the charts ----

function ClusterCharts({ cid }) {
  const [tf, setTf] = useState('hour')
  const rrd = usePolling(() => getClusterRrd(tf), [tf, cid], IS_LIVE ? 60_000 : null)
  const dark = useIsDark()
  const P = CHART[dark ? 'dark' : 'light']
  const data = (rrd.data?.cluster ?? []).map((p) => ({ ...p, cpuPct: p.cpu != null ? p.cpu * 100 : null, memPct: p.mem != null ? p.mem * 100 : null }))
  const tick = tf === 'week' ? formatDay : formatClock
  const x = { dataKey: 'time', type: 'number', domain: ['dataMin', 'dataMax'], tickFormatter: tick, tick: AXIS, stroke: 'currentColor', minTickGap: 28, scale: 'time' }
  const tip = { labelFormatter: (t) => formatTimestamp(t), contentStyle: { borderRadius: 8, fontSize: 12, background: 'rgb(15 23 42)', border: '1px solid rgb(255 255 255 / 0.12)', color: 'rgb(241 245 249)' }, itemStyle: { color: 'rgb(241 245 249)' }, labelStyle: { color: 'rgb(203 213 225)' } }
  const chart = (key, name, color, testid) => (
    <div className="min-w-0" data-testid={testid}>
      <h3 className="mb-0.5 text-xs font-semibold">{name}</h3>
      <div className={`h-36 ${muted}`}>
        {data.length ? (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ top: 4, right: 6, bottom: 0, left: 0 }}>
              <CartesianGrid stroke={P.grid} vertical={false} />
              <XAxis {...x} />
              <YAxis tick={AXIS} stroke="currentColor" width={36} tickFormatter={(v) => `${v.toFixed(0)}%`} domain={[0, (m) => Math.max(5, Math.ceil(m / 5) * 5)]} />
              <RTooltip {...tip} formatter={(v) => [`${Number(v).toFixed(1)}%`, name]} />
              <Area type="monotone" dataKey={key} name={name} stroke={color} fill={color} fillOpacity={0.18} isAnimationActive={false} connectNulls />
            </AreaChart>
          </ResponsiveContainer>
        ) : <p className="pt-10 text-center text-xs">{rrd.loading ? 'Loading…' : 'No data for this period'}</p>}
      </div>
    </div>
  )
  return (
    <section className={`min-w-0 px-3 pb-2 pt-2.5 ${card}`} aria-label="Cluster charts" data-testid="cluster-charts">
      <div className="mb-1 flex flex-wrap items-center gap-x-2 gap-y-1">
        <h2 className="text-sm font-semibold">Cluster CPU and memory</h2>
        <span className={`text-xs ${muted}`}>CPU weighted by cores; memory used of total</span>
        <div role="radiogroup" aria-label="Period" className="ml-auto inline-flex rounded-lg bg-slate-100 p-0.5 ring-1 ring-inset ring-slate-200 dark:bg-well dark:ring-white/10">
          {TIMEFRAMES.map((t) => (
            <button key={t.id} type="button" role="radio" aria-checked={tf === t.id} data-testid={`tf-${t.id}`} onClick={() => setTf(t.id)}
              className={`whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-medium ${ease} ${focusRing} ${tf === t.id ? 'bg-cobalt text-white shadow-sm' : 'text-slate-600 dark:text-slate-400'}`}>{t.label}</button>
          ))}
        </div>
      </div>
      <div className="grid grid-cols-[minmax(0,1fr)] gap-3 md:grid-cols-[repeat(2,minmax(0,1fr))]">
        {chart('cpuPct', 'CPU', P.a, 'cluster-chart-cpu')}
        {chart('memPct', 'Memory', P.b, 'cluster-chart-mem')}
      </div>
    </section>
  )
}

// ---- the balance state ----

const fmtNum = (v) => (v == null ? '?' : Number.isInteger(v) ? String(v) : v.toFixed(1))

function Bar({ value, tone = 'bg-cyan-line dark:bg-cyan', label }) {
  return (
    <span className="relative block h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-white/10" role="img" aria-label={label}>
      <span className={`absolute inset-y-0 left-0 rounded-full ${tone}`} style={{ width: `${Math.max(0, Math.min(1, value ?? 0)) * 100}%` }} />
    </span>
  )
}

/** N1-01 §D: Proxmox's balance state under its current CRS settings, as data only (api/app/balancestate.py). */
function BalancePanel({ b, readOnly }) {
  const [settings, setSettings] = useState(false)  // BAL-01
  return (
    <section id="balance" className={`min-w-0 scroll-mt-24 px-3 pb-3 pt-2.5 ${card}`} aria-labelledby="balance-h" data-testid="balance-panel" data-state={b.state}>
      <div className="flex flex-wrap items-center gap-2">
        <h2 id="balance-h" className="flex items-center gap-1.5 text-sm font-semibold"><Scale aria-hidden="true" className="h-4 w-4" />Balance</h2>
        <GradeChip balance={b} testid="balance-state" />
        {b.detail && <span className="text-xs tabular-nums" data-testid="balance-detail">{b.detail}</span>}
        {IS_LIVE && (
          <button type="button" data-testid="balance-settings-open" onClick={() => setSettings(true)}
            className={`ml-auto inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-medium text-cobalt-deep hover:bg-cobalt-tint dark:text-cobalt-pale dark:hover:bg-cobalt-soft/10 ${ease} ${focusRing}`}>
            <SlidersHorizontal aria-hidden="true" className="h-3.5 w-3.5" />Balancing settings
          </button>
        )}
      </div>
      {settings && <BalanceSettings onClose={() => setSettings(false)} readOnly={readOnly} />}
      {b.blockers?.length > 0 && (
        <ul className="mt-1.5 space-y-1.5 text-xs" data-testid="balance-blockers">
          {b.blockers.map((x) => (
            <li key={x.code + x.why} data-code={x.code} className="rounded-lg bg-amber-50 px-2.5 py-1.5 text-amber-950 ring-1 ring-inset ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30">
              <p data-testid="blocker-why"><span className="font-semibold">Why:</span> {x.why}</p>
              {x.limits_text?.length > 0 && (
                <ul className="ml-3 list-disc pl-3" data-testid="blocker-limits">
                  {x.limits_text.map((l) => <li key={l}>{l}</li>)}
                </ul>
              )}
              <p data-testid="blocker-fix"><span className="font-semibold">Fix:</span> {x.fix}</p>
            </li>
          ))}
        </ul>
      )}
      <p className={`mt-1.5 text-xs ${muted}`} data-testid="balance-settings-line">{b.settings ?? 'CRS settings could not be read'}</p>
      <p className="mt-0.5 text-xs tabular-nums" data-testid="balance-imbalance">
        Imbalance now: <span className="font-medium">{b.imbalance_pct == null ? 'not reported' : `${b.imbalance_pct.toFixed(1)} %`}</span>
        {b.threshold_pct != null && <span className={muted}> · threshold {fmtNum(b.threshold_pct)} %</span>}
      </p>
      {b.last_move && <p className="mt-0.5 text-xs tabular-nums" data-testid="balance-last-move">Last automatic move: {b.last_move.text}</p>}

      <table className="mt-2 w-full text-xs" data-testid="balance-nodes">
        <thead className={`text-left ${muted}`}><tr><th scope="col" className="py-0.5 pr-2 font-medium">Node</th><th scope="col" className="w-[38%] pr-2 font-medium">Memory used</th><th scope="col" className="w-[38%] pr-2 font-medium">CPU (1 h avg)</th><th scope="col" className="font-medium">Guests</th></tr></thead>
        <tbody>
          {b.nodes.map((n) => (
            <tr key={n.node} data-node={n.node}>
              <td className="py-0.5 pr-2 font-mono font-medium">{n.node}</td>
              <td className="pr-2"><span className="flex items-center gap-1.5"><Bar value={n.mem} tone="bg-violet-500" label={`Memory ${pct1(n.mem)}`} /><span className="w-11 shrink-0 text-right font-mono tabular-nums">{pct1(n.mem)}</span></span></td>
              <td className="pr-2"><span className="flex items-center gap-1.5"><Bar value={n.cpu} label={`CPU ${pct1(n.cpu)}`} /><span className="w-11 shrink-0 text-right font-mono tabular-nums">{pct1(n.cpu)}</span></span></td>
              <td className="font-mono tabular-nums">{n.guests}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}

// ---- TIER-01: Held after failure ----

/** tierguard's holds (from the HA comments) with a Start that checks the fit first and uses the normal audited start. */
function HeldPanel({ gate, readOnly }) {
  const held = usePolling(() => getTiersHeld(false), [currentCluster()], REFRESH_MS)
  const list = held.data ?? []
  const why = readOnly ?? (gate.allowed ? null : gate.reason)
  return (
    <section className={`min-w-0 px-3 pb-3 pt-2.5 ${card}`} aria-labelledby="held-h" data-testid="held-panel">
      <div className="flex flex-wrap items-center gap-2">
        <h2 id="held-h" className="flex items-center gap-1.5 text-sm font-semibold"><PauseCircle aria-hidden="true" className="h-4 w-4" />Held after failure</h2>
        <span className={`text-xs ${muted}`} data-testid="held-intro">
          {list.length ? `${list.length} guest${list.length === 1 ? '' : 's'}` : 'None'}. With --enforce, tierguard keeps off a fenced node's tier-3 guests and tier-1/2 ones that do not fit; none if it was HA master. In dry run, its default, it only logs; HA restarts all. The mode is not visible here.{IS_LIVE ? '' : ' Prototype: these two are invented.'}
        </span>
      </div>
      {held.error && <p className="mt-1 text-xs text-rose-800 dark:text-rose-300" data-testid="held-error">Could not read the held list: {String(held.error.message ?? held.error)}</p>}
      {list.length > 0 && (
        <ul className="mt-1.5 space-y-1.5" data-testid="held-list">
          {list.map((h) => <HeldRow key={h.sid} h={h} why={why} onDone={() => invalidate({ vmid: h.vmid })} />)}
        </ul>
      )}
    </section>
  )
}

function HeldRow({ h, why, onDone }) {
  const run = useRunTask()
  const [asking, setAsking] = useState(null) // null | { fit } (the fresh fit check)
  const [checking, setChecking] = useState(false)
  const [error, setError] = useState(null)
  const start = async () => {
    setChecking(true)
    setError(null)
    try {
      const now = (await getTiersHeld(true)).find((x) => x.sid === h.sid)
      if (!now) { setError('It is no longer held (started or changed meanwhile).'); onDone(); return }
      setAsking({ fit: now.fit, node: now.node, name: now.name ?? h.name })
    } catch (e) {
      setError(String(e.message ?? e))
    } finally {
      setChecking(false)
    }
  }
  const t = { tier: h.tier_now ?? h.tier, tagged: h.tagged ?? true }
  // TIER-01 review L1: tierguard holds containers (ct:) too, but Overvisor's power route is VMs only (LXC is out of
  // scope; the API refuses it), so a held container gets no Start here: the row says how to start it instead.
  const isCt = String(h.sid).startsWith('ct:')
  return (
    <li className="text-xs" data-testid="held-row" data-sid={h.sid}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <Link to={`/guests/${h.vmid}`} className={`font-semibold hover:underline ${focusRing} rounded`}>{h.name ?? h.sid}</Link>
        <TierBadge t={t} />
        <span className={muted}>on {h.node} · {formatBytes(h.mem)} · held {formatTimestamp(Date.parse(h.held_at) / 1000)} after {h.fenced} was fenced</span>
        <span className={`ml-auto ${h.fit.fits ? 'text-emerald-700 dark:text-emerald-300' : 'text-amber-800 dark:text-amber-300'}`} data-testid="held-fit">{h.fit.fits ? 'fits' : 'does not fit'}</span>
        {!isCt && (
          <button type="button" data-testid="held-start" aria-disabled={why || checking ? true : undefined} title={why ?? undefined}
            onClick={() => { if (!why && !checking) start() }}
            className={`shrink-0 rounded-md px-2 py-0.5 font-medium ring-1 ring-inset ${ease} ${focusRing} ${why ? 'cursor-not-allowed text-slate-500 ring-slate-300 dark:text-slate-500 dark:ring-white/10' : 'text-cobalt-deep ring-cobalt/40 hover:bg-cobalt-tint dark:text-cobalt-pale dark:ring-cobalt-soft/40 dark:hover:bg-cobalt-soft/10'}`}>
            {checking ? 'Checking…' : 'Start…'}
          </button>
        )}
      </div>
      <p className={muted}>{h.fit.why}</p>
      {isCt && <p className={muted} data-testid="held-ct">A container: overvisor starts VMs only, so start it in the Proxmox UI or with <code>ha-manager set {h.sid} --state started</code> on a node (check the fit above first).</p>}
      {why && !isCt && <p className={muted} data-testid="held-reason">{why}</p>}
      {error && <p className="text-rose-800 dark:text-rose-300" data-testid="held-start-error">{error}</p>}
      {asking && (
        <InlineConfirm testid="held-confirm"
          question={asking.fit.fits ? `Start ${asking.name}?` : `Start ${asking.name} anyway?`}
          effect={asking.fit.fits ? `It fits now: ${asking.fit.why}. HA starts it (requested state started); a task in the tray, audited.` : `It does not fit now: ${asking.fit.why}. Starting it overcommits the node.`}
          confirmLabel={asking.fit.fits ? 'Start' : 'Start anyway'} onCancel={() => setAsking(null)}
          onConfirm={async () => {
            await run(ops.power(asking.node, h.vmid, { action: 'start' }), { label: `Start ${asking.name}`, target: `${asking.name} on ${asking.node}`, vmid: h.vmid })
            setAsking(null)
            onDone()
          }} />
      )}
    </li>
  )
}

// ---- the nodes table ----

function NodeMenu({ n, gate, readOnly }) {
  const navigate = useNavigate()
  const offline = n.status !== 'online' ? `${n.node} is offline` : null
  const why = offline ?? readOnly ?? (IS_LIVE ? null : 'Prototype data: there is no cluster to change') ?? (gate.allowed ? null : gate.reason)
  const maint = !!n.ha?.maintenance
  return (
    <Menu iconOnly label={`Actions for ${n.node}`} menuLabel={`Node ${n.node}`} testid="node-row-menu" align="right" width="w-72" inline entries={[
      { id: 'open', label: `Open ${n.node}`, icon: Server, testid: 'row-open', onSelect: () => navigate(`/nodes/${n.node}`) },
      { separator: true },
      { id: 'maint', label: maint ? 'End maintenance…' : 'Maintenance mode…', icon: Wrench, testid: 'row-maint', reason: why,
        onSelect: () => navigate(`/nodes/${n.node}?do=${maint ? 'maint-off' : 'maint-on'}`) },
      { id: 'reboot', label: 'Reboot node…', icon: RotateCw, testid: 'row-reboot', reason: why, onSelect: () => navigate(`/nodes/${n.node}?do=reboot`) },
      { id: 'shutdown', label: 'Shut down node…', icon: Power, testid: 'row-shutdown', danger: true, reason: why, onSelect: () => navigate(`/nodes/${n.node}?do=shutdown`) },
    ]} />
  )
}

function NodesTable({ o, hour, gate, readOnly }) {
  const series = hour?.nodes ?? {}
  return (
    <section className={`relative min-w-0 overflow-x-auto ${card}`} aria-label="Nodes" data-testid="cluster-nodes">
      <table className="w-full text-sm">
        <thead className={`border-b text-left text-[11px] uppercase tracking-wide ${hairline} ${muted}`}>
          <tr>
            <th scope="col" className="px-3 py-1.5 font-medium">Node</th>
            <th scope="col" className="px-2 py-1.5 font-medium">CPU</th>
            <th scope="col" className="px-2 py-1.5 font-medium">Memory</th>
            <th scope="col" className="px-2 py-1.5 font-medium">Load</th>
            <th scope="col" className="px-2 py-1.5 font-medium">Guests</th>
            <th scope="col" className="px-2 py-1.5 font-medium">HA (LRM)</th>
            <th scope="col" className="px-2 py-1.5 font-medium">Version</th>
            <th scope="col" className="px-2 py-1.5 font-medium">Uptime</th>
            <th scope="col" className="w-10 px-2 py-1.5"><span className="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          {o.nodes_table.map((n) => {
            const s = series[n.node] ?? []
            const online = n.status === 'online'
            return (
              <tr key={n.node} className={`border-b last:border-0 ${hairline}`} data-testid="cluster-node-row" data-node={n.node}>
                <td className="px-3 py-1.5">
                  <span className="flex items-center gap-2">
                    <Link to={`/nodes/${n.node}`} className={`font-mono text-[13px] font-semibold hover:underline ${focusRing} rounded`}>{n.node}</Link>
                    <StatusBadge status={online ? 'running' : 'stopped'} label={online ? 'Online' : 'Offline'} />
                    {o.ha_master === n.node && <span className={`text-[11px] ${muted}`}>HA master</span>}
                  </span>
                </td>
                <td className="px-2 py-1.5"><span className="flex items-center gap-2"><span className="w-12 font-mono tabular-nums">{pct1(n.cpu)}</span><Spark points={s.map((p) => p.cpu)} className="h-5 w-20" label={`${n.node} CPU, last hour`} /><span className={`text-xs ${muted}`}>{n.maxcpu} cores</span></span></td>
                <td className="px-2 py-1.5"><span className="flex items-center gap-2"><span className="w-12 font-mono tabular-nums">{formatPct(frac(n.mem, n.maxmem))}</span><Spark points={s.map((p) => p.mem)} max={1} tone="violet" className="h-5 w-20" label={`${n.node} memory, last hour`} /><span className={`text-xs ${muted}`}>{formatBytes(n.mem)} / {formatBytes(n.maxmem)}</span></span></td>
                <td className="px-2 py-1.5"><span className="flex items-center gap-2"><span className="w-10 font-mono tabular-nums">{n.loadavg?.[0] ?? '—'}</span><Spark points={s.map((p) => p.load)} tone="amber" className="h-5 w-16" label={`${n.node} load, last hour`} /></span></td>
                <td className="px-2 py-1.5 font-mono text-[13px] tabular-nums">{n.guests_running} of {n.guests_total}</td>
                <td className="px-2 py-1.5">{n.ha?.maintenance ? <span className="font-medium text-amber-800 dark:text-amber-300">maintenance</span> : (n.ha?.state ?? '—')}</td>
                <td className={`px-2 py-1.5 font-mono text-[13px] tabular-nums ${o.versions.mixed ? 'font-medium text-amber-800 dark:text-amber-300' : ''}`}>{n.version ?? '—'}</td>
                <td className={`px-2 py-1.5 ${muted}`}>{online ? formatDuration(n.uptime) : '—'}</td>
                <td className="px-2 py-1"><NodeMenu n={n} gate={gate} readOnly={readOnly} /></td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </section>
  )
}

// ---- the page ----

function BackupsPanel({ b, onClose }) {
  return (
    <SidePanel open title="Backups overview" subtitle={b.known ? `Guests without a backup in the last ${b.hours} hours` : (b.why ?? 'No backup storage could be read')} onClose={onClose} testid="backups-panel">
      {!b.known ? <p className="text-sm" data-testid="backups-unknown">{b.why ?? 'No backup storage could be read'}</p> : b.count === 0 ? <p className="text-sm">Every guest has a backup from the last {b.hours} hours.</p> : (
        <ul className="divide-y divide-slate-200 text-sm dark:divide-white/10">
          {b.stale.map((g) => (
            <li key={g.vmid} className="flex items-center gap-2 py-1.5">
              <Link to={`/guests/${g.vmid}/backups`} className={`font-medium hover:underline ${focusRing} rounded`}>{g.name}</Link>
              <span className={`font-mono text-xs ${muted}`}>{g.vmid} · {g.node}</span>
              <span className={`ml-auto text-xs ${muted}`}>{g.last ? `last ${formatTimestamp(g.last)}` : 'never'}</span>
            </li>
          ))}
        </ul>
      )}
    </SidePanel>
  )
}

export default function ClusterView() {
  const cid = currentCluster()
  const ov = usePolling(() => getClusterOverview(), [cid], REFRESH_MS)
  const hour = usePolling(() => getClusterRrd('hour'), [cid], IS_LIVE ? 60_000 : null)
  const { list } = useClusters()
  const reg = list.find((c) => c.id === cid)
  const gate = useWriteGate()
  const navigate = useNavigate()
  const [backups, setBackups] = useState(false)
  const o = ov.data
  // A cluster without an ops token says so on every change control (the API refuses them too).
  const readOnly = reg && reg.writes === false && reg.writes_reason?.startsWith('Read-only') ? reg.writes_reason : null
  const maintItems = useMemo(() => (o?.nodes_table ?? []).map((n) => ({
    id: `m-${n.node}`, label: n.node, icon: Wrench, testid: 'cluster-maint-node', data: { 'data-node': n.node },
    reason: n.status !== 'online' ? `${n.node} is offline` : n.ha?.maintenance ? 'Already in maintenance mode' : readOnly ?? (IS_LIVE ? null : 'Prototype data: there is no cluster to change') ?? (gate.allowed ? null : gate.reason),
    onSelect: () => navigate(`/nodes/${n.node}?do=maint-on`),
  })), [o, readOnly, gate.allowed, gate.reason, navigate])

  if (ov.error) return <PageError error={ov.error} />
  if (!o) return <Loading />
  const v = o.versions
  return (
    <div className="space-y-3" data-testid="cluster-view" data-cluster={cid}>
      <header className={`flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2.5 ${card}`} data-testid="cluster-header">
        <h1 className="text-xl font-semibold">{reg?.name ?? o.name}</h1>
        {reg?.site && <span className={`text-sm ${muted}`}>{reg.site}</span>}
        <span className={`inline-flex items-center gap-1 text-sm font-medium ${o.quorate ? 'text-emerald-700 dark:text-emerald-300' : 'text-rose-700 dark:text-rose-300'}`} data-testid="cluster-quorum">
          <ShieldCheck aria-hidden="true" className="h-4 w-4" />{o.quorate ? 'Quorate' : 'No quorum'}
        </span>
        <span className={`text-sm ${v.mixed ? 'font-medium text-amber-800 dark:text-amber-300' : ''}`} data-testid="cluster-versions">
          {v.mixed && <AlertTriangle aria-hidden="true" className="mr-1 inline h-4 w-4" />}
          Proxmox VE {v.distinct.join(', ') || 'unknown'}{v.mixed ? ' (mixed versions)' : ''}
        </span>
        <span className="text-sm" data-testid="cluster-crs">CRS <span className="font-medium">{o.crs?.mode ?? 'unknown'}</span></span>
        <span className="text-sm" data-testid="cluster-ha-master">HA master <span className="font-mono font-medium">{o.ha_master ?? 'none'}</span></span>
        {o.name && reg?.name && o.name !== reg.name && <span className={`text-xs ${muted}`}>Proxmox name {o.name}</span>}
        {readOnly && <span className="rounded-full bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-900 ring-1 ring-inset ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30" data-testid="cluster-readonly">{readOnly}</span>}
        <span className="ml-auto flex items-center gap-2">
          <a href="#balance" className={`rounded-full ${focusRing}`} aria-label={`${gradeText(o.balance).visible}: go to the Balance panel`}><GradeChip balance={o.balance} testid="header-grade" /></a>
          <Menu label="Cluster" icon={Server} testid="menu-cluster" align="right" width="w-72" inline entries={[
            { group: 'Maintenance on a node…', testid: 'cluster-maint-group', items: maintItems },
            { separator: true },
            { id: 'ha', label: 'Open HA', icon: ShieldCheck, testid: 'cluster-open-ha', onSelect: () => navigate('/ha') },
            { id: 'activity', label: 'Open Activity', icon: ActivityIcon, testid: 'cluster-open-activity', onSelect: () => navigate('/activity') },
            { id: 'backups', label: 'Backups overview', icon: Database, testid: 'cluster-backups', sub: o.backups.known ? `${o.backups.count} without a backup in ${o.backups.hours} h` : 'unknown: needs the ops token', onSelect: () => setBackups(true) },
          ]} />
        </span>
      </header>
      <Aggregates o={o} hour={hour.data} />
      <div className="grid grid-cols-[minmax(0,1fr)] gap-3 xl:grid-cols-[minmax(0,1fr)_minmax(0,30rem)]">
        <div className="min-w-0 space-y-3">
          <ClusterCharts cid={cid} />
          <NodesTable o={o} hour={hour.data} gate={gate} readOnly={readOnly} />
          {/* TIER-01: under the nodes, where the 1920×1080 layout has room */}
          <HeldPanel gate={gate} readOnly={readOnly ?? (IS_LIVE ? null : 'Prototype data: there is no cluster to change')} />
        </div>
        <div className="min-w-0 space-y-3">
          {/* N1-01 B: the monitoring's failover alerts, one line each (not part of the Balance panel) */}
          {o.n1_alerts?.lines?.length > 0 && <section aria-label="Failover alerts" className={`px-3 py-2 ${card}`}><N1Alerts n1={o.n1_alerts} /></section>}
          <BalancePanel b={o.balance} readOnly={readOnly ?? (IS_LIVE ? null : 'Prototype data: there is no cluster to change')} />
        </div>
      </div>
      <p className={`flex items-center gap-1.5 text-xs ${muted}`} data-testid="cluster-asof">
        <span className={`h-2 w-2 rounded-full ${GRADE_DOT[o.balance.colour] ?? GRADE_DOT.neutral}`} aria-hidden="true" />
        As of {formatTimestamp(o.at)}{o.stale ? ' (stale: the last good answer)' : ''}
      </p>
      {backups && <BackupsPanel b={o.backups} onClose={() => setBackups(false)} />}
    </div>
  )
}

