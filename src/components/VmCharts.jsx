// SPDX-License-Identifier: AGPL-3.0-or-later
import { ChevronDown } from 'lucide-react'
import { useState } from 'react'
import { Area, AreaChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip as RTooltip, XAxis, YAxis } from 'recharts'
import { formatBytes, formatRate } from '../lib/format'
import { formatClock, formatTimestamp } from '../lib/time'
import { CHART, COLORS } from '../lib/brand'
import { useIsDark } from '../lib/theme'
import { NotInData, card, ease, focusRing, muted } from './ui'

const AXIS = { fontSize: 12, fill: 'currentColor' }

function ChartCard({ title, children, testid, wide, footer, compact }) {
  return (
    <section className={`min-w-0 ${compact ? 'px-3 pb-2 pt-2.5' : 'p-4'} ${card} ${wide ? 'md:col-span-2' : ''}`} aria-label={`${title} chart`} data-testid={testid}>
      <h3 className={`${compact ? 'mb-1 text-xs' : 'mb-2 text-sm'} font-semibold`}>{title}</h3>
      <div className={`${compact ? 'h-28' : 'h-48'} min-w-0 ${muted}`}>{children}</div>
      {footer}
    </section>
  )
}

/**
 * UI-02: pressure (PSI) as one line ("No stalls in the last hour") that expands into its chart on click.
 * `chart` is the pressure ChartCard; `line` the status sentence (or null when there is no PSI data).
 */
function PressureLine({ line, chart, subject }) {
  const [open, setOpen] = useState(false)
  return (
    <div className="md:col-span-2" data-testid="pressure-line">
      <button type="button" aria-expanded={open} onClick={() => setOpen((o) => !o)} data-testid="pressure-toggle"
        className={`flex w-full items-center gap-2 rounded-lg px-3 py-1.5 text-left text-xs ring-1 ring-inset ring-slate-200 hover:bg-slate-50 dark:ring-white/[0.08] dark:hover:bg-white/[0.03] ${ease} ${focusRing}`}>
        <span className="font-semibold">Pressure</span>
        <span className={`min-w-0 flex-1 truncate ${muted}`}>{line ?? `No pressure data for this ${subject}`}</span>
        <ChevronDown aria-hidden="true" className={`h-3.5 w-3.5 shrink-0 ${ease} ${open ? 'rotate-180' : ''}`} />
      </button>
      {open && <div className="mt-2">{chart}</div>}
    </div>
  )
}

const tooltipProps = {
  labelFormatter: (t) => formatTimestamp(t),
  contentStyle: { borderRadius: 8, fontSize: 12, background: COLORS.surface, border: '1px solid rgb(255 255 255 / 0.12)', color: 'rgb(241 245 249)' },
  itemStyle: { color: 'rgb(241 245 249)' },
  labelStyle: { color: 'rgb(203 213 225)' },
}

/**
 * CPU, memory, disk and network from the RRD series. 24 h and 7 d are not in the example data (a live cluster has them).
 * UI-06: `subject` is what the series are for, "guest" (the VM page), "container" or "node" (the node page).
 * `none`: what an empty chart says, where that is known.
 */
export default function VmCharts({ rrd, compact = false, subject = 'guest', none }) {
  const dark = useIsDark()
  if (!rrd || !rrd.length) {
    if (compact) {
      const fit = { className: 'min-h-0' }
      return (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {['CPU', 'Memory', 'Disk I/O', 'Network'].map((t) => (
            <ChartCard key={t} title={t} compact><NotInData {...fit}>{none}</NotInData></ChartCard>
          ))}
          <PressureLine subject={subject} line={none ?? null} chart={<ChartCard title="Pressure" compact><NotInData {...fit}>{none}</NotInData></ChartCard>} />
        </div>
      )
    }
    return (
      <div className="grid gap-4 md:grid-cols-2">
        {['CPU', 'Memory', 'Disk I/O', 'Network', 'Pressure'].map((t) => (
          <ChartCard key={t} title={t}><NotInData>{none}</NotInData></ChartCard>
        ))}
      </div>
    )
  }
  const P = CHART[dark ? 'dark' : 'light']
  const GRID = P.grid
  const data = rrd.filter((p) => p.time).map((p) => ({ ...p, cpuPct: p.cpu != null ? p.cpu * 100 : null }))
  const x = { dataKey: 'time', type: 'number', domain: ['dataMin', 'dataMax'], tickFormatter: formatClock, tick: AXIS, stroke: 'currentColor', minTickGap: 24, scale: 'time' }
  const last = data[data.length - 1]
  const hasPsi = data.some((p) => Number.isFinite(p.pressurecpusome) || Number.isFinite(p.pressurememorysome))
  const peakPsi = Math.max(0, ...data.flatMap((p) => [p.pressurecpusome, p.pressurememorysome, p.pressureiosome]).filter(Number.isFinite))
  return (
    <div className={`grid grid-cols-1 ${compact ? "gap-3" : "gap-4"} md:grid-cols-2`} data-testid="vm-charts">
      <ChartCard compact={compact} title={subject === 'node' ? `CPU (${last?.maxcpu ?? '?'} CPU${last?.maxcpu === 1 ? '' : 's'})` : subject === 'container' ? `CPU (${last?.maxcpu ?? '?'} core${last?.maxcpu === 1 ? '' : 's'})` : `CPU (${last?.maxcpu ?? '?'} vCPU)`} testid="chart-cpu">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
            <CartesianGrid stroke={GRID} vertical={false} />
            <XAxis {...x} />
            <YAxis tick={AXIS} stroke="currentColor" width={48} tickFormatter={(v) => `${v.toFixed(0)}%`} domain={[0, (max) => Math.max(5, Math.ceil(max))]} />
            <RTooltip {...tooltipProps} formatter={(v) => [`${Number(v).toFixed(2)}%`, 'CPU']} />
            <Area type="monotone" dataKey="cpuPct" name="CPU" stroke={P.a} fill={P.a} fillOpacity={P.fill} isAnimationActive={false} connectNulls />
          </AreaChart>
        </ResponsiveContainer>
      </ChartCard>
      <ChartCard compact={compact} title={`Memory (of ${formatBytes(last?.maxmem)})`} testid="chart-mem">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
            <CartesianGrid stroke={GRID} vertical={false} />
            <XAxis {...x} />
            <YAxis tick={AXIS} stroke="currentColor" width={72} tickFormatter={(v) => formatBytes(v)} domain={[0, last?.maxmem ?? 'auto']} />
            <RTooltip {...tooltipProps} formatter={(v) => [formatBytes(v), 'Used']} />
            <Area type="monotone" dataKey="mem" name="Used" stroke={P.b} fill={P.b} fillOpacity={P.fill} isAnimationActive={false} connectNulls />
          </AreaChart>
        </ResponsiveContainer>
      </ChartCard>
      <ChartCard compact={compact} title="Disk I/O" testid="chart-disk">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
            <CartesianGrid stroke={GRID} vertical={false} />
            <XAxis {...x} />
            <YAxis tick={AXIS} stroke="currentColor" width={92} tickFormatter={formatRate} />
            <RTooltip {...tooltipProps} formatter={(v, n) => [formatRate(v), n]} />
            <Legend wrapperStyle={{ fontSize: 12 }} />
            <Line type="monotone" dataKey="diskread" name="Read" stroke={P.a} dot={false} isAnimationActive={false} />
            <Line type="monotone" dataKey="diskwrite" name="Write" stroke={P.c} dot={false} isAnimationActive={false} strokeDasharray="4 2" />
          </LineChart>
        </ResponsiveContainer>
      </ChartCard>
      <ChartCard compact={compact} title="Network" testid="chart-net">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
            <CartesianGrid stroke={GRID} vertical={false} />
            <XAxis {...x} />
            <YAxis tick={AXIS} stroke="currentColor" width={92} tickFormatter={formatRate} />
            <RTooltip {...tooltipProps} formatter={(v, n) => [formatRate(v), n]} />
            <Legend wrapperStyle={{ fontSize: 12 }} />
            <Line type="monotone" dataKey="netin" name="In" stroke={P.d} dot={false} isAnimationActive={false} />
            <Line type="monotone" dataKey="netout" name="Out" stroke={P.b} dot={false} isAnimationActive={false} strokeDasharray="4 2" />
          </LineChart>
        </ResponsiveContainer>
      </ChartCard>
      {(() => {
        const calm = 'No stalls in the last hour: nothing waited for CPU, memory or IO.'
        const peak = `Highest: ${peakPsi.toFixed(2)}% of time stalled in one minute.`
        const chart = (
      <ChartCard compact={compact} title="Pressure (share of time stalled, PSI some)" testid="chart-pressure" wide
        footer={!hasPsi || compact ? null : peakPsi === 0
          ? <p className="mt-2 text-xs" data-testid="pressure-calm">{calm}</p>
          : <p className="mt-2 text-xs" data-testid="pressure-peak">{peak}</p>}>
        {hasPsi ? (
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={data} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
              <CartesianGrid stroke={GRID} vertical={false} />
              <XAxis {...x} />
              <YAxis tick={AXIS} stroke="currentColor" width={48} tickFormatter={(v) => `${v}%`} domain={[0, (max) => Math.max(5, Math.ceil(max))]} allowDecimals={false} />
              <RTooltip {...tooltipProps} formatter={(v, n) => [`${Number(v).toFixed(2)}%`, n]} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Line type="monotone" dataKey="pressurecpusome" name="CPU" stroke={P.a} dot={false} isAnimationActive={false} />
              <Line type="monotone" dataKey="pressurememorysome" name="Memory" stroke={P.b} dot={false} isAnimationActive={false} strokeDasharray="4 2" />
              <Line type="monotone" dataKey="pressureiosome" name="IO" stroke={P.c} dot={false} isAnimationActive={false} strokeDasharray="1 3" />
            </LineChart>
          </ResponsiveContainer>
        ) : <NotInData {...(subject === 'container' && compact ? { className: 'min-h-0' } : {})}>{`No pressure data for this ${subject}`}</NotInData>}
      </ChartCard>
        )
        if (!compact) return chart
        const line = !hasPsi ? null : peakPsi === 0 ? <span data-testid="pressure-calm">{calm}</span> : <span data-testid="pressure-peak">{peak}</span>
        return <PressureLine subject={subject} line={line} chart={chart} />
      })()}
    </div>
  )
}
