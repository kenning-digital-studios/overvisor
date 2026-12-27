// SPDX-License-Identifier: AGPL-3.0-or-later
// Health standard (SCR-03): bar LENGTH shows utilisation, bar COLOUR shows whether it needs attention.
//
// Four states, the same everywhere in the app:
//   normal  - working as intended, however full it looks
//   watch   - worth a look today; nothing is suffering yet, or only a little
//   act     - something is waiting on this resource now
//   unknown - no pressure data; drawn hatched, and coloured from utilisation only (high bands below)
//
// Units. PSI (pressure stall information) values are PERCENT of wall time stalled, 0-100. Proxmox stores the
// kernel's avg10 figure from /proc/pressure/* (nodes) or the guest cgroup's *.pressure file unchanged
// (pve-common PVE/ProcFSTools.pm parse_pressure; pve-manager PVE/Service/pvestatd.pm). So 2.35 = 2.35 %.
// Node `iowait` in the RRD is a FRACTION (0-1), as is `cpu`.
//
// Windows, not instants: every rule reads the RRD "hour" series (one point per minute). "avg 10 min" is the
// mean of the last 10 points that have a value; "1-hour max" is the largest point in the series. A single
// one-minute spike therefore never changes a state on its own.
//
// These are starting values; tune them here and every bar and tooltip follows.
import { formatBytes } from './format'

export const RULES = {
  window: {
    pressure: 10, // minutes averaged for PSI and iowait rules
    cpu: 15, // minutes averaged for the CPU bar and CPU usage rules
  },
  guestMemory: {
    actFullAvg10: 1, // Act: PSI memory FULL avg 10 min >= 1 % (all tasks stalled on memory)
    actSomeAvg10: 10, // Act: PSI memory SOME avg 10 min >= 10 %
    watchSomeAvg10: 1, // Watch: PSI memory SOME avg 10 min >= 1 %
    watchSomeMax1h: 5, // Watch: PSI memory SOME peaked >= 5 % in the last hour
    // Watch: balloon below its maximum (ballooninfo.actual < max_mem), the host is reclaiming memory
  },
  guestCpu: {
    actPsiSomeAvg10: 20, // Act: PSI CPU SOME avg 10 min >= 20 %
    actUsage15: 0.95, // Act: CPU avg 15 min >= 95 % of the guest's vCPUs
    watchPsiSomeAvg10: 5, // Watch: PSI CPU SOME avg 10 min >= 5 %
    watchUsage15: 0.8, // Watch: CPU avg 15 min >= 80 %
  },
  nodeMemory: {
    actAvailable: 0.1, // Act: available < 10 % of total
    actFullAvg10: 1, // Act: PSI memory FULL avg 10 min >= 1 %
    actSomeAvg10: 10, // Act: PSI memory SOME avg 10 min >= 10 %
    watchAvailable: 0.2, // Watch: available < 20 % of total
    watchSwap: 0.25, // Watch: swap used > 25 % of swap total
    watchSomeAvg10: 1, // Watch: PSI memory SOME avg 10 min >= 1 %
  },
  nodeCpu: {
    actLoadPerCore: 1.2, // Act: 15-min load average / cores >= 1.2
    actPsiSomeAvg10: 20, // Act: PSI CPU SOME avg 10 min >= 20 %
    actIowait10: 0.25, // Act: iowait avg 10 min >= 25 %
    watchLoadPerCore: 0.8, // Watch: load per core >= 0.8
    watchPsiSomeAvg10: 5, // Watch: PSI CPU SOME avg 10 min >= 5 %
    watchIowait10: 0.1, // Watch: iowait avg 10 min >= 10 %
  },
  // No pressure data: colour from utilisation only, with deliberately high bands.
  unknown: { watch: 0.95, act: 0.98 },
  // Storage keeps capacity bands: fullness is the real signal for disks.
  storage: { watch: 0.8, act: 0.9 },
}

export const STATE_LABEL = { normal: 'Normal', watch: 'Watch', act: 'Act', unknown: 'Unknown' }
const RANK = { normal: 0, unknown: 1, watch: 2, act: 3 }

/** The most serious of several states (act > watch > unknown > normal). */
export const worstState = (states) => states.reduce((w, s) => (RANK[s] > RANK[w] ? s : w), 'normal')

/** True when a state should be acted on or watched. */
export const needsAttention = (r) => !!r && (r.state === 'watch' || r.state === 'act')

// ---- series helpers --------------------------------------------------------------------------------------

const values = (rrd, key) => (rrd ?? []).map((p) => p?.[key]).filter((v) => Number.isFinite(v))

/**
 * Mean of the last n points that have a value; null when there are none. Rounded to 9 decimals so a band edge
 * means what it says (fifteen points of 0.95 average to 0.95, not 0.9499999999).
 */
export function avgLast(rrd, key, n) {
  const v = values(rrd, key).slice(-n)
  return v.length ? Math.round((v.reduce((a, b) => a + b, 0) / v.length) * 1e9) / 1e9 : null
}

/** Largest value in the series; null when there are none. */
export function maxOf(rrd, key) {
  const v = values(rrd, key)
  return v.length ? Math.max(...v) : null
}

/** Whether the series carries PSI for this resource ('memory' | 'cpu' | 'io'). */
export const hasPressure = (rrd, kind) => values(rrd, `pressure${kind}some`).length > 0

// ---- formatting ------------------------------------------------------------------------------------------

const pct1 = (f) => `${(f * 100).toFixed(1)}%` // fraction -> "93.8%"
const pct0 = (f) => `${Math.round(f * 100)}%` // fraction -> "52%"
const psi = (v) => `${Number(v).toFixed(v >= 10 ? 0 : v >= 1 ? 1 : 2)}%` // PSI percent -> "23%", "2.4%", "0.35%"

function result(state, value, reasons, text, extra = {}) {
  return { state, value, reasons, text, hatched: false, ...extra }
}

/** Shared "no pressure data" rule: usage-only colour, high bands, always hatched. */
function usageOnly(label, value, usageText) {
  const { watch, act } = RULES.unknown
  const state = value == null ? 'unknown' : value >= act ? 'act' : value >= watch ? 'watch' : 'unknown'
  const band = state === 'unknown' ? '' : ` ${STATE_LABEL[state]}: ${pct1(value)} is at or above ${pct0(state === 'act' ? act : watch)}.`
  const reasons = state === 'unknown' ? [] : [`${pct1(value)} used, at or above ${pct0(state === 'act' ? act : watch)} (usage-only rule)`]
  return result(state, value, reasons, `${usageText} No pressure data; colour from usage only (Watch from ${pct0(watch)}, Act from ${pct0(act)}).${band}`, { hatched: true, noPressure: true })
}

function compose(label, state, value, reasons, usageText, normalText) {
  if (state === 'normal') return result(state, value, reasons, `${usageText} ${normalText}`)
  return result(state, value, reasons, `${label}: ${STATE_LABEL[state]}. ${reasons.join(' ')} ${usageText}`)
}

// ---- guest memory ----------------------------------------------------------------------------------------

/**
 * @param {{ running: boolean, mem?: number, maxmem?: number, rrd?: object[], ballooninfo?: { actual?: number, max_mem?: number } }} g
 */
export function guestMemoryState({ running, mem, maxmem, rrd, ballooninfo }) {
  if (!running) return result('unknown', null, [], 'Memory: not running, so no usage or pressure.', { hatched: true, noPressure: true })
  const value = maxmem ? mem / maxmem : null
  const usageText = value == null ? '' : `Memory ${pct1(value)} used (${formatBytes(mem)} of ${formatBytes(maxmem)}).`
  if (!hasPressure(rrd, 'memory')) return usageOnly('Memory', value, usageText)
  const R = RULES.guestMemory
  const n = RULES.window.pressure
  const full10 = avgLast(rrd, 'pressurememoryfull', n) ?? 0
  const some10 = avgLast(rrd, 'pressurememorysome', n) ?? 0
  const someMax = maxOf(rrd, 'pressurememorysome') ?? 0
  const act = []
  const watch = []
  if (full10 >= R.actFullAvg10) act.push(`All tasks stalled on memory ${psi(full10)} of the last ${n} min (PSI full).`)
  if (some10 >= R.actSomeAvg10) act.push(`Waiting for memory ${psi(some10)} of the last ${n} min (PSI some).`)
  if (some10 >= R.watchSomeAvg10 && some10 < R.actSomeAvg10) watch.push(`Waiting for memory ${psi(some10)} of the last ${n} min (PSI some).`)
  if (someMax >= R.watchSomeMax1h) watch.push(`Memory pressure peaked at ${psi(someMax)} in the last hour (PSI some).`)
  const bi = ballooninfo ?? {}
  if (Number.isFinite(bi.actual) && Number.isFinite(bi.max_mem) && bi.actual < bi.max_mem) {
    watch.push(`Balloon ${formatBytes(bi.actual)} of ${formatBytes(bi.max_mem)}: the host is reclaiming memory.`)
  }
  const state = act.length ? 'act' : watch.length ? 'watch' : 'normal'
  const calm = someMax > 0 ? `Normal: memory pressure stayed low (peak ${psi(someMax)} in the last hour).` : 'Normal: no memory pressure in the last hour.'
  return compose('Memory', state, value, [...act, ...watch], usageText, `${calm} Linux uses spare RAM as cache, so high usage alone is fine.`)
}

// ---- guest CPU -------------------------------------------------------------------------------------------

/** @param {{ running: boolean, rrd?: object[], cpu?: number, maxcpu?: number, container?: boolean }} g */
export function guestCpuState({ running, rrd, cpu, maxcpu, container = false }) {
  if (!running) return result('unknown', null, [], 'CPU: not running.', { hatched: true, noPressure: true })
  const W = RULES.window
  const avg = avgLast(rrd, 'cpu', W.cpu)
  const value = avg ?? (Number.isFinite(cpu) ? cpu : null)
  const peak = maxOf(rrd, 'cpu')
  const of = maxcpu ? ` of ${maxcpu} ${!container ? 'vCPU' : maxcpu === 1 ? 'core' : 'cores'}` : ''
  const usageText = value == null ? '' : avg != null
    ? `CPU ${pct1(value)} average over ${W.cpu} min${of}${peak != null ? ` (peak ${pct1(peak)} in the last hour)` : ''}.`
    : `CPU ${pct1(value)}${of} (instant value; no history).`
  if (!hasPressure(rrd, 'cpu')) return usageOnly('CPU', value, usageText)
  const R = RULES.guestCpu
  const some10 = avgLast(rrd, 'pressurecpusome', W.pressure) ?? 0
  const act = []
  const watch = []
  if (some10 >= R.actPsiSomeAvg10) act.push(`Waiting for CPU ${psi(some10)} of the last ${W.pressure} min (PSI some).`)
  else if (some10 >= R.watchPsiSomeAvg10) watch.push(`Waiting for CPU ${psi(some10)} of the last ${W.pressure} min (PSI some).`)
  if (value >= R.actUsage15) act.push(`Busy ${pct1(value)} on average over ${W.cpu} min.`)
  else if (value >= R.watchUsage15) watch.push(`Busy ${pct1(value)} on average over ${W.cpu} min.`)
  const state = act.length ? 'act' : watch.length ? 'watch' : 'normal'
  const calm = maxOf(rrd, 'pressurecpusome') > 0 ? 'Normal: CPU pressure stayed low.' : 'Normal: no CPU pressure in the last hour.'
  return compose('CPU', state, value, [...act, ...watch], usageText, `${calm} Short spikes do not change the colour.`)
}

// ---- node memory -----------------------------------------------------------------------------------------

/** @param {{ total: number, available: number, swapUsed?: number, swapTotal?: number, rrd?: object[] }} n */
export function nodeMemoryState({ total, available, swapUsed, swapTotal, rrd }) {
  if (!total || !Number.isFinite(available)) return result('unknown', null, [], 'Memory: no figures.', { hatched: true, noPressure: true })
  const value = (total - available) / total
  const availFrac = available / total
  const usageText = `Memory ${pct1(value)} in use (${formatBytes(total - available)} of ${formatBytes(total)}; ${formatBytes(available)} available).`
  if (!hasPressure(rrd, 'memory')) return usageOnly('Memory', value, usageText)
  const R = RULES.nodeMemory
  const n = RULES.window.pressure
  const full10 = avgLast(rrd, 'pressurememoryfull', n) ?? 0
  const some10 = avgLast(rrd, 'pressurememorysome', n) ?? 0
  const quiet = some10 < R.watchSomeAvg10 && (maxOf(rrd, 'pressurememorysome') ?? 0) === 0
  const act = []
  const watch = []
  if (availFrac < R.actAvailable) act.push(`Only ${pct0(availFrac)} of memory available (${formatBytes(available)} of ${formatBytes(total)}).`)
  else if (availFrac < R.watchAvailable) watch.push(`Only ${pct0(availFrac)} of memory available (${formatBytes(available)} of ${formatBytes(total)})${quiet ? ', no memory pressure yet' : ''}.`)
  if (full10 >= R.actFullAvg10) act.push(`All tasks stalled on memory ${psi(full10)} of the last ${n} min (PSI full).`)
  if (some10 >= R.actSomeAvg10) act.push(`Waiting for memory ${psi(some10)} of the last ${n} min (PSI some).`)
  else if (some10 >= R.watchSomeAvg10) watch.push(`Waiting for memory ${psi(some10)} of the last ${n} min (PSI some).`)
  if (swapTotal && swapUsed / swapTotal > R.watchSwap) {
    const why = availFrac >= R.watchAvailable && quiet
      ? `, but ${pct0(availFrac)} memory available and no memory pressure. Likely pages swapped out earlier and never needed back.`
      : '.'
    watch.push(`Swap ${formatBytes(swapUsed)} of ${formatBytes(swapTotal)} in use${why}`)
  }
  const state = act.length ? 'act' : watch.length ? 'watch' : 'normal'
  return compose('Memory', state, value, [...act, ...watch], usageText, 'Normal: enough memory available, little swap in use and no memory pressure.')
}

// ---- node CPU --------------------------------------------------------------------------------------------

/** @param {{ rrd?: object[], cpu?: number, load15?: number, cores?: number }} n */
export function nodeCpuState({ rrd, cpu, load15, cores }) {
  const W = RULES.window
  const avg = avgLast(rrd, 'cpu', W.cpu)
  const value = avg ?? (Number.isFinite(cpu) ? cpu : null)
  const lpc = Number.isFinite(load15) && cores ? load15 / cores : null
  const iowait = avgLast(rrd, 'iowait', W.pressure)
  const usageText = [
    value == null ? null : `CPU ${pct1(value)} average over ${W.cpu} min.`,
    lpc == null ? null : `Load ${load15.toFixed(2)} on ${cores} cores (${lpc.toFixed(2)} per core).`,
    iowait == null ? null : `IO wait ${pct1(iowait)}.`,
  ].filter(Boolean).join(' ')
  if (!hasPressure(rrd, 'cpu')) return usageOnly('CPU', value, usageText)
  const R = RULES.nodeCpu
  const some10 = avgLast(rrd, 'pressurecpusome', W.pressure) ?? 0
  const act = []
  const watch = []
  if (lpc != null && lpc >= R.actLoadPerCore) act.push(`Load ${lpc.toFixed(2)} per core over 15 min.`)
  else if (lpc != null && lpc >= R.watchLoadPerCore) watch.push(`Load ${lpc.toFixed(2)} per core over 15 min.`)
  if (some10 >= R.actPsiSomeAvg10) act.push(`Waiting for CPU ${psi(some10)} of the last ${W.pressure} min (PSI some).`)
  else if (some10 >= R.watchPsiSomeAvg10) watch.push(`Waiting for CPU ${psi(some10)} of the last ${W.pressure} min (PSI some).`)
  if (iowait != null && iowait >= R.actIowait10) act.push(`IO wait ${pct1(iowait)} over the last ${W.pressure} min.`)
  else if (iowait != null && iowait >= R.watchIowait10) watch.push(`IO wait ${pct1(iowait)} over the last ${W.pressure} min.`)
  const state = act.length ? 'act' : watch.length ? 'watch' : 'normal'
  return compose('CPU', state, value, [...act, ...watch], usageText, 'Normal: load, CPU pressure and IO wait are low.')
}

// ---- storage ---------------------------------------------------------------------------------------------

/** Capacity bands; fullness is the signal for disks. @param {{ used: number, total: number }} s */
export function storageState({ used, total }) {
  if (!total || !Number.isFinite(used)) return result('unknown', null, [], 'No capacity reported.', { hatched: true })
  const value = used / total
  const R = RULES.storage
  const state = value >= R.act ? 'act' : value >= R.watch ? 'watch' : 'normal'
  const reasons = state === 'normal' ? [] : [`${pct1(value)} full, at or above ${pct0(state === 'act' ? R.act : R.watch)}.`]
  const usageText = `${pct1(value)} full (${formatBytes(used)} of ${formatBytes(total)}).`
  return state === 'normal'
    ? result(state, value, reasons, `${usageText} Normal: below ${pct0(R.watch)} (Watch from ${pct0(R.watch)}, Act from ${pct0(R.act)}).`)
    : result(state, value, reasons, `Storage: ${STATE_LABEL[state]}. ${reasons[0]} ${usageText}`)
}
