// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { buildHealth } from './fleetHealth'
import {
  RULES, avgLast, guestCpuState, guestMemoryState, hasPressure, maxOf, nodeCpuState, nodeMemoryState, storageState, worstState,
} from './health'

const GiB = 2 ** 30
/** 60 one-minute points; `f(i)` gives the fields for point i (0 = oldest, 59 = newest). */
const series = (f) => Array.from({ length: 60 }, (_, i) => ({ time: 1791190800 + i * 60, pressurecpusome: 0, pressurememorysome: 0, pressurememoryfull: 0, pressureiosome: 0, cpu: 0.02, iowait: 0, ...f(i) }))
const last = (n, v, base = 0) => (i) => (i >= 60 - n ? v : base)
const mem = (rrd, extra = {}) => guestMemoryState({ running: true, mem: 11 * GiB, maxmem: 12 * GiB, rrd, ballooninfo: { actual: 12 * GiB, max_mem: 12 * GiB }, ...extra })
const cpu = (rrd) => guestCpuState({ running: true, rrd, maxcpu: 4 })
const node = (rrd, o = {}) => nodeMemoryState({ total: 100 * GiB, available: 50 * GiB, swapUsed: 0, swapTotal: 8 * GiB, rrd, ...o })
const ncpu = (rrd, o = {}) => nodeCpuState({ rrd, load15: 1, cores: 20, ...o })

describe('series helpers', () => {
  it('average the last n points that have a value, max over the hour', () => {
    const r = series((i) => ({ cpu: i === 59 ? null : i / 100 }))
    expect(avgLast(r, 'cpu', 2)).toBeCloseTo((57 + 58) / 200)
    expect(maxOf(r, 'cpu')).toBeCloseTo(0.58)
    expect(hasPressure(r, 'memory')).toBe(true)
    expect(hasPressure([{ cpu: 0.1 }], 'memory')).toBe(false)
  })
  it('worst state', () => {
    expect(worstState(['normal', 'unknown', 'watch'])).toBe('watch')
    expect(worstState(['normal', 'act', 'watch'])).toBe('act')
    expect(worstState([])).toBe('normal')
  })
})

describe('guest memory', () => {
  it('high usage with no pressure is Normal, and says why', () => {
    const r = mem(series(() => ({})), { mem: 0.938 * 12 * GiB })
    expect(r.state).toBe('normal')
    expect(r.text).toBe('Memory 93.8% used (11.3 GiB of 12.0 GiB). Normal: no memory pressure in the last hour. Linux uses spare RAM as cache, so high usage alone is fine.')
  })
  it('PSI full avg 10 min: Act at 1, Normal just below', () => {
    expect(mem(series(last(10, { pressurememoryfull: 1 }))).state).toBe('act')
    expect(mem(series(last(10, { pressurememoryfull: 0.99 }))).state).toBe('normal')
  })
  it('PSI some avg 10 min: Act at 10, Watch at 1, Normal below 1', () => {
    expect(mem(series(last(10, { pressurememorysome: 10 }))).state).toBe('act')
    expect(mem(series(last(10, { pressurememorysome: 9.99 }))).state).toBe('watch')
    expect(mem(series(last(10, { pressurememorysome: 1 }))).state).toBe('watch')
    expect(mem(series(last(10, { pressurememorysome: 0.99 }))).state).toBe('normal')
  })
  it('1-hour peak of PSI some: Watch at 5, Normal below', () => {
    expect(mem(series((i) => ({ pressurememorysome: i === 10 ? 5 : 0 }))).state).toBe('watch')
    expect(mem(series((i) => ({ pressurememorysome: i === 10 ? 4.99 : 0 }))).state).toBe('normal')
  })
  it('balloon below max: Watch with the reason', () => {
    const r = mem(series(() => ({})), { ballooninfo: { actual: 8 * GiB, max_mem: 12 * GiB } })
    expect(r.state).toBe('watch')
    expect(r.text).toMatch(/^Memory: Watch\. Balloon 8\.0 GiB of 12\.0 GiB: the host is reclaiming memory\./)
  })
  it('no PSI: usage-only bands at 95 / 98, hatched', () => {
    const at = (f) => guestMemoryState({ running: true, mem: f * 100, maxmem: 100, rrd: [] })
    expect([at(0.949).state, at(0.95).state, at(0.979).state, at(0.98).state]).toEqual(['unknown', 'watch', 'watch', 'act'])
    expect(at(0.5).hatched).toBe(true)
    expect(at(0.5).text).toContain('No pressure data; colour from usage only')
  })
  it('stopped: unknown, no value', () => {
    expect(guestMemoryState({ running: false })).toMatchObject({ state: 'unknown', value: null, hatched: true })
  })
})

describe('guest CPU', () => {
  it('bar is the 15-minute average, not the last value', () => {
    const r = cpu(series(last(15, { cpu: 0.5 }, 0.01)))
    expect(r.value).toBeCloseTo(0.5)
  })
  it('one 1-minute spike at 100 % stays Normal', () => {
    expect(cpu(series((i) => ({ cpu: i === 59 ? 1 : 0.02 }))).state).toBe('normal')
    expect(cpu(series((i) => ({ cpu: i === 30 ? 1 : 0.02 }))).state).toBe('normal')
  })
  it('usage avg 15 min: Act at 95 %, Watch at 80 %', () => {
    expect(cpu(series(last(15, { cpu: 0.95 }))).state).toBe('act')
    expect(cpu(series(last(15, { cpu: 0.949 }))).state).toBe('watch')
    expect(cpu(series(last(15, { cpu: 0.8 }))).state).toBe('watch')
    expect(cpu(series(last(15, { cpu: 0.799 }))).state).toBe('normal')
  })
  it('PSI some avg 10 min: Act at 20, Watch at 5', () => {
    const act = cpu(series(last(10, { pressurecpusome: 23 })))
    expect(act.state).toBe('act')
    expect(act.text).toMatch(/^CPU: Act\. Waiting for CPU 23% of the last 10 min \(PSI some\)\./)
    expect(cpu(series(last(10, { pressurecpusome: 19.9 }))).state).toBe('watch')
    expect(cpu(series(last(10, { pressurecpusome: 5 }))).state).toBe('watch')
    expect(cpu(series(last(10, { pressurecpusome: 4.9 }))).state).toBe('normal')
  })
  it('no PSI: usage-only', () => {
    expect(guestCpuState({ running: true, cpu: 0.97, maxcpu: 2 })).toMatchObject({ state: 'watch', hatched: true })
  })
})

describe('node memory', () => {
  it('available: Act below 10 %, Watch below 20 %', () => {
    expect(node(series(() => ({})), { available: 9.9 * GiB }).state).toBe('act')
    expect(node(series(() => ({})), { available: 10 * GiB }).state).toBe('watch')
    expect(node(series(() => ({})), { available: 19.9 * GiB }).state).toBe('watch')
    expect(node(series(() => ({})), { available: 20 * GiB }).state).toBe('normal')
  })
  it('bar is (total - available) / total, not used', () => {
    expect(node(series(() => ({})), { available: 30 * GiB }).value).toBeCloseTo(0.7)
  })
  it('swap over 25 %: Watch; PSI rules', () => {
    expect(node(series(() => ({})), { swapUsed: 2.01 * GiB }).state).toBe('watch')
    expect(node(series(() => ({})), { swapUsed: 2 * GiB }).state).toBe('normal')
    expect(node(series(last(10, { pressurememoryfull: 1 }))).state).toBe('act')
    expect(node(series(last(10, { pressurememorysome: 10 }))).state).toBe('act')
    expect(node(series(last(10, { pressurememorysome: 1 }))).state).toBe('watch')
  })
})

describe('node CPU', () => {
  it('load per core: Act at 1.2, Watch at 0.8', () => {
    expect(ncpu(series(() => ({})), { load15: 24 }).state).toBe('act')
    expect(ncpu(series(() => ({})), { load15: 23.9 }).state).toBe('watch')
    expect(ncpu(series(() => ({})), { load15: 16 }).state).toBe('watch')
    expect(ncpu(series(() => ({})), { load15: 15.9 }).state).toBe('normal')
  })
  it('PSI some and iowait (a fraction) over 10 min', () => {
    expect(ncpu(series(last(10, { pressurecpusome: 20 }))).state).toBe('act')
    expect(ncpu(series(last(10, { pressurecpusome: 5 }))).state).toBe('watch')
    expect(ncpu(series(last(10, { iowait: 0.25 }))).state).toBe('act')
    expect(ncpu(series(last(10, { iowait: 0.1 }))).state).toBe('watch')
    expect(ncpu(series(last(10, { iowait: 0.099 }))).state).toBe('normal')
  })
})

describe('storage', () => {
  it('capacity bands at 80 / 90', () => {
    expect([0.799, 0.8, 0.899, 0.9].map((f) => storageState({ used: f * 1000, total: 1000 }).state)).toEqual(['normal', 'watch', 'watch', 'act'])
    expect(storageState({ used: 0, total: 0 }).state).toBe('unknown')
  })
})

describe('the 10:00 example data', () => {
  const cap = JSON.parse(readFileSync(new URL('../../fixtures/acme-lab/metrics.json', import.meta.url)))
  const old = JSON.parse(readFileSync(new URL('../../fixtures/acme-lab/cluster_resources.json', import.meta.url)))
  const guests = old.filter((r) => r.type === 'qemu' || r.type === 'lxc')
  const nodes = old.filter((r) => r.type === 'node')
  const live = { guests: cap.guests, nodes: cap.nodes, resources: cap.cluster_resources }
  const h = buildHealth({ guests, nodes, live })

  it('all 26 running guests are Normal for CPU and memory', () => {
    const running = guests.filter((g) => g.status === 'running')
    expect(running).toHaveLength(26)
    for (const g of running) {
      const x = h.byGuest.get(g.vmid)
      expect([g.name, x.mem.state, x.cpu.state, x.mem.hatched]).toEqual([g.name, 'normal', 'normal', false])
    }
    expect(h.byGuest.get(218).mem.text).toMatch(/^Memory 91\.2% used \(65\.7 GiB of 72\.0 GiB\)\. Normal: no memory pressure/)
  })
  it('spikes in the example data stay Normal (jobs1 41 %, build1 55 %)', () => {
    expect(maxOf(cap.guests[242].rrd_hour, 'cpu')).toBeGreaterThan(0.4)
    expect(maxOf(cap.guests[281].rrd_hour, 'cpu')).toBeGreaterThan(0.54)
    expect([h.byGuest.get(242).cpu.state, h.byGuest.get(281).cpu.state]).toEqual(['normal', 'normal'])
  })
  it('templates have no live data: unknown, hatched', () => {
    expect(h.byGuest.get(901).mem).toMatchObject({ state: 'unknown', hatched: true })
  })
  it('node1 and node5 are Watch for memory with the reasons; the others Normal', () => {
    const st = (n) => h.byNode.get(n).mem
    expect(['node1', 'node2', 'node3', 'node4', 'node5'].map((n) => st(n).state)).toEqual(['watch', 'normal', 'normal', 'normal', 'watch'])
    expect(st('node5').reasons).toEqual(['Swap 6.5 GiB of 16.0 GiB in use, but 54% memory available and no memory pressure. Likely pages swapped out earlier and never needed back.'])
    expect(st('node1').reasons[0]).toMatch(/^Only 18% of memory available \(22\.4 GiB of 128\.0 GiB\), no memory pressure yet\.$/)
    expect(['node1', 'node2', 'node3', 'node4', 'node5'].map((n) => h.byNode.get(n).cpu.state)).toEqual(['normal', 'normal', 'normal', 'normal', 'normal'])
    expect(h.cluster.mem.state).toBe('watch')
    expect(h.cluster.mem.flagged).toBe('node1: Watch, node5: Watch')
  })
  it('no-pressure thresholds', () => {
    expect(RULES.unknown).toEqual({ watch: 0.95, act: 0.98 })
  })
})
