// SPDX-License-Identifier: AGPL-3.0-or-later
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { defaultColumnState, moveColumn, normalizeColumnState, placeColumn, setHidden, setWidth } from './columns'
import { formatBytes, formatDuration, formatPct } from './format'
import { placementViolations } from './placement'
import { buildStorageRows, filterRows, sortRows } from './storage'
import { formatClock, formatTimestamp } from './time'
import { actionStates, bindingReason, hostBindings, parseDisks } from './vm'

const FX = path.resolve('fixtures/acme-lab')
const fx = (n) => JSON.parse(fs.readFileSync(path.join(FX, `${n}.json`), 'utf8'))
const resources = fx('cluster_resources')
const rules = fx('ha_rules')
const storageCfg = fx('storage_cfg')
const NODES = ['node1', 'node2', 'node3', 'node4', 'node5']

describe('format', () => {
  it('uses binary units with one decimal', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(1023)).toBe('1023 B')
    expect(formatBytes(1024)).toBe('1.0 KiB')
    expect(formatBytes(107374182400)).toBe('100.0 GiB')
    expect(formatBytes(10737418000000)).toBe('9.8 TiB')
    expect(formatBytes(1024 ** 3 - 1)).toBe('1.0 GiB')
    expect(formatBytes(null)).toBe('—')
  })
  it('formats percent and duration', () => {
    expect(formatPct(0.18904)).toBe('18.9%')
    expect(formatDuration(131400)).toBe('1 d 12 h 30 m')
    expect(formatDuration(59)).toBe('0 m')
  })
})

describe('time (Etc/UTC)', () => {
  it('formats in the zone of site.json whatever the process timezone', () => {
    expect(formatTimestamp(1791187560)).toBe('2026-10-05 08:06 UTC')
    expect(formatClock(1791184020)).toBe('07:07')
    // Summer: a zone with daylight saving is in site.test.js
    expect(formatTimestamp(1782900000)).toBe('2026-07-01 10:00 UTC')
  })
})

describe('column state', () => {
  const defs = [
    { id: 'name', label: 'Name', width: 200, pinned: true, max: 480 },
    { id: 'a', label: 'A', width: 100 },
    { id: 'b', label: 'B', width: 100 },
    { id: 'c', label: 'C', width: 100 },
  ]
  it('round-trips and survives garbage', () => {
    const s = setWidth(setHidden(moveColumn(defaultColumnState(defs), defs, 'c', -1), defs, 'a', true), defs, 'b', 333)
    expect(normalizeColumnState(JSON.parse(JSON.stringify(s)), defs)).toEqual(s)
    expect(normalizeColumnState('nope', defs)).toEqual(defaultColumnState(defs))
    expect(normalizeColumnState({ version: 99 }, defs)).toEqual(defaultColumnState(defs))
  })
  it('never loses a column', () => {
    const s = normalizeColumnState({ version: 1, order: ['b', 'zzz', 'b'], hidden: ['name', 'zzz'], widths: { a: -5, name: 99999 } }, defs)
    expect(s.order).toEqual(['name', 'a', 'b', 'c'])
    expect(s.hidden).toEqual([])
    expect(s.widths.a).toBe(64)
    expect(s.widths.name).toBe(480)
  })
  it('keeps the pinned column first', () => {
    let s = defaultColumnState(defs)
    expect(moveColumn(s, defs, 'a', -1)).toBe(s)
    expect(placeColumn(s, defs, 'c', 'name')).toBe(s)
    s = placeColumn(s, defs, 'c', 'a')
    expect(s.order).toEqual(['name', 'c', 'a', 'b'])
    expect(setHidden(s, defs, 'name', true).hidden).toEqual([])
  })
})

describe('storage rows', () => {
  const perNode = Object.fromEntries(NODES.map((n) => [n, fx(`storage_${n}`)]))
  const rows = buildStorageRows({ config: storageCfg, perNode, nodes: NODES, cluster: 'acme-lab' })
  const by = (id) => rows.find((r) => r.id === id)
  it('counts shared storage once and sums local storage', () => {
    expect(by('san-vm')).toMatchObject({ scope: 'shared', location: 'acme-lab', nodeCount: 5, used: 6656 * 2 ** 30, total: 24576 * 2 ** 30, breakdown: null })
    const local = by('local')
    expect(local.scope).toBe('local')
    expect(local.breakdown).toHaveLength(5)
    expect(local.total).toBe(NODES.reduce((s, n) => s + perNode[n].find((x) => x.storage === 'local').total, 0))
  })
  it('names the node only for node-restricted storage', () => {
    expect(by('scratch')).toMatchObject({ location: 'acme-lab · node1', nodeCount: 1, nodes: ['node1'], status: 'active' })
    expect(by('local-lvm').location).toBe('acme-lab · each node')
  })
  it('flags storage with no capacity', () => {
    expect(by('san-iscsi')).toMatchObject({ noCapacity: true, usage: null, content: [] })
  })
  it('sorts with empty values last in both directions and filters', () => {
    expect(sortRows(rows, 'usage', 'asc').at(-1).id).toBe('san-iscsi')
    expect(sortRows(rows, 'usage', 'desc').at(-1).id).toBe('san-iscsi')
    expect(sortRows(rows, 'usage', 'desc')[0].id).toBe('files-smb')
    expect(filterRows(rows, { scope: 'local' }).map((r) => r.id).sort()).toEqual(['local', 'local-lvm', 'scratch'])
    expect(filterRows(rows, { type: 'pbs' })).toHaveLength(3)
    expect(filterRows(rows, { name: 'local' }).map((r) => r.id)).toEqual(['local'])
    expect(filterRows(rows, { name: 'loca' })).toEqual([])
    expect(filterRows(rows, { name: 'scratch', node: 'node1' }).map((r) => r.id)).toEqual(['scratch'])
    expect(filterRows(rows, { name: 'scratch', node: 'node' })).toEqual([])
    expect(filterRows(rows, { q: 'node1' }).map((r) => r.id)).toContain('scratch')
  })
})

describe('placement rules', () => {
  it('warns when the partner of an apart rule is on the target', () => {
    // web1 (251) is on node1, web2 (252) on node5
    const v = placementViolations({ vmid: 251, target: 'node5', rules, resources })
    expect(v).toHaveLength(1)
    expect(v[0]).toMatchObject({ rule: 'web-apart', type: 'resource-affinity', severity: 'error' })
    expect(v[0].message).toContain('vm:252 (web2)')
    expect(placementViolations({ vmid: 251, target: 'node2', rules, resources })).toEqual([])
  })
  it('warns when a node-affinity rule excludes the target', () => {
    const v = placementViolations({ vmid: 210, target: 'node1', rules, resources })
    expect(v.map((x) => x.rule)).toEqual(['erp1-nodes'])
    expect(placementViolations({ vmid: 210, target: 'node3', rules, resources })).toEqual([])
  })
  it('a keep-together partner that HA moves along does not break the rule; one that stays behind does (LXC-01)', () => {
    const pair = [{ rule: 'pair', type: 'resource-affinity', affinity: 'positive', resources: 'vm:251,vm:224,vm:252' }]
    const at = (over) => placementViolations({ vmid: 251, target: 'node2', rules: pair, resources, ...over })
    expect(at({}).map((x) => x.rule)).toEqual(['pair'])
    expect(at({ along: ['vm:224', 'vm:252'] })).toEqual([])
    const [left] = at({ along: ['vm:224'] })
    expect(left.message).toContain('vm:252 (web2) on node5')
    expect(left.message).not.toContain('vm:224')
    expect(at({ together: false })).toEqual([])
    // only keep-together rules: the others are broken whoever moves along
    expect(placementViolations({ vmid: 251, target: 'node5', rules, resources, along: ['vm:252'], together: false }).map((x) => x.rule)).toEqual(['web-apart'])
    expect(placementViolations({ vmid: 210, target: 'node1', rules, resources, along: ['vm:210'], together: false }).map((x) => x.rule)).toEqual(['erp1-nodes'])
  })
  it('ignores guests not in any rule and disabled rules', () => {
    expect(placementViolations({ vmid: 290, target: 'node2', rules, resources })).toEqual([])
    const off = rules.map((r) => ({ ...r, disable: 1 }))
    expect(placementViolations({ vmid: 251, target: 'node5', rules: off, resources })).toEqual([])
  })
})

describe('vm model', () => {
  it('finds render1 passthrough and blocks migration with a reason', () => {
    const cfg = fx('vm290_config')
    expect(hostBindings(cfg).map((b) => b.key)).toEqual(['hostpci0', 'args'])
    expect(bindingReason(cfg, 'node1')).toMatch(/^Bound to this host's GPU \(node1\): hostpci0 0000:41:00/)
    const s = actionStates({ status: 'running', config: cfg, node: 'node1' })
    expect(s.migrate).toMatchObject({ disabled: true })
    expect(s.start).toEqual({ disabled: true, reason: 'Already running' })
    expect(s.shutdown.disabled).toBe(false)
  })
  it('classifies disks as shared or local', () => {
    const d218 = parseDisks(fx('vm218_config'), storageCfg)
    expect(d218.map((d) => [d.key, d.shared])).toEqual([['ide2', true], ['scsi0', true]])
    const d290 = parseDisks(fx('vm290_config'), storageCfg)
    expect(d290.filter((d) => !d.shared).map((d) => d.key)).toEqual(['efidisk0', 'ide2', 'scsi0', 'scsi3'])
    expect(d290.find((d) => d.key === 'scsi3').backup).toBe(false)
  })
  it('stopped VMs cannot be stopped again', () => {
    const s = actionStates({ status: 'stopped', config: {} })
    expect(s.stop.reason).toBe('Already stopped')
    expect(s.start.disabled).toBe(false)
  })
})

describe('action availability (ACT-01)', () => {
  it('suspend, resume and reset follow the power state', () => {
    const run = actionStates({ status: 'running', config: {} })
    expect([run.suspend.disabled, run.resume.reason, run.reset.disabled]).toEqual([false, 'Not paused', false])
    const paused = actionStates({ status: 'paused', config: {} })
    expect([paused.start.reason, paused.resume.disabled, paused.suspend.reason]).toEqual(['Paused: use Resume', false, 'Already paused'])
    const off = actionStates({ status: 'stopped', config: {} })
    expect([off.reset.reason, off.suspend.reason]).toEqual(['Not running', 'Not running'])
  })
  it('templates allow nothing; the console needs a running VM (OPS-01)', () => {
    const t = actionStates({ status: 'stopped', template: true, config: {} })
    expect(Object.values(t).every((x) => x.disabled)).toBe(true)
    expect(actionStates({ status: 'running', config: {} }).console.disabled).toBe(false)
    expect(actionStates({ status: 'stopped', config: {} }).console.reason).toBe('Not running')
  })
})
