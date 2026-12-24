// SPDX-License-Identifier: AGPL-3.0-or-later
// ACT-01: the request-and-wait model is gone (the work order's grep, as a test), and the logic behind the new
// controls: bulk power, the options diff, palette actions, backup targets, snapshot names.
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { BULK, bulkPlan, runBulk } from '../components/BulkActions'
import { actionResults, buildIndex } from '../components/CommandPalette'
import { SNAPSHOT_NAME_RE, backupTargets, defaultSnapshotName } from '../components/VmActions'
import { optionsDiff, optionsFrom, parseStartup } from '../components/VmSettings'

const ROOT = join(import.meta.dirname, '..', '..')
const fx = (n) => JSON.parse(readFileSync(join(ROOT, 'fixtures/acme-lab', `${n}.json`), 'utf8'))
// Assembled from parts so this file does not match itself.
const FORBIDDEN = new RegExp(['appr' + 'ov', 'pending' + '_appr' + 'oval', 'How' + 'Colours', 'How col' + 'ours'].join('|'), 'i')

function* files(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    // OPS-01: src/vendor holds third-party code as published (noVNC names its RSA-AES server key check with that word).
    if (p === join(ROOT, 'src', 'vendor')) continue
    if (statSync(p).isDirectory()) yield* files(p)
    else yield p
  }
}

describe('the old request flow is gone', () => {
  it('no file under src/ or e2e/ mentions it (grep -rniE over src/ and e2e/)', () => {
    const hits = []
    for (const dir of ['src', 'e2e']) {
      for (const f of files(join(ROOT, dir))) {
        readFileSync(f, 'utf8').split('\n').forEach((line, i) => { if (FORBIDDEN.test(line)) hits.push(`${f.slice(ROOT.length + 1)}:${i + 1}`) })
      }
    }
    expect(hits).toEqual([])
  })
  it('the stub modules are deleted, not hidden', () => {
    for (const f of ['src/data/gateway.js', 'src/lib/pending.js', 'src/components/PendingNotice.jsx', `src/components/${'How' + 'Colours'}.jsx`]) {
      expect(() => statSync(join(ROOT, f)), f).toThrow()
    }
  })
})

const G = (vmid, name, status, extra = {}) => ({ vmid, name, status, node: 'node2', type: 'qemu', template: 0, ...extra })

describe('bulk power', () => {
  const sel = [G(218, 'shop1', 'running'), G(214, 'crm1', 'stopped'), G(200, 'ct1', 'running', { type: 'lxc' }), G(901, 'tpl', 'stopped', { template: 1 })]
  it('plans per action and names what it leaves out', () => {
    const start = bulkPlan(BULK.find((a) => a.id === 'start'), sel)
    expect(start.go.map((g) => g.vmid)).toEqual([214])
    expect(start.skip.map((s) => `${s.g.name}: ${s.why}`)).toEqual(['shop1: already running', 'ct1: a container (VMs only)', 'tpl: a template'])
    expect(bulkPlan(BULK.find((a) => a.id === 'reboot'), sel).go.map((g) => g.vmid)).toEqual([218])
  })
  it('sends one request per guest, tracks each task, and reports the failures', async () => {
    const power = vi.fn(async (node, vmid) => {
      if (vmid === 214) throw new Error('VM is locked (backup)')
      return { upid: `UPID:${vmid}`, node }
    })
    const track = vi.fn()
    const r = await runBulk(BULK[1], [G(218, 'a', 'running'), G(214, 'b', 'running'), G(266, 'c', 'running')], power, track)
    expect(power.mock.calls.map((c) => [c[1], c[2]])).toEqual([[218, { action: 'shutdown' }], [214, { action: 'shutdown' }], [266, { action: 'shutdown' }]])
    expect(r.ok.map((g) => g.vmid)).toEqual([218, 266])
    expect(r.failed.map((f) => [f.g.vmid, f.error.message])).toEqual([[214, 'VM is locked (backup)']])
    expect(track.mock.calls.map((c) => c[0].upid)).toEqual(['UPID:218', 'UPID:266'])
  })
})

describe('options diff', () => {
  const cfg = { name: 'crm1', tags: 'critical;app', onboot: 1, startup: 'order=2,up=30', digest: 'abc' }
  it('parses startup', () => {
    expect(parseStartup('order=2,up=30')).toEqual({ order: 2, up: 30 })
    expect(parseStartup('3')).toEqual({ order: 3 })
    expect(parseStartup(undefined)).toEqual({})
  })
  it('sends only what changed', () => {
    const was = optionsFrom(cfg)
    expect(optionsDiff(was, was)).toEqual({ body: {}, errors: [] })
    expect(optionsDiff(was, { ...was, tags: 'critical app web', onboot: false }).body).toEqual({ tags: ['critical', 'app', 'web'], onboot: false })
    expect(optionsDiff(was, { ...was, tags: '' }).body).toEqual({ tags: [] })
    expect(optionsDiff(was, { ...was, order: '', up: '' }).body).toEqual({ startup: null })
    expect(optionsDiff(was, { ...was, down: '60' }).body).toEqual({ startup: { order: 2, up: 30, down: 60 } })
  })
  it('checks formats before sending', () => {
    const was = optionsFrom(cfg)
    expect(optionsDiff(was, { ...was, name: 'bad name' }).errors[0]).toMatch(/^Name:/)
    expect(optionsDiff(was, { ...was, tags: 'a +b' }).errors[0]).toMatch(/^Tags: \+b/)
    expect(optionsDiff(was, { ...was, tags: 'a A' }).errors).toEqual(['Tags: one is listed twice'])
    expect(optionsDiff(was, { ...was, up: 'x' }).errors).toEqual(['Start/stop up: a whole number'])
  })
})

describe('command palette actions', () => {
  const index = buildIndex({
    guests: [G(290, 'render1', 'running', { node: 'node1' }), G(218, 'shop1', 'running'), G(200, 'pihole', 'running', { type: 'lxc' }), G(901, 'tpl-ubuntu', 'stopped', { template: 1 })],
    nodes: [], storageConfig: [],
  })
  it('"start render1" and "snapshot 218" open the guest with that action', () => {
    expect(actionResults(index, 'start render1').map((r) => [r.title, r.to])).toEqual([['Start render1', '/guests/290?do=start']])
    expect(actionResults(index, 'snapshot 218').map((r) => r.to)).toEqual(['/guests/218?do=snapshot'])
    expect(actionResults(index, '  Shut   down shop1 ').map((r) => r.to)).toEqual(['/guests/218?do=shutdown'])
  })
  it('only VMs, and only when the text starts with an action', () => {
    expect(actionResults(index, 'start nosuch')).toEqual([])
    expect(actionResults(index, 'start tpl')).toEqual([])
    expect(actionResults(index, 'render1')).toEqual([])
    expect(actionResults(index, 'startrender1')).toEqual([])
  })
})

describe('backup targets and snapshot names', () => {
  it('backup storages on the node, PBS first, disabled ones left out', () => {
    const cfg = fx('storage_cfg')
    const on = backupTargets(cfg, 'node2').map((s) => s.storage)
    expect(on.slice(0, 3)).toEqual(['backup-a', 'backup-a-enc', 'backup-b-enc'])
    expect(on).toContain('local')
    expect(backupTargets([{ storage: 'x', type: 'pbs', content: 'backup', disable: 1 }, { storage: 'y', type: 'dir', content: 'backup', nodes: 'node4' }], 'node2')).toEqual([])
  })
  it('the default snapshot name is valid', () => {
    expect(defaultSnapshotName(new Date(2026, 11, 13, 9, 5))).toBe('snap-20261213-0905')
    expect(SNAPSHOT_NAME_RE.test(defaultSnapshotName())).toBe(true)
    for (const bad of ['1abc', 'a', 'a b', 'x'.repeat(41)]) expect(SNAPSHOT_NAME_RE.test(bad), bad).toBe(false)
  })
})
