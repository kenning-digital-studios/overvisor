// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest'
import { emptyForm, goesTo, mapRows, moveBody, movedChip, onlyNode, openChecks, outcomeTone, planBody, planProblem, vmidProblem } from './moves'

const plan = (more = {}) => ({
  source: { node: 'node1', vmid: 291, name: 'license1', running: true, disks: [{ key: 'scsi0', storage: 'san-vm', size: 1 }], nics: [{ key: 'net0', bridge: 'vmbr0', tag: null }] },
  target: { cluster: 'lab2', node: 'lab-a', vmid: 291, storages: [], bridges: [] },
  storages: { 'san-vm': 'nfs1' }, bridges: { vmbr0: 'vmbr0' }, online: true, checks: [{ id: 'reach', state: 'ok', text: '', fix: null }], ready: true, digest: 'ab', ...more,
})

describe('the plan\'s question', () => {
  it('has only what was chosen', () => {
    expect(planBody(emptyForm())).toBeNull()
    expect(planBody(emptyForm('lab2'))).toBeNull()
    expect(planBody(emptyForm('lab2', 'lab-a'))).toEqual({ cluster: 'lab2', node: 'lab-a' })
    expect(planBody({ ...emptyForm('lab2', 'lab-a'), vmid: '300', storages: { a: 'b' } })).toEqual({ cluster: 'lab2', node: 'lab-a', vmid: 300, storages: { a: 'b' } })
    expect(planBody({ ...emptyForm('lab2', 'lab-a'), vmid: '30' })).toBeNull()
  })
  it('knows a VM ID', () => {
    for (const ok of ['', '100', '999999999']) expect(vmidProblem(ok)).toBeNull()
    for (const no of ['99', '0100', '1000000000', '12a', '-100', '1e5']) expect(vmidProblem(no)).not.toBeNull()
  })
  it('takes the only ready node', () => {
    expect(onlyNode({ nodes: [{ node: 'a', ready: true }, { node: 'b', ready: false }] })).toBe('a')
    expect(onlyNode({ nodes: [{ node: 'a', ready: true }, { node: 'b', ready: true }] })).toBe('')
    expect(onlyNode(undefined)).toBe('')
  })
})

describe('the tables', () => {
  it('keep the rows of one source together, with the menu in the first', () => {
    const rows = mapRows([{ key: 'scsi0', storage: 'a' }, { key: 'scsi1', storage: 'b' }, { key: 'scsi2', storage: 'a' }], 'storage')
    expect(rows.map((r) => [r.key, r.from, r.first, r.count])).toEqual([['scsi0', 'a', true, 2], ['scsi2', 'a', false, 2], ['scsi1', 'b', true, 1]])
    expect(mapRows([{ key: 'net0', bridge: null }], 'bridge')[0].from).toBeNull()
  })
  it('show the person\'s choice before the plan\'s', () => {
    expect(goesTo({ a: 'x' }, { a: 'y' }, 'a')).toBe('x')
    expect(goesTo({}, { a: 'y' }, 'a')).toBe('y')
    expect(goesTo({}, { a: null }, 'a')).toBe('')
    expect(goesTo({}, {}, 'constructor')).toBe('')
  })
})

describe('the checks', () => {
  it('what stops the move comes first, and a state that is not known is not a pass', () => {
    const c = (id, state) => ({ id, state, text: id, fix: null })
    expect(openChecks([c('a', 'warn'), c('b', 'ok'), c('c', 'later'), c('d', 'blocked')]).map((x) => [x.id, x.state])).toEqual([['d', 'blocked'], ['c', 'unknown'], ['a', 'warn']])
    expect(openChecks(undefined)).toEqual([])
  })
  it.each([
    ['passed', {}, null], ['a warning', { checks: [{ id: 'x', state: 'warn', text: '' }] }, null],
    ['no storage', { storages: { 'san-vm': null } }, /storage/], ['no bridge', { bridges: {} }, /bridge/],
    ['blocked, though ready', { checks: [{ id: 'x', state: 'blocked', text: '' }] }, /checks/], ['not known, though ready', { checks: [{ id: 'x', state: 'unknown', text: '' }] }, /checks/],
    ['not ready, though nothing is open', { ready: false }, /no storage or no bridge/], ['ready without any check', { checks: [] }, /checks/], ['stopped while it runs', { online: false }, /running/],
  ])('%s', (_name, more, said) => { const p = planProblem(plan(more)); if (said) expect(p).toMatch(said); else expect(p).toBeNull() })
})

describe('the move', () => {
  it('sends the values that were checked, and the name only to delete', () => {
    const sent = { cluster: 'lab2', node: 'lab-a', vmid: 291, storages: { 'san-vm': 'nfs1' }, bridges: { vmbr0: 'vmbr0' }, online: true, digest: 'ab' }
    expect(moveBody(plan(), 'keep', 'license1')).toEqual({ ...sent, after: 'keep' })
    expect(moveBody(plan(), 'delete', 'license1')).toEqual({ ...sent, after: 'delete', confirm: 'license1' })
  })
  it('is green only when both clusters confirmed it', () => {
    expect(['moved', 'not_deleted', 'both', 'original', 'leftover', 'unclear', 'unknown', 'new'].map(outcomeTone)).toEqual(['ok', 'warn', 'error', 'error', 'error', 'error', 'error', 'error'])
  })
  it('a kept original: the commands that delete it only while the VM is on the target', () => {
    const m = { node: 'node1', vmid: 291, to: { cluster: 'lab2', name: 'Lab', node: 'lab-a', vmid: 300 }, there: true, remove: ['qm unlock 291', 'qm destroy 291 --purge'] }
    expect(movedChip(m)).toEqual({ text: 'Moved to Lab, VM 300', tone: 'neutral', href: '/c/lab2/guests/300', remove: m.remove })
    expect(movedChip({ ...m, there: false })).toMatchObject({ text: 'Moved to Lab, VM 300: not there now', tone: 'amber', remove: null })
    expect(movedChip({ ...m, there: null })).toMatchObject({ text: 'Moved to Lab, VM 300: not known if it is there', remove: null })
    expect(movedChip(null)).toBeNull()
  })
})
