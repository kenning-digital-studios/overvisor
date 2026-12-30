// SPDX-License-Identifier: AGPL-3.0-or-later
// The rows of Nodes, Updates. The answer is the API's own (fixtures/clu-01-synthetic/updates-acme-lab.json; pytest compares it with the route).
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { createPveAdapter } from '../data/pve'
import { FRESH_S, behind, updateRows } from './updates'

const ANSWER = JSON.parse(readFileSync(new URL('../../fixtures/clu-01-synthetic/updates-acme-lab.json', import.meta.url), 'utf8'))
const NOW = ANSWER.fetched_at
const GOOD = ANSWER.data.nodes[0]
const row = (over) => updateRows({ nodes: [{ ...GOOD, ...over }] }, NOW)[0]
const UNKNOWN = { tone: 'unknown', label: 'Not known' }

describe('updateRows', () => {
  it('the example cluster', () => {
    const [n1, n2, n3, n4, n5] = updateRows(ANSWER.data, NOW)
    expect(n1).toEqual({ node: 'node1', online: true, maintenance: false, pve: '9.3.2', mixed: false, updates: { label: 'Up to date' },
      kernel: { running: '7.0.0-2', chip: null, note: 'Current' }, refreshed: { chip: null, age: '5 h 0 m ago', fresh: true } })
    expect([n2.mixed, n2.updates.label, n2.refreshed.chip]).toEqual([true, 'None listed', { tone: 'bad', label: 'Refresh failed' }])
    expect(n3.kernel).toEqual({ running: null, chip: { tone: 'warn', label: 'Reboot pending' }, note: '7.0.0-1 → 7.0.0-2' })
    expect([n4.updates.count, n4.refreshed.chip]).toEqual([4, { tone: 'warn', label: '3 d 3 h 0 m ago' }])
    expect(n5).toEqual({ node: 'node5', online: false, maintenance: false })
  })

  it('updates that were not read or not understood are never a number or "Up to date"', () => {
    for (const [error, why] of [['PveForbidden', 'Not permitted'], ['PveNoAnswer', 'No answer'], ['PveUnreachable', 'No answer'], ['Unreadable', 'Answer not understood'], ['PveHttpError', 'Proxmox answered with an error']]) {
      expect(row({ updates: { error } }).updates).toEqual({ chip: UNKNOWN, why })
    }
    for (const updates of [null, undefined, 0, 'x', [], {}, { count: '0', packages: [] }, { count: null, packages: [] }, { count: -1, packages: [] }, { count: 0 }]) expect(row({ updates }).updates.chip).toEqual(UNKNOWN)
  })

  it('no updates is "Up to date" only with a list that was refreshed in the last 48 h', () => {
    const label = (refreshed) => row({ refreshed }).updates.label
    expect(label({ at: NOW - FRESH_S, ok: true })).toBe('Up to date')
    for (const r of [{ at: NOW - FRESH_S - 1, ok: true }, { at: NOW - 60, ok: false }, { at: NOW - 60, ok: null }, { at: null, ok: null }, null]) expect(label(r)).toBe('None listed')
  })

  it('a refresh that is not known has no age', () => {
    for (const r of [null, undefined, {}, { at: null, ok: null }, { at: null, ok: true }, { at: NOW - 60, ok: null }, { at: '5', ok: true }, { at: 0, ok: true }, { at: NOW + 3600, ok: true }]) {
      expect(row({ refreshed: r }).refreshed).toEqual({ chip: UNKNOWN, age: null, fresh: false })
    }
    expect(row({ refreshed: { at: NOW + 60, ok: true } }).refreshed.age).toBe('0 m ago') // two clocks
  })

  it('a kernel is "Current" only when the API says so and names it', () => {
    for (const kernel of [null, undefined, {}, { state: 'current', running: null }, { state: 'other', running: null }, { state: 'newer_installed', running: null, newest_installed: '7.0.0-2-pve' }]) {
      expect(row({ kernel }).kernel).toEqual({ running: null, chip: UNKNOWN, note: null })
    }
    expect(row({ kernel: { state: 'unknown', running: '7.0.0-1-pve', newest_installed: null } }).kernel).toEqual({ running: '7.0.0-1', chip: UNKNOWN, note: null })
  })

  it('maintenance that is not known is null; a node that is not said to be online has no cells', () => {
    expect(row({ maintenance: null }).maintenance).toBeNull()
    for (const online of [false, null, undefined, 'yes']) expect(row({ online })).toEqual({ node: 'node1', online: false, maintenance: false })
  })
})

describe('behind', () => {
  it('compares numbers, and only when versions differ', () => {
    expect(behind(['9.3.1', '9.3.1', null])).toEqual([])
    expect(behind(['9.3.9', '9.3.10', '9.3.10'])).toEqual(['9.3.9'])
    expect(behind(['9.3.1', '10.0.0', '9.4.0'])).toEqual(['9.3.1', '9.4.0'])
    expect(behind(['9.3.1', '9.3.1~rc1'])).toEqual(['9.3.1', '9.3.1~rc1'])
  })
})

describe('getNodeUpdates', () => {
  const answer = (body) => createPveAdapter({ base: '', quiet: true, fetch: async () => new Response(JSON.stringify(body)) })
  it('an answer without its nodes was not read', async () => {
    expect(await answer(ANSWER).getNodeUpdates()).toEqual({ ...ANSWER.data, at: NOW, stale: false })
    for (const data of [null, {}, 'x']) await expect(answer({ data, fetched_at: 5, stale: false }).getNodeUpdates()).rejects.toMatchObject({ kind: 'invalid' })
  })
})
