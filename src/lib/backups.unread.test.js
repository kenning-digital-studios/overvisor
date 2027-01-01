// SPDX-License-Identifier: AGPL-3.0-or-later
// Backups that were not read for this person, or not whole: such a guest is not known, which is neither good news nor a false alarm.
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { NOT_CONNECTED } from '../data/demoCopies'
import { createOpsClient } from '../data/ops'
import { allDeletedRead, guestRows, unknowns, verifiedCount } from './backupCopies'
import { freshness, hasGaps, notKnown, summarize, unknownWhy } from './backups'

const EXAMPLE = JSON.parse(readFileSync('api/tests/personpve.backups.example.json', 'utf8'))
const page = (name) => { const b = structuredClone(EXAMPLE.backups_page[name]); return { ...b.data, at: b.fetched_at, stale: b.stale } }
const none = { ...NOT_CONNECTED, at: 0, stale: false }
const states = (d) => d.guests.map((g) => freshness(g, d.known))
const ids = (rows) => rows.map((g) => g.vmid)

describe('what was not read', () => {
  it('a guest is not known, unless a recent backup was found elsewhere', () => {
    expect(states(page('not_read'))).toEqual(['fresh', 'unknown', 'unknown'])
    expect(states(page('part'))).toEqual(['fresh', 'fresh', 'unknown'])
    expect(states(page('nothing_read'))).toEqual(['unknown', 'unknown', 'unknown'])
    expect(states(page('whole'))).toEqual(['fresh', 'fresh', 'never'])
  })
  it('an old backup that was found does not make it late, nor a mark `late` that came with it', () => {
    const d = page('not_read')
    Object.assign(d.guests[1], { last: { ...d.guests[0].last, ctime: 1 }, count: 1, late: true })
    expect(states(d)[1]).toBe('unknown')
    expect(summarize(d)).toMatchObject({ total: 3, fresh: 1, late: 0, never: 0 })
    expect(ids(guestRows(d, none, { show: 'late' }))).toEqual([])
  })
  it('is counted neither as backed up nor as late, but as not known', () => {
    expect(summarize(page('not_read'))).toMatchObject({ total: 3, fresh: 1, late: 0, never: 0 })
    expect(['not_read', 'part', 'whole', 'nothing_read'].map((n) => notKnown(page(n)))).toEqual([2, 1, 0, 0])
    const d = page('not_read')
    d.guests[1].template = true
    expect(notKnown(d)).toBe(1)
  })
  it('its newest backup is not among the verified ones; one that failed stays', () => {
    const d = page('not_read')
    d.guests[1].last = { ...d.guests[0].last }
    expect(verifiedCount(d, none)).toEqual({ total: 1, ok: 1, failed: 0 })
    d.guests[1].last.verified = 'failed'
    expect(verifiedCount(d, none)).toEqual({ total: 2, ok: 1, failed: 1 })
  })
  it('stands under the guests with a problem and above those that are fine, and an empty list names the storage', () => {
    const d = page('part')
    d.guests[0].late = true
    expect(ids(guestRows(d, none))).toEqual([205, 301, 210])
    expect(ids(guestRows(d, none, { problems: true }))).toEqual([205, 301])
    expect(unknowns(page('part'), none)).toEqual(['what is on tank-backup'])
    expect(unknowns(page('whole'), none)).toEqual([])
  })
  it('deleted guests: there may be more', () => {
    const off = { ...none, deleted: null, configured: false }
    expect(allDeletedRead(page('whole'), off)).toBe(true)
    expect(allDeletedRead(page('not_read'), off)).toBe(false)
  })
  it('the reason follows words that say "not known" already', () => {
    expect(unknownWhy(page('not_read').guests[1])).toBe('tank-backup was not read (sign in to Proxmox)')
    expect(unknownWhy(page('whole').guests[1])).toBeNull()
  })
  it('an answer without the new fields has no gaps', () => {
    const { unread: _unread, ...d } = page('whole')
    expect(hasGaps(d)).toBe(false)
    expect(notKnown({ ...d, guests: d.guests.map(({ unknown: _u, ...g }) => g) })).toBe(0)
  })
})

it('a storage\'s list carries what was not read, and only then', async () => {
  const content = (name) => createOpsClient({ cluster: 'acme-lab', fetch: async () => new Response(JSON.stringify(EXAMPLE.restore_list[name])) }).content('node1', 'tank-backup', 'backup')
  expect((await content('not_read')).unread).toEqual(EXAMPLE.restore_list.not_read.unread)
  expect(await content('part')).toHaveLength(1)
  expect(Object.hasOwn(await content('whole'), 'unread')).toBe(false)
})
