// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest'
import { _resetCluster } from './cluster'
import { guestKey, readSince, reading, stateOf, unsure, writing } from './fwunsure'

const answer = (at, more = {}) => async () => ({ at, stale: false, rules: [], ...more })
const TITLE = 'Not known whether it was saved: Add rule, web1'
it('the state on the page when a write ends without an answer is the one that a later read must differ from', async () => {
  _resetCluster('acme-lab')
  const key = guestKey(251)
  expect(key).toBe('acme-lab/251')
  const before = await reading(key, answer(10))
  const slow = reading(key, () => new Promise((ok) => setTimeout(() => ok({ at: 12, stale: false }), 5))) // began before the end of the write
  const end = writing(key)
  expect(stateOf(key).saving).toBe(1)
  end(TITLE)
  end(null) // only the first word counts
  const { saving, unknown } = stateOf(key)
  expect([saving, unknown.at, unknown.title]).toEqual([0, 10, TITLE])
  expect(readSince(unknown, before)).toBe(false)
  expect(readSince(unknown, await slow)).toBe(false)
  expect(readSince(unknown, await reading(key, answer(10)))).toBe(false)
  expect(readSince(unknown, await reading(key, answer(13)))).toBe(true)
  // a write whose outcome is known changes nothing of that
  writing(key)()
  expect(stateOf(key)).toMatchObject({ saving: 0, unknown })
  expect(stateOf(guestKey(252)).unknown).toBeNull()
})

describe('after a write whose outcome is not known', () => {
  const u = { seq: 5, at: 10, title: TITLE }
  it('only a read that began afterwards and brings another state counts', () => {
    expect(readSince(u, { asked: 6, at: 11, stale: false })).toBe(true)
    expect(readSince(u, { asked: 4, at: 11, stale: false })).toBe(false) // was under way
    expect(readSince(u, { asked: 6, at: 10, stale: false })).toBe(false) // the API's copy from before
    expect(readSince(u, { asked: 6, at: 11, stale: true })).toBe(false) // Proxmox did not answer
    expect(readSince(u, { asked: 6, at: null, stale: false })).toBe(true)
  })
  it('the page says so until then; a dialog opened on the rows from before it stays closed for good', () => {
    const [old, now] = [{ asked: 4, at: 10 }, { asked: 6, at: 11 }]
    expect(unsure(null, old)).toEqual({ page: [], dialog: [] })
    const not = [{ reason: `${TITLE}. The firewall was not read again after that.`, fix: 'Reload the page.' }]
    expect(unsure(u, old)).toEqual({ page: not, dialog: not })
    expect(unsure(u, old, old)).toEqual({ page: not, dialog: not })
    expect(unsure(u, now, old)).toEqual({ page: [], dialog: [{ reason: `${TITLE}.`, fix: 'Close this and look at the current values.' }] })
    expect(unsure(u, now, now)).toEqual({ page: [], dialog: [] })
  })
})
