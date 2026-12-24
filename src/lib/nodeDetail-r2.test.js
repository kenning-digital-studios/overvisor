// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05 re-review 2 R3: an RRD answer that is not a list is the charts' own error ("Unreadable"), never a blank page.
import { describe, expect, it } from 'vitest'
import { rrdPoints } from './nodeDetail'

describe('rrdPoints', () => {
  it('no answer yet: no points, no error', () => {
    expect(rrdPoints(null)).toEqual({ points: [], error: null })
    expect(rrdPoints(undefined)).toEqual({ points: [], error: null })
  })
  it('not a list: Unreadable', () => {
    for (const x of [{}, { a: 1 }, 5, 'abc', true]) expect(rrdPoints(x)).toEqual({ points: [], error: 'Unreadable' })
  })
  it('a list: mem and maxmem from memused and memtotal; entries that are not objects are dropped', () => {
    expect(rrdPoints([{ time: 1, memused: 2, memtotal: 4 }, 5, null, 'x'])).toEqual({
      points: [{ time: 1, memused: 2, memtotal: 4, mem: 2, maxmem: 4 }], error: null })
  })
})
