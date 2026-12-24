// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest'
import { describeLive } from './liveLabel'

describe('the live label', () => {
  const at = 1791194400 // 2026-10-05 10:00 UTC
  it('Live · Ns ago, from 100 s in minutes: never more than two digits', () => {
    expect(describeLive({ state: 'live', fetchedAt: at, message: null }, at + 4.4)).toMatchObject({ text: 'Live · 4s ago', tone: 'live' })
    expect(describeLive({ state: 'live', fetchedAt: at + 2, message: null }, at).text).toBe('Live · 0s ago')
    expect(describeLive({ state: 'live', fetchedAt: null, message: null }, at)).toMatchObject({ text: 'Live', lead: 'Live', age: null })
    const text = (s) => describeLive({ state: 'live', fetchedAt: at, message: null }, at + s).text
    expect([99, 100, 240, 5969, 7200].map(text)).toEqual(['Live · 99s ago', 'Live · 2m ago', 'Live · 4m ago', 'Live · 99m ago', 'Live · 99m+ ago'])
  })
  it('amber Stale, red Cluster unreachable, Not authorised', () => {
    expect(describeLive({ state: 'stale', fetchedAt: at, message: null }, at + 40)).toMatchObject({ text: 'Stale · 40s ago', tone: 'amber' })
    expect(describeLive({ state: 'unreachable', fetchedAt: at, message: null }, at)).toMatchObject({ text: 'Cluster unreachable', tone: 'red' })
    expect(describeLive({ state: 'unauthorized', fetchedAt: null, message: 'x' }, at)).toMatchObject({ text: 'Not authorised', tone: 'red' })
    expect(describeLive({ state: 'signed_out', fetchedAt: null, message: null }, at)).toMatchObject({ text: 'Signed out', tone: 'amber' })
    expect(describeLive({ state: 'error', fetchedAt: null, message: 'Cannot reach overvisor-api' }, at).tip).toContain('Cannot reach overvisor-api')
    expect(describeLive({ state: 'loading', fetchedAt: null, message: null }, at).text).toBe('Connecting…')
  })
  it("names the time of the last data in the site's time zone", () => {
    expect(describeLive({ state: 'stale', fetchedAt: at, message: null }, at).tip).toContain("2026-10-05 10:00 UTC")
  })
})
