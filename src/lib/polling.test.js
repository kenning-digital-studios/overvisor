// SPDX-License-Identifier: AGPL-3.0-or-later
// LIVE-01 refresh schedule: every interval, paused while hidden, 60 s after three failures in a row.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { startPolling } from './polling'

function fakeDoc() {
  const listeners = new Set()
  return {
    hidden: false,
    addEventListener: (_t, fn) => listeners.add(fn),
    removeEventListener: (_t, fn) => listeners.delete(fn),
    set(hidden) { this.hidden = hidden; for (const fn of listeners) fn() },
    listeners,
  }
}
const flush = () => vi.advanceTimersByTimeAsync(0)

describe('startPolling', () => {
  beforeEach(() => vi.useFakeTimers())
  afterEach(() => vi.useRealTimers())

  it('runs at once (immediate) and then every interval', async () => {
    const run = vi.fn(async () => true)
    const p = startPolling({ run, interval: 10_000, immediate: true, doc: fakeDoc(), now: () => Date.now() })
    await flush()
    expect(run).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(9_999)
    expect(run).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1)
    expect(run).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(30_000)
    expect(run).toHaveBeenCalledTimes(5)
    p.stop()
    await vi.advanceTimersByTimeAsync(60_000)
    expect(run).toHaveBeenCalledTimes(5)
  })

  it('backs off to 60 s after three failures, and returns to the interval after a success', async () => {
    let ok = false
    const run = vi.fn(async () => ok)
    const p = startPolling({ run, interval: 10_000, immediate: true, doc: fakeDoc(), now: () => Date.now() })
    await flush() // failure 1
    await vi.advanceTimersByTimeAsync(10_000) // 2
    await vi.advanceTimersByTimeAsync(10_000) // 3
    expect(run).toHaveBeenCalledTimes(3)
    expect(p.failures()).toBe(3)
    await vi.advanceTimersByTimeAsync(59_999)
    expect(run).toHaveBeenCalledTimes(3)
    await vi.advanceTimersByTimeAsync(1)
    expect(run).toHaveBeenCalledTimes(4)
    ok = true
    await vi.advanceTimersByTimeAsync(60_000)
    expect(run).toHaveBeenCalledTimes(5)
    expect(p.failures()).toBe(0)
    await vi.advanceTimersByTimeAsync(10_000)
    expect(run).toHaveBeenCalledTimes(6)
    p.stop()
  })

  it('a thrown error counts as a failure', async () => {
    const run = vi.fn(async () => { throw new Error('x') })
    const p = startPolling({ run, interval: 1_000, immediate: true, doc: fakeDoc(), now: () => Date.now() })
    await vi.advanceTimersByTimeAsync(2_000)
    expect(p.failures()).toBe(3)
    p.stop()
  })

  it('pauses while the tab is hidden and refreshes on return if due', async () => {
    const doc = fakeDoc()
    const run = vi.fn(async () => true)
    const p = startPolling({ run, interval: 10_000, immediate: true, doc, now: () => Date.now() })
    await flush()
    doc.set(true)
    await vi.advanceTimersByTimeAsync(120_000)
    expect(run).toHaveBeenCalledTimes(1)
    doc.set(false)
    await flush()
    expect(run).toHaveBeenCalledTimes(2) // overdue: at once
    await vi.advanceTimersByTimeAsync(4_000)
    doc.set(true)
    doc.set(false) // back after 4 s: the next refresh is still 6 s away
    await vi.advanceTimersByTimeAsync(5_999)
    expect(run).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(1)
    expect(run).toHaveBeenCalledTimes(3)
    p.stop()
    expect(doc.listeners.size).toBe(0)
  })

  it('does not start a timer while hidden at start', async () => {
    const doc = fakeDoc()
    doc.hidden = true
    const run = vi.fn(async () => true)
    const p = startPolling({ run, interval: 10_000, doc, now: () => Date.now() })
    await vi.advanceTimersByTimeAsync(60_000)
    expect(run).not.toHaveBeenCalled()
    p.stop()
  })
})
