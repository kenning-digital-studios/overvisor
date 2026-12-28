// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// usePolling: of two reads that overlap, the one that was asked last counts, whichever is answered first; and a read again
// that does not take the page's data away.
import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { invalidate } from './invalidate'
import { usePolling } from './usePolling'

afterEach(cleanup)
/** Every read is answered by hand, in any order. */
function reads() {
  const asked = []
  return { asked, fn: () => new Promise((yes, no) => { asked.push({ yes, no }) }) }
}
const settle = (go) => act(async () => { go(); await Promise.resolve() })

describe('two reads at once', () => {
  it('the older one, answered last, does not replace the newer one', async () => {
    const { asked, fn } = reads()
    const { result } = renderHook(() => usePolling(fn, [], null))
    act(() => invalidate())
    expect(asked).toHaveLength(2)
    await settle(() => asked[1].yes('new'))
    expect(result.current.data).toBe('new')
    await settle(() => asked[0].yes('old'))
    expect(result.current).toMatchObject({ data: 'new', lastError: null })
  })
  it('answered in the order in which they were asked, both are shown', async () => {
    const { asked, fn } = reads()
    const { result } = renderHook(() => usePolling(fn, [], null))
    act(() => invalidate())
    await settle(() => asked[0].yes('first'))
    expect(result.current.data).toBe('first')
    await settle(() => asked[1].yes('second'))
    expect(result.current.data).toBe('second')
  })
  it('the older one fails after the newer one was read: no failure is said', async () => {
    const { asked, fn } = reads()
    const { result } = renderHook(() => usePolling(fn, [], null))
    act(() => invalidate())
    await settle(() => asked[1].yes('new'))
    await settle(() => asked[0].no(new Error('slow')))
    expect(result.current).toMatchObject({ data: 'new', error: null, lastError: null })
  })
  it('the newer one failed: the older answer is better than nothing, and the failure stays said', async () => {
    const { asked, fn } = reads()
    const { result } = renderHook(() => usePolling(fn, [], null))
    act(() => invalidate())
    await settle(() => asked[1].no(new Error('newer')))
    expect(result.current.error.message).toBe('newer')
    await settle(() => asked[0].yes('old'))
    expect(result.current).toMatchObject({ data: 'old', error: null })
    expect(result.current.lastError.message).toBe('newer')
  })
})

describe('again', () => {
  it('another value reads again and keeps the data meanwhile; the same one, and the first, do not', async () => {
    const { asked, fn } = reads()
    const { result, rerender } = renderHook(({ again }) => usePolling(fn, ['node4'], null, again), { initialProps: { again: 'a' } })
    expect(asked).toHaveLength(1)
    await settle(() => asked[0].yes('first'))
    rerender({ again: 'a' })
    expect(asked).toHaveLength(1)
    rerender({ again: 'b' })
    expect(asked).toHaveLength(2)
    expect(result.current).toMatchObject({ data: 'first', loading: false })
    await settle(() => asked[1].yes('second'))
    expect(result.current.data).toBe('second')
  })
})
