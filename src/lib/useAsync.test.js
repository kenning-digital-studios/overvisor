// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// LXC-01: an answer, or an error, belongs to the deps it was read for (`own`), and a failed read never leaves another one's
// answer on screen, also after a refresh.
import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { invalidate } from './invalidate'
import { useAsync } from './useAsync'

afterEach(cleanup)
const flush = () => act(async () => {})

describe('useAsync', () => {
  const answers = {}
  const seen = []
  const start = () => {
    seen.length = 0
    return renderHook(({ id }) => { const r = useAsync(() => answers[id](), [id]); seen.push({ id, ...r }); return r }, { initialProps: { id: 'a' } })
  }

  it('says whose answer it holds, from the first render after a change', async () => {
    answers.a = () => Promise.resolve('A')
    answers.b = () => Promise.resolve('B')
    const { result, rerender } = start()
    expect(result.current).toMatchObject({ data: undefined, loading: true, own: false })
    await flush()
    expect(result.current).toMatchObject({ data: 'A', loading: false, own: true })
    rerender({ id: 'b' })
    await flush()
    expect(seen.filter((s) => s.id === 'b' && s.data === 'A').map((s) => s.own)).not.toContain(true)
    expect(result.current).toMatchObject({ data: 'B', own: true })
  })

  it('a failed refresh keeps the own answer; a failed read of the next one does not keep the old', async () => {
    answers.a = () => Promise.resolve('A')
    answers.b = () => Promise.reject(new Error('no answer'))
    const { result, rerender } = start()
    await flush()
    answers.a = () => Promise.reject(new Error('later'))
    await act(async () => { invalidate({}) })
    expect(result.current).toMatchObject({ data: 'A', error: null, own: true })
    rerender({ id: 'b' })
    await flush()
    expect(result.current).toMatchObject({ data: undefined, own: true, loading: false })
    expect(result.current.error.message).toBe('no answer')
  })

  it('a failed refresh is said apart from the data, until a refresh works or other data are read', async () => {
    answers.a = () => Promise.resolve('A')
    answers.b = () => Promise.resolve('B')
    const { result, rerender } = start()
    await flush()
    expect(result.current.refreshError).toBe(null)
    answers.a = () => Promise.reject(new Error('later'))
    await act(async () => { invalidate({}) })
    expect(result.current).toMatchObject({ data: 'A', error: null })
    expect(result.current.refreshError.message).toBe('later')
    answers.a = () => Promise.resolve('A2')
    await act(async () => { invalidate({}) })
    expect(result.current).toMatchObject({ data: 'A2', refreshError: null })
    answers.a = () => Promise.reject(new Error('later'))
    await act(async () => { invalidate({}) })
    rerender({ id: 'b' })
    await flush()
    expect(result.current).toMatchObject({ data: 'B', refreshError: null })
  })
})
