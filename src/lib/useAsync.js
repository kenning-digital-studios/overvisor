// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useState } from 'react'
import { onInvalidate } from './invalidate'

/**
 * Run an async loader when deps change, and again after a write or a finished task (src/lib/invalidate.js; the data on
 * screen stays until the new answer is in). Returns { data, error, refreshError, loading, own, again }. `own` is false while `data` or
 * `error` still belong to other deps (LXC-01: a page that stays mounted from one guest to the next must not show the previous
 * one's). `refreshError`: the last refresh failed and `data` is the answer before it. To read again, call invalidate(): deps
 * name what is read, and a counter in them is other data, so a failed read would lose what is on screen. `again()` reads this one only.
 */
const same = (a, b) => !!a && a.length === b.length && a.every((v, i) => Object.is(v, b[i]))

export function useAsync(fn, deps) {
  const [state, setState] = useState({ data: undefined, error: null, refreshError: null, loading: true, deps: null })
  const [round, setRound] = useState(0)
  const again = useCallback(() => setRound((r) => r + 1), [])
  useEffect(() => onInvalidate(again), [again])
  useEffect(() => {
    let live = true
    setState((s) => ({ ...s, loading: true }))
    fn().then(
      (data) => live && setState({ data, error: null, refreshError: null, loading: false, deps }),
      (error) => live && setState((s) => (s.data !== undefined && same(s.deps, deps) ? { ...s, refreshError: error, loading: false } : { data: undefined, error, refreshError: null, loading: false, deps })),
    )
    return () => {
      live = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, round])
  return { data: state.data, error: state.error, refreshError: state.refreshError, loading: state.loading, own: same(state.deps, deps), again }
}
