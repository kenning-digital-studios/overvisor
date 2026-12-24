// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from 'react'
import { onInvalidate } from './invalidate'

/**
 * Run an async loader when deps change, and again after a write or a finished task (src/lib/invalidate.js; the data on
 * screen stays until the new answer is in). Returns { data, error, loading }.
 */
export function useAsync(fn, deps) {
  const [state, setState] = useState({ data: undefined, error: null, loading: true })
  const [round, setRound] = useState(0)
  useEffect(() => onInvalidate(() => setRound((r) => r + 1)), [])
  useEffect(() => {
    let live = true
    setState((s) => ({ ...s, loading: true }))
    fn().then(
      (data) => live && setState({ data, error: null, loading: false }),
      (error) => live && setState((s) => (round > 0 && s.data !== undefined ? { ...s, loading: false } : { data: undefined, error, loading: false })),
    )
    return () => {
      live = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, round])
  return state
}
