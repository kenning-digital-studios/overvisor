// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from 'react'
import { onInvalidate } from './invalidate'
import { startPolling } from './polling'

/**
 * Like useAsync, and refreshes every `interval` ms when interval is set (live data). A failed refresh keeps the last
 * data on screen: `error` is only set while there is no data at all; `lastError` is the latest failure.
 * A write or a finished task (src/lib/invalidate.js) refetches at once.
 * @returns {{ data: any, error: any, loading: boolean, lastError: any }}
 */
export function usePolling(fn, deps, interval) {
  const [state, setState] = useState({ data: undefined, error: null, loading: true, lastError: null })
  useEffect(() => {
    let alive = true
    setState({ data: undefined, error: null, loading: true, lastError: null })
    const run = () =>
      fn().then(
        (data) => {
          if (alive) setState({ data, error: null, loading: false, lastError: null })
          return true
        },
        (error) => {
          if (alive) setState((s) => ({ data: s.data, error: s.data === undefined ? error : null, loading: false, lastError: error }))
          return false
        },
      )
    const poller = interval ? startPolling({ run, interval, immediate: true }) : null
    if (!poller) run()
    const off = onInvalidate(() => { run() })
    return () => {
      alive = false
      off()
      poller?.stop()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, interval])
  return state
}
