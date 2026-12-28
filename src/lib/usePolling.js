// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useRef, useState } from 'react'
import { onInvalidate } from './invalidate'
import { startPolling } from './polling'

/**
 * Like useAsync, and refreshes every `interval` ms when interval is set (live data). A failed refresh keeps the last
 * data on screen: `error` is only set while there is no data at all; `lastError` is the latest failure.
 * A write or a finished task (src/lib/invalidate.js) refetches at once. Reads can overlap then: an answer that was asked for before the one on screen is dropped.
 * @param {any} [again] another value than null reads again too, and keeps what is on screen meanwhile (another one of `deps` does not keep it)
 * @returns {{ data: any, error: any, loading: boolean, lastError: any }}
 */
export function usePolling(fn, deps, interval, again) {
  const [state, setState] = useState({ data: undefined, error: null, loading: true, lastError: null })
  const read = useRef(null)
  const seen = useRef(again)
  useEffect(() => {
    let alive = true
    let asked = 0, shown = 0, failed = 0 // the reads by number: the last one asked for, the one on screen, the last one that failed
    setState({ data: undefined, error: null, loading: true, lastError: null })
    const run = () => {
      const mine = ++asked
      return fn().then(
        (data) => {
          if (alive && mine > shown) {
            shown = mine
            const later = failed > mine // a newer read has failed: its failure stays said
            setState((s) => ({ data, error: null, loading: false, lastError: later ? s.lastError : null }))
          }
          return true
        },
        (error) => {
          if (alive && mine > shown && mine > failed) {
            failed = mine
            setState((s) => ({ data: s.data, error: s.data === undefined ? error : null, loading: false, lastError: error }))
          }
          return false
        },
      )
    }
    read.current = run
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
  useEffect(() => {
    if (seen.current === again) return
    seen.current = again
    if (again != null) read.current()
  }, [again])
  return state
}
