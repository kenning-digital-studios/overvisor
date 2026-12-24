// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// Refresh schedule for live data (LIVE-01): every `interval` ms; paused while the tab is hidden (one refresh on return
// if it is due); after three failures in a row, every 60 s until one succeeds. Pure scheduling, no React, so it is
// unit-tested with fake timers (polling.test.js); usePolling is the hook around it.

export const BACKOFF_AFTER = 3
export const BACKOFF_MS = 60_000

/**
 * @param {{ run: () => Promise<boolean>, interval: number, immediate?: boolean, doc?: { hidden: boolean, addEventListener: Function, removeEventListener: Function },
 *   now?: () => number, setTimer?: typeof setTimeout, clearTimer?: typeof clearTimeout }} o
 *   run resolves true on success, false on failure
 * @returns {{ stop: () => void, failures: () => number }}
 */
export function startPolling({ run, interval, immediate = false, doc = globalThis.document, now = () => Date.now(), setTimer = setTimeout, clearTimer = clearTimeout }) {
  let failures = 0
  let timer = null
  let stopped = false
  let running = false
  let last = now()
  const delay = () => (failures >= BACKOFF_AFTER ? Math.max(BACKOFF_MS, interval) : interval)

  const schedule = (ms) => {
    clearTimer(timer)
    timer = null
    if (stopped || doc?.hidden) return
    timer = setTimer(tick, Math.max(0, ms))
  }
  async function tick() {
    if (stopped || running) return
    running = true
    last = now()
    let ok = false
    try {
      ok = await run()
    } catch {
      ok = false
    }
    running = false
    failures = ok ? 0 : failures + 1
    schedule(delay())
  }
  const onVisibility = () => {
    if (doc.hidden) {
      clearTimer(timer)
      timer = null
    } else if (!running) {
      schedule(delay() - (now() - last))
    }
  }
  doc?.addEventListener('visibilitychange', onVisibility)
  if (immediate) tick()
  else schedule(delay())
  return {
    stop() {
      stopped = true
      clearTimer(timer)
      doc?.removeEventListener('visibilitychange', onVisibility)
    },
    failures: () => failures,
  }
}
