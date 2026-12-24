// SPDX-License-Identifier: AGPL-3.0-or-later
// Whether a CSS media query matches now, following changes (window.matchMedia). Without matchMedia (tests, SSR) it
// answers `fallback`.
import { useSyncExternalStore } from 'react'

const has = () => typeof window !== 'undefined' && typeof window.matchMedia === 'function'

export function useMediaQuery(query, fallback = true) {
  return useSyncExternalStore(
    (cb) => {
      if (!has()) return () => {}
      const m = window.matchMedia(query)
      m.addEventListener?.('change', cb)
      return () => m.removeEventListener?.('change', cb)
    },
    () => (has() ? window.matchMedia(query).matches : fallback),
    () => fallback,
  )
}
