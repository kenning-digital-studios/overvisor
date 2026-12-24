// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useState } from 'react'

/** useState backed by localStorage (JSON). Falls back to memory if storage is blocked. */
export function usePersistentState(key, initial, validate = () => true) {
  const [value, setValue] = useState(() => {
    try {
      const raw = localStorage.getItem(key)
      if (raw != null) {
        const v = JSON.parse(raw)
        if (validate(v)) return v
      }
    } catch { /* ignore */ }
    return initial
  })
  const set = useCallback(
    (next) => {
      setValue((prev) => {
        const v = typeof next === 'function' ? next(prev) : next
        try {
          localStorage.setItem(key, JSON.stringify(v))
        } catch { /* ignore */ }
        return v
      })
    },
    [key],
  )
  return [value, set]
}
