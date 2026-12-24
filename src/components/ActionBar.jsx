// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-02: the VM header's action bar. One row that never wraps: when the items do not fit, they collapse from the
// right into ⋯ More (each as a group of the More menu), so nothing moves to a second row and nothing overflows.
// Widths are measured while an item is shown and remembered, so the bar can grow back when there is room again.
import { useLayoutEffect, useRef, useState } from 'react'
import { visibleCount } from '../lib/vmMenus'

/**
 * @param {{ items: Array<{ key: string, node: React.ReactNode }>, more: (hiddenKeys: string[]) => React.ReactNode,
 *   label: string, testid?: string }} props
 */
export default function ActionBar({ items, more, label, testid }) {
  const box = useRef(null)
  const moreRef = useRef(null)
  const refs = useRef({})
  const widths = useRef({})
  const [count, setCount] = useState(items.length)

  const measure = () => {
    const el = box.current
    if (!el) return
    for (const it of items) {
      const node = refs.current[it.key]
      if (node) widths.current[it.key] = node.offsetWidth
    }
    const known = items.map((it) => widths.current[it.key] ?? 120)
    const space = el.clientWidth
    const moreW = moreRef.current?.offsetWidth ?? 80
    const n = visibleCount(known, space, moreW, 6)
    setCount((c) => (c === n ? c : n))
  }

  useLayoutEffect(measure)
  useLayoutEffect(() => {
    const el = box.current
    if (!el || typeof ResizeObserver === 'undefined') return undefined
    const ro = new ResizeObserver(() => measure())
    ro.observe(el)
    return () => ro.disconnect()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const shown = items.slice(0, count)
  const hidden = items.slice(count).map((it) => it.key)
  return (
    <div ref={box} role="toolbar" aria-label={label} data-testid={testid} data-collapsed={hidden.length || undefined}
      className="flex min-w-0 flex-nowrap items-center gap-1.5 overflow-hidden p-1 -m-1">
      {shown.map((it) => (
        <span key={it.key} ref={(el) => { refs.current[it.key] = el }} data-bar-item={it.key} className="inline-flex shrink-0">{it.node}</span>
      ))}
      <span ref={moreRef} className="inline-flex shrink-0">{more(hidden)}</span>
    </div>
  )
}
