// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: boot order. value: boot.from(config) → { items: [{ key, on }] }; reorder with the arrows.
import { ArrowDown, ArrowUp } from 'lucide-react'
import { btnNeutral, muted } from '../ui'

export default function BootForm({ value, onChange, labels = {} }) {
  const move = (i, d) => {
    const items = [...value.items]
    const j = i + d
    if (j < 0 || j >= items.length) return
    ;[items[i], items[j]] = [items[j], items[i]]
    onChange({ items })
  }
  return (
    <ol className="space-y-1" data-testid="hw-boot-list">
      {value.items.map((it, i) => (
        <li key={it.key} className="flex items-center gap-2 text-sm">
          <span className={`w-5 text-right tabular-nums ${muted}`}>{i + 1}.</span>
          <label className="flex min-w-0 flex-1 items-center gap-2">
            <input type="checkbox" checked={it.on} onChange={(e) => onChange({ items: value.items.map((x) => (x.key === it.key ? { ...x, on: e.target.checked } : x)) })} className="h-4 w-4" />
            <span className="font-mono">{it.key}</span><span className={`truncate ${muted}`}>{labels[it.key] ?? ''}</span>
          </label>
          <button type="button" className={`${btnNeutral} px-1.5`} aria-label={`Move ${it.key} up`} onClick={() => move(i, -1)} disabled={i === 0}><ArrowUp aria-hidden="true" className="h-4 w-4" /></button>
          <button type="button" className={`${btnNeutral} px-1.5`} aria-label={`Move ${it.key} down`} onClick={() => move(i, 1)} disabled={i === value.items.length - 1}><ArrowDown aria-hidden="true" className="h-4 w-4" /></button>
        </li>
      ))}
    </ol>
  )
}
