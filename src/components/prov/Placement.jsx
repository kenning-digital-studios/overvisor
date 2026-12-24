// SPDX-License-Identifier: AGPL-3.0-or-later
// Why this node: the API's placement answer in words, and every node with what it lacks.
import { CheckCircle2, MinusCircle } from 'lucide-react'
import { formatBytes } from '../../lib/format'
import { muted } from '../ui'

export default function Placement({ placement, compact = false }) {
  if (!placement) return null
  return (
    <div className="space-y-2 text-sm" data-testid="placement">
      <p><span className="font-semibold">{placement.auto ? 'Auto placement: ' : 'Node: '}</span><span data-testid="placement-why">{placement.why}</span></p>
      {!compact && (
        <ul className="grid gap-1 sm:grid-cols-2" aria-label="Nodes considered">
          {placement.candidates.map((c) => (
            <li key={c.node} className="flex items-start gap-2" data-node={c.node} data-ok={c.ok || undefined}>
              {c.ok
                ? <CheckCircle2 aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700 dark:text-emerald-400" />
                : <MinusCircle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />}
              <span><span className="font-mono font-medium">{c.node}</span>
                {c.node === placement.chosen && <span className="ml-1 rounded bg-cobalt/10 px-1 text-xs font-semibold text-cobalt-deep dark:bg-cobalt-soft/20 dark:text-cobalt-pale">chosen</span>}
                <span className={`block text-xs ${muted}`}>{c.ok ? `${formatBytes(c.free_mem)} free memory` : c.missing.join(', ')}</span></span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
