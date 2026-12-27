// SPDX-License-Identifier: AGPL-3.0-or-later
// Guests list, bulk power (ACT-01): start, shut down or reboot several guests. Each guest is its own request and its
// own Proxmox task; they show together in the task tray. Guests the action does not apply to are left out and named.
import { Play, Power, RotateCw, X } from 'lucide-react'
import { useState } from 'react'
import { guestOps } from '../lib/guestOps'
import { useMe } from '../lib/session'
import { trackTask } from '../lib/taskStore'
import { toast } from '../lib/toasts'
import { ReasonButton } from './Gated'
import InlineConfirm from './InlineConfirm'
import { btnNeutral, muted } from './ui'

export const BULK = [
  { id: 'start', label: 'Start', icon: Play, applies: (g) => g.status === 'stopped', not: 'already running', verb: 'Start' },
  { id: 'shutdown', label: 'Shut down', icon: Power, applies: (g) => g.status === 'running', not: 'not running', verb: 'Shut down' },
  { id: 'reboot', label: 'Reboot', icon: RotateCw, applies: (g) => g.status === 'running', not: 'not running', verb: 'Reboot' },
]

/** Which selected guests an action applies to, and which it skips (and why). */
export function bulkPlan(action, guests) {
  const go = []
  const skip = []
  for (const g of guests) {
    if (g.template) skip.push({ g, why: 'a template' })
    else if (!action.applies(g)) skip.push({ g, why: action.not })
    else go.push(g)
  }
  return { go, skip }
}

/**
 * Send one power request per guest, all at once. Returns { ok: [...], failed: [{ g, error }] }.
 * @param {(node: string, vmid: number, body: object, guest: any) => Promise<{upid: string, node: string}>} power
 */
export async function runBulk(action, guests, power, track) {
  const results = await Promise.allSettled(guests.map((g) => power(g.node, g.vmid, { action: action.id }, g)))
  const ok = []
  const failed = []
  results.forEach((r, i) => {
    const g = guests[i]
    if (r.status === 'fulfilled') { ok.push(g); track(r.value, g) } else failed.push({ g, error: r.reason })
  })
  return { ok, failed }
}

export default function BulkBar({ selected, onClear, onSelectAll, shown }) {
  const { me } = useMe()
  const [pending, setPending] = useState(null)
  const action = BULK.find((a) => a.id === pending)
  const plan = action ? bulkPlan(action, selected) : null
  return (
    <div className="space-y-2" data-testid="bulk-bar">
      <div role="toolbar" aria-label="Selected guests" className="flex flex-wrap items-center gap-2 rounded-xl bg-slate-100 px-3 py-2 text-sm ring-1 ring-slate-200 dark:bg-white/[0.04] dark:ring-white/10">
        <span className="font-semibold tabular-nums" data-testid="bulk-count" role="status">{selected.length} selected</span>
        <button type="button" className="text-cobalt underline dark:text-cobalt-soft" onClick={onSelectAll}>Select all {shown} shown</button>
        <span className="ml-auto flex flex-wrap gap-2">
          {BULK.map((a) => {
            // UI-03: a bulk action that applies to none of the selection says why, under it
            const why = bulkPlan(a, selected).go.length ? null : !selected.length ? 'Select guests first' : selected.length === 1 ? `It is ${a.not}` : `All ${selected.length} are ${a.not}`
            return (
              <ReasonButton key={a.id} className={btnNeutral} data-bulk={a.id} reason={why} aria-pressed={pending === a.id} onClick={() => setPending(a.id)}>
                <a.icon aria-hidden="true" className="h-4 w-4" />{a.label}
              </ReasonButton>
            )
          })}
          <button type="button" className={btnNeutral} onClick={onClear}><X aria-hidden="true" className="h-4 w-4" />Done</button>
        </span>
      </div>
      {action && plan && (
        <InlineConfirm question={`${action.verb} ${plan.go.length} guest${plan.go.length === 1 ? '' : 's'}?`} effect={plan.go.map((g) => g.name).join(', ')}
          confirmLabel={`${action.verb} ${plan.go.length}`} disabled={plan.go.length === 0} reason={`None of the selected guests can ${action.verb.toLowerCase()} now.`} onCancel={() => setPending(null)} testid="bulk-confirm"
          onConfirm={async () => {
            const { ok, failed } = await runBulk(action, plan.go, (node, vmid, body, g) => guestOps(g.type === 'lxc' ? 'ct' : 'vm').power(node, vmid, body),
              (started, g) => trackTask(started, { label: `${action.verb} ${g.name}`, target: `${g.name} on ${g.node}`, by: me?.user ?? null, vmid: g.vmid }))
            if (ok.length) toast({ tone: 'info', title: `Started: ${action.verb} ${ok.length} guest${ok.length === 1 ? '' : 's'}`, body: 'Follow them in Tasks.' })
            setPending(null)
            if (failed.length) {
              toast({ tone: 'error', title: `${failed.length} not started`, body: failed.map((f) => `${f.g.name}: ${f.error?.message ?? f.error}`).join('\n') })
              onClear(failed.map((f) => f.g.vmid))
            } else onClear()
          }}>
          {plan.skip.length > 0 && <span className={`basis-full text-xs ${muted}`} data-testid="bulk-skip">Left out: {plan.skip.map((s) => `${s.g.name} (${s.why})`).join(', ')}.</span>}
        </InlineConfirm>
      )}
    </div>
  )
}
