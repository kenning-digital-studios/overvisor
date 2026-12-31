// SPDX-License-Identifier: AGPL-3.0-or-later
// A job's VMs and their steps (clone → configure → resize → HA → start), each with its status; used by the progress
// page (full) and the task tray (compact).
import { CircleCheck, CircleDashed, CirclePause, CircleX, Loader2, MinusCircle, TriangleAlert } from 'lucide-react'
import { Link } from '../../lib/router'
import { focusRing, muted } from '../ui'

const ICON = {
  pending: { icon: CircleDashed, cls: 'text-slate-400 dark:text-slate-500', text: 'Waiting' },
  waiting: { icon: CirclePause, cls: 'text-slate-600 dark:text-slate-300', text: 'Waiting' },
  running: { icon: Loader2, cls: 'animate-spin text-cobalt motion-reduce:animate-none dark:text-cobalt-pale', text: 'Running' },
  ok: { icon: CircleCheck, cls: 'text-emerald-700 dark:text-emerald-400', text: 'Done' },
  warnings: { icon: TriangleAlert, cls: 'text-amber-700 dark:text-amber-300', text: 'Done with warnings' },
  failed: { icon: CircleX, cls: 'text-rose-700 dark:text-rose-300', text: 'Failed' },
  skipped: { icon: MinusCircle, cls: 'text-slate-400 dark:text-slate-500', text: 'Skipped' },
  stopped: { icon: MinusCircle, cls: 'text-slate-500 dark:text-slate-400', text: 'Stopped' },
  interrupted: { icon: CircleX, cls: 'text-rose-700 dark:text-rose-300', text: 'Interrupted (the API restarted)' },
}
export const stepLook = (status) => ICON[status] ?? ICON.pending

export function StepIcon({ status, className = 'h-4 w-4' }) {
  const s = stepLook(status)
  const Icon = s.icon
  return <Icon aria-hidden="true" className={`${className} shrink-0 ${s.cls}`} />
}

/** Compact: one line per VM with its steps as icons (the tray). */
export function JobStepsCompact({ job }) {
  return (
    <ul className="mt-1 space-y-0.5 text-xs">
      {(job.chains ?? []).map((c) => (
        <li key={`${c.vmid}-${c.name}`} className="flex items-center gap-2">
          <span className="w-28 truncate font-mono">{c.name}</span>
          <span className="flex items-center gap-1" aria-label={c.steps.map((s) => `${s.label}: ${stepLook(s.status).text}`).join(', ')}>
            {c.steps.map((s) => <StepIcon key={s.key} status={s.status} className="h-3.5 w-3.5" />)}
          </span>
        </li>
      ))}
    </ul>
  )
}

/** Full: a card per VM, each step with its status, detail and log; a link to the VM when it exists. A container (LXC-01) is there once it was
 * created, also when a later step failed: its page is where to go then. */
export function JobSteps({ job, onLog }) {
  const ct = job.kind === 'create-container'
  const made = (c) => ct && ['ok', 'warnings'].includes(c.steps.find((s) => s.key === 'create')?.status)
  const move = job.kind === 'move-cluster'  // the VM is on another cluster then: MoveOutcome has the links
  const done = job.status !== 'running'
  const look = (c) => (c.status === 'running' && c.steps.some((s) => s.status === 'waiting') ? 'waiting' : c.status)
  return (
    <ol className="space-y-3" data-testid="job-chains">
      {(job.chains ?? []).map((c) => (
        <li key={`${c.vmid}-${c.name}`} className="rounded-lg p-4 ring-1 ring-slate-200 dark:ring-white/10" data-testid="job-chain" data-status={c.status} data-vmid={c.vmid}>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <StepIcon status={look(c)} className="h-5 w-5" />
            <span className="font-semibold">{c.name}</span>
            <span className={`text-sm ${muted}`}>{ct ? 'CT' : 'VM'} <span className="font-mono">{c.vmid}</span> on <span className="font-mono">{c.node}</span></span>
            <span className="text-sm" data-testid="chain-status">{stepLook(look(c)).text}</span>
            {done && !move && (['ok', 'warnings'].includes(c.status) || made(c)) && (
              <Link to={`/guests/${c.vmid}`} className={`ml-auto text-sm font-medium text-cobalt underline underline-offset-2 dark:text-cobalt-pale ${focusRing}`} data-testid="job-vm-link">Open {c.name}</Link>
            )}
          </div>
          <ol className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
            {c.steps.map((s) => (
              <li key={s.key} className="flex items-start gap-2 text-sm" data-testid="job-step" data-step={s.key} data-status={s.status}>
                <StepIcon status={s.status} className="mt-0.5 h-4 w-4" />
                <span className="min-w-0">
                  <span className="block font-medium">{s.label}</span>
                  <span className={`block text-xs ${muted}`}>{stepLook(s.status).text}</span>
                  {s.detail && !(move && s.detail === job.source?.outcome?.text) && <span className={`block break-words text-xs ${s.status === 'failed' ? 'text-rose-800 dark:text-rose-300' : muted}`}>{s.detail}</span>}
                  {s.upid && onLog && <button type="button" onClick={() => onLog(s)} className={`text-xs text-cobalt underline underline-offset-2 dark:text-cobalt-pale ${focusRing}`}>Log</button>}
                </span>
              </li>
            ))}
          </ol>
        </li>
      ))}
    </ol>
  )
}
