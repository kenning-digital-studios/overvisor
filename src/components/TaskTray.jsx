// SPDX-License-Identifier: AGPL-3.0-or-later
import { Check, ClipboardCopy, ListChecks, Loader2, Square, X } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { IS_LIVE } from '../data'
import { currentCluster } from '../lib/cluster'
import { STATUS_MS, loadLog, stopTask, useTaskState } from '../lib/taskStore'
import { Link } from '../lib/router'
import { chipText, jobProgress, progressOf, runningCount, titleOf, visible, visibleJobs, whoOf, wordOf } from '../lib/tasks'
import { JobStepsCompact } from './prov/JobSteps'
import { formatTimestamp } from '../lib/time'
import Dialog from './Dialog'
import { GatedButton } from './Gated'
import JobStop from './JobStop'
import { JobSignin } from './PveSignin'
import Tooltip from './Tooltip'
import { btnNeutral, ease, focusRing, muted } from './ui'

const CHIP = {
  running: 'bg-cobalt-tint text-cobalt-deep ring-cobalt/30 dark:bg-cobalt-soft/10 dark:text-cobalt-pale dark:ring-cobalt-soft/30',
  ok: 'bg-emerald-50 text-emerald-800 ring-emerald-600/30 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/30',
  warnings: 'bg-amber-50 text-amber-900 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30',
  failed: 'bg-rose-50 text-rose-800 ring-rose-600/30 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30',
  stopped: 'bg-slate-100 text-slate-700 ring-slate-400/30 dark:bg-white/5 dark:text-slate-300 dark:ring-white/15',
}

export function ResultChip({ e }) {
  return (
    <span data-testid="task-result" data-phase={e.phase} className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${CHIP[e.waits ? 'stopped' : e.phase]}`}>
      {e.phase === 'running' && !e.waits && <Loader2 aria-hidden="true" className="h-3 w-3 animate-spin motion-reduce:animate-none" />}
      {e.stopping && e.phase === 'running' ? 'Stopping…' : chipText(e)}
    </span>
  )
}

const targetOf = (e, word = 'VM') => e.target || [e.id && /^\d+$/.test(e.id) ? `${word} ${e.id}` : e.id, e.node].filter(Boolean).join(' on ')

/** For an HA task: what the HA manager did after it (the LRM's tasks, a move to another node). */
function HaFollow({ e }) {
  return (
    <p data-testid="ha-follow" className="rounded-lg bg-cobalt-tint px-3 py-2 text-sm text-cobalt-deep ring-1 ring-cobalt/20 dark:bg-cobalt-soft/10 dark:text-cobalt-pale dark:ring-cobalt-soft/25">
      {e.phase === 'running' ? 'Proxmox handed this to the HA manager; following the guest. ' : 'Followed through the HA manager. '}
      {e.follow.note}
    </p>
  )
}

/** One task's log: live tail every 2 s while it runs, monospace, copy button, stop for tasks Overvisor started. `word`: what the guest is, "CT" or "VM". */
export function TaskLogDialog({ upid, onClose, word = 'VM' }) {
  const state = useTaskState()
  const e = state.byUpid[upid]
  const pre = useRef(null)
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState(null)
  const running = e?.phase === 'running'
  useEffect(() => {
    if (!e) return undefined
    let alive = true
    const pull = () => loadLog(state.byUpid[upid] ?? e).catch((err) => alive && setError(err))
    pull()
    const t = running ? setInterval(pull, STATUS_MS) : null
    return () => { alive = false; if (t) clearInterval(t) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [upid, running])
  useEffect(() => { if (pre.current) pre.current.scrollTop = pre.current.scrollHeight }, [e?.log.length])
  if (!e) return null
  const text = e.log.map((l) => l.t).join('\n')
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1500) } catch { setCopied(false) }
  }
  return (
    <Dialog open wide onClose={onClose} title={`${titleOf(e, word)} · ${targetOf(e, word)}`} labelledBy="task-log-title"
      footer={(
        <>
          <span className={`mr-auto break-all text-xs ${muted}`}>{e.upid}</span>
          {e.mine && running && (
            <GatedButton className={btnNeutral} testid="task-stop" tip="Stops the Proxmox task (what it already did stays done)."
              onClick={() => stopTask(e).catch(setError)} label="Stop task">
              <Square aria-hidden="true" className="h-4 w-4" />Stop task
            </GatedButton>
          )}
          <button type="button" className={btnNeutral} onClick={copy} data-testid="task-log-copy">
            {copied ? <Check aria-hidden="true" className="h-4 w-4" /> : <ClipboardCopy aria-hidden="true" className="h-4 w-4" />}{copied ? 'Copied' : 'Copy log'}
          </button>
          <button type="button" className={btnNeutral} onClick={onClose}>Close</button>
        </>
      )}>
      <div className="space-y-3 text-sm">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <ResultChip e={e} />
          <span>{whoOf(e)}</span>
          {e.starttime && <span className={muted}>started {formatTimestamp(e.starttime)}</span>}
          {e.endtime && <span className={muted}>ended {formatTimestamp(e.endtime)}</span>}
          {e.exitstatus && e.phase !== 'ok' && <span className="font-medium">{e.exitstatus}</span>}
        </div>
        {e.follow && <HaFollow e={e} />}
        <pre ref={pre} data-testid="task-log" data-scroll-region="y" tabIndex={0} aria-label="Task log"
          className={`max-h-[55vh] min-h-[12rem] overflow-auto whitespace-pre-wrap break-all rounded-lg bg-slate-950 p-3 font-mono text-xs leading-5 text-slate-100 ring-1 ring-white/10 ${focusRing}`}>
          {text || (running ? 'Waiting for output…' : 'No output.')}
        </pre>
        {error && <p role="alert" className="text-rose-700 dark:text-rose-300">{String(error.message ?? error)}</p>}
      </div>
    </Dialog>
  )
}

/** Header, right: the running count, and the panel with Overvisor's tasks first, then the cluster's last hour. */
export default function TaskTray({ guests = null }) {
  const state = useTaskState()
  const [open, setOpen] = useState(false)
  const [logOf, setLogOf] = useState(null)
  const panel = useRef(null)
  const button = useRef(null)
  const now = Math.floor(Date.now() / 1000)
  const rows = useMemo(() => visible(state, now), [state, now])
  const jobs = useMemo(() => visibleJobs(state, now), [state, now])
  const running = runningCount(state)

  useEffect(() => {
    if (!open) return undefined
    const onKey = (e) => { if (e.key === 'Escape' && !logOf) { setOpen(false); button.current?.focus() } }
    const onDown = (e) => { if (!logOf && panel.current && !panel.current.contains(e.target) && !button.current?.contains(e.target)) setOpen(false) }
    window.addEventListener('keydown', onKey)
    window.addEventListener('mousedown', onDown)
    panel.current?.focus()
    return () => { window.removeEventListener('keydown', onKey); window.removeEventListener('mousedown', onDown) }
  }, [open, logOf])

  if (!IS_LIVE) return null
  return (
    <div className="relative">
      <Tooltip content={`Tasks: ${running} running${running ? '' : ''}. Changes made here, and the cluster's tasks of the last hour.`}>
        <button ref={button} type="button" aria-expanded={open} aria-controls="task-panel" data-testid="task-tray" onClick={() => setOpen((o) => !o)}
          aria-label={`Tasks, ${running} running`}
          className={`relative inline-flex items-center gap-1.5 rounded-lg bg-white/60 px-2.5 py-1.5 text-sm ring-1 ring-inset ring-slate-300 hover:bg-white dark:bg-white/5 dark:ring-white/10 dark:hover:bg-white/10 ${ease} ${focusRing}`}>
          <ListChecks aria-hidden="true" className="h-4 w-4" />
          <span>Tasks</span>
          {/* On the corner, so that a running task adds no width: the top bar stays one row at 1920 px (e2e/brand.spec.js) */}
          {running > 0 && <span data-testid="task-running-count" className="absolute -right-1.5 -top-1.5 rounded-full bg-cobalt px-1.5 text-xs font-semibold tabular-nums text-white">{running}</span>}
        </button>
      </Tooltip>
      {open && (
        <section ref={panel} id="task-panel" role="region" aria-label="Tasks" tabIndex={-1} data-testid="task-panel"
          className="absolute right-0 top-full z-50 mt-2 w-[min(36rem,calc(100vw-2rem))] overflow-hidden rounded-xl bg-white shadow-2xl ring-1 ring-slate-200 focus:outline-none dark:bg-surface dark:ring-white/10">
          <div className="flex items-center justify-between border-b border-slate-200 px-4 py-2 dark:border-white/[0.08]">
            <h2 className="text-sm font-semibold">Tasks</h2>
            <button type="button" onClick={() => setOpen(false)} aria-label="Close tasks" className={`rounded p-1 hover:bg-slate-100 dark:hover:bg-white/10 ${focusRing}`}><X aria-hidden="true" className="h-4 w-4" /></button>
          </div>
          <ul data-scroll-region="y" className="max-h-[60vh] divide-y divide-slate-100 overflow-y-auto dark:divide-white/[0.06]">
            {rows.length === 0 && jobs.length === 0 && <li className={`px-4 py-6 text-center text-sm ${muted}`}>No tasks in the last hour.</li>}
            {jobs.map((j) => {
              const p = jobProgress(j)
              return (
                <li key={j.id} data-testid="job-row" data-job={j.id} data-mine={j.mine || undefined}>
                  <Link to={`/jobs/${j.id}`} onClick={() => setOpen(false)} className={`block px-4 py-2.5 text-sm hover:bg-slate-50 dark:hover:bg-white/[0.04] ${focusRing}`}>
                    <span className="flex items-center gap-2">
                      <span className="min-w-0 flex-1 truncate font-medium">{j.title}</span>
                      <ResultChip e={{ phase: j.phase, waits: j.waits, stopping: false }} />
                    </span>
                    <span className={`mt-0.5 flex flex-wrap gap-x-3 text-xs ${muted}`}>
                      <span>{j.kind === 'create-container' ? '1 container' : `${j.chains?.length ?? 0} VM${j.chains?.length === 1 ? '' : 's'}`}</span>
                      {j.user && <span>{j.user}</span>}
                      {j.created && <span>{formatTimestamp(j.created)}</span>}
                      {j.phase === 'running' && p.line && <span>{p.line}</span>}
                    </span>
                    <JobStepsCompact job={j} />
                    {j.phase !== 'ok' && j.source?.outcome && <span className={`mt-1 block text-xs ${j.phase === 'failed' ? 'text-rose-700 dark:text-rose-300' : j.phase === 'stopped' ? muted : 'text-amber-800 dark:text-amber-300'}`}>{j.source.outcome.text}</span>}
                  </Link>
                  <JobStop job={j} className="px-4 pb-2.5" />
                  <JobSignin job={j} cid={currentCluster()} className="px-4 pb-2.5" />
                </li>
              )
            })}
            {rows.map((e) => {
              const p = progressOf(e)
              return (
                <li key={e.upid} data-testid="task-row" data-upid={e.upid} data-mine={e.mine || undefined}>
                  <button type="button" onClick={() => setLogOf(e.upid)} className={`block w-full px-4 py-2.5 text-left text-sm hover:bg-slate-50 dark:hover:bg-white/[0.04] ${focusRing}`}>
                    <span className="flex items-center gap-2">
                      <span className="min-w-0 flex-1 truncate font-medium">{titleOf(e, wordOf(e, guests))}</span>
                      <ResultChip e={e} />
                    </span>
                    <span className={`mt-0.5 flex flex-wrap gap-x-3 text-xs ${muted}`}>
                      <span>{targetOf(e, wordOf(e, guests))}</span>
                      <span>{whoOf(e)}</span>
                      {e.starttime && <span>{formatTimestamp(e.starttime)}</span>}
                    </span>
                    {e.phase === 'running' && !e.follow && (p.pct != null || p.line) && (
                      <span className="mt-1 flex items-center gap-2 text-xs">
                        {p.pct != null && (
                          <span role="progressbar" aria-valuenow={p.pct} aria-valuemin={0} aria-valuemax={100} aria-label="Progress" className="h-1.5 w-24 shrink-0 overflow-hidden rounded-full bg-slate-200 dark:bg-white/10">
                            <span className="block h-full bg-cobalt dark:bg-cobalt-soft" style={{ width: `${p.pct}%` }} />
                          </span>
                        )}
                        {p.line && <span className={`truncate font-mono ${muted}`}>{p.line}</span>}
                      </span>
                    )}
                    {e.follow?.note && (e.phase === 'running' || e.follow.moved) && (
                      <span data-testid="task-ha-note" className="mt-1 block truncate text-xs text-cobalt-deep dark:text-cobalt-pale">{e.phase === 'running' ? e.follow.note : `HA moved it to ${e.follow.moved}`}</span>
                    )}
                    {e.phase === 'failed' && e.exitstatus && <span className="mt-1 block truncate text-xs text-rose-700 dark:text-rose-300">{e.exitstatus}</span>}
                  </button>
                </li>
              )
            })}
          </ul>
        </section>
      )}
      {logOf && <TaskLogDialog upid={logOf} word={wordOf(state.byUpid[logOf] ?? {}, guests)} onClose={() => setLogOf(null)} />}
    </div>
  )
}
