// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-01: a job's progress page (create as template, deploy from template). Every VM with its step status, live;
// when done, a link to each VM. The tray polls the job; this page reads it from the tray's store.
import { ChevronRight } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useParams } from '../lib/router'
import { JobSteps, StepIcon, stepLook } from '../components/prov/JobSteps'
import JobStop from '../components/JobStop'
import { JobSignin } from '../components/PveSignin'
import { MoveOutcome } from '../components/MoveResult'
import { TaskLogDialog } from '../components/TaskTray'
import { Loading, PageError, card, focusRing, muted } from '../components/ui'
import { IS_LIVE } from '../data'
import { currentCluster } from '../lib/cluster'
import { jobProgress } from '../lib/tasks'
import { followJob, jobOf, knowTask, useTaskState } from '../lib/taskStore'
import { formatTimestamp } from '../lib/time'

export default function Job() {
  const { id } = useParams()
  const state = useTaskState()
  const [read, setRead] = useState(null) // the store keeps only the last hour's: an older one stays here as it was read
  const job = jobOf(state, id) ?? (read?.id === id ? read : null)
  const [error, setError] = useState(null)
  const [log, setLog] = useState(null)
  useEffect(() => {
    if (!IS_LIVE || !/^[0-9a-f]{16}$/.test(id ?? '')) return
    followJob(id).then(setRead, setError)
  }, [id])
  if (!IS_LIVE) return <p className={muted}>Prototype data: there are no jobs.</p>
  if (!/^[0-9a-f]{16}$/.test(id ?? '')) return <PageError error={new Error('Not a job id')} />
  if (error && !job?.chains?.length) return <PageError error={error} />
  if (!job || !job.chains?.length) return <Loading />
  const p = jobProgress(job)
  const running = job.phase === 'running'
  const look = job.waits ? 'waiting' : job.status
  return (
    <div className="space-y-6" data-testid="job-page" data-status={job.status}>
      <nav aria-label="Breadcrumb" className={`flex items-center gap-1 text-sm ${muted}`}>
        <Link to="/guests" className={`rounded hover:underline ${focusRing}`}>Guests</Link>
        <ChevronRight aria-hidden="true" className="h-4 w-4" />
        <span aria-current="page">{job.title}</span>
      </nav>
      <header className={`space-y-3 p-5 ${card}`}>
        <div className="flex flex-wrap items-center gap-3">
          <StepIcon status={look} className="h-6 w-6" />
          <h1 className="text-2xl font-semibold">{job.title}</h1>
          <span className="text-sm font-medium" data-testid="job-status" aria-live="polite">{stepLook(look).text}</span>
          <JobSignin job={job} cid={currentCluster()} />
          <JobStop job={job} className="ml-auto" />
        </div>
        <div role="progressbar" aria-label="Progress" aria-valuenow={running ? p.pct : 100} aria-valuemin={0} aria-valuemax={100} className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-white/10">
          <span className={`block h-full ${job.phase === 'failed' ? 'bg-rose-600' : job.phase === 'stopped' ? 'bg-slate-400 dark:bg-slate-500' : 'bg-cobalt dark:bg-cobalt-soft'}`} style={{ width: `${running ? p.pct : 100}%` }} />
        </div>
        {job.phase === 'stopped' && job.source?.outcome && <p className="text-sm" data-testid="job-outcome">{job.source.outcome.text}</p>}
        <p className={`text-sm ${muted}`}>
          {running ? (p.line ?? 'Starting…') : job.ended ? `Ended ${formatTimestamp(job.ended)}` : ''}
          {job.user ? ` · by ${job.user}` : ''}{job.created ? ` · started ${formatTimestamp(job.created)}` : ''}
          {job.chains.length > 1 ? ' · one VM at a time' : ''}
        </p>
      </header>
      {job.kind === 'move-cluster' && <MoveOutcome job={job} />}
      <JobSteps job={job} onLog={(s) => { knowTask(s.upid, s.node); setLog(s.upid) }} />
      {log && <TaskLogDialog upid={log} onClose={() => setLog(null)} />}
    </div>
  )
}
