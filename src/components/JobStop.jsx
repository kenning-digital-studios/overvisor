// SPDX-License-Identifier: AGPL-3.0-or-later
// Stop for a job that imports several VMs: the running one goes on, the ones after it are skipped. Only while there is one to skip.
// And for any job while it waits for its person's sign-in to Proxmox: nothing of it runs then.
import { Square } from 'lucide-react'
import { useState } from 'react'
import { ops } from '../data'
import { followJob } from '../lib/taskStore'
import { useWriteGate } from './Gated'
import { btnNeutral, muted } from './ui'

export default function JobStop({ job, className = '' }) {
  const gate = useWriteGate()
  const [state, setState] = useState({ asked: false, error: null })
  if (job.phase !== 'running' || !gate.allowed || !(job.waits || (job.kind === 'import' && job.chains?.some((c) => c.status === 'pending')))) return null
  const stop = async () => {
    setState({ asked: true, error: null })
    try {
      await ops.stopImports(job.id)
      followJob(job.id).catch(() => {})
    } catch (error) { setState({ asked: false, error }) }
  }
  return (
    <span className={`flex flex-wrap items-center gap-2 text-sm ${className}`}>
      {state.asked ? <span role="status" className={muted} data-testid="job-stopping">{job.waits ? 'Stopping…' : 'Stops after the running VM'}</span> : (
        <button type="button" className={btnNeutral} onClick={stop} aria-label={`Stop ${job.title}${job.waits ? '' : ' after the running VM'}`} data-testid="job-stop"><Square aria-hidden="true" className="h-4 w-4" />Stop</button>
      )}
      {state.error && <span role="alert" className="text-rose-800 dark:text-rose-300">{String(state.error.message ?? state.error)}</span>}
    </span>
  )
}
