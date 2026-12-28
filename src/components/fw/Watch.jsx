// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 4: the check after a change of what reaches the nodes: in the head line of the Network page, on each of its tabs, and where the change was made.
import { X } from 'lucide-react'
import { currentCluster } from '../../lib/cluster'
import { sectionOf } from '../../lib/fwdoors'
import { useWatch, viewOf, watcherOf } from '../../lib/fwwatch'
import { card, focusRing } from '../ui'
import { Steps } from './Doors'
import { Status } from './parts'

export function WatchHead() {
  const cid = currentCluster()
  const view = viewOf(useWatch(cid))
  return (
    <>
      {/* always there, so that a new state is read out */}
      <div role="status" className="min-w-0 flex-1 basis-72 empty:hidden" data-testid="fw-watch-head">
        {view && (
          <div className="flex items-start gap-2" data-state={view.silent ? 'silent' : view.status.tone}>
            <div className="min-w-0 [overflow-wrap:anywhere]"><Status status={view.status} /></div>
            {view.closable && (
              <button type="button" onClick={() => watcherOf(cid).close(view.id)} aria-label="Close this note about the last change" data-testid="fw-watch-close"
                className={`shrink-0 rounded-md p-1 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-white/10 ${focusRing}`}><X aria-hidden="true" className="h-4 w-4" /></button>
            )}
          </div>
        )}
      </div>
      {view?.steps.length > 0 && <section aria-label="What to do on the nodes" className={`w-full px-4 py-3 ${card}`} data-testid="fw-watch-steps"><Steps steps={view.steps} /></section>}
    </>
  )
}

/** The same where the change was made. @param {{ view: any, section: string }} p section: `sectionOf` */
export function WatchHere({ view, section }) {
  if (!view || sectionOf(view.op) !== section) return null
  return (
    <div className={`px-4 py-2.5 text-sm [overflow-wrap:anywhere] ${card}`} data-testid="fw-watch-here">
      <Status status={view.status} />
      {view.steps.length > 0 && <span className="mt-0.5 block text-xs">What to do is at the top of this page.</span>}
    </div>
  )
}
