// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 and SDN-01, phase 2: the bar at the top of every tab of the Network page during and after an apply: which node, or SDN, how it goes and since when; when a node does not
// answer, the steps for its console.
import { X } from 'lucide-react'
import { useState } from 'react'
import { currentCluster } from '../../lib/cluster'
import { netWatcherOf, useNetWatch, viewOf } from '../../lib/netwatch'
import { useMe, writeGate } from '../../lib/session'
import { Status } from '../fw/parts'
import { btnNeutral, card, focusRing } from '../ui'
import { Recoveries } from './parts'
import StopWaiting from './StopWaiting'

export default function NetWatch() {
  const cid = currentCluster()
  const view = viewOf(useNetWatch(cid))
  const { me } = useMe()
  const [ending, setEnding] = useState(null) // what is waited for no longer, once its name is typed: { node }, null for SDN
  const about = view?.kind === 'sdn' ? 'the apply of SDN' : view?.node
  return (
    <>
    <div className={view ? `px-4 py-3 ${card}` : 'hidden'} data-testid="net-watch" data-node={view?.node ?? undefined} data-kind={view?.kind} data-state={view ? (view.silent ? 'silent' : view.status.tone) : undefined}>
      <div className="flex items-start gap-2">
        {/* always there, so that a new state is read out */}
        <div role="status" className="min-w-0 flex-1 whitespace-pre-line [overflow-wrap:anywhere]">{view && <Status status={view.status} wrap />}</div>
        {view?.endable && writeGate(me).allowed && <button type="button" className={`${btnNeutral} shrink-0`} onClick={() => setEnding({ node: view.node })} data-testid="net-stop">Stop waiting…</button>}
        {view?.closable && (
          <button type="button" onClick={() => netWatcherOf(cid).close(view.id)} aria-label={`Close this note about ${about}`} data-testid="net-watch-close"
            className={`shrink-0 rounded-md p-1 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-white/10 ${focusRing}`}><X aria-hidden="true" className="h-4 w-4" /></button>
        )}
      </div>
      {view?.recoveries.length > 0 && (view.urgent
        ? <section aria-label={`What to do on ${view.node ?? 'the nodes'}`} className="mt-3"><Recoveries list={view.recoveries} named={view.kind === 'sdn'} /></section>
        : !view.closable && <details className="mt-2 text-sm"><summary className={`w-fit cursor-pointer rounded ${focusRing}`}>Recovery steps</summary><div className="mt-2"><Recoveries list={view.recoveries} named={view.kind === 'sdn'} /></div></details>)}
    </div>
    {/* outside the bar, which goes when the node answers meanwhile */}
    {ending && <StopWaiting node={ending.node} name={ending.node ?? cid} onClose={() => setEnding(null)} />}
    </>
  )
}
