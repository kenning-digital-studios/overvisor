// SPDX-License-Identifier: AGPL-3.0-or-later
// The live connection's state, in the header (LIVE-01). Only shown for a live adapter; the example data keep their footer.
import { useEffect, useId, useState, useSyncExternalStore } from 'react'
import { getLiveStatus, subscribeLiveStatus } from '../data/liveStatus'
import { describeLive } from '../lib/liveLabel'
import Tooltip from './Tooltip'
import { focusRing } from './ui'

const TONES = {
  // Live data is cyan, as the charts' live line; green is a state of the cluster, not of the connection.
  live: 'bg-cyan-tint text-cyan-deep ring-cyan-deep/30 dark:bg-cyan/10 dark:text-cyan-pale dark:ring-cyan/40',
  amber: 'bg-amber-100 text-amber-900 ring-amber-600/30 dark:bg-amber-500/15 dark:text-amber-200 dark:ring-amber-400/30',
  red: 'bg-rose-100 text-rose-900 ring-rose-600/30 dark:bg-rose-500/15 dark:text-rose-200 dark:ring-rose-400/30',
  neutral: 'bg-slate-100 text-slate-700 ring-slate-300 dark:bg-white/5 dark:text-slate-300 dark:ring-white/15',
}
const REASON_TONES = { amber: 'text-amber-900 dark:text-amber-200', red: 'text-rose-800 dark:text-rose-300', neutral: 'text-slate-600 dark:text-slate-400' }
const DOTS = { live: 'bg-cyan-line dark:bg-cyan', amber: 'bg-amber-500', red: 'bg-rose-500', neutral: 'bg-slate-400' }

export default function LiveLabel() {
  const status = useSyncExternalStore(subscribeLiveStatus, getLiveStatus)
  const id = useId()
  const [now, setNow] = useState(() => Date.now() / 1000)
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now() / 1000), 1000)
    return () => clearInterval(t)
  }, [])
  const d = describeLive(status, now)
  // ACT-01: the API checks the ID token on every call. When it has expired (about an hour after sign-in, unless
  // oauth2-proxy refreshed it), /oauth2/start signs in again (silently while its session lasts) and comes back to this page.
  const signIn = status.state === 'signed_out' && typeof window !== 'undefined'
    ? `/oauth2/start?rd=${encodeURIComponent(window.location.pathname + window.location.search)}` : null
  // UI-03 review F1: a state that is not plain "Live" says why and what to do in visible text, not only on hover.
  // The pill points at it (aria-describedby); its tooltip stays only as the description of a healthy connection.
  const why = d.reason ? `${id}-why` : undefined
  const pill = (
    <span tabIndex={0} role="status" data-testid="live-status" data-state={status.state} aria-describedby={why}
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold tabular-nums ring-1 ring-inset ${TONES[d.tone]} ${focusRing}`}>
      <span aria-hidden="true" className={`h-2 w-2 rounded-full ${DOTS[d.tone]}`} />
      {/* The age has a fixed width: the bar must not move when it goes from 9 to 10 seconds. */}
      {d.age ? <span>{d.lead} · <span data-testid="live-age" className="inline-block min-w-[3.25rem]">{d.age}</span></span> : d.text}
    </span>
  )
  return (
    <>
    {d.reason ? pill : <Tooltip content={d.tip}>{pill}</Tooltip>}
    {signIn && <a href={signIn} data-testid="sign-in-again" className={`rounded text-xs font-semibold text-cobalt underline dark:text-cobalt-soft ${focusRing}`}>Sign in again</a>}
    {d.reason && (
      <p id={why} data-testid="live-reason" className={`order-last basis-full text-xs leading-snug sm:text-right ${REASON_TONES[d.tone] ?? ''}`}>{d.reason}</p>
    )}
    </>
  )
}
