// SPDX-License-Identifier: AGPL-3.0-or-later
// The card "Proxmox account" of the cluster page: is this person signed in to Proxmox with their own account, until when, and what may that
// account do there. The sign-in leaves the page for the provider's and comes back to it. The card reads by itself, so nothing waits for it.
import { KeyRound } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { IS_LIVE, getPveSignin, opsFor } from '../../data'
import { accountOf, signinAddress } from '../../lib/personPve'
import { read as readSignin, tellOthers, useSigninState } from '../../lib/pveSignin'
import { formatClock } from '../../lib/time'
import { usePolling } from '../../lib/usePolling'
import { Chip, Notice, mono } from '../fw/parts'
import { btnDisabled, btnNeutral, btnPrimary, card, focusRing, hairline, muted } from '../ui'

const wrap = '[overflow-wrap:anywhere]'
const NOT_SIGNED_IN = { tone: 'none', label: 'Not signed in' }
const SIGNED_IN = { tone: 'good', label: 'Signed in' }
const UNKNOWN = { tone: 'unknown', label: 'Unknown' }

// The cluster whose sign-in this tab left for: after the way back the card is brought into sight once.
const LEFT = 'pm:pve-signin'
const leaveFor = (cid) => { try { sessionStorage.setItem(LEFT, cid) } catch { /* storage is blocked: the page opens at its top */ } }
function cameBack(cid) {
  try {
    if (sessionStorage.getItem(LEFT) !== cid) return false
    sessionStorage.removeItem(LEFT)
    return true
  } catch { return false }
}

function Rights({ rows }) {
  return (
    <table className="mt-2 w-full table-fixed text-left text-xs" data-testid="pve-account-rights">
      <thead className={muted}><tr><th scope="col" className="w-2/5 py-0.5 pr-2 font-medium">Area</th><th scope="col" className="py-0.5 font-medium">Rights</th></tr></thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i} className={`border-t align-top ${hairline}`}>
            <th scope="row" className={`py-1 pr-2 font-medium ${wrap}`}>{r.area} <span className={`${mono} font-normal ${muted}`}>{r.path}</span></th>
            <td className={`py-1 ${wrap}`}>
              <Chip status={r.status} />
              {r.missing.length > 0 && <span className="mt-0.5 block">Missing: <span className={mono}>{r.missing.join(', ')}</span></span>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

export default function ProxmoxAccount({ cid }) {
  const [round, setRound] = useState(null) // another value reads again
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const box = useRef(null)
  const { changed } = useSigninState() // signed in or out elsewhere on this page, or on another one
  const read = usePolling(() => getPveSignin(cid), [cid], IS_LIVE ? 60_000 : null, (round ?? 0) + changed || null)
  const a = accountOf(read.data, Date.now())
  const again = () => setRound((r) => (r ?? 0) + 1)

  const ends = a?.ends ?? null
  useEffect(() => {
    if (ends === null) return undefined
    const t = setTimeout(again, Math.max(0, ends - Date.now()) + 50) // a timer may be a little early
    return () => clearTimeout(t)
  }, [ends])
  // Back from the provider's page without a sign-in: the browser may show this page as it was left.
  useEffect(() => {
    const shown = (e) => { if (e.persisted) setBusy(false) }
    window.addEventListener('pageshow', shown)
    return () => window.removeEventListener('pageshow', shown)
  }, [])
  const there = a !== null
  useEffect(() => {
    if (!there || !cameBack(cid)) return
    box.current.scrollIntoView({ block: 'start' })
    box.current.focus({ preventScroll: true })
  }, [there, cid])

  if (!a && !read.error) return null

  const act = async () => {
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      if (a.signedIn) {
        await opsFor(cid).pveSignOut()
        again()
        readSignin(cid).catch(() => {})
        tellOthers(cid)
      } else {
        const to = signinAddress((await opsFor(cid).pveSignIn(`/c/${cid}`))?.go)
        leaveFor(cid)
        window.location.assign(to)
        return // busy until the page is gone
      }
    } catch (e) {
      setError(String(e.message ?? e))
    }
    setBusy(false)
  }
  const failed = read.error ?? read.lastError
  return (
    <section ref={box} tabIndex={-1} className={`min-w-0 scroll-mt-60 md:scroll-mt-24 px-3 pb-3 pt-2.5 ${card} ${focusRing}`} aria-labelledby="pve-account-h" data-testid="pve-account">
      <div className="flex flex-wrap items-center gap-2">
        <h2 id="pve-account-h" className="flex items-center gap-1.5 text-sm font-semibold"><KeyRound aria-hidden="true" className="h-4 w-4" />Proxmox account</h2>
        <span role="status"><Chip status={!a ? UNKNOWN : a.signedIn ? SIGNED_IN : NOT_SIGNED_IN} /></span>
        {a && (
          <button type="button" data-testid="pve-account-act" aria-disabled={busy || undefined} onClick={act}
            className={`ml-auto ${a.signedIn ? btnNeutral : btnPrimary} ${btnDisabled} !px-2 !py-0.5 !text-xs`}>
            {a.signedIn ? (busy ? 'Signing out…' : 'Sign out of Proxmox') : busy ? 'Signing in…' : 'Sign in to Proxmox'}
          </button>
        )}
      </div>
      {a?.signedIn && <p className={`mt-1.5 text-xs ${wrap}`} data-testid="pve-account-who">Signed in as <span className="font-medium">{a.as}</span>{a.until !== null && <> until <span className={mono}>{formatClock(a.until)}</span></>}</p>}
      {error && <p role="alert" className={`mt-1.5 text-xs text-rose-800 dark:text-rose-300 ${wrap}`} data-testid="pve-account-error">{error}</p>}
      {failed && <p className={`mt-1.5 text-xs text-rose-800 dark:text-rose-300 ${wrap}`} data-testid="pve-account-unread">Could not be read: {String(failed.message ?? failed)}</p>}
      {a?.problem && <div className={`mt-2 ${wrap}`}><Notice tone="warn" testid="pve-account-problem">{a.problem}</Notice></div>}
      {a?.rights?.length > 0 && <Rights rows={a.rights} />}
      {a && <p className={`mt-2 text-xs ${muted}`}>{read.data.data.changes === 'person' ? 'Changes are made with this account.' : 'Changes are still made with Overvisor\'s own account.'}</p>}
    </section>
  )
}
