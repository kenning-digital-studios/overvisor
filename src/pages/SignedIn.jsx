// SPDX-License-Identifier: AGPL-3.0-or-later
// Where the small window of a sign-in to Proxmox, or of a fresh one to Overvisor, ends: it tells the console's other pages and closes itself. A browser closes only a window that a
// script opened, so the page says what happened, too. A sign-in that failed stays open with its reason.
import { useEffect } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Notice } from '../components/fw/parts'
import { Loading, PageError, btnNeutral, card, focusRing } from '../components/ui'
import { getFreshSignin, getPveSignin } from '../data'
import { accountOf } from '../lib/personPve'
import { FRESH, tellOthers } from '../lib/pveSignin'
import { getSite } from '../lib/site'
import { useAsync } from '../lib/useAsync'

export default function SignedIn({ cid }) {
  const fresh = useParams().fresh === 'fresh'
  const read = useAsync(() => (fresh ? getFreshSignin() : getPveSignin(cid)), [cid, fresh])
  const a = accountOf(read.data ?? null, Date.now())
  const done = !!a?.signedIn
  useEffect(() => { document.title = `${fresh ? 'Sign-in' : 'Proxmox sign-in'} · ${getSite().name}` }, [fresh])
  useEffect(() => {
    if (!done) return
    tellOthers(fresh ? FRESH : cid)
    window.close()
  }, [done, cid, fresh])
  if (read.error) return <main className="p-4"><PageError error={read.error} /></main>
  if (read.data === undefined) return <main className="p-4"><Loading /></main>
  return (
    <main className="p-4" data-testid="signed-in-page">
      <div className={`mx-auto max-w-md space-y-3 p-5 text-sm [overflow-wrap:anywhere] ${card}`}>
        <h1 className="text-lg font-semibold">{done ? 'Signed in' : 'Not signed in'}{fresh ? ' again' : ' to Proxmox'}</h1>
        {done && <p role="status">Signed in, you can close this window.</p>}
        {!done && a?.problem && <Notice tone="warn" role="alert">{a.problem}</Notice>}
        {/* no way into the console from a small window without a sign-in */}
        {!done && <button type="button" className={btnNeutral} onClick={() => window.close()}>Close</button>}
        {done && <Link to={`/c/${cid}`} className={`inline-block rounded font-medium text-cobalt underline underline-offset-2 dark:text-cobalt-soft ${focusRing}`}>Open {cid}</Link>}
      </div>
    </main>
  )
}
