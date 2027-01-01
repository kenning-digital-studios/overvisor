// SPDX-License-Identifier: AGPL-3.0-or-later
// Asks what this person's own Proxmox account may do on one object, for may.js. Only where changes are made with that account and the person is signed in to it.
import { useEffect, useState } from 'react'
import { getMay } from '../data'
import { currentCluster } from './cluster'
import { accountOf } from './personPve'
import { startPolling } from './polling'
import { useSigninState } from './pveSignin'

const EVERY_MS = 30_000
/** An answer that came longer ago says nothing any more. */
export const MAY_MS = 60_000

/**
 * What this person's account may do on one object of the cluster being looked at; null while that is not known or does not matter.
 * @param {string|null} on vms/<id>, storage/<id>, nodes/<name> or cluster; null: not asked
 * @returns {{ path: string, privileges: string[] }|null}
 */
export function useMay(on) {
  const cid = currentCluster()
  const { answers, changed } = useSigninState()
  const answer = answers[cid] ?? null
  const asks = !!on && answer?.data.changes === 'person' && !!accountOf(answer, Date.now())?.signedIn
  const key = asks ? `${cid} ${on} ${changed}` : null // another sign-in is another answer
  const [got, setGot] = useState(/** @type {{ key: string, may: any }|null} */ (null))
  useEffect(() => {
    if (!key) return undefined
    let live = true, old = null
    const know = (may) => {
      if (!live) return
      clearTimeout(old)
      setGot(may && { key, may })
      if (may) old = setTimeout(() => setGot(null), MAY_MS)
    }
    const p = startPolling({ interval: EVERY_MS, immediate: true, run: () => getMay(cid, on).then((may) => { know(may); return true }, () => { know(null); return false }) })
    return () => { live = false; clearTimeout(old); p.stop() }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])
  return key && got?.key === key ? got.may : null
}
