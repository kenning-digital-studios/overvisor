// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from 'react'
import { getVm } from '../data'

/**
 * A guest read again when a form opens (LXC-01): the page's own data are as old as its last read, and a form that may restart a
 * container has to say so by what is true now. Read once per opening; `again` reads once more. `vm` null: nothing is read.
 * The API may answer from its cache of some seconds, so a form still has to handle the refusal of a container that runs since.
 * @param {{ node: string, vmid: number }|null} vm
 * @returns {{ state: 'reading'|'ok'|'error', status: string|null, config: Record<string, any>|null, error: any, again: () => void }}
 */
export function useGuestNow(vm) {
  const [round, setRound] = useState(0)
  const key = vm ? `${vm.node}/${vm.vmid}/${round}` : null
  const [got, setGot] = useState({ key: null, data: null, error: null })
  useEffect(() => {
    if (!vm) return undefined
    let live = true
    getVm(vm.node, vm.vmid).then((data) => live && setGot({ key, data, error: null }), (error) => live && setGot({ key, data: null, error }))
    return () => { live = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])
  const own = key !== null && got.key === key
  const status = own ? got.data?.status?.status ?? null : null
  const error = own ? got.error ?? (status ? null : new Error('the answer has no state')) : null
  return { state: !own ? 'reading' : error ? 'error' : 'ok', status, config: own ? got.data?.config ?? null : null, error, again: () => setRound((n) => n + 1) }
}
