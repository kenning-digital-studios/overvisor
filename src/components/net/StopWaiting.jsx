// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2: "Stop waiting" in the bar, for SDN-01 too: the way out when a node does not answer after its apply and will not soon. Nothing is sent to that node.
import { useEffect, useId, useRef, useState } from 'react'
import { networkWriter } from '../../data'
import { confirmMatches } from '../../lib/confirm'
import { invalidate } from '../../lib/invalidate'
import { outcomeOf, refusal } from '../../lib/netforms'
import { netWatcherOf, stopped } from '../../lib/netwatch'
import Dialog from '../Dialog'
import { SlotFooter } from '../FooterSlot'
import { SubmitButton, focusProblem } from '../Gated'
import { mono } from '../fw/parts'
import { btnNeutral, input } from '../ui'
import { Reasons, btnDanger } from './parts'

/** @param {{ node: string|null, name: string, onClose: () => void }} p node: null after an apply of SDN; name: what is typed, the node or the cluster */
export default function StopWaiting({ node, name, onClose }) {
  const id = useId()
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(null)
  const field = useRef(null)
  useEffect(() => { const t = requestAnimationFrame(() => field.current?.focus()); return () => cancelAnimationFrame(t) }, [])
  const reason = busy || confirmMatches(typed, name) ? null : `Type ${name} above to confirm.`
  const submit = async (e) => {
    e.preventDefault()
    if (busy) return
    if (reason) { focusProblem(field.current); return }
    setBusy(true)
    setFailed(null)
    try {
      await (await networkWriter()).stopWaiting({ confirm: typed })
      onClose()
    } catch (err) {
      setFailed(err)
    } finally {
      setBusy(false)
      netWatcherOf().look()
      invalidate()
    }
  }
  return (
    <Dialog open onClose={onClose} labelledBy={`${id}-title`} title={node === null ? 'Stop waiting for the nodes' : <>Stop waiting for <span className="font-mono">{node}</span></>}>
      <form id={`${id}-form`} onSubmit={submit} noValidate className="space-y-3 text-sm" data-testid="net-stop-dialog">
        <p data-testid="net-stop-text">{stopped(node)}</p>
        <p>{node === null ? 'Repair each node that does not answer on its own console.' : 'Repair it on its own console.'} The recovery steps stay in the bar for a day. Copy them if the repair takes longer.</p>
        <div aria-live="polite" className="empty:hidden">{failed && <Reasons refused={refusal(failed)} label={outcomeOf(failed) === 'no' ? 'Refused' : 'Not known'} tone={outcomeOf(failed) === 'no' ? 'bad' : 'unknown'} />}</div>
        <label className="block space-y-1">
          <span>Type <span className={`rounded bg-slate-100 px-1 font-semibold dark:bg-raised ${mono}`}>{name}</span> to confirm</span>
          <input ref={field} readOnly={busy} value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} data-testid="net-confirm" className={`block w-full font-mono ${input}`} />
        </label>
        <SlotFooter>
          <button type="button" className={btnNeutral} onClick={onClose} data-testid="net-cancel">Cancel</button>
          <SubmitButton form={`${id}-form`} className={btnDanger} busy={busy} reason={reason} aria-disabled={busy || reason ? true : undefined} onBlocked={() => focusProblem(field.current)} testid="net-submit">{busy ? 'Sending…' : 'Stop waiting'}</SubmitButton>
        </SlotFooter>
      </form>
    </Dialog>
  )
}
