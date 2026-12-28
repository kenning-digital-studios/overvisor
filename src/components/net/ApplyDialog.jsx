// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 and SDN-01, phase 2: the dialog that applies what is staged or throws it away, of a node (Staged.jsx) and of SDN (sdn/SdnStaged.jsx). It is about exactly the answer that
// is on the screen, and needs a name typed. After an apply it stays and says how it goes.
import { useEffect, useId, useRef, useState } from 'react'
import { confirmMatches } from '../../lib/confirm'
import { isEarlier } from '../../lib/fwwatch'
import { invalidate } from '../../lib/invalidate'
import { outcomeOf, refusal } from '../../lib/netforms'
import { netWatcherOf, toWatch, useNetWatch, viewOf } from '../../lib/netwatch'
import { toast } from '../../lib/toasts'
import Dialog from '../Dialog'
import { SlotFooter } from '../FooterSlot'
import { SubmitButton, focusProblem } from '../Gated'
import { Notice, Status, mono } from '../fw/parts'
import { btnNeutral, btnPrimary, input, muted } from '../ui'
import { sayLock, useReturn } from './WriteDialog'
import { Reasons, Recoveries, btnDanger } from './parts'

const AGAIN = ['changed', 'refused', 'node_config_off', 'sdn_config_off'] // the same request can only be refused again

/**
 * @typedef {object} Applied  what is applied or thrown away
 * @property {string} name  what is typed: the node, or the cluster
 * @property {string} label  "node4" or "SDN", in the state after it was sent
 * @property {{ apply: any, throw: any }} title
 * @property {{ apply: any, throw: any }} first  what is said before anything else
 * @property {string} heading  above the recovery steps
 * @property {{ kind?: string, node: string|null, what: string, steps?: any[], recoveries?: any[] }} pending  the apply, for the watcher, which keeps the steps when nothing answers
 * @property {any} preview  what is applied or thrown away
 * @property {string|null} two
 * @property {string} thrown  the note after it was thrown away
 * @property {{ apply: string, throw: string }} act  the same in the note when it was not done and the dialog is closed
 * @property {any} changed  what `invalidate` gets
 * @property {(kind: 'apply'|'throw', body: any) => Promise<any>} send
 */
/** @param {{ kind: 'apply'|'throw', of: Applied, s: any, recoveries: any[], alone: boolean, blocked: string|null, onClose: () => void }} p s: the answer that is on the screen; it stays the same while the dialog is open */
export default function ApplyDialog({ kind, of, s, recoveries, alone, blocked, onClose }) {
  const id = useId()
  const apply = kind === 'apply'
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(null)
  const [sent, setSent] = useState(null) // 'yes' or 'unknown': an apply that went out, or a throwing away of which it is not known; 'differs': thrown away, but something is staged again
  const field = useRef(null)
  const first = useRef(null) // what is said before the name can be typed: on a phone the field is far below it
  const state = useRef(null)
  const live = useRef(true)
  const going = useRef(false)
  const watched = useNetWatch()
  const view = viewOf(watched)
  const mark = useRef(null) // when this was sent: a watch from before it is about another apply
  const own = useRef(null) // the watch of this apply, once it is known
  const tried = useRef(null) // an apply that was answered with an error of Proxmox, which can be in force all the same: when it was sent, and when the error came
  const last = useRef(null) // how this apply has ended: said for as long as the dialog is open, also when the watch says nothing more
  useReturn(() => null)
  useEffect(() => { live.current = true; const t = requestAnimationFrame(() => first.current?.focus()); return () => { live.current = false; cancelAnimationFrame(t) } }, [])
  useEffect(() => { if (sent) state.current?.focus() }, [sent])

  const over = failed && AGAIN.includes(failed.code)
  const reason = busy ? null : over ? 'Close this and look at the staged changes again.' : blocked ?? (confirmMatches(typed, of.name) ? null : `Type ${of.name} above to confirm.`)
  const submit = async (e) => {
    e.preventDefault()
    if (going.current || sent) return
    if (reason) { focusProblem(over ? state.current : field.current); return }
    going.current = true
    setBusy(true)
    setFailed(null)
    // the apply can cut this page off as well: from here on it keeps the steps
    mark.current = netWatcherOf().mark()
    const told = apply ? netWatcherOf().sending({ op: 'apply', ...of.pending }) : () => {}
    try {
      const out = await of.send(kind, { digest: s.digest, confirm: typed, ...(apply && Array.isArray(s.silent_ways) ? { silent_ways: s.silent_ways } : {}) }) // the ways that this dialog names as silent already: another one refuses it
      const watch = toWatch(out.watch)
      own.current = watch?.id ?? null
      told({ watch })
      sayLock(out)
      if (!apply) toast({ tone: 'ok', title: of.thrown })
      if (live.current) { if (apply) setSent('yes'); else onClose() }
    } catch (err) {
      const outcome = outcomeOf(err)
      sayLock(err.body)
      const unknown = outcome !== 'no'
      told({ unknown })
      if (!live.current) { if (!apply || !unknown) toast({ tone: unknown ? 'warn' : 'error', title: `${unknown ? 'Not known whether it was done' : 'Refused'}: ${of.act[kind]}`, body: refusal(err).map((r) => r.text).join(' ') }) }
      else { if (unknown) setSent(outcome); if (outcome !== 'unknown') setFailed(err) }
      if (apply && !unknown && err.status >= 500) tried.current = { from: mark.current, at: Date.now() } // something may be in force all the same: then the API watches
      if (err.code === 'busy' || tried.current) netWatcherOf().look()
    } finally {
      going.current = false
      if (live.current) setBusy(false)
      invalidate(of.changed)
    }
  }
  const about = !!view && view.kind === (of.pending.kind ?? 'node') && view.node === of.pending.node
  // after such an error the first answer about the watch decides, for the API knows before it sends the error whether it watches: a watch from then on is this apply's own, and it is not the
  // error that became of it. One that comes later is somebody else's. No comparison with the API's clock can tell: the page knows that only to a second or two
  const told = !!tried.current && !sent && !busy && watched.heard > tried.current.at
  useEffect(() => {
    if (!told) return
    const its = about && view.id !== 'pending' && !!watched.watch && !isEarlier(watched.watch, tried.current.from)
    tried.current = null
    if (its) { own.current = view.id; setFailed(null); setSent('yes') }
  }, [told]) // eslint-disable-line react-hooks/exhaustive-deps
  let mine = null
  if (sent && about) {
    if (view.id !== 'pending' && !isEarlier(watched.watch, mark.current)) own.current ??= view.id
    if (view.id === 'pending' || view.id === own.current) mine = view
  }
  if (mine?.over) last.current = mine
  mine ??= last.current
  return (
    <Dialog open onClose={onClose} wide={apply} labelledBy={`${id}-title`} title={of.title[kind]}>
      <form id={`${id}-form`} onSubmit={submit} noValidate className="space-y-3 text-sm" data-testid={`net-${kind}-dialog`} data-sent={sent ?? undefined}>
        <div ref={state} tabIndex={-1} aria-live="polite" className="space-y-3 empty:-mb-3 focus:outline-none" data-testid="net-confirm-state">
          {sent && apply && <div className="whitespace-pre-line">{mine ? <Status status={mine.status} wrap /> : sent === 'unknown' ? <Status wrap status={{ tone: 'unknown', label: `Sent, not known: ${of.label}`, why: ['The answer was lost. It is not sent again. Look at the staged changes: while they are there, it was not applied.'] }} /> : <Status wrap status={{ tone: 'unknown', label: `Sent: ${of.label}`, why: [] }} />}</div>}
          {sent === 'unknown' && !apply && <Status wrap status={{ tone: 'unknown', label: 'Not known', why: ['The answer was lost. It is not sent again. Look at the staged changes.'] }} />}
          {failed && <Reasons refused={refusal(failed)} {...(sent ? { label: 'Differs' } : {})} />}
        </div>
        <div ref={first} tabIndex={-1} className="focus:outline-none" data-testid="net-confirm-first">
          {apply ? <Notice tone="warn" testid="net-no-way-back">{of.first.apply}</Notice> : !sent && <p>{of.first.throw}</p>}
        </div>
        {!sent && of.preview}
        {apply && !sent && <Reasons warnings={s.warnings} />}
        {apply && (
          <section aria-labelledby={`${id}-r`} className="space-y-1.5">
            <h3 id={`${id}-r`} className="font-semibold">{of.heading}</h3>
            <Recoveries list={recoveries} named={of.pending.kind === 'sdn'} />
            <p data-testid="net-keep">If Overvisor runs on this cluster, keep these steps outside Overvisor.</p>
            {alone && <p data-testid="net-alone">This cluster has one node: only its own address is asked afterwards.</p>}
          </section>
        )}
        {!sent && (
          <label className="block space-y-1">
            <span>Type <span className={`rounded bg-slate-100 px-1 font-semibold dark:bg-raised ${mono}`}>{of.name}</span> to confirm</span>
            <input ref={field} readOnly={busy} value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} data-testid="net-confirm" className={`block w-full font-mono ${input}`} />
          </label>
        )}
        {!sent && of.two && <p className={`text-xs ${muted}`}>{of.two}</p>}
        <SlotFooter>
          <button type="button" className={btnNeutral} onClick={onClose} data-testid="net-cancel">{sent ? 'Close' : 'Cancel'}</button>
          {!sent && <SubmitButton form={`${id}-form`} className={apply ? btnPrimary : btnDanger} busy={busy} reason={reason} aria-disabled={busy || reason ? true : undefined} onBlocked={() => focusProblem(over ? state.current : field.current)} testid="net-submit">{busy ? 'Sending…' : apply ? 'Apply' : 'Throw away'}</SubmitButton>}
        </SlotFooter>
      </form>
    </Dialog>
  )
}
