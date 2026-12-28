// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 and SDN-01, phase 2: what is staged, read fresh, for somebody who may change it: the difference, every condition that refuses an apply, and the two ways out: apply it
// or throw it away. Of a node: Staged.jsx; of SDN: sdn/SdnStaged.jsx.
import { useRef, useState } from 'react'
import { invalidate } from '../../lib/invalidate'
import { checkAnswer, inShort, refusal } from '../../lib/netforms'
import { usePolling } from '../../lib/usePolling'
import { SlotFooter } from '../FooterSlot'
import { ReasonButton } from '../Gated'
import { Notice } from '../fw/parts'
import { btnNeutral, btnPrimary, muted } from '../ui'
import { Reasons } from './parts'

/**
 * @param {object} p
 * @param {() => Promise<any>} p.read
 * @param {any[]} p.deps  what it is about
 * @param {string|null|undefined} p.digest  of the page behind it: another one than that of what was read here means that somebody else has changed it, and reads again
 * @param {any} p.changed  what `invalidate` gets
 * @param {string} p.reading  @param {string} p.nothing  said when nothing is staged
 * @param {(s: any) => string|null} p.unread  why neither way out can be taken: what is staged is not known in full
 * @param {() => string|null} [p.noThrow]  why it cannot be thrown away, beside that
 * @param {(s: any) => string|null} p.noApply  why it cannot be applied, when nothing is refused
 * @param {(s: any) => any} [p.keep]  what the dialog has to remember of this moment, beside the answer
 * @param {(s: any) => any} p.children  what is staged
 * @param {(o: { kind: 'apply'|'throw', s: any, onClose: () => void }) => any} p.dialog
 * @param {string|null} p.blocked  why nothing can be sent now
 */
export default function StagedPanel({ read, deps, digest, changed, reading, nothing, unread, noThrow = () => null, noApply, keep = () => ({}), children, dialog, blocked }) {
  // read when it opens and after a change made here; and when the page behind it has read another state than this one, because somebody else has changed it
  const seen = useRef(null)
  const other = digest && seen.current && digest !== seen.current ? digest : null
  const q = usePolling(read, deps, null, other)
  const [open, setOpen] = useState(null) // { kind, s }
  const s = q.data
  seen.current = s?.digest ?? null
  const again = <button type="button" className={`${btnNeutral} mr-auto`} onClick={() => invalidate(changed)} data-testid="net-read-again">Read again</button>
  // beside the content and never inside it: after an apply the content is another one, and the dialog has to stay
  const show = (content) => <>{content}{open && dialog({ ...open, onClose: () => setOpen(null) })}</>
  if (!s && !q.error) return show(<p role="status" className={`text-sm ${muted}`}>{reading}</p>)
  if (!s) return show(<div className="space-y-3"><Reasons refused={refusal(q.error)} label="Not read" />{again}</div>)
  if (s.nothing === true) return show(<p className={`text-sm ${muted}`} data-testid="net-nothing">{nothing}</p>)
  const a = checkAnswer({ ...s, ok: true })
  const off = q.lastError ? 'It could not be read again.' : unread(s) ?? blocked
  const applyOff = off ?? (!a.go ? inShort(a.refused) : noApply(s))
  const shown = { ...s, ...keep(s), warnings: a.warnings }
  return show(
    <div className="space-y-3 text-sm" data-testid="net-staged-panel">
      {q.lastError && <Notice tone="warn" role="alert">What is staged could not be read again: {String(q.lastError.message ?? q.lastError)}.</Notice>}
      {children(s)}
      <section aria-label="Conditions for applying" aria-live="polite"><Reasons refused={a.refused} warnings={a.warnings} fine="Nothing refuses an apply." /></section>
      <SlotFooter>
        {again}
        <ReasonButton className={btnNeutral} testid="net-throw" reason={off ?? noThrow()} onClick={() => setOpen({ kind: 'throw', s: shown })}>Throw away…</ReasonButton>
        <ReasonButton className={btnPrimary} testid="net-apply" reason={applyOff} reasonTone={a.go ? 'muted' : 'danger'} onClick={() => setOpen({ kind: 'apply', s: shown })}>Apply…</ReasonButton>
      </SlotFooter>
    </div>,
  )
}
