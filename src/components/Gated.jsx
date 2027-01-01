// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-03: a disabled action always says why, inline. The reason is a visible line next to (under) the control, linked
// with aria-describedby: never only in a hover tooltip (a dimmed Create with its reason on hover
// looked like a click that did nothing). A tooltip may still say what an enabled action does; it never carries a reason.
import { Loader2 } from 'lucide-react'
import { forwardRef, useId } from 'react'
import { lacksTitle } from '../lib/may'
import { writeGate, useMe } from '../lib/session'
import Tooltip from './Tooltip'

/** Write permission for the signed-in person: { allowed, reason }. */
export function useWriteGate() {
  const { me } = useMe()
  return writeGate(me)
}

export function Spinner({ className = 'h-4 w-4' }) {
  return <Loader2 aria-hidden="true" data-testid="spinner" className={`${className} shrink-0 animate-spin motion-reduce:animate-none`} />
}

const TONES = {
  muted: 'text-slate-600 dark:text-slate-400',
  danger: 'text-rose-800 dark:text-rose-300',
  warn: 'text-amber-900 dark:text-amber-200',
}

/**
 * The visible "why" line of a disabled control. Focusable by script (tabIndex -1) so a blocked click can move focus
 * to it when there is no field to go to.
 */
export const InlineReason = forwardRef(function InlineReason({ id, tone = 'muted', busy = false, testid, className = '', children }, ref) {
  return (
    <span ref={ref} id={id} tabIndex={-1} data-testid={testid} data-reason=""
      className={`mt-1 flex max-w-prose items-start gap-1 text-xs leading-snug ${TONES[tone] ?? TONES.muted} rounded focus:outline-none focus-visible:ring-2 focus-visible:ring-cobalt dark:focus-visible:ring-cobalt-soft ${className}`}>
      {busy && <Spinner className="mt-px h-3.5 w-3.5" />}
      <span className="min-w-0">{children}</span>
    </span>
  )
})

/** Move focus to an element and bring it into view (the first problem of a blocked form). */
const CONTROL = 'input:not([type=hidden]):not([disabled]), select:not([disabled]), textarea:not([disabled])'
export function focusProblem(el) {
  if (!el) return false
  // A group (a disk's or NIC's fieldset): its first invalid control, else its first control.
  const target = el.matches(`${CONTROL}, button, a[href], [tabindex]`) ? el : el.querySelector('[aria-invalid="true"]') ?? el.querySelector(CONTROL) ?? el
  if (!target.matches(`${CONTROL}, button, a[href], [tabindex]`)) target.setAttribute('tabindex', '-1')
  target.focus({ preventScroll: true })
  target.scrollIntoView?.({ block: 'center', behavior: window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' })
  return true
}

/**
 * Focus the first problem of a form: the field of the first error (the one first on the page; the error list when none has an element),
 * else the first invalid control inside `root`, else `fallback` (the error list, or the reason at the button).
 * @param {{ errors?: Array<{field?: string}>, root?: Element|null, fallback?: Element|null }} where
 */
export function focusFirstProblem({ errors = [], root = null, fallback = null }) {
  // The error field that comes first on the page; the error list when none of them has an element.
  if (errors.length) {
    const els = errors.map((e) => e.field && document.getElementById(e.field)).filter((el) => el && el.getClientRects().length)
    els.sort((a, b) => (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1))
    return focusProblem(els[0] ?? fallback)
  }
  return focusProblem(root?.querySelector('[aria-invalid="true"]') ?? fallback)
}

/**
 * A button that may be disabled for a reason. With `reason` it is aria-disabled (still focusable and clickable) and
 * the reason is shown under it, as its description.
 *   reasonAt: the id of a visible element elsewhere that already says the reason (one note above a list of rows): the
 *     button then points at it instead of repeating it.
 *   onBlockedClick: what a click does while disabled (move focus to the first problem).
 *   busy: a spinner in the button (Planning…, Creating…; the reason says which).
 *   live: announce reason changes (forms whose button enables itself when a plan arrives). Only the reason is live.
 *   tip: what the button does, in a tooltip (decorative: never the reason).
 *   beside: shown in a row next to the button, above the reason (a form's Cancel), so a long reason never pushes it away.
 */
export function ReasonButton({ tip, reason = null, reasonTone = 'muted', reasonAt = null, reasonRef, onClick, onBlockedClick, busy = false, live = false,
  beside = null, children, className = '', wrapClassName = '', testid, label, ...rest }) {
  const id = useId()
  const describedBy = reason ? (reasonAt ?? `${id}-why`) : undefined
  const button = (
    <button type="button" aria-label={label} aria-disabled={reason ? true : undefined} aria-busy={busy || undefined} aria-describedby={describedBy} title={lacksTitle(reason)} data-testid={testid}
      onClick={(e) => { if (reason) onBlockedClick?.(e); else onClick?.(e) }} className={`${className} aria-disabled:cursor-not-allowed aria-disabled:opacity-60`} {...rest}>
      {busy && <Spinner />}
      {children}
    </button>
  )
  const why = reason && !reasonAt && (
    <InlineReason ref={reasonRef} id={`${id}-why`} tone={reasonTone} testid={testid ? `${testid}-reason` : 'gated-reason'}>{reason}</InlineReason>
  )
  return (
    <span className={`inline-flex max-w-full flex-col items-start ${wrapClassName}`}>
      {beside
        ? <span className="flex flex-wrap items-start gap-3">{tip ? <Tooltip content={tip}>{button}</Tooltip> : button}{beside}</span>
        : tip ? <Tooltip content={tip}>{button}</Tooltip> : button}
      {/* UI-03 review F2: only the reason is a live region (not the button, whose label changes too). It is always in
          the page while `live`, so a reason that appears is announced as well as one that changes. */}
      {live ? <span aria-live="polite">{why}</span> : why}
    </span>
  )
}

/**
 * A button that changes something: a ReasonButton that is also disabled when the person may not write (the write
 * gate's reason, "Needs overvisor-admins", is then the one shown). `reasonAt` names where that reason (or the one
 * given) is already shown; pass it only while that element is there.
 */
export function GatedButton({ reason = null, reasonTone = 'muted', reasonAt = null, busy = false, tip, label, ...rest }) {
  const gate = useWriteGate()
  const gated = !gate.allowed
  return (
    <ReasonButton {...rest} label={label} tip={tip ?? label} reason={gated ? gate.reason : reason} reasonTone={gated ? 'muted' : reasonTone}
      reasonAt={reasonAt} busy={busy && !gated} />
  )
}

/**
 * A form's submit button that is never silently disabled: with a `reason` it is aria-disabled, says why under (or
 * beside) itself, and a click calls onBlocked (move focus to the first problem) instead of submitting. `reasonAt`: the
 * id of a visible element elsewhere that already says it.
 */
export function SubmitButton({ reason = null, reasonTone = 'muted', reasonAt = null, onBlocked, busy = false, className = '', testid, children, form, type = 'submit', onClick, inline = false, ...rest }) {
  const id = useId()
  return (
    <span className={`inline-flex max-w-full ${inline ? 'flex-row-reverse items-center gap-2' : 'flex-col items-end'}`}>
      <button type={type} form={form} aria-disabled={reason ? true : undefined} aria-busy={busy || undefined} aria-describedby={reason ? (reasonAt ?? `${id}-why`) : undefined} data-testid={testid}
        onClick={(e) => { if (reason) { e.preventDefault(); onBlocked?.(e) } else onClick?.(e) }}
        className={`${className} aria-disabled:cursor-not-allowed aria-disabled:opacity-60`} {...rest}>
        {busy && <Spinner />}
        {children}
      </button>
      {reason && !reasonAt && <InlineReason id={`${id}-why`} tone={reasonTone} testid={testid ? `${testid}-reason` : 'submit-reason'} className={inline ? 'mt-0' : 'text-right'}>{reason}</InlineReason>}
    </span>
  )
}
