// SPDX-License-Identifier: AGPL-3.0-or-later
// Form pieces for PROV-01's pages (New VM, Deploy). One scrolling page of sections, not a stepper: each section is a
// card with a heading the page's jump list links to. Candidates for src/components/hw/ once VM-01 is merged (see the
// PROV-01 report).
import { forwardRef } from 'react'
import { focusProblem } from '../Gated'
import { card, input, muted } from '../ui'

/** A form section: a card with an anchor, a heading and an optional one-line hint. */
export function Section({ id, title, hint, children, aside = null }) {
  return (
    <section id={id} aria-labelledby={`${id}-h`} className={`scroll-mt-24 space-y-4 p-5 ${card}`} data-testid={`section-${id}`}>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <h2 id={`${id}-h`} className="text-lg font-semibold">{title}</h2>
          {hint && <p className={`text-sm ${muted}`}>{hint}</p>}
        </div>
        {aside}
      </div>
      {children}
    </section>
  )
}

/** Label above, the control, then a hint or the error (linked with aria-describedby). */
export function Field({ id, label, hint, error, children, className = '' }) {
  const desc = error ? `${id}-err` : hint ? `${id}-hint` : undefined
  return (
    <div className={`min-w-0 space-y-1 ${className}`}>
      <label htmlFor={id} className="block text-sm font-medium">{label}</label>
      {typeof children === 'function' ? children({ id, 'aria-describedby': desc, 'aria-invalid': error ? true : undefined }) : children}
      {error ? <p id={`${id}-err`} className="text-xs text-rose-800 dark:text-rose-300" data-testid={`${id}-error`}>{error}</p>
        : hint ? <p id={`${id}-hint`} className={`text-xs ${muted}`}>{hint}</p> : null}
    </div>
  )
}

export function Check({ checked, onChange, children, hint, testid, disabled = false }) {
  return (
    <label className={`flex items-start gap-2 text-sm ${disabled ? 'opacity-60' : ''}`}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} className="mt-0.5 h-4 w-4" data-testid={testid} />
      <span>{children}{hint && <span className={`block text-xs ${muted}`}>{hint}</span>}</span>
    </label>
  )
}

export function Select({ id, value, onChange, options, className = '', testid, ...rest }) {
  return (
    <select id={id} value={value} onChange={(e) => onChange(e.target.value)} className={`w-full ${input} ${className}`} data-testid={testid} {...rest}>
      {options.map((o) => (typeof o === 'string' ? <option key={o} value={o}>{o}</option> : <option key={o.value} value={o.value} disabled={o.disabled}>{o.label}</option>))}
    </select>
  )
}

/** A whole-number input that keeps what was typed (so an error can name it) and reports a number or ''. */
export function NumberInput({ id, value, onChange, min, max, step = 1, className = '', testid, ...rest }) {
  return (
    <input id={id} inputMode="numeric" value={value} onChange={(e) => onChange(e.target.value.replace(/[^\d]/g, ''))}
      className={`w-full tabular-nums ${input} ${className}`} data-testid={testid} aria-valuemin={min} aria-valuemax={max} data-step={step} {...rest} />
  )
}

/**
 * "Errors to fix" at the bottom of a form, each linking to its field (a click moves focus there). Focusable by script:
 * a blocked submit with no field to go to moves focus here.
 * Not a live region (UI-03 review F2): the reason at the submit button announces the first error, once.
 */
export const ErrorList = forwardRef(function ErrorList({ errors }, ref) {
  if (!errors.length) return null
  const go = (e, field) => {
    const el = document.getElementById(field)
    if (el) { e.preventDefault(); focusProblem(el) }
  }
  return (
    <div ref={ref} tabIndex={-1} className="rounded-lg bg-rose-50 p-3 text-sm text-rose-900 ring-1 ring-rose-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-cobalt dark:focus-visible:ring-cobalt-soft dark:bg-rose-500/10 dark:text-rose-200 dark:ring-rose-400/30" data-testid="form-errors">
      <p className="font-semibold">Fix first:</p>
      <ul className="mt-1 list-disc space-y-0.5 pl-5">
        {errors.map((e) => <li key={e.field + e.msg}>{e.field ? <a href={`#${e.field}`} onClick={(ev) => go(ev, e.field)} className="underline underline-offset-2">{e.msg}</a> : e.msg}</li>)}
      </ul>
    </div>
  )
})

/**
 * The submit button's state for a planned form (New VM, New template, Deploy): why it is blocked, in what tone, and
 * whether it waits (spinner). Null when it can be clicked.
 */
export function planBlock({ busy, busyText, errors, plan }) {
  if (busy) return { reason: busyText, busy: true }
  if (errors.length) {
    const n = errors.length
    return { reason: `${n === 1 ? 'One problem' : `${n} problems`} to fix first (listed above): ${errors[0].msg}.`, tone: 'danger', kind: 'errors' }
  }
  if (!plan.plan && plan.error && !plan.busy) {
    const msg = String(plan.error.message ?? plan.error)
    const reasons = plan.error.body?.reasons
    return {
      kind: 'refused', tone: 'danger',
      reason: (
        <span className="block" data-testid="plan-error">
          <span className="block">The API refused the plan: {msg}</span>
          {Array.isArray(reasons) && reasons.length > 0 && <span className="block">{reasons.map((x) => <span key={x} className="block">· {x}</span>)}</span>}
        </span>
      ),
    }
  }
  // UI-03 review F3: also while a re-plan is pending (the debounce plus the request), so a click never sends a body
  // whose summary is still the previous plan.
  if (!plan.plan || plan.busy) return { reason: 'Planning: the API is checking the request. This button enables itself when the plan arrives.', busy: true, kind: 'planning' }
  return null
}

/** The page's jump list: one link per section (sticky on wide screens). */
export function JumpList({ items }) {
  return (
    <nav aria-label="Sections" className="hidden lg:block">
      <ol className="sticky top-24 space-y-1 text-sm">
        {items.map((s) => <li key={s.id}><a href={`#${s.id}`} className={`block rounded px-2 py-1 hover:bg-slate-100 dark:hover:bg-white/5 ${muted}`}>{s.title}</a></li>)}
      </ol>
    </nav>
  )
}
