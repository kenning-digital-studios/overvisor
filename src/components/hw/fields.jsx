// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: small field primitives the hardware row forms share (and PROV-01's wizard can use). Controlled only:
// every form is { value, onChange(next), choices, ctx } and keeps no state of its own.
import { useId } from 'react'
import { input, muted } from '../ui'

/** A labelled control in a two-column grid row. `hint` is a muted line under it. */
export function Field({ label, hint, children, htmlFor }) {
  return (
    <div className="grid gap-1 sm:grid-cols-[11rem_minmax(0,1fr)] sm:items-start">
      <label htmlFor={htmlFor} className={`pt-1.5 text-sm font-medium ${muted}`}>{label}</label>
      <div className="min-w-0 space-y-1 text-sm">
        {children}
        {hint && <p className={`text-xs ${muted}`}>{hint}</p>}
      </div>
    </div>
  )
}

/** Text or number input bound to value[k]. */
export function TextField({ label, value, k, onChange, hint, width = 'w-40', mono = false, inputMode, placeholder, testid, type = 'text', autoComplete = 'off' }) {
  const id = useId()
  return (
    <Field label={label} hint={hint} htmlFor={id}>
      <input id={id} type={type} value={value[k] ?? ''} onChange={(e) => onChange({ ...value, [k]: e.target.value })} inputMode={inputMode}
        placeholder={placeholder} autoComplete={autoComplete} spellCheck={false} data-testid={testid}
        className={`${width} max-w-full ${mono ? 'font-mono' : ''} ${input}`} />
    </Field>
  )
}

/** A select bound to value[k]; options are [value, label] pairs or strings. */
export function SelectField({ label, value, k, onChange, options, hint, testid, width = 'w-64' }) {
  const id = useId()
  return (
    <Field label={label} hint={hint} htmlFor={id}>
      <select id={id} value={value[k] ?? ''} onChange={(e) => onChange({ ...value, [k]: e.target.value })} data-testid={testid} className={`${width} max-w-full ${input}`}>
        {options.map((o) => {
          const [v, l] = Array.isArray(o) ? o : [o, o]
          return <option key={v} value={v}>{l}</option>
        })}
      </select>
    </Field>
  )
}

/** A checkbox bound to value[k]. */
export function CheckField({ label, value, k, onChange, text, hint, testid, disabled = false }) {
  return (
    <Field label={label} hint={hint}>
      <label className="flex items-center gap-2 pt-1.5">
        <input type="checkbox" checked={!!value[k]} disabled={disabled} onChange={(e) => onChange({ ...value, [k]: e.target.checked })} className="h-4 w-4" data-testid={testid} />
        <span>{text}</span>
      </label>
    </Field>
  )
}

/** Errors (block saving) and warnings (do not), under a form. */
export function Notes({ result }) {
  if (!result) return null
  return (
    <div className="space-y-1" data-testid="hw-notes">
      {result.errors.map((m) => <p key={`e-${m}`} role="alert" className="text-sm text-rose-800 dark:text-rose-300">{m}</p>)}
      {result.warnings.map((m) => <p key={`w-${m}`} data-testid="hw-warning" className="text-sm text-amber-800 dark:text-amber-300">{m}</p>)}
    </div>
  )
}
