// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 2: the fields of the firewall dialogs. Controlled; an error from the API stands under its field and is its description.
import { createContext, useContext, useId, useState } from 'react'
import { input, muted } from '../ui'

const invalid = 'ring-rose-600 dark:ring-rose-400'

/** True while a write is under way: the fields keep the keyboard's place and take nothing. A menu and a check box have no `readOnly`: they say it with aria-disabled. */
export const Held = createContext(false)
const useHeld = () => { const held = useContext(Held); return { held, off: held ? { 'aria-disabled': true } : {} } }

/** A label, a control and what is wrong with its value. `children(props)`: the control gets its id and its error's. */
export function Row({ label, error, testid, children }) {
  const id = useId()
  return (
    <div className="grid gap-1 sm:grid-cols-[9rem_minmax(0,1fr)] sm:items-start" data-testid={testid}>
      <label htmlFor={id} className={`pt-1.5 text-sm font-medium ${muted}`}>{label}</label>
      <div className="min-w-0 text-sm">
        {children({ id, 'aria-invalid': error ? true : undefined, 'aria-describedby': error ? `${id}-e` : undefined })}
        {error && <p id={`${id}-e`} data-testid="fw-field-error" className="mt-1 text-xs text-rose-800 dark:text-rose-300">{error}</p>}
      </div>
    </div>
  )
}

export function Text({ label, value, onChange, error, testid, mono = true, maxLength, inputMode }) {
  const { held } = useHeld()
  return (
    <Row label={label} error={error}>
      {(a) => <input {...a} readOnly={held} value={value} onChange={(e) => onChange(e.target.value)} maxLength={maxLength} inputMode={inputMode} autoComplete="off" spellCheck={false} data-testid={testid}
        className={`w-full ${mono ? 'font-mono' : ''} ${input} ${error ? invalid : ''}`} />}
    </Row>
  )
}

const asOption = (o) => (typeof o === 'string' ? <option key={o} value={o}>{o}</option> : <option key={o[0]} value={o[0]}>{o[1]}</option>)
/** Every value of `options` can be chosen. One that Proxmox holds and that is not among them is shown as it is, and cannot be chosen again. */
export function Choice({ label, value, onChange, options, groups = [], error, testid }) {
  const { held, off } = useHeld()
  const known = [...options, ...groups.flatMap((g) => g.options)].some((o) => (typeof o === 'string' ? o : o[0]) === value)
  return (
    <Row label={label} error={error}>
      {(a) => (
        <select {...a} {...off} value={value ?? '\u0000'} onChange={(e) => { if (!held) onChange(e.target.value) }} data-testid={testid} className={`w-full ${input} ${error ? invalid : ''}`}>
          {!known && <option value={value ?? '\u0000'} disabled>{value ?? 'A value that makes no sense'}</option>}
          {options.map(asOption)}
          {groups.filter((g) => g.options.length).map((g) => <optgroup key={g.label} label={g.label}>{g.options.map(asOption)}</optgroup>)}
        </select>
      )}
    </Row>
  )
}

export function Check({ label, value, onChange, text, error, testid }) {
  const { held, off } = useHeld()
  return (
    <Row label={label} error={error}>
      {(a) => <span className="flex items-center gap-2 pt-1.5"><input {...a} {...off} type="checkbox" checked={value} onChange={(e) => { if (!held) onChange(e.target.checked) }} className="h-4 w-4" data-testid={testid} /><span aria-hidden="true">{text}</span></span>}
    </Row>
  )
}

const TYPED = '\u0000typed'
const SCOPES = { guest: 'this guest', dc: 'cluster', sdn: 'SDN' }
/**
 * An address, a network, or the name of an alias or IP set that this guest may use. `any`: what an empty value means, null when one is needed.
 * @param {{ refs: any[]|null, kinds: string[], any?: string|null, value: string, onChange: (v: string) => void, label: string, error?: string, testid: string }} p
 */
export function Address({ label, value, onChange, refs, kinds, any = null, error, testid }) {
  const { held, off } = useHeld()
  const listed = (refs ?? []).filter((r) => kinds.includes(r.type))
  const isRef = listed.some((r) => r.ref === value)
  const [typing, setTyping] = useState(any === null)
  const typed = !isRef && (typing || value !== '')
  const group = (type, name) => ({ label: name, options: listed.filter((r) => r.type === type).map((r) => [r.ref, `${r.name} (${SCOPES[r.scope] ?? r.scope})`]) })
  return (
    <Row label={label} error={error}>
      {(a) => (
        <span className="flex flex-col gap-1.5 sm:flex-row">
          <select {...a} {...off} value={isRef ? value : typed ? TYPED : ''} data-testid={testid} className={`w-full ${typed ? 'sm:w-44 sm:shrink-0' : ''} ${input} ${error && !typed ? invalid : ''}`}
            onChange={(e) => { if (held) return; setTyping(e.target.value === TYPED); onChange(e.target.value === TYPED ? '' : e.target.value) }}>
            {any !== null && <option value="">{any}</option>}
            <option value={TYPED}>Address or network</option>
            {[group('alias', 'Aliases'), group('ipset', 'IP sets')].filter((g) => g.options.length).map((g) => <optgroup key={g.label} label={g.label}>{g.options.map(asOption)}</optgroup>)}
          </select>
          {typed && <input readOnly={held} value={value} onChange={(e) => { setTyping(true); onChange(e.target.value) }} aria-label={`${label}: address or network`} aria-invalid={a['aria-invalid']} aria-describedby={a['aria-describedby']}
            autoComplete="off" spellCheck={false} data-testid={`${testid}-text`} className={`w-full min-w-0 font-mono ${input} ${error ? invalid : ''}`} />}
        </span>
      )}
    </Row>
  )
}
