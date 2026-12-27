// SPDX-License-Identifier: AGPL-3.0-or-later
import { AlertTriangle } from 'lucide-react'
import { useId, useRef, useState } from 'react'
import { confirmMatches } from '../lib/confirm'
import Dialog from './Dialog'
import { SubmitButton, focusProblem } from './Gated'
import { SlotFooter } from './FooterSlot'
import { usePanel } from './SidePanel'
import { btnNeutral, btnPrimary, focusRing, input, muted } from './ui'

export const btnDanger = 'inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium ring-1 ring-inset bg-rose-700 text-white ring-rose-700 hover:bg-rose-800 dark:bg-rose-500 dark:text-white dark:ring-rose-500 dark:hover:bg-rose-400 disabled:cursor-not-allowed disabled:opacity-50 ' + focusRing

/**
 * The confirmation for changes that cannot be undone (ACT-01): stop, reset, roll back, delete. It says what will
 * happen; when `confirmName` is set, the button stays disabled until that name is typed exactly; an API refusal is
 * shown inline and the form stays open. UI-02: the same form is used in a dialog (ConfirmDialog) and inside the VM
 * page's side panel; its buttons go to the footer of whichever holds it (SlotFooter).
 * @param {{ summary: React.ReactNode, confirmName?: string|null, confirmLabel: string, danger?: boolean,
 *   reason?: string|null,  why it cannot be confirmed at all now (the button is disabled and says so)
 *   showError?: (error: any) => boolean,  false: this refusal is about something that is not on screen any more
 *   onConfirm: () => Promise<any>, onClose: () => void, children?: React.ReactNode, testid?: string, cancelLabel?: string }} props
 */
export function ConfirmForm({ summary, confirmName = null, confirmLabel, danger = true, onConfirm, onClose, children, testid = 'confirm-dialog', cancelLabel = 'Cancel', reason = null, showError = () => true }) {
  const [typed, setTyped] = useState('')
  const typedRef = useRef(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const id = useId()
  const ok = !reason && (confirmName == null || confirmMatches(typed, confirmName))
  // Decided 20:55: in the side panel, Cancel closes the panel (the "‹ …" link in its header goes up one level).
  const panel = usePanel()
  const cancel = panel ? panel.requestClose : onClose
  const submit = async (e) => {
    e?.preventDefault()
    if (!ok || busy) return
    setBusy(true)
    setError(null)
    try {
      await onConfirm()
      onClose()
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <form id={`${id}-form`} onSubmit={submit} className="space-y-4 text-sm" data-testid={testid}>
        <div className={`flex gap-3 rounded-xl p-3 ${danger ? 'bg-rose-50 text-rose-950 ring-1 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-100 dark:ring-rose-400/30' : 'bg-slate-100 dark:bg-raised'}`}>
          {danger && <AlertTriangle aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0" />}
          <div className="min-w-0 space-y-1">{summary}</div>
        </div>
        {children}
        {confirmName != null && (
          <label className="block space-y-1">
            <span>Type <span className="rounded bg-slate-100 px-1 font-mono font-semibold dark:bg-raised">{confirmName}</span> to confirm</span>
            <input ref={typedRef} value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} autoFocus
              aria-label={`Type ${confirmName} to confirm`} data-testid="confirm-input" className={`block w-full font-mono ${input}`} />
            {typed && !ok && <span className={`block text-xs ${muted}`}>Not yet: it must match exactly, including case.</span>}
          </label>
        )}
        {error && showError(error) && <p role="alert" data-testid="confirm-error" className="rounded-lg bg-rose-50 p-3 text-rose-800 ring-1 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-200 dark:ring-rose-400/30">{String(error.message ?? error)}</p>}
      </form>
      <SlotFooter>
        <button type="button" className={btnNeutral} onClick={cancel} data-testid="confirm-cancel">{panel ? 'Cancel' : cancelLabel}</button>
        {/* UI-03: not silently disabled: until the name is typed it says so, and a click goes to the field */}
        <SubmitButton form={`${id}-form`} className={danger ? btnDanger : `${btnPrimary} disabled:cursor-not-allowed disabled:opacity-50`}
          reason={reason ?? (ok ? null : `Type ${confirmName} above to confirm.`)} onBlocked={() => focusProblem(typedRef.current)} busy={busy} disabled={busy} testid="confirm-submit">
          {busy ? 'Working…' : confirmLabel}
        </SubmitButton>
      </SlotFooter>
    </>
  )
}

/**
 * The one confirmation dialog (ACT-01): ConfirmForm in a Dialog.
 * @param {{ title: string } & Parameters<typeof ConfirmForm>[0]} props
 */
export default function ConfirmDialog({ title, onClose, ...rest }) {
  const id = useId()
  return (
    <Dialog open onClose={onClose} title={title} labelledBy={`${id}-title`}>
      <ConfirmForm onClose={onClose} {...rest} />
    </Dialog>
  )
}
