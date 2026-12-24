// SPDX-License-Identifier: AGPL-3.0-or-later
import { useId, useState } from 'react'
import { SlotFooter } from './FooterSlot'
import { SubmitButton, focusFirstProblem } from './Gated'
import { usePanel } from './SidePanel'
import { btnNeutral, btnPrimary, muted } from './ui'

/**
 * The one-line confirm under the VM's action bar (ACT-01): no dialog over the page for a change that can be undone.
 * "Shut down crm1? It asks the guest OS to shut down cleanly. [Shut down] [Cancel]". Children are extra fields
 * (snapshot name, backup storage). An API refusal shows in the line.
 * UI-02: with `panel`, the same form fills the side panel: fields stacked, the buttons in its sticky footer.
 * UI-03: `disabled` comes with `reason` (what to fill in first), shown at the button; a click on the blocked button
 * moves focus to the first invalid field of the form (else its first field).
 */
export default function InlineConfirm({ question, effect, confirmLabel, onConfirm, onCancel, children, disabled = false, reason = null, testid = 'inline-confirm', panel = false }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const id = useId()
  const p = usePanel()
  // Decided 20:55: in the side panel, Cancel (and Esc, which the panel handles) closes the panel, asking first when
  // something is unsaved; a way up one level is the panel's "‹ …" link (usePanelUp), never Cancel.
  const cancel = p ? p.requestClose : onCancel
  const showProblem = () => {
    const f = document.getElementById(`${id}-f`)
    focusFirstProblem({ root: f, fallback: f?.querySelector('input:not([type=hidden]), select, textarea') })
  }
  const go = async (e) => {
    e.preventDefault()
    if (busy) return
    if (disabled) { showProblem(); return }
    setBusy(true)
    setError(null)
    try {
      await onConfirm()
    } catch (err) {
      setError(err)
      setBusy(false)
    }
  }
  const why = disabled && !busy ? (reason ?? 'Fill in the fields above first.') : null
  const buttons = (
    <>
      <SubmitButton form={`${id}-f`} className={`${btnPrimary} disabled:cursor-not-allowed disabled:opacity-50`} disabled={busy} busy={busy} reason={why} onBlocked={showProblem}
        testid="inline-confirm-submit" autoFocus={!children} inline={!panel}>
        {busy ? 'Sending…' : confirmLabel}
      </SubmitButton>
      <button type="button" className={btnNeutral} onClick={cancel} data-testid="inline-cancel">Cancel</button>
    </>
  )
  const errorLine = error && <span role="alert" data-testid="inline-error" className="basis-full text-rose-800 dark:text-rose-300">{String(error.message ?? error)}</span>
  if (panel && p) {
    return (
      <form id={`${id}-f`} onSubmit={go} data-testid={testid} aria-label={question} className="flex flex-col items-stretch gap-3 text-sm">
        {/* review L4: the question is shown, not only named (the panel's title may be about something else) */}
        <p className="font-semibold" data-testid="inline-question">{question}</p>
        {effect && <p className={muted}>{effect}</p>}
        <div className="flex flex-col items-start gap-3 [&>label]:w-full">{children}</div>
        {errorLine}
        <SlotFooter>{buttons}</SlotFooter>
      </form>
    )
  }
  return (
    <form id={`${id}-f`} onSubmit={go} data-testid={testid} aria-label={question}
      className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-xl bg-cobalt-tint px-4 py-2 text-sm ring-1 ring-cobalt/20 dark:bg-cobalt-soft/10 dark:ring-cobalt-soft/25"
      onKeyDown={(e) => { if (e.key === 'Escape' && !p) { e.preventDefault(); onCancel() } }}>
      <span className="font-semibold">{question}</span>
      {effect && <span className={muted}>{effect}</span>}
      {children}
      <span className="ml-auto flex gap-2">{buttons}</span>
      {errorLine}
    </form>
  )
}
