// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-02: the VM page's one right-side panel (drawer, ~480 px, full width on phones). Every Edit Settings, Add hardware,
// Snapshot, Backup and More item opens its form here. A native modal <dialog>: focus stays inside, the page under it
// is inert. Esc and a click outside close it; with unsaved changes they ask first ("Discard changes?"). Save/Cancel
// sit in the sticky footer: forms inside put their buttons there with <SlotFooter>.
//
// Dirty: any input or change event inside marks the panel as edited; a form that knows better (the hardware forms)
// sets it with usePanel().setDirty(). Focus moves into the panel on open (the first field, else the title) and back to
// whatever had it before (the menu button: Menu focuses it before running the item) on close.
import { ChevronLeft, X } from 'lucide-react'
import { createContext, useCallback, useContext, useEffect, useId, useLayoutEffect, useRef, useState } from 'react'
import { FooterSlotContext } from './FooterSlot'
import Tooltip from './Tooltip'
import { btnNeutral, btnPrimary, focusRing, muted } from './ui'

export const PanelContext = createContext(null)

/** Inside a side panel: { setDirty, close, requestClose, guard, setUp, inPanel: true }; outside: null. */
export const usePanel = () => useContext(PanelContext)

/**
 * Cancel and Esc close the whole panel. A view nested in the panel's own (a row's form in
 * Storage, a confirm, a restore form) offers the way up one level as an explicit small link in the panel's header,
 * "‹ Storage" (the panel's name), never as Cancel. While `active`, `go` is that link's action.
 */
export function usePanelUp(active, go) {
  const panel = usePanel()
  const goRef = useRef(go)
  goRef.current = go
  const setUp = panel?.setUp
  useEffect(() => {
    if (!setUp || !active) return undefined
    setUp(() => goRef.current())
    return () => setUp(null)
  }, [active, setUp])
}

const FOCUSABLE = 'input:not([type=hidden]):not([disabled]), select:not([disabled]), textarea:not([disabled])'

/** Is this event from this dialog itself, not from a <dialog> nested in it (React bubbles events through portals)? */
const ownEvent = (e, dialog) => (e.target instanceof Element ? e.target.closest('dialog') : null) === dialog

/**
 * @param {{ open: boolean, title: React.ReactNode, onClose: () => void, children: React.ReactNode, testid?: string,
 *   subtitle?: React.ReactNode, api?: React.MutableRefObject<any>, onDirtyChange?: (dirty: boolean) => void }} props
 *
 * `api` (review M2/M3/M4) gets { isDirty(), guard(go, { onKeep }) }: guard(go) runs `go` at once when the panel is
 * clean; with unsaved changes it asks first, and runs `go` after "Discard" (or "Keep for one Save" when the content
 * allows it: hardware row edits, which the VM page holds for one Save across groups). onKeep runs after "Keep
 * editing".
 */
export default function SidePanel({ open, title, subtitle, onClose, children, testid = 'side-panel', api, onDirtyChange }) {
  const ref = useRef(null)
  const heading = useRef(null)
  const opener = useRef(null)
  const dirtyRef = useRef(false)
  const [dirty, setDirtyState] = useState(false)
  const [asking, setAsking] = useState(false)
  const [slot, setSlot] = useState(null)
  const [up, setUpState] = useState(null)
  const setUp = useCallback((fn) => setUpState(() => fn), [])
  const upLabel = typeof title === 'string' ? title.split(' · ')[0] : 'Back'
  const id = useId()
  // What the content said about its unsaved changes: can they be kept for later, and how to drop them.
  const extra = useRef({ keepable: false, onDiscard: null })
  // What the question is for: { go, onKeep } (null: closing the panel).
  const pendingGo = useRef(null)
  const onDirtyRef = useRef(onDirtyChange)
  onDirtyRef.current = onDirtyChange

  /** setDirty(v, { keepable, onDiscard }): keepable edits survive "Keep for one Save"; onDiscard drops them. */
  const setDirty = useCallback((v, more = {}) => {
    const was = dirtyRef.current
    dirtyRef.current = !!v
    extra.current = v ? { keepable: !!more.keepable, onDiscard: more.onDiscard ?? null } : { keepable: false, onDiscard: null }
    setDirtyState(!!v)
    if (was !== !!v) onDirtyRef.current?.(!!v)
  }, [])

  useLayoutEffect(() => {
    const d = ref.current
    if (!d) return
    if (open && !d.open) {
      opener.current = document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null
      d.showModal()
    }
    if (!open && d.open) d.close()
  }, [open])

  // A new panel (another form) starts clean.
  // (A layout effect: it runs before the new content's own effects, which may report edits it already has: the
  // hardware edits the VM page holds across panels.)
  useLayoutEffect(() => { pendingGo.current = null; setDirty(false); setAsking(false) }, [title, setDirty])
  // Closed by the URL (Back after "Discard", a deep link elsewhere): nothing is unsaved here any more.
  useLayoutEffect(() => { if (!open) { pendingGo.current = null; setDirty(false); setAsking(false) } }, [open, setDirty])

  // Focus into the panel: the first field once the form is there, else the title.
  useEffect(() => {
    if (!open) return undefined
    let tries = 0
    let t = 0
    const tryFocus = () => {
      const d = ref.current
      if (!d) return
      if (d.contains(document.activeElement) && document.activeElement !== d) return
      const auto = d.querySelector('[autofocus]') ?? d.querySelector(`[data-panel-body] :is(${FOCUSABLE})`)
      if (auto) { auto.focus(); return }
      if (++tries < 6) { t = setTimeout(tryFocus, 60); return }
      heading.current?.focus()
    }
    t = setTimeout(tryFocus, 0)
    return () => clearTimeout(t)
  }, [open, title])

  // Back to the opener when the panel closes (also when Back in the browser closed it).
  useEffect(() => {
    if (open) return undefined
    const el = opener.current
    opener.current = null
    if (el && el.isConnected) el.focus({ preventScroll: true })
    return undefined
  }, [open])

  const forceClose = useCallback(() => { pendingGo.current = null; setDirty(false); setAsking(false); onClose() }, [onClose, setDirty])
  const requestClose = useCallback(() => {
    pendingGo.current = null
    if (dirtyRef.current) setAsking(true)
    else forceClose()
  }, [forceClose])
  const guard = useCallback((go, { onKeep, noKeep = false } = {}) => {
    if (!dirtyRef.current) { go(); return }
    pendingGo.current = { go, onKeep, noKeep }
    setAsking(true)
  }, [])
  if (api) api.current = { isDirty: () => dirtyRef.current, guard }

  // The answers to "Discard your unsaved changes?".
  const keepEditing = () => { const p = pendingGo.current; pendingGo.current = null; setAsking(false); p?.onKeep?.() }
  const leave = (discard) => {
    const p = pendingGo.current
    pendingGo.current = null
    if (discard) extra.current.onDiscard?.()
    setDirty(false)
    setAsking(false)
    if (p) p.go()
    else onClose()
  }

  const ctx = { setDirty, close: forceClose, requestClose, guard, setUp, inPanel: true }
  return (
    <dialog ref={ref} aria-labelledby={`${id}-t`} data-testid={testid} data-dirty={dirty || undefined}
      // Review M1: a dialog opened from inside the panel (HA's Change, Move, Remove) handles its own Esc and its own
      // fields; only the panel's own cancel and input count here.
      onCancel={(e) => { if (!ownEvent(e, ref.current)) return; e.preventDefault(); requestClose() }}
      onClick={(e) => { if (e.target === ref.current) requestClose() }}
      onInput={(e) => { if (ownEvent(e, ref.current) && !dirtyRef.current) setDirty(true) }}
      // !m-0: a page that spaces its children (space-y-*) would push the panel down and cut its last line off.
      className="fixed inset-y-0 right-0 left-auto !m-0 h-[100dvh] max-h-[100dvh] w-full max-w-full overflow-hidden bg-white p-0 text-ink shadow-2xl ring-1 ring-slate-200 backdrop:bg-slate-950/40 sm:w-[30rem] dark:bg-surface dark:text-slate-100 dark:ring-white/10 dark:backdrop:bg-slate-950/60">
      {open && (
        <PanelContext.Provider value={ctx}>
          <div className="flex h-full flex-col">
            <div className="flex items-start gap-3 border-b border-slate-200 px-4 py-3 dark:border-white/[0.08]">
              <div className="min-w-0 flex-1">
                {up && (
                  <button type="button" onClick={() => up()} data-testid="panel-up"
                    className={`-ml-1 mb-0.5 inline-flex items-center rounded px-1 text-xs font-medium text-cobalt hover:underline dark:text-cobalt-pale ${focusRing}`}>
                    <ChevronLeft aria-hidden="true" className="h-3.5 w-3.5" />{upLabel}
                  </button>
                )}
                <h2 ref={heading} tabIndex={-1} id={`${id}-t`} className="truncate text-base font-semibold outline-none" data-testid="panel-title">{title}</h2>
                {subtitle && <p className={`truncate text-xs ${muted}`}>{subtitle}</p>}
              </div>
              <button type="button" onClick={requestClose} aria-label="Close panel" data-testid="panel-close"
                className={`rounded-md p-1 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-white/10 ${focusRing}`}>
                <X aria-hidden="true" className="h-5 w-5" />
              </button>
            </div>
            <FooterSlotContext.Provider value={slot}>
              <div data-panel-body data-scroll-region="y" className="min-h-0 flex-1 overflow-y-auto px-4 py-4">{children}</div>
            </FooterSlotContext.Provider>
            {asking && (
              <div role="alertdialog" aria-label="Unsaved changes" data-testid="panel-discard"
                className="flex flex-wrap items-center gap-2 border-t border-amber-300 bg-amber-50 px-4 py-2.5 text-sm text-amber-950 dark:border-amber-400/30 dark:bg-amber-500/10 dark:text-amber-100">
                <span className="mr-auto font-medium">Discard your unsaved changes?</span>
                <button type="button" className={btnNeutral} onClick={keepEditing} autoFocus data-testid="panel-keep">Keep editing</button>
                {extra.current.keepable && !pendingGo.current?.noKeep && (
                  <Tooltip content="Your hardware edits stay on this VM, unsaved: change other groups, then review and save them all in one request (the header says how many).">
                    <button type="button" className={btnNeutral} onClick={() => leave(false)} data-testid="panel-keep-later">Keep for one Save</button>
                  </Tooltip>
                )}
                <button type="button" className={btnPrimary} onClick={() => leave(true)} data-testid="panel-discard-yes">Discard</button>
              </div>
            )}
            <div ref={setSlot} data-testid="panel-footer"
              className="flex flex-wrap items-center justify-end gap-2 border-t border-slate-200 bg-slate-50/80 px-4 py-3 empty:hidden dark:border-white/[0.08] dark:bg-well/60" />
          </div>
        </PanelContext.Provider>
      )}
    </dialog>
  )
}
