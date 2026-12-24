// SPDX-License-Identifier: AGPL-3.0-or-later
import { X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { FooterSlotContext } from './FooterSlot'
import { PanelContext } from './SidePanel'
import { focusRing } from './ui'

/**
 * Native <dialog> with showModal(): focus is trapped and returned by the browser, Escape closes.
 * The body is the one designated scroll region if content is taller than the screen.
 */
export default function Dialog({ open, onClose, title, children, footer, wide = false, labelledBy }) {
  const ref = useRef(null)
  const [slot, setSlot] = useState(null)
  useEffect(() => {
    const d = ref.current
    if (!d) return
    if (open && !d.open) d.showModal()
    if (!open && d.open) d.close()
  }, [open])
  // The native 'close' event is a queued task: if the dialog was reopened before it ran, ignore it.
  return (
    <dialog ref={ref} onClose={() => { if (!ref.current?.open) onClose() }} aria-labelledby={labelledBy ?? 'dialog-title'}
      onClick={(e) => { if (e.target === ref.current) onClose() }}
      className={`m-auto w-[calc(100%-2rem)] ${wide ? 'max-w-3xl' : 'max-w-lg'} overflow-hidden rounded-2xl bg-white p-0 text-ink shadow-2xl ring-1 ring-slate-200 backdrop:bg-slate-950/70 backdrop:backdrop-blur-sm dark:bg-surface dark:text-slate-100 dark:ring-white/10`}>
      {open && (
        <div className="flex max-h-[calc(100dvh-2rem)] flex-col">
          <div className="flex items-start justify-between gap-4 border-b border-slate-200 px-5 py-4 dark:border-white/[0.08]">
            <h2 id={labelledBy ?? 'dialog-title'} className="text-lg font-semibold">{title}</h2>
            <button type="button" onClick={onClose} aria-label="Close dialog" className={`rounded-md p-1 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-white/10 ${focusRing}`}>
              <X aria-hidden="true" className="h-5 w-5" />
            </button>
          </div>
          <FooterSlotContext.Provider value={footer ? null : slot}>
            {/* A dialog opened from a side panel is its own place: its Cancel closes it, not the panel. */}
            <PanelContext.Provider value={null}>
              <div data-scroll-region="y" className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
            </PanelContext.Provider>
          </FooterSlotContext.Provider>
          {/* Without a `footer`, forms inside put their buttons here (SlotFooter, UI-02). */}
          <div ref={footer ? undefined : setSlot} className="flex flex-wrap items-center justify-end gap-2 border-t border-slate-200 px-5 py-3 empty:hidden dark:border-white/[0.08]">{footer}</div>
        </div>
      )}
    </dialog>
  )
}
