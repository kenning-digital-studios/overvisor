// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-02: a footer slot. A Dialog or a side panel owns the footer bar (sticky at its bottom); a form anywhere inside
// puts its buttons there with <SlotFooter>, and they submit it through the `form` attribute. Outside any slot the
// buttons render in place.
import { createContext, useContext } from 'react'
import { createPortal } from 'react-dom'

export const FooterSlotContext = createContext(null)

export function SlotFooter({ children, className = 'flex flex-wrap items-center justify-end gap-2' }) {
  const el = useContext(FooterSlotContext)
  if (el) return createPortal(children, el)
  return <div className={className}>{children}</div>
}
