// SPDX-License-Identifier: AGPL-3.0-or-later
import { cloneElement, useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'

const HOVER_DELAY = 120 // ms; the spec allows 300. Focus shows it at once.

/**
 * Wraps one focusable child. The tip shows on hover and on keyboard focus, hides on leave, blur or
 * Escape, and is linked to the child with aria-describedby so screen readers read it too.
 * It renders in a fixed layer clamped to the viewport, so it can never widen the page.
 */
export default function Tooltip({ content, children, placement = 'bottom' }) {
  const description = typeof content === 'string' ? content : content?.type === ActionTip ? actionTipText(content.props) : ''
  const id = useId()
  const anchor = useRef(null)
  const tip = useRef(null)
  const timer = useRef(null)
  const [open, setOpen] = useState(false)
  const [pos, setPos] = useState({ left: -9999, top: -9999 })

  const show = useCallback((delay) => {
    clearTimeout(timer.current)
    timer.current = setTimeout(() => setOpen(true), delay)
  }, [])
  const hide = useCallback(() => {
    clearTimeout(timer.current)
    setOpen(false)
  }, [])
  useEffect(() => () => clearTimeout(timer.current), [])

  const place = useCallback(() => {
    if (!anchor.current || !tip.current) return
    const a = anchor.current.getBoundingClientRect()
    const t = tip.current.getBoundingClientRect()
    const vw = document.documentElement.clientWidth
    const vh = document.documentElement.clientHeight
    // The anchor scrolled out of view: nothing to point at.
    if (a.bottom < 0 || a.top > vh || a.right < 0 || a.left > vw) { setOpen(false); return }
    let top = placement === 'top' ? a.top - t.height - 8 : a.bottom + 8
    if (top + t.height > vh - 8) top = a.top - t.height - 8
    if (top < 8) top = a.bottom + 8
    const left = Math.min(Math.max(8, a.left + a.width / 2 - t.width / 2), vw - t.width - 8)
    setPos((p) => (p.left === left && p.top === top ? p : { left, top }))
  }, [placement])

  useLayoutEffect(() => {
    if (open) place()
  }, [open, place])

  useEffect(() => {
    if (!open) return undefined
    const onKey = (e) => e.key === 'Escape' && hide()
    // Follow the anchor when the page scrolls (focusing an element often scrolls it into view).
    let raf = 0
    const onScroll = () => { cancelAnimationFrame(raf); raf = requestAnimationFrame(place) }
    window.addEventListener('keydown', onKey)
    window.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', onScroll)
    return () => {
      cancelAnimationFrame(raf)
      window.removeEventListener('keydown', onKey)
      window.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', onScroll)
    }
  }, [open, hide, place])

  const childRef = children.ref
  const child = cloneElement(children, {
    // Keep the child's own ref working (e.g. roving focus in radio groups) as well as ours.
    ref: (el) => {
      anchor.current = el
      if (typeof childRef === 'function') childRef(el)
      else if (childRef) childRef.current = el
    },
    'aria-describedby': [children.props['aria-describedby'], description ? `${id}-desc` : null].filter(Boolean).join(' ') || undefined,
    onPointerEnter: (e) => { children.props.onPointerEnter?.(e); if (e.pointerType !== 'touch') show(HOVER_DELAY) },
    onPointerLeave: (e) => { children.props.onPointerLeave?.(e); hide() },
    onFocus: (e) => { children.props.onFocus?.(e); show(0) },
    onBlur: (e) => { children.props.onBlur?.(e); hide() },
  })

  return (
    <>
      {child}
      {description ? <span id={`${id}-desc`} className="sr-only">{description}</span> : null}
      {open && content &&
        createPortal(
          <div ref={tip} role="tooltip" id={`${id}-tip`} style={{ left: pos.left, top: pos.top }}
            className="pointer-events-none fixed z-[100] max-w-xs rounded-lg bg-slate-900 px-3 py-2 text-sm text-slate-50 shadow-lg shadow-black/20 ring-1 ring-slate-700 dark:bg-raised dark:ring-white/15">
            {content}
          </div>,
          // Inside a modal <dialog> (a side panel, a confirm), the page under it is inert and below the top layer:
          // the tip goes into that dialog so it shows above it.
          anchor.current?.closest('dialog[open]') ?? document.body,
        )}
    </>
  )
}

/** Standard content for an action: name, effect in one line, and why it is disabled. */
export function actionTipText({ label, effect, reason }) {
  return [label, effect, reason ? `Unavailable: ${reason}.` : null].filter(Boolean).join(' ')
}

export function ActionTip({ label, effect, reason }) {
  return (
    <span className="block">
      <span className="block font-semibold">{label}</span>
      <span className="block">{effect}</span>
      {reason && <span className="mt-1 block font-medium text-rose-300">Unavailable: {reason}</span>}
    </span>
  )
}
