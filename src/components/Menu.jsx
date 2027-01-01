// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-02: the one menu component (WAI-ARIA menu button). Used by the VM header (Power, Edit Settings, Add hardware,
// Snapshots, Backup, More), the row ⋯ menus of the VM tabs and panels, the Node page's Node ▾ and the HA page's rows.
//
// Keyboard (https://www.w3.org/WAI/ARIA/apg/patterns/menu-button/): Enter, Space or ↓ on the button opens the menu
// on its first item, ↑ on its last; in the menu ↓ ↑ move (and wrap), Home and End jump, a printable character jumps
// to the next item starting with it (typeahead), Enter or Space chooses, Esc and Tab close it and focus the button.
// A disabled item stays in the list and focusable (aria-disabled), with its reason inline under its label: never hidden.
// Choosing an item first puts focus back on the button, so a side panel the item opens returns focus there.
//
// The list renders in a fixed layer (portal) next to its button, inside the open <dialog> when the button is in one
// (side panel), so it is never clipped by a scroll region and never widens the page.
import { ChevronDown, MoreHorizontal } from 'lucide-react'
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { lacksTitle } from '../lib/may'
import { InlineReason } from './Gated'
import Tooltip, { ActionTip } from './Tooltip'
import { btnNeutral, ease, focusRing, muted } from './ui'

/**
 * @typedef {{ id: string, label: string, onSelect?: () => void, reason?: string|null, tip?: string, effect?: string,
 *   danger?: boolean, icon?: any, hint?: string, sub?: string, testid?: string, data?: Record<string, string> }} MenuItem
 * @typedef {MenuItem | { separator: true } | { group: string, items: MenuEntry[], testid?: string }} MenuEntry
 */

/** The selectable items of a menu, in order (groups flattened, separators dropped). */
export function flatItems(entries) {
  const out = []
  for (const e of entries ?? []) {
    if (!e) continue
    if (e.separator) continue
    if (e.group) out.push(...flatItems(e.items))
    else out.push(e)
  }
  return out
}

/** Typeahead: the next item (after `from`, wrapping) whose label starts with `text`, or -1. */
export function typeahead(items, from, text) {
  const t = text.toLowerCase()
  if (!t) return -1
  for (let k = 1; k <= items.length; k++) {
    const i = (from + k + items.length) % items.length
    if (String(items[i].label).toLowerCase().startsWith(t)) return i
  }
  return -1
}

const itemCls = `group flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-sm outline-none ${ease}
  hover:bg-slate-100 focus:bg-slate-100 dark:hover:bg-white/[0.07] dark:focus:bg-white/[0.07]
  aria-disabled:cursor-not-allowed aria-disabled:opacity-55 aria-disabled:hover:bg-transparent dark:aria-disabled:hover:bg-transparent`

/**
 * @param {{ label: string, entries: MenuEntry[], icon?: any, testid?: string, tip?: string, iconOnly?: boolean,
 *   buttonClassName?: string, align?: 'left'|'right', onOpen?: () => void, split?: { label: string, icon?: any,
 *   onClick: () => void, reason?: string|null, effect?: string, testid?: string, action?: string, danger?: boolean },
 *   width?: string, menuLabel?: string, caret?: boolean }} props
 */
const TABBABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type=hidden]), select:not([disabled]), textarea:not([disabled]), [tabindex]'

export default function Menu({ label, entries, icon: Icon, testid, tip, iconOnly = false, buttonClassName, align = 'left', onOpen, split, width = 'w-64', menuLabel, caret = true }) {
  const [open, setOpen] = useState(false)
  const [pos, setPos] = useState(null)
  const button = useRef(null)
  const list = useRef(null)
  const refs = useRef([])
  const typed = useRef({ text: '', at: 0 })
  const firstFocus = useRef('first')
  const id = useId()
  const items = flatItems(entries)
  refs.current = refs.current.slice(0, items.length)

  const close = useCallback((focusButton = true) => {
    setOpen(false)
    if (focusButton) button.current?.focus()
  }, [])

  const openMenu = (where = 'first') => {
    firstFocus.current = where
    setOpen(true)
    onOpen?.()
  }

  // Place the list under (or above) its button, inside the viewport.
  const place = useCallback(() => {
    const b = button.current?.getBoundingClientRect()
    const l = list.current
    if (!b || !l) return
    const vw = document.documentElement.clientWidth
    const vh = document.documentElement.clientHeight
    const w = l.offsetWidth
    let left = align === 'right' ? b.right - w : b.left
    left = Math.min(Math.max(8, left), Math.max(8, vw - w - 8))
    const below = vh - b.bottom - 12
    const above = b.top - 12
    const h = l.scrollHeight
    const up = h > below && above > below
    const maxHeight = Math.max(160, up ? above : below)
    const top = up ? Math.max(8, b.top - 4 - Math.min(h, maxHeight)) : b.bottom + 4
    setPos((p) => (p && p.left === left && p.top === top && p.maxHeight === maxHeight ? p : { left, top, maxHeight }))
  }, [align])

  useLayoutEffect(() => {
    if (!open) { setPos(null); return }
    place()
  }, [open, place, entries])

  useEffect(() => {
    if (!open) return undefined
    const want = firstFocus.current
    const i = want === 'last' ? items.length - 1 : 0
    // After the list is placed: focus moves into it.
    // Only when nothing in the list has focus yet: a quick hover or key press before this frame wins.
    const t = requestAnimationFrame(() => { if (!list.current?.contains(document.activeElement)) refs.current[i]?.focus() })
    const outside = (e) => {
      if (list.current?.contains(e.target) || button.current?.contains(e.target)) return
      setOpen(false)
    }
    const onScroll = (e) => { if (!list.current?.contains(e.target)) place() }
    window.addEventListener('mousedown', outside, true)
    window.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', place)
    return () => {
      cancelAnimationFrame(t)
      window.removeEventListener('mousedown', outside, true)
      window.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', place)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  const choose = (item) => {
    if (item.reason) return
    close(true)
    item.onSelect?.()
  }

  const onButtonKey = (e) => {
    // Esc on the button of an open menu closes the menu only (not the dialog or panel around it).
    if (e.key === 'Escape' && open) { e.preventDefault(); e.stopPropagation(); close(true); return }
    if (e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openMenu('first') }
    if (e.key === 'ArrowUp') { e.preventDefault(); openMenu('last') }
  }

  const onListKey = (e) => {
    const cur = refs.current.indexOf(document.activeElement)
    const n = items.length
    const go = (i) => { e.preventDefault(); refs.current[(i + n) % n]?.focus() }
    if (e.key === 'ArrowDown') return go(cur + 1)
    if (e.key === 'ArrowUp') return go(cur < 0 ? n - 1 : cur - 1)
    if (e.key === 'Home' || e.key === 'PageUp') return go(0)
    if (e.key === 'End' || e.key === 'PageDown') return go(n - 1)
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); return close(true) }
    // Review L3 (APG menu button): Tab closes the menu and moves on from the menu button, to the next (Shift: the
    // previous) control in the tab order, as if the menu had not been open.
    if (e.key === 'Tab') {
      e.preventDefault()
      e.stopPropagation()
      close(false)
      const b = button.current
      const scope = b?.closest('dialog[open]') ?? document.body
      const all = [...scope.querySelectorAll(TABBABLE)].filter((x) => x.tabIndex >= 0 && !x.closest('[role=menu]') && !x.closest('[inert]') && x.getClientRects().length > 0)
      const at = all.indexOf(b)
      const next = at < 0 ? b : all[(at + (e.shiftKey ? -1 : 1) + all.length) % all.length]
      next?.focus()
      return undefined
    }
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); if (cur >= 0) choose(items[cur]); return undefined }
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey && /\S/.test(e.key)) {
      const now = Date.now()
      const t = typed.current
      t.text = now - t.at < 600 ? t.text + e.key : e.key
      t.at = now
      // Repeating one letter cycles through the items starting with it.
      const same = t.text.length > 1 && [...t.text].every((c) => c === t.text[0])
      const i = typeahead(items, same || t.text.length === 1 ? cur : cur - 1, same ? t.text[0] : t.text)
      if (i >= 0) go(i)
    }
    return undefined
  }

  let k = -1
  const renderItem = (it) => {
    k += 1
    const idx = k
    const ItemIcon = it.icon
    // No pop-up help on menu items ("it gets in the way"). A disabled item says why on a
    // small muted second line under its label ("Start" / "Already running"), linked by aria-describedby; the name stays
    // the label (and its hint). What an item does is said to screen readers only (aria-describedby), never shown as a pop-up.
    const base = `${id}-i${idx}`
    const second = it.reason ?? it.sub ?? null
    const describedBy = [second ? `${base}-why` : null, it.effect ? `${base}-fx` : null].filter(Boolean).join(' ') || undefined
    return (
      <button key={it.id} ref={(x) => { refs.current[idx] = x }} type="button" role="menuitem" tabIndex={idx === 0 ? 0 : -1 /* one of them, so that the keyboard can scroll a long list */}
        aria-disabled={it.reason ? true : undefined} aria-labelledby={`${base}-l${it.hint ? ` ${base}-h` : ''}`} aria-describedby={describedBy}
        title={lacksTitle(it.reason)} data-testid={it.testid} data-item={it.id} {...(it.data ?? {})}
        onClick={() => choose(it)} onMouseEnter={(e) => e.currentTarget.focus({ preventScroll: true })}
        className={`${itemCls} ${it.danger && !it.reason ? 'text-rose-800 dark:text-rose-300' : ''}`}>
        {ItemIcon ? <ItemIcon aria-hidden="true" className="h-4 w-4 shrink-0 self-start mt-0.5 opacity-80" /> : null}
        <span className="min-w-0 flex-1">
          <span id={`${base}-l`} className="block truncate">{it.label}</span>
          {second && <span id={`${base}-why`} data-testid="menu-item-reason" className={`block text-xs leading-snug ${muted}`}>{second}</span>}
        </span>
        {it.hint && <span id={`${base}-h`} className={`shrink-0 self-start text-xs tabular-nums ${muted}`}>{it.hint}</span>}
      </button>
    )
  }
  const renderEntries = (list_) => list_.filter(Boolean).map((e, i) => {
    if (e.separator) return <div key={`sep${i}`} role="separator" className="my-1 h-px bg-slate-200 dark:bg-white/10" />
    if (e.group) {
      const gid = `${id}-g${i}`
      return (
        <div key={gid} role="group" aria-labelledby={gid} data-testid={e.testid}>
          <div id={gid} role="presentation" className={`px-2.5 pb-0.5 pt-2 text-[11px] font-semibold uppercase tracking-wide ${muted}`}>{e.group}</div>
          {renderEntries(e.items)}
        </div>
      )
    }
    return renderItem(e)
  })

  const container = open && typeof document !== 'undefined' ? (button.current?.closest('dialog[open]') ?? document.body) : null
  const menuButton = (
    <button ref={button} type="button" aria-haspopup="menu" aria-expanded={open} aria-controls={open ? `${id}-menu` : undefined}
      aria-label={iconOnly || split ? label : undefined} data-testid={testid}
      onClick={() => (open ? close(false) : openMenu('first'))} onKeyDown={onButtonKey}
      className={buttonClassName ?? (split
        ? `${btnNeutral} rounded-l-none px-1.5 ${open ? 'bg-slate-100 dark:bg-slate-600' : ''}`
        : iconOnly ? `inline-flex h-7 w-7 items-center justify-center rounded-md text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-white/10 ${ease} ${focusRing} ${open ? 'bg-slate-100 dark:bg-white/10' : ''}`
          : `${btnNeutral} ${open ? 'bg-slate-100 dark:bg-slate-600' : ''}`)}>
      {iconOnly ? <MoreHorizontal aria-hidden="true" className="h-4 w-4" /> : split ? null : <>{Icon && <Icon aria-hidden="true" className="h-4 w-4" />}<span>{label}</span></>}
      {!iconOnly && caret && <ChevronDown aria-hidden="true" className={`h-3.5 w-3.5 opacity-70 ${ease} ${open ? 'rotate-180' : ''}`} />}
    </button>
  )

  const SplitIcon = split?.icon
  // UI-03: a split button's disabled reason shows under the pair (its tooltip only says what it does).
  // With split.reasonAt the reason is shown elsewhere (the VM header's line under its bar) and only referenced.
  const splitWhyId = split?.reasonAt ?? `${id}-split-why`
  const splitWhy = split?.reason && !split.reasonAt ? <InlineReason id={`${id}-split-why`} testid={split.testid ? `${split.testid}-reason` : undefined}>{split.reason}</InlineReason> : null
  const group = (
    <span className="relative inline-flex shrink-0">
      {split && (
        <Tooltip content={<ActionTip label={split.label} effect={split.effect} />}>
          <button type="button" aria-label={split.label} aria-disabled={split.reason ? true : undefined} aria-describedby={split.reason ? splitWhyId : undefined} title={lacksTitle(split.reason)} data-action={split.action} data-testid={split.testid}
            onClick={() => { if (!split.reason) split.onClick() }}
            className={`${btnNeutral} rounded-r-none border-r-0 aria-disabled:cursor-not-allowed aria-disabled:opacity-60 ${split.danger && !split.reason ? 'text-rose-800 dark:text-rose-300' : ''}`}>
            {SplitIcon && <SplitIcon aria-hidden="true" className="h-4 w-4" />}<span>{split.label}</span>
          </button>
        </Tooltip>
      )}
      {tip ? <Tooltip content={open ? null : tip}>{menuButton}</Tooltip> : menuButton}
      {open && container && createPortal(
        <div ref={list} id={`${id}-menu`} role="menu" aria-label={menuLabel ?? label} data-testid={testid ? `${testid}-menu` : undefined} data-scroll-region="y"
          onKeyDown={onListKey} style={pos ? { left: pos.left, top: pos.top, maxHeight: pos.maxHeight } : { left: -9999, top: -9999 }}
          className={`fixed z-[90] ${width} max-w-[calc(100vw-16px)] overflow-y-auto rounded-xl bg-white p-1 text-ink shadow-xl shadow-slate-900/10 ring-1 ring-slate-200 dark:bg-surface dark:text-slate-100 dark:shadow-black/50 dark:ring-white/10`}>
          {renderEntries(entries)}
          {/* what each item does, for screen readers (aria-describedby reads hidden text); not part of the item */}
          <div hidden>{items.map((it, i) => (it.effect ? <span key={it.id} id={`${id}-i${i}-fx`}>{it.effect}</span> : null))}</div>
        </div>,
        container,
      )}
    </span>
  )
  return splitWhy ? <span className="inline-flex shrink-0 flex-col items-start">{group}{splitWhy}</span> : group
}
