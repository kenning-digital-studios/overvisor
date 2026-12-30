// SPDX-License-Identifier: AGPL-3.0-or-later
// The header's "New" button: New VM · Import VM (admins only: a viewer has nothing to do there) · Deploy from template · New container (LXC-01) · New template (PROV-01). A menu button with arrow keys.
// Without an ops token every entry stays in the list, disabled, with the reason under it (as in components/Menu.jsx).
import { Box, ChevronDown, Copy, Import, LayoutTemplate, Plus } from 'lucide-react'
import { useEffect, useId, useRef, useState } from 'react'
import { useNavigate } from '../../lib/router'
import { IS_LIVE } from '../../data'
import { newReason, useMe, writeGate } from '../../lib/session'
import Tooltip from '../Tooltip'
import { ease, focusRing, muted } from '../ui'

const ITEMS = [
  { to: '/new/vm', label: 'New VM', sub: 'From an installer ISO', icon: Plus, testid: 'new-vm' },
  { to: '/storage?tab=import#storage-content', label: 'Import VM', sub: 'From an OVA, a disk image or an ESXi host', icon: Import, testid: 'new-import', admin: true },
  { to: '/deploy', label: 'Deploy from template', sub: 'Clone 1–10 VMs, with cloud-init', icon: Copy, testid: 'new-deploy' },
  { to: '/new/container', label: 'New container', sub: 'From a container template', icon: Box, testid: 'new-container' },
  { to: '/new/template', label: 'New template', sub: 'A VM to install and generalise, then convert', icon: LayoutTemplate, testid: 'new-template' },
]

export default function NewMenu() {
  const { me } = useMe()
  const gate = writeGate(me)
  const reason = newReason(me)
  const list = ITEMS.filter((it) => !it.admin || me?.roles?.includes('admin'))
  const id = useId()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const button = useRef(null)
  const items = useRef([])
  useEffect(() => {
    if (!open) return undefined
    items.current[0]?.focus()
    const close = (e) => { if (!button.current?.parentElement?.contains(e.target)) setOpen(false) }
    window.addEventListener('mousedown', close)
    return () => window.removeEventListener('mousedown', close)
  }, [open])
  if (!IS_LIVE) return null
  const onKey = (e) => {
    const i = items.current.indexOf(document.activeElement)
    if (e.key === 'Escape') { setOpen(false); button.current?.focus() }
    if (e.key === 'ArrowDown') { e.preventDefault(); items.current[(i + 1) % list.length]?.focus() }
    if (e.key === 'ArrowUp') { e.preventDefault(); items.current[(i - 1 + list.length) % list.length]?.focus() }
  }
  return (
    <div className="relative" onKeyDown={onKey}>
      <Tooltip content={gate.allowed || reason ? 'Create a VM, a container or a template, or deploy from a template' : `New: you can look at the forms; creating needs admin. ${gate.reason ?? ''}`}>
        <button ref={button} type="button" aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((o) => !o)} data-testid="new-menu"
          className={`inline-flex items-center gap-1.5 rounded-lg bg-cobalt px-2.5 py-1.5 text-sm font-medium text-white hover:bg-cobalt-deep ${ease} ${focusRing}`}>
          <Plus aria-hidden="true" className="h-4 w-4" />New<ChevronDown aria-hidden="true" className="h-3.5 w-3.5" />
        </button>
      </Tooltip>
      {open && (
        <div role="menu" aria-label="New" className="absolute right-0 top-full z-50 mt-2 w-72 overflow-hidden rounded-xl bg-white p-1 shadow-2xl ring-1 ring-slate-200 dark:bg-surface dark:ring-white/10">
          {list.map((it, i) => {
            const Icon = it.icon
            return (
              <button key={it.to} ref={(el) => { items.current[i] = el }} type="button" role="menuitem" data-testid={it.testid}
                aria-disabled={reason ? true : undefined} aria-labelledby={`${id}-l${i}`} aria-describedby={`${id}-s${i}`}
                onClick={() => { if (reason) return; setOpen(false); navigate(it.to) }}
                className={`flex w-full items-start gap-3 rounded-lg px-3 py-2 text-left text-sm hover:bg-slate-100 focus:bg-slate-100 dark:hover:bg-white/5 dark:focus:bg-white/5 aria-disabled:cursor-not-allowed aria-disabled:opacity-55 ${focusRing}`}>
                <Icon aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
                <span><span id={`${id}-l${i}`} className="block font-medium">{it.label}</span><span id={`${id}-s${i}`} data-testid={reason ? 'menu-item-reason' : undefined} className={`block text-xs ${muted}`}>{reason ?? it.sub}</span></span>
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}
