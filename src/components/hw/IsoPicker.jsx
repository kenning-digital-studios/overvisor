// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-01 (moved to hw/ for L2): the ISO picker, one search over every ISO storage (shared ones once, node-local ones
// per node). VM-01's CdromForm picks storage then ISO; this one searches them all (the New VM page uses it).
import { Disc3, Search, X } from 'lucide-react'
import { useMemo, useState } from 'react'
import { formatBytes } from '../../lib/format'
import { formatTimestamp } from '../../lib/time'
import { focusRing, input, muted } from '../ui'

export default function IsoPicker({ id, isos, value, onChange, loading, error, optional = false }) {
  const [q, setQ] = useState('')
  const list = useMemo(() => {
    const n = q.trim().toLowerCase()
    return (isos ?? []).filter((i) => !n || i.volid.toLowerCase().includes(n)).slice(0, 50)
  }, [isos, q])
  const chosen = (isos ?? []).find((i) => i.volid === value)
  return (
    <div className="space-y-2" data-testid="iso-picker">
      {value ? (
        <div className="flex items-center gap-2 rounded-lg bg-cobalt-tint p-2 text-sm ring-1 ring-cobalt/20 dark:bg-cobalt-soft/10 dark:ring-cobalt-soft/30">
          <Disc3 aria-hidden="true" className="h-4 w-4 shrink-0" />
          <span className="min-w-0 flex-1"><span className="block truncate font-medium" data-testid="iso-chosen">{chosen?.name ?? value}</span>
            <span className={`block text-xs ${muted}`}>{value}{chosen && !chosen.shared ? ` · on ${chosen.nodes.join(', ')}` : ''}</span></span>
          <button type="button" onClick={() => onChange('')} aria-label="Remove the ISO" className={`rounded p-1 hover:bg-white/60 dark:hover:bg-white/10 ${focusRing}`}><X aria-hidden="true" className="h-4 w-4" /></button>
        </div>
      ) : (
        <>
          <div className="relative">
            <Search aria-hidden="true" className={`pointer-events-none absolute left-2.5 top-2 h-4 w-4 ${muted}`} />
            <input id={id} type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search ISOs on every ISO storage"
              aria-controls={`${id}-list`} className={`w-full pl-8 ${input}`} data-testid="iso-search" />
          </div>
          {loading && <p className={`text-sm ${muted}`} role="status">Reading the ISO storages…</p>}
          {error && <p className="text-sm text-rose-800 dark:text-rose-300">{String(error.message ?? error)}</p>}
          <ul id={`${id}-list`} aria-label="ISOs" className="max-h-60 divide-y divide-slate-100 overflow-y-auto rounded-lg ring-1 ring-slate-200 dark:divide-white/[0.06] dark:ring-white/10" data-scroll-region="y">
            {list.map((i) => (
              <li key={i.volid}>
                <button type="button" onClick={() => onChange(i.volid)} data-testid="iso-option" data-volid={i.volid}
                  className={`flex w-full items-center gap-2 px-3 py-2 text-left text-sm hover:bg-slate-50 dark:hover:bg-white/[0.04] ${focusRing}`}>
                  <Disc3 aria-hidden="true" className={`h-4 w-4 shrink-0 ${muted}`} />
                  <span className="min-w-0 flex-1"><span className="block truncate">{i.name}</span>
                    <span className={`block text-xs ${muted}`}>{i.storage}{i.shared ? '' : ` on ${i.nodes.join(', ')}`}{i.size ? ` · ${formatBytes(i.size)}` : ''}{i.ctime ? ` · ${formatTimestamp(i.ctime)}` : ''}</span></span>
                </button>
              </li>
            ))}
            {!loading && list.length === 0 && <li className={`px-3 py-3 text-sm ${muted}`}>{q ? `No ISO matches “${q}”.` : 'No ISOs found.'}</li>}
          </ul>
          {optional && <p className={`text-xs ${muted}`}>Optional for a template: leave it empty to attach no CD-ROM.</p>}
        </>
      )}
    </div>
  )
}
