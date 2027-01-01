// SPDX-License-Identifier: AGPL-3.0-or-later
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronDown, ChevronRight, Columns3, Eye, GripVertical, RotateCcw, Undo2, X } from 'lucide-react'
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { useOutletContext, useSearchParams } from '../lib/router'
import Tooltip from '../components/Tooltip'
import { Loading, PageError, StatusBadge, UsageBar, btnNeutral, card, focusRing, input, muted } from '../components/ui'
import { IS_LIVE, getStorage } from '../data'
import StorageContent from '../components/StorageContent'
import {
  clampWidth, defaultColumnState, loadColumnState, moveColumn, placeColumn, saveColumnState, setHidden, setWidth,
} from '../lib/columns'
import { formatBytes } from '../lib/format'
import { buildStorageRows, filterRows, sortRows, typeLabel } from '../lib/storage'
import { usePolling } from '../lib/usePolling'
import { FLEET_REFRESH_MS } from '../lib/fleet'
import { usePersistentState } from '../lib/usePersistentState'

export const COLUMNS_KEY = 'pm:storage:columns:v1'
const EXPANDED_KEY = 'pm:storage:expanded:v1'

/** Default widths fit a 1280 px window at 100% zoom. */
export const STORAGE_COLUMNS = [
  { id: 'name', label: 'Name', width: 190, min: 120, max: 480, pinned: true },
  { id: 'type', label: 'Type', width: 130 },
  { id: 'scope', label: 'Scope', width: 160, min: 96 },
  { id: 'nodeCount', label: 'Nodes', width: 84, align: 'right' },
  { id: 'content', label: 'Content', width: 170 },
  { id: 'used', label: 'Used', width: 110, align: 'right' },
  { id: 'total', label: 'Total', width: 110, align: 'right' },
  { id: 'usage', label: 'Usage', width: 170, min: 110 },
  { id: 'status', label: 'Status', width: 140, min: 96 },
]
const DEF = Object.fromEntries(STORAGE_COLUMNS.map((c) => [c.id, c]))

function useStorageRows(fleet) {
  // Live: refreshed on the fleet's schedule, keyed on the node list so a fleet refresh does not restart it.
  const latest = useRef(fleet)
  latest.current = fleet
  const nodeKey = fleet ? fleet.nodes.map((n) => n.node).join(',') : null
  return usePolling(async () => {
    const f = latest.current
    if (!f) return null
    const nodes = f.nodes.map((n) => n.node)
    const perNode = Object.fromEntries(await Promise.all(nodes.map(async (n) => [n, await getStorage(n)])))
    return buildStorageRows({ config: f.storageConfig, perNode, nodes, cluster: f.cluster })
  }, [nodeKey], nodeKey ? FLEET_REFRESH_MS : null)
}

function ScopeCell({ row }) {
  const where = row.scope === 'shared' ? `cluster ${row.cluster}` : row.location.includes('each node') ? 'separate pool on each node' : `${row.nodes.join(', ')} only`
  return (
    <span className="block">
      <span className="block font-medium">{row.scope === 'shared' ? 'Shared' : 'Local'}</span>
      <span className={`block text-xs ${muted}`}>{where}</span>
    </span>
  )
}

function StatusCell({ row }) {
  if (row.status === 'partial') return <StatusBadge status="partial" label={`Inactive on ${row.inactiveNodes.join(', ')}`} />
  return <StatusBadge status={row.status} />
}

function cell(col, row) {
  switch (col) {
    case 'name': return <span className="font-medium">{row.name}</span>
    case 'type': return row.typeLabel
    case 'scope': return <ScopeCell row={row} />
    case 'nodeCount': return row.nodeCount
    case 'content': return row.content.length ? row.content.join(', ') : <span className={muted}>none</span>
    case 'used': return row.noCapacity ? <span className={muted}>n/a</span> : formatBytes(row.used)
    case 'total': return row.noCapacity ? <span className={muted}>n/a</span> : formatBytes(row.total)
    case 'usage':
      return row.noCapacity ? (
        <Tooltip content="This storage reports no capacity of its own (for example an iSCSI target used as the base for an LVM volume group).">
          <span tabIndex={0} className={`rounded ${muted} ${focusRing}`}>No capacity reported</span>
        </Tooltip>
      ) : <UsageBar fraction={row.usage} used={row.used} total={row.total} label={`${row.name} usage`} />
    case 'status': return <StatusCell row={row} />
    default: return null
  }
}

function breakdownCell(col, b) {
  switch (col) {
    case 'name': return <span className={`pl-6 font-mono ${muted}`}>↳ {b.node}</span>
    case 'scope': return <span className={muted}>on {b.node}</span>
    case 'used': return b.active ? formatBytes(b.used) : '—'
    case 'total': return b.active ? formatBytes(b.total) : '—'
    case 'usage': return b.active ? <UsageBar fraction={b.usage} used={b.used} total={b.total} label={`usage on ${b.node}`} /> : <span className={muted}>—</span>
    case 'status': return <StatusBadge status={b.status} />
    default: return null
  }
}

/** Popover listing every column: show/hide, move earlier/later, drag to reorder. */
function ColumnsMenu({ state, onChange }) {
  const [open, setOpen] = useState(false)
  const [dragId, setDragId] = useState(null)
  const wrap = useRef(null)
  useEffect(() => {
    if (!open) return undefined
    const onDoc = (e) => { if (!wrap.current?.contains(e.target)) setOpen(false) }
    const onKey = (e) => { if (e.key === 'Escape') { setOpen(false); wrap.current?.querySelector('button')?.focus() } }
    document.addEventListener('pointerdown', onDoc)
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('pointerdown', onDoc); document.removeEventListener('keydown', onKey) }
  }, [open])
  const hiddenCount = state.hidden.length
  return (
    <div ref={wrap} className="relative">
      <button type="button" className={btnNeutral} aria-expanded={open} aria-controls="columns-panel" onClick={() => setOpen((o) => !o)} data-testid="columns-button">
        <Columns3 aria-hidden="true" className="h-4 w-4" />
        Columns{hiddenCount ? ` (${hiddenCount} hidden)` : ''}
      </button>
      {open && (
        <div id="columns-panel" role="group" aria-label="Columns" className={`absolute right-0 z-30 mt-2 w-72 max-w-[calc(100vw-2rem)] p-2 shadow-xl ${card}`}>
          <p className={`px-2 pb-2 text-xs ${muted}`}>Tick to show. Drag, or use the arrows, to reorder. Name always stays first.</p>
          <ul className="space-y-0.5">
            {state.order.map((id, i) => {
              const def = DEF[id]
              const visible = !state.hidden.includes(id)
              const first = i <= 1
              const last = i === state.order.length - 1
              return (
                <li key={id} data-testid={`colmenu-${id}`}
                  draggable={!def.pinned}
                  onDragStart={(e) => { setDragId(id); e.dataTransfer.effectAllowed = 'move' }}
                  onDragOver={(e) => { if (dragId && !def.pinned) e.preventDefault() }}
                  onDrop={(e) => { e.preventDefault(); if (dragId) onChange((s) => placeColumn(s, STORAGE_COLUMNS, dragId, id)); setDragId(null) }}
                  onDragEnd={() => setDragId(null)}
                  className={`flex items-center gap-2 rounded-lg px-2 py-1 ${dragId === id ? 'opacity-50' : ''} hover:bg-slate-50 dark:hover:bg-white/10`}>
                  <GripVertical aria-hidden="true" className={`h-4 w-4 shrink-0 ${def.pinned ? 'opacity-0' : `cursor-grab ${muted}`}`} />
                  <label className="flex min-w-0 flex-1 items-center gap-2 text-sm">
                    <input type="checkbox" checked={visible} disabled={def.pinned} aria-describedby={def.pinned ? 'name-pinned' : undefined}
                      onChange={(e) => onChange((s) => setHidden(s, STORAGE_COLUMNS, id, !e.target.checked))}
                      className={`h-4 w-4 rounded border-slate-400 accent-cobalt dark:accent-cobalt-soft ${focusRing}`} />
                    <span className="truncate">{def.label}</span>
                  </label>
                  {def.pinned ? (
                    <span id="name-pinned" className={`text-xs ${muted}`}>always shown</span>
                  ) : (
                    <span className="flex gap-0.5">
                      <button type="button" aria-label={`Move ${def.label} earlier`} disabled={first} onClick={() => onChange((s) => moveColumn(s, STORAGE_COLUMNS, id, -1))}
                        className={`rounded p-1 hover:bg-slate-200 disabled:opacity-30 dark:hover:bg-white/10 ${focusRing}`}><ArrowUp aria-hidden="true" className="h-3.5 w-3.5" /></button>
                      <button type="button" aria-label={`Move ${def.label} later`} disabled={last} onClick={() => onChange((s) => moveColumn(s, STORAGE_COLUMNS, id, 1))}
                        className={`rounded p-1 hover:bg-slate-200 disabled:opacity-30 dark:hover:bg-white/10 ${focusRing}`}><ArrowDown aria-hidden="true" className="h-3.5 w-3.5" /></button>
                    </span>
                  )}
                </li>
              )
            })}
          </ul>
        </div>
      )}
    </div>
  )
}

function ResizeHandle({ def, width, onDraft, onCommit }) {
  const start = useRef(null)
  return (
    <div role="separator" aria-orientation="vertical" aria-label={`Resize ${def.label} column`} tabIndex={0}
      aria-valuenow={width} aria-valuemin={def.min ?? 64} aria-valuemax={def.max ?? 1600} data-testid={`resize-${def.id}`}
      title="Drag to resize. Arrow keys resize by 16 px (Shift: 64 px). Double-click or Home: default width."
      onPointerDown={(e) => {
        e.preventDefault()
        e.stopPropagation()
        e.currentTarget.setPointerCapture(e.pointerId)
        start.current = { x: e.clientX, w: width }
      }}
      onPointerMove={(e) => { if (start.current) onDraft(clampWidth(def, start.current.w + e.clientX - start.current.x)) }}
      onPointerUp={(e) => { if (start.current) { onCommit(clampWidth(def, start.current.w + e.clientX - start.current.x)); start.current = null } }}
      onPointerCancel={() => { start.current = null; onDraft(null) }}
      onDoubleClick={() => onCommit(def.width)}
      onKeyDown={(e) => {
        const step = e.shiftKey ? 64 : 16
        if (e.key === 'ArrowLeft') { e.preventDefault(); onCommit(clampWidth(def, width - step)) }
        if (e.key === 'ArrowRight') { e.preventDefault(); onCommit(clampWidth(def, width + step)) }
        if (e.key === 'Home') { e.preventDefault(); onCommit(def.width) }
      }}
      className={`group absolute -right-1.5 top-0 z-20 flex h-full w-3 cursor-col-resize touch-none justify-center ${focusRing}`}>
      <span className="h-full w-0.5 bg-slate-300 group-hover:bg-cobalt group-focus-visible:bg-cobalt dark:bg-slate-600 dark:group-hover:bg-cobalt-soft dark:group-focus-visible:bg-cobalt-soft" />
    </div>
  )
}

export default function Storage() {
  const fleet = useOutletContext()
  const rows = useStorageRows(fleet.data)
  const [params, setParams] = useSearchParams()
  const [cols, setColsRaw] = useState(() => loadColumnState(localStorage, COLUMNS_KEY, STORAGE_COLUMNS))
  const [draft, setDraft] = useState(null) // { id, w } while dragging a resize handle
  const [undo, setUndo] = useState(null)
  const [expanded, setExpanded] = usePersistentState(EXPANDED_KEY, [], Array.isArray)
  const region = useRef(null)
  const [regionWidth, setRegionWidth] = useState(0)

  const setCols = useCallback((fn) => setColsRaw((s) => {
    const next = typeof fn === 'function' ? fn(s) : fn
    saveColumnState(localStorage, COLUMNS_KEY, next)
    return next
  }), [])

  useLayoutEffect(() => {
    const el = region.current
    if (!el) return undefined
    const ro = new ResizeObserver(() => setRegionWidth(el.clientWidth))
    ro.observe(el)
    return () => ro.disconnect()
  }, [rows.data])

  const q = params.get('q') ?? ''
  const type = params.get('type') ?? ''
  const scope = params.get('scope') ?? ''
  const name = params.get('name') ?? ''
  const node = params.get('node') ?? ''
  const only = [name || 'Storage', node && `on ${node}`].filter(Boolean).join(' ')
  const sort = DEF[params.get('sort')] ? params.get('sort') : 'name'
  const dir = params.get('dir') === 'desc' ? 'desc' : 'asc'
  const update = (patch) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(patch)) v ? next.set(k, v) : next.delete(k)
    setParams(next, { replace: true })
  }

  const all = rows.data ?? []
  const shown = useMemo(() => sortRows(filterRows(all, { q, type, scope, name, node }), sort, dir), [all, q, type, scope, name, node, sort, dir])
  const types = useMemo(() => [...new Set(all.map((r) => r.type))].sort(), [all])

  if (fleet.error || rows.error) return <PageError error={fleet.error || rows.error} />
  if (!rows.data) return <Loading />

  const visible = cols.order.filter((id) => !cols.hidden.includes(id)).map((id) => DEF[id])
  const widthOf = (id) => (draft?.id === id ? draft.w : cols.widths[id])
  const total = visible.reduce((s, c) => s + widthOf(c.id), 0)
  // A sticky Name column wider than half the table would cover the columns scrolling under it.
  const stickyName = widthOf('name') <= regionWidth / 2
  const hiddenDefs = cols.hidden.map((id) => DEF[id])

  const resetColumns = () => {
    setUndo(cols)
    setCols(defaultColumnState(STORAGE_COLUMNS))
  }
  const toggleExpanded = (id) => setExpanded((e) => (e.includes(id) ? e.filter((x) => x !== id) : [...e, id]))
  const inputCls = input
  const stickyCls = (id, head) => (id === 'name' && stickyName ? `sticky left-0 ${head ? 'z-20' : 'z-10'} bg-white shadow-[1px_0_0_0_theme(colors.slate.200)] dark:bg-surface dark:shadow-[1px_0_0_0_theme(colors.slate.700)]` : '')

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold">Storage</h1>
        <p className={`text-sm ${muted}`}>
          Cluster {fleet.data.cluster} · {all.length} storage definitions. Shared storage is counted once; local storage is summed across its nodes (expand a row for each node).
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-2" role="toolbar" aria-label="Storage filters and columns">
        <label className="sr-only" htmlFor="st-q">Filter storage</label>
        <input id="st-q" type="search" value={q} onChange={(e) => update({ q: e.target.value })} placeholder="Filter by name, type, content, node" className={`${inputCls} w-64 max-w-full`} />
        <label className="sr-only" htmlFor="st-type">Type</label>
        <select id="st-type" value={type} onChange={(e) => update({ type: e.target.value })} className={inputCls}>
          <option value="">All types</option>
          {types.map((t) => <option key={t} value={t}>{typeLabel(t)}</option>)}
        </select>
        <label className="sr-only" htmlFor="st-scope">Scope</label>
        <select id="st-scope" value={scope} onChange={(e) => update({ scope: e.target.value })} className={inputCls}>
          <option value="">Shared and local</option>
          <option value="shared">Shared only</option>
          <option value="local">Local only</option>
        </select>
        {(name || node) && (
          <button type="button" className={`max-w-full ${btnNeutral}`} aria-label={`${only}, remove this filter`} data-testid="storage-only" onClick={() => update({ name: '', node: '' })}>
            <span className="min-w-0 [overflow-wrap:anywhere]">{only}</span><X aria-hidden="true" className="h-4 w-4 shrink-0" />
          </button>
        )}
        <span className={`text-sm ${muted}`} role="status" aria-live="polite">Showing {shown.length} of {all.length}</span>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <ColumnsMenu state={cols} onChange={setCols} />
          <Tooltip content="Reset columns: restores the default order, widths and visibility. You can undo it.">
            <button type="button" className={btnNeutral} onClick={resetColumns} data-testid="reset-columns">
              <RotateCcw aria-hidden="true" className="h-4 w-4" /> Reset columns
            </button>
          </Tooltip>
        </div>
      </div>

      {(hiddenDefs.length > 0 || undo) && (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          {hiddenDefs.length > 0 && (
            <>
              <span className={muted}>Hidden columns:</span>
              {hiddenDefs.map((d) => (
                <button key={d.id} type="button" onClick={() => setCols((s) => setHidden(s, STORAGE_COLUMNS, d.id, false))} data-testid={`show-${d.id}`}
                  className={`inline-flex items-center gap-1 rounded-full bg-slate-200 px-2.5 py-0.5 text-xs font-medium text-slate-800 hover:bg-slate-300 dark:bg-raised dark:text-slate-100 dark:hover:bg-slate-600 ${focusRing}`}>
                  <Eye aria-hidden="true" className="h-3.5 w-3.5" /> Show {d.label}
                </button>
              ))}
            </>
          )}
          {undo && (
            <span role="status" className="inline-flex items-center gap-2">
              Columns reset to defaults.
              <button type="button" className={`inline-flex items-center gap-1 rounded underline ${focusRing}`} onClick={() => { setCols(undo); setUndo(null) }}>
                <Undo2 aria-hidden="true" className="h-3.5 w-3.5" /> Undo
              </button>
            </span>
          )}
        </div>
      )}

      <div ref={region} data-scroll-region="x" data-testid="storage-scroll" role="region" aria-label="Storage table (scrolls sideways when wider than the window)" tabIndex={0}
        className={`relative overflow-x-auto ${card} ${focusRing}`}>
        <table className="border-separate border-spacing-0 text-sm" style={{ tableLayout: 'fixed', width: '100%', minWidth: total }} data-testid="storage-table">
          <colgroup>
            {visible.map((c) => <col key={c.id} style={{ width: widthOf(c.id) }} />)}
            <col />
          </colgroup>
          <thead>
            <tr>
              {visible.map((c) => {
                const active = sort === c.id
                const SortIcon = active ? (dir === 'asc' ? ArrowUp : ArrowDown) : ArrowUpDown
                return (
                  <th key={c.id} scope="col" data-col={c.id} aria-sort={active ? (dir === 'asc' ? 'ascending' : 'descending') : 'none'}
                    className={`relative border-b border-slate-200 px-3 py-2 align-middle text-xs font-semibold uppercase tracking-wide text-slate-600 dark:border-white/[0.08] dark:text-slate-400 ${c.align === 'right' ? 'text-right' : 'text-left'} ${stickyCls(c.id, true)}`}>
                    <button type="button" onClick={() => update({ sort: c.id, dir: active && dir === 'asc' ? 'desc' : 'asc' })}
                      className={`inline-flex max-w-full items-center gap-1 rounded uppercase ${c.align === 'right' ? 'flex-row-reverse' : ''} ${focusRing}`}>
                      <span className="break-words text-left">{c.label}</span>
                      <SortIcon aria-hidden="true" className={`h-3.5 w-3.5 shrink-0 ${active ? '' : 'opacity-40'}`} />
                      <span className="sr-only">{active ? `, sorted ${dir === 'asc' ? 'ascending' : 'descending'}. Click to reverse.` : ', click to sort'}</span>
                    </button>
                    <ResizeHandle def={c} width={widthOf(c.id)}
                      onDraft={(w) => setDraft(w == null ? null : { id: c.id, w })}
                      onCommit={(w) => { setDraft(null); setCols((s) => setWidth(s, STORAGE_COLUMNS, c.id, w)) }} />
                  </th>
                )
              })}
              <th aria-hidden="true" className="border-b border-slate-200 dark:border-white/[0.08]" />
            </tr>
          </thead>
          {shown.map((row) => {
            const isOpen = !!row.breakdown && expanded.includes(row.id)
            const bdIds = row.breakdown?.map((b) => `bd-${row.id}-${b.node}`).join(' ')
            return (
              <tbody key={row.id} data-row={row.id}>
                <tr className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                  {visible.map((c) => (
                    <td key={c.id} data-col={c.id}
                      className={`break-words border-b border-slate-100 px-3 py-2 align-middle dark:border-white/[0.06] ${c.align === 'right' ? 'text-right font-mono tabular-nums' : ''} ${stickyCls(c.id, false)}`}>
                      {c.id === 'name' ? (
                        <span className="flex items-center gap-1">
                          {row.breakdown ? (
                            <button type="button" aria-expanded={isOpen} aria-controls={bdIds} onClick={() => toggleExpanded(row.id)}
                              aria-label={`${isOpen ? 'Hide' : 'Show'} per-node breakdown for ${row.name}`}
                              className={`-ml-1 rounded p-0.5 hover:bg-slate-200 dark:hover:bg-white/10 ${focusRing}`}>
                              {isOpen ? <ChevronDown aria-hidden="true" className="h-4 w-4" /> : <ChevronRight aria-hidden="true" className="h-4 w-4" />}
                            </button>
                          ) : <span className="w-4 shrink-0" />}
                          <span className="min-w-0 break-words">{cell(c.id, row)}</span>
                        </span>
                      ) : cell(c.id, row)}
                    </td>
                  ))}
                  <td className="border-b border-slate-100 dark:border-white/[0.06]" />
                </tr>
                {isOpen && row.breakdown.map((b) => (
                  <tr key={b.node} id={`bd-${row.id}-${b.node}`} data-breakdown={`${row.id}:${b.node}`} className="bg-slate-50/70 dark:bg-white/[0.03]">
                    {visible.map((c) => (
                      <td key={c.id} className={`break-words border-b border-slate-100 px-3 py-1.5 text-sm dark:border-white/[0.06] ${c.align === 'right' ? 'text-right font-mono tabular-nums' : ''} ${stickyCls(c.id, false) && 'sticky left-0 z-10 bg-slate-50 dark:bg-surface'}`}>
                        {breakdownCell(c.id, b)}
                      </td>
                    ))}
                    <td className="border-b border-slate-100 dark:border-white/[0.06]" />
                  </tr>
                ))}
              </tbody>
            )
          })}
          {shown.length === 0 && (
            <tbody><tr><td colSpan={visible.length + 1} className={`px-3 py-6 text-center ${muted}`}>No storage matches these filters.</td></tr></tbody>
          )}
        </table>
      </div>
      <p className={`text-xs ${muted}`}>Sizes in binary units (1 GiB = 1024³ bytes). Sort, filters, column layout and expanded rows are kept across reloads.</p>
      {IS_LIVE && fleet.data && <StorageContent fleet={fleet.data} initialQuery={params.get('content') ?? ''} at={{ storage: name, node }} tab={params.get('tab')} onTab={(tab) => update({ tab })} />}
    </div>
  )
}
