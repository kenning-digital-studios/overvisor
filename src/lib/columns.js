// SPDX-License-Identifier: AGPL-3.0-or-later
// Column state for data tables: order, hidden set and widths, persisted in localStorage under a
// versioned key. Loading is defensive: unknown ids are dropped, missing ids come back at their default
// position, widths are clamped. A stored state can therefore never make a column disappear for good.

export const MIN_WIDTH = 64

/** @typedef {{ id: string, label: string, width: number, min?: number, max?: number, hideable?: boolean, pinned?: boolean, align?: 'left'|'right' }} ColumnDef */
/** @typedef {{ version: number, order: string[], hidden: string[], widths: Record<string, number> }} ColumnState */

export const STATE_VERSION = 1

/** @param {ColumnDef[]} defs @returns {ColumnState} */
export function defaultColumnState(defs) {
  return { version: STATE_VERSION, order: defs.map((d) => d.id), hidden: [], widths: Object.fromEntries(defs.map((d) => [d.id, d.width])) }
}

/** @param {ColumnDef} def @param {number} w */
export function clampWidth(def, w) {
  const min = def.min ?? MIN_WIDTH
  const max = def.max ?? 1600
  if (!Number.isFinite(w)) return def.width
  return Math.round(Math.min(max, Math.max(min, w)))
}

/** @param {unknown} raw @param {ColumnDef[]} defs @returns {ColumnState} */
export function normalizeColumnState(raw, defs) {
  const base = defaultColumnState(defs)
  if (!raw || typeof raw !== 'object' || /** @type {any} */ (raw).version !== STATE_VERSION) return base
  const r = /** @type {any} */ (raw)
  const ids = new Set(defs.map((d) => d.id))
  const pinned = defs.filter((d) => d.pinned).map((d) => d.id)
  let order = Array.isArray(r.order) ? r.order.filter((id, i, a) => ids.has(id) && a.indexOf(id) === i && !pinned.includes(id)) : []
  // Columns added in a later release (or missing from a damaged state) return at their default slot.
  defs.forEach((d, i) => {
    if (d.pinned || order.includes(d.id)) return
    const before = defs.slice(0, i).map((x) => x.id)
    const at = order.findIndex((id) => !before.includes(id))
    order.splice(at === -1 ? order.length : at, 0, d.id)
  })
  order = [...pinned, ...order]
  const hideable = new Set(defs.filter((d) => d.hideable !== false && !d.pinned).map((d) => d.id))
  const hidden = Array.isArray(r.hidden) ? r.hidden.filter((id, i, a) => hideable.has(id) && a.indexOf(id) === i) : []
  const widths = {}
  for (const d of defs) widths[d.id] = clampWidth(d, Number(r.widths?.[d.id] ?? d.width))
  return { version: STATE_VERSION, order, hidden, widths }
}

/** Move a column one step earlier (-1) or later (+1). Pinned columns stay put. */
export function moveColumn(state, defs, id, delta) {
  const pinned = new Set(defs.filter((d) => d.pinned).map((d) => d.id))
  if (pinned.has(id)) return state
  const order = [...state.order]
  const i = order.indexOf(id)
  const j = i + delta
  if (i === -1 || j < 0 || j >= order.length || pinned.has(order[j])) return state
  ;[order[i], order[j]] = [order[j], order[i]]
  return { ...state, order }
}

/** Put `id` where `beforeId` is (drag and drop). */
export function placeColumn(state, defs, id, beforeId) {
  const pinned = new Set(defs.filter((d) => d.pinned).map((d) => d.id))
  if (pinned.has(id) || pinned.has(beforeId) || id === beforeId) return state
  const order = state.order.filter((x) => x !== id)
  const at = order.indexOf(beforeId)
  if (at === -1) return state
  order.splice(at, 0, id)
  return { ...state, order }
}

export function setHidden(state, defs, id, hidden) {
  const def = defs.find((d) => d.id === id)
  if (!def || def.pinned || def.hideable === false) return state
  const set = new Set(state.hidden)
  hidden ? set.add(id) : set.delete(id)
  return { ...state, hidden: state.order.filter((x) => set.has(x)) }
}

export function setWidth(state, defs, id, width) {
  const def = defs.find((d) => d.id === id)
  if (!def) return state
  return { ...state, widths: { ...state.widths, [id]: clampWidth(def, width) } }
}

/** @returns {ColumnState} */
export function loadColumnState(storage, key, defs) {
  try {
    return normalizeColumnState(JSON.parse(storage.getItem(key) || 'null'), defs)
  } catch {
    return defaultColumnState(defs)
  }
}

export function saveColumnState(storage, key, state) {
  try {
    storage.setItem(key, JSON.stringify(state))
  } catch {
    /* storage full or blocked: the in-memory state still works for this session */
  }
}
