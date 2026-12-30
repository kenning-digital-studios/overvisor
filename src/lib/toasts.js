// SPDX-License-Identifier: AGPL-3.0-or-later
// Short notices in the corner (ACT-01): a task finished, a write was refused. Successes go after 8 s; failures stay
// until closed, so nobody misses one.
import { useSyncExternalStore } from 'react'
import { onClusterLost } from './cluster'

/** @typedef {{ id: number, tone: 'ok'|'warn'|'error'|'info', title: string, body?: string, upid?: string, job?: string }} Toast */
let list = /** @type {Toast[]} */ ([])
let seq = 0
const listeners = new Set()
const emit = () => listeners.forEach((l) => l())

/** @param {Omit<Toast, 'id'>} t */
export function toast(t) {
  const id = ++seq
  list = [...list, { ...t, id }].slice(-5)
  emit()
  if (t.tone === 'ok' || t.tone === 'info') setTimeout(() => dismiss(id), 8000)
  return id
}

export function dismiss(id) {
  list = list.filter((t) => t.id !== id)
  emit()
}

// A notice names guests and does not say of which cluster: none outlives the loss of one.
onClusterLost(() => { list = []; emit() })

export function useToasts() {
  return useSyncExternalStore((fn) => { listeners.add(fn); return () => listeners.delete(fn) }, () => list)
}
