// SPDX-License-Identifier: AGPL-3.0-or-later
// GEN-01, F7.
import { afterEach, expect, it, vi } from 'vitest'

const me = (writes) => ({ user: { name: 'A' }, roles: ['viewer', 'admin'], writes, writes_reason: writes ? null : 'Read-only' })
const h = vi.hoisted(() => ({ snapshot: null, subscribe: null, calls: [] }))
vi.mock('react', () => ({ useSyncExternalStore: (sub, snap) => { h.subscribe = sub; h.snapshot = snap; return snap() } }))
vi.mock('../data', () => ({ IS_LIVE: false, opsFor: (cid) => ({ getMe: () => {
  h.calls.push(cid)
  return cid === null ? Promise.resolve(me(true)) : new Promise(() => {})   // lab2 has not answered yet
} }) }))

import { _resetCluster, setCurrentCluster, setDefaultCluster } from './cluster'
import { _resetSession, useMe, writeGate } from './session'

afterEach(() => { _resetCluster(); _resetSession() })

it('F7: the default cluster\'s rights are not shown for another cluster while its own /me is on the way', async () => {
  _resetCluster()   // as at page load: GET /site has not answered within main.jsx's 2 s
  useMe()
  h.subscribe(() => {})
  await Promise.resolve(); await Promise.resolve()
  expect(h.calls).toEqual([null])
  expect(writeGate(useMe().me).allowed).toBe(true)
  setDefaultCluster('acme-lab')
  setCurrentCluster('lab2')
  await Promise.resolve()
  expect(h.calls).toEqual([null, 'lab2'])
  expect(writeGate(useMe().me).allowed).toBe(false)   // was: "Checking your access…"
})
