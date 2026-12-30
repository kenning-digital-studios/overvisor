// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-01's reads for the forms (through overvisor-api; the fixture build has none, so these fail with its reason).
import { useEffect, useMemo, useRef, useState } from 'react'
import { getBridges, getIsos, getStorageFor, ops } from '../data'
import { importTargets } from './imports'
import { templateStorages } from './newCt'
import { diskStorages } from './newVm'
import { useAsync } from './useAsync'

/** Online nodes of the fleet, by name. */
export const onlineNodes = (fleet) => (fleet?.nodes ?? []).filter((n) => n.status === 'online').map((n) => n.node).sort()

/** Bridges of every online node (VM-01's rows): { byNode: {node2: [...]}, names, rows: one per name, info: {vmbr0: row} }. */
export function useBridges(nodes) {
  return useAsync(async () => {
    const byNode = {}
    // VM-01's read route (GET /nodes/{node}/bridges), one per node; a node that does not answer has none.
    await Promise.all(nodes.map(async (n) => { try { byNode[n] = await getBridges(n) } catch { byNode[n] = null } }))
    const info = {}
    for (const list of Object.values(byNode)) for (const b of list ?? []) info[b.iface] ??= b
    const names = Object.keys(info).sort()
    return { byNode, names, rows: names.map((n) => info[n]), info }
  }, [nodes.join(',')])
}

/**
 * Every ISO on every ISO storage, searchable: [{volid, storage, name, size, ctime, nodes}]. A shared storage is read
 * once; a node-local one (local) on each online node, so the picker can say where an ISO is.
 */
export function useIsos(fleet) {
  const nodes = onlineNodes(fleet)
  const storages = (fleet?.storageConfig ?? []).filter((s) => String(s.content ?? '').split(',').includes('iso'))
  return useAsync(async () => {
    const out = new Map()
    for (const s of storages) {
      const on = (fleet.resources ?? []).filter((r) => r.type === 'storage' && r.storage === s.storage && r.status === 'available').map((r) => r.node).filter((n) => nodes.includes(n))
      const read = s.shared ? on.slice(0, 1) : on
      await Promise.all(read.map(async (n) => {
        let rows = []
        try { rows = await getIsos(n, s.storage) } catch { rows = [] } // VM-01's read route
        for (const r of rows) {
          const e = out.get(r.volid) ?? { ...r, storage: s.storage, name: r.volid.split('/').pop(), nodes: [], shared: !!s.shared }
          e.nodes = s.shared ? on : [...e.nodes, n].sort()
          out.set(r.volid, e)
        }
      }))
    }
    return [...out.values()].sort((a, b) => a.name.localeCompare(b.name))
  }, [nodes.join(','), storages.map((s) => s.storage).join(',')])
}

/**
 * LXC-01: every container template on every storage that takes them, as useIsos: { list: [{volid, storage, name, size, ctime, nodes, shared}],
 * unread: ["local on node3", …] }. What could not be read is said, not left out.
 */
export function useCtTemplates(fleet) {
  const nodes = onlineNodes(fleet)
  const storages = templateStorages(fleet)
  return useAsync(async () => {
    const out = new Map()
    const unread = []
    await Promise.all(storages.flatMap((s) => (s.shared ? s.nodes.slice(0, 1) : s.nodes).map(async (n) => {
      let rows
      try { rows = await ops.content(n, s.storage, 'vztmpl') } catch { unread.push(s.shared ? s.storage : `${s.storage} on ${n}`); return }
      for (const r of rows) {
        const e = out.get(r.volid) ?? { ...r, storage: s.storage, name: r.volid.split('/').pop(), nodes: [], shared: s.shared }
        e.nodes = s.shared ? s.nodes : [...e.nodes, n].sort()
        out.set(r.volid, e)
      }
    })))
    return { list: [...out.values()].sort((a, b) => a.name.localeCompare(b.name) || a.storage.localeCompare(b.storage)), unread: unread.sort() }
  }, [nodes.join(','), storages.map((s) => `${s.storage}:${s.nodes.join('+')}`).join(',')])
}

/**
 * The storages for the disks of an import on this node, the default first (importTargets), with the room that Proxmox calls available. The first answer for a node
 * gives the order, so a refresh changes the figures and never the storage that is chosen on screen.
 */
export function useImportTargets(fleet, node) {
  const got = useAsync(() => getStorageFor(node, 'images'), [node])
  const orders = useRef({})
  const storages = useMemo(() => importTargets(diskStorages(fleet, node), got.own ? got.data ?? null : null, orders.current[node]), [fleet, node, got.own, got.data])
  if (got.own) orders.current[node] ??= storages.map((s) => s.storage)
  return { storages, reading: !got.own }
}

export const usePools = () => useAsync(() => ops.pools(), [])
export const useTemplates = () => useAsync(() => ops.templates(), [])
export const useNextId = () => useAsync(() => ops.nextId(), [])

/**
 * Ask the API for the plan of `body` (debounced): { plan, error, busy }. `body` null = nothing to ask yet. The API
 * plans exactly what it would send (it is the same function the write route runs), so the summary shows it.
 */
export function usePlan(fetchPlan, body, delay = 500) {
  const [state, setState] = useState({ plan: null, error: null, busy: false, key: null })
  const key = body ? JSON.stringify(body) : null
  const seq = useRef(0)
  useEffect(() => {
    if (!key) { setState({ plan: null, error: null, busy: false, key: null }); return undefined }
    const n = ++seq.current
    setState((s) => ({ ...s, busy: true }))
    const t = setTimeout(() => {
      fetchPlan(JSON.parse(key)).then(
        (plan) => n === seq.current && setState({ plan, error: null, busy: false, key }),
        (error) => n === seq.current && setState({ plan: null, error, busy: false, key }),
      )
    }, delay)
    return () => clearTimeout(t)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])
  // UI-03 review F3: busy until the plan answers this very body (also in the render before the effect runs), so a
  // caller never takes the previous body's plan for this one.
  const { key: answered, ...rest } = state
  return { ...rest, busy: state.busy || (!!key && answered !== key) }
}
