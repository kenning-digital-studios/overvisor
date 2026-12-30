// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01: the other clusters' guests and nodes, for the search (it searches every cluster) and the all-clusters guest
// list. One /cluster/resources read per cluster, kept for a minute; a cluster that cannot be read is left out and
// named in `failed`. The cluster being looked at is not read here: its fleet is already loaded.
import { useEffect, useMemo, useState } from 'react'
import { readerFor } from '../data'
import { isLost, onClusterLost } from './cluster'
import { useClusters } from './clusters'

const TTL_MS = 60_000
const cache = new Map()  // cid → { at, value: { guests, nodes } }
onClusterLost((cid) => { cache.delete(cid) })

/** One cluster's guests and nodes (from /cluster/resources). @param {string} cid */
export async function clusterGuests(cid) {
  const hit = cache.get(cid)
  if (hit && Date.now() - hit.at < TTL_MS) return hit.value
  const r = await readerFor(cid)
  const resources = await r.getClusterResources()
  const value = {
    guests: resources.filter((x) => x.type === 'qemu' || x.type === 'lxc').sort((a, b) => a.vmid - b.vmid),
    nodes: resources.filter((x) => x.type === 'node').map((x) => ({ node: x.node, status: x.status })).sort((a, b) => a.node.localeCompare(b.node)),
  }
  if (!isLost(cid)) cache.set(cid, { at: Date.now(), value })
  return value
}

/**
 * Every cluster's guests and nodes but `except`'s, while `enabled`.
 * @returns {{ byCluster: Array<{ cid: string, name: string, guests: any[], nodes: any[] }>, failed: Array<{ cid: string, name: string, why: string }>, loading: boolean, many: boolean }}
 */
export function useOtherClusters(enabled, except) {
  const { list } = useClusters()
  const [state, setState] = useState({ byCluster: [], failed: [], loading: false })
  const key = list.map((c) => `${c.id}:${c.state}:${c.reachable}`).join(',')
  useEffect(() => {
    if (!enabled) return undefined
    let alive = true
    const others = list.filter((c) => c.id !== except)
    if (!others.length) { setState({ byCluster: [], failed: [], loading: false }); return undefined }
    setState((s) => ({ ...s, loading: true }))
    Promise.all(others.map(async (c) => {
      if (c.state !== 'ok' || !c.reachable) return { failed: { cid: c.id, name: c.name, why: c.state !== 'ok' ? c.state : 'unreachable' } }
      try {
        const v = await clusterGuests(c.id)
        return { ok: { cid: c.id, name: c.name, ...v } }
      } catch (e) {
        return { failed: { cid: c.id, name: c.name, why: e?.message ?? 'cannot be read' } }
      }
    })).then((rs) => {
      if (!alive) return
      setState({ byCluster: rs.filter((r) => r.ok).map((r) => r.ok), failed: rs.filter((r) => r.failed).map((r) => r.failed), loading: false })
    })
    return () => { alive = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, except, key])
  // a cluster that has left the list goes at once, not when the others are read again
  const ids = list.map((c) => c.id).join(',')
  const seen = useMemo(() => {
    const has = (c) => ids.split(',').includes(c.cid)
    return { byCluster: state.byCluster.filter(has), failed: state.failed.filter(has) }
  }, [state, ids])
  return { ...seen, loading: state.loading, many: list.length > 1 }
}

/** For tests. */
export const _resetClusterSearch = () => cache.clear()
