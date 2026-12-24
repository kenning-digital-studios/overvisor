// SPDX-License-Identifier: AGPL-3.0-or-later
// Loads the fleet-wide context most screens need: once for the example data, every 10 s for a live cluster (/live every 30 s).
import { IS_LIVE, getClusterResources, getClusterStatus, getHaRules, getHaStatus, getLiveMetrics, getMeta, getNodes, getStorageConfig } from '../data'
import { currentCluster, onClusterChange } from './cluster'
import { buildHealth } from './fleetHealth'
import { onInvalidate } from './invalidate'
import { usePolling } from './usePolling'

export const FLEET_REFRESH_MS = IS_LIVE ? 10_000 : null
// /api/v1/live is the costly call (one miss is ~59 Proxmox requests and ~700 kB), so it is fetched every 30 s, not on
// every 10 s fleet poll. The API caches it for 30 s too.
export const LIVE_REFRESH_MS = IS_LIVE ? 30_000 : null
let liveCache = { at: 0, value: null }
// After a write or a finished task, the next fleet load fetches /live again (uptime and status change).
onInvalidate(() => { liveCache = { at: 0, value: null } })
onClusterChange(() => { liveCache = { at: 0, value: null } })  // CLU-01: /live is one cluster's
function liveMetrics() {
  if (!IS_LIVE) return getLiveMetrics().catch(() => null)
  if (liveCache.value && Date.now() - liveCache.at < LIVE_REFRESH_MS) return Promise.resolve(liveCache.value)
  const cid = currentCluster()
  return getLiveMetrics().then((value) => { if (currentCluster() === cid) liveCache = { at: Date.now(), value }; return value }).catch(() => null)
}

/** @param {boolean} [enabled]  CLU-01: false on the Clusters page (no cluster is being looked at) */
export function useFleet(enabled = true) {
  return usePolling(async () => {
    if (!enabled) return null
    const [resources, status, haStatus, haRules, nodes, storageConfig, live, meta] = await Promise.all([
      getClusterResources(), getClusterStatus(), getHaStatus(), getHaRules(), getNodes(), getStorageConfig(),
      liveMetrics(), // optional: without it every bar is "no pressure data"
      getMeta().catch(() => null),
    ])
    const cluster = status.find((s) => s.type === 'cluster')?.name ?? 'cluster'
    const guests = resources.filter((r) => r.type === 'qemu' || r.type === 'lxc').sort((a, b) => a.vmid - b.vmid)
    // "As of": the newest timestamp in the HA status (the CRM master and LRM heartbeats).
    const asOf = Math.max(0, ...haStatus.map((h) => h.timestamp ?? 0)) || null
    const health = buildHealth({ guests, nodes, live, fallbackSource: IS_LIVE ? 'cluster resource list' : undefined })
    return { resources, status, haStatus, haRules, nodes, storageConfig, cluster, guests, asOf, live, liveAt: live?.at ?? null, health, meta }
  }, [enabled], enabled ? FLEET_REFRESH_MS : null)
}

/** HA state for a guest as Proxmox shows it, e.g. "started", or null when it is not HA-managed. */
export function haStateOf(haStatus, kind, vmid) {
  const svc = haStatus.find((h) => h.type === 'service' && h.sid === `${kind}:${vmid}`)
  return svc ? svc.state : null
}
