// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// Proxmox VE adapter: reads the live cluster through overvisor-api (api/), same origin, read-only. The browser
// never holds a Proxmox credential: the API holds the token and answers only its fixed routes.
// Every answer is {data, fetched_at, stale}; errors become an ApiError whose `kind` the UI can show.
import { apiBase } from '../lib/cluster'
import { reportLiveStatus } from './liveStatus'

/** @typedef {import('./types').FleetReader} FleetReader */
/** @typedef {'network'|'signed_out'|'forbidden'|'unauthorized'|'unreachable'|'bad_request'|'not_found'|'upstream'|'invalid'|'no_answer'} ApiErrorKind */

const MESSAGES = /** @type {Record<ApiErrorKind, string>} */ ({
  network: 'Cannot reach overvisor-api',
  signed_out: 'Signed out: reload the page to sign in again',
  forbidden: 'Not authorised to read from overvisor-api',
  unauthorized: 'Not authorised: Proxmox refused the read-only token',
  unreachable: 'Cluster unreachable',
  bad_request: 'The API refused the request',
  not_found: 'Not found',
  upstream: 'Proxmox answered with an error',
  invalid: 'Unexpected answer from overvisor-api',
  no_answer: 'Proxmox does not answer for this container at the moment', // LXC-01: the API's own sentence, which names it, comes first
})

/** What each error kind means for the live label (null: a per-request problem, the connection is fine). */
const STATE_OF = /** @type {Record<ApiErrorKind, import('./liveStatus').LiveState|null>} */ ({
  network: 'error', signed_out: 'signed_out', forbidden: 'unauthorized', unauthorized: 'unauthorized',
  unreachable: 'unreachable', bad_request: null, not_found: null, upstream: 'error', invalid: 'error', no_answer: null,
})

export class ApiError extends Error {
  /** @param {ApiErrorKind} kind @param {{ status?: number, upstreamStatus?: number, path?: string, detail?: string }} [info] `detail`: the API's sentence, in place of the kind's */
  constructor(kind, info = {}) {
    super((info.detail ?? MESSAGES[kind]) + (info.upstreamStatus ? ` (${info.upstreamStatus})` : ''))
    this.name = 'ApiError'
    this.kind = kind
    this.status = info.status ?? null
    this.upstreamStatus = info.upstreamStatus ?? null
    this.path = info.path ?? null
  }
}

/** @param {number} status @param {any} body @returns {ApiErrorKind} */
function kindOf(status, body) {
  if (status === 401) return 'signed_out'
  if (status === 403) return 'forbidden'
  if (status === 503) return 'unreachable'
  if (status === 400) return 'bad_request'
  if (status === 404) return 'not_found'
  if (body?.error === 'container_no_answer') return 'no_answer'
  if (body?.error === 'pve_unauthorized') return 'unauthorized'
  return 'upstream'
}

const NODE_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/
const TIMEFRAMES = ['hour', 'day', 'week']
/** @param {string} node */
const node_ = (node) => {
  if (!NODE_RE.test(node)) throw new TypeError(`invalid node name ${JSON.stringify(node)}`)
  return encodeURIComponent(node)
}
/** @param {number} vmid */
const vmid_ = (vmid) => {
  if (!Number.isInteger(vmid) || vmid < 100 || vmid > 999999999) throw new TypeError(`invalid VMID ${vmid}`)
  return String(vmid)
}

const CONTENT = ['images', 'rootdir', 'iso', 'vztmpl', 'backup', 'snippets', 'import']
const STORAGE_RE = /^[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]$/
/** @param {string} s */
const storage_ = (s) => {
  if (!STORAGE_RE.test(s)) throw new TypeError(`invalid storage ${JSON.stringify(s)}`)
  return s
}

/**
 * @param {{ fetch?: typeof fetch, base?: string, cluster?: string, quiet?: boolean }} [opts]  fetch is looked up at call
 *   time unless given (tests pass one). CLU-01: the base is /api/v1/clusters/<cluster>, the given cluster's or else the
 *   one being looked at when the call is made (src/lib/cluster.js); `base` overrides it. `quiet`: errors do not change
 *   the header's live label (the reads of other clusters, for the all-clusters guest list and search).
 * @returns {FleetReader & import('./types').HardwareReader & { getMeta: () => Promise<any> }}
 */
export function createPveAdapter(opts = {}) {
  const baseOf = () => opts.base ?? apiBase(opts.cluster)

  /** GET one route. Resolves with the whole answer ({data, fetched_at, stale} or /meta's object). `quiet`: as in the options. */
  async function get(path, quiet = opts.quiet) {
    const doFetch = opts.fetch ?? globalThis.fetch
    let res
    try {
      res = await doFetch(`${baseOf()}${path}`, {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
        // A redirect means oauth2-proxy wants a new sign-in: do not follow it to the provider (CSP would block it anyway).
        redirect: 'manual',
        headers: { Accept: 'application/json' },
      })
    } catch {
      throw report(new ApiError('network', { path }), quiet)
    }
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) throw report(new ApiError('signed_out', { status: res.status, path }), quiet)
    let body = null
    try {
      body = await res.json()
    } catch {
      if (res.ok) throw report(new ApiError('invalid', { status: res.status, path }), quiet)
    }
    if (!res.ok) {
      const kind = kindOf(res.status, body)
      throw report(new ApiError(kind, { status: res.status, upstreamStatus: body?.upstream_status, path, ...(kind === 'no_answer' && typeof body.detail === 'string' ? { detail: body.detail } : {}) }), quiet)
    }
    if (body === null || typeof body !== 'object') throw report(new ApiError('invalid', { status: res.status, path }), quiet)
    if (!quiet) reportLiveStatus({ state: body.stale ? 'stale' : 'live', message: null })
    return body
  }

  /** @param {ApiError} e @param {boolean} [quiet] */
  function report(e, quiet) {
    const state = STATE_OF[e.kind]
    if (state && !quiet) reportLiveStatus({ state, message: e.message })
    return e
  }

  /** @param {string} path */
  const data = async (path) => (await get(path)).data

  return {
    getClusterResources: () => data('/cluster/resources'),
    getClusterStatus: () => data('/cluster/status'),
    getHaStatus: () => data('/cluster/ha/status'),
    getHaRules: () => data('/cluster/ha/rules'),
    getNodes: () => data('/nodes'),
    getStorageConfig: () => data('/storage/config'),
    getStorage: async (node) => data(`/nodes/${node_(node)}/storage`),
    getVm: async (node, vmid) => {
      try {
        return await data(`/vms/${node_(node)}/${vmid_(vmid)}`)
      } catch (e) {
        if (e instanceof ApiError && e.kind === 'not_found') return null
        throw e
      }
    },
    getVmRrd: async (node, vmid, timeframe) => {
      if (!TIMEFRAMES.includes(timeframe)) throw new TypeError(`invalid timeframe ${timeframe}`)
      const points = await data(`/vms/${node_(node)}/${vmid_(vmid)}/rrd?timeframe=${timeframe}`)
      return Array.isArray(points) && points.length ? points : null
    },
    getLiveMetrics: async () => {
      const body = await get('/live')
      const d = body.data ?? {}
      return { at: body.fetched_at ?? null, label: 'live', resources: d.cluster_resources ?? [], guests: d.guests ?? {}, nodes: d.nodes ?? {} }
    },
    getRemotes: () => data('/remotes'),
    // VM-01: the hardware forms' choice lists.
    getCpuModels: async (node) => data(`/nodes/${node_(node)}/capabilities/cpu`),
    getCpuFlags: async (node) => data(`/nodes/${node_(node)}/capabilities/cpu-flags`),
    getMachines: async (node) => data(`/nodes/${node_(node)}/capabilities/machines`),
    getBridges: async (node) => data(`/nodes/${node_(node)}/bridges`),
    getMappings: async (kind, node) => {
      if (kind !== 'pci' && kind !== 'usb') throw new TypeError(`invalid mapping kind ${kind}`)
      return data(`/mappings/${kind}${node ? `?node=${node_(node)}` : ''}`)
    },
    getStorageFor: async (node, content) => {
      if (!CONTENT.includes(content)) throw new TypeError(`invalid content ${content}`)
      return data(`/nodes/${node_(node)}/storage?content=${content}`)
    },
    getIsos: async (node, storage) => data(`/nodes/${node_(node)}/storage/${storage_(storage)}/isos`),
    // LXC-01: `digest`, a container's only: of the config that these rows belong to
    getPending: async (node, vmid) => {
      const body = await get(`/vms/${node_(node)}/${vmid_(vmid)}/pending`)
      return { rows: body.data, digest: body.digest ?? null }
    },
    // UI-02: the guest agent's IP addresses (read token; cached 60 s by the API).
    getVmIps: async (node, vmid) => {
      const body = await get(`/vms/${node_(node)}/${vmid_(vmid)}/ips`)
      return { ...(body.data ?? {}), at: body.fetched_at ?? null }
    },
    getIps: async () => {
      const body = await get('/ips')
      return { rows: Array.isArray(body.data) ? body.data : [], at: body.fetched_at ?? null }
    },
    // CLU-01: the cluster view (api/app/clusterview.py)
    getClusterOverview: async () => {
      const body = await get('/cluster/overview')
      return { ...(body.data ?? {}), at: body.fetched_at ?? null, stale: !!body.stale, cluster: body.cluster ?? null }
    },
    // BKP-01: the Backups page
    getClusterBackups: async () => {
      const body = await get('/cluster/backups')
      return { ...(body.data ?? {}), at: body.fetched_at ?? null, stale: !!body.stale }
    },
    // BKP-03: the copies on the backup servers. Quiet: a backup server that does not answer says nothing about the cluster.
    getBackupCopies: async () => {
      const body = await get('/cluster/backup-copies', true)
      return { ...(body.data ?? {}), at: body.fetched_at ?? null, stale: !!body.stale }
    },
    // TIER-01: "Held after failure" (tierguard's holds, read from the HA comments). fresh: read Proxmox now (Start).
    getTiersHeld: async (fresh = false) => {
      const body = await get(`/cluster/tiers/held${fresh ? '?fresh=1' : ''}`)
      return Array.isArray(body.data) ? body.data : []
    },
    getClusterRrd: async (timeframe) => {
      if (!TIMEFRAMES.includes(timeframe)) throw new TypeError(`invalid timeframe ${timeframe}`)
      return data(`/cluster/rrd?timeframe=${timeframe}`)
    },
    getMeta: async () => {
      const meta = await get('/meta')
      reportLiveStatus({ fetchedAt: typeof meta.fetched_at === 'number' ? meta.fetched_at : null })
      return meta
    },
  }
}

/** @type {FleetReader & import('./types').HardwareReader & { getMeta: () => Promise<any> }} */
export const pveAdapter = createPveAdapter()

/** CLU-01: one cluster's reads, whatever cluster is being looked at (quiet: never changes the live label). @param {string} cid */
export const pveAdapterFor = (cid) => createPveAdapter({ cluster: cid, quiet: true })

/** GEN-01: GET /api/v1/site, the deployment's policy. Null when it cannot be read (the console then assumes nothing). */
export async function getSite(opts = {}) {
  const doFetch = opts.fetch ?? globalThis.fetch
  try {
    const res = await doFetch('/api/v1/site', { method: 'GET', credentials: 'same-origin', cache: 'no-store', redirect: 'manual', headers: { Accept: 'application/json' } })
    const body = res.ok ? await res.json() : null
    return body && typeof body === 'object' && body.tags ? body : null
  } catch {
    return null
  }
}

/** CLU-01: GET /api/v1/clusters, the registry with a live summary per cluster. */
export async function getClusters(opts = {}) {
  const doFetch = opts.fetch ?? globalThis.fetch
  let res
  try {
    res = await doFetch('/api/v1/clusters', { method: 'GET', credentials: 'same-origin', cache: 'no-store', redirect: 'manual', headers: { Accept: 'application/json' } })
  } catch {
    throw new ApiError('network', { path: '/clusters' })
  }
  if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) throw new ApiError('signed_out', { status: res.status, path: '/clusters' })
  let body = null
  try { body = await res.json() } catch { /* below */ }
  if (!res.ok) throw new ApiError(kindOf(res.status, body), { status: res.status, path: '/clusters' })
  if (!body || !Array.isArray(body.data)) throw new ApiError('invalid', { status: res.status, path: '/clusters' })
  return body
}
