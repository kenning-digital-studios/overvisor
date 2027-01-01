// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// Proxmox VE adapter: reads the live cluster through overvisor-api (api/), same origin, read-only. The browser
// never holds a Proxmox credential: the API holds the token and answers only its fixed routes.
// Every answer is {data, fetched_at, stale}; errors become an ApiError whose `kind` the UI can show.
import { apiBase, currentCluster, loseCluster, saysUnknown } from '../lib/cluster'
import { understood } from '../lib/personPve'
import { reportLiveStatus } from './liveStatus'
import { OpsError, messageOf, noteRefusal } from './ops'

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
  /** @param {ApiErrorKind} kind @param {{ status?: number, upstreamStatus?: number, path?: string, detail?: string, body?: any }} [info] `detail`: the API's sentence, in place of the kind's; `body`: its answer */
  constructor(kind, info = {}) {
    super((info.detail ?? MESSAGES[kind]) + (info.upstreamStatus ? ` (${info.upstreamStatus})` : ''))
    this.name = 'ApiError'
    this.kind = kind
    this.status = info.status ?? null
    this.upstreamStatus = info.upstreamStatus ?? null
    this.path = info.path ?? null
    this.code = info.body?.error ?? null
    this.body = info.body ?? null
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

const MAY_RE = /^(?:vms\/[1-9]\d{2,8}|storage\/[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]|nodes\/[A-Za-z0-9][A-Za-z0-9-]{0,62}|cluster)$/

/**
 * @param {{ fetch?: typeof fetch, base?: string, cluster?: string, quiet?: boolean }} [opts]  fetch is looked up at call
 *   time unless given (tests pass one). CLU-01: the base is /api/v1/clusters/<cluster>, the given cluster's or else the
 *   one being looked at when the call is made (src/lib/cluster.js); `base` overrides it. `quiet`: errors do not change
 *   the header's live label (the reads of other clusters, for the all-clusters guest list and search).
 * @returns {FleetReader & import('./types').HardwareReader & { getMeta: () => Promise<any> }}
 */
export function createPveAdapter(opts = {}) {
  const baseOf = () => opts.base ?? apiBase(opts.cluster)

  /** GET one route. Resolves with the whole answer ({data, fetched_at, stale} or /meta's object). `quiet`: as in the options; `seen` gets the response itself. */
  async function get(path, quiet = opts.quiet, seen = undefined) {
    const doFetch = opts.fetch ?? globalThis.fetch
    const cid = opts.cluster ?? currentCluster()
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
      if (saysUnknown(res.status, body)) loseCluster(cid)
      throw report(new ApiError(kind, { status: res.status, upstreamStatus: body?.upstream_status, path, body, ...(kind === 'no_answer' && typeof body.detail === 'string' ? { detail: body.detail } : {}) }), quiet)
    }
    if (body === null || typeof body !== 'object') throw report(new ApiError('invalid', { status: res.status, path }), quiet)
    if (!quiet) reportLiveStatus({ state: body.stale ? 'stale' : 'live', message: null })
    seen?.(res)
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

  /** FW-01, NET-01: a firewall or network answer. One without its data, or without the field `has`, was not read: never "off" or empty. @param {string} path @param {string} has @param {boolean} [quiet] */
  const firewall = async (path, has, quiet) => {
    const body = await get(path, quiet)
    if (!body.data || typeof body.data !== 'object' || !Object.hasOwn(body.data, has)) throw report(new ApiError('invalid', { path }), quiet)
    return { ...body.data, at: body.fetched_at ?? null, stale: !!body.stale }
  }

  /** An answer that is not wrapped. One without the field `has` was not read. @param {any} body @param {string} has */
  const bare = (body, has) => { if (!Object.hasOwn(body, has)) throw new ApiError('invalid'); return body }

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
    // FW-01: the firewall (api/app/fwview.py)
    getFirewall: () => firewall('/firewall', 'cluster'),
    getFirewallGuests: () => firewall('/firewall/guests', 'guests'),
    // Who uses the cluster's security groups, aliases and IP sets, and whether each can be changed; and what a rule of a security group may name
    getFirewallObjects: () => firewall('/firewall/objects', 'writable'),
    getFirewallChoices: () => firewall('/firewall/choices', 'refs'),
    // Phase 4: what still reaches each node, as it is and with the firewall on; and the check after the last change, which asks Proxmox nothing. Quiet: it is
    // asked every few seconds, and says itself when nothing answers
    getFirewallDoors: () => firewall('/firewall/doors', 'live'),
    getFirewallWatch: () => firewall('/firewall/watch', 'watch', true),
    getVmFirewall: async (node, vmid) => firewall(`/vms/${node_(node)}/${vmid_(vmid)}/firewall`, 'state'),
    // What a rule of this guest may name: { macros, refs, errors }; a list that was not read is null
    getVmFirewallChoices: async (node, vmid) => firewall(`/vms/${node_(node)}/${vmid_(vmid)}/firewall/choices`, 'refs'),
    // NET-01: every node's interfaces, what is staged and what each carries (api/app/netview.py)
    getNetwork: () => firewall('/network', 'nodes'),
    // Phase 2: a node's staged change, read fresh, and how the last apply went. The watch is quiet: it is asked every 2 s.
    // Both answer without the usual {data, fetched_at, stale}: nothing of them comes from a cache. The watch has times of the API's clock, so the page needs that clock: the answer's Date.
    getNetworkStaged: async (node) => bare(await get(`/network/${node_(node)}/staged`), 'digest'),
    getNetworkWatch: async () => {
      let at = null
      const body = bare(await get('/network/watch', true, (res) => { at = dateOf(res) }), 'watch')
      return { ...body, at }
    },
    // The updates that wait on every node (api/app/updates.py)
    getNodeUpdates: () => firewall('/nodes/updates', 'nodes'),
    // SDN-01: zones, VNets and what waits; and what an apply would change in one node's files (api/app/sdnview.py)
    getSdn: () => firewall('/network/sdn', 'zones'),
    // Phase 2: what is staged in SDN with the dry run of every node, read fresh, and not wrapped, as getNetworkStaged
    getSdnStaged: async () => bare(await get('/network/sdn/staged'), 'digest'),
    getSdnDryRun: async (node) => firewall(`/network/sdn/dry-run/${node_(node)}`, 'interfaces'),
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
    // The person's own sign-in to Proxmox. Null: an older API without the route. Quiet: it says nothing about the cluster. `at`: the API's clock, `got`: this browser's (ms).
    getPveSignin: async () => {
      let at = null
      try {
        const body = await get('/pve-signin', true, (res) => { at = dateOf(res) })
        if (!understood(body)) throw new ApiError('invalid', { path: '/pve-signin' })
        return { data: body.data, at: at ?? body.fetched_at ?? null, got: Date.now() }
      } catch (e) {
        if (e instanceof ApiError && e.kind === 'not_found') return null
        throw e
      }
    },
    // What this person's Proxmox account may do on one object; null: not known. Quiet, as the sign-in itself.
    getMay: async (on) => {
      if (!MAY_RE.test(on)) throw new TypeError(`invalid object ${JSON.stringify(on)}`)
      const body = await get(`/pve-signin/may?on=${on}`, true)
      const d = body.data
      if (d === null || body.stale) return null
      if (d?.path !== (on === 'cluster' ? '/' : `/${on}`) || !Array.isArray(d.privileges)) throw new ApiError('invalid', { path: '/pve-signin/may' })
      return { path: d.path, privileges: d.privileges }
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

const FW_NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{1,63}$/
/** @param {string} s */
const fwName_ = (s) => { if (!FW_NAME_RE.test(s)) throw new TypeError('invalid name of a security group, alias or IP set'); return s }
/** @param {number} p */
const pos_ = (p) => { if (!Number.isInteger(p) || p < 0 || p > 99999) throw new TypeError('invalid position of a rule'); return String(p) }

/**
 * One request of a writer. An answer that does not say `ok` is not known to have done anything; `asks`: it only asks, so it may say that it would be refused.
 * @param {{ fetch?: typeof fetch, base?: string, cluster?: string }} opts
 */
const sender = (opts) => (
  /** @param {string} method @param {string} path @param {any} body @param {boolean} [asks] */
  async (method, path, body, asks = false) => {
    const cid = opts.cluster ?? currentCluster()
    let res
    try {
      res = await (opts.fetch ?? globalThis.fetch)(`${opts.base ?? apiBase(opts.cluster)}${path}`, {
        method, credentials: 'same-origin', cache: 'no-store', redirect: 'manual',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'X-Overvisor-Intent': '1' }, body: JSON.stringify(body),
      })
    } catch {
      throw new OpsError('Cannot reach overvisor-api', { code: 'network' })
    }
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) throw new OpsError(messageOf(401, null), { status: 401, code: 'signed_out' })
    let data = null
    try { data = await res.json() } catch { /* empty or not JSON */ }
    if (saysUnknown(res.status, data)) loseCluster(cid)
    noteRefusal(cid, res.status, data)
    if (!res.ok) throw new OpsError(messageOf(res.status, data), { status: res.status, code: data?.error ?? null, body: data })
    if (asks ? !data || typeof data !== 'object' : data?.ok !== true) throw new OpsError(MESSAGES.invalid, { status: res.status, code: 'invalid_answer' })
    return data
  })

/**
 * FW-01: changing one guest's firewall (api/app/fwwrite.py), and with `cluster` the security groups, aliases and IP sets of the cluster
 * (api/app/fwcluster.py). `change` sends one write, `check` asks what it would do and changes nothing. Both throw an OpsError with the API's
 * answer in `body`. `at`: { pos } of a rule, { name } of an alias or IP set, { group } of a security group, and with `pos` of its rule.
 * @param {{ fetch?: typeof fetch, base?: string, cluster?: string }} [opts]
 */
export function createFirewallWriter(opts = {}) {
  const send = sender(opts)
  // Every path in full, for both sites: scripts/api-calls.mjs reads them from this source, and the deploy asks the running API for each. A path put together at run time
  // would not be in that list (src/lib/apicalls.test.js compares it with what is sent).
  /** One guest's. @param {string} node @param {number} vmid @returns {Record<string, (at: { pos?: any, name?: any }) => [string, string]>} */
  const ofGuest = (node, vmid) => ({
    check: () => ['POST', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/check`],
    options: () => ['PUT', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/options`],
    rule_add: () => ['POST', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/rules`],
    rule_edit: (at) => ['PUT', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/rules/${pos_(at.pos)}`],
    rule_move: (at) => ['POST', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/rules/${pos_(at.pos)}/move`],
    rule_delete: (at) => ['DELETE', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/rules/${pos_(at.pos)}`],
    alias_add: () => ['POST', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/aliases`],
    alias_edit: (at) => ['PUT', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/aliases/${fwName_(at.name)}`],
    alias_delete: (at) => ['DELETE', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/aliases/${fwName_(at.name)}`],
    ipset_add: () => ['POST', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/ipsets`],
    ipset_edit: (at) => ['PUT', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/ipsets/${fwName_(at.name)}`],
    ipset_delete: (at) => ['DELETE', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/ipsets/${fwName_(at.name)}`],
    entry_add: (at) => ['POST', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/ipsets/${fwName_(at.name)}/entries`],
    entry_edit: (at) => ['PUT', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/ipsets/${fwName_(at.name)}/entries`],
    entry_delete: (at) => ['DELETE', `/vms/${node_(node)}/${vmid_(vmid)}/firewall/ipsets/${fwName_(at.name)}/entries`],
  })
  /** The cluster's: its own rules, `policy_in`, its firewall on or off, and its objects. @type {Record<string, (at: { pos?: any, name?: any, group?: any }) => [string, string]>} */
  const ofCluster = {
    check: () => ['POST', '/firewall/check'],
    cluster_options: () => ['PUT', '/firewall/options'],
    enable: () => ['POST', '/firewall/enable'],
    cluster_rule_add: () => ['POST', '/firewall/rules'],
    cluster_rule_edit: (at) => ['PUT', `/firewall/rules/${pos_(at.pos)}`],
    cluster_rule_move: (at) => ['POST', `/firewall/rules/${pos_(at.pos)}/move`],
    cluster_rule_delete: (at) => ['DELETE', `/firewall/rules/${pos_(at.pos)}`],
    group_add: () => ['POST', '/firewall/groups'],
    group_edit: (at) => ['PUT', `/firewall/groups/${fwName_(at.group)}`],
    group_delete: (at) => ['DELETE', `/firewall/groups/${fwName_(at.group)}`],
    rule_add: (at) => ['POST', `/firewall/groups/${fwName_(at.group)}/rules`],
    rule_edit: (at) => ['PUT', `/firewall/groups/${fwName_(at.group)}/rules/${pos_(at.pos)}`],
    rule_move: (at) => ['POST', `/firewall/groups/${fwName_(at.group)}/rules/${pos_(at.pos)}/move`],
    rule_delete: (at) => ['DELETE', `/firewall/groups/${fwName_(at.group)}/rules/${pos_(at.pos)}`],
    alias_add: () => ['POST', '/firewall/aliases'],
    alias_edit: (at) => ['PUT', `/firewall/aliases/${fwName_(at.name)}`],
    alias_delete: (at) => ['DELETE', `/firewall/aliases/${fwName_(at.name)}`],
    ipset_add: () => ['POST', '/firewall/ipsets'],
    ipset_edit: (at) => ['PUT', `/firewall/ipsets/${fwName_(at.name)}`],
    ipset_delete: (at) => ['DELETE', `/firewall/ipsets/${fwName_(at.name)}`],
    entry_add: (at) => ['POST', `/firewall/ipsets/${fwName_(at.name)}/entries`],
    entry_edit: (at) => ['PUT', `/firewall/ipsets/${fwName_(at.name)}/entries`],
    entry_delete: (at) => ['DELETE', `/firewall/ipsets/${fwName_(at.name)}/entries`],
  }
  const at_ = (routes) => ({
    change: async (op, at, body) => send(...routes[op](at), body),
    check: async (op, at, body) => send(...routes.check(at), { op, ...at, ...body }),
  })
  const guest = (node, vmid) => at_(ofGuest(node, vmid))
  return {
    /** @param {string} node @param {number} vmid @param {string} op @param {any} at @param {any} body @returns {Promise<{ ok: true, firewall: any }>} */
    change: async (node, vmid, op, at, body) => guest(node, vmid).change(op, at, body),
    /** @param {string} node @param {number} vmid @param {string} op @param {any} at @param {any} body
     * @returns {Promise<{ ok: true, confirm_needed: boolean, inbound_after: { policy_in: string|null, accept_rules: number[], filters_now: boolean, why: string[] } }>} */
    check: async (node, vmid, op, at, body) => guest(node, vmid).check(op, at, body),
    /** `change` answers { ok, firewall, objects }; the last two are always null: the page reads them itself; `check` { ok, confirm_needed, guests, closes }: who uses the object,
     * and whose firewall allows no new inbound connection after the change. What reaches the nodes has `watch` in the first and `doors` in the second (phase 4). */
    cluster: at_(ofCluster),
  }
}

const IFACE_RE = /^[a-z][a-z0-9_]{1,20}(?:[:.][0-9]{1,5})?$/
/** @param {string} s */
const iface_ = (s) => { if (typeof s !== 'string' || !IFACE_RE.test(s)) throw new TypeError('invalid name of an interface'); return s }

/**
 * NET-01 phase 2: changing a node's network (api/app/netwrite.py). `write` only stages, `apply` loads all that is staged on the node. `check` asks what a change
 * would do, and answers a refusal too. The others throw an OpsError with the API's answer in `body`.
 * @param {{ fetch?: typeof fetch, base?: string, cluster?: string }} [opts]
 */
export function createNetworkWriter(opts = {}) {
  const send = sender(opts)
  /** @type {Record<string, (node: string, iface: any) => [string, string]>} */
  const routes = {
    create: (node) => ['POST', `/network/${node_(node)}/interfaces`],
    change: (node, iface) => ['PUT', `/network/${node_(node)}/interfaces/${iface_(iface)}`],
    delete: (node, iface) => ['DELETE', `/network/${node_(node)}/interfaces/${iface_(iface)}`],
  }
  return {
    /** @param {string} node @param {any} body */
    check: async (node, body) => send('POST', `/network/${node_(node)}/check`, body, true),
    /** @param {string} node @param {'create'|'change'|'delete'} op @param {string|null} iface @param {any} body */
    write: async (node, op, iface, body) => send(...routes[op](node, iface), body),
    /** Takes away all that is staged on the node, whoever staged it. @param {string} node @param {any} body */
    throwAway: async (node, body) => send('DELETE', `/network/${node_(node)}/staged`, body),
    /** @param {string} node @param {any} body */
    apply: async (node, body) => send('POST', `/network/${node_(node)}/apply`, body),
    /** Waits no longer for a node that does not answer after its apply. @param {any} body { confirm }: its name */
    stopWaiting: async (body) => send('POST', '/network/watch/end', body),
  }
}

const SDN_RE = /^[a-zA-Z][a-zA-Z0-9]{1,7}$/
/** @param {string} s */
const sdnName_ = (s) => { if (typeof s !== 'string' || !SDN_RE.test(s)) throw new TypeError('invalid name of a zone or VNet'); return s }
const SUBNET_RE = /^[a-zA-Z][a-zA-Z0-9]{1,7}-[0-9a-fA-F:.]{2,45}-[0-9]{1,3}$/
/** @param {string} s */
const subnet_ = (s) => { if (typeof s !== 'string' || !SUBNET_RE.test(s)) throw new TypeError('invalid name of a subnet'); return encodeURIComponent(s) }

/**
 * SDN-01 phase 2: changing zones, VNets and subnets (api/app/sdnwrite.py), as createNetworkWriter: `write` only stages, `apply` loads all that is staged on every node.
 * @param {{ fetch?: typeof fetch, base?: string, cluster?: string }} [opts]
 */
export function createSdnWriter(opts = {}) {
  const send = sender(opts)
  /** @type {Record<string, Record<string, (at: { id: any, vnet?: any }) => [string, string]>>} */
  const routes = {
    create: { zone: () => ['POST', '/network/sdn/zones'], vnet: () => ['POST', '/network/sdn/vnets'], subnet: (at) => ['POST', `/network/sdn/vnets/${sdnName_(at.vnet)}/subnets`] },
    change: { zone: (at) => ['PUT', `/network/sdn/zones/${sdnName_(at.id)}`], vnet: (at) => ['PUT', `/network/sdn/vnets/${sdnName_(at.id)}`], subnet: (at) => ['PUT', `/network/sdn/vnets/${sdnName_(at.vnet)}/subnets/${subnet_(at.id)}`] },
    delete: { zone: (at) => ['DELETE', `/network/sdn/zones/${sdnName_(at.id)}`], vnet: (at) => ['DELETE', `/network/sdn/vnets/${sdnName_(at.id)}`], subnet: (at) => ['DELETE', `/network/sdn/vnets/${sdnName_(at.vnet)}/subnets/${subnet_(at.id)}`] },
  }
  return {
    /** @param {any} body */
    check: async (body) => send('POST', '/network/sdn/check', body, true),
    /** @param {'create'|'change'|'delete'} op @param {'zone'|'vnet'|'subnet'} kind @param {{ id: any, vnet?: any }} at @param {any} body */
    write: async (op, kind, at, body) => send(...routes[op][kind](at), body),
    /** Proxmox's rollback: takes away all that waits, whoever staged it. @param {any} body */
    throwAway: async (body) => send('DELETE', '/network/sdn/staged', body),
    /** @param {any} body */
    apply: async (body) => send('POST', '/network/sdn/apply', body),
  }
}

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

/** The API's clock, in seconds. @param {Response} res */
const dateOf = (res) => Date.parse(res.headers.get('date') ?? '') / 1000 || null

/** GET one of the routes that belong to no cluster. @param {string} url @param {(body: any) => boolean} understood @param {{ fetch?: typeof fetch }} opts @param {(res: Response) => void} [seen] */
async function getRoot(url, understood, opts, seen) {
  const doFetch = opts.fetch ?? globalThis.fetch
  const path = url.slice(url.lastIndexOf('/'))
  let res
  try {
    res = await doFetch(url, { method: 'GET', credentials: 'same-origin', cache: 'no-store', redirect: 'manual', headers: { Accept: 'application/json' } })
  } catch {
    throw new ApiError('network', { path })
  }
  if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) throw new ApiError('signed_out', { status: res.status, path })
  let body = null
  try { body = await res.json() } catch { /* below */ }
  if (!res.ok) throw new ApiError(kindOf(res.status, body), { status: res.status, path })
  if (!body || !understood(body)) throw new ApiError('invalid', { status: res.status, path })
  seen?.(res)
  return body
}

/** CLU-01: GET /api/v1/clusters, the registry with a live summary per cluster. */
export const getClusters = (opts = {}) => getRoot('/api/v1/clusters', (b) => Array.isArray(b.data), opts)

/** The fresh sign-in of this person in this browser, in the form of `getPveSignin`, so that both are shown by the same code. */
export async function getFreshSignin(opts = {}) {
  let at = null
  const body = await getRoot('/api/v1/fresh-signin', (b) => typeof b.mode === 'string' && (b.until === null || Number.isFinite(b.until)), opts, (res) => { at = dateOf(res) })
  return { data: { ...body, signed_in: body.until !== null }, at, got: Date.now() }
}

/** What needs attention on every cluster this person sees, and what was checked. */
export const getAttention = (opts = {}) => getRoot('/api/v1/attention',
  (b) => Array.isArray(b.data?.items) && Array.isArray(b.data?.checked) && b.data.items.every((i) => typeof i?.cluster === 'string' && typeof i.text === 'string'), opts)
