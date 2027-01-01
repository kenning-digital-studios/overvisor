// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// The write client (ACT-01): one function per overvisor-api write route, plus who is signed in (/me) and the task
// routes. Same origin, same session as the reads. Every change carries `X-Overvisor-Intent: 1` (the API's CSRF
// check; a cross-site form cannot set it) and returns the API's answer, normally {upid, node}; a refusal throws an
// OpsError with the API's own message.
//
// Only the pve build talks to the API. In the fixture build (the example data, `npm run dev`, the screenshots of the
// prototype) there is no cluster to change: getMe() says so and every write throws.

import { apiBase, currentCluster, loseCluster, saysUnknown } from '../lib/cluster'
import { ctEditRefusal, ctRefusal } from '../lib/ctActions'

/** @typedef {import('./types').Me} Me */
/** @typedef {import('./types').TaskStarted} TaskStarted */
/** @typedef {import('./types').Task} Task */

export class OpsError extends Error {
  /** @param {string} message @param {{ status?: number, code?: string, body?: any }} [info] */
  constructor(message, info = {}) {
    super(message)
    this.name = 'OpsError'
    this.status = info.status ?? null
    this.code = info.code ?? null
    this.body = info.body ?? null
  }
}

/** OIDC-01: the API's sign-out, a page to go to (it ends the provider's session too). */
export const SIGN_OUT = '/api/v1/sign-out'

const NODE_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/
const UPID_RE = /^UPID:[A-Za-z0-9][A-Za-z0-9-]{0,62}:[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8,9}:[0-9A-Fa-f]{8}:[A-Za-z0-9_-]{1,32}:[A-Za-z0-9._-]{0,64}:[A-Za-z0-9._@!-]{1,128}:$/
const SNAP_RE = /^[A-Za-z][A-Za-z0-9_-]{1,39}$/
const JOB_RE = /^[0-9a-f]{16}$/
const KEYID_RE = /^[0-9a-f]{12}$/
/** @param {string} n */
const node_ = (n) => { if (!NODE_RE.test(n)) throw new TypeError(`invalid node ${JSON.stringify(n)}`); return n }
/** @param {number} v */
const vmid_ = (v) => { if (!Number.isInteger(v) || v < 100 || v > 999999999) throw new TypeError(`invalid VMID ${v}`); return String(v) }
/** @param {string} u */
const upid_ = (u) => { if (!UPID_RE.test(u)) throw new TypeError('invalid task id'); return encodeURIComponent(u) }
const STORAGE_RE = /^[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]$/
const SID_RE = /^(?:vm|ct):[0-9]{3,9}$/
const RULE_RE = /^[A-Za-z][A-Za-z0-9_-]{1,127}$/
/** @param {string} s */
const storage_ = (s) => { if (!STORAGE_RE.test(s) || s.length > 64) throw new TypeError(`invalid storage ${JSON.stringify(s)}`); return s }
/** @param {string} s */
const sid_ = (s) => { if (!SID_RE.test(s)) throw new TypeError(`invalid HA resource ${JSON.stringify(s)}`); return encodeURIComponent(s) }
/** @param {string} s */
const rule_ = (s) => { if (!RULE_RE.test(s)) throw new TypeError(`invalid rule ${JSON.stringify(s)}`); return s }
/** Query string from the set values. @param {Record<string, any>} q */
const qs = (q) => {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== null && v !== '' && v !== false) p.set(k, v === true ? '1' : String(v))
  const t = p.toString()
  return t ? `?${t}` : ''
}
/** @param {string} s */
const snap_ = (s) => { if (!SNAP_RE.test(s)) throw new TypeError(`invalid snapshot name ${JSON.stringify(s)}`); return s }
// VM-01: a disk key in a path (scsi0, virtio3, efidisk0, unused2, …).
const DISK_RE = /^(?:(?:scsi|virtio|sata|ide|unused)(?:0|[1-9][0-9]{0,2})|efidisk0|tpmstate0)$/
/** @param {string} d */
const disk_ = (d) => { if (!DISK_RE.test(d)) throw new TypeError(`invalid disk ${JSON.stringify(d)}`); return d }
// LXC-01: a container's volume in a path (rootfs, mp0, unused2).
const VOLUME_RE = /^(?:rootfs|(?:mp|unused)(?:0|[1-9][0-9]{0,2}))$/
/** @param {string} k */
const volume_ = (k) => { if (!VOLUME_RE.test(k)) throw new TypeError(`invalid volume ${JSON.stringify(k)}`); return k }
/** @param {string} s */
const job_ = (s) => { if (!JOB_RE.test(s)) throw new TypeError('invalid job id'); return s }
/** @param {string} s */
const key_ = (s) => { if (!KEYID_RE.test(s)) throw new TypeError('invalid key id'); return s }

const signinSubs = new Set()
/** A change was refused because this person is not signed in to Proxmox there, or has to sign in to Overvisor again (`body.code` says which). @param {(cid: string|null, body: any) => void} fn */
export const onSigninNeeded = (fn) => { signinSubs.add(fn); return () => signinSubs.delete(fn) }
/** The one place that knows these refusals: every write helper gives its failed answers here before it throws. @param {string|null} cid @param {number} status @param {any} body */
export function noteRefusal(cid, status, body) {
  if (status === 409 && ['pve_signin', 'fresh_signin'].includes(body?.code)) signinSubs.forEach((fn) => fn(cid, body))
}

/** A plain sentence from an API error body. */
export function messageOf(status, body) {
  if (status === 401) return 'Your session has expired: sign in again'
  if (body && typeof body === 'object') {
    if (Array.isArray(body.detail)) return body.detail.map((d) => (d.field ? `${d.field}: ${d.msg}` : d.msg)).join('; ')
    if (typeof body.detail === 'string' && body.detail) return body.detail
    if (body.error === 'pve_unauthorized') return 'Proxmox refused the write token'
  }
  if (status === 403) return 'Not allowed'
  if (status === 429) return 'Too many changes in a minute; wait a moment'
  if (status === 503) return 'Writes not configured or the cluster is unreachable'
  return `The API answered ${status}`
}

/**
 * @param {{ fetch?: typeof fetch, base?: string, cluster?: string, xhr?: any }} [opts]
 */
export function createOpsClient(opts = {}) {
  // CLU-01: /api/v1/clusters/<cid>, the given cluster's or the one being looked at when the call is made.
  const baseOf = () => opts.base ?? apiBase(opts.cluster)

  /** @param {'GET'|'POST'|'PUT'|'DELETE'} method @param {string} path @param {any} [body] @param {string} [base] '': the path is a whole one, of no cluster */
  async function call(method, path, body, base = baseOf()) {
    const doFetch = opts.fetch ?? globalThis.fetch
    const cid = opts.cluster ?? currentCluster()
    /** @type {Record<string, string>} */
    const headers = { Accept: 'application/json' }
    if (method !== 'GET') headers['X-Overvisor-Intent'] = '1'
    if (body !== undefined) headers['Content-Type'] = 'application/json'
    let res
    try {
      res = await doFetch(`${base}${path}`, {
        method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'manual',
        body: body === undefined ? undefined : JSON.stringify(body),
      })
    } catch {
      throw new OpsError('Cannot reach overvisor-api', { code: 'network' })
    }
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) throw new OpsError(messageOf(401, null), { status: 401, code: 'signed_out' })
    let data = null
    try { data = await res.json() } catch { /* empty or not JSON */ }
    // LXC-01: a refused change of a container says what to do about it, too
    // (regular expressions, not strings: scripts/api-calls.mjs reads a string that looks like a path as a call)
    const ct = /^\/cts\//.test(path)
    // the HA routes say it all themselves, for a VM too: a container may be named in a rule or move along
    const ha = /^\/cluster\/ha\//.test(path)
    // so do the questions that power, delete and a rollback ask because of HA (who restarts, or cannot move)
    const asks = ['restart_required', 'migrate_blocked'].includes(data?.error) && /^\/(?:vms|cts)\/[^/]+\/\d+(?:\/power|\/snapshots\/[^/]+\/rollback)?$/.test(path)
    // and the routes that edit a container (phase 3)
    // (phase 4: the create and its plan, and the conversion to a template, say what to do themselves, too)
    const edits = /^\/cts\/[^/]+\/\d+\/(?:options|resources|volumes\/|pending\/|template$)|^\/cts(?:\/plan)?$/.test(path)
    if (saysUnknown(res.status, data)) loseCluster(cid)
    noteRefusal(cid, res.status, data)
    const said = messageOf(res.status, data)
    if (!res.ok) throw new OpsError(edits ? ctEditRefusal(said, data) : ct || ha || asks ? ctRefusal(said, data, { advice: ct && !asks }) : said, { status: res.status, code: data?.error ?? null, body: data })
    return data
  }
  /** The console websocket's URL (same origin, wss on https). @param {string} path @param {{ port: number, ticket: string }} t */
  const wsUrl = (path, t) => {
    const loc = globalThis.location
    return `${loc?.protocol === 'https:' ? 'wss:' : 'ws:'}//${loc?.host}${baseOf()}${path}${qs({ port: t.port, ticket: t.ticket })}`
  }

  // LXC-01: a container's own routes (section 5 of the order). The names are the VM functions' above, so that a form both
  // kinds share calls guestOps(kind).power(…) (lib/guestOps.js).
  const ct = {
    /** @param {string} node @param {number} vmid @param {{ action: string, timeout?: number, confirm?: string, restart?: true }} body `restart`: HA moves a container because of it, and its restart was accepted @returns {Promise<TaskStarted>} */
    power: (node, vmid, body) => call('POST', `/cts/${node_(node)}/${vmid_(vmid)}/power`, body),
    /** @param {string} node @param {number} vmid @param {{ name: string, description?: string }} body @returns {Promise<TaskStarted>} */
    snapshot: (node, vmid, body) => call('POST', `/cts/${node_(node)}/${vmid_(vmid)}/snapshots`, body),
    /** @param {string} node @param {number} vmid @param {string} name @param {{ confirm: string, restart?: true }} body `restart`: it runs, and the restart was accepted @returns {Promise<TaskStarted & { restarts?: boolean }>} */
    rollback: (node, vmid, name, body) => call('POST', `/cts/${node_(node)}/${vmid_(vmid)}/snapshots/${snap_(name)}/rollback`, body),
    /** @param {string} node @param {number} vmid @param {string} name @returns {Promise<TaskStarted>} */
    deleteSnapshot: (node, vmid, name) => call('DELETE', `/cts/${node_(node)}/${vmid_(vmid)}/snapshots/${snap_(name)}`),
    /** @param {string} node @param {number} vmid @param {{ storage: string, mode: string, notes?: string, protected?: boolean, confirm?: string }} body @returns {Promise<TaskStarted>} */
    backup: (node, vmid, body) => call('POST', `/cts/${node_(node)}/${vmid_(vmid)}/backup`, body),
    /** @param {string} node @param {number} vmid @param {string} target */
    migrateCheck: async (node, vmid, target) => (await call('GET', `/cts/${node_(node)}/${vmid_(vmid)}/migrate?target=${node_(target)}`)).data,
    /** @param {string} node @param {number} vmid @param {{ target: string, restart: boolean, timeout?: number }} body @returns {Promise<Partial<TaskStarted>>} */
    migrate: (node, vmid, body) => call('POST', `/cts/${node_(node)}/${vmid_(vmid)}/migrate`, body),
    /** @param {string} node @param {number} vmid @param {{ newid: number, hostname: string, full: boolean, snapname?: string, storage?: string, description?: string }} body @returns {Promise<TaskStarted>} */
    clone: (node, vmid, body) => call('POST', `/cts/${node_(node)}/${vmid_(vmid)}/clone`, body),
    /** @param {string} node @param {number} vmid @param {{ purge: boolean, destroy_unreferenced_disks: boolean, confirm: string, restart?: true }} body @returns {Promise<TaskStarted>} */
    remove: (node, vmid, body) => call('DELETE', `/cts/${node_(node)}/${vmid_(vmid)}`, body),
    /** @param {string} node @param {{ volid: string, vmid: number, storage: string, confirm?: string }} body @returns {Promise<TaskStarted>} */
    restore: (node, body) => call('POST', `/cts/${node_(node)}/restore`, body),
    // Phase 3, edit (section 6). `digest` is that of the config on screen.
    /** @param {string} node @param {number} vmid @param {{ hostname?: string, tags?: string[], description?: string, onboot?: boolean, startup?: { order?: number, up?: number, down?: number }|null, protection?: boolean, digest?: string }} body @returns {Promise<{ ok: true }>} */
    setOptions: (node, vmid, body) => call('PUT', `/cts/${node_(node)}/${vmid_(vmid)}/options`, body),
    /** @param {string} node @param {number} vmid @param {{ changes?: Record<string, any>, delete?: string[], add_volumes?: any[], digest: string, confirm?: string }} body @returns {Promise<{ ok: true, added: Record<string, string>, pending: any[]|null }>} */
    setResources: (node, vmid, body) => call('PUT', `/cts/${node_(node)}/${vmid_(vmid)}/resources`, body),
    /** @param {string} node @param {number} vmid @param {string} key @param {{ grow_gb: number, digest?: string }} body @returns {Promise<TaskStarted>} */
    resizeVolume: (node, vmid, key, body) => call('PUT', `/cts/${node_(node)}/${vmid_(vmid)}/volumes/${volume_(key)}/resize`, body),
    /** @param {string} node @param {number} vmid @param {string} key @param {{ storage: string, delete_source: boolean, digest?: string }} body @returns {Promise<TaskStarted>} */
    moveVolume: (node, vmid, key, body) => call('POST', `/cts/${node_(node)}/${vmid_(vmid)}/volumes/${volume_(key)}/move`, body),
    /** @param {string} node @param {number} vmid @param {string} key mpN @param {{ confirm: string, digest?: string }} body @returns {Promise<{ ok: true, pending: any[]|null }>} */
    detachVolume: (node, vmid, key, body) => call('POST', `/cts/${node_(node)}/${vmid_(vmid)}/volumes/${volume_(key)}/detach`, body),
    /** @param {string} node @param {number} vmid @param {string} key unusedN @param {{ key: string, mp: string, digest?: string } & Record<string, any>} body `key`: the mount point it becomes @returns {Promise<{ ok: true, pending: any[]|null }>} */
    attachVolume: (node, vmid, key, body) => call('POST', `/cts/${node_(node)}/${vmid_(vmid)}/volumes/${volume_(key)}/attach`, body),
    /** @param {string} node @param {number} vmid @param {string} key unusedN @param {{ confirm: string, digest?: string }} body `digest`: by now `key` can be another volume @returns {Promise<{ ok: true }>} */
    deleteVolume: (node, vmid, key, body) => call('DELETE', `/cts/${node_(node)}/${vmid_(vmid)}/volumes/${volume_(key)}`, body),
    /** @param {string} node @param {number} vmid @param {string[]} keys @param {string} [digest] @returns {Promise<{ ok: true, pending: any[]|null }>} */
    revertPending: (node, vmid, keys, digest) => call('POST', `/cts/${node_(node)}/${vmid_(vmid)}/pending/revert`, { keys, digest }),
    // Phase 4, create (section 7). The plan never gets the password: it is in the create's body only.
    /** @param {import('../lib/newCt').CtBody} body */
    planCreate: async (body) => (await call('POST', '/cts/plan', body)).data,
    /** @param {import('../lib/newCt').CtBody & { password?: string }} body @returns {Promise<TaskStarted & { vmid: number, job: string, placement: any, warnings: string[] }>} */
    create: (body) => call('POST', '/cts', body),
    /** One-way. Proxmox returns no task id: follow the task list (lib/taskStore.js trackListed). @param {string} node @param {number} vmid @param {{ confirm: string, digest: string }} body @returns {Promise<{ ok: true }>} */
    convertToTemplate: (node, vmid, body) => call('POST', `/cts/${node_(node)}/${vmid_(vmid)}/template`, body),
    /** @param {string} node @param {number} vmid @returns {Promise<{ port: number, ticket: string, expires_in: number, cmode?: string }>} */
    consoleTicket: (node, vmid) => call('POST', `/cts/${node_(node)}/${vmid_(vmid)}/console`),
    /** @param {string} node @param {number} vmid @param {{ port: number, ticket: string }} t */
    consoleUrl: (node, vmid, t) => wsUrl(`/cts/${node_(node)}/${vmid_(vmid)}/console/ws`, t),
  }

  return {
    ct,
    /** @returns {Promise<Me>} */
    getMe: () => call('GET', '/me'),
    /** The person's own sign-in to Proxmox: `go` is the provider's page, which comes back to `back`. @param {string} back @returns {Promise<{ go: string }>} */
    pveSignIn: (back) => call('POST', '/pve-signin', { back }),
    /** The sign-in to Overvisor once more, which a risky change can need. As above. @param {string} back @returns {Promise<{ go: string }>} */
    freshSignIn: (back) => call('POST', '/api/v1/fresh-signin', { back }, ''),
    pveSignOut: () => call('DELETE', '/pve-signin'),

    /** @param {string} node @param {number} vmid @param {{ action: string, timeout?: number, force_stop?: boolean, confirm?: string, restart?: true }} body `restart`: as for a container @returns {Promise<TaskStarted>} */
    power: (node, vmid, body) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/power`, body),
    /** @param {string} node @param {number} vmid @param {{ name: string, description?: string, vmstate?: boolean }} body @returns {Promise<TaskStarted>} */
    snapshot: (node, vmid, body) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/snapshots`, body),
    /** @param {string} node @param {number} vmid @param {string} name @param {{ start?: boolean, confirm: string }} body @returns {Promise<TaskStarted>} */
    rollback: (node, vmid, name, body) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/snapshots/${snap_(name)}/rollback`, body),
    /** @param {string} node @param {number} vmid @param {string} name @returns {Promise<TaskStarted>} */
    deleteSnapshot: (node, vmid, name) => call('DELETE', `/vms/${node_(node)}/${vmid_(vmid)}/snapshots/${snap_(name)}`),
    /** @param {string} node @param {number} vmid @param {{ storage: string, mode: string, notes?: string, protected?: boolean }} body @returns {Promise<TaskStarted>} */
    backup: (node, vmid, body) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/backup`, body),
    /** @param {string} node @param {number} vmid @param {string} target */
    migrateCheck: async (node, vmid, target) => (await call('GET', `/vms/${node_(node)}/${vmid_(vmid)}/migrate?target=${node_(target)}`)).data,
    /** @param {string} node @param {number} vmid @param {{ target: string, online?: boolean, with_local_disks?: boolean, targetstorage?: string|Record<string,string>, restart?: true }} body `restart`: a container that HA moves along restarts, and that was accepted @returns {Promise<TaskStarted>} */
    migrate: (node, vmid, body) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/migrate`, body),
    // To another cluster: ids and names only, never a host, a fingerprint or a token.
    /** @param {string} node @param {number} vmid @returns {Promise<Array<{ id: string, name: string, site: string|null, ready: boolean, reason: string|null, nodes: Array<{ node: string, ready: boolean, reason: string|null }> }>>} */
    moveTargets: async (node, vmid) => (await call('GET', `/vms/${node_(node)}/${vmid_(vmid)}/move/targets`)).data.clusters,
    /** Changes nothing. @param {string} node @param {number} vmid @param {Record<string, any>} body @returns {Promise<import('../lib/moves').MovePlan>} */
    movePlan: async (node, vmid, body) => (await call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/move/plan`, body)).data,
    /** @param {string} node @param {number} vmid @param {ReturnType<typeof import('../lib/moves').moveBody>} body @returns {Promise<TaskStarted & { job: string }>} */
    move: (node, vmid, body) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/move`, body),
    /** Where a VM went whose original is still here; null for every other VM. @param {string} node @param {number} vmid @returns {Promise<import('../lib/moves').Moved|null>} */
    moved: async (node, vmid) => (await call('GET', `/vms/${node_(node)}/${vmid_(vmid)}/moved`)).data,
    /** @param {string} node @param {number} vmid @param {Record<string, any>} body */
    setOptions: (node, vmid, body) => call('PUT', `/vms/${node_(node)}/${vmid_(vmid)}/options`, body),
    /** @param {string} node @param {number} vmid @param {{ purge: boolean, destroy_unreferenced_disks: boolean, confirm: string, restart?: true }} body @returns {Promise<TaskStarted>} */
    deleteVm: (node, vmid, body) => call('DELETE', `/vms/${node_(node)}/${vmid_(vmid)}`, body),

    // VM-01: hardware, disks, cloud-init, pending changes.
    /** @param {string} node @param {number} vmid @param {import('./types').HardwareBody} body @returns {Promise<import('./types').HardwareAnswer>} */
    setHardware: (node, vmid, body) => call('PUT', `/vms/${node_(node)}/${vmid_(vmid)}/hardware`, body),
    /** @param {string} node @param {number} vmid @param {string} disk @param {{ grow_gb: number, digest?: string }} body @returns {Promise<TaskStarted>} */
    resizeDisk: (node, vmid, disk, body) => call('PUT', `/vms/${node_(node)}/${vmid_(vmid)}/disks/${disk_(disk)}/resize`, body),
    /** @param {string} node @param {number} vmid @param {string} disk @param {{ storage: string, delete_source: boolean, format?: string, digest?: string }} body @returns {Promise<TaskStarted>} */
    moveDisk: (node, vmid, disk, body) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/disks/${disk_(disk)}/move`, body),
    /** @param {string} node @param {number} vmid @param {string} disk @param {{ digest?: string, confirm?: string }} body */
    detachDisk: (node, vmid, disk, body) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/disks/${disk_(disk)}/detach`, body),
    /** @param {string} node @param {number} vmid @param {string} disk unusedN @param {{ confirm: string }} body */
    destroyDisk: (node, vmid, disk, body) => call('DELETE', `/vms/${node_(node)}/${vmid_(vmid)}/disks/${disk_(disk)}`, body),
    /** @param {string} node @param {number} vmid */
    regenerateCloudinit: (node, vmid) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/cloudinit/regenerate`),
    /** @param {string} node @param {number} vmid @param {string[]} keys */
    revertPending: (node, vmid, keys) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/pending/revert`, { keys }),

    /** @param {number} [since] @returns {Promise<Task[]>} */
    listTasks: async (since) => (await call('GET', `/tasks${since ? `?since=${Math.floor(since)}` : ''}`)).data ?? [],
    /** @param {string} node @param {string} upid @returns {Promise<Task>} */
    taskStatus: async (node, upid) => (await call('GET', `/tasks/${node_(node)}/${upid_(upid)}`)).data,
    /** @param {string} node @param {string} upid @param {number} [start] @returns {Promise<Array<{n: number, t: string}>>} */
    taskLog: async (node, upid, start = 0) => (await call('GET', `/tasks/${node_(node)}/${upid_(upid)}/log?start=${Math.max(0, Math.floor(start))}`)).data ?? [],
    /** @param {string} node @param {string} upid */
    stopTask: (node, upid) => call('DELETE', `/tasks/${node_(node)}/${upid_(upid)}`),

    // ---- OPS-01 reads (the API only: the example data have none of this) ----
    /** @param {string} node */
    nodeDetail: async (node) => (await call('GET', `/nodes/${node_(node)}/detail`)).data,
    /** @param {string} node @param {'hour'|'day'|'week'} timeframe */
    nodeRrd: async (node, timeframe) => (await call('GET', `/nodes/${node_(node)}/rrd${qs({ timeframe })}`)).data ?? [],
    /** @param {string} node */
    maintenancePlan: async (node) => (await call('GET', `/nodes/${node_(node)}/maintenance`)).data,
    haResources: async () => (await call('GET', '/cluster/ha/resources')).data ?? [],
    // BAL-01: Proxmox CRS settings (api/app/balsettings.py)
    balanceSettings: async () => (await call('GET', '/cluster/balance/settings')).data,
    /** @param {Record<string, any> & { digest: string }} body */
    setCrs: (body) => call('PUT', '/cluster/balance/crs', body),
    /** @param {Record<string, any>} body */
    haManager: async () => (await call('GET', '/cluster/ha/manager')).data ?? {},
    /** The rows; `unread` on them: a list of backups that this person did not get, or not whole. @param {string} node @param {string} storage @param {'iso'|'vztmpl'|'backup'|'import'} content */
    content: async (node, storage, content) => {
      const { data, unread } = await call('GET', `/nodes/${node_(node)}/storage/${storage_(storage)}/content${qs({ content })}`)
      return Object.assign(data ?? [], unread?.length ? { unread } : {})
    },
    /** What an importable file or ESXi VM holds. @param {string} node @param {string} storage @param {string} volume a volid of that storage's list */
    importDescription: async (node, storage, volume) => (await call('GET', `/nodes/${node_(node)}/storage/${storage_(storage)}/import${qs({ volume })}`)).data,
    /** @param {string} node @param {number} vmid @returns {Promise<{ backups: any[], errors: any[], unread?: import('../lib/backups').Unread[] }>} */
    backups: async (node, vmid) => (await call('GET', `/vms/${node_(node)}/${vmid_(vmid)}/backups`)).data,
    /** @param {{ limit?: number, cursor?: string|null, user?: string, vmid?: number|string, node?: string, type?: string, failed?: boolean }} [q] */
    activity: (q = {}) => call('GET', `/activity${qs(q)}`),
    /** The CSV export's URL for the same filters (a plain link: the browser downloads it with the session cookie). */
    activityCsvUrl: (q = {}) => `${baseOf()}/activity.csv${qs(q)}`,
    /** @returns {Promise<{ data: any[], configured: boolean, error?: string, stale: boolean }>} */
    alerts: () => call('GET', '/alerts'),

    // ---- OPS-01 writes ----
    /** @param {string} node @param {number} vmid @returns {Promise<{ port: number, ticket: string, expires_in: number }>} */
    consoleTicket: (node, vmid) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/console`),
    /** The console websocket's URL (same origin, wss on https). @param {string} node @param {number} vmid @param {{ port: number, ticket: string }} t */
    consoleUrl: (node, vmid, t) => {
      const loc = globalThis.location
      const scheme = loc?.protocol === 'https:' ? 'wss:' : 'ws:'
      return `${scheme}//${loc?.host}${baseOf()}/vms/${node_(node)}/${vmid_(vmid)}/console/ws${qs({ port: t.port, ticket: t.ticket })}`
    },
    /** @param {string} node @param {boolean} enable */
    setMaintenance: (node, enable) => call('PUT', `/nodes/${node_(node)}/maintenance`, { enable }),
    /** @param {string} node @param {{ command: 'reboot'|'shutdown', confirm: string, ignore_ha?: boolean }} body */
    nodePower: (node, body) => call('POST', `/nodes/${node_(node)}/power`, body),
    /** @param {Record<string, any>} body */
    haAdd: (body) => call('POST', '/cluster/ha/resources', body),
    /** @param {string} sid @param {Record<string, any>} body */
    haUpdate: (sid, body) => call('PUT', `/cluster/ha/resources/${sid_(sid)}`, body),
    /** @param {string} sid @param {{ purge: boolean, restart?: true }} body */
    haRemove: (sid, body) => call('DELETE', `/cluster/ha/resources/${sid_(sid)}`, body),
    /** @param {string} sid @param {'migrate'|'relocate'} how @param {{ node: string, restart?: true }} body @returns {Promise<{ requested_node: string|null, blocking: any[], comigrated: string[], restart?: boolean }>} */
    haMove: (sid, how, body) => call('POST', `/cluster/ha/resources/${sid_(sid)}/${how === 'relocate' ? 'relocate' : 'migrate'}`, body),
    /** @param {Record<string, any>} body */
    ruleAdd: (body) => call('POST', '/cluster/ha/rules', body),
    /** @param {string} rule @param {Record<string, any>} body */
    ruleUpdate: (rule, body) => call('PUT', `/cluster/ha/rules/${rule_(rule)}`, body),
    /** @param {string} rule @param {{ restart?: true }} [body] `restart`: the API asked for the restart of a container, and it was accepted */
    ruleRemove: (rule, body = {}) => call('DELETE', `/cluster/ha/rules/${rule_(rule)}`, Object.keys(body).length ? body : undefined),
    /** @param {{ restart?: true }} [body] */
    haArm: (body = {}) => call('POST', '/cluster/ha/arm', body),
    /** @param {{ resource_mode: 'freeze'|'ignore', confirm: string }} body */
    haDisarm: (body) => call('POST', '/cluster/ha/disarm', body),
    /** @param {string} node @param {string} storage @param {{ url: string, filename: string, content: string, checksum?: string, checksum_algorithm?: string }} body @returns {Promise<TaskStarted>} */
    downloadUrl: (node, storage, body) => call('POST', `/nodes/${node_(node)}/storage/${storage_(storage)}/download-url`, body),
    /** @param {string} node @param {string} storage @param {{ volume: string, confirm: string }} body @returns {Promise<TaskStarted>} */
    deleteContent: (node, storage, body) => call('DELETE', `/nodes/${node_(node)}/storage/${storage_(storage)}/content`, body),
    /** @param {string} node @param {{ archive: string, vmid: number, storage?: string, unique?: boolean, start?: boolean, overwrite?: boolean, confirm?: string }} body @returns {Promise<TaskStarted>} */
    restore: (node, body) => call('POST', `/vms/${node_(node)}/restore`, body),
    /**
     * Upload a file as the request body (streamed by the browser; the API streams it on to Proxmox). XHR, not fetch,
     * for the upload progress. Resolves with {upid, node}.
     * @param {string} node @param {string} storage
     * @param {{ file: Blob, content: 'iso'|'vztmpl'|'import', filename: string, checksum?: string, checksum_algorithm?: string }} what
     * @param {{ onProgress?: (sent: number, total: number) => void, signal?: AbortSignal }} [hooks]
     * @returns {Promise<TaskStarted>}
     */
    upload: (node, storage, what, hooks = {}) => new Promise((resolve, reject) => {
      const url = `${baseOf()}/nodes/${node_(node)}/storage/${storage_(storage)}/upload${qs({ content: what.content, filename: what.filename, checksum: what.checksum, checksum_algorithm: what.checksum ? what.checksum_algorithm : undefined })}`
      const cid = opts.cluster ?? currentCluster()
      const X = opts.xhr ?? globalThis.XMLHttpRequest
      const xhr = new X()
      xhr.open('POST', url)
      xhr.setRequestHeader('X-Overvisor-Intent', '1')
      xhr.setRequestHeader('Content-Type', 'application/octet-stream')
      xhr.setRequestHeader('Accept', 'application/json')
      xhr.withCredentials = false
      if (hooks.onProgress) xhr.upload.onprogress = (e) => hooks.onProgress?.(e.loaded, e.total || what.file.size)
      hooks.signal?.addEventListener('abort', () => xhr.abort())
      xhr.onerror = () => reject(new OpsError('Cannot reach overvisor-api', { code: 'network' }))
      xhr.onabort = () => reject(new OpsError('Upload cancelled', { code: 'aborted' }))
      xhr.onload = () => {
        let data = null
        try { data = JSON.parse(xhr.responseText) } catch { /* not JSON */ }
        if (xhr.status >= 200 && xhr.status < 300) { resolve(data); return }
        noteRefusal(cid, xhr.status, data)
        reject(new OpsError(messageOf(xhr.status, data), { status: xhr.status, code: data?.error ?? null, body: data }))
      }
      xhr.send(what.file)
    }),

    // LXC-01 phase 4: the container templates that Proxmox offers for download, as this node lists them.
    /** @param {string} node @returns {Promise<Array<{ template: string, headline: string|null, os: string|null, version: string|null, section: string|null, architecture: string|null, infopage: string|null }>>} */
    appliances: async (node) => (await call('GET', `/nodes/${node_(node)}/appliances`)).data ?? [],
    /** @param {string} node @param {string} storage @param {string} template @returns {Promise<TaskStarted>} */
    downloadAppliance: (node, storage, template) => call('POST', `/nodes/${node_(node)}/storage/${storage_(storage)}/appliances`, { template }),

    // PROV-01: create, template, deploy. Bridges and ISOs are read through VM-01's routes (src/data getBridges, getIsos).
    /** @returns {Promise<number>} */
    nextId: async () => (await call('GET', '/nextid')).data,
    /** @returns {Promise<any[]>} */
    templates: async () => (await call('GET', '/templates')).data ?? [],
    /** @returns {Promise<Array<{poolid: string, comment?: string}>>} */
    pools: async () => (await call('GET', '/pools')).data ?? [],
    /** @param {any} body */
    planCreate: async (body) => (await call('POST', '/vms/plan', body)).data,
    /** @param {any} body @returns {Promise<{upid?: string, job?: string, node: string, vmid: number, placement: any, warnings: string[]}>} */
    createVm: (body) => call('POST', '/vms', body),
    /** Changes nothing. @param {import('../lib/imports').ImportBody} body */
    planImport: async (body) => (await call('POST', '/imports/plan', body)).data,
    /** @param {import('../lib/imports').ImportBody} body @returns {Promise<{upid?: string, job?: string, node: string, vmid: number}>} */
    createImport: (body) => call('POST', '/imports', body),
    /** Several VMs of one ESXi host in one job; a refusal names the VM by its `index`. @param {import('../lib/imports').ImportBody[]} items @returns {Promise<{ job: string, vms?: Array<{ vmid: number, name: string, node: string, warnings: string[] }> }>} */
    createImports: (items) => call('POST', '/imports/batch', { items }),
    /** The running VM goes on, the ones after it are skipped. @param {string} id */
    stopImports: (id) => call('POST', `/imports/${job_(id)}/stop`),
    /** @param {string} node @param {number} vmid @param {{ confirm: string }} body @returns {Promise<TaskStarted>} */
    convertToTemplate: (node, vmid, body) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/template`, body),
    // PROV-02: a template back to a VM (only where its disks are not base images and nothing links to them).
    /** @param {string} node @param {number} vmid @returns {Promise<{possible: boolean, blockers: string[], advice: string|null, name: string, call: {method: string, path: string, params: Record<string, string>}}>} */
    planConvertToVm: async (node, vmid) => (await call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/convert-to-vm/plan`)).data,
    /** @param {string} node @param {number} vmid @param {{ confirm: string }} body @returns {Promise<{ok: boolean, node: string, vmid: number}>} */
    convertToVm: (node, vmid, body) => call('POST', `/vms/${node_(node)}/${vmid_(vmid)}/convert-to-vm`, body),
    /** @param {string} node @param {number} vmid @param {any} body */
    planDeploy: async (node, vmid, body) => (await call('POST', `/templates/${node_(node)}/${vmid_(vmid)}/deploy/plan`, body)).data,
    /** @param {string} node @param {number} vmid @param {any} body @returns {Promise<{job: string, node: string, vms: Array<{vmid: number, name: string, node: string}>, warnings: string[]}>} */
    deploy: (node, vmid, body) => call('POST', `/templates/${node_(node)}/${vmid_(vmid)}/deploy`, body),
    /** @param {number} [since] @returns {Promise<any[]>} */
    listJobs: async (since) => (await call('GET', `/jobs${since ? `?since=${Math.floor(since)}` : ''}`)).data ?? [],
    /** @param {string} id */
    getJob: async (id) => (await call('GET', `/jobs/${job_(id)}`)).data,
    /** @returns {Promise<Array<{id: string, label: string, sshkey: string, type: string, sha256: string, added: number}>>} */
    sshKeys: async () => (await call('GET', '/me/sshkeys')).data ?? [],
    /** @param {{ label: string, sshkey: string }} body */
    addSshKey: (body) => call('POST', '/me/sshkeys', body),
    /** @param {string} id */
    deleteSshKey: (id) => call('DELETE', `/me/sshkeys/${key_(id)}`),
  }
}

/** @typedef {ReturnType<typeof createOpsClient>} OpsClient */

/** The fixture build: nothing to change, and it says why. */
export const PROTOTYPE_ME = /** @type {Me} */ ({
  user: null, name: 'Prototype', roles: [], writes: false, writes_reason: 'Prototype data: there is no cluster to change',
})

/** @returns {OpsClient} */
export function createPrototypeOps() {
  const refuse = () => Promise.reject(new OpsError(PROTOTYPE_ME.writes_reason ?? 'No cluster', { code: 'prototype' }))
  return {
    getMe: async () => PROTOTYPE_ME, pveSignIn: refuse, pveSignOut: refuse,
    power: refuse, snapshot: refuse, rollback: refuse, deleteSnapshot: refuse, backup: refuse, migrateCheck: refuse,
    migrate: refuse, moveTargets: refuse, movePlan: refuse, move: refuse, moved: refuse, setOptions: refuse, deleteVm: refuse, stopTask: refuse,
    setHardware: refuse, resizeDisk: refuse, moveDisk: refuse, detachDisk: refuse, destroyDisk: refuse,
    regenerateCloudinit: refuse, revertPending: refuse,
    listTasks: async () => [], taskStatus: refuse, taskLog: async () => [],
    // OPS-01: the example data have no node details, HA configuration, storage content, activity or alerts.
    nodeDetail: refuse, nodeRrd: refuse, maintenancePlan: refuse, haResources: refuse, haManager: refuse, content: refuse, importDescription: refuse,
    balanceSettings: refuse, setCrs: refuse,
    backups: refuse, activity: refuse, activityCsvUrl: () => '#', alerts: async () => ({ data: [], configured: false, stale: false }),
    consoleTicket: refuse, consoleUrl: () => '', setMaintenance: refuse, nodePower: refuse, haAdd: refuse, haUpdate: refuse,
    haRemove: refuse, haMove: refuse, ruleAdd: refuse, ruleUpdate: refuse, ruleRemove: refuse, haArm: refuse, haDisarm: refuse,
    downloadUrl: refuse, deleteContent: refuse, restore: refuse, upload: refuse,
    appliances: refuse, downloadAppliance: refuse,
    nextId: refuse, templates: refuse, pools: refuse, planCreate: refuse, createVm: refuse, planImport: refuse, createImport: refuse, createImports: refuse, stopImports: refuse,
    convertToTemplate: refuse, planConvertToVm: refuse, convertToVm: refuse, planDeploy: refuse, deploy: refuse, listJobs: async () => [], getJob: refuse,
    sshKeys: refuse, addSshKey: refuse, deleteSshKey: refuse,
    ct: {
      power: refuse, snapshot: refuse, rollback: refuse, deleteSnapshot: refuse, backup: refuse, migrateCheck: refuse, migrate: refuse,
      setOptions: refuse, setResources: refuse, resizeVolume: refuse, moveVolume: refuse, detachVolume: refuse, attachVolume: refuse, deleteVolume: refuse, revertPending: refuse,
      clone: refuse, remove: refuse, restore: refuse, planCreate: refuse, create: refuse, convertToTemplate: refuse, consoleTicket: refuse, consoleUrl: () => '',
    },
  }
}
