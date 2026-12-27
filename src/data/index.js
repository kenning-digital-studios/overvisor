// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// The one data interface the UI uses. Reads come from the adapter chosen at build time (VITE_ADAPTER:
// fixtures | pve | pdm; default fixtures). Writes (ACT-01) go to overvisor-api through src/data/ops.js; the fixture
// build has nothing to change, so its write client refuses and getMe() says why.
//
// Each adapter is a dynamic import behind a build-time constant, so a `VITE_ADAPTER=pve` build has no fixture
// module, no capture chunk and no capture data at all (src/lib/bundle.test.js builds it and checks).
import { createOpsClient, createPrototypeOps } from './ops'

/** @typedef {import('./types').FleetReader} FleetReader */

const CHOSEN = import.meta.env?.VITE_ADAPTER || 'fixtures'

export const ADAPTER_NAME = CHOSEN === 'pve' || CHOSEN === 'pdm' ? CHOSEN : 'fixtures'
/** True when the console reads a live cluster (anything but the bundled example data). */
export const IS_LIVE = ADAPTER_NAME !== 'fixtures'

/** @type {Promise<FleetReader & import('./types').HardwareReader & { getMeta?: () => Promise<any> }> | null} */
let readerPromise = null
function reader() {
  // Literal comparisons with the build-time constant: Rollup drops the branches (and their chunks) not taken.
  readerPromise ??= import.meta.env?.VITE_ADAPTER === 'pve'
    ? import('./pve').then((m) => m.pveAdapter)
    : import.meta.env?.VITE_ADAPTER === 'pdm'
      ? import('./pdm').then((m) => m.pdmAdapter)
      : import('./fixtures').then((m) => m.fixturesAdapter)
  return readerPromise
}

export const getClusterResources = () => reader().then((r) => r.getClusterResources())
export const getClusterStatus = () => reader().then((r) => r.getClusterStatus())
export const getHaStatus = () => reader().then((r) => r.getHaStatus())
export const getHaRules = () => reader().then((r) => r.getHaRules())
export const getNodes = () => reader().then((r) => r.getNodes())
export const getStorageConfig = () => reader().then((r) => r.getStorageConfig())
/** @param {string} node */
export const getStorage = (node) => reader().then((r) => r.getStorage(node))
/** @param {string} node @param {number} vmid */
export const getVm = (node, vmid) => reader().then((r) => r.getVm(node, vmid))
/** @param {string} node @param {number} vmid @param {import('./types').RrdTimeframe} timeframe */
export const getVmRrd = (node, vmid, timeframe) => reader().then((r) => r.getVmRrd(node, vmid, timeframe))
export const getRemotes = () => reader().then((r) => r.getRemotes())
/** Live metrics (status + 1-hour RRD) for running guests and nodes. */
export const getLiveMetrics = () => reader().then((r) => r.getLiveMetrics())
/** Backend facts (version, endpoint, freshness) when the adapter has a backend; null for the example data. */
export const getMeta = () => reader().then((r) => (r.getMeta ? r.getMeta() : null))

// VM-01: the hardware forms' choice lists and a VM's pending changes.
/** @param {string} node */
export const getCpuModels = (node) => reader().then((r) => r.getCpuModels(node))
/** @param {string} node */
export const getCpuFlags = (node) => reader().then((r) => r.getCpuFlags(node))
/** @param {string} node */
export const getMachines = (node) => reader().then((r) => r.getMachines(node))
/** @param {string} node */
export const getBridges = (node) => reader().then((r) => r.getBridges(node))
/** @param {'pci'|'usb'} kind @param {string} [node] */
export const getMappings = (kind, node) => reader().then((r) => r.getMappings(kind, node))
/** @param {string} node @param {string} content */
export const getStorageFor = (node, content) => reader().then((r) => r.getStorageFor(node, content))
/** @param {string} node @param {string} storage */
export const getIsos = (node, storage) => reader().then((r) => r.getIsos(node, storage))
/** @param {string} node @param {number} vmid */
export const getPending = (node, vmid) => reader().then((r) => r.getPending(node, vmid))
// UI-02: the guest agent's IP addresses. null when the adapter has none (the example data).
/** @param {string} node @param {number} vmid */
export const getVmIps = (node, vmid) => reader().then((r) => (r.getVmIps ? r.getVmIps(node, vmid) : null))
export const getIps = () => reader().then((r) => (r.getIps ? r.getIps() : null))

/** The write client: the API for a live build, a refusing stand-in for the example data. */
export const ops = import.meta.env?.VITE_ADAPTER === 'pve' ? createOpsClient() : createPrototypeOps()

// ---- GEN-01: the deployment's policy (site.json) ----

/** GET /api/v1/site; the example data use the shipped example. */
export const getSiteInfo = () => (import.meta.env?.VITE_ADAPTER === 'pve'
  ? import('./pve').then((m) => m.getSite())
  : import.meta.env?.VITE_ADAPTER === 'pdm' ? Promise.resolve(null)
    : import('./fixtures').then((m) => m.fixtureSite()))

// ---- CLU-01: many clusters ----

/** The registry with a live summary per cluster ({data, default, attention, order}). */
export const getClusters = () => (import.meta.env?.VITE_ADAPTER === 'pve'
  ? import('./pve').then((m) => m.getClusters())
  : import.meta.env?.VITE_ADAPTER === 'pdm' ? Promise.resolve({ data: [], default: null, attention: [], order: [] })
    : import('./fixtures').then((m) => m.fixtureClusters()))
/** The cluster view's data (aggregates, nodes, balance, backups, alerts) of the cluster being looked at. */
export const getClusterOverview = () => reader().then((r) => r.getClusterOverview())
/** BKP-01: every guest's last backup, the backup jobs, and the backups of deleted guests. */
export const getClusterBackups = () => reader().then((r) => r.getClusterBackups())
/** BKP-03: where every guest's backups are, whether each copy is current, and the backup servers' jobs. */
export const getBackupCopies = () => reader().then((r) => r.getBackupCopies())
/** TIER-01: guests tierguard held after a node failure, with whether each fits now. @param {boolean} [fresh] */
export const getTiersHeld = (fresh = false) => reader().then((r) => (r.getTiersHeld ? r.getTiersHeld(fresh) : []))
/** @param {import('./types').RrdTimeframe} timeframe */
export const getClusterRrd = (timeframe) => reader().then((r) => r.getClusterRrd(timeframe))

/** One cluster's reads, whatever cluster is being looked at (the all-clusters guest list and search). @param {string} cid */
export const readerFor = (cid) => (import.meta.env?.VITE_ADAPTER === 'pve'
  ? import('./pve').then((m) => m.pveAdapterFor(cid))
  : reader())
/** One cluster's write client (the task tray keeps following a task of the cluster it was started on). @param {string} cid */
export const opsFor = (cid) => (import.meta.env?.VITE_ADAPTER === 'pve' ? createOpsClient({ cluster: cid }) : ops)
