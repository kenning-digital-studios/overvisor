// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// Fixture adapter (default): the read-only Proxmox API capture in fixtures/acme-lab/, bundled at
// build time. Nothing here touches the network.
/** @typedef {import('./types').FleetReader} FleetReader */

import exampleSite from '/deploy/examples/site.json'
import { ctIpRows, ctIps, ctPage, ctPending } from './ctFixtures'
import { demoCopies } from './demoCopies'

const files = /** @type {Record<string, any>} */ (import.meta.glob('/fixtures/acme-lab/*.json', { eager: true, import: 'default' }))

/** @param {string} name */
function file(name) {
  return files[`/fixtures/acme-lab/${name}.json`]
}

/** Deep copy so callers can never mutate the bundled example data. @template T @param {T} v @returns {Promise<T>} */
const give = (v) => Promise.resolve(v === undefined ? v : structuredClone(v))

// The 10:00 UTC example data: live metrics (CPU, memory, pressure, uptime, node figures) for
// every running guest and every node, with their 1-hour RRD. The 08:00 files stay the source for configs,
// HA, storage and snapshots.
// Loaded on demand as its own chunk: it is large (one hour of one-minute points per guest and node).
let capturePromise = null
const loadCapture = () => (capturePromise ??= import('/fixtures/acme-lab/metrics.json').then((m) => m.default))

/** Unix time of the newest point in the example data's node RRDs (the example data's "as of"). */
const liveAtOf = (c) => Math.max(0, ...Object.values(c.nodes ?? {}).flatMap((n) => (n.rrd_hour ?? []).map((p) => p.time ?? 0))) || null

// CLU-01: what overvisor-api answers for the cluster view on these example data (fixtures/clu-01-synthetic, written by
// api/tests/test_clu01_fixtures.py from the API's own model). The prototype shows the one example cluster, acme-lab.
const clu = /** @type {Record<string, any>} */ (import.meta.glob('/fixtures/clu-01-synthetic/*-acme-lab*.json', { eager: true, import: 'default' }))
const cluFile = (name) => clu[`/fixtures/clu-01-synthetic/${name}.json`]
const cluList = /** @type {any} */ (import.meta.glob('/fixtures/clu-01-synthetic/clusters.json', { eager: true, import: 'default' }))['/fixtures/clu-01-synthetic/clusters.json']

/** The registry as the prototype shows it: acme-lab only (so / opens its cluster view). */
export function fixtureClusters() {
  const home = cluList.data.find((c) => c.id === 'acme-lab')
  return give({ ...cluList, data: [{ ...home, writes: false, writes_reason: 'Prototype: example data, nothing to change' }], attention: ['acme-lab'], order: ['acme-lab'] })
}

/** GEN-01: the shipped example deployment's policy (deploy/examples/site.json). */
export const fixtureSite = () => give({ ...exampleSite, source_url: null, default_cluster: 'acme-lab' })

export const FIXTURE_LABEL = 'Example data of the acme-lab cluster, 2026-10-05'

/** @type {FleetReader & import('./types').HardwareReader} */
export const fixturesAdapter = {
  getClusterResources: () => give(file('cluster_resources')),
  getClusterStatus: () => give(file('cluster_status')),
  getHaStatus: () => give(file('ha_status')),
  getHaRules: () => give(file('ha_rules')),
  getNodes: () =>
    give(
      file('cluster_resources')
        .filter((r) => r.type === 'node')
        .map((r) => ({ node: r.node, status: r.status, cpu: r.cpu, maxcpu: r.maxcpu, mem: r.mem, maxmem: r.maxmem, uptime: r.uptime }))
        .sort((a, b) => a.node.localeCompare(b.node)),
    ),
  getStorageConfig: () => give(file('storage_cfg')),
  getStorage: (node) => give(file(`storage_${node}`) ?? []),
  getVm: (node, vmid) => {
    const ct = ctPage(node, vmid)  // LXC-01
    if (ct) return give(ct)
    const config = file(`vm${vmid}_config`)
    const status = file(`vm${vmid}_status`)
    if (!config || !status) return Promise.resolve(null)
    // As overvisor-api (VM-01 review L1): never a cloud-init password value, only whether one is set.
    const { cipassword, ...rest } = config
    return give({ config: cipassword ? { ...rest, cipassword_set: true } : rest, status, snapshots: file(`vm${vmid}_snapshots`) ?? [] })
  },
  // Hour series: the 10:00 example data when it has the guest (all running guests), else the 08:00 file.
  getClusterOverview: async () => {
    const o = cluFile('overview-acme-lab')
    return give({ ...o.data, at: o.fetched_at, stale: false, cluster: o.cluster, writes: false, writes_reason: 'Prototype: example data, nothing to change' })
  },
  // BKP-01: what the API answers for the example cluster's backups and jobs
  getClusterBackups: async () => {
    const b = cluFile('backups-acme-lab')
    return give({ ...b.data, at: b.fetched_at, stale: false })
  },
  // FW-01: what the API answers for the example cluster's firewall (written by scripts/fixtures/firewall.py)
  getFirewall: async () => give({ ...cluFile('firewall-acme-lab').firewall, at: null, stale: false }),
  getFirewallGuests: async () => give({ ...cluFile('firewall-acme-lab').guests, at: null, stale: false }),
  getFirewallObjects: async () => give({ ...cluFile('firewall-acme-lab').objects, at: null, stale: false }),
  getFirewallDoors: async () => give({ ...cluFile('firewall-acme-lab').doors, at: null, stale: false }),
  getFirewallWatch: async () => give({ watch: null, at: null, stale: false }),
  getFirewallChoices: async () => { throw new Error('The example data has no list of what a rule may name') },
  getVmFirewall: async (node, vmid) => give({ ...cluFile('firewall-acme-lab').vms[vmid], at: null, stale: false }),
  getVmFirewallChoices: async () => { throw new Error('The example data has no list of what a rule may name') },
  // NET-01: what the API answers for the example cluster's networks (written by scripts/fixtures/network.py)
  getNetwork: async () => give({ ...cluFile('network-acme-lab'), at: null, stale: false }),
  getNetworkStaged: async () => { throw new Error('The example data has no staged change to read again') },
  getNetworkWatch: async () => give({ watch: null, at: null, stale: false }),
  // What the API answers for the updates of the example cluster's nodes (written by api/tests/test_updates.py)
  getNodeUpdates: async () => {
    const u = cluFile('updates-acme-lab')
    return give({ ...u.data, at: u.fetched_at, stale: false })
  },
  // SDN-01: what the API answers for the example cluster's SDN (written by scripts/fixtures/sdn.py)
  getSdn: async () => give({ ...cluFile('sdn-acme-lab').sdn, at: null, stale: false }),
  getSdnStaged: async () => { throw new Error('The example data has no staged change to read again') },
  getSdnDryRun: async (node) => {
    const d = cluFile('sdn-acme-lab').dry_run[node]
    if (!d) throw new Error('The node did not answer')
    return give({ ...d, at: null, stale: false })
  },
  // BKP-03: an invented backup server for the example cluster's backups
  getBackupCopies: async () => {
    const b = cluFile('backups-acme-lab')
    return give({ ...demoCopies(b.data, b.fetched_at), at: b.fetched_at, stale: false })
  },
  // TIER-01: invented (fixtures/clu-01-synthetic/held-acme-lab.json): as if tierguard had held two tier-3 guests
  getTiersHeld: async () => give(cluFile('held-acme-lab')?.data ?? []),
  getClusterRrd: async (timeframe) => give(cluFile(`rrd-acme-lab-${timeframe}`)?.data ?? { cluster: [], nodes: {} }),
  getVmRrd: async (node, vmid, timeframe) => {
    if (timeframe !== 'hour') return null
    const c = await loadCapture()
    return give(c.guests?.[vmid]?.rrd_hour ?? file(`vm${vmid}_rrd_hour`) ?? null)
  },
  getLiveMetrics: async () => {
    const c = await loadCapture()
    return give({ at: liveAtOf(c), label: '10:00 UTC example data', resources: c.cluster_resources ?? [], guests: c.guests ?? {}, nodes: c.nodes ?? {} })
  },
  // VM-01: the example data has the bridges and storages; it has no CPU models, machine types, mappings, ISO lists or
  // pending changes, and nothing can be changed in this build anyway, so those lists are empty.
  getCpuModels: () => Promise.resolve([]),
  getCpuFlags: () => Promise.resolve([]),
  getMachines: () => Promise.resolve([]),
  getBridges: (node) => give((file(`network_${node}`) ?? []).filter((i) => i.type === 'bridge' || i.type === 'OVSBridge')
    .map((i) => ({ iface: i.iface, type: i.type, active: i.active, bridge_vlan_aware: i.bridge_vlan_aware, bridge_vids: i.bridge_vids }))),
  getMappings: () => Promise.resolve([]),
  getStorageFor: (node, content) => give((file(`storage_${node}`) ?? []).filter((s) => String(s.content ?? '').split(',').includes(content))),
  getIsos: () => Promise.resolve([]),
  getPending: (node, vmid) => give(ctPending(node, vmid)),
  // UI-02: the example data have no guest-agent answers (the UI falls back to the cloud-init address, and says so).
  // LXC-01: a container's addresses do not come from an agent; the example data have them.
  getVmIps: (node, vmid) => give(ctIps(node, vmid)),
  getIps: () => give({ rows: ctIpRows(), at: null }),
}
