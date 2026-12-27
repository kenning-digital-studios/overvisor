// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// JSDoc types for the data layer. Every adapter (fixtures, pve, pdm) implements FleetReader; src/data/ops.js is the
// write client (ACT-01). Read shapes are the Proxmox /api2/json `data` payloads, unchanged.

/**
 * @typedef {{ id: string, type: 'qemu'|'lxc'|'node'|'storage'|'network'|string, node?: string, name?: string,
 *   vmid?: number, status?: string, tags?: string, hastate?: string, template?: number, cpu?: number, maxcpu?: number,
 *   mem?: number, maxmem?: number, disk?: number, maxdisk?: number, uptime?: number, storage?: string, shared?: number }} ClusterResource
 * @typedef {{ id: string, type: 'cluster'|'node', name: string, online?: number, nodes?: number, quorate?: number, ip?: string }} ClusterStatusEntry
 * @typedef {{ rule: string, type: 'node-affinity'|'resource-affinity', resources: string, nodes?: string,
 *   affinity?: 'positive'|'negative', strict?: number, disable?: number, comment?: string }} HaRule
 * @typedef {{ storage: string, type: string, content: string, shared?: number, nodes?: string, disable?: number }} StorageConfig
 * @typedef {{ storage: string, type: string, content: string, shared: number, active: number, enabled: number,
 *   used: number, total: number, avail: number, used_fraction?: number }} NodeStorage
 * @typedef {{ node: string, status: string, cpu: number, maxcpu: number, mem: number, maxmem: number, uptime: number }} NodeSummary
 * @typedef {{ config: Record<string, any>, status: Record<string, any>, snapshots: Array<Record<string, any>>|null, unanswered?: string[],
 *   held_by?: { type: string, upid: string, user: string, starttime: number } }} VmDetail
 * @typedef {{ time: number, cpu: number, maxcpu: number, mem: number, maxmem: number, diskread: number,
 *   diskwrite: number, netin: number, netout: number }} RrdPoint
 * @typedef {'hour'|'day'|'week'} RrdTimeframe
 * @typedef {{ id: string, name: string, type: 'pve'|'pbs' }} PdmRemote
 * @typedef {{ at: number|null, label: string, resources: ClusterResource[], guests: Record<string, { name: string, node: string, type: string, status: Record<string, any>, rrd_hour: RrdPoint[] }>, nodes: Record<string, { status: Record<string, any>, rrd_hour: RrdPoint[] }> }} LiveMetrics
 */

/**
 * @typedef {object} FleetReader
 * @property {() => Promise<ClusterResource[]>} getClusterResources
 * @property {() => Promise<ClusterStatusEntry[]>} getClusterStatus
 * @property {() => Promise<Array<Record<string, any>>>} getHaStatus
 * @property {() => Promise<HaRule[]>} getHaRules
 * @property {() => Promise<NodeSummary[]>} getNodes
 * @property {() => Promise<StorageConfig[]>} getStorageConfig
 * @property {(node: string) => Promise<NodeStorage[]>} getStorage
 * @property {(node: string, vmid: number) => Promise<VmDetail|null>} getVm  null: guest exists but its config/status is not available
 * @property {(node: string, vmid: number, timeframe: RrdTimeframe) => Promise<RrdPoint[]|null>} getVmRrd  null: not available
 * @property {() => Promise<PdmRemote[]>} getRemotes
 * @property {() => Promise<LiveMetrics>} getLiveMetrics  status and 1-hour RRD per running guest (by VMID) and per node
 */

/**
 * Writes (ACT-01): overvisor-api's answers.
 * @typedef {'viewer'|'admin'} Role
 * @typedef {{ user: string|null, name: string, roles: Role[], writes: boolean, writes_reason?: string,
 *   groups_claim?: 'present'|'missing'|'overage', email_claim?: string, sign_out?: string, no_role?: string }} Me  GET /api/v1/me
 * @typedef {{ upid: string, node: string }} TaskStarted  202 from every route that starts a Proxmox task
 * @typedef {{ upid: string, node: string, type: string, id?: string, user?: string, starttime?: number,
 *   endtime?: number, status?: string, exitstatus?: string, overvisor: boolean, by?: string }} Task
 *   GET /api/v1/tasks rows (status: Proxmox's exit status once ended, absent while running) and
 *   GET /api/v1/tasks/{node}/{upid} (status 'running'|'stopped', exitstatus once stopped)
 * @typedef {'start'|'shutdown'|'reboot'|'stop'|'reset'|'suspend'|'resume'} PowerAction
 */

/**
 * VM-01: hardware.
 * @typedef {{ bus: 'scsi'|'virtio'|'sata'|'ide', storage: string, size_gb: number, format?: string, cache?: string,
 *   discard?: string, iothread?: boolean, ssd?: boolean, backup?: boolean }} NewDisk
 * @typedef {{ changes?: Record<string, any>, delete?: string[], add_disks?: NewDisk[], digest: string, confirm?: string }} HardwareBody
 *   PUT /api/v1/vms/{node}/{vmid}/hardware (values are structured; see api/app/hardware.py)
 * @typedef {{ upid?: string, node?: string, ok?: boolean, added: Record<string, string> }} HardwareAnswer
 * @typedef {{ key: string, value?: string, pending?: string, delete?: number, set?: boolean, pending_set?: boolean }} PendingRow
 *   GET /api/v1/vms/{node}/{vmid}/pending (write-only keys: only `set` / `pending_set`)
 * @typedef {{ name: string, vendor?: string, custom?: boolean, abstract?: boolean }} CpuModel
 * @typedef {{ name: string, description?: string }} CpuFlag
 * @typedef {{ id: string, type: string, version: string }} MachineType
 * @typedef {{ iface: string, type: string, active?: number, bridge_vlan_aware?: number, bridge_vids?: string, comments?: string }} Bridge
 * @typedef {{ id: string, description?: string, map: string[], checks?: any[], 'live-migration-capable'?: number }} HwMapping
 * @typedef {{ volid: string, size?: number, ctime?: number, format?: string }} IsoVolume
 *
 * @typedef {object} HardwareReader  the choice lists (read token; viewers too)
 * @property {(node: string) => Promise<CpuModel[]>} getCpuModels
 * @property {(node: string) => Promise<CpuFlag[]>} getCpuFlags
 * @property {(node: string) => Promise<MachineType[]>} getMachines
 * @property {(node: string) => Promise<Bridge[]>} getBridges
 * @property {(kind: 'pci'|'usb', node?: string) => Promise<HwMapping[]>} getMappings
 * @property {(node: string, content: string) => Promise<NodeStorage[]>} getStorageFor
 * @property {(node: string, storage: string) => Promise<IsoVolume[]>} getIsos
 * @property {(node: string, vmid: number) => Promise<{ rows: PendingRow[], digest: string|null }>} getPending  `digest`: of the container's config that the rows belong to; null for a VM, or when Proxmox gave none
 */

export {}
