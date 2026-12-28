// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01: the words of Network, SDN. overvisor-api (api/app/sdnstate.py) says what runs and what waits; this module turns that into words, statuses
// ({ tone, label, why }, as in firewall.js) and counts. `asItem` gives an object the form of an interface of network.js, so that `sides` there stays the only place
// that reads the two values, and a waiting one never stands where the running one belongs.
import { plural } from './firewall'

/** @typedef {import('./firewall').Status} Status */
/** @typedef {'zone'|'vnet'|'subnet'} Kind */

const UNKNOWN = 'unknown'  // what the API answers for a value that makes no sense
const LABELS = {
  zone: { type: 'Type', bridge: 'Bridge', tag: 'Tag', vlan_protocol: 'VLAN protocol', peers: 'Peers', controller: 'Controller', vrf_vxlan: 'VRF VXLAN', exitnodes: 'Exit nodes', mtu: 'MTU', nodes: 'Nodes',
    ipam: 'IPAM', dns: 'DNS', reversedns: 'Reverse DNS', dnszone: 'DNS zone', dhcp: 'DHCP', other: 'Other settings' },
  vnet: { zone: 'Zone', alias: 'Alias', tag: 'Tag', vlanaware: 'VLAN-aware', isolate_ports: 'Isolated ports', other: 'Other settings' },
  subnet: { gateway: 'Gateway', snat: 'SNAT', dhcp_range: 'DHCP range', dnszoneprefix: 'DNS prefix', other: 'Other settings' },
}
export const FIELDS = Object.fromEntries(Object.entries(LABELS).map(([k, v]) => [k, Object.keys(v)]))
export const fieldLabel = (kind, f) => LABELS[kind][f]

const TYPES = { simple: 'Simple', vlan: 'VLAN', qinq: 'QinQ', vxlan: 'VXLAN', evpn: 'EVPN', faucet: 'Faucet', unknown: 'Unknown' }
export const zoneTypeText = (t) => (Object.hasOwn(TYPES, t) ? TYPES[t] : String(t))

const word = (kind, f, v) => (v === true ? 'yes' : v === false ? 'no' : v == null ? (kind === 'zone' && f === 'nodes' ? 'all nodes' : null) : kind === 'zone' && f === 'type' ? zoneTypeText(v) : v)
const has = (o, f) => !!o && Object.hasOwn(o, f)
/** Does this field wait? Settings that Overvisor does not know come in two lists: those that will be set, and those that will be taken away. */
const waitsFor = (o, f) => has(o.pending, f) || (f === 'other' && has(o.pending, 'other_removed'))
const waitingValue = (o, f) => {
  if (f === 'other') return [...(o.pending.other ?? []), ...(o.pending.other_removed ?? []).map((n) => `${n} taken away`)]
  // the API cuts secrets out of an alias, on both sides
  return f === 'alias' && o.running?.alias && o.pending.alias === o.running.alias ? 'changed, content hidden' : o.pending[f]
}

/** What `staged` is in network.js. @param {string|null} state */
export const stateOf = (state) => (state === null ? null : state === 'new' ? 'new' : state === 'deleted' ? 'removed' : 'changed')

/** An object in the form that `sides` of network.js reads. @param {any} o @param {Kind} kind */
export function asItem(o, kind) {
  const staged = stateOf(o.state)
  const item = { staged, running: staged === 'changed' ? {} : null }
  for (const f of FIELDS[kind]) {
    const waits = waitsFor(o, f)
    const now = f === 'type' ? o.type : o.running?.[f] // the type stands beside `running`; of a zone that is new it is the one that waits
    item[f] = word(kind, f, waits ? waitingValue(o, f) : staged === 'new' && f !== 'type' ? null : now)
    if (staged === 'changed' && waits) item.running[f] = word(kind, f, now)
  }
  return item
}
/** Is the setting there, on one side or the other? @param {any} item from `asItem` */
export const isSaid = (item, f) => item[f] !== null || (item.running?.[f] ?? null) !== null || has(item.running, f)
/** The settings of an object that are set, or were. The type is always there and has its own place. @param {any} o @param {Kind} kind */
export const setFields = (o, kind) => FIELDS[kind].filter((f) => f !== 'type' && (has(o.running, f) || waitsFor(o, f)))

// ---- what waits ----

const WAITS = { new: 'New, not applied', changed: 'Changed, not applied', deleted: 'Deleted, not applied' }
const waitingSubnets = (v) => (v.subnets ?? []).filter((s) => s.state !== null).length
/** @param {any} o @param {Kind} kind @returns {Status|null} */
export function waitingStatus(o, kind) {
  const n = kind === 'vnet' ? waitingSubnets(o) : 0
  const subnets = n ? plural(n, 'subnet') : null
  if (o.state === null) return subnets && { tone: 'warn', label: `${subnets}, not applied`, why: [] }
  const fields = FIELDS[kind].filter((f) => waitsFor(o, f)).map((f) => fieldLabel(kind, f))
  const why = o.state === 'new' || o.state === 'deleted' ? [] : [fields.join(', ') || 'what changes is not known']
  return { tone: WAITS[o.state] ? 'warn' : 'unknown', label: WAITS[o.state] ?? 'Unknown', why: [...why, ...(subnets ? [subnets] : [])] }
}

const OTHERS = { controllers: ['controller'], fabrics: ['fabric object'], 'route-maps': ['route map entry', 'route map entries'], 'prefix-lists': ['prefix list'] }
/** How many objects wait. `unsure`: a part that may have more was not read. */
export function waiting(d) {
  const count = (list) => (list ?? []).filter((o) => o.state !== null).length
  const rows = [[count(d.zones), 'zone'], [count(d.vnets), 'VNet'], [(d.vnets ?? []).reduce((s, v) => s + waitingSubnets(v), 0), 'subnet'],
    ...d.other_pending.map((o) => [o.count, ...(OTHERS[o.kind] ?? [o.kind, o.kind])])].filter(([n]) => n)
  return { count: rows.reduce((s, [n]) => s + n, 0), parts: rows.map(([n, one, many]) => plural(n, one, many)), unsure: d.errors.some((e) => e.scope.startsWith('sdn.') && !e.scope.startsWith('sdn.content')) }
}
/** What an apply takes along: the nodes with a staged change of their own network, and those of which that is not known. */
export function stagedNetworks(d) {
  return { staged: d.staged_nodes, unknown: [...new Set(d.errors.filter((e) => e.scope === 'network' || e.scope === 'node').map((e) => e.node))] }
}
export const mayWait = (d) => { const w = waiting(d); return w.count > 0 || w.unsure }

/** The number of VNets of a zone now and once all is applied, as an item for `sides`. @param {any} z @param {any[]|null} vnets */
export function vnetCount(z, vnets) {
  if (z.vnets === null || !vnets) return { staged: null, vnets: UNKNOWN }
  const later = vnets.filter((v) => v.state !== 'deleted' && (has(v.pending, 'zone') ? v.pending.zone : v.running?.zone) === z.zone).length
  if (z.running === null) return { staged: 'new', vnets: later }
  return later === z.vnets ? { staged: null, vnets: z.vnets } : { staged: 'changed', vnets: later, running: { vnets: z.vnets } }
}

// ---- the state ----

const NOT_RUNNING = { tone: 'none', label: 'Not running', why: [] }
/** "missing vmbr7 on node4, node5": the nodes of one reason together. @param {{ node: string, reason: string|null }[]} rows */
function reasons(rows, without) {
  const by = new Map()
  for (const r of rows) by.set(r.reason ?? without, [...(by.get(r.reason ?? without) ?? []), r.node])
  return [...by].map(([why, nodes]) => `${why} on ${nodes.join(', ')}`)
}
/** @returns {Status} */
export function zoneStatus(z) {
  if (z.running === null) return NOT_RUNNING
  const of = (state) => z.nodes.filter((n) => n.state === state)
  const away = of('offline').map((n) => `${n.node} is offline`)
  const why = [...reasons(of('error'), 'reason not known'), ...reasons(of('unknown'), 'not read'), ...away]
  if (of('error').length) return { tone: 'bad', label: 'Error', why }
  if (of('ok').length && !of('unknown').length) return { tone: 'good', label: 'OK', why }
  return { tone: 'unknown', label: 'Unknown', why: why.length ? why : ['on no known node'] }
}
/** A VNet has no state of its own in Proxmox but for its problems, which are read where its zone has an error. @returns {Status} */
export function vnetStatus(v, zones) {
  if (v.running === null) return NOT_RUNNING
  if (v.problems.length) return { tone: 'bad', label: 'Error', why: reasons(v.problems, 'reason not known') }
  const name = v.running.zone
  const z = zones?.find((x) => x.zone === name)
  const unknown = (why) => ({ tone: 'unknown', label: 'Unknown', why: [why] })
  if (!name) return unknown('its zone is not known')
  if (!z) return unknown(`its zone ${name} is not ${zones ? 'listed' : 'read'}`)
  const s = zoneStatus(z)
  return s.tone === 'bad' ? unknown(`its zone ${name} has an error on ${z.nodes.filter((n) => n.state === 'error').map((n) => n.node).join(', ')}`) : s
}
/** May a guest that was not read have a card on a VNet? A guest is read through its node, and it may have one also where the zone does not run. */
export const guestsUnsure = (d) => d.errors.some((e) => e.scope === 'guest.config' || e.scope === 'node')

/** Does this dry run change nothing? Proxmox can send its head alone, with the name of a file and a time that are others with every read. @param {string|null} text */
export const noDifference = (text) => text === null || text.split('\n').every((l) => !l.trim() || /^(---|\+\+\+)/.test(l))
