// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01 phase 2: the values of the SDN dialogs: from what the page has read into a form, and from the form into the closed shapes that the API takes
// (api/README.md, "Changing SDN"). The dialog, the answers and the words are those of the nodes' networks (netforms.js). The API decides; what is refused here is only what the page cannot tell or what
// cannot be a value.
import { facts, saidOf } from './netforms'
import { FIELDS, fieldLabel, zoneTypeText } from './sdn'

/** @typedef {import('./sdn').Kind} Kind */
/** @typedef {{ op: 'create'|'change'|'delete', kind: Kind, id?: string, vnet?: string }} Target  id: the name of a zone or VNet, the network of a subnet; vnet: of a subnet */

export const KINDS = { zone: 'zone', vnet: 'VNet', subnet: 'subnet' }
export const TYPES = ['simple', 'vlan', 'qinq', 'vxlan']
export const PROTOCOLS = ['802.1q', '802.1ad']
const ZONE = { simple: [], vlan: ['bridge'], qinq: ['bridge', 'tag', 'vlan_protocol'], vxlan: ['peers'] }
/** The keys that are sent, of each kind. @param {Kind} kind @param {string} [type] of a zone */
export const keysOf = (kind, type) => ({ zone: [...(ZONE[type] ?? []), 'nodes', 'mtu'], vnet: ['zone', 'tag', 'alias', 'vlanaware', 'isolate_ports'], subnet: ['cidr', 'gateway', 'snat'] }[kind])
const TAGS = { vlan: 4094, qinq: 4094, vxlan: 16777215 } // the largest tag of a VNet, by the type of its zone; none in a simple one
const UNKNOWN = 'unknown'

const LABELS = Object.fromEntries(['zone', 'vnet', 'subnet'].map((k) => [k, { ...(k === 'subnet' ? { vnet: 'VNet', cidr: 'Network' } : {}), ...Object.fromEntries(FIELDS[k].map((f) => [f, fieldLabel(k, f)])) }]))
/** @param {Kind} kind @param {string} f */
export const labelOf = (kind, f) => (f === 'id' ? 'Name' : Object.hasOwn(LABELS[kind], f) ? LABELS[kind][f] : f)

// ---- what is there ----

/** The values once all is applied; a setting that is taken away is not in it. @param {any} o @param {Kind} kind */
export function later(o, kind) {
  const all = { ...(o.state === 'new' ? {} : o.running), ...(o.pending ?? {}) }
  if (kind === 'zone') all.type ??= o.type
  return Object.fromEntries(Object.entries(all).filter(([, v]) => v !== null && v !== undefined))
}
const gone = (o) => o.state === 'deleted'
/** The type of a zone that a VNet is in, or null: not known. */
const typeOf = (d, name) => { const z = d.zones?.filter((x) => x.zone === name) ?? []; return z.length === 1 ? later(z[0], 'zone').type : null }
/** The zones that a new VNet can be in. */
export const zonesFor = (d) => (d.zones ?? []).filter((z) => !gone(z) && TYPES.includes(typeOf(d, z.zone))).map((z) => z.zone)
/** The VNets that a new subnet can be on. */
export const vnetsFor = (d) => (d.vnets ?? []).filter((v) => !gone(v) && TYPES.includes(typeOf(d, later(v, 'vnet').zone))).map((v) => v.vnet)
/** Has a VNet of this zone a tag? @param {any} d @param {string} zone */
export const tagged = (d, zone) => Object.hasOwn(TAGS, typeOf(d, zone) ?? '')
/** May a subnet of this VNet have SNAT? @param {any} d @param {string|null|undefined} name */
export const natted = (d, name) => { const v = d.vnets?.find((x) => x.vnet === name); return !!v && typeOf(d, later(v, 'vnet').zone) === 'simple' }

/** @param {any} d @param {Target} t @returns {{ list: any[]|null, found: any[] }} */
function find(d, t) {
  const list = t.kind === 'zone' ? d?.zones : t.kind === 'vnet' ? d?.vnets : d?.vnets?.find((v) => v.vnet === t.vnet)?.subnets
  return { list: list ?? null, found: (list ?? []).filter((o) => (t.kind === 'subnet' ? o.cidr : o[t.kind]) === t.id) }
}

/** Why the form cannot hold what this object has. Settings without a field are no reason: they are not sent and stay. Null: it can. @param {any} d @param {any} o @param {Kind} kind */
export function notRepresented(d, o, kind) {
  if (![null, 'new', 'changed'].includes(o.state)) return gone(o) ? 'it is deleted, not applied' : 'what waits for it is not known'
  const v = later(o, kind)
  const bad = (f) => `its value of ${labelOf(kind, f)} is not known`
  if (kind === 'zone' && !TYPES.includes(v.type)) return v.type && v.type !== UNKNOWN ? `${zoneTypeText(v.type)} zones are read only here` : bad('type')
  if (kind === 'subnet') return typeof o.cidr !== 'string' || o.cidr === UNKNOWN ? 'its network is not known' : v.gateway !== undefined && !isAddress(v.gateway) ? bad('gateway') : ![undefined, true, false].includes(v.snat) ? bad('snat') : null
  const whole = (f) => v[f] === undefined || Number.isInteger(v[f])
  if (kind === 'vnet') {
    if (typeof v.zone !== 'string' || v.zone === UNKNOWN) return bad('zone')
    const type = typeOf(d, v.zone)
    if (!TYPES.includes(type)) return type ? `${zoneTypeText(type)} zones are read only here` : `its zone ${v.zone} is not known`
    if (!whole('tag') || (tagged(d, v.zone) ? v.tag === undefined : v.tag !== undefined)) return bad('tag')
    return ![undefined, true, false].includes(v.vlanaware) ? bad('vlanaware') : ![undefined, true, false].includes(v.isolate_ports) ? bad('isolate_ports') : v.alias !== undefined && typeof v.alias !== 'string' ? bad('alias') : null
  }
  const names = (f) => v[f] === undefined || (Array.isArray(v[f]) && v[f].length > 0 && v[f].every((x) => typeof x === 'string'))
  if (!names('nodes')) return bad('nodes') // "all nodes" must never be what is sent for something that was not understood
  if (!whole('mtu')) return bad('mtu')
  if (ZONE[v.type].includes('bridge') && (typeof v.bridge !== 'string' || v.bridge === UNKNOWN)) return bad('bridge')
  if (v.type === 'qinq' && (!Number.isInteger(v.tag) || ![undefined, ...PROTOCOLS].includes(v.vlan_protocol))) return bad(Number.isInteger(v.tag) ? 'vlan_protocol' : 'tag')
  return v.type === 'vxlan' && (!names('peers') || !v.peers) ? bad('peers') : null
}

/** Why an object cannot be edited or deleted; null: it can, as far as the page knows. */
export function editOf(d, o, kind) {
  const { why, deleteWhy } = saidOf(o.edit)
  const no = notRepresented(d, o, kind)
  return { why: why ?? (no && `Read only: ${no}.`), deleteWhy: deleteWhy ?? (gone(o) ? 'It is deleted already, not applied.' : null) }
}

const PASSING = ['node_offline', 'no_quorum', 'partial', 'busy', 'locked']
/** Why nothing can be changed now, when that will pass; null: nothing keeps it, or changing SDN is not set up here. What waits can still be looked at and thrown away meanwhile. @param {any} d */
export function passingWhy(d) {
  const e = d.edit
  return e?.can !== false || !e.digest || !PASSING.includes(e.code) ? null : e.code === 'locked' ? 'Overvisor still holds Proxmox\'s lock on SDN' : e.why
}
/** Can SDN be applied from Proxmox only? That is so where changing it is not set up here, and not when something could not be read once. @param {any} d */
export const appliedElsewhere = (d) => !d.edit || (d.edit.can !== true && ['off', 'writes_not_configured', 'no_own_token'].includes(d.edit.code))

// ---- the form ----

/** The form of an object, or of a new one. `limited`: only on the nodes that are ticked. @param {Kind} kind @param {any} [v] from `later` */
export function formOf(kind, v = {}) {
  const text = (x) => (x == null ? '' : String(x))
  if (kind === 'zone') return { type: v.type ?? 'simple', bridge: text(v.bridge), tag: text(v.tag), vlan_protocol: text(v.vlan_protocol), peers: (v.peers ?? []).join(', '), limited: !!v.nodes, nodes: [...(v.nodes ?? [])], mtu: text(v.mtu) }
  if (kind === 'vnet') return { zone: text(v.zone), tag: text(v.tag), alias: text(v.alias), vlanaware: v.vlanaware === true, isolate_ports: v.isolate_ports === true }
  return { cidr: text(v.cidr), gateway: text(v.gateway), snat: v.snat === true }
}
const text = (v) => v.trim() || null
const number = (v) => (/^\d{1,8}$/.test(v.trim()) ? Number(v) : null)
const split = (v) => v.split(/[\s,;]+/).filter(Boolean)
/** What is sent: every key of the shape, always. @param {any} d @param {Kind} kind @param {any} f */
export function valuesOf(d, kind, f) {
  const all = kind === 'zone' ? { bridge: text(f.bridge), tag: number(f.tag), vlan_protocol: text(f.vlan_protocol), peers: split(f.peers), nodes: f.limited ? f.nodes : null, mtu: number(f.mtu) }
    : kind === 'vnet' ? { zone: f.zone, tag: tagged(d, f.zone) ? number(f.tag) : null, alias: text(f.alias), vlanaware: f.vlanaware, isolate_ports: f.isolate_ports }
      : { cidr: text(f.cidr), gateway: text(f.gateway), snat: f.snat }
  return Object.fromEntries(keysOf(kind, f.type).map((k) => [k, all[k]]))
}

const NAME = /^[a-zA-Z][a-zA-Z0-9]{1,7}$/
const ALIAS = /^[A-Za-z0-9_ ()*+,\-./:;<=>?@[\]^]*$/
const V4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const isAddress = (a) => typeof a === 'string' && (V4.test(a) || (a.includes(':') && /^[0-9a-fA-F:.]{2,45}$/.test(a)))
const isNetwork = (c) => { const [a, p, ...more] = c.split('/'); return !more.length && isAddress(a) && /^\d{1,3}$/.test(p ?? '') && Number(p) <= (a.includes(':') ? 128 : 32) }
/** @returns {{ missing: string|null, errors: Record<string, string> }} what no answer is needed for. @param {any} d @param {Kind} kind @param {any} f @param {boolean} create */
export function problems(d, kind, f, create) {
  const errors = {}
  let missing = null
  const need = (t) => { missing ??= t }
  const range = (k, from, to, say) => { if (!f[k].trim()) { if (say) need(say) } else if (!(number(f[k]) >= from && number(f[k]) <= to)) errors[k] = `a number from ${from} to ${to}` }
  if (create && kind !== 'subnet') {
    if (!f.id) need('Enter a name.')
    else if (!NAME.test(f.id)) errors.id = '2 to 8 letters and numbers, a letter first'
  }
  if (kind === 'zone') {
    if (ZONE[f.type].includes('bridge') && !f.bridge.trim()) need('Enter the bridge.')
    if (f.type === 'qinq') range('tag', 2, 4094, 'Enter the zone\'s VLAN.')
    if (f.type === 'vxlan') {
      const peers = split(f.peers)
      if (peers.some((p) => !isAddress(p))) errors.peers = 'addresses with a comma between them'
      else if (peers.length < 2) need('Enter at least two peers.')
    }
    if (f.limited && !f.nodes.length) need('Choose at least one node, or all nodes.')
    range('mtu', 1280, 65520)
  }
  if (kind === 'vnet') {
    if (!f.zone) need('Choose a zone.')
    else if (tagged(d, f.zone)) range('tag', 1, TAGS[typeOf(d, f.zone)], 'Enter the tag.')
    if (!ALIAS.test(f.alias.trim())) errors.alias = 'letters without accents, numbers, spaces and ()*+,-./:;<=>?@[]^_'
    else if ([...f.alias.trim()].length > 256) errors.alias = 'at most 256 characters'
  }
  if (kind === 'subnet') {
    if (create && !f.vnet) need('Choose a VNet.')
    if (!f.cidr.trim()) need('Enter the network.')
    else if (create && !isNetwork(f.cidr.trim())) errors.cidr = 'a network with its prefix, like 10.20.60.0/24'
    if (f.gateway.trim() && !isAddress(f.gateway.trim())) errors.gateway = 'an address, like 10.20.60.1'
    if (f.snat && !f.gateway.trim()) errors.snat = 'only with a gateway'
    else if (f.snat && !natted(d, f.vnet)) errors.snat = 'only in a simple zone'
  }
  return { missing, errors }
}

/** The request behind a dialog, on what the page has read last, with the person's edits on its values (WriteDialog.jsx, Plan). @param {Target} t @param {any} d the answer of GET /network/sdn @param {any} edits */
export function planOf(t, d, edits = {}) {
  const { kind, op } = t
  const { list, found } = find(d, t)
  const o = found[0]
  const no = !d?.edit?.digest ? 'Overvisor did not say whether SDN can be changed.' : d.zones === null || d.vnets === null ? 'The zones and VNets could not be read.' : op === 'create' ? null
    : !list || !o ? `${t.id} is not there any more.` : found.length > 1 ? `${t.id} is listed more than once.` : op === 'delete' ? (gone(o) ? `${t.id} is deleted already, not applied.` : null)
      : kind === 'subnet' && typeof o.id !== 'string' ? `Overvisor did not say what ${t.id} is called in Proxmox.` : notRepresented(d, o, kind) ? `${t.id} cannot be changed here: ${notRepresented(d, o, kind)}.` : null
  if (no) return { gone: no, form: null, missing: null, errors: {}, body: null, check: null, name: t.id ?? null, before: {}, after: {} }
  const digest = d.edit.digest
  const own = kind === 'subnet' ? o?.id : t.id // the name in the path; of a new subnet the API makes it
  const start = formOf(kind, o ? { ...later(o, kind), ...(kind === 'subnet' ? { cidr: o.cidr } : {}) } : {})
  const known = o && !notRepresented(d, o, kind)
  const before = known ? valuesOf(d, kind, start) : {}
  if (op === 'delete') {
    const no = kind === 'subnet' && typeof own !== 'string' ? `Overvisor did not say what ${t.id} is called in Proxmox.` : null
    return { gone: no, form: null, missing: null, errors: {}, name: t.id, body: { digest }, at: { id: own, vnet: t.vnet }, check: no ? null : { digest, op, kind, id: own, ...(kind === 'subnet' ? { vnet: t.vnet } : {}) }, before, after: {} }
  }
  const form = { ...start, ...(op === 'create' ? { id: '' } : {}), ...(kind === 'subnet' ? { vnet: t.vnet ?? '' } : {}), ...edits }
  const p = problems(d, kind, form, op === 'create')
  const values = valuesOf(d, kind, form)
  const id = op === 'change' ? own : kind === 'subnet' ? null : form.id
  const named = { ...(id ? { id } : {}), ...(op === 'create' && kind === 'zone' ? { type: form.type } : {}) }
  const same = op === 'change' && JSON.stringify(before) === JSON.stringify(values)
  return { gone: null, form, missing: p.missing ?? (same ? 'Nothing is changed.' : null), errors: p.errors, name: kind === 'subnet' ? values.cidr : id, before, after: values, at: { id, vnet: form.vnet },
    body: op === 'create' ? { digest, ...named, values } : { digest, values }, check: { digest, op, kind, ...named, ...(kind === 'subnet' ? { vnet: form.vnet } : {}), values } }
}

// ---- before and after ----

/** Before and after, a row per value; the network of a subnet is its name and no value. That a zone runs on every node is said, for a dash would hide it, and its type is named as in the table. @param {Kind} kind @param {any} before @param {any} after */
export function factsOf(kind, before, after) {
  const said = (v) => (v && kind === 'zone' ? { ...v, ...(v.nodes === null ? { nodes: 'all nodes' } : {}), ...(typeof v.type === 'string' ? { type: zoneTypeText(v.type) } : {}) } : v)
  return facts(said(before), said(after), LABELS[kind]).filter((r) => r.key !== 'cidr')
}
/** The settings that the API names as not sent, by Proxmox's names, in words. @param {any} keeps */
export const keepsText = (kind, keeps) => (Array.isArray(keeps) && keeps.length ? keeps.map(String).map((k) => { const f = k.replaceAll('-', '_'); return Object.hasOwn(LABELS[kind], f) ? LABELS[kind][f] : k }).join(', ') : null)

// ---- what is staged ----

const STATES = { new: 'New', changed: 'Changed', deleted: 'Deleted' }
/** An object of GET /network/sdn/staged as a row. */
export function stagedRow(o) {
  const kind = Object.hasOwn(KINDS, o.kind) ? o.kind : null
  return { key: [o.kind, o.vnet, o.id].filter(Boolean).join('/'), kind: kind ? KINDS[kind][0].toUpperCase() + KINDS[kind].slice(1) : String(o.kind), id: kind === 'subnet' ? o.after?.cidr ?? o.before?.cidr ?? o.id : o.id,
    of: kind === 'subnet' && o.vnet ? `of VNet ${o.vnet}` : null, // the same network can be in two zones
    status: { tone: STATES[o.state] ? 'warn' : 'unknown', label: STATES[o.state] ?? 'Unknown' }, facts: kind ? factsOf(kind, o.before, o.after) : facts(o.before, o.after, {}),
    also: kind ? keepsText(kind, o.also) : null } // waits too, and has no field here
}
/** What an apply writes on a node and Proxmox's dry run leaves out: subnets that wait. */
export const beside = (n) => (Array.isArray(n?.not_shown) ? n.not_shown.filter((t) => typeof t === 'string' && t) : [])
/** Would an apply change this node? `null` where the answer does not say it for sure, or its dry run was not read. @param {any} n @returns {boolean|null} */
export function changesOf(n) {
  const something = (typeof n?.interfaces === 'string' && n.interfaces !== '') || beside(n).length > 0
  return n?.read !== true ? null : n.changes === true && something ? true : n.changes === false && !something ? false : null
}
/** Does something wait that this page does not show in full? Then it is not thrown away here either. @param {any} d */
export const othersWait = (d) => d.other_pending.some((o) => o.count > 0) || (d.zones ?? []).some((z) => z.state !== null && !TYPES.includes(z.type)) || (d.vnets ?? []).some((v) => (v.state !== null || (v.subnets ?? []).some((s) => s.state !== null)) && [v.running?.zone, later(v, 'vnet').zone].some((n) => n && !TYPES.includes(typeOf(d, n))))
/** Why nothing can be applied although the API refuses nothing: the page has not got all that the dialog must show. @param {any} s @param {any} d */
export function notShown(s, d) {
  if (!Array.isArray(s.objects) || !s.objects.length) return 'Overvisor did not say what waits.'
  const nodes = Array.isArray(s.nodes) ? s.nodes : []
  const unread = [...new Set([...d.nodes.map((n) => n.node).filter((n) => !nodes.some((x) => x.node === n)), ...nodes.filter((n) => changesOf(n) === null).map((n) => n.node)])]
  if (unread.length || !nodes.length) return `The dry run could not be read${unread.length ? `: ${unread.join(', ')}` : ''}.`
  const steps = (node) => Array.isArray(s.recovery) && s.recovery.some((r) => r.node === node && Array.isArray(r.steps) && r.steps.length)
  const without = nodes.filter((n) => changesOf(n) && !steps(n.node)).map((n) => n.node)
  return without.length ? `Overvisor sent no recovery steps for ${without.join(', ')}.` : null
}
