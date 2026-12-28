// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01: the words of Network, Nodes. overvisor-api (api/app/netview.py, netcarry.py) decides what runs, what is staged and what an interface carries;
// this module only turns that into words, statuses ({ tone, label, why }, as in firewall.js) and filters.
//
// While something is staged, an interface has the staged values, and `running` has the running value of each field that differs. `sides` is the only
// place that reads the two, so that a staged value never stands where the running one belongs.
import { errorWhy, plural } from './firewall'

/** @typedef {import('./firewall').Status} Status */

const UNKNOWN = 'unknown'  // what the API answers for a running value that the diff does not tell

const FIELD = {
  type: 'Type', autostart: 'Starts with the node', addresses: 'Address', gateway: 'Gateway', gateway6: 'Gateway (IPv6)', mtu: 'MTU', members: 'Members', on: 'Member of', vlan: 'VLAN',
  vlan_aware: 'VLAN-aware', vids: 'VLANs', bond: 'Bond', comment: 'Comment',
}
export const FIELDS = Object.keys(FIELD)
export const fieldLabel = (f) => FIELD[f]

const TYPES = { eth: 'Network card', bridge: 'Bridge', bond: 'Bond', vlan: 'VLAN', alias: 'Alias', vnet: 'SDN VNet', fabric: 'SDN fabric', OVSBridge: 'OVS bridge', OVSBond: 'OVS bond',
  OVSPort: 'OVS port', OVSIntPort: 'OVS internal port', unknown: 'Unknown' }
export const typeText = (t) => (Object.hasOwn(TYPES, t) ? TYPES[t] : String(t))

/**
 * The running and the staged value of a field. `now` is missing for an interface that is only staged, `staged` where the change does not touch the field.
 * @returns {{ now?: any, staged?: any }}
 */
export function sides(i, field) {
  if (i.staged === 'new') return { staged: i[field] }
  const other = i.running && Object.hasOwn(i.running, field)
  if (i.staged === 'removed') return { now: other ? i.running[field] : i[field] }
  return other ? { now: i.running[field], staged: i[field] } : { now: i[field] }
}
const running = (i, field) => { const s = sides(i, field); return Object.hasOwn(s, 'now') ? s.now : null }

const yesNo = (v) => (v === true ? 'yes' : v === false ? 'no' : UNKNOWN)
/** A value in words. Not set and not known are two words. */
export function fieldText(field, v) {
  if (v === UNKNOWN) return UNKNOWN
  if (field === 'type') return typeText(v)
  if (field === 'autostart') return yesNo(v)
  if (Array.isArray(v)) return v.length ? v.join(', ') : 'none'
  if (v == null) return 'not set'
  if (field === 'vlan_aware') return yesNo(v)
  if (field === 'vlan') return `${v.id ?? UNKNOWN}${v.raw_device ? ` on ${v.raw_device}` : ''}`
  if (field === 'bond') return [v.mode ?? UNKNOWN, v.hash, v.primary && `primary ${v.primary}`].filter(Boolean).join(', ')
  return String(v)
}
/** Is there anything to show, or only that it is not set? */
export const isSet = (v) => v != null && !(Array.isArray(v) && !v.length) && v !== false

// ---- what is staged ----

/** The fields that the staged change alters, in words. */
export const changedFields = (i) => (i.staged === 'changed' ? FIELDS.filter((f) => Object.hasOwn(i.running ?? {}, f)).map(fieldLabel) : [])

const STAGED = { new: 'New, not applied', changed: 'Changed, not applied', removed: 'Removed, not applied' }
/** @returns {Status|null} */
export function stagedStatus(i) {
  if (!i.staged) return null
  const fields = changedFields(i)
  const lost = fields.length > 1 && FIELDS.every((f) => !Object.hasOwn(i.running, f) || i.running[f] === UNKNOWN)
  const why = i.staged !== 'changed' ? [] : lost ? ['what changes is not known'] : [fields.join(', ') || 'only in the diff']
  return { tone: 'warn', label: STAGED[i.staged] ?? 'Not applied', why }
}
/** @returns {Status|null} */
export function pendingStatus(p) {
  if (!p) return null
  return { tone: 'warn', label: `Staged, not applied${p.interfaces.length ? `: ${plural(p.interfaces.length, 'interface')}` : ''}`, why: p.complete ? [] : ['the staged change could not be read completely'] }
}

/**
 * Proxmox's diff, line by line. `side`: what a line belongs to. `hidden`: it differs from a line on the other side only in what was cut out as a secret, so
 * the two look alike here. @param {{ text: string, hidden?: number[] }} p
 */
export function diffLines(p) {
  const hidden = new Set(p.hidden ?? [])
  return p.text.replace(/\n$/, '').split('\n').map((text, k) => ({
    text, hidden: hidden.has(k), side: /^(---|\+\+\+|@@)/.test(text) ? 'head' : text[0] === '+' ? 'staged' : text[0] === '-' ? 'now' : null,
  }))
}

// ---- the state ----

/**
 * Should it be up, by what runs? A card needs no "auto" of its own when a bridge, a bond or a VLAN on it starts with the node. Null: not known.
 * @param {Map<string, any>} by the interfaces of the node @returns {boolean|null}
 */
function shouldBeUp(i, by, seen = new Set()) {
  if (seen.has(i.iface)) return false
  seen.add(i.iface)
  const own = running(i, 'autostart')
  if (own === true) return true
  const on = running(i, 'on')
  const above = [...by.values()].filter((o) => o.staged !== 'new' && ((Array.isArray(on) && on.includes(o.iface)) || running(o, 'vlan')?.raw_device === i.iface))
  const all = above.map((o) => shouldBeUp(o, by, seen))
  return all.includes(true) ? true : all.includes(null) || own !== false || on === UNKNOWN ? null : false
}
/** @returns {Status} */
export function linkStatus(i, by) {
  if (i.active === true) return { tone: 'good', label: 'Up', why: [] }
  if (i.active !== false) return { tone: 'unknown', label: 'Unknown', why: [] }
  if (i.staged === 'new') return { tone: 'none', label: 'Not running', why: [] }
  const should = shouldBeUp(i, by)
  return { tone: should ? 'warn' : 'none', label: 'Down', why: should === null ? ['not known whether it should be up'] : [] }
}
/** A node that has no interfaces to show. Null: it was read. @returns {Status|null} */
export function nodeStatus(n) {
  if (n.state === 'ok') return null
  if (n.state === 'offline') return { tone: 'bad', label: 'Offline', why: [] }
  return { tone: 'unknown', label: 'Unknown', why: [`could not be read: ${errorWhy({ scope: 'network', node: n.node, vmid: null, error: n.error })}`] }
}

// ---- what it carries ----

export const CARRIED = { management: 'Management', corosync: 'Corosync', storage: 'Storage', migration: 'Migration', backup: 'Backup', guests: 'Guests', sdn: 'SDN' }
/** Losing one of these takes the node or its guests down. */
const CRITICAL = ['management', 'corosync', 'storage']
const SHOWN = 2
const first = (detail) => detail.split(', ')[0]
/** What stands in the chip beside its name. The addresses are in the Address column and in the panel. */
const ITEM = { management: () => null, migration: () => null, corosync: first, storage: first, backup: first }

/** One chip for each kind, and one more for what only the staged change would bring. The unknown ones are in `unknowns`. */
export function carried(i) {
  const out = new Map()
  for (const c of i.carries) {
    if (c.what === 'unknown') continue
    const staged = c.after
    const key = staged ? `${c.what}-staged` : c.what
    if (!out.has(key)) out.set(key, { key, what: c.what, label: CARRIED[c.what] ?? c.what, critical: CRITICAL.includes(c.what), staged, items: [] })
    const item = Object.hasOwn(ITEM, c.what) ? ITEM[c.what](c.detail) : c.detail
    const { items } = out.get(key)
    if (item && !items.includes(item)) items.push(item)
  }
  out.get('corosync')?.items.sort((a, b) => a.localeCompare(b, 'en', { numeric: true }))  // the API has them by how they are known
  return [...out.values()].map((c) => ({ ...c, items: c.items.slice(0, SHOWN), more: Math.max(0, c.items.length - SHOWN) }))
}
/** What a reason is about, as the API begins it: "storage san-iscsi: may carry …", "SDN: the list of …". */
const ABOUT = /^(management|corosync|storage|migration|backup|guests|SDN)( [^:]*)?: /
/**
 * The one word for reasons that cannot be told, however many: with their kinds, "Unknown: SDN, guests". When one of them has no kind, it may be about
 * anything, so the plain "Unknown" stands for all. @param {string[]} reasons
 */
export function unknownText(reasons) {
  const kinds = [...new Set(reasons.map((r) => ABOUT.exec(r)?.[1]))]
  return kinds.length && !kinds.includes(undefined) ? `Unknown: ${kinds.join(', ')}` : 'Unknown'
}
/** Why it cannot be told what else it carries: now, or once the staged change is applied. A reason that is only true then never stands with the first ones. */
export const unknowns = (i, after = false) => i.carries.filter((c) => c.what === 'unknown' && c.after === after).map((c) => c.detail)

/** What only an apply would bring, by which apply: the node's staged change, or SDN's. */
export const AFTER = [{ by: null, title: 'Only when the staged change is applied' }, { by: 'sdn', title: 'Only when SDN is applied' }]
export const HOW = { address: 'its address', endpoint: 'Overvisor\'s endpoint', gateway: 'default gateway', serves: 'this node serves it', subnet: 'same subnet', routed: 'through the default gateway', default: 'Proxmox\'s default',
  config: 'configured', staged: 'only when applied' }
/** @param {string[]} via the path from the interface that has it */
export const viaText = (via) => (via.length ? `from ${via[0]}${via.length > 1 ? ` through ${via.slice(1).join(', ')}` : ''}` : null)

// ---- filters ----

/** Does it carry this, or may it? What is unknown stays in sight. @param {string} what a key of CARRIED, or 'unknown' */
export function mayCarry(i, what) {
  return i.carries.some((c) => {
    if (c.what === what) return true
    if (c.what !== 'unknown') return false
    const m = ABOUT.exec(c.detail)
    if (!m) return true
    const about = m[1].toLowerCase()
    return about === what || (what === 'guests' && about === 'sdn')  // the guests on a VNet go where its zone goes
      || (what === 'backup' && about === 'storage' && !m[2])  // the list of storages has the backup servers too
  })
}
/** @param {any[]} nodes @param {{ node?: string, carries?: string }} f */
export function filterNodes(nodes, { node = '', carries = '' }) {
  const chosen = node ? nodes.filter((n) => n.node === node) : nodes
  if (!carries) return chosen
  return chosen.map((n) => ({ ...n, interfaces: n.interfaces.filter((i) => mayCarry(i, carries)) })).filter((n) => n.state !== 'ok' || n.interfaces.length)
}
/** The kinds that are in the answer, in the order of the chips. */
export function carryOptions(nodes) {
  const has = new Set(nodes.flatMap((n) => n.interfaces.flatMap((i) => i.carries.map((c) => c.what))))
  return Object.entries({ ...CARRIED, unknown: 'Unknown' }).filter(([k]) => has.has(k)).map(([value, label]) => ({ value, label }))
}
