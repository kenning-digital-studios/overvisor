// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2: the values of the network dialogs: from what the page has read into a form, from the form into the closed shape that the API takes
// (api/README.md, "Changing the network of the nodes"), and the API's answers in words. The API decides; what is refused here is only what the page itself cannot tell or what cannot be a value.
import { outcomeUnknown } from './fwforms'
import { CARRIED } from './network'

const COMMON = ['mtu', 'autostart', 'comment', 'cidr', 'cidr6']
export const KEYS = { vlan: ['raw_device', 'id', ...COMMON], bridge: ['ports', 'vlan_aware', 'vids', ...COMMON], bond: ['slaves', 'mode', 'hash', 'primary', ...COMMON], eth: ['mtu', 'autostart', 'comment'] }
export const KINDS = { vlan: 'Linux VLAN', bridge: 'Linux bridge', bond: 'Linux bond', eth: 'network card' }
export const MODES = ['balance-rr', 'active-backup', 'balance-xor', 'broadcast', '802.3ad', 'balance-tlb', 'balance-alb']
export const HASHES = ['layer2', 'layer2+3', 'layer3+4']
export const WITH_HASH = ['balance-xor', '802.3ad']
export const WITH_PRIMARY = ['active-backup']
const LABELS = { iface: 'Name', raw_device: 'On', id: 'VLAN', ports: 'Ports', vlan_aware: 'VLAN-aware', vids: 'VLANs', slaves: 'Slaves', mode: 'Mode', hash: 'Hash', primary: 'Primary', mtu: 'MTU', autostart: 'Starts with the node',
  comment: 'Comment', cidr: 'IPv4/CIDR', cidr6: 'IPv6/CIDR' }
export const valueLabel = (k) => (Object.hasOwn(LABELS, k) ? LABELS[k] : k)

const isV6 = (a) => a.includes(':')
const isNumber = (v) => Number.isInteger(v)

/** Why the form cannot hold all that this interface has: then a change would take away what is not in it. Null: it can. */
export function notRepresented(i) {
  if (!Object.hasOwn(KEYS, i.type)) return 'its type is not changed here'
  const unknown = (what) => `its ${what} is not known`
  if (i.gateway != null || i.gateway6 != null) return 'it has a gateway'
  if (!Array.isArray(i.addresses)) return unknown('address')
  if (i.type === 'eth' && i.addresses.length) return 'it is a network card with an address'
  if (i.addresses.some((a) => typeof a !== 'string' || !/^[0-9a-fA-F.:]+\/\d{1,3}$/.test(a))) return unknown('address')
  if (i.addresses.filter(isV6).length > 1 || i.addresses.filter((a) => !isV6(a)).length > 1) return 'it has more than one address of a kind'
  if (i.mtu != null && !isNumber(i.mtu)) return unknown('MTU')
  if (typeof i.autostart !== 'boolean') return unknown('start')
  if (i.comment != null && typeof i.comment !== 'string') return unknown('comment')
  if (i.type === 'vlan' && !(isNumber(i.vlan?.id) && typeof i.vlan.raw_device === 'string' && i.vlan.raw_device !== 'unknown')) return unknown('VLAN')
  if (['bridge', 'bond'].includes(i.type) && !Array.isArray(i.members)) return 'its members are not known'
  if (i.type === 'bridge' && (![true, false, null].includes(i.vlan_aware) || i.vids === 'unknown')) return unknown('VLANs')
  if (i.type === 'bond' && !(MODES.includes(i.bond?.mode) && [null, undefined, ...HASHES].includes(i.bond.hash) && i.bond.primary !== 'unknown')) return unknown('mode')
  // values without effect: the form does not have them, so a change would take them away without a word
  if (i.type === 'bridge' && i.vids && !i.vlan_aware) return 'it has VLANs but is not VLAN-aware'
  if (i.type === 'bond' && ((i.bond.hash && !WITH_HASH.includes(i.bond.mode)) || (i.bond.primary && !(WITH_PRIMARY.includes(i.bond.mode) && i.members.includes(i.bond.primary))))) return 'its bond has a value that its mode does not use'
  return null
}

/** Why an interface cannot be edited or deleted; null: it can, as far as the page knows. */
export function editOf(i) {
  const { why, deleteWhy } = saidOf(i.edit)
  return { why: why ?? notRepresented(i), deleteWhy }
}
/** What the API says of one object's menu: only `true` is a yes. @param {any} e its `edit` */
export function saidOf(e) {
  const said = (can, why, verb) => (can === true ? null : why || (can === false ? 'Overvisor refuses it' : `Overvisor did not say whether it can be ${verb}`))
  return { why: said(e?.can, e?.why, 'changed'), deleteWhy: said(e?.delete, e?.delete_why, 'deleted') }
}
/**
 * Can this person change this node? `why`: the reason beside the chip "Read only"; null and not `can`: there is nothing to say. @param {{ allowed: boolean, reason: string|null }} gate
 * @param {string|null} [blocked] an apply is being waited for: then the API says of every node that it cannot be changed. The menus stay, and each of their items says why.
 */
export function nodeEdit(n, gate, blocked = null) {
  if (n.state !== 'ok' || !n.edit) return { can: false, why: null }
  if (blocked && n.edit.digest) return gate.allowed ? { can: true, why: null } : { can: false, why: gate.reason }
  if (n.edit.can !== true || !n.edit.digest) return { can: false, why: n.edit.why || 'Overvisor did not say whether it can be changed' }
  return gate.allowed ? { can: true, why: null } : { can: false, why: gate.reason }
}

/** The form of an interface, or of a new one. @param {string} type @param {any} [i] */
export function formOf(type, i) {
  const f = { mtu: i?.mtu == null ? '' : String(i.mtu), autostart: i ? i.autostart : true, comment: i?.comment ?? '' }
  if (type === 'eth') return f
  Object.assign(f, { cidr: i?.addresses.find((a) => !isV6(a)) ?? '', cidr6: i?.addresses.find(isV6) ?? '' })
  if (type === 'vlan') return { ...f, raw_device: i?.vlan.raw_device ?? '', id: i ? String(i.vlan.id) : '' }
  if (type === 'bridge') return { ...f, ports: [...(i?.members ?? [])], vlan_aware: i?.vlan_aware === true, vids: i?.vids ?? '' }
  return { ...f, slaves: [...(i?.members ?? [])], mode: i?.bond.mode ?? 'active-backup', hash: i?.bond.hash ?? '', primary: i?.bond.primary ?? '' }
}
const text = (v) => v.trim() || null
const number = (v) => (/^\d{1,6}$/.test(v.trim()) ? Number(v) : null)
/** What is sent: every key of the type, always. */
export function valuesOf(type, f) {
  const own = {
    vlan: () => ({ raw_device: f.raw_device, id: number(f.id) }), bridge: () => ({ ports: f.ports, vlan_aware: f.vlan_aware, vids: f.vlan_aware ? text(f.vids) : null }),
    bond: () => ({ slaves: f.slaves, mode: f.mode, hash: WITH_HASH.includes(f.mode) ? text(f.hash) : null, primary: WITH_PRIMARY.includes(f.mode) && f.slaves.includes(f.primary) ? f.primary : null }), eth: () => ({}),
  }[type]()
  return { ...own, mtu: number(f.mtu), autostart: f.autostart, comment: text(f.comment), ...(type === 'eth' ? {} : { cidr: text(f.cidr), cidr6: text(f.cidr6) }) }
}

const NAMES = { bridge: [/^vmbr(0|[1-9]\d{0,3})$/, 4094, 'vmbr and a number from 0 to 4094'], bond: [/^bond(0|[1-9]\d?)$/, 99, 'bond and a number from 0 to 99'] }
/** @returns {{ missing: string|null, errors: Record<string, string> }} what no answer is needed for. @param {string} type @param {any} f with `iface` for a new bridge or bond @param {boolean} [create] */
export function problems(type, f, create = true) {
  const errors = {}
  let missing = null
  const need = (t) => { missing ??= t }
  if (create && NAMES[type]) {
    const [re, max, say] = NAMES[type]
    const m = re.exec(f.iface ?? '')
    if (!f.iface) need('Enter a name.')
    else if (!m || Number(m[1]) > max) errors.iface = say
  }
  if (type === 'vlan' && create) {
    if (!f.raw_device) need('Choose what the VLAN is on.')
    if (!f.id.trim()) need('Enter the VLAN\'s number.')
    else if (!(number(f.id) >= 1 && number(f.id) <= 4094)) errors.id = 'a number from 1 to 4094'
    else if (`${f.raw_device}.${number(f.id)}`.length > 15) errors.id = `the name ${f.raw_device}.${number(f.id)} is longer than 15 characters`
  }
  if (type === 'bond' && !f.slaves.length) need('Choose at least one slave.')
  if (f.mtu.trim() && !(number(f.mtu) >= 1280 && number(f.mtu) <= 65520)) errors.mtu = 'a number from 1280 to 65520'
  const c = f.comment.trim()
  if (/\p{C}/u.test(c)) errors.comment = 'one line, without control characters'
  else if (c.includes('<%') || c.includes('${') || c.startsWith('#')) errors.comment = 'without <% and ${, and no # at its start'
  else if ([...c].length > 200) errors.comment = 'at most 200 characters'
  return { missing, errors }
}

/** @param {'bridge'|'bond'} type @param {any} n the node */
export function freeName(type, n) {
  const stem = type === 'bridge' ? 'vmbr' : 'bond'
  const used = new Set(n.interfaces.map((i) => i.iface))
  let k = 0
  while (used.has(`${stem}${k}`)) k++
  return `${stem}${k}`
}

/** What a VLAN can stand on. */
export const rawDevices = (n) => n.interfaces.filter((i) => ['eth', 'bond', 'bridge'].includes(i.type) && i.staged !== 'removed').map((i) => i.iface)
/** Does this interface stand on that one, over any number of steps? */
function standsOn(n, iface, on, seen = new Set()) {
  if (seen.has(iface)) return false
  seen.add(iface)
  const i = n.interfaces.find((x) => x.iface === iface)
  const below = i ? [i.vlan?.raw_device, ...(Array.isArray(i.members) ? i.members : [])].filter(Boolean) : []
  return below.some((x) => x === on || standsOn(n, x, on, seen))
}
/**
 * The cards, and for a bridge the bonds and VLANs too, with what keeps them from being a member; what is a member now stays, to be taken out. `note`: what they carry is not known. That
 * keeps nobody from choosing one, because only the API can tell what that means: a card that was freed is "unknown" as well, and can be used again.
 * @param {'bridge'|'bond'} type @param {any} n @param {any} [own] @returns {{ iface: string, why: string|null, note?: string }[]}
 */
export function pickable(type, n, own) {
  const mine = Array.isArray(own?.members) ? own.members : []
  const why = (i) => {
    if (mine.includes(i.iface)) return null
    if (own && standsOn(n, i.iface, own.iface)) return `stands on ${own.iface}`
    if (Array.isArray(i.on) ? i.on.length : i.on) return `part of ${[i.on].flat().join(', ')}`
    if (!Array.isArray(i.addresses) || i.addresses.length) return 'has an address'
    const vlans = n.interfaces.filter((x) => x.vlan?.raw_device === i.iface).map((x) => x.iface)
    if (vlans.length) return `VLAN on it: ${vlans.join(', ')}`
    const known = i.carries.filter((c) => c.what !== 'unknown')
    return known.length ? `carries ${[...new Set((known.length < i.carries.length ? [...known, {}] : known).map((c) => CARRIED[c.what] ?? 'something unknown'))].join(', ')}` : null
  }
  const row = (i) => { const w = why(i); return { iface: i.iface, why: w, ...(!w && !mine.includes(i.iface) && i.carries.length ? { note: 'what it carries is not known' } : {}) } }
  const list = n.interfaces.filter((i) => (i.type === 'eth' || (type === 'bridge' && ['bond', 'vlan'].includes(i.type))) && i.iface !== own?.iface && (i.staged !== 'removed' || mine.includes(i.iface))).map(row)
  return [...list, ...mine.filter((m) => !list.some((x) => x.iface === m)).map((iface) => ({ iface, why: null }))]
}

/** @typedef {{ node: string, op: 'create'|'change'|'delete', type: string, iface?: string }} Target */
/**
 * The request behind a dialog, on the node as last read, with the person's edits on its values.
 * @param {Target} t @param {any} n the node, undefined when it is not in the answer @param {any} edits
 */
export function planOf(t, n, edits = {}) {
  const i = t.iface ? n?.interfaces.find((x) => x.iface === t.iface) : null
  const gone = !n || n.state !== 'ok' ? `${t.node} could not be read.` : !n.edit?.digest ? `Overvisor did not say whether ${t.node} can be changed.` : t.iface && !i ? `${t.iface} is not on ${t.node} any more.` : i && i.type !== t.type ? `${t.iface} has another type now.`
    : t.op === 'change' && notRepresented(i) ? `${t.iface} cannot be changed here: ${notRepresented(i)}.` : t.op === 'delete' && i.staged === 'removed' ? `${t.iface} is deleted already, not applied.` : null
  if (gone) return { gone, form: null, missing: null, errors: {}, body: null, check: null, name: t.iface ?? null, before: {}, after: {} }
  const digest = n.edit.digest
  if (t.op === 'delete') return { gone, form: null, missing: null, errors: {}, name: t.iface, body: { digest }, check: { digest, op: t.op, iface: t.iface, type: t.type, values: null }, before: notRepresented(i) ? {} : valuesOf(t.type, formOf(t.type, i)), after: {} }
  const start = formOf(t.type, i)
  const form = { ...start, ...(t.op === 'create' && NAMES[t.type] ? { iface: freeName(t.type, n) } : {}), ...edits }
  const p = problems(t.type, form, t.op === 'create')
  const values = valuesOf(t.type, form)
  const before = i ? valuesOf(t.type, start) : {}
  const name = t.iface ?? (t.type === 'vlan' ? (form.raw_device && values.id ? `${form.raw_device}.${values.id}` : null) : form.iface)
  const same = !!i && JSON.stringify(before) === JSON.stringify(values)
  const named = t.type === 'vlan' && t.op === 'create' ? {} : { iface: name }
  return { gone, form, missing: p.missing ?? (same ? 'Nothing is changed.' : null), errors: p.errors, name, before, after: values,
    body: t.op === 'create' ? { digest, type: t.type, ...named, values } : { digest, values }, check: { digest, op: t.op, type: t.type, ...named, values } }
}

// ---- what is answered ----

/** @typedef {{ code: string, text: string, command?: string }} Reason  command: a line for a node's console */
const reasons = (list) => (Array.isArray(list) && list.every((r) => r && typeof r.text === 'string') ? list : null)
/** An answer to `check`, or of the staged change: `go` only when it says that nothing is refused. @param {any} a @returns {{ go: boolean, refused: Reason[], warnings: Reason[] }} */
export function checkAnswer(a) {
  const [refused, warnings] = [reasons(a?.refused), reasons(a?.warnings)]
  if (!refused || !warnings) return { go: false, refused: [...(refused ?? []), { code: 'invalid_answer', text: 'Overvisor\'s answer could not be read, so nothing is sent.' }], warnings: warnings ?? [] }
  const go = a.ok === true && !refused.length
  return { go, refused: go || refused.length ? refused : [{ code: 'refused', text: 'Overvisor refuses it and did not say why.' }], warnings }
}

const word = (v) => (v == null ? null : v === true ? 'yes' : v === false ? 'no' : Array.isArray(v) ? v.join(', ') || 'none' : typeof v === 'object' ? JSON.stringify(v) : String(v))
/** Before and after, a row per value: of a change what differs, else all that is set. @param {any} before @param {any} after @param {Record<string, string>} [labels] in the order of the rows */
export function facts(before, after, labels = LABELS) {
  const [b, a] = [before ?? {}, after ?? {}]
  const keys = new Set([...Object.keys(b), ...Object.keys(a)])
  return [...Object.keys(labels).filter((k) => keys.delete(k)), ...keys].map((key) => ({ key, label: Object.hasOwn(labels, key) ? labels[key] : key, before: word(b[key]), after: word(a[key]) })).filter((r) => r.before !== r.after)
}

// A word for every code of the API (api/README.md, "Changing the network of the nodes"): of a refusal, a warning, and of an answer that is an error. The API's own text, which
// names the interfaces, follows it. A code that is not here has that text alone; netforms.test.js reads the codes out of the API's files.
export const WORDS = {
  carries: 'Needed, or not known', console_guest: 'Overvisor\'s own guest', tagged_guests: 'Running guests with a VLAN tag', member_busy: 'Not free', address_taken: 'Address taken', address_pulls: 'Subnet in use', in_use: 'Still used', mtu: 'MTU does not fit',
  read_only: 'Read only here', exists: 'Exists already', rewrites: 'Proxmox would change more', partial: 'Not everything could be read', node_offline: 'Node offline', no_quorum: 'No quorum',
  not_understood: 'Not understood', hidden: 'Content hidden', ha: 'High availability', moving: 'A task is running', sdn_waits: 'SDN has staged changes', nothing: 'Nothing staged', busy: 'Another check is running',
  guests: 'Guests', guests_cut_off: 'Guests stay cut off', console_guest_unknown: 'Overvisor\'s own guest not stated', migration: 'Migrations', comes_up: 'Comes up too', other_nodes: 'Another node\'s address',
  no_use: 'No known use', autostart_off: 'Missing after a restart', loop: 'Two ways into one network',
  changed: 'Changed in the meantime', not_waiting: 'Not waiting', confirm_mismatch: 'Name does not match', invalid: 'Value not accepted', node_config_off: 'Turned off', node_privilege: 'Privilege missing',
  // SDN (api/README.md, "Changing SDN")
  bridge_protocol: 'Changes the whole bridge', not_possible: 'Proxmox does not take it', node_staged: 'A node has staged changes', forwarding: 'Forwards traffic', snat_off: 'SNAT stops', no_own_token: 'Overvisor\'s own token needed', not_a_peer: 'Not a peer', zone_error: 'Zone with an error',
  not_in_dry_run: 'Not in the dry run', lock_unknown: 'Lock of SDN not known', tag_taken: 'VLAN in use', no_bridge: 'Bridge missing', not_offered: 'Not shown in Overvisor', locked: 'SDN is locked', sdn_config_off: 'Turned off', sdn_privilege: 'Privilege missing',
  state_failed: 'Not written down', staged_differs: 'Something else is staged', write_uncertain: 'No answer from Proxmox',
  way_silent: 'No answer already', also_waits: 'Waits too', has_already: 'Already in the file',
  // of any route that writes
  writes_not_configured: 'Changes not set up', audit_failed: 'No audit log', pve_refused: 'Proxmox refused it', pve_error: 'Error from Proxmox', pve_unauthorized: 'Token refused', cluster_unreachable: 'No node answers', cluster_misconfigured: 'Cluster not set up',
  not_found: 'Not there', forbidden: 'Not allowed', csrf: 'Request not accepted', bad_request: 'Request not accepted', rate_limited: 'Too many requests', unauthenticated: 'Signed out', identity_not_checked: 'Sign-in not checked',
  pve_signin: 'Sign-in to Proxmox needed', pve_forbidden: 'Your Proxmox account may not', fresh_signin: 'Fresh sign-in needed', fresh_signin_unusable: 'Fresh sign-in not set up',
}
export const wordOf = (code) => (Object.hasOwn(WORDS, code) ? WORDS[code] : null)
/** The first reason in short, for the line at a button: the rows themselves may be out of sight. @param {Reason[]} rows @param {string} [label] the word of their chip */
export const inShort = (rows, label = 'Refused') => (rows.length ? `${label}: ${(wordOf(rows[0].code) ?? rows[0].text).replace(/\.$/, '')}.` : `${label}.`)

/** Proxmox's lock on SDN that Overvisor could not release, of any answer that says so. @param {any} x @returns {{ text: string, command: string|null }|null} command: null too when the text has it */
export const lockLeft = (x) => (typeof x?.lock_left === 'string' && x.lock_left ? { text: x.lock_left, command: typeof x.lock_command === 'string' && x.lock_command && !x.lock_left.includes(x.lock_command) ? x.lock_command : null } : null)

/** Wrong values by field. @param {any} e @param {string[]} [known] the names of the fields @returns {Record<string, string>} */
export function fieldErrors(e, known = Object.keys(LABELS)) {
  const { errors, detail } = e?.body ?? {}
  if (errors && typeof errors === 'object') return errors
  return Array.isArray(detail) ? Object.fromEntries(detail.filter((d) => d?.field).map((d) => [d.field.split('.').find((p) => known.includes(p)) ?? d.field, d.msg])) : {}
}

const REFUSED = ['refused', 'changed', 'busy', 'locked', 'not_waiting', 'node_config_off', 'node_privilege', 'sdn_config_off', 'sdn_privilege', 'no_own_token', 'invalid', 'confirm_mismatch']
/** After a write: was it refused, is it not known, or is something else staged than was sent? @param {any} e @returns {'no'|'unknown'|'differs'} */
export const outcomeOf = (e) => (e?.code === 'staged_differs' ? 'differs' : e?.code === 'lock_unknown' ? 'no' : e?.status < 500 && REFUSED.includes(e?.code) ? 'no' : outcomeUnknown(e) ? 'unknown' : 'no')

// answers without a text of their own
const SAID = { network: 'Overvisor does not answer.', unauthenticated: 'Your session has expired: sign in again.', cluster_unreachable: 'No node of this cluster answers. Nothing was sent.',
  pve_error: 'Proxmox answered with an error. Nothing was sent.', pve_unauthorized: 'Proxmox refused Overvisor\'s token. Nothing was sent.' }
/** A refusal as rows. @param {any} e an OpsError, or the ApiError of a read @returns {Reason[]} */
export function refusal(e) {
  if (e?.code === 'refused') { const list = reasons(e.body?.refused); if (list?.length) return list }
  const told = typeof e?.body?.detail === 'string' && e.body.detail
  const said = (Object.hasOwn(SAID, e?.code) && SAID[e.code]) || told || (e?.code === 'changed' ? 'It was changed in the meantime. Nothing was sent.' : null) || String(e?.message ?? e)
  const command = e?.body?.command
  return [{ code: e?.code ?? 'error', text: said, ...(typeof command === 'string' && command && !said.includes(command) ? { command } : {}) }]
}
