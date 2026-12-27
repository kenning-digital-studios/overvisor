// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// LXC-01 phase 4: the New container form: its defaults, the body of POST /cts/plan and POST /cts,
// and what will be made in words. Pure. The API checks all of it again.
// The password is no field of the form and of no body made here: the page holds it on its own, and only the create gets it.
import { ctDns, ctNet } from './ctEdit'
import { pastedKeys } from './deployForm'
import { fmtMiB } from './hw'
import { MAX_SSH_KEYS, sshKeyProblem, textProblem } from './inputs'
import { diskStorages } from './newVm'
import { DNS_LABEL_RE, POOL_RE, TAG_RE } from './prov'

/**
 * @typedef {{ node: string, hostname: string, ostemplate: string, rootfs: { storage: string, size_gb: number }, cores: number, memory: number, swap: number,
 *   vmid?: number, net0?: Record<string, any>, nameserver?: string[], searchdomain?: string[], sshkeys?: string[], nesting?: boolean, onboot?: boolean,
 *   tags?: string[], pool?: string, ha?: boolean, start?: boolean }} CtBody
 */

const has = (s, what) => String(s.content ?? '').split(',').includes(what)

/** The storages that hold container volumes, as the New VM form's. @param {any} fleet @param {string} node */
export const rootStorages = (fleet, node) => diskStorages(fleet, node, 'rootdir')

/** The storages that take container templates, with the online nodes that have them now: [{ storage, shared, nodes }]. */
export function templateStorages(fleet) {
  const online = new Set((fleet?.nodes ?? []).filter((n) => n.status === 'online').map((n) => n.node))
  return (fleet?.storageConfig ?? []).filter((s) => has(s, 'vztmpl') && !Number(s.disable)).map((s) => ({
    storage: s.storage, shared: !!s.shared,
    nodes: (fleet.resources ?? []).filter((r) => r.type === 'storage' && r.storage === s.storage && r.status === 'available' && online.has(r.node)).map((r) => r.node).sort(),
  })).filter((s) => s.nodes.length)
}

/** The bridges with the usual one first, as the New VM form has it. */
const usualFirst = (bridges) => [...bridges.filter((b) => b.iface === 'vmbr0'), ...bridges]

/** Proxmox's own defaults for the sizes. @param {{ storages: Array<{storage: string}>, bridges: Array<{iface: string}> }} ctx */
export const initialCt = ({ storages, bridges }) => ({
  template: '', node: 'auto', vmid: '', hostname: '', pool: '', tags: '',
  storage: storages[0]?.storage ?? '', size_gb: '8', cores: '1', memory: '512', swap: '512',
  net: ctNet.empty({ nets: [] }, usualFirst(bridges)), nameserver: '', searchdomain: '',
  saved: /** @type {string[]} */ ([]), pasted: '',
  nesting: true, onboot: false, ha: false, start: false,
})

export const PASSWORD_MIN = 8
export const PASSWORD_MAX = 128
/** Of UTF-8: with more, nobody could sign in to some containers. */
export const PASSWORD_BYTES = 256
export const PASSWORD_AGAIN = 'type it again'
/** Why a password is not taken; null when it is, and when there is none. It never repeats a character of it. @param {string} pw */
export function passwordProblem(pw) {
  if (!pw) return null
  if (textProblem(pw)) return 'no control characters, line breaks or special spaces'
  const n = [...pw].length
  if (n < PASSWORD_MIN || n > PASSWORD_MAX) return `${PASSWORD_MIN} to ${PASSWORD_MAX} characters`
  return new TextEncoder().encode(pw).length > PASSWORD_BYTES ? `at most ${PASSWORD_BYTES} bytes: an accented letter takes 2 of them, an emoji 4` : null
}

export const NO_SIGN_IN = 'nobody can sign in to this container: choose an SSH key, or set a password'

const int = (s) => (/^\d+$/.test(String(s).trim()) ? Number(String(s).trim()) : NaN)
const MAX_MIB = 16 * 1024 * 1024
const MAX_KEYS_TEXT = 8192

/**
 * The body, or the errors to fix ({field: element id, msg}), in the order of the page. `password` is only looked at (is it one, is there one).
 * `emptied`: the page took the password away after a refusal, and nobody has touched the field since. Then the body would lack what the person meant to set.
 * @param {ReturnType<typeof initialCt>} f
 * @param {{ names: Set<string>, usedIds: Set<number>, templates?: Array<{ volid: string, name: string, storage: string, nodes: string[] }>|null,
 *   storages?: Array<{ storage: string }>, bridges?: any[]|null, savedKeys?: any[], password?: string, emptied?: boolean }} ctx
 * @returns {{ body: CtBody|null, errors: Array<{ field: string, msg: string }> }}
 */
export function toCtBody(f, ctx) {
  /** @type {Array<{field: string, msg: string}>} */
  const errors = []
  const err = (field, msg) => errors.push({ field, msg })
  const range = (field, label, v, min, max, unit = '') => {
    const n = int(v)
    if (!(n >= min && n <= max)) err(field, `${label}: ${min} to ${max}${unit}`)
    return n
  }
  const t = ctx.templates?.find((x) => x.volid === f.template)
  if (!f.template) err('ct-template', 'Template: choose one')
  else if (ctx.templates && !t) err('ct-template', 'Template: it is not on the storage any more, choose another one')
  else if (t && f.node !== 'auto' && !t.nodes.includes(f.node)) err('ct-template', `Template: ${t.storage} of ${f.node} does not have it: download it there, or choose another node`)

  const hostname = f.hostname.trim()
  if (!hostname) err('ct-hostname', 'Host name: required')
  else if (!DNS_LABEL_RE.test(hostname)) err('ct-hostname', 'Host name: letters, digits and -, not at either end, at most 63')
  else if (ctx.names.has(hostname.toLowerCase())) err('ct-hostname', `Host name: a guest named ${hostname} already exists`)
  let vmid = null
  if (String(f.vmid).trim()) {
    vmid = range('ct-id', 'ID', f.vmid, 100, 999999999)
    if (ctx.usedIds.has(vmid)) err('ct-id', `ID: ${vmid} is in use`)
  }
  const tags = f.tags.split(/[\s,;]+/).filter(Boolean).map((x) => x.toLowerCase())
  for (const x of tags) if (!TAG_RE.test(x)) err('ct-tags', `Tags: “${x}” is not a tag (letters, digits, _ + . -)`)
  if (new Set(tags).size !== tags.length) err('ct-tags', 'Tags: a tag repeats')
  if (tags.length > 32) err('ct-tags', 'Tags: at most 32')
  if (f.pool && !POOL_RE.test(f.pool)) err('ct-pool', 'Pool: not a pool name')

  if (!f.storage) err('ct-storage', 'Storage: choose one')
  else if (ctx.storages && !ctx.storages.some((s) => s.storage === f.storage)) err('ct-storage', `Storage: ${f.storage} does not hold container volumes ${f.node === 'auto' ? 'on any node' : `on ${f.node}`}`)
  const size_gb = range('ct-size', 'Size', f.size_gb, 1, 65536, ' GiB')
  const cores = range('ct-cores', 'Cores', f.cores, 1, 8192)
  const memory = range('ct-memory', 'Memory', f.memory, 16, MAX_MIB, ' MiB')
  const swap = range('ct-swap', 'Swap', f.swap, 0, MAX_MIB, ' MiB')

  const net = ctNet.diff('net0', null, f.net, { nets: [] }, ctx.bridges ? { bridges: ctx.bridges } : {})
  for (const m of net.errors) err('ct-net', `Network: ${m}`)
  const dns = ctDns.diff({ nameserver: '', searchdomain: '' }, f)
  for (const m of dns.errors) err('ct-dns', m)

  const pasted = pastedKeys(f.pasted)
  pasted.forEach((k, i) => { const p = sshKeyProblem(k); if (p) err('dep-keys', `SSH key ${i + 1}: ${p}`) })
  // one key once, as the API counts them: the comment after it does not make it another one
  const chosen = [...(ctx.savedKeys ?? []).filter((k) => !k.problem && f.saved.includes(k.id)).map((k) => k.sshkey), ...pasted]
  const keyOf = (k) => k.trim().split(' ')[1] ?? k
  const sshkeys = chosen.filter((k, i) => chosen.findIndex((x) => keyOf(x) === keyOf(k)) === i)
  if (sshkeys.length > MAX_SSH_KEYS) err('dep-keys', `SSH keys: at most ${MAX_SSH_KEYS}`)
  else if (sshkeys.join('\n').length > MAX_KEYS_TEXT) err('dep-keys', `SSH keys: together more than ${MAX_KEYS_TEXT} characters, use fewer`)
  const pw = passwordProblem(ctx.password ?? '')
  if (pw) err('ct-password', `Password: ${pw}`)
  else if (ctx.emptied && !ctx.password) err('ct-password', `Password: ${PASSWORD_AGAIN}`)
  if (!sshkeys.length && !ctx.password) err('dep-keys', `Sign-in: ${NO_SIGN_IN}`)

  if (errors.length) return { body: null, errors }
  /** @type {CtBody} */
  const body = { node: f.node, hostname, ostemplate: f.template, rootfs: { storage: f.storage, size_gb }, cores, memory, swap, net0: net.changes.net0, ...dns.changes }
  if (vmid != null) body.vmid = vmid
  if (sshkeys.length) body.sshkeys = sshkeys
  if (tags.length) body.tags = tags
  if (f.pool) body.pool = f.pool
  for (const k of /** @type {const} */ (['nesting', 'onboot', 'ha', 'start'])) if (f[k]) body[k] = true
  return { body, errors }
}

/** The plan's warnings. The plan does not know of the password (it never gets it), so what it says about signing in is left out when there is one. */
export const planWarnings = (warnings, password) => (warnings ?? []).filter((w) => !(password && /nobody can sign in/.test(w)))

const ipText = (label, ip, gw) => (!ip ? null : ip === 'dhcp' ? `${label} by DHCP` : ip === 'auto' ? `${label} by SLAAC` : ip === 'manual' ? `${label} set in the container` : `${ip}${gw ? `, gateway ${gw}` : ''}`)
/**
 * What will be made, in words: [label, text]. The password is only "set".
 * @param {CtBody} b @param {{ vmid: number, node: string }} plan @param {boolean} password
 */
export function reviewRows(b, plan, password) {
  const n = b.net0
  const keys = b.sshkeys?.length ?? 0
  const list = (xs) => xs.filter(Boolean).join(', ')
  return [
    ['Container', `${b.hostname} (CT ${plan.vmid}) on ${plan.node}`],
    ['Template', b.ostemplate.replace(/^([^:]+):vztmpl\/(.*)$/, '$2 on $1')],
    ['Root disk', `${b.rootfs.size_gb} GiB on ${b.rootfs.storage}`],
    ['Size', `${b.cores} core${b.cores === 1 ? '' : 's'}, ${fmtMiB(b.memory)} memory, ${b.swap ? `${fmtMiB(b.swap)} swap` : 'no swap'}`],
    ...(n ? [['Network', list([`${n.name} on ${n.bridge}`, n.tag && `VLAN ${n.tag}`, ipText('IPv4', n.ip, n.gw), ipText('IPv6', n.ip6, n.gw6), n.firewall && 'firewall on', n.link_down && 'unplugged'])]] : []),
    ...(b.nameserver || b.searchdomain ? [['DNS', list([...(b.nameserver ?? []), ...(b.searchdomain ?? [])])]] : []),
    ['Sign-in', list([keys && `${keys} SSH key${keys === 1 ? '' : 's'}`, password && 'password set'])],
    ['Options', list(['unprivileged', b.nesting && 'nesting', b.onboot && 'starts at boot', b.pool && `pool ${b.pool}`, b.tags && `tags ${b.tags.join(' ')}`])],
    ['Afterwards', list(['its configuration is checked', b.ha && 'it is added to HA', b.start && (b.ha ? 'HA starts it' : 'it is started')])],
  ]
}

/** A message without the password, should an answer ever repeat it. @param {string} text @param {string} password */
export const withoutPassword = (text, password) => (password ? String(text).split(password).join('(password)') : String(text))

export const MAY_BE_MADE = 'The container may have been made: look at the guests first.'
/** The create got no answer, or one from something in front of the API: nobody has said what became of it. An answer with an
 * `error` is the API's: without a sentence nothing was sent (a read before the create failed), and once it was sent the sentence says it. */
export const mayBeMade = (e) => e?.code === 'network' || ([502, 504].includes(e?.status) && !e?.body?.detail && !e?.body?.error)

/**
 * Where a template of Proxmox's list is already: `here`, on this storage of this node; `elsewhere`, on another. Each the template, or null.
 * @param {{ template: string }} a @param {Array<{ name: string, storage: string, nodes: string[] }>} templates @param {{ storage: string, node: string }} to
 */
export function applianceAt(a, templates, to) {
  const all = templates.filter((t) => t.name === a.template)
  return { here: all.find((t) => t.storage === to.storage && t.nodes.includes(to.node)) ?? null, elsewhere: all.find((t) => !(t.storage === to.storage && t.nodes.includes(to.node))) ?? null }
}

/** The rows that have every word of the search, in any column. */
export function searchAppliances(rows, q) {
  const words = q.trim().toLowerCase().split(/\s+/).filter(Boolean)
  return rows.filter((r) => { const text = [r.template, r.headline, r.os, r.version, r.section, r.architecture].join(' ').toLowerCase(); return words.every((w) => text.includes(w)) })
}
