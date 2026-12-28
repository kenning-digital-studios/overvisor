// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 2 for e2e/mock-api.mjs: a guest's firewall that can be changed, answering as api/tests/test_fw02_contract.py says (acme-lab only;
// lab2 has no ops token). Phases 3 and 4, the cluster's part: mock-fw03.mjs and mock-fw04.mjs, which also list their own ?lab=, ?state= and ?dc=. Every session starts with the generated fixture, where the lockout guard is not set and nothing can be changed.
// GET /__mock/firewall changes the session:
//   ?guard=ok|unset          the guard is set up for the cluster (default: unset, as in the fixture)
//   ?vmid=&case=console|agent|locked|none    Overvisor runs on that guest; its addresses cannot be read; a task has locked it
//   ?cluster=offline|no-quorum|unread|contradicts|count|left-guest|left-node|none    the cluster is not whole; its answers contradict themselves: a node
//                            comes twice, a node has no row, a guest or a node is on one that is gone
//   ?console_guest=<number>|outside|none     what clusters.json states: 104 is no guest, 901 a template, 252 another guest of the cluster
//   ?stated=stopped|paused|unread|none       the stated guest is stopped or paused; its status cannot be read
//   ?vmid=&contract=1        the guest as in the contract test: an alias `spare`, an empty IP set `zspare`, three entries in `members`
//   ?vmid=&elsewhere=insert|edit&pos=|delete&pos=|options|alias-gone|…    somebody else changes it; filter-spare|filter-bare|filter-office|filter-two:
//                            an entry of ipfilter-net<n> names the alias `spare` (two sets do), or uses `office`, which only the cluster has
//                            open-policy: no rules, and the policy lets everything in
//                            only-members: only web1's IP set `members` is let in, and it has one entry; drops: a DROP from its set `zspare` (half of IPv4) and one
//                            from its alias `spare` above the rule that lets everything in; bare: rules name `office`, `+printers` and `+vnet1-all`, which web1 does not have
//   ?vmid=&nics=second|three|off|none|unread|as-read   net1 without firewall=1; only net1 of four has it; net0 without; no NIC; a flag that is none
//   ?cluster_fw=off|on       the cluster's firewall is off: at the guest's own routes only
//   &copy=old                with elsewhere: a moment ago, so that a GET still answers from the API's copy (10 s) with the state before
//   ?fail=refuse|names|silent|lost-node|lost-<status>|token|audit|busy|unread    the next writes end like that. silent and lost-…: saved, and only the answer is
//                            lost: Proxmox does not answer, or a proxy or a node answers for it with 502 to 504 or 595 to 599 (lost-node: 596). saved-<status>: saved, and
//                            Proxmox answers an error all the same; refuse-unread: refused, and the firewall cannot be read again; old-digest. read|unreachable: also the checks; limit: only the checks
// GET /__mock/writes lists only what would have reached Proxmox.
import { createHash } from 'node:crypto'
import { isIPv4, isIPv6 } from 'node:net'
import { IPFILTER_RE, REF_RE, RULE_KEYS, Refused, clone, invalid, nul } from './fw-common.mjs'
import { names, objects, ruleWritten } from './fwnames.mjs'
import { NO_IFACE } from './mock-fw04.mjs'
import { createFw03 } from './mock-fw03.mjs'

const NOT_SET = { check: 'guard_not_set', reason: 'The lockout guard is not set up for this cluster: Overvisor does not know its own addresses.', fix: 'Set firewall_guard.console_sources for this cluster in clusters.json, then restart the API.' }
const NO_OPS = { check: 'writes_not_configured', reason: 'Writes not configured: the ops token is not installed', fix: 'Add an ops token for this cluster, or change this guest\'s firewall in Proxmox.' }
const CONSOLE = { check: 'console_guest', reason: 'Overvisor runs on this guest: it has the address 10.20.0.50.', fix: 'Change this guest\'s firewall in Proxmox.' }
const UNKNOWN = { check: 'console_guest_unknown', reason: 'Overvisor cannot tell whether it runs on this guest. Its addresses could not be read: guest agent: not running.', fix: 'Start the guest agent in the guest, state where Overvisor runs with firewall_guard.console_guest in clusters.json (docs/CONFIG.md), or change its firewall in Proxmox.' }
const UNKNOWN_CT = { check: 'console_guest_unknown', reason: 'Overvisor cannot tell whether it runs on this container. Its addresses could not be read: read error.', fix: 'Try again in a moment, or change this guest\'s firewall in Proxmox.' }
const CLUSTER = {
  offline: { check: 'cluster_not_whole', reason: 'Offline: node3.', fix: 'Bring every node back online and try again, or change this guest\'s firewall in Proxmox.' },
  'no-quorum': { check: 'cluster_not_whole', reason: 'The cluster is not quorate. Offline: node3, node4, node5.', fix: 'Bring every node back online, then try again.' },
  unread: { check: 'cluster_not_whole', reason: 'It could not be read whether the cluster is quorate and every node is online.', fix: 'Check the cluster\'s state in Proxmox, then try again.' },
}
CLUSTER.contradicts = CLUSTER.unread
CLUSTER.count = { ...CLUSTER.unread, reason: 'Proxmox says that the cluster has 5 nodes, but lists 4 of them.' }
const left = (what) => ({ check: 'cluster_not_whole', reason: `Proxmox lists ${what}, but the cluster has no node of that name.`,
  fix: 'If node9 was removed from the cluster, its guests\' files are still in /etc/pve/nodes/node9: in Proxmox, move them to another node or delete them. If node9 has just joined, wait a moment and try again.' })
Object.assign(CLUSTER, { 'left-guest': left('guest 260 on node9'), 'left-node': left('the node node9') })
// `console_guest` of clusters.json: the statement is wrong, it names this guest, or this guest has Overvisor's address all the same
const MISSING_FIX = 'orrect firewall_guard.console_guest for this cluster in clusters.json, then restart the API.'
const missingGuest = (n, why, fix = `C${MISSING_FIX}`) => ({ check: 'console_guest_missing', reason: `clusters.json says that Overvisor runs on guest ${n}, but ${why}.`, fix })
const STATED = { check: 'console_guest', reason: 'clusters.json says that Overvisor runs on this guest.', fix: 'Change this guest\'s firewall in Proxmox.' }
const disagree = (n) => ({ check: 'console_guest', reason: `This guest has Overvisor's address 10.20.0.50, but clusters.json says that Overvisor runs ${n === 'outside' ? 'outside this cluster' : `on guest ${n}`}.`,
  fix: 'Correct firewall_guard.console_guest or console_sources for this cluster in clusters.json and restart the API, or change this guest\'s firewall in Proxmox.' })
const BACKEND = { check: 'backend_unverified', reason: 'The guest\'s node uses the nftables firewall. What that does with a guest\'s rules was not checked.', fix: 'Change this guest\'s firewall in Proxmox.' }
const CHANGED = 'This guest\'s firewall was changed in the meantime. Nothing was saved: look at the current values and try again.'

const MACROS = [{ macro: 'HTTPS', descr: 'Hypertext Transfer Protocol (WWW) over SSL' }, { macro: 'Ping', descr: 'ICMP echo request' }, { macro: 'SSH', descr: 'Secure shell traffic' }]
const PROTOCOLS = ['tcp', 'udp', 'icmp', 'ipv6-icmp', 'sctp', 'gre', 'esp', 'ah', 'igmp']
const WITH_PORTS = ['tcp', 'udp', 'sctp']
const LOG_LEVELS = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug', 'nolog']
const POLICY = ['ACCEPT', 'REJECT', 'DROP']
const OPTIONS = { enable: 'flag', policy_in: POLICY, policy_out: POLICY, dhcp: 'flag', macfilter: 'flag', ndp: 'flag', radv: 'flag' }
const DEFAULTS = { enable: false, policy_in: 'DROP', policy_out: 'ACCEPT' }
const COPY = 10_000 // ms: how long the API answers a GET from its copy
const NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{1,63}$/
const CODES = ['rule_off', 'rule_error', 'cluster_off', 'guest_off', 'nic_off', 'needs_nftables', 'service_down', 'group_missing', 'unknown']

/** Are the addresses of a source or destination (addresses, networks, ranges) together all of IPv4 or all of IPv6? The name of an alias adds nothing. */
function everywhere(text) {
  const parts = text.split(',')
  if (parts.some((p) => /\/[0.:]+$/.test(p))) return true
  const number = (a) => (isIPv4(a) ? number4(a) : number6(a))
  const spans = parts.flatMap((p) => {
    const [first, last] = p.split('-')
    const [a, prefix] = first.split('/')
    const v = isIPv4(a) ? 4 : isIPv6(a) ? 6 : 0
    if (!v) return []
    const size = 1n << BigInt((v === 4 ? 32 : 128) - Number(prefix ?? (v === 4 ? 32 : 128)))
    const from = number(a) / size * size
    return [{ v, from, to: last ? number(last) : from + size - 1n }]
  })
  return [[4, 32n], [6, 128n]].some(([v, bits]) => {
    let free = 0n // the lowest address that no part so far has
    for (const s of spans.filter((x) => x.v === v).sort((x, y) => (x.from < y.from ? -1 : 1))) { if (s.from > free) break; if (s.to >= free) free = s.to + 1n }
    return free === 1n << bits
  })
}

const oneOf = (list) => `Input should be ${list.slice(0, -1).map((x) => `'${x}'`).join(', ')} or '${list.at(-1)}'`
const sha = (x) => createHash('sha1').update(JSON.stringify(x)).digest('hex')
const lengthOf = (v) => [...v].length // characters, as Python counts them
const printable = (v) => !/[\p{C}\p{Zl}\p{Zp}]|(?! )\p{Zs}/u.test(v)

// ---- formats, with the words of app/fwwrite.py ----

const NET_TEXT = 'an IP address or network, like 10.20.0.5 or 10.20.0.0/24'
const number4 = (a) => a.split('.').reduce((n, x) => n * 256n + BigInt(x), 0n)
function number6(a) {
  const [head, tail] = new URL(`http://[${a}]`).hostname.slice(1, -1).split('::')
  const part = (x) => (x ? x.split(':') : [])
  const zeros = Array(8 - part(head).length - part(tail).length).fill('0')
  return [...part(head), ...(tail === undefined ? [] : zeros), ...part(tail)].reduce((n, x) => n * 65536n + BigInt(`0x${x}`), 0n)
}
/** { v, bits, n, text } or an Error with the API's sentence. */
function network(text) {
  if (!/^[0-9A-Fa-f.:]{2,45}(?:\/[0-9]{1,3})?$/.test(text)) throw new Error(NET_TEXT)
  const [a, prefix] = text.split('/')
  const v = isIPv4(a) ? 4 : isIPv6(a) ? 6 : 0
  const max = v === 4 ? 32 : 128
  if (!v || Number(prefix ?? 0) > max) throw new Error(NET_TEXT)
  const bits = prefix === undefined ? max : Number(prefix)
  const n = v === 4 ? number4(a) : number6(a)
  if (n & ((1n << BigInt(max - bits)) - 1n)) throw new Error('a network starts at its first address, like 10.20.0.0/24')
  if (v === 6 && n >> 32n === 0xffffn) throw new Error('write an IPv4 address as IPv4')
  const plain = v === 4 ? a : new URL(`http://[${a}]`).hostname.slice(1, -1)
  return { v, bits, n, single: bits === max, text: bits === max ? plain : `${plain}/${bits}` }
}
function addresses(text) {
  if (REF_RE.test(text)) return { text, v: null }
  if (text.includes('-')) {
    const ends = text.split('-').map(network)
    if (ends.length !== 2 || ends.some((e) => !e.single)) throw new Error('a range is two addresses, like 10.20.0.5-10.20.0.9, and stands alone: Proxmox takes none in a list')
    if (ends[0].v !== ends[1].v || ends[0].n > ends[1].n) throw new Error('a range goes from the lower to the higher address of one IP version')
    return { text: `${ends[0].text}-${ends[1].text}`, v: ends[0].v }
  }
  const nets = text.split(',')
  if (nets.length > 32) throw new Error('at most 32 addresses and networks')
  const all = nets.map(network)
  if (new Set(all.map((n) => n.v)).size > 1) throw new Error('either IPv4 or IPv6, not both')
  const list = all.map((n) => n.text).join(',')
  if (list.length > 512) throw new Error('at most 512 characters')
  return { text: list, v: all[0].v }
}
function ports(text) {
  let count = 0
  for (const part of text.split(',')) {
    const ends = part.split(':')
    if (ends.length > 2 || !ends.every((p) => /^[1-9]\d{0,4}$/.test(p) && Number(p) <= 65535) || (ends.length === 2 && Number(ends[0]) >= Number(ends[1]))) throw new Error('ports from 1 to 65535 or ranges like 8000:8010, separated by commas')
    count += ends.length
  }
  if (count > 15) throw new Error('at most 15 ports; a range counts as two')
}

/** One object of a body, checked in the order of `spec` as the API does: field → function that returns the value to keep or throws; then what `spec`
 * does not know. The errors go into `errors`, those of `rule` and `set` under their own names. */
function members(raw, spec, required, errors) {
  const out = {}
  for (const [k, f] of Object.entries(spec)) {
    if (!Object.hasOwn(raw, k)) { if (required.includes(k)) errors[k] ??= 'is required'; continue }
    try { out[k] = f(raw[k]) } catch (e) { for (const [n, t] of Object.entries(e.fields ?? { [k]: e.message })) errors[n] ??= t }
  }
  for (const k of Object.keys(raw)) if (!Object.hasOwn(spec, k)) errors[[...k].filter(printable).slice(0, 40).join('') || 'body'] ??= 'unknown field'
  return out
}
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Float)
/** A number written with a point or an exponent: 1.0 is no whole number for the API, and JSON.parse alone cannot tell it from 1. */
class Float { constructor(v) { this.v = v } }
const strictly = (body) => JSON.parse(body, (_k, v, c) => (typeof v === 'number' && /[.eE]/.test(c?.source ?? '') ? new Float(v) : v))
function parse(raw, spec, required) {
  if (!isObject(raw)) throw invalid({ body: 'a JSON object' })
  const errors = {}
  const out = members(raw, spec, required, errors)
  if (Object.keys(errors).length) throw invalid(errors)
  return out
}
const fields = (f) => Object.assign(new Error('fields'), { fields: f })
const must = (ok, text) => { if (!ok) throw new Error(text) }
const text = (v) => must(typeof v === 'string', 'Input should be a valid string')
const digest = (v) => { text(v); must(/^[0-9a-f]{1,64}$/.test(v), 'a digest is up to 64 hex characters'); return v }
const digestOrNull = (v) => (v === null ? null : digest(v))
const name = (v) => { text(v); must(NAME_RE.test(v), '2 to 64 letters, digits, - and _, starting with a letter'); return v.toLowerCase() }
const maybe = (f) => (v) => (v === null ? null : f(v))
// the names of the characters that the tests send; the API knows them all
const NAMES = { 0xa0: 'NO-BREAK SPACE', 0xad: 'SOFT HYPHEN', 0x200b: 'ZERO WIDTH SPACE', 0x2028: 'LINE SEPARATOR', 0x202e: 'RIGHT-TO-LEFT OVERRIDE', 0x3000: 'IDEOGRAPHIC SPACE', 0xfeff: 'ZERO WIDTH NO-BREAK SPACE' }
const comment = maybe((v) => {
  text(v)
  const odd = [...v].find((c) => /(?! )[\p{Cc}\p{Cf}\p{Cs}\p{Z}]/u.test(c))?.codePointAt(0)
  if (odd !== undefined) throw new Error(`U+${odd.toString(16).toUpperCase().padStart(4, '0')}${NAMES[odd] ? ` (${NAMES[odd]})` : ''} is not allowed: no control, separator or line-break characters (one line; plain spaces only)`)
  must(printable(v), 'printable characters only')
  must(lengthOf(v) <= 256, 'at most 256 characters')
  return v.trim() || null
})
const cidr = (v) => { text(v); return network(v).text }
const entry = (v) => {
  text(v)
  if (REF_RE.test(v) && !v.startsWith('+')) return v
  const n = network(v)
  must(n.bits !== 0, 'an IP set cannot hold a network with the prefix 0')
  return n.text
}
const flag = (v) => { must(typeof v === 'boolean', 'Input should be a valid boolean'); return v }
const short = (v) => { text(v); must(v.length >= 1 && lengthOf(v) <= 128 && printable(v), '1 to 128 printable characters'); return v }
const enumOf = (list) => (v) => { must(list.includes(v), oneOf(list)); return v }

const RULE = { type: enumOf(['in', 'out', 'group']), action: (v) => { text(v); return v }, enable: flag, ...Object.fromEntries(['macro', 'source', 'dest', 'sport', 'dport', 'iface'].map((k) => [k, maybe((v) => { text(v); return v })])),
  proto: maybe(enumOf(PROTOCOLS)), log: maybe(enumOf(LOG_LEVELS)), comment }
const RULE_SPEC = Object.fromEntries(RULE_KEYS.map((k) => [k, RULE[k]]))
function rule(raw) {
  must(isObject(raw), 'Input should be a valid dictionary or instance of Rule')
  const bad = {}
  const got = members(raw, RULE_SPEC, ['type', 'action', 'enable'], bad)
  if (Object.keys(bad).length) throw fields(bad)
  return Object.fromEntries(RULE_KEYS.map((k) => [k, nul(got[k])]))
}
/** `rule_params` of app/fwwrite.py: the rule with its addresses as Proxmox gets them, or 400 with every value that is wrong. noIface: why a rule here has no interface. */
function ruleValues(given, noIface = null) {
  const r = { ...given }
  const bad = {}
  const group = r.type === 'group'
  if (group) {
    if (!/^[A-Za-z][A-Za-z0-9_-]{1,17}$/.test(r.action)) bad.action = 'the name of a security group'
    for (const k of RULE_KEYS) if (r[k] !== null && !['type', 'action', 'enable', 'iface', 'comment'].includes(k)) bad[k] = 'a rule of type group has only the group, an interface and a comment'
  } else if (!['ACCEPT', 'DROP', 'REJECT'].includes(r.action)) bad.action = 'ACCEPT, DROP or REJECT'
  if (r.iface !== null && !/^net\d{1,3}$/.test(r.iface)) bad.iface = 'a network interface of this guest, like net0'
  if (!group) {
    if (r.macro !== null) {
      if (!/^[A-Za-z][A-Za-z0-9_-]{0,127}$/.test(r.macro)) bad.macro = 'the name of a macro'
      for (const k of ['proto', 'sport', 'dport']) if (r[k] !== null) bad[k] = 'a macro brings its own protocol and ports'
    }
    for (const k of ['sport', 'dport']) {
      if (r[k] === null || bad[k]) continue
      try { ports(r[k]); if (!WITH_PORTS.includes(r.proto)) bad[k] = 'ports need the protocol tcp, udp or sctp' } catch (e) { bad[k] = e.message }
    }
    const versions = r.proto === 'icmp' ? [4] : r.proto === 'ipv6-icmp' ? [6] : []
    for (const k of ['source', 'dest']) {
      if (r[k] === null) continue
      try {
        const a = addresses(r[k])
        r[k] = a.text
        if (a.v && versions.length && !versions.includes(a.v)) bad[k] = 'source, destination and protocol are of different IP versions'
        else if (a.v) versions.push(a.v)
      } catch (e) { bad[k] = e.message }
    }
  }
  if (noIface && r.iface !== null) bad.iface = noIface
  if (Object.keys(bad).length) throw invalid(bad)
  return r
}
function optionSet(raw) {
  must(isObject(raw), 'Input should be a valid dictionary or instance of OptionValues')
  const bad = {}
  const got = members(raw, Object.fromEntries(Object.entries(OPTIONS).map(([k, v]) => [k, maybe(v === 'flag' ? flag : enumOf(v))])), [], bad)
  if (Object.keys(bad).length) throw fields(bad)
  return Object.fromEntries(Object.entries(got).filter(([, v]) => v !== null))
}
function unset(raw) {
  must(Array.isArray(raw), 'Input should be a valid list')
  const names = Object.keys(OPTIONS)
  const bad = Object.fromEntries(raw.flatMap((v, i) => (names.includes(v) ? [] : [[`unset.${i}`, oneOf(names)]])))
  if (Object.keys(bad).length) throw fields(bad)
  return raw
}
const groupName = (v) => { text(v); must(/^[A-Za-z][A-Za-z0-9_-]{1,17}$/.test(v), '2 to 18 letters, digits, - and _, starting with a letter'); return v.toLowerCase() }
const limits = (n) => `it limits the addresses net${n} may send from`
/** What the API looks at once every field by itself is right, before the audit's line. */
function together(op, b, at, why = limits, noIface = null) {
  if (b.rule) b.rule = ruleValues(b.rule, noIface)
  if (op === 'options') {
    const given = Object.keys(b.set ?? {})
    const gone = b.unset ?? []
    if (!given.length && !gone.length) throw invalid({ set: 'nothing to change' })
    const twice = given.filter((k) => gone.includes(k)).sort()
    if (twice.length || new Set(gone).size !== gone.length) throw invalid({ [twice[0] ?? 'unset']: 'is named twice' })
  }
  // an IP set ipfilter-net<n>: only its comment may change
  const old = /^(ipset|entry)_/.test(op) ? at.name : null
  const to = op === 'ipset_add' ? b.name : op === 'ipset_edit' && b.rename && b.rename !== old.toLowerCase() ? b.rename : null
  const named = op === 'ipset_add' ? { name: to } : op === 'ipset_edit' ? { name: to && old, rename: to } : { name: old }
  const bad = Object.fromEntries(Object.entries(named).flatMap(([k, v]) => { const m = IPFILTER_RE.exec(v ?? ''); return m ? [[k, `reserved by Proxmox: ${why(m[1])}; change it in Proxmox`]] : [] }))
  if (Object.keys(bad).length) throw invalid(bad)
}

// op → [method, path, the body's fields, the required ones]
const named = { digest, confirm: maybe(short) }
const OPS = {
  options: ['PUT', /^\/options$/, { digest, set: optionSet, unset, confirm: named.confirm }, ['digest']],
  rule_add: ['POST', /^\/rules$/, { digest: digestOrNull, rule, confirm: named.confirm }, ['digest', 'rule']],
  rule_edit: ['PUT', /^\/rules\/([^/]+)$/, { digest, rule, confirm: named.confirm }, ['digest', 'rule'], 'pos'],
  rule_move: ['POST', /^\/rules\/([^/]+)\/move$/, { digest, to: (v) => { must(Number.isInteger(v), 'Input should be a valid integer'); return v }, confirm: named.confirm }, ['digest', 'to'], 'pos'],
  rule_delete: ['DELETE', /^\/rules\/([^/]+)$/, named, ['digest'], 'pos'],
  alias_add: ['POST', /^\/aliases$/, { digest: digestOrNull, name, cidr, comment, confirm: named.confirm }, ['digest', 'name', 'cidr']],
  alias_edit: ['PUT', /^\/aliases\/([^/]+)$/, { digest, cidr, comment, rename: maybe(name), confirm: named.confirm }, ['digest', 'cidr'], 'name'],
  alias_delete: ['DELETE', /^\/aliases\/([^/]+)$/, named, ['digest'], 'name'],
  ipset_add: ['POST', /^\/ipsets$/, { digest: digestOrNull, name, comment }, ['digest', 'name']],
  ipset_edit: ['PUT', /^\/ipsets\/([^/]+)$/, { digest, comment, rename: maybe(name), confirm: named.confirm }, ['digest'], 'name'],
  ipset_delete: ['DELETE', /^\/ipsets\/([^/]+)$/, named, ['digest'], 'name'],
  entry_add: ['POST', /^\/ipsets\/([^/]+)\/entries$/, { digest: digestOrNull, cidr: entry, nomatch: flag, comment, confirm: named.confirm }, ['digest', 'cidr'], 'name'],
  entry_edit: ['PUT', /^\/ipsets\/([^/]+)\/entries$/, { digest, cidr: short, nomatch: flag, comment, confirm: named.confirm }, ['digest', 'cidr'], 'name'],
  entry_delete: ['DELETE', /^\/ipsets\/([^/]+)\/entries$/, { digest, cidr: short, confirm: named.confirm }, ['digest', 'cidr'], 'name'],
}

/** The same for the cluster's objects: a path below /firewall, and [what stands in it]. A guest's operation of the same name takes the same body. */
const OPS_DC = {
  group_add: ['POST', /^\/groups$/, { digest: digestOrNull, name: groupName, comment }, ['digest', 'name'], []],
  group_edit: ['PUT', /^\/groups\/([^/]+)$/, { digest, comment }, ['digest'], ['group']],
  group_delete: ['DELETE', /^\/groups\/([^/]+)$/, named, ['digest'], ['group']],
  // phase 4: the cluster's own rules, `policy_in` and its firewall as a whole
  ...Object.fromEntries(['add', 'edit', 'move', 'delete'].map((verb) => { const [method, path, { confirm: _c, ...spec }, required, k] = OPS[`rule_${verb}`]; return [`cluster_rule_${verb}`, [method, path, spec, required, k ? [k] : []]] })),
  cluster_options: ['PUT', /^\/options$/, { digest, policy_in: maybe(enumOf(['ACCEPT', 'REJECT', 'DROP'])) }, ['digest', 'policy_in'], []],
  enable: ['POST', /^\/enable$/, { digest, enable: flag, confirm: named.confirm }, ['digest', 'enable'], []],
  ...Object.fromEntries(Object.entries(OPS).filter(([op]) => op !== 'options').map(([op, [method, path, spec, required, k]]) => [op, op.startsWith('rule_')
    ? [method, new RegExp(path.source.replace('^', '^\\/groups\\/([^/]+)')), spec, required, k ? ['group', k] : ['group']] : [method, path, spec, required, k ? [k] : []]])),
}
const PATH_WORDS = { pos: 'a rule\'s position is a number', name: 'not a name of an alias or IP set', group: 'not a name of a security group' }

/** @param {{ labs: { acme: any, shared: any }, ME: any, guestOf: (S: any, vmid: number) => any, containers: any }} env labs: fixtures/clu-01-synthetic/firewall-acme-lab.json and -shared.json */
export function createFw02({ labs, ME, guestOf, containers }) {
  let lab = labs.acme // of the session that asks, with its own objects: `enter`
  const st = (S) => (S.fw02 ??= { guard: 'unset', cases: {}, guests: {}, fail: 'none', cluster: 'none', console: null, stated: 'none', copies: {}, nics: {}, clusterFw: true, lab: 'acme', reads: 'ok', dc: null })
  const base = (S) => {
    const it = labs[st(S).lab]
    // node2 on nftables, as in the example: its firewall cannot apply its files
    return st(S).reads === 'nftables' ? { ...it, firewall: { ...it.firewall, nodes: it.firewall.nodes.map((n) => (n.node === 'node2' ? labs.acme.firewall.nodes.find((x) => x.node === 'node2') : n)) } } : it
  }
  const enter = (S) => { lab = { ...base(S), firewall: dc.shown(S, base(S).firewall) } }
  /** A guest of the fixture, with the NICs of ?nics= and the cluster of ?cluster_fw=. */
  const guestIn = (S, vmid) => {
    const f = lab.vms[vmid] && { ...lab.vms[vmid], cluster_enabled: st(S).clusterFw }
    if (!f || !(vmid in st(S).nics)) return f
    const nics = st(S).nics[vmid]
    return { ...f, nics, errors: nics ? f.errors : [...f.errors, { scope: 'guest.config', node: guestOf(S, vmid).node, vmid, error: 'pve_error' }] }
  }
  /** A node whose firewall cannot apply its files: whether its guests are filtered is not known. */
  const faulty = (node) => !!lab.firewall.nodes.find((n) => n.node === node)?.state_detail
  const bare = (r) => Object.fromEntries([...RULE_KEYS, 'icmp_type', 'ipversion', 'errors'].map((k) => [k, nul(r[k])]))
  /** The guest's own firewall in this session: the rows as Proxmox keeps them, and a digest per list. */
  function own(S, vmid) {
    const f = lab.vms[vmid]
    return (st(S).guests[vmid] ??= {
      options: Object.fromEntries(f.options.set.map((k) => [k, f.options.values[k]])), rules: f.rules.map(bare), aliases: clone(f.aliases).map(({ digest: _d, ...a }) => a),
      ipsets: f.ipsets.map((s) => ({ name: s.name, comment: s.comment })), entries: Object.fromEntries(f.ipsets.map((s) => [s.name, clone(s.entries)])),
      dig: { options: f.options.digest, rules: nul(f.rules[0]?.digest), aliases: nul(f.aliases[0]?.digest), ipsets: nul(f.ipsets[0]?.digest), ...Object.fromEntries(f.ipsets.map((s) => [`set:${s.name}`, s.entries_digest])) },
    })
  }
  /** `ipversion` as Proxmox works it out when it reads the file: of the protocol, else of the first address or alias that has one; null: none. */
  function versionOf(g, r) {
    if (['icmp', 'ipv6-icmp'].includes(r.proto)) return r.proto === 'icmp' ? 4 : 6
    for (const v of [r.source, r.dest]) {
      if (!v || v[0] === '+') continue
      const [, scope, n] = /^(?:(dc|guest)\/)?([A-Za-z][A-Za-z0-9_-]+)$/.exec(v) ?? []
      const cidr = n ? [...(scope === 'dc' ? [] : g.aliases), ...(scope === 'guest' ? [] : lab.firewall.aliases)].find((a) => a.name === n.toLowerCase())?.cidr : v
      if (cidr) return cidr.includes(':') ? 6 : 4
    }
    return null
  }
  const redigest = (g, part, set) => {
    const rows = part === 'set' ? g.entries[set] : g[part]
    g.dig[part === 'set' ? `set:${set}` : part] = Array.isArray(rows) && !rows.length ? null : sha(rows)
  }
  const nodeOf = (node) => lab.firewall.nodes.find((n) => n.node === node)
  const groupOf = (n) => lab.firewall.groups.find((g) => g.group === n)
  const valuesOf = (g) => Object.fromEntries(Object.keys(lab.vms[251].options.values).map((k) => [k, g.options[k] ?? DEFAULTS[k] ?? null]))

  // ---- the verdicts of app/fwstate.py and app/fwguard.py, as far as a guest needs them ----
  const ownWhy = (r) => [...(r.enable === false ? ['rule_off'] : []), ...(r.errors ? ['rule_error'] : []), ...(r.type === 'group' && !groupOf(r.action) ? ['group_missing'] : [])]
  function onGuest(certain, iface, on, f, node) {
    const n = nodeOf(node)
    const running = n.services?.[n.backend === 'nftables' ? 'proxmox_firewall' : 'pve_firewall'] === 'running'
    const why = new Set([...certain, ...(f.cluster_enabled ? [] : ['cluster_off']), ...(on ? [] : ['guest_off']),
      ...(!f.nics ? ['unknown'] : f.nics.some((x) => x.firewall && (!iface || x.key === iface)) ? [] : ['nic_off']), ...(running ? [] : ['service_down'])])
    if (why.size > 1) why.delete('unknown') // what is certain is enough
    return { active: why.size === 0, why: CODES.filter((c) => why.has(c)) }
  }
  /** `inbound_after` of app/fwguard.py: the rules in Proxmox's order, a group's in the place of the rule that names it. */
  function inbound(options, rules, f, node, groups = (g) => groupOf(g).rules) {
    const v = { ...DEFAULTS, ...options }
    const there = (r) => !r.iface || !!f.nics?.some((n) => n.key === r.iface)
    // every address is no condition, and neither is the only NIC, nor one of NICs that could not be read
    const none = (k, v) => !v || (['source', 'dest'].includes(k) ? everywhere(v) : k === 'iface' && (!f.nics || (f.nics.length === 1 && f.nics[0].key === v)))
    const free = (r) => ['macro', 'proto', 'source', 'dest', 'sport', 'dport', 'icmp_type', 'iface'].every((k) => none(k, r[k]))
    const accept = []
    let end = null
    rules.forEach((top, pos) => {
      if (end || ownWhy(top).length) return
      const group = top.type === 'group' ? top.action : null
      for (const r of group === null ? [top] : groups(group)) {
        if (ownWhy(r).length || r.type !== 'in') continue
        if (r.action === 'ACCEPT' && r.enable === true && top.enable === true && there(r) && there(top) && !accept.includes(pos)) accept.push(pos)
        if (['DROP', 'REJECT'].includes(r.action) && free(r) && free(top)) { end = { pos, group }; return }
      }
    })
    const { active, why } = onGuest([], null, v.enable, f, node)
    return { facts: { policy_in: v.policy_in, accept_rules: accept, closed_by: accept.length ? null : end, filters_now: active, why, unfiltered_nics: f.nics && f.nics.filter((n) => !n.firewall).map((n) => n.key) }, closed: v.enable !== false && !accept.length && (v.policy_in !== 'ACCEPT' || !!end) }
  }
  /** `_closes` of app/fwwrite.py: the words of 409 `confirm_needed`. */
  function closes({ why, unfiltered_nics: left }) {
    const later = ['cluster_off', 'nic_off', 'unknown'].some((c) => why.includes(c))
    return `${later ? 'Once its firewall filters,' : 'After this change'} the guest accepts no new inbound connection${left?.length ? `${why.includes('nic_off') ? '' : ' on its filtered NICs'} (not filtered: ${left.join(', ')})` : ''}. Type the guest's name to confirm.`
  }
  /** `was_closed` of app/fwguard.py: closed by `inbound` before the change too, and for certain: a DROP from every address of one IP version leaves the other one in. */
  function wasClosed(options, rules, f, node, groups = (g) => groupOf(g).rules) {
    const v = { ...DEFAULTS, ...options }
    if (!f.nics || !inbound(options, rules, f, node, groups).closed) return false
    const there = (r) => !r.iface || !!f.nics?.some((n) => n.key === r.iface)
    const free = (r) => ['macro', 'proto', 'source', 'dest', 'sport', 'dport', 'icmp_type'].every((k) => !r[k]) && (!r.iface || (f.nics?.length === 1 && f.nics[0].key === r.iface))
    for (const top of rules) {
      if (ownWhy(top).length) continue
      for (const r of top.type === 'group' ? groups(top.action) : [top]) {
        if (ownWhy(r).length || r.type !== 'in') continue
        if (r.action === 'ACCEPT') { if (there(r) && there(top)) return false } else if (free(r) && free(top)) return true
      }
    }
    return v.policy_in !== 'ACCEPT'
  }
  const shared = () => ({ aliases: lab.firewall.aliases, entries: Object.fromEntries(lab.firewall.ipsets.map((s) => [s.name, s.entries])), groups: Object.fromEntries(lab.firewall.groups.map((g) => [g.group, g.rules])) })
  /** `verdict` of app/fwnames.py: must the name be typed for a change from `was` to `now` ({ options, rules, aliases, entries }), and the facts. The rules count as they
   * stand and with their names written out to addresses: never less is asked for than without that. */
  function verdict(was, now, f, node, dcWas = shared(), dcNow = dcWas) {
    const before = names(objects(dcWas.aliases, dcWas.entries), objects(was.aliases, was.entries))
    const after = names(objects(dcNow.aliases, dcNow.entries), objects(now.aliases, now.entries), before)
    const all = (x, d, at, closing) => [x.options, x.rules.map((r) => ruleWritten(r, at, closing)), f, node, (g) => d.groups[g].map((r) => ruleWritten(r, at.cluster(), closing))]
    const { facts, closed } = inbound(...all(now, dcNow, after, true))
    const shut = wasClosed(...all(was, dcWas, before, false))
    const plain = inbound(now.options, now.rules, f, node, (g) => dcNow.groups[g]).closed && !wasClosed(was.options, was.rules, f, node, (g) => dcWas.groups[g])
    return { asked: plain || (closed && !shut), was_closed: shut && !plain, inbound_after: facts }
  }
  /** The refusal when Overvisor cannot be running on the stated guest, or when that cannot be told. */
  function statedWrong(S) {
    const { console: n, stated } = st(S)
    if (n === null || n === 'outside') return null
    const guest = guestOf(S, n)
    if (!guest) return missingGuest(n, 'this cluster has no guest with that number')
    if (lab.guests.guests.find((g) => g.vmid === n)?.template) return missingGuest(n, 'that guest is a template')
    if (stated === 'unread') return missingGuest(n, 'it could not be read whether that guest runs', `Check guest ${n} in Proxmox and try again. If Overvisor does not run on it: c${MISSING_FIX}`)
    if (stated === 'paused') return missingGuest(n, 'that guest does not run now: its state is paused')
    return stated === 'stopped' || guest.status === 'stopped' ? missingGuest(n, 'that guest is stopped') : null
  }
  /** LXC-01: a container that is not managed is read only; `blocks` are the policy's rows of its page. The guest that carries Overvisor is named first. */
  const blocksOf = (vmid) => containers[vmid]?.page.data.ct.blocks ?? []
  /** What holds for the whole cluster. */
  function standing(S) {
    const s = st(S)
    if (s.guard !== 'ok') return NOT_SET
    if (!ME[S.role].writes) return NO_OPS
    return CLUSTER[s.cluster] ?? statedWrong(S)
  }
  /** Does Overvisor run on that guest, or can that not be told? */
  function consoleOn(S, vmid) {
    const s = st(S)
    if (s.console === vmid) return STATED
    if (s.cases[vmid] === 'console') return s.console === null ? CONSOLE : disagree(s.console)
    if (s.cases[vmid] === 'agent' && containers[vmid]) return UNKNOWN_CT // a container needs no agent: whatever is stated
    if (s.cases[vmid] === 'agent' && s.console === null) return UNKNOWN // with a statement such a VM can be changed
    return null
  }
  function blocked(S, node, vmid) {
    const no = standing(S) ?? consoleOn(S, vmid)
    if (no) return no
    const blocks = blocksOf(vmid)
    if (blocks.length) return { check: 'not_managed', reason: `Overvisor does not change container ${vmid}. ${blocks.map((b) => b.text).join(' ')}`, fix: 'Change this guest\'s firewall in Proxmox.' }
    return nodeOf(node).backend === 'nftables' ? BACKEND : null
  }

  /** GET …/firewall of one guest. */
  function detail(S, node, vmid) {
    const f = guestIn(S, vmid)
    const no = blocked(S, node, vmid)
    const g = st(S).guests[vmid]
    if (!g) return { ...f, writable: !no, write_blocked: no }
    const values = valuesOf(g)
    const rules = g.rules.map((r, i) => ({ pos: i, ...r, ipversion: versionOf(g, r), digest: g.dig.rules, ...onGuest(ownWhy(r), r.iface, values.enable, f, node) }))
    return {
      ...f, options: { values, set: Object.keys(g.options).sort(), digest: g.dig.options }, enabled: values.enable, rules,
      aliases: g.aliases.map((a) => ({ ...a, digest: g.dig.aliases })), ipsets: g.ipsets.map((s) => ({ ...s, digest: g.dig.ipsets, entries: g.entries[s.name], entries_digest: nul(g.dig[`set:${s.name}`]) })),
      groups: [...new Set(rules.filter((r) => r.type === 'group').map((r) => r.action))].sort(),
      state: !f.nics ? 'unknown' : !f.cluster_enabled ? 'cluster_off' : !values.enable ? 'off' : !f.nics.some((n) => n.firewall) ? 'nic_off' : faulty(node) ? 'unknown' : 'active', writable: !no, write_blocked: no,
    }
  }
  /** vmid: null for the cluster's own list. */
  function refs(S, vmid = null) {
    const g = vmid === null ? { aliases: [], ipsets: [] } : own(S, vmid)
    const rows = (type, scope, list) => list.map((x) => ({ type, scope, name: x.name, ref: `${type === 'ipset' ? '+' : ''}${scope}/${x.name}`, comment: nul(x.comment) }))
    return [...rows('alias', 'dc', lab.firewall.aliases), ...rows('alias', 'guest', g.aliases), ...rows('ipset', 'dc', lab.firewall.ipsets), ...rows('ipset', 'guest', g.ipsets),
      { type: 'ipset', scope: 'sdn', name: 'vnet1-all', ref: '+sdn/vnet1-all', comment: 'VNet vnet1' }]
  }

  // ---- what a write does: { rules, options } afterwards, `apply`, and which name is typed ----
  function plan(S, op, vmid, b, at) {
    const f = guestIn(S, vmid)
    const g = own(S, vmid)
    const changed = () => new Refused(409, 'changed', CHANGED)
    const same = (part) => { if (g.dig[part] !== b.digest) throw changed() }
    const missing = (t) => new Refused(404, 'not_found', t)
    const known = (kind) => (v) => refs(S, vmid).some((r) => r.type === kind && r.ref === v)
    const p = { options: g.options, rules: g.rules, aliases: g.aliases, entries: g.entries }
    if (op === 'options') {
      same('options')
      p.options = Object.fromEntries(Object.entries({ ...g.options, ...(b.set ?? {}) }).filter(([k]) => !(b.unset ?? []).includes(k)))
      return { ...p, asks: true, apply: () => { g.options = p.options; redigest(g, 'options') } }
    }
    if (op.startsWith('rule_')) {
      same('rules')
      const row = g.rules[at.pos]
      if (op !== 'rule_add' && !row) throw missing(`There is no rule ${at.pos}`)
      const set = (rules) => ({ ...p, rules, apply: () => { g.rules = rules; redigest(g, 'rules') } })
      if (op === 'rule_move') {
        if (b.to === at.pos || b.to < 0 || b.to >= g.rules.length) throw invalid({ to: `another position, from 0 to ${g.rules.length - 1}` })
        const rest = g.rules.filter((_, i) => i !== at.pos)
        return { ...set([...rest.slice(0, b.to), row, ...rest.slice(b.to)]), asks: true }
      }
      if (op === 'rule_delete') return { ...set(g.rules.filter((_, i) => i !== at.pos)), asks: true }
      const r = b.rule
      const bad = {}
      if (r.type === 'group' && !groupOf(r.action)) bad.action = 'there is no security group of that name'
      if (r.macro !== null && !MACROS.some((m) => m.macro === r.macro)) bad.macro = 'Proxmox has no macro of that name'
      for (const k of ['source', 'dest']) if (r[k] && REF_RE.test(r[k]) && (r[k].replace(/^\+/, '').length > 64 || !known(r[k][0] === '+' ? 'ipset' : 'alias')(r[k]))) bad[k] = 'this guest may name no alias or IP set like that'
      if (r.iface !== null && !(f.nics?.map((n) => n.key) ?? ['net0', 'net1']).includes(r.iface)) bad.iface = 'this guest has no such network interface'
      if (row?.icmp_type && !['icmp', 'ipv6-icmp'].includes(r.proto)) bad.proto = 'this rule has an ICMP type, which stays: keep its protocol, or delete the rule and add a new one'
      if (Object.keys(bad).length) throw invalid(bad)
      const now = bare({ ...r, icmp_type: op === 'rule_edit' ? row.icmp_type : null })
      if (op === 'rule_add' && g.rules[0] && [...RULE_KEYS, 'icmp_type'].every((k) => nul(g.rules[0][k]) === now[k])) throw invalid({ rule: 'the same rule is rule 0 already' })
      return op === 'rule_add' ? { ...set([now, ...g.rules]), asks: true } : { ...set(g.rules.map((x, i) => (i === at.pos ? now : x))), asks: true }
    }
    const alias = op.startsWith('alias_')
    const what = alias ? 'alias' : 'IP set'
    const part = alias ? 'aliases' : 'ipsets'
    const row = at.name ? g[part].find((x) => x.name.toLowerCase() === at.name.toLowerCase()) : null
    if (op.startsWith('entry_')) {
      if (!row) throw missing('This guest has no IP set of that name')
      const rows = g.entries[row.name]
      if (nul(g.dig[`set:${row.name}`]) !== b.digest) throw changed()
      const set = (now) => ({ ...p, entries: { ...g.entries, [row.name]: now }, asks: true, apply: () => { g.entries[row.name] = now; redigest(g, 'set', row.name) } })
      const one = { cidr: b.cidr, nomatch: b.nomatch ?? false, comment: nul(b.comment), errors: null }
      if (op === 'entry_add') {
        if (REF_RE.test(b.cidr) && !known('alias')(b.cidr)) throw invalid({ cidr: 'this guest may name no alias like that' })
        if (rows.some((e) => e.cidr === b.cidr)) throw invalid({ cidr: 'is in this IP set already' })
        return set([...rows, one].sort((x, y) => (x.cidr < y.cidr ? -1 : 1))) // Proxmox writes them in the order of their text
      }
      if (!rows.some((e) => e.cidr === b.cidr)) throw missing('This IP set has no such entry')
      if (!/^[A-Za-z0-9._:/-]{1,128}$/.test(b.cidr) || b.cidr === '.' || b.cidr.includes('..')) throw invalid({ cidr: 'Overvisor cannot name this entry to Proxmox: change it in Proxmox' })
      return set(op === 'entry_delete' ? rows.filter((e) => e.cidr !== b.cidr) : rows.map((e) => (e.cidr === b.cidr ? { ...one, errors: e.errors } : e)))
    }
    same(part)
    if (at.name && !row) throw missing(`This guest has no ${what} of that name`)
    const free = (n, k) => { if (g[part].some((x) => x.name === n)) throw invalid({ [k]: 'this guest has one of that name already' }) }
    const usedBy = (n) => {
      const forms = (alias ? [n, `guest/${n}`] : [`+${n}`, `+guest/${n}`]).map((x) => x.toLowerCase())
      const hit = (v) => String(v ?? '').split(',').some((x) => forms.includes(x.trim().toLowerCase()))
      return [...g.rules.flatMap((r, i) => (hit(r.source) || hit(r.dest) ? [{ rule: i }] : [])),
        ...(alias ? g.ipsets.flatMap((s) => g.entries[s.name].filter((e) => hit(e.cidr)).map((e) => ({ ipset: s.name, cidr: e.cidr }))) : [])]
    }
    /** An alias that an entry of ipfilter-net<n> names, or a name that such an entry uses: 400 for these fields. */
    const filtered = (n, params) => {
      const sets = alias ? [...new Set(usedBy(n).flatMap((u) => (IPFILTER_RE.test(u.ipset ?? '') ? [u.ipset] : [])))].sort() : []
      if (!sets.length || !params.length) return
      const t = `reserved by Proxmox: ${sets.join(', ')} names this alias and limits the addresses ${sets.map((s) => `net${IPFILTER_RE.exec(s)[1]}`).join(', ')} may send from; change it in Proxmox`
      throw invalid(Object.fromEntries(params.map((k) => [k, t])))
    }
    const unused = (used = usedBy(row.name), why = '') => {
      if (used.length) throw new Refused(409, 'in_use', `This ${what} is still used by ${used.slice(0, 5).map((u) => ('rule' in u ? `rule ${u.rule}` : `IP set ${u.ipset}`)).join(', ')}${used.length > 5 ? ' and others' : ''}${why}`, { used_by: used })
    }
    /** A new name that a rule, or for an alias an entry of the guest's sets, has without a scope: so far that is the cluster's object, or SDN's. */
    const takesNoPlace = (n) => {
      const uses = (v) => String(v ?? '').split(',').some((x) => x.trim().toLowerCase() === (alias ? n : `+${n}`))
      const used = [...g.rules.flatMap((r, i) => (uses(r.source) || uses(r.dest) ? [{ rule: i }] : [])),
        ...(alias ? g.ipsets.flatMap((s) => g.entries[s.name].filter((e) => uses(e.cidr)).map((e) => ({ ipset: s.name, cidr: e.cidr }))) : [])]
      const theirs = refs(S, vmid).find((r) => r.scope !== 'guest' && r.type === (alias ? 'alias' : 'ipset') && r.name.toLowerCase() === n)
      if (!used.length || !theirs) return
      const by = `${used.slice(0, 5).map((u) => ('rule' in u ? `rule ${u.rule}` : `IP set ${u.ipset}`)).join(', ')}${used.length > 5 ? ' and others' : ''}`
      throw new Refused(409, 'in_use', `This name is still used by ${by}: there it means ${theirs.scope === 'sdn' ? 'SDN\'s' : 'the cluster\'s'} ${what}, and would mean this guest's instead`, { used_by: used })
    }
    const save = (fn) => ({ ...p, apply: () => { fn(); g[part].sort((x, y) => x.name.localeCompare(y.name)); redigest(g, part) } })
    const values = (n) => ({ name: n, ...(alias ? { cidr: b.cidr } : {}), comment: nul(b.comment), ...(alias ? { ipversion: b.cidr.includes(':') ? 6 : 4 } : {}) })
    if (op.endsWith('_add')) {
      free(b.name, 'name')
      filtered(b.name, ['name'])
      takesNoPlace(b.name)
      return { ...save(() => { g[part].push(values(b.name)); if (!alias) { g.entries[b.name] = []; g.dig[`set:${b.name}`] = null } }), ...(alias ? { aliases: [...g.aliases, values(b.name)], asks: true } : {}) }
    }
    if (op.endsWith('_edit')) {
      const to = b.rename && b.rename !== row.name ? b.rename : row.name
      const renamed = to !== row.name
      filtered(row.name, [...(b.cidr === row.cidr ? [] : ['cidr']), ...(renamed ? ['rename'] : [])])
      if (renamed) { free(to, 'rename'); filtered(to, ['rename']); unused() }
      if (alias && b.cidr.includes(':') !== row.cidr.includes(':')) unused(usedBy(row.name).filter((u) => 'rule' in u), ': a rule that names it would mix IPv4 and IPv6')
      if (renamed) takesNoPlace(to)
      const now = alias ? { aliases: g.aliases.map((x) => (x === row ? values(to) : x)) } : { entries: Object.fromEntries(Object.entries(g.entries).map(([n, rows]) => [n === row.name ? to : n, rows])) }
      return { ...save(() => {
        g[part] = g[part].map((x) => (x === row ? values(to) : x))
        if (!alias && to !== row.name) { g.entries[to] = g.entries[row.name]; g.dig[`set:${to}`] = g.dig[`set:${row.name}`]; delete g.entries[row.name] }
      }), ...now, asks: true }
    }
    filtered(row.name, ['name'])
    unused()
    if (!alias && g.entries[row.name].length) throw new Refused(409, 'not_empty', `This IP set still has ${g.entries[row.name].length} entries: remove them first`, { entries: g.entries[row.name].length })
    return { ...save(() => { g[part] = g[part].filter((x) => x !== row) }), ownName: row.name }
  }

  const FAILS = Object.fromEntries([502, 503, 504, 595, 596, 597, 598, 599].map((s) => [`lost-${s}`, { saves: true, status: 504, body: { error: 'write_uncertain', upstream_status: s,
    detail: `Proxmox answered ${s}: it is not known whether the change was saved. It was not sent again: look at the current values before you try again.` } }]))
  const halfway = (status, found) => ({ status: 504, body: { error: 'write_uncertain', upstream_status: status,
    detail: `Proxmox answered ${status} (disk full), and this guest's firewall ${found}. It is not known whether this change was saved. It was not sent again: look at the current values before you try again.` } })
  Object.assign(FAILS, {
    ...Object.fromEntries([500, 501, 505].map((s) => [`saved-${s}`, { saves: true, ...halfway(s, 'is not what it was before') }])),
    'refuse-unread': halfway(500, 'could not be read again'),
    'old-digest': { status: 409, body: { error: 'changed', detail: CHANGED } },
    refuse: { status: 502, body: { error: 'pve_refused', upstream_status: 500, detail: 'disk full' } },
    names: { status: 502, body: { error: 'pve_refused', upstream_status: 400, detail: 'Parameter verification failed.', errors: { cidr: 'no' } } },
    silent: { saves: true, status: 504, body: { error: 'write_uncertain', detail: 'The request reached Proxmox but no answer came back: it is not known whether the change was saved. It was not sent again: look at the current values before you try again.' } },
    'lost-node': FAILS['lost-596'], // the node that asked another node for it got no answer
    token: { status: 502, body: { error: 'pve_unauthorized', upstream_status: 403 } },
    audit: { status: 500, body: { error: 'audit_failed', detail: 'The audit log could not be written, so nothing was sent to Proxmox.' } },
  })
  /** What a refusal says of a guest's firewall, said of the cluster's objects. */
  const ofIt = (n) => n && { ...n, fix: n.fix.replace(/this guest's firewall|its firewall/, 'it') }
  const dc = createFw03({ st, base, own, guestIn, bare, versionOf, sha, verdict, ownWhy, onGuest: (...a) => onGuest(...a), refs, macros: MACROS, standing: (S) => ofIt(standing(S)), consoleOn: (S, vmid) => ofIt(consoleOn(S, vmid)),
    inbound: (...a) => inbound(...a),
    setGuest(S, vmid, part, rows, set) {
      const g = own(S, vmid)
      if (part !== 'set') { g[part] = rows; redigest(g, part); return }
      if (!g.entries[set]) { g.ipsets.push({ name: set, comment: null }); redigest(g, 'ipsets') }
      g.entries[set] = rows
      redigest(g, 'set', set)
    } })
  /** One guest's change after everything that needs no read: every refusal, then as `decide` of mock-fw03.mjs. */
  function decide(S, op, node, vmid, b, at) {
    const guest = guestOf(S, vmid)
    if (!guest || !lab.vms[vmid]) throw new Refused(404, 'not_found', `No guest ${vmid} in the cluster`)
    if (guest.node !== node) throw new Refused(409, 'moved', `Guest ${vmid} moved to ${guest.node}`, { node: guest.node })
    const no = blocked(S, node, vmid)
    if (no?.check === 'not_managed') throw new Refused(409, 'not_managed', no.reason, { blocks: blocksOf(vmid) })
    if (no) throw new Refused(409, 'lockout_guard', `${no.reason} ${no.fix}`, no)
    if (st(S).fail === 'read') throw new Unread()
    if (st(S).cases[vmid] === 'locked') throw new Refused(409, 'locked', 'The guest is locked (backup): a task is working on it. Wait until it has ended.')
    const loads = (after, mine) => { const n = dc.dc(S).options.enable && dc.notLoaded(S, undefined, after, node, mine); if (n) throw new Refused(409, 'lockout_guard', `${n.reason} ${n.fix}`, n) }
    loads(false)
    const p = plan(S, op, vmid, b, at)
    loads(true, { vmid, options: { ...own(S, vmid).options, ...p.options }, rules: p.rules ?? own(S, vmid).rules })
    const { asked, ...facts } = verdict(own(S, vmid), p, guestIn(S, vmid), node)
    const open = !!p.asks && asked && b.confirm !== (guest.config.name ?? guest.config.hostname)
    return { ownName: p.ownName, open: open && new Refused(409, 'confirm_needed', closes(facts.inbound_after), facts), facts, apply: p.apply }
  }
  class Unread extends Refused { constructor() { super(502, 'pve_error'); this.answer = { status: 502, body: { error: 'pve_error', upstream_status: 400 } } } }
  /** guest: { node, vmid }, null for the cluster's objects. */
  function write(S, method, guest, tail, headers, raw, sent) {
    const me = ME[S.role]
    if (S.mode === 'signed_out') return { status: 401, body: { error: 'unauthenticated', detail: 'missing token' } }
    if (headers['x-overvisor-intent'] !== '1') throw new Refused(403, 'csrf', 'Missing X-Overvisor-Intent header')
    if (!me.roles.includes('admin')) throw new Refused(403, 'forbidden', 'Needs overvisor-admins')
    if (!me.writes) throw new Refused(503, 'writes_not_configured', me.writes_reason)
    const s = st(S)
    const checking = tail === '/check'
    if (checking && s.fail === 'limit') throw new Refused(429, 'rate_limited', 'Too many checks in a minute; wait a moment')
    if (!checking && s.fail === 'busy') throw new Refused(429, 'rate_limited', 'More than 30 changes in a minute; wait a moment')
    const ops = guest ? OPS : OPS_DC
    const keys = (k) => [ops[k][4] ?? []].flat()
    let op, where = {}, body = raw
    if (raw === undefined) throw invalid({ body: 'not JSON' })
    if (checking) {
      if (isObject(raw)) ({ op, ...body } = raw)
      if (typeof op !== 'string' || !Object.hasOwn(ops, op)) throw invalid({ op: `one of ${Object.keys(ops).join(', ')}` })
      for (const k of keys(op)) { where[k] = String(body[k]); delete body[k] }
    } else {
      op = Object.keys(ops).find((k) => ops[k][0] === method && ops[k][1].test(tail))
      if (!op) return null
      where = Object.fromEntries(keys(op).map((k, i) => [k, ops[op][1].exec(tail)[i + 1]]))
    }
    const [, , spec, required] = ops[op]
    const at = {}
    for (const [k, v] of Object.entries(where)) {
      if (!(k === 'pos' ? /^\d{1,5}$/ : NAME_RE).test(v)) throw new Refused(400, 'bad_request', PATH_WORDS[k])
      at[k] = k === 'pos' ? Number(v) : v
    }
    const b = parse(body, spec, required)
    together(op, b, at, guest ? limits : (n) => `a set of that name limits the addresses a guest's net${n} may send from`, op.startsWith('cluster_rule_') ? NO_IFACE : null)
    if (!guest) dc.allowed(op, b)
    if (!checking && s.fail === 'audit') return FAILS.audit // before every read, and so before the guard
    if (s.fail === 'unreachable') return { status: 503, body: { error: 'cluster_unreachable' } }
    if (!guest && s.fail === 'read' && !(op === 'enable' && !b.enable)) throw new Unread() // cluster/resources, before the guard
    const p = guest ? decide(S, op, guest.node, guest.vmid, b, at) : dc.decide(S, op, b, at)
    if (checking) return { status: 200, body: { ok: true, confirm_needed: !!p.open || (!!p.ownName && b.confirm !== p.ownName), ...p.facts } }
    if (p.open) throw p.open
    if (p.ownName && b.confirm !== p.ownName) throw new Refused(409, 'confirm_mismatch', `Type the name (${p.ownName}) to confirm`)
    const noWay = p.arms && dc.state(S)
    if (noWay) return noWay
    S.writes.push({ method, path: `${guest ? `/vms/${guest.node}/${guest.vmid}` : ''}/firewall${tail}`, body: sent })
    const { saves, ...failed } = FAILS[s.fail] ?? { saves: true }
    if (saves) p.apply()
    const watch = p.begin && (!failed.status || failed.body.error === 'write_uncertain') ? { watch: p.begin() } : {}
    if (failed.status) return guest ? failed : JSON.parse(JSON.stringify(failed).replaceAll('this guest\'s firewall', 'the cluster\'s firewall').replaceAll('This guest\'s firewall', 'The cluster\'s firewall'))
    enter(S)
    return { status: 200, body: { ok: true, ...(guest ? { firewall: s.fail === 'unread' ? null : detail(S, guest.node, guest.vmid) } : { firewall: null, objects: null, ...(p.watched ? { watch: null } : {}), ...watch }) // the page asks for them itself
      } }
  }
  /** What the API read last, while that is young. A write drops it, and so does a check that answers `changed`. */
  function copy(S, k, read) {
    const { copies } = st(S)
    enter(S)
    if (!(Date.now() - copies[k]?.at < COPY)) copies[k] = { at: Date.now(), data: clone(read()) }
    return copies[k].data
  }

  return {
    detail: (S, node, vmid) => copy(S, vmid, () => detail(S, node, vmid)),
    /** GET /firewall, /firewall/objects and /firewall/choices. The first two come from one read of the cluster. */
    firewall: (S) => copy(S, 'dc', () => ({ firewall: dc.firewall(S), objects: dc.objects(S) })).firewall,
    objects: (S) => copy(S, 'dc', () => ({ firewall: dc.firewall(S), objects: dc.objects(S) })).objects,
    doors: (S) => copy(S, 'doors', () => dc.doors(S)),
    watch: (S) => dc.watch(S), // no copy: it is asked every 2 s
    clusterChoices: (S) => { enter(S); return dc.choices(S) },
    fails: (S) => st(S).fail,
    /** The Guests list with this session's changes. */
    guests: (S) => (enter(S), { ...lab.guests, guests: lab.guests.guests.map((g) => {
      if (!st(S).guests[g.vmid] && st(S).clusterFw) return g
      const d = detail(S, g.node, g.vmid)
      return { ...g, enabled: d.enabled, state: d.state, rules: d.rules.length, rules_on: d.rules.filter((r) => r.enable).length }
    }) }),
    choices: (S, vmid) => (enter(S), { macros: MACROS, refs: refs(S, vmid), errors: [] }),
    /** null: not a route of this file. */
    handle(S, req, url, raw) {
      const m = /^\/api\/v1\/(?:clusters\/acme-lab\/)?(?:vms\/([a-z0-9-]+)\/(\d+)\/)?firewall(\/.*)$/.exec(url.pathname)
      if (!m || req.method === 'GET') return null
      const guest = m[2] ? { node: m[1], vmid: Number(m[2]) } : null
      enter(S)
      let exact
      try { exact = strictly(req.text) } catch { /* not JSON */ }
      let out
      try { out = write(S, req.method, guest, m[3], req.headers, exact, raw) } catch (e) { if (!(e instanceof Refused)) throw e; out = e.answer }
      if (m[3] !== '/check' || out?.body.error === 'changed') { if (guest) { delete st(S).copies[guest.vmid]; delete st(S).copies.dc } else st(S).copies = {} }
      return out
    },
    hook(S, q) {
      const s = st(S)
      const vmid = Number(q.get('vmid'))
      if (q.get('copy') !== 'old') s.copies = {}
      if (q.has('lab')) Object.assign(s, { lab: q.get('lab'), guests: {}, dc: null })
      enter(S)
      if (q.has('dc')) s.reads = q.get('dc')
      if (q.has('state')) dc.patch(S, JSON.parse(q.get('state')))
      dc.hook(S, q)
      if (q.has('cluster')) s.cluster = q.get('cluster')
      if (q.has('console_guest')) s.console = { none: null, outside: 'outside' }[q.get('console_guest')] ?? (Number(q.get('console_guest')) || null)
      if (q.has('stated')) s.stated = q.get('stated')
      if (q.has('guard')) s.guard = q.get('guard')
      if (q.has('fail')) s.fail = q.get('fail')
      if (q.has('cluster_fw')) s.clusterFw = q.get('cluster_fw') !== 'off'
      if (q.has('case')) s.cases[vmid] = q.get('case')
      if (q.has('nics')) {
        const n = (key, firewall) => ({ key, bridge: 'vmbr0', firewall })
        own(S, vmid)
        s.nics[vmid] = { second: [n('net0', true), n('net1', false)], three: [n('net0', false), n('net1', true), n('net2', false), n('net10', false)], off: [n('net0', false)], none: [], unread: null }[q.get('nics')]
        if (q.get('nics') === 'as-read') delete s.nics[vmid]
      }
      if (q.get('contract')) {
        const g = own(S, vmid)
        g.aliases.push({ name: 'spare', cidr: '10.20.0.81', comment: null, ipversion: 4 })
        g.ipsets.push({ name: 'members', comment: 'Web servers' }, { name: 'zspare', comment: 'Not used' })
        g.entries.zspare = []
        g.entries.members = [['10.20.0.68', false, null], ['10.20.1.0/24', false, 'Second'], ['2001:db8::68', true, null]].map(([c, nomatch, t]) => ({ cidr: c, nomatch, comment: t, errors: null }))
        g.dig['set:zspare'] = null
        redigest(g, 'aliases'); redigest(g, 'ipsets'); redigest(g, 'set', 'members')
      }
      if (q.has('elsewhere')) {
        const g = own(S, vmid)
        const pos = Number(q.get('pos') ?? 0)
        const how = q.get('elsewhere')
        if (how === 'insert') g.rules.unshift(bare({ type: 'in', action: 'ACCEPT', enable: true, macro: 'SSH', source: '+dc/management' }))
        if (how === 'edit') g.rules[pos] = { ...g.rules[pos], comment: 'Changed elsewhere' }
        if (how === 'delete') g.rules.splice(pos, 1)
        if (how === 'icmp') g.rules[pos] = bare({ type: 'in', action: 'ACCEPT', enable: true, proto: 'icmp', icmp_type: 'echo-request' })
        if (how === 'options') g.options.policy_out = 'REJECT'
        if (how === 'alias-gone') g.aliases.shift()
        if (how === 'use-spare') { g.rules[0] = bare({ type: 'in', action: 'ACCEPT', enable: false, source: 'guest/spare' }); g.entries.members.push({ cidr: 'guest/spare', nomatch: false, comment: null, errors: null }) }
        const named = { 'filter-spare': ['guest/spare'], 'filter-bare': ['spare'], 'filter-office': ['office'], 'filter-two': ['guest/spare', 'guest/spare'] }[how] ?? []
        named.forEach((cidr, i) => {
          const set = `ipfilter-net${i}`
          if (!g.entries[set]) { g.entries[set] = []; g.ipsets.push({ name: set, comment: null }); g.ipsets.sort((x, y) => (x.name < y.name ? -1 : 1)); redigest(g, 'ipsets') }
          g.entries[set].push({ cidr, nomatch: false, comment: null, errors: null })
          redigest(g, 'set', set)
        })
        if (how === 'twins') g.rules = [0, 1].map(() => bare({ type: 'in', action: 'ACCEPT', enable: true, proto: 'tcp', dport: '443' }))
        if (how === 'closed-above') g.rules = [bare({ type: 'in', action: 'ACCEPT', enable: true }), bare({ type: 'in', action: 'DROP', enable: true })]
        if (how === 'no-rules') g.rules = []
        if (how === 'open-policy') { g.rules = []; g.options.policy_in = 'ACCEPT' }
        if (how === 'one-rule') g.rules = [bare({ type: 'in', action: 'ACCEPT', enable: true })]
        const from = (action, source, more = {}) => bare({ type: 'in', action, enable: true, source, ...more })
        const net = (cidr) => [{ cidr, nomatch: false, comment: null, errors: null }]
        if (how === 'only-members') { g.rules = [from('ACCEPT', '+guest/members', { proto: 'tcp', dport: '443' })]; g.entries.members = net('10.20.1.0/24') }
        if (how === 'drops') { g.rules = [from('DROP', '+guest/zspare'), from('DROP', 'guest/spare'), from('ACCEPT', null)]; g.entries.zspare = net('0.0.0.0/1') }
        if (how === 'bare') g.rules = [from('ACCEPT', 'office'), from('ACCEPT', '+printers'), from('ACCEPT', '+vnet1-all')]
        for (const k of ['options', 'rules', 'aliases']) redigest(g, k)
        for (const k of ['members', 'zspare']) if (g.entries[k]) redigest(g, 'set', k)
      }
      return { ok: true }
    },
  }
}
