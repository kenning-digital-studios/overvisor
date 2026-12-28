// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: the words of the firewall pages. overvisor-api (api/app/fwstate.py) decides whether a rule filters; this module
// turns its codes into a status and the reasons, without deciding anything again. One rule stands above the others:
// what could not be read is "unknown", with the part and the reason; never off, empty or unused.
//
// A status is { tone, label, why }: tone good | warn | bad | none | unknown, label the chip, why the reasons in words.

/** @typedef {{ scope: string, node: string|null, vmid: number|null, error: string }} FwError */
/** @typedef {{ tone: 'good'|'warn'|'bad'|'none'|'unknown', label: string, why: string[] }} Status */

export const NOT_ACTIVE = 'Not active'
export const UNKNOWN = 'Unknown'
const uniq = (list) => [...new Set(list)]
const list = (names) => (names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`)
export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

// ---- what could not be read ----

const ERRORS = {
  not_permitted: 'Proxmox does not permit it',
  unreachable: 'no answer',
  timeout: 'no answer in time',
  pve_error: 'Proxmox answered with an error or a value that makes no sense',
}
const PARTS = {
  nodes: 'the list of nodes', guests: 'the list of guests',
  'cluster.rules': 'the cluster rules', 'cluster.groups': 'the list of security groups',
  'cluster.aliases': 'the aliases', 'cluster.ipsets': 'the list of IP sets', 'cluster.vnets': 'the list of VNets',
  node: 'everything', 'node.options': 'the firewall options', 'node.rules': 'the rules',
  guest: 'everything', 'guest.config': 'the NICs', 'guest.options': 'the firewall options', 'guest.rules': 'the rules',
  'guest.aliases': 'the aliases', 'guest.ipsets': 'the list of IP sets',
  // NET-01 (api/app/netview.py)
  'cluster.status': 'the addresses of the nodes', 'cluster.corosync': 'the cluster\'s links', 'cluster.options': 'the datacenter options', storage: 'the list of storages',
  'sdn.zones': 'the list of SDN zones', 'sdn.vnets': 'the list of SDN VNets',
  // SDN-01 (api/app/sdnview.py)
  'cluster.resources': 'the list of guests and the state of the zones', network: 'the network and what is staged in it', 'sdn.controllers': 'the SDN controllers', 'sdn.fabrics': 'the SDN fabrics',
  'sdn.route-maps': 'the SDN route maps', 'sdn.prefix-lists': 'the SDN prefix lists',
}

/** The part an error names, in words, without whose it is. @param {string} scope */
export function partText(scope) {
  if (Object.hasOwn(PARTS, scope)) return PARTS[scope]
  const i = scope.indexOf('/')
  const [head, name] = i < 0 ? [scope, ''] : [scope.slice(0, i), scope.slice(i + 1)]
  if (name && head === 'cluster.groups') return `the rules of security group ${name}`
  if (name && (head === 'cluster.ipsets' || head === 'guest.ipsets')) return `the entries of IP set ${name}`
  if (name && head === 'cluster.vnets') return `the firewall rules of VNet ${name}`
  if (name && head === 'sdn.subnets') return `the subnets of VNet ${name}`
  if (name && head === 'sdn.content') return `the reason for the error of zone ${name}`
  if (name && head === 'node.services') return `the state of the service ${name}`
  return scope
}

/** Why, in words. An offline node was not asked at all: the API then says unreachable about all of it. @param {FwError} e */
export const errorWhy = (e) => (e.error === 'unreachable' && e.scope === 'node' ? 'the node is offline' : e.error === 'unreachable' && e.scope === 'guest' ? 'its node is offline' : ERRORS[e.error] ?? String(e.error))

const guestName = (vmid, nameOf) => nameOf?.(vmid) ?? `guest ${vmid}`
/** "the rules of node3 (no answer in time)". @param {FwError} e @param {(vmid: number) => string|undefined} [nameOf] */
export function errorText(e, nameOf) {
  const of = e.vmid != null ? ` of ${guestName(e.vmid, nameOf)}` : e.node ? ` of ${e.node}` : ''
  return `${partText(e.scope)}${of} (${errorWhy(e)})`
}

/** Several answers name the same unread part: each once. @param {(FwError[]|null|undefined)[]} lists @returns {FwError[]} */
export function mergeErrors(...lists) {
  const seen = new Map()
  for (const e of lists.flatMap((l) => l ?? [])) {
    const k = `${e.scope}|${e.node}|${e.vmid}|${e.error}`
    if (!seen.has(k)) seen.set(k, e)
  }
  return [...seen.values()]
}

/** The same part and reason for many nodes or guests is one line. @param {FwError[]} errors */
export function groupErrors(errors) {
  const out = new Map()
  for (const e of errors) {
    const kind = e.vmid != null ? 'guest' : e.node ? 'node' : 'cluster'
    const k = `${kind}|${e.scope}|${errorWhy(e)}`
    if (!out.has(k)) out.set(k, { key: k, kind, part: partText(e.scope), why: errorWhy(e), of: [] })
    out.get(k).of.push(kind === 'guest' ? e.vmid : e.node)
  }
  return [...out.values()]
}

/** The reasons for an "unknown": the unread parts that `pick` chooses, at most three. */
function unread(errors, pick, nameOf) {
  const hits = (errors ?? []).filter(pick)
  if (!hits.length) return ['Proxmox\'s answer does not say enough to tell']
  const more = hits.length - 3
  return [`could not be read: ${hits.slice(0, 3).map((e) => errorText(e, nameOf)).join('; ')}${more > 0 ? `; and ${more} more, listed above` : ''}`]
}
/** Errors that a node's own firewall depends on. */
const ofNode = (node) => (e) => e.scope === 'nodes' || (e.node === node && e.vmid == null)
/** Errors that one guest's firewall depends on. The node's own rules and options say nothing about it, but its backend is one. */
const ofGuest = (vmid, node) => (e) => e.vmid === vmid || ((e.vmid == null && e.node === node) && e.scope !== 'node.rules') || e.scope === 'nodes'
/** Why a part of the cluster's own answer is null. @param {string} scope */
export const partWhy = (errors, scope, node = null, vmid = null, nameOf = undefined) =>
  unread(errors, (e) => (vmid != null ? e.vmid === vmid : node != null ? e.node === node && e.vmid == null : true)
    && (e.scope === scope || e.scope === scope.split('/')[0] || (vmid != null && e.scope === 'guest') || (node != null && e.scope === 'node')), nameOf)[0]

// ---- one rule ----

export const TYPES = { in: 'In', out: 'Out', forward: 'Forward', group: 'Group' }

/** Is the rule switched on? Null: Proxmox's value for it is not a flag. */
export const ruleOn = (r) => (r.enable ? true : r.why.includes('rule_off') || (r.applies ?? []).some((a) => a.why.includes('rule_off')) ? false : null)
const ENABLE_ODD = 'Proxmox\'s value for whether this rule is on makes no sense'
/** Why nobody can tell about a rule: its own `enable`, then what was not read. */
function unsureWhy(r, errors, pick, nameOf) {
  const odd = r.enable === null ? [ENABLE_ODD] : []
  return odd.length && !(errors ?? []).some(pick) ? odd : [...odd, ...unread(errors, pick, nameOf)]
}

/** What Proxmox says about a rule or an IP set entry: "Proxmox reports an error: source: no such alias". */
export const reportedErrors = (errors) =>
  `Proxmox reports an error: ${Object.entries(errors ?? {}).map(([k, t]) => `${k}: ${t}`).join('; ') || 'without a text'}`

const SERVICE = { iptables: ['pve_firewall', 'pve-firewall'], nftables: ['proxmox_firewall', 'proxmox-firewall'] }
/** "pve-firewall on node1 is dead". @param {any} n one row of /firewall `nodes` */
export function serviceDown(n) {
  const [key, name] = SERVICE[n?.backend] ?? []
  const word = key && n.services?.[key]
  // the row can be of another moment than the verdict: "not running (Proxmox says: running)" would contradict itself
  return name ? `the service ${name} on ${n.node} is not running${word && word !== 'running' ? ` (Proxmox says: ${word})` : ''}` : 'the firewall service of the node is not running'
}

/** @param {any} r @param {string[]} why @returns {Status} */
function notActive(r, codes, why) {
  const bad = codes.includes('rule_error') || codes.includes('service_down')
  return { tone: bad ? 'bad' : codes.every((c) => c === 'rule_off') ? 'none' : 'warn', label: NOT_ACTIVE, why }
}
const OWN = {
  rule_off: () => 'the rule is switched off',
  rule_error: (r) => reportedErrors(r.errors),
  cluster_off: () => 'the cluster firewall is off',
  group_missing: (r) => `there is no security group named ${r.action}`,
}
const VNET_UNKNOWN = 'a VNet uses this group, and what the firewall of a VNet does was not checked'
/** A node with nftables and a fault in one of its files (`state_detail` of the node says which). @param {string[]} names */
const cannotApply = (names) => `the firewall of ${list(names)} cannot apply ${names.length === 1 ? 'its' : 'their'} files`
/** "node1", "node1 and node2", "3 nodes": in a chip. @param {string[]} names */
const short = (names) => (names.length > 2 ? plural(names.length, 'node') : list(names))
/**
 * The nodes that one thing keeps from loading their files (api/app/fwload.py, `faults` of a node): [{ node, reason }].
 * @param {any[]|null|undefined} nodes @param {(fault: any) => boolean} pick
 */
export const blocksOn = (nodes, pick) => (nodes ?? []).flatMap((n) => (n.faults ?? []).filter(pick).slice(0, 1).map((f) => ({ node: n.node, reason: f.reason })))
const isRule = (level, name, r) => (f) => f.level === level && f.kind === 'rule' && f.pos === r.pos && (name === null || f.name === name)
/**
 * The status of something that keeps nodes from loading any change; `own` when it keeps none. What it says itself about an error that Proxmox reports
 * stays, and the reasons that are not about the fault. also: more to say. @param {Status|null} own @param {{ node: string, reason: string }[]} hits @returns {Status & { blocks?: boolean }}
 */
export function blocking(own, hits, { errors = null, said = [], also = [] } = {}) {
  if (!hits.length) return own
  const names = hits.map((h) => h.node)
  const rest = own?.label === NOT_ACTIVE ? own.why.filter((w) => !said.includes(w)) : []
  return { tone: 'bad', label: `Blocks every change on ${short(names)}`, blocks: true,
    why: uniq([...(errors ? [reportedErrors(errors)] : hits.map((h) => `it ${h.reason}`)), ...(names.length > 2 ? [`on ${list(names)}`] : []), ...also, ...rest]) }
}
const blockingRule = (r, own, hits) => blocking(own, hits, { errors: r.errors, said: [OWN.rule_error(r), OWN.group_missing(r)] })
/** Does this rule surely not filter? One that keeps a node from loading is never loaded itself. @param {Status & { blocks?: boolean }} s */
export const isInactive = (s) => s.label === NOT_ACTIVE || !!s.blocks
/** The alias `local_network` can keep the nodes from loading. @param {any[]|null} nodes @param {string} name @returns {Status|null} */
export const aliasStatus = (nodes, name) => blocking(null, blocksOn(nodes, (f) => f.kind === 'alias' && f.of === name))
/** Proxmox's own IP set `blacklist` on nodes with nftables. @param {any[]|null} nodes @param {string} name @returns {Status|null} */
export function blacklistStatus(nodes, name) {
  const on = name.toLowerCase() === 'blacklist' ? (nodes ?? []).filter((n) => n.backend === 'nftables').map((n) => n.node) : []
  if (!on.length) return null
  return { tone: 'warn', label: `Has no effect on ${short(on)}`, why: [`${on.length > 2 ? `on ${list(on)}: ` : ''}${on.length > 1 ? 'their nftables firewalls do' : 'its nftables firewall does'} not use it`] }
}
const forwardUnknown = 'what Proxmox does with a forward rule of a guest was not checked'

/**
 * A rule of one node, or a cluster rule as it applies there ({active, why} is then the entry of `applies`).
 * @param {any} r @param {any} n the node's row (or {node}) @param {FwError[]} errors @returns {Status}
 */
export const nodeRuleStatus = (r, n, errors, verdict = r) =>
  blockingRule(r, ownNodeRule(r, n, errors, verdict), blocksOn([n], isRule(verdict === r ? 'node' : 'cluster', null, r)))
function ownNodeRule(r, n, errors, verdict) {
  if (verdict.active) return { tone: 'good', label: 'Active', why: [] }
  const codes = verdict.why
  if (codes.includes('unknown') && n.state_detail && r.enable !== null) return { tone: 'unknown', label: UNKNOWN, why: [cannotApply([n.node])] }
  if (!codes.length || codes.includes('unknown')) return { tone: 'unknown', label: UNKNOWN, why: unsureWhy(r, errors, (e) => ofNode(n.node)(e) || (r.type === 'group' && e.scope === 'cluster.groups')) }
  const words = { ...OWN, node_off: () => `the firewall of ${n.node} is off`, needs_nftables: () => `needs the nftables firewall on ${n.node}`, service_down: () => serviceDown(n) }
  return notActive(r, codes, codes.map((c) => words[c]?.(r) ?? c))
}

/** A cluster rule: it filters on each node or does not. @param {any} r @param {any[]|null} nodes @param {FwError[]} errors @returns {Status} */
export const clusterRuleStatus = (r, nodes, errors) => blockingRule(r, ownClusterRule(r, nodes, errors), blocksOn(nodes, isRule('cluster', null, r)))
function ownClusterRule(r, nodes, errors) {
  const applies = nodes === null ? null : r.applies
  const own = r.why.filter((c) => c in OWN)
  if (!r.active && own.length) return notActive(r, own, own.map((c) => OWN[c](r)))
  if (!applies?.length) return r.active ? { tone: 'good', label: 'Active', why: [] } : { tone: 'unknown', label: UNKNOWN, why: unsureWhy(r, errors, (e) => e.scope === 'nodes' || (r.type === 'group' && e.scope === 'cluster.groups')) }
  const on = applies.filter((a) => a.active)
  if (on.length === applies.length) return { tone: 'good', label: 'Active', why: [] }
  const unclear = applies.filter((a) => !a.active && a.why.includes('unknown'))
  const faulty = r.enable === null ? [] : unclear.filter((a) => nodes?.find((n) => n.node === a.node)?.state_detail)
  const unsure = unclear.filter((a) => !faulty.includes(a))
  const at = (code) => applies.filter((a) => a.why.includes(code)).map((a) => a.node)
  const why = []
  if (at('needs_nftables').length) why.push(`needs the nftables firewall on ${list(at('needs_nftables'))}`)
  if (at('node_off').length) why.push(`the firewall of ${list(at('node_off'))} is off`)
  for (const name of at('service_down')) why.push(serviceDown(nodes?.find((n) => n.node === name) ?? { node: name }))
  if (faulty.length) why.push(cannotApply(faulty.map((a) => a.node)))
  if (unsure.length) why.push(`unknown on ${list(unsure.map((a) => a.node))}: ${unsureWhy(r, errors, (e) => (e.vmid == null && unsure.some((a) => a.node === e.node)) || (r.type === 'group' && e.scope === 'cluster.groups')).join('; ')}`)
  if (on.length) return { tone: 'warn', label: `Active on ${on.length} of ${applies.length} nodes`, why }
  if (unclear.length || r.why.includes('unknown') || !why.length) return { tone: 'unknown', label: UNKNOWN, why }
  return notActive(r, r.why, why)
}

const NOT_CHECKED = 'what the nftables firewall does with guests was not checked'
/** The NIC part of a guest rule's reasons. */
function nicWords(r, nics) {
  if (!r.iface || !(nics ?? []).some((n) => n.firewall)) return 'no NIC of this guest has the firewall flag'
  return nics.some((n) => n.key === r.iface) ? `${r.iface} does not have the firewall flag` : `this guest has no NIC ${r.iface}`
}
/**
 * A guest's rule. @param {any} r @param {{ node: string, vmid: number, nics: any[]|null, verified: boolean, backend: string|null,
 *   errors: FwError[], fault?: string, faults?: any[], nameOf?: (vmid: number) => string|undefined }} g  fault: the `state_detail` of the guest, faults: its `faults` @returns {Status}
 */
export const guestRuleStatus = (r, g) => blockingRule(r, ownGuestRule(r, g), blocksOn([g], isRule('guest', g.vmid, r)))
function ownGuestRule(r, g) {
  if (r.active) return g.verified ? { tone: 'good', label: 'Active', why: [] } : { tone: 'unknown', label: 'Active, not verified', why: [NOT_CHECKED] }
  if (g.fault && r.why.includes('unknown') && r.enable !== null) return { tone: 'unknown', label: UNKNOWN, why: [cannotApply([g.node])] }
  if (!r.why.length || r.why.includes('unknown')) {
    const pick = (e) => ofGuest(g.vmid, g.node)(e) || (r.type === 'group' && e.scope === 'cluster.groups')
    return { tone: 'unknown', label: UNKNOWN, why: r.type === 'forward' && r.enable !== null && !g.errors.some(pick) ? [forwardUnknown] : unsureWhy(r, g.errors, pick, g.nameOf) }
  }
  const words = {
    ...OWN, guest_off: () => 'guest firewall is off', nic_off: () => nicWords(r, g.nics),
    needs_nftables: () => `needs the nftables firewall on ${g.node}`, service_down: () => serviceDown({ node: g.node, backend: g.backend }),
  }
  return notActive(r, r.why, r.why.map((c) => words[c]?.(r) ?? c))
}

// ---- security groups ----

const USERS = ['nodes', 'guests', 'cluster.rules', 'node', 'node.rules', 'guest', 'guest.rules', 'cluster.vnets']
/** Errors about something that can name a group. */
const usersUnread = (e) => USERS.includes(e.scope) || e.scope.startsWith('cluster.vnets/')
/**
 * Might something that was not read use this group? The API says so (`used_by_partial`). An answer without the field counts as
 * "no", unless it shows itself that a rule list was not read.
 */
export function usedByPartial(g, d) {
  if (typeof g.used_by_partial === 'boolean') return g.used_by_partial
  return d.cluster.rules === null || d.nodes === null || d.nodes.some((n) => n.rules === null)
    || (d.errors ?? []).some(usersUnread)
}
/** The sentence next to "Used by" when the list may be too short; null when it is complete. */
export const usedByNote = (g, d, nameOf) => (usedByPartial(g, d) ? `${g.used_by.length ? 'There may be more' : 'Not known'}: ${unread(d.errors, usersUnread, nameOf)[0]}` : null)

/**
 * Does the rule that names a group filter where it stands? True, false, or null: not known. Since phase 2 the API says null
 * itself. An older one sends `active: false` for both "no" and "nobody can tell", so "no" still needs a proof: the
 * rule's own verdict at the cluster or a node; at a guest, that everything it depends on was read; for a VNet there is none.
 * @param {any} u one row of `used_by` @param {any} d /firewall @param {any[]|null} [guests] the guests of the same cluster state
 * @returns {boolean|null}
 */
export function refFilters(u, d, guests = null) {
  if (u.active === null) return null
  const row = u.level === 'guest' ? guests?.find((g) => g.vmid === u.vmid) : null
  if (u.active) return row && row.state !== 'active' ? null : true
  if (u.level === 'cluster' || u.level === 'node') {
    const rules = u.level === 'cluster' ? d.cluster.rules : d.nodes?.find((n) => n.node === u.node)?.rules
    const r = rules?.find((x) => x.pos === u.pos)
    return r && !r.active && r.why.length && !r.why.includes('unknown') ? false : null
  }
  if (u.level !== 'guest') return null
  if (d.cluster.enabled === false) return false
  if (!row || !ANSWERED.includes(row.state)) return null
  // a guest that filters: then it is the rule itself that does not, or something about it was not read
  if (row.state === 'active' && (row.rules_on == null || (d.errors ?? []).some(ofGuest(u.vmid, u.node)))) return null
  return (d.errors ?? []).some((e) => e.vmid === u.vmid) ? null : false
}

/** A rule inside a security group: it counts wherever a rule names the group. @returns {Status} */
export const groupRuleStatus = (r, g, d, nameOf) => blockingRule(r, ownGroupRule(r, g, d, nameOf), blocksOn(d.nodes, isRule('group', g.group, r)))
function ownGroupRule(r, g, d, nameOf) {
  const backend = (node) => d.nodes?.find((n) => n.node === node)?.backend ?? null
  if (r.active) {
    const on = g.used_by.filter((u) => u.active)
    const unchecked = on.length > 0 && on.every((u) => u.level === 'guest' && backend(u.node) === 'nftables')
    return unchecked ? { tone: 'unknown', label: 'Active, not verified', why: [NOT_CHECKED] } : { tone: 'good', label: 'Active', why: [] }
  }
  if (!r.why.length || r.why.includes('unknown')) {
    if (usedByPartial(g, d) && !g.used_by.some((u) => u.active)) {
      const odd = r.enable === null ? [ENABLE_ODD] : []
      return { tone: 'unknown', label: UNKNOWN, why: [...odd, `it is not known whether ${g.used_by.length ? 'an active' : 'a'} rule uses this group: ${unread(d.errors, usersUnread, nameOf)[0]}`] }
    }
    // only what the rules that name the group depend on
    const pick = (e) => g.used_by.some((u) => (u.level === 'guest' ? ofGuest(u.vmid, u.node)(e) : u.level === 'node' ? ofNode(u.node)(e) : u.level === 'cluster' && (e.scope === 'nodes' || (e.node != null && e.vmid == null))))
    const uses = (n) => g.used_by.some((u) => u.level === 'cluster' || u.node === n.node)
    const stuck = (d.nodes ?? []).filter((n) => n.state_detail && uses(n)).map((n) => n.node)
    const why = [
      ...(r.enable === null ? [ENABLE_ODD] : []), ...(stuck.length ? [cannotApply(stuck)] : []), ...(g.used_by.some((u) => u.level === 'vnet') ? [VNET_UNKNOWN] : []),
      ...(r.type === 'forward' && g.used_by.some((u) => u.level === 'guest') ? [forwardUnknown] : []),
    ]
    return { tone: 'unknown', label: UNKNOWN, why: why.length && !(d.errors ?? []).some(pick) ? why : [...why, ...unread(d.errors, pick, nameOf)] }
  }
  const at = uniq(g.used_by.flatMap((u) => (u.level === 'cluster' ? (d.nodes ?? []).map((n) => n.node) : [u.node]))).filter((n) => backend(n) === 'iptables')
  const words = {
    ...OWN,
    node_off: () => 'the firewall of a node that uses this group is off',
    guest_off: () => 'the guest firewall is off on a guest that uses this group',
    nic_off: () => 'a guest that uses this group has no NIC with the firewall flag for it',
    group_unused: () => 'group not used by any rule',
    group_refs_off: () => 'no active rule uses this group',
    needs_nftables: () => `needs the nftables firewall${at.length ? ` on ${list(at)}` : ''}`,
    service_down: () => 'the firewall service is not running on a node where this group is used',
  }
  return notActive(r, r.why, r.why.map((c) => words[c]?.(r) ?? c))
}

// ---- levels ----

export const BACKENDS = { iptables: 'iptables', nftables: 'nftables' }
/** {on, total, unsure} of a rule list, null when it was not read; `unsure`: rules of which nobody knows whether they are on. */
export const ruleCount = (rules) => (rules ? { on: rules.filter((r) => r.enable).length, total: rules.length, unsure: rules.filter((r) => r.enable === null).length } : null)
export const unsureNote = (c) => (c?.unsure ? `not known of ${c.unsure} whether ${c.unsure === 1 ? 'it is' : 'they are'} on` : null)

/** One option: its value in words, and whether it is set in Proxmox or the default. @param {any} opts */
export function option(opts, key) {
  if (!opts) return null
  const set = opts.set.includes(key)
  const v = opts.values[key]
  if (v == null) return { text: set ? 'Set to a value that makes no sense' : 'Default (not known)', set, known: false }
  return { text: v === true ? 'On' : v === false ? 'Off' : String(v), set, known: true }
}

const OPTION_LABELS = {
  enable: 'Firewall', policy_in: 'Policy in', policy_out: 'Policy out', policy_forward: 'Policy forward', nftables: 'nftables backend',
  log_level_in: 'Log level in', log_level_out: 'Log level out', log_level_forward: 'Log level forward', dhcp: 'Allow DHCP',
  ipfilter: 'IP filter', macfilter: 'MAC filter', ndp: 'Allow NDP', radv: 'Allow router advertisement', nosmurfs: 'Smurf filter',
  tcpflags: 'TCP flags filter', ebtables: 'ebtables', log_ratelimit: 'Log rate limit',
}
/** The options to show: those that are set and those whose default is known; `rest` names the others (their default is not known here). */
export function optionRows(opts) {
  const keys = Object.keys(opts.values)
  const shown = keys.filter((k) => opts.set.includes(k) || opts.values[k] != null)
  const label = (k) => OPTION_LABELS[k] ?? k
  return { rows: shown.map((k) => ({ key: k, label: label(k), ...option(opts, k) })), rest: keys.filter((k) => !shown.includes(k)).map(label) }
}

/** Does this node really filter? @param {any} n @param {FwError[]} errors @param {any[]|null} clusterRules @returns {Status} */
export function nodeStatus(n, errors, clusterRules = []) {
  const rules = (n.rules?.length ?? 0) + (clusterRules?.length ?? 0) > 0
  switch (n.state) {
    case 'active': return { tone: 'good', label: 'Filtering', why: [] }
    case 'off': return { tone: rules ? 'warn' : 'none', label: 'Not filtering', why: [`the firewall of ${n.node} is off`] }
    case 'cluster_off': return { tone: rules ? 'warn' : 'none', label: 'Not filtering', why: ['the cluster firewall is off', ...(n.host_enabled === false ? [`the firewall of ${n.node} is off`] : [])] }
    case 'service_down': return { tone: 'bad', label: 'Not filtering', why: [serviceDown(n)] }
    default: return n.state_detail ? { tone: 'bad', label: 'Not up to date', why: [n.state_detail] } : { tone: 'unknown', label: UNKNOWN, why: unread(errors, ofNode(n.node)) }
  }
}

/** Do the cluster's rules and policy filter on the nodes? @returns {Status} */
export function clusterStatus(d) {
  if (!d.cluster.enabled) return { tone: d.cluster.rules?.length ? 'warn' : 'none', label: 'Not filtering', why: ['the cluster firewall is off'] }
  if (!d.nodes) return { tone: 'unknown', label: UNKNOWN, why: unread(d.errors, (e) => e.scope === 'nodes') }
  const by = (s) => d.nodes.filter((n) => n.state === s)
  const on = by('active')
  const [behind, unclear] = [true, false].map((x) => by('unknown').filter((n) => !!n.state_detail === x).map((n) => n.node))
  if (on.length && on.length === d.nodes.length) return { tone: 'good', label: 'Filtering', why: [`on ${plural(on.length, 'node')}`] }
  const why = [
    ...(by('off').length ? [`the firewall of ${list(by('off').map((n) => n.node))} is off`] : []), ...by('service_down').map(serviceDown),
    ...(behind.length ? [`${list(behind)} ${behind.length > 1 ? 'are' : 'is'} not up to date`] : []), ...(unclear.length ? [`unknown on ${list(unclear)}`] : []),
  ]
  if (on.length) return { tone: 'warn', label: `Filtering on ${on.length} of ${d.nodes.length} nodes`, why }
  if (by('unknown').length || !d.nodes.length) return { tone: 'unknown', label: UNKNOWN, why }
  return { tone: 'warn', label: 'Not filtering', why }
}

/**
 * What the answer about the guests says of the cluster firewall: true, false, or null when no guest tells. A guest's own state
 * is `cluster_off` whenever it is off, and anything else that is known only when it is on.
 * @param {any[]|null|undefined} guests
 */
export function guestsSayCluster(guests) {
  const known = (guests ?? []).filter((g) => g.state !== 'unknown')
  return known.length ? !known.some((g) => g.state === 'cluster_off') : null
}
/** The two answers of the Network page are read at different times (30 and 60 s). @returns {boolean} */
export function answersDisagree(d, g) {
  const says = guestsSayCluster(g?.guests)
  return says !== null && says !== d.cluster.enabled
}
const switched = (now) => `the cluster firewall was ${now ? 'off' : 'on'} when this was read, and is ${now ? 'on' : 'off'} now`
/** For what is older than the answer next to it: whatever it said, it is not known now. @param {boolean} now the newer word @returns {Status} */
export const outdated = (now) => ({ tone: 'unknown', label: UNKNOWN, why: [switched(now)] })
/** The run state is not known: Proxmox says "unknown" when a node's own state does not reach the cluster. */
const runUnknown = (g) => g.status === null || g.status === 'unknown'

/** Why a guest filters on some of its NICs only. @param {string[]} keys the NICs without the firewall flag */
export const notOn = (keys) => `not on ${list(keys)}: no firewall flag`

/**
 * Does this guest's firewall really filter? `g`: a row of /firewall/guests, or the guest route's answer with node, vmid and status.
 * @param {any} g @param {{ clusterEnabled: boolean, errors: FwError[], node?: any, nameOf?: (vmid: number) => string|undefined }} ctx
 * @returns {Status}
 */
export function guestStatus(g, { clusterEnabled, errors, node = null, nameOf }) {
  if (typeof clusterEnabled === 'boolean' && ANSWERED.includes(g.state) && (g.state !== 'cluster_off') !== clusterEnabled) return outdated(clusterEnabled)
  const total = Array.isArray(g.rules) ? g.rules.length : g.rules
  const counted = Array.isArray(g.rules) ? ruleCount(g.rules) : null
  const on = counted ? (counted.unsure ? null : counted.on) : g.rules_on
  const bare = (g.nics ?? []).filter((n) => !n.firewall).map((n) => n.key)
  if (g.state === 'active') {
    const flagged = g.nics.length - bare.length
    const why = [
      ...(bare.length ? [notOn(bare)] : []), ...(on === 0 ? [total ? 'none of its rules is on: only its policies apply' : 'it has no rules: only its policies apply'] : []),
      ...(total == null ? unread(errors, (e) => e.vmid === g.vmid && e.scope === 'guest.rules', nameOf) : []),
    ]
    if (runUnknown(g)) return { tone: 'unknown', label: UNKNOWN, why: ['its firewall filters when it runs, but it is not known whether the guest is running', ...why, ...(g.verified ? [] : [NOT_CHECKED])] }
    if (g.status && g.status !== 'running') return { tone: 'none', label: 'Filters when it runs', why: ['the guest is not running', ...why, ...(g.verified ? [] : [NOT_CHECKED])] }
    if (!g.verified) return { tone: 'unknown', label: 'Filtering, not verified', why: [NOT_CHECKED, ...why] }
    return bare.length ? { tone: 'warn', label: `Filtering on ${flagged} of ${g.nics.length} NICs`, why } : { tone: 'good', label: 'Filtering', why }
  }
  if (g.state === 'service_down') return { tone: 'bad', label: 'Not filtering', why: [serviceDown(node ?? { node: g.node, backend: g.node_backend })] }
  if (!['off', 'cluster_off', 'nic_off'].includes(g.state)) return { tone: 'unknown', label: UNKNOWN, why: g.state_detail ? [g.state_detail] : unread(errors, ofGuest(g.vmid, g.node), nameOf) }
  // every certain reason, not only the first one, so that nobody fixes one and is surprised by the next
  const why = [
    ...(g.state === 'cluster_off' ? ['the cluster firewall is off'] : []), ...(g.enabled === false ? ['guest firewall is off'] : []),
    ...(g.nics && bare.length === g.nics.length ? ['no NIC of this guest has the firewall flag'] : []),
  ]
  return { tone: total || g.enabled ? 'warn' : 'none', label: 'Not filtering', why }
}

/** For an answer that is older than the page asked for: its last refresh failed, or Proxmox did not answer the API. Null when it is not. @param {any} q usePolling's @param {string|null} time */
export function olderText(q, time) {
  if (!q.data || !(q.lastError || q.data.stale)) return null
  return `${q.lastError ? `The last refresh failed (${q.lastError.message ?? q.lastError})` : 'Proxmox did not answer the last time'}. This is ${time ? `the state of ${time}` : 'an older state'}.`
}

const ANSWERED = ['active', 'off', 'cluster_off', 'nic_off', 'service_down']

/** How many guests filter: { total, filtering, waiting (not running), unverified, unknown (also: whether it runs), templates }. @param {any[]} guests */
export function guestCounts(guests) {
  const real = guests.filter((g) => !g.template)
  const on = real.filter((g) => g.state === 'active')
  const now = on.filter((g) => g.status === 'running')
  return { total: real.length, filtering: now.length, waiting: on.filter((g) => g.status !== 'running' && !runUnknown(g)).length, unverified: now.filter((g) => !g.verified).length,
    unknown: real.filter((g) => !ANSWERED.includes(g.state) || (g.state === 'active' && runUnknown(g))).length, templates: guests.length - real.length }
}

/** A verdict from a list that is old: whatever its colour was, nobody knows it now. @param {Status} status @param {string|null} why @returns {Status} */
export const dated = (status, why) => (why ? { ...status, tone: 'unknown', why: [why, ...status.why] } : status)

/**
 * The Levels table: the cluster, every node, the guests.
 * @param {any} d /firewall @param {any} g /firewall/guests, or null when that answer is missing @param {string} [guestsWhy] why it is
 * @param {boolean} [clusterOld] the answers disagree about the cluster firewall, and /firewall is the older one
 * @param {string|null} [guestsOld] the list of guests did not refresh, in words (olderText): what its row says is then not known to hold now
 */
export function levelRows(d, g, guestsWhy = 'still being read', clusterOld = false, guestsOld = null) {
  const old = answersDisagree(d, g)
  const top = (status) => (old && clusterOld ? outdated(!d.cluster.enabled) : status)
  const cell = (key) => option(d.cluster.options, key)
  const rows = [{
    key: 'cluster', name: 'Cluster', configured: old && clusterOld ? UNKNOWN : d.cluster.enabled ? 'On' : 'Off', status: top(clusterStatus(d)), backend: 'per node',
    rules: ruleCount(d.cluster.rules), rulesNote: unsureNote(ruleCount(d.cluster.rules)), policyIn: cell('policy_in'), policyOut: cell('policy_out'), policyForward: cell('policy_forward'),
  }]
  for (const n of d.nodes ?? []) {
    rows.push({
      key: `node/${n.node}`, node: n.node, name: n.node, configured: n.host_enabled == null ? UNKNOWN : n.host_enabled ? 'On' : 'Off',
      status: top(nodeStatus(n, d.errors, d.cluster.rules)), backend: n.backend ? BACKENDS[n.backend] : UNKNOWN, rules: ruleCount(n.rules), rulesNote: unsureNote(ruleCount(n.rules)),
      policyIn: 'cluster', policyOut: 'cluster', policyForward: 'none',
    })
  }
  if (!d.nodes) {
    rows.push({ key: 'nodes', name: 'Nodes', configured: UNKNOWN, status: { tone: 'unknown', label: UNKNOWN, why: unread(d.errors, (e) => e.scope === 'nodes') },
      backend: UNKNOWN, rules: null, rulesNote: null, policyIn: 'cluster', policyOut: 'cluster', policyForward: 'none' })
  }
  const base = { key: 'guests', backend: 'per node', policyIn: 'guest', policyOut: 'guest', policyForward: 'none' }
  if (!g?.guests) {
    rows.push({ ...base, name: 'Guests', configured: UNKNOWN, rules: null, rulesNote: null,
      status: dated({ tone: 'unknown', label: UNKNOWN, why: g ? unread(g.errors, (e) => e.scope === 'guests') : [guestsWhy] }, guestsOld) })
    return rows
  }
  const c = guestCounts(g.guests)
  const real = g.guests.filter((x) => !x.template)
  const read = real.filter((x) => x.rules != null)
  const faulty = real.filter((x) => x.state_detail)  // read, but nobody can say what their node applies
  const noState = real.filter((x) => !ANSWERED.includes(x.state) && !x.state_detail).length
  const unsaid = c.unknown - noState - faulty.length
  const why = [
    ...((guestsSayCluster(g.guests) ?? d.cluster.enabled) === false ? ['the cluster firewall is off'] : []), ...(c.unverified ? [`${c.unverified} of them not verified: ${NOT_CHECKED}`] : []),
    ...(c.waiting ? [`${c.waiting} more when ${c.waiting === 1 ? 'it runs' : 'they run'}`] : []), ...(noState ? [`${plural(noState, 'guest')} could not be read`] : []),
    ...(faulty.length ? [`unknown of ${plural(faulty.length, 'guest')} on ${list(uniq(faulty.map((x) => x.node)).sort())}, whose firewall cannot apply its files`] : []),
    ...(unsaid > 0 ? [`not known of ${plural(unsaid, 'guest')} whether ${unsaid === 1 ? 'it runs' : 'they run'}`] : []),
  ]
  const sure = real.filter((x) => x.enabled != null)
  // "0 of 23 filtering" only when all 23 are known: an unread guest is not a guest that does not filter
  const count = c.filtering || !c.unknown ? `${c.filtering} of ${c.total} filtering${c.unknown ? `, ${c.unknown} unknown` : ''}` : `${c.unknown} of ${c.total} unknown`
  const told = read.filter((x) => x.rules_on != null)
  const notes = [
    ...(read.length && read.length < real.length ? [`${plural(real.length - read.length, 'guest')} not read`] : []),
    ...(told.length < read.length ? [`not known of ${plural(read.length - told.length, 'guest')} how many are on`] : []),
  ]
  const stale = old && !clusterOld
  rows.push({
    ...base, name: guestsOld ? 'Guests (the list is old)' : stale ? 'Guests' : `Guests (${count})`,
    configured: `${sure.filter((x) => x.enabled).length} of ${c.total} on${sure.length < real.length ? `, ${real.length - sure.length} unknown` : ''}`,
    status: dated(stale ? outdated(d.cluster.enabled)
      : { tone: c.filtering ? (c.unknown || c.unverified === c.filtering ? 'unknown' : 'good') : c.unknown ? 'unknown' : 'none', label: c.filtering || !c.unknown ? count : UNKNOWN, why }, guestsOld),
    rules: read.length || !real.length ? { on: told.length || !read.length ? told.reduce((n, x) => n + x.rules_on, 0) : null, total: read.reduce((n, x) => n + x.rules, 0) } : null,
    rulesNote: notes.join('; ') || null,
  })
  return rows
}

/** Does any rule exist, as far as it was read? */
export const anyRule = (d, g) => [d.cluster.rules, ...(d.nodes ?? []).map((n) => n.rules), ...(d.groups ?? []).map((x) => x.rules)].some((r) => r?.length > 0)
  || (g?.guests ?? []).some((x) => x.rules > 0)

/** Guests in the order that matters: configured but not filtering, unknown, filtering, the rest; templates last. */
export function sortGuests(guests) {
  const rank = (g) => (g.template ? 4 : g.state === 'active' ? (runUnknown(g) ? 1 : 2) : g.state === 'unknown' ? 1 : g.rules || g.enabled ? 0 : 3)
  return [...guests].sort((a, b) => rank(a) - rank(b) || String(a.name ?? '').localeCompare(String(b.name ?? '')) || a.vmid - b.vmid)
}

// ---- the filter ----

/** "Not active only": the rows with that chip or one that says it blocks a node, and how many unknown ones it hides. @param {{ status: Status }[]} rows */
export function filterRows(rows, inactiveOnly) {
  const inactive = rows.filter((r) => isInactive(r.status))
  return { shown: inactiveOnly ? inactive : rows, inactive: inactive.length, hiddenUnknown: inactiveOnly ? rows.filter((r) => r.status.label === UNKNOWN).length : 0 }
}

/** What decides who reaches a node, in short: another value means that somebody has changed it. Digests only, no verdicts. @param {any} d the answer of GET /firewall */
export const changeSign = (d) => JSON.stringify([d.cluster.enabled, d.cluster.options?.digest, d.cluster.rules?.[0]?.digest, ...['groups', 'aliases', 'ipsets'].map((k) => (d[k] ?? []).map((x) => [x.digest, x.rules?.[0]?.digest, x.entries?.map((e) => [e.cidr, e.nomatch])])),
  (d.nodes ?? []).map((n) => [n.node, n.online, n.options?.digest, n.rules?.[0]?.digest])])
