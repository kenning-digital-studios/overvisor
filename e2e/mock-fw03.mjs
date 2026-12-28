// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 3 for e2e/mock-fw02.mjs: the security groups, aliases and IP sets of acme-lab that can be changed, answering as
// api/tests/test_fw03_contract.py says. api/app/fwcluster.py and fwuse.py in short; what a guest's change needs too comes from mock-fw02.mjs.
//
//   ?lab=shared       the cluster of api/tests/fwlab.py (fixtures/clu-01-synthetic/firewall-shared.json): only there can the cluster's objects be changed
//   ?state=<json>     whatever is named is replaced: { clusterRules: [], nodeRules: { node3: [] }, vnets: { vnet1: [] }, groupRules: { webservers: [] }, comments: { webservers: '' },
//                     aliases: [], entries: { suppliers: [] }, guestRules: { 251: [] }, guestAliases: { 251: [] }, guestEntries: { 251: { members: [] } }, gone: ['group/spare'] }
//   ?dc=unread-guest|unread-node|nftables|version|ok   the guard's reads: the rules of guest 236 or node4, node2 on nftables, another version on node3
//   ?fail=objects     GET /firewall/objects does not answer
// Phase 4 (mock-fw04.mjs) decides about what a rule of the cluster or of a node, or Proxmox itself, uses.
import { files } from './fweval.mjs'
import { faults, words } from './fwload.mjs'
import { clone, invalid, IPFILTER_RE, nul, REF_RE, Refused, RULE_KEYS } from './fw-common.mjs'
import { createFw04, whatOf } from './mock-fw04.mjs'

const RESERVED = ['management', 'blacklist', 'local_network']
const REPAIR = 'Repair that first. Until then only a change that repairs it is let through, and only when every door is open on every node afterwards.' // app/fwcluster.py
const WORDS = { group: 'security group', alias: 'alias', ipset: 'IP set' }
const KIND = { group: 'group', rule: 'group', alias: 'alias', ipset: 'ipset', entry: 'ipset' }
const IT = 'Change it in Proxmox.'
const CHANGED = 'The cluster\'s firewall was changed in the meantime. Nothing was saved: look at the current values and try again.'
const no = (check, reason, fix = IT) => ({ check, reason, fix })
const DC = {
  nftables: no('backend_unverified', 'node2 uses the nftables firewall. What that does with a change of the cluster\'s firewall was not checked.'),
  version: no('backend_unverified', 'node3 has pve-firewall 6.1.2. This version of Overvisor was checked with 6.0 only.'),
}
const UNREAD = { 'unread-guest': 'the firewall of guest 236 (helpdesk1)', 'unread-node': 'the rules of node4' }
const ERRORS = { 'unread-guest': [{ scope: 'guest.rules', node: 'node5', vmid: 236, error: 'not_permitted' }], 'unread-node': [{ scope: 'node.rules', node: 'node4', vmid: null, error: 'unreachable' }] }
const CODES = ['rule_off', 'rule_error', 'cluster_off', 'node_off', 'guest_off', 'nic_off', 'needs_nftables', 'service_down', 'group_missing', 'group_unused', 'group_refs_off', 'unknown']
const key = (kind, name) => `${kind}/${name}`
const listed = (words, limit = 10) => words.slice(0, limit).join(', ') + (words.length > limit ? ` and ${words.length - limit} more` : '')
const lc = (v) => String(v ?? '').toLowerCase()

// ---- app/fwuse.py ----

function names(text, own = new Set()) {
  return String(text ?? '').split(',').flatMap((raw) => {
    const part = raw.trim().toLowerCase()
    const kind = part.startsWith('+') ? 'ipset' : 'alias'
    const rest = part.replace(/^\+/, '').trim()
    const i = rest.lastIndexOf('/')
    const [scope, name] = i < 0 ? ['', rest] : [rest.slice(0, i), rest.slice(i + 1)]
    return name && (scope === 'dc' || (!scope && !own.has(key(kind, name)))) ? [key(kind, name)] : []
  })
}
const ruleNames = (r, own) => [...names(r.source, own), ...names(r.dest, own), ...(r.type === 'group' ? [key('group', lc(r.action).trim())] : [])]

/** state: { cluster: rules, nodes: { name: rules }, vnets, groups: { name: rules }, ipsets: { name: entries }, guests: [{ row, own, rules, ipsets }] } */
function uses(state, thing) {
  const holders = [...Object.entries(state.groups).map(([g, rows]) => [key('group', lc(g)), rows.flatMap((r) => ruleNames(r))]),
    ...Object.entries(state.ipsets).map(([s, rows]) => [key('ipset', lc(s)), rows.flatMap((e) => names(e.cidr))])]
  const found = new Map([[thing, []]])
  const todo = [thing]
  while (todo.length) {
    const at = todo.shift()
    for (const [holder, named] of holders) if (named.includes(at) && !found.has(holder)) { found.set(holder, [holder, ...found.get(at)]); todo.push(holder) }
  }
  const way = (chain) => chain.map((t) => ({ kind: t.slice(0, t.indexOf('/')), name: t.slice(t.indexOf('/') + 1) }))
  const shortest = (list) => list.reduce((a, b) => (a && a.length <= b.length ? a : b), null)
  const builtin = RESERVED.includes(thing.slice(thing.indexOf('/') + 1)) ? [] : shortest(RESERVED.flatMap((n) => found.get(key('ipset', n)) ?? []).length ? RESERVED.map((n) => found.get(key('ipset', n))).filter(Boolean) : [])
  const rules = builtin ? [{ level: 'builtin', node: null, vnet: null, pos: null, via: way(builtin) }] : []
  const sorted = (o) => Object.entries(o).sort(([a], [b]) => (a < b ? -1 : 1))
  const places = [[{ level: 'cluster', node: null, vnet: null }, state.cluster], ...sorted(state.nodes).map(([node, r]) => [{ level: 'node', node, vnet: null }, r]), ...sorted(state.vnets).map(([vnet, r]) => [{ level: 'vnet', node: null, vnet }, r])]
  for (const [place, rows] of places) rows.forEach((r, pos) => { const hit = ruleNames(r).filter((t) => found.has(t)).map((t) => found.get(t)); if (hit.length) rules.push({ ...place, pos, via: way(shortest(hit)) }) })
  return { rules, guests: state.guests.filter((g) => [...g.rules.flatMap((r) => ruleNames(r, g.own)), ...Object.values(g.ipsets).flat().flatMap((e) => names(e.cidr, g.own))].some((t) => found.has(t))) }
}
function usedBy(state, thing) {
  const sorted = (o) => Object.entries(o).sort(([a], [b]) => (a < b ? -1 : 1))
  const inRules = (rows, own, row) => rows.flatMap((r, i) => (ruleNames(r, own).includes(thing) ? [{ ...row, rule: i }] : []))
  const inSets = (sets, own, row) => sorted(sets).flatMap(([ipset, rows]) => rows.filter((e) => names(e.cidr, own).includes(thing)).map((e) => ({ ...row, ipset, cidr: e.cidr })))
  return [...inRules(state.cluster, undefined, { level: 'cluster' }), ...sorted(state.nodes).flatMap(([node, rows]) => inRules(rows, undefined, { level: 'node', node })), ...sorted(state.groups).flatMap(([group, rows]) => inRules(rows, undefined, { group })), ...inSets(state.ipsets, undefined, {}),
    ...state.guests.flatMap((g) => [...inRules(g.rules, g.own, g.row), ...inSets(g.ipsets, g.own, g.row)])]
}
const place = (used) => {
  const one = (u) => `${'rule' in u ? `rule ${u.rule}` : `IP set ${u.ipset}`}${u.level === 'cluster' ? ' of the cluster' : u.level === 'node' ? ` of ${u.node}` : 'group' in u ? ` of the security group ${u.group}` : 'vmid' in u ? ` of guest ${u.vmid} (${u.name})` : ''}`
  return `${used.slice(0, 5).map(one).join(', ')}${used.length > 5 ? ' and others' : ''}`
}
function refusal(state, thing, found) {
  if (state.unread) return no('usage_unknown', `It cannot be told who uses it. Not read: ${state.unread}.`, 'Check that in Proxmox and try again, or change it in Proxmox.')
  const use = found.rules.find((u) => u.level === 'vnet')
  if (!use) return null
  const through = use.via.map((v) => `the ${WORDS[v.kind]} ${v.name}`).join(' and ')
  return no('reaches_vnet', `Rule ${use.pos} of the VNet ${use.vnet} names it${through ? ` through ${through}` : ''}. What the firewall of a VNet does with it was not checked.`)
}

/**
 * @param {any} k what mock-fw02.mjs has: st, lab() (of this session, with its objects), own (a guest's rows), guestIn, bare, versionOf, sha, verdict, ownWhy, onGuest, standing (the guard's
 *   first checks), consoleOn (is Overvisor on that guest?), refs, macros
 */
export function createFw03(k) {
  const digestOf = (rows) => (rows.length ? k.sha(rows) : null)
  /** The digest of each list; of one that is as the fixture has it, the fixture's own: looking at a list does not change it. */
  function dig(S, d) {
    const { firewall: f, objects: o } = k.base(S)
    const was = fresh(f)
    const of = (rows, before, its) => (before && JSON.stringify(rows) === JSON.stringify(before) ? nul(its) : digestOf(rows))
    return { rules: of(d.cluster, was.cluster, f.cluster.rules[0]?.digest), options: JSON.stringify(d.options) === JSON.stringify(was.options) ? f.cluster.options.digest : k.sha(d.options), groups: of(d.groups, was.groups, f.groups[0]?.digest), aliases: of(d.aliases, was.aliases, f.aliases[0]?.digest), ipsets: of(d.ipsets, was.ipsets, f.ipsets[0]?.digest),
      ...Object.fromEntries(Object.entries(d.groupRules).map(([g, r]) => [`group:${g}`, of(r, was.groupRules[g], f.groups.find((x) => x.group === g)?.rules[0]?.digest)])),
      ...Object.fromEntries(Object.entries(d.entries).map(([s, r]) => [`set:${s}`, of(r, was.entries[s], o.ipsets.find((x) => x.name === s)?.entries_digest)])) }
  }
  const fresh = (f) => ({
    options: { enable: f.cluster.enabled, policy_in: f.cluster.options.set.includes('policy_in') ? f.cluster.options.values.policy_in : null },
    cluster: f.cluster.rules.map(k.bare), nodes: Object.fromEntries(f.nodes.map((n) => [n.node, n.rules.map(k.bare)])), vnets: {}, comments: {},
    groups: f.groups.map((g) => ({ group: g.group, comment: g.comment })), groupRules: Object.fromEntries(f.groups.map((g) => [g.group, g.rules.map(k.bare)])),
    aliases: f.aliases.map(({ digest: _d, ...a }) => a), ipsets: f.ipsets.map((s) => ({ name: s.name, comment: s.comment })), entries: Object.fromEntries(f.ipsets.map((s) => [s.name, clone(s.entries)])),
  })
  /** The cluster's objects of this session, as Proxmox keeps them. */
  const dc = (S) => (k.st(S).dc ??= fresh(k.base(S).firewall))
  /** What the guests' code reads of the cluster, with this session's objects. */
  const shown = (S, f) => {
    const d = k.st(S).dc
    return d ? { ...f, groups: d.groups.map((g) => ({ ...g, rules: d.groupRules[g.group] })), aliases: d.aliases, ipsets: d.ipsets.map((s) => ({ ...s, entries: d.entries[s.name] })) } : f
  }
  /** app/fwuse.py `not_loaded`: a node that cannot load its files takes no change. No request of the page can make one; ?state= can. d: the cluster's objects, `after` a change or now;
   * only: one node, and there the guest `mine` with these options and rules. */
  function notLoaded(S, d = dc(S), after = false, only = null, mine = null) {
    const state = { ...stateOf(S, d), aliases: d.aliases, options: d.options }
    state.guests = state.guests.map((g) => { const own = mine?.vmid === g.row.vmid ? mine : { options: k.own(S, g.row.vmid).options, rules: g.rules }; return { ...g, ...g.row, rules: own.rules, enabled: own.options.enable ?? false, nics: k.guestIn(S, g.row.vmid).nics } })
    for (const f of [...k.base(S).firewall.nodes].sort((a, b) => (a.node < b.node ? -1 : 1))) {
      const said = (!only || f.node === only) && words(faults(files(state, f), f.backend, after))
      if (said) return { check: 'backend_unverified', ...(after ? { reason: `After this change ${f.node} would load no change of its firewall any more: ${said}.`, fix: 'Repair that in Proxmox first, then try again.' }
        : { reason: `${f.node} loads no change of its firewall now: ${said}.`, fix: 'Repair that in Proxmox, then try again.' }) }
    }
    return null
  }
  function stateOf(S, d = dc(S)) {
    const lab = k.base(S), is = dc(S)
    // a rule that the change leaves as it is keeps the position that Proxmox gave it: by that a fault is named (app/fwload.py `_pos`)
    const placed = (rows, old = []) => rows.map((r) => { const pos = old.indexOf(r); return pos < 0 ? r : { ...r, pos } })
    return { cluster: placed(d.cluster, is.cluster), nodes: d.nodes, vnets: d.vnets, groups: Object.fromEntries(Object.entries(d.groupRules).map(([g, rows]) => [g, placed(rows, is.groupRules[g])])), ipsets: d.entries, unread: UNREAD[k.st(S).reads],
      guests: lab.guests.guests.map(({ vmid, node, name }) => { const g = k.own(S, vmid); return { row: { vmid, node, name }, rules: g.rules, ipsets: g.entries, own: new Set([...g.aliases.map((a) => key('alias', lc(a.name))), ...Object.keys(g.entries).map((s) => key('ipset', lc(s)))]) } }).sort((a, b) => a.row.vmid - b.row.vmid) }
  }
  const things = (op, at, b) => {
    const kind = KIND[op.split('_')[0]]
    const old = kind === 'group' ? at.group : at.name
    return [...new Set([old, b.rename, op.endsWith('_add') && old === undefined ? b.name : null].filter(Boolean).map(lc))].map((n) => key(kind, n))
  }
  const blocked = (S) => k.standing(S) ?? DC[k.st(S).reads] ?? (k.base(S).firewall.nodes.some((n) => n.backend === 'nftables') ? DC.nftables : four.admins(S) ? null : notLoaded(S))
  function users(S, guests) {
    const said = guests.map((g) => { const n = k.consoleOn(S, g.row.vmid); return n && { ...n, reason: `Guest ${g.row.vmid} (${g.row.name}) uses it. ${n.reason}` } }).filter(Boolean)
    return said.find((n) => n.check === 'console_guest') ?? said[0] ?? null
  }

  // ---- the answers of the reads ----

  function objects(S) {
    const d = dc(S)
    const state = stateOf(S)
    const why = blocked(S)
    const digests = dig(S, d)
    const one = (kind, name) => { const t = key(kind, lc(name)); const u = uses(state, t); return { uses: { rules: u.rules, guests: u.guests.map((g) => g.row), partial: !!state.unread }, write_blocked: why ? null : refusal(state, t, u) ?? (u.rules.some((r) => r.level !== 'vnet') ? four.noAdmins(S) : null) ?? users(S, u.guests) } }
    return { writable: !why, write_blocked: why, groups: d.groups.map((g) => ({ group: g.group, ...one('group', g.group) })), aliases: d.aliases.map((a) => ({ name: a.name, ...one('alias', a.name) })),
      ipsets: d.ipsets.map((s) => ({ name: s.name, entries_digest: digests[`set:${s.name}`], ...one('ipset', s.name) })),
      errors: ERRORS[k.st(S).reads] ?? [] }
  }
  /** GET /firewall: the fixture with this session's objects, and app/fwstate.py's verdict on the rules of the groups and on whatever names one. */
  function firewall(S) {
    const lab = k.base(S)
    const f = lab.firewall
    if (!k.st(S).dc && k.st(S).reads === 'ok' && !Object.keys(k.st(S).guests).length) return f
    const d = dc(S)
    const digests = dig(S, d)
    const on = d.options.enable
    const o = f.cluster.options
    const options = { values: { ...o.values, enable: on, policy_in: d.options.policy_in ?? 'DROP' }, set: [...new Set([...o.set.filter((x) => x !== 'policy_in' || d.options.policy_in), ...(d.options.policy_in ? ['policy_in'] : []), 'enable'])].sort(), digest: digests.options }
    const partial = !!UNREAD[k.st(S).reads]
    const verdict = (codes) => { const why = CODES.filter((c) => codes.includes(c)); const sure = why.filter((c) => c !== 'unknown'); return sure.length ? { active: false, why: sure } : { active: !why.length, why } }
    const service = (n) => (n.state_detail ? null : n.services?.[n.backend === 'nftables' ? 'proxmox_firewall' : 'pve_firewall'] === 'running')
    const onNode = (r, n, forward) => verdict([...k.ownWhy(r), ...(on ? [] : ['cluster_off']), ...(n.host_enabled === false ? ['node_off'] : []), ...(service(n) === false ? ['service_down'] : []), ...(forward && n.backend === 'iptables' ? ['needs_nftables'] : []), ...(service(n) === null ? ['unknown'] : [])])
    const anywhere = (certain, places, whole = true) => (certain.length ? verdict(certain) : places.find((p) => p.active) ? { active: true, why: [] } : !whole || !places.length || places.some((p) => p.why.includes('unknown')) ? { active: false, why: ['unknown'] } : verdict(places.flatMap((p) => p.why)))
    const refs = {}
    const refer = (r, pos, at, seen, forward) => {
      if (r.type !== 'group' || !r.action) return
      (refs[r.action] ??= []).push({ level: null, node: null, vmid: null, vnet: null, pos, ...at, active: seen.why.includes('unknown') ? null : seen.active, seen, forward, live: !k.ownWhy(r).some((c) => ['rule_off', 'rule_error'].includes(c)) })
    }
    const same = (rows, was) => rows.length === was.length && rows.every((r, i) => JSON.stringify(r) === JSON.stringify(k.bare(was[i])))
    const rows = (list, was, judge, more) => list.map((r, i) => ({ pos: i, ...r, ipversion: r.type === 'group' ? null : k.versionOf({ aliases: [] }, r), digest: same(list, was) ? nul(was[0]?.digest) : digestOf(list), ...judge(r), ...more?.(r) }))
    const certainly = (r) => [...k.ownWhy(r), ...(on ? [] : ['cluster_off'])]
    const cluster = rows(d.cluster, f.cluster.rules, (r) => anywhere(certainly(r), f.nodes.map((n) => onNode(r, n, r.type === 'forward'))), (r) => ({ applies: f.nodes.map((n) => ({ node: n.node, ...onNode(r, n, r.type === 'forward') })) }))
    d.cluster.forEach((r, i) => refer(r, i, { level: 'cluster' }, anywhere(certainly(r), f.nodes.map((n) => onNode(r, n, false))), anywhere(certainly(r), f.nodes.map((n) => onNode(r, n, true)))))
    const nodes = f.nodes.map((n) => {
      if (k.st(S).reads === 'unread-node' && n.node === 'node4') return { ...n, state: 'unknown', rules: null }
      d.nodes[n.node].forEach((r, i) => refer(r, i, { level: 'node', node: n.node }, onNode(r, n, false), onNode(r, n, true)))
      return { ...n, ...(on ? {} : { state: 'cluster_off' }), rules: rows(d.nodes[n.node], n.rules, (r) => onNode(r, n, r.type === 'forward')) }
    })
    for (const { vmid, node } of lab.guests.guests) {
      const g = k.own(S, vmid)
      g.rules.forEach((r, i) => {
        const seen = k.onGuest(k.ownWhy(r), r.iface, g.options.enable ?? false, k.guestIn(S, vmid), node)
        const codes = [...seen.why.filter((c) => c !== 'unknown'), 'needs_nftables']
        refer(r, i, { level: 'guest', node, vmid }, seen, verdict(codes))
      })
    }
    for (const [vnet, list] of Object.entries(d.vnets)) list.forEach((r, i) => { const seen = verdict([...k.ownWhy(r), 'unknown']); refer(r, i, { level: 'vnet', vnet }, seen, seen) })
    const groups = d.groups.map((g) => {
      const used = refs[g.group] ?? []
      const live = used.filter((u) => u.live)
      const judged = d.groupRules[g.group].map((r, pos) => ({ pos, ...r, ipversion: k.versionOf({ aliases: [] }, r), digest: digests[`group:${g.group}`],
        ...anywhere([...certainly(r), ...(live.length || partial ? [] : [used.length ? 'group_refs_off' : 'group_unused'])], live.map((u) => (r.type === 'forward' ? u.forward : u.seen)), !partial) }))
      return { ...g, digest: digests.groups, rules: judged, used_by: used.map(({ level, node, vmid, vnet, pos, active }) => ({ level, node, vmid, vnet, pos, active })), used_by_partial: partial }
    })
    return { ...f, cluster: { ...f.cluster, enabled: on, options, rules: cluster }, nodes, groups, aliases: d.aliases.map((a) => ({ ...a, digest: digests.aliases })), ipsets: d.ipsets.map((s) => ({ ...s, digest: digests.ipsets, entries: d.entries[s.name] })), errors: [...f.errors, ...(ERRORS[k.st(S).reads] ?? [])] }
  }

  // ---- a write ----

  /** What is refused before anything is read. */
  function allowed(op, b) {
    if (four.is(op)) return
    if (b.rule?.type === 'group') throw invalid({ type: 'a rule of a security group is in or out' })
    if (b.rule && b.rule.iface !== null) throw invalid({ iface: 'a rule of a security group has no interface here; a guest\'s rule that names the group can have one' })
  }
  /** A list of rules after one of the four changes, or a refusal. The rows that stay are the same objects (`placed`). `fixed(row)`: refuses a rule that cannot be edited; `more(rule)`: what else a new value must be. */
  function rulesAfter(S, rules, verb, b, at, fixed, more = () => {}) {
    const refs = k.refs(S)
    const known = (kind) => (v) => refs.some((r) => r.type === kind && r.ref === v)
    const row = verb === 'add' ? undefined : rules[at.pos]
    if (verb !== 'add' && !row) throw new Refused(404, 'not_found', `There is no rule ${at.pos}`)
    if (verb === 'delete') return rules.filter((_, i) => i !== at.pos)
    if (verb === 'move') {
      if (b.to === at.pos || b.to < 0 || b.to >= rules.length) throw invalid({ to: `another position, from 0 to ${rules.length - 1}` })
      const rest = rules.filter((_, i) => i !== at.pos)
      return [...rest.slice(0, b.to), row, ...rest.slice(b.to)]
    }
    if (row) fixed(row)
    const r = b.rule
    const bad = {}
    if (r.macro !== null && !k.macros.some((m) => m.macro === r.macro)) bad.macro = 'Proxmox has no macro of that name'
    for (const f of ['source', 'dest']) if (r[f] && REF_RE.test(r[f]) && (r[f].replace(/^\+/, '').length > 64 || !known(r[f][0] === '+' ? 'ipset' : 'alias')(r[f]))) bad[f] = 'the cluster has no alias or IP set like that'
    if (row?.icmp_type && !['icmp', 'ipv6-icmp'].includes(r.proto)) bad.proto = 'this rule has an ICMP type, which stays: keep its protocol, or delete the rule and add a new one'
    if (Object.keys(bad).length) throw invalid(bad)
    more(r)
    const next = k.bare({ ...r, icmp_type: row?.icmp_type })
    if (verb === 'add' && rules[0] && [...RULE_KEYS, 'icmp_type'].every((f) => nul(rules[0][f]) === next[f])) throw invalid({ rule: 'the same rule is rule 0 already' })
    return verb === 'add' ? [next, ...rules] : rules.map((x, i) => (i === at.pos ? next : x))
  }
  /** Another configuration of the cluster takes the place of this session's. */
  const put = (S, d) => { k.st(S).dc = clone(d); k.st(S).clusterFw = d.options.enable }
  const four = createFw04({ ...k, dc, dig, stateOf, blocked, rulesAfter, put, CHANGED, errors: (S) => ERRORS[k.st(S).reads] ?? [] })
  /** { now: the objects afterwards, ownName } or a refusal. */
  function plan(S, op, b, at, state) {
    const d = dc(S)
    const digests = dig(S, d)
    const now = clone(d)
    const seen = (part) => { if (nul(digests[part]) !== nul(b.digest)) throw new Refused(409, 'changed', CHANGED) }
    const missing = (t) => new Refused(404, 'not_found', t)
    const free = (rows, name, field, of = 'name') => { if (rows.some((x) => lc(x[of]) === name)) throw invalid({ [field]: 'the cluster has one of that name already' }) }
    const unused = (kind, name, used = usedBy(state, key(kind, lc(name))), why = '') => { if (used.length) throw new Refused(409, 'in_use', `This ${WORDS[kind]} is still used by ${place(used)}${why}`, { used_by: used }) }
    const refs = k.refs(S)
    const known = (kind) => (v) => refs.some((r) => r.type === kind && r.ref === v)
    const byName = (rows, of) => rows.sort((x, y) => (x[of] < y[of] ? -1 : 1))
    const [what, verb] = op.split('_')
    if (what === 'group' && verb === 'add') {
      seen('groups')
      free(d.groups, b.name, 'name', 'group')
      now.groups = byName([...now.groups, { group: b.name, comment: nul(b.comment) }], 'group')
      now.groupRules[b.name] = []
      return { now }
    }
    const group = () => { const g = d.groups.find((x) => lc(x.group) === lc(at.group)); if (!g) throw missing('The cluster has no security group of that name'); return g.group }
    if (what === 'group') {
      seen('groups')
      const g = group()
      if (verb === 'edit') { now.groups = now.groups.map((x) => (x.group === g ? { group: g, comment: nul(b.comment) } : x)); return { now } }
      unused('group', g)
      const n = d.groupRules[g].length
      if (n) throw new Refused(409, 'not_empty', `This security group still has ${n} rule${n === 1 ? '' : 's'}: remove ${n === 1 ? 'it' : 'them'} first`, { rules: n })
      now.groups = now.groups.filter((x) => x.group !== g)
      delete now.groupRules[g]
      return { now, ownName: g }
    }
    if (what === 'rule') {
      const g = group()
      const rules = d.groupRules[g]
      seen(`group:${g}`)
      now.groupRules[g] = rulesAfter(S, rules, verb, b, at, (row) => { if (row.iface) throw invalid({ iface: 'this rule has an interface, which Overvisor cannot set in a security group: change it in Proxmox' }) })
      return { now }
    }
    const alias = what === 'alias'
    const kind = alias ? 'alias' : 'ipset'
    const part = alias ? 'aliases' : 'ipsets'
    const named = () => { const x = d[part].find((r) => lc(r.name) === lc(at.name)); if (!x) throw missing(`The cluster has no ${WORDS[kind]} of that name`); return x }
    if (what === 'entry') {
      const s = named().name
      seen(`set:${s}`)
      const rows = d.entries[s]
      const one = { cidr: b.cidr, nomatch: b.nomatch ?? false, comment: nul(b.comment), errors: null }
      if (verb === 'add') {
        if (REF_RE.test(b.cidr) && !known('alias')(b.cidr)) throw invalid({ cidr: 'the cluster has no alias like that' })
        if (rows.some((e) => e.cidr === b.cidr)) throw invalid({ cidr: 'is in this IP set already' })
        now.entries[s] = [...now.entries[s], one].sort((x, y) => (x.cidr < y.cidr ? -1 : 1))
        return { now }
      }
      if (!rows.some((e) => e.cidr === b.cidr)) throw missing('This IP set has no such entry')
      if (!/^[A-Za-z0-9._:/-]{1,128}$/.test(b.cidr) || b.cidr === '.' || b.cidr.includes('..')) throw invalid({ cidr: 'Overvisor cannot name this entry to Proxmox: change it in Proxmox' })
      now.entries[s] = verb === 'delete' ? now.entries[s].filter((e) => e.cidr !== b.cidr) : now.entries[s].map((e) => (e.cidr === b.cidr ? { ...one, errors: e.errors } : e))
      return { now }
    }
    seen(part)
    const filtered = (n, params) => {
      const used = alias ? usedBy(state, key('alias', lc(n))).filter((u) => IPFILTER_RE.test(u.ipset ?? '')).sort((x, y) => (x.ipset === y.ipset ? (x.vmid ?? 0) - (y.vmid ?? 0) : x.ipset < y.ipset ? -1 : 1)) : []
      if (!used.length || !params.length) return
      const sets = [...new Set(used.map((u) => place([u]).replace(/^IP set /, '')))]
      const nets = [...new Set(used.map((u) => `net${IPFILTER_RE.exec(u.ipset)[1]}`))]
      throw invalid(Object.fromEntries(params.map((p) => [p, `reserved by Proxmox: ${sets.join(', ')} names this alias and limits the addresses ${nets.join(', ')} may send from; change it in Proxmox`])))
    }
    /** A new name of a set that rules have without a scope: so far that is SDN's. */
    const takesNoPlace = (n) => {
      const bareIn = (rows, row) => rows.flatMap((r, i) => ([r.source, r.dest].some((v) => String(v ?? '').split(',').some((x) => lc(x.trim()) === `+${n}`)) ? [{ ...row, rule: i }] : []))
      const used = [...Object.keys(d.groupRules).sort().flatMap((g) => bareIn(d.groupRules[g], { group: g })), ...state.guests.filter((g) => !g.own.has(key('ipset', n))).flatMap((g) => bareIn(g.rules, g.row))]
      if (used.length && refs.some((r) => r.type === 'ipset' && r.scope === 'sdn' && lc(r.name) === n)) throw new Refused(409, 'in_use', `This name is still used by ${place(used)}: there it means SDN's IP set, and would mean the cluster's instead`, { used_by: used })
    }
    const values = (n) => ({ name: n, ...(alias ? { cidr: b.cidr } : {}), comment: nul(b.comment), ...(alias ? { ipversion: b.cidr.includes(':') ? 6 : 4 } : {}) })
    if (verb === 'add') {
      free(d[part], b.name, 'name')
      if (alias) filtered(b.name, ['name'])
      else takesNoPlace(b.name)
      now[part] = byName([...now[part], values(b.name)], 'name')
      if (!alias) now.entries[b.name] = []
      return { now }
    }
    const row = named()
    if (verb === 'edit') {
      const to = b.rename && b.rename !== lc(row.name) ? b.rename : row.name
      const renamed = to !== row.name
      filtered(row.name, [...(b.cidr === row.cidr ? [] : ['cidr']), ...(renamed ? ['rename'] : [])])
      if (renamed) { free(d[part], to, 'rename'); filtered(to, ['rename']); unused(kind, row.name) }
      if (alias && b.cidr.includes(':') !== row.cidr.includes(':')) unused('alias', row.name, usedBy(state, key('alias', lc(row.name))).filter((u) => 'rule' in u), ': a rule that names it would mix IPv4 and IPv6')
      if (renamed && !alias) takesNoPlace(to)
      now[part] = byName(now[part].map((x) => (x.name === row.name ? values(to) : x)), 'name')
      if (!alias && renamed) { now.entries[to] = now.entries[row.name]; delete now.entries[row.name] }
      return { now }
    }
    filtered(row.name, ['name'])
    unused(kind, row.name)
    if (!alias && d.entries[row.name].length) throw new Refused(409, 'not_empty', `This IP set still has ${d.entries[row.name].length} entries: remove them first`, { entries: d.entries[row.name].length })
    now[part] = now[part].filter((x) => x.name !== row.name)
    if (!alias) delete now.entries[row.name]
    return { now, ownName: row.name }
  }

  return {
    dc, shown, objects, firewall, allowed, notLoaded,
    choices: (S) => ({ macros: k.macros, refs: k.refs(S), errors: [] }),
    /** Every refusal, then { facts, open: the 409 for a name that was not typed, ownName, apply }. */
    decide(S, op, b, at) {
      if (four.is(op)) return four.decide(S, op, b, at)
      const refuse = (n) => { if (n) throw new Refused(409, 'lockout_guard', `${n.reason} ${n.fix}`, n) }
      refuse(blocked(S))
      const state = stateOf(S)
      const touched = things(op, at, b)
      const found = touched.map((t) => [t, uses(state, t)])
      for (const [t, u] of found) refuse(refusal(state, t, u))
      const held = notLoaded(S) // then only a change that repairs all of it goes on, and every door is looked at
      const reaches = !!held || found.some(([t, u]) => u.rules.some((r) => r.level !== 'vnet') || (t.startsWith('ipset/') || t.startsWith('alias/')) && RESERVED.includes(t.slice(t.indexOf('/') + 1)))
      if (reaches) four.ready(S)
      four.free(S)
      const guests = state.guests.filter((g) => found.some(([, u]) => u.guests.includes(g)))
      refuse(users(S, guests))
      const { now, ownName } = plan(S, op, b, at, state)
      const left = notLoaded(S, now, true)
      refuse(left && held ? { ...held, fix: REPAIR } : left)
      const doors = reaches ? { doors: four.judged(S, now) } : {}
      const before = dc(S)
      const side = (d) => ({ aliases: d.aliases, entries: d.entries, groups: d.groupRules })
      const closes = guests.filter((g) => {
        const own = k.own(S, g.row.vmid)
        const same = { options: own.options, rules: own.rules, aliases: own.aliases, entries: own.entries }
        return k.verdict(same, same, k.guestIn(S, g.row.vmid), g.row.node, side(dc(S)), side(now)).asked
      }).map((g) => g.row)
      const name = touched[0].slice(touched[0].indexOf('/') + 1)
      const kind = WORDS[KIND[op.split('_')[0]]]
      const open = closes.length > 0 && b.confirm !== name
      const said = closes.length === 1 ? `the firewall of guest ${closes[0].vmid} (${closes[0].name}) allows no new inbound connection`
        : `the firewalls of ${closes.length} guests allow no new inbound connection: ${listed(closes.map((g) => `${g.vmid} (${g.name})`))}`
      return { ownName, open: open && new Refused(409, 'confirm_needed', `After this change ${said}. Type the name of the ${kind} (${name}) to confirm.`, { closes }), facts: { guests: guests.map((g) => g.row), closes, ...doors },
        with409: { closes }, watched: reaches, arms: reaches && before.options.enable, apply: () => { k.st(S).dc = now }, ...(reaches && before.options.enable ? { begin: () => four.begin(S, op, whatOf(op, at, b), before, at, b) } : {}) }
    },
    CHANGED, doors: four.doors, watch: four.watch, hook: four.hook, state: four.state,
    /** ?state= */
    patch(S, p) {
      const d = dc(S)
      const rows = (list) => list.map(k.bare)
      if (p.clusterRules) d.cluster = rows(p.clusterRules)
      for (const [to, from] of [['nodes', 'nodeRules'], ['vnets', 'vnets'], ['groupRules', 'groupRules']]) for (const [n, list] of Object.entries(p[from] ?? {})) {
        d[to][n] = rows(list)
        if (to === 'groupRules' && !d.groups.some((g) => g.group === n)) { d.groups.push({ group: n, comment: null }); d.groups.sort((x, y) => (x.group < y.group ? -1 : 1)) }
      }
      for (const [n, comment] of Object.entries(p.comments ?? {})) d.groups = d.groups.map((g) => (g.group === n ? { ...g, comment } : g))
      const alias = (a) => ({ name: a.name, cidr: a.cidr, comment: nul(a.comment), ipversion: a.cidr.includes(':') ? 6 : 4 })
      const entry = (e) => ({ cidr: e.cidr, nomatch: !!e.nomatch, comment: nul(e.comment), errors: nul(e.errors) })
      if (p.aliases) d.aliases = p.aliases.map(alias)
      for (const [n, list] of Object.entries(p.entries ?? {})) { d.entries[n] = list.map(entry); if (!d.ipsets.some((s) => s.name === n)) { d.ipsets.push({ name: n, comment: null }); d.ipsets.sort((x, y) => (x.name < y.name ? -1 : 1)) } }
      for (const g of p.gone ?? []) {
        const [kind, n] = g.split('/')
        if (kind === 'group') { d.groups = d.groups.filter((x) => x.group !== n); delete d.groupRules[n] }
        if (kind === 'alias') d.aliases = d.aliases.filter((x) => x.name !== n)
        if (kind === 'ipset') { d.ipsets = d.ipsets.filter((x) => x.name !== n); delete d.entries[n] }
      }
      for (const [vmid, list] of Object.entries(p.guestRules ?? {})) k.setGuest(S, Number(vmid), 'rules', rows(list))
      for (const [vmid, list] of Object.entries(p.guestAliases ?? {})) k.setGuest(S, Number(vmid), 'aliases', list.map(alias))
      for (const [vmid, sets] of Object.entries(p.guestEntries ?? {})) for (const [n, list] of Object.entries(sets)) k.setGuest(S, Number(vmid), 'set', list.map(entry), n)
    },
  }
}
