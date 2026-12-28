// SPDX-License-Identifier: AGPL-3.0-or-later
// Derived in part from pve-firewall 6.0.9 (src/PVE/Firewall.pm).
// Copyright (C) 2014-2026 Proxmox Server Solutions GmbH <support@proxmox.com>, AGPL-3.0-or-later.
// Modified: the order of the rules and what one matches, re-implemented in JavaScript for tests, 2026-12-27.
// FW-01 phase 4 for e2e/mock-fw04.mjs: api/app/fweval.py in short. Which doors of a node a configuration of the cluster leaves open, for nodes on iptables with
// IPv4 addresses, which is what the example cluster of the browser tests has. Rows as the API gives them: `enable` true, false or null, `errors` null or an object.
import { CANNOT_APPLY, faults, words as faultWords } from './fwload.mjs'
import { names, objects, span } from './fwnames.mjs'

export const CHECKS = ['console', 'admin_web', 'admin_ssh', 'peers_web', 'peers_ssh', 'peers_migration', 'corosync', 'served', 'outbound', 'overvisor_guest']
const ALL = { 4: [[0n, 2n ** 32n - 1n]], 6: [[0n, 2n ** 128n - 1n]] }
const [NO, MAYBE, YES] = [0, 1, 2]
const MANAGEMENT = [[8006, 8006], [5900, 5999], [3128, 3128], [22, 22], [60000, 60050]]
const NUMBERS = { tcp: '6', udp: '17' }
const OTHERS = ['icmp', 'icmpv6', 'ipv6-icmp', 'igmp', 'esp', 'ah', 'gre', 'sctp', 'dccp', 'udplite']
// the macros of the example cluster: [protocol, destination port]
const MACROS = { ssh: [['tcp', '22']], http: [['tcp', '80']], https: [['tcp', '443']], ping: [['icmp', 'echo-request']], smb: [['udp', '135,445'], ['udp', '137:139'], ['udp', '1024:65535', '137'], ['tcp', '135,139,445']] }

function union(...parts) {
  const out = []
  for (const [a, b] of parts.flat().sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0))) {
    const last = out.at(-1)
    if (last && a <= last[1] + 1n) last[1] = b > last[1] ? b : last[1]
    else out.push([a, b])
  }
  return out
}
function minus(have, off) {
  let out = union(have)
  for (const [a, b] of union(off)) out = out.flatMap(([x, y]) => [[x, y < a - 1n ? y : a - 1n], [x > b + 1n ? x : b + 1n, y]].filter((s) => s[0] <= s[1]))
  return out
}
const both = (one, two) => minus(one, minus(one, two))
const every = (spans, v) => { const u = union(spans); return u.length === 1 && u[0][0] === 0n && u[0][1] === ALL[v][0][1] }
const text4 = (n) => [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 255n)).join('.')
const text6 = (n) => new URL(`http://[${Array.from({ length: 8 }, (_, i) => ((n >> BigInt(112 - 16 * i)) & 0xffffn).toString(16)).join(':')}]`).hostname.slice(1, -1)
const said = (spans, v) => {
  const text = v === 4 ? text4 : text6
  const [a, b] = spans[0]
  return every(spans, v) ? `any IPv${v} address` : `${text(a)}${a === b ? '' : ` to ${text(b)}`}${spans.length > 1 ? ' and others' : ''}`
}
export const listed = (words, limit = 10) => words.slice(0, limit).join(', ') + (words.length > limit ? ` and ${words.length - limit} more` : '')

/** Does this list of ports have the port, and is every value in it known? iptables reads a number with a 0 in front as octal. */
function portIn(text, port) {
  if (text == null || text === '') return [YES, true]
  if (port === null) return [MAYBE, true]
  let known = true
  for (const part of String(text).split(',')) {
    const ends = part.split(':')
    if (ends.length > 2 || !ends.every((p) => /^\d+$/.test(p)) || ends.some((p) => /^0\d/.test(p))) known = false
    else if (Number(ends[0]) <= port && port <= Number(ends.at(-1))) return [YES, true]
  }
  return known ? [NO, true] : [MAYBE, false]
}
function protoIs(text, proto) {
  if (text == null || text === '') return [YES, true]
  if (proto === null) return [MAYBE, true]
  if ([proto, NUMBERS[proto]].includes(text)) return [YES, true]
  return OTHERS.includes(text) || text in NUMBERS || /^\d+$/.test(text) ? [NO, true] : [MAYBE, false]
}
function service(r, asked) {
  const parts = r.macro ? MACROS[r.macro.toLowerCase()] : [[null, null, null]]
  if (!parts) return [MAYBE, false]
  let best = NO, known = true
  for (const [proto, dport, sport] of parts) {
    const got = [protoIs(proto, asked.proto), protoIs(r.proto, asked.proto)]
    if (got.every(([y]) => y)) got.push(portIn(dport, asked.port), portIn(r.dport, asked.port), ...[sport, r.sport].filter(Boolean).map(() => [MAYBE, true]))
    const yes = Math.min(...got.map(([y]) => y))
    best = Math.max(best, yes)
    known = known && (yes === NO || got.every(([, k]) => k))
  }
  return [best, known || best === YES]
}
/** [what a source or destination surely has, what it may have, can it be told] */
function side(text, at, v) {
  if (text == null || text === '') return [ALL[v], ALL[v], true]
  const has = text.startsWith('+') && text !== text.toLowerCase() ? null : at.side(text)
  return has ? [union(has[0][v]), union(has[1][v]), true] : [[], ALL[v], false]
}
function matches(raws, asked, at) {
  const r = raws.at(-1)
  let [yes, known] = service(r, asked)
  if (raws.some((x) => x.iface)) yes = Math.min(yes, MAYBE)
  const [to, mayTo, toldTo] = side(r.dest, at, asked.v)
  if (!both(asked.dst, mayTo).length) yes = NO
  else if (minus(asked.dst, to).length) yes = Math.min(yes, MAYBE)
  const [src, may, told] = side(r.source, at, asked.v)
  return yes === NO ? [[], [], true] : [yes === YES ? src : [], may, known && told && toldTo]
}

/** What a node reads, for fwload.mjs. @param {any} state as for `evaluate` @param {any} f the node's row of GET /firewall */
export const files = (state, f) => ({ node: f.node, clusterOn: state.options.enable, hostOn: f.host_enabled, cluster: state.cluster, host: state.nodes[f.node] ?? [], groups: state.groups, vnets: state.vnets, ipsets: state.ipsets,
  aliases: state.aliases, guests: (state.guests ?? []).filter((g) => g.node === f.node) })

/** @typedef {{ what: string, ports: [number, number][], sources: string[], to: string }} Flow  what other nodes open to one: a storage that it serves, or a migration */
/**
 * Every check for every node.
 * @param {{ cluster: any[], nodes: Record<string, any[]>, groups: Record<string, any[]>, ipsets: Record<string, any[]>, aliases: any[], options: { enable: boolean, policy_in: string, policy_out: string },
 *   unread?: string, guests?: { vmid: number, node: string, rules: any[], ipsets?: any, enabled: boolean|null, nics: any[]|null }[], vnets?: any }} state  unread: in words
 * @param {{ facts: any[], addresses: Record<string, string>, local: string, links: { number: number, port: number, addresses: Record<string, string> }[], console: string[], admins: string[],
 *   overvisor: (node: string, on: boolean) => any, served?: Record<string, Flow[]>, migration?: Record<string, Flow[]>, versions?: Record<string, string> }} around  facts: `nodes` of GET /firewall; overvisor: the answer of the check overvisor_guest;
 *   versions: node → why its version was not checked
 * @param {any} [before] the state as it was read, when `state` is the one after a change
 */
export function evaluate(state, around, before = null) {
  const on = state.options.enable
  const local = state.aliases.filter((a) => a.name.toLowerCase() === 'local_network').map((a) => a.cidr)
  const held = [...(state.ipsets.management ?? []), ...(local.length ? local : [around.local]).map((cidr) => ({ cidr, nomatch: false, errors: null }))]
  const first = before && names(objects(before.aliases, before.ipsets), null)
  const builtin = names(objects(state.aliases, { management: held, blacklist: state.ipsets.blacklist ?? [] }), null, first)
  const at = names(objects(state.aliases, { ...state.ipsets, ...('management' in state.ipsets ? { management: held } : {}) }), null, first)
  const known = around.facts.map((n) => n.node).sort()
  const point = (a) => { const s = span(a); return [[s.from, s.to]] }

  /** null: it does nothing; false: it cannot be told. */
  const counts = (r) => {
    const off = r.enable === false, missing = r.type === 'group' && !(r.action in state.groups)
    if (r.errors && !off && !missing && before && [r.source, r.dest].some((t) => t && t.split(',').some((p) => !span(p)))) return false
    return off || missing || r.errors ? null : r.enable !== null
  }
  function* rules(node, direction) {
    for (const [level, rows] of [['node', state.nodes[node] ?? []], ['cluster', state.cluster]]) {
      for (const [pos, top] of rows.entries()) {
        const sure = counts(top)
        if (sure === null) continue
        const by = { level, pos, ...(level === 'node' ? { node } : {}) }
        const words = `rule ${pos} of ${level === 'node' ? node : 'the cluster'}`
        if (top.type !== 'group') { if (top.type === direction) yield [[top], by, words, sure]; continue }
        for (const [i, r] of state.groups[top.action].entries()) {
          const inner = counts(r)
          if (inner !== null && r.type === direction) yield [[top, r], { ...by, group: top.action, group_pos: i }, `rule ${i} of the security group ${top.action}, named by ${words}`, sure && inner]
        }
      }
    }
  }
  function* corosync(node, asked) {
    if (asked.proto !== 'udp' || asked.port < 5404 || asked.port > 5405) return
    for (const link of around.links) {
      const own = point(link.addresses[node])
      const spans = union(...known.filter((n) => n !== node).map((n) => point(link.addresses[n])))
      const step = (s) => ({ accept: true, surely: s, may: s, by: { level: 'builtin', builtin: 'corosync' }, words: 'Proxmox\'s own rule for corosync', known: true })
      if (asked.dst[0][0] === own[0][0] && asked.dst[0][1] === own[0][1]) yield step(spans)
      else if (asked.src[0][0] === own[0][0] && !minus(asked.dst, spans).length) yield step(own)
    }
  }
  function* steps(node, direction, asked) {
    if (direction === 'in' && 'blacklist' in state.ipsets) {
      const [surely, may, told] = side('+blacklist', builtin, asked.v)
      yield { accept: false, surely, may, by: { level: 'builtin', builtin: 'blacklist' }, words: 'the IP set blacklist', known: told }
    }
    for (const [raws, by, words, sure] of rules(node, direction)) {
      const [surely, may, told] = matches(raws, asked, at)
      const ok = sure && told
      if (may.length) yield { accept: raws.at(-1).action === 'ACCEPT', surely: ok ? surely : [], may, by, words, known: ok }
    }
    if (direction === 'in' && asked.proto === 'tcp' && MANAGEMENT.some(([a, b]) => a <= asked.port && asked.port <= b)) {
      const [surely, may, told] = side('+management', builtin, asked.v)
      yield { accept: true, surely, may, by: { level: 'builtin', builtin: 'management' }, words: 'Proxmox\'s own rule for the IP set management', known: told }
    }
    yield* corosync(node, asked)
    const policy = state.options[`policy_${direction}`]
    yield { accept: policy === 'ACCEPT', surely: ALL[asked.v], may: ALL[asked.v], by: { level: 'policy', policy: `policy_${direction}` }, words: `the cluster's policy_${direction} ${policy}`, known: true }
  }
  function why(direction, asked, hit, s, unknown) {
    const managed = MANAGEMENT.some(([a, b]) => a <= asked.port && asked.port <= b)
    const packet = `${asked.proto ? `${asked.proto} ${asked.port} ` : ''}from ${said(hit, asked.v)} to ${said(asked.dst, asked.v)}`
    if (unknown) return `It cannot be told whether ${s.words} matches ${packet}: a value in it is not known here. Write it with addresses and numbers, or change it in Proxmox.`
    const text = `${packet[0].toUpperCase()}${packet.slice(1)} is not let through: ${s.words}.`
    if (s.by.level === 'builtin') return `${text} Take the address out of the IP set blacklist.`
    if (direction === 'out') return `${text} Overvisor keeps everything a node sends free: ${s.by.level === 'policy' ? 'set policy_out to ACCEPT.' : 'delete that rule or turn it off.'}`
    const policy = s.by.level === 'policy'
    if (asked.proto === 'udp') return `${text} Add the rule IN ACCEPT -p udp -dport ${asked.port >= 5405 && asked.port <= 5412 ? '5405:5412' : asked.port} from the other nodes' link addresses${policy ? ' to the cluster.' : ' above it.'}`
    return `${text} Add the rule IN ACCEPT -p ${asked.proto} -dport ${asked.rule ?? asked.port} for these sources${policy ? managed ? ', or put them into the IP set management.' : '.' : ' above it, or change that rule.'}`
  }
  function ask(node, direction, asked) {
    let need = union(asked.src)
    const doubts = [], used = []
    for (const s of steps(node, direction, asked)) {
      if (s.accept && s.known) {
        if (both(need, s.surely).length) { used.push(s); need = minus(need, s.surely) }
        if (!need.length) break
        continue
      }
      const hit = both(need, s.may)
      if (hit.length && s.accept) doubts.push(s)
      else if (hit.length) {
        const doubt = doubts.find((x) => both(hit, x.may).length) ?? (s.known ? null : s)
        return { verdict: doubt ? 'unknown' : 'blocked', by: (doubt ?? s).by, detail: why(direction, asked, hit, doubt ?? s, !!doubt) }
      }
    }
    const words = [...new Set(used.map((s) => s.words))]
    return { verdict: 'pass', by: used.at(-1).by, detail: `Let through by ${listed(words, 5)}.`, words }
  }
  const worst = (answers) => {
    let hit = ['blocked', 'unknown'].map((v) => answers.find((a) => a.verdict === v)).find(Boolean)
    if (!hit) {
      const words = [...new Set(answers.flatMap((a) => a.words ?? []))]
      hit = { ...answers[0], ...(words.length ? { detail: `Let through by ${listed(words, 5)}.` } : {}) }
    }
    return { verdict: hit.verdict, by: hit.by, detail: hit.detail }
  }
  const from = (node, sources, port) => {
    const need = union(...sources.map((s) => point(s)))
    return worst([ask(node, 'in', { v: 4, src: need, dst: point(around.addresses[node]), proto: 'tcp', port })])
  }
  const peers = (node, port) => worst(known.filter((o) => o !== node).map((o) => ask(node, 'in', { v: 4, src: point(around.addresses[o]), dst: point(around.addresses[node]), proto: 'tcp', port })))
  /** The ports at which something in a rule begins or ends: between two of them every port gets the same answer. */
  const cuts = (node) => {
    const rows = [...(state.nodes[node] ?? []), ...state.cluster, ...Object.values(state.groups).flat()]
    const texts = rows.flatMap((r) => [r.dport, ...(MACROS[r.macro?.toLowerCase()] ?? []).map(([, d]) => d)]).filter(Boolean)
    return [...MANAGEMENT, ...texts.flatMap((t) => String(t).split(',')).map((p) => p.split(':')).filter((e) => e.every((p) => /^\d+$/.test(p))).map((e) => [Number(e[0]), Number(e.at(-1))])].flatMap(([a, b]) => [a, b + 1])
  }
  const flows = (node, list, nothing) => {
    if (!list?.length) return { verdict: 'pass', by: null, detail: nothing }
    const each = list.map((f) => [f, worst(f.ports.flatMap(([a, b]) => [...new Set([a, ...cuts(node).filter((c) => a < c && c <= b)])].sort((x, y) => x - y)).map((port) => {
      const got = ask(node, 'in', { v: 4, src: union(...f.sources.map(point)), dst: point(f.to), proto: 'tcp', port, rule: f.ports.map(([a, b]) => (a === b ? a : `${a}:${b}`)).join(',') })
      return got.verdict === 'pass' ? got : { ...got, detail: `${f.what}. ${got.detail}` }
    }))])
    const out = worst(each.map(([, a]) => a))
    const more = [...new Set(each.filter(([f, a]) => a.verdict !== 'pass' && a.detail !== out.detail && !out.detail.startsWith(`${f.what}.`)).map(([f]) => f.what))]
    return more.length ? { ...out, detail: `${out.detail} The same is true of: ${listed(more)}.` } : out
  }
  const link = (node, l) => worst(known.filter((o) => o !== node).flatMap((o) => {
    const [own, far] = [point(l.addresses[node]), point(l.addresses[o])]
    return [ask(node, 'in', { v: 4, src: far, dst: own, proto: 'udp', port: l.port }), ask(node, 'out', { v: 4, src: own, dst: far, proto: 'udp', port: l.port })]
  }))
  /** The one answer to every check of this node, or null: the rules decide. */
  const whole = (f) => {
    const all = (verdict, detail, by = null) => ({ verdict, by, detail })
    if (f.services?.pve_firewall !== 'running') return all('unknown', `The firewall's service does not run on ${f.node}, so it is not known which rules are loaded. Start it on the node.`)
    if (!on) return all('pass', 'The cluster\'s firewall is off.', { level: 'option', option: 'enable', node: null })
    if (state.unread) return all('unknown', `Not read: ${state.unread}. Check that in Proxmox and try again.`)
    if (around.versions?.[f.node]) return all('unknown', around.versions[f.node])
    const reads = files(state, f)
    const stuck = faultWords(faults(reads, f.backend, !!before))
    if (stuck) return all('unknown', `T${CANNOT_APPLY.slice(1)}${stuck}. Until that is repaired nobody can say which rules ${f.node} has.`)
    const [doubt] = faults(reads, f.backend, !!before, true)
    if (doubt) return all('unknown', `Overvisor cannot tell whether ${f.node} loads ${doubt.said.split(' has ')[0]}: it has a port with a 0 in front. Write the port without it.`)
    if (!f.host_enabled) return all('pass', `The firewall of ${f.node} itself is off.`, { level: 'option', option: 'enable', node: f.node })
    return null
  }
  const tell = (detail) => ({ verdict: 'unknown', by: null, detail })
  const unset = (key) => tell(`firewall_guard.${key} is not set for this cluster in clusters.json.`)
  return known.flatMap((node) => {
    const same = whole(around.facts.find((f) => f.node === node))
    const row = (check, answer, number = null) => ({ node, check, link: number, ...(same && check !== 'overvisor_guest' ? same : answer()) })
    return [
      row('console', () => (around.console.length ? from(node, around.console, 8006) : unset('console_sources'))),
      row('admin_web', () => (around.admins.length ? from(node, around.admins, 8006) : unset('admin_sources'))),
      row('admin_ssh', () => (around.admins.length ? from(node, around.admins, 22) : unset('admin_sources'))),
      row('peers_web', () => peers(node, 8006)), row('peers_ssh', () => peers(node, 22)),
      row('peers_migration', () => flows(node, around.migration?.[node], 'Migrations are encrypted and go through SSH.')),
      ...around.links.map((l) => row('corosync', () => link(node, l), l.number)),
      row('served', () => flows(node, around.served?.[node], `No storage in Proxmox's list is on an address of ${node}.`)),
      row('outbound', () => worst([4, 6].map((v) => ask(node, 'out', { v, src: ALL[v], dst: ALL[v], proto: null, port: null })))),
      row('overvisor_guest', () => around.overvisor(node, on)),
    ]
  })
}
