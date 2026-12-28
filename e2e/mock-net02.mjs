// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2 for e2e/mock-api.mjs: changing the nodes' networks of acme-lab. The shapes, codes and error answers are those of api/app/netwrite.py, netguard.py and
// netwatch.py, and those in api/README.md; e2e/network-real.spec.js compares them with the real API's. What the guard decides is a simple one of its own. Without `?on=1` the session has `node_config` off, and the interfaces of the fixture.
// GET /__mock/network02 changes the session:
//   ?on=1                    node_config is on, and node4 has free cards, a bridge with guests, a bond with a VLAN, and two interfaces that nobody can change here
//   ?iscsi=0                 the cluster has no iSCSI storage: without it an address of its own does not make an interface "unknown"
//   ?elsewhere=node4         somebody stages an MTU for vmbr1 there
//   ?no=<code>               the guard refuses with this one as well, a code of MORE   (none: nothing more)      ?warn=<code>[,<code>]  it warns of these as well
//   ?write=lost|lost-before|uncertain|differs|unread|denied   the next change is saved but its answer to the page is lost; is lost before it is saved; Proxmox's answer is lost (504); leaves something
//                            else; is saved, but the node could not be read afterwards; is refused by Proxmox (no privilege). For throwing away: differs
//   ?apply=no_answer|failed|still_staged|lost|lost-before|uncertain|pve|half  how the next apply goes (default: applied; pve: Proxmox answers with an error and nothing is done; half: with an error, and it is in force all the same)   ?time=<ms> until then (1200)
//   ?long=1                  somebody stages forty VLANs on node4
//   ?freed=1                 node4's free cards are up and Proxmox knows no use of them, as after the last thing on them was deleted: a warning, and a refusal while there is an iSCSI storage
//   ?down=ens2f1             Proxmox reads the file again and says now that this one of node4 is down. That is no change of the network
//   ?blocked=1               the record of the last apply cannot be read
//   ?answers=1               the node that does not answer answers again
//   ?apply_from=node4        somebody else applies what is staged there
//   ?alone=1                 the cluster has one node, node4
import { createHash } from 'node:crypto'
import { isIPv4, isIPv6 } from 'node:net'
import { Refused, clone } from './fw-common.mjs'

const CRITICAL = ['management', 'corosync', 'storage', 'backup', 'sdn', 'unknown']
const COMMON = ['mtu', 'autostart', 'comment', 'cidr', 'cidr6']
const KEYS = { vlan: ['raw_device', 'id', ...COMMON], bridge: ['ports', 'vlan_aware', 'vids', ...COMMON], bond: ['slaves', 'mode', 'hash', 'primary', ...COMMON], eth: ['mtu', 'autostart', 'comment'] }
const MODES = ['balance-rr', 'active-backup', 'balance-xor', 'broadcast', '802.3ad', 'balance-tlb', 'balance-alb']
const FIELDS = ['type', 'autostart', 'addresses', 'gateway', 'gateway6', 'mtu', 'members', 'on', 'vlan', 'vlan_aware', 'vids', 'bond', 'comment']
const TAKEN = { '10.20.0.1': 'the gateway', '10.20.0.38': 'the storage files-smb', '10.20.30.32': 'the storage san-iscsi', '10.20.30.34': 'the storage backup-a', '10.20.0.50': 'Overvisor' }
const CONTAINER = { '10.20.41.7': 'the guest web2 (102)' } // the address of a container: only it is taken, not its subnet
const NO_USE = 'but Proxmox\'s network file does not say what for' // the end of a chip of api/app/netcarry.py
const OFF = 'Changing the network of the nodes is turned off for this cluster. It is turned on with node_config in clusters.json.'
const SCRIPT = 'scripts/overvisor-token.sh ops --node-config'
const BLOCKED = 'The record of the last apply of a network cannot be read (/var/lib/overvisor/net-watch-acme-lab.json). A node may not answer since, so no network of this cluster is changed. Look at that file first.'
const MORE = {
  partial: 'The list of storages could not be read (no answer).', node_offline: 'Offline: node5. Every node must be online.', no_quorum: 'The cluster is not quorate.', ha: 'HA is moving vm:214 now.',
  moving: 'A task is running that this would disturb: qmigrate 214 on node2.', sdn_waits: 'Something of SDN is staged too, and would go along: zone lab. Apply it or take it back in Proxmox first.',
  busy: 'Overvisor is still checking a change of the cluster\'s firewall. Wait until it has ended.', hidden: 'A line of the difference has something in it that Overvisor does not show, so nobody could check it here.',
  not_understood: 'The difference changes a line that belongs to no interface: source.', console_guest: 'Overvisor runs on guest 101, which is on vmbr2.', rewrites: 'Proxmox would also change eno1 when it writes the file.',
  something_new: 'A reason that this page has no word for.' }
const WARN = { way_silent: 'https://10.20.0.24:8006, the address of node4, does not answer now already for node4: it is not asked after the apply whether node4 still answers.', console_guest_unknown: 'It is not stated on which guest Overvisor runs.', migration: 'vmbr1 carries migrations: 10.20.31.0/24.', no_use: 'vmbr1 is up, and Proxmox knows no use of it. An address that somebody set by hand cannot be seen here.' }
const base = { active: true, autostart: true, addresses: [], gateway: null, gateway6: null, mtu: null, members: [], on: [], vlan: null, vlan_aware: null, vids: null, bond: null, sdn: false, comment: null, staged: null, running: null, carries: [] }
const guests = (n, via = []) => [{ what: 'guests', detail: `${n} guests, ${n} running`, how: 'config', via, after: false, by: null }]
const EXTRA = [
  { iface: 'bond1', type: 'bond', members: ['ens4f0', 'ens4f1'], bond: { mode: 'active-backup', hash: null, primary: 'ens4f0' }, mtu: 9000 },
  { iface: 'bond1.60', type: 'vlan', vlan: { id: 60, raw_device: 'bond1' }, mtu: 9000, comment: 'Lab' },
  { iface: 'ens2f0', type: 'eth', active: false, autostart: false }, { iface: 'ens2f1', type: 'eth' },
  { iface: 'ens3f0', type: 'eth', on: ['vmbr2'], carries: guests(2, ['vmbr2']) },
  { iface: 'ens4f0', type: 'eth', on: ['bond1'], mtu: 9000 }, { iface: 'ens4f1', type: 'eth', on: ['bond1'], mtu: 9000 },
  { iface: 'ens5f0', type: 'eth', addresses: 'unknown', locked: 'its address comes from DHCP or a router' },
  { iface: 'vmbr2', type: 'bridge', members: ['ens3f0'], vlan_aware: true, vids: '10 20', carries: guests(2), comment: 'Test guests' },
  { iface: 'vmbr3', type: 'bridge', vlan_aware: false, locked: 'it has lines that Overvisor does not know, which Overvisor does not change' },
].map((x) => ({ ...base, ...x }))

const sha = (x) => createHash('sha256').update(JSON.stringify(x)).digest('hex')
const row = (code, text) => ({ code, text })
const isV6 = (a) => a.includes(':')
const isNoUse = (c) => c.what === 'unknown' && c.detail.endsWith(NO_USE)
const plain = (i) => { const { staged: _s, running: _r, ...x } = clone(i); return x }

// ---- the file, and Proxmox's difference between two of them ----

function stanza(i) {
  const [mtu, note] = [i.mtu ? [`\tmtu ${i.mtu}`] : [], i.comment ? [`#${i.comment}`] : []]
  const addresses = (Array.isArray(i.addresses) ? i.addresses : []).map((a) => `\taddress ${a}`)
  const own = { bridge: () => [`\tbridge-ports ${i.members.join(' ') || 'none'}`, '\tbridge-stp off', '\tbridge-fd 0', ...(i.vlan_aware ? ['\tbridge-vlan-aware yes', `\tbridge-vids ${i.vids ?? '2-4094'}`] : [])],
    bond: () => [`\tbond-slaves ${i.members.join(' ')}`, '\tbond-miimon 100', `\tbond-mode ${i.bond.mode}`, ...(i.bond.hash ? [`\tbond-xmit-hash-policy ${i.bond.hash}`] : []), ...(i.bond.primary ? [`\tbond-primary ${i.bond.primary}`] : [])], vlan: () => [`\tvlan-raw-device ${i.vlan.raw_device}`], eth: () => [] }[i.type]?.() ?? []
  return [...(i.autostart ? [`auto ${i.iface}`] : []), `iface ${i.iface} inet ${i.addresses === 'unknown' ? 'dhcp' : addresses.length ? 'static' : 'manual'}`, ...addresses, ...(i.gateway ? [`\tgateway ${i.gateway}`] : []), ...own, ...mtu, ...note, '']
}
const fileOf = (list) => ['auto lo', 'iface lo inet loopback', '', ...[...list].sort((a, b) => (a.iface < b.iface ? -1 : 1)).flatMap(stanza), 'source /etc/network/interfaces.d/*']
/** Every line of both files in order: [side, text], by the longest common subsequence. */
function lines(a, b) {
  const L = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0))
  for (let i = a.length - 1; i >= 0; i--) for (let j = b.length - 1; j >= 0; j--) L[i][j] = a[i] === b[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1])
  const out = []
  for (let i = 0, j = 0; i < a.length || j < b.length;) {
    if (i < a.length && j < b.length && a[i] === b[j]) { out.push([' ', a[i]]); i++; j++ } else if (i < a.length && (j >= b.length || L[i + 1][j] >= L[i][j + 1])) out.push(['-', a[i++]])
    else out.push(['+', b[j++]])
  }
  return out
}
const diffOf = (before, after) => unified(fileOf(before), fileOf(after), '/etc/network/interfaces', '/etc/network/interfaces.new')
/** `diff -u` of the lines of two files; null: no difference. */
export function unified(before, after, from, to) {
  const all = lines(before, after)
  const near = all.map((_, k) => all.slice(Math.max(0, k - 3), k + 4).some(([s]) => s !== ' '))
  if (!near.includes(true)) return null
  const out = [`--- ${from}\t2026-10-04 16:12:09.000000000 +0000`, `+++ ${to}\t2026-10-05 07:41:30.000000000 +0000`]
  for (let k = 0, [a, b] = [1, 1]; k < all.length;) {
    if (!near[k]) { k++; a++; b++; continue }
    const hunk = []
    while (k < all.length && near[k]) hunk.push(all[k++])
    const [x, y] = ['+', '-'].map((s) => hunk.filter(([t]) => t !== s).length)
    out.push(`@@ -${a},${x} +${b},${y} @@`, ...hunk.map(([s, t]) => s + t))
    a += x; b += y
  }
  return `${out.join('\n')}\n`
}

/** @param {{ acme: any, ME: any }} o acme: the answer of the read-only page (network-acme-lab.json) */
export function createNet02({ acme, ME }) {
  function st(S) {
    return (S.net02 ??= { on: false, iscsi: true, alone: false, no: null, warn: [], blocked: false, write: null, apply: null, time: 1200, watch: null, nodes: Object.fromEntries(acme.nodes.map((n) => [n.node, startOf(n)])) })
  }
  /** What runs and what is staged on a node of the fixture. */
  function startOf(n) {
    const running = n.interfaces.filter((i) => i.staged !== 'new').map((i) => ({ ...plain(i), ...clone(i.running ?? {}) }))
    return { running, staged: n.pending ? n.interfaces.filter((i) => i.staged !== 'removed').map(plain) : null, text: n.pending?.text ?? null }
  }
  const names = (S) => (st(S).alone ? ['node4'] : acme.nodes.map((n) => n.node))
  /** The fixture's own text, until somebody changes something. */
  const textOf = (n) => (!n.staged ? null : n.text ?? diffOf(n.running, n.staged))
  const dataOf = (n) => n.staged ?? n.running
  const digestOf = (S, node) => { const n = st(S).nodes[node]; return sha([dataOf(n).map(({ active: _a, ...i }) => i), textOf(n)]) } // up and down change by themselves
  const said = (S, i) => (i.carries ?? []).filter((c) => st(S).iscsi || !c.detail.includes('san-iscsi'))
  /** Up without a known use refuses nothing, but for a card while an iSCSI storage may use paths that nobody sees. */
  const loose = (S, i, c) => isNoUse(c) && !(st(S).iscsi && i.type === 'eth')

  // ---- the guard ----

  /** What an interface stands on, what stands on it, and so on, in one state. */
  function around(list, iface, way = null) {
    const seen = new Set([iface])
    for (const name of seen) {
      for (const i of list) {
        const below = [...(i.members ?? []), i.vlan?.raw_device]
        if (i.iface === name) below.filter(Boolean).forEach((x) => seen.add(x))
        if (below.includes(name) && way !== 'below') seen.add(i.iface)
      }
    }
    return list.filter((i) => seen.has(i.iface))
  }
  const own = (S, i) => [...said(S, i).filter((c) => !loose(S, i, c)).map((c) => [c.what, c.detail]), ...(st(S).iscsi && i.type !== 'eth' && Array.isArray(i.addresses) && i.addresses.length ? [['unknown', 'an iSCSI storage may use it']] : [])]
  /** A row for each thing, with the interface that carries it itself when it is there. */
  function carries(S, states, iface) {
    const hits = new Map()
    for (const list of states) for (const i of around(list, iface)) for (const [what, detail] of own(S, i)) if (CRITICAL.includes(what)) hits.set(`${what}: ${detail}`, row('carries', what === 'unknown' ? `What ${i.iface} carries is not known: ${detail}.` : `${i.iface} carries ${what}: ${detail}.`))
    return [...hits.values()]
  }
  const net = (cidr) => { const [a, p] = cidr.split('/'); const n = a.split('.').reduce((x, y) => x * 256 + Number(y), 0); const size = 2 ** (32 - Number(p)); return [Math.floor(n / size) * size, size, a] }
  const inside = (cidr, a) => { const [from, size] = net(cidr); const [n] = net(`${a}/32`); return n >= from && n < from + size }
  /** [refused, warnings]: of another node's address only the same one is refused, unless its interface carries something that the nodes need. */
  function address(S, node, i) {
    const out = [], warn = []
    for (const cidr of i.addresses.filter((a) => !isV6(a))) {
      const [from, size, a] = net(cidr)
      const subnet = `${[24, 16, 8, 0].map((x) => Math.floor(from / 2 ** x) % 256).join('.')}/${32 - Math.log2(size)}`
      const others = names(S).flatMap((n) => { const list = dataOf(st(S).nodes[n]); return list.filter((x) => n !== node || x.iface !== i.iface).flatMap((x) => (Array.isArray(x.addresses) ? x.addresses.filter((y) => !isV6(y)).map((y) => ({ ip: y.split('/')[0], cidr: y, what: `${x.iface} on ${n}`, here: n === node, needed: around(list, x.iface).some((z) => own(S, z).some(([w]) => CRITICAL.includes(w))) })) : [])) })
      const taken = TAKEN[a] ?? CONTAINER[a] ?? others.find((o) => o.ip === a)?.what
      if (taken) { out.push(row('address_taken', `${a} is taken: ${taken} (${a}).`)); continue }
      const pulled = Object.entries(TAKEN).filter(([x]) => inside(cidr, x)).map(([x, what]) => `${what} (${x})`).concat(others.filter((o) => (o.needed || o.here) && (inside(cidr, o.ip) || (o.here && inside(o.cidr, a)))).map((o) => `${o.what} (${o.ip})`))
      if (pulled.length) out.push(row('address_pulls', `The subnet ${subnet} holds the address of ${pulled[0]}: traffic to it would go out here.`))
      const free = others.filter((o) => !o.needed && !o.here && inside(cidr, o.ip))
      if (free.length) warn.push(row('other_nodes', `The subnet ${subnet} also holds ${free.map((o) => `${o.what} (${o.ip})`).join(', ')}.`))
    }
    return [out, warn]
  }
  /** What is refused of one interface that differs between two states, and what is only said. was, now: undefined when it is not there. */
  function judge(S, node, iface, after) {
    const n = st(S).nodes[node]
    const [was, now] = [dataOf(n).find((i) => i.iface === iface), after.find((i) => i.iface === iface)]
    const refused = [...carries(S, [n.running, dataOf(n), after], iface)]
    const warnings = []
    if (!now) {
      const by = after.filter((i) => i.members?.includes(iface) || i.vlan?.raw_device === iface).map((i) => i.iface)
      for (const x of by) refused.push(row('in_use', `${x} uses ${iface}.`))
      if (was?.type === 'eth') refused.push(row('read_only', `${iface} cannot be deleted here: only a VLAN, a bridge and a bond can.`))
      if (was && said(S, was).some((c) => c.what === 'guests' && !c.via.length)) refused.push(row('in_use', `The guest web1 (101) uses ${iface}.`))
      return { refused, warnings }
    }
    if (now.locked) refused.push(row('read_only', `${iface} is read only here: ${now.locked}.`))
    const list = [n.running, dataOf(n)].flat()
    // a VLAN on a card that becomes a port with the same apply: the bridge would be refused then
    const up = now.type === 'vlan' && !was ? after.find((i) => i.members?.includes(now.vlan.raw_device) && !n.running.some((x) => x.iface === i.iface && x.members.includes(now.vlan.raw_device))) : null
    if (up) refused.push(row('member_busy', `${now.vlan.raw_device} cannot be a ${up.type === 'bond' ? 'slave' : 'port'} of ${up.iface}: ${iface} stands on it.`))
    for (const m of (now.members ?? []).filter((x) => !(was?.members ?? []).includes(x))) {
      const it = after.find((i) => i.iface === m)
      const fits = now.type === 'bond' ? ['eth'] : ['eth', 'bond', 'vlan']
      const why = !it ? 'this node does not list it' : !fits.includes(it.type) ? `it is no ${now.type === 'bond' ? 'network card' : 'network card, bond or VLAN'}` : it.type === 'vlan' && around(after, m, 'below').some((i) => i.iface === iface) ? `it stands on ${iface} itself`
        : list.some((i) => i.iface !== iface && i.members?.includes(m)) ? `it belongs to ${list.find((i) => i.iface !== iface && i.members?.includes(m)).iface}` : list.some((i) => i.vlan?.raw_device === m) ? 'a VLAN stands on it' : list.some((i) => i.iface === m && (i.addresses === 'unknown' || i.addresses.length)) ? 'it has an address'
        : list.some((i) => i.iface === m && said(S, i).some((c) => !loose(S, i, c))) ? 'it carries something' : null
      if (why) refused.push(row('member_busy', `${m} cannot be a ${now.type === 'bond' ? 'slave' : 'port'} of ${iface}: ${why}.`))
    }
    const [taken, near] = Array.isArray(now.addresses) ? address(S, node, now) : [[], []]
    refused.push(...taken)
    warnings.push(...near)
    if (now.type === 'bridge' && now.members.length > 1 && now.members.some((m) => !was?.members.includes(m))) warnings.push(row('loop', `${iface} then has the ports ${[...now.members].sort().join(', ')}. Two ways into the same network make a loop, which can take the whole network down. Overvisor cannot see where a card is plugged in.`))
    const mtu = (i) => i?.mtu ?? 1500
    const below = after.filter((i) => now.vlan?.raw_device === i.iface || now.members?.includes(i.iface))
    const low = below.find((i) => mtu(i) < mtu(now))
    const high = after.find((i) => (i.vlan?.raw_device === iface || i.members?.includes(iface)) && mtu(i) > mtu(now))
    if (low) refused.push(row('mtu', `${iface} would have an MTU of ${mtu(now)}, but ${low.iface}, on which it stands, has ${mtu(low)}.`))
    if (high) refused.push(row('mtu', `${high.iface} would have an MTU of ${mtu(high)}, but ${iface}, on which it stands, has ${mtu(now)}.`))
    for (const x of around(after, iface)) if (said(S, x).some((c) => loose(S, x, c))) warnings.push(row('no_use', `${x.iface} is up, and Proxmox knows no use of it. An address that somebody set by hand cannot be seen here.`))
    const uses = after.filter((i) => i.members?.includes(iface) || i.vlan?.raw_device === iface).map((i) => i.iface)
    if (said(S, now).some((c) => c.what === 'guests' && !c.via.length)) uses.push('web1 (101), web2 (102)')
    if (was?.autostart && !now.autostart && uses.length) warnings.push(row('autostart_off', `${iface} does not start with the node any more, and is in use by ${uses.join(', ')}. After the next restart of the node it is missing.`))
    const who = around(after, iface).find((i) => said(S, i).some((c) => c.what === 'guests' && !c.via.length))
    if (was && who) {
      warnings.push(row('guests', '2 guests are on it: web1 (101), web2 (102).'))
      // seen on a node: a running guest with a tag does not follow when "VLAN aware" changes; without the port that leaves, or without its VLAN, there is no way out for good
      if (now.type === 'bridge' && !!was.vlan_aware !== !!now.vlan_aware) refused.push(row('tagged_guests', `Running guests on ${iface} have a VLAN tag: web1 (101), web2 (102). Such a guest would not follow the change. Stop them first.`))
      else if (now.type === 'bridge' && (was.members.some((m) => !now.members.includes(m)) || (was.vids && was.vids !== now.vids))) warnings.push(row('guests_cut_off', '2 guests stay without their network, or may: web1 (101), web2 (102).'))
    }
    return { refused, warnings }
  }
  const extra = (S) => (st(S).no ? [row(st(S).no, MORE[st(S).no])] : [])
  /** What an apply brings up beside the interfaces that it is about. */
  const rises = (list, names) => list.filter((i) => i.autostart && i.active === false && !names.includes(i.iface))
  const comesUp = (list, names) => rises(list, names).map((i) => row('comes_up', `${i.iface} starts with the node and is down now: applying brings it up too.`))
  /** One of these that carries something itself takes a way, although nobody changes it. */
  const takes = (S, list, names) => rises(list, names).flatMap((i) => own(S, i).filter(([what, detail]) => CRITICAL.includes(what) && said(S, i).some((c) => c.detail === detail && !c.via.length))
    .map(([what, detail]) => row('carries', `Applying brings ${i.iface} up too, although nobody changes it. ${what === 'unknown' ? `What ${i.iface} carries is not known: ${detail}.` : `It carries ${what} then: ${detail}.`}`)))
  const silentWays = (S) => (st(S).warn.includes('way_silent') ? ['node4 https://10.20.0.24:8006'] : [])
  const extraWarn = (S) => st(S).warn.map((c) => row(c, WARN[c]))
  const going = (S) => ['running', 'no_answer'].includes(settle(S)?.state)
  /** Why no node takes a change now; null: nothing is waited for. */
  const waits = (S) => { const w = settle(S); return st(S).blocked ? BLOCKED : !going(S) ? null : w.kind === 'sdn' ? (w.state === 'no_answer' ? `SDN was applied and ${w.gone.join(', ')} does not answer. No network of this cluster is changed until every node does.` : 'SDN is being applied on every node. Wait until it is known that all of them still answer.') : w.state === 'no_answer' ? `The network of ${w.node} was applied and ${w.node} does not answer. No node of this cluster is changed until it does.` : `The network of ${w.node} is being applied. Wait until it is known that ${w.node} still answers.` }

  // ---- the answers ----

  const why = (S, i) => (i.staged === 'removed' ? 'It is taken away in what is staged.' : i.locked ? `Read only: ${i.locked}.` : i.gateway ? 'Read only: it has a gateway, which Overvisor does not change.' : carries(S, [i.list], i.iface)[0]?.text ?? null)
  function read(S) {
    const off = !st(S).on ? OFF : waits(S)
    const code = !off ? null : st(S).on ? 'busy' : 'off'
    return { ...acme, nodes: acme.nodes.filter((n) => names(S).includes(n.node)).map((f) => {
      const n = st(S).nodes[f.node]
      if (f.state !== 'ok') return { ...f, edit: { can: false, code: code ?? 'node_offline', why: off ?? `${f.node} is offline.`, digest: null } }
      const text = textOf(n)
      const list = dataOf(n)
      const show = (i) => {
        const was = n.running.find((x) => x.iface === i.iface)
        const now = list.find((x) => x.iface === i.iface)
        const running = was && now ? Object.fromEntries(FIELDS.filter((k) => JSON.stringify(was[k]) !== JSON.stringify(now[k])).map((k) => [k, was[k]])) : {}
        const staged = !was ? 'new' : !now ? 'removed' : Object.keys(running).length ? 'changed' : null // also when only what it is part of differs
        const { locked, carries: _c, ...x } = i
        const no = why(S, { ...i, staged, list })
        const noCode = !no ? null : staged === 'removed' || no.startsWith('Read only') ? 'read_only' : 'carries'
        const uses = list.filter((y) => y.members?.includes(i.iface) || y.vlan?.raw_device === i.iface).map((y) => y.iface)
        const noDelete = no ?? (uses.length ? `${uses[0]} uses ${i.iface}.` : i.type === 'eth' ? `${i.iface} cannot be deleted here: only a VLAN, a bridge and a bond can.` : said(S, i).some((c) => c.what === 'guests') ? `The guest web1 (101) uses ${i.iface}.` : null)
        return { ...x, staged, running: staged === 'changed' ? running : null, carries: said(S, i), edit: off ? { can: false, code, why: off, delete: false, delete_code: code, delete_why: off } : { can: !no, code: noCode, why: no, delete: !noDelete, delete_code: noCode ?? (noDelete ? (uses.length || i.type !== 'eth' ? 'in_use' : 'read_only') : null), delete_why: noDelete } }
      }
      const all = [...list, ...n.running.filter((i) => !list.some((x) => x.iface === i.iface))].sort((a, b) => a.iface.localeCompare(b.iface, 'en', { numeric: true })).map(show)
      return { ...f, pending: text ? { text, interfaces: all.filter((i) => i.staged).map((i) => i.iface), complete: true, hidden: [] } : null, interfaces: all, edit: { can: !off, code, why: off, digest: digestOf(S, f.node) } }
    }) }
  }
  /** What applying changes on a node, by the paragraphs of the file. */
  function touchedOn(n) { return [...new Set([...n.running, ...dataOf(n)].map((i) => i.iface))].filter((x) => { const [a, b] = [n.running, dataOf(n)].map((l) => l.find((i) => i.iface === x)); return !a || !b || stanza(a).join() !== stanza(b).join() }).sort() }
  function recovery(S, node) {
    const n = st(S).nodes[node]
    const text = textOf(n) ?? ''
    const some = lines(fileOf(n.running), fileOf(dataOf(n)))
    // a changed line with the stanza it belongs to
    const out = []
    let head = null
    for (const [s, t] of some) {
      if (/^iface /.test(t)) head = t
      if (s === ' ' || !t) continue
      if (head && !/^(auto|iface) /.test(t) && !out.includes(`  ${head}`) && !out.some((x) => x.slice(1) === head)) out.push(`  ${head}`)
      out.push(s + t)
    }
    const up = rises(dataOf(n), touchedOn(n)).map((i) => i.iface)
    return text ? [
      { text: 'Keep a copy of the new file.', command: 'cp /etc/network/interfaces /root/interfaces.new-state', lines: [] },
      { text: 'Edit the file: take out the lines with a + in front, and put back the lines with a - in front, without the sign, in the same place: in the paragraph that stands above them. The lines without a sign show the place.', command: 'nano /etc/network/interfaces', lines: out },
      { text: 'Load the file.', command: 'ifreload -a', lines: [] },
      ...(up.length ? [{ text: `${up.join(', ')} came up too: take ${up.length === 1 ? 'it' : 'them'} down.`, command: `ifdown ${up.join(' ')}`, lines: [] }] : []), { text: 'Does the gateway answer?', command: 'ping -c 3 10.20.0.1', lines: [] }, { text: 'Is the node back in the cluster?', command: 'pvecm status', lines: [] }] : []
  }
  function staged(S, node) {
    const n = st(S).nodes[node]
    const text = textOf(n)
    const touched = text ? touchedOn(n) : []
    if (!text) return { digest: digestOf(S, node), text: null, interfaces: [], refused: [], warnings: [], recovery: [], silent_ways: [], nothing: true }
    const all = touched.map((x) => judge(S, node, x, n.staged))
    const waiting = waits(S)
    const unique = (list) => [...new Map(list.map((r) => [r.text, r])).values()]
    return { digest: digestOf(S, node), text, interfaces: touched, refused: unique([...(waiting ? [row('busy', waiting)] : []), ...extra(S), ...all.flatMap((a) => a.refused), ...takes(S, n.staged, touched)]), warnings: unique([...all.flatMap((a) => a.warnings), ...comesUp(n.staged, touched), ...extraWarn(S)]), recovery: recovery(S, node), silent_ways: silentWays(S), nothing: false }
  }

  // ---- the values ----

  const invalid = (errors) => new Refused(422, 'invalid', Object.entries(errors).map(([k, t]) => `${k}: ${t}`).join('; '), { errors })
  const NO_HOST = (like) => `a host's address with its prefix, like ${like}; not a network, broadcast, loopback, link-local or multicast address`
  function values(type, v) {
    if (!v || !KEYS[type]) throw invalid({ type: 'Input should be \'eth\', \'vlan\', \'bridge\' or \'bond\'' })
    const errors = {}
    for (const k of Object.keys(v)) if (!KEYS[type].includes(k)) errors[k] = 'unknown field'
    for (const k of KEYS[type]) if (!Object.hasOwn(v, k)) errors[k] = 'is required'
    const bad = (k, no, msg) => { if (!errors[k] && no) errors[k] = msg }
    bad('mtu', v.mtu !== null && !(Number.isInteger(v.mtu) && v.mtu >= 1280 && v.mtu <= 65520), 'Input should be greater than or equal to 1280')
    bad('autostart', typeof v.autostart !== 'boolean', 'Input should be a valid boolean')
    bad('comment', v.comment !== null && (typeof v.comment !== 'string' || !v.comment || v.comment.length > 200 || /\p{C}|<%|\$\{|^#/u.test(v.comment)), 'one line of at most 200 characters, without <% and ${')
    const host = (k, is, max) => {
      if (v[k] == null) return
      const [a, p] = String(v[k]).split('/')
      bad(k, !is(a) || !/^\d{1,3}$/.test(p ?? '') || Number(p) > max || Number(p) < 1, NO_HOST(max === 32 ? '10.20.40.5/24' : '2001:db8::5/64'))
      if (!errors[k] && max === 32) { const [from, size] = net(v[k]); const [n] = net(`${a}/32`); bad(k, (size > 2 && (n === from || n === from + size - 1)) || /^(0|127|169\.254|22[4-9]|23\d|24\d|25[0-5])\./.test(a), NO_HOST(max === 32 ? '10.20.40.5/24' : '2001:db8::5/64')) }
      if (max === 128) bad(k, /^(::1?$|fe[89ab]|ff)/i.test(a), NO_HOST(max === 32 ? '10.20.40.5/24' : '2001:db8::5/64'))
    }
    if (type !== 'eth') { host('cidr', isIPv4, 32); host('cidr6', isIPv6, 128) }
    if (type === 'vlan') bad('id', !(Number.isInteger(v.id) && v.id >= 1 && v.id <= 4094), 'a number from 1 to 4094')
    if (type === 'bridge') { bad('vids', v.vids !== null && (!v.vlan_aware || !/^\d{1,4}(-\d{1,4})?([ ,;]+\d{1,4}(-\d{1,4})?)*$/.test(v.vids)), 'numbers and ranges, like 10 20-30, and only when VLAN-aware'); bad('ports', !Array.isArray(v.ports), 'Input should be a valid list') }
    if (type === 'bond') {
      bad('slaves', !Array.isArray(v.slaves) || !v.slaves.length, 'at least one'); bad('mode', !MODES.includes(v.mode), 'Input should be one of Proxmox\'s modes')
      bad('hash', v.hash !== null && !['balance-xor', '802.3ad'].includes(v.mode), 'only for balance-xor and 802.3ad'); bad('primary', v.primary !== null && !(v.mode === 'active-backup' && v.slaves?.includes(v.primary)), 'only for active-backup, and one of the slaves')
    }
    if (Object.keys(errors).length) throw invalid(errors)
    return v
  }
  const valuesOf = (i) => {
    const a = Array.isArray(i.addresses) ? i.addresses : []
    return { ...{ vlan: () => ({ raw_device: i.vlan.raw_device, id: i.vlan.id }), bridge: () => ({ ports: i.members, vlan_aware: !!i.vlan_aware, vids: i.vids }), bond: () => ({ slaves: i.members, ...i.bond }), eth: () => ({}) }[i.type](), mtu: i.mtu, autostart: i.autostart, comment: i.comment,
      ...(i.type === 'eth' ? {} : { cidr: a.find((x) => !isV6(x)) ?? null, cidr6: a.find(isV6) ?? null }) }
  }
  const withValues = (i, v) => ({ ...i, mtu: v.mtu, autostart: v.autostart, comment: v.comment, ...(i.type === 'eth' ? {} : { addresses: [v.cidr, v.cidr6].filter(Boolean) }), ...(i.type === 'vlan' ? { vlan: { id: v.id, raw_device: v.raw_device } } : {}),
    ...(i.type === 'bridge' ? { members: v.ports, vlan_aware: v.vlan_aware, vids: v.vids } : {}), ...(i.type === 'bond' ? { members: v.slaves, bond: { mode: v.mode, hash: v.hash, primary: v.primary } } : {}) })
  /** Which card is part of what, again. */
  const link = (list) => list.map((i) => ({ ...i, on: list.filter((x) => x.members?.includes(i.iface)).map((x) => x.iface) }))

  function plan(S, node, op, type, iface, v) {
    const n = st(S).nodes[node]
    const list = clone(dataOf(n))
    const was = list.find((i) => i.iface === iface)
    if (op !== 'create' && !was) throw new Refused(404, 'not_found', `${node} has no interface ${iface}`)
    if (op === 'delete') return { name: iface, before: valuesOf(was), after: {}, list: link(list.filter((i) => i.iface !== iface)) }
    const kind = op === 'create' ? type : was.type
    values(kind, v)
    if (op === 'change') return { name: iface, before: valuesOf(was), after: v, list: link(list.map((i) => (i === was ? withValues(i, v) : i))) }
    if (kind === 'eth') throw invalid({ type: 'a VLAN, a bridge or a bond can be made' })
    if (kind === 'vlan' && iface != null) throw invalid({ iface: 'Overvisor makes the name of a VLAN itself: leave it out' })
    const name = kind === 'vlan' ? `${v.raw_device}.${v.id}` : iface
    if (kind !== 'vlan' && !(kind === 'bridge' ? /^vmbr(0|[1-9]\d{0,3})$/ : /^bond(0|[1-9]\d?)$/).test(name ?? '')) throw invalid({ iface: kind === 'bridge' ? 'vmbr0 to vmbr4094' : 'bond0 to bond99' })
    if (name.length > 15) throw invalid({ id: `the name would be ${name}, and Linux takes at most 15 characters` })
    const exists = [...n.running, ...list].some((i) => i.iface === name)
    return { name, before: {}, after: v, exists, list: link([...list, withValues({ ...clone(base), iface: name, type: kind, active: false }, v)]) }
  }
  function decide(S, node, p) {
    if (p.exists) return { alone: true, refused: [row('exists', `${p.name} exists already, in what runs or in what is staged.`)], warnings: [] } // nothing else is judged then
    const j = judge(S, node, p.name, p.list)
    return { refused: [...extra(S), ...j.refused], warnings: [...j.warnings, ...comesUp(p.list, [p.name]), ...extraWarn(S)] }
  }

  const refusedWith = (rows) => new Refused(409, 'refused', rows.map((r) => r.text).join(' '), { refused: rows })
  const uncertain = () => new Refused(504, 'write_uncertain', 'The request reached Proxmox but no answer came back: it is not known whether it was saved. It was not sent again: look at what is staged before you try again.')

  // ---- the watch ----

  function settle(S) {
    const w = st(S).watch
    if (w?.state === 'running' && Date.now() >= w.until) {
      if (w.kind === 'sdn') w.settle(w)
      else if (w.ends === 'no_answer') Object.assign(w, { state: 'no_answer', since: Date.now() / 1000, detail: `${w.node} does not answer at all. Overvisor goes on asking, and sends nothing to repair it: do that on the node's own console.` })
      else end(S, w.ends)
    }
    return w
  }
  function end(S, state) {
    const w = st(S).watch
    if (w.kind === 'sdn') return w.end(w, state, ME[S.role].user)
    const detail = { failed: `The task ended with an error, and ${w.node} answers: command 'ifreload -a' failed: exit code 1\nerror: vmbr2: bridge port ens2f1 does not exist\nTASK ERROR: command 'ifreload -a' failed: exit code 1`,
      still_staged: `${w.node} answers, but the change is still staged: it was not applied.`, applied: `${w.node} answers, and nothing is staged any more.`, ended: `${w.node} has not answered, and ${ME[S.role].user} has stopped waiting for it. Changes on other nodes are possible again, once every node in the cluster is online.` }[state]
    Object.assign(w, { state: state === 'still_staged' ? 'failed' : state, since: Date.now() / 1000, detail })
  }
  function start(S, node, by, ends = 'applied') {
    const n = st(S).nodes[node]
    st(S).watch = { node, state: 'running', started: Date.now() / 1000, since: Date.now() / 1000, by, detail: null, recovery: recovery(S, node), until: Date.now() + st(S).time, ends }
    if (ends === 'still_staged') return shown(S)
    n.running = (n.staged ?? n.running).map((i) => ({ ...i, active: i.active || i.autostart }))
    n.staged = n.text = null
    return shown(S)
  }
  function shown(S) { const w = settle(S); if (!w) return null; const { until: _u, ends: _e, settle: _s, end: _f, gone: _n, ...x } = w; return x.kind === 'sdn' ? x : { kind: 'node', nodes: [x.node], silent: x.state === 'no_answer' ? [x.node] : [], ...x } }

  function admin(S, req) {
    if (!ME[S.role].roles.includes('admin')) throw new Refused(403, 'forbidden', 'Needs overvisor-admins')
    if (req.method !== 'GET' && req.headers['x-overvisor-intent'] !== '1') throw new Refused(403, 'csrf', 'Missing X-Overvisor-Intent header')
  }
  /** POST /network/watch/end */
  function stop(S, req, body) {
    if (req.method !== 'POST') return { status: 405, body: { detail: 'Method Not Allowed' } }
    admin(S, req)
    const w = settle(S)
    if (!st(S).on && w?.kind !== 'sdn') throw new Refused(403, 'node_config_off', OFF)
    ;(S.netWrites ??= []).push({ route: 'POST watch/end', node: w?.node ?? null, body })
    if (w?.state !== 'no_answer') throw new Refused(409, 'not_waiting', 'Overvisor is not waiting for a node that does not answer.')
    const name = w.kind === 'sdn' ? 'acme-lab' : w.node
    if (body?.confirm !== name) throw new Refused(409, 'confirm_mismatch', `Type the name (${name}) to confirm`)
    end(S, 'ended')
    return { status: 200, body: { ok: true, watch: shown(S) } }
  }

  function handle(S, req, url, body) {
    const m = /^\/api\/v1\/(?:clusters\/acme-lab\/)?network(?:\/(?!sdn(?:\/|$))([A-Za-z0-9-]+)(?:\/(check|interfaces|staged|apply|end)(?:\/([^/]+))?)?)?$/.exec(url.pathname)
    if (!m || S.mode === 'signed_out') return null
    const [, node, what, name] = m
    const x = st(S)
    if (!node) return null // the page's read: networkRoute
    const no = !ME[S.role].roles.length ? new Refused(403, 'forbidden', 'Needs overvisor-users') : null
    if (no) throw no
    const answer = (body) => ({ status: 200, body })
    if (node === 'watch' && !what) { if (req.method !== 'GET') return { status: 405, body: { detail: 'Method Not Allowed' } }; return answer(x.blocked ? { watch: null, blocked: BLOCKED } : { watch: shown(S) }) }
    if (node === 'watch' && what === 'end') return stop(S, req, body)
    if (!what) return null
    const route = `${req.method} ${what}${name ? '/x' : ''}`
    if (!['GET staged', 'DELETE staged', 'POST check', 'POST apply', 'POST interfaces', 'PUT interfaces/x', 'DELETE interfaces/x'].includes(route)) return { status: 405, body: { detail: 'Method Not Allowed' } }
    admin(S, req)
    if (!x.on && route !== 'GET staged') throw new Refused(403, 'node_config_off', OFF)
    if (!names(S).includes(node)) throw new Refused(400, 'bad_request', 'unknown node')
    if (acme.nodes.find((n) => n.node === node).state !== 'ok') throw new Refused(409, 'refused', `The network of ${node} cannot be read now.`, { refused: [row('node_offline', `${node} is offline.`)] })
    if (route === 'GET staged') return answer(staged(S, node))
    const allowed = { 'POST check': ['digest', 'op', 'iface', 'type', 'values'], 'POST interfaces': ['digest', 'type', 'iface', 'values'], 'PUT interfaces/x': ['digest', 'values'], 'DELETE interfaces/x': ['digest'], 'POST apply': ['digest', 'confirm', 'silent_ways'] }[route] ?? ['digest', 'confirm']
    const strange = Object.keys(body ?? {}).filter((k) => !allowed.includes(k))
    if (!body || strange.length) throw invalid(body ? Object.fromEntries(strange.map((k) => [k, 'unknown field'])) : { body: 'a JSON object' })
    if (allowed.includes('confirm') && body.confirm !== node) throw new Refused(409, 'confirm_mismatch', `Type the name (${node}) to confirm`)
    if (what !== 'check' && waits(S)) throw new Refused(409, 'busy', waits(S), x.watch ? { node: x.watch.node } : {})
    if (body.digest !== digestOf(S, node)) throw new Refused(409, 'changed', `The network of ${node} is not as you saw it any more: somebody else has changed it. Look at it again, then repeat your change.`)
    S.netWrites ??= []
    const iface = name && decodeURIComponent(name)
    if (route === 'POST check') {
      const p = plan(S, node, body.op, body.type, body.iface, body.values)
      const d = decide(S, node, p)
      const no = [...(waits(S) ? [row('busy', waits(S))] : []), ...d.refused]
      if (d.alone) return { status: 200, body: { ok: false, refused: d.refused, warnings: [], before: {}, after: {}, name: body.iface ?? null } }
      return { status: 200, body: { ok: !no.length, refused: no, warnings: d.warnings, before: p.before, after: p.after, name: p.name } }
    }
    S.netWrites.push({ route, node, iface: iface ?? null, body })
    if (route === 'DELETE staged') {
      if (!textOf(x.nodes[node])) throw new Refused(409, 'refused', 'Nothing is staged.', { refused: [row('nothing', `Nothing is staged on ${node}.`)] })
      x.nodes[node].staged = x.nodes[node].text = null
      if (x.write === 'differs') { x.write = null; throw new Refused(502, 'staged_differs', `Something is still staged on ${node}: somebody has staged it at the same moment. Look at it again.`, { differs: [] }) }
      return { status: 200, body: { ok: true } }
    }
    const lost = () => ({ drop: true })
    if (route === 'POST apply') {
      const s = staged(S, node)
      if (s.nothing) throw new Refused(409, 'refused', 'Nothing is staged.', { refused: [row('nothing', `Nothing is staged on ${node}.`)] })
      if (s.refused.length) throw refusedWith(s.refused)
      const how = x.apply
      x.apply = null
      if (how === 'lost-before') return lost()
      const newly = silentWays(S).filter((t) => !(body.silent_ways ?? []).includes(t))
      if (newly.length) throw new Refused(409, 'changed', `Nothing was applied: ${newly.map((x) => x.split(' ').reverse().join(' does not answer any more for ')).join('; ')}, and it was not said to be silent when you looked at what waits. Look at it again, then repeat the apply.`)
      const refusal = () => new Refused(502, 'pve_refused', 'reloading failed', { upstream_status: 500 })
      if (how === 'pve') throw refusal()
      const watch = start(S, node, ME[S.role].user, ['lost', 'uncertain', 'half'].includes(how) ? 'applied' : how ?? 'applied')
      if (how === 'uncertain') { x.watch.detail = 'It was sent, but no answer came back. It is not sent again; Overvisor watches the node.'; throw uncertain() }
      if (how === 'half') throw refusal()
      return how === 'lost' ? lost() : { status: 200, body: { ok: true, watch } }
    }
    const op = { 'POST interfaces': 'create', 'PUT interfaces/x': 'change', 'DELETE interfaces/x': 'delete' }[route]
    const p = plan(S, node, op, body.type, op === 'create' ? body.iface : iface, body.values)
    const d = decide(S, node, p)
    if (d.refused.length) throw refusedWith(d.refused)
    const how = x.write
    x.write = null
    if (how === 'lost-before') return lost()
    if (how === 'denied') throw new Refused(403, 'node_privilege', `The ops token may not change nodes. Give it the role OvervisorNode: ${SCRIPT}`, { command: SCRIPT })
    x.nodes[node].staged = how === 'differs' ? p.list.map((i) => (i.iface === p.name ? { ...i, mtu: 1400 } : i)) : p.list
    x.nodes[node].text = null
    if (!textOf(x.nodes[node])) x.nodes[node].staged = null
    if (how === 'lost') return lost()
    if (how === 'differs') throw new Refused(502, 'staged_differs', `What is staged now is not what was sent: ${p.name}: mtu. Nothing was taken back. Look at what is staged.`, { differs: [`${p.name}: mtu`] })
    if (how === 'unread') throw new Refused(502, 'staged_differs', `It was staged, but ${node} could not be read afterwards. Look at what is staged before you go on.`, { differs: [] })
    if (how === 'uncertain') throw uncertain()
    return { status: 200, body: { ok: true, digest: digestOf(S, node), staged: staged(S, node).interfaces } }
  }

  return {
    read,
    /** For SDN (mock-sdn02.mjs): one watch for both, and which nodes have a staged network of their own. */
    shared: { admin, waits, shown, watch: (S, w) => { st(S).watch = w; return shown(S) }, time: (S) => st(S).time, stagedNodes: (S) => names(S).filter((n) => textOf(st(S).nodes[n])), clear: (S) => { for (const n of Object.values(st(S).nodes)) n.staged = n.text = null } },
    /** An answer { status, body }, { drop } when the connection breaks, or null: another route. */
    handle(S, req, url, body) { try { return handle(S, req, url, body) } catch (e) { if (e instanceof Refused) return e.answer; throw e } },
    hook(S, q) {
      const x = st(S)
      if (q.get('on') === '1' && !x.on) { x.on = true; const n = x.nodes.node4; n.running = [...n.running, ...clone(EXTRA)] }
      if (q.has('iscsi')) x.iscsi = q.get('iscsi') === '1'
      if (q.has('alone')) x.alone = q.get('alone') === '1'
      if (q.has('no')) x.no = q.get('no') === 'none' ? null : q.get('no')
      if (q.has('warn')) x.warn = q.get('warn').split(',').filter((c) => WARN[c])
      if (q.has('freed')) { const n = x.nodes.node4; for (const l of [n.running, n.staged ?? []]) for (const i of l) if (['ens2f0', 'ens2f1'].includes(i.iface)) Object.assign(i, { active: true, carries: [{ what: 'unknown', detail: `${i.iface} is up, ${NO_USE}`, how: 'not_told', via: [], after: false, by: null }] }) }
      if (q.has('down')) { const n = x.nodes.node4; for (const l of [n.running, n.staged ?? []]) for (const i of l) if (i.iface === q.get('down')) i.active = false }
      if (q.has('blocked')) x.blocked = q.get('blocked') === '1'
      if (q.has('long')) { const n = x.nodes.node4; n.text = null; n.staged = link([...clone(dataOf(n)), ...Array.from({ length: 40 }, (_, k) => ({ ...clone(base), iface: `ens2f1.${200 + k}`, type: 'vlan', vlan: { id: 200 + k, raw_device: 'ens2f1' }, active: false, comment: `Lab network ${200 + k} for the tests of the storage and the backup, second building` }))]) }
      for (const k of ['write', 'apply']) if (q.has(k)) x[k] = q.get(k)
      if (q.has('time')) x.time = Number(q.get('time'))
      if (q.has('elsewhere')) { const n = x.nodes[q.get('elsewhere')]; n.text = null; n.staged = clone(dataOf(n)).map((i) => (i.iface === 'vmbr1' ? { ...i, mtu: (i.mtu ?? 1500) + 100 } : i)) }
      if (q.has('apply_from')) start(S, q.get('apply_from'), 'other@acme.example', x.apply ?? 'applied')
      if (q.has('answers')) end(S, 'applied')
      return { ok: true, writes: S.netWrites ?? [] }
    },
  }
}
