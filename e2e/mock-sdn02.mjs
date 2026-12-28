// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01 phase 2 for e2e/mock-api.mjs: changing acme-lab's zones, VNets and subnets. The shapes, codes and error answers are those of api/README.md, "Changing SDN". What
// the guard decides is a simple one of its own; e2e/sdn-real.spec.js compares the answers with the real API's. Without `?on=1` the session has `sdn_config` off, and the SDN of the fixture.
// GET /__mock/sdn02 changes the session (the watch, and how long an apply takes, are those of /__mock/network02: ?time=, ?blocked=, ?answers=):
//   ?on=1                    sdn_config is on; the cluster still has what the fixture has: a node that is offline, a staged network on node3, a controller that waits
//   ?clean=1                 nothing waits, every node is online, and nothing else keeps an apply
//   ?evpn=1                  there is an EVPN zone with a VNet
//   ?controllers=1           a controller waits      ?offline=node5  that node is off   (none: every node is there)
//   ?elsewhere=1             somebody else stages a new alias for the VNet staff
//   ?no=<code>[,<code>]      the guard refuses with these as well, codes of MORE   (none: nothing more)      ?warn=<code>[,<code>]  it warns of these as well
//   ?write=lost|lost-before|pve|uncertain|differs|denied|locked|lock-own|lock-unknown|lock-left|uncertain-left   the next change is saved but its answer to the page is lost; is lost before it is saved; Proxmox answers with an error; Proxmox's answer is lost (504); leaves
//                            something else; is refused by Proxmox (no privilege); somebody else holds the lock; perhaps it is one of our own; it is not known; it stays, also with an answer that is lost. For throwing away too
//   ?apply=no_answer|failed|repaired|lost|lost-before|uncertain  how the next apply goes (default: applied); repaired: node2 did not answer, and was repaired by hand
//   ?also=dhcp:dnsmasq      this setting waits on the zone internal, and Overvisor does not show it      ?lock=1  Overvisor holds a lock that it cannot release   (0: it is gone)
//   ?dry=node2               the dry run of that node cannot be read   (none: each can)
import { createHash } from 'node:crypto'
import { isIPv4, isIPv6 } from 'node:net'
import { Refused, clone } from './fw-common.mjs'
import { unified } from './mock-net02.mjs'

const SHAPE = { simple: [], vlan: ['bridge'], qinq: ['bridge', 'tag', 'vlan_protocol'], vxlan: ['peers'] }
const KEYS = { vnet: ['zone', 'tag', 'alias', 'vlanaware', 'isolate_ports'], subnet: ['cidr', 'gateway', 'snat'] }
const keysOf = (kind, type) => (kind === 'zone' ? [...SHAPE[type], 'nodes', 'mtu'] : KEYS[kind])
const TAGS = { vlan: 4094, qinq: 4094, vxlan: 16777215 }
const SUBNET = /^[A-Za-z][A-Za-z0-9]{1,7}-[0-9a-f.:]{2,39}-[0-9]{1,3}$/
const NAMED = /^[a-zA-Z][a-zA-Z0-9]{1,7}$/
const NAME = { zone: 'zone', vnet: 'vnet', subnet: 'cidr' }
const WORD = { zone: 'zone', vnet: 'VNet', subnet: 'subnet' }
const OFF = 'Changing SDN is turned off for this cluster. It is turned on with sdn_config in clusters.json.'
const SCRIPT = 'scripts/overvisor-token.sh ops --sdn-config'
const TAKEN = { '10.20.0.1': 'the gateway', '10.20.0.50': 'Overvisor' }
const addressOf = (node) => `10.20.0.2${node.slice(-1)}`
const are = (l, one, more) => `${l.join(', ')} ${l.length === 1 ? one : more}`
const USED = { 99: 'vmbr0.99 exists on node2 already, outside SDN. The VNet would take it into its own bridge.' }
const MORE = {
  partial: 'The network of node2 could not be read (no answer).', node_offline: 'Offline: node5. Every node must be online.', no_quorum: 'The cluster is not quorate.', console_guest: 'Overvisor runs on guest 251, which is on apps.',
  ha: 'HA runs vm:214 on node2.', moving: 'A task is running that this would disturb: qmigrate 214 on node2.', not_understood: 'The dry run of node2 has a line that belongs to no object that waits: source.', busy: 'Overvisor is still checking a change of the cluster\'s firewall. Wait until it has ended.',
  tagged_guests: 'Running guests on staff have a VLAN tag: shop1 (218).', something_new: 'A reason that this page has no word for.' }
const WARN = { way_silent: 'https://10.20.0.23:8006, the address of node3, does not answer now already for node3: it is not asked after the apply whether node3 still answers.', has_already: 'The file of node2 has already what waits: nothing changes in it.',
  zone_error: 'The zone lab has an error on node4 now, and is not touched.', migration: 'vmbr1 carries migrations.' }

const UNLOCK = 'pvesh delete /cluster/sdn/lock --force 1'
const LEFT = { lock_left: `Overvisor still holds Proxmox's lock on SDN and could not release it, so nobody can change SDN now. It tries again every 30 seconds. On a node's console: ${UNLOCK}`, lock_command: UNLOCK }
const LOST = `If nobody else is changing SDN now, this may be a lock of Overvisor's own that it could not release. On a node's console: ${UNLOCK}`
const MAYBE = { lock_left: `Overvisor asked for Proxmox's lock on SDN and got no answer, so it may hold it. ${LOST}`, lock_command: UNLOCK }
const UNSEEN = ['dhcp', 'dhcp-range', 'dhcp-dns-server', 'dns', 'reversedns', 'dnszone', 'dnszoneprefix', 'ipam'] // no apply while one of these waits

const sha = (x) => createHash('sha256').update(JSON.stringify(x)).digest('hex')
const row = (code, text) => ({ code, text })
const strip = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== null && v !== undefined && v !== false))
const num = (a) => a.split('.').reduce((x, y) => x * 256 + Number(y), 0)
const sizeOf = (cidr) => 2 ** (32 - Number(cidr.split('/')[1]))
const within = (cidr, a) => isIPv4(a) && !cidr.includes(':') && num(a) >= num(cidr.split('/')[0]) && num(a) < num(cidr.split('/')[0]) + sizeOf(cidr)
const same = (a, b) => JSON.stringify(a, Object.keys(a).sort()) === JSON.stringify(b, Object.keys(b).sort())

/** @param {{ acme: any, ME: any, net: any }} o acme: the read-only page's answer and the dry runs (sdn-acme-lab.json); net: `shared` of mock-net02.mjs */
export function createSdn02({ acme, ME, net }) {
  /** An object of the fixture as its two versions. */
  const two = (o, more = {}) => ({ running: o.running && strip({ ...o.running, ...more }), saved: o.state === 'deleted' ? null : strip({ ...o.running, ...more, ...o.pending }) })
  const st = (S) => (S.sdn02 ??= { on: false, no: [], warn: [], write: null, apply: null, dry: null, lock: null, offline: acme.sdn.nodes.filter((n) => !n.online).map((n) => n.node), others: clone(acme.sdn.other_pending), touched: false,
    zone: Object.fromEntries(acme.sdn.zones.map((z) => [z.zone, two(z, { type: z.type })])), vnet: Object.fromEntries(acme.sdn.vnets.map((v) => [v.vnet, two(v)])),
    subnet: Object.fromEntries(acme.sdn.vnets.flatMap((v) => v.subnets.map((s) => [`${v.vnet}/${s.cidr}`, two(s, { cidr: s.cidr, vnet: v.vnet })]))) })
  const list = (S, kind) => Object.entries(st(S)[kind]).filter(([, o]) => o.running || o.saved)
  const stateOf = (o) => (!o.running ? 'new' : !o.saved ? 'deleted' : same(o.running, o.saved) ? null : 'changed')
  const waiting = (S) => ['zone', 'vnet', 'subnet'].flatMap((kind) => list(S, kind).filter(([, o]) => stateOf(o)).map(([id, o]) => ({ kind, id, o })))
  const digestOf = (S) => sha([st(S).zone, st(S).vnet, st(S).subnet, st(S).others])
  const NODES = acme.sdn.nodes.map((n) => n.node)
  const nodesOf = (z) => z?.nodes ?? NODES
  const guestsOn = (vnet) => acme.sdn.vnets.find((v) => v.vnet === vnet)?.guests ?? []
  const names = (guests) => guests.map((g) => `${g.name} (${g.vmid})`).join(', ')
  const subnetId = (S, key) => { const [vnet, cidr] = [key.slice(0, key.indexOf('/')), key.slice(key.indexOf('/') + 1)]; const v = st(S).vnet[vnet]; return `${(v?.saved ?? v?.running)?.zone}-${cidr.replace('/', '-')}` }

  // ---- the page's read ----

  /** Why Overvisor does not change it: an EVPN zone and what is in it. */
  function readOnly(S, kind, id, v) {
    const vnet = kind === 'subnet' ? st(S).vnet[v.vnet]?.saved : v
    const zone = kind === 'zone' ? id : vnet?.zone
    if (st(S).zone[zone]?.saved?.type !== 'evpn') return null
    return `${WORD[kind]} ${kind === 'subnet' ? v.cidr : id} is read only here: ${kind === 'zone' ? '' : `of its zone ${zone}, `}Overvisor does not change zones of the type evpn.`
  }
  function read(S) {
    const x = st(S)
    // as the API: a node that is off keeps the whole page from being changed
    const [code, off] = !x.on ? ['off', OFF] : net.waits(S) ? ['busy', net.waits(S)] : x.offline.length ? ['node_offline', `${are(x.offline, 'is', 'are')} offline. Every node must be online.`] : x.lock && x.lock !== 'maybe' ? ['locked', LEFT.lock_left] : [null, null]
    const edit = { can: !off, code, why: off, digest: digestOf(S), ...(x.lock === 'maybe' ? MAYBE : x.lock ? LEFT : { lock_left: null, lock_command: null }) }
    const no = { can: false, code, why: off, delete: false, delete_code: code, delete_why: off }
    if (!x.on) return { ...acme.sdn, zones: acme.sdn.zones.map((z) => ({ ...z, edit: no })), vnets: acme.sdn.vnets.map((v) => ({ ...v, edit: no, subnets: v.subnets.map((s) => ({ ...s, id: subnetId(S, `${v.vnet}/${s.cidr}`), edit: no })) })), edit }
    const may = (kind, id, o) => {
      if (off) return no
      const locked = !o.saved ? 'It waits to be deleted.' : readOnly(S, kind, id, o.saved)
      const uses = locked ?? inUse(S, kind, id)[0]?.replace(/^(The VNet \S+ is in) zone \S+$/, '$1 it.').replace(/^VNet \S+ (has|is in)/, (_, w) => (w === 'has' ? 'It has' : 'In')) ?? null
      return { can: !locked, code: locked ? 'read_only' : null, why: locked, delete: !uses, delete_code: locked ? 'read_only' : uses ? 'in_use' : null, delete_why: uses }
    }
    const show = (kind, id, o, hide = []) => {
      const state = stateOf(o)
      const out = (v) => v && Object.fromEntries(Object.entries(v).filter(([k]) => !['type', ...hide].includes(k)))
      const changed = state === 'changed' ? Object.fromEntries([...new Set([...Object.keys(o.running), ...Object.keys(o.saved)])].filter((k) => JSON.stringify(o.running[k]) !== JSON.stringify(o.saved[k])).map((k) => [k, o.saved[k] ?? null])) : null
      return { state, running: out(o.running), pending: state === 'new' ? out(o.saved) : changed, edit: may(kind, id, o) }
    }
    const subnets = (vnet) => list(S, 'subnet').filter(([, o]) => (o.saved ?? o.running).vnet === vnet).map(([k, o]) => {
      const r = o.running ?? {}
      return { cidr: (o.saved ?? o.running).cidr, gateway: r.gateway ?? null, snat: r.snat ?? null, dhcp_range: r.dhcp_range ?? null, dnszoneprefix: null, id: subnetId(S, k), ...show('subnet', k, o, ['cidr', 'vnet']) }
    })
    const found = (kind, id) => acme.sdn[`${kind}s`].find((y) => y[kind] === id)
    return {
      zones: list(S, 'zone').map(([id, o]) => ({ zone: id, type: (o.running ?? o.saved).type, ...show('zone', id, o),
        nodes: o.running ? nodesOf(o.running).map((n) => (x.offline.includes(n) ? { node: n, state: 'offline', reason: null } : o.running.bridge === 'vmbr7' ? { node: n, state: 'error', reason: 'missing vmbr7' } : { node: n, state: 'ok', reason: null })) : [],
        vnets: list(S, 'vnet').filter(([, v]) => v.running?.zone === id).length })),
      vnets: list(S, 'vnet').map(([id, o]) => ({ vnet: id, zone: o.running?.zone ?? null, alias: o.running?.alias ?? null, tag: o.running?.tag ?? null, vlanaware: o.running?.vlanaware ?? null, isolate_ports: o.running?.isolate_ports ?? null, ...show('vnet', id, o),
        subnets: subnets(id), guests: guestsOn(id), problems: found('vnet', id)?.problems ?? [] })),
      other_pending: x.others, staged_nodes: net.stagedNodes(S), nodes: NODES.map((n) => ({ node: n, online: !x.offline.includes(n) })), error: null, errors: x.offline.map((n) => ({ scope: 'node', node: n, vmid: null, error: 'unreachable' })), edit,
    }
  }

  // ---- the files ----

  /** subnets: from which side; Proxmox's dry run leaves out what waits of a subnet. */
  function file(S, node, side, subnets = 'running') {
    const x = st(S)
    const out = ['#version:12', '']
    for (const [id, o] of list(S, 'vnet').sort(([a], [b]) => (a < b ? -1 : 1))) {
      const v = o[side]
      const z = v && x.zone[v.zone]?.[side]
      if (!z || !nodesOf(z).includes(node)) continue
      const own = list(S, 'subnet').map(([, s]) => s[subnets])
       .filter((s) => s?.vnet === id && s.gateway)
      out.push(`auto ${id}`, `iface ${id}`, ...own.map((s) => `\taddress ${s.gateway}/${s.cidr.split('/')[1]}`), ...own.filter((s) => s.snat).map((s) => `\tpost-up iptables -t nat -A POSTROUTING -s '${s.cidr}' -o vmbr0 -j SNAT --to-source 10.20.0.2${node.slice(-1)}`),
        z.type === 'simple' ? '\tbridge_ports none' : z.type === 'vxlan' ? `\tbridge_ports vxlan_${id}` : `\tbridge_ports ${z.bridge}.${v.tag}`, '\tbridge_stp off', '\tbridge_fd 0', ...(v.vlanaware ? ['\tbridge-vlan-aware yes', '\tbridge-vids 2-4094'] : []), ...(z.mtu ? [`\tmtu ${z.mtu}`] : []), ...(v.alias ? [`\talias ${v.alias}`] : []), ...(own.length ? ['\tip-forward on'] : []), '')
      if (z.type === 'vxlan') out.push(`auto vxlan_${id}`, `iface vxlan_${id}`, `\tvxlan-id ${v.tag}`, ...z.peers.map((p) => `\tvxlan_remoteip ${p}`), '')
    }
    return out
  }
  const PATH = '/etc/network/interfaces.d/sdn'
  const diff = (S, node) => unified(file(S, node, 'running'), file(S, node, 'saved'), PATH, `${PATH}.new`)
  function dryRun(S, node) {
    if (!st(S).on) return acme.dry_run[node]
    return st(S).offline.includes(node) ? undefined : { interfaces: diff(S, node), frr: null, hidden: { interfaces: [], frr: [] } }
  }
  /** Every line of a file with the paragraph it is in: "apps" → its lines. */
  const paragraphs = (lines) => { const out = {}; let at = null; for (const l of lines) { const m = /^iface (\S+)$/.exec(l); if (m) out[at = m[1]] = []; else if (l.startsWith('\t')) out[at].push(l.slice(1)) } return out }
  /** [paragraph, sign, line], of the difference between two files. */
  const lines = (a, b) => [...new Set([...Object.keys(a), ...Object.keys(b)])].sort().flatMap((n) => [...(a[n] ?? []).filter((l) => !b[n]?.includes(l)).map((l) => [n, '-', l]), ...(b[n] ?? []).filter((l) => !a[n]?.includes(l)).map((l) => [n, '+', l])])
  /** What the dry run leaves out: the subnets that wait. */
  const beside = (S, node) => lines(paragraphs(file(S, node, 'saved')), paragraphs(file(S, node, 'saved', 'saved'))).map(([n, sign, l]) => `${sign} iface ${n}: ${l}`)
  /** All that an apply changes, for the way back by hand: below its paragraph, which has no sign. */
  function linesBack(S, node) {
    const [a, b] = [paragraphs(file(S, node, 'running')), paragraphs(file(S, node, 'saved', 'saved'))]
    return [...new Set(lines(a, b).map(([n]) => n))].flatMap((n) => {
      const [sign, own] = [!a[n] ? '+' : !b[n] ? '-' : null, lines(a, b).filter(([x]) => x === n)]
      return [...(sign ? [`${sign}auto ${n}`, `${sign}iface ${n}`] : [`  iface ${n}`]), ...own.map(([, s, l]) => `${s}\t${l}`)]
    })
  }
  const differs = (S, node) => !!diff(S, node) || beside(S, node).length > 0
  const recovery = (S) => NODES.filter((n) => differs(S, n)).map((node) => ({ node, steps: [
    { text: 'Keep a copy of the new file.', command: `cp ${PATH} /root/sdn.new-state`, lines: [] },
    { text: 'Edit the file: take out the lines with a + in front, and put back the lines with a - in front, without the sign, in the paragraph that stands above them. The lines without a sign show the place. Where the line with iface has a + itself, the interface is new: take out its whole paragraph.', command: `nano ${PATH}`, lines: linesBack(S, node) },
    { text: 'Load the file.', command: 'ifreload -a', lines: [] }, { text: 'Does the gateway answer?', command: 'ping -c 3 10.20.0.1', lines: [] }, { text: 'Is the node back in the cluster?', command: 'pvecm status', lines: [] },
    { text: 'When every node is back: undo the change in Proxmox, under Datacenter, SDN, and apply it there. Overvisor may refuse to apply it, and without it the next apply writes the file again.', command: null, lines: [] }] }))

  // ---- the guard ----

  /** Every reason that keeps it from being deleted. */
  function inUse(S, kind, id) {
    if (kind === 'zone') return list(S, 'vnet').filter(([, o]) => o.saved?.zone === id).map(([v]) => `The VNet ${v} is in zone ${id}.`)
    if (kind !== 'vnet') return []
    const g = guestsOn(id)
    return [...list(S, 'subnet').filter(([, o]) => o.saved?.vnet === id).map(([, o]) => `VNet ${id} has the subnet ${o.saved.cidr}.`), ...(g.length ? [`VNet ${id} is in use by ${names(g)}.`] : [])]
  }
  /** The guests on the VNets that this object is, has or is in. */
  function onIt(S, kind, id) {
    const vnets = kind === 'zone' ? list(S, 'vnet').filter(([, o]) => o.saved?.zone === id || o.running?.zone === id).map(([x]) => x) : [kind === 'vnet' ? id : id.slice(0, id.indexOf('/'))]
    return { vnets, guests: vnets.flatMap(guestsOn) }
  }
  /** What is refused of one object that differs from what runs, and what is only said. was, now: null when it is not there. */
  function judge(S, kind, id, was, now, zones) {
    const [refused, warnings] = [[], []]
    const it = onIt(S, kind, id)
    const only = was && now ? [...new Set([...Object.keys(was), ...Object.keys(now)])].filter((k) => JSON.stringify(was[k]) !== JSON.stringify(now[k])) : []
    const quiet = was && now && only.every((k) => k === { vnet: 'alias', zone: 'nodes' }[kind])
    if ((was || !now) && !quiet && it.guests.length) warnings.push(row('guests', `${it.guests.length} ${it.guests.length === 1 ? 'guest is' : 'guests are'} on ${it.vnets.join(', ')}, whose network changes: ${names(it.guests)}.`))
    if (!now) { refused.push(...inUse(S, kind, id).map((u) => row('in_use', u))); return { refused, warnings } }
    if (kind === 'zone') {
      const lacks = now.bridge && !['vmbr0', 'vmbr1'].includes(now.bridge) ? nodesOf(now).filter((n) => !(now.bridge === 'vmbr2' && n === 'node4')) : []
      refused.push(...lacks.map((n) => row('no_bridge', `${n} does not list the bridge ${now.bridge}.`)))
      const most = now.type === 'vxlan' ? 1450 : 1500
      if (now.mtu > most) refused.push(row('mtu', `The zone ${id} would have an MTU of ${now.mtu}, but the network below it takes at most ${most}.`))
      const left = was ? nodesOf(was).filter((n) => !nodesOf(now).includes(n)) : []
      for (const v of it.vnets) {
        const cut = guestsOn(v).filter((g) => left.includes(g.node))
        if (cut.length) refused.push(row('in_use', `The zone ${id} would not be on ${[...new Set(cut.map((g) => g.node))].join(', ')} any more, where ${names(cut)} ${cut.length === 1 ? 'uses' : 'use'} VNet ${v}.`))
      }
      const none = now.type === 'vxlan' ? nodesOf(now).filter((n) => !now.peers.includes(addressOf(n))) : []
      if (none.length) warnings.push(row('not_a_peer', `${are(none, 'has', 'have')} none of the peers' addresses of zone ${id}: the other nodes do not know ${none.length === 1 ? 'it' : 'them'}, so its VNets may not work there.`))
    }
    if (kind === 'vnet') {
      const z = zones(now.zone)
      if (z?.bridge === 'vmbr0' && USED[now.tag]) refused.push(row('tag_taken', USED[now.tag]))
      const twin = list(S, 'vnet').find(([v, o]) => v !== id && now.tag && o.saved?.tag === now.tag && zones(o.saved.zone)?.bridge === z?.bridge)
      if (twin) refused.push(row('tag_taken', `VNet ${id} would use VLAN ${now.tag} on ${z.bridge}, and VNet ${twin[0]} has it already.`))
      if (now.vlanaware && list(S, 'subnet').some(([, s]) => s.saved?.vnet === id)) refused.push(row('not_possible', `VNet ${id} cannot be VLAN aware and have subnets: Proxmox does not take it.`))
    }
    if (kind === 'subnet' && was?.snat && !now.snat) warnings.push(row('snat_off', `SNAT for ${was.cidr} stops: its guests may lose their way out.`))
    if (kind === 'subnet' && now.gateway) {
      const zone = zones((st(S).vnet[now.vnet].saved ?? {}).zone)
      if (zone?.type === 'simple') { // only there the gateway becomes an address of each node
        if (NODES.some((n) => within(now.cidr, addressOf(n)))) { refused.push(row('carries', `${now.vnet} carries corosync on node1: link 0, to node2, node3.`)); warnings.push(row('migration', `On node1: ${now.vnet} carries migrations: ${now.cidr}.`)) }
        if (TAKEN[now.gateway]) refused.push(row('address_taken', `${now.gateway} is taken: ${TAKEN[now.gateway]}.`))
        for (const [a, what] of Object.entries(TAKEN)) if (within(now.cidr, a)) refused.push(row('address_pulls', `The subnet ${now.cidr} holds the address of ${what} (${a}): traffic to it would go out here.`))
        const s = nodesOf(zone).length === 1 ? 's' : ''
        if (was?.gateway !== now.gateway) warnings.push(row('forwarding', `${are(nodesOf(zone), 'gets', 'get')} the address ${now.gateway} and forward${s} traffic for ${now.cidr} from then on${now.snat ? ', with the address of the node itself (SNAT)' : ''}.`))
        else if (now.snat && !was.snat) warnings.push(row('forwarding', `${nodesOf(zone).join(', ')} send${s} the traffic from ${now.cidr} out with the address of the node itself (SNAT) from then on.`))
      }
    }
    return { refused, warnings }
  }
  const zonesOf = (S, more = {}) => (name) => (Object.hasOwn(more, name) ? more[name] : st(S).zone[name]?.saved)
  const extra = (S) => st(S).no.map((c) => row(c, MORE[c]))
  const silentWays = (S) => (st(S).warn.includes('way_silent') ? ['node3 https://10.20.0.23:8006'] : [])
  const extraWarn = (S) => st(S).warn.map((c) => row(c, WARN[c]))
  const unique = (rows) => [...new Map(rows.map((r) => [r.text, r])).values()]
  /** What holds for the cluster as a whole. */
  const whole = (S) => [...(net.waits(S) ? [row('busy', net.waits(S))] : []), ...(st(S).offline.length ? [row('node_offline', `Offline: ${st(S).offline.join(', ')}. Every node must be online.`)] : []), ...extra(S)]

  /** Proxmox's names of what waits on an object and has no field here. */
  const alsoOf = (kind, o) => { const [a, b] = [o.running ?? {}, o.saved ?? {}]; const type = (o.saved ?? o.running).type; const known = [...(SHAPE[type] || kind !== 'zone' ? keysOf(kind, type) : []), 'type', 'vnet']
    return !o.saved ? [] : [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => !known.includes(k) && !(k === 'ipam' && !o.running) && JSON.stringify(a[k]) !== JSON.stringify(b[k])).map((k) => k.replaceAll('_', '-')).sort() }
  function staged(S) {
    const x = st(S)
    const all = waiting(S)
    if (!all.length && !st(S).others.length) return { digest: digestOf(S), objects: [], nodes: [], refused: [], warnings: [], recovery: [], silent_ways: [], nothing: true }
    const judged = all.map(({ kind, id, o }) => judge(S, kind, id, o.running, o.saved, zonesOf(S)))
    // of a zone with its type: somebody may have made it again with another one in Proxmox
    const values = (kind, v) => (v ? Object.fromEntries((SHAPE[v.type] || kind !== 'zone' ? [...(kind === 'zone' ? ['type'] : []), ...keysOf(kind, v.type)] : Object.keys(v)).map((k) => [k, v[k] ?? (['snat', 'vlanaware', 'isolate_ports'].includes(k) ? false : null)])) : {})
    const other = st(S).others.map((o) => row('not_offered', `${o.count} controller${o.count === 1 ? '' : 's'} of SDN ${o.count === 1 ? 'waits' : 'wait'}, which Overvisor does not show. Apply or take back in Proxmox.`))
    const nets = net.stagedNodes(S)
    // what waits of an EVPN zone keeps both ways out; that there is one at all keeps an apply
    const evpn = list(S, 'zone').filter(([, o]) => (o.saved ?? o.running).type === 'evpn').map(([id]) => row('not_offered', `The zone ${id} is of the type evpn: an apply loads what it needs again on every node, and Overvisor cannot judge that. Apply in Proxmox.`))
    const unseen = (no) => all.map(({ kind, id, o }) => [`${WORD[kind]} ${kind === 'subnet' ? (o.saved ?? o.running).cidr : id}`, alsoOf(kind, o).filter((k) => UNSEEN.includes(k) === no).join(', ')]).filter(([, k]) => k)
    const unread = (n) => n === st(S).dry || st(S).offline.includes(n)
    /** One row for all nodes with the same number of lines. */
    const lacking = () => { const count = (n) => (unread(n) ? 0 : beside(S, n).length)
      return [...new Set(NODES.map(count))].filter(Boolean).map((k) => { const at = NODES.filter((n) => count(n) === k)
        return row('not_in_dry_run', `Applying also changes ${k} line${k === 1 ? '' : 's'} on ${at.length > 1 ? 'each of ' : ''}${at.join(', ')} that Proxmox's dry run does not show, because subnets wait.`) }) }
    return { digest: digestOf(S), objects: all.map(({ kind, id, o }) => ({ kind, id: kind === 'subnet' ? subnetId(S, id) : id, vnet: kind === 'subnet' ? (o.saved ?? o.running).vnet : null, state: stateOf(o), before: values(kind, o.running), after: values(kind, o.saved), also: alsoOf(kind, o) })),
      nodes: NODES.map((node) => ({ node, read: !unread(node), interfaces: unread(node) ? null : diff(S, node), changes: differs(S, node), not_shown: unread(node) ? [] : beside(S, node) })),
      refused: unique([...whole(S), ...(x.dry ? [row('partial', `The dry run of ${x.dry} could not be read.`)] : []), ...other, ...evpn, ...unseen(true).map(([w, k]) => row('not_offered', `The ${w} has a setting of DHCP, DNS or IPAM that waits, which Overvisor does not show: ${k}. Apply or take back in Proxmox.`)), ...nets.map((n) => row('node_staged', `${n} has a staged change of its own network, which would go along. Apply it or throw it away first.`)), ...judged.flatMap((j) => j.refused)]),
      warnings: unique([...judged.flatMap((j) => j.warnings), ...lacking(), ...unseen(false).map(([w, k]) => row('also_waits', `The ${w} has a setting that waits and that Overvisor does not show: ${k}.`)), ...extraWarn(S)]), recovery: recovery(S), silent_ways: silentWays(S), nothing: false }
  }

  // ---- the values ----

  const invalid = (errors) => new Refused(422, 'invalid', Object.entries(errors).map(([k, t]) => `${k}: ${t}`).join('; '), { errors })
  function values(S, kind, type, v) {
    if (kind === 'zone' && !Object.hasOwn(SHAPE, type ?? '')) throw invalid({ type: 'simple, vlan, qinq or vxlan' })
    if (!v || typeof v !== 'object') throw invalid({ values: 'is required' })
    const keys = keysOf(kind, type)
    const errors = {}
    for (const k of Object.keys(v)) if (!keys.includes(k)) errors[k] = 'unknown field'
    for (const k of keys) if (!Object.hasOwn(v, k)) errors[k] = 'is required'
    const bad = (k, no, msg) => { if (!errors[k] && no) errors[k] = msg }
    const whole = (k, from, to) => bad(k, !(Number.isInteger(v[k]) && v[k] >= from && v[k] <= to), `a number from ${from} to ${to}`)
    if (kind === 'zone') {
      bad('nodes', v.nodes !== null && !(Array.isArray(v.nodes) && v.nodes.length), 'names of nodes, each once, at least one; null for all nodes')
      if (Array.isArray(v.nodes) && !Object.keys(errors).length) bad('nodes', !v.nodes.every((n) => NODES.includes(n)), `no node of this cluster: ${v.nodes.filter((n) => !NODES.includes(n)).join(', ')}`)
      if (v.mtu !== null) whole('mtu', 1280, 65520)
      if (keys.includes('bridge')) bad('bridge', !/^[a-z][a-z0-9_]{1,14}$/.test(v.bridge ?? ''), 'the name of a bridge')
      if (type === 'qinq') { whole('tag', 2, 4094); bad('vlan_protocol', ![null, '802.1q', '802.1ad'].includes(v.vlan_protocol), '802.1q or 802.1ad') }
      if (type === 'vxlan') bad('peers', !Array.isArray(v.peers) || v.peers.length < 2 || !v.peers.every((p) => isIPv4(p) || isIPv6(p)), 'at least two addresses')
    }
    if (kind === 'vnet') {
      bad('alias', v.alias !== null && !/^[A-Za-z0-9_ ()*+,\-./:;<=>?@[\]^]{1,256}$/.test(v.alias), '1 to 256 letters, digits, spaces and ()*+,-./:;<=>?@[]^_, without a space at either end')
      for (const k of ['vlanaware', 'isolate_ports']) bad(k, typeof v[k] !== 'boolean', 'Input should be a valid boolean')
      // the zone is looked at when the rest is right
      if (!Object.keys(errors).length) {
        const z = st(S).zone[v.zone]?.saved
        bad('zone', !z, 'there is no such zone, or it waits to be deleted')
        const max = TAGS[z?.type]
        if (z) bad('tag', max ? !(Number.isInteger(v.tag) && v.tag >= 1 && v.tag <= max) : v.tag !== null, max ? `is required, 1 to ${max}` : 'a VNet in a Simple zone has none')
      }
    }
    if (kind === 'subnet') {
      const [a, p] = String(v.cidr).split('/')
      const six = isIPv6(a)
      bad('cidr', !(isIPv4(a) || six) || !/^\d{1,3}$/.test(p ?? '') || Number(p) > (six ? 128 : 32) || (!six && num(a) % sizeOf(v.cidr) !== 0), 'a network with its prefix, like 10.20.50.0/24')
      bad('cidr', Number(p) < (six ? 16 : 8) || Number(p) > (six ? 126 : 30), `a prefix from /${six ? 16 : 8} to /${six ? 126 : 30}`)
      if (v.gateway !== null && !errors.cidr) bad('gateway', six ? !isIPv6(v.gateway) : !within(v.cidr, v.gateway) || num(v.gateway) === num(a) || num(v.gateway) === num(a) + sizeOf(v.cidr) - 1, `a host's address in ${v.cidr}`)
      bad('snat', typeof v.snat !== 'boolean', 'Input should be a valid boolean')
      bad('snat', v.snat && !v.gateway, 'only with a gateway')
    }
    if (Object.keys(errors).length) throw invalid(errors)
    return v
  }

  /** Proxmox's names of the settings that Overvisor does not send. */
  const keepsOf = (kind, type, v) => Object.keys(v).filter((k) => ![...(SHAPE[type] || kind !== 'zone' ? keysOf(kind, type) : []), 'type', 'vnet', 'ipam'].includes(k)).map((k) => k.replaceAll('_', '-')).sort()
  /** What a request would do: the object with its two versions, and the API's answer about it. */
  function plan(S, { op, kind, id, vnet, type, values: v }) {
    const x = st(S)
    if (!WORD[kind]) throw invalid({ kind: 'zone, vnet or subnet' })
    if (kind !== 'zone' && type != null) throw invalid({ type: 'only for a zone' })
    if ((kind === 'subnet') !== (vnet != null)) throw invalid({ vnet: kind === 'subnet' ? 'is required' : 'only for a subnet' })
    if (op === 'create' && (kind === 'subnet') !== (id == null)) throw invalid({ id: kind === 'subnet' ? 'Overvisor makes the name of a subnet itself: leave it out' : 'is required' })
    if (kind === 'subnet' && !x.vnet[vnet]?.saved) throw new Refused(404, 'not_found', `There is no VNet ${vnet}, or it waits to be deleted`)
    const key = kind !== 'subnet' ? id : op === 'create' ? `${vnet}/${v?.cidr}` : Object.keys(x.subnet).find((k) => k.startsWith(`${vnet}/`) && subnetId(S, k) === id)
    const was = x[kind][key]
    const no = (code, text) => ({ kind, key, id, before: {}, after: {}, keeps: [], alone: row(code, text) }) // then nothing else is judged
    if (op !== 'create' && was && !was.saved) return no('read_only', `${id} is read only here: it waits to be deleted.`)
    if (op !== 'create' && !was) throw new Refused(404, 'not_found', `There is no ${WORD[kind]} ${id}`)
    const why = op === 'create' ? (kind === 'subnet' ? readOnly(S, 'vnet', vnet, x.vnet[vnet].saved) : null) : readOnly(S, kind, key, was.saved)
    if (why) return no('read_only', why)
    const of = op === 'create' ? type : was.saved.type
    const shape = (o) => Object.fromEntries(keysOf(kind, of).map((k) => [k, o[k] ?? (['snat', 'vlanaware', 'isolate_ports'].includes(k) ? false : null)]))
    if (op === 'delete') return { kind, key, was, now: null, before: SHAPE[of] || kind !== 'zone' ? shape(was.saved) : {}, after: {}, keeps: keepsOf(kind, of, was.saved) }
    values(S, kind, of, v)
    const before = op === 'create' ? {} : shape(was.saved)
    if (op === 'change') for (const k of ['zone', 'cidr']) if (k in before && before[k] !== v[k]) throw invalid({ [k]: k === 'zone' ? 'the zone of a VNet does not change' : 'the network of a subnet does not change' })
    if (op === 'create' && (was?.saved || was?.running)) return no('exists', `There is a ${WORD[kind]} ${kind === 'subnet' ? subnetId(S, key) : id} already${was.saved ? '.' : ', which waits to be deleted. Apply that first.'}`)
    const others = op === 'create' ? { ...(kind === 'zone' ? { type, ipam: 'pve' } : {}), ...(kind === 'subnet' ? { vnet } : {}) } : Object.fromEntries(Object.entries(was.saved).filter(([k]) => !keysOf(kind, of).includes(k)))
    return { kind, key, was, now: strip({ ...others, ...v }), before, after: v, keeps: op === 'create' ? [] : keepsOf(kind, of, was.saved) }
  }
  function decide(S, p) {
    if (p.alone) return { refused: [p.alone], warnings: [] }
    const j = judge(S, p.kind, p.key, p.was?.running ?? null, p.now, zonesOf(S, p.kind === 'zone' ? { [p.key]: p.now } : {}))
    return { refused: unique([...whole(S), ...j.refused]), warnings: [...j.warnings, ...extraWarn(S)] }
  }

  // ---- the watch ----

  function start(S, by, how) {
    const x = st(S)
    const now = Date.now() / 1000
    const silent = ['node2', 'node4']
    const steps = recovery(S)
    // the zone lab of the fixture has an error, and is not touched as long as nothing of it waits
    const lab = x.zone.lab?.saved && !waiting(S).some(({ kind, id, o }) => 'lab' === (kind === 'zone' ? id : kind === 'vnet' ? (o.saved ?? o.running).zone : x.vnet[(o.saved ?? o.running).vnet]?.saved?.zone))
    const applied = lab ? 'Every node answers, and nothing waits any more. The zone lab still has an error on node4, as before. Every other zone runs.' : 'Every node answers, nothing waits any more, and every zone runs.'
    const repaired = 'Every node answers again. node2 does not have what was applied: undo it in Proxmox (step 6).\nAlso: the zones internal, office on node2: local sdn network configuration is too old, please reload.'
    const ends = how
    const end = (w, state, who) => Object.assign(w, { state, ...(state === 'ended' ? {} : { silent: [] }), since: Date.now() / 1000, detail: { applied, repaired, failed: 'Every node answers, but: the zone office on node2: missing vmbr0.', ended: `${silent.join(', ')} has not answered, and ${who} has stopped waiting for it. Changes of SDN and on other nodes are possible again, once every node in the cluster is online.` }[ends === 'repaired' ? ends : state] })
    const settle = (w) => (how === 'no_answer' ? Object.assign(w, { state: 'no_answer', silent, since: Date.now() / 1000, detail: `${silent.join(', ')} do not answer by every way that did before. Overvisor goes on asking, and sends nothing to repair it: do that on the node's own console.` }) : end(w, how === 'repaired' ? 'failed' : how))
    for (const kind of ['zone', 'vnet', 'subnet']) for (const [id, o] of Object.entries(x[kind])) { if (o.saved) o.running = clone(o.saved); else delete x[kind][id] }
    return net.watch(S, { kind: 'sdn', node: null, nodes: [...NODES], silent: [], state: 'running', started: now, since: now, by, detail: null, recovery: steps, until: Date.now() + net.time(S), ends: how, gone: silent, settle, end })
  }

  // ---- the routes ----

  const uncertain = (more = {}) => new Refused(504, 'write_uncertain', 'The request reached Proxmox but no answer came back: it is not known whether it was saved. It was not sent again: look at what waits before you try again.', more)
  const refusedWith = (rows) => new Refused(409, 'refused', rows.map((r) => r.text).join(' '), { refused: rows })
  const LOCKED = 'Proxmox does not give the lock on SDN: sdn configuration is already locked. Somebody else is changing SDN, or has left a lock.'
  const ROUTES = [[/^check$/, 'POST', 'check'], [/^staged$/, 'GET', 'staged'], [/^staged$/, 'DELETE', 'throw'], [/^apply$/, 'POST', 'apply'], [/^(zone|vnet)s$/, 'POST', 'create'], [/^(zone|vnet)s\/([^/]+)$/, 'PUT', 'change'], [/^(zone|vnet)s\/([^/]+)$/, 'DELETE', 'delete'],
    [/^vnets\/([^/]+)\/subnets$/, 'POST', 'create'], [/^vnets\/([^/]+)\/subnets\/([^/]+)$/, 'PUT', 'change'], [/^vnets\/([^/]+)\/subnets\/([^/]+)$/, 'DELETE', 'delete']]
  const KNOWN = { check: ['digest', 'op', 'kind', 'id', 'vnet', 'type', 'values'], throw: ['digest', 'confirm'], apply: ['digest', 'confirm', 'silent_ways'], create: ['digest', 'id', 'type', 'values'], change: ['digest', 'values'], delete: ['digest'] }
  function handle(S, req, url, body) {
    const m = /^\/api\/v1\/(?:clusters\/acme-lab\/)?network\/sdn\/(?!dry-run)(.+)$/.exec(url.pathname)
    if (!m || S.mode === 'signed_out') return null
    const paths = ROUTES.filter(([re]) => re.test(m[1]))
    if (!paths.length) return { status: 404, body: { detail: 'Not Found' } }
    const route = paths.find(([, method]) => method === req.method)
    if (!route) return { status: 405, body: { detail: 'Method Not Allowed' } }
    const [re, , what] = route
    const at = re.exec(m[1]).slice(1).map(decodeURIComponent)
    const x = st(S)
    net.admin(S, req)
    if (!x.on && what !== 'staged') throw new Refused(403, 'sdn_config_off', OFF)
    if (what === 'staged') return { status: 200, body: staged(S) }
    const strange = Object.keys(body ?? {}).filter((k) => !KNOWN[what].includes(k))
    if (!body || strange.length) throw invalid(body ? Object.fromEntries(strange.map((k) => [k, 'unknown field'])) : { body: 'a JSON object' })
    if (KNOWN[what].includes('confirm') && body.confirm !== 'acme-lab') throw new Refused(409, 'confirm_mismatch', 'Type the name (acme-lab) to confirm')
    // the names in the path, and that of something new
    const path = m[1].split('/')
    if (path[1] && !NAMED.test(path[1])) throw invalid({ id: '2 to 8 letters and digits, a letter first' })
    if (((what === 'create' && path.length === 1) || (what === 'check' && ['zone', 'vnet'].includes(body.kind) && body.id != null)) && !NAMED.test(body.id ?? '')) throw invalid({ id: '2 to 8 letters and digits, a letter first' })
    if (what === 'check' && body.kind === 'subnet' && body.id != null && !SUBNET.test(body.id)) throw invalid({ id: 'the name of a subnet, like office-10.20.50.0-24' })
    if (what !== 'check' && net.waits(S)) throw new Refused(409, 'busy', net.waits(S), { node: null })
    if (body.digest !== digestOf(S)) throw new Refused(409, 'changed', 'SDN is not as you saw it any more: somebody else has changed it. Look at it again, then repeat your change.')
    if (what === 'check') {
      const p = plan(S, body)
      const d = decide(S, p)
      return { status: 200, body: { ok: !d.refused.length, ...d, before: p.before, after: p.after, keeps: p.keeps, id: p.kind === 'subnet' ? `${(x.vnet[body.vnet].saved ?? x.vnet[body.vnet].running).zone}-${p.key.slice(p.key.indexOf('/') + 1).replace('/', '-')}` : p.key } }
    }
    ;(S.sdnWrites ??= []).push({ route: `${req.method} ${m[1]}`, body })
    const lost = () => ({ drop: true })
    const how = x.write
    if (what !== 'apply') x.write = null
    if (x.lock === 'stuck') throw new Refused(409, 'locked', `Nothing was changed. ${LEFT.lock_left}`, { ...LEFT, command: UNLOCK })
    x.lock = null // released before the next change
    if (what !== 'apply' && how === 'locked') throw new Refused(409, 'locked', LOCKED)
    if (what !== 'apply' && how === 'lock-own') throw new Refused(409, 'locked', `${LOCKED} ${LOST}`, { command: UNLOCK })
    if (what !== 'apply' && how === 'lock-unknown') x.lock = 'maybe'
    if (what !== 'apply' && how === 'lock-unknown') throw new Refused(504, 'lock_unknown', `No answer came to the request for Proxmox's lock on SDN. Nothing was changed, but the lock may be held now. ${LOST}`, { command: UNLOCK })
    const stays = ['lock-left', 'uncertain-left'].includes(how)
    if (stays) x.lock = 'left'
    const left = stays ? LEFT : {}
    if (what === 'throw') {
      const s = staged(S)
      if (s.nothing) throw refusedWith([row('nothing', 'Nothing of SDN waits to be applied.')])
      if (x.others.length) throw refusedWith(s.refused.filter((r) => r.code === 'not_offered'))
      for (const kind of ['zone', 'vnet', 'subnet']) for (const [id, o] of Object.entries(x[kind])) { if (o.running) o.saved = clone(o.running); else delete x[kind][id] }
      return how === 'lost' ? lost() : { status: 200, body: { ok: true, ...left } }
    }
    if (what === 'apply') {
      const s = staged(S)
      if (s.nothing) throw refusedWith([row('nothing', 'Nothing of SDN waits to be applied.')])
      if (s.refused.length) throw refusedWith(s.refused)
      const newly = silentWays(S).filter((t) => !(body.silent_ways ?? []).includes(t))
      if (newly.length) throw new Refused(409, 'changed', `Nothing was applied: ${newly.map((x) => x.split(' ').reverse().join(' does not answer any more for ')).join('; ')}, and it was not said to be silent when you looked at what waits. Look at it again, then repeat the apply.`)
      const goes = x.apply
      x.apply = null
      if (goes === 'lost-before') return lost()
      const watch = start(S, ME[S.role].user, ['no_answer', 'failed', 'repaired'].includes(goes) ? goes : 'applied')
      if (goes === 'uncertain') throw uncertain()
      return goes === 'lost' ? lost() : { status: 200, body: { ok: true, watch } }
    }
    const kind = m[1].includes('/subnets') ? 'subnet' : at[0]
    const target = kind === 'subnet' ? { vnet: at[0], id: at[1] ?? body.id } : { id: at[1] ?? body.id }
    const p = plan(S, { op: what, kind, ...target, type: body.type, values: body.values })
    const d = decide(S, p)
    if (d.refused.length) throw refusedWith(d.refused)
    if (how === 'lost-before') return lost()
    if (how === 'pve') throw new Refused(502, 'pve_refused', 'it does not work', { upstream_status: 500 })
    if (how === 'denied') throw new Refused(403, 'sdn_privilege', `The ops token may not change SDN. Give it the role OvervisorSdn: ${SCRIPT}`, { command: SCRIPT })
    if (!p.now && !p.was.running) delete x[kind][p.key]
    else x[kind][p.key] = { running: p.was?.running ?? null, saved: how === 'differs' ? { ...p.now, mtu: 1400 } : p.now }
    if (how === 'lost') return lost()
    if (how === 'differs') throw new Refused(502, 'staged_differs', `What waits now is not what was sent: VNet ${p.key}: mtu. Nothing was taken back. Look at what waits.`, { differs: [`VNet ${p.key}: mtu`] })
    if (how === 'uncertain' || how === 'uncertain-left') throw uncertain(left)
    return { status: 200, body: { ok: true, digest: digestOf(S), ...left } }
  }

  return {
    read, dryRun,
    /** An answer { status, body }, { drop } when the connection breaks, or null: another route. */
    handle(S, req, url, body) { try { return handle(S, req, url, body) } catch (e) { if (e instanceof Refused) return e.answer; throw e } },
    hook(S, q) {
      const x = st(S)
      if (q.has('on')) x.on = q.get('on') === '1'
      if (q.get('clean') === '1') {
        for (const kind of ['zone', 'vnet', 'subnet']) for (const [id, o] of Object.entries(x[kind])) { if (o.running) o.saved = clone(o.running); else delete x[kind][id] }
        x.offline = []; x.others = []; net.clear(S)
      }
      if (q.get('evpn') === '1') { const o = (v) => ({ running: v, saved: clone(v) }); x.zone.fabric = o({ type: 'evpn', controller: 'ctl1', vrf_vxlan: 9000, ipam: 'pve' }); x.vnet.routed = o({ zone: 'fabric', tag: 9010 }) }
      if (q.has('offline')) x.offline = q.get('offline') === 'none' ? [] : q.get('offline').split(',')
      if (q.has('controllers')) x.others = Number(q.get('controllers')) ? [{ kind: 'controllers', count: Number(q.get('controllers')) }] : []
      if (q.has('elsewhere')) x.vnet.staff.saved = { ...x.vnet.staff.saved, alias: 'Somebody else' }
      if (q.has('no')) x.no = q.get('no') === 'none' ? [] : q.get('no').split(',').filter((c) => MORE[c])
      if (q.has('warn')) x.warn = q.get('warn').split(',').filter((c) => WARN[c])
      for (const k of ['write', 'apply']) if (q.has(k)) x[k] = q.get(k)
      if (q.has('lock')) x.lock = q.get('lock') === '1' ? 'stuck' : null
      if (q.has('also')) { const [k, v] = q.get('also').split(':'); x.zone.internal.saved[k] = v }
      if (q.has('dry')) x.dry = q.get('dry') === 'none' ? null : q.get('dry')
      return { ok: true, writes: S.sdnWrites ?? [] }
    },
  }
}
