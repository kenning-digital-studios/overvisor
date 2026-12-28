// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 4: the doors to the nodes in words: the table "Access to nodes" from the rows of app/fweval.py (`GET /firewall/doors`, `check` and a refusal have the
// same ones), and the steps for a cluster that nobody reaches any more. Nothing is decided here again: a verdict that is not known is "unknown", never "OK".

/** @typedef {{ node: string, check: string, link: number|null, verdict: 'pass'|'blocked'|'unknown', by: any, detail: string }} Door */
/** @typedef {import('./firewall').Status} Status */
/** @typedef {{ text: string, command: string|null }} Step */

/** The checks that have a word here, in the order of the columns. */
export const DOORS = [
  ['console', 'Overvisor', 'Overvisor to port 8006'], ['admin_web', 'Admins, web', 'Admins to port 8006'], ['admin_ssh', 'Admins, SSH', 'Admins to SSH'], ['peers_web', 'Other nodes, web', 'Other nodes to port 8006'],
  ['peers_ssh', 'Other nodes, SSH', 'Other nodes to SSH'], ['peers_migration', 'Migration', 'Migrations without encryption'], ['corosync', 'Corosync', 'Corosync'],
  ['served', 'Storage it serves', 'Storage that the node serves to the others'], ['outbound', 'Outbound', 'What the node sends'], ['overvisor_guest', 'Overvisor\'s guest', 'The guest Overvisor runs on'],
].map(([check, head, label]) => ({ check, head, label }))
/** The columns of the table: the checks that are in the answer; one without a word here under its plain name, after the others. @param {Door[]} rows */
export const doorColumns = (rows) => {
  const asked = [...new Set(rows.map((r) => r.check))]
  return [...DOORS.filter((d) => asked.includes(d.check)), ...asked.filter((c) => !DOORS.some((d) => d.check === c)).map((c) => ({ check: c, head: c, label: c }))]
}
/** The name of a check, null when it is none of these. @param {string} check */
export const doorName = (check) => DOORS.find((d) => d.check === check)?.label ?? null

/** What lets a check pass, short: the API's own words, which name every rule that takes part. @param {Door|undefined} row */
export function passesBy(row) {
  if (row?.verdict !== 'pass' || !row.detail) return null
  const text = row.detail.replace(/^Let through by /, '').replace(/\.$/, '')
  return `${text[0].toUpperCase()}${text.slice(1)}`
}

const WORDS = { blocked: ['bad', 'Blocked'], unknown: ['unknown', 'Unknown'] }
/** @param {Door|undefined} row @returns {Status} */
export function doorStatus(row) {
  if (row?.verdict === 'pass') return { tone: 'good', label: 'OK', why: [] }
  const [tone, label] = WORDS[row?.verdict] ?? WORDS.unknown
  return { tone, label, why: [row?.detail || 'Overvisor did not say'] }
}

/** A verdict that may not hold any more: in the past, and without its colour. @param {Status} s @returns {Status} */
const was = (s) => ({ ...s, tone: 'unknown', label: s.tone === 'unknown' ? s.label : `Was ${s.label === 'OK' ? s.label : s.label.toLowerCase()}` })

/**
 * One row per node, with a cell per column. A cell has one status, or one per row of the answer (corosync's links). `worst`: a chip for the node's name when something is not open.
 * @param {Door[]} rows @param {{ old?: boolean }} [o] old: it is not known whether the rows still hold
 */
export function doorRows(rows, { old = false } = {}) {
  const columns = doorColumns(rows)
  return [...new Set(rows.map((r) => r.node))].map((node) => {
    const mine = rows.filter((r) => r.node === node)
    const told = new Map() // what holds for the whole node is said once, and named by its column after that
    const cells = columns.map(({ check, head }) => {
      const hits = mine.filter((r) => r.check === check)
      const once = (s) => {
        const [why] = s.why
        if (why && told.has(why)) return { ...s, why: [`The same as under "${told.get(why)}"`] }
        if (why) told.set(why, head)
        return s
      }
      return { check, list: (hits.length ? hits : [undefined]).map((r) => ({ link: hits.length > 1 ? r.link : null, status: once(doorStatus(r)), by: passesBy(r) })) }
    })
    const not = cells.flatMap((c) => c.list).map((x) => x.status).filter((s) => s.tone !== 'good')
    const [first] = ['bad', 'unknown'].map((tone) => not.filter((s) => s.tone === tone)).filter((l) => l.length)
    const chip = (s) => (old ? was(s) : s)
    return { node, cells: cells.map((c) => ({ ...c, list: c.list.map((x) => ({ ...x, status: chip(x.status) })) })), worst: first ? { tone: chip(first[0]).tone, label: `${chip(first[0]).label}: ${first.length}`, why: [] } : null }
  })
}

const key = (r) => `${r.node}/${r.check}/${r.link}`
/** The table after a change that was refused: the answer has only the rows that do not pass, also of a node or a link that the page has not read. @param {Door[]|null} on as read before @param {Door[]|null|undefined} not */
export function doorsAfter(on, not) {
  if (!on || !not) return on
  const shut = new Map(not.map((r) => [key(r), r]))
  const there = new Set(on.map(key))
  return [...on.map((r) => shut.get(key(r)) ?? { ...r, verdict: 'pass', by: null, detail: '' }), ...not.filter((r) => !there.has(key(r)))]
}

/** The rows that do not pass, in few lines: one per check and verdict, with its nodes. @param {Door[]} rows */
export function closedDoors(rows) {
  const out = new Map()
  for (const r of rows.filter((x) => x.verdict !== 'pass')) {
    const s = doorStatus(r)
    const k = `${r.check}/${r.link}/${r.verdict}`
    if (!out.has(k)) out.set(k, { key: k, label: `${doorName(r.check) ?? r.check}${r.link != null ? `, link ${r.link}` : ''}`, tone: s.tone, chip: s.label, nodes: [] })
    if (!out.get(k).nodes.includes(r.node)) out.get(k).nodes.push(r.node)
  }
  return [...out.values()]
}

/** What Overvisor cannot try after a change. Corosync: what is open stays open, so a cluster that is whole does not prove that corosync gets in when it is started again. */
export const UNTESTED = 'SSH to the nodes, the admins\' addresses, whether corosync gets in after a restart'

/** What the firewall drops besides, and Overvisor cannot see: the main services that a node may offer to others. */
export const DROPPED = [
  'Storage that was set up by hand: NFS or SMB in /etc/fstab, a shared LVM, DRBD', 'Ceph that no storage in Proxmox names, and its gateways', 'SDN between the nodes: VXLAN, EVPN; DHCP and DNS for guests',
  'What the nodes serve to other clusters or backup clients, a quorum device', 'Monitoring: SNMP, node_exporter, Checkmk, Zabbix', 'Time, UPS, keepalived, syslog, a service of your own',
]

/**
 * What to do on the nodes' consoles when the cluster is not reached any more (tried on real nodes). The page has them itself: it may not reach the API then.
 * @param {string} op @param {string} [what] the change in words @param {string|null} [back] how it is taken back in Proxmox (`backOf`) @returns {Step[]}
 */
export const recovery = (op, what = 'the last change', back = null) => [
  { text: 'On the console of every node: stop its firewall.', command: 'systemctl stop pve-firewall proxmox-firewall' },
  { text: 'If the cluster still has no quorum: on one node only.', command: 'pvecm expected 1' },
  { text: op === 'enable' ? 'In Proxmox, Datacenter, Firewall, Options: set Firewall to No.' : `In Proxmox, Datacenter, Firewall: ${back ?? `take this back: ${what}`}.`, command: null },
  { text: 'On the console of every node: start its firewall again.', command: 'systemctl start pve-firewall proxmox-firewall' },
]

const SECTIONS = [[/^cluster_rule_/, 'rules'], [/^(cluster_options|enable)$/, 'levels'], [/^(group|rule)_/, 'groups'], [/^alias_/, 'aliases'], [/^(ipset|entry)_/, 'ipsets']]
/** The part of the page where a change was made. @param {string} op */
export const sectionOf = (op) => SECTIONS.find(([re]) => re.test(op))?.[1] ?? 'levels'
