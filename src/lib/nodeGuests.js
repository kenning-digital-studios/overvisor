// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
import { maintenanceBlock, restartCount } from './ctActions'
// UI-04: the node page's "Virtual machines" table. The rows come from GET /nodes/{node}/maintenance
// (api/app/nodes.py plan_maintenance): facts only. These helpers turn them into the cells' text, sort them and make the
// maintenance dialog's one-line summary. No prediction: an HA guest "moves to node2, node4 or node5" (the nodes Proxmox's
// rules allow), and Proxmox picks one when it happens.

/** "a", "a or b", "a, b or c" */
export function orList(items) {
  if (items.length <= 1) return items.join('')
  return `${items.slice(0, -1).join(', ')} or ${items[items.length - 1]}`
}

/**
 * Node names, compact: consecutive numbered names with one prefix and no priorities become a range ("node2–node5");
 * priorities are written as Proxmox writes them ("node2:2, node4").
 * @param {{ node: string, priority: number }[]} nodes
 */
export function nodeList(nodes) {
  if (nodes.some((n) => n.priority)) return nodes.map((n) => (n.priority ? `${n.node}:${n.priority}` : n.node)).join(', ')
  // The range's ends are real node names, digits as written (review F5: "node01–node03", never "node2–node5").
  const parts = nodes.map((n) => ({ name: n.node, m: /^(.*?)(\d+)$/.exec(n.node) }))
  const padded = parts.some((p) => p.m && p.m[2].length > 1 && p.m[2].startsWith('0'))
  const sameWidth = parts.every((p) => p.m?.[2].length === parts[0].m?.[2].length)
  if (nodes.length >= 3 && parts.every((p) => p.m && p.m[1] === parts[0].m?.[1]) && (!padded || sameWidth)) {
    const sorted = [...parts].sort((a, b) => Number(a.m?.[2]) - Number(b.m?.[2]))
    if (sorted.every((p, i) => i === 0 || Number(p.m?.[2]) === Number(sorted[i - 1].m?.[2]) + 1)) return `${sorted[0].name}–${sorted[sorted.length - 1].name}`
  }
  return nodes.map((n) => n.node).join(', ')
}

/** One node-affinity rule: "erp1-nodes · node2–node5 · strict", "san-nodes · any node". */
export function nodeRuleText(r) {
  const where = r.any_node ? 'any node' : r.affinity === 'negative' ? `not ${nodeList(r.nodes)}` : nodeList(r.nodes)
  const parts = [r.rule, where]
  if (!r.any_node) parts.push(r.strict ? 'strict' : 'preferred')
  if (r.via?.length) parts.push(`via ${r.via.map((v) => v.name ?? v.sid).join(', ')}`)
  return parts.join(' · ')
}

/** One resource-affinity rule: "apart from web2" / "with cms1", and the rule's name. */
export function affinityText(a) {
  const who = a.with.map((w) => w.name ?? w.sid).join(', ')
  return `${a.affinity === 'negative' ? 'apart from' : 'with'} ${who}`
}

/**
 * LXC-01: a container's move is a restart, and some volumes stop it. The contract gives both on the plan's row; they are
 * read from `on_maintenance` too. @returns {{ restart: boolean, blocked: string[] }}
 */
export function ctMoveOf(g) {
  const om = g?.on_maintenance
  const b = g?.blockers ?? g?.blocker ?? om?.blockers ?? om?.blocker ?? []
  return { restart: !!(g?.restart ?? om?.restart), blocked: (Array.isArray(b) ? b : [b]).filter(Boolean) }
}

/** What maintenance mode on this node does to the guest, from the API's facts. @param {any} om @param {any} [g] the plan's row, for a container */
export function onMaintenanceText(om, g) {
  const move = ctMoveOf(g)
  if (move.blocked.length) return `${/^Its disks/.test(move.blocked[0]) ? 'may not be able to move:' : 'cannot move, because'} ${move.blocked.join('; ')}`
  switch (om?.kind) {
    case 'moves': return `moves to ${orList(om.targets)}${move.restart ? ', restarts' : ''}`
    case 'no_target': return "can't move: no allowed node"
    case 'moving':
      // request_start_balance: Proxmox has chosen where it starts (review F3)
      if (om.state === 'request_start_balance') return om.target ? `starting on ${om.target}` : 'starting on another node'
      return `${om.state === 'relocate' ? 'relocating' : 'migrating'}${om.target ? ` → ${om.target}` : ''}`
    case 'disarmed': return 'stays: HA disarmed, maintenance ignored'
    case 'stays_running': return 'stays running, stops if the node goes down'
    case 'stays_stopped': return 'stays stopped'
    case 'stays': return `stays (HA ${om.state})`
    default: return '—'
  }
}

/**
 * The requested state, when the HA state does not already say it: "started" (alias "enabled") is what started,
 * migrate, relocate and request_start* carry out; "stopped" is what stopped and request_stop carry out. Anything else
 * (e.g. error while started is requested, stopped while disabled is requested) shows the request.
 */
export function requestedDiffers(ha) {
  const req = ha.request_state === 'enabled' ? 'started' : ha.request_state
  if (!req) return false
  if (req === 'started') return !['started', 'migrate', 'relocate', 'request_start', 'request_start_balance'].includes(ha.state)
  if (req === 'stopped') return !['stopped', 'request_stop'].includes(ha.state)
  return req !== ha.state
}

/** HA state chip tone. */
export function haTone(state) {
  if (state === 'started') return 'green'
  if (['error', 'fence', 'recovery'].includes(state)) return 'red'
  if (['migrate', 'relocate', 'freeze', 'request_stop', 'request_start', 'request_start_balance'].includes(state)) return 'amber'
  return 'neutral'
}

const text = (v) => String(v ?? '').toLowerCase()
const running = (g) => g.status === 'running'

/** Sort keys; null sorts last in both directions. */
export const SORT_KEYS = {
  name: (g) => text(g.name),
  vmid: (g) => g.vmid,
  status: (g) => text(g.status),
  cpu: (g) => (running(g) && Number.isFinite(g.cpu) ? g.cpu : null),
  mem: (g) => (running(g) && Number.isFinite(g.mem) ? g.mem : null),
  uptime: (g) => (running(g) && g.uptime ? g.uptime : null),
  ha: (g) => (g.ha ? text(g.ha.state) : null),
  tier: (g) => (g.tier ? g.tier.tier : null),
  rule: (g) => (g.node_rules?.length ? text(g.node_rules[0].rule) : null),
  affinity: (g) => (g.affinity?.length ? text(g.affinity[0].rule) : null),
  maint: (g) => (g.template ? null : onMaintenanceText(g.on_maintenance, g)),
}

/**
 * Sorted rows: templates always after the others; ties by name, then VM id.
 * @param {any[]} rows @param {keyof typeof SORT_KEYS} key @param {'asc'|'desc'} dir
 */
export function sortRows(rows, key = 'name', dir = 'asc') {
  const k = SORT_KEYS[key] ?? SORT_KEYS.name
  const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0)
  return [...rows].sort((a, b) => {
    if (!!a.template !== !!b.template) return a.template ? 1 : -1
    const x = k(a)
    const y = k(b)
    if (x == null || y == null) {
      if (x != null) return -1
      if (y != null) return 1
    } else {
      const c = cmp(x, y)
      if (c) return dir === 'asc' ? c : -c
    }
    return cmp(text(a.name), text(b.name)) || a.vmid - b.vmid
  })
}

/**
 * The maintenance dialog's facts in one or two lines: "7 HA guests move (to node2, node4 or node5)" and "not HA-managed,
 * stay running: render1, license1". Only guests of this node; the targets are the union of their allowed nodes.
 * A container that cannot move is not in it: it stops the whole switch (maintenanceBlocks).
 * @param {any[]} rows @param {{ disarmed?: boolean }} [plan] the plan's cluster-wide facts
 */
export function maintenanceSummary(rows, plan = {}) {
  const live = rows.filter((g) => !g.template)
  const blocked = live.filter((g) => ctMoveOf(g).blocked.length)
  const moves = live.filter((g) => g.on_maintenance?.kind === 'moves' && !blocked.includes(g))
  const restarts = moves.filter((g) => ctMoveOf(g).restart)
  const targets = [...new Set(moves.flatMap((g) => g.on_maintenance.targets))].sort()
  const stuck = live.filter((g) => g.on_maintenance?.kind === 'no_target' && !blocked.includes(g))
  const stayRunning = live.filter((g) => g.on_maintenance?.kind === 'stays_running' && !g.ha)
  const ignored = live.filter((g) => g.on_maintenance?.kind === 'stays_running' && g.ha)
  const moving = live.filter((g) => g.on_maintenance?.kind === 'moving')
  const disarmed = live.filter((g) => g.on_maintenance?.kind === 'disarmed')
  const out = []
  // Review F1: while HA is disarmed Proxmox ignores maintenance requests (Helpers.pm:76): nothing moves.
  if (plan.disarmed || disarmed.length) out.push(`HA is disarmed: Proxmox ignores maintenance requests${disarmed.length ? `; HA guests stay: ${disarmed.map((g) => g.name ?? g.vmid).join(', ')}` : ''}`)
  if (moves.length) out.push(`${moves.length} HA guest${moves.length === 1 ? '' : 's'} move${moves.length === 1 ? 's' : ''} (to ${orList(targets)})`)
  if (restarts.length) out.push(restartCount(restarts.length))
  if (moving.length) out.push(`${moving.length} moving now`)
  if (stuck.length) out.push(`can't move, no allowed node: ${stuck.map((g) => g.name ?? g.vmid).join(', ')}`)
  if (stayRunning.length) out.push(`not HA-managed, stay running: ${stayRunning.map((g) => g.name ?? g.vmid).join(', ')}`)
  if (ignored.length) out.push(`HA ignored, stay running: ${ignored.map((g) => g.name ?? g.vmid).join(', ')}`)
  return out
}

/** LXC-01: the containers for which maintenance mode cannot be turned on: why, and what to do. @param {any[]} rows @returns {Array<{ sid: string, why: string, fix: string }>} */
export const maintenanceBlocks = (rows) => rows.filter((g) => !g.template && ctMoveOf(g).blocked.length)
  .map((g) => ({ sid: g.sid ?? `ct:${g.vmid}`, ...maintenanceBlock({ name: g.name, vmid: g.vmid, blockers: ctMoveOf(g).blocked }) }))

/** Running guests here that HA does not manage (the power dialog's line). */
export const notHaRunning = (rows) => rows.filter((g) => !g.template && running(g) && !g.ha)
