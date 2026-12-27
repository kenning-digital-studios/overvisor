// SPDX-License-Identifier: AGPL-3.0-or-later
// Guests page logic: summary, node cards, constraints, filters, sorting and grouping. Pure functions over
// the Proxmox shapes (cluster_resources, cluster_status, ha_status, ha_rules, VM config); no React here.
import { IS_LIVE } from '../data'
import { formatBytes, splitTags } from './format'
import { needsAttention } from './health'
import { getSite, hasTag } from './site'
import { bindingReason, hostBindings } from './vm'

export const kindOf = (g) => (g.type === 'lxc' ? 'ct' : 'vm')
export const sidOf = (g) => `${kindOf(g)}:${g.vmid}`
const lower = (tags) => splitTags(tags).map((t) => t.toLowerCase())

/** OS from tags: 'windows' | 'ubuntu' | 'debian', or null when the tags do not say. */
export function osOf(tags) {
  const t = lower(tags)
  return ['windows', 'ubuntu', 'debian'].find((os) => t.includes(os)) ?? null
}
export const OS_LABEL = { windows: 'Windows', ubuntu: 'Ubuntu', debian: 'Debian' }

/** Compact uptime: "1 d 6 h", "6 h 12 m", "12 m"; null when not running. */
export function formatUptimeShort(seconds) {
  if (!Number.isFinite(seconds) || seconds <= 0) return null
  const d = Math.floor(seconds / 86400)
  const h = Math.floor((seconds % 86400) / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  if (d > 0) return `${d} d ${h} h`
  if (h > 0) return `${h} h ${m} m`
  return `${m} m`
}

const running = (g) => g.status === 'running'
/** Memory in use as a fraction of the guest's maximum; null when the guest is not running. */
export const memFraction = (g) => (running(g) && g.maxmem ? g.mem / g.maxmem : null)
/** CPU as a fraction of the guest's vCPUs (Proxmox reports it that way); null when not running. */
export const cpuFraction = (g) => (running(g) && Number.isFinite(g.cpu) ? g.cpu : null)

/** sid -> HA state, from the HA manager's service entries. */
export function haStates(haStatus) {
  const m = new Map()
  for (const h of haStatus) if (h.type === 'service' && h.sid) m.set(h.sid, h.state ?? h.crm_state ?? 'unknown')
  return m
}

/** Keep-apart (negative resource-affinity) rules this guest is in, with the partner guests. */
export function keepApartOf(g, rules, guests) {
  const sid = sidOf(g)
  return rules
    .filter((r) => r.type === 'resource-affinity' && r.affinity === 'negative' && !r.disable)
    .map((r) => ({ r, members: String(r.resources ?? '').split(',').map((s) => s.trim()).filter(Boolean) }))
    .filter(({ members }) => members.includes(sid))
    .map(({ r, members }) => ({
      rule: r.rule,
      partners: members.filter((s) => s !== sid).map((s) => {
        const vmid = Number(s.split(':')[1])
        const p = guests.find((x) => x.vmid === vmid)
        return { vmid, name: p?.name ?? null, node: p?.node ?? null }
      }),
    }))
}

/** One-line keep-apart description for a tooltip. */
export function keepApartText(rules) {
  return rules.map(({ rule, partners }) => `Kept apart from ${partners.map((p) => `${p.name ?? 'VM'} (${p.vmid}${p.node ? `, on ${p.node}` : ''})`).join(', ')} by HA rule ${rule}`).join('. ')
}

/**
 * Why a guest cannot simply move, when the data says so: host devices from its config (PCI passthrough,
 * host USB, raw devices), else the site's pinning tag. { kind: 'gpu' | 'pinned', reason } or null.
 */
export function pinInfo(g, config) {
  const tags = lower(g.tags)
  if (config) {
    const reason = bindingReason(config, g.node)
    if (reason) return { kind: hostBindings(config).some((b) => b.kind === 'pci') && hasTag(tags, 'gpu') ? 'gpu' : 'pinned', reason }
  }
  if (hasTag(tags, 'pinned')) {
    // Without a config (the example data have three) nothing says why; with one, it has no host device or local disk.
    const why = config ? 'Its config has no host device or node-only disk, so the tag is the only reason' : IS_LIVE ? 'Its config could not be read, so what holds it there is unknown' : 'What holds it there is not in the prototype data (its config was not captured)'
    return { kind: 'pinned', reason: `Tagged "${getSite().tags.pinned}" to ${g.node}. ${why}.` }
  }
  return null
}

/** Cluster at a glance. Templates are counted on their own, not as stopped guests. */
export function clusterSummary({ guests, nodes, haStatus, status }) {
  const real = guests.filter((g) => !g.template)
  const online = nodes.filter((n) => n.status === 'online')
  const sum = (list, f) => list.reduce((a, x) => a + (f(x) || 0), 0)
  const cluster = status.find((s) => s.type === 'cluster')
  const quorum = haStatus.find((h) => h.type === 'quorum')
  return {
    running: real.filter(running).length,
    stopped: real.filter((g) => !running(g)).length,
    templates: guests.filter((g) => g.template).length,
    ctTemplates: guests.filter((g) => g.template && g.type === 'lxc').length,
    haManaged: haStatus.filter((h) => h.type === 'service').length,
    guests: real.length,
    cpuUsed: sum(online, (n) => n.cpu * n.maxcpu),
    cpuTotal: sum(online, (n) => n.maxcpu),
    memUsed: sum(online, (n) => n.mem),
    memTotal: sum(online, (n) => n.maxmem),
    quorate: cluster ? !!cluster.quorate : quorum ? !!quorum.quorate : null,
    nodesOnline: status.filter((s) => s.type === 'node' && s.online).length,
    nodesTotal: status.filter((s) => s.type === 'node').length || nodes.length,
  }
}

/**
 * Node cards: state, load, guest count, and markers for what only that node has (data-derived):
 * PCI passthrough in a example guest config, and local storage that exists on no other node.
 */
export function nodeCards({ nodes, guests, resources, configs = {} }) {
  const storages = resources.filter((r) => r.type === 'storage')
  return nodes.map((n) => {
    const here = guests.filter((g) => g.node === n.node && !g.template)
    const markers = []
    for (const g of guests.filter((x) => x.node === n.node)) {
      const cfg = configs[g.vmid]
      const pci = cfg ? hostBindings(cfg).filter((b) => b.kind === 'pci') : []
      if (pci.length) {
        markers.push({ kind: 'gpu', label: hasTag(lower(g.tags), 'gpu') ? 'GPU' : 'PCI', detail: `PCI passthrough on this node: ${g.name} (${g.vmid}) uses ${pci.map((b) => `${b.key} ${b.detail}`).join(', ')}` })
      }
    }
    for (const s of storages.filter((x) => x.node === n.node && !x.shared)) {
      if (storages.some((x) => x.storage === s.storage && x.node !== n.node)) continue
      markers.push({ kind: 'storage', label: s.storage, detail: `Local storage ${s.storage} (${s.plugintype}, ${formatBytes(s.maxdisk)}) exists only on this node; guests on it cannot move without a disk copy` })
    }
    return {
      node: n.node,
      online: n.status === 'online',
      status: n.status,
      cpu: n.maxcpu ? n.cpu : null,
      maxcpu: n.maxcpu,
      mem: n.mem,
      maxmem: n.maxmem,
      memFraction: n.maxmem ? n.mem / n.maxmem : null,
      guests: here.length,
      running: here.filter(running).length,
      markers,
    }
  })
}

/** Quick filter chips. Running and Stopped exclude each other; the rest combine with AND. */
export const CHIPS = [
  { id: 'running', label: 'Running', tip: 'Show only running guests', test: (g) => running(g) },
  { id: 'stopped', label: 'Stopped', tip: 'Show only stopped guests (templates are always stopped)', test: (g) => !running(g) },
  { id: 'critical', label: 'Critical', tip: 'Show only guests tagged critical', test: (g) => hasTag(lower(g.tags), 'critical') },
  { id: 'ha', label: 'HA-managed', tip: 'Show only guests the HA manager runs', test: (g, ctx) => ctx.ha.has(sidOf(g)) },
  {
    id: 'attention',
    label: 'Needs attention',
    tip: 'Show only guests whose CPU or memory is Watch or Act',
    test: (g, ctx) => { const h = ctx.health?.get(g.vmid); return needsAttention(h?.cpu) || needsAttention(h?.mem) },
  },
]
export const CHIP_IDS = CHIPS.map((c) => c.id)
export const EXCLUSIVE = { running: 'stopped', stopped: 'running' }

/** "running,critical" -> ['running','critical'] (unknown ids dropped, Running/Stopped kept exclusive). */
export function parseChips(s) {
  const out = []
  for (const id of String(s ?? '').split(',')) {
    if (CHIP_IDS.includes(id) && !out.includes(id) && !out.includes(EXCLUSIVE[id])) out.push(id)
  }
  return out
}

export function toggleChip(chips, id) {
  if (chips.includes(id)) return chips.filter((c) => c !== id)
  return CHIP_IDS.filter((c) => c === id || (chips.includes(c) && c !== EXCLUSIVE[id]))
}

/** UI-02: a guest's addresses from the guest agent (ctx.ips: vmid → { primary, rest }), for the text filter. */
const ipsOf = (g, ctx) => {
  const ip = ctx?.ips?.get(g.vmid)
  return ip ? [ip.primary, ...ip.rest.map((a) => a.address)].filter(Boolean) : []
}
/** "10.20.0.39" → a string that sorts numerically ("010.020.000.039"). */
const ipKey = (ip) => (ip ? ip.split('.').map((o) => o.padStart(3, '0')).join('.') : null)

/** Text (name, VMID, tag, IP address), node and chips. */
export function filterGuests(guests, { q = '', node = '', chips = [] }, ctx) {
  const needle = q.trim().toLowerCase()
  const tests = CHIPS.filter((c) => chips.includes(c.id))
  return guests.filter((g) =>
    (!node || g.node === node) &&
    (!needle || [g.name, String(g.vmid), ...splitTags(g.tags), ...ipsOf(g, ctx)].some((s) => String(s).toLowerCase().includes(needle))) &&
    tests.every((c) => c.test(g, ctx)))
}

/** Sortable columns and the value each sorts by (null sorts last in both directions). */
export const SORTS = {
  status: (g) => (running(g) ? 0 : 1),
  name: (g) => String(g.name ?? '').toLowerCase(),
  os: (g) => osOf(g.tags),
  vmid: (g) => g.vmid,
  node: (g) => g.node,
  ip: (g, ctx) => ipKey(ctx.ips?.get(g.vmid)?.primary ?? null),
  ha: (g, ctx) => ctx.ha.get(sidOf(g)) ?? null,
  uptime: (g, ctx) => (ctx.health?.get(g.vmid) ? ctx.health.get(g.vmid).uptime : running(g) ? g.uptime : null),
  // CPU sorts by the 15-minute average the bar shows; memory by the live usage; both fall back to the 08:00 values.
  cpu: (g, ctx) => ctx.health?.get(g.vmid)?.cpu.value ?? cpuFraction(g),
  mem: (g, ctx) => ctx.health?.get(g.vmid)?.mem.value ?? memFraction(g),
  tags: (g) => splitTags(g.tags).join(' ').toLowerCase() || null,
}
export const DEFAULT_SORT = { key: 'vmid', dir: 'asc' }

export function sortGuests(rows, key, dir, ctx) {
  const get = SORTS[key] ?? SORTS.vmid
  const sign = dir === 'desc' ? -1 : 1
  return rows
    .map((g, i) => ({ g, i, v: get(g, ctx) }))
    .sort((a, b) => {
      if (a.v == null && b.v == null) return a.i - b.i
      if (a.v == null) return 1
      if (b.v == null) return -1
      const c = typeof a.v === 'number' && typeof b.v === 'number' ? a.v - b.v : String(a.v).localeCompare(String(b.v), undefined, { numeric: true })
      return c !== 0 ? c * sign : a.g.vmid - b.g.vmid
    })
    .map((x) => x.g)
}

/** Totals for a set of guests: count, running, vCPU in use / allocated, memory in use / allocated. */
export function subtotal(rows) {
  const on = rows.filter(running)
  return {
    count: rows.length,
    running: on.length,
    cpuUsed: on.reduce((a, g) => a + (g.cpu || 0) * (g.maxcpu || 0), 0),
    cpuTotal: rows.reduce((a, g) => a + (g.maxcpu || 0), 0),
    memUsed: on.reduce((a, g) => a + (g.mem || 0), 0),
    memTotal: rows.reduce((a, g) => a + (g.maxmem || 0), 0),
  }
}

/** Rows split by node in node order; nodes with no matching guests are left out. */
export function groupByNode(rows, nodeNames) {
  const names = [...nodeNames, ...new Set(rows.map((g) => g.node).filter((n) => !nodeNames.includes(n)))]
  return names.map((node) => ({ node, rows: rows.filter((g) => g.node === node) })).filter((x) => x.rows.length).map((x) => ({ ...x, total: subtotal(x.rows) }))
}
