// SPDX-License-Identifier: AGPL-3.0-or-later
// Applies the health standard (health.js) to every guest and node. Live metrics come from the 10:00 example data;
// a guest or node missing from it falls back to the 08:00 figures with no pressure data (usage-only, hatched),
// and its tooltip says which example data the number came from.
import { guestCpuState, guestMemoryState, nodeCpuState, nodeMemoryState, worstState, STATE_LABEL } from './health'

const OLD = '08:00 UTC example data' // the fixtures' fallback; a live cluster passes its own label

function withSource(r, source) {
  return source ? { ...r, source, text: `${r.text} (From the ${source}.)` } : r
}

/** Health for one guest. `g` is the 08:00 cluster_resources entry; `live` the 10:00 example data. */
export function guestHealth(g, live, old = OLD) {
  const entry = live?.guests?.[g.vmid]
  const res = live?.resources?.find((r) => r.vmid === g.vmid)
  if (entry) {
    const s = entry.status
    const running = (s.status ?? res?.status) === 'running'
    return {
      live: true,
      running,
      uptime: s.uptime ?? res?.uptime ?? null,
      mem: guestMemoryState({ running, mem: s.mem, maxmem: s.maxmem, rrd: entry.rrd_hour, ballooninfo: s.ballooninfo }),
      cpu: guestCpuState({ running, rrd: entry.rrd_hour, cpu: s.cpu, maxcpu: s.cpus ?? g.maxcpu, container: g.type === 'lxc' }),
    }
  }
  // Not in the live example data: templates, stopped guests, or anything the capture missed.
  const r = res ?? g
  const running = r.status === 'running' && !r.template
  const source = res ? null : old
  return {
    live: !!res,
    running,
    uptime: running ? r.uptime : null,
    mem: withSource(guestMemoryState({ running, mem: r.mem, maxmem: r.maxmem }), running ? source : null),
    cpu: withSource(guestCpuState({ running, cpu: r.cpu, maxcpu: r.maxcpu, container: g.type === 'lxc' }), running ? source : null),
  }
}

/** Health for one node. `n` is the 08:00 node summary. */
export function nodeHealth(n, live, old = OLD) {
  const entry = live?.nodes?.[n.node]
  if (entry) {
    const s = entry.status
    const cores = s.cpuinfo?.cpus ?? n.maxcpu
    return {
      live: true,
      cores,
      memTotal: s.memory?.total ?? null,
      memInUse: s.memory ? s.memory.total - s.memory.available : null,
      mem: nodeMemoryState({ total: s.memory?.total, available: s.memory?.available, swapUsed: s.swap?.used, swapTotal: s.swap?.total, rrd: entry.rrd_hour }),
      cpu: nodeCpuState({ rrd: entry.rrd_hour, cpu: s.cpu, load15: Number(s.loadavg?.[2]), cores }),
    }
  }
  // The 08:00 data have no "available" for nodes, only used: treat used as not available and say so.
  return {
    live: false,
    cores: n.maxcpu,
    memTotal: n.maxmem,
    memInUse: n.mem,
    mem: withSource(nodeMemoryState({ total: n.maxmem, available: n.maxmem - n.mem }), old),
    cpu: withSource(nodeCpuState({ cpu: n.cpu, cores: n.maxcpu }), old),
  }
}

/** Whole-cluster CPU and memory: weighted by cores / total memory; colour = the worst node's state. */
export function clusterHealth(nodes, byNode) {
  const hs = nodes.map((n) => ({ n, h: byNode.get(n.node) })).filter((x) => x.h)
  const sum = (f) => hs.reduce((a, x) => a + (f(x) || 0), 0)
  const cores = sum((x) => x.h.cores)
  const cpuValue = cores ? sum((x) => (x.h.cpu.value ?? 0) * x.h.cores) / cores : null
  const memTotal = sum((x) => x.h.memTotal)
  const memInUse = sum((x) => x.h.memInUse)
  const describe = (key) => {
    const flagged = hs.filter((x) => x.h[key].state === 'watch' || x.h[key].state === 'act')
    return flagged.length ? flagged.map((x) => `${x.n.node}: ${STATE_LABEL[x.h[key].state]}`).join(', ') : null
  }
  return {
    cpu: { state: worstState(hs.map((x) => x.h.cpu.state)), value: cpuValue, cores, flagged: describe('cpu') },
    mem: { state: worstState(hs.map((x) => x.h.mem.state)), value: memTotal ? memInUse / memTotal : null, memInUse, memTotal, flagged: describe('mem') },
  }
}

/** All of it, keyed for lookups: Map vmid -> guest health, Map node -> node health. */
export function buildHealth({ guests, nodes, live, fallbackSource = OLD }) {
  const byGuest = new Map(guests.map((g) => [g.vmid, guestHealth(g, live, fallbackSource)]))
  const byNode = new Map(nodes.map((n) => [n.node, nodeHealth(n, live, fallbackSource)]))
  return { byGuest, byNode, cluster: clusterHealth(nodes, byNode) }
}
