// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 4 for the browser tests' mock: api/app/fwload.py. What keeps a node from loading its firewall files? Rows as the API gives them: `enable` true, false or
// null, `errors` null or an object, `pos` where there is one.
export const CANNOT_APPLY = 'this node\'s firewall cannot apply its files: '
const MOST = 15
const PLAIN_ALONE = ['udp', '17', 'dccp', '33']
const WITH_PORTS = ['tcp', '6', 'udp', '17', 'sctp', '132', 'udplite', '136', 'dccp', '33']

/** null: no fault. */
export const words = (found, limit = 5) => (found.length ? found.slice(0, limit).map((f) => f.said).join('; ') + (found.length > limit ? `; and ${found.length - limit} more` : '') : null)
/** As `faults` of a node in GET /firewall. */
export const row = ({ said: _, ...f }) => f

const rule = (r, i, [level, name, whose], reason) => ({ level, name, kind: 'rule', pos: r.pos ?? i, ipset: null, of: null, said: `rule ${r.pos ?? i} of ${whose} ${reason}`, reason })
const marks = (errors) => `has an error (${Object.entries(errors).map(([k, t]) => `${k}: ${String(t).trim()}`).join(', ') || 'no reason given'})`

/** Why iptables refuses this list of ports, which Proxmox has taken. */
export function refusedPorts(spec, proto, doubt = false) {
  if (spec == null || spec === '' || !WITH_PORTS.includes(proto)) return null
  const parts = String(spec).split(',').map((p) => p.split(':'))
  const several = parts.length > 1 || ['udplite', '136'].includes(proto)
  const octal = several || doubt || !PLAIN_ALONE.includes(proto)
  for (const ends of parts) {
    for (const end of ends) if (octal && /^0[0-9]*[89][0-9]*$/.test(end)) return `has the port ${end}, which iptables refuses: it reads a number with a 0 in front as octal, and that has no 8 or 9`
    if (ends.length === 2 && ends.every((e) => /^[0-9]+$/.test(e))) {
      const [first, last] = ends.map((e) => parseInt(e, octal && e[0] === '0' ? 8 : 10))
      if (first > last || (several && first === last)) {
        const why = octal && ends.some((e) => e[0] === '0' && e !== '0') ? ', and it reads a number with a 0 in front as octal' : ''
        return `has the ports ${ends.join(':')}, which iptables refuses: the end of a range must be above its start${why}`
      }
    }
  }
  return several && parts.flat().length > MOST ? `has more than ${MOST} ports, which iptables refuses (a range counts as two)` : null
}

function nftables(f) {
  const everybody = ['cluster', null, 'the cluster'], guest = (g) => ['guest', g.vmid, `guest ${g.vmid}`]
  const lists = [[f.cluster, everybody], ...Object.entries(f.groups).map(([n, rows]) => [rows, ['group', n, `the security group ${n}`]]),
    ...Object.entries(f.vnets ?? {}).map(([n, rows]) => [rows, ['vnet', n, `the VNet ${n}`]]), [f.host, ['node', f.node, f.node]], ...f.guests.map((g) => [g.rules, guest(g)])]
  const out = lists.flatMap(([rows, place]) => rows.flatMap((r, i) => (r.errors ? [rule(r, i, place, marks(r.errors))]
    : r.type === 'group' && !(r.action in f.groups) ? [rule(r, i, place, `names the security group ${r.action}, which does not exist`)] : [])))
  for (const [sets, place] of [[f.ipsets, everybody], ...f.guests.map((g) => [g.ipsets ?? {}, guest(g)])]) {
    for (const [name, rows] of Object.entries(sets)) {
      for (const e of rows.filter((x) => x.errors)) {
        out.push({ level: place[0], name: place[1], kind: 'entry', pos: null, ipset: name, of: e.cidr, said: `the entry ${e.cidr} of the IP set ${name} of ${place[2]} ${marks(e.errors)}`, reason: marks(e.errors) })
      }
    }
  }
  return out
}

function iptables(f, markedBefore, doubt) {
  if (f.clusterOn === false) return []
  const out = f.aliases.filter((a) => a.name.toLowerCase() === 'local_network' && /\/0+$/.test(a.cidr)).map((a) => {
    const reason = `is ${a.cidr}, which Proxmox puts into the IP set management, and an IP set takes no network with the prefix 0`
    return { level: 'cluster', name: null, kind: 'alias', pos: null, ipset: null, of: 'local_network', said: `the alias local_network of the cluster ${reason}`, reason }
  })
  const loaded = (rows) => rows.map((r, i) => [i, r]).filter(([, r]) => r.enable !== false && (!r.errors || (markedBefore && Object.keys(r.errors).every((k) => ['source', 'dest'].includes(k)))))
  const ofGuest = (g) => {
    const on = g.nics && new Set(g.nics.filter((n) => n.firewall).map((n) => n.key))
    if (g.enabled === false || on?.size === 0) return []
    return loaded(g.rules).filter(([, r]) => !on || !r.iface || on.has(r.iface))
  }
  const host = f.hostOn !== false
  const lists = [[host ? loaded(f.cluster) : [], ['cluster', null, 'the cluster']], [host ? loaded(f.host) : [], ['node', f.node, f.node]], ...f.guests.map((g) => [ofGuest(g), ['guest', g.vmid, `guest ${g.vmid}`]])]
  const named = new Set(lists.flatMap(([rows]) => rows.filter(([, r]) => r.type === 'group').map(([, r]) => r.action)))
  for (const [n, rows] of Object.entries(f.groups)) if (named.has(n)) lists.push([loaded(rows), ['group', n, `the security group ${n}`]])
  for (const [rows, place] of lists) {
    for (const [i, r] of rows) {
      const reason = ['group', 'forward'].includes(r.type) ? null : refusedPorts(r.dport, r.proto, doubt) ?? refusedPorts(r.sport, r.proto, doubt)
      if (reason) out.push(rule(r, i, place, reason))
    }
  }
  return out
}

/**
 * What keeps this node from loading anything new.
 * @param {{ node: string, clusterOn: boolean|null, hostOn: boolean|null, cluster: any[], host: any[], groups: Record<string, any[]>, vnets?: Record<string, any[]>, ipsets: Record<string, any[]>, aliases: any[],
 *   guests: { vmid: number, rules: any[], ipsets?: Record<string, any[]>, enabled: boolean|null, nics: any[]|null }[] }} files  guests: those on this node
 */
export const faults = (files, backend, markedBefore = false, doubt = false) => (backend === 'nftables' ? nftables(files) : backend === 'iptables' ? iptables(files, markedBefore, doubt) : [])
