// SPDX-License-Identifier: AGPL-3.0-or-later
// Storage model: one row per storage definition (storage.cfg), merged with each node's live view.
// Shared storage is one pool seen by every node, so its numbers are counted once. Local storage is a
// separate pool per node, so totals are summed and the per-node breakdown is kept for the expander.

export const TYPE_LABELS = {
  dir: 'Directory', lvm: 'LVM', lvmthin: 'LVM-thin', zfspool: 'ZFS', zfs: 'ZFS over iSCSI', nfs: 'NFS', cifs: 'SMB/CIFS',
  iscsi: 'iSCSI', iscsidirect: 'iSCSI (direct)', rbd: 'Ceph RBD', cephfs: 'CephFS', pbs: 'Proxmox Backup', btrfs: 'Btrfs', esxi: 'ESXi import',
}

export const typeLabel = (t) => TYPE_LABELS[t] ?? t

/**
 * @param {{ config: any[], perNode: Record<string, any[]>, nodes: string[], cluster: string }} input
 */
export function buildStorageRows({ config, perNode, nodes, cluster }) {
  return config.map((cfg) => {
    const shared = Number(cfg.shared) === 1
    const restricted = cfg.nodes ? String(cfg.nodes).split(',').map((s) => s.trim()).filter(Boolean) : null
    const scopeNodes = restricted ?? nodes
    const disabled = Number(cfg.disable) === 1
    const breakdown = scopeNodes.map((node) => {
      const live = (perNode[node] ?? []).find((s) => s.storage === cfg.storage)
      const active = !!live && Number(live.active) === 1 && Number(live.enabled) !== 0
      const used = live && active ? Number(live.used) || 0 : null
      const total = live && active ? Number(live.total) || 0 : null
      return {
        node, active, reported: !!live, used, total,
        avail: live && active ? Number(live.avail) || 0 : null,
        usage: total ? used / total : null,
        status: !live ? 'missing' : active ? 'active' : 'inactive',
      }
    })
    const activeNodes = breakdown.filter((b) => b.active)
    let used = null
    let total = null
    if (shared) {
      const first = activeNodes[0]
      if (first) ({ used, total } = first)
    } else if (activeNodes.length) {
      used = activeNodes.reduce((s, b) => s + b.used, 0)
      total = activeNodes.reduce((s, b) => s + b.total, 0)
    }
    const inactive = breakdown.filter((b) => !b.active).map((b) => b.node)
    let status = 'active'
    if (disabled) status = 'disabled'
    else if (activeNodes.length === 0) status = 'inactive'
    else if (inactive.length) status = 'partial'
    const content = String(cfg.content ?? '').split(',').map((s) => s.trim()).filter((s) => s && s !== 'none').sort()
    return {
      id: cfg.storage,
      name: cfg.storage,
      type: cfg.type,
      typeLabel: typeLabel(cfg.type),
      scope: shared ? 'shared' : 'local',
      cluster,
      // The node only where it means something: a node-restricted local pool names its node(s);
      // shared storage and per-node pools that exist everywhere are cluster-wide.
      location: shared ? cluster : restricted ? `${cluster} · ${restricted.join(', ')}` : `${cluster} · each node`,
      nodeCount: scopeNodes.length,
      nodes: scopeNodes,
      content,
      used,
      total,
      usage: total ? used / total : null,
      noCapacity: activeNodes.length > 0 && !total,
      status,
      inactiveNodes: inactive,
      breakdown: shared ? null : breakdown,
    }
  })
}

const STATUS_RANK = { active: 0, partial: 1, inactive: 2, disabled: 3 }

export const SORTERS = {
  name: (r) => r.name,
  type: (r) => r.typeLabel,
  location: (r) => r.location,
  scope: (r) => r.scope,
  nodeCount: (r) => r.nodeCount,
  content: (r) => r.content.join(','),
  used: (r) => r.used,
  total: (r) => r.total,
  usage: (r) => r.usage,
  status: (r) => STATUS_RANK[r.status],
}

/** Stable sort; empty values (no capacity) always last, whatever the direction. */
export function sortRows(rows, key, dir = 'asc') {
  const get = SORTERS[key] ?? SORTERS.name
  const sign = dir === 'desc' ? -1 : 1
  return rows
    .map((r, i) => ({ r, i, v: get(r) }))
    .sort((a, b) => {
      const an = a.v == null
      const bn = b.v == null
      if (an || bn) return an === bn ? a.i - b.i : an ? 1 : -1
      const c = typeof a.v === 'number' && typeof b.v === 'number' ? a.v - b.v : String(a.v).localeCompare(String(b.v), undefined, { numeric: true })
      return c !== 0 ? c * sign : a.i - b.i
    })
    .map((x) => x.r)
}

/** `name` and `node` are exact; `q` is found in any of the texts. */
export function filterRows(rows, { q = '', type = '', scope = '', name = '', node = '' } = {}) {
  const needle = q.trim().toLowerCase()
  return rows.filter((r) => {
    if (name && r.name !== name) return false
    if (node && !r.nodes.includes(node)) return false
    if (type && r.type !== type) return false
    if (scope && r.scope !== scope) return false
    if (!needle) return true
    return [r.name, r.type, r.typeLabel, r.location, r.scope, r.status, ...r.content, ...r.nodes].some((s) => String(s).toLowerCase().includes(needle))
  })
}
