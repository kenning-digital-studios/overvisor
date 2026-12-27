// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01 §2: the Guests list in "All clusters" mode: every cluster's guests in one table with a Cluster column. The
// cluster being looked at comes from its loaded fleet; the others from one /cluster/resources read each
// (lib/clusterSearch.js). A cluster that cannot be read is named above the table; it never hides the others.
import { AlertTriangle } from 'lucide-react'
import { useMemo } from 'react'
import { Link } from 'react-router-dom'
import { cp } from '../../lib/cluster'
import { useOtherClusters } from '../../lib/clusterSearch'
import { useClusters } from '../../lib/clusters'
import { guestWord } from '../../lib/ct'
import { formatBytes, formatPct, splitTags } from '../../lib/format'
import { Chip } from '../NodeGuests'
import { StatusBadge, Tag, card, focusRing, hairline, input, muted } from '../ui'

/** @param {{ cid: string, fleet: any, q: string, onQuery: (q: string) => void }} props */
export default function AllGuests({ cid, fleet, q, onQuery }) {
  const { list } = useClusters()
  const others = useOtherClusters(true, cid)
  const here = list.find((c) => c.id === cid)
  const rows = useMemo(() => {
    const mine = (fleet?.guests ?? []).map((g) => ({ ...g, cluster: cid, clusterName: here?.name ?? cid }))
    const rest = others.byCluster.flatMap((c) => c.guests.map((g) => ({ ...g, cluster: c.cid, clusterName: c.name })))
    const needle = q.trim().toLowerCase()
    const order = list.map((c) => c.id)
    return [...mine, ...rest]
      .filter((g) => !needle || [g.name, String(g.vmid), g.clusterName, g.node, ...splitTags(g.tags)].some((t) => String(t ?? '').toLowerCase().includes(needle)))
      .sort((a, b) => order.indexOf(a.cluster) - order.indexOf(b.cluster) || a.vmid - b.vmid)
  }, [fleet, others.byCluster, q, cid, here?.name, list])
  return (
    <section aria-label="Guests of every cluster" className="space-y-3" data-testid="all-guests">
      <div className="flex flex-wrap items-center gap-2">
        <label className="sr-only" htmlFor="all-q">Filter guests of every cluster</label>
        <input id="all-q" type="search" value={q} onChange={(e) => onQuery(e.target.value)} placeholder="Filter by name, ID, tag, node or cluster" className={`w-72 ${input}`} />
        <span className={`text-sm ${muted}`} data-testid="all-guests-count">{rows.length} guests in {1 + others.byCluster.length} cluster{others.byCluster.length ? 's' : ''}{others.loading ? ' · loading the others…' : ''}</span>
      </div>
      {others.failed.length > 0 && (
        <p className="flex items-center gap-1.5 text-sm text-amber-800 dark:text-amber-300" data-testid="all-guests-failed">
          <AlertTriangle aria-hidden="true" className="h-4 w-4" />Not shown: {others.failed.map((f) => `${f.name} (${f.why})`).join(', ')}
        </p>
      )}
      <div className={`relative overflow-x-auto ${card}`}>
        <table className="w-full text-sm" data-testid="all-guests-table">
          <thead className={`border-b text-left text-xs uppercase tracking-wide ${hairline} ${muted}`}>
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">Cluster</th>
              <th scope="col" className="px-3 py-2 font-medium">Name</th>
              <th scope="col" className="px-3 py-2 font-medium">VMID</th>
              <th scope="col" className="px-3 py-2 font-medium">Status</th>
              <th scope="col" className="px-3 py-2 font-medium">Node</th>
              <th scope="col" className="px-3 py-2 font-medium">CPU</th>
              <th scope="col" className="px-3 py-2 font-medium">Memory</th>
              <th scope="col" className="px-3 py-2 font-medium">Tags</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((g) => (
              <tr key={`${g.cluster}:${g.vmid}`} data-cluster={g.cluster} data-vmid={g.vmid} className={`border-b last:border-0 ${hairline}`}>
                <td className="px-3 py-1.5"><Link to={`/c/${g.cluster}`} className={`rounded hover:underline ${focusRing}`}>{g.clusterName}</Link></td>
                <td className="px-3 py-1.5 font-medium"><Link to={cp(`/guests/${g.vmid}`, g.cluster)} className={`rounded hover:underline ${focusRing}`}>{g.name ?? `${guestWord(g.type)} ${g.vmid}`}</Link>{g.type === 'lxc' ? <> <Chip testid="chip-ct">CT</Chip></> : null}{g.template ? <span className={`ml-1.5 text-xs ${muted}`}>template</span> : null}</td>
                <td className="px-3 py-1.5 font-mono tabular-nums">{g.vmid}</td>
                <td className="px-3 py-1.5"><StatusBadge status={g.status} /></td>
                <td className="px-3 py-1.5 font-mono">{g.node}</td>
                <td className="px-3 py-1.5 font-mono tabular-nums">{g.status === 'running' && g.cpu != null ? formatPct(g.cpu) : '—'}</td>
                <td className="px-3 py-1.5 font-mono tabular-nums">{g.maxmem ? `${formatBytes(g.mem ?? 0)} / ${formatBytes(g.maxmem)}` : '—'}</td>
                <td className="px-3 py-1.5"><span className="flex flex-wrap gap-1">{splitTags(g.tags).map((t) => <Tag key={t}>{t}</Tag>)}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}
