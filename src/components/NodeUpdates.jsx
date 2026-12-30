// SPDX-License-Identifier: AGPL-3.0-or-later
// Nodes, Updates: what waits on every node, read only. A table; below 768 px one card per node. An offline node has dashes: nothing is known about it now.
import { ChevronDown, ChevronRight } from 'lucide-react'
import { Fragment, useId, useState } from 'react'
import { IS_LIVE, getNodeUpdates } from '../data'
import { currentCluster } from '../lib/cluster'
import { formatTimestamp } from '../lib/time'
import { updateRows } from '../lib/updates'
import { useMediaQuery } from '../lib/useMediaQuery'
import { usePolling } from '../lib/usePolling'
import { Chip, Freshness, NoData, NodeLink, Table, dash, mono, td } from './fw/parts'
import { MaintenanceBadge, StatusBadge, card, focusRing, muted } from './ui'

const POLL_MS = 60_000
const line = 'flex flex-wrap items-center gap-x-2 gap-y-1'

const State = ({ r }) => (
  <span className={line}>
    <StatusBadge status={r.online ? 'running' : 'stopped'} label={r.online ? 'Online' : 'Offline'} />
    {r.maintenance && <MaintenanceBadge />}
    {r.maintenance === null && <span className="text-xs">Maintenance not known</span>}
  </span>
)
const Pve = ({ r }) => <span className={line}>{r.pve ? <span className={mono}>{r.pve}</span> : <Chip status={{ tone: 'unknown', label: 'Not known' }} />}{r.mixed && <Chip status={{ tone: 'warn', label: 'Mixed' }} />}</span>
const Kernel = ({ r: { kernel: k } }) => (
  <span className={line}>
    {k.running && <span className={mono}>{k.running}</span>}
    {k.chip && <Chip status={k.chip} />}
    {k.note && <span className={k.chip ? mono : muted}>{k.note}</span>}
  </span>
)
const Refreshed = ({ r: { refreshed: f } }) => <span className={line}>{f.chip && <Chip status={f.chip} />}{f.age && <span>{f.age}</span>}</span>

function Updates({ r: { node, updates: u }, open, onToggle, id }) {
  if (u.chip) return <span className={line}><Chip status={u.chip} /><span className="text-xs">{u.why}</span></span>
  if (!u.count) return u.label
  const Icon = open ? ChevronDown : ChevronRight
  return (
    <button type="button" aria-expanded={open} aria-controls={open ? id : undefined} aria-label={`${u.count} ${u.count === 1 ? 'update' : 'updates'} on ${node}`} onClick={onToggle}
      data-testid="updates-toggle" className={`inline-flex items-center gap-1 rounded font-medium text-cobalt underline-offset-2 hover:underline dark:text-cobalt-soft ${focusRing}`}>
      <Icon aria-hidden="true" className="h-4 w-4" /><span className={mono}>{u.count}</span>
    </button>
  )
}

function Packages({ node, u, id }) {
  const cell = 'py-1 pr-3 align-top'
  const long = `${cell} font-mono [overflow-wrap:anywhere]`
  return (
    <div id={id} role="region" aria-label={`Updates on ${node}`} tabIndex={0} data-scroll-region="y" data-testid="updates-packages" className={`max-h-80 overflow-y-auto rounded ${focusRing}`}>
      <table className="w-full text-left text-xs">
        <thead className={muted}><tr>{['Package', 'Installed', 'New', 'Origin'].map((h) => <th key={h} scope="col" className="py-1 pr-3 font-medium">{h}</th>)}</tr></thead>
        <tbody>
          {u.packages.map((p, i) => (
            <tr key={i}><td className={long}>{p.Package}</td><td className={long}>{p.OldVersion ?? dash}</td><td className={long}>{p.Version ?? dash}</td><td className={`${cell} whitespace-nowrap`}>{p.Origin ?? dash}</td></tr>
          ))}
        </tbody>
      </table>
      {u.packages.length < u.count && <p className="py-1 text-xs">{u.packages.length} of {u.count} shown</p>}
    </div>
  )
}

const COLUMNS = [['Node', ({ r }) => <NodeLink node={r.node} />], ['State', State], ['Proxmox VE', Pve], ['Updates', Updates], ['Kernel', Kernel], ['List refreshed', Refreshed]]
const needsRead = (i) => i > 1

function Row({ r, wide, open, onToggle }) {
  const id = useId()
  const cells = COLUMNS.map(([head, Cell], i) => [head, needsRead(i) && !r.online ? dash : <Cell r={r} open={open} onToggle={onToggle} id={id} />])
  const packages = open && r.updates?.count > 0 && <Packages node={r.node} u={r.updates} id={id} />
  if (!wide) {
    return (
      <li className={`px-3 py-2 text-sm ${card}`} data-testid="updates-row" data-node={r.node}>
        <div className={`${line} justify-between`} data-cell="Node">{cells[0][1]}<span data-cell="State">{cells[1][1]}</span></div>
        <dl className="mt-1">
          {cells.slice(2).map(([head, c]) => <div key={head} className="grid grid-cols-[7rem_minmax(0,1fr)] gap-2 py-1"><dt className={`text-xs leading-5 ${muted}`}>{head}</dt><dd data-cell={head}>{c}</dd></div>)}
        </dl>
        {packages}
      </li>
    )
  }
  return (
    <Fragment>
      <tr data-testid="updates-row" data-node={r.node}>{cells.map(([head, c]) => <td key={head} className={td} data-cell={head}>{c}</td>)}</tr>
      {packages && <tr><td colSpan={COLUMNS.length} className="px-3 pb-2">{packages}</td></tr>}
    </Fragment>
  )
}

export default function NodeUpdates() {
  const q = usePolling(getNodeUpdates, [currentCluster()], IS_LIVE ? POLL_MS : null)
  const [open, setOpen] = useState(() => new Set())
  const wide = useMediaQuery('(min-width: 768px)')
  const d = q.data
  if (!d) return <NoData q={q} what="The updates of the nodes" after="" reading="Loading…" />
  const toggle = (node) => setOpen((s) => { const t = new Set(s); if (!t.delete(node)) t.add(node); return t })
  // The example data are as old as they are; a live answer ages also while no new one comes.
  const rows = updateRows(d, IS_LIVE ? Date.now() / 1000 : d.at)
    .map((r) => <Row key={r.node} r={r} wide={wide} open={open.has(r.node)} onToggle={() => toggle(r.node)} />)
  return (
    <div className="space-y-3" data-testid="node-updates-view">
      <Freshness q={q} time={d.at ? formatTimestamp(d.at) : null} />
      {wide ? <Table label="Node updates" heads={COLUMNS.map(([h]) => h)} testid="updates-table">{rows}</Table> : <ul className="space-y-2" aria-label="Node updates">{rows}</ul>}
    </div>
  )
}
