// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-04: every guest on a node, with its HA facts (a VM list, not an HA list; compact; no tooltips,
// no explanatory text). Rows from GET /nodes/{node}/maintenance (api/app/nodes.py plan_maintenance). Sorted by name;
// a header click sorts by that column (again: reverses). Templates come last.
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react'
import { useState } from 'react'
import { Link } from '../lib/router'
import { formatBytes, formatPct } from '../lib/format'
import { formatUptimeShort } from '../lib/guests'
import { affinityText, haTone, nodeRuleText, onMaintenanceText, requestedDiffers, sortRows } from '../lib/nodeGuests'
import { StatusBadge, ease, focusRing, muted } from './ui'

const TONES = {
  green: 'bg-emerald-50 text-emerald-800 ring-emerald-600/25 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/30',
  amber: 'bg-amber-50 text-amber-900 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30',
  red: 'bg-rose-50 text-rose-800 ring-rose-600/25 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30',
  neutral: 'bg-slate-100 text-slate-700 ring-slate-300 dark:bg-white/5 dark:text-slate-300 dark:ring-white/15',
}

export function Chip({ tone = 'neutral', children, testid }) {
  return <span data-testid={testid} className={`inline-flex items-center whitespace-nowrap rounded-md px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset ${TONES[tone]}`}>{children}</span>
}

const COLUMNS = [
  { id: 'name', label: 'Name' },
  { id: 'vmid', label: 'VMID', right: true },
  { id: 'status', label: 'Power state' },
  { id: 'cpu', label: 'CPU', right: true },
  { id: 'mem', label: 'Memory', right: true },
  { id: 'uptime', label: 'Uptime', right: true },
  { id: 'ha', label: 'HA' },
  { id: 'tier', label: 'Tier' },
  { id: 'rule', label: 'Node rule' },
  { id: 'affinity', label: 'Affinity' },
  { id: 'maint', label: 'On maintenance' },
]

function SortTh({ col, sort, onSort }) {
  const active = sort.key === col.id
  const Icon = active ? (sort.dir === 'asc' ? ArrowUp : ArrowDown) : ArrowUpDown
  return (
    <th scope="col" data-col={col.id} aria-sort={active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none'}
      className={`whitespace-nowrap py-1 pr-3 font-medium ${col.right ? 'text-right' : 'text-left'}`}>
      <button type="button" onClick={() => onSort(col.id)}
        className={`inline-flex items-center gap-1 rounded uppercase ${ease} hover:text-ink dark:hover:text-white ${active ? 'text-ink dark:text-white' : ''} ${focusRing}`}>
        {col.label}
        <Icon aria-hidden="true" className={`h-3 w-3 ${active ? '' : 'opacity-50'}`} />
      </button>
    </th>
  )
}

const dash = <span className={muted}>—</span>

/** "a · b · c" with each part kept on one line: lines break only between parts. */
const Parts = ({ text }) => text.split(' · ').map((p, i) => <span key={i}>{i > 0 && ' · '}<span className="whitespace-nowrap">{p}</span></span>)

export default function NodeGuests({ rows }) {
  const [sort, setSort] = useState({ key: 'name', dir: 'asc' })
  const onSort = (key) => setSort((s) => ({ key, dir: s.key === key && s.dir === 'asc' ? 'desc' : 'asc' }))
  const list = sortRows(rows ?? [], sort.key, sort.dir)
  if (!list.length) return <p className={`text-sm ${muted}`}>No guests on this node.</p>
  return (
    <div className="overflow-x-auto" data-scroll-region="x">
      <table className="w-full text-left text-sm" data-testid="node-guests">
        <thead className={`text-xs ${muted}`}><tr>{COLUMNS.map((c) => <SortTh key={c.id} col={c} sort={sort} onSort={onSort} />)}</tr></thead>
        <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
          {list.map((g) => {
            const on = g.status === 'running'
            return (
              <tr key={g.vmid} data-testid="guest-row" data-vmid={g.vmid} className={`align-top ${ease} hover:bg-slate-50 dark:hover:bg-white/[0.03]`}>
                <td className="whitespace-nowrap py-1.5 pr-3">
                  <Link to={`/guests/${g.vmid}`} className={`rounded font-medium hover:underline ${focusRing}`}>{g.name ?? g.vmid}</Link>
                  {g.type === 'lxc' && <> <Chip testid="chip-ct">CT</Chip></>}
                  {g.template && <> <Chip testid="chip-template">Template</Chip></>}
                </td>
                <td className="pr-3 text-right font-mono tabular-nums">{g.vmid}</td>
                <td className="whitespace-nowrap pr-3" data-cell="status">
                  {g.template ? dash : <StatusBadge status={g.status} />}
                  {g.lock && <> <Chip tone="amber">{g.lock}</Chip></>}
                </td>
                <td className="whitespace-nowrap pr-3 text-right font-mono tabular-nums">{on ? formatPct(g.cpu) : dash}</td>
                <td className="whitespace-nowrap pr-3 text-right font-mono tabular-nums">{g.template ? dash : `${on ? formatBytes(g.mem) : '—'} / ${formatBytes(g.maxmem)}`}</td>
                <td className="whitespace-nowrap pr-3 text-right font-mono tabular-nums">{on ? formatUptimeShort(g.uptime) ?? '—' : dash}</td>
                <td className="whitespace-nowrap pr-3" data-cell="ha">
                  {g.template ? dash : !g.ha ? <Chip tone="amber" testid="chip-not-ha">Not HA-managed</Chip> : (
                    <>
                      <Chip tone={haTone(g.ha.state)} testid="chip-ha-state">{g.ha.state ?? 'unknown'}</Chip>
                      {requestedDiffers(g.ha) && <span className={`ml-1 text-xs ${muted}`}>requested {g.ha.request_state}</span>}
                    </>
                  )}
                </td>
                <td className="whitespace-nowrap pr-3" data-cell="tier">
                  {g.tier ? <>{g.tier.tier}{!g.tier.tagged && <> <Chip testid="chip-untagged">untagged</Chip></>}</> : dash}
                </td>
                <td className="min-w-[11rem] pr-3" data-cell="rule">
                  {g.node_rules?.length ? g.node_rules.map((r) => (
                    <div key={r.rule}><Parts text={nodeRuleText(r)} />{r.dropped && <> <Chip tone="red">dropped by Proxmox</Chip></>}</div>
                  )) : dash}
                </td>
                <td className="min-w-[11rem] pr-3" data-cell="affinity">
                  {g.affinity?.length ? g.affinity.map((a) => (
                    <div key={a.rule}><span className="whitespace-nowrap">{affinityText(a)}</span> <span className={muted}>· <span className="whitespace-nowrap">{a.rule}</span></span>{a.dropped && <> <Chip tone="red">dropped by Proxmox</Chip></>}</div>
                  )) : dash}
                </td>
                <td className={`min-w-[10rem] ${g.on_maintenance?.kind === 'no_target' ? 'font-medium text-rose-700 dark:text-rose-300' : ''}`} data-cell="maint">
                  {g.template ? dash : onMaintenanceText(g.on_maintenance, g)}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
