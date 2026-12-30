// SPDX-License-Identifier: AGPL-3.0-or-later
// Import: what a file or an ESXi VM holds, as Proxmox describes it, and what stands in the way. Reading only.
import { CheckCircle2 } from 'lucide-react'
import { ops } from '../data'
import { formatBytes } from '../lib/format'
import { fmtMiB } from '../lib/hw'
import { cpuText, kindLabel, readDescription, rowName } from '../lib/imports'
import { OSTYPES } from '../lib/prov'
import { useAsync } from '../lib/useAsync'
import { Chip } from './NodeGuests'
import SidePanel from './SidePanel'
import { muted } from './ui'

/** One row for each problem: its chip, what is wrong and what helps. */
export function Problems({ problems }) {
  if (!problems.length) return <p className="flex items-center gap-2 text-sm" data-testid="import-problems-none"><CheckCircle2 aria-hidden="true" className="h-4 w-4 text-emerald-700 dark:text-emerald-400" />No problems found</p>
  return (
    <ul className="divide-y divide-slate-100 rounded-xl text-sm ring-1 ring-slate-200 dark:divide-white/[0.06] dark:ring-white/[0.08]" data-testid="import-problems">
      {problems.map((p, i) => (
        <li key={`${p.code}-${i}`} data-code={p.code} data-level={p.level} className="flex items-start gap-3 px-3 py-2">
          <span className="w-16 shrink-0"><Chip tone={p.level === 'stop' ? 'red' : 'amber'}>{p.level === 'stop' ? 'Blocked' : 'Warning'}</Chip></span>
          <span className="min-w-0 break-words">{p.text}{p.fix && <span className={`block ${muted}`}>{p.fix}</span>}</span>
        </li>
      ))}
    </ul>
  )
}

const th = 'px-3 py-1.5 font-medium'
const td = 'px-3 py-1.5 align-top'
function Table({ title, head, rows, testid }) {
  return (
    <section className="space-y-1.5">
      <h3 className="text-sm font-semibold">{title}</h3>
      <div className="overflow-hidden rounded-xl ring-1 ring-slate-200 dark:ring-white/[0.08]">
        <table className="w-full text-left text-sm" aria-label={title} data-testid={testid}>
          <thead className={`bg-slate-50 text-xs uppercase tracking-wide dark:bg-white/[0.03] ${muted}`}><tr>{head.map((h) => <th key={h} scope="col" className={th}>{h}</th>)}</tr></thead>
          <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
            {rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j} className={`${td} ${j === 1 ? 'break-all' : 'whitespace-nowrap'} font-mono text-[13px]`}>{c}</td>)}</tr>)}
            {!rows.length && <tr><td colSpan={head.length} className={`${td} ${muted}`}>None</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  )
}

const NOT_KNOWN = 'Not known'

/** @param {{ d: import('../lib/imports').Description }} props */
function Description({ d }) {
  const { vm } = d
  const facts = vm
    ? [['Name', vm.name || NOT_KNOWN], ['OS', OSTYPES.find((o) => o.id === vm.ostype)?.label ?? vm.ostype ?? NOT_KNOWN], ['CPU', cpuText(vm)], ['Memory', vm.memory ? fmtMiB(vm.memory) : NOT_KNOWN],
      ['Firmware', vm.bios === 'ovmf' ? 'UEFI' : 'BIOS']]
    : [['Format', d.format || NOT_KNOWN]]
  // the disk of a disk image is the image: its size is in the facts
  const size = d.size ?? (d.kind === 'disk' ? d.disks[0]?.size ?? null : null)
  return (
    <div className="space-y-5" data-testid="import-description">
      <Problems problems={d.problems} />
      <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-1 text-sm">
        {[['Kind', kindLabel(d.kind)], ...(d.host?.server ? [['Host', d.host.server]] : []), ...facts, ...(d.kind === 'esxi' && !size ? [] : [['Size', size ? formatBytes(size) : NOT_KNOWN]])].map(([k, v]) => (
          <div key={k} className="contents"><dt className={muted}>{k}</dt><dd className="break-words" data-fact={k}>{v}</dd></div>
        ))}
      </dl>
      {d.kind !== 'disk' && (
        <>
          <Table title="Disks" testid="import-disks" head={['Disk', 'File', 'Size']} rows={d.disks.map((x) => [x.key, x.file || '—', x.size ? formatBytes(x.size) : NOT_KNOWN])} />
          <Table title="Network" testid="import-nets" head={['Card', 'MAC address', 'Model']} rows={d.nets.map((x) => [x.key, x.mac ?? '—', x.model ?? NOT_KNOWN])} />
        </>
      )}
    </div>
  )
}

function Body({ node, storage, volid }) {
  const got = useAsync(async () => readDescription(await ops.importDescription(node, storage, volid)), [node, storage, volid])
  if (got.error) return <p role="alert" className="text-sm text-rose-800 dark:text-rose-300" data-testid="import-error">{String(got.error.message ?? got.error)}</p>
  return got.data ? <Description d={got.data} /> : <p role="status" className={`text-sm ${muted}`}>Loading…</p>
}

/** `row`: the row of the list, or null while the panel is closed (it stays mounted, so that focus goes back to the row's button). */
export default function ImportDetails({ node, storage, row, onClose }) {
  return (
    <SidePanel open={!!row} title={row ? rowName(row) : ''} subtitle={`${storage} on ${node}`} onClose={onClose} testid="import-details">
      {row && <Body node={node} storage={storage} volid={row.volid} />}
    </SidePanel>
  )
}
