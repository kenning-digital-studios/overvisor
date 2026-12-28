// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01: the SDN tab of the Network page: zones and VNets, whether they work, and what is staged and not applied, from GET /network/sdn.
// Phase 2: with `sdn_config` on, an admin has a menu for the tab and for each zone, VNet and subnet; without it the page only reads, and one chip says why.
// Two tables; on a phone the same cells as one card per row.
import { useState } from 'react'
import { IS_LIVE, getSdn } from '../../data'
import { currentCluster } from '../../lib/cluster'
import { partWhy, plural } from '../../lib/firewall'
import { lockLeft, nodeEdit } from '../../lib/netforms'
import { blocks, useNetWatch } from '../../lib/netwatch'
import { Link, useOutletContext } from '../../lib/router'
import { mayWait, stagedNetworks, waiting } from '../../lib/sdn'
import { appliedElsewhere, editOf, passingWhy } from '../../lib/sdnforms'
import { useMe, writeGate } from '../../lib/session'
import { formatTimestamp } from '../../lib/time'
import { useMediaQuery } from '../../lib/useMediaQuery'
import { usePolling } from '../../lib/usePolling'
import { Chip, Empty, Freshness, NoData, Notice, NotRead, Section, Table, Unread, WithMenu, link, mono, td } from '../fw/parts'
import Menu from '../Menu'
import { btnNeutral, card, hairline, muted } from '../ui'
import { Alias, Opener, VNETS, ZONES } from './cells'
import SdnDialog from './SdnDialog'
import SdnPanel from './SdnPanel'

const KINDS = {
  zone: { label: 'Zones', head: 'Zone', columns: ZONES, first: (z, onOpen) => <Opener what="zone" name={z.zone} onOpen={onOpen} /> },
  vnet: { label: 'VNets', head: 'VNet', columns: VNETS, first: (v, onOpen) => <><Opener what="vnet" name={v.vnet} onOpen={onOpen} /><Alias v={v} /></> },
}
/** On a card the state comes before the settings. */
const cards = (columns) => [...columns.filter((c) => c.head === 'State' || c.head === 'Pending'), ...columns.filter((c) => c.head !== 'State' && c.head !== 'Pending')]

function Rows({ kind, rows, d, onOpen, wide, menu }) {
  const { label, head, columns } = KINDS[kind]
  const first = (o) => <WithMenu menu={menu?.(kind, o)}>{KINDS[kind].first(o, onOpen)}</WithMenu>
  const of = (o) => ({ 'data-testid': `sdn-${kind}`, 'data-name': o[kind], 'data-state': o.state ?? undefined })
  if (wide) {
    return (
      <Table label={label} testid={`sdn-${kind}s`} heads={[head, ...columns.map((c) => c.head)]}>
        {rows.map((o, k) => (
          <tr key={`${o[kind]}-${k}`} {...of(o)}>
            <th scope="row" className={`${td} text-left font-normal`}>{first(o, onOpen)}</th>
            {columns.map((c) => <td key={c.head} data-cell={c.head} className={td}>{c.cell(o, { d })}</td>)}
          </tr>
        ))}
      </Table>
    )
  }
  return (
    <div className="space-y-2" data-testid={`sdn-${kind}-cards`}>
      {rows.map((o, k) => (
        <article key={`${o[kind]}-${k}`} aria-label={`${head} ${o[kind]}`} className={`p-3 text-sm ${card}`} {...of(o)}>
          <h3 className="font-normal">{first(o, onOpen)}</h3>
          <dl className={`mt-2 divide-y border-t ${hairline} divide-slate-100 dark:divide-white/[0.06]`}>
            {cards(columns).filter((c) => !c.empty?.(o, { d })).map((c) => (
              <div key={c.head} className="grid grid-cols-[5.5rem_minmax(0,1fr)] gap-2 py-1.5"><dt className={`text-xs leading-5 ${muted}`}>{c.head}</dt><dd className="min-w-0" data-cell={c.head}>{c.cell(o, { d })}</dd></div>
            ))}
          </dl>
        </article>
      ))}
    </div>
  )
}

function Waiting({ d, onOpen, only, can }) {
  const { count, parts, unsure } = waiting(d)
  const { staged, unknown } = stagedNetworks(d)
  const status = count ? { tone: 'warn', label: `${plural(count, 'object')}, not applied` } : { tone: 'unknown', label: 'Not known whether something waits' }
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-sm" data-testid="sdn-waiting">
      <Chip status={status} wrap />
      {count > 0 && <span>{parts.join(', ')}{unsure && ', not all read'}</span>}
      {only && <span>Applied only from Proxmox.</span>}
      {(staged.length > 0 || unknown.length > 0) && (
        <span data-testid="sdn-staged-nodes">
          {staged.length > 0 && <>{only ? 'Applied with it' : 'Keeps an apply back'}: the staged network of {staged.map((n, i) => <span key={n}>{i ? ', ' : ''}<Link to={`/network/nodes?node=${n}`} className={`font-mono ${link}`}>{n}</Link></span>)}</>}
          {unknown.length > 0 && <>{staged.length ? '; not known: ' : 'Not known whether a network change is staged: '}<span className="font-mono">{unknown.join(', ')}</span></>}
        </span>
      )}
      {can && <button type="button" className={btnNeutral} data-testid="sdn-staged" onClick={() => onOpen({ staged: true })}>Staged changes</button>}
      <button type="button" className={btnNeutral} data-testid="sdn-dry-run" onClick={() => onOpen({ dry: true })}>Dry run</button>
    </div>
  )
}

/** What can be done with SDN as a whole. */
function TabMenu({ blocked, change, onOpen }) {
  const create = (kind, label) => ({ id: kind, label, testid: `sdn-new-${kind}`, reason: blocked, onSelect: () => change({ op: 'create', kind }) })
  return <Menu label="Actions" menuLabel="SDN: actions" testid="sdn-tab-menu" width="w-60" entries={[create('zone', 'New zone…'), create('vnet', 'New VNet…'), create('subnet', 'New subnet…'), { separator: true },
    { id: 'staged', label: 'Staged changes…', testid: 'sdn-do-staged', onSelect: () => onOpen({ staged: true }) }]} />
}
/** Edit and Delete of a zone, a VNet, or a subnet of the VNet `v`. */
function ObjectMenu({ kind, o, v, d, blocked, change }) {
  const { why, deleteWhy } = editOf(d, o, kind)
  const at = kind === 'subnet' ? { id: o.cidr, vnet: v.vnet } : { id: o[kind] }
  return <Menu label={`${{ zone: 'Zone', vnet: 'VNet', subnet: 'Subnet' }[kind]} ${at.id}: actions`} iconOnly testid="sdn-menu" width="w-60" entries={[
    { id: 'edit', label: 'Edit…', testid: 'sdn-do-edit', reason: blocked ?? why, onSelect: () => change({ op: 'change', kind, ...at }) }, { separator: true },
    { id: 'delete', label: 'Delete…', testid: 'sdn-do-delete', danger: true, reason: blocked ?? deleteWhy, onSelect: () => change({ op: 'delete', kind, ...at }) }]} />
}

export default function SdnTab() {
  const fleet = useOutletContext()
  const q = usePolling(getSdn, [currentCluster()], IS_LIVE ? 30_000 : null)
  const [what, setWhat] = useState(null)
  const [change, setChange] = useState(null) // the target of the open dialog
  const { me } = useMe()
  const blocked = blocks(useNetWatch())
  const wide = useMediaQuery('(min-width: 768px)')
  const d = q.data
  if (!d) return <NoData q={q} what="The SDN of this cluster" after="Nothing is known about it now." reading="Reading the SDN…" />
  const time = d.at ? formatTimestamp(d.at) : null
  const off = passingWhy(d) // the menus stay, as during an apply, and say it
  const edit = nodeEdit({ state: 'ok', edit: d.edit }, me ? writeGate(me) : { allowed: false, reason: null }, blocked ?? off)
  const only = appliedElsewhere(d)
  const menu = edit.can ? (kind, o, v) => <ObjectMenu {...{ kind, o, v, d, blocked: blocked ?? off }} change={setChange} /> : undefined
  const lock = lockLeft(d.edit)
  const none = d.zones?.length === 0 && d.vnets?.length === 0
  const part = (kind, rows, scope) => (rows === null ? <NotRead what={KINDS[kind].label} why={partWhy(d.errors, scope)} />
    : rows.length ? <Rows kind={kind} rows={rows} d={d} onOpen={setWhat} wide={wide} menu={menu} /> : <Empty testid={`sdn-no-${kind}`}>No SDN {KINDS[kind].label === 'Zones' ? 'zones' : 'VNets'}</Empty>)
  return (
    <div className="space-y-4" data-testid="sdn-tab">
      <Freshness q={q} time={time} />
      <Unread errors={d.errors} nameOf={(vmid) => fleet?.data?.guests?.find((g) => g.vmid === vmid)?.name} />
      {lock && (
        <Notice tone="warn" testid="sdn-lock" role="status">
          <p className="[overflow-wrap:anywhere]">{lock.text}</p>
          {lock.command && <p className="mt-1">On a node&apos;s console: <code className={`rounded bg-slate-900/[0.06] px-1.5 py-0.5 text-xs [overflow-wrap:anywhere] dark:bg-white/10 ${mono}`}>{lock.command}</code></p>}
        </Notice>
      )}
      {(edit.can || edit.why || mayWait(d)) && (
        <div className="flex flex-wrap items-start gap-x-4 gap-y-2">
          {edit.can && <TabMenu blocked={blocked ?? off} change={setChange} onOpen={setWhat} />}
          {edit.why && <span className="flex min-w-0 flex-wrap items-center gap-x-2 text-xs" data-testid="sdn-read-only"><Chip status={{ tone: 'none', label: 'Read only' }} /><span className="[overflow-wrap:anywhere]">{edit.why}</span></span>}
          {mayWait(d) && <Waiting d={d} onOpen={setWhat} only={only} can={edit.can} />}
        </div>
      )}
      {none ? <Empty testid="sdn-none">No SDN zones</Empty> : (
        <>
          <Section id="sdn-zone-list" title="Zones">{part('zone', d.zones, 'sdn.zones')}</Section>
          <Section id="sdn-vnet-list" title="VNets">{part('vnet', d.vnets, 'sdn.vnets')}</Section>
        </>
      )}
      {time && <p className={`text-xs ${muted}`} data-testid="sdn-asof">As read from Proxmox at {time}.</p>}
      <SdnPanel d={d} what={what} onOpen={setWhat} onClose={() => setWhat(null)} only={only} menu={menu} blocked={blocked} />
      {change && <SdnDialog target={change} d={d} blocked={blocked} onClose={() => setChange(null)} />}
    </div>
  )
}
