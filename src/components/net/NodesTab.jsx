// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01: the Nodes tab of the Network page: every interface of every node, its state, what it carries and what is staged, from GET /network.
// Phase 2: with `node_config` on, an admin has a menu at each node and each interface; without it the page only reads, and the node says why.
// A table; on a phone the same cells as one card per interface.
import { useState } from 'react'
import { IS_LIVE, getNetwork } from '../../data'
import { currentCluster } from '../../lib/cluster'
import { plural } from '../../lib/firewall'
import { editOf, nodeEdit } from '../../lib/netforms'
import { blocks, useNetWatch } from '../../lib/netwatch'
import { carryOptions, filterNodes, nodeStatus, pendingStatus } from '../../lib/network'
import { useOutletContext, useSearchParams } from '../../lib/router'
import { useMe, writeGate } from '../../lib/session'
import { formatTimestamp } from '../../lib/time'
import { useMediaQuery } from '../../lib/useMediaQuery'
import { usePolling } from '../../lib/usePolling'
import { Chip, Empty, Freshness, NoData, NodeLink, Status, Table, Unread, td } from '../fw/parts'
import Menu from '../Menu'
import { card, hairline, input, muted } from '../ui'
import ChangeDialog from './ChangeDialog'
import { COLUMNS, Name, PendingButton } from './cells'
import NetPanel from './NetPanel'

const NOT_READ = 'routes, post-up lines, interfaces from other files, cards passed to guests, further iSCSI portals, Ceph\'s own networks, multicast, services outside Proxmox. Up and down are as Proxmox last read the node\'s network file.'
const WIDTH = { Address: 'min-w-[9rem]', Members: 'min-w-[7rem]', VLAN: 'min-w-[8rem]', MTU: 'min-w-[6.5rem]', Carries: 'min-w-[16.5rem]', Staged: 'min-w-[10rem]' }

function NodeHead({ n, onOpen, ctx }) {
  const state = nodeStatus(n)
  const pending = pendingStatus(n.pending)
  return (
    <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
      {ctx.nodeMenu}
      <span className="min-w-0 text-sm font-semibold normal-case [overflow-wrap:anywhere]"><NodeLink node={n.node} /></span>
      {state && <span className="font-normal"><Status status={state} /></span>}
      {pending && <PendingButton node={n.node} status={pending} onOpen={onOpen} />}
      {pending?.why.map((w) => <span key={w} className="text-xs font-normal">{w}</span>)}
      {ctx.readOnly && <span className="flex min-w-0 flex-wrap items-center gap-x-2 text-xs font-normal" data-testid="net-read-only"><Chip status={{ tone: 'none', label: 'Read only' }} /><span className="[overflow-wrap:anywhere]">{ctx.readOnly}</span></span>}
      {n.state === 'ok' && !n.interfaces.length && <span className={`text-sm font-normal ${muted}`}>No interfaces</span>}
    </span>
  )
}

/** What the cells of a node's rows need; `write`: { gate, blocked, change }, for the menus. */
function context(n, onOpen, all, { gate, blocked, change }) {
  const edit = nodeEdit(n, gate, blocked)
  const ctx = { node: n, onOpen, by: new Map((all.find((x) => x.node === n.node) ?? n).interfaces.map((i) => [i.iface, i])), readOnly: edit.why }
  if (!edit.can) return ctx
  const create = (type, label) => ({ id: type, label, testid: `net-new-${type}`, reason: blocked, onSelect: () => change({ node: n.node, op: 'create', type }) })
  return {
    ...ctx,
    nodeMenu: <Menu label={`${n.node}: actions`} iconOnly testid="net-node-menu" width="w-60" entries={[create('vlan', 'Create Linux VLAN…'), create('bridge', 'Create Linux bridge…'), create('bond', 'Create Linux bond…'), { separator: true },
      { id: 'staged', label: 'Staged changes…', testid: 'net-do-staged', onSelect: () => onOpen({ node: n.node }) }]} />,
    menu(i) {
      const { why, deleteWhy } = editOf(i)
      const go = (op) => () => change({ node: n.node, op, type: i.type, iface: i.iface })
      return <Menu label={`${i.iface} on ${n.node}: actions`} iconOnly testid="net-menu" width="w-60" entries={[{ id: 'edit', label: 'Edit…', testid: 'net-do-edit', reason: blocked ?? why, onSelect: go('change') }, { separator: true },
        { id: 'delete', label: 'Delete…', testid: 'net-do-delete', danger: true, reason: blocked ?? deleteWhy, onSelect: go('delete') }]} />
    },
  }
}

function Rows({ nodes, all, onOpen, write }) {
  return (
    <Table label="Interfaces" testid="net-table" heads={['Interface', ...COLUMNS.map((c) => c.head)]}>
      {nodes.flatMap((n) => {
        const ctx = context(n, onOpen, all, write)
        return [
          <tr key={n.node} data-testid="net-node" data-node={n.node} data-state={n.state} className="bg-slate-50 dark:bg-white/[0.03]">
            <th scope="colgroup" colSpan={COLUMNS.length + 1} className="px-3 py-1.5 text-left"><NodeHead n={n} onOpen={onOpen} ctx={ctx} /></th>
          </tr>,
          ...n.interfaces.map((i) => (
            <tr key={`${n.node}/${i.iface}`} data-testid="net-iface" data-node={n.node} data-iface={i.iface} data-staged={i.staged ?? undefined}>
              <th scope="row" className={`${td} text-left font-normal`}><Name i={i} ctx={ctx} /></th>
              {COLUMNS.map((c) => <td key={c.head} data-cell={c.head} className={td}><div className={WIDTH[c.head]}>{c.cell(i, ctx)}</div></td>)}
            </tr>
          )),
        ]
      })}
      <tr data-testid="net-not-read">
        <th scope="row" colSpan={2} className={`${td} text-left font-normal`}>Every node</th>
        <td colSpan={COLUMNS.length - 1} className={td}><NotRead /></td>
      </tr>
    </Table>
  )
}
const NotRead = () => <span className="flex flex-wrap items-center gap-2"><Chip status={{ tone: 'unknown', label: 'Unknown' }} /><span>{NOT_READ}</span></span>

function Cards({ nodes, all, onOpen, write }) {
  return (
    <div className="space-y-4" data-testid="net-cards">
      {nodes.map((n) => {
        const ctx = context(n, onOpen, all, write)
        return (
          <section key={n.node} aria-label={n.node} className="space-y-2" data-testid="net-node" data-node={n.node} data-state={n.state}>
            <h2><NodeHead n={n} onOpen={onOpen} ctx={ctx} /></h2>
            {n.interfaces.map((i) => (
              <article key={i.iface} aria-label={`${i.iface} on ${n.node}`} className={`p-3 text-sm ${card}`} data-testid="net-iface" data-node={n.node} data-iface={i.iface} data-staged={i.staged ?? undefined}>
                <h3 className="font-normal"><Name i={i} ctx={ctx} /></h3>
                <dl className={`mt-2 divide-y border-t ${hairline} divide-slate-100 dark:divide-white/[0.06]`}>
                  {ORDER.filter((c) => !c.empty?.(i)).map((c) => (
                    <div key={c.head} className="grid grid-cols-[4.5rem_minmax(0,1fr)] gap-2 py-1.5"><dt className={`text-xs leading-5 ${muted}`}>{c.head}</dt><dd className="min-w-0" data-cell={c.head}>{c.cell(i, ctx)}</dd></div>
                  ))}
                </dl>
              </article>
            ))}
          </section>
        )
      })}
      <div className={`p-3 text-sm ${card}`} data-testid="net-not-read"><NotRead /></div>
    </div>
  )
}
/** On a card, what it carries and what is staged come before the settings. */
const FIRST = ['State', 'Carries', 'Staged']
const ORDER = [...FIRST.map((h) => COLUMNS.find((c) => c.head === h)), ...COLUMNS.filter((c) => !FIRST.includes(c.head))]

export default function NodesTab() {
  const fleet = useOutletContext()
  const q = usePolling(getNetwork, [currentCluster()], IS_LIVE ? 30_000 : null)
  const [params, setParams] = useSearchParams()
  const [what, setWhat] = useState(null)
  const [change, setChange] = useState(null) // the target of the open dialog
  const { me } = useMe()
  const gate = me ? writeGate(me) : { allowed: false, reason: null }
  const blocked = blocks(useNetWatch())
  const wide = useMediaQuery('(min-width: 768px)')
  const d = q.data
  if (!d) return <NoData q={q} what="The network of the nodes" after="Nothing is known about it now." reading="Reading the network of the nodes…" />
  const time = d.at ? formatTimestamp(d.at) : null
  const node = params.get('node') ?? ''
  const carries = params.get('carries') ?? ''
  const set = (k, v) => setParams((p) => { v ? p.set(k, v) : p.delete(k); return p }, { replace: true })
  const shown = filterNodes(d.nodes, { node, carries })
  const count = (list) => list.reduce((s, n) => s + n.interfaces.length, 0)
  const kinds = carryOptions(d.nodes)
  const View = wide ? Rows : Cards
  return (
    <div className="space-y-3" data-testid="net-tab">
      <Freshness q={q} time={time} />
      <Unread errors={d.errors ?? []} nameOf={(vmid) => fleet?.data?.guests?.find((g) => g.vmid === vmid)?.name} />
      <div className="flex flex-wrap items-center gap-2" role="toolbar" aria-label="Filters">
        <label className="sr-only" htmlFor="net-node">Node</label>
        <select id="net-node" value={node} onChange={(e) => set('node', e.target.value)} className={`max-w-full ${input}`}>
          <option value="">All nodes</option>
          {[...new Set([...d.nodes.map((n) => n.node), ...(node ? [node] : [])])].map((n) => <option key={n} value={n}>{n}</option>)}
        </select>
        <label className="sr-only" htmlFor="net-carries">Carries</label>
        <select id="net-carries" value={carries} onChange={(e) => set('carries', e.target.value)} className={input}>
          <option value="">Carries anything</option>
          {kinds.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          {carries && !kinds.some((o) => o.value === carries) && <option value={carries}>{carries}</option>}
        </select>
        <span className={`text-sm ${muted}`} role="status" data-testid="net-count">{count(shown) === count(d.nodes) ? plural(count(d.nodes), 'interface') : `${count(shown)} of ${plural(count(d.nodes), 'interface')}`}</span>
      </div>
      {shown.length ? <View nodes={shown} all={d.nodes} onOpen={setWhat} write={{ gate, blocked, change: setChange }} />
        : <Empty testid="net-none">{node && !d.nodes.some((n) => n.node === node) ? `This cluster has no node ${node}.` : d.nodes.length ? 'No interface matches.' : 'This cluster has no nodes.'}</Empty>}
      {time && <p className={`text-xs ${muted}`} data-testid="net-asof">As read from Proxmox at {time}.</p>}
      <NetPanel nodes={d.nodes} what={what} onOpen={setWhat} onClose={() => setWhat(null)} can={(n) => nodeEdit(n, gate, blocked).can} blocked={blocked} />
      {change && <ChangeDialog target={change} n={d.nodes.find((n) => n.node === change.node)} blocked={blocked} onClose={() => setChange(null)} />}
    </div>
  )
}
