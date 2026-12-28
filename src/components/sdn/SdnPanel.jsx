// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01: the side panel of Network, SDN: a zone or a VNet with every setting, running beside staged, or the dry run of one node; and phase 2, for somebody who may change
// SDN: a menu at each subnet, and what is staged with its two ways out (SdnStaged.jsx). The dry run is read when a node is chosen, never by itself.
import { useState } from 'react'
import { getSdnDryRun } from '../../data'
import { currentCluster } from '../../lib/cluster'
import { asItem, fieldLabel, guestsUnsure, noDifference, setFields, stagedNetworks, vnetStatus, waitingStatus, zoneStatus } from '../../lib/sdn'
import { useAsync } from '../../lib/useAsync'
import { Link } from '../../lib/router'
import { Chip, NoData, NodeLink, Status, WithMenu, link, mono } from '../fw/parts'
import { Value } from '../net/cells'
import { Diff } from '../net/parts'
import SidePanel from '../SidePanel'
import { btnNeutral, muted } from '../ui'
import { Cidr, GuestName, Opener, Unknown } from './cells'
import SdnStaged from './SdnStaged'

const H = ({ children }) => <h3 className="text-sm font-semibold">{children}</h3>
const Part = ({ title, testid, children }) => <section className="space-y-1" aria-label={title} data-testid={testid}><H>{title}</H>{children}</section>
const Fact = ({ label, children }) => <div className="grid grid-cols-[9rem_minmax(0,1fr)] gap-2 py-1.5"><dt className={muted}>{label}</dt><dd className="min-w-0 break-words">{children}</dd></div>
const facts = 'divide-y divide-slate-100 dark:divide-white/[0.06]'
const Settings = ({ o, kind }) => setFields(o, kind).map((f) => <Fact key={f} label={fieldLabel(kind, f)}><Value i={asItem(o, kind)} field={f} /></Fact>)
const Pending = ({ o, kind }) => {
  const s = waitingStatus(o, kind)
  return s && <div data-testid="sdn-panel-pending"><Status status={s} wrap /></div>
}
const None = ({ children = 'None' }) => <p className={muted}>{children}</p>

const NODE = { ok: { tone: 'good', label: 'OK' }, error: { tone: 'bad', label: 'Error' }, offline: { tone: 'bad', label: 'Offline' }, unknown: { tone: 'unknown', label: 'Unknown' } }

function Zone({ z, d, onOpen }) {
  const vnets = d.vnets?.filter((v) => v.running?.zone === z.zone || v.pending?.zone === z.zone)
  return (
    <div className="space-y-4 text-sm">
      <Pending o={z} kind="zone" />
      <Part title="Settings"><dl className={facts}><Fact label="Type"><Value i={asItem(z, 'zone')} field="type" /></Fact><Fact label="State"><Status status={zoneStatus(z)} wrap /></Fact><Settings o={z} kind="zone" /></dl></Part>
      <Part title="On the nodes" testid="sdn-panel-nodes">
        {z.nodes.length ? (
          <ul className={facts}>{z.nodes.map((n) => <li key={n.node} className="flex flex-wrap items-center gap-2 py-1.5"><NodeLink node={n.node} /><Chip status={NODE[n.state]} />{n.reason && <span className="min-w-0 break-words">{n.reason}</span>}</li>)}</ul>
        ) : <None>Not running</None>}
      </Part>
      <Part title="VNets" testid="sdn-panel-vnets">
        {!vnets ? <Unknown /> : vnets.length ? <ul className={facts}>{vnets.map((v) => <li key={v.vnet} className="flex flex-wrap items-center gap-2 py-1.5"><Opener what="vnet" name={v.vnet} onOpen={onOpen} /><Pending o={v} kind="vnet" /></li>)}</ul> : <None />}
      </Part>
    </div>
  )
}

function VNet({ v, d, menu }) {
  return (
    <div className="space-y-4 text-sm">
      <Pending o={v} kind="vnet" />
      <Part title="Settings"><dl className={facts}><Fact label="State"><Status status={vnetStatus(v, d.zones)} wrap /></Fact><Settings o={v} kind="vnet" /></dl></Part>
      <Part title="Subnets" testid="sdn-panel-subnets">
        {!v.subnets ? <Unknown /> : v.subnets.length ? v.subnets.map((s, k) => (
          <article key={k} className="border-t border-slate-200 py-2 first:border-t-0 dark:border-white/[0.08]" aria-label={`Subnet ${s.cidr}`} data-testid="sdn-subnet">
            <div className="flex flex-wrap items-start gap-2"><h4 className="font-medium"><WithMenu menu={menu?.('subnet', s, v)}><Cidr s={s} /></WithMenu></h4><Pending o={s} kind="subnet" /></div>
            <dl><Settings o={s} kind="subnet" /></dl>
          </article>
        )) : <None />}
      </Part>
      <Part title="Guests" testid="sdn-panel-guests">
        {!v.guests ? <Unknown /> : (
          <>
            {v.guests.length > 0 && <ul className={facts}>{v.guests.map((g) => (
              <li key={g.vmid} className="flex flex-wrap items-center gap-x-2 py-1.5"><GuestName g={g} /><span className={`text-xs ${muted}`}>{g.type === 'lxc' ? 'CT' : 'VM'} <span className={mono}>{g.vmid}</span> · <span className={mono}>{g.node}</span> · {g.status ?? 'unknown'}</span></li>
            ))}</ul>}
            {guestsUnsure(d) ? <None>Not all guests read</None> : !v.guests.length && <None />}
          </>
        )}
      </Part>
    </div>
  )
}

function Side({ title, id, text, hidden, none, node }) {
  return <Part title={title} testid={`sdn-dry-${id}`}>{noDifference(text) ? <p>{none}</p> : <Diff p={{ text, hidden }} label={`Staged change of ${node}, ${title}, as Proxmox writes it`} />}</Part>
}
/** Proxmox's dry run does not have the node's own staged network, which an apply puts in force too; Overvisor sends none as long as there is one. */
function StagedNetwork({ node, d, only }) {
  const { staged, unknown } = stagedNetworks(d)
  if (staged.includes(node)) return <p data-testid="sdn-dry-staged">{only ? 'Applied with it' : 'Keeps an apply back'}: <Link to={`/network/nodes?node=${node}`} className={link}>its staged network</Link></p>
  return unknown.includes(node) ? <p data-testid="sdn-dry-staged">Not known whether a network change is staged</p> : null
}
function DryRun({ node }) {
  const q = useAsync(() => getSdnDryRun(node), [node, currentCluster()])
  if (!q.data) return <NoData q={q} what={`The dry run of ${node}`} after="" reading="Reading…" />
  return (
    <div className="space-y-4" data-testid="sdn-dry" data-node={node}>
      <Side title="Interfaces" id="interfaces" text={q.data.interfaces} hidden={q.data.hidden.interfaces} none="No difference in interfaces.d/sdn." node={node} />
      <Side title="FRR, not only from this change" id="frr" text={q.data.frr} hidden={q.data.hidden.frr} none="No difference." node={node} />
    </div>
  )
}
function DryRuns({ d, only }) {
  const [node, setNode] = useState(null)
  return (
    <div className="space-y-4 text-sm">
      {only && <p>Applied only from Proxmox.</p>}
      <div role="toolbar" aria-label="Node" className="flex flex-wrap gap-2">
        {d.nodes.map((n) => (
          <button key={n.node} type="button" aria-pressed={node === n.node} disabled={!n.online} onClick={() => setNode(n.node)} data-testid="sdn-dry-node"
            className={`${btnNeutral} font-mono disabled:cursor-not-allowed disabled:opacity-60 aria-pressed:bg-cobalt aria-pressed:text-white aria-pressed:ring-cobalt dark:aria-pressed:bg-cobalt dark:aria-pressed:text-white`}>{n.node}{!n.online && <span className="font-sans"> offline</span>}</button>
        ))}
      </div>
      {node && <StagedNetwork node={node} d={d} only={only} />}
      {node && <DryRun key={node} node={node} />}
    </div>
  )
}

/** @param {{ d: any, what: { zone?: string, vnet?: string, dry?: true, staged?: true }|null, onOpen: (what: any) => void, onClose: () => void, only: boolean, menu?: (kind: string, o: any, v?: any) => any, blocked: string|null }} p
 *   only: nobody can apply it here; menu: of a subnet, for somebody who may change it; blocked: why nothing can be sent now */
export default function SdnPanel({ d, what, onOpen, onClose, only, menu, blocked }) {
  const name = what?.zone ?? what?.vnet
  const o = what?.zone ? d.zones?.find((z) => z.zone === name) : what?.vnet ? d.vnets?.find((v) => v.vnet === name) : null
  return (
    <SidePanel open={!!what} testid="sdn-panel" onClose={onClose} title={what?.dry ? 'Dry run' : what?.staged ? 'Staged changes' : name ?? ''} subtitle={what?.zone ? 'Zone' : what?.vnet ? 'VNet' : what?.staged ? 'SDN' : 'What an apply would change'}>
      {!what ? null : what.staged ? <SdnStaged d={d} blocked={blocked} /> : what.dry ? <DryRuns d={d} only={only} /> : !o ? <p className={`text-sm ${muted}`}>{name} is not in the last answer.</p> : what.zone ? <Zone z={o} d={d} onOpen={onOpen} /> : <VNet v={o} d={d} menu={menu} />}
    </SidePanel>
  )
}
