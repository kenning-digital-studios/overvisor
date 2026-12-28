// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01: the side panel of Network, Nodes: one interface with everything that is known about it, or a node's staged change as Proxmox writes it.
// Somebody who may change the node gets the staged change with its two ways out instead (Staged.jsx).
import { useRef } from 'react'
import { FIELDS, HOW, fieldLabel, linkStatus, pendingStatus, stagedStatus } from '../../lib/network'
import { Status } from '../fw/parts'
import SidePanel from '../SidePanel'
import { btnNeutral, muted } from '../ui'
import { CarryList, Value } from './cells'
import { Diff, Sides } from './parts'
import Staged from './Staged'

const SETTINGS = FIELDS.filter((f) => f !== 'type')  // that one stands first, before the state
const H = ({ children }) => <h3 className="text-sm font-semibold">{children}</h3>
const Fact = ({ label, children }) => <div className="grid grid-cols-[9rem_minmax(0,1fr)] gap-2 py-1.5"><dt className={muted}>{label}</dt><dd className="min-w-0 break-words">{children}</dd></div>

/** For somebody who cannot change the node. The line about Proxmox only where nobody can apply it here: not for a viewer where an admin can, also while an apply is waited for. */
function StagedChange({ n, blocked }) {
  const p = n.pending
  if (!p) return <p className={`text-sm ${muted}`}>Nothing is staged on {n.node} now.</p>
  return (
    <div className="space-y-3 text-sm">
      <Status status={pendingStatus(p)} wrap />
      {n.edit?.can !== true && !blocked && <p data-testid="net-applied-from">Applied only from Proxmox.</p>}
      {p.text
        ? <><Sides /><Diff p={p} label={`Staged change of ${n.node}, as Proxmox writes it`} /></>
        : <p>Proxmox&apos;s diff could not be read.</p>}
    </div>
  )
}

function Interface({ i, n, onOpen }) {
  const by = new Map(n.interfaces.map((x) => [x.iface, x]))
  const staged = stagedStatus(i)
  return (
    <div className="space-y-4 text-sm">
      {staged && (
        <div className="flex flex-wrap items-start gap-2" data-testid="net-panel-staged">
          <div className="mr-auto"><Status status={staged} wrap /></div>
          <button type="button" className={btnNeutral} data-testid="net-show-change" onClick={() => onOpen({ node: n.node })}>Staged change</button>
        </div>
      )}
      <section className="space-y-1" aria-label="Carries"><H>Carries</H><CarryList i={i} how={HOW} /></section>
      <section className="space-y-1" aria-label="Settings">
        <H>Settings</H>
        <dl className="divide-y divide-slate-100 dark:divide-white/[0.06]">
          <Fact label={fieldLabel('type')}><Value i={i} field="type" /></Fact>
          <Fact label="State"><Status status={linkStatus(i, by)} wrap /></Fact>
          {SETTINGS.filter((f) => (f !== 'bond' && f !== 'vlan' && f !== 'vlan_aware') || i[f] != null || i.running?.[f] != null).map((f) => <Fact key={f} label={fieldLabel(f)}><Value i={i} field={f} /></Fact>)}
        </dl>
      </section>
    </div>
  )
}

/** @param {{ nodes: any[], what: { node: string, iface?: string }|null, onOpen: (what: any) => void, onClose: () => void, can: (n: any) => boolean, blocked: string|null }} p can: may this person change that node */
export default function NetPanel({ nodes, what, onOpen, onClose, can, blocked }) {
  // Once somebody who may change the node sees its staged change here, that view stays until the panel is closed: right after an apply the API says for a moment that no node can be
  // changed, or that this one cannot be read, and the dialog that tells how the apply goes is inside it.
  const kept = useRef(null)
  const n = what && nodes.find((x) => x.node === what.node)
  const i = what?.iface && n?.interfaces.find((x) => x.iface === what.iface)
  if (!what || what.iface) kept.current = null
  else if (n && can(n)) kept.current = n.node
  return (
    <SidePanel open={!!what} testid="net-panel" onClose={onClose} title={what?.iface ?? 'Staged change'} subtitle={what?.node}>
      {!what ? null : what.iface ? (i ? <Interface i={i} n={n} onOpen={onOpen} /> : <p className={`text-sm ${muted}`}>{what.iface} is not in the last answer.</p>)
        : n ? (kept.current === n.node ? <Staged key={n.node} n={n} alone={nodes.length === 1} blocked={blocked} /> : <StagedChange n={n} blocked={blocked} />) : <p className={`text-sm ${muted}`}>{what.node} is not in the last answer.</p>}
    </SidePanel>
  )
}
