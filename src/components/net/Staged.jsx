// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2: what is staged on a node, for somebody who may change it: the difference as Proxmox writes it, in the panel and the dialog of StagedPanel.jsx and ApplyDialog.jsx.
import { getNetworkStaged, networkWriter } from '../../data'
import { mono } from '../fw/parts'
import ApplyDialog from './ApplyDialog'
import { TWO_PEOPLE } from './ChangeDialog'
import StagedPanel from './StagedPanel'
import { Diff, Sides } from './parts'

/** @param {{ n: any, alone: boolean, blocked: string|null }} p alone: the cluster has this node only; blocked: why nothing can be sent now */
export default function Staged({ n, alone, blocked }) {
  const node = n.node
  const name = <span className={mono}>{node}</span>
  const title = <span className="font-mono">{node}</span>
  // the page's own read knows which lines look alike only because a secret was cut out
  const keep = (s) => ({ hidden: n.pending?.text === s.text ? n.pending.hidden : [] })
  const difference = (s, className) => <><Sides /><Diff p={s} label={`Staged change of ${node}, as Proxmox writes it`} className={className} /></>
  const dialog = ({ kind, s, onClose }) => (
    <ApplyDialog kind={kind} s={s} alone={alone} blocked={blocked} onClose={onClose} recoveries={[{ node, steps: s.recovery }]} of={{
      name: node, label: node, heading: `If ${node} does not answer`, two: TWO_PEOPLE, changed: { node }, preview: difference(s, 'max-h-[min(26rem,55dvh)]'),
      title: { apply: <>Apply the staged changes of {title}</>, throw: <>Throw away the staged changes of {title}</> },
      first: { apply: <>There is no automatic way back. If {name} does not answer afterwards, repair it on its own console.</>, throw: <>This takes away everything that is staged on {name}, also what somebody else staged.</> },
      pending: { what: `an apply on ${node}`, node, steps: s.recovery },
      thrown: `Thrown away: the staged changes of ${node}`, act: { apply: `apply on ${node}`, throw: `throw away the staged changes on ${node}` },
      send: async (what, body) => { const w = await networkWriter(); return what === 'apply' ? w.apply(node, body) : w.throwAway(node, body) },
    }} />
  )
  return (
    <StagedPanel read={() => getNetworkStaged(node)} deps={[node]} digest={n.edit?.digest} changed={{ node }} reading={`Reading ${node}…`} nothing={`Nothing is staged on ${node}.`} dialog={dialog} keep={keep} blocked={blocked}
      unread={(s) => (s.text ? null : 'The difference could not be read.')} noApply={(s) => (Array.isArray(s.recovery) && s.recovery.length ? null : 'Overvisor sent no recovery steps.')}>
      {(s) => (s.text ? difference({ ...s, ...keep(s) }) : <p>Proxmox&apos;s diff could not be read.</p>)}
    </StagedPanel>
  )
}
