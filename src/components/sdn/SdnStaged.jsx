// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01 phase 2: what is staged in SDN, for somebody who may change it: the objects, the dry run of every node, and the conditions, in the panel and the dialog of the nodes'
// networks (net/StagedPanel.jsx, net/ApplyDialog.jsx). An apply loads the network of every node, so the dialog has the dry run of each.
import { getSdnStaged, sdnWriter } from '../../data'
import { currentCluster } from '../../lib/cluster'
import { beside, changesOf, notShown, othersWait, stagedRow } from '../../lib/sdnforms'
import ApplyDialog from '../net/ApplyDialog'
import StagedPanel from '../net/StagedPanel'
import { Diff, Sides, frame } from '../net/parts'
import { Chip, dash, mono } from '../fw/parts'
import { focusRing, hairline, muted } from '../ui'

const NODE = new Map([[true, { tone: 'warn', label: 'Changes' }], [false, { tone: 'none', label: 'No change' }], [null, { tone: 'unknown', label: 'Not read' }]])

function Objects({ list }) {
  const cell = 'px-2.5 py-1.5 align-top [overflow-wrap:anywhere]'
  return (
    <div className={frame}>
      <table className="w-full table-fixed text-left text-sm" data-testid="sdn-staged-objects" aria-label="What is staged in SDN">
        <thead className={`border-b text-xs uppercase tracking-wide ${hairline} ${muted}`}>
          <tr><th scope="col" className={`${cell} w-[8.25rem] font-medium`}>Object</th><th scope="col" className={`${cell} w-[6.25rem] font-medium`}>State</th><th scope="col" className={`${cell} font-medium`}>Running, staged</th></tr>
        </thead>
        <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
          {list.map(stagedRow).map((o) => (
            <tr key={o.key} data-object={o.key}>
              <th scope="row" className={`${cell} font-normal`}><span className={`block text-xs ${muted}`}>{o.kind}</span><span className={mono}>{o.id}</span>{o.of && <span className={`block text-xs ${muted}`}>{o.of}</span>}</th>
              <td className={cell}><Chip status={o.status} /></td>
              <td className={cell}>{o.facts.length ? o.facts.map((f) => <span key={f.key} className="block" data-fact={f.key}><span className={muted}>{f.label}</span> {f.before !== null && <span className={mono}>{f.before}</span>}{f.before !== null && ' → '}{f.after !== null ? <span className={mono}>{f.after}</span> : f.before !== null && <span className={muted}>none</span>}</span>) : !o.also && dash}{o.also && <span className="block" data-testid="sdn-also">Waits too, not shown here: {o.also}</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

const OPEN = 4 // more dry runs than these would put the field for the name many screens down
/** A line for each node that opens its dry run. @param {{ list: any[], open?: boolean }} p open: those with a difference are open from the start, if they are few */
function Nodes({ list, open: all = false }) {
  const open = all && list.filter((n) => changesOf(n) === true).length <= OPEN
  return (
    <div className={`${frame} divide-y divide-slate-100 text-sm dark:divide-white/[0.06]`} data-testid="sdn-staged-nodes-list">
      {list.map((n) => {
        const changes = changesOf(n)
        return (
          <details key={n.node} data-node={n.node} data-changes={String(changes)} open={(open && changes === true) || undefined}>
            <summary className={`cursor-pointer px-2.5 py-1.5 ${focusRing} focus-visible:ring-inset`}><span className={`mr-3 ${mono}`}>{n.node}</span><Chip status={NODE.get(changes)} /></summary>
            <div className="space-y-2 px-2.5 pb-2.5">
              {changes && n.interfaces ? <><Sides /><Diff p={{ text: n.interfaces, hidden: n.hidden ?? [] }} label={`Dry run of ${n.node}, as Proxmox writes it`} className="max-h-72" /></> : !changes && <p>{changes === false ? 'No difference in interfaces.d/sdn.' : 'The dry run could not be read.'}</p>}
              {beside(n).length > 0 && <div data-testid="sdn-beside"><p className="font-medium">Not in Proxmox&apos;s dry run:</p><ul className="list-disc pl-5">{beside(n).map((t) => <li key={t} className={`${mono} [overflow-wrap:anywhere]`}>{t}</li>)}</ul></div>}
            </div>
          </details>
        )
      })}
    </div>
  )
}
const listOf = (x) => (Array.isArray(x) ? x : [])
const Shown = ({ s, open }) => <><Objects list={listOf(s.objects)} /><Nodes list={listOf(s.nodes)} open={open} /></>

/** @param {{ d: any, blocked: string|null }} p d: the answer of GET /network/sdn; blocked: why nothing can be sent now */
export default function SdnStaged({ d, blocked }) {
  const cluster = currentCluster()
  const dialog = ({ kind, s, onClose }) => (
    <ApplyDialog kind={kind} s={s} alone={d.nodes.length === 1} blocked={blocked} onClose={onClose} recoveries={listOf(s.recovery)} of={{
      name: cluster, label: 'SDN', heading: 'If a node does not answer', two: null, changed: {}, preview: <Shown s={s} open={kind === 'apply'} />,
      title: { apply: 'Apply the staged changes of SDN', throw: 'Throw away the staged changes of SDN' },
      first: { apply: 'Every node loads its network again, all at the same time. There is no automatic way back.', throw: 'Throws away everything that waits in SDN, also what somebody else staged. It does not undo what is applied.' },
      pending: { kind: 'sdn', what: 'an apply of SDN', node: null, steps: [], recoveries: listOf(s.recovery) },
      thrown: 'Thrown away: the staged changes of SDN', act: { apply: 'apply SDN', throw: 'throw away the staged changes of SDN' },
      send: async (what, body) => { const w = await sdnWriter(); return what === 'apply' ? w.apply(body) : w.throwAway(body) },
    }} />
  )
  return (
    <StagedPanel read={getSdnStaged} deps={[cluster]} digest={d.edit?.digest} changed={{}} reading="Reading every node…" nothing="Nothing is staged in SDN." dialog={dialog} blocked={blocked}
      unread={(s) => (!Array.isArray(s.objects) ? 'What is staged could not be read.' : s.digest ? null : 'What is staged could not be read in full.')} noApply={(s) => notShown(s, d)}
      noThrow={() => (othersWait(d) ? 'Something waits that Overvisor does not show.' : null)}>
      {(s) => <Shown s={s} />}
    </StagedPanel>
  )
}
