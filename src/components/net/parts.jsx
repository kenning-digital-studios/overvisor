// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2: what the change dialog, the staged changes and the bar after an apply share: the rows of what is refused, Proxmox's difference, and the steps for the
// node's own console.
import { Check, Copy } from 'lucide-react'
import { useState } from 'react'
import { wordOf } from '../../lib/netforms'
import { diffLines } from '../../lib/network'
import { Chip, mono } from '../fw/parts'
import { btnNeutral, focusRing, muted } from '../ui'

export const frame = 'overflow-hidden rounded-xl ring-1 ring-slate-200 dark:ring-white/[0.08]'
// btnDanger of ConfirmDialog.jsx has too little contrast in the dark theme (fw/ChangeDialog.jsx)
export const btnDanger = `inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium ring-1 ring-inset bg-rose-700 text-white ring-rose-700 hover:bg-rose-800 ${focusRing}`

/** Proxmox's diff. Amber is what is staged; what runs has no colour of its own. @param {{ p: { text: string, hidden?: number[] }, label: string, testid?: string, className?: string }} o */
export function Diff({ p, label, testid = 'net-diff', className = '' }) {
  return (
    <pre tabIndex={0} role="region" aria-label={label} data-scroll-region="x" data-testid={testid}
      className={`overflow-auto rounded-lg bg-slate-50 py-2 font-mono text-xs leading-5 ring-1 ring-slate-200 dark:bg-well dark:ring-white/[0.08] ${focusRing} ${className}`}>
      <code className="block w-max min-w-full">
        {diffLines(p).map(({ text, side, hidden }, k) => (
          <span key={k} data-side={side ?? undefined} data-hidden={hidden || undefined} className={`block px-3 ${side === 'staged' ? 'bg-amber-100 text-amber-950 dark:bg-amber-500/15 dark:text-amber-100' : side === 'now' ? 'bg-slate-200 font-semibold dark:bg-white/10' : side === 'head' ? muted : ''}`}>
            {text || ' '}{hidden && <span className="ml-3 select-none font-sans font-normal italic">changed, content hidden</span>}
          </span>
        ))}
      </code>
    </pre>
  )
}
export const Sides = () => <p className={`flex gap-4 text-xs ${muted}`}><span><span className={mono}>−</span> running</span><span><span className={mono}>+</span> staged</span></p>

/** A row for each reason; the word for its code stands in the first of several with the same one. @param {{ refused?: import('../../lib/netforms').Reason[], warnings?: import('../../lib/netforms').Reason[], label?: string, fine?: string|null }} p label: the chip of the refused ones; fine: said when there is no refusal */
export function Reasons({ refused = [], warnings = [], label = 'Refused', tone = 'bad', fine = null }) {
  const rows = [...refused.map((r) => ({ ...r, tone, label })), ...(!refused.length && fine ? [{ code: 'ok', tone: 'good', label: 'OK', text: fine }] : []), ...warnings.map((r) => ({ ...r, tone: 'warn', label: 'Warning' }))]
  if (!rows.length) return null
  return (
    <ul className={`${frame} divide-y divide-slate-100 text-sm dark:divide-white/[0.06]`} data-testid="net-reasons">
      {rows.map((r, k) => (
        <li key={k} data-testid="net-reason" data-code={r.code} data-tone={r.tone} className="grid grid-cols-[6.25rem_minmax(0,1fr)] gap-2 px-2.5 py-1.5">
          <span><Chip status={{ tone: r.tone, label: r.label }} /></span><span className="[overflow-wrap:anywhere]">{wordOf(r.code) && (rows[k - 1]?.code !== r.code || rows[k - 1].tone !== r.tone) && <span className="mr-1 font-medium" data-testid="net-reason-word">{wordOf(r.code)}.</span>}{r.text}{r.command && <code className={`mt-0.5 block w-fit max-w-full rounded bg-slate-900/[0.06] px-1.5 py-0.5 text-xs dark:bg-white/10 ${mono}`}>{r.command}</code>}</span>
        </li>
      ))}
    </ul>
  )
}

/** @param {{ text: string, label?: string, testid?: string }} p */
function CopyButton({ text, label = 'Copy steps', testid = 'net-copy-steps' }) {
  const [copied, setCopied] = useState(null)
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); setCopied('Copied') } catch { setCopied('Not copied: select the text instead') }
  }
  return (
    <div className="flex flex-wrap items-center gap-2">
      <button type="button" className={btnNeutral} onClick={copy} data-testid={testid}>{copied === 'Copied' ? <Check aria-hidden="true" className="h-4 w-4" /> : <Copy aria-hidden="true" className="h-4 w-4" />}{label}</button>
      <span role="status" className="text-xs">{copied}</span>
    </div>
  )
}
const asText = (node, steps) => [`Recovery of ${node}`, ...steps.map((s, k) => [`${k + 1}. ${s.text}`, ...(s.command ? [`   ${s.command}`] : []), ...(s.lines ?? [])].join('\n'))].join('\n')
/** What to do on the node's own console, with one button that copies all of it. @param {{ node: string, steps: import('../../lib/netwatch').RecoveryStep[], heading?: string }} p */
export function Recovery({ node, steps }) {
  return (
    <div className="space-y-2 text-sm" data-testid="net-recovery" data-node={node}>
      <ol className="list-decimal space-y-1.5 pl-5">
        {steps.map((s, k) => (
          <li key={k}>
            {s.text}
            {s.command && <code className={`mt-0.5 block w-fit max-w-full rounded bg-slate-900/[0.06] px-1.5 py-0.5 text-xs [overflow-wrap:anywhere] dark:bg-white/10 ${mono}`}>{s.command}</code>}
            {s.lines?.length > 0 && <Diff p={{ text: s.lines.join('\n') }} label={`The lines to take out and to put back on ${node}`} testid="net-recovery-lines" className="mt-1 max-h-56" />}
          </li>
        ))}
      </ol>
      <CopyButton text={asText(node, steps)} />
    </div>
  )
}
/** The same for several nodes: a line for each, that opens its steps, and one button for all of them. One node: its steps, with its name above them when the text around them does not say it:
 *  after an apply of SDN another node can be the one that does not answer. @param {{ list: import('../../lib/netwatch').Recovery[], named?: boolean }} p named: the text around it is not about this node alone */
export function Recoveries({ list, named = false }) {
  if (list.length === 1) return <>{named && <p className="mb-1.5 text-sm font-medium" data-testid="net-recovery-of">Steps for <span className={mono}>{list[0].node}</span></p>}<Recovery {...list[0]} /></>
  return (
    <div className="space-y-2" data-testid="net-recoveries">
      <div className={`${frame} divide-y divide-slate-100 dark:divide-white/[0.06]`}>
        {list.map(({ node, steps }) => (
          <details key={node} data-node={node}>
            <summary className={`cursor-pointer px-2.5 py-1.5 text-sm ${focusRing} focus-visible:ring-inset`}>Steps for <span className={mono}>{node}</span></summary>
            <div className="px-2.5 pb-2.5"><Recovery node={node} steps={steps} /></div>
          </details>
        ))}
      </div>
      <CopyButton text={list.map((r) => asText(r.node, r.steps)).join('\n\n')} label="Copy the steps of every node" testid="net-copy-all" />
    </div>
  )
}
