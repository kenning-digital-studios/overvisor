// SPDX-License-Identifier: AGPL-3.0-or-later
// N1-01 B: the monitoring's failover alerts (ClusterNPlusOneNotMet, one per guest, and ClusterNPlusOneCheckFailed), one line
// each as the API words them (api/app/clusterview.py n1_alerts): "If node2 fails: shop1 (tier 1, 72 GiB) has nowhere
// to restart (no room)". The guest is linked when this cluster has it (not inside a card that is itself a link).
import { AlertTriangle } from 'lucide-react'
import { Link } from '../../lib/router'
import { focusRing } from '../ui'

/** Splits a line around the guest's name so the name can be a link. */
export function splitAt(text, guest) {
  const i = guest ? text.indexOf(guest) : -1
  return i < 0 ? null : [text.slice(0, i), guest, text.slice(i + guest.length)]
}

/** @param {{ n1: { lines: Array<{ kind: string, text: string, guest?: string, link?: number|null, node?: string, vmid?: number }> }|null|undefined, links?: boolean, testid?: string }} props */
export function N1Alerts({ n1, links = true, testid = 'n1-alerts' }) {
  if (!n1?.lines?.length) return null
  return (
    <ul className="space-y-0.5 text-xs text-amber-800 dark:text-amber-300" data-testid={testid}>
      {n1.lines.map((x, i) => {
        const parts = links && x.link != null ? splitAt(x.text, x.guest) : null
        return (
          <li key={`${x.kind}-${x.node}-${x.vmid}-${i}`} data-kind={x.kind} className="flex items-start gap-1.5">
            <AlertTriangle aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{parts
              ? <>{parts[0]}<Link to={`/guests/${x.link}`} className={`font-semibold underline-offset-2 hover:underline ${focusRing} rounded`}>{parts[1]}</Link>{parts[2]}</>
              : x.text}</span>
          </li>
        )
      })}
    </ul>
  )
}
