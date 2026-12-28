// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-02 addition: the VM's IP address on its Overview. The guest agent's primary address,
// prominent, with a copy button; "All addresses" lists every interface; the source and its age are said
// ("guest agent, 40 s ago"). Without an agent answer: the cloud-init address, labelled so; else the reason.
// Templates and stopped VMs show "—".
import { Check, ChevronDown, Copy } from 'lucide-react'
import { useEffect, useState } from 'react'
import { IS_LIVE, getVmIps } from '../data'
import { addressesOf, ageLabel, ctReasonText, reasonText } from '../lib/ips'
import { usePolling } from '../lib/usePolling'
import Tooltip from './Tooltip'
import { ease, focusRing, muted } from './ui'

export function CopyButton({ text, testid = 'ip-copy' }) {
  const [done, setDone] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setDone(true)
      setTimeout(() => setDone(false), 1500)
    } catch {
      setDone(false)
    }
  }
  return (
    <Tooltip content={done ? 'Copied' : `Copy ${text}`}>
      <button type="button" onClick={copy} aria-label={`Copy ${text}`} data-testid={testid}
        className={`inline-flex h-6 w-6 items-center justify-center rounded text-slate-500 hover:bg-slate-100 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-white/10 dark:hover:text-white ${ease} ${focusRing}`}>
        {done ? <Check aria-hidden="true" className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" /> : <Copy aria-hidden="true" className="h-3.5 w-3.5" />}
      </button>
    </Tooltip>
  )
}

/** Every interface that was reported: name, MAC, IPv4 and IPv6 with prefix. */
function AllAddresses({ interfaces }) {
  const [open, setOpen] = useState(false)
  return (
    <div className="mt-0.5">
      <button type="button" aria-expanded={open} onClick={() => setOpen((o) => !o)} data-testid="ip-all-toggle"
        className={`inline-flex items-center gap-0.5 rounded text-xs ${muted} hover:text-ink dark:hover:text-white ${focusRing}`}>
        All addresses ({interfaces.length} interface{interfaces.length === 1 ? '' : 's'})
        <ChevronDown aria-hidden="true" className={`h-3 w-3 ${ease} ${open ? 'rotate-180' : ''}`} />
      </button>
      {open && (
        <ul className="mt-1 space-y-1 text-xs" data-testid="ip-all">
          {interfaces.map((i, n) => (
            <li key={`${i.name}${n}`} data-iface={i.name ?? ''}>
              <span className="font-medium">{i.name ?? 'unnamed'}</span>{i.mac ? <span className={`ml-1 font-mono ${muted}`}>{i.mac}</span> : null}
              {[...i.ipv4, ...i.ipv6].map((a) => (
                <span key={a.address} className="block pl-2 font-mono">{a.address}{a.prefix != null ? `/${a.prefix}` : ''}</span>
              ))}
              {i.ipv4.length + i.ipv6.length === 0 && <span className={`block pl-2 ${muted}`}>no address</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/**
 * @param {{ vm: { vmid: number, node: string, status: string, kind?: 'vm'|'ct' }, template: boolean, cloudinit: string|null, held?: boolean }} props
 *   cloudinit: the configured address ("10.20.0.64/24") or null; held: a task holds the container and its live values did not answer:
 *   when that ends, the address is read again at once, not at its next beat
 */
export default function VmIpFact({ vm, template, cloudinit, held = false }) {
  const running = vm.status === 'running' && !template
  // LXC-01: Proxmox reads a container's addresses itself (no guest agent), and the example data have them.
  const ct = vm.kind === 'ct'
  const has = IS_LIVE || ct
  const sayWhy = ct ? ctReasonText : reasonText
  const asking = ct ? 'reading the addresses…' : 'asking the guest agent…'
  const q = usePolling(() => (has && running ? getVmIps(vm.node, vm.vmid) : Promise.resolve(null)), [vm.node, vm.vmid, running, held], IS_LIVE && running ? 60_000 : null)
  const got = q.data ?? null
  const { primary, rest } = addressesOf(got?.interfaces ?? [])
  const prefix = got?.interfaces?.flatMap((i) => i.ipv4).find((a) => a.address === primary)?.prefix
  const [, tick] = useState(0)
  // the age label moves on its own between the 60 s refreshes
  useEffect(() => {
    if (!primary) return undefined
    const t = setInterval(() => tick((n) => n + 1), 15_000)
    return () => clearInterval(t)
  }, [primary])

  let body
  if (!running) {
    body = <><span>—</span><span className={`block text-xs ${muted}`}>{template ? 'template' : ct ? 'container not running' : 'VM not running'}</span></>
  } else if (primary) {
    body = (
      <>
        <span className="flex items-center gap-1">
          <span className="font-mono text-[15px] font-semibold tabular-nums" data-testid="ip-primary">{primary}</span>
          {prefix != null && <span className={`font-mono text-xs ${muted}`}>/{prefix}</span>}
          <CopyButton text={primary} />
          {rest.length > 0 && <span className={`text-xs ${muted}`}>+{rest.length}</span>}
        </span>
        <span className={`block text-xs ${muted}`} data-testid="ip-source">{[ct ? 'read by Proxmox' : 'guest agent', ageLabel(got.at)].filter(Boolean).join(', ')}</span>
        <AllAddresses interfaces={got.interfaces} />
      </>
    )
  } else if (cloudinit) {
    const why = !IS_LIVE ? "the guest agent's live report is not in the prototype data" : q.loading && !got ? 'asking the guest agent…' : `guest agent: ${reasonText(got?.reason)}`
    body = (
      <>
        <span className="flex items-center gap-1"><span className="font-mono tabular-nums" data-testid="ip-primary">{cloudinit}</span><CopyButton text={cloudinit.split('/')[0]} /></span>
        <span className={`block text-xs ${muted}`} data-testid="ip-source">configured (cloud-init); {why}</span>
      </>
    )
  } else {
    body = (
      <>
        <span className={muted}>Unknown</span>
        <span className={`block text-xs ${muted}`} data-testid="ip-source">
          {!has ? 'not in the prototype data' : q.loading && !got ? asking : ct && q.error ? String(q.error.message ?? q.error) : sayWhy(got?.reason)}
        </span>
      </>
    )
  }
  return (
    <div className="min-w-0 xl:col-span-2" data-testid="fact-ip">
      <dt className={`text-[11px] font-medium uppercase tracking-wide ${muted}`}>IP address</dt>
      <dd className="mt-0.5 break-words text-sm">{body}</dd>
    </div>
  )
}
