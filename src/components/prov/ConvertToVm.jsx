// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-02: convert a template back to a VM (More → Convert to VM…, and the template banner). Proxmox has no
// "untemplate": the API clears the `template` option with the config's digest, and only where nothing depends on the
// template's disks (no base-<vmid>- volume, no linked clone). The plan is asked first; when it says no, the reasons
// and the way to an editable VM (Deploy from template with a full clone) are shown here, in the panel, not on hover.
import { Copy } from 'lucide-react'
import { ops } from '../../data'
import { invalidate } from '../../lib/invalidate'
import { useNavigate } from '../../lib/router'
import { toast } from '../../lib/toasts'
import { useAsync } from '../../lib/useAsync'
import { ConfirmForm } from '../ConfirmDialog'
import { GatedButton } from '../Gated'
import { btnPrimary, muted } from '../ui'

/** Why converting a template to a VM cannot even be asked now (null when the plan can be asked). */
export const convertToVmReason = (vm) => (vm.status !== 'stopped' ? `It is ${vm.status}: a template should never run` : null)

/** The exact Proxmox call, as the API will send it. */
export function CallTable({ call, testid = 'convert-vm-call' }) {
  return (
    <div className="space-y-1">
      <p className={`text-xs ${muted}`}>Proxmox gets exactly this: <span className="font-mono">{call.method} {call.path}</span></p>
      <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-1 rounded-lg bg-slate-50 p-3 font-mono text-xs ring-1 ring-slate-200 dark:bg-well dark:ring-white/10" data-testid={testid}>
        {Object.entries(call.params).map(([k, v]) => (
          <div key={k} className="contents"><dt className={muted}>{k}</dt><dd className="break-all" data-param={k}>{String(v)}</dd></div>
        ))}
      </dl>
    </div>
  )
}

export function Refused({ vm, blockers, advice }) {
  const navigate = useNavigate()
  return (
    <div className="space-y-3 text-sm" data-testid="convert-vm-refused">
      <div role="alert" className="space-y-2 rounded-xl bg-amber-50 p-3 text-amber-950 ring-1 ring-amber-200 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30">
        <p className="font-semibold">{vm.name} cannot be converted back to a VM.</p>
        <ul className="list-disc space-y-1 pl-5" data-testid="convert-vm-reasons">{blockers.map((b) => <li key={b}>{b}</li>)}</ul>
      </div>
      <p>{advice}: the clone gets its own copy of the disks, which you can start and change, and the template stays as it is.</p>
      <GatedButton className={btnPrimary} testid="convert-vm-deploy" label="Deploy from template with a full clone" tip="Opens Deploy from template with this one chosen."
        onClick={() => navigate(`/deploy?template=${vm.vmid}`)}>
        <Copy aria-hidden="true" className="h-4 w-4" />Deploy from template (full clone)
      </GatedButton>
    </div>
  )
}

export default function ConvertToVmForm({ vm, onDone }) {
  const plan = useAsync(() => ops.planConvertToVm(vm.node, vm.vmid), [vm.node, vm.vmid])
  if (plan.loading && !plan.data) return <p className={`text-sm ${muted}`} role="status" data-testid="convert-vm-checking">Checking its disks and every other VM's configuration for linked clones…</p>
  if (plan.error) return <p role="alert" className="text-sm text-rose-800 dark:text-rose-300" data-testid="convert-vm-error">{String(plan.error.message ?? plan.error)}</p>
  const p = plan.data
  if (!p.possible) return <Refused vm={vm} blockers={p.blockers} advice={p.advice} />
  return (
    <ConfirmForm confirmName={p.name} confirmLabel="Convert to VM" danger={false} onClose={onDone} testid="convert-vm-dialog"
      summary={<>
        <p className="font-semibold">Template {vm.vmid} ({p.name}) on {vm.node} becomes a VM again.</p>
        <p>It can then be started and its hardware edited. Its disks stay as they are: {p.volumes.map((v) => `${v.storage}:${v.volume}`).join(', ') || 'none'}. No VM uses them (checked {p.checked} other configs).</p>
        <p className={muted}>The &ldquo;template&rdquo; tag is removed. To make it a template again later: More → Convert to template.</p>
      </>}
      onConfirm={async () => {
        await ops.convertToVm(vm.node, vm.vmid, { confirm: p.name })
        toast({ tone: 'ok', title: `${p.name} is a VM again`, body: 'Edit Settings and Start are available.' })
        invalidate({ vmid: vm.vmid, node: vm.node })
      }}>
      <CallTable call={p.call} />
    </ConfirmForm>
  )
}
