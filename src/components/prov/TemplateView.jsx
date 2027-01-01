// SPDX-License-Identifier: AGPL-3.0-or-later
// The VM page of a template (PROV-01): a "Template" banner with Deploy. UI-02: compact, in the header, with the
// template's reduced menus next to it (Edit Settings → Options, More → Delete); the hardware is the Hardware tab,
// read-only for a template. PROV-02: the banner names Convert to VM (its own button too), and a VM tagged
// template-build gets a banner with the steps that make it a template. Both buttons open the side panel, which says
// inline why converting is not possible now (no reason only on hover). Re-review RR3: a template still tagged
// template-build (its retag step failed or never ran) says so in the banner, with a one-click retag.
import { Copy, LayoutTemplate, MonitorUp, Tag as TagIcon } from 'lucide-react'
import { useState } from 'react'
import { ops } from '../../data'
import { splitTags } from '../../lib/format'
import { invalidate } from '../../lib/invalidate'
import { BUILD_TAG, baseImageSlots, isWindows, tagsAfterBuild } from '../../lib/prov'
import { useNavigate } from '../../lib/router'
import { toast } from '../../lib/toasts'
import { GatedButton } from '../Gated'
import { btnNeutral, btnPrimary } from '../ui'

export function TemplateBanner({ vm, config, extra = null, onConvertToVm = null, convertWhy = null }) {
  const navigate = useNavigate()
  const ci = !!config && Object.values(config).some((v) => /cloudinit/.test(String(v)) && /media=cdrom/.test(String(v)))
  // Review L3: on a storage with base images (LVM-thin, ZFS, Ceph, qcow2 files) Convert to VM is always refused:
  // say so up front instead of offering it as the way to change the template.
  const base = baseImageSlots(config)
  const how = base.length
    ? ` Its hardware is read-only here, and it cannot be converted back to a VM: its disks (${base.join(', ')}) are base images, which linked clones may share. To install or change it, deploy a full clone.`
    : ' Its hardware is read-only here: to install or change it, Convert to VM where its disks allow it (then Convert to template again), otherwise deploy a full clone.'
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-lg bg-violet-50 px-3 py-1.5 ring-1 ring-violet-200 dark:bg-violet-500/10 dark:ring-violet-400/30" data-testid="template-banner">
      <LayoutTemplate aria-hidden="true" className="h-5 w-5 shrink-0 text-violet-800 dark:text-violet-300" />
      <p className="min-w-0 flex-1 text-sm text-violet-900 dark:text-violet-200"><span className="font-semibold text-violet-950 dark:text-violet-100">Template</span>: it does not run; new VMs are cloned from it.{ci ? ' It has a cloud-init drive: deploys can set the user, SSH keys and address.' : ' No cloud-init drive.'}{how}</p>
      <GatedButton className={btnPrimary} testid="template-deploy" label={`Deploy from ${vm.name}`} tip="Opens Deploy from template with this one chosen."
        onClick={() => navigate(`/deploy?template=${vm.vmid}`)}>
        <Copy aria-hidden="true" className="h-4 w-4" />Deploy from template
      </GatedButton>
      {onConvertToVm && (
        <GatedButton className={btnNeutral} testid="template-convert-vm" label={`Convert ${vm.name} to a VM`} reason={convertWhy}
          tip="Makes it an ordinary VM again, where its disks allow it." onClick={onConvertToVm}>
          <MonitorUp aria-hidden="true" className="h-4 w-4" />Convert to VM…
        </GatedButton>
      )}
      {extra}
      <RetagBuild vm={vm} config={config} />
    </div>
  )
}

/**
 * Re-review RR3: a template still tagged template-build (Convert to template's tag step failed: its config read or
 * its compare-and-set PUT, or the job was cut off). One click PUTs the tags it should have, with the config's digest
 * (the Options route, which a template allows for tags).
 */
export function RetagBuild({ vm, config }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const tags = config ? tagsAfterBuild(splitTags(config.tags)) : null
  if (!tags) return null
  const retag = async () => {
    setBusy(true)
    setError(null)
    try {
      await ops.setOptions(vm.node, vm.vmid, { tags, digest: config.digest || undefined })
      toast({ tone: 'ok', title: `Tagged ${vm.name} template` })
      invalidate({ vmid: vm.vmid, node: vm.node })
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="flex w-full flex-wrap items-center gap-2 border-t border-violet-200 pt-1.5 dark:border-violet-400/30" data-testid="template-retag">
      <p className="min-w-0 flex-1 text-sm text-violet-900 dark:text-violet-200">Its tag is still template-build: the retag after Convert to template did not finish. Change the tag to template (tags become: {tags.join(', ')}).</p>
      <GatedButton className={btnNeutral} testid="template-retag-button" label={`Tag ${vm.name} template`} tip="Replaces the tag template-build with template; nothing else changes." onClick={retag} disabled={busy}>
        <TagIcon aria-hidden="true" className="h-4 w-4" />{busy ? 'Tagging…' : 'Tag as template'}
      </GatedButton>
      {error && <p role="alert" data-testid="template-retag-error" className="w-full text-sm text-rose-800 dark:text-rose-300">{String(error.message ?? error)}</p>}
    </div>
  )
}

/** PROV-02: the steps from a template-build VM (made by New template) to a template. */
export const buildSteps = (ostype) => [
  'Start it and install the operating system from the ISO' + (isWindows(ostype) ? ' (the disk driver is on the virtio-win CD: Load driver → vioscsi\\w11\\amd64)' : '') + '.',
  isWindows(ostype)
    ? 'Install what every clone needs (VirtIO guest tools, QEMU guest agent, updates), then generalise it: sysprep /generalize /oobe /shutdown.'
    : 'Install what every clone needs (qemu-guest-agent, cloud-init, updates), then generalise it: cloud-init clean (and truncate /etc/machine-id), then shut it down.',
  'More → Convert to template.',
]

export const isTemplateBuild = (tags) => (tags ?? []).some((t) => String(t).toLowerCase() === BUILD_TAG)

export function TemplateBuildBanner({ vm, ostype, onConvert, convertWhy = null }) {
  return (
    <section aria-label="Template build" className="space-y-2 rounded-lg bg-violet-50 px-3 py-2 ring-1 ring-violet-200 dark:bg-violet-500/10 dark:ring-violet-400/30" data-testid="template-build-banner">
      <div className="flex flex-wrap items-center gap-2">
        <LayoutTemplate aria-hidden="true" className="h-5 w-5 shrink-0 text-violet-800 dark:text-violet-300" />
        <p className="min-w-0 flex-1 text-sm text-violet-900 dark:text-violet-200"><span className="font-semibold text-violet-950 dark:text-violet-100">Template build</span>: {vm.name} is an ordinary VM until it is converted. Next:</p>
        <GatedButton className={btnNeutral} testid="build-convert" label={`Convert ${vm.name} to a template`} reason={convertWhy} tip="Opens Convert to template." onClick={onConvert}>
          <LayoutTemplate aria-hidden="true" className="h-4 w-4" />Convert to template…
        </GatedButton>
      </div>
      <ol className="list-decimal space-y-0.5 pl-9 text-sm text-violet-900 dark:text-violet-200" data-testid="template-build-steps">
        {buildSteps(ostype).map((s) => <li key={s}>{s}</li>)}
      </ol>
    </section>
  )
}
