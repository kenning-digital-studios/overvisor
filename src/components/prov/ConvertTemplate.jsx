// SPDX-License-Identifier: AGPL-3.0-or-later
// Convert a stopped VM to a template (PROV-01): one-way, so the name is typed to confirm. UI-02: in the side panel
// (More → Convert to template…). PROV-02: the way back (Convert to VM) exists only where the disks were not made base
// images; a template-build VM's tag becomes "template".
import { ops } from '../../data'
import { trackJob } from '../../lib/taskStore'
import { ConfirmForm } from '../ConfirmDialog'
import { useRunTask } from '../VmActions'
import { muted } from '../ui'

/** Why converting is not possible now (null when it is). */
export const convertReason = (vm, config) => (!config ? 'its config could not be read' : vm.status !== 'stopped' ? 'Shut it down first (converting needs it stopped)' : null)

export default function ConvertTemplateForm({ vm, onDone, buildTagged = false }) {
  const run = useRunTask()
  return (
    <ConfirmForm confirmName={vm.name} confirmLabel="Convert to template" onClose={onDone} testid="convert-dialog"
      summary={<><p className="font-semibold">VM {vm.vmid} ({vm.name}) on {vm.node} becomes a template.</p><p>It can be cloned, not started. On storage with base images (LVM-thin, ZFS, Ceph, qcow2 files) its disks are renamed to base images and made read-only: there is no way back, only a full clone. On LVM (thick) they stay as they are and Convert to VM can undo it while no linked clone exists.</p>
        <p className={muted}>Before converting, generalise it: Windows: sysprep /generalize /oobe /shutdown; Linux: cloud-init clean (machine-id, SSH host keys, cloud-init state).</p>
        {buildTagged && <p className={muted} data-testid="convert-build-tag">Its tag template-build becomes template once the conversion has finished.</p>}</>}
      onConfirm={async () => {
        const out = await run(ops.convertToTemplate(vm.node, vm.vmid, { confirm: vm.name }), { label: `Convert ${vm.name} to a template`, target: `VM ${vm.vmid} on ${vm.node}`, vmid: vm.vmid })
        // Review R4: a template-build VM's tag changes in a job step once the template task ended well.
        if (out?.job) trackJob(out.job, { title: `Template build ${vm.name}: convert, then retag`, chains: [{ vmid: vm.vmid, name: vm.name, node: vm.node, status: 'running', steps: [{ key: 'template', label: 'Convert to template', status: 'running' }, { key: 'tags', label: 'Tag template-build → template', status: 'pending' }] }] })
      }} />
  )
}
