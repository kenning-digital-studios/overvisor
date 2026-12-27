// SPDX-License-Identifier: AGPL-3.0-or-later
import { guestWord } from '../lib/ct'
import { guestOps } from '../lib/guestOps'
import { HaConfirmDialog } from './ct/HaRestart'
import { useRunTask } from './VmActions'

const DONE = { stop: 'Stop', reset: 'Reset' }

/**
 * Stop or reset (ACT-01): they cannot be undone, so the guest's name is typed. The API re-reads the name and refuses a
 * mismatch; the task goes to the tray. LXC-01: when a stop makes HA move a running container, the API asks and the dialog names it.
 */
export default function ActionDialog({ action, vm, notes = [], onClose }) {
  const run = useRunTask()
  return (
    <HaConfirmDialog title={`${action.label}: ${vm.name} (${guestWord(vm.kind)} ${vm.vmid})`} confirmName={vm.name} confirmLabel={action.label} onClose={onClose} testid="power-confirm"
      summary={<><p className="font-semibold">{action.effect}</p>{notes.map((n) => <p key={n}>{n}</p>)}</>}
      onConfirm={(ack) => run(guestOps(vm.kind).power(vm.node, vm.vmid, { action: action.id, confirm: vm.name, ...ack }),
        { label: `${DONE[action.id] ?? action.label} ${vm.name}`, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid })} />
  )
}
