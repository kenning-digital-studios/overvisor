// SPDX-License-Identifier: AGPL-3.0-or-later
import { ops } from '../data'
import ConfirmDialog from './ConfirmDialog'
import { useRunTask } from './VmActions'

const DONE = { stop: 'Stop', reset: 'Reset' }

/**
 * Stop or reset (ACT-01): they cannot be undone, so the guest's name is typed. The API re-reads the name and refuses a
 * mismatch; the task goes to the tray.
 */
export default function ActionDialog({ action, vm, notes = [], onClose }) {
  const run = useRunTask()
  return (
    <ConfirmDialog title={`${action.label}: ${vm.name} (VM ${vm.vmid})`} confirmName={vm.name} confirmLabel={action.label} onClose={onClose} testid="power-confirm"
      summary={<><p className="font-semibold">{action.effect}</p>{notes.map((n) => <p key={n}>{n}</p>)}</>}
      onConfirm={() => run(ops.power(vm.node, vm.vmid, { action: action.id, confirm: vm.name }),
        { label: `${DONE[action.id] ?? action.label} ${vm.name}`, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid })} />
  )
}
