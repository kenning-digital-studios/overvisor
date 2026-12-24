// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: firmware and machine. value: firmware.from(config). choices.machines: the node's machine types.
import { SelectField } from './fields'

const OSTYPES = [['', 'Other (default)'], ['l26', 'Linux 2.6 – 6.x'], ['l24', 'Linux 2.4'], ['win11', 'Windows 11 / Server 2022–2025'], ['win10', 'Windows 10 / Server 2016–2019'], ['win8', 'Windows 8 / Server 2012'], ['win7', 'Windows 7 / Server 2008 R2'], ['w2k8', 'Windows Vista / Server 2008'], ['wvista', 'Windows Vista'], ['w2k3', 'Windows Server 2003'], ['wxp', 'Windows XP'], ['w2k', 'Windows 2000'], ['solaris', 'Solaris'], ['other', 'Other']]
const SCSIHW = [['', 'LSI 53C895A (default)'], ['virtio-scsi-single', 'VirtIO SCSI single'], ['virtio-scsi-pci', 'VirtIO SCSI'], ['lsi53c810', 'LSI 53C810'], ['megasas', 'MegaRAID SAS 8708EM2'], ['pvscsi', 'VMware PVSCSI']]

export default function FirmwareForm({ value, onChange, choices = {} }) {
  const machines = choices.machines ?? []
  const ids = machines.map((m) => m.id)
  const opts = [['', 'i440fx, latest (default)'], ['q35', 'q35, latest'], ['pc', 'i440fx, latest (explicit)'],
    ...(value.machine && !['q35', 'pc'].includes(value.machine) && !ids.includes(value.machine) ? [[value.machine, `${value.machine} (current)`]] : []),
    ...machines.map((m) => [m.id, `${m.id}${m.type === 'q35' ? '' : ''}`])]
  return (
    <div className="space-y-3">
      <SelectField label="BIOS" value={value} k="bios" onChange={onChange} options={[['seabios', 'SeaBIOS'], ['ovmf', 'UEFI (OVMF)']]} width="w-48" testid="hw-bios" />
      <SelectField label="Machine" value={value} k="machine" onChange={onChange} options={opts} testid="hw-machine" hint="Pinning a version keeps the virtual hardware stable across Proxmox upgrades (Windows prefers it)." />
      <SelectField label="vIOMMU" value={value} k="viommu" onChange={onChange} options={[['', 'None'], ['intel', 'Intel (q35)'], ['virtio', 'VirtIO']]} width="w-40" />
      <SelectField label="OS type" value={value} k="ostype" onChange={onChange} options={OSTYPES} />
      <SelectField label="SCSI controller" value={value} k="scsihw" onChange={onChange} options={SCSIHW} />
    </div>
  )
}
