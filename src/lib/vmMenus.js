// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-02: what the VM header's menus offer, and why an item is disabled. Pure functions (unit-tested): the components
// only render them. Nothing here decides a write: the API checks every one of these again.
import { CT_ADD_ITEMS, CT_EDIT_ITEMS, CT_ONLY_PANELS } from './ctEdit'
import { ACTIONS, actionStates } from './vm'
import { LIMITS, availableMappings, parseProps, splitKey } from './hw'

export const POWER_IDS = ['start', 'shutdown', 'reboot', 'suspend', 'resume']
export const HARD_IDS = ['stop', 'reset']

/**
 * The Power menu: Start, Shut down, Reboot, Suspend, Resume, then Stop (hard), Reset (hard). Each item has the
 * action's reason when it is not possible (state first, then the person), never hidden.
 * @param {{ status: string, template?: boolean, config?: any, node?: string }} vm
 * @param {(a: any) => string|null} whyNot extra reasons (container, viewer, no writes)
 */
export function powerItems(vm, whyNot = () => null) {
  const st = actionStates(vm)
  const item = (id) => {
    const a = ACTIONS.find((x) => x.id === id)
    return { id, label: a.label, effect: a.effect, danger: !!a.danger, typed: a.confirm === 'typed', reason: st[id].reason ?? whyNot(a) ?? null }
  }
  return { main: POWER_IDS.map(item), hard: HARD_IDS.map(item) }
}

/** The split button's own action: the most likely one. Start when stopped, Shut down when running, Resume when paused. */
export function likelyPower(status) {
  if (status === 'running') return 'shutdown'
  if (status === 'paused') return 'resume'
  return 'start'
}

const freeKey = (config, bus, prefer = 0) => {
  for (let i = prefer; i <= LIMITS[bus]; i++) if (!(`${bus}${i}` in config)) return `${bus}${i}`
  for (let i = 0; i < prefer; i++) if (!(`${bus}${i}` in config)) return `${bus}${i}`
  return null
}
export { freeKey }

/** Add hardware: the items, in order, with their panel id. */
export const ADD_ITEMS = [
  { id: 'disk', panel: 'add-disk', label: 'Hard disk' },
  { id: 'net', panel: 'add-net', label: 'Network card' },
  { id: 'cdrom', panel: 'add-cdrom', label: 'CD/DVD drive' },
  { id: 'hostpci', panel: 'add-pci', label: 'PCI device (mapping)' },
  { id: 'usb', panel: 'add-usb', label: 'USB device (mapping or SPICE)' },
  { id: 'serial', panel: 'add-serial', label: 'Serial port' },
  { id: 'efidisk0', panel: 'add-efi', label: 'EFI disk' },
  { id: 'tpmstate0', panel: 'add-tpm', label: 'TPM state' },
  { id: 'cloudinit', panel: 'add-cloudinit', label: 'Cloud-Init drive' },
]

export const hasCloudinitDrive = (config) => Object.entries(config ?? {}).some(([k, v]) => /^(ide|sata|scsi)\d+$/.test(k) && /cloudinit/.test(String(v)))

/**
 * Why each Add hardware item cannot apply (null when it can). `mappings` are the cluster's PCI/USB mappings, or null
 * while they load. `gate` is the person's reason (viewer, no writes), checked after the VM's own reasons.
 * @param {Record<string, any>|null} config
 * @param {{ node: string, template?: boolean, mappingsPci?: any[]|null, gate?: string|null, loading?: boolean }} ctx
 */
export function addHardwareReasons(config, { node, template = false, mappingsPci = null, gate = null, loading = false }) {
  const out = {}
  const general = template ? 'Template: hardware is read-only (deploy a VM from it to change hardware)'
    : !config ? (loading ? 'Loading the VM configuration…' : 'The VM configuration could not be read') : null
  for (const it of ADD_ITEMS) out[it.id] = general
  if (general) return out
  const bios = config.bios ?? 'seabios'
  const diskFree = ['scsi', 'virtio', 'sata', 'ide'].some((b) => freeKey(config, b))
  out.disk = diskFree ? null : 'No free disk slot on any bus'
  out.net = freeKey(config, 'net') ? null : `All ${LIMITS.net + 1} network slots are in use`
  out.cdrom = freeKey(config, 'ide', 2) || freeKey(config, 'sata') ? null : 'No free IDE or SATA slot'
  if (!freeKey(config, 'hostpci')) out.hostpci = `All ${LIMITS.hostpci + 1} PCI slots are in use`
  else if (mappingsPci == null) out.hostpci = 'Checking the PCI mappings…'
  else out.hostpci = availableMappings(mappingsPci, node).length ? null : `No PCI mappings on ${node}`
  out.usb = freeKey(config, 'usb') ? null : `All ${LIMITS.usb + 1} USB ports are in use`
  out.serial = freeKey(config, 'serial') ? null : 'All four serial ports are in use'
  out.efidisk0 = config.efidisk0 ? 'Already has an EFI disk'
    : bios !== 'ovmf' ? 'EFI disk needs OVMF (UEFI) firmware: change it in Firmware & machine first' : null
  out.tpmstate0 = config.tpmstate0 ? 'Already has a TPM' : null
  out.cloudinit = hasCloudinitDrive(config) ? 'Already has a Cloud-Init drive'
    : freeKey(config, 'ide', 2) || freeKey(config, 'scsi') ? null : 'No free IDE or SCSI slot'
  for (const k of Object.keys(out)) out[k] = out[k] ?? gate ?? null
  return out
}

/** Edit Settings, in order: label, panel id, and the hardware groups / rows it shows. */
export const EDIT_ITEMS = [
  { id: 'cpu', label: 'Processor (CPU)', title: 'Processor', groups: ['processor'], open: ['processor'] },
  { id: 'memory', label: 'Memory', title: 'Memory', groups: ['memory'], open: ['memory'] },
  { id: 'storage', label: 'Storage', title: 'Storage', groups: ['disks'] },
  { id: 'network', label: 'Network', title: 'Network', groups: ['network'] },
  { id: 'cdrom', label: 'CD/DVD', title: 'CD/DVD', groups: ['cdrom'], filter: 'no-cloudinit' },
  { id: 'boot', label: 'Boot order', title: 'Boot order', groups: ['boot'], open: ['boot'] },
  { id: 'firmware', label: 'Firmware & machine', title: 'Firmware & machine', groups: ['firmware'] },
  { id: 'devices', label: 'Devices (PCI, USB)', title: 'Devices', groups: ['devices'] },
  { id: 'display', label: 'Display & serial', title: 'Display & serial', groups: ['display'], open: ['display'] },
  { id: 'agent', label: 'QEMU agent', title: 'QEMU agent', groups: ['agent'], open: ['agent'] },
  { id: 'cloudinit', label: 'Cloud-Init', title: 'Cloud-Init', groups: ['cloudinit'], open: ['cloudinit'], filter: 'cloudinit' },
  { id: 'options', label: 'Options', title: 'Options' },
  { id: 'ha', label: 'High availability', title: 'High availability' },
]

/** Hardware panels opened from a row (the Hardware tab, the Storage and Network panels). */
export const ROW_PANELS = {
  'hw-edit': 'Edit', 'hw-resize': 'Resize', 'hw-move': 'Move', 'hw-detach': 'Detach', 'hw-remove': 'Remove', 'hw-destroy': 'Destroy', 'hw-regen': 'Regenerate',
  'hw-attach': 'Attach', // a container's unused volume
}

/** Every panel id the page knows (deep links: ?panel=cpu, ?panel=add-disk, ?panel=snapshots, …). */
export const PANEL_IDS = [
  ...EDIT_ITEMS.map((e) => e.id), ...ADD_ITEMS.map((a) => a.panel), ...Object.keys(ROW_PANELS).filter((p) => !CT_ONLY_PANELS.includes(p)),
  'snapshot', 'snapshots', 'rollback', 'snapshot-delete', 'backup', 'restore', 'convert', 'convert-vm', 'delete', 'pending', 'review',
  ...CT_ONLY_PANELS, // a container's (LXC-01)
]

/** The panel's title, "Processor · erp1". `extra.ct`: the guest is a container. */
export function panelTitle(panel, name, extra = {}) {
  const e = (extra.ct && CT_EDIT_ITEMS.find((x) => x.id === panel)) || EDIT_ITEMS.find((x) => x.id === panel)
  const a = (extra.ct && CT_ADD_ITEMS.find((x) => x.panel === panel)) || ADD_ITEMS.find((x) => x.panel === panel)
  const what = e ? e.title
    : a ? `Add ${a.label.replace(/ \(.*\)$/, '').replace(/^(\w)/, (c) => c.toLowerCase())}`
      : ROW_PANELS[panel] ? `${ROW_PANELS[panel]} ${extra.key ?? ''}`.trim()
        : {
          snapshot: 'Take snapshot', snapshots: 'Snapshots', rollback: `Roll back to ${extra.snap ?? ''}`.trim(),
          'snapshot-delete': `Delete snapshot ${extra.snap ?? ''}`.trim(), backup: 'Back up now', restore: 'Restore from a backup',
          convert: 'Convert to template', 'convert-vm': extra.ct ? 'Template' : 'Convert to VM', delete: extra.ct ? 'Delete container' : 'Delete VM', pending: 'Pending changes', review: extra.ct ? 'Unsaved edits' : 'Unsaved hardware edits', clone: 'Clone',
        }[panel] ?? panel
  return `${what} · ${name}`
}

/** The newest `n` snapshots (not "current"), newest first. */
export function newestSnapshots(snapshots, n = 5) {
  return [...(snapshots ?? [])].filter((s) => s.name !== 'current').sort((x, y) => (y.snaptime ?? 0) - (x.snaptime ?? 0)).slice(0, n)
}

/**
 * The header bar collapses from the right into ⋯ More: given each item's width, the space, and More's own width,
 * how many items (from the left) stay in the bar. Nothing wraps to a second row.
 * @param {number[]} widths @param {number} space @param {number} moreWidth @param {number} gap
 */
export function visibleCount(widths, space, moreWidth, gap = 6) {
  let used = moreWidth
  let n = 0
  for (const w of widths) {
    if (used + gap + w > space) break
    used += gap + w
    n += 1
  }
  return n
}

/** Pending keys → "2 changes pending restart". */
export const pendingLabel = (n) => `${n} change${n === 1 ? '' : 's'} pending restart`

/** The hardware group of a row id ("disk:scsi1" → disks), for row panels. */
export function rowGroup(rowId) {
  const kind = String(rowId).split(':')[0]
  return { processor: 'processor', memory: 'memory', disk: 'disks', unused: 'disks', net: 'network', cdrom: 'cdrom', special: 'firmware', device: 'devices' }[kind] ?? kind
}

/** The config key a row stands for ("disk:scsi1" → scsi1), if any. */
export const rowKey = (rowId) => (String(rowId).includes(':') ? String(rowId).split(':').slice(1).join(':') : null)

/** Status words for the Hardware tab: pending / raw / mapped. */
export function rowStatus(row, config, pendingKeys) {
  const out = []
  if ((row.keys ?? []).some((k) => pendingKeys.includes(k))) out.push('pending')
  if (row.raw) out.push('raw')
  const v = row.key ? config?.[row.key] : null
  if (v && /(?:^|,)mapping=/.test(String(v))) out.push('mapped')
  return out
}

export { parseProps, splitKey }
