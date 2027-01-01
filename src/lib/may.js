// SPDX-License-Identifier: AGPL-3.0-or-later
// What the person's own Proxmox account lacks for an action, where a cluster's changes are made with it. A help only: whatever is not known is offered
// as before, and Proxmox decides. The privileges are those of docs/PVE-PRIVILEGES.md. Pure; useMay.js asks.

const POWER = ['VM.PowerMgmt']
const DISK = ['VM.Config.Disk']
const NET = ['VM.Config.Network']
const CPU = ['VM.Config.CPU']
const MEMORY = ['VM.Config.Memory']
const OPTIONS = ['VM.Config.Options']
const CDROM = ['VM.Config.CDROM']
const BOTH = {
  start: POWER, shutdown: POWER, reboot: POWER, stop: POWER, console: ['VM.Console'], migrate: ['VM.Migrate'], backup: ['VM.Backup'],
  snapshot: ['VM.Snapshot'], rollback: ['VM.Snapshot|VM.Snapshot.Rollback'], 'snapshot-delete': ['VM.Snapshot'],
  convert: ['VM.Allocate'], delete: ['VM.Allocate'], firewall: NET,
  restore: null, // to a new guest or over this one
  ha: null, // it opens the state; its buttons ask for cluster.ha
  cpu: CPU, memory: MEMORY, storage: DISK, network: NET, 'add-disk': DISK, 'add-net': NET,
  'hw:processor': CPU, 'hw:memory': MEMORY, 'hw:unused': DISK, 'hw:net': NET,
}
/**
 * Action → privileges, all of them needed ("a|b": one of the two). By the object whose path is asked; a guest's are the ids of its menus and panels, `hw:` and
 * the kind of a device's row. null: not checked, because it depends on what is chosen in the dialog, or Proxmox's documentation does not say it.
 * @type {Record<'vm'|'ct'|'storage'|'node'|'cluster', Record<string, string[]|null>>}
 */
export const NEEDS = {
  vm: {
    ...BOTH, suspend: POWER, resume: POWER, reset: POWER, options: OPTIONS,
    'convert-vm': ['VM.Allocate'], // as the way there; and VM.Config.Options when it has the template tag
    cdrom: CDROM, 'add-cdrom': CDROM, cloudinit: ['VM.Config.Cloudinit|VM.Config.Network'],
    boot: null, firmware: null, devices: null, display: null, agent: null,
    'add-pci': null, 'add-usb': null, 'add-serial': null, 'add-efi': null, 'add-tpm': null, 'add-cloudinit': null,
    'hw:disk': DISK, 'hw:cloudinit': ['VM.Config.Cloudinit|VM.Config.Network'],
    'hw:cdrom': null, // also the Cloud-Init drive
    'hw:boot': null, 'hw:firmware': null, 'hw:special': null, 'hw:hostpci': null, 'hw:usb': null, 'hw:devices': null, 'hw:display': null, 'hw:agent': null,
  },
  ct: {
    ...BOTH, clone: ['VM.Clone'], // and VM.Allocate on the number that is chosen
    options: ['VM.Config.Options|VM.Config.Network'], // its name is a network setting
    dns: NET, timezone: OPTIONS, 'console-settings': OPTIONS, nesting: ['VM.Allocate'],
    'hw:volume': DISK, 'hw:dns': NET, 'hw:timezone': OPTIONS, 'hw:console': OPTIONS, 'hw:features': ['VM.Allocate'], 'hw:other': null,
  },
  storage: {
    upload: ['Datastore.AllocateTemplate'], download: ['Datastore.AllocateTemplate'], // and one of two ways to reach the network
    delete: ['Datastore.Allocate'],
    restore: null, import: null, // the target is chosen in the dialog
  },
  node: { reboot: ['Sys.PowerMgmt'], shutdown: ['Sys.PowerMgmt'] },
  cluster: { maintenance: ['Sys.Modify'], ha: ['Sys.Console'] },
}

const LACKS = 'Your Proxmox account lacks '
/**
 * The sentence for a disabled button; null: nothing is known to be missing.
 * @param {{ path: string, privileges: string[] }|null} may @param {keyof typeof NEEDS} kind @param {string} action
 */
export function lacks(may, kind, action) {
  const need = may && Object.hasOwn(NEEDS[kind], action) ? NEEDS[kind][action] : null
  const missing = (need ?? []).filter((p) => !p.split('|').some((x) => may.privileges.includes(x)))
  return missing.length ? `${LACKS}${missing.map((p) => p.replace('|', ' or ')).join(' and ')} on ${may.path}` : null
}
/** The title of a button that is disabled for this reason; the other reasons have none. @param {string|null|undefined} reason */
export const lacksTitle = (reason) => (typeof reason === 'string' && reason.startsWith(LACKS) ? reason : undefined)
