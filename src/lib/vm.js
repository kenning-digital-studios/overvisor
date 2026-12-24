// SPDX-License-Identifier: AGPL-3.0-or-later
// VM model helpers: disks, host-bound hardware, actions and their availability.
import { splitTags } from './format'
import { hasTag } from './site'

const DISK_KEY = /^(scsi|sata|ide|virtio|efidisk|tpmstate|unused)\d+$/

/** Parse "1G", "500G", "4M" (Proxmox size suffixes) to bytes. */
export function parseSize(s) {
  const m = /^(\d+(?:\.\d+)?)([KMGT]?)$/i.exec(String(s ?? ''))
  if (!m) return null
  const mult = { '': 1, K: 1024, M: 1024 ** 2, G: 1024 ** 3, T: 1024 ** 4 }[m[2].toUpperCase()]
  return Math.round(Number(m[1]) * mult)
}

/**
 * Disks from a VM config. A cloud-init drive is a volume and moves with the VM; an empty CD drive is not a disk.
 * @param {Record<string, any>} config
 * @param {Array<{storage: string, shared?: number}>} storageConfig
 */
export function parseDisks(config, storageConfig) {
  const sharedSet = new Set(storageConfig.filter((s) => Number(s.shared) === 1).map((s) => s.storage))
  return Object.keys(config)
    .filter((k) => DISK_KEY.test(k))
    .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
    .map((key) => {
      const [vol, ...opts] = String(config[key]).split(',')
      const o = Object.fromEntries(opts.map((x) => x.split('=')).map(([k, v]) => [k, v ?? '1']))
      if (!vol.includes(':')) return null // "none" (empty drive) or a raw path
      const [storage, volume] = vol.split(/:(.*)/s)
      const isCdrom = o.media === 'cdrom'
      const isCloudinit = /cloudinit/.test(volume)
      if (isCdrom && !isCloudinit && volume === '') return null
      return {
        key, storage, volume, size: parseSize(o.size), sizeLabel: o.size ?? null,
        shared: sharedSet.has(storage), isCdrom, isCloudinit, isIso: isCdrom && !isCloudinit,
        backup: o.backup !== '0',
      }
    })
    .filter(Boolean)
}

/** Things that pin a VM to its current host: PCI(e) passthrough, host USB, raw host devices in args. */
export function hostBindings(config) {
  const out = []
  for (const k of Object.keys(config).filter((k) => /^hostpci\d+$/.test(k)).sort()) {
    out.push({ kind: 'pci', key: k, detail: String(config[k]).split(',')[0] })
  }
  for (const k of Object.keys(config).filter((k) => /^usb\d+$/.test(k)).sort()) {
    const v = String(config[k])
    if (/host=/.test(v) && !/spice/.test(v)) out.push({ kind: 'usb', key: k, detail: v.split(',')[0] })
  }
  const devs = [...String(config.args ?? '').matchAll(/file=(\/dev\/[^,\s]+)/g)].map((m) => m[1])
  if (devs.length) out.push({ kind: 'args', key: 'args', detail: devs.join(', ') })
  return out
}

/** One line on why a host-bound VM cannot move. */
export function bindingReason(config, nodeName) {
  const b = hostBindings(config)
  if (!b.length) return null
  const pci = b.filter((x) => x.kind === 'pci')
  const tags = splitTags(config.tags)
  const what = pci.length ? (hasTag(tags, 'gpu') ? "this host's GPU" : "this host's PCI device") : "this host's devices"
  const parts = b.map((x) => (x.kind === 'args' ? `raw devices ${x.detail}` : `${x.key} ${x.detail}`))
  return `Bound to ${what}${nodeName ? ` (${nodeName})` : ''}: ${parts.join('; ')}`
}

// The VM page's action bar (ACT-01). `confirm`: 'inline' = a one-line confirm under the bar (it can be undone or is
// harmless), 'typed' = the confirm dialog with the guest's name typed (it cannot), 'dialog' = its own dialog (migrate).
export const ACTIONS = [
  { id: 'start', label: 'Start', effect: 'Powers the VM on.', confirm: 'inline' },
  { id: 'shutdown', label: 'Shut down', effect: 'Asks the guest OS to shut down cleanly (ACPI).', confirm: 'inline' },
  { id: 'reboot', label: 'Reboot', effect: 'Asks the guest OS to restart cleanly.', confirm: 'inline' },
  { id: 'suspend', label: 'Suspend', effect: 'Pauses the VM in memory; Resume continues it.', confirm: 'inline' },
  { id: 'resume', label: 'Resume', effect: 'Continues a paused VM.', confirm: 'inline' },
  { id: 'stop', label: 'Stop (hard)', effect: 'Cuts power immediately, like pulling the plug. Unsaved data is lost.', confirm: 'typed', danger: true },
  { id: 'reset', label: 'Reset (hard)', effect: 'Restarts immediately, like pressing the reset button. Unsaved data is lost.', confirm: 'typed', danger: true },
  { id: 'migrate', label: 'Migrate', effect: 'Moves the VM to another node.', confirm: 'dialog' },
  { id: 'console', label: 'Console', effect: "Opens the VM's screen (VNC) under this bar; Pop out puts it in a window of its own.", confirm: 'console' },
  { id: 'snapshot', label: 'Snapshot', effect: 'Saves the current disk state (and RAM, if chosen) so you can roll back to it.', confirm: 'inline' },
  { id: 'backup', label: 'Backup', effect: 'Runs a backup to Proxmox Backup Server now.', confirm: 'inline' },
]

/**
 * Which actions are available and, if not, why. Pure: the same input always yields the same answer.
 * @param {{ status: string, template?: boolean, config?: Record<string, any>|null, node?: string }} vm
 */
export function actionStates(vm) {
  const running = vm.status === 'running'
  const paused = vm.status === 'paused'
  const stopped = vm.status === 'stopped'
  const s = {}
  const set = (id, reason) => (s[id] = { disabled: !!reason, reason: reason || null })
  if (vm.template) {
    for (const a of ACTIONS) set(a.id, 'This is a template: clone it to run it')
    return s
  }
  set('start', running ? 'Already running' : paused ? 'Paused: use Resume' : null)
  set('shutdown', stopped ? 'Already stopped' : null)
  set('reboot', stopped ? 'Not running' : null)
  set('suspend', running ? null : paused ? 'Already paused' : 'Not running')
  set('resume', paused ? null : 'Not paused')
  set('stop', stopped ? 'Already stopped' : null)
  set('reset', stopped ? 'Not running' : null)
  const bound = vm.config ? bindingReason(vm.config, vm.node) : null
  set('migrate', bound)
  set('console', running || paused ? null : 'Not running')
  set('snapshot', null)
  set('backup', null)
  return s
}
