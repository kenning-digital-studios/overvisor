// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01: what the page says about a container. Pure functions over the API's answers: its `ct` block, its config for the
// plain options, its pending rows. Nothing here takes a Proxmox property string apart: the API did that (api/app/lxcview.py).
import { formatBytes } from './format'
import { ACTIONS } from './vm'

/** The panels that act on a container; those that edit it are lib/ctEdit.js CT_EDITORS. */
export const CT_PANELS = ['snapshot', 'snapshots', 'rollback', 'snapshot-delete', 'backup', 'restore', 'clone', 'convert', 'delete', 'ha']

// The VM page's panels for things that a container does not have, in scope or not (a typed link opens them).
const HAS_NO = {
  cdrom: 'CD/DVD drive', 'add-cdrom': 'CD/DVD drive', boot: 'boot order', firmware: 'firmware or machine type', devices: 'virtual PCI or USB devices',
  'add-pci': 'virtual PCI devices', 'add-usb': 'virtual USB devices', display: 'display or serial port', 'add-serial': 'serial port', agent: 'QEMU agent',
  cloudinit: 'Cloud-Init drive', 'add-cloudinit': 'Cloud-Init drive', 'hw-regen': 'Cloud-Init drive', 'add-efi': 'EFI disk', 'add-tpm': 'TPM',
}
/** Why a panel of the VM page says nothing about this container. @param {string} panel @param {boolean} [template] */
export function ctPanelReason(panel, template = false) {
  if (panel === 'convert-vm') return template ? 'A container template cannot be turned back' : 'Not a template'
  return `A container has no ${HAS_NO[panel] ?? 'such setting'}`
}

/** @param {string|undefined} type Proxmox's guest type, or the kind in its HA resource id */
export const guestWord = (type) => (type === 'lxc' || type === 'ct' ? 'CT' : 'VM')

const EFFECT = {
  start: 'Starts the container.',
  shutdown: 'Shuts the container down cleanly.',
  reboot: 'Shuts the container down and starts it again.',
  stop: 'Ends every process in the container at once. Unsaved data is lost.',
  migrate: 'Moves the container to another node. A running container restarts.',
  console: "Opens the container's console.",
  snapshot: "Saves the state of the container's disks so you can roll back to it.",
  backup: 'Runs a backup now, to a storage you choose.',
}
/** The actions a container has. It cannot be reset; Proxmox calls its suspend and resume experimental. */
export const CT_ACTIONS = ACTIONS.filter((a) => EFFECT[a.id]).map((a) => ({ ...a, effect: EFFECT[a.id] }))

/** The Power menu's items (lib/vmMenus.js powerItems) without what a container does not have. @param {(id: string) => string|null} [why] its own reasons */
export function ctPower({ main, hard }, why) {
  const own = (list) => list.filter((p) => EFFECT[p.id]).map((p) => ({ ...p, effect: EFFECT[p.id], ...(why ? { reason: why(p.id) } : {}) }))
  return { main: own(main), hard: own(hard) }
}

/** The VM page's tabs, with Resources in the place of Hardware. */
export const ctTabs = (tabs) => tabs.map((t) => (t.id === 'hardware' ? { id: 'resources', label: 'Resources', path: 'resources' } : t))

/**
 * What the page may say about this container: `ct` and `config` only when they are this container's and hold something.
 * The page stays mounted from one guest to the next, so an answer or an error can still be the previous guest's (`own` is
 * false, useAsync.js): that is "loading", as is everything else that says nothing about this container yet.
 * @param {{ data?: any, error?: any, loading?: boolean, own?: boolean }} detail @param {number} vmid
 * @returns {{ state: 'loading'|'unreadable'|'ok', data: any, why: string|null }}
 */
export function ctDetail(detail, vmid) {
  const loading = /** @type {const} */ ({ state: 'loading', data: null, why: null })
  if (detail.own === false) return loading
  const d = detail.data
  if (d && (d.status?.vmid == null || Number(d.status.vmid) === vmid)) {
    if (d.ct && Object.keys(d.config ?? {}).length) return { state: 'ok', data: d, why: null }
    return { state: 'unreadable', data: null, why: null }
  }
  if (detail.error) return { state: 'unreadable', data: null, why: String(detail.error.message ?? detail.error) }
  return d === null && detail.own ? { state: 'unreadable', data: null, why: null } : loading
}

/**
 * What Proxmox did not answer in this read of the page (tried on a test cluster): a task that holds the guest keeps these reads
 * open, so the API leaves them out: `snapshots` is null, not empty, and the live values of `status` are null.
 * @param {{ snapshots?: any[]|null, status?: any, unanswered?: string[] }|null|undefined} data
 */
export const unreadParts = (data) => ({
  snapshots: !!data && data.snapshots == null,
  live: !!data && (data.status?.uptime === null || !!data.unanswered?.includes('status')),
})
/** @param {'snapshots'|'live values'} what @param {string} [kind] @param {string|null} [task] what holds it, when the API knows: "Rollback has been running since 08:00" */
export const unreadText = (what, kind, task) => `${task ? `${task}: ` : ''}Proxmox does not answer for this ${kind === 'ct' ? 'container' : 'VM'}'s ${what} while ${task ? 'this' : 'a'} task holds it. They come back when the task ends.`

/** The header's chips, all neutral: they say what the container is, not how it is doing. */
export function ctChips(ct, template = false) {
  return [
    ...(ct ? [ct.unprivileged ? { id: 'unprivileged', label: 'Unprivileged' } : { id: 'privileged', label: 'Privileged' }] : []),
    ...(ct?.nesting ? [{ id: 'nesting', label: 'Nesting' }] : []),
    ...(template ? [{ id: 'template', label: 'Template' }] : []),
    ...(ct && !ct.managed ? [{ id: 'not-managed', label: 'Not managed' }] : []),
  ]
}

const OS = {
  debian: 'Debian', devuan: 'Devuan', ubuntu: 'Ubuntu', centos: 'CentOS', fedora: 'Fedora', opensuse: 'openSUSE', archlinux: 'Arch Linux',
  alpine: 'Alpine', gentoo: 'Gentoo', nixos: 'NixOS', unmanaged: 'Unmanaged',
}
/** @param {string|undefined} ostype */
export const osLabel = (ostype) => (ostype ? OS[ostype] ?? ostype : 'Not set')

const count = (n, one) => `${n} ${one}${Number(n) === 1 ? '' : 's'}`
const join = (parts) => parts.filter(Boolean).join(' · ')
const mib = (n) => formatBytes(Number(n) * 2 ** 20)

/** "2 cores"; without `cores` Proxmox gives the container every core of the node (`cpus` in its status). */
export const coresText = (config, status) => (config.cores ? count(config.cores, 'core') : `all of the node's cores${status?.cpus ? ` (${status.cpus})` : ''}`)

const address = (v, ip, gw) => (!ip ? null : join([
  ip === 'dhcp' ? `${v} by DHCP` : ip === 'auto' ? `${v} by SLAAC` : ip === 'manual' ? `${v} set in the container` : ip, gw && `gateway ${gw}`]))

function netText(n) {
  return join([
    n.name, n.bridge, address('IPv4', n.ip, n.gw), address('IPv6', n.ip6, n.gw6), !n.ip && !n.ip6 && 'no address set', n.hwaddr,
    n.tag != null && `VLAN ${n.tag}`, n.mtu != null && `MTU ${n.mtu}`, n.rate != null && `limit ${n.rate} MB/s`, n.firewall && 'firewall on', n.link_down && 'disconnected',
  ])
}

const VOLUME_TYPE = { volume: 'Mount point', bind: 'Bind mount', device: 'Device mount' }
const volumeId = (v) => (v.storage ? `${v.storage}:${v.volume}` : v.volume)
function volumeText(v) {
  return join([
    v.key !== 'rootfs' && (v.mp ?? 'no path'), v.kind === 'volume' ? volumeId(v) : `the node's ${v.volume}`, v.size != null && formatBytes(v.size),
    v.ro && 'read-only', !v.backup && 'not backed up', v.idmap && 'own ID mapping', ...v.options,
  ])
}

/**
 * The rows of the Resources tab. `keys` are the config keys a row stands for (its pending changes); a pending change of an
 * option that has no row gets one of its own, so that none is left out.
 * @param {{ config: Record<string, any>, ct: any, status?: any, pending?: Record<string, any> }} p
 * @returns {Array<{ id: string, key: string, type: string, summary: string, keys: string[], prose?: boolean }>}
 */
export function ctRows({ config, ct, status = null, pending = {} }) {
  const row = (id, type, summary, keys = [id], key = keys.join(', ')) => ({ id, key, type, summary, keys })
  const swap = config.swap ?? (status?.maxswap != null ? status.maxswap / 2 ** 20 : null)
  const rows = [
    row('memory', 'Memory', config.memory != null ? mib(config.memory) : formatBytes(status?.maxmem)),
    row('swap', 'Swap', swap == null ? 'Not set' : Number(swap) === 0 ? 'None' : mib(swap)),
    row('cores', 'CPU', join([coresText(config, status), Number(config.cpulimit) ? `limit ${count(config.cpulimit, 'CPU')}` : 'no limit', config.cpuunits != null && `weight ${config.cpuunits}`]),
      ['cores', 'cpulimit', 'cpuunits']),
    ...ct.volumes.map((v) => row(v.key, v.key === 'rootfs' ? 'Root disk' : VOLUME_TYPE[v.kind], volumeText(v))),
    ...ct.unused.map((u) => row(u.key, 'Unused volume', volumeId(u))),
    ...ct.nets.map((n) => row(n.key, 'Network', netText(n))),
    row('dns', 'DNS', join([config.nameserver && `servers ${config.nameserver}`, config.searchdomain && `search ${config.searchdomain}`]) || "The node's settings", ['nameserver', 'searchdomain']),
    row('features', 'Features', [...(ct.nesting ? ['nesting'] : []), ...ct.features].join(', ') || 'None'),
    row('console', 'Console', join([
      config.cmode ?? 'tty (default)', config.cmode === 'shell' && 'root shell without sign-in', count(config.tty ?? 2, 'tty'), Number(config.console ?? 1) === 0 && '/dev/console off']),
    ['cmode', 'tty', 'console']),
    ...(config.entrypoint ? [row('entrypoint', 'Entrypoint', String(config.entrypoint))] : []),
    ...(ct.env_names.length ? [row('env', 'Environment', ct.env_names.join(', '))] : []),
    ...(ct.lxc_keys.length ? [row('lxc', 'Raw LXC options', ct.lxc_keys.join(', '))] : []),
    // what the policy names and nothing above shows: as Proxmox has it
    ...Object.keys(config).filter((k) => /^dev\d+$/.test(k) && config[k] != null).sort().map((k) => row(k, 'Device', String(config[k]))),
    ...(config.hookscript ? [row('hookscript', 'Hook script', String(config.hookscript))] : []),
    ...(config.timezone ? [row('timezone', 'Time zone', String(config.timezone))] : []),
    ...(config.startup ? [row('startup', 'Startup order', String(config.startup))] : []),
    ...(String(config.description ?? '').trim() ? [{ ...row('description', 'Description', String(config.description).trim()), prose: true }] : []),
  ]
  // an option the policy has no name for: the API gives its name with the value null (rule 10)
  const named = new Set(rows.flatMap((r) => r.keys))
  rows.push(...Object.keys(config).filter((k) => config[k] === null && !named.has(k)).sort().map((k) => row(k, 'Unknown option', 'Value not shown')))
  const shown = new Set(rows.flatMap((r) => r.keys))
  const other = Object.keys(pending).filter((k) => !shown.has(k)).map((k) => row(k, 'Option', pending[k].secret ? 'Value not shown' : pending[k].value == null ? 'Not set' : String(pending[k].value)))
  return [...rows, ...other]
}
