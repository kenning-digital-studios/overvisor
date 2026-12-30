// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// What can be imported from a storage, and what the API says about one such file. The file is not trusted: the API checks
// every value, and here each one is cut and checked once more before it is shown, always as text.

import { formatBytes } from './format'
import { identityOf, sizeOf } from './newVm'
import { FILE_BASED, OSTYPES, isWindows } from './prov'

/** @typedef {{ code: string, level: 'stop'|'warn', text: string, fix: string|null }} Problem */
/**
 * @typedef {{
 *   volid: string, name: string, kind: 'ova'|'disk'|'esxi', format: string, size: number|null, seen: string|null,
 *   vm: null | { name: string, ostype: string|null, cores: number|null, sockets: number|null, memory: number|null, bios: 'seabios'|'ovmf' },
 *   disks: Array<{ key: string, file: string, size: number|null }>,
 *   nets: Array<{ key: string, model: string|null, mac: string|null }>,
 *   needs_working: boolean, working: Array<{ storage: string, avail: number|null, shared: boolean }>, problems: Problem[],
 *   host?: { server: string, unchecked_certificate: boolean },
 * }} Description  `host`: only of a VM on an ESXi host
 */

const KIND_LABEL = { ova: 'OVA', disk: 'Disk image', esxi: 'ESXi VM' }
const FORMATS = { ova: 'ova', ovf: 'ova', qcow2: 'disk', raw: 'disk', vmdk: 'disk', vmx: 'esxi' }
const MAX_TEXT = 200
const MAX_ROWS = 64

// Control, format (also the ones that turn the direction of text), separator characters
const HIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu

/** One line of text that can be shown: no hidden characters, cut. @param {any} v @param {number} [max] */
export function safeText(v, max = MAX_TEXT) {
  if (typeof v !== 'string' && typeof v !== 'number') return ''
  const chars = [...String(v).slice(0, max * 4).replace(HIDDEN, ' ').trim()]
  return chars.length > max ? `${chars.slice(0, max - 1).join('')}…` : chars.join('')
}

/** A count or a number of bytes, else null. @param {any} v */
const count = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : null)
const positive = (/** @type {any} */ v) => count(v) || null
const list = (/** @type {any} */ v) => (Array.isArray(v) ? v.slice(0, MAX_ROWS).filter((x) => x && typeof x === 'object') : [])

/** The kind of a row in the list: by its format. @param {{ format?: string }} row */
export const kindOf = (row) => (Object.hasOwn(FORMATS, row?.format ?? '') ? FORMATS[/** @type {keyof typeof FORMATS} */ (row.format)] : null)
export const kindLabel = (/** @type {string|null} */ kind) => (kind && Object.hasOwn(KIND_LABEL, kind) ? KIND_LABEL[/** @type {keyof typeof KIND_LABEL} */ (kind)] : 'Unknown')

/** The name of a row, for show only: the API's, else what follows the storage. @param {{ volid: string, name?: string }} row */
export const rowName = (row) => safeText(row.name) || safeText(String(row.volid).replace(/^[^:]+:(import\/)?/, ''))

/** The API's answer about one file, with nothing in it that is not checked. @param {any} d @returns {Description} */
export function readDescription(d) {
  const vm = d?.vm && typeof d.vm === 'object' ? d.vm : null
  return {
    volid: String(d?.volid ?? ''), name: safeText(d?.name), kind: Object.hasOwn(KIND_LABEL, d?.kind ?? '') ? d.kind : 'disk', format: safeText(d?.format, 10),
    size: positive(d?.size), seen: typeof d?.seen === 'string' ? d.seen : null,
    vm: vm && {
      name: safeText(vm.name, 63), ostype: /^[a-z0-9]{1,10}$/.test(vm.ostype ?? '') ? vm.ostype : null,
      cores: positive(vm.cores), sockets: positive(vm.sockets), memory: positive(vm.memory), bios: vm.bios === 'ovmf' ? 'ovmf' : 'seabios',
    },
    disks: list(d?.disks).map((x) => ({ key: safeText(x.key, 12), file: safeText(x.file), size: positive(x.size) })),
    nets: list(d?.nets).map((x) => ({ key: safeText(x.key, 12), model: x.model === 'unknown' ? null : safeText(x.model, 20) || null, mac: /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/.test(x.mac ?? '') ? x.mac.toUpperCase() : null })),
    needs_working: !!d?.needs_working,
    working: list(d?.working).map((x) => ({ storage: safeText(x.storage, 64), avail: count(x.avail), shared: !!x.shared })),
    // a problem of a level that is not known here is one that stops
    problems: list(d?.problems).map((x) => ({ code: safeText(x.code, 40), level: /** @type {'stop'|'warn'} */ (x.level === 'warn' ? 'warn' : 'stop'), text: safeText(x.text, 400) || 'Not described', fix: safeText(x.fix, 400) || null }))
      .sort((a, b) => Number(b.level === 'stop') - Number(a.level === 'stop')),
    ...(d?.kind === 'esxi' && d.host && typeof d.host === 'object' ? { host: { server: safeText(d.host.server, 255), unchecked_certificate: !!d.host.unchecked_certificate } } : {}),
  }
}

/** The first problem that forbids the import. @param {Description|null|undefined} d */
export const stopOf = (d) => d?.problems.find((p) => p.level === 'stop') ?? null

/** What there is to say with this disk controller: that UEFI does not start from LSI is only true of LSI. @param {Description} d @param {string|undefined} controller */
export const problemsWith = (d, controller) => d.problems.filter((p) => p.code !== 'lsi_uefi' || controller === 'lsi')

/** The warnings of a plan that the description does not say already: a disk of unknown size is in both. @param {Description} d @param {string[]} warnings */
export function newWarnings(d, warnings) {
  const sizeSaid = d.problems.some((p) => p.code === 'disk_size_unknown')
  return warnings.filter((w) => !d.problems.some((p) => p.text === w) && !(sizeSaid && /^The size of .+ is not known/.test(w)))
}

/** The ESXi host behind a storage, from the storage's settings; null for another storage. @param {any} cfg */
export const hostOf = (cfg) => (cfg?.type === 'esxi' ? { server: safeText(cfg.server, 255), unchecked: Number(cfg['skip-cert-verification']) === 1 || cfg['skip-cert-verification'] === true } : null)

/** "2 cores", "2 × 4 cores". @param {{ cores: number|null, sockets: number|null }} vm */
export function cpuText(vm) {
  if (!vm.cores) return 'Not known'
  const cores = `${vm.cores} ${vm.cores === 1 ? 'core' : 'cores'}`
  return (vm.sockets ?? 1) > 1 ? `${vm.sockets} × ${cores}` : cores
}

// ---- the form ----

/** What a VM can be made from (an .ovf alone has no disks). */
export const canImport = (/** @type {{ format?: string }} */ row) => ['ova', 'qcow2', 'raw', 'vmdk', 'vmx'].includes(row?.format ?? '')

/** The nodes that can import from a storage: a file on a node's own storage is on that node only, an ESXi host is reached from each. @param {any} cfg @param {string[]} online @param {string} from */
export const importNodes = (cfg, online, from) => (Number(cfg?.shared) || cfg?.type === 'esxi' ? online.filter((n) => !cfg.nodes || String(cfg.nodes).split(',').includes(n)) : [from])

/** A value that is not among the options stays on screen, and the error at the field says why it can not be used. @param {Array<{ value: string, label: string }>} options @param {string} value */
export const withOwn = (options, value) => (value && !options.some((o) => o.value === value) ? [{ value, label: `${value} (not here)` }, ...options] : options)

/** @typedef {{ storage: string, type: string, avail: number|null }} Target */
/**
 * The storages for the disks of a new VM, the default first: the one with the most room, and one that can be a working storage only after all others.
 * @param {Array<{ storage: string, type: string }>} storages those of the fleet on the node
 * @param {any[]|null} rows what the node says of them, with the room that Proxmox calls available; null: not read, then no room is told
 * @param {string[]} [order] the order that is on screen already: new figures do not change it
 * @returns {Target[]}
 */
export function importTargets(storages, rows, order = []) {
  const live = rows && new Map(rows.filter((r) => Number(r.active) === 1 && Number(r.enabled ?? 1) !== 0).map((r) => [r.storage, count(r.avail)]))
  const place = (/** @type {Target} */ s) => (order.includes(s.storage) ? order.indexOf(s.storage) : order.length)
  return storages.filter((s) => !live || live.has(s.storage)).map((s) => ({ storage: s.storage, type: s.type, avail: live?.get(s.storage) ?? null }))
    .sort((a, b) => place(a) - place(b) || Number(FILE_BASED.has(a.type)) - Number(FILE_BASED.has(b.type)) || (b.avail ?? -1) - (a.avail ?? -1))
}

/** A target or working storage to choose, with its room. @param {{ storage: string, avail: number|null }} s */
export const storageOption = (s) => ({ value: s.storage, label: s.avail == null ? s.storage : `${s.storage} (${formatBytes(s.avail)} free)` })

export const CONTROLLERS = [{ value: 'virtio-scsi', label: 'VirtIO SCSI' }, { value: 'sata', label: 'SATA' }, { value: 'pvscsi', label: 'VMware PVSCSI' }, { value: 'lsi', label: 'LSI Logic' }]
export const NET_MODELS = [{ value: 'virtio', label: 'VirtIO' }, { value: 'e1000e', label: 'E1000E' }, { value: 'e1000', label: 'E1000' }, { value: 'vmxnet3', label: 'VMXNET3' }]
export const SATA_MAX = 6
export const NETS_MAX = 8

/**
 * @typedef {{ key: string, bridge: string, vlan: string, model: string, keep_mac: boolean }} NetForm  '' = the default
 * @typedef {{
 *   name: string, vmid: string, ostype: string, cores: string, sockets: string, memory: string, bios: string, controller: string, target: string, working: string,
 *   disks: Array<{ key: string, storage: string, take: boolean }>, nets: NetForm[], pool: string, tags: string, agent: boolean,
 * }} ImportForm  controller, target, working and a disk's storage: '' = the default
 * @typedef {{ node: string, storage: string, volume: string, seen: string|null } & Record<string, any>} ImportBody
 * @typedef {{ node: string, targets: string[], bridges: string[]|null, names: Set<string>, usedIds: Set<number> }} FormCtx  `targets`: the default first; `bridges` null: not read
 */

/** @param {string} key @returns {NetForm} */
const newNet = (key) => ({ key, bridge: '', vlan: '', model: '', keep_mac: false })

/** The form as the description fills it; for a disk image there is nothing to fill in. @param {Description} d @returns {ImportForm} */
export function importForm(d) {
  const { vm } = d
  const text = (/** @type {number|null|undefined} */ n) => (n ? String(n) : '')
  return {
    name: vm?.name ?? '', vmid: '', ostype: vm?.ostype ?? '', cores: text(vm?.cores), sockets: text(vm?.sockets) || '1', memory: text(vm?.memory), bios: vm?.bios ?? 'seabios',
    controller: '', target: '', working: '', disks: d.disks.map((x) => ({ key: x.key, storage: '', take: true })),
    nets: vm ? d.nets.slice(0, NETS_MAX).map((x) => newNet(x.key)) : [newNet('net0')], pool: '', tags: '', agent: false,
  }
}

/** What fills the form: when this is another one, the file has changed. @param {Description} d */
export const filledFrom = (d) => JSON.stringify([d.vm, d.disks, d.nets])

/** VirtIO only for the system that surely has its drivers. @param {string} ostype */
export const importDefaults = (ostype) => (ostype === 'l26' ? { controller: 'virtio-scsi', model: 'virtio' } : { controller: 'sata', model: 'e1000e' })

/** Why the defaults of a Windows VM are others; for another choice the plan has its warning. @param {ImportForm} f */
export function driverNote(f) {
  const own = (f.controller && f.controller !== 'sata') || f.nets.some((n) => n.model && n.model !== 'e1000e')
  return isWindows(f.ostype) && !own ? 'SATA and E1000E: Windows starts without extra drivers.' : null
}

/** The OS types to choose from, with the description's own. @param {string} ostype */
export const osOptions = (ostype) => [...(ostype ? [] : [{ value: '', label: 'Choose…' }]), ...OSTYPES.map((o) => ({ value: o.id, label: o.label })), ...(ostype && !OSTYPES.some((o) => o.id === ostype) ? [{ value: ostype, label: ostype }] : [])]

/** A new card gets a key the description does not have, so that it is not taken for one of its cards. @param {ImportForm} f @param {Description} d */
export function addNet(f, d) {
  const keys = Array.from({ length: NETS_MAX }, (_, i) => `net${i}`).filter((k) => !f.nets.some((n) => n.key === k))
  const key = keys.find((k) => !d.nets.some((n) => n.key === k)) ?? keys[0]
  return key ? { ...f, nets: [...f.nets, newNet(key)] } : f
}

export const defaultBridge = (/** @type {string[]|null} */ bridges) => (bridges?.includes('vmbr0') ? 'vmbr0' : bridges?.[0] ?? '')

/** The form with its defaults filled in: what is on screen and what is sent. @param {ImportForm} f @param {Description} d @param {FormCtx} ctx */
export function effective(f, d, ctx) {
  const std = importDefaults(f.ostype)
  return {
    controller: f.controller || std.controller, target: f.target || ctx.targets[0] || '',
    working: !d.needs_working ? null : f.working || (d.working.length === 1 ? d.working[0].storage : ''),
    nets: f.nets.map((n) => ({ ...n, model: n.model || std.model, bridge: n.bridge || defaultBridge(ctx.bridges), mac: d.nets.find((x) => x.key === n.key)?.mac ?? null })),
  }
}

/**
 * The body of the plan and of the import, or the errors to fix. Never a path: the volume is the one of the list, the disks are named by their keys.
 * @param {ImportForm} f @param {Description} d @param {string} storage @param {FormCtx} ctx
 * @returns {{ body: ImportBody|null, errors: Array<{ field: string, msg: string }> }}
 */
export function importBody(f, d, storage, ctx) {
  /** @type {Array<{ field: string, msg: string }>} */
  const errors = []
  const err = (/** @type {string} */ field, /** @type {string} */ msg) => errors.push({ field, msg })
  const e = effective(f, d, ctx)
  const { name, vmid, tags, pool } = identityOf(f, ctx, err)
  if (!f.ostype) err('vm-ostype', 'OS type: choose one')
  const size = sizeOf(f, err)
  const taken = f.disks.filter((x) => x.take)
  if (!taken.length) err('imp-disks', 'Disks: take at least one')
  if (e.controller === 'sata' && taken.length > SATA_MAX) err('imp-controller', `Disk controller: SATA has room for ${SATA_MAX} disks, not ${taken.length}: choose another one or take fewer disks`)
  if (e.controller === 'lsi' && f.bios === 'ovmf') err('imp-controller', 'Disk controller: UEFI can not start from LSI Logic: choose another one')
  if (!e.target) err('imp-target', `Target storage: ${ctx.node} has none for disk images`)
  else if (!ctx.targets.includes(e.target)) err('imp-target', `Target storage: ${e.target} is not on ${ctx.node}`)
  for (const x of taken) if (x.storage && !ctx.targets.includes(x.storage)) err(`imp-${x.key}`, `Disk ${x.key}: ${x.storage} is not on ${ctx.node}`)
  // with none at all the description says so itself
  if (d.needs_working && d.working.length && !d.working.some((w) => w.storage === e.working)) err('imp-working', e.working ? `Working storage: ${e.working} is not on ${ctx.node}` : 'Working storage: choose one')
  if (!ctx.bridges && e.nets.length) err('imp-nets', `Network: the bridges of ${ctx.node} could not be read`)
  for (const n of ctx.bridges ? e.nets : []) {
    if (!n.bridge) err(`imp-${n.key}`, `${n.key}: choose a bridge`)
    else if (!ctx.bridges?.includes(n.bridge)) err(`imp-${n.key}`, `${n.key}: ${n.bridge} is not on ${ctx.node}`)
    if (n.vlan && !(/^\d{1,4}$/.test(n.vlan) && Number(n.vlan) >= 1 && Number(n.vlan) <= 4094)) err(`imp-${n.key}-vlan`, `${n.key}: VLAN 1 to 4094`)
  }
  if (errors.length) return { body: null, errors }
  return {
    errors,
    body: {
      node: ctx.node, storage, volume: d.volid, seen: d.seen, name, vmid, ostype: f.ostype, ...size, bios: f.bios, controller: e.controller, target: e.target, working: e.working,
      disks: f.disks.map((x) => ({ key: x.key, storage: x.storage || null, take: x.take })),
      nets: e.nets.map((n) => ({ key: n.key, bridge: n.bridge, vlan: n.vlan ? Number(n.vlan) : null, model: n.model, keep_mac: !!(n.keep_mac && n.mac) })),
      pool: pool || null, tags, agent: f.agent,
    },
  }
}

// ---- several VMs of an ESXi host ----

export const BATCH_MAX = 20

/**
 * @typedef {{ target: string, bridge: string, vlan: string, names: Record<string, string>, ids: Record<string, string> }} BatchForm  the names and IDs by volid; '' or none = the default
 * @typedef {{ volid: string, name: string, d: Description|null, error?: string }} BatchVm  `error`: why it could not be read
 * @typedef {{ volid: string, name: string, vmid: string, size: number|null, out: { text: string, fix: string|null }|null, body: ImportBody|null, errors: Array<{ field: string, msg: string }>, warnings: Problem[] }} BatchRow
 */

/** @returns {BatchForm} */
export const batchForm = () => ({ target: '', bridge: '', vlan: '', names: {}, ids: {} })

/** The full size of all disks, null when one is not known. @param {Description} d */
const disksSize = (d) => (d.disks.length && d.disks.every((x) => x.size) ? d.disks.reduce((n, x) => n + (x.size ?? 0), 0) : null)

/**
 * One row for each VM, and what is sent. A VM that something stops, or that needs a choice which is not in this dialog, is left out (`out`).
 * `errors`: all that is to be fixed first; those of a VM are in its row too.
 * @param {BatchVm[]} vms @param {BatchForm} f @param {string} storage @param {FormCtx & { avail: Record<string, number> }} ctx
 * @returns {{ rows: BatchRow[], items: ImportBody[], errors: Array<{ field: string, msg: string }>, bytes: number, target: string, bridge: string }}
 */
export function batchOf(vms, f, storage, ctx) {
  const target = f.target || ctx.targets[0] || ''
  const bridge = f.bridge || defaultBridge(ctx.bridges)
  /** @type {Map<string, string>} */
  const common = new Map()
  const names = new Set(ctx.names)
  const usedIds = new Set(ctx.usedIds)
  let bytes = 0
  const rows = vms.map((v, i) => {
    const { d } = v
    const stop = d ? stopOf(d) : null
    const form = d && importForm(d)
    const name = f.names[v.volid] ?? form?.name ?? v.name
    const vmid = f.ids[v.volid] ?? ''
    /** @type {BatchRow} */
    const row = { volid: v.volid, name, vmid, size: d && disksSize(d), out: null, body: null, errors: [], warnings: d && form ? problemsWith(d, importDefaults(form.ostype).controller).filter((p) => p.level === 'warn') : [] }
    if (!d || !form) return { ...row, out: { text: v.error ?? 'It could not be read', fix: null } }
    if (stop) return { ...row, out: stop }
    const made = importBody({ ...form, name, vmid, target, nets: form.nets.map((n) => ({ ...n, bridge, vlan: f.vlan })) }, d, storage, { ...ctx, names, usedIds })
    for (const e of made.errors) {
      const net = /^imp-net\d(-vlan)?$/.exec(e.field)
      if (e.field === 'vm-name' || e.field === 'vm-id') row.errors.push({ field: `${e.field}-${i}`, msg: e.msg })
      else if (net) common.set(net[1] ? 'imp-vlan' : 'imp-bridge', e.msg.replace(/^net\d: /, net[1] ? '' : 'Bridge: '))
      else if (e.field === 'imp-nets') common.set('imp-bridge', e.msg)
      else if (e.field === 'imp-target') common.set(e.field, e.msg)
      else return { ...row, errors: [], out: { text: e.msg, fix: 'Import it on its own, where this can be changed' } }
    }
    names.add(name.trim().toLowerCase())
    if (vmid) usedIds.add(Number(vmid))
    bytes += d.disks.reduce((n, x) => n + (x.size ?? 0), 0)
    return { ...row, body: made.body }
  })
  const avail = ctx.avail[target]
  if (!common.has('imp-target') && Number.isFinite(avail) && bytes > avail) common.set('imp-target', `Target storage: ${target} has ${formatBytes(avail)} free, and ${formatBytes(bytes)} are needed`)
  const errors = [...[...common].map(([field, msg]) => ({ field, msg })), ...rows.flatMap((r) => r.errors)]
  return { rows, items: errors.length ? [] : rows.flatMap((r) => (r.body ? [r.body] : [])), errors, bytes, target, bridge }
}
