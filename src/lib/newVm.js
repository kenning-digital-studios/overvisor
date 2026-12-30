// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// The New VM form (PROV-01): its defaults and the request body it makes. Pure, so it is tested without a browser.
//   Defaults (the work order's): q35; OVMF + EFI disk + TPM for Windows, SeaBIOS otherwise; virtio-scsi-single;
//   iothread on; discard on for thin storages; a VirtIO NIC on the usual bridge (vmbr0); the QEMU agent on.
//   Disks and NICs are VM-01's form values and models (src/lib/hw.js newDisk, net): one implementation (PROV-01 L2).
import { net, newDisk } from './hw'
import { textProblem } from './inputs'
import { getSite } from './site'
import { DNS_LABEL_RE, POOL_RE, THIN_TYPES, TAG_RE, VIRTIO_WIN_RE, defaultsFor, isWindows } from './prov'

/** The CPU model a new VM gets unless changed: it runs on every node of the cluster. */
export const DEFAULT_CPU = 'x86-64-v2-AES'

/**
 * Storages that can hold VM disks, in VM-01's imageStorages shape ({storage, type, avail, total, active, enabled})
 * plus thin, shared and nodes. `node` limits them to one node's ('auto': every node's; avail is the least free).
 * Thin and on many nodes first: the usual home for a new disk. `content`: 'rootdir' for a container's volumes (LXC-01).
 */
export function diskStorages(fleet, node, content = 'images') {
  const rows = []
  for (const s of fleet.storageConfig ?? []) {
    if (!String(s.content ?? '').split(',').includes(content)) continue
    const on = (fleet.resources ?? []).filter((r) => r.type === 'storage' && r.storage === s.storage && r.status === 'available')
    const nodes = on.map((r) => r.node).sort()
    if (node !== 'auto' && !nodes.includes(node)) continue
    if (!nodes.length) continue
    const here = node === 'auto' ? on : on.filter((r) => r.node === node)
    const avail = Math.min(...here.map((r) => (r.maxdisk ?? 0) - (r.disk ?? 0)))
    const total = Math.min(...here.map((r) => r.maxdisk ?? 0))
    rows.push({ storage: s.storage, type: s.type, avail, total, active: 1, enabled: 1, thin: THIN_TYPES.has(s.type), shared: !!s.shared, nodes })
  }
  return rows.sort((a, b) => Number(b.thin) - Number(a.thin) || b.nodes.length - a.nodes.length || a.storage.localeCompare(b.storage))
}

/** A new disk: VM-01's empty value, discard on only for thin storage. */
export const firstDisk = (storages) => ({ ...newDisk.empty(storages), discard: !!storages[0]?.thin })
/** A new NIC: VM-01's empty value on vmbr0 when there is one, firewall off (Proxmox's default). */
export function firstNic(bridges) {
  const rows = bridges.some((b) => b.iface === 'vmbr0') ? [bridges.find((b) => b.iface === 'vmbr0'), ...bridges] : bridges
  return { ...net.empty(rows), firewall: false }
}

/** A guess at the OS type from an ISO's file name (only used until the person picks one). */
export function ostypeFromIso(volid) {
  const n = String(volid ?? '').toLowerCase()
  if (/win(dows)?[-_ ]?(11|server[-_ ]?20(22|25)|20(22|25))|server[-_ ]?2025|win2025|win2022/.test(n)) return 'win11'
  if (/win(dows)?[-_ ]?10|server[-_ ]?201[69]|win201[69]/.test(n)) return 'win10'
  if (/virtio-win/.test(n)) return null
  if (/ubuntu|debian|fedora|rocky|alma|centos|arch|alpine|opensuse|nixos|talos|proxmox/.test(n)) return 'l26'
  return null
}

/**
 * PROV-02: the virtio-win ISO to offer as the drivers CD: a virtio-win*.iso the target node reaches (any ISO storage;
 * `node` 'auto': one on every node that has the install ISO; with no install ISO, review L6: one on every candidate
 * node (a shared ISO storage) when there is one, else the newest anywhere, which pins the VM: see virtioPin), the
 * highest version first. '' when none.
 * @param {Array<{volid: string, name: string, nodes: string[]}>|undefined} isos @param {string} node @param {string} installIso
 * @param {string[]} [nodes] the candidate nodes for 'auto' (default: every node in the ISO list)
 */
export function virtioIsoFor(isos, node, installIso, nodes) {
  const all = (isos ?? []).filter((i) => VIRTIO_WIN_RE.test(i.volid))
  const install = (isos ?? []).find((i) => i.volid === installIso)
  const want = node !== 'auto' ? [node] : install?.nodes ?? null
  const fits = all.filter((i) => !want || want.every((n) => i.nodes.includes(n)))
  const ver = (s) => (/virtio-win-?([\d.]+)\.iso$/i.exec(s)?.[1] ?? '').split('.').filter(Boolean).map(Number)
  const newer = (a, b) => { const x = ver(a.name); const y = ver(b.name); for (let i = 0; i < Math.max(x.length, y.length); i++) { if ((x[i] ?? -1) !== (y[i] ?? -1)) return (y[i] ?? -1) - (x[i] ?? -1) } return a.name.localeCompare(b.name) }
  if (!want) {
    const cands = candidateNodes(isos, nodes)
    const everywhere = fits.filter((i) => cands.every((n) => i.nodes.includes(n)))
    if (everywhere.length) return [...everywhere].sort(newer)[0].volid
  }
  return [...fits].sort(newer)[0]?.volid ?? ''
}

const candidateNodes = (isos, nodes) => (nodes?.length ? nodes : [...new Set((isos ?? []).flatMap((i) => i.nodes))])

/**
 * PROV-02 review L6: with node 'auto', the nodes a drivers CD limits the VM to, when its copy is not on every
 * candidate node (a node-local storage such as `local`); null when it does not limit placement (or the node is fixed).
 * The install ISO's nodes count as the candidates when it is set (it limits placement already).
 * @returns {string[]|null}
 */
export function virtioPin(isos, node, installIso, volid, nodes) {
  if (node !== 'auto' || !volid) return null
  const v = (isos ?? []).find((i) => i.volid === volid)
  if (!v) return null
  const install = (isos ?? []).find((i) => i.volid === installIso)
  const cands = install?.nodes ?? candidateNodes(isos, nodes)
  return cands.every((n) => v.nodes.includes(n)) ? null : cands.filter((n) => v.nodes.includes(n))
}

/** PROV-02: whether the drivers CD is attached: the person's choice, else on for Windows (default). */
export const virtioOn = (f) => f.virtioOn ?? isWindows(f.ostype)

/**
 * @param {'vm'|'template'} mode
 * @param {{ storages: Array<{storage: string, thin: boolean}>, bridges: Array<{iface: string}> }} ctx
 */
export function initialForm(mode, ctx) {
  const st = ctx.storages[0]
  const d = defaultsFor('l26')
  return {
    node: 'auto', vmid: '', name: '', tags: mode === 'template' ? getSite().tags.template ?? '' : '', pool: '', description: '',
    iso: '', ostype: 'l26', ostypeTouched: false,
    bios: d.bios, machine: d.machine, scsihw: d.scsihw, efi: d.efi, efiStorage: st?.storage ?? '', tpm: d.tpm, tpmStorage: st?.storage ?? '', agent: true,
    disks: [firstDisk(ctx.storages)],
    cores: '2', sockets: '1', cpu: DEFAULT_CPU, memory: '4096', balloonOn: false, balloon: '',
    nets: [firstNic(ctx.bridges)],
    start_after: false,
    // PROV-02: New template converts at once only when asked ("disk already prepared"); the drivers CD (null: on
    // for Windows) and its ISO ('' : the one virtioIsoFor finds).
    convertNow: false, virtioOn: null, virtioIso: '',
  }
}

/** Changing the OS type moves the defaults that depend on it (Windows: OVMF, EFI disk, TPM, a bigger disk and memory). */
export function withOstype(form, ostype, touched = true) {
  const d = defaultsFor(ostype)
  const wasWin = isWindows(form.ostype)
  const win = isWindows(ostype)
  const next = { ...form, ostype, ostypeTouched: form.ostypeTouched || touched, bios: d.bios, efi: d.efi, tpm: d.tpm }
  if (win && !wasWin) {
    if (next.memory === '4096') next.memory = '8192'
    if (next.disks.length === 1 && next.disks[0].size_gb === '32') next.disks = [{ ...next.disks[0], size_gb: '80' }]
  }
  if (!win && wasWin) {
    if (next.memory === '8192') next.memory = '4096'
    if (next.disks.length === 1 && next.disks[0].size_gb === '80') next.disks = [{ ...next.disks[0], size_gb: '32' }]
  }
  return next
}

const int = (s) => (/^\d+$/.test(String(s)) ? Number(s) : NaN)

/** @typedef {(field: string, msg: string) => any} Err */

/** What a VM is called: { name, vmid, tags, pool }, checked. New VM and Import. @param {any} f @param {{ names: Set<string>, usedIds: Set<number> }} ctx @param {Err} err */
export function identityOf(f, ctx, err) {
  const name = f.name.trim()
  if (!name) err('vm-name', 'Name: required')
  else if (!DNS_LABEL_RE.test(name)) err('vm-name', 'Name: letters, digits and -, not at either end, at most 63 (it becomes the hostname)')
  else if (ctx.names.has(name.toLowerCase())) err('vm-name', `Name: a guest named ${name} already exists`)
  let vmid = null
  if (String(f.vmid).trim()) {
    vmid = int(f.vmid)
    if (!(vmid >= 100 && vmid <= 999999999)) err('vm-id', 'VM ID: 100 to 999999999')
    else if (ctx.usedIds.has(vmid)) err('vm-id', `VM ID: ${vmid} is in use`)
  }
  const tags = f.tags.split(/[\s,;]+/).filter(Boolean).map((/** @type {string} */ t) => t.toLowerCase())
  for (const t of tags) if (!TAG_RE.test(t)) err('vm-tags', `Tags: “${t}” is not a tag (letters, digits, _ + . -)`)
  if (new Set(tags).size !== tags.length) err('vm-tags', 'Tags: a tag repeats')
  if (f.pool && !POOL_RE.test(f.pool)) err('vm-pool', 'Pool: not a pool name')
  return { name, vmid, tags, pool: f.pool }
}

/** Cores, sockets and memory (MiB), checked. @param {any} f @param {Err} err */
export function sizeOf(f, err) {
  const cores = int(f.cores)
  const sockets = int(f.sockets)
  const memory = int(f.memory)
  if (!(cores >= 1 && cores <= 128)) err('vm-cores', 'Cores: 1 to 128')
  if (!(sockets >= 1 && sockets <= 4)) err('vm-sockets', 'Sockets: 1 to 4')
  if (!(memory >= 16 && memory <= 4194304)) err('vm-memory', 'Memory: 16 MiB or more')
  return { cores, sockets, memory }
}

/**
 * The POST /api/v1/vms body, or the errors to fix ({field: element id, msg}). ctx.storages and ctx.bridges (VM-01's
 * shapes) let VM-01's disk and NIC checks run; without them those checks skip what they cannot know. ctx.virtioIso:
 * the virtio-win ISO found for the target node (PROV-02), used when the form names none.
 * @param {any} f @param {'vm'|'template'} mode @param {{ names: Set<string>, usedIds: Set<number>, storages?: any[], bridges?: any[], virtioIso?: string }} ctx
 */
export function toCreateBody(f, mode, ctx) {
  /** @type {Array<{field: string, msg: string}>} */
  const errors = []
  const err = (field, msg) => errors.push({ field, msg })
  const { name, vmid, tags } = identityOf(f, ctx, err)
  if (mode === 'vm' && !f.iso) err('vm-iso', 'ISO: choose the installer to boot (or deploy from a template instead)')
  const { cores, sockets, memory } = sizeOf(f, err)
  let balloon = null
  if (f.balloonOn) {
    balloon = int(f.balloon)
    if (!(balloon >= 0) || balloon > memory) err('vm-balloon', 'Minimum memory: 0 to the memory size')
  }
  // VM-01's checks and bodies for each disk and NIC (the same as on a VM's Hardware section).
  const disks = f.disks.map((d, i) => {
    const r = newDisk.diff(d, { storages: ctx.storages ?? [] })
    for (const m of r.errors) err(`disk${i}`, `Disk ${i + 1}: ${m}`)
    return r.add_disks[0]
  })
  const nets = f.nets.map((n, i) => {
    const r = net.diff(`net${i}`, {}, n, ctx.bridges ? { bridges: ctx.bridges } : {})
    for (const m of r.errors) err(`net${i}`, `Network ${i + 1}: ${m}`)
    return r.changes[`net${i}`]
  })
  if (f.description.length > 8192) err('vm-desc', 'Notes: at most 8192 characters')
  // The API's character rule (src/lib/inputs.js); a newline in the notes is fine.
  const bad = textProblem(f.description, { multiline: true })
  if (bad) err('vm-desc', `Notes: ${bad}`)
  /** @type {Record<string, any>} */
  const body = {
    node: f.node, name, ostype: f.ostype, cores, sockets, cpu: f.cpu, memory, disks, nets,
    bios: f.bios, machine: f.machine, scsihw: f.scsihw, agent: !!f.agent,
    start_after: mode === 'vm' && !!f.start_after, as_template: mode === 'template',
  }
  // PROV-02: "New template" builds a VM to install first unless "Convert immediately" is ticked.
  if (mode === 'template' && f.convertNow) body.convert_now = true
  if (vmid != null) body.vmid = vmid
  if (f.iso) body.iso = f.iso
  // PROV-02: the drivers CD. On by default for Windows, attached when an ISO is found; ticked by hand with none
  // found, it is an error at its field.
  if (virtioOn(f)) {
    const v = f.virtioIso || ctx.virtioIso || ''
    if (v && v !== f.iso) body.virtio_iso = v
    else if (f.virtioOn === true && !v) err('vm-virtio', 'VirtIO drivers CD: no virtio-win*.iso on an ISO storage of the node: upload one, or untick it')
  }
  if (balloon != null) body.balloon = balloon
  // PROV-02 re-review RR1: no ms-cert on create; Proxmox marks the enrolled certificates itself (efidisk0 ms-cert).
  if (f.bios === 'ovmf' && f.efi) body.efidisk = { storage: f.efiStorage, efitype: '4m', pre_enrolled_keys: true }
  if (f.tpm) body.tpm = { storage: f.tpmStorage, version: 'v2.0' }
  if (f.pool) body.pool = f.pool
  if (tags.length) body.tags = tags
  if (f.description.trim()) body.description = f.description
  return { body: errors.length ? null : body, errors }
}
