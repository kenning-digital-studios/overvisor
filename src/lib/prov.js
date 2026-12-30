// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// PROV-01's planning, the same as api/app/prov.py: the exact create parameters, the node choice, which templates can
// be linked-cloned, names and addresses for a batch. The UI uses it for the live preview, the e2e mock for its
// answers; the API decides. src/lib/prov.cases.json holds cases both sides must answer alike (pytest and vitest).

import { getSite } from './site.js'

export { CIUSER_RE as LINUX_USER_RE } from './inputs.js'

export const GIB = 1024 ** 3
export const MIB = 1024 ** 2

// Formats (apidoc, or pve-common where apidoc only names the format): the same patterns as the API.
export const DNS_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/
export const POOL_RE = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$/
export const TAG_RE = /^[A-Za-z0-9_][A-Za-z0-9_+.-]{0,63}$/

export const OSTYPES = [
  { id: 'l26', label: 'Linux 6.x – 2.6 kernel' }, { id: 'win11', label: 'Windows 11 / Server 2022 / 2025' },
  { id: 'win10', label: 'Windows 10 / Server 2016 / 2019' }, { id: 'win8', label: 'Windows 8 / Server 2012' },
  { id: 'win7', label: 'Windows 7 / Server 2008 R2' }, { id: 'l24', label: 'Linux 2.4 kernel' },
  { id: 'solaris', label: 'Solaris / illumos' }, { id: 'other', label: 'Other' },
]
export const isWindows = (/** @type {string|null|undefined} */ t) => !!t && /^w/.test(t)
export const BUS_MAX = { scsi: 31, virtio: 16, sata: 6, ide: 4 }
// Not in apidoc: from pve-storage's plugins (as app/prov.py).
export const THIN_TYPES = new Set(['lvmthin', 'zfspool', 'rbd', 'dir', 'nfs', 'cifs', 'btrfs', 'glusterfs', 'cephfs'])
const LINKED_TYPES = new Set(['lvmthin', 'zfspool', 'rbd', 'btrfs'])
const LINKED_IF_QCOW2 = new Set(['dir', 'nfs', 'cifs', 'glusterfs', 'cephfs'])
/** Storages with a path: those with disk images can be the working storage of an import (as app/imports.py). */
export const FILE_BASED = new Set([...LINKED_IF_QCOW2, 'btrfs'])

/** One line on full vs linked, for the deploy form. */
export const CLONE_TRADEOFF = {
  full: 'Full clone: an independent copy. Slower and uses the whole disk size, but the template can change or go away.',
  linked: 'Linked clone: instant and small, but it depends on the template, which can then not be deleted while clones exist.',
}

/** @param {number} n */
export const gib = (n) => `${(n / GIB).toFixed(1)} GiB`

/** The new VM's defaults for an OS type (the work order's): q35; OVMF + EFI disk + TPM for Windows, else SeaBIOS. */
export function defaultsFor(ostype) {
  const win = isWindows(ostype)
  return { bios: win ? 'ovmf' : 'seabios', efi: win, tpm: win && ['win11', 'win10'].includes(ostype), machine: 'q35', scsihw: 'virtio-scsi-single' }
}

/** @param {number} count @param {string[]|null|undefined} names @param {string|null|undefined} pattern @param {number} [first] */
export function expandNames(count, names, pattern, first = 1) {
  if (names) return [...names]
  return Array.from({ length: count }, (_, i) => String(pattern ?? '').replace('{n}', String(first + i)))
}

/**
 * scsi0, scsi1, virtio0 … in the order given; ide2 is the CD-ROM's when an ISO is attached, ide0 the drivers CD's
 * when the virtio-win ISO is (PROV-02).
 */
export function diskKeys(disks, iso, virtio = false) {
  const taken = new Set([...(iso ? [2] : []), ...(virtio ? [0] : [])])
  /** @type {Record<string, number>} */
  const nxt = {}
  return disks.map((d) => {
    nxt[d.bus] ??= 0
    while (d.bus === 'ide' && taken.has(nxt[d.bus])) nxt[d.bus] += 1
    return `${d.bus}${nxt[d.bus]++}`
  })
}

/** PROV-02: a VM made by "New template" to be installed first; Convert to template turns the tag into "template". */
export const BUILD_TAG = 'template-build'

/**
 * PROV-02 review L3: the template's volumes that are base images (`base-…` anywhere in the volume name): disks, EFI
 * vars, TPM state and unused disks; CD-ROMs are left out. Mirrors base_volume_blockers' first test in app/prov.py.
 * @param {Record<string, any>|null|undefined} config @returns {string[]} the slots, like ['efidisk0', 'scsi0']
 */
export function baseImageSlots(config) {
  return Object.keys(config ?? {}).sort().filter((k) => {
    if (!/^(?:(?:scsi|virtio|sata|ide)\d{1,2}|efidisk0|tpmstate0|unused\d{1,3})$/.test(k)) return false
    const [vol, ...opts] = String(config[k]).split(',')
    if (!vol.includes(':') || opts.includes('media=cdrom')) return false
    return vol.split(':').slice(1).join(':').split('/').some((x) => x.startsWith('base-'))
  })
}
/** PROV-02: "New template" without "Convert immediately": create a VM to install, do not convert now. */
/**
 * PROV-02 (mirror of prov.template_tags_after_build): a template-build VM's tags once it is a template:
 * template-build becomes the site's template tag (once). null when it has no template-build tag.
 * @param {string[]} tags @returns {string[]|null}
 */
export function tagsAfterBuild(tags) {
  if (!(tags ?? []).some((t) => t.toLowerCase() === BUILD_TAG)) return null
  const out = []
  for (const t of tags) {
    const x = t.toLowerCase() === BUILD_TAG ? getSite().tags.template : t
    if (x && !out.some((y) => y.toLowerCase() === x.toLowerCase())) out.push(x)
  }
  return out
}

export const isBuild = (body) => !!body?.as_template && !body?.convert_now
/** The tags of a template-build VM: the form's, without the template tag (it is not one yet), plus template-build. */
export const buildTags = (tags) => [...(tags ?? []).filter((t) => ![getSite().tags.template, BUILD_TAG].includes(t.toLowerCase())), BUILD_TAG]
/** A virtio-win driver ISO's volume ID (any ISO storage). */
export const VIRTIO_WIN_RE = /^[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]:iso\/virtio-win[A-Za-z0-9._+-]{0,240}\.iso$/i

/** What a Windows installer has no driver for in this create body: [] when not Windows or nothing VirtIO. */
export function needsVirtioDrivers(body) {
  if (!isWindows(body?.ostype)) return []
  const disks = body.disks ?? []
  const out = []
  if (disks.some((d) => d.bus === 'scsi') && String(body.scsihw ?? '').startsWith('virtio-scsi')) out.push('VirtIO SCSI disk')
  if (disks.some((d) => d.bus === 'virtio')) out.push('VirtIO block disk')
  if ((body.nets ?? []).some((n) => (n.model || 'virtio') === 'virtio')) out.push('VirtIO network card')
  return out
}

// The disk, NIC, EFI and TPM values mirror VM-01's builders in api/app/hardware.py (build_new_disk, build_net,
// to_param), which the API uses for create since PROV-01's L2: props in that order, None left out, booleans 1/0.
const joinProps = (props, defaultKey) => Object.entries(props).filter(([, v]) => v != null)
  .map(([k, v]) => { const s = typeof v === 'boolean' ? (v ? '1' : '0') : String(v); return k === defaultKey ? s : `${k}=${s}` }).join(',')

export function diskValue(d) {
  return joinProps({ file: `${d.storage}:${d.size_gb}`, format: d.format, cache: d.cache, discard: d.discard, iothread: d.iothread, ssd: d.ssd, backup: d.backup }, 'file')
}

export function netValue(n) {
  const mac = n.macaddr ?? null
  const head = mac ? { [n.model]: mac } : { model: n.model }
  return joinProps({ ...head, bridge: n.bridge, firewall: n.firewall, link_down: n.link_down, tag: n.tag, mtu: n.mtu, queues: n.queues, rate: n.rate, trunks: n.trunks }, mac ? null : 'model')
}

/** The exact parameters POST nodes/{node}/qemu gets for a create body. @returns {Record<string, any>} */
export function createParams(body, vmid) {
  /** @type {Record<string, any>} */
  const p = { vmid, name: body.name, ostype: body.ostype }
  if (body.iso) p.ide2 = `${body.iso},media=cdrom`
  if (body.virtio_iso) p.ide0 = `${body.virtio_iso},media=cdrom`
  p.bios = body.bios
  p.machine = body.machine
  p.scsihw = body.scsihw
  if (body.efidisk) {
    const e = body.efidisk
    p.efidisk0 = joinProps({ file: `${e.storage}:1`, efitype: e.efitype || '4m', 'pre-enrolled-keys': !!e.pre_enrolled_keys }, 'file')
  }
  if (body.tpm) p.tpmstate0 = joinProps({ file: `${body.tpm.storage}:1`, version: body.tpm.version || 'v2.0' }, 'file')
  const disks = body.disks ?? []
  const keys = diskKeys(disks, !!body.iso, !!body.virtio_iso)
  keys.forEach((k, i) => { p[k] = diskValue(disks[i]) })
  p.cores = body.cores
  p.sockets = body.sockets
  p.cpu = body.cpu
  p.memory = String(body.memory)
  if (body.balloon != null) p.balloon = body.balloon
  ;(body.nets ?? []).forEach((n, i) => { p[`net${i}`] = netValue(n) })
  // PROV-02: the boot disk (the first), the install ISO and the first NIC; never the drivers CD.
  const order = [...keys.slice(0, 1), ...(body.iso ? ['ide2'] : []), ...(body.nets?.length ? ['net0'] : [])]
  if (order.length) p.boot = `order=${order.join(';')}`
  if (body.agent) p.agent = 'enabled=1'
  if (body.pool) p.pool = body.pool
  const tags = isBuild(body) ? buildTags(body.tags) : body.tags
  if (tags?.length) p.tags = tags.join(';')
  if (body.description) p.description = body.description
  if (body.start_after) p.start = 1
  return p
}

const sortedSet = (xs) => [...new Set(xs)].sort()

/**
 * Pick a node. nodes: [{node, online, maxmem, mem, storages, bridges|null, maintenance}]. fixed: the person's choice
 * (checked, not picked). only: {node: reason} limits the candidates. Throws Error(reason) when nothing fits.
 * @returns {{ chosen: string, auto: boolean, why: string, candidates: Array<{node: string, free_mem: number, ok: boolean, missing: string[]}> }}
 */
export function chooseNode(nodes, needStorages, needBridges, memoryMib, fixed = null, only = null) {
  const st = sortedSet(needStorages)
  const br = sortedSet(needBridges)
  const rows = [...nodes].sort((a, b) => (a.node < b.node ? -1 : a.node > b.node ? 1 : 0)).map((n) => {
    const missing = []
    if (!n.online) missing.push('offline')
    if (n.maintenance) missing.push('in maintenance mode')
    if (only && !(n.node in only)) missing.push(Object.values(only)[0])
    const have = new Set(n.storages ?? [])
    for (const s of st) if (!have.has(s)) missing.push(`no storage ${s}`)
    if (n.bridges == null && br.length) missing.push('bridges unknown')
    else { const b = new Set(n.bridges ?? []); for (const x of br) if (!b.has(x)) missing.push(`no bridge ${x}`) }
    if (n.maxmem && memoryMib * MIB > n.maxmem) missing.push(`only ${gib(n.maxmem)} of memory`)
    const free = Math.max(0, Math.trunc(n.maxmem || 0) - Math.trunc(n.mem || 0))
    return { node: n.node, free_mem: free, ok: !missing.length, missing }
  })
  const what = [st.join(', '), br.join(', ')].filter(Boolean).join(' and ') || 'what it needs'
  if (fixed != null) {
    const row = rows.find((r) => r.node === fixed)
    if (!row) throw new Error(`${fixed} is not a node of this cluster`)
    if (!row.ok) throw new Error(`${fixed} cannot take it: ${row.missing.join('; ')}`)
    return { chosen: fixed, auto: false, why: `${fixed}, as chosen`, candidates: rows }
  }
  const ok = rows.filter((r) => r.ok).sort((a, b) => b.free_mem - a.free_mem || (a.node < b.node ? -1 : 1))
  if (!ok.length) throw new Error(`No node has ${what}: ${rows.map((r) => `${r.node}: ${r.missing.join(', ')}`).join('; ')}`)
  const best = ok[0]
  let why
  if (ok.length === 1 && only && best.node in only) why = `${best.node} is the only node it can go to: ${only[best.node]} (${gib(best.free_mem)} free)`
  else if (ok.length === 1) why = `${best.node} is the only node with ${what} (${gib(best.free_mem)} free)`
  else why = `${best.node} has the most free memory (${gib(best.free_mem)}) of the ${ok.length} nodes with ${what}`
  return { chosen: best.node, auto: true, why, candidates: rows }
}

/** Why a linked clone of these volumes is impossible ([] = possible). */
export function linkedCloneBlockers(volumes, types) {
  const out = []
  for (const v of volumes) {
    if (v.kind === 'cloudinit' || v.kind === 'iso') continue
    const t = types[v.storage] ?? 'unknown'
    if (LINKED_TYPES.has(t) || (LINKED_IF_QCOW2.has(t) && v.volume.endsWith('.qcow2'))) continue
    const what = LINKED_IF_QCOW2.has(t) ? `${t}, ${v.volume.includes('.') ? v.volume.split('.').pop() : 'raw'}` : t
    out.push(`${v.slot} is on ${v.storage} (${what}), which cannot hold linked clones`)
  }
  return out
}

// ---- IPv4, for the static address of a batch ----

/** @param {string} s @returns {number|null} */
export function ipToInt(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s)
  if (!m) return null
  const o = m.slice(1).map(Number)
  if (o.some((x) => x > 255) || m.slice(1).some((x) => x.length > 1 && x.startsWith('0'))) return null
  return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3]
}
export const intToIp = (n) => [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.')

/** "10.20.0.200/24" → {ip, prefix, network, broadcast} or null. */
export function parseCidr(s) {
  const m = /^([\d.]+)\/(\d{1,2})$/.exec(String(s ?? ''))
  const ip = m ? ipToInt(m[1]) : null
  const prefix = m ? Number(m[2]) : NaN
  if (ip == null || !(prefix >= 0 && prefix <= 32)) return null
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  const network = (ip & mask) >>> 0
  return { ip, prefix, network, broadcast: (network | (~mask >>> 0)) >>> 0 }
}

/** ipconfig0 for the index-th VM of a batch: dhcp, or the static address plus index. */
export function ipconfig(ci, index) {
  const ip = ci?.ipconfig0
  if (!ip) return null
  if (ip.mode === 'dhcp') return 'ip=dhcp'
  const c = parseCidr(ip.ip)
  if (!c) return null
  return `ip=${intToIp(c.ip + index)}/${c.prefix},gw=${ip.gw}`
}

/** Errors for a batch's static addresses (the API checks the bridge's subnet too). @returns {string[]} */
export function addressErrors(ci, count) {
  const ip = ci?.ipconfig0
  if (!ip || ip.mode !== 'static') return []
  const c = parseCidr(ip.ip)
  if (!c) return ['Address: an IPv4 address with its prefix, like 10.20.0.200/24']
  const gw = ipToInt(ip.gw ?? '')
  if (gw == null) return ['Gateway: an IPv4 address']
  const net = `${intToIp(c.network)}/${c.prefix}`
  if (((gw & (c.prefix ? (0xffffffff << (32 - c.prefix)) >>> 0 : 0)) >>> 0) !== c.network) return [`The gateway ${ip.gw} is not in ${net}`]
  const out = []
  for (let i = 0; i < count; i++) {
    const a = c.ip + i
    if (a <= c.network || a >= c.broadcast) out.push(`${intToIp(a)} is not a host address of ${net}`)
    else if (a === gw) out.push(`${intToIp(a)} is the gateway`)
  }
  return out
}

// SSH keys and cloud-init values: the shared rules (src/lib/inputs.js), re-exported for the pages and the e2e mock.
export { SSH_KEY_TYPES, sshKeyProblem } from './inputs.js'

/** The OS icon for a template summary. */
export const osIconOf = (t) => t?.os ?? 'other'
