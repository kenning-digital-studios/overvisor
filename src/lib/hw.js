// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: a QEMU VM's hardware as rows, and each row's form ⇄ the API's PUT /hardware body. Pure: no React, no
// fetch, so the VM page (VmHardware.jsx) and PROV-01's create wizard can share it, and vitest can check all of it.
// Value shapes are api/app/hardware.py's models; formats and ranges come from apidoc (docs/reference/).

import { ciuserProblem, nameserversProblem, searchdomainsProblem, sshKeyProblem, sshKeysProblem, textProblem } from './inputs'

/** "virtio=BC:24:..,bridge=vmbr0,tag=20" → { virtio: 'BC:24:..', bridge: 'vmbr0', tag: '20' }; the first bare part is `defaultKey`. */
export function parseProps(value, defaultKey) {
  const out = {}
  String(value ?? '').split(',').forEach((part, i) => {
    if (!part) return
    const at = part.indexOf('=')
    if (at > 0) out[part.slice(0, at)] = part.slice(at + 1)
    else if (i === 0) out[defaultKey] = part
  })
  return out
}

const INDEXED = /^(scsi|virtio|sata|ide|net|ipconfig|hostpci|usb|serial|unused)(0|[1-9][0-9]{0,2})$/
export const LIMITS = { scsi: 30, virtio: 15, sata: 5, ide: 3, net: 31, ipconfig: 31, hostpci: 15, usb: 14, serial: 3, unused: 255 }
export const DISK_BUSES = ['scsi', 'virtio', 'sata', 'ide']

/** 'scsi3' → ['scsi', 3]; null for anything else. */
export function splitKey(key) {
  const m = INDEXED.exec(key)
  if (!m || Number(m[2]) > LIMITS[m[1]]) return null
  return [m[1], Number(m[2])]
}
const byIndex = (a, b) => (splitKey(a)?.[1] ?? 0) - (splitKey(b)?.[1] ?? 0) || a.localeCompare(b)

/** 'disk' | 'cdrom' | 'cloudinit' | 'none' for a disk key's value. */
export function diskKind(value) {
  const p = parseProps(value, 'file')
  const f = p.file ?? ''
  if (p.media === 'cdrom' && f.includes('cloudinit')) return 'cloudinit'
  if (p.media === 'cdrom') return 'cdrom'
  if (!f || f === 'none') return 'none'
  return 'disk'
}

/** Proxmox sizes ("100G", "4M", "512") → GiB (number). */
export function sizeGiB(size) {
  const m = /^(\d+(?:\.\d+)?)([KMGT]?)$/i.exec(String(size ?? ''))
  if (!m) return null
  const f = { '': 1 / 1024 ** 3, K: 1 / 1024 ** 2, M: 1 / 1024, G: 1, T: 1024 }[m[2].toUpperCase()]
  return Number(m[1]) * f
}

/** The boot order: `order=scsi0;ide2;net0`, or the legacy form plus `bootdisk`. */
export function bootOrder(config) {
  const p = parseProps(config.boot, 'legacy')
  if (p.order) return p.order.split(';').filter(Boolean)
  return config.bootdisk ? [config.bootdisk] : []
}

/** The first disk in the boot order that holds a disk (removing it needs the typed name). */
export function bootDisk(config) {
  return bootOrder(config).find((k) => k in config && (splitKey(k)?.[0] ?? '') && DISK_BUSES.includes(splitKey(k)[0]) && diskKind(config[k]) === 'disk') ?? null
}

export const netKeys = (config) => Object.keys(config).filter((k) => splitKey(k)?.[0] === 'net').sort(byIndex)

// ---- rows ----

export const GROUPS = [
  { id: 'processor', label: 'Processor' },
  { id: 'memory', label: 'Memory' },
  { id: 'disks', label: 'Disks' },
  { id: 'network', label: 'Network' },
  { id: 'cdrom', label: 'CD/DVD' },
  { id: 'boot', label: 'Boot' },
  { id: 'firmware', label: 'Firmware/Machine' },
  { id: 'devices', label: 'Devices' },
  { id: 'display', label: 'Display/Serial' },
  { id: 'agent', label: 'Agent' },
  { id: 'cloudinit', label: 'Cloud-Init' },
]

const CPU_KEYS = ['cores', 'sockets', 'cpu', 'numa', 'vcpus', 'cpulimit', 'cpuunits', 'affinity']
const MEMORY_KEYS = ['memory', 'balloon', 'shares']
const FIRMWARE_KEYS = ['bios', 'machine', 'ostype', 'scsihw']
export const CLOUDINIT_KEYS = ['ciuser', 'cipassword', 'citype', 'sshkeys', 'nameserver', 'searchdomain', 'ciupgrade']

/**
 * The VM's hardware as rows: { id, group, kind, key?, label, summary, keys }. `keys` are the config keys the row
 * shows (pending changes on any of them mark the row).
 */
export function hardwareRows(config) {
  const rows = []
  const add = (r) => rows.push(r)
  const cpu = parseProps(config.cpu, 'cputype')
  const sockets = Number(config.sockets ?? 1)
  const cores = Number(config.cores ?? 1)
  add({ id: 'processor', group: 'processor', kind: 'processor', label: 'Processor', keys: CPU_KEYS,
    summary: `${sockets * cores} vCPU (${sockets} socket${sockets > 1 ? 's' : ''} × ${cores} core${cores > 1 ? 's' : ''}) · ${cpu.cputype ?? 'kvm64 (default)'}${cpu.flags ? ` · ${cpu.flags}` : ''}` })
  const mem = Number(parseProps(config.memory, 'current').current ?? 512)
  const balloon = config.balloon
  add({ id: 'memory', group: 'memory', kind: 'memory', label: 'Memory', keys: MEMORY_KEYS,
    summary: `${fmtMiB(mem)}${balloon === undefined || balloon === null ? ' · ballooning' : Number(balloon) === 0 ? ' · no ballooning' : ` · at least ${fmtMiB(Number(balloon))}`}` })

  const diskKeys = Object.keys(config).filter((k) => DISK_BUSES.includes(splitKey(k)?.[0] ?? '')).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
  for (const k of diskKeys) {
    const kind = diskKind(config[k])
    const p = parseProps(config[k], 'file')
    if (kind === 'disk') {
      const opts = ['cache', 'discard', 'iothread', 'ssd'].filter((o) => p[o] && p[o] !== '0').map((o) => (p[o] === '1' ? o : `${o}=${p[o]}`))
      if (p.backup === '0') opts.push('no backup')
      add({ id: `disk:${k}`, group: 'disks', kind: 'disk', key: k, label: `Hard disk (${k})`, keys: [k],
        summary: `${p.file}${p.size ? ` · ${p.size}` : ''}${opts.length ? ` · ${opts.join(', ')}` : ''}` })
    } else {
      add({ id: `cdrom:${k}`, group: 'cdrom', kind: 'cdrom', key: k, label: kind === 'cloudinit' ? `Cloud-init drive (${k})` : `CD/DVD drive (${k})`, keys: [k],
        summary: kind === 'cloudinit' ? p.file : kind === 'none' ? 'empty' : p.file, cloudinit: kind === 'cloudinit' })
    }
  }
  // PROV-02 re-review RR1: efidisk0's ms-cert is Proxmox's own marker of the Microsoft certificates it enrolled: shown
  // here, never sent on create.
  for (const k of ['efidisk0', 'tpmstate0']) {
    if (config[k]) {
      const p = parseProps(config[k], 'file')
      add({ id: `special:${k}`, group: 'firmware', kind: 'special', key: k, label: k === 'efidisk0' ? 'EFI disk' : 'TPM state', keys: [k],
        summary: `${p.file}${p.efitype ? ` · ${p.efitype}` : ''}${p.version ? ` · TPM ${p.version}` : ''}${p['pre-enrolled-keys'] === '1' ? ' · keys enrolled' : ''}${p['ms-cert'] ? ` · Microsoft certificates ${p['ms-cert']}` : ''}` })
    }
  }
  for (const k of Object.keys(config).filter((x) => splitKey(x)?.[0] === 'unused').sort(byIndex)) {
    add({ id: `unused:${k}`, group: 'disks', kind: 'unused', key: k, label: `Unused disk (${k})`, keys: [k], summary: String(config[k]) })
  }
  for (const k of netKeys(config)) {
    const n = netFrom(config[k])
    add({ id: `net:${k}`, group: 'network', kind: 'net', key: k, label: `Network device (${k})`, keys: [k],
      summary: `${n.model}${n.macaddr ? ` ${n.macaddr}` : ''} · ${n.bridge || 'no bridge (NAT)'}${n.tag !== '' ? ` · VLAN ${n.tag}` : ''}${n.firewall ? ' · firewall' : ''}${n.link_down ? ' · disconnected' : ''}` })
  }
  const order = bootOrder(config)
  add({ id: 'boot', group: 'boot', kind: 'boot', label: 'Boot order', keys: ['boot', 'bootdisk'], summary: order.length ? order.join(', ') : 'default' })
  add({ id: 'firmware', group: 'firmware', kind: 'firmware', label: 'Firmware and machine', keys: FIRMWARE_KEYS,
    summary: [config.bios === 'ovmf' ? 'UEFI (OVMF)' : 'SeaBIOS', parseProps(config.machine, 'type').type ?? 'i440fx (default)', config.ostype ? `OS ${config.ostype}` : null, config.scsihw ?? 'lsi (default)'].filter(Boolean).join(' · ') })
  for (const k of Object.keys(config).filter((x) => ['hostpci', 'usb'].includes(splitKey(x)?.[0] ?? '')).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))) {
    const p = parseProps(config[k], splitKey(k)[0] === 'hostpci' ? 'host' : 'host')
    const raw = !p.mapping && p.host && p.host !== 'spice'
    add({ id: `device:${k}`, group: 'devices', kind: splitKey(k)[0], key: k, label: splitKey(k)[0] === 'hostpci' ? `PCI device (${k})` : `USB device (${k})`, keys: [k],
      summary: p.mapping ? `mapping ${p.mapping}` : p.host === 'spice' ? 'SPICE redirection' : `host ${p.host ?? '?'}`, raw })
  }
  add({ id: 'devices', group: 'devices', kind: 'devices', label: 'Hotplug and tablet', keys: ['hotplug', 'tablet'],
    summary: `hotplug ${config.hotplug === undefined ? 'network, disk, usb (default)' : String(config.hotplug) === '0' ? 'off' : String(config.hotplug).replaceAll(',', ', ')} · tablet ${String(config.tablet ?? '1') === '0' ? 'off' : 'on'}` })
  const serials = Object.keys(config).filter((x) => splitKey(x)?.[0] === 'serial').sort(byIndex)
  add({ id: 'display', group: 'display', kind: 'display', label: 'Display and serial ports', keys: ['vga', 'serial0', 'serial1', 'serial2', 'serial3'],
    summary: `${parseProps(config.vga, 'type').type ?? 'std (default)'}${serials.length ? ` · ${serials.map((s) => `${s} ${config[s]}`).join(', ')}` : ' · no serial port'}` })
  const ag = parseProps(config.agent, 'enabled')
  add({ id: 'agent', group: 'agent', kind: 'agent', label: 'QEMU guest agent', keys: ['agent'],
    summary: ag.enabled === '1' ? `on${ag.fstrim_cloned_disks === '1' ? ' · trim after move/clone' : ''}${ag['freeze-fs'] === '0' ? ' · no freeze' : ''}` : 'off' })
  const hasCi = diskKeys.some((k) => diskKind(config[k]) === 'cloudinit')
  const ips = Object.keys(config).filter((x) => splitKey(x)?.[0] === 'ipconfig').sort(byIndex)
  add({ id: 'cloudinit', group: 'cloudinit', kind: 'cloudinit', label: 'Cloud-Init', keys: [...CLOUDINIT_KEYS, ...ips, ...netKeys(config).map((n) => `ipconfig${splitKey(n)[1]}`)],
    summary: hasCi || config.ciuser || ips.length ? [config.ciuser ? `user ${config.ciuser}` : null, config.cipassword_set === true ? 'password set' : null, ...ips.map((k) => `${k.replace('ipconfig', 'net')} ${parseProps(config[k], 'ip').ip ?? parseProps(config[k], 'ip').ip6 ?? 'dhcp'}`)].filter(Boolean).join(' · ') || 'drive present' : 'no cloud-init drive',
    hasDrive: hasCi })
  return rows
}

export function fmtMiB(mib) {
  if (!Number.isFinite(mib)) return '?'
  return mib % 1024 === 0 ? `${mib / 1024} GiB` : `${mib} MiB`
}

// ---- forms: from the config, and back to { changes, delete, add_disks, errors, warnings } ----

const n = (v) => (v === '' || v === null || v === undefined ? null : Number(v))
const isInt = (v) => /^\d+$/.test(String(v))
const res = () => ({ changes: {}, delete: [], add_disks: [], errors: [], warnings: [] })
const b = (v) => String(v ?? '0') === '1'

/** Processor. ctx.node: { maxcpu } (the guest's node). */
export const processor = {
  from(config) {
    const cpu = parseProps(config.cpu, 'cputype')
    return {
      cores: String(config.cores ?? 1), sockets: String(config.sockets ?? 1), type: cpu.cputype ?? '',
      flags: cpu.flags ? cpu.flags.split(';').filter(Boolean) : [], numa: b(config.numa),
      vcpus: config.vcpus === undefined ? '' : String(config.vcpus), cpulimit: config.cpulimit === undefined ? '' : String(config.cpulimit),
      cpuunits: config.cpuunits === undefined ? '' : String(config.cpuunits), affinity: config.affinity ?? '',
    }
  },
  diff(was, now, ctx = {}) {
    const r = res()
    for (const k of ['cores', 'sockets']) {
      if (!isInt(now[k]) || Number(now[k]) < 1) r.errors.push(`${k === 'cores' ? 'Cores' : 'Sockets'}: a whole number, 1 or more`)
      else if (now[k] !== was[k]) r.changes[k] = Number(now[k])
    }
    const total = Number(now.sockets) * Number(now.cores)
    const max = ctx.node?.maxcpu
    if (max && total > max) r.errors.push(`${total} vCPUs is more than ${ctx.node.node ?? 'the node'} has (${max} CPUs)`)
    else if (max && total > max * 0.8 && total > Number(was.sockets) * Number(was.cores)) r.warnings.push(`${total} of the node's ${max} CPUs`)
    if (now.type !== was.type || now.flags.join(';') !== was.flags.join(';')) {
      if (!now.type) r.delete.push('cpu')
      else r.changes.cpu = { type: now.type, flags: now.flags }
    }
    if (now.numa !== was.numa) r.changes.numa = now.numa
    const opt = (k, ok, label, conv = Number) => {
      if (now[k] === was[k]) return
      if (now[k] === '') { r.delete.push(k); return }
      if (!ok(now[k])) { r.errors.push(label); return }
      r.changes[k] = conv(now[k])
    }
    opt('vcpus', (v) => isInt(v) && Number(v) >= 1 && Number(v) <= total, `vCPUs (hotplugged): 1 to ${total} (sockets × cores)`)
    opt('cpulimit', (v) => /^\d+(\.\d+)?$/.test(v) && Number(v) <= 128, 'CPU limit: 0 to 128 (0 = no limit)')
    opt('cpuunits', (v) => isInt(v) && Number(v) >= 1 && Number(v) <= 262144, 'CPU units: 1 to 262144')
    opt('affinity', (v) => /^\d{1,4}(-\d{1,4})?(,\d{1,4}(-\d{1,4})?)*$/.test(v), 'CPU affinity: host CPU numbers and ranges, e.g. 0,5,8-11', String)
    return r
  },
}

/** Memory in MiB. ctx.node: { maxmem } in bytes. */
export const memory = {
  from(config) {
    const mem = String(parseProps(config.memory, 'current').current ?? 512)
    return { memory: mem, ballooning: config.balloon === undefined || Number(config.balloon) !== 0, balloon: config.balloon === undefined || Number(config.balloon) === 0 ? '' : String(config.balloon), shares: config.shares === undefined ? '' : String(config.shares) }
  },
  diff(was, now, ctx = {}) {
    const r = res()
    const mem = Number(now.memory)
    if (!isInt(now.memory) || mem < 16) r.errors.push('Memory: a whole number of MiB, 16 or more')
    else {
      if (now.memory !== was.memory) r.changes.memory = mem
      const maxMiB = ctx.node?.maxmem ? Math.floor(ctx.node.maxmem / 2 ** 20) : null
      if (maxMiB && mem > maxMiB) r.errors.push(`${fmtMiB(mem)} is more than ${ctx.node.node ?? 'the node'}'s memory (${fmtMiB(maxMiB)})`)
      else if (maxMiB && mem > maxMiB * 0.8) r.warnings.push(`${Math.round((mem / maxMiB) * 100)} % of ${ctx.node.node ?? 'the node'}'s memory (${fmtMiB(maxMiB)})`)
    }
    if (now.ballooning !== was.ballooning || now.balloon !== was.balloon) {
      if (!now.ballooning) r.changes.balloon = 0
      else if (now.balloon === '') r.delete.push('balloon')
      else if (!isInt(now.balloon) || Number(now.balloon) > mem) r.errors.push('Minimum memory: a whole number of MiB, at most the memory')
      else r.changes.balloon = Number(now.balloon)
      if (r.delete.includes('balloon') && was.balloon === '' && was.ballooning) r.delete = r.delete.filter((k) => k !== 'balloon')
    }
    if (now.shares !== was.shares) {
      if (now.shares === '') r.delete.push('shares')
      else if (!isInt(now.shares) || Number(now.shares) > 50000) r.errors.push('Shares: 0 to 50000')
      else r.changes.shares = Number(now.shares)
    }
    return r
  },
}

export const CACHE_MODES = ['none', 'writethrough', 'writeback', 'unsafe', 'directsync']

/** An existing disk's options (the volume and size are not form fields; resize and move are their own actions). */
export const disk = {
  from(value) {
    const p = parseProps(value, 'file')
    return { cache: p.cache ?? '', discard: p.discard === 'on', iothread: b(p.iothread), ssd: b(p.ssd), backup: p.backup !== '0' }
  },
  diff(key, was, now) {
    const r = res()
    const bus = splitKey(key)?.[0]
    const v = { media: 'disk' }
    let changed = false
    if (now.cache !== was.cache) { v.cache = now.cache || null; changed = true }
    if (now.discard !== was.discard) { v.discard = now.discard ? 'on' : null; changed = true }
    for (const k of ['iothread', 'ssd', 'backup']) if (now[k] !== was[k]) { v[k] = now[k]; changed = true }
    if (now.iothread && !['virtio', 'scsi'].includes(bus)) r.errors.push('IO thread: virtio and SCSI disks only')
    if (now.ssd && bus === 'virtio') r.errors.push('SSD emulation is not available on virtio disks')
    if (changed) r.changes[key] = v
    return r
  },
}

/** A new disk. ctx.storages: NodeStorage rows with images content (free space). */
export const newDisk = {
  empty(storages = []) {
    const first = storages.find((s) => s.active && s.enabled !== 0) ?? storages[0]
    return { bus: 'scsi', storage: first?.storage ?? '', size_gb: '32', format: '', cache: '', discard: true, iothread: true, ssd: false, backup: true }
  },
  diff(now, ctx = {}) {
    const r = res()
    if (!now.storage) r.errors.push('Choose a storage')
    if (!isInt(now.size_gb) || Number(now.size_gb) < 1 || Number(now.size_gb) > 65536) r.errors.push('Size: 1 to 65536 GiB')
    if (now.iothread && !['virtio', 'scsi'].includes(now.bus)) r.errors.push('IO thread: virtio and SCSI disks only')
    if (now.ssd && now.bus === 'virtio') r.errors.push('SSD emulation is not available on virtio disks')
    const st = (ctx.storages ?? []).find((s) => s.storage === now.storage)
    if (st && Number.isFinite(st.avail) && Number(now.size_gb) * 1024 ** 3 > st.avail) {
      r.warnings.push(`${now.size_gb} GiB is more than the ${fmtGiB(st.avail)} free on ${st.storage}${st.type === 'lvmthin' || st.type === 'zfspool' ? ' (thin: allowed, but it can fill up)' : ''}`)
    }
    const d = { bus: now.bus, storage: now.storage, size_gb: Number(now.size_gb) }
    if (now.format) d.format = now.format
    if (now.cache) d.cache = now.cache
    if (now.discard) d.discard = 'on'
    if (now.iothread) d.iothread = true
    if (now.ssd) d.ssd = true
    if (!now.backup) d.backup = false
    r.add_disks.push(d)
    return r
  },
}

export const fmtGiB = (bytes) => (bytes >= 1024 ** 4 ? `${(bytes / 1024 ** 4).toFixed(1)} TiB` : `${Math.floor(bytes / 1024 ** 3)} GiB`)

export const NET_MODELS = ['virtio', 'e1000', 'e1000e', 'vmxnet3', 'rtl8139', 'e1000-82540em', 'e1000-82544gc', 'e1000-82545em', 'i82551', 'i82557b', 'i82559er', 'ne2k_isa', 'ne2k_pci', 'pcnet']
const MAC_RE = /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/

/** A NIC's value → form fields. */
export function netFrom(value) {
  const p = parseProps(value, 'model')
  let model = p.model ?? ''
  let macaddr = p.macaddr ?? ''
  for (const m of NET_MODELS) if (p[m] !== undefined) { model = m; macaddr = p[m] }
  return { model: model || 'virtio', macaddr, bridge: p.bridge ?? '', tag: p.tag ?? '', firewall: b(p.firewall), link_down: b(p.link_down), mtu: p.mtu ?? '', rate: p.rate ?? '', trunks: p.trunks ?? '', queues: p.queues ?? '' }
}

/** A NIC: the whole value is sent (the API keeps the MAC unless it changed). ctx.bridges: Bridge rows of the node. */
export const net = {
  from: netFrom,
  empty(bridges = []) { return { ...netFrom(''), bridge: bridges[0]?.iface ?? 'vmbr0', firewall: true } },
  diff(key, was, now, ctx = {}) {
    const r = res()
    const same = JSON.stringify(was) === JSON.stringify(now)
    if (!now.bridge) r.errors.push('Choose a bridge')
    const br = (ctx.bridges ?? []).find((x) => x.iface === now.bridge)
    if (ctx.bridges && now.bridge && !br) r.errors.push(`There is no bridge ${now.bridge} on this node`)
    if (now.tag !== '' && (!isInt(now.tag) || Number(now.tag) < 1 || Number(now.tag) > 4094)) r.errors.push('VLAN tag: 1 to 4094')
    if (now.tag !== '' && br && !Number(br.bridge_vlan_aware)) r.warnings.push(`${br.iface} is not VLAN-aware: Proxmox tags through a VLAN subinterface`)
    if (now.trunks && br && !Number(br.bridge_vlan_aware)) r.errors.push('Trunks need a VLAN-aware bridge')
    if (now.trunks && !/^\d{1,4}(-\d{1,4})?(;\d{1,4}(-\d{1,4})?)*$/.test(now.trunks)) r.errors.push('Trunks: VLAN IDs and ranges separated by ;')
    if (now.macaddr && (!MAC_RE.test(now.macaddr) || parseInt(now.macaddr.slice(0, 2), 16) & 1)) r.errors.push('MAC address: XX:XX:XX:XX:XX:XX, unicast')
    if (now.mtu !== '' && (now.model !== 'virtio' || !isInt(now.mtu) || Number(now.mtu) < 1 || Number(now.mtu) > 65520)) r.errors.push('MTU: virtio only, 1 to 65520 (1 = the bridge MTU)')
    if (now.rate !== '' && !/^\d+(\.\d+)?$/.test(now.rate)) r.errors.push('Rate limit: MB/s, a number')
    if (now.queues !== '' && (!isInt(now.queues) || Number(now.queues) > 64)) r.errors.push('Queues: 0 to 64')
    if (!same) {
      const v = { model: now.model, bridge: now.bridge }
      if (now.tag !== '') v.tag = Number(now.tag)
      if (now.firewall) v.firewall = true
      if (now.link_down) v.link_down = true
      if (now.macaddr && now.macaddr.toUpperCase() !== String(was.macaddr).toUpperCase()) v.macaddr = now.macaddr.toUpperCase()
      if (now.mtu !== '') v.mtu = Number(now.mtu)
      if (now.rate !== '') v.rate = Number(now.rate)
      if (now.queues !== '') v.queues = Number(now.queues)
      if (now.trunks) v.trunks = now.trunks
      r.changes[key] = v
    }
    return r
  },
}

/** A CD/DVD drive: an ISO or empty. */
export const cdrom = {
  from(value) {
    const f = parseProps(value, 'file').file ?? ''
    const iso = /^[^:]+:iso\//.test(f) ? f : ''
    return { storage: iso ? iso.split(':')[0] : '', iso }
  },
  diff(key, was, now) {
    const r = res()
    if (now.iso !== was.iso) r.changes[key] = { media: 'cdrom', iso: now.iso || null }
    return r
  },
}

/** Boot order: the devices in order, each on or off. ctx.config: to list the bootable devices. */
export const boot = {
  from(config) {
    const order = bootOrder(config)
    const devices = Object.keys(config).filter((k) => {
      const s = splitKey(k)
      return s && (s[0] === 'net' || (DISK_BUSES.includes(s[0]) && diskKind(config[k]) !== 'cloudinit'))
    })
    const rest = devices.filter((k) => !order.includes(k)).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
    return { items: [...order.filter((k) => devices.includes(k)).map((k) => ({ key: k, on: true })), ...rest.map((k) => ({ key: k, on: false }))] }
  },
  diff(was, now) {
    const r = res()
    const on = now.items.filter((i) => i.on).map((i) => i.key)
    if (on.join(';') !== was.items.filter((i) => i.on).map((i) => i.key).join(';')) {
      if (!on.length) r.errors.push('Choose at least one boot device')
      else r.changes.boot = { order: on }
    }
    return r
  },
}

/** Firmware and machine. ctx.machines: MachineType rows. */
export const firmware = {
  from(config) {
    const m = parseProps(config.machine, 'type')
    return { bios: config.bios ?? 'seabios', machine: m.type ?? '', viommu: m.viommu ?? '', ostype: config.ostype ?? '', scsihw: config.scsihw ?? '' }
  },
  diff(was, now, ctx = {}) {
    const r = res()
    if (now.bios !== was.bios) r.changes.bios = now.bios
    if (now.machine !== was.machine || now.viommu !== was.viommu) {
      if (!now.machine) { if (now.viommu) r.errors.push('A vIOMMU needs a machine type'); else r.delete.push('machine') }
      else {
        if (now.viommu === 'intel' && !now.machine.includes('q35')) r.errors.push('Intel vIOMMU needs a q35 machine type')
        r.changes.machine = { type: now.machine, ...(now.viommu ? { viommu: now.viommu } : {}) }
      }
    }
    if (now.ostype !== was.ostype) { if (now.ostype) r.changes.ostype = now.ostype; else r.delete.push('ostype') }
    if (now.scsihw !== was.scsihw) { if (now.scsihw) r.changes.scsihw = now.scsihw; else r.delete.push('scsihw') }
    if (now.bios === 'ovmf' && was.bios !== 'ovmf' && !ctx.config?.efidisk0) r.warnings.push('UEFI without an EFI disk keeps no boot settings across restarts: add an EFI disk')
    return r
  },
}

/** A PCI device through a cluster mapping. ctx.mappings: HwMapping rows; ctx.node: the guest's node name. */
export const pci = {
  from(value) {
    const p = parseProps(value, 'host')
    return { mapping: p.mapping ?? '', pcie: b(p.pcie), rombar: p.rombar !== '0', x_vga: b(p['x-vga']), raw: !p.mapping && p.host ? p.host : null }
  },
  diff(key, was, now, ctx = {}) {
    const r = res()
    if (!now.mapping) { r.errors.push('Choose a PCI mapping'); return r }
    if (ctx.mappings && !availableMappings(ctx.mappings, ctx.nodeName).some((m) => m.id === now.mapping)) r.errors.push(`Mapping ${now.mapping} has no device on this node`)
    if (now.pcie && ctx.machine !== undefined && !String(ctx.machine).includes('q35')) r.warnings.push('PCIe needs a q35 machine type')
    if (JSON.stringify({ ...was, raw: null }) !== JSON.stringify({ ...now, raw: null })) {
      const v = { mapping: now.mapping }
      if (now.pcie) v.pcie = true
      if (!now.rombar) v.rombar = false
      if (now.x_vga) v.x_vga = true
      r.changes[key] = v
    }
    r.warnings.push('PCI passthrough: the VM cannot live-migrate while this device is attached')
    return r
  },
}

/** Mappings with a device on `node` (map entries are "node=node1,path=…"). */
export function availableMappings(mappings, node) {
  return (mappings ?? []).filter((m) => (m.map ?? []).some((e) => parseProps(e, 'node').node === node))
}

/** A USB device: a mapping or SPICE. */
export const usb = {
  from(value) {
    const p = parseProps(value, 'host')
    return { mode: p.host === 'spice' ? 'spice' : 'mapping', mapping: p.mapping ?? '', usb3: b(p.usb3), raw: !p.mapping && p.host && p.host !== 'spice' ? p.host : null }
  },
  diff(key, was, now, ctx = {}) {
    const r = res()
    if (now.mode === 'mapping' && !now.mapping) { r.errors.push('Choose a USB mapping'); return r }
    if (now.mode === 'mapping' && ctx.mappings && !availableMappings(ctx.mappings, ctx.nodeName).some((m) => m.id === now.mapping)) r.errors.push(`Mapping ${now.mapping} has no device on this node`)
    if (JSON.stringify({ ...was, raw: null }) !== JSON.stringify({ ...now, raw: null })) {
      r.changes[key] = now.mode === 'spice' ? { spice: true, ...(now.usb3 ? { usb3: true } : {}) } : { mapping: now.mapping, ...(now.usb3 ? { usb3: true } : {}) }
    }
    return r
  },
}

export const HOTPLUG = ['network', 'disk', 'cpu', 'memory', 'usb', 'cloudinit']

/** Hotplug and tablet. */
export const devices = {
  from(config) {
    const hp = config.hotplug === undefined ? ['network', 'disk', 'usb'] : String(config.hotplug) === '0' ? [] : String(config.hotplug) === '1' ? ['network', 'disk', 'usb'] : String(config.hotplug).split(',')
    return { hotplug: HOTPLUG.filter((x) => hp.includes(x)), tablet: String(config.tablet ?? '1') !== '0' }
  },
  diff(was, now) {
    const r = res()
    if (now.hotplug.join(',') !== was.hotplug.join(',')) r.changes.hotplug = now.hotplug
    if (now.tablet !== was.tablet) r.changes.tablet = now.tablet
    return r
  },
}

export const VGA_TYPES = ['std', 'virtio', 'qxl', 'vmware', 'cirrus', 'serial0', 'serial1', 'serial2', 'serial3', 'virtio-gl', 'qxl2', 'qxl3', 'qxl4', 'none']

/** Display and serial ports (socket only; a host device is root@pam's). */
export const display = {
  from(config) {
    const v = parseProps(config.vga, 'type')
    return { vga: v.type ?? '', memory: v.memory ?? '', serial: [0, 1, 2, 3].map((i) => config[`serial${i}`] !== undefined), serialValues: [0, 1, 2, 3].map((i) => config[`serial${i}`] ?? null) }
  },
  diff(was, now) {
    const r = res()
    if (now.vga !== was.vga || now.memory !== was.memory) {
      if (!now.vga) r.delete.push('vga')
      else if (now.memory !== '' && (!isInt(now.memory) || Number(now.memory) < 4 || Number(now.memory) > 512)) r.errors.push('Display memory: 4 to 512 MiB')
      else r.changes.vga = { type: now.vga, ...(now.memory !== '' ? { memory: Number(now.memory) } : {}) }
    }
    now.serial.forEach((on, i) => {
      if (on === was.serial[i]) return
      if (on) r.changes[`serial${i}`] = 'socket'
      else r.delete.push(`serial${i}`)
    })
    if (/^serial\d$/.test(now.vga) && !now.serial[Number(now.vga.slice(-1))]) r.errors.push(`Display ${now.vga} needs that serial port`)
    return r
  },
}

/** The QEMU guest agent. */
export const agent = {
  from(config) {
    const p = parseProps(config.agent, 'enabled')
    return { enabled: b(p.enabled), freeze_fs: p['freeze-fs'] !== '0', fstrim_cloned_disks: b(p.fstrim_cloned_disks), type: p.type ?? 'virtio' }
  },
  diff(was, now) {
    const r = res()
    if (JSON.stringify(was) !== JSON.stringify(now)) {
      r.changes.agent = { enabled: now.enabled, ...(now.freeze_fs ? {} : { freeze_fs: false }), ...(now.fstrim_cloned_disks ? { fstrim_cloned_disks: true } : {}), ...(now.type !== 'virtio' ? { type: now.type } : {}) }
    }
    return r
  },
}

// SSH keys, characters, the user and DNS: the rules shared with PROV-01's deploy (src/lib/inputs.js; the API's
// app/inputs.py). PROV-01 L2: one implementation, the stricter of the two.
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/
const isV4 = (s) => IPV4.test(s)
const isV6 = (s) => /^[0-9A-Fa-f:]+$/.test(s) && s.includes(':') && s.split('::').length <= 2
const cidr = (s, v6) => {
  const [a, p, extra] = String(s).split('/')
  if (extra !== undefined || p === undefined || !/^\d{1,3}$/.test(p)) return false
  return v6 ? isV6(a) && Number(p) <= 128 : isV4(a) && Number(p) <= 32
}

/** sshkeys from the config (Proxmox stores them URL-encoded) → one key per line. */
export function decodeSshKeys(value) {
  if (!value) return ''
  try { return decodeURIComponent(String(value)) } catch { return String(value) }
}

/** Cloud-init: user, password (write-only), type, keys, per-NIC IP config, DNS, upgrade. ctx.config for the NIC list. */
export const cloudinit = {
  from(config) {
    const ips = {}
    for (const k of netKeys(config)) {
      const i = splitKey(k)[1]
      const p = parseProps(config[`ipconfig${i}`], 'ip')
      ips[i] = { mode: p.ip === 'dhcp' ? 'dhcp' : p.ip ? 'static' : 'none', ip: p.ip && p.ip !== 'dhcp' ? p.ip : '', gw: p.gw ?? '', mode6: p.ip6 === 'dhcp' ? 'dhcp' : p.ip6 === 'auto' ? 'auto' : p.ip6 ? 'static' : 'none', ip6: p.ip6 && !['dhcp', 'auto'].includes(p.ip6) ? p.ip6 : '', gw6: p.gw6 ?? '' }
    }
    return {
      ciuser: config.ciuser ?? '', password: '', passwordSet: config.cipassword_set === true, clearPassword: false, citype: config.citype ?? '',
      sshkeys: decodeSshKeys(config.sshkeys), nameserver: String(config.nameserver ?? '').split(/[\s,]+/).filter(Boolean).join(' '),
      searchdomain: String(config.searchdomain ?? '').split(/[\s,]+/).filter(Boolean).join(' '), ciupgrade: String(config.ciupgrade ?? '1') !== '0', ips,
    }
  },
  diff(was, now) {
    const r = res()
    // Review M2: no control character (C0, DEL, C1 incl. NEL) and no line/paragraph separator in any field.
    for (const [k, v] of [['User', now.ciuser], ['SSH keys', now.sshkeys.replace(/\r?\n/g, '')], ['DNS servers', now.nameserver], ['Search domains', now.searchdomain], ...Object.entries(now.ips).flatMap(([i, ip]) => [ip.ip, ip.gw, ip.ip6, ip.gw6].map((x) => [`net${i} IP config`, x]))]) {
      const bad = textProblem(v ?? '')
      if (bad) r.errors.push(`${k}: control characters and line separators are not allowed (${bad})`)
    }
    if (now.ciuser !== was.ciuser) {
      if (!now.ciuser) r.delete.push('ciuser')
      else if (ciuserProblem(now.ciuser)) r.errors.push(`User: ${ciuserProblem(now.ciuser)}`)
      else r.changes.ciuser = now.ciuser
    }
    if (now.password) {
      if (textProblem(now.password) || now.password.length > 256) r.errors.push('Password: one line, up to 256 characters, no control or separator characters')
      else r.changes.cipassword = now.password
    } else if (now.clearPassword && was.passwordSet) r.delete.push('cipassword')
    if (now.citype !== was.citype) { if (now.citype) r.changes.citype = now.citype; else r.delete.push('citype') }
    if (now.sshkeys.trim() !== was.sshkeys.trim()) {
      const keys = now.sshkeys.split(/\r?\n/).map((x) => x.trim()).filter(Boolean)
      const bad = keys.filter((k) => sshKeyProblem(k))
      const listProblem = bad.length ? null : sshKeysProblem(keys)
      if (bad.length) r.errors.push(`SSH keys: ${bad.length} line${bad.length > 1 ? 's are' : ' is'} not an OpenSSH public key (${sshKeyProblem(bad[0])})`)
      else if (listProblem) r.errors.push(`SSH keys: ${listProblem}`)
      else if (!keys.length) r.delete.push('sshkeys')
      else r.changes.sshkeys = keys
    }
    for (const k of ['nameserver', 'searchdomain']) {
      if (now[k] === was[k]) continue
      const list = now[k].split(/[\s,]+/).filter(Boolean)
      if (!list.length) { r.delete.push(k); continue }
      const p = k === 'nameserver' ? nameserversProblem(list) : searchdomainsProblem(list)
      if (p) r.errors.push(`${k === 'nameserver' ? 'DNS servers' : 'Search domains'}: ${p}`)
      else r.changes[k] = list
    }
    if (now.ciupgrade !== was.ciupgrade) r.changes.ciupgrade = now.ciupgrade
    for (const [i, ip] of Object.entries(now.ips)) {
      const w = was.ips[i]
      if (w && JSON.stringify(w) === JSON.stringify(ip)) continue
      const key = `ipconfig${i}`
      if (ip.mode === 'none' && ip.mode6 === 'none') { if (w && (w.mode !== 'none' || w.mode6 !== 'none')) r.delete.push(key); continue }
      const v = {}
      if (ip.mode === 'dhcp') v.ip = 'dhcp'
      if (ip.mode === 'static') {
        if (!cidr(ip.ip, false)) r.errors.push(`net${i} IPv4: an address with /prefix, e.g. 10.20.0.80/24`)
        v.ip = ip.ip
        if (ip.gw) { if (!isV4(ip.gw)) r.errors.push(`net${i} gateway: an IPv4 address`); v.gw = ip.gw }
      }
      if (ip.mode6 === 'dhcp' || ip.mode6 === 'auto') v.ip6 = ip.mode6
      if (ip.mode6 === 'static') {
        if (!cidr(ip.ip6, true)) r.errors.push(`net${i} IPv6: an address with /prefix`)
        v.ip6 = ip.ip6
        if (ip.gw6) { if (!isV6(ip.gw6)) r.errors.push(`net${i} IPv6 gateway: an IPv6 address`); v.gw6 = ip.gw6 }
      }
      r.changes[key] = v
    }
    return r
  },
}

// ---- several rows at once, pending changes ----

/** Several rows' results → one PUT body (changes merged, deletes and new disks concatenated). */
export function mergeResults(results) {
  const out = { changes: {}, delete: [], add_disks: [], errors: [], warnings: [] }
  for (const r of results) {
    Object.assign(out.changes, r.changes)
    out.delete.push(...r.delete.filter((k) => !out.delete.includes(k)))
    out.add_disks.push(...r.add_disks)
    out.errors.push(...r.errors)
    out.warnings.push(...r.warnings)
  }
  return out
}

/** The keys that differ between two readings of a config. */
export const changedKeys = (was, now) => [...new Set([...Object.keys(now), ...Object.keys(was)])].filter((k) => k !== 'digest' && String(now[k]) !== String(was[k]))

/** Is there anything to send? */
export const hasChanges = (r) => Object.keys(r.changes).length > 0 || r.delete.length > 0 || r.add_disks.length > 0

/** The body for PUT /hardware (only non-empty parts; the digest always). */
export function hardwareBody(r, digest, confirm) {
  const body = { digest }
  if (Object.keys(r.changes).length) body.changes = r.changes
  if (r.delete.length) body.delete = r.delete
  if (r.add_disks.length) body.add_disks = r.add_disks
  if (confirm) body.confirm = confirm
  return body
}

/** Does this change remove the boot disk or the last NIC (the API then wants the typed name)? */
export function needsTypedConfirm(config, r) {
  const bd = bootDisk(config)
  if (bd && r.delete.includes(bd)) return `${bd} is the boot disk`
  const nics = netKeys(config)
  if (nics.length && nics.every((k) => r.delete.includes(k))) return "This removes the VM's last network device"
  return null
}

/** One line per change, for the review dialog. */
export function describeResult(r) {
  const lines = Object.entries(r.changes).map(([k, v]) => `${k}: ${k === 'cipassword' ? 'new password (not shown)' : describeValue(v)}`)
  lines.push(...r.delete.map((k) => `${k}: remove`))
  lines.push(...r.add_disks.map((d) => `new ${d.bus} disk: ${d.size_gb} GiB on ${d.storage}`))
  return lines
}

function describeValue(v) {
  if (Array.isArray(v)) return v.length ? v.join(', ') : 'none'
  if (v && typeof v === 'object') return Object.entries(v).filter(([k]) => k !== 'media').map(([k, x]) => (x === true ? k : x === null ? `no ${k}` : `${k} ${x}`)).join(', ') || 'default'
  if (typeof v === 'boolean') return v ? 'on' : 'off'
  return String(v)
}

/**
 * Pending rows (GET …/pending) → { key: { value, pending, delete } } for the keys that change at the next restart.
 * cipassword arrives without values (`set` / `pending_set`).
 */
export function pendingChanges(rows) {
  const out = {}
  for (const r of rows ?? []) {
    if (r.pending !== undefined || r.pending_set || r.delete) out[r.key] = { value: r.value ?? null, pending: r.pending ?? null, delete: !!r.delete, secret: r.set !== undefined || r.pending_set !== undefined }
  }
  return out
}

/** The pending keys among a row's keys. */
export const pendingOf = (row, pending) => row.keys.filter((k) => pending[k])
