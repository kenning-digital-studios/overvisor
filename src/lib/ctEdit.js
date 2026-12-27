// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 3: a container's settings as the rows that the VM page's editors show, and each row's form ⇄ the body of
// PUT /cts/{node}/{vmid}/resources. Pure, as lib/hw.js is for a VM. Every range is the
// API's (api/app/lxcedit.py), which checks all of it again. What Overvisor never sends has no field here.
import { ctRows } from './ct'
import { CT_PROTECTED, ctBlocked } from './ctActions'
import { fmtGiB, fmtMiB, parseProps } from './hw'
import { isIp, nameserversProblem, searchdomainsProblem } from './inputs'

// ---- what the menus offer ----

/** Edit Settings of a container, as vmMenus.js EDIT_ITEMS. High availability is in its More menu. */
export const CT_EDIT_ITEMS = [
  { id: 'cpu', label: 'Processor (CPU)', title: 'Processor', groups: ['processor'], open: ['cores'] },
  { id: 'memory', label: 'Memory and swap', title: 'Memory and swap', groups: ['memory'], open: ['memory'] },
  { id: 'storage', label: 'Storage', title: 'Storage', groups: ['disks'] },
  { id: 'network', label: 'Network', title: 'Network', groups: ['network'] },
  { id: 'dns', label: 'DNS', title: 'DNS', groups: ['dns'], open: ['dns'] },
  { id: 'timezone', label: 'Time zone', title: 'Time zone', groups: ['timezone'], open: ['timezone'] },
  { id: 'console-settings', label: 'Console settings', title: 'Console settings', groups: ['console'], open: ['console'] },
  { id: 'nesting', label: 'Nesting', title: 'Nesting', groups: ['features'], open: ['features'] },
  { id: 'options', label: 'Options', title: 'Options' },
]
/** What can be added; the ids and panels are the VM's (vmMenus.js ADD_ITEMS). */
export const CT_ADD_ITEMS = [
  { id: 'disk', panel: 'add-disk', label: 'Mount point' },
  { id: 'net', panel: 'add-net', label: 'Network card' },
]
const CT_ROW_PANELS = ['hw-edit', 'hw-resize', 'hw-move', 'hw-detach', 'hw-attach', 'hw-remove', 'hw-destroy']
/** The panels that edit a container. */
export const CT_EDITORS = [...CT_EDIT_ITEMS.map((e) => e.id), ...CT_ADD_ITEMS.map((a) => a.panel), ...CT_ROW_PANELS, 'pending', 'review']
/** The panels that only a container has. */
export const CT_ONLY_PANELS = ['clone', 'dns', 'timezone', 'console-settings', 'nesting', 'hw-attach']

export const CT_TEMPLATE = 'Template: only its name, notes, tags and protection can change'
/** The config and the pending list are not of one digest: Save, Revert, Remove and Detach wait until they are read again. */
export const CT_APART = 'The configuration changed: reading it again.'
/**
 * Why an editor is not offered (null: it is). `silent`: Proxmox does not answer for its config any more; `pending`: the state of
 * the pending changes, which a form starts from.
 * @param {string} panel @param {{ info: any, template?: boolean, silent?: boolean, pending?: 'ok'|'loading'|'error' }} ct
 */
export function ctEditReason(panel, { info, template = false, silent = false, pending = 'ok' }) {
  const blocked = ctBlocked(info)
  if (blocked) return blocked
  if (silent) return "The container's configuration could not be read"
  if (panel === 'options') return null
  if (template) return CT_TEMPLATE
  return pending === 'ok' ? null : pending === 'loading' ? 'Loading the pending changes…' : 'The pending changes could not be read'
}

/** The options that the API takes back (api/app/lxcpolicy.py EDITABLE and UNUSED). Another one was set in Proxmox, and is taken back there. */
export const ctRevertable = (key) => /^(?:hostname|tags|description|onboot|startup|protection|cores|cpulimit|cpuunits|memory|swap|nameserver|searchdomain|timezone|tty|console|features|rootfs|(?:net|mp|unused)\d+)$/.test(key)

// ---- the config as it will be ----

const on = (v) => /^(?:1|on|yes|true)$/i.test(String(v ?? ''))
const num = (v) => (v == null || v === '' ? null : Number(v))
function pendingNet(key, value) {
  const p = parseProps(value, 'name')
  return { key, ...Object.fromEntries(['name', 'bridge', 'hwaddr', 'ip', 'gw', 'ip6', 'gw6'].map((k) => [k, p[k] ?? null])), tag: num(p.tag), firewall: on(p.firewall), mtu: num(p.mtu), rate: num(p.rate), link_down: on(p.link_down) }
}
const VOLUME_FIELDS = ['volume', 'mp', 'size', 'backup', 'ro', 'idmap', 'mountoptions']
function pendingVolume(key, value) {
  const p = parseProps(value, 'volume')
  return { key, mp: p.mp ?? null, backup: key === 'rootfs' || on(p.backup), ro: on(p.ro), idmap: !!p.idmap,
    options: [...String(p.mountoptions ?? '').split(';').filter(Boolean), ...Object.entries(p).filter(([k]) => !VOLUME_FIELDS.includes(k)).map(([k, v]) => `${k}=${v}`)] }
}

/**
 * The settings with the pending changes in them. A form starts from these, as a VM's does: the API builds a change on them, so
 * one that waits is neither lost nor hidden. `ct` alone is the running config; `mounted` are its volumes.
 * @param {{ config: Record<string, any>, ct: any, pending?: Record<string, any> }} p `pending`: lib/hw.js pendingChanges
 */
export function ctNext({ config, ct, pending = {} }) {
  const next = { ...config }
  for (const [k, p] of Object.entries(pending)) { if (p.delete) delete next[k]; else if (!p.secret) next[k] = p.pending }
  const list = (rows, re, read) => [
    ...rows.filter((r) => !pending[r.key]?.delete).map((r) => (pending[r.key]?.pending != null ? { ...r, ...read(r.key, pending[r.key].pending) } : r)),
    ...Object.keys(pending).filter((k) => re.test(k) && !pending[k].delete && !rows.some((r) => r.key === k)).map((k) => read(k, pending[k].pending)),
  ]
  return {
    config: next, mounted: ct.volumes, nets: list(ct.nets, /^net\d+$/, pendingNet), volumes: list(ct.volumes, /^(?:rootfs|mp\d+)$/, pendingVolume),
    nesting: pending.features ? !pending.features.delete && on(parseProps(pending.features.pending, '').nesting) : !!ct.nesting,
    taken: new Set([...Object.keys(config), ...Object.keys(pending)]),
  }
}

/** The first free net[n] or mp[n]: one that is only pending, or removed at the next start, is not free. */
export function ctFreeKey(next, bus) {
  for (let i = 0; i < (bus === 'net' ? 32 : 256); i++) if (!next.taken.has(`${bus}${i}`)) return `${bus}${i}`
  return null
}

// ---- rows ----

const KIND = {
  memory: ['memory', 'memory', 'Memory and swap'], cores: ['processor', 'processor', 'Processor'], dns: ['dns', 'dns', 'DNS'], timezone: ['timezone', 'timezone', 'Time zone'],
  console: ['console', 'console', 'Console settings'], features: ['features', 'features', 'Nesting'],
}
/**
 * The rows of the editors: those of the Resources tab (lib/ct.js ctRows) with the group, kind and label that components/VmHardware.jsx
 * works with. Memory and swap are one form; the time zone has a row also when it is not set.
 * @param {Parameters<typeof ctRows>[0]} p
 */
export function ctEditRows(p) {
  const all = ctRows(p)
  const swap = all.find((r) => r.id === 'swap')
  const rows = all.filter((r) => r.id !== 'swap' && r.id !== 'timezone').map((r) => (r.id === 'memory' ? { ...r, keys: ['memory', 'swap'], summary: `${r.summary} · swap ${swap.summary}` } : r))
  rows.push({ id: 'timezone', key: 'timezone', type: 'Time zone', summary: p.config.timezone ? String(p.config.timezone) : 'Not set', keys: ['timezone'] })
  return rows.map((r) => {
    if (KIND[r.id]) { const [group, kind, label] = KIND[r.id]; return { ...r, group, kind, label } }
    const v = p.ct.volumes.find((x) => x.key === r.id)
    const label = `${r.type} (${r.id})`
    if (v) return { ...r, group: 'disks', kind: v.kind === 'volume' ? 'volume' : 'other', label }
    if (p.ct.unused.some((x) => x.key === r.id)) return { ...r, group: 'disks', kind: 'unused', label }
    if (p.ct.nets.some((x) => x.key === r.id)) return { ...r, group: 'network', kind: 'net', label }
    return { ...r, group: 'other', kind: 'other', label: r.type === 'Option' ? r.key : r.type }
  })
}

/** The editor's row for one of the Resources tab. */
export const ctEditRowId = (id) => (id === 'swap' ? 'memory' : id)

/** What a row's menu has, as VmHardware's rowActionList: [kind, label, testid, danger]. */
export function ctRowActions(row) {
  switch (row.kind) {
    case 'volume': return [['resize', 'Grow…', 'disk-resize'], ['move', 'Move…', 'disk-move'], ...(row.id === 'rootfs' ? [] : [['detach', 'Detach…', 'disk-detach', true]])]
    case 'unused': return [['attach', 'Attach…', 'disk-attach'], ['destroy', 'Delete…', 'disk-destroy', true]]
    case 'net': return [['remove', 'Remove…', 'row-remove', true]]
    default: return []
  }
}
/** Has this row a form? */
export const ctRowEditable = (row) => !['other', 'unused'].includes(row.kind)

export const MOVE_RUNNING = 'Stop the container to move a volume.'
export const MOVE_SNAPSHOTS = 'Delete the snapshots, or keep the source volume: Proxmox does not move a volume with snapshots and delete the source.'
/**
 * Why an action of a row is not possible now (null: it is).
 * @param {any} row @param {string} kind @param {{ config: any, ct: any, pending?: Record<string, any>, status: string }} c
 */
export function ctRowReason(row, kind, { config, ct, pending = {}, status }) {
  const p = pending[row.id]
  if (['volume', 'unused'].includes(row.kind)) {
    if (Number(config.protection)) return CT_PROTECTED
    if (ct.volumes.find((v) => v.key === row.id)?.idmap) return `${row.id} has its own ID mapping (idmap). Overvisor shows such a volume and does not change it`
  }
  if (p?.delete) return `${row.id} is removed at the next start: revert that first`
  if (kind === 'move' && status === 'running') return MOVE_RUNNING
  return null
}

// ---- forms: from the config as it will be, and back to { changes, delete, add_disks, errors, warnings } ----

const res = () => ({ changes: {}, delete: [], add_disks: [], errors: [], warnings: [] })
const isInt = (v) => /^\d+$/.test(String(v))
const str = (v) => (v == null ? '' : String(v))
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b)
const DECIMALS = /^\d+(?:\.\d{1,3})?$/
const MAX_MIB = 16 * 1024 * 1024
const MAX_GB = 65536

/** A form's start: its fields, and `base`, the same fields, to tell what the person changed. */
export const formOf = (fields) => ({ ...fields, base: fields })
/**
 * An open form over a config that was read again: what the person changed stays, every other field is the config's now, so that saving
 * never takes back what someone else changed.
 */
export function rebase(edit, fresh) {
  const out = { ...fresh }
  for (const k of Object.keys(fresh)) if (k !== 'base' && edit.base && !same(edit[k], edit.base[k])) out[k] = edit[k]
  return out
}

/** One optional value: empty takes it out of the config. */
function optional(r, was, now, k, ok, problem, conv = Number) {
  if (now[k] === was[k]) return
  if (now[k] === '') r.delete.push(k)
  else if (!ok(now[k])) r.errors.push(problem)
  else r.changes[k] = conv(now[k])
}

export const ctCpu = {
  from: ({ config }) => formOf({ cores: str(config.cores), cpulimit: str(config.cpulimit), cpuunits: str(config.cpuunits) }),
  diff(was, now, ctx = {}) {
    const r = res()
    if (now.cores !== was.cores) {
      if (!isInt(now.cores) || Number(now.cores) < 1 || Number(now.cores) > 8192) r.errors.push('Cores: 1 to 8192')
      else {
        r.changes.cores = Number(now.cores)
        const max = ctx.node?.maxcpu
        if (max && Number(now.cores) > max) r.warnings.push(`${ctx.node.node ?? 'The node'} has ${max} CPUs`)
      }
    }
    optional(r, was, now, 'cpulimit', (v) => DECIMALS.test(v) && Number(v) <= 8192, 'CPU limit: 0 to 8192, at most 3 decimals (0 is no limit)')
    optional(r, was, now, 'cpuunits', (v) => isInt(v) && Number(v) <= 500000, 'CPU units: 0 to 500000')
    return r
  },
}

export const ctMemory = {
  // Proxmox's defaults, 512 each, where the config has none
  from: ({ config }) => formOf({ memory: str(config.memory ?? 512), swap: str(config.swap ?? 512) }),
  diff(was, now, ctx = {}) {
    const r = res()
    for (const [k, label, min] of [['memory', 'Memory', 16], ['swap', 'Swap', 0]]) {
      if (now[k] === was[k]) continue
      if (!isInt(now[k]) || Number(now[k]) < min || Number(now[k]) > MAX_MIB) r.errors.push(`${label}: a whole number of MiB, ${min} or more`)
      else r.changes[k] = Number(now[k])
    }
    const max = ctx.node?.maxmem ? Math.floor(ctx.node.maxmem / 2 ** 20) : null
    if (max && r.changes.memory > max * 0.8) r.warnings.push(`${Math.round((r.changes.memory / max) * 100)} % of ${ctx.node.node ?? 'the node'}'s memory (${fmtMiB(max)})`)
    return r
  },
}

const words = (v) => str(v).split(/[\s,;]+/).filter(Boolean)
export const ctDns = {
  from: ({ config }) => formOf({ nameserver: words(config.nameserver).join(' '), searchdomain: words(config.searchdomain).join(' ') }),
  diff(was, now) {
    const r = res()
    for (const [k, label, problem] of [['nameserver', 'DNS servers', nameserversProblem], ['searchdomain', 'Search domains', searchdomainsProblem]]) {
      const list = words(now[k])
      if (list.join(' ') === was[k]) continue
      if (!list.length) { r.delete.push(k); continue }
      const bad = problem(list)
      if (bad) r.errors.push(`${label}: ${bad}`)
      else r.changes[k] = list
    }
    return r
  },
}

const TIMEZONE_RE = /^(?:host|[A-Za-z][A-Za-z0-9_+-]*(?:\/[A-Za-z0-9_+-]+){1,2})$/
export const ctTimezone = {
  from: ({ config }) => formOf({ timezone: str(config.timezone) }),
  diff(was, now) {
    const r = res()
    optional(r, was, now, 'timezone', (v) => TIMEZONE_RE.test(v) && v.length <= 64, 'Time zone: host, or Area/City', String)
    return r
  },
}

// The console mode (cmode) is shown in its row and never set.
export const ctConsole = {
  from: ({ config }) => formOf({ tty: str(config.tty ?? 2), console: Number(config.console ?? 1) !== 0 }),
  diff(was, now) {
    const r = res()
    if (now.tty !== was.tty) { if (/^[0-6]$/.test(now.tty)) r.changes.tty = Number(now.tty); else r.errors.push('Number of ttys: 0 to 6') }
    if (now.console !== was.console) r.changes.console = now.console
    return r
  },
}

export const NESTING_TEXT = "The container sees the host's /proc and /sys. Needed by systemd services that isolate themselves, and by containers inside the container."
export const ctNesting = {
  from: ({ nesting }) => formOf({ nesting }),
  diff(was, now) {
    const r = res()
    if (now.nesting !== was.nesting) r.changes.nesting = now.nesting
    return r
  },
}

// ---- networks ----

const v4 = (s) => isIp(s) && !s.includes(':')
const v6 = (s) => isIp(s) && s.includes(':')
const cidr = (s, ok, bits) => { const m = /^([^/]+)\/(0|[1-9]\d{0,2})$/.exec(s); return !!m && ok(m[1]) && Number(m[2]) <= bits }
const mode = (ip) => (!ip ? 'none' : ['dhcp', 'auto', 'manual'].includes(ip) ? ip : 'static')
const addr = (ip) => (mode(ip) === 'static' ? ip : '')
const NET_NAME_RE = /^(?!\.{1,2}$)[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/
const MAC_RE = /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/

const netFields = (n) => ({
  name: str(n.name), bridge: str(n.bridge), mode: mode(n.ip), ip: addr(n.ip), gw: str(n.gw), mode6: mode(n.ip6), ip6: addr(n.ip6), gw6: str(n.gw6),
  tag: str(n.tag), firewall: !!n.firewall, link_down: !!n.link_down, hwaddr: str(n.hwaddr), mtu: str(n.mtu), rate: str(n.rate),
})
/** A network. It is sent whole, as a VM's: the API keeps the MAC address and what the form does not have. */
export const ctNet = {
  from: (next, key) => formOf(netFields(next.nets.find((n) => n.key === key) ?? {})),
  empty(next, bridges = []) {
    let i = 0
    while (next.nets.some((n) => n.name === `eth${i}`)) i++
    return { ...netFields({ name: `eth${i}`, bridge: bridges[0]?.iface ?? 'vmbr0', ip: 'dhcp' }), firewall: true }
  },
  /** `was` null: a new one. */
  diff(key, was, now, next, ctx = {}) {
    const r = res()
    const fields = ({ base: _b, ...f }) => f
    if (was && same(fields(was), fields({ ...now, hwaddr: now.hwaddr || was.hwaddr }))) return r
    const bad = (t) => r.errors.push(t)
    if (!key) bad('All 32 networks are in use')
    if (!NET_NAME_RE.test(now.name) || now.name === 'lo') bad('Name: an interface name such as eth0, at most 15 letters, digits and _ . -')
    else if (next.nets.some((n) => n.key !== key && n.name === now.name)) bad(`Name: another network is called ${now.name}`)
    const br = (ctx.bridges ?? []).find((x) => x.iface === now.bridge)
    if (!now.bridge) bad('Choose a bridge')
    else if (ctx.bridges && !br) bad(`There is no bridge ${now.bridge} on this node`)
    if (now.tag !== '' && (!isInt(now.tag) || Number(now.tag) < 1 || Number(now.tag) > 4094)) bad('VLAN tag: 1 to 4094')
    if (now.hwaddr && (!MAC_RE.test(now.hwaddr) || parseInt(now.hwaddr.slice(0, 2), 16) & 1)) bad('MAC address: XX:XX:XX:XX:XX:XX, unicast')
    if (now.mtu !== '' && (!isInt(now.mtu) || Number(now.mtu) < 64 || Number(now.mtu) > 65535)) bad('MTU: 64 to 65535')
    if (now.rate !== '' && (!DECIMALS.test(now.rate) || Number(now.rate) > 100000)) bad('Rate limit: MB/s, 0 to 100000, at most 3 decimals')
    const v = { name: now.name, bridge: now.bridge }
    for (const [m, ip, gw, label, ok, bits, eg] of [['mode', 'ip', 'gw', 'IPv4', v4, 32, '10.20.0.80/24'], ['mode6', 'ip6', 'gw6', 'IPv6', v6, 128, '2001:db8::10/64']]) {
      if (now[m] === 'none') continue
      if (now[m] !== 'static') { v[ip] = now[m]; continue }
      if (!cidr(now[ip], ok, bits)) bad(`${label}: an address with /prefix, e.g. ${eg}`)
      v[ip] = now[ip]
      if (now[gw]) { if (!ok(now[gw])) bad(`${label} gateway: an ${label} address`); v[gw] = now[gw] }
    }
    if (now.tag !== '') v.tag = Number(now.tag)
    if (now.firewall) v.firewall = true
    if (now.link_down) v.link_down = true
    if (now.mtu !== '') v.mtu = Number(now.mtu)
    if (now.rate !== '') v.rate = Number(now.rate)
    if (now.hwaddr && now.hwaddr.toUpperCase() !== str(was?.hwaddr).toUpperCase()) v.hwaddr = now.hwaddr.toUpperCase()
    if (key) r.changes[key] = v
    return r
  },
}

// ---- volumes ----

export const MOUNT_OPTIONS = ['discard', 'lazytime', 'noatime', 'nodev', 'noexec', 'nosuid']
const MOUNT_PATH_RE = /^(?:\/(?!\.{1,2}(?:\/|$))[A-Za-z0-9_.@+~:-]+)+$/
/** `placed`: a new or attached volume is mounted at once, so its path must be free now, too. */
const pathProblem = (next, key, mp, placed = false) => {
  if (!MOUNT_PATH_RE.test(mp) || mp.length > 255) return 'Path: an absolute path such as /data: letters, digits and _ . @ + ~ : -, no .. and no / at the end'
  const at = (volumes) => volumes?.find((v) => v.key !== key && String(v.mp ?? '').replace(/\/+$/, '') === mp)
  if (at(next.volumes)) return `Path: another volume is mounted at ${mp}`
  const still = placed && at(next.mounted)
  return still ? `Path: ${still.key} is mounted at ${mp} until the next start` : null
}
const volumeFields = (v) => {
  const set = Object.fromEntries((v.options ?? []).filter((o) => o.includes('=')).map((o) => o.split('=')))
  return {
    mp: str(v.mp), backup: !!v.backup, ro: !!v.ro, acl: set.acl === undefined ? '' : on(set.acl) ? 'on' : 'off', quota: on(set.quota),
    replicate: set.replicate === undefined || on(set.replicate), mountoptions: (v.options ?? []).filter((o) => !o.includes('=')).sort(),
  }
}
export const QUOTA_TEXT = 'Quotas are not supported by unprivileged containers: this container cannot start until this is off'
/** The options as the API takes them; Proxmox's default is null: the option is not in the config then. `quota` is only ever taken off. */
const ACL = { '': null, on: true, off: false }
const VALUE = {
  mp: (x) => x, backup: (x) => x || null, ro: (x) => x || null, acl: (x) => ACL[x], quota: () => null, replicate: (x) => (x ? null : false),
  mountoptions: (x) => (x.length ? x : null),
}
const placed = (now) => Object.fromEntries(Object.entries(VALUE).map(([k, f]) => [k, f(now[k])]).filter(([, v]) => v !== null))
const EMPTY_VOLUME = { ...volumeFields({}), backup: true }

/** The options of a volume that exists: only what changed is sent; the volume and its size stay. */
export const ctVolume = {
  from: (next, key) => formOf(volumeFields(next.volumes.find((v) => v.key === key) ?? {})),
  diff(key, was, now, next) {
    const r = res()
    const v = {}
    for (const k of Object.keys(VALUE)) if (!same(now[k], was[k])) v[k] = VALUE[k](now[k])
    const bad = 'mp' in v && pathProblem(next, key, now.mp)
    if (bad) r.errors.push(bad)
    if (Object.keys(v).length) r.changes[key] = v
    return r
  },
}

/** A new volume. `add_disks` holds it, as a VM's new disk, until ctBody. */
export const ctNewVolume = {
  empty(storages = []) {
    const first = storages.find((s) => s.active && s.enabled !== 0) ?? storages[0]
    return { ...EMPTY_VOLUME, storage: first?.storage ?? '', size_gb: '8' }
  },
  diff(key, now, next, ctx = {}) {
    const r = res()
    if (!key) r.errors.push('All 256 mount points are in use')
    if (!now.storage) r.errors.push('Choose a storage')
    if (!isInt(now.size_gb) || Number(now.size_gb) < 1 || Number(now.size_gb) > MAX_GB) r.errors.push(`Size: 1 to ${MAX_GB} GiB`)
    const bad = pathProblem(next, key, now.mp, true)
    if (bad) r.errors.push(bad)
    const st = (ctx.storages ?? []).find((s) => s.storage === now.storage)
    if (st && Number.isFinite(st.avail) && Number(now.size_gb) * 1024 ** 3 > st.avail) r.warnings.push(`${now.size_gb} GiB is more than the ${fmtGiB(st.avail)} free on ${st.storage}`)
    r.add_disks.push({ key, storage: now.storage, size_gb: Number(now.size_gb), ...placed(now) })
    return r
  },
}

/** An unused volume gets a place again: the body of …/attach. The client never names the volume. */
export const ctAttach = {
  empty: () => ({ ...EMPTY_VOLUME }),
  problem: (key, now, next) => (key ? pathProblem(next, key, now.mp, true) : 'All 256 mount points are in use'),
  body: (key, now, digest) => ({ key, ...placed(now), digest }),
}

// ---- the request ----

/** The body of PUT …/resources: only non-empty parts; the digest always. */
export function ctBody(r, digest, confirm) {
  return {
    digest, ...(Object.keys(r.changes).length ? { changes: r.changes } : {}), ...(r.delete.length ? { delete: r.delete } : {}),
    ...(r.add_disks.length ? { add_volumes: r.add_disks } : {}), ...(confirm ? { confirm } : {}),
  }
}

/** Does this change remove the last network? The API then wants the typed name. */
export const ctNeedsTyped = (next, r) => (next.nets.length && next.nets.every((n) => r.delete.includes(n.key)) && !Object.keys(r.changes).some((k) => /^net\d+$/.test(k)) ? "This removes the container's last network" : null)
