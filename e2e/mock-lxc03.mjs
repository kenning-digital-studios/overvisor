// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 3: the routes that edit a container, for the mock API: by the contract and the notes
// of its API half for the UI. mock-lxc02.mjs has the containers of the session, the guard that all routes share and the hooks.
// What Proxmox does with a change: on a running container some options wait for the restart, the rest is applied at once.
import { createHash } from 'node:crypto'
import { isIp } from '../src/lib/inputs.js'

const LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/
const TAG_RE = /^[A-Za-z0-9_][A-Za-z0-9_+.-]{0,63}$/
const PATH_RE = /^(?:\/(?!\.{1,2}(?:\/|$))[A-Za-z0-9_.@+~:-]+)+$/
const NAME_RE = /^(?!\.{1,2}$)[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/
const ZONE_RE = /^(?:host|[A-Za-z][A-Za-z0-9_+-]*(?:\/[A-Za-z0-9_+-]+){1,2})$/
const NET = /^net(?:[0-9]|[12][0-9]|3[01])$/
const MP = /^mp(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])$/
const VOLUME = /^(?:rootfs|mp\d{1,3})$/
const WORDS = ['discard', 'lazytime', 'noatime', 'nodev', 'noexec', 'nosuid']
/** What waits for the restart of a running container. */
const WAITS = ['nameserver', 'searchdomain', 'timezone', 'features', 'tty', 'cmode', 'console']
// The API's own sentences: PROTECTED in api/app/lxc.py; CT_CONFLICT, NO_DIGEST and RUNNING in api/app/lxcedit.py
const PROTECTED = 'Protection is on: turn it off in Options first'
const CONFLICT = "The container's configuration changed since this page loaded it (someone else, another tab, or Proxmox itself). Nothing was changed: reload to see the current values, then make the change again."
const NO_DIGEST = "Proxmox gave no digest for the container's configuration, so a change by somebody else could not be noticed. Nothing was changed: reload and try again."
const RUNNING = 'Stop the container to move a volume.'
const QUOTA = 'Quotas are not supported by unprivileged containers: the container would not start.'
/** What the order lets a revert name: the options that these routes change. */
const OURS = /^(?:hostname|tags|description|onboot|startup|protection|cores|cpulimit|cpuunits|memory|swap|nameserver|searchdomain|timezone|tty|console|features|rootfs|(?:net|mp|unused)\d+)$/

const int = (min, max) => (v) => Number.isInteger(v) && v >= min && v <= max
const dec = (max) => (v) => typeof v === 'number' && v >= 0 && v <= max && Math.abs(Math.round(v * 1000) - v * 1000) < 1e-6
const bool = (v) => typeof v === 'boolean'
const ip = (v) => typeof v === 'string' && /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]*)$/.test(v)
const list = (min, max, ok) => (v) => Array.isArray(v) && v.length >= min && v.length <= max && v.every(ok)
const CHANGES = {
  cores: int(1, 8192), cpulimit: dec(8192), cpuunits: int(0, 500000), memory: int(16, 16 * 1024 * 1024), swap: int(0, 16 * 1024 * 1024),
  nameserver: list(1, 3, ip), searchdomain: list(1, 6, (v) => /^[A-Za-z0-9.-]+$/.test(v)), timezone: (v) => ZONE_RE.test(v), tty: int(0, 6), console: bool, nesting: bool,
}
/** The checks of a model of the API (pydantic, strict), each with its words: what is wrong with a value, [] when nothing is. A sentence of ours has "Value error, " before it. */
export const V = (text) => `Value error, ${text}`
const number = (type, ok, min, max) => (v) => (!ok(v) ? [`Input should be a valid ${type}`] : v < min ? [`Input should be greater than or equal to ${min}`] : v > max ? [`Input should be less than or equal to ${max}`] : [])
export const check = {
  int: (min, max) => number('integer', Number.isInteger, min, max),
  bool: (v) => (typeof v === 'boolean' ? [] : ['Input should be a valid boolean']),
  text: (ok, said, min = 0, max = Infinity) => (v) => {
    if (typeof v !== 'string') return ['Input should be a valid string']
    const n = [...v].length
    const many = (x) => `${x} character${x === 1 ? '' : 's'}`
    return n < min ? [`String should have at least ${many(min)}`] : n > max ? [`String should have at most ${many(max)}`] : ok(v) ? [] : [V(said)]
  },
}
const inWords = { 4: ['dhcp', 'manual'], 6: ['auto', 'dhcp', 'manual'] }
/** Why this is no address of that version, with its prefix or without one. */
function addressProblem(v, version, prefix) {
  const [ipPart, bits, more] = v.split('/')
  const ok = more === undefined && (bits !== undefined) === prefix && isIp(ipPart) && ipPart.includes(':') === (version === 6) && (!prefix || ((version === 6 ? /^\d{1,3}$/ : /^\d{1,2}$/).test(bits) && Number(bits) <= (version === 6 ? 128 : 32)))
  return ok ? null : `not an IPv${version} address ${prefix ? 'with /prefix' : 'without a prefix'}`
}
const any = check.text(() => true)
const rate = (v) => { const wrong = number('number', (x) => typeof x === 'number', 0, 100000)(v); return wrong.length || Math.abs(Math.round(v * 1000) - v * 1000) < 1e-6 ? wrong : [V('at most 3 decimals')] }
const NET_KEYS = {
  name: check.text((v) => NAME_RE.test(v) && v !== 'lo', 'an interface name such as eth0: at most 15 letters, digits and _ . -'), bridge: check.text((v) => /^[A-Za-z][A-Za-z0-9_.-]{0,14}$/.test(v), 'not a bridge name'),
  ip: any, gw: any, ip6: any, gw6: any, tag: check.int(1, 4094), firewall: check.bool, mtu: check.int(64, 65535), rate, link_down: check.bool,
  hwaddr: check.text((v) => /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/i.test(v) && !(parseInt(v.slice(0, 2), 16) & 1), 'a MAC address is XX:XX:XX:XX:XX:XX, with an even first byte'),
}
/** What is wrong with a network (net[n] whole, as the API takes it), at its fields: [{ field: "net0.tag", msg }]. Also for a create (mock-lxc04.mjs). */
export function netErrors(field, v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return [{ field, msg: 'Input should be a valid dictionary or object to extract fields from' }]
  const at = (k, msgs) => msgs.map((msg) => ({ field: `${field}.${k}`, msg }))
  const errors = [
    ...Object.entries(NET_KEYS).flatMap(([k, wrong]) => (['name', 'bridge'].includes(k) ? at(k, k in v ? wrong(v[k]) : ['Field required']) : v[k] == null ? [] : at(k, wrong(v[k])))),
    ...Object.keys(v).filter((k) => !(k in NET_KEYS)).flatMap((k) => at(k, ['Extra inputs are not permitted'])),
  ]
  if (errors.length) return errors
  for (const [version, n] of [[4, ''], [6, '6']]) {
    const [ip, gw] = [v[`ip${n}`], v[`gw${n}`]]
    const plain = ip == null || inWords[version].includes(ip)
    const why = (plain ? null : addressProblem(ip, version, true)) ?? (gw == null ? null : plain ? `gw${n} needs an address in ip${n}` : addressProblem(gw, version, false))
    if (why) return [{ field, msg: V(`ip${n}, gw${n}: ${why}`) }]
  }
  return []
}
const nullable = (ok) => (v) => v === null || ok(v)
const VOLUME_KEYS = {
  mp: (v) => typeof v === 'string' && v.length <= 255 && PATH_RE.test(v), backup: nullable(bool), ro: nullable(bool), acl: nullable(bool), quota: nullable(bool), replicate: nullable(bool), mountoptions: nullable(list(0, 6, (v) => WORDS.includes(v))),
}

/** "scratch:vm-312-disk-1,mp=/data" → [["volume", "scratch:…"], ["mp", "/data"]] */
const parse = (s, first) => Object.fromEntries(String(s).split(',').map((p, i) => (i === 0 && !p.includes('=') ? [first, p] : [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)])))
const write = (o, first) => Object.entries(o).filter(([, v]) => v != null && v !== '').map(([k, v]) => (k === first ? v : `${k}=${v}`)).join(',')

export function createLxc03({ F, ok, refuse, notManaged, stateUnknown, task, started }) {
  const badList = (errors) => refuse('bad_request', errors, {}, 400)
  const bad = (field, msg) => badList([{ field, msg }])
  const said = (text) => refuse('bad_request', text, {}, 400)

  /** One option as Proxmox's answer has it, into the API's `ct` block. */
  function show(c, key, value) {
    const put = (rows, row) => { const i = rows.findIndex((x) => x.key === key); if (i >= 0) rows.splice(i, 1, ...(row ? [row] : [])); else if (row) rows.push(row) }
    const byKey = (a, b) => (a.key === 'rootfs' ? -1 : b.key === 'rootfs' ? 1 : a.key.localeCompare(b.key, 'en', { numeric: true }))
    if (NET.test(key)) {
      const p = value && parse(value, 'name')
      put(c.ct.nets, p && { key, ...Object.fromEntries(['name', 'bridge', 'hwaddr', 'ip', 'gw', 'ip6', 'gw6'].map((k) => [k, p[k] ?? null])), tag: p.tag ? Number(p.tag) : null, firewall: p.firewall === '1', mtu: p.mtu ? Number(p.mtu) : null, rate: p.rate ? Number(p.rate) : null, link_down: p.link_down === '1' })
      c.ct.nets.sort(byKey)
    } else if (VOLUME.test(key)) {
      const p = value && parse(value, 'volume')
      const [storage, volume] = p ? p.volume.split(':') : []
      put(c.ct.volumes, p && { key, kind: 'volume', storage, volume, mp: key === 'rootfs' ? '/' : p.mp, size: parseInt(p.size, 10) * 2 ** 30, backup: key === 'rootfs' || p.backup === '1', ro: p.ro === '1', idmap: !!p.idmap,
        options: [...(p.mountoptions ? p.mountoptions.split(';') : []), ...['acl', 'quota', 'replicate'].filter((k) => p[k] != null).map((k) => `${k}=${p[k]}`)] })
      c.ct.volumes.sort(byKey)
    } else if (/^unused\d+$/.test(key)) {
      const [storage, volume] = value ? value.split(':') : []
      put(c.ct.unused, value && { key, storage, volume })
    } else if (key === 'features') c.ct.nesting = /(^|,)nesting=1/.test(value ?? '')
    else if (key === 'hostname') { c.name = value; c.status.name = value }
  }
  const bump = (c) => { c.config.digest = createHash('sha1').update(`${c.config.digest}${JSON.stringify(c.config)}`).digest('hex') }
  /** Now: into the config, its `ct` block and the rows of the pending answer. A mount point that goes leaves its volume behind. */
  function now(c, key, value) {
    const was = c.config[key]
    if (value == null) delete c.config[key]
    else c.config[key] = value
    c.pending.data = c.pending.data.filter((r) => r.key !== key)
    if (value != null) c.pending.data.push({ key, value })
    show(c, key, value)
    if (value == null && MP.test(key)) {
      let n = 0
      while (`unused${n}` in c.config) n++
      now(c, `unused${n}`, parse(was, 'volume').volume)
    }
  }
  /** A change as Proxmox takes it: `value` null deletes. A new mount point is plugged in at once; a change to one that is there waits. */
  function apply(c, key, value) {
    const waits = c.status.status === 'running' && (WAITS.includes(key) || (MP.test(key) && (value == null || key in c.config || c.pending.data.some((r) => r.key === key))))
    if (!waits) { now(c, key, value); return }
    const row = c.pending.data.find((r) => r.key === key) ?? { key }
    delete row.pending
    delete row.delete
    if (!c.pending.data.includes(row)) c.pending.data.push(row)
    if (value == null) { if (key in c.config) row.delete = 1; else c.pending.data = c.pending.data.filter((r) => r !== row) } else if (String(c.config[key] ?? '') !== String(value)) row.pending = value
  }
  const waiting = (c) => c.pending.data.filter((r) => 'pending' in r || r.delete)
  /** At its start: what waited is applied. */
  function start(c) {
    const rows = waiting(c)
    for (const r of rows) now(c, r.key, r.delete ? null : r.pending)
    if (rows.length) bump(c)
  }
  /** The value that a change is built on: the pending one, if there is one. */
  const current = (c, key) => { const r = c.pending.data.find((x) => x.key === key); return r?.delete ? undefined : r?.pending ?? c.config[key] }
  /** The config as it will be after the next start. */
  const later = (c) => Object.fromEntries([...new Set([...Object.keys(c.config), ...c.pending.data.map((r) => r.key)])].map((k) => [k, current(c, k)]).filter(([, v]) => v !== undefined))
  /** The first value of `prop` that two of these networks or volumes share. */
  const shared = (config, keys, first, prop) => twice(Object.keys(config).filter((k) => keys.test(k)).map((k) => String(parse(config[k], first)[prop] ?? '').replace(/\/+$/, '')).filter(Boolean))
  /** The paths of the volumes that a change brings are free now and after the next start (the API's check_places). `params`: the whole change, `placed`: these volumes. */
  function placeProblem(c, params, placed, gone = []) {
    const after = (config) => Object.fromEntries(Object.entries({ ...config, ...params }).filter(([k]) => !gone.includes(k)))
    for (const config of [after(c.config), after(later(c)), ...(c.status.status === 'running' ? [{ ...c.config, ...placed }] : [])]) {
      const path = shared(config, VOLUME, 'volume', 'mp')
      if (path) return said(`Two volumes are mounted at ${path}`)
    }
    return null
  }

  const volumeString = (base, over) => {
    const p = { ...base }
    for (const [k, v] of Object.entries(over)) {
      if (v == null || (k === 'mountoptions' && !v.length)) delete p[k]
      else p[k] = Array.isArray(v) ? v.join(';') : typeof v === 'boolean' ? (v ? 1 : 0) : v
    }
    return write(p, 'volume')
  }
  /** As storage_on (api/app/ops01.py). */
  const storageProblem = (c, node, name) => {
    const s = (F('storage_cfg') ?? []).find((x) => x.storage === name)
    if (!s) return refuse('not_found', `No storage ${name}`, {}, 404)
    if (s.disable || c.disabled === name) return refuse('disabled', `${name} is disabled`)
    if (s.nodes && !s.nodes.split(',').includes(node)) return said(`${name} is not available on ${node}`)
    return s.content.split(',').includes('rootdir') ? null : said(`${name} does not hold rootdir`)
  }
  /** The checks that all routes of one volume share, in the API's order. `active`: it must be there now, not only after the next start. */
  function volumeProblem(c, key, active = true) {
    const [is, will] = [c.config[key], current(c, key)]
    if (is === undefined && will === undefined) return refuse('not_found', `${key} is not in the config`, {}, 404)
    if (Number(c.config.protection)) return refuse('protected', PROTECTED)
    if (will === undefined) return refuse('wrong_state', `${key} is removed at the next start: revert that first`)
    if (active && is === undefined) return refuse('wrong_state', `${key} is only there after the next start`)
    if ([is, will].some((v) => /(^|,)idmap=/.test(v ?? ''))) return refuse('idmap', `${key} has its own ID mapping (idmap). Overvisor shows such a volume and does not change it`)
    return null
  }
  const inUse = (c, key) => (key in c.config || current(c, key) !== undefined ? refuse('slot_in_use', `${key} is in use: pick a free one`) : null)
  /** What stands before every change: a template, a config without a digest, one that is not the page's any more. */
  const guard = (c, body, template = false) => (c.template && !template ? refuse('template', `Container ${c.status.vmid} is a template: only its name, notes, tags and protection can change`)
    : !c.config.digest ? refuse('conflict', NO_DIGEST) : body.digest && body.digest !== c.config.digest ? conflict(c) : null)
  const unconfirmed = (c, body) => (body?.confirm === c.name ? null : refuse('confirm_mismatch', `Type the container's current name (${c.name}) to confirm`))
  const only = (body, keys) => Object.keys(body ?? {}).filter((k) => !keys.includes(k)).map((k) => ({ field: k, msg: 'Extra inputs are not permitted' }))
  const answer = (c, extra = {}) => ok({ ok: true, ...extra, pending: c.pending.data })
  const twice = (values) => values.find((v, i) => values.indexOf(v) !== i)

  function options(c, body) {
    const TYPES = {
      hostname: (v) => LABEL_RE.test(v), tags: (v) => Array.isArray(v) && v.every((t) => TAG_RE.test(t)), description: (v) => v === null || typeof v === 'string', onboot: bool, protection: bool,
      startup: (v) => v === null || (Object.keys(v).length > 0 && Object.entries(v).every(([k, n]) => ['order', 'up', 'down'].includes(k) && Number.isInteger(n) && n >= 0)),
    }
    const errors = [...only(body, [...Object.keys(TYPES), 'digest']), ...Object.entries(TYPES).filter(([k, good]) => k in body && !good(body[k])).map(([field]) => ({ field, msg: 'not a value for this option' }))]
    if (errors.length) return badList(errors)
    if (!Object.keys(TYPES).some((k) => k in body)) return bad('', 'nothing to change')
    const no = guard(c, body, !['onboot', 'startup'].some((k) => k in body))
    if (no) return no
    if ('hostname' in body) apply(c, 'hostname', body.hostname)
    if ('tags' in body) apply(c, 'tags', body.tags.join(';') || null)
    if ('description' in body) apply(c, 'description', body.description ? `${body.description.replace(/\n+$/, '')}\n` : null)
    for (const k of ['onboot', 'protection']) if (k in body) apply(c, k, body[k] ? 1 : 0)
    if ('startup' in body) apply(c, 'startup', body.startup ? write(body.startup) : null)
    bump(c)
    return ok({ ok: true })
  }
  const conflict = (c) => refuse('conflict', CONFLICT, { digest: c.config.digest })

  /** A network as the API writes it: the MAC address, trunks and host-managed are kept. */
  function netString(c, k, v) {
    const was = parse(current(c, k) ?? c.config[k] ?? '', 'name')
    const mac = v.hwaddr ?? was.hwaddr ?? `BC:24:11:${createHash('sha1').update(`${c.name}${k}`).digest('hex').slice(0, 6).toUpperCase().match(/../g).join(':')}`
    return write({ name: v.name, bridge: v.bridge, ...(v.firewall ? { firewall: 1 } : {}), gw: v.gw, gw6: v.gw6, hwaddr: mac.toUpperCase(), ip: v.ip, ip6: v.ip6, ...(v.link_down ? { link_down: 1 } : {}), mtu: v.mtu, rate: v.rate, tag: v.tag, trunks: was.trunks, 'host-managed': was['host-managed'], type: 'veth' })
  }
  function resources(c, node, body) {
    const { changes = {}, delete: gone = [], add_volumes: add = [] } = body
    const errors = only(body, ['digest', 'changes', 'delete', 'add_volumes', 'confirm'])
    const inside = (field, value, keys, needs) => {
      errors.push(...only(value, Object.keys(keys)).map((e) => ({ ...e, field: `${field}.${e.field}` })), ...Object.keys(value).filter((k) => keys[k] && !keys[k](value[k])).map((k) => ({ field: `${field}.${k}`, msg: 'not a value for this option' })),
        ...needs.filter((k) => !(k in value)).map((k) => ({ field: `${field}.${k}`, msg: 'Field required' })))
    }
    for (const [k, v] of Object.entries(changes)) {
      if (NET.test(k)) {
        errors.push(...netErrors(k, v))
      } else if (k === 'rootfs' || MP.test(k)) {
        const { mp: _mp, backup: _b, ...root } = VOLUME_KEYS
        inside(k, v, k === 'rootfs' ? root : VOLUME_KEYS, [])
      } else if (!CHANGES[k]) errors.push({ field: k, msg: 'not an option that can be changed' })
      else if (!CHANGES[k](v)) errors.push({ field: k, msg: 'not a value for this option' })
    }
    for (const k of gone) if (!['cpulimit', 'cpuunits', 'nameserver', 'searchdomain', 'timezone'].includes(k) && !NET.test(k)) errors.push({ field: 'delete', msg: `${k} cannot be removed here` })
    for (const v of add) inside('add_volumes', v, { ...VOLUME_KEYS, key: (x) => MP.test(x), storage: (x) => typeof x === 'string', size_gb: int(1, 65536) }, ['key', 'storage', 'size_gb', 'mp'])
    // as the API's models say it: `changes` stops at its first key, `add_volumes` names each volume's place in the list
    const withQuota = Object.keys(changes).find((k) => VOLUME.test(k) && changes[k]?.quota === true)
    if (withQuota) errors.push({ field: 'changes', msg: `Value error, ${withQuota}.quota: ${QUOTA}` })
    add.forEach((v, i) => { if (v.quota === true) errors.push({ field: `add_volumes.${i}.quota`, msg: `Value error, ${QUOTA}` }) })
    if (!Object.keys(changes).length && !gone.length && !add.length) errors.push({ field: '', msg: 'nothing to change' })
    const dup = twice([...Object.keys(changes), ...gone, ...add.map((v) => v.key)])
    if (dup) errors.push({ field: dup, msg: 'named twice' })
    if (errors.length) return badList(errors)
    if (!body.digest) return refuse('digest_required', "A change to the container's resources needs the digest of the config it is based on (GET …/vms/{node}/{vmid})", {}, 400)
    let no = guard(c, body)
    if (no) return no
    const missing = [...gone, ...Object.keys(changes).filter((k) => VOLUME.test(k) && !(k in c.config))].find((k) => current(c, k) === undefined)
    if (missing) return refuse('conflict', `${missing} is not in the config (any more): reload`, { digest: c.config.digest })
    for (const v of add) if ((no = inUse(c, v.key))) return no
    if (add.length && Number(c.config.protection)) return refuse('protected', PROTECTED)
    for (const k of Object.keys(changes)) if (VOLUME.test(k) && (no = volumeProblem(c, k, false))) return no
    const bridges = (F(`network_${node}`) ?? []).filter((x) => /bridge/i.test(x.type)).map((x) => x.iface)
    for (const [k, v] of Object.entries(changes)) if (NET.test(k) && !bridges.includes(v.bridge)) return said(`${k}: there is no bridge ${v.bridge} on ${node}`)
    for (const v of add) if ((no = storageProblem(c, node, v.storage))) return no
    const values = {}
    for (const [k, v] of Object.entries(changes)) {
      if (NET.test(k)) values[k] = netString(c, k, v)
      else if (VOLUME.test(k)) values[k] = volumeString(parse(current(c, k), 'volume'), v)
    }
    const placed = Object.fromEntries(add.map(({ key, storage, size_gb, ...rest }) => [key, volumeString({ volume: `${storage}:vm-${c.status.vmid}-disk-${key.slice(2)}9`, size: `${size_gb}G` }, rest)]))
    const will = Object.fromEntries(Object.entries({ ...later(c), ...values, ...placed }).filter(([k]) => !gone.includes(k)))
    const name = Object.keys(values).some((k) => NET.test(k)) && shared(will, NET, 'name', 'name')
    if (name) return said(`Two networks are called ${name}`)
    const path = Object.keys({ ...values, ...placed }).some((k) => VOLUME.test(k)) && shared(will, VOLUME, 'volume', 'mp')
    if (path) return said(`Two volumes are mounted at ${path}`)
    if (add.length && (no = placeProblem(c, { ...values, ...placed }, placed, gone))) return no
    if (Object.keys(later(c)).some((k) => NET.test(k)) && !Object.keys(will).some((k) => NET.test(k)) && (no = unconfirmed(c, body))) return no

    const before = JSON.stringify([c.config, c.pending.data])
    for (const [k, v] of Object.entries(changes)) {
      if (k === 'nesting') {
        const line = current(c, 'features')
        if (line === undefined && !v) continue
        apply(c, 'features', write({ ...(line ? parse(line, '') : {}), nesting: v ? 1 : 0 }))
      } else if (k in values) apply(c, k, values[k])
      else apply(c, k, Array.isArray(v) ? v.join(' ') : typeof v === 'boolean' ? (v ? 1 : 0) : v)
    }
    for (const k of gone) apply(c, k, null)
    for (const [k, v] of Object.entries(placed)) apply(c, k, v)
    if (JSON.stringify([c.config, c.pending.data]) !== before) bump(c)
    return answer(c, { added: Object.fromEntries(add.map((v) => [v.key, v.storage])) })
  }

  /** @returns {{ status: number, body: any }|undefined} undefined: none of these routes */
  function route(S, req, { c, vmid, node, rest, body = {} }) {
    let m
    if (rest === '/options' && req.method === 'PUT') return options(c, body)
    if (rest === '/resources' && req.method === 'PUT') return resources(c, node, body)
    if (rest === '/pending/revert' && req.method === 'POST') {
      if (!Array.isArray(body.keys) || !body.keys.length) return bad('keys', 'Field required')
      if (only(body, ['keys', 'digest']).length) return badList(only(body, ['keys', 'digest']))
      const foreign = body.keys.filter((k) => !OURS.test(k))
      if (foreign.length) return said(`${foreign.join(', ')}: Overvisor does not change this. Revert it in Proxmox`)
      const no = guard(c, body)
      if (no) return no
      const none = body.keys.filter((k) => !waiting(c).some((r) => r.key === k))
      if (none.length) return refuse('not_pending', `Nothing pending for ${none.join(', ')}`)
      for (const r of waiting(c)) if (body.keys.includes(r.key)) { delete r.pending; delete r.delete; if (!('value' in r)) c.pending.data = c.pending.data.filter((x) => x !== r) }
      bump(c)
      return answer(c)
    }
    if (!(m = /^\/volumes\/([a-z]+\d*)(?:\/(resize|move|detach|attach))?$/.exec(rest))) return undefined
    const [, key, what] = m
    const FIELDS = { resize: ['grow_gb'], move: ['storage', 'delete_source'], detach: ['confirm'], attach: ['key', ...Object.keys(VOLUME_KEYS)] }
    const extra = only(body, [...(FIELDS[what] ?? ['confirm']), 'digest'])
    if (extra.length) return badList(extra)
    if (what === 'attach' && body.quota === true) return bad('quota', `Value error, ${QUOTA}`)
    const stop = guard(c, body)
    if (stop) return stop
    if (what === 'resize' && req.method === 'PUT') {
      if (!(Number.isInteger(body.grow_gb) && body.grow_gb >= 1)) return bad('grow_gb', 'Value error, Proxmox cannot shrink a volume')
      const no = volumeProblem(c, key)
      if (no) return no
      return started(task(S, node, 'resize', vmid, [`resize ${key} by +${body.grow_gb}G`], () => {
        const p = parse(c.config[key], 'volume')
        const waits = c.pending.data.find((r) => r.key === key)?.pending
        now(c, key, write({ ...p, size: `${parseInt(p.size, 10) + body.grow_gb}G` }, 'volume'))
        if (waits) c.pending.data.find((r) => r.key === key).pending = waits // what waited waits still
        bump(c)
      }))
    }
    if (what === 'move' && req.method === 'POST') {
      if (!bool(body.delete_source)) return bad('delete_source', 'Field required')
      const no = volumeProblem(c, key) ?? stateUnknown(S, vmid, 'status', 'snapshots')
      if (no) return no
      if (c.status.status === 'running') return refuse('wrong_state', RUNNING)
      const from = parse(c.config[key], 'volume')
      if (from.volume.split(':')[0] === body.storage) return said(`${key} is already on ${body.storage}`)
      const st = storageProblem(c, node, body.storage)
      if (st) return st
      if (body.delete_source && c.snapshots.some((s) => s.name !== 'current')) return refuse('has_snapshots', 'Delete the snapshots, or keep the source volume: Proxmox does not move a volume with snapshots and delete the source.')
      return started(task(S, node, 'move_volume', vmid, [`move ${key} to ${body.storage}`], () => {
        now(c, key, write({ ...from, volume: `${body.storage}:vm-${vmid}-disk-0` }, 'volume'))
        if (!body.delete_source) { let n = 0; while (`unused${n}` in c.config) n++; now(c, `unused${n}`, from.volume) }
        bump(c)
      }))
    }
    if (what === 'detach' && req.method === 'POST') {
      if (!MP.test(key)) return said('Only a mount point (mpN) can be detached')
      const no = volumeProblem(c, key) ?? unconfirmed(c, body)
      if (no) return no
      apply(c, key, null)
      bump(c)
      return answer(c)
    }
    if (what === 'attach' && req.method === 'POST') {
      const { key: to, digest: _d, ...rest2 } = body
      const errors = [...Object.keys(rest2).filter((k) => VOLUME_KEYS[k] && !VOLUME_KEYS[k](rest2[k])).map((field) => ({ field, msg: 'not a value for this option' })), ...(MP.test(to ?? '') ? [] : [{ field: 'key', msg: 'a mount point' }]), ...(rest2.mp ? [] : [{ field: 'mp', msg: 'Field required' }])]
      if (errors.length) return badList(errors)
      const value = volumeString({ volume: c.config[key], size: '40G' }, rest2)
      const no = volumeProblem(c, key) ?? inUse(c, to) ?? placeProblem(c, { [to]: value }, { [to]: value })
      if (no) return no
      now(c, key, null)
      now(c, to, value)
      bump(c)
      return answer(c)
    }
    if (!what && req.method === 'DELETE') {
      if (!/^unused\d+$/.test(key)) return said('Only an unused volume (unusedN) can be deleted: detach it first')
      const no = volumeProblem(c, key) ?? unconfirmed(c, body)
      if (no) return no
      now(c, key, null)
      bump(c)
      return ok({ ok: true })
    }
    return undefined
  }

  /** What the next edit is refused with, by GET /__mock/ct?refuse=: what the mock cannot come to by itself. */
  const REFUSED = {
    pve_refused: () => refuse('pve_refused', 'Proxmox refused the change', { errors: { timezone: 'Proxmox refused this value' } }, 502),
    write_uncertain: () => refuse('write_uncertain', 'The request reached Proxmox but no answer came back. It was not sent again: check the task list before retrying.', {}, 504),
    after_change: () => notManaged([{ code: 'feature', key: 'features', text: 'The feature fuse is on. Change it in Proxmox: Options, Features.', pending: false }], 'With this change Overvisor would not manage the container any more.'),
  }

  /** GET /__mock/ct?vmid=&set=<key>:<value>: an option as if changed in Proxmox at this moment; &wait=<key>:<value>: it waits for the restart (no value: it is
   *  removed then); &nodigest=1: Proxmox gives no digest for the config until it changes; &disabled=<storage>. */
  function hook(c, q) {
    for (const [name, put] of [['set', (k, v) => now(c, k, v || null)], ['wait', (k, v) => { const row = c.pending.data.find((r) => r.key === k) ?? { key: k }; if (!c.pending.data.includes(row)) c.pending.data.push(row); if (v) row.pending = v; else row.delete = 1 }]]) {
      for (const x of q.getAll(name)) { put(x.slice(0, x.indexOf(':')), x.slice(x.indexOf(':') + 1)); bump(c) }
    }
    if (q.has('disabled')) c.disabled = q.get('disabled')
    if (q.has('nodigest')) delete c.config.digest
  }
  return { route, start, hook, refused: (code) => REFUSED[code]?.() }
}
