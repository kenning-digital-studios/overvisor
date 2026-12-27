// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 4: create a container, the templates that Proxmox offers, and a container that becomes a template, for the mock API: by the
// contract and the sentences of api/app/lxccreate.py.
// GET /__mock/ct?create=unmanaged|fail|error|echo|uncertain|ha|start: the next create of this session ends as a container that Overvisor does not manage, in a
// task that fails, in a refusal of Proxmox that names a parameter, (what the API never does) in an answer that repeats the password, in a 504 after the
// container was made, or with a refused step.
// GET /__mock/ct?download=fail|warn: the next download of a template fails, or ends with warnings. &task_ms=1500: this session's tasks take that long from
// now on. &cache=1: a storage's content is kept for 15 s, as the API does (api/app/content.py); a download's POST drops it, its end does not.
// &pool=web: the cluster has this pool.
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { MAX_SSH_KEYS, isIp, searchdomainsProblem, sshKeyProblem, textProblem } from '../src/lib/inputs.js'
import { DNS_LABEL_RE, POOL_RE, TAG_RE, chooseNode, gib } from '../src/lib/prov.js'
import { V, check, netErrors } from './mock-lxc03.mjs'

const MIB = 1024 ** 2
const MAX_MIB = 16 * 1024 * 1024
const FILE = '[A-Za-z0-9][A-Za-z0-9._+-]{0,250}\\.(?:tar\\.gz|tar\\.xz|tar\\.zst|tgz)'
const VOLID_RE = new RegExp(`^([A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]):vztmpl/${FILE}$`)
const FILE_RE = new RegExp(`^${FILE}$`)
const list = (min, max, said) => (v) => {
  if (!Array.isArray(v)) return ['Input should be a valid list']
  const items = (n) => `${n} item${n === 1 ? '' : 's'} after validation, not ${v.length}`
  if (v.length < min) return [`List should have at least ${items(min)}`]
  if (v.length > max) return [`List should have at most ${items(max)}`]
  const why = said(v)
  return why ? [V(why)] : []
}
const lower = (t) => t && t[0].toLowerCase() + t.slice(1)
const key = (k) => k.trim().split(' ')[1]
function keysProblem(keys) {
  const wrong = keys.map(sshKeyProblem).find(Boolean)
  if (wrong) return lower(wrong)
  if (new Set(keys.map(key)).size !== keys.length) return 'the same key is listed twice'
  return keys.join('\n').length > 8192 ? 'the keys together have more than 8192 characters: use fewer' : null
}
function tagsProblem(tags) {
  const wrong = tags.find((t) => !TAG_RE.test(t))
  if (wrong !== undefined) return `tag '${wrong}': letters, digits, _ + . - only, not starting with + . -`
  const low = tags.map((t) => t.toLowerCase())
  if (new Set(low).size !== low.length) return 'a tag is listed twice'
  const tiers = low.filter((t) => /^tier-\d+$/.test(t))
  if (tiers.some((t) => !/^tier-[0-3]$/.test(t))) return 'a failover tier is tier-0, tier-1, tier-2 or tier-3'
  return tiers.length > 1 ? 'only one failover tier tag at a time' : null
}
const rootfs = (v) => {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return [{ field: 'rootfs', msg: 'Input should be a valid dictionary or object to extract fields from' }]
  const KEYS = { storage: check.text((s) => /^[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]$/.test(s), 'not a storage ID', 2, 64), size_gb: check.int(1, 65536) }
  return [...Object.entries(KEYS).flatMap(([k, wrong]) => (k in v ? wrong(v[k]) : ['Field required']).map((msg) => ({ field: `rootfs.${k}`, msg }))),
    ...Object.keys(v).filter((k) => !(k in KEYS)).map((k) => ({ field: `rootfs.${k}`, msg: 'Extra inputs are not permitted' }))]
}
const password = (v) => {
  const wrong = check.text(() => true)(v)
  if (wrong.length) return wrong
  const n = [...v].length
  return n < 8 || n > 128 ? [V('8 to 128 characters')] : Buffer.byteLength(v) > 256 ? [V('at most 256 bytes: an accented letter takes 2 of them, an emoji 4')] : []
}
/** Every field of the body (CtCreateBody), with its check. A name that is not here is refused: nothing else that Proxmox would take is ever sent. */
const FIELDS = {
  node: check.text((v) => /^[A-Za-z0-9][A-Za-z0-9-]*$/.test(v), 'a node name or "auto"', 1, 63), vmid: check.int(100, 999999999), hostname: check.text((v) => DNS_LABEL_RE.test(v), 'one DNS label: letters, digits and -, not at the ends', 0, 63),
  ostemplate: check.text((v) => VOLID_RE.test(v), 'a container template on a storage, like local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst', 0, 255), rootfs,
  cores: check.int(1, 8192), memory: check.int(16, MAX_MIB), swap: check.int(0, MAX_MIB), net0: (v) => netErrors('net0', v),
  nameserver: list(1, 3, (v) => (v.some((a) => a.includes('%')) ? 'DNS servers are IP addresses (no scope ID)' : v.every(isIp) ? null : 'DNS servers are IP addresses')), searchdomain: list(1, 6, (v) => lower(searchdomainsProblem(v))),
  sshkeys: list(0, MAX_SSH_KEYS, keysProblem), password, nesting: check.bool, onboot: check.bool, tags: list(0, 32, tagsProblem), pool: check.text((v) => POOL_RE.test(v), 'not a pool id', 0, 64), ha: check.bool, start: check.bool,
}
const REQUIRED = ['node', 'hostname', 'ostemplate', 'rootfs', 'cores', 'memory', 'swap']
const NULLABLE = ['vmid', 'net0', 'nameserver', 'searchdomain', 'password', 'tags', 'pool']
/** The first character that no field may have, in the names and in the values. */
function control(v, field = '') {
  if (typeof v === 'string') { const p = textProblem(v); return p && `${field || 'a value'}: ${p}` }
  if (Array.isArray(v)) return v.map((x) => control(x, field)).find(Boolean) ?? null
  if (v && typeof v === 'object') return Object.entries(v).map(([k, x]) => control(k, field) ?? control(x, field || k)).find(Boolean) ?? null
  return null
}
/** What the API's model says about a body: [{ field, msg }], in the order of its fields. */
export function problems(b) {
  if (b == null) return [{ field: '', msg: 'Field required' }]
  if (typeof b !== 'object' || Array.isArray(b)) return [{ field: '', msg: 'Input should be a valid dictionary or object to extract fields from' }]
  const { password: pw, ...rest } = b
  if (typeof pw === 'string' && textProblem(pw)) return [{ field: '', msg: V('password: no control characters, line breaks or special spaces') }]
  const bad = control(rest)
  if (bad) return [{ field: '', msg: V(bad) }]
  return [
    ...Object.entries(FIELDS).flatMap(([field, wrong]) => (!(field in b) ? (REQUIRED.includes(field) ? ['Field required'] : []) : b[field] === null && NULLABLE.includes(field) ? [] : wrong(b[field])).map((e) => (typeof e === 'string' ? { field, msg: e } : e))),
    ...Object.keys(b).filter((k) => !(k in FIELDS)).map((field) => ({ field, msg: 'Extra inputs are not permitted' })),
  ]
}
const CONFLICT = "The container's configuration changed since this page loaded it (someone else, another tab, or Proxmox itself). Nothing was changed: reload to see the current values, then make the change again."

/** `prov`: the job runner and the node view of mock-prov.mjs; `add`: puts a container into the session (mock-lxc02.mjs). */
export function createLxc04({ root, F, resources, sessionResources, startTask, ops01, prov, add, OPS_USER }) {
  const LIST = JSON.parse(readFileSync(join(root, 'fixtures/acme-lab/appliances.json'), 'utf8'))
  const refuse = (status, error, detail, extra = {}) => ({ status, body: { error, detail, ...extra } })
  const bad = (errors) => refuse(400, 'bad_request', errors)
  const env = (data) => ({ status: 200, body: { data, fetched_at: Date.now() / 1000, stale: false } })
  const cfg = () => F('storage_cfg') ?? []
  const shared = (s) => !!cfg().find((x) => x.storage === s)?.shared
  /** The files on this storage; on this node's own copy of it, when a node is given. A download to `local` of one node is not on another's. */
  const content = (S, s, node = null) => (ops01.st(S).content[s] ?? []).filter((r) => !node || !r.nodes || r.nodes.includes(node))
  const views = (S) => {
    const res = sessionResources(S, resources)
    const holds = (node, what) => res.filter((x) => x.type === 'storage' && x.node === node && x.status === 'available' && String(x.content ?? '').split(',').includes(what)).map((x) => x.storage)
    return { res, nodes: prov.nodesView(S, res).map((n) => ({ ...n, vztmpl: holds(n.node, 'vztmpl'), rootdir: holds(n.node, 'rootdir') })) }
  }

  function plan(S, b) {
    const errors = problems(b)
    if (errors.length) return bad(errors)
    const { res, nodes } = views(S)
    if (res.some((r) => ['qemu', 'lxc'].includes(r.type) && String(r.name ?? '').toLowerCase() === b.hostname.toLowerCase())) return refuse(409, 'name_taken', `A guest named ${b.hostname} already exists`)
    if (b.pool && ![...prov.pools, ...(S.pools ?? [])].some((p) => p.poolid === b.pool)) return bad(`No pool ${b.pool}`)
    const [source, disk] = [VOLID_RE.exec(b.ostemplate)[1], b.rootfs.storage]
    if (!nodes.some((n) => n.vztmpl.includes(source))) return bad(`${source} does not hold container templates`)
    if (!content(S, source).some((r) => r.volid === b.ostemplate)) return bad(`${b.ostemplate} is not on ${source} of any online node`)
    if (b.node !== 'auto' && !nodes.some((n) => n.node === b.node)) return bad(`${b.node} is not a node of this cluster`)
    const has = shared(source) ? null : nodes.filter((n) => n.online && content(S, source, n.node).some((r) => r.volid === b.ostemplate)).map((n) => n.node)
    const only = has && has.length < nodes.filter((n) => n.online).length ? Object.fromEntries(has.map((n) => [n, `the template is on ${source} of ${has.join(', ')} only`])) : null
    let placement
    try {
      const able = nodes.map((n) => ({ ...n, storages: [...new Set([source, disk])].filter((s) => (s !== source || n.vztmpl.includes(s)) && (s !== disk || n.rootdir.includes(s))) }))
      placement = chooseNode(able, [source, disk], b.net0 ? [b.net0.bridge] : [], b.memory, b.node === 'auto' ? null : b.node, only)
    } catch (e) { return refuse(400, 'no_node', e.message) }
    if (b.vmid != null && (res.some((r) => r.vmid === b.vmid) || S.reserved.has(b.vmid))) return refuse(409, 'vmid_taken', `VM ID ${b.vmid} is already in use`)
    const vmid = b.vmid ?? prov.nextId(S, res)
    const node = placement.chosen
    const n = b.net0
    const params = {
      vmid, hostname: b.hostname, ostemplate: b.ostemplate, rootfs: `${disk}:${b.rootfs.size_gb}`, cores: b.cores, memory: b.memory, swap: b.swap, unprivileged: true, start: false,
      ...(n ? { net0: [`name=${n.name}`, `bridge=${n.bridge}`, ...['hwaddr', 'ip', 'gw', 'ip6', 'gw6', 'tag', 'firewall', 'mtu', 'rate', 'link_down'].filter((k) => n[k] != null).map((k) => `${k}=${n[k] === true ? 1 : n[k] === false ? 0 : n[k]}`), 'type=veth'].join(',') } : {}),
      ...(b.nameserver ? { nameserver: b.nameserver.join(' ') } : {}), ...(b.searchdomain ? { searchdomain: b.searchdomain.join(' ') } : {}), ...(b.sshkeys?.length ? { 'ssh-public-keys': b.sshkeys.join('\n') } : {}),
      ...(b.nesting ? { features: 'nesting=1' } : {}), ...(b.onboot ? { onboot: true } : {}), ...(b.tags?.length ? { tags: b.tags.join(';') } : {}), ...(b.pool ? { pool: b.pool } : {}),
    }
    const free = placement.candidates.find((c) => c.node === node).free_mem
    const warnings = [
      ...(b.memory * MIB > free ? [`${b.memory} MiB is more than ${node}'s free memory now (${gib(free)})`] : []),
      ...(!b.sshkeys?.length && b.password == null ? ['Neither an SSH key nor a password: nobody can sign in to the container'] : []),
      ...(b.ha && !shared(disk) ? [`${disk} is not shared: when ${node} fails, HA cannot start the container on another node`] : []),
    ]
    return { vmid, node, placement, params, warnings, steps: ['create', 'check', ...(b.ha ? ['ha'] : []), ...(b.start ? ['start'] : [])], sign_in: { keys: b.sshkeys?.length ?? 0, password: b.password != null }, call: { method: 'POST', path: `/nodes/${node}/lxc`, params } }
  }

  /** What Proxmox made of the call: its page's data, as mock-lxc01.mjs has them. 7a: no `password` in the config. */
  function made(p, managed) {
    const [storage, size] = p.rootfs.split(':')
    const net = p.net0 && Object.fromEntries(p.net0.split(',').map((x) => [x.slice(0, x.indexOf('=')), x.slice(x.indexOf('=') + 1)]))
    const mac = 'BC:24:11:00:AC:3E'
    const config = {
      arch: 'amd64', cores: p.cores, hostname: p.hostname, memory: p.memory, swap: p.swap, ostype: p.ostemplate.includes('ubuntu') ? 'ubuntu' : p.ostemplate.includes('alpine') ? 'alpine' : 'debian', unprivileged: managed ? 1 : 0,
      rootfs: `${storage}:vm-${p.vmid}-disk-0,size=${size}G`, ...(net ? { net0: p.net0.replace(/,/, `,hwaddr=${net.hwaddr ?? mac},`) } : {}),
      ...Object.fromEntries(['nameserver', 'searchdomain', 'features', 'tags'].filter((k) => p[k]).map((k) => [k, p[k]])), ...(p.onboot ? { onboot: 1 } : {}),
    }
    config.digest = createHash('sha1').update(JSON.stringify(config)).digest('hex')
    return {
      config, snapshots: [], pending: { ...env(Object.entries(config).filter(([k]) => k !== 'digest').map(([key, value]) => ({ key, value }))).body, digest: config.digest },
      ips: env({ interfaces: [], reason: 'not running' }).body, status: { status: 'stopped', vmid: p.vmid, name: p.hostname, type: 'lxc', cpus: p.cores, maxmem: p.memory * MIB, maxswap: p.swap * MIB, maxdisk: Number(size) * 1024 ** 3, mem: 0, cpu: 0, disk: 0, uptime: 0 },
      ct: {
        managed, blocks: managed ? [] : [{ code: 'privileged', key: 'unprivileged', text: 'It is privileged.', pending: false }], unprivileged: managed, nesting: !!p.features, features: [], unused: [], env_names: [], lxc_keys: [],
        volumes: [{ key: 'rootfs', kind: 'volume', storage, volume: `vm-${p.vmid}-disk-0`, mp: '/', size: Number(size) * 1024 ** 3, backup: true, ro: false, idmap: false, options: [] }],
        nets: net ? [{ key: 'net0', hwaddr: mac, ip: null, gw: null, ip6: null, gw6: null, ...net, tag: net.tag ? Number(net.tag) : null, firewall: net.firewall === '1', mtu: net.mtu ? Number(net.mtu) : null, rate: net.rate ? Number(net.rate) : null, link_down: net.link_down === '1' }] : [],
      },
    }
  }

  function create(S, b) {
    const p = plan(S, b)
    if (p.status) return p
    const how = S.ctCreate
    S.ctCreate = null
    if (how === 'error') return refuse(502, 'pve_refused', `Proxmox refused to create the container (container ${p.vmid} on ${p.node})`, { errors: { ostemplate: 'Proxmox refused this value' } })
    if (how === 'echo') return refuse(502, 'pve_refused', `Proxmox refused the value ${b.password}`)
    const { vmid, node } = p
    /** Proxmox has made it: from now on it is in every list. */
    const appear = (managed) => { add(S, vmid, node, b.hostname, made(p.params, managed)); S.reserved.delete(vmid); const row = S.extra.find((r) => r.vmid === vmid); if (row) Object.assign(row, { maxcpu: b.cores, tags: p.params.tags ?? '' }) }
    if (how === 'uncertain') {
      appear(true)
      return refuse(504, 'write_uncertain', `The request reached Proxmox but no answer came back. It was not sent again: check the task list before retrying. It was the create of container ${vmid} on ${node}, which may be there now: Overvisor has not checked it.`)
    }
    S.reserved.add(vmid)
    const labels = { create: `Create container ${vmid}`, check: 'Check its configuration', ha: 'Add to HA', start: b.ha ? 'Start (through HA)' : 'Start' }
    const chain = { vmid, name: b.hostname, node, status: 'running', steps: p.steps.map((k) => prov.step(k, labels[k])) }
    const job = prov.newJob(S, 'create-container', `Create container ${b.hostname}`, [chain])
    const at = Object.fromEntries(chain.steps.map((s) => [s.key, s]))
    const now = () => Date.now() / 1000
    const fail = (s, detail) => { Object.assign(s, { status: 'failed', detail, ended: now() }); throw new Error(detail) }
    ;(async () => {
      try {
        // 7a: neither the keys nor the password are in the task's log
        await prov.runStep(S, chain, at.create, node, 'vzcreate', vmid, [`Logical volume "vm-${vmid}-disk-0" created.`, `extracting archive '/var/lib/vz/template/cache/${b.ostemplate.split('/')[1]}'`, 'Detected container architecture: amd64', 'Creating SSH host key'],
          () => { if (how !== 'fail') appear(how !== 'unmanaged') })
        if (how === 'fail') fail(at.create, 'Proxmox could not create the container. Its task log says why')
        Object.assign(at.check, { status: 'running', started: now() })
        if (how === 'unmanaged') fail(at.check, 'Overvisor does not manage the container that was made. It is privileged.')
        Object.assign(at.check, { status: 'ok', ended: now() })
        const along = `HA moves db1 (VM 205) along when it starts container ${vmid}. Do it on its page, where that can be accepted`
        if (at.ha) {
          if (how === 'ha') fail(Object.assign(at.ha, { started: now() }), along)
          ops01.st(S).haCfg[`ct:${vmid}`] = { state: b.start ? 'started' : 'stopped' }
          S.cts[vmid].status.ha = { managed: 1, state: b.start ? 'started' : 'stopped' }
          Object.assign(at.ha, { status: 'ok', started: now(), ended: now() })
        }
        if (at.start && how === 'start') fail(Object.assign(at.start, { started: now() }), along)
        if (at.start) await prov.runStep(S, chain, at.start, node, 'vzstart', vmid, [`starting CT ${vmid}`], () => { S.cts[vmid].status.status = 'running'; S.guests[vmid].status = 'running' })
        chain.status = 'ok'
      } catch { chain.status = 'failed'; prov.skipRest(chain, 'Not run: an earlier step failed') }
      prov.finishJob(job)
    })()
    return { status: 202, body: { upid: S.tasks.at(-1).upid, node, vmid, job: job.id, placement: p.placement, warnings: p.warnings } }
  }

  const read = (S, path) => {
    const m = /^\/nodes\/([^/]+)\/appliances$/.exec(path)
    if (!m) return undefined
    if (!/^node[1-5]$/.test(m[1])) return bad(`${m[1]} is not a node of this cluster`)
    const pick = ({ template, headline, os, version, section, architecture, infopage }) => ({ template, headline, os, version, section, architecture, infopage })
    return env(LIST.map(pick).sort((a, b) => a.section.localeCompare(b.section) || a.template.localeCompare(b.template)))
  }

  function write(S, req, path, body) {
    if (req.method !== 'POST') return undefined
    if (path === '/cts/plan') { const p = plan(S, body); return p.status ? p : env(p) }
    if (path === '/cts') return create(S, body)
    const m = /^\/nodes\/(node\d)\/storage\/([A-Za-z0-9_.-]+)\/appliances$/.exec(path)
    if (!m) return undefined
    const [, node, storage] = m
    const extra = Object.keys(body ?? {}).find((k) => k !== 'template')
    if (extra || !FILE_RE.test(body?.template ?? '')) return bad([{ field: extra ?? 'template', msg: extra ? 'Extra inputs are not permitted' : "the name of a template in Proxmox's list" }])
    // before anything else, as the API: whoever started it, and to whichever storage
    if (S.tasks.some((t) => t.type === 'download' && t.node === node && t.id === body.template && !t.endtime)) return refuse(409, 'busy', `${body.template} is being downloaded on ${node} now: wait for that task to end`)
    const s = cfg().find((x) => x.storage === storage)
    if (!s) return refuse(404, 'not_found', `No storage ${storage} on ${node}`)
    if (!String(s.content).split(',').includes('vztmpl')) return bad(`${storage} does not hold container templates`)
    if (!LIST.some((a) => a.template === body.template)) return refuse(404, 'not_found', `Proxmox's list on ${node} has no template ${body.template}`)
    const volid = `${storage}:vztmpl/${body.template}`
    if (content(S, storage, node).some((r) => r.volid === volid)) return refuse(409, 'exists', `${body.template} is already on ${storage}`)
    const t = startTask(S, node, 'download', body.template, [`downloading https://images.acme.example/${body.template} to /var/lib/vz/template/cache/${body.template}`, 'checksum verified'],
      () => {
        const there = content(S, storage).find((r) => r.volid === volid)
        if (there) there.nodes?.push(node)
        else ops01.st(S).content[storage].push({ volid, format: 'tzst', size: 124_000_000, ctime: Math.floor(Date.now() / 1000), content: 'vztmpl', ...(shared(storage) ? {} : { nodes: [node] }) })
      })
    S.contentCache?.clear()
    if (S.ctDownload === 'warn') { t.exit = 'WARNINGS: 1'; S.ctDownload = null }
    if (S.ctDownload === 'fail') { t.stopped = true; t.began = Date.now(); S.ctDownload = null }
    return { status: 202, body: { upid: t.upid, node } }
  }

  /** POST /cts/{node}/{vmid}/template of a managed container `c` (mock-lxc02.mjs has checked that). 7a: 200, no data and no task id; the task is in the list. */
  function convert(S, { c, vmid, node, body, stateUnknown, sync }) {
    if (!body?.digest) return refuse(400, 'digest_required', 'Converting needs the digest of the config that the page showed (GET …/vms/{node}/{vmid})')
    if (c.template) return refuse(409, 'template', `Container ${vmid} is already a template`)
    if (body.digest !== c.config.digest) return refuse(409, 'conflict', CONFLICT, { digest: c.config.digest })
    const held = stateUnknown(S, vmid, 'status', 'snapshots')
    if (held) return held
    if (c.status.status === 'running') return refuse(409, 'wrong_state', `Container ${vmid} is running: shut it down first`)
    if (c.snapshots.some((s) => s.name !== 'current')) return refuse(409, 'has_snapshots', 'Delete the snapshots first: Proxmox makes no template of a container that has some')
    if (ops01.st(S).haCfg[`ct:${vmid}`]?.state === 'started') return refuse(409, 'wrong_state', `HA is told to run container ${vmid}: set its requested state to stopped, or take it out of HA`)
    if (body.confirm !== c.name) return refuse(409, 'confirm_mismatch', `Type the container's current name (${c.name}) to confirm`)
    startTask(S, node, 'vztemplate', vmid, [`Convert CT ${vmid} to template`], () => {
      c.template = true
      c.config.template = 1
      c.config.digest = createHash('sha1').update(`${c.config.digest}template`).digest('hex')
      c.pending.digest = c.config.digest
      const base = (v) => String(v).replace(`:vm-${vmid}-`, `:base-${vmid}-`)
      c.config.rootfs = base(c.config.rootfs)
      sync(S, vmid)
    }, { user: OPS_USER })
    return { status: 200, body: { ok: true, task: 'vztemplate' } } // Proxmox starts the task and does not return its ID
  }

  /** GET /__mock/ct */
  function hook(S, q) {
    if (q.has('create')) S.ctCreate = q.get('create')
    if (q.has('download')) S.ctDownload = q.get('download')
    if (q.has('pool')) S.pools = [{ poolid: q.get('pool'), comment: null }]
    if (q.has('cache')) {
      const kept = new Map()
      S.contentCache = { clear: () => kept.clear(), read: (k, now) => { if (!(kept.get(k)?.at > Date.now() - 15_000)) kept.set(k, { at: Date.now(), rows: now() }); return kept.get(k).rows } }
    }
    if (q.has('task_ms')) S.taskMs = Number(q.get('task_ms'))
  }

  return { read, write, convert, hook }
}
