// SPDX-License-Identifier: AGPL-3.0-or-later
// Import for the mock API (e2e/mock-api.mjs): the list of what can be imported and the description of one file, as api/app/imports.py answers.
// All made up. GET /__mock/imp01 changes this session: ?working=none|one|two (storages for unpacking an OVA), ?full=1 (no space on the target),
// ?change=<file> (its description is another one from now on), ?lost=1 (the next import is made, and its answer is lost), ?esxi=1 (an ESXi host as
// storage esxi-lab), ?esxi_off=1 (that host does not answer), ?lsi=1 (the UEFI VMs of that host have an LSI controller), ?avail=<storage>:<GiB> (what Proxmox calls
// available there, less than total minus used), ?empty=1 (no files on the storage local), ?odd=1 (an OVA whose text tries things, and a warning and a level that this version does not know).
import { createHash } from 'node:crypto'

const GIB = 1024 ** 3
const T0 = 1791000000
const problem = (code, level, text, fix = null) => ({ code, level, text, fix })
const EFI = problem('efi_state_lost', 'warn', 'The EFI settings are not in the file', 'Choose the boot entry in the firmware menu if the VM does not start')

const LSI = problem('lsi_uefi', 'warn', 'UEFI cannot start from an LSI controller in Proxmox', 'Choose another disk controller')

const vm = (name, ostype, cores, memory, more = {}) => ({ name, ostype, cores, sockets: 1, memory, bios: 'seabios', scsihw: null, ...more })
const FILES = {
  'app-web1.ova': { size: 2.1 * GIB, d: { kind: 'ova', vm: vm('app-web1', 'l26', 2, 4096), disks: [{ key: 'scsi0', file: 'app-web1-disk1.vmdk', size: 20 * GIB }], nets: [{ key: 'net0', model: 'vmxnet3', mac: '02:00:5E:10:00:01' }], problems: [] } },
  'files2-win.ova': { size: 18.4 * GIB, d: { kind: 'ova', vm: vm('files2', 'win11', 4, 8192, { bios: 'ovmf', scsihw: 'pvscsi' }),
    disks: [{ key: 'scsi0', file: 'files2 system.vmdk', size: 80 * GIB }, { key: 'scsi1', file: 'files2 data.vmdk', size: 200 * GIB }],
    nets: [{ key: 'net0', model: 'e1000e', mac: '02:00:5E:10:00:02' }, { key: 'net1', model: 'vmxnet3', mac: null }],
    problems: [EFI, problem('cdrom_ignored', 'warn', 'The CD image is not imported', 'Attach an ISO image to the VM afterwards')] } },
  'broken.ova': { size: 0.4 * GIB, d: { kind: 'ova', vm: null, disks: [], nets: [], problems: [problem('not_readable', 'stop', 'Proxmox can not read the description in this file', 'Export the VM again and upload the new file')] } },
  'db-old.raw': { size: 40 * GIB, d: { kind: 'disk', vm: null, disks: [{ key: 'disk0', file: 'db-old.raw', size: 40 * GIB }], nets: [], problems: [] } },
  'billing.vmdk': { size: 1.6 * GIB, d: { kind: 'disk', vm: null, disks: [{ key: 'disk0', file: 'billing.vmdk', size: null }], nets: [], problems: [problem('disk_size_unknown', 'warn', 'The size of the disk is not known: it can be larger than its file')] } },
}
const ODD = { size: GIB, d: { kind: 'ova', vm: vm('<img src=x onerror=alert(1)>', 'l26', 2, 2048), disks: [{ key: 'scsi0', file: `\u202e${'long-'.repeat(80)}.vmdk`, size: 8 * GIB }],
  nets: [{ key: 'net0', model: 'vmxnet3', mac: 'not-a-mac' }], problems: [problem('new_code', 'severe', '<b>Something new</b>'), problem('other', 'warn', 'x'.repeat(900))] } }
const ESXI = {
  'dc1/store1/crm-old/crm-old.vmx': { d: { kind: 'esxi', vm: vm('crm-old', 'l26', 2, 4096), disks: [{ key: 'scsi0', file: 'crm-old.vmdk', size: 32 * GIB }], nets: [{ key: 'net0', model: 'vmxnet3', mac: '02:00:5E:10:00:03' }],
    problems: [problem('guest_running', 'stop', 'The VM runs on ESXi', 'Shut it down on ESXi first')] } },
  'dc1/store1/shop web/shop web.vmx': { d: { kind: 'esxi', vm: vm('shop-web', 'l26', 1, 2048, { sockets: 2, bios: 'ovmf', scsihw: 'pvscsi' }), disks: [{ key: 'scsi0', file: 'shop web.vmdk', size: 24 * GIB }], nets: [{ key: 'net0', model: 'vmxnet3', mac: null }], problems: [EFI] } },
  'dc1/store1/ledger/ledger.vmx': { d: { kind: 'esxi', vm: vm('ledger', 'win10', 4, 8192), disks: [{ key: 'scsi0', file: 'ledger.vmdk', size: 60 * GIB }, { key: 'scsi1', file: 'ledger_1.vmdk', size: 100 * GIB }], nets: [{ key: 'net0', model: 'e1000e', mac: null }, { key: 'net1', model: 'vmxnet3', mac: null }], problems: [] } },
  'dc1/store2/print1/print1.vmx': { d: { kind: 'esxi', vm: vm('print1', 'l26', 1, 1024), disks: [{ key: 'scsi0', file: 'print1.vmdk', size: null }], nets: [{ key: 'net0', model: 'vmxnet3', mac: null }],
    problems: [problem('disk_size_unknown', 'warn', 'The size of scsi0 is not known, so the free space cannot be checked for it', 'Make sure that the target storage has room')] } },
}
const ESXI_STORAGE = { storage: 'esxi-lab', type: 'esxi', content: 'import', server: '10.20.0.60', username: 'import', 'skip-cert-verification': 1 }

const BODY = ['node', 'storage', 'volume', 'seen', 'name', 'vmid', 'ostype', 'cores', 'sockets', 'memory', 'bios', 'controller', 'target', 'working', 'disks', 'nets', 'pool', 'tags', 'agent']
const SCSIHW = { 'virtio-scsi': 'virtio-scsi-single', pvscsi: 'pvscsi', lsi: 'lsi' }

export function createImp01({ F, ops01, ME, prov, startTask, sessionResources }) {
  const ok = (data) => ({ status: 200, body: { data, fetched_at: Date.now() / 1000 - 1, stale: false } })
  const refuse = (status, error, detail, extra = {}) => ({ status, body: { error, detail, ...extra } })
  const formatOf = (name) => name.split('.').pop()

  /** This session's files. They are in the same lists as the ISO images, so that upload and delete find them. */
  function st(S) {
    if (!S.imp) {
      S.imp = { working: 'one', esxi: false, details: { ...FILES } }
      const local = (ops01.st(S).content.local ??= [])
      Object.entries(FILES).forEach(([name, f], i) => local.push({ volid: `local:import/${name}`, name, format: formatOf(name), size: Math.round(f.size), ctime: T0 - i * 7200, content: 'import', nodes: ['node1', 'node2'] }))
    }
    return S.imp
  }

  function working(S) {
    const all = [{ storage: 'files-smb', avail: 12.5 * 1024 * GIB, shared: true }, { storage: 'imp-work', avail: 400 * GIB, shared: false }]
    return all.slice(0, { none: 0, one: 1, two: 2 }[st(S).working])
  }

  function describe(S, storage, volid) {
    const s = st(S)
    const path = volid.slice(storage.length + 1)
    const esxi = storage === ESXI_STORAGE.storage
    const listed = esxi ? s.esxi && Object.hasOwn(ESXI, path) : (ops01.st(S).content[storage] ?? []).some((r) => r.content === 'import' && r.volid === volid)
    if (!volid.startsWith(`${storage}:`) || !listed) return null
    const name = esxi ? ESXI[path].d.vm.name : path.replace(/^import\//, '')
    const f = esxi ? ESXI[path] : s.details[name] ?? { d: { kind: 'disk', vm: null, disks: [{ key: 'disk0', file: name, size: null }], nets: [], problems: [] } }
    const needs = f.d.kind === 'ova'
    const d = { volid, name, format: formatOf(path), size: Math.round(f.size ?? 0) || null, ...f.d, needs_working: needs, working: needs ? working(S) : [] }
    if (needs && d.disks.length && !d.working.length) d.problems = [problem('no_working_storage', 'stop', 'No storage on this node can unpack the file', 'Allow the content "Disk image" on a folder storage, like local'), ...d.problems]
    if (esxi && s.lsi && d.vm.bios === 'ovmf') d.problems = [...d.problems, LSI]
    if (esxi) d.host = { server: ESXI_STORAGE.server, unchecked_certificate: true }
    return { ...d, seen: createHash('sha256').update(JSON.stringify([d.vm, d.disks, d.nets])).digest('hex') }
  }

  /** As POST /imports/plan: the checks and the parameters, or a refusal. */
  function plan(S, b) {
    const extra = Object.keys(b ?? {}).filter((k) => !BODY.includes(k))
    if (!b || extra.length || BODY.some((k) => !(k in b))) return refuse(400, 'bad_request', `body: ${extra.join(', ') || 'incomplete'}`)
    const d = describe(S, b.storage, b.volume)
    if (!d) return refuse(404, 'not_found', `${b.storage} has no such file now`)
    if (d.kind !== 'ova' && b.working != null) return refuse(400, 'bad_request', 'working: only an OVA needs a working storage; leave it out')
    if (b.seen !== d.seen) return refuse(409, 'import_changed', 'The file has changed since it was read')
    const stop = d.problems.find((p) => p.level === 'stop')
    if (stop) return refuse(409, stop.code, stop.text)
    const res = sessionResources(S)
    if (b.vmid != null && res.some((r) => r.vmid === b.vmid)) return refuse(409, 'vmid_taken', `VM ID ${b.vmid} is in use`)
    const taken = d.disks.map((x) => ({ ...x, ...b.disks.find((y) => y.key === x.key) })).filter((x) => x.take)
    const bytes = taken.reduce((n, x) => n + (x.size ?? 0), 0)
    if (st(S).full) return refuse(409, 'no_space', `${b.target} has 10.0 GiB free, and ${(bytes / GIB).toFixed(1)} GiB are needed`)
    const vmid = b.vmid ?? prov.nextId(S, res)
    const bus = b.controller === 'sata' ? 'sata' : 'scsi'
    const params = { vmid, name: b.name, ostype: b.ostype, cores: b.cores, sockets: b.sockets, memory: String(b.memory), bios: b.bios }
    if (b.bios === 'ovmf') Object.assign(params, { machine: 'q35', efidisk0: `${b.target}:1,efitype=4m,pre-enrolled-keys=1` })
    if (SCSIHW[b.controller]) params.scsihw = SCSIHW[b.controller]
    taken.forEach((x, i) => { params[`${bus}${i}`] = `${x.storage ?? b.target}:0,import-from=${d.kind === 'esxi' ? d.volid.replace(/[^/]+$/, x.file) : `${d.volid}${d.kind === 'ova' ? `/${x.file}` : ''}`}` })
    b.nets.forEach((n, i) => { const mac = n.keep_mac ? d.nets.find((x) => x.key === n.key)?.mac : null; params[`net${i}`] = `${mac ? `${n.model}=${mac}` : `model=${n.model}`},bridge=${n.bridge}${n.vlan ? `,tag=${n.vlan}` : ''}` })
    params.boot = `order=${bus}0`
    if (b.working) params['import-working-storage'] = b.working
    if (b.pool) params.pool = b.pool
    if (b.tags.length) params.tags = b.tags.join(';')
    if (b.agent) params.agent = 'enabled=1'
    const unknown = taken.filter((x) => x.size == null).map((x) => x.key)
    const warnings = unknown.length ? [`The size of ${unknown.join(', ')} is not known: Overvisor cannot say whether it fits`] : []
    return ok({ node: b.node, vmid, bytes, working_bytes: d.needs_working ? Math.max(...taken.map((x) => x.size ?? 0)) : 0, warnings, params, call: { method: 'POST', path: `/nodes/${b.node}/qemu` } })
  }

  const effect = (S, node, vmid, params) => () => {
    S.extra.push({ id: `qemu/${vmid}`, type: 'qemu', vmid, name: params.name, node, status: 'stopped', template: 0, maxcpu: params.cores, maxmem: Number(params.memory) * 1024 ** 2, mem: 0, cpu: 0, uptime: 0, maxdisk: 0, disk: 0, tags: params.tags ?? '' })
    S.guests[vmid] = { node, status: 'stopped', name: params.name, config: { ...params, digest: '3'.repeat(40) }, snapshots: [{ name: 'current', description: 'You are here!', running: 0 }] }
  }
  const IMPORTING = ['importing disk', 'transferred 100%']

  /** Several VMs in one job: all planned first, then one after another; a stop skips what has not begun. */
  function batch(S, items) {
    if (!Array.isArray(items) || !items.length || items.length > 20) return refuse(400, 'bad_request', 'items: 1 to 20')
    const plans = []
    let next = 0
    for (const [index, b] of items.entries()) {
      const p = plan(S, b)
      if (p.status !== 200) return { ...p, body: { ...p.body, index } }
      const { params, node, warnings } = p.body.data
      if (b.vmid == null) { next = Math.max(next + 1, p.body.data.vmid); while (items.some((x) => x.vmid === next)) next += 1 }
      plans.push({ node, params, warnings, vmid: b.vmid ?? next })
    }
    const chains = plans.map((p) => ({ vmid: p.vmid, name: p.params.name, node: p.node, status: 'pending', steps: [prov.step('import', `Import as VM ${p.vmid}`)] }))
    const job = prov.newJob(S, 'import', `Import ${items.length} VM${items.length === 1 ? '' : 's'} from ${items[0].storage}`, chains)
    ;(async () => {
      for (const [i, c] of chains.entries()) {
        if (c.status !== 'pending') continue
        c.status = 'running'
        await prov.runStep(S, c, c.steps[0], c.node, 'qmcreate', c.vmid, IMPORTING, effect(S, c.node, c.vmid, plans[i].params)).then(() => { c.status = 'ok' }, () => { c.status = 'failed' })
      }
      prov.finishJob(job)
      if (job.source?.stopped_by && !chains.some((c) => c.status === 'failed')) {
        job.status = 'stopped'
        job.source.outcome = { text: `Stopped by ${job.source.stopped_by}: ${chains.filter((c) => c.status === 'ok').length} of ${chains.length} VMs imported` }
      }
    })()
    return { status: 202, body: { job: job.id, vms: plans.map((p) => ({ vmid: p.vmid, name: p.params.name, node: p.node, warnings: p.warnings })) } }
  }

  function stop(S, id) {
    const job = S.jobs.get(id)
    if (!job) return refuse(404, 'not_found', 'No such job')
    job.source = { stopped_by: ME[S.role].user }
    for (const c of job.chains) if (c.status === 'pending') { c.status = 'skipped'; Object.assign(c.steps[0], { status: 'skipped', detail: `Not run: stopped by ${ME[S.role].user}` }) }
    return ok({ job: id })
  }

  function write(S, req, path, query, body) {
    const isImport = /^\/imports(\/plan|\/batch|\/[0-9a-f]{16}\/stop)?$/.test(path)
    const m = /^\/nodes\/(node\d)\/storage\/([A-Za-z0-9_.-]+)\/(upload|download-url)$/.exec(path)
    const mine = isImport || (m && (query.get('content') ?? body?.content) === 'import')
    if (req.method !== 'POST' || !mine) return undefined
    if (req.headers['x-overvisor-intent'] !== '1') return refuse(403, 'csrf', 'Missing X-Overvisor-Intent header')
    if (!ME[S.role].roles.includes('admin')) return refuse(403, 'forbidden', 'Needs overvisor-admins')
    if (path === '/imports/plan') return plan(S, body)
    S.writes.push({ method: 'POST', path, body: m?.[3] === 'upload' ? Object.fromEntries(query) : body })
    if (path === '/imports/batch') return batch(S, body?.items)
    if (path.endsWith('/stop')) return stop(S, path.split('/')[2])
    if (isImport) {
      const p = plan(S, body)
      if (p.status !== 200) return p
      const { vmid, node, params } = p.body.data
      const chain = { vmid, name: params.name, node, status: 'running', steps: [prov.step('import', `Import as VM ${vmid}`)] }
      const job = prov.newJob(S, 'import', `Import ${params.name}`, [chain])
      const done = prov.runStep(S, chain, chain.steps[0], node, 'qmcreate', vmid, IMPORTING, effect(S, node, vmid, params))
      done.then(() => { chain.status = 'ok' }, () => { chain.status = 'failed' }).then(() => prov.finishJob(job))
      if (st(S).lost) { st(S).lost = false; return refuse(504, 'write_uncertain', `${node} did not answer in time`) }
      return { status: 202, body: { upid: chain.steps[0].upid, node, vmid, job: job.id, warnings: [] } }
    }
    const name = query.get('filename') ?? body?.filename ?? ''
    if (!/^(?=.{1,250}$)(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._+=-]*\.(ova|qcow2|raw|vmdk)$/.test(name)) return refuse(400, 'bad_request', 'filename')
    if (m[3] === 'download-url' && !body.checksum) return refuse(400, 'bad_request', [{ field: 'checksum', msg: 'required' }])
    const list = (ops01.st(S).content[m[2]] ??= [])
    const volid = `${m[2]}:import/${name}`
    if (list.some((r) => r.volid === volid)) return refuse(409, 'exists', `${m[2]} already has ${name}: delete it first or pick another name`)
    const t = startTask(S, m[1], m[3] === 'upload' ? 'imgcopy' : 'download', '', ['copy finished'], () => {
      list.push({ volid, name, format: formatOf(name), size: body?.__bytes ?? GIB, ctime: Math.floor(Date.now() / 1000), content: 'import' })
    })
    return { status: 202, body: { upid: t.upid, node: t.node } }
  }

  /** The answer, or undefined when the route is not one of these. */
  function handle(S, req, path, query, body) {
    let m
    st(S)
    if (S.mode !== 'live') return undefined
    if (req.method !== 'GET') return write(S, req, path, query, body)
    if (S.imp.esxi && path === '/storage/config') return ok([...F('storage_cfg'), ESXI_STORAGE])
    if (S.imp.esxi && (m = /^\/nodes\/(node\d)\/storage$/.exec(path)) && !query.get('content')) return ok([...(F(`storage_${m[1]}`) ?? []), { storage: ESXI_STORAGE.storage, type: 'esxi', content: 'import', active: 1, enabled: 1, shared: 1, used: 0, total: 0, avail: 0 }])
    if (S.imp.avail && (m = /^\/nodes\/(node\d)\/storage$/.exec(path)) && query.get('content') === 'images') return ok((F(`storage_${m[1]}`) ?? []).filter((r) => r.content.includes('images')).map((r) => ({ ...r, avail: S.imp.avail[r.storage] ?? r.avail })))
    if (S.imp.esxi && path === `/nodes/${path.split('/')[2]}/storage/${ESXI_STORAGE.storage}/content` && S.imp.off) return refuse(502, 'pve_error', `${ESXI_STORAGE.storage} did not answer. If it is an ESXi host, check that it is on and that ${path.split('/')[2]} reaches it`)
    if (S.imp.esxi && path === `/nodes/${path.split('/')[2]}/storage/${ESXI_STORAGE.storage}/content`) return ok(Object.keys(ESXI).map((p) => ({ volid: `${ESXI_STORAGE.storage}:${p}`, name: p.split('/').pop().replace(/\.vmx$/, ''), format: 'vmx', size: 0 })))
    if ((m = /^\/nodes\/(node\d)\/storage\/([A-Za-z0-9_.-]+)\/import$/.exec(path))) {
      const d = describe(S, m[2], query.get('volume') ?? '')
      return d ? ok(d) : refuse(404, 'not_found', `${m[2]} has no such file now`)
    }
    return undefined
  }

  function hook(S, params) {
    const s = st(S)
    if (['none', 'one', 'two'].includes(params.get('working'))) s.working = params.get('working')
    if (params.has('full')) s.full = params.get('full') === '1'
    if (params.get('lost') === '1') s.lost = true
    const f = s.details[params.get('change')]
    if (f) s.details[params.get('change')] = { ...f, d: { ...f.d, vm: { ...f.d.vm, cores: 7 } } }
    if (params.has('esxi')) s.esxi = params.get('esxi') === '1'
    if (params.has('lsi')) s.lsi = params.get('lsi') === '1'
    for (const a of params.getAll('avail')) s.avail = { ...s.avail, [a.split(':')[0]]: Number(a.split(':')[1]) * GIB }
    if (params.has('esxi_off')) s.off = params.get('esxi_off') === '1'
    if (params.get('empty') === '1') ops01.st(S).content.local = ops01.st(S).content.local.filter((r) => r.content !== 'import')
    if (params.get('odd') === '1') {
      s.details['odd.ova'] = ODD
      ops01.st(S).content.local.push({ volid: 'local:import/odd.ova', name: 'odd.ova', format: 'ova', size: GIB, ctime: T0 + 60, content: 'import' })
    }
    return { working: s.working, esxi: s.esxi }
  }

  return { handle, hook }
}
