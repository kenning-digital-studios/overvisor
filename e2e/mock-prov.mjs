// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-01 routes for the e2e mock (e2e/mock-api.mjs): create, create as template, convert, templates, deploy, jobs,
// saved SSH keys. PROV-02: template-build VMs, the virtio-win drivers CD, Convert to VM (and its plan). The planning is src/lib/prov.js (the same answers as the API, checked by prov.cases.json); the gates
// are the API's (intent header, admin, writes configured) before the body. Jobs run as the API's do: one step after
// another, each a mock task that shows in the task list, the clones of a batch one at a time.
import { readFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  BUILD_TAG, DNS_LABEL_RE, LINUX_USER_RE, VIRTIO_WIN_RE, addressErrors, chooseNode, createParams, expandNames, ipconfig, isBuild, linkedCloneBlockers,
  needsVirtioDrivers, sshKeyProblem,
} from '../src/lib/prov.js'

const root = fileURLToPath(new URL('..', import.meta.url))
const J = (dir, name) => {
  const p = join(root, 'fixtures', dir, `${name}.json`)
  return existsSync(p) ? JSON.parse(readFileSync(p, 'utf8')) : null
}
const GIB = 1024 ** 3
const MIB = 1024 ** 2
const ISO_RE = /^([A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]):iso\/([A-Za-z0-9][A-Za-z0-9._+-]{0,250}\.(?:iso|img))$/
const bad = (detail, error = 'bad_request', extra = {}) => ({ status: 400, body: { error, detail, ...extra } })
const refuse = (status, error, detail, extra = {}) => ({ status, body: { error, detail, ...extra } })
const ok = (data) => ({ status: 200, body: { data, fetched_at: Date.now() / 1000, stale: false } })

/** Template configs (fixtures/synthetic, made up). */
export const synthConfig = (vmid) => J('synthetic', `vm${vmid}_config`)

function parseVolume(v) {
  const [vol, ...opts] = String(v).split(',')
  if (!vol.includes(':')) return null
  const [storage, ...rest] = vol.split(':')
  return { storage, volume: rest.join(':'), opts: Object.fromEntries(opts.map((x) => (x.includes('=') ? x.split('=') : [x, '1']))) }
}
const sizeBytes = (s) => { const m = /^(\d+(?:\.\d+)?)([KMGT]?)$/.exec(String(s ?? '')); return m ? Math.round(Number(m[1]) * { '': 1, K: 1024, M: MIB, G: GIB, T: 1024 * GIB }[m[2]]) : null }
function volumes(cfg) {
  return Object.keys(cfg).sort().filter((k) => /^(?:scsi|virtio|sata|ide)\d{1,2}$/.test(k) || k === 'efidisk0' || k === 'tpmstate0').flatMap((k) => {
    const v = parseVolume(cfg[k])
    if (!v) return []
    const cd = v.opts.media === 'cdrom'
    const kind = cd ? (v.volume.includes('cloudinit') ? 'cloudinit' : 'iso') : k === 'efidisk0' ? 'efi' : k === 'tpmstate0' ? 'tpm' : 'disk'
    return [{ slot: k, storage: v.storage, volume: v.volume, kind, size: sizeBytes(v.opts.size) }]
  })
}
function netsOf(cfg) {
  return Object.keys(cfg).filter((k) => /^net\d+$/.test(k)).sort().map((k) => {
    const o = Object.fromEntries(String(cfg[k]).split(',').map((x) => { const [a, b = ''] = x.split('='); return [a, b] }))
    const model = Object.keys(o).find((a) => ['virtio', 'e1000', 'e1000e', 'vmxnet3', 'rtl8139'].includes(a)) ?? null
    return { slot: k, model, bridge: o.bridge ?? null, tag: /^\d+$/.test(o.tag ?? '') ? Number(o.tag) : null }
  })
}
const memMib = (cfg) => Number(/^(?:current=)?(\d+)/.exec(String(cfg.memory ?? '512'))?.[1] ?? 512)

/**
 * @param {{ ME: any, OPS_USER: string, F: (n: string) => any, resources: any[], startTask: Function, settle: Function,
 *   guestState: Function, sessionResources: Function }} deps
 */
export function createProv(deps) {
  const { ME, F, startTask, settle, guestState, sessionResources, CHOICES, haRules = () => [] } = deps
  const storageCfg = F('storage_cfg') ?? []
  const sharedOf = (name) => { const c = storageCfg.find((s) => s.storage === name); return !!c?.shared || ['nfs', 'cifs', 'rbd', 'cephfs', 'glusterfs', 'pbs'].includes(c?.type) }
  const typesOf = Object.fromEntries(storageCfg.map((s) => [s.storage, s.type]))
  const bridgesOf = (node) => (F(`network_${node}`) ?? []).filter((r) => r.type === 'bridge' || r.type === 'OVSBridge').map((r) => ({
    iface: r.iface, type: r.type, active: !!r.active, cidr: r.cidr ?? null,
    subnet: r.cidr ? (() => { const [ip, p] = r.cidr.split('/'); const n = ip.split('.').map(Number); const m = Number(p); const v = ((n[0] << 24) >>> 0) + (n[1] << 16) + (n[2] << 8) + n[3]; const mask = m ? (0xffffffff << (32 - m)) >>> 0 : 0; const net = (v & mask) >>> 0; return `${[24, 16, 8, 0].map((s) => (net >>> s) & 255).join('.')}/${m}` })() : null,
    vlan_aware: !!r.bridge_vlan_aware, vids: r.bridge_vids ?? null, comments: r.comments ?? null,
  })).sort((a, b) => a.iface.localeCompare(b.iface))
  const isoList = CHOICES?.isos?.local ?? []  // VM-01's ISO fixture (fixtures/vm-01-synthetic): one list for both
  const pools = (J('synthetic', 'pools') ?? []).map((p) => ({ poolid: p.poolid, comment: p.comment ?? null }))

  function nodesView(S, res) {
    return res.filter((r) => r.type === 'node').map((r) => {
      const st = res.filter((x) => x.type === 'storage' && x.node === r.node && x.status === 'available')
      const content = (c) => st.filter((x) => String(x.content ?? '').split(',').includes(c)).map((x) => x.storage)
      return { node: r.node, online: r.status === 'online', maxmem: r.maxmem, mem: r.mem + (S.memTaken?.[r.node] ?? 0), maintenance: false,
        images: content('images'), iso: content('iso'), storages: st.map((x) => x.storage), bridges: bridgesOf(r.node).map((b) => b.iface) }
    })
  }
  const names = (res) => new Set(res.filter((r) => r.type === 'qemu' || r.type === 'lxc').map((r) => String(r.name ?? '').toLowerCase()))
  function nextId(S, res) {
    const used = new Set([...res.map((r) => r.vmid).filter((v) => v != null), ...S.reserved])
    let n = 100
    while (used.has(n)) n++
    return n
  }

  function summary(r, cfg) {
    const tags = String(r.tags ?? cfg.tags ?? '').split(/[;, ]+/).filter(Boolean)
    const vols = volumes(cfg)
    const disks = vols.filter((v) => v.kind === 'disk')
    const ci = vols.find((v) => v.kind === 'cloudinit')
    const ctime = /ctime=(\d+)/.exec(cfg.meta ?? '')?.[1]
    const os = /^w/.test(cfg.ostype ?? '') || tags.includes('windows') ? 'windows' : tags.includes('ubuntu') ? 'ubuntu' : tags.includes('debian') ? 'debian' : 'other'
    return {
      vmid: r.vmid, node: r.node, name: r.name ?? cfg.name, tags, ostype: cfg.ostype ?? null, os, bios: cfg.bios ?? 'seabios',
      machine: cfg.machine ?? null, cores: Number(cfg.cores ?? 1), sockets: Number(cfg.sockets ?? 1), memory: memMib(cfg),
      description: cfg.description ?? null, disks: disks.map(({ slot, storage, volume, size }) => ({ slot, storage, volume, size })),
      disk_size: disks.reduce((n, d) => n + (d.size ?? 0), 0), volumes: vols, nets: netsOf(cfg), cloudinit: !!ci, cloudinit_drive: ci?.slot ?? null,
      ciuser: cfg.ciuser ?? null, ci_pass_set: 'cipassword' in cfg, ci_ssh_set: !!cfg.sshkeys, ipconfig0: cfg.ipconfig0 ?? null,
      agent: /^(?:1|enabled=1)/.test(String(cfg.agent ?? '0')), created: ctime ? Number(ctime) : null, digest: cfg.digest ?? null,
    }
  }

  // ---- create ----
  function planCreate(S, b) {
    if (!b || typeof b !== 'object') return bad('Body required')
    if (!DNS_LABEL_RE.test(b.name ?? '')) return bad([{ field: 'name', msg: 'a DNS label: letters, digits and -, not at either end, ≤ 63' }])
    if (b.iso && !ISO_RE.test(b.iso)) return bad([{ field: 'iso', msg: 'an ISO volume like local:iso/x.iso' }])
    if (b.as_template && b.start_after) return bad('A template cannot be started')
    if (b.convert_now && !b.as_template) return bad('convert_now is for as_template')
    if (b.virtio_iso != null && !(ISO_RE.test(b.virtio_iso) && VIRTIO_WIN_RE.test(b.virtio_iso))) return bad([{ field: 'virtio_iso', msg: 'the drivers CD is a virtio-win ISO' }])
    if ('cipassword' in b) return bad([{ field: 'cipassword', msg: 'Extra inputs are not permitted' }])
    const res = sessionResources(S)
    if (names(res).has(b.name.toLowerCase())) return refuse(409, 'name_taken', `A guest named ${b.name} already exists`)
    if (b.pool && !pools.some((p) => p.poolid === b.pool)) return bad(`No pool ${b.pool}`)
    const nodes = nodesView(S, res)
    const img = [...(b.disks ?? []).map((d) => d.storage), ...(b.efidisk ? [b.efidisk.storage] : []), ...(b.tpm ? [b.tpm.storage] : [])]
    const isoSt = b.iso ? ISO_RE.exec(b.iso)[1] : null
    if (b.iso && !isoList.some((v) => v.volid === b.iso)) return bad(`${b.iso} is not on ${isoSt} of any online node`)
    if (b.virtio_iso && !isoList.some((v) => v.volid === b.virtio_iso)) return bad(`${b.virtio_iso} is not on ${ISO_RE.exec(b.virtio_iso)[1]} of any online node`)
    const cands = nodes.map((n) => ({ ...n, storages: [...img.filter((x) => n.images.includes(x)), ...(isoSt && n.iso.includes(isoSt) ? [isoSt] : [])] }))
    let placement
    try {
      placement = chooseNode(cands, [...img, ...(isoSt ? [isoSt] : [])], (b.nets ?? []).map((n) => n.bridge), b.memory, b.node === 'auto' ? null : b.node)
    } catch (e) { return bad(e.message, 'no_node') }
    let vmid = b.vmid
    if (vmid != null && sessionResources(S).some((r) => r.vmid === vmid)) return refuse(409, 'vmid_taken', `VM ID ${vmid} is already in use`)
    vmid ??= nextId(S, res)
    const params = createParams(b, vmid)
    const warnings = []
    for (const d of b.disks ?? []) if (d.discard === 'on' && !['lvmthin', 'zfspool', 'rbd', 'dir', 'nfs', 'cifs', 'btrfs'].includes(typesOf[d.storage])) warnings.push(`discard on ${d.storage} (${typesOf[d.storage]}) frees nothing: it is not thin`)
    if (b.bios === 'ovmf' && !b.efidisk) warnings.push('OVMF without an EFI disk: UEFI settings are lost at every start')
    const missing = needsVirtioDrivers(b)
    if (missing.length && !b.virtio_iso) {
      const found = isoList.map((v) => v.volid).filter((v) => VIRTIO_WIN_RE.test(v)).sort().reverse()[0]
      const where = found ? `${found.split('/')[1]} is on ${found.split(':')[0]} on ${placement.chosen}` : `no virtio-win*.iso is on an ISO storage of ${placement.chosen}: upload one`
      warnings.push(`Windows setup has no driver for the ${missing.join(' or the ')} without the virtio-win ISO: attach it as the drivers CD (${where})`)
    }
    if (b.as_template && b.convert_now) warnings.push('Convert immediately: a template never runs, so nothing can be installed on its disks afterwards. New disks are blank: only for a disk that is already prepared')
    if (!(b.disks ?? []).length) warnings.push('No disk: the VM can only boot from the ISO or the network')
    return { vmid, node: placement.chosen, placement, params, warnings, steps: ['create', ...(b.as_template && b.convert_now ? ['template'] : [])], template_build: isBuild(b), call: { method: 'POST', path: `/nodes/${placement.chosen}/qemu`, params } }
  }

  /** A created or cloned VM appears in the session's resources (stopped) with its config. */
  function addGuest(S, vmid, node, cfg, template = false) {
    S.extra = S.extra.filter((r) => r.vmid !== vmid)
    S.extra.push({ id: `qemu/${vmid}`, type: 'qemu', vmid, name: cfg.name, node, status: 'stopped', template: template ? 1 : 0, maxcpu: Number(cfg.cores ?? 1) * Number(cfg.sockets ?? 1),
      maxmem: memMib(cfg) * MIB, mem: 0, cpu: 0, uptime: 0, maxdisk: 0, disk: 0, tags: cfg.tags ?? '' })
    S.guests[vmid] = { node, status: 'stopped', name: cfg.name, config: { ...cfg, digest: '1111111111111111111111111111111111111111' }, snapshots: [{ name: 'current', description: 'You are here!', running: 0 }] }
    S.reserved.delete(vmid)
  }
  function configFromParams(p) {
    const cfg = { ...p }
    delete cfg.vmid; delete cfg.start; delete cfg.pool
    for (const k of Object.keys(cfg)) {
      if (/^(?:scsi|virtio|sata|ide)\d+$|^efidisk0$|^tpmstate0$/.test(k) && /^[^:]+:\d+/.test(cfg[k]) && !/media=cdrom/.test(cfg[k])) {
        const [st, rest] = cfg[k].split(':')
        const [size, ...o] = rest.split(',')
        // Like pve 9.3.1 (re-review RR1): an EFI disk with pre-enrolled keys gets its ms-cert marker from Proxmox.
        if (k === 'efidisk0' && o.includes('pre-enrolled-keys=1') && !o.some((x) => x.startsWith('ms-cert='))) o.splice(o.indexOf('pre-enrolled-keys=1'), 0, 'ms-cert=2023k')
        cfg[k] = [`${st}:vm-${p.vmid}-disk-${k}`, ...o, `size=${k === 'efidisk0' ? '4M' : k === 'tpmstate0' ? '4M' : `${size}G`}`].join(',')
      }
    }
    return cfg
  }

  // ---- jobs: steps run one after another, each a mock task ----
  const waitTask = (S, t) => new Promise((resolve) => {
    const iv = setInterval(() => { settle(S); if (t.endtime) { clearInterval(iv); resolve(t.status) } }, 100)
  })
  const hex16 = () => Array.from({ length: 16 }, () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join('')
  function newJob(S, kind, title, chains, source = null) {
    const job = { id: hex16(), kind, title, user: ME[S.role].user, node: chains[0]?.node ?? null, created: Date.now() / 1000, chains, status: 'running', ended: null, source }
    S.jobs.set(job.id, job)
    return job
  }
  async function runStep(S, chain, step, node, type, id, lines, effect) {
    step.status = 'running'
    step.started = Date.now() / 1000
    const t = startTask(S, node, type, id, lines, effect)
    step.upid = t.upid
    step.node = node
    const exit = await waitTask(S, t)
    step.ended = Date.now() / 1000
    if (exit !== 'OK') { step.status = 'failed'; step.detail = exit; throw new Error(exit) }
    step.status = 'ok'
  }
  function finishJob(job) {
    const st = job.chains.map((c) => c.status)
    job.status = st.some((s) => ['failed', 'skipped'].includes(s)) ? 'failed' : st.includes('warnings') ? 'warnings' : 'ok'
    job.ended = Date.now() / 1000
  }
  const skipRest = (chain, why) => chain.steps.forEach((s) => { if (s.status === 'pending') { s.status = 'skipped'; s.detail = why } })
  const step = (key, label) => ({ key, label, status: 'pending', upid: null, node: null, detail: null, started: null, ended: null })

  // ---- deploy ----
  function templateOf(S, node, vmid) {
    const g = guestState(S, vmid)
    const r = sessionResources(S).find((x) => x.vmid === vmid)
    if (!g || !r) return refuse(404, 'not_found', `No VM ${vmid} in the cluster`)
    if (g.node !== node) return refuse(409, 'moved', `VM ${vmid} moved to ${g.node}`, { node: g.node })
    if (!Number(g.config.template ?? r.template)) return bad(`VM ${vmid} is not a template`, 'not_template')
    return { r, cfg: g.config }
  }
  function planDeploy(S, node, vmid, b) {
    const t = templateOf(S, node, vmid)
    if (t.status) return t
    const { r, cfg } = t
    if (!b || typeof b !== 'object') return bad('Body required')
    const known = ['count', 'names', 'name_pattern', 'first', 'target_node', 'full', 'storage', 'pool', 'cloudinit', 'resize', 'cores', 'memory', 'start_after', 'ha', 'tags']
    const extra = Object.keys(b).find((k) => !known.includes(k))
    if (extra) return bad([{ field: extra, msg: 'Extra inputs are not permitted' }])
    if (b.cloudinit) {
      const ce = Object.keys(b.cloudinit).find((k) => !['user', 'sshkeys', 'ipconfig0', 'nameserver', 'searchdomain'].includes(k))
      if (ce) return bad([{ field: `cloudinit.${ce}`, msg: 'Extra inputs are not permitted' }])
      if (b.cloudinit.user && !LINUX_USER_RE.test(b.cloudinit.user)) return bad([{ field: 'cloudinit.user', msg: 'a Linux user name' }])
      for (const k of b.cloudinit.sshkeys ?? []) { const p = sshKeyProblem(k); if (p) return bad([{ field: 'cloudinit.sshkeys', msg: p }]) }
    }
    const count = b.count
    if (!Number.isInteger(count) || count < 1 || count > 10) return bad([{ field: 'count', msg: '1 to 10' }])
    if ((b.names == null) === (b.name_pattern == null)) return bad('Give names or name_pattern, not both')
    if (b.name_pattern != null && (b.name_pattern.split('{n}').length !== 2)) return bad([{ field: 'name_pattern', msg: 'must contain {n} once' }])
    if (b.names && b.names.length !== count) return bad(`${b.names.length} names for ${count} VMs`)
    const list = expandNames(count, b.names, b.name_pattern, b.first ?? 1)
    if (list.some((n) => !DNS_LABEL_RE.test(n))) return bad([{ field: 'names', msg: 'each name a DNS label' }])
    if (new Set(list.map((n) => n.toLowerCase())).size !== list.length) return bad('The names repeat')
    const res = sessionResources(S)
    const taken = list.filter((n) => names(res).has(n.toLowerCase()))
    if (taken.length) return refuse(409, 'name_taken', `Already in use: ${taken.join(', ')}`)
    const vols = volumes(cfg)
    if (b.cloudinit && !vols.some((v) => v.kind === 'cloudinit')) return bad(`${r.name} has no cloud-init drive: cloud-init settings cannot be applied`, 'no_cloudinit')
    const blockers = linkedCloneBlockers(vols, typesOf)
    if (!b.full && blockers.length) return bad(`A linked clone is not possible: ${blockers.join('; ')}. Use a full clone.`, 'linked_impossible', { reasons: blockers })
    if (!b.full && b.storage) return bad('A linked clone stays on the template\'s storage: leave storage out')
    const local = [...new Set(vols.filter((v) => !sharedOf(v.storage)).map((v) => v.storage))].sort()
    const only = local.length ? { [node]: `the template's disks are on ${local.join(', ')}, local to ${node}` } : null
    const needSt = b.full && b.storage ? [b.storage, ...vols.filter((v) => ['cloudinit', 'iso'].includes(v.kind)).map((v) => v.storage)] : vols.map((v) => v.storage)
    const tnets = netsOf(cfg)
    const mem = b.memory ?? memMib(cfg)
    const cands = nodesView(S, res).map((n) => ({ ...n, storages: n.storages }))
    const errs = addressErrors(b.cloudinit, count)
    const warnings = []
    if (b.cloudinit?.ipconfig0?.mode === 'static') {
      const br = tnets[0]
      const subnet = br?.tag == null ? bridgesOf(node).find((x) => x.iface === br?.bridge)?.subnet : null
      if (subnet && !b.cloudinit.ipconfig0.ip.startsWith(subnet.split('.').slice(0, 3).join('.'))) errs.push(`${b.cloudinit.ipconfig0.ip} is not in the bridge's subnet ${subnet}`)
      if (!subnet) warnings.push('The bridge\'s subnet is not known (VLAN tag, or no address on the bridge): the addresses were not checked against it')
    }
    if (errs.length) return bad(errs.join('; '), 'bad_address', { errors: errs })
    if (b.ha?.rule) {
      if (!haRules(S).some((x) => x.rule === b.ha.rule)) return bad(`No HA rule ${b.ha.rule}`)
      if (placesContainer(haRules(S), b.ha.rule)) return refuse(409, 'container_rule', 'This rule also places a container. Deploy without this rule, then add the VM to it on the HA page, which asks before the container restarts')
    }
    if (cfg.cipassword != null) warnings.push('The template has a cloud-init password set: every clone inherits it (this form sets SSH keys only)')
    const vms = []
    let nid = nextId(S, res)
    const used = new Set(res.map((x) => x.vmid))
    for (let i = 0; i < list.length; i++) {
      let pl
      try { pl = chooseNode(cands, needSt, tnets.map((n) => n.bridge).filter(Boolean), mem, b.target_node === 'auto' ? null : b.target_node, only) } catch (e) { return bad(e.message, 'no_node') }
      const c = cands.find((x) => x.node === pl.chosen)
      c.mem += mem * MIB
      while (used.has(nid) || S.reserved.has(nid)) nid++
      vms.push({ index: i, vmid: nid, name: list[i], node: pl.chosen, placement: pl, ipconfig0: ipconfig(b.cloudinit, i), tags: deployTags(cfg.tags, b.tags) })
      nid++
    }
    const calls = vms.map((vm) => deployCalls(node, vmid, b, vm))
    const steps = ['clone', ...(b.cloudinit || b.cores || b.memory || vms[0]?.tags ? ['configure'] : []), ...(b.resize ? ['resize'] : []), ...(b.ha ? ['ha'] : []), ...(b.start_after ? ['start'] : [])]
    return { template: { vmid, node, name: r.name }, full: !!b.full, storage: b.storage ?? null, linked_possible: !blockers.length, linked_blockers: blockers, template_local: local, vms, calls, warnings, steps }
  }
  /** api/app/pveha.py places_container: the rule names one, or enabled keep-together rules join a guest of it to one. */
  function placesContainer(rules, id) {
    const sids = (r) => String(r.resources ?? '').split(',').filter(Boolean)
    const reached = new Set(rules.filter((r) => r.rule === id).flatMap(sids))
    const groups = rules.filter((r) => r.type === 'resource-affinity' && (r.affinity ?? 'positive') === 'positive' && !Number(r.disable)).map(sids)
    for (let n = -1; n !== reached.size;) { n = reached.size; for (const g of groups) if (g.some((x) => reached.has(x))) for (const x of g) reached.add(x) }
    return [...reached].some((x) => x.startsWith('ct:'))
  }
  // UI-02: as app/prov.py deploy_tags: the template's tags minus "template", plus the form's; null when unchanged.
  function deployTags(templateTags, extra) {
    const own = String(templateTags ?? '').split(/[;, ]+/).filter(Boolean)
    const out = []
    for (const t of [...own.filter((x) => x.toLowerCase() !== 'template'), ...(extra ?? [])]) if (!out.some((x) => x.toLowerCase() === t.toLowerCase())) out.push(t)
    return out.length === own.length && out.every((x, i) => x === own[i]) ? null : out
  }
  function deployCalls(tnode, tvmid, b, vm) {
    const clone = { newid: vm.vmid, name: vm.name, full: !!b.full, ...(vm.node !== tnode ? { target: vm.node } : {}), ...(b.full && b.storage ? { storage: b.storage } : {}), ...(b.pool ? { pool: b.pool } : {}) }
    const out = [{ step: 'clone', method: 'POST', path: `/nodes/${tnode}/qemu/${tvmid}/clone`, params: clone }]
    const conf = {}
    const ci = b.cloudinit
    if (ci?.user) conf.ciuser = ci.user
    if (ci?.sshkeys?.length) conf.sshkeys = encodeURIComponent(ci.sshkeys.join('\n'))
    if (vm.ipconfig0) conf.ipconfig0 = vm.ipconfig0
    if (ci?.nameserver) conf.nameserver = ci.nameserver
    if (ci?.searchdomain) conf.searchdomain = ci.searchdomain
    if (b.cores) conf.cores = b.cores
    if (b.memory) conf.memory = String(b.memory)
    if (vm.tags) { if (vm.tags.length) conf.tags = vm.tags.join(';'); else conf.delete = 'tags' }
    if (Object.keys(conf).length) out.push({ step: 'configure', method: 'POST', path: `/nodes/${vm.node}/qemu/${vm.vmid}/config`, params: conf })
    if (b.resize) out.push({ step: 'resize', method: 'PUT', path: `/nodes/${vm.node}/qemu/${vm.vmid}/resize`, params: { disk: b.resize.disk, size: `+${b.resize.grow_gb}G` } })
    if (b.ha) out.push({ step: 'ha', method: 'POST', path: '/cluster/ha/resources', params: { sid: `vm:${vm.vmid}`, state: b.ha.state ?? (b.start_after ? 'started' : 'stopped') } })
    if (b.start_after && !b.ha) out.push({ step: 'start', method: 'POST', path: `/nodes/${vm.node}/qemu/${vm.vmid}/status/start`, params: {} })
    return out
  }
  const LABELS = { clone: 'Clone', configure: 'Configure (cloud-init, size, tags)', resize: 'Grow disk', ha: 'Add to HA', start: 'Start' }

  async function runDeploy(S, job, plan, b, tnode, tvmid, tcfg) {
    let failed = false
    for (const [i, chain] of job.chains.entries()) {
      if (failed) { chain.status = 'skipped'; skipRest(chain, 'Not run: an earlier VM failed'); continue }
      chain.status = 'running'
      const vm = plan.vms[i]
      const steps = Object.fromEntries(chain.steps.map((s) => [s.key, s]))
      try {
        for (const c of plan.calls[i]) {
          const st = steps[c.step]
          if (c.step === 'clone') {
            await runStep(S, chain, st, tnode, 'qmclone', tvmid, [`create ${b.full ? 'full' : 'linked'} clone of drive scsi0`, 'transferred 2.0 GiB of 12.0 GiB (16.67%)', 'transferred 12.0 GiB of 12.0 GiB (100.00%)'],
              () => { const cfg = { ...tcfg, name: vm.name }; delete cfg.template; delete cfg.digest; addGuest(S, vm.vmid, vm.node, cfg) })
          } else if (c.step === 'configure') {
            await runStep(S, chain, st, vm.node, 'qmconfig', vm.vmid, ['update VM config'], () => {
              const g = S.guests[vm.vmid]
              if (!g) return
              for (const [k, v] of Object.entries(c.params)) { if (k === 'delete') for (const d of String(v).split(',')) delete g.config[d]; else g.config[k] = v }
              const row = S.extra.find((x) => x.vmid === vm.vmid)
              if (row && ('tags' in c.params || c.params.delete === 'tags')) row.tags = g.config.tags ?? ''
            })
          } else if (c.step === 'resize') {
            await runStep(S, chain, st, vm.node, 'qmresize', vm.vmid, [`resize ${b.resize.disk} by +${b.resize.grow_gb}G`], null)
          } else if (c.step === 'ha') {
            st.status = 'ok'; st.started = st.ended = Date.now() / 1000
            S.writes.push({ method: 'POST', path: '/cluster/ha/resources (job)', body: c.params })
          } else if (c.step === 'start') {
            await runStep(S, chain, st, vm.node, 'qmstart', vm.vmid, [`start VM ${vm.vmid}`], () => { const g = S.guests[vm.vmid]; if (g) g.status = 'running'; const r = S.extra.find((x) => x.vmid === vm.vmid); if (r) r.status = 'running' })
          }
        }
        if (b.ha && b.start_after) {
          // As the API (review L1): the LRM's qmstart (root@pam) on the node HA picks; the step follows it.
          const st = steps.start
          st.detail = 'Requested state started: waiting for the HA manager to start it'
          await runStep(S, chain, st, vm.node, 'qmstart', vm.vmid, [`start VM ${vm.vmid}`], () => { const g = S.guests[vm.vmid]; if (g) g.status = 'running'; const r = S.extra.find((x) => x.vmid === vm.vmid); if (r) r.status = 'running' })
          st.detail = `HA placed it on ${vm.node}`
        }
        chain.status = 'ok'
      } catch {
        chain.status = 'failed'
        skipRest(chain, 'Not run: an earlier step failed')
        failed = true
      }
    }
    finishJob(job)
  }

  // ---- PROV-02: templates and back ----
  const TEMPLATE_FEATURE = ['lvmthin', 'zfspool', 'rbd', 'dir', 'nfs', 'cifs', 'btrfs', 'glusterfs', 'cephfs']
  /** As template_create: disks on storages with base images are renamed base-<vmid>-disk-N; LVM (thick) keeps them. */
  function makeTemplate(S, vmid) {
    const g = S.guests[vmid]
    for (const k of Object.keys(g.config)) {
      if (!/^(?:scsi|virtio|sata|ide)\d+$|^efidisk0$|^tpmstate0$/.test(k) || /media=cdrom/.test(g.config[k])) continue
      const st = String(g.config[k]).split(':')[0]
      if (TEMPLATE_FEATURE.includes(typesOf[st])) g.config[k] = String(g.config[k]).replace(`:vm-${vmid}-`, `:base-${vmid}-`)
    }
    g.config.template = 1
    const r = S.extra.find((x) => x.vmid === vmid)
    if (r) r.template = 1
  }
  const ADVICE = 'To get an editable VM from it, use Deploy from template with a full clone'
  /** As app/prov.py plan_to_vm: base volumes and linked clones refuse; the call is PUT config delete=template. */
  function planToVm(S, vmid, g) {
    const vols = Object.keys(g.config).sort().filter((k) => /^(?:(?:scsi|virtio|sata|ide)\d{1,2}|efidisk0|tpmstate0|unused\d{1,3})$/.test(k))
      .map((k) => ({ slot: k, v: String(g.config[k]) })).filter(({ v }) => v.includes(':') && !/media=cdrom/.test(v))
      .map(({ slot, v }) => { const [storage, ...rest] = v.split(',')[0].split(':'); return { slot, storage, volume: rest.join(':') } })
    const blockers = []
    if (g.config.lock) blockers.push(`It is locked (${g.config.lock}): a backup, clone, migration or snapshot task is using it now. Wait until that task ends and try again`)
    for (const v of vols) {
      const parts = v.volume.split('/')
      const where = `${v.slot} (${v.storage}:${v.volume}, ${typesOf[v.storage] ?? 'unknown'})`
      if (parts.some((x) => x.startsWith('base-'))) blockers.push(`${where} is a base image: Proxmox made it read-only when the VM became a template, and linked clones may share it`)
      else if (!parts.at(-1).startsWith(`vm-${vmid}-`)) blockers.push(`${where} is not a volume of VM ${vmid}`)
    }
    const others = sessionResources(S).filter((r) => (r.type === 'qemu' || r.type === 'lxc') && r.vmid !== vmid)
    const clones = others.filter((r) => Object.values(guestState(S, r.vmid)?.config ?? {}).some((x) => new RegExp(`(?:^|[:/])base-${vmid}-`).test(String(x).split(',')[0])))
    if (clones.length) blockers.push(`Linked clones use its base images: ${clones.map((r) => `${r.type === 'lxc' ? 'CT' : 'VM'} ${r.vmid} (${r.name})`).join(', ')}`)
    const tags = String(g.config.tags ?? '').split(/[;, ]+/).filter(Boolean)
    const keep = tags.filter((t) => t.toLowerCase() !== 'template')
    const params = {}
    const del = ['template']
    if (keep.length !== tags.length) { if (keep.length) params.tags = keep.join(';'); else del.push('tags') }
    params.delete = del.join(',')
    if (g.config.digest) params.digest = g.config.digest
    return { vmid, node: g.node, name: g.config.name, possible: !blockers.length, blockers, advice: blockers.length ? ADVICE : null, volumes: vols,
      checked: others.length, call: { method: 'PUT', path: `/nodes/${g.node}/qemu/${vmid}/config`, params } }
  }

  // ---- routes ----
  function provRoute(S, req, path, query, body) {
    let m
    const me = ME[S.role]
    const isWrite = req.method !== 'GET'
    const reads = ['/nextid', '/templates', '/pools', '/jobs', '/me/sshkeys']  // bridges and ISOs: VM-01's routes
    const isProv = reads.includes(path) || /^\/jobs\/[^/]+$/.test(path)
      || (isWrite && (path === '/vms' || path === '/vms/plan' || /^\/vms\/node\d\/\d+\/(?:template|convert-to-vm(?:\/plan)?)$/.test(path) || /^\/templates\/node\d\/\d+\/deploy(\/plan)?$/.test(path) || /^\/me\/sshkeys(\/[^/]+)?$/.test(path)))
    if (!isProv) return undefined
    if (!me.roles.length) return refuse(403, 'forbidden', 'Needs overvisor-users')
    if (!isWrite) {
      if (S.mode === 'unreachable') return refuse(503, 'cluster_unreachable', 'cluster unreachable')
      if (path === '/nextid') return ok(nextId(S, sessionResources(S)))
      if (path === '/pools') return ok([...pools, ...(S.pools ?? [])])
      if (path === '/templates') {
        const res = sessionResources(S).filter((r) => r.type === 'qemu' && Number(r.template))
        return ok(res.map((r) => summary(r, guestState(S, r.vmid)?.config ?? {})).sort((a, b) => a.vmid - b.vmid))
      }
      if (path === '/jobs') return ok([...S.jobs.values()].map((j) => ({ ...j })).sort((a, b) => b.created - a.created))
      if ((m = /^\/jobs\/([^/]+)$/.exec(path))) {
        if (!/^[0-9a-f]{16}$/.test(m[1])) return bad('not a job id')
        const j = S.jobs.get(m[1])
        return j ? ok(j) : refuse(404, 'not_found', 'No such job')
      }
      if (path === '/me/sshkeys') return { status: 200, body: { data: S.sshkeys } }
    }
    // Writes and plans: the gates first, then the body.
    if (req.headers['x-overvisor-intent'] !== '1') return refuse(403, 'csrf', 'Missing X-Overvisor-Intent header')
    if (!me.roles.includes('admin')) return refuse(403, 'forbidden', 'Needs overvisor-admins')
    const plan = path.endsWith('/plan')
    if (!plan && !me.writes) return refuse(503, 'writes_not_configured', 'Writes not configured: the ops token is not installed')
    if (!plan) S.writes.push({ method: req.method, path, body })

    if (path === '/vms/plan') { const p = planCreate(S, body); return p.status ? p : ok(p) }
    if (path === '/vms') {
      const p = planCreate(S, body)
      if (p.status) return p
      S.reserved.add(p.vmid)
      const out = { node: p.node, vmid: p.vmid, placement: p.placement, warnings: p.warnings }
      const cfg = configFromParams(p.params)
      if (!(body.as_template && body.convert_now)) {
        const t = startTask(S, p.node, 'qmcreate', p.vmid, [`create VM ${p.vmid}`, 'allocated disks', 'done'], () => {
          addGuest(S, p.vmid, p.node, cfg)
          if (body.start_after) { S.guests[p.vmid].status = 'running'; S.extra.find((x) => x.vmid === p.vmid).status = 'running' }
        })
        return { status: 202, body: { upid: t.upid, node: p.node, ...out, template_build: p.template_build } }
      }
      const chain = { vmid: p.vmid, name: body.name, node: p.node, status: 'running', steps: [step('create', `Create VM ${p.vmid}`), step('template', 'Convert to template')] }
      const job = newJob(S, 'create-template', `Create template ${body.name}`, [chain])
      ;(async () => {
        try {
          await runStep(S, chain, chain.steps[0], p.node, 'qmcreate', p.vmid, [`create VM ${p.vmid}`, 'done'], () => addGuest(S, p.vmid, p.node, cfg))
          await runStep(S, chain, chain.steps[1], p.node, 'qmtemplate', p.vmid, ['converting disks to base images', 'done'], () => makeTemplate(S, p.vmid))
          chain.status = 'ok'
        } catch { chain.status = 'failed'; skipRest(chain, 'Not run: an earlier step failed') }
        finishJob(job)
      })()
      return { status: 202, body: { job: job.id, ...out } }
    }
    if ((m = /^\/vms\/(node\d)\/(\d+)\/template$/.exec(path))) {
      const [node, vmid] = [m[1], Number(m[2])]
      const g = guestState(S, vmid)
      if (!g) return refuse(404, 'not_found', `No VM ${vmid} in the cluster`)
      if (g.node !== node) return refuse(409, 'moved', `VM ${vmid} moved to ${g.node}`, { node: g.node })
      if (Number(g.config.template)) return refuse(409, 'already_template', `VM ${vmid} is already a template`)
      if (g.status !== 'stopped') return refuse(409, 'running', `VM ${vmid} is ${g.status}: shut it down first (converting needs it stopped)`)
      if (body?.confirm !== g.config.name) return refuse(409, 'confirm_mismatch', `Type the VM's current name (${g.config.name}) to confirm`)
      // PROV-02 review R4: a template-build VM's tag becomes "template" only after the template task ended well (as
      // app/prov.py: a job whose second step PUTs the tags with the digest).
      const tags = String(g.config.tags ?? '').split(/[;, ]+/).filter(Boolean)
      if (!tags.some((t) => t.toLowerCase() === BUILD_TAG)) {
        const t = startTask(S, node, 'qmtemplate', vmid, ['converting disks to base images', 'done'], () => makeTemplate(S, vmid))
        return { status: 202, body: { upid: t.upid, node } }
      }
      const chain = { vmid, name: g.config.name, node, status: 'running', steps: [step('template', 'Convert to template'), step('tags', 'Tag template-build → template')] }
      const job = newJob(S, 'convert-template', `Template build ${g.config.name}: convert, then retag`, [chain])
      const t = startTask(S, node, 'qmtemplate', vmid, ['converting disks to base images', 'done'], () => makeTemplate(S, vmid))
      Object.assign(chain.steps[0], { status: 'running', started: Date.now() / 1000, upid: t.upid, node })
      ;(async () => {
        const exit = await waitTask(S, t)
        Object.assign(chain.steps[0], { status: exit === 'OK' ? 'ok' : 'failed', ended: Date.now() / 1000, detail: exit === 'OK' ? null : exit })
        if (exit === 'OK' && S.retagFail) {
          // Re-review RR3 (GET /__mock/retag-fail): the tag step's compare-and-set PUT is refused, as the API words it.
          Object.assign(chain.steps[1], { status: 'failed', started: Date.now() / 1000, ended: Date.now() / 1000,
            detail: "Proxmox refused: detected modified configuration - file changed by other user? Try again. It is a template now, still tagged template-build: on its page, the Template banner's Tag as template button retries the tag" })
          chain.status = 'failed'
        } else if (exit === 'OK') {
          const now = String(g.config.tags ?? '').split(/[;, ]+/).filter(Boolean)
          const out = []
          for (const x of now.map((y) => (y.toLowerCase() === BUILD_TAG ? 'template' : y))) if (!out.some((z) => z.toLowerCase() === x.toLowerCase())) out.push(x)
          g.config.tags = out.join(';')
          const r = S.extra.find((x) => x.vmid === vmid)
          if (r) r.tags = g.config.tags
          Object.assign(chain.steps[1], { status: 'ok', started: Date.now() / 1000, ended: Date.now() / 1000 })
          chain.status = 'ok'
        } else { chain.status = 'failed'; skipRest(chain, 'Not run: the template task failed, so the VM keeps its tag template-build') }
        finishJob(job)
      })()
      return { status: 202, body: { upid: t.upid, node, job: job.id } }
    }
    if ((m = /^\/vms\/(node\d)\/(\d+)\/convert-to-vm(\/plan)?$/.exec(path))) {
      const [node, vmid] = [m[1], Number(m[2])]
      const g = guestState(S, vmid)
      if (!g) return refuse(404, 'not_found', `No VM ${vmid} in the cluster`)
      if (g.node !== node) return refuse(409, 'moved', `VM ${vmid} moved to ${g.node}`, { node: g.node })
      if (!Number(g.config.template)) return refuse(409, 'not_template', `VM ${vmid} is not a template`)
      if (g.status !== 'stopped') return refuse(409, 'running', `VM ${vmid} is ${g.status}: a template should never run; stop it first`)
      const p = planToVm(S, vmid, g)
      if (m[3]) return ok(p)
      if (body?.confirm !== p.name) return refuse(409, 'confirm_mismatch', `Type the template's current name (${p.name}) to confirm`)
      if (!p.possible) return refuse(409, 'not_convertible', `${p.name} cannot be converted back to a VM: ${p.blockers.join('; ')}. ${p.advice}.`, { reasons: p.blockers, advice: p.advice })
      delete g.config.template
      if (p.call.params.tags) g.config.tags = p.call.params.tags
      else if (p.call.params.delete.includes('tags')) delete g.config.tags
      g.config.digest = '2222222222222222222222222222222222222222'
      const r = S.extra.find((x) => x.vmid === vmid)
      if (r) { r.template = 0; r.tags = g.config.tags ?? '' }
      return { status: 200, body: { ok: true, node, vmid, call: p.call } }
    }
    if ((m = /^\/templates\/(node\d)\/(\d+)\/deploy(\/plan)?$/.exec(path))) {
      const [node, vmid] = [m[1], Number(m[2])]
      const p = planDeploy(S, node, vmid, body)
      if (p.status) return p
      if (m[3]) return ok(p)
      const chains = p.vms.map((vm, i) => {
        const keys = [...new Set(p.calls[i].map((c) => c.step))]
        if (body.ha && body.start_after) keys.push('start')
        return { vmid: vm.vmid, name: vm.name, node: vm.node, status: 'pending', steps: keys.map((k) => step(k, k === 'start' && body.ha ? 'Start (through HA)' : LABELS[k])) }
      })
      for (const vm of p.vms) S.reserved.add(vm.vmid)
      const tname = p.template.name
      const job = newJob(S, 'deploy', body.count > 1 ? `Deploy ${body.count} from ${tname}` : `Deploy ${p.vms[0].name} from ${tname}`, chains, p.template)
      runDeploy(S, job, p, body, node, vmid, guestState(S, vmid).config)
      return { status: 202, body: { job: job.id, node: p.vms[0].node, vms: p.vms.map(({ vmid: v, name, node: n }) => ({ vmid: v, name, node: n })), warnings: p.warnings } }
    }
    if (path === '/me/sshkeys' && req.method === 'POST') {
      const problem = sshKeyProblem(body?.sshkey)
      if (problem || !body?.label) return bad([{ field: problem ? 'sshkey' : 'label', msg: problem ?? 'required' }])
      const key = body.sshkey.trim()
      if (S.sshkeys.some((k) => k.sshkey === key)) return bad('this key is already saved')
      const e = { id: hex16().slice(0, 12), label: body.label, sshkey: key, type: key.split(' ')[0], sha256: `SHA256:mock${S.sshkeys.length}`, added: Math.floor(Date.now() / 1000) }
      S.sshkeys.push(e)
      return { status: 201, body: e }
    }
    if ((m = /^\/me\/sshkeys\/([^/]+)$/.exec(path)) && req.method === 'DELETE') {
      const before = S.sshkeys.length
      S.sshkeys = S.sshkeys.filter((k) => k.id !== m[1])
      return before === S.sshkeys.length ? refuse(404, 'not_found', 'No such saved key') : { status: 200, body: { ok: true } }
    }
    return undefined
  }
  // LXC-01: a container's create runs its job the same way (e2e/mock-lxc04.mjs)
  return Object.assign(provRoute, { nodesView, nextId, pools, newJob, runStep, finishJob, skipRest, step })
}
