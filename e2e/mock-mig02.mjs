// SPDX-License-Identifier: AGPL-3.0-or-later
// A VM moves to another cluster, for the mock API: the targets and the plan as api/README.md has them. All names are invented.
// GET /__mock/mig02?case=ready|blocked|unknown|warn|none|down: what the checks of this session find (ready by default), no other cluster, or no answer.
// ?outcome=moved|not_deleted|both|original|leftover|unknown: how this session's next move ends. ?refuse=conflict|move_blocked|write_uncertain|drop: how its POST is answered.
// ?there=true|false|null: what /moved says about the target.
const GIB = 2 ** 30
const TARGETS = [
  { id: 'lab2', name: 'lab2', site: 'Lab rack', ready: true, reason: null, nodes: [{ node: 'lab-a', ready: true, reason: null }, { node: 'lab-b', ready: true, reason: null }, { node: 'lab-c', ready: false, reason: 'Its address is not in clusters.json' }] },
  { id: 'lab3', name: 'lab3', site: null, ready: false, reason: 'No incoming token in clusters.json', nodes: [] },
  { id: 'edge', name: 'edge', site: 'Branch', ready: false, reason: 'Not reachable', nodes: [] },
]
const STORAGES = { 'lab-a': [['local-lvm', 'lvmthin', 600], ['nfs1', 'nfs', 2900]], 'lab-b': [['nfs1', 'nfs', 2900]] }
const BRIDGES = [{ bridge: 'vmbr0', kind: 'bridge' }, { bridge: 'vmbr1', kind: 'bridge' }, { bridge: 'office', kind: 'vnet' }]
const DISKS = [{ key: 'scsi0', storage: 'san-vm', size: 200 * GIB }, { key: 'scsi1', storage: 'local-lvm', size: 32 * GIB }, { key: 'scsi2', storage: 'san-vm', size: 40 * GIB }, { key: 'efidisk0', storage: 'san-vm', size: 4 * 2 ** 20 }]
const NICS = [{ key: 'net0', bridge: 'vmbr0', tag: null }, { key: 'net1', bridge: 'vmbr2', tag: 20 }, { key: 'net2', bridge: 'vmbr2', tag: 30 }]
const PASSED = ['reach', 'certificate', 'rights', 'node', 'vmid', 'running', 'lock', 'ha', 'replication', 'snapshots', 'iso', 'devices', 'rootonly', 'cicustom', 'cpu_custom', 'linked', 'space', 'cpu', 'machine', 'identity', 'groups', 'pending', 'memory']
const FOUND = {
  ready: [],
  blocked: [
    { id: 'rights', state: 'blocked', text: 'The incoming token of lab2 lacks VM.Config.CDROM on /vms/291 and Datastore.AllocateSpace on /storage/nfs1', fix: 'Grant them on lab2' },
    { id: 'iso', state: 'blocked', text: 'ide2 has a mounted ISO: nfs1:iso/debian-13.iso', fix: 'Eject it' },
    { id: 'pending', state: 'warn', text: 'Pending changes will be lost: memory', fix: null },
  ],
  unknown: [{ id: 'reach', state: 'unknown', text: 'node1 to lab-a, port 8006: the answer was not understood', fix: null }],
  warn: [{ id: 'groups', state: 'warn', text: "lab2's firewall has no group web-in, which net0's rules name", fix: 'Create it on lab2' }],
}
const KEYS = { cluster: 'string', node: 'string', vmid: 'number', storages: 'object', bridges: 'object', online: 'boolean' }

export function createMig02({ ME, guestState, sessionResources, resources, prov }) {
  const refuse = (status, error, detail, more = {}) => ({ status, body: { error, detail, ...more } })
  const ok = (data) => ({ status: 200, body: { data } })
  const st = (S) => (S.mig02 ??= { case: 'ready' })

  function plan(S, node, vmid, g, b) {
    const running = g.status === 'running'
    const storages = (STORAGES[b.node] ?? []).map(([storage, type, avail]) => ({ storage, type, avail: avail * GIB }))
    const map = (from, sent, has) => Object.fromEntries([...new Set(from)].map((x) => [x, sent?.[x] ?? (has.includes(x) ? x : null)]))
    const taken = b.vmid === 201
    const found = [...FOUND[st(S).case] ?? [], ...(taken ? [{ id: 'vmid', state: 'blocked', text: 'VM ID 201 is taken on lab2: runner1', fix: 'Choose another' }] : [])]
    const checks = PASSED.map((id) => found.find((c) => c.id === id) ?? { id, state: 'ok', text: '', fix: null })
    const [sm, bm] = [map(DISKS.map((d) => d.storage), b.storages, storages.map((s) => s.storage)), map(NICS.map((n) => n.bridge), b.bridges, BRIDGES.map((x) => x.bridge))]
    return {
      source: { node, vmid, name: g.config.name, running, disks: DISKS, nics: NICS },
      target: { cluster: b.cluster, node: b.node, vmid: b.vmid ?? vmid, storages, bridges: BRIDGES },
      storages: sm, bridges: bm, online: b.online ?? running, checks, digest: g.config.digest,
      ready: ![...Object.values(sm), ...Object.values(bm)].includes(null) && !checks.some((c) => ['blocked', 'unknown'].includes(c.state)),
    }
  }

  const cmd = (lines, cluster, node) => ({ cluster, node, lines })
  const remove = (id) => [`qm unlock ${id}`, `qm destroy ${id} --purge`]
  const outcomes = (n, t, id, after) => ({
    moved: ['ok', `Moved: ${n} runs on ${t.node} of ${t.name} as VM ${t.vmid}. The original is ${after === 'delete' ? 'deleted' : 'stopped and locked'}.`, after === 'delete' ? [] : [cmd(remove(id), 'acme-lab', 'node1')]],
    not_deleted: ['warnings', `Moved: ${n} runs on ${t.node} of ${t.name} as VM ${t.vmid}. The original was not deleted.`, [cmd(remove(id), 'acme-lab', 'node1')]],
    both: ['failed', `Both copies of ${n} run: VM ${id} on node1 of acme-lab and VM ${t.vmid} on ${t.node} of ${t.name}. Stop one of them now.`, []],
    original: ['failed', `Not moved. ${n} runs on node1 of acme-lab. Nothing is on ${t.name}.`, []],
    leftover: ['failed', `Not moved. ${n} runs on node1 of acme-lab. A part of it is left on ${t.node} of ${t.name} as VM ${t.vmid}.`, [cmd([`qm unlock ${t.vmid}`, `qm stop ${t.vmid}`, `qm destroy ${t.vmid} --purge`], t.cluster, t.node)]],
    unknown: ['failed', `Not known whether ${n} moved: ${t.name} could not be read.`, []],
  })

  function start(S, node, vmid, g, b) {
    const name = g.config.name
    const target = { cluster: b.cluster, name: b.cluster, node: b.node, vmid: b.vmid }
    const state = st(S).outcome ?? 'moved'
    const [chainEnd, text, commands] = outcomes(name, target, vmid, b.after)[state]
    const steps = [prov.step('check', 'Check'), prov.step('move', `Move to ${b.cluster}`), prov.step('confirm', 'Read both clusters')]
    const chain = { vmid, name, node, status: 'running', steps }
    const job = prov.newJob(S, 'move-cluster', `Move ${name} to ${b.cluster}`, [chain], { vmid, node, name, online: b.online, after: b.after, target, outcome: null })
    steps[0].status = 'ok'
    const gone = ['moved', 'not_deleted'].includes(state)
    const run = prov.runStep(S, chain, steps[1], node, 'qmigrate', vmid, ['remote: started tunnel worker', 'ERROR: error - tunnel command {…} failed'], () => {
      if (!gone) return
      Object.assign(g, { status: 'stopped' })
      if (b.after === 'delete' && state === 'moved') S.removed.add(vmid)
      else { g.config.lock = 'migrate'; st(S).moved = { node, vmid, uid: 'x', to: target, time: Date.now() / 1000, user: ME[S.role].user } }
    })
    run.then(() => {
      if (!gone) Object.assign(steps[1], { status: 'failed', detail: 'migration problems' })
      Object.assign(steps[2], { status: chainEnd, detail: text })
      chain.status = chainEnd
      job.source.outcome = { state, text, commands }
      prov.finishJob(job)
    })
    return { status: 202, body: { job: job.id, upid: steps[1].upid, node } }
  }

  /** The routes below /vms/{node}/{vmid}/move; undefined for every other path. */
  function handle(S, req, path, body) {
    const m = /^\/vms\/(node\d)\/(\d+)\/(move|moved|move\/targets|move\/plan)$/.exec(path)
    if (!m) return undefined
    const [node, vmid, what] = [m[1], Number(m[2]), m[3]]
    if (req.method !== (['moved', 'move/targets'].includes(what) ? 'GET' : 'POST')) return refuse(405, 'method', 'Method Not Allowed')
    if (req.method === 'POST' && req.headers['x-overvisor-intent'] !== '1') return refuse(403, 'csrf', 'Missing X-Overvisor-Intent header')
    if (what === 'moved') {
      const m2 = st(S).moved
      const here = m2?.vmid === vmid && guestState(S, vmid)?.config.lock === 'migrate'
      const there = st(S).there === undefined ? true : st(S).there
      return ok(here ? { ...m2, there, remove: there ? remove(vmid) : null } : null)
    }
    if (!ME[S.role].roles.includes('admin')) return refuse(403, 'forbidden', 'Needs overvisor-admins')
    if (!ME[S.role].writes) return refuse(503, 'writes_not_configured', ME[S.role].writes_reason)
    const r = sessionResources(S, resources).find((x) => x.vmid === vmid && x.type === 'qemu')
    const g = r && guestState(S, vmid)
    if (!g || g.node !== node) return refuse(404, 'not_found', `No VM ${vmid} on ${node}`)
    if (what === 'move/targets') return st(S).case === 'down' ? refuse(503, 'cluster_unreachable', 'No endpoint of acme-lab answered') : ok({ clusters: st(S).case === 'none' ? [] : TARGETS })
    const keys = what === 'move' ? { ...KEYS, digest: 'string', after: 'string', confirm: 'string' } : KEYS
    const wrong = Object.entries(body ?? {}).find(([k, v]) => typeof v !== keys[k] || v === null)
    if (wrong || !body?.cluster || !body.node) return refuse(400, 'bad_request', [{ field: wrong?.[0] ?? 'cluster', msg: 'Extra inputs are not permitted, or a value is missing' }])
    if (!TARGETS.find((c) => c.id === body.cluster)?.nodes.some((n) => n.node === body.node && n.ready)) return refuse(409, 'target_not_ready', `${body.node} of ${body.cluster} is not ready`)
    if (what === 'move') {
      S.writes.push({ method: 'POST', path, body })
      const no = st(S).refuse
      st(S).refuse = null
      if (no === 'drop') return { drop: true }
      if (no === 'write_uncertain') return refuse(504, no, 'Proxmox did not answer')
      if (no === 'conflict' || body.digest !== g.config.digest) return refuse(409, 'conflict', "The VM's configuration changed since the checks")
      const p = plan(S, node, vmid, g, body)
      if (no === 'move_blocked' || !p.ready) return refuse(409, 'move_blocked', 'nfs1: 240.0 GiB needed, 100.0 GiB free', { checks: [{ id: 'space', state: 'blocked', text: 'nfs1: 240.0 GiB needed, 100.0 GiB free', fix: null }], unmapped: { storages: [], bridges: [] } })
      if (!['keep', 'delete'].includes(body.after)) return refuse(400, 'bad_request', [{ field: 'after', msg: 'keep or delete' }])
      if (body.after === 'delete' && body.confirm !== g.config.name) return refuse(409, 'confirm_mismatch', `Type the VM's current name (${g.config.name}) to confirm`)
      return start(S, node, vmid, g, body)
    }
    ;(st(S).plans ??= []).push(body)
    return ok(plan(S, node, vmid, g, body))
  }

  function hook(S, query) {
    const s = st(S)
    if (query.has('case')) s.case = query.get('case')
    for (const k of ['outcome', 'refuse']) if (query.has(k)) s[k] = query.get(k)
    if (query.has('there')) s.there = JSON.parse(query.get('there'))
    return { case: s.case, plans: s.plans ?? [] }
  }
  return { handle, hook }
}
