// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 2: the write routes of containers for the mock API, by the contract
// and corrected to what api/app/lxc.py, ha.py and nodes.py answer (after its fix rounds). A session's containers start as the example answers (mock-lxc01.mjs) and change with its actions.
// GET /__mock/ct?refuse=<code>: this session's next change of a container gets that refusal (what cannot be reached by hand).
// GET /__mock/ct?vmid=&start=1|node=node2|managed=0|disks=san-vm|cmode=shell|snapshots=0|protection=1|stuck=1: that container as if changed in Proxmox meanwhile
// (stuck: its root disk is on a local storage and has the snapshot "x", so it cannot move; stuck=scratch: on that one, which only node1 has).
// GET /__mock/ct?vmid=&held=status,snapshots|config|0: a task holds it, and Proxmox does not answer for these reads (config: for none); &lock=rollback|0: its config has that lock;
// &task=vzrollback[&ago=60]: that task holds it and the task list knows it (held=0 ends it).
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { createLxc03 } from './mock-lxc03.mjs'

const SNAP_RE = /^[A-Za-z][A-Za-z0-9_-]{1,39}$/
const LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/
const SNAP_TAIL = '. It would shut the container down, fail and start it again.'
const snapText = (names, storage) => `Snapshot ${names} on ${storage}: Proxmox cannot move a container with snapshots on this storage`
// api/app/ctstate.py TASK_WORDS
const TASK_WORDS = { vzrollback: 'Rollback', vzsnapshot: 'Snapshot', vzdelsnapshot: 'Delete snapshot', vzdump: 'Backup', vzmigrate: 'Migrate', vzclone: 'Clone', vzstart: 'Start', vzstop: 'Stop', vzshutdown: 'Shutdown', vzreboot: 'Reboot' }
const NODES = ['node1', 'node2', 'node3', 'node4', 'node5']
/** What each refusal of the contract says, as far as the contract gives it. */
const REFUSED = {
  not_managed: 'Overvisor does not change container 313.', wrong_state: 'The container is not in the state for this', template: 'This is a template',
  protected: 'Protection is on: turn it off in Options first', restart_required: 'The container runs: the move restarts it', migrate_blocked: 'The container cannot move',
  full_required: 'Not a template: only a full clone', snapshot_required: 'The container runs: it clones from a snapshot', id_taken: 'ID 205 is in use',
  id_is_vm: 'ID 205 is a VM', other_guest: 'This backup belongs to another container',
}

export function createLxc02({ root, F, resources, startTask, haStatusOf, sessionResources, ops01, OPS_USER, toTemplate }) {
  const CONTAINERS = JSON.parse(readFileSync(join(root, 'fixtures/lxc-01-synthetic/containers-acme-lab.json'), 'utf8'))
  const clone = (x) => JSON.parse(JSON.stringify(x))
  const ok = (body) => ({ status: 200, body })
  const refuse = (error, detail = REFUSED[error], extra = {}, status = 409) => ({ status, body: { error, detail, ...extra } })
  const bad = (field, msg) => refuse('bad_request', [{ field, msg }], {}, 400)
  const started = (t, extra = {}) => ({ status: 202, body: { upid: t.upid, node: t.node, ...extra } })
  const name = (S, sid) => sessionResources(S, resources).find((r) => r.vmid === Number(sid.split(':')[1]))?.name ?? sid
  /** 409 not_managed: the detail has every text, `blocks` the policy's rows. */
  const notManaged = (blocks, what) => refuse('not_managed', `${what} ${blocks.map((b) => b.text).join(' ')}`, { blocks })
  const ACCEPT = 'Send restart: true to accept that'
  /** Does Proxmox leave this read of the container open? With a lock its state is not asked for (the API's lxcview.status_without). */
  const silent = (S, vmid, part) => { const c = S.cts?.[vmid]; return !!c && (!!c.held?.includes(part) || (part === 'status' && (!!c.config.lock || marked(S, vmid)))) }
  /** The API marks a running container when it sends its rollback, and does not ask for its state until that task has ended, 10 s at least (api/app/ctstate.py). */
  const marked = (S, vmid) => { const at = S.cts[vmid].mark; return !!at && (Date.now() - at < 10_000 || S.tasks.some((t) => t.type === 'vzrollback' && t.id === String(vmid) && !t.endtime)) }
  /** `held_by`: the running task that the cluster's list shows for it. */
  const holder = (S, vmid) => {
    const t = S.cts[vmid].task ?? S.tasks.find((x) => x.id === String(vmid) && x.type.startsWith('vz') && !x.endtime)
    return t ? { type: t.type, upid: t.upid, user: t.user, starttime: t.starttime } : null
  }
  /** Why nobody can say whether it runs (lxc.py unknown_text): the task that holds it, else its lock, else only that Proxmox is silent. */
  const unknownText = (S, vmid) => {
    const { name: n, config } = S.cts[vmid]
    const by = holder(S, vmid)
    return by ? `${n} is held by a running task (${TASK_WORDS[by.type] ?? by.type}): wait for it to end` : config.lock ? `${n} is locked (${config.lock}): wait for its task to end` : `Proxmox did not answer in time for ${n}. Nothing was sent: try again in a moment`
  }
  /** 409 state_unknown when one of the reads that this change needs does not answer. */
  const stateUnknown = (S, vmid, ...parts) => {
    return parts.some((p) => silent(S, vmid, p)) ? refuse('state_unknown', unknownText(S, vmid)) : undefined
  }
  const lxc03 = createLxc03({ F, ok, refuse, notManaged, stateUnknown, task: startTask, started }) // phase 3: the routes that edit it
  const LIVE_VALUES = ['cpu', 'mem', 'disk', 'diskread', 'diskwrite', 'netin', 'netout', 'swap', 'uptime']
  const migrateBlocked = (blockers) => refuse('migrate_blocked', blockers.join('; '), { blockers })
  const restartRequired = (S, sids, what) => refuse('restart_required', `${what}. ${ACCEPT}`, { containers: sids.map((sid) => ({ sid, name: name(S, sid) })) })
  const RESTARTS = 'it restarts a running container when it moves it'
  const storageOf = (id) => (F('storage_cfg') ?? []).find((s) => s.storage === id)
  const now = () => Math.floor(Date.now() / 1000)

  /** This session's container: its page's data, its node; made from the example on first use. */
  function ctOf(S, vmid) {
    S.cts ??= {}
    if (S.removed.has(vmid)) return null
    if (!S.cts[vmid]) {
      const c = CONTAINERS[vmid]
      if (!c) return null
      const r = resources.find((x) => x.vmid === vmid)
      S.cts[vmid] = { ...clone(c.page.data), node: c.node, name: r.name, template: !!r.template, pending: clone(c.pending), ips: clone(c.ips) }
    }
    return S.cts[vmid]
  }
  /** What the guest list, HA and the console of the mock know of it (mock-api.mjs guestState). */
  function sync(S, vmid) {
    const c = S.cts[vmid]
    S.guests[vmid] = { node: c.node, status: c.status.status, name: c.name, config: { name: c.name, tags: c.config.tags }, snapshots: c.snapshots }
    c.status.uptime = c.status.status === 'running' ? c.status.uptime || 5 : 0
  }
  const set = (S, vmid, over) => { const c = S.cts[vmid]; if (over.status === 'running') lxc03.start(c); if (over.status) c.status.status = over.status; if (over.node) c.node = over.node; sync(S, vmid) }
  const haState = (S, vmid) => {
    const h = haStatusOf(S).find((x) => x.sid === `ct:${vmid}`)
    if (!h) return null
    S.ha[vmid] ??= { state: h.state, node: h.node, request: h.request_state }
    return S.ha[vmid]
  }
  // ---- HA: its resources and rules, and where it puts a guest ----
  /** HA's resources and rules as they are; a write's check changes a copy. `ha`: sid → requested state, failback. */
  function world(S) {
    const o = ops01.st(S)
    const ha = Object.fromEntries(haStatusOf(S).filter((h) => h.type === 'service').map((h) => [h.sid, { state: h.request_state, failback: h.failback !== 0 }]))
    for (const [sid, c] of Object.entries(o.haCfg)) ha[sid] = { state: 'started', failback: true, ...ha[sid], ...(c.state ? { state: c.state } : {}), ...(c.failback == null ? {} : { failback: !!c.failback }) }
    return { ha, rules: clone(o.rules), ignores: !o.armed && o.disarmMode === 'ignore' }
  }
  /** HA moves a guest only when its state is not ignored and HA is not disarmed in mode ignore (PVE/HA/Config.pm). */
  const manages = (w, sid) => !!w.ha[sid] && w.ha[sid].state !== 'ignored' && !w.ignores
  const byHa = (S, vmid) => manages(world(S), `ct:${vmid}`)
  const listOf = (r) => String(r.resources ?? '').split(',').map((x) => x.trim()).filter(Boolean)
  const active = (w, type, affinity) => w.rules.filter((r) => r.type === type && !Number(r.disable) && (!affinity || (r.affinity ?? 'positive') === affinity))
  /** The guests that stay with this one: Proxmox merges the positive rules that share a guest (api/app/pveha.py compile_rules). */
  function together(w, sid) {
    const all = new Set([sid])
    for (let n = 0; n !== all.size;) { n = all.size; for (const r of active(w, 'resource-affinity', 'positive')) if (listOf(r).some((x) => all.has(x))) for (const x of listOf(r)) all.add(x) }
    all.delete(sid)
    return [...all].filter((x) => manages(w, x)).sort()
  }
  const rowOf = (S, sid) => sessionResources(S, resources).find((r) => r.vmid === Number(sid.split(':')[1]))
  /** Proxmox's dependent-ha-resources. */
  const dependents = (S, sid) => (manages(world(S), sid) ? together(world(S), sid) : [])
  /** `along` of both checks: who HA moves with it, without those that are on the target already. */
  const alongOf = (S, sid, target) => (target ? dependents(S, sid) : []).map((s) => ({ s, r: rowOf(S, s) })).filter((x) => x.r && x.r.node !== target)
    .map(({ s, r }) => ({ sid: s, name: r.name || (s.startsWith('ct:') ? `CT${r.vmid}` : `VM ${r.vmid}`), running: s.startsWith('ct:') ? runs(S, s) || silent(S, r.vmid, 'status') : r.status !== 'stopped' }))
  /** The nodes that HA would choose among for a guest (pveha.placement): the node rule of all that stay together, then keep apart, then together. */
  function placement(S, w, sid) {
    const nodeOf = (s) => rowOf(S, s)?.node
    const counts = (s) => ['started', 'enabled'].includes(w.ha[s].state) // a partner that HA keeps stopped is nowhere (pveha.py used_service_nodes)
    const online = NODES.filter((n) => !ops01.st(S).maintenance.has(n))
    const others = together(w, sid)
    const rule = active(w, 'node-affinity').find((r) => listOf(r).some((x) => x === sid || others.includes(x)))
    let prio = Object.fromEntries(online.map((n) => [n, 0]))
    if (rule) {
      const named = Object.fromEntries(String(rule.nodes ?? '').split(',').filter(Boolean).map((x) => { const [n, p] = x.split(':'); return [n, Number(p ?? 0)] }))
      const wanted = rule.affinity === 'negative' ? Object.fromEntries(NODES.filter((n) => !(n in named)).map((n) => [n, 0])) : named
      prio = Object.fromEntries(online.filter((n) => n in wanted || !Number(rule.strict)).map((n) => [n, wanted[n] ?? -1]))
    }
    const own = nodeOf(sid)
    const top = Math.max(...Object.values(prio))
    let nodes = !w.ha[sid].failback && own in prio ? [own] : Object.keys(prio).filter((n) => prio[n] === top)
    const apart = active(w, 'resource-affinity', 'negative').filter((r) => listOf(r).includes(sid)).flatMap(listOf).filter((x) => x !== sid && manages(w, x) && counts(x)).map(nodeOf)
    nodes = nodes.filter((n) => !apart.includes(n))
    const count = (n) => others.filter((x) => counts(x) && nodeOf(x) === n).length
    const most = [...nodes].sort().sort((a, b) => count(b) - count(a))[0]
    return most && count(most) ? [most] : nodes.sort()
  }
  /**
   * The one question for every HA write (api/app/hamoves.py; the second fix round's note, 1): which running containers does it make HA move? They can, or 409
   * migrate_blocked; and their restart is accepted, or 409 restart_required. `into`: the containers that the request puts into a rule.
   */
  function haAsks(S, change, body, into = [], arms = false) {
    const [before, after] = [world(S), world(S)]
    change(after)
    const moved = Object.keys(after.ha).filter((s) => s.startsWith('ct:') && manages(after, s) && ['started', 'enabled'].includes(after.ha[s].state) && runs(S, s)).sort().map((s) => ({ s, node: rowOf(S, s).node, to: placement(S, after, s) }))
      .filter(({ s, node, to }) => !to.includes(node) && (arms || !manages(before, s) || !['started', 'enabled'].includes(before.ha[s].state) || placement(S, before, s).join() !== to.join()))
    for (const x of moved) { const no = stateUnknown(S, Number(x.s.slice(3)), 'status', 'snapshots'); if (no) return no }
    const stays = moved.map((x) => ({ ...x, why: reasons(S, Number(x.s.slice(3)), x.to) })).filter((x) => x.why.length)
    if (stays.length) {
      const said = ({ s, node, why }) => `${name(S, s)}: ${why.join('; ')}. HA could not move it; ${why.every((t) => t.startsWith('Snapshot ')) ? 'delete the snapshots or ' : ''}${into.includes(s) ? 'leave it out of the rule' : `let the HA rules keep it on ${node}`}`
      return refuse('migrate_blocked', stays.map(said).join('. '), { blockers: stays.flatMap((x) => x.why.map((t) => `${name(S, x.s)}: ${t}`)), sids: stays.map((x) => x.s) })
    }
    return moved.length && body?.restart !== true ? restartRequired(S, moved.map((x) => x.s), `This can make HA move ${moved.map((x) => name(S, x.s)).join(', ')}, and ${RESTARTS}`) : undefined
  }
  /** Power of a guest that HA manages (third fix round, 2): a start, stop or shutdown changes what HA is asked for, and that can move a container. */
  function powerAsks(S, sid, action, body) {
    if (!['start', 'stop', 'shutdown'].includes(action) || !manages(world(S), sid)) return undefined
    const state = action === 'start' ? 'started' : 'stopped'
    const asks = haAsks(S, (w) => { w.ha[sid].state = state }, body)
    const set = ops01.st(S).haCfg[sid]
    if (!asks && set?.state) set.state = state
    return asks
  }
  /** Deleting a guest takes it out of HA and, with `purge`, out of its rules: as the HA page's remove (hamoves.py remove). */
  const deleteAsks = (S, sid, body) => (world(S).ha[sid] ? haAsks(S, resourceChange({ method: 'DELETE' }, sid, body), body) : undefined)
  const runs = (S, sid) => sid.startsWith('ct:') && ctOf(S, Number(sid.slice(3)))?.status.status === 'running'
  const later = (S, ms, fn) => S.pending.push({ at: Date.now() + ms, fn })

  /** The page, pending and addresses of a container that this session has changed; undefined for every other. */
  function read(S, path) {
    const m = /^\/vms\/(node\d)\/(\d+)(\/pending|\/ips)?$/.exec(path)
    const c = m && S.cts?.[m[2]]
    if (!c) return undefined
    if (S.removed.has(Number(m[2])) || c.node !== m[1]) return refuse('not_found', 'no such guest', {}, 404)
    if (!m[3] && silent(S, Number(m[2]), 'config')) return refuse('container_no_answer', `Proxmox does not answer for ${c.name} at the moment. A task may hold it: try again when the task has ended`, {}, 504)
    const unanswered = ['snapshots', 'status'].filter((x) => silent(S, Number(m[2]), x))
    const row = unanswered.includes('status') && rowOf(S, `ct:${m[2]}`)
    const h = row && haStatusOf(S).find((x) => x.sid === `ct:${m[2]}`)
    const { config, ct } = c
    const status = !row ? c.status : { status: c.status.status, vmid: row.vmid, name: c.name, type: 'lxc', cpus: row.maxcpu, maxmem: row.maxmem, maxdisk: row.maxdisk, ...(config.lock ? { lock: config.lock } : {}),
      ...(h ? { ha: { managed: 1, state: h.state } } : {}), ...Object.fromEntries(LIVE_VALUES.map((k) => [k, null])) }
    const snapshots = unanswered.includes('snapshots') ? null : c.snapshots
    const body = { '/pending': { ...c.pending, digest: config.digest ?? null }, '/ips': silent(S, Number(m[2]), 'status') ? { ...c.ips, data: { interfaces: [], reason: 'timeout' } } : c.status.status === 'running' ? c.ips : { ...c.ips, data: { interfaces: [], reason: 'container not running' } } }[m[3]] ?? { data: { config, status, snapshots, ct, ...(unanswered.length ? { unanswered, ...(holder(S, m[2]) ? { held_by: holder(S, m[2]) } : {}) } : {}) }, stale: false }
    return ok({ ...body, fetched_at: Date.now() / 1000 - 1 })
  }

  /** Why it cannot leave its node for one of `targets`: reasons only, as the maintenance plan has them. */
  function stuck(S, vmid, targets = []) {
    const c = ctOf(S, vmid)
    const names = c.snapshots.filter((s) => s.name !== 'current').map((s) => s.name).sort()
    const volumes = c.ct.volumes.filter((v) => v.kind === 'volume').map((v) => ({ ...v, st: storageOf(v.storage) }))
    const on = [...new Set(volumes.filter((v) => names.length && !v.st?.shared && !['zfspool', 'btrfs'].includes(v.st?.type)).map((v) => v.storage))].sort()
    const missing = [...new Set(volumes.filter((v) => v.st?.nodes).map((v) => v.storage))].sort().map((storage) => ({ storage, gone: targets.filter((n) => !storageOf(storage).nodes.split(',').includes(n)) })).filter((x) => x.gone.length)
    return { missing, snaps: on.map((st) => snapText(names.join(', '), st)), volumes, names }
  }
  /** lxc.py stays(): why HA could not move it to one of `targets`: the storages, then the snapshots. */
  function reasons(S, vmid, targets) {
    const { missing, snaps } = stuck(S, vmid, targets)
    return [...missing.map((x) => `the storage ${x.storage}, which holds a volume of it, is not on ${x.gone.join(', ')}, where HA may move it`), ...snaps]
  }
  function moveCheck(S, vmid, target) {
    const c = ctOf(S, vmid)
    const { missing, snaps, volumes, names } = stuck(S, vmid, target ? [target] : [])
    const running = c.status.status === 'running'
    const along = alongOf(S, `ct:${vmid}`, target)
    const others = NODES.filter((n) => n !== c.node)
    return {
      running, restart: running || along.some((x) => x.sid.startsWith('ct:') && x.running), timeout_default: 180, ha: byHa(S, vmid), allowed_nodes: others, not_allowed_nodes: {}, along,
      local_volumes: volumes.map((v) => ({ key: v.key, volid: `${v.storage}:${v.volume}`, storage: v.storage, storage_type: v.st?.type ?? null, shared: !!v.st?.shared, snapshots: names })),
      // the API's order: what is about the target, then the snapshots, then the guests that move along
      blockers: [...(target === c.node ? [`The container is already on ${target}`] : missing.map((x) => `${target}: it does not have the storage ${x.storage}, which holds a volume of this container`)),
        ...snaps.map((t) => t + SNAP_TAIL), ...alongBlockers(S, along, target)],
    }
  }
  /** One whose state nobody can say counts as running, and as one that cannot move (lxc.py along). */
  const alongBlockers = (S, along, target) => along.filter((x) => x.sid.startsWith('ct:') && x.running).flatMap((x) => silent(S, Number(x.sid.slice(3)), 'status') ? [unknownText(S, Number(x.sid.slice(3)))] : reasons(S, Number(x.sid.slice(3)), [target]).map((t) => `HA moves ${x.name} along, and it cannot move: ${t}`))
  /** 409 state_unknown for a running container that goes along and whose snapshots alone Proxmox does not give. */
  const alongUnknown = (S, along) => along.filter((x) => x.sid.startsWith('ct:') && x.running && !silent(S, Number(x.sid.slice(3)), 'status')).map((x) => stateUnknown(S, Number(x.sid.slice(3)), 'snapshots')).find(Boolean)
  /** What nodes.py says of a container that would move (mock-ops01.mjs plan): it restarts, or it cannot move. */
  function planRow(S, vmid, om) {
    if (om.kind !== 'moves' || !(S.cts?.[vmid] ?? CONTAINERS[vmid]) || !runs(S, `ct:${vmid}`)) return {}
    const blockers = silent(S, vmid, 'snapshots') ? ['Its disks and snapshots could not be read, so Overvisor cannot say whether it can move'] : reasons(S, vmid, om.targets)
    return blockers.length ? { on_maintenance: { kind: 'blocked', blockers } } : { restart: true }
  }
  /** A move of a VM, its own or through HA: refused for a running container that goes along, or the guests that do. */
  function vmMove(S, sid, target, body) {
    const along = alongOf(S, sid, target)
    const held = alongUnknown(S, along)
    if (held) return { refused: held }
    const ran = along.filter((x) => x.sid.startsWith('ct:') && x.running)
    const no = alongBlockers(S, along, target)
    if (no.length) return { refused: refuse('migrate_blocked', no.join('. '), { blockers: no, sids: ran.map((x) => x.sid) }) }
    if (ran.length && body?.restart !== true) return { refused: restartRequired(S, ran.map((x) => x.sid), `HA moves ${ran.map((x) => x.name).join(', ')} along with this VM, and ${RESTARTS}`) }
    return { along: along.map((x) => x.sid), ...(ran.length ? { restart: true } : {}) }
  }
  /** An HA rule: every container it names, in the request or as it is, is managed; then the one question. */
  function ruleRefused(S, id, now, body) {
    const next = body?.resources ?? []
    for (const s of new Set([...(now ? listOf(now) : []), ...next].filter((x) => x.startsWith('ct:')))) {
      const c = ctOf(S, Number(s.slice(3)))
      if (!c) return refuse('not_found', `No container ${s.slice(3)} in the cluster`, {}, 404)
      if (!c.ct.managed) return notManaged(c.ct.blocks, `Overvisor does not change container ${s.slice(3)}.`)
    }
    const change = (w) => { w.rules = [...w.rules.filter((r) => r.rule !== id), ...(body?.type ? [ops01.ruleOf(body, now ?? { rule: id })] : [])] }
    return haAsks(S, change, body, next.filter((s) => !now || !listOf(now).includes(s)))
  }

  function add(S, vmid, node, name, from, template = false) {
    S.removed.delete(vmid)
    S.cts ??= {}
    S.cts[vmid] = { ...clone(from), node, name, template, config: { ...clone(from.config), hostname: name }, snapshots: [{ name: 'current', description: 'You are here!' }] }
    S.cts[vmid].status = { ...S.cts[vmid].status, status: 'stopped', name, vmid, ha: { managed: 0 }, uptime: 0 }
    sync(S, vmid)
    S.extra = S.extra.filter((r) => r.vmid !== vmid)
    if (!resources.some((r) => r.vmid === vmid)) S.extra.push({ id: `lxc/${vmid}`, type: 'lxc', vmid, name, node, status: 'stopped', template: 0, tags: from.config.tags, maxcpu: 2, maxmem: from.status.maxmem, mem: 0, cpu: 0, uptime: 0, maxdisk: from.status.maxdisk, disk: 0 })
  }

  function write(S, req, path, query, body) {
    let m
    const queued = () => {
      const code = S.ctRefuse
      S.ctRefuse = null
      if (code && lxc03.refused(code)) return lxc03.refused(code)
      if (code === 'not_managed') return notManaged([{ code: 'feature', key: 'features', text: 'The feature fuse is on. Change it in Proxmox: Options, Features.', pending: false }], REFUSED.not_managed)
      return code === 'migrate_blocked' ? migrateBlocked([snapText('x', 'scratch') + SNAP_TAIL]) : code && refuse(code, REFUSED[code])
    }
    if (path === '/cluster/ha/rules' && req.method === 'POST') return ruleRefused(S, body?.rule, null, body)
    if ((m = /^\/cluster\/ha\/rules\/([A-Za-z][A-Za-z0-9_-]+)$/.exec(path)) && req.method !== 'GET') {
      const now = ops01.st(S).rules.find((x) => x.rule === m[1])
      return now ? ruleRefused(S, m[1], now, req.method === 'DELETE' ? { restart: body?.restart } : { type: now.type, ...body }) : refuse('not_found', `No HA rule ${m[1]}`, {}, 404)
    }
    if (path === '/cluster/ha/arm' && req.method === 'POST') return ops01.st(S).armed ? undefined : haAsks(S, (w) => { w.ignores = false }, body, [], true)
    if ((m = path === '/cluster/ha/resources' ? [null, body?.sid] : /^\/cluster\/ha\/resources\/(vm(?:%3A|:)\d+)$/.exec(path)) && req.method !== 'GET' && String(m[1]).startsWith('vm')) return haAsks(S, resourceChange(req, decodeURIComponent(m[1]), body), body)
    if (path === '/cluster/ha/resources' && req.method === 'POST' && String(body?.sid).startsWith('ct:')) return ha(S, req, Number(body.sid.slice(3)), '', body)
    if ((m = /^\/cluster\/ha\/resources\/ct(?:%3A|:)(\d+)(\/migrate|\/relocate)?$/.exec(path))) return ha(S, req, Number(m[1]), m[2] ?? '', body)
    if ((m = /^\/cts\/(node\d)\/restore$/.exec(path)) && req.method === 'POST') return queued() ?? restore(S, m[1], body)
    if (!(m = /^\/cts\/(node\d)\/(\d+)(\/.*)?$/.exec(path))) return undefined
    const [node, vmid, rest = ''] = [m[1], Number(m[2]), m[3]]
    const c = ctOf(S, vmid)
    if (!c) return refuse('not_found', `No container ${vmid} in the cluster`, {}, 404)
    if (c.node !== node) return refuse('moved', `Container ${vmid} moved to ${c.node}`, { node: c.node })
    if (!c.ct.managed) return notManaged(c.ct.blocks, `Overvisor does not change container ${vmid}.`)
    const running = c.status.status === 'running'
    if (rest === '/migrate') {
      const no = stateUnknown(S, vmid, 'status', 'snapshots') ?? alongUnknown(S, alongOf(S, `ct:${vmid}`, req.method === 'GET' ? query.get('target') : body?.target))
      if (no) return no
    }
    if (rest === '/migrate' && req.method === 'GET') return ok({ data: moveCheck(S, vmid, query.get('target')) })
    const q = queued()
    if (q) return q
    const edited = lxc03.route(S, req, { c, vmid, node, rest, body })
    if (edited) { sync(S, vmid); return edited }
    if (rest === '/template' && req.method === 'POST') return toTemplate(S, { c, vmid, node, body, stateUnknown, sync }) // phase 4
    const unconfirmed = () => (body?.confirm === c.name ? null : refuse('confirm_mismatch', `Type the container's current name (${c.name}) to confirm`))
    const task = (type, lines, effect) => startTask(S, node, type, vmid, lines, effect)

    if (rest === '/power' && req.method === 'POST') {
      const a = body?.action
      if (!['start', 'shutdown', 'reboot', 'stop'].includes(a)) return bad('action', 'Input should be start, shutdown, reboot or stop')
      if (c.template) return refuse('template')
      const no = stateUnknown(S, vmid, 'status')
      if (no) return no
      if (running === (a === 'start')) return refuse('wrong_state', `The container is ${c.status.status}`)
      if (a === 'stop' && unconfirmed()) return unconfirmed()
      const asks = powerAsks(S, `ct:${vmid}`, a, body)
      if (asks) return asks
      const h = byHa(S, vmid) ? haState(S, vmid) ?? {} : null
      const after = a === 'stop' || a === 'shutdown' ? 'stopped' : 'running'
      if (h && a !== 'reboot') {
        return started(task(a === 'start' ? 'hastart' : 'hastop', [`Requesting HA ${a} for CT ${vmid}`], () => {
          Object.assign(h, { request: a === 'start' ? 'started' : 'stopped', state: a === 'start' ? 'request_start' : 'request_stop' })
          later(S, 300, () => startTask(S, node, a === 'start' ? 'vzstart' : 'vzshutdown', vmid, [`${a} CT ${vmid}`], () => { h.state = a === 'start' ? 'started' : 'stopped'; set(S, vmid, { status: after }) }, { user: 'root@pam' }))
        }))
      }
      return started(task(`vz${a}`, [`${a} CT ${vmid}`], () => set(S, vmid, { status: after })))
    }
    if (rest === '/snapshots' && req.method === 'POST') {
      if (!SNAP_RE.test(body?.name ?? '') || body.name === 'current') return bad('name', 'a letter first, then letters, digits, - and _')
      if ('vmstate' in body) return bad('vmstate', 'Extra inputs are not permitted')
      if (c.template) return refuse('template')
      const cur = c.snapshots.find((s) => s.name === 'current')
      return started(task('vzsnapshot', [`snapshot '${body.name}' of CT ${vmid}`], () => {
        c.snapshots = [...c.snapshots.filter((s) => s !== cur), { name: body.name, description: body.description ?? '', snaptime: now(), ...(cur?.parent ? { parent: cur.parent } : {}) }, { ...cur, parent: body.name }]
        sync(S, vmid)
      }))
    }
    if ((m = /^\/snapshots\/([^/]+)(\/rollback)?$/.exec(rest))) {
      const snap = decodeURIComponent(m[1])
      const no = stateUnknown(S, vmid, 'snapshots', 'status')
      if (no) return no
      if (!c.snapshots.some((s) => s.name === snap && snap !== 'current')) return refuse('not_found', `Container ${vmid} has no snapshot ${snap}`, {}, 404)
      if (m[2] && req.method === 'POST') {
        if (unconfirmed()) return unconfirmed()
        if ('start' in body) return bad('start', 'Extra inputs are not permitted')
        // a running container is started again, so HA is asked too: `containers` is there only when that moves one, this one first
        if (running) {
          const itself = `The container runs: it is stopped, rolled back to ${snap} and started again`
          const asks = manages(world(S), `ct:${vmid}`) ? haAsks(S, (w) => { w.ha[`ct:${vmid}`].state = 'started' }, body) : undefined
          if (asks?.body.error === 'restart_required') return refuse('restart_required', `${itself}. ${asks.body.detail}`, { containers: [{ sid: `ct:${vmid}`, name: c.name }, ...asks.body.containers.filter((x) => x.sid !== `ct:${vmid}`)] })
          if (asks) return asks
          if (body.restart !== true) return refuse('restart_required', `${itself}. ${ACCEPT}`)
        }
        if (running) c.mark = Date.now()
        return started(task('vzrollback', [`rolling back CT ${vmid} to ${snap}`], () => { c.snapshots.find((s) => s.name === 'current').parent = snap; sync(S, vmid) }), { restarts: running })
      }
      if (!m[2] && req.method === 'DELETE') return started(task('vzdelsnapshot', [`delete snapshot ${snap}`], () => { c.snapshots = c.snapshots.filter((s) => s.name !== snap); sync(S, vmid) }))
    }
    if (rest === '/backup' && req.method === 'POST') {
      const no = body?.mode === 'stop' ? stateUnknown(S, vmid, 'status') : undefined
      if (no) return no
      if (body?.mode === 'stop' && running && unconfirmed()) return unconfirmed()
      return started(task('vzdump', [`INFO: starting new backup job: vzdump ${vmid} --storage ${body?.storage} --mode ${body?.mode}`, 'INFO: Finished Backup of CT'], null))
    }
    if (rest === '/migrate' && req.method === 'POST') {
      if (!NODES.includes(body?.target) || body.target === node) return bad('target', 'another node of the cluster')
      if ('online' in body) return bad('online', 'Extra inputs are not permitted')
      const check = moveCheck(S, vmid, body.target)
      if (check.blockers.length) return migrateBlocked(check.blockers)
      const no = unaccepted(S, vmid, check, body)
      if (no) return no
      if (check.ha) return relocate(S, vmid, body.target)
      return started(task('vzmigrate', [`starting migration of CT ${vmid} to node '${body.target}'`, 'migration finished successfully'], () => set(S, vmid, { node: body.target })))
    }
    if (rest === '/clone' && req.method === 'POST') {
      if (!LABEL_RE.test(body?.hostname ?? '')) return bad('hostname', 'one DNS label')
      const no = stateUnknown(S, vmid, 'status', ...(body.snapname ? ['snapshots'] : []))
      if (no) return no
      if (!c.template && !body.full) return refuse('full_required')
      if (running && !body.snapname) return refuse('snapshot_required')
      if (sessionResources(S, resources).some((r) => r.vmid === body.newid)) return refuse('id_taken', `ID ${body.newid} is in use`)
      if (body.storage && !body.full) return bad('storage', 'only with a full clone')
      return started(startTask(S, node, 'vzclone', vmid, [`clone CT ${vmid} to ${body.newid}`], () => add(S, body.newid, node, body.hostname, c)))
    }
    if (rest === '' && req.method === 'DELETE') {
      const held = stateUnknown(S, vmid, 'status')
      if (held) return held
      if (running) return refuse('wrong_state', 'The container is running')
      if (Number(c.config.protection)) return refuse('protected')
      const no = unconfirmed() ?? deleteAsks(S, `ct:${vmid}`, body)
      if (no) return no
      return started(task('vzdestroy', [`destroy CT ${vmid}`], () => { S.removed.add(vmid); delete S.cts[vmid] }))
    }
    if (rest === '/console' && req.method === 'POST') {
      if (!running) return refuse('wrong_state', `The container is ${c.status.status}`)
      sync(S, vmid)
      const t = ops01.ticket(S, node, vmid)
      return ok({ ...t, cmode: c.config.cmode ?? 'tty' })
    }
    return undefined
  }

  /** lxc.py may_move: the container itself when it runs, and those that go along. */
  function unaccepted(S, vmid, check, body) {
    const others = check.along.filter((x) => runs(S, x.sid))
    if (!check.restart || body?.restart === true) return null
    return restartRequired(S, [...(check.running ? [`ct:${vmid}`] : []), ...others.map((x) => x.sid)],
      `A running container cannot move live: ${check.ha ? 'The HA manager' : 'Proxmox'} shuts it down, moves it and starts it on the target${others.length ? `. HA moves along: ${others.map((x) => x.name).join(', ')}` : ''}`)
  }

  /** What a write of an HA resource makes of the resources (and, removed with `purge`, of the rules). */
  const resourceChange = (req, sid, body) => (w) => {
    if (req.method !== 'DELETE') { w.ha[sid] = { state: 'started', failback: true, ...w.ha[sid], ...(body?.state ? { state: body.state } : {}), ...(body?.failback == null ? {} : { failback: body.failback }) }; return }
    delete w.ha[sid]
    if (body?.purge) w.rules = w.rules.map((r) => ({ ...r, resources: listOf(r).filter((x) => x !== sid).join(',') })).filter((r) => r.resources)
  }

  function restore(S, node, body) {
    const id = Number(/(?:backup\/ct\/|vzdump-lxc-)(\d+)/.exec(body?.volid ?? '')?.[1])
    if (!id) return bad('volid', 'not a backup of a container')
    if (['start', 'unique', 'overwrite'].some((k) => k in body)) return bad('start', 'Extra inputs are not permitted')
    const src = clone(ctOf(S, id) ?? CONTAINERS[id]?.page.data ?? null)
    if (!src?.ct.managed) return notManaged(src?.ct.blocks ?? [], 'Overvisor does not restore this backup.')
    if (!storageOf(body.storage)) return bad('storage', 'no such storage')
    const there = sessionResources(S, resources).find((r) => r.vmid === body.vmid)
    if (there?.type === 'qemu') return refuse('id_is_vm', `ID ${body.vmid} is a VM`)
    const over = there ? ctOf(S, body.vmid) : null
    if (over) {
      if (body.vmid !== id) return refuse('other_guest')
      const no = stateUnknown(S, id, 'status')
      if (no) return no
      if (over.status.status !== 'stopped') return refuse('wrong_state', `The container is ${over.status.status}`)
      if (Number(over.config.protection)) return refuse('protected')
      if (body.confirm !== over.name) return refuse('confirm_mismatch', `Type the container's current name (${over.name}) to confirm`)
    }
    return started(startTask(S, node, 'vzrestore', body.vmid, [`restoring '${body.volid}' now..`], () => { if (!over) add(S, body.vmid, node, src.config.hostname, src) }))
  }

  /** The HA manager takes it: 200 and no task (lxc.py relocate); its own tasks come some time later, as root@pam. */
  function relocate(S, vmid, target) {
    const c = ctOf(S, vmid)
    const h = haState(S, vmid) ?? {}
    const running = c.status.status === 'running'
    const along = alongOf(S, `ct:${vmid}`, target).map((x) => x.sid)
    h.state = 'relocate'
    later(S, 300, () => startTask(S, c.node, 'vzmigrate', vmid, [`starting migration of CT ${vmid} to node '${target}'`], () => { Object.assign(h, { node: target, state: 'started' }); set(S, vmid, { node: target }) }, { user: 'root@pam' }))
    return ok({ requested_node: target, blocking: [], comigrated: along, restart: running })
  }

  /** The HA routes with a ct: id: as for vm: (mock-ops01.mjs), with the guard of a container that is not managed. */
  function ha(S, req, vmid, rest, body) {
    const c = ctOf(S, vmid)
    if (!c) return refuse('not_found', `No container ${vmid}`, {}, 404)
    if (!c.ct.managed) return notManaged(c.ct.blocks, `Overvisor does not change container ${vmid}.`)
    if (rest) {
      if (!byHa(S, vmid)) return refuse('ha_ignored', `HA ignores ct:${vmid}: move the container itself`)
      const held = stateUnknown(S, vmid, 'status', 'snapshots')
      if (held) return held
      const check = moveCheck(S, vmid, body?.node)
      if (check.blockers.length) return migrateBlocked(check.blockers)
      const no = unaccepted(S, vmid, check, body)
      if (no) return no
      return relocate(S, vmid, body.node)
    }
    const held = ['stopped', 'disabled'].includes(body?.state) ? stateUnknown(S, vmid, 'status') : undefined
    if (held) return held
    if (['stopped', 'disabled'].includes(body?.state) && c.status.status === 'running' && body.confirm !== c.name) return refuse('confirm_mismatch', `Type the container's current name (${c.name}) to confirm`)
    const asks = haAsks(S, resourceChange(req, `ct:${vmid}`, body), body)
    if (asks) return asks
    if (req.method === 'DELETE') return ok({ ok: true })
    const { confirm: _c, restart: _r, ...cfg } = body
    const all = ops01.st(S).haCfg
    all[`ct:${vmid}`] = { ...all[`ct:${vmid}`], ...cfg }
    return ok({ ok: true })
  }

  /** GET /__mock/ct */
  function hook(S, q) {
    if (q.has('refuse')) { S.ctRefuse = q.get('refuse'); return { refuse: S.ctRefuse } }
    const vmid = Number(q.get('vmid'))
    const c = ctOf(S, vmid)
    if (!c) return { ok: false }
    if (q.get('start') === '1') c.status.status = 'running'
    if (q.has('node')) { c.node = q.get('node'); if (haState(S, vmid)) S.ha[vmid].node = c.node }
    if (q.get('managed') === '0') Object.assign(c.ct, { managed: false, blocks: [{ code: 'feature', key: 'features', text: 'The feature fuse is on. Change it in Proxmox: Options, Features.', pending: false }] })
    if (q.has('disks')) for (const v of c.ct.volumes) if (v.kind === 'volume') v.storage = q.get('disks')
    if (q.has('cmode')) c.config.cmode = q.get('cmode')
    if (q.has('task')) {
      const [type, at] = [q.get('task'), now() - Number(q.get('ago') ?? 0)]
      c.task = { type, upid: `UPID:${c.node}:00001001:00003001:${at.toString(16).toUpperCase()}:${type}:${vmid}:${OPS_USER}:`, user: OPS_USER, starttime: at }
    }
    if (q.get('held') === '0') { delete c.task; delete c.mark }
    if (q.has('held')) c.held = q.get('held') === '0' ? [] : q.get('held').split(',')
    if (q.has('lock')) { if (q.get('lock') === '0') delete c.config.lock; else c.config.lock = q.get('lock') }
    lxc03.hook(c, q)
    if (q.has('protection')) c.config.protection = Number(q.get('protection'))
    if (q.has('stuck')) {
      c.ct.volumes.find((v) => v.key === 'rootfs').storage = q.get('stuck') === '1' ? 'local-lvm' : q.get('stuck')
      c.snapshots = [{ name: 'x', description: '', snaptime: now() }, ...c.snapshots]
    }
    if (q.get('snapshots') === '0') c.snapshots = c.snapshots.filter((s) => s.name === 'current')
    sync(S, vmid)
    return { ok: true, by: OPS_USER }
  }

  return { read, write, silent, planRow, vmMove, stateUnknown, alongUnknown, powerAsks, deleteAsks, alongOf, alongBlockers, dependents, hook, add }
}
