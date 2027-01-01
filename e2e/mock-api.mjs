#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// A stand-in for overvisor-api plus the app's nginx, for the VITE_ADAPTER=pve UI test (e2e/live.spec.js).
//   node e2e/mock-api.mjs <dist-dir> <port>
// Serves the built app (SPA fallback) and the fixed /api/v1 routes from the example data, in the API's
// {data, fetched_at, stale} envelope. Local only (127.0.0.1); it never talks to anything else.
// Test hooks: GET /__mock/mode?m=live|stale|unreachable|unauthorized changes every later answer;
// GET /__mock/calls lists the API requests seen. TIER-01: /__mock/held?fit=no (held guests do not fit).
// ACT-01: the write routes, /me and the task routes, with the API's checks (intent header, admin role, typed confirm,
// protection) and Proxmox-like tasks that run for a moment and then change the guest. State is per session so the
// write tests can run in parallel: GET /__mock/session?role=admin|viewer|admin-nowrites|none[&task_ms=][&fail=1]
// sets a `pmsession` cookie with fresh state; requests without the cookie share the "default" session.
// GET /__mock/writes lists the writes the session sent; N1-01: /__mock/balance?state=uneven swaps the Balance panel's state; PROV-02: /__mock/template903[?storage=] adds template 903; /__mock/rename?vmid=&name= renames a guest behind the UI's back.
// UI-04: /__mock/template903?node=node1 puts the template on node1; /__mock/ha-moving?vmid=&target=[&done=1] a migration.
// UI-05: /__mock/apt?case=broken adds a file error and a warning for an unlisted entry to every node's apt/repositories;
// ?case=bounds goes past every cap of the API (review F2); ?case=types adds deb/deb-src lines (Types column).
// OPS-01: HA-managed guests behave as Proxmox does: a power request gives an hastart/hastop task that ends
// OK at once, then HA's LRM runs the real qm* task as root@pam; VM 231 is rebalanced on start (qmigrate node3→node5,
// then qmstart on node5). /__mock/ha?vmid=&state=stopped|started puts an HA guest in that state first.
// VM-01: hardware, disks, cloud-init and pending routes (hardwareRoute); /__mock/touch?vmid= bumps a config's digest
// (someone else saved) so the UI's conflict path can be tested.
// PROV-01: e2e/mock-prov.mjs adds create, templates, deploy, jobs and saved SSH keys; created and cloned VMs join the
// session's resource list. The two templates' configs are in fixtures/synthetic (made up).
import { createServer } from 'node:http'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { extname, join, normalize, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createOps01 } from './mock-ops01.mjs'
import { createProv, synthConfig } from './mock-prov.mjs'
import { createAccess } from './mock-access.mjs'
import { createAtt01 } from './mock-att01.mjs'
import { createClu01 } from './mock-clu01.mjs'
import { createBal01 } from './mock-bal01.mjs'
import { createFw02 } from './mock-fw02.mjs'
import { createNet02 } from './mock-net02.mjs'
import { createSdn02 } from './mock-sdn02.mjs'
import { createLxc01 } from './mock-lxc01.mjs'
import { createLxc02 } from './mock-lxc02.mjs'
import { createLxc04 } from './mock-lxc04.mjs'
import { createMig02 } from './mock-mig02.mjs'
import { createImp01 } from './mock-imp01.mjs'
import { createPersonPve } from './mock-personpve.mjs'
import { setSite } from '../src/lib/site.js'

const root = fileURLToPath(new URL('..', import.meta.url))
const dist = resolve(process.argv[2] ?? join(root, 'dist-pve'))
const port = Number(process.argv[3] ?? 4174)

// GEN-01: the example deployment's policy, as GET /api/v1/site answers it (alerts and sign-in stay on the server).
const exampleSite = JSON.parse(readFileSync(join(root, 'deploy/examples/site.json'), 'utf8'))
const SITE = {
  name: exampleSite.name ?? 'overvisor', timezone: exampleSite.timezone, tags: exampleSite.tags, default_cluster: 'acme-lab',
  source_url: exampleSite.source_url.replace('{ref}', '0123456789abcdef0123456789abcdef01234567'),
}
setSite(SITE)

const F = (name) => {
  const p = join(root, 'fixtures/acme-lab', `${name}.json`)
  return existsSync(p) ? JSON.parse(readFileSync(p, 'utf8')) : null
}
// UI-02: erp1's made-up config (fixtures/ui-02-synthetic/README.md).
const UI02 = (name) => {
  const p = join(root, 'fixtures/ui-02-synthetic', `${name}.json`)
  return existsSync(p) ? JSON.parse(readFileSync(p, 'utf8')) : null
}
const capture = JSON.parse(readFileSync(join(root, 'fixtures/acme-lab/metrics.json'), 'utf8'))
const resources = F('cluster_resources')
const NODE_FIELDS = ['node', 'status', 'cpu', 'maxcpu', 'mem', 'maxmem', 'uptime']

const CHOICES = JSON.parse(readFileSync(join(root, 'fixtures/vm-01-synthetic/choices.json'), 'utf8'))
// Screenshots only (playwright.config.js): the clock is the example cluster's.
const CLOCK_OFFSET = Number(process.env.CLOCK_OFFSET_MS) || 0
if (CLOCK_OFFSET) { const now = Date.now.bind(Date); Date.now = () => now() + CLOCK_OFFSET }
const fetchedAt = () => Date.now() / 1000 - 3
const clone = (x) => JSON.parse(JSON.stringify(x))
const OPS_USER = 'overvisor-ops@pve!console'
const NOW0 = Math.floor(Date.now() / 1000)

const ME = {
  admin: { user: 'admin@acme.example', name: 'Acme Admin', roles: ['viewer', 'admin'], writes: true, groups_claim: 'present' },
  viewer: { user: 'guest@acme.example', name: 'Guest Viewer', roles: ['viewer'], writes: true, groups_claim: 'present' },
  'admin-nowrites': { user: 'admin@acme.example', name: 'Acme Admin', roles: ['viewer', 'admin'], writes: false, groups_claim: 'present', writes_reason: 'Writes not configured: the ops token is not installed' },
  none: { user: 'someone@acme.example', name: 'Someone', roles: [], writes: true, groups_claim: 'missing', no_role: 'The sign-in did not say which groups you are in.' },
}

/** One browser session's world: its mode, calls, guests (status, config, snapshots) and tasks. */
function newSession(role = 'admin', opts = {}) {
  const hex = (n, w = 8) => n.toString(16).toUpperCase().padStart(w, '0')
  const clusterTask = (node, type, id, user, start, dur, status) => ({
    upid: `UPID:${node}:${hex(4000 + start % 1000)}:${hex(9000)}:${hex(start)}:${type}:${id}:${user}:`, node, type, id, user,
    starttime: start, endtime: start + dur, status, log: [`starting ${type} ${id}`, status === 'OK' ? 'TASK OK' : `TASK ERROR: ${status}`],
  })
  return {
    mode: 'live', calls: [], role, taskMs: Number(opts.taskMs ?? 2500), fail: !!opts.fail, seq: 0, writes: [],
    guests: {}, removed: new Set(), extra: [], reserved: new Set(), jobs: new Map(), sshkeys: [], ha: {}, pending: [],
    tasks: [
      clusterTask('node2', 'vzdump', '', 'root@pam', NOW0 - 1800, 240, 'OK'),
      clusterTask('node5', 'qmstart', '210', 'root@pam', NOW0 - 600, 3, 'OK'),
    ],
  }
}
const sessions = new Map([['default', newSession('admin')]])
const sessionOf = (req) => {
  const id = /(?:^|;\s*)pmsession=([A-Za-z0-9]+)/.exec(req.headers.cookie ?? '')?.[1]
  return sessions.get(id) ?? sessions.get('default')
}

/** The session's view of a guest: status, config and snapshots, starting from the example data. */
function guestState(S, vmid) {
  if (!S.guests[vmid]) {
    const r = resources.find((x) => x.vmid === vmid) ?? S.extra.find((x) => x.vmid === vmid)
    if (!r) return null
    S.guests[vmid] = {
      node: r.node, status: r.status, name: r.name,
      config: clone(F(`vm${vmid}_config`) ?? synthConfig(vmid) ?? UI02(`vm${vmid}_config`) ?? { name: r.name, cores: r.maxcpu, memory: String(r.maxmem / 2 ** 20), tags: r.tags }),
      snapshots: clone(F(`vm${vmid}_snapshots`) ?? [{ name: 'current', description: 'You are here!', running: r.status === 'running' ? 1 : 0 }]),
    }
    S.guests[vmid].config.digest ??= '0123456789abcdef0123456789abcdef01234567'
  }
  return S.removed.has(vmid) ? null : S.guests[vmid]
}
const overlayResource = (S, r) => {
  if (r.vmid == null || !S.guests[r.vmid]) return r
  const g = S.guests[r.vmid]
  return { ...r, status: g.status, name: g.config.name ?? r.name, node: g.node, tags: g.config.tags ?? r.tags, uptime: g.status === 'running' ? r.uptime : 0, cpu: g.status === 'running' ? r.cpu : 0, ...(r.type === 'qemu' ? { template: Number(g.config.template ?? r.template ?? 0) ? 1 : 0 } : S.cts?.[r.vmid] ? { template: S.cts[r.vmid].template ? 1 : 0 } : {}) }
}
const sessionResources = (S, list = resources) => [...list, ...S.extra].filter((r) => !S.removed.has(r.vmid)).map((r) => overlayResource(S, r)).filter((r) => !S.oneNode || r.node === S.oneNode)

// UI-02: synthetic guest-agent answers (made up).
const AGENT = JSON.parse(readFileSync(join(root, 'fixtures/ui-02-synthetic/agent_interfaces.json'), 'utf8')).guests
const AGENT_AT = () => Math.floor(Date.now() / 1000) - 40 // "guest agent, 40 s ago"
const AGENT_REASONS = { 'No QEMU guest agent configured': 'not configured', 'QEMU guest agent is not running': 'not running' }
function agentOf(S, vmid) {
  const forced = S.agent?.[vmid]
  if (forced) return { interfaces: [], reason: forced, fetched_at: AGENT_AT() }
  const a = AGENT[String(vmid)]
  if (!a) return { interfaces: [], reason: 'not running', fetched_at: AGENT_AT() }
  if (a.error) return { interfaces: [], reason: AGENT_REASONS[a.error] ?? 'agent error', fetched_at: AGENT_AT() }
  const interfaces = []
  for (const i of a.result) {
    const addrs = (i['ip-addresses'] ?? []).map((x) => ({ address: x['ip-address'].split('%')[0], prefix: x.prefix ?? null, v: x['ip-address-type'] === 'ipv6' ? 6 : 4 }))
    if (i.name === 'lo' || /^loopback/i.test(i.name ?? '') || (addrs.length && addrs.every((x) => /^127\.|^::1$/.test(x.address)))) continue
    const mac = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i.test(i['hardware-address'] ?? '') && i['hardware-address'] !== '00:00:00:00:00:00' ? i['hardware-address'].toLowerCase() : null
    interfaces.push({ name: i.name ?? null, mac, ipv4: addrs.filter((x) => x.v === 4).map(({ address, prefix }) => ({ address, prefix })), ipv6: addrs.filter((x) => x.v === 6).map(({ address, prefix }) => ({ address, prefix })) })
  }
  return { interfaces, reason: null, fetched_at: AGENT_AT() }
}

function route(S, path, query) {
  let m
  const o1 = ops01.read(S, path, query)
  if (o1 !== undefined) return o1
  const ct = lxc04.read(S, path) ?? lxc02.read(S, path) ?? lxc01.read(path)
  if (ct) return ct
  if (path === '/cluster/resources') return sessionResources(S, resources)
  if (path === '/cluster/status') return clusterStatusOf(S)
  if (path === '/cluster/ha/status') return haStatusOf(S)
  if (path === '/cluster/ha/rules') return ops01.st(S).rules
  if (path === '/storage/config') return F('storage_cfg')
  if (path === '/nodes') {
    return resources.filter((r) => r.type === 'node' && (!S.oneNode || r.node === S.oneNode)).map((r) => Object.fromEntries(NODE_FIELDS.map((k) => [k, r[k]]))).sort((a, b) => a.node.localeCompare(b.node))
  }
  if (path === '/live') {
    const guests = Object.fromEntries(Object.entries(capture.guests).filter(([id]) => !S.removed.has(Number(id)) && !lxc02.silent(S, id, 'status')).map(([id, g]) => {
      const st = S.guests[id]
      return [id, st ? { ...g, status: { ...g.status, status: st.status, qmpstatus: st.status, uptime: st.status === 'running' ? g.status.uptime : 0 } } : g]
    }))
    return { source: 'mock', cluster_resources: sessionResources(S, capture.cluster_resources), guests, nodes: capture.nodes }
  }
  if ((m = /^\/nodes\/(node\d)\/storage$/.exec(path))) {
    const all = F(`storage_${m[1]}`) ?? []
    const content = query.get('content')
    return content ? all.filter((x) => String(x.content ?? '').split(',').includes(content)) : all
  }
  // VM-01 choice lists: hand-written (fixtures/vm-01-synthetic, written by hand) and the example network files.
  if ((m = /^\/nodes\/(node\d)\/storage\/([a-z][a-z0-9-]*)\/isos$/.exec(path))) return CHOICES.isos[m[2]] ?? [] // PROV-01 L2: the list for that storage (was the whole map), as api/tests/pvemock.py
  if ((m = /^\/nodes\/(node\d)\/capabilities\/(cpu|cpu-flags|machines)$/.exec(path))) return { cpu: CHOICES.cpu, 'cpu-flags': CHOICES.cpu_flags, machines: CHOICES.machines }[m[2]]
  if ((m = /^\/nodes\/(node\d)\/bridges$/.exec(path))) return (F(`network_${m[1]}`) ?? []).filter((x) => x.type === 'bridge' || x.type === 'OVSBridge').map((x) => ({ iface: x.iface, type: x.type, active: x.active, bridge_vlan_aware: x.bridge_vlan_aware, comments: x.comments }))
  if ((m = /^\/mappings\/(pci|usb)$/.exec(path))) {
    const list = CHOICES[`mapping_${m[1]}`]
    const node = query.get('node')
    return node ? list.map((x) => ({ ...x, checks: x.map.some((e) => e.includes(`node=${node},`)) ? [] : [{ severity: 'warning', message: `no device on ${node}` }] })) : list
  }
  // UI-02: the guest agent's addresses (fixtures/ui-02-synthetic/agent_interfaces.json), shaped as app/ips.py does.
  // /__mock/agent?vmid=&reason= makes one guest's agent answer with that reason in this session.
  if (path === '/ips') {
    const rows = sessionResources(S, resources).filter((r) => r.type === 'qemu' && r.status === 'running' && !r.template)
      .map((r) => ({ vmid: r.vmid, node: r.node, ...agentOf(S, r.vmid) })).concat(lxc01.ipRows().map((r) => (lxc02.silent(S, r.vmid, 'status') ? { ...r, interfaces: [], reason: 'timeout' } : r))).sort((a, b) => a.vmid - b.vmid)
    return { status: 200, body: { data: rows, fetched_at: AGENT_AT(), stale: false } }
  }
  if ((m = /^\/vms\/(node\d)\/(\d+)\/ips$/.exec(path))) {
    const vmid = Number(m[2])
    const r = sessionResources(S, resources).find((x) => x.vmid === vmid)
    if (!r || r.node !== m[1]) return { status: 404, body: { error: 'not_found', detail: 'no such guest' } }
    const data = r.template ? { interfaces: [], reason: 'template' } : r.status !== 'running' ? { interfaces: [], reason: 'VM not running' }
      : (({ fetched_at: _f, ...x }) => x)(agentOf(S, vmid))
    return { status: 200, body: { data, fetched_at: AGENT_AT(), stale: false } }
  }
  if ((m = /^\/vms\/(node\d)\/(\d+)\/pending$/.exec(path))) {
    const g = guestState(S, Number(m[2]))
    if (!g || g.node !== m[1]) return { status: 404, body: { error: 'not_found', detail: 'no such guest' } }
    return pendingRows(g)
  }
  if ((m = /^\/vms\/(node\d)\/(\d+)(\/rrd)?$/.exec(path))) {
    const vmid = Number(m[2])
    const r = resources.find((x) => x.vmid === vmid) ?? S.extra.find((x) => x.vmid === vmid)
    const g = guestState(S, vmid)
    if (!r || !g || g.node !== m[1]) return { status: 404, body: { error: 'not_found', detail: 'no such guest' } }
    if (m[3]) {
      const tf = query.get('timeframe') ?? 'hour'
      if (!['hour', 'day', 'week'].includes(tf)) return { status: 400, body: { error: 'bad_request' } }
      return tf === 'hour' ? (capture.guests[vmid]?.rrd_hour ?? F(`vm${vmid}_rrd_hour`) ?? []) : []
    }
    const st = capture.guests[vmid]?.status ?? F(`vm${vmid}_status`) ?? { status: r.status, name: r.name, vmid, maxmem: r.maxmem, cpus: r.maxcpu }
    return {
      // As the API (VM-01 review L1): no cloud-init password value, only whether one is set.
      config: (({ cipassword, ...rest }) => (cipassword ? { ...rest, cipassword_set: true } : rest))(g.config),
      status: { ...st, status: g.status, qmpstatus: g.status, name: g.config.name, uptime: g.status === 'running' ? st.uptime : 0 },
      snapshots: g.snapshots,
    }
  }
  return undefined
}

// ---- ACT-01 writes -------------------------------------------------------------------------------------------------

const POWER = { start: 'qmstart', shutdown: 'qmshutdown', reboot: 'qmreboot', stop: 'qmstop', reset: 'qmreset', suspend: 'qmsuspend', resume: 'qmresume' }
const AFTER = { start: 'running', shutdown: 'stopped', reboot: 'running', stop: 'stopped', reset: 'running', suspend: 'paused', resume: 'running' }
const SNAP_RE = /^[A-Za-z][A-Za-z0-9_-]{1,39}$/

function startTask(S, node, type, id, lines, effect, opts = {}) {
  const start = Math.floor(Date.now() / 1000)
  const pid = 0x1000 + ++S.seq
  const user = opts.user ?? OPS_USER
  const upid = `UPID:${node}:${pid.toString(16).toUpperCase().padStart(8, '0')}:00003001:${start.toString(16).toUpperCase()}:${type}:${id}:${user}:`
  const t = { upid, node, type, id: String(id), user, starttime: start, began: Date.now(), dur: opts.dur ?? S.taskMs, lines, effect, done: false, by: user === OPS_USER ? (ME[S.role]?.user ?? null) : null }
  S.tasks.push(t)
  return t
}

// ---- OPS-01: HA-managed guests ---------------------------------------------------------------------------------------
const HA_SERVICES = () => (F('ha_status') ?? []).filter((h) => h.type === 'service')
const haManaged = (vmid) => HA_SERVICES().some((h) => h.sid === `vm:${vmid}`)
// crs ha=dynamic,ha-rebalance-on-start=1: VM 231 goes to node5 before starting.
const REBALANCE = { 231: 'node5' }
// PWR-01: with S.oneNode the example cluster is that node alone, in no cluster: cluster/status is its one row, as Proxmox
// 9.3.1 answers on a standalone node, and the HA status keeps the quorum and fencing rows.
const clusterStatusOf = (S) => (S.oneNode
  ? F('cluster_status').filter((e) => e.type === 'node' && e.name === S.oneNode).map((e) => ({ ...e, nodeid: 0, local: 1 }))
  : F('cluster_status'))
function haStatusOf(S) {
  const all = F('ha_status') ?? []
  const rows = S.oneNode ? all.map((h) => (['quorum', 'fencing'].includes(h.type) ? { ...h, node: S.oneNode } : h)).filter((h) => h.node === S.oneNode) : all
  return rows.map((h) => {
    const vmid = h.type === 'service' ? Number(h.sid.split(':')[1]) : null
    const o = vmid != null ? S.ha[vmid] : null
    return o ? { ...h, state: o.state, crm_state: o.state, node: o.node, request_state: o.request, status: `${h.sid} (${o.node}, ${o.state})` } : h
  })
}
function haOf(S, vmid) {
  const h = HA_SERVICES().find((x) => x.sid === `vm:${vmid}`)
  S.ha[vmid] ??= { state: h.state, node: h.node, request: h.request_state }
  return S.ha[vmid]
}
const later = (S, ms, fn) => S.pending.push({ at: Date.now() + ms, fn })
/** Proxmox's answer to a power request for an HA guest, and what HA's LRM does after it. */
function haPower(S, node, vmid, g, action) {
  const ha = haOf(S, vmid)
  const lrm = (n, type, lines, effect) => startTask(S, n, type, vmid, lines, effect, { user: 'root@pam' })
  if (action === 'start') {
    const to = REBALANCE[vmid] && REBALANCE[vmid] !== node ? REBALANCE[vmid] : null
    const t = startTask(S, node, 'hastart', vmid, [`Requesting HA start for VM ${vmid}`], () => {
      Object.assign(ha, { request: 'started', state: to ? 'request_start' : 'started' })
      later(S, 400, () => {
        const qmstart = (n) => lrm(n, 'qmstart', [`start VM ${vmid}: UPID`, 'TASK OK'], () => { g.status = 'running'; applyPending(g) })
        if (!to) return qmstart(node)
        ha.state = 'migrate'
        lrm(node, 'qmigrate', [`starting migration of VM ${vmid} to node '${to}'`, 'migration finished successfully'], () => {
          g.node = to
          Object.assign(ha, { node: to, state: 'started' })
          later(S, 300, () => qmstart(to))
        })
      })
    }, { dur: 250 })
    return t
  }
  // shutdown and stop: HA records "stopped", the LRM shuts the guest down (HA's stop is a shutdown with a timeout)
  return startTask(S, node, 'hastop', vmid, [`Requesting HA stop for VM ${vmid}`], () => {
    Object.assign(ha, { request: 'stopped', state: 'request_stop' })
    later(S, 400, () => lrm(node, 'qmshutdown', [`shutdown VM ${vmid}: UPID`, 'TASK OK'], () => { g.status = 'stopped'; ha.state = 'stopped'; applyPending(g) }))
  }, { dur: 250 })
}

/** Finish tasks whose time is up (applying their effect once); a stopped task ends with "unexpected status". */
function settle(S) {
  for (const p of S.pending.filter((x) => x.at <= Date.now())) {
    S.pending.splice(S.pending.indexOf(p), 1)
    p.fn()
  }
  for (const t of S.tasks) {
    if (t.done || t.endtime) continue
    if (t.stopped || Date.now() - t.began >= t.dur) {
      t.done = true
      t.endtime = Math.floor(Date.now() / 1000)
      t.status = t.stopped ? 'unexpected status' : t.exit ? t.exit : S.fail ? `VM ${t.id} qmp command failed` : 'OK'
      const warned = t.status.startsWith('WARNINGS')
      if (t.status === 'OK' || warned) t.effect?.()
      t.log = [...t.lines, t.status === 'OK' ? 'TASK OK' : warned ? `TASK ${t.status}` : `TASK ERROR: ${t.status}`]
    }
  }
}
function logOf(t) {
  if (t.log) return t.log
  // Lines appear over the first few seconds (or the task's length if shorter), so a long task shows its progress.
  const frac = Math.min(1, (Date.now() - t.began) / Math.min(t.dur, 4000))
  return t.lines.slice(0, Math.max(1, Math.ceil(t.lines.length * frac)))
}

function writeRoute(S, req, path, query, body) {
  let m
  const me = ME[S.role]
  const write = req.method !== 'GET'
  const isTaskRead = req.method === 'GET' && /^\/tasks/.test(path)
  if (path === '/me') return { status: 200, body: me }
  if (!me.roles.length) return { status: 403, body: { error: 'forbidden', detail: 'Needs overvisor-users' } }
  if (isTaskRead) return taskRoute(S, req, path, query)
  if (write && req.headers['x-overvisor-intent'] !== '1') return { status: 403, body: { error: 'csrf', detail: 'Missing X-Overvisor-Intent header' } }
  if (!me.roles.includes('admin')) return { status: 403, body: { error: 'forbidden', detail: 'Needs overvisor-admins' } }
  if (!me.writes) return { status: 503, body: { error: 'writes_not_configured', detail: 'Writes not configured: the ops token is not installed' } }
  if (write) S.writes.push({ method: req.method, path, body })
  if (req.method === 'DELETE' && (m = /^\/tasks\/(node\d)\/(.+)$/.exec(path))) {
    const t = S.tasks.find((x) => x.upid === decodeURIComponent(m[2]))
    if (!t) return { status: 404, body: { error: 'not_found', detail: 'no such task' } }
    if (t.user !== OPS_USER) return { status: 403, body: { error: 'forbidden', detail: 'Only tasks that overvisor started can be stopped here' } }
    t.stopped = true
    return { status: 200, body: { ok: true } }
  }
  const made = lxc04.write(S, req, path, body)
  if (made) return made
  const ct = lxc02.write(S, req, path, query, body)
  if (ct) return ct
  const o1 = ops01.write(S, req, path, query, body)
  if (o1) return o1
  if (!(m = /^\/vms\/(node\d)\/(\d+)(\/.*)?$/.exec(path))) return undefined
  const [node, vmid, rest = ''] = [m[1], Number(m[2]), m[3]]
  const g = guestState(S, vmid)
  if (!g) return { status: 404, body: { error: 'not_found', detail: `No VM ${vmid} in the cluster` } }
  if (g.node !== node) return { status: 409, body: { error: 'moved', detail: `VM ${vmid} moved to ${g.node}`, node: g.node } }
  const name = g.config.name
  const confirm = (c) => (c === name ? null : { status: 409, body: { error: 'confirm_mismatch', detail: `Type the VM's current name (${name}) to confirm` } })
  const started = (t) => ({ status: 202, body: { upid: t.upid, node } })

  if (rest === '/power' && req.method === 'POST') {
    const a = body?.action
    if (!POWER[a]) return { status: 400, body: { error: 'bad_request', detail: [{ field: 'action', msg: 'Input should be start, shutdown, reboot, stop, reset, suspend or resume' }] } }
    if (a === 'stop' || a === 'reset') { const bad = confirm(body.confirm); if (bad) return bad }
    const asks = lxc02.powerAsks(S, `vm:${vmid}`, a, body)
    if (asks) return asks
    if (haManaged(vmid) && ['start', 'shutdown', 'stop'].includes(a)) return started(haPower(S, node, vmid, g, a))
    return started(startTask(S, node, POWER[a], vmid, [`${a} VM ${vmid}`, 'waiting for the guest', 'done'], () => { g.status = AFTER[a]; if (['start', 'reboot', 'stop', 'shutdown'].includes(a)) applyPending(g) }))
  }
  if (rest === '/snapshots' && req.method === 'POST') {
    if (!SNAP_RE.test(body?.name ?? '') || body.name === 'current') return { status: 400, body: { error: 'bad_request', detail: [{ field: 'name', msg: 'a letter first, then letters, digits, - and _' }] } }
    if (g.snapshots.some((x) => x.name === body.name)) return { status: 502, body: { error: 'pve_refused', upstream_status: 500, detail: `snapshot name '${body.name}' already used` } }
    const parent = g.snapshots.find((x) => x.name === 'current')?.parent
    return started(startTask(S, node, 'qmsnapshot', vmid, ['saving VM state', 'snapshotting drive-scsi0 (25%)', 'snapshotting drive-scsi0 (100%)'], () => {
      g.snapshots = g.snapshots.filter((x) => x.name !== 'current')
      g.snapshots.push({ name: body.name, description: body.description ?? '', snaptime: Math.floor(Date.now() / 1000), vmstate: body.vmstate ? 1 : 0, parent })
      g.snapshots.push({ name: 'current', description: 'You are here!', parent: body.name, running: g.status === 'running' ? 1 : 0 })
    }))
  }
  if ((m = /^\/snapshots\/([^/]+)(\/rollback)?$/.exec(rest))) {
    const snap = decodeURIComponent(m[1])
    if (!g.snapshots.some((x) => x.name === snap && x.name !== 'current')) return { status: 404, body: { error: 'not_found', detail: `No snapshot ${snap}` } }
    if (m[2] && req.method === 'POST') {
      const bad = confirm(body?.confirm)
      if (bad) return bad
      const asks = body.start ? lxc02.powerAsks(S, `vm:${vmid}`, 'start', body) : undefined // as Start does (fourth fix round, 2)
      if (asks) return asks
      return started(startTask(S, node, 'qmrollback', vmid, [`rolling back to ${snap}`, 'done'], () => {
        const cur = g.snapshots.find((x) => x.name === 'current')
        if (cur) cur.parent = snap
        if (body.start) g.status = 'running'
      }))
    }
    if (!m[2] && req.method === 'DELETE') {
      return started(startTask(S, node, 'qmdelsnapshot', vmid, [`deleting snapshot ${snap}`], () => { g.snapshots = g.snapshots.filter((x) => x.name !== snap) }))
    }
  }
  if (rest === '/backup' && req.method === 'POST') {
    if (body?.mode === 'stop' && g.status === 'running') { const bad = confirm(body.confirm); if (bad) return bad }
    return started(startTask(S, node, 'vzdump', vmid, [`INFO: starting new backup job: vzdump ${vmid} --storage ${body?.storage} --mode ${body?.mode}`, 'INFO: status: 20% (2.0 GiB of 10.0 GiB)', 'INFO: status: 60% (6.0 GiB of 10.0 GiB)', 'INFO: status: 100% (10.0 GiB of 10.0 GiB)', 'INFO: Finished Backup of VM'], null))
  }
  if (rest === '/migrate' && req.method === 'GET') {
    const target = query.get('target')
    const local = g.config.hostpci0 ? ['hostpci0'] : []
    const along = lxc02.alongOf(S, `vm:${vmid}`, target)
    const held = lxc02.alongUnknown(S, along)
    if (held) return held
    const blockers = target ? [...(local.length ? [`Local devices bind it to this node: ${local.join(', ')}`] : []), ...lxc02.alongBlockers(S, along, target)] : undefined
    return { status: 200, body: { data: { running: g.status === 'running', allowed_nodes: ['node1', 'node2', 'node3', 'node4', 'node5'].filter((n) => n !== node), not_allowed_nodes: {}, local_disks: [], local_resources: local, mapped_not_live: [], dependent_ha_resources: lxc02.dependents(S, `vm:${vmid}`), along, ...(target ? { blockers } : {}) } } }
  }
  if (rest === '/migrate' && req.method === 'POST') {
    if (g.config.hostpci0) return { status: 409, body: { error: 'migrate_blocked', detail: 'Local devices bind it to this node: hostpci0', blockers: ['Local devices bind it to this node: hostpci0'] } }
    const { refused } = lxc02.vmMove(S, `vm:${vmid}`, body?.target, body)
    if (refused) return refused
    return started(startTask(S, node, 'qmigrate', vmid, [`starting migration of VM ${vmid} to node '${body?.target}'`, 'migration status: active (transferred 1.0 GiB of 4.0 GiB), 25%', 'migration status: active (transferred 3.0 GiB of 4.0 GiB), 75%', 'migration finished successfully'], () => { g.node = body.target }))
  }
  if (rest === '/options' && req.method === 'PUT') {
    if (body?.digest && body.digest !== g.config.digest) return { status: 502, body: { error: 'pve_refused', upstream_status: 500, detail: 'detected modified configuration - file changed by other user? Try again.' } }
    for (const [k, v] of Object.entries(body ?? {})) {
      if (k === 'digest') continue
      if (k === 'tags') { if (v.length) g.config.tags = v.join(';'); else delete g.config.tags }
      else if (k === 'startup') { if (v) g.config.startup = Object.entries(v).map(([a, b]) => `${a}=${b}`).join(','); else delete g.config.startup }
      else if (typeof v === 'boolean') g.config[k] = v ? 1 : 0
      else if (k === 'description' && v === '') delete g.config.description
      else g.config[k] = v
    }
    g.config.digest = (Number.parseInt(g.config.digest.slice(0, 8), 16) + 1).toString(16).padStart(8, '0') + g.config.digest.slice(8)
    return { status: 200, body: { ok: true } }
  }
  const vm01 = hardwareRoute(S, req, g, node, vmid, rest, body, confirm, started)
  if (vm01) return vm01
  if (rest === '' && req.method === 'DELETE') {
    if (Number(g.config.protection)) return { status: 409, body: { error: 'protected', detail: 'Protection is on: turn it off in Options first' } }
    const bad = confirm(body?.confirm) ?? lxc02.deleteAsks(S, `vm:${vmid}`, body)
    if (bad) return bad
    return started(startTask(S, node, 'qmdestroy', vmid, [`destroying VM ${vmid}`], () => { S.removed.add(vmid) }))
  }
  return undefined
}

// ---- VM-01 hardware ----------------------------------------------------------------------------------------------
// Like Proxmox: while the VM runs, a change that cannot be hot-plugged waits in `pending` (GET config shows the
// pending value, GET pending shows old → new) and applies at the next start or reboot. Raw host devices are refused.

const HOT = /^(net\d+|scsi\d+|virtio\d+|sata\d+|ide\d+|unused\d+|description|name|tags|onboot|protection|startup|ci\w+|sshkeys|ipconfig\d+|nameserver|searchdomain|tablet|agent)$/
const bump = (g) => { g.config.digest = (Number.parseInt(g.config.digest.slice(0, 8), 16) + 1).toString(16).padStart(8, '0') + g.config.digest.slice(8) }
const propsOf = (v, first) => Object.fromEntries(String(v ?? '').split(',').filter(Boolean).map((p) => (p.includes('=') ? p.split(/=(.*)/s).slice(0, 2) : [first, p])))
const isRaw = (k, v) => /^(hostpci|usb)\d+$/.test(k) && v != null && !propsOf(v, 'host').mapping && propsOf(v, 'host').host && propsOf(v, 'host').host !== 'spice'

function pendingRows(g) {
  g.pending ??= {}
  g.base ??= {}
  const keys = [...new Set([...Object.keys(g.config), ...Object.keys(g.pending)])].filter((k) => k !== 'digest').sort()
  return keys.map((k) => {
    if (/^cipassword$/.test(k)) return { key: k, set: k in g.config || k in g.base, ...(k in g.pending ? { pending_set: true } : {}) }
    if (!(k in g.pending)) return { key: k, value: g.config[k] }
    const p = g.pending[k]
    return p === null ? { key: k, value: g.base[k], delete: 1 } : { key: k, ...(g.base[k] != null ? { value: g.base[k] } : {}), pending: p }
  })
}

/** The structured value the UI sends → a Proxmox property string (enough of the API's builders for the tests). */
function toProp(k, v, cur) {
  if (v == null || typeof v !== 'object' || Array.isArray(v)) return Array.isArray(v) ? (k === 'hotplug' ? (v.length ? v.join(',') : '0') : v.join(k === 'nameserver' || k === 'searchdomain' ? ' ' : '\n')) : typeof v === 'boolean' ? (v ? 1 : 0) : v
  const p = { ...v }
  if (/^net\d+$/.test(k)) {
    const mac = p.macaddr ?? propsOf(cur, 'model')[propsOf(cur, 'model').model] ?? Object.entries(propsOf(cur, 'x')).find(([a]) => ['virtio', 'e1000', 'e1000e', 'rtl8139', 'vmxnet3'].includes(a))?.[1] ?? 'BC:24:11:00:00:01'
    delete p.model; delete p.macaddr
    return [`${v.model}=${mac}`, ...Object.entries(p).map(([a, b]) => `${a}=${typeof b === 'boolean' ? (b ? 1 : 0) : b}`)].join(',')
  }
  if (p.media === 'disk') {
    const c = propsOf(cur, 'file')
    delete p.media
    for (const [a, b] of Object.entries(p)) { if (b === null) delete c[a]; else c[a] = typeof b === 'boolean' ? (b ? 1 : 0) : b }
    return Object.entries(c).map(([a, b]) => (a === 'file' ? b : `${a}=${b}`)).join(',')
  }
  if (p.media === 'cdrom') return `${p.iso ?? 'none'},media=cdrom`
  if (p.media === 'cloudinit') return `${p.storage}:vm-0-cloudinit,media=cdrom`
  if (k === 'cpu') return [p.type ?? 'kvm64', ...(p.flags?.length ? [`flags=${p.flags.join(';')}`] : [])].join(',')
  if (k === 'boot') return `order=${p.order.join(';')}`
  return Object.entries(p).map(([a, b]) => `${a}=${typeof b === 'boolean' ? (b ? 1 : 0) : Array.isArray(b) ? b.join(';') : b}`).join(',')
}

function setKey(g, k, value) {
  g.pending ??= {}
  g.base ??= {}
  const hot = g.status !== 'running' || HOT.test(k)
  if (hot) {
    if (value === null) delete g.config[k]; else g.config[k] = value
    return
  }
  if (!(k in g.pending)) g.base[k] = g.config[k]
  if (value !== null && String(value) === String(g.base[k])) { delete g.pending[k]; delete g.base[k] } else g.pending[k] = value
  if (value === null) delete g.config[k]; else g.config[k] = value
}

function applyPending(g) {
  g.pending = {}
  g.base = {}
}

function hardwareRoute(S, req, g, node, vmid, rest, body, confirm, started) {
  let m
  const conflict = { status: 409, body: { error: 'conflict', detail: 'The configuration changed since you loaded it (someone else saved). Reload, check and try again.' } }
  if (rest === '/hardware' && req.method === 'PUT') {
    if (Number(g.config.template)) return { status: 409, body: { error: 'template', detail: 'Templates are read-only here' } }
    if (!body?.digest || !/^[0-9a-f]{40}$/.test(body.digest)) return { status: 400, body: { error: 'bad_request', detail: [{ field: 'digest', msg: 'required' }] } }
    if (body.digest !== g.config.digest) return { ...conflict, body: { ...conflict.body, digest: g.config.digest } }
    for (const k of [...Object.keys(body.changes ?? {}), ...(body.delete ?? [])]) {
      if (k in g.config && isRaw(k, g.config[k])) return { status: 409, body: { error: 'raw_device', detail: `${k} is a raw host device (${propsOf(g.config[k], 'host').host}): only root@pam can change or remove raw device IDs.` } }
    }
    const added = []
    for (const d of body.add_disks ?? []) {
      let i = 0
      while (`${d.bus}${i}` in g.config) i++
      const key = `${d.bus}${i}`
      const n = Object.keys(g.config).filter((x) => /^(scsi|virtio|sata|ide|unused)\d+$/.test(x)).length + 1
      g.config[key] = [`${d.storage}:vm-${vmid}-disk-${n}`, ...(d.discard ? [`discard=${d.discard}`] : []), ...(d.iothread ? ['iothread=1'] : []), ...(d.ssd ? ['ssd=1'] : []), `size=${d.size_gb}G`].join(',')
      added.push(key)
    }
    for (const [k, v] of Object.entries(body.changes ?? {})) {
      if (k === 'cipassword') { g.config.cipassword = '**********'; continue }
      setKey(g, k, toProp(k, v, g.config[k]))
    }
    for (const k of body.delete ?? []) {
      if (/^(scsi|virtio|sata|ide)\d+$/.test(k) && !/media=cdrom/.test(g.config[k] ?? '')) {
        let i = 0
        while (`unused${i}` in g.config) i++
        g.config[`unused${i}`] = String(g.config[k]).split(',')[0]
      }
      setKey(g, k, null)
    }
    bump(g)
    if (added.length) return started(startTask(S, node, 'qmconfig', vmid, [`update VM ${vmid}: ${added.map((a) => `-${a}`).join(' ')}`, ...added.map((a) => `${g.config[a].split(',')[0]}: allocated`)], null))
    return { status: 200, body: { ok: true, added } }
  }
  if ((m = /^\/disks\/([a-z]+\d+|efidisk0|tpmstate0)(\/resize|\/move|\/detach)?$/.exec(rest))) {
    const k = m[1]
    if (!(k in g.config)) return { status: 404, body: { error: 'not_found', detail: `No ${k} on VM ${vmid}` } }
    if (m[2] === '/resize' && req.method === 'PUT') {
      const gb = Number(body?.grow_gb)
      if (!Number.isInteger(gb) || gb < 1) return { status: 400, body: { error: 'bad_request', detail: [{ field: 'grow_gb', msg: 'a whole number from 1' }] } }
      return started(startTask(S, node, 'resize', vmid, [`resizing ${k} by +${gb}G`, 'done'], () => {
        const p = propsOf(g.config[k], 'file')
        const now = Number.parseFloat(p.size ?? '0') * ({ T: 1024, G: 1, M: 1 / 1024 }[String(p.size).slice(-1)] ?? 1)
        g.config[k] = String(g.config[k]).replace(/size=[^,]+/, `size=${Math.round(now + gb)}G`)
        bump(g)
      }))
    }
    if (m[2] === '/move' && req.method === 'POST') {
      return started(startTask(S, node, 'qmmove', vmid, [`moving ${k} to ${body?.storage}`, 'transferred 50%', 'transferred 100%'], () => {
        const src = String(g.config[k]).split(',')[0]
        g.config[k] = String(g.config[k]).replace(/^[^:]+:/, `${body.storage}:`)
        if (!body.delete_source) { let i = 0; while (`unused${i}` in g.config) i++; g.config[`unused${i}`] = src }
        bump(g)
      }))
    }
    if (m[2] === '/detach' && req.method === 'POST') {
      let i = 0
      while (`unused${i}` in g.config) i++
      g.config[`unused${i}`] = String(g.config[k]).split(',')[0]
      delete g.config[k]
      bump(g)
      return { status: 200, body: { ok: true } }
    }
    if (!m[2] && req.method === 'DELETE') {
      if (!/^unused\d+$/.test(k)) return { status: 409, body: { error: 'not_unused', detail: 'Detach it first' } }
      const bad = confirm(body?.confirm)
      if (bad) return bad
      delete g.config[k]
      bump(g)
      return { status: 200, body: { ok: true } }
    }
  }
  if (rest === '/cloudinit/regenerate' && req.method === 'POST') return { status: 200, body: { ok: true } }
  if (rest === '/pending/revert' && req.method === 'POST') {
    g.pending ??= {}
    const keys = body?.keys ?? []
    const bad = keys.filter((k) => !(k in g.pending))
    if (!keys.length || bad.length) return { status: 409, body: { error: 'not_pending', detail: `Not pending: ${bad.join(', ') || 'none given'}` } }
    for (const k of keys) {
      if (g.base[k] == null) delete g.config[k]; else g.config[k] = g.base[k]
      delete g.pending[k]; delete g.base[k]
    }
    bump(g)
    return { status: 200, body: { ok: true } }
  }
  return undefined
}

function taskRoute(S, req, path, query) {
  let m
  const row = (t) => ({ upid: t.upid, node: t.node, type: t.type, id: t.id, user: t.user, starttime: t.starttime, ...(t.endtime ? { endtime: t.endtime, status: t.status } : {}), overvisor: t.user === OPS_USER, ...(t.user === OPS_USER ? { by: t.by } : {}) })
  if (path === '/tasks') {
    const since = Number(query.get('since') ?? 0)
    const list = S.tasks.filter((t) => t.starttime >= since).sort((a, b) => (b.user === OPS_USER) - (a.user === OPS_USER) || b.starttime - a.starttime)
    return { status: 200, body: { data: list.map(row), fetched_at: fetchedAt(), stale: false } }
  }
  if ((m = /^\/tasks\/(node\d)\/([^/]+)(\/log)?$/.exec(path))) {
    const t = [...S.tasks, ...lxc01.tasks].find((x) => x.upid === decodeURIComponent(m[2]))
    if (!t) return { status: 404, body: { error: 'not_found', detail: 'no such task' } }
    if (m[3]) {
      const start = Number(query.get('start') ?? 0)
      return { status: 200, body: { data: logOf(t).map((text, i) => ({ n: i + 1, t: text })).filter((l) => l.n > start) } }
    }
    return { status: 200, body: { data: { ...row(t), status: t.endtime ? 'stopped' : 'running', ...(t.endtime ? { exitstatus: t.status } : {}) } } }
  }
  return undefined
}

const provRoute = createProv({ ME, OPS_USER, F, resources, startTask, settle, guestState: (S, v) => guestState(S, v), sessionResources, CHOICES, haRules: (S) => ops01.st(S).rules })

// FW-01: the firewall routes of both clusters, as the API answers them (fixtures/clu-01-synthetic/firewall-*.json, written by
// scripts/fixtures/firewall.py). Phases 2 to 4: acme-lab's answers, what its rules may name, and every write come from e2e/mock-fw02.mjs, mock-fw03.mjs and mock-fw04.mjs.
const FIREWALL = Object.fromEntries(['acme-lab', 'lab2', 'shared'].map((c) => [c, JSON.parse(readFileSync(join(root, `fixtures/clu-01-synthetic/firewall-${c}.json`), 'utf8'))]))
const CONTAINERS = JSON.parse(readFileSync(join(root, 'fixtures/lxc-01-synthetic/containers-acme-lab.json'), 'utf8'))
const fw02 = createFw02({ labs: { acme: FIREWALL['acme-lab'], shared: FIREWALL.shared }, ME, guestOf: (S, vmid) => guestState(S, vmid), containers: CONTAINERS })
const refusedRead = (S) => (!ME[S.role].roles.length ? { status: 403, body: { error: 'forbidden', detail: 'Needs overvisor-users' } }
  : S.mode === 'unreachable' ? { status: 503, body: { error: 'cluster_unreachable' } }
  : S.mode === 'unauthorized' ? { status: 502, body: { error: 'pve_unauthorized', upstream_status: 401 } } : null)
function firewallRoute(S, url) {
  const m = /^\/api\/v1\/(?:clusters\/(acme-lab|lab2)\/)?(?:(firewall)|(firewall\/guests)|(firewall\/objects)|(firewall\/choices)|(firewall\/doors)|(firewall\/watch)|vms\/([a-z0-9-]+)\/(\d+)\/firewall(\/choices)?)$/.exec(url.pathname)
  if (!m || (m[1] === 'lab2' && S.clusters === 'one')) return null  // clu01 answers that there is no such cluster
  const lab = FIREWALL[m[1] ?? 'acme-lab']
  const no = refusedRead(S)
  if (no) return no
  const home = m[1] !== 'lab2'
  const [, , all, guests, objects, choices, doors, watch, node, vmid, ofGuest] = m
  const there = vmid && lab.guests.guests.some((g) => g.vmid === Number(vmid) && g.node === node)
  if (objects && home && fw02.fails(S) === 'objects') return { status: 502, body: { error: 'pve_error', upstream_status: 595 } }
  const data = all ? (home ? fw02.firewall(S) : lab.firewall) : guests ? (home ? fw02.guests(S) : lab.guests) : objects ? (home ? fw02.objects(S) : lab.objects)
    : doors ? (home ? fw02.doors(S) : lab.doors) : watch ? (home ? fw02.watch(S) : { watch: null })
    : choices ? (home ? fw02.clusterChoices(S) : null) : !there ? null : ofGuest ? (home ? fw02.choices(S, Number(vmid)) : null) : home ? fw02.detail(S, node, Number(vmid)) : lab.vms[vmid]
  if (!data) return { status: 404, body: { error: 'not_found', detail: 'no such guest' } }
  return { status: 200, body: { data, fetched_at: fetchedAt(), stale: S.mode === 'stale' } }
}

// NET-01: the route of both clusters, as the API answers it. /__mock/network?case=<name> gives lab2 one of the cases in network-cases.json, which
// api/tests/test_net01_ui_cases.py records from the route itself; without a name it is the usual answer again.
const [NET_ACME, NET_LAB2, NET_CASES] = ['acme-lab', 'lab2', 'cases'].map((c) => JSON.parse(readFileSync(join(root, `fixtures/clu-01-synthetic/network-${c}.json`), 'utf8')))
// Phase 2, acme-lab's `edit`, its changes and the watch: e2e/mock-net02.mjs, /__mock/network02.
const net02 = createNet02({ acme: NET_ACME, ME })
function networkRoute(S, url) {
  const m = /^\/api\/v1\/(?:clusters\/(acme-lab|lab2)\/)?network$/.exec(url.pathname)
  if (!m || (m[1] === 'lab2' && S.clusters === 'one')) return null
  const data = m[1] === 'lab2' ? NET_CASES[S.netCase] ?? NET_LAB2 : net02.read(S)
  return refusedRead(S) ?? { status: 200, body: { data, fetched_at: fetchedAt(), stale: S.mode === 'stale' } }
}

// SDN-01: its two routes, in the same way: /__mock/sdn?case=<name> gives lab2 one of the cases in sdn-cases.json (api/tests/test_sdn01_ui_cases.py). A node
// without a dry run is offline: Proxmox then answers 595, and the API 502.
const [SDN_ACME, SDN_LAB2, SDN_CASES] = ['acme-lab', 'lab2', 'cases'].map((c) => JSON.parse(readFileSync(join(root, `fixtures/clu-01-synthetic/sdn-${c}.json`), 'utf8')))
const SDN_NODES = { 'acme-lab': ['node1', 'node2', 'node3', 'node4', 'node5'], lab2: ['lab-a', 'lab-b'] }
// Phase 2, acme-lab's `edit`, its changes and the apply: e2e/mock-sdn02.mjs, /__mock/sdn02.
const sdn02 = createSdn02({ acme: SDN_ACME, ME, net: net02.shared })
function sdnRoute(S, url) {
  const m = /^\/api\/v1\/(?:clusters\/(acme-lab|lab2)\/)?network\/sdn(?:\/dry-run\/([^/]+))?$/.exec(url.pathname)
  if (!m || (m[1] === 'lab2' && S.clusters === 'one')) return null
  const lab = m[1] === 'lab2' ? SDN_CASES[S.sdnCase] ?? SDN_LAB2 : SDN_ACME
  const no = refusedRead(S)
  if (no) return no
  if (m[2] && !SDN_NODES[m[1] ?? 'acme-lab'].includes(decodeURIComponent(m[2]))) return { status: 400, body: { error: 'bad_request', detail: 'unknown node' } }
  const data = m[1] !== 'lab2' ? (m[2] ? sdn02.dryRun(S, m[2]) : sdn02.read(S)) : m[2] ? lab.dry_run[m[2]] : lab.sdn
  return data ? { status: 200, body: { data, fetched_at: fetchedAt(), stale: S.mode === 'stale' } } : { status: 502, body: { error: 'pve_error', upstream_status: 595 } }
}

function api(req, res, url, body) {
  const S = sessionOf(req)
  settle(S)
  S.calls.push({ method: req.method, path: url.pathname + url.search })
  const access = access01.before(S, req, url)
  const send = (status, b) => {
    b = access01.after(S, req, url, status, b)
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' })
    res.end(JSON.stringify(b))
  }
  if (!['GET', 'POST', 'PUT', 'DELETE'].includes(req.method)) return send(405, { detail: 'Method Not Allowed' })
  if (access) return send(access.status, access.body)
  const first = S.role === 'admin' && (personPve.stale(S, req, url, body) ?? personPve.refused(S, req, url))
  if (first) return send(first.status, first.body)
  const change = fw02.handle(S, req, url, body)
  if (change) return send(change.status, change.body)
  if (S.mode === 'signed_out') return send(401, { error: 'unauthenticated', detail: 'expired' })
  const own = personPve.backups(S, req, url) ?? personPve.handle(S, req, url, body) // each person's own sign-in to Proxmox: mock-personpve.mjs
  if (own?.location) { res.writeHead(303, { location: own.location }); return res.end() }
  if (own) return setTimeout(() => send(own.status, own.body), own.wait ?? 0)
  const net = net02.handle(S, req, url, body) ?? sdn02.handle(S, req, url, body)
  const cut = () => { // cut off inside the answer: before its first byte a browser sends the request once more by itself
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': 100 })
    return res.write('{', () => req.socket.destroy())
  }
  if (net?.drop) return cut()
  if (net) return send(net.status, net.body)
  if (url.pathname === '/api/v1/site') return send(200, SITE)
  if (url.pathname === '/api/v1/attention') {
    const a = att01.handle(S)
    return a.wait ? setTimeout(() => send(a.status, a.body), a.wait) : send(a.status, a.body)
  }
  // CLU-01: /api/v1/clusters, lab2 and edge answer here; acme-lab's routes (prefixed or the old aliases) below.
  const fw = req.method === 'GET' ? firewallRoute(S, url) ?? networkRoute(S, url) ?? sdnRoute(S, url) : null
  if (fw) return send(fw.status, fw.body)
  const c = clu01.handle(S, req.method, url.pathname, url.searchParams)
  if (c.status && url.pathname === '/api/v1/clusters') c.body = att01.cards(S, c.body)
  if (c.status) return send(c.status, /\/cluster\/overview$|^\/api\/v1\/clusters$/.test(url.pathname) ? (url.pathname.endsWith('/acme-lab/cluster/overview') ? personPve.overview(S, bal01.overview(S, c.body)) : bal01.overview(S, c.body)) : c.body)
  const path = c.rest
  // BAL-01: balancing settings (acme-lab)
  const b = bal01.handle(S, req, path, body)
  if (b) return send(b.status, b.body)
  const mv = mig02.handle(S, req, path, body) // to another cluster: mock-mig02.mjs
  if (mv?.drop) return cut()
  if (mv) return send(mv.status, mv.body)
  const im = imp01.handle(S, req, path, url.searchParams, body) // import: mock-imp01.mjs
  if (im) return send(im.status, im.body)
  const p = provRoute(S, req, path, url.searchParams, body)
  if (p) return send(p.status, p.body)
  const w = path === '/me' || path.startsWith('/tasks') || req.method !== 'GET' || /\/migrate$/.test(path) ? writeRoute(S, req, path, url.searchParams, body) : undefined
  if (w) return send(w.status, w.body)
  if (req.method !== 'GET') return send(405, { detail: 'Method Not Allowed' })
  const mode = S.mode
  if (mode === 'unreachable') return send(503, { error: 'cluster_unreachable' })
  if (mode === 'unauthorized') return send(502, { error: 'pve_unauthorized', upstream_status: 401 })
  const stale = mode === 'stale'
  if (path === '/meta') return send(200, { version: 'mock', ref: null, endpoint_in_use: 'https://node2.invalid:8006', pve_version: '9.3.1', fetched_at: fetchedAt() - (stale ? 30 : 0), stale })
  const out = route(S, path, url.searchParams)
  if (out === undefined) return send(404, { detail: 'Not Found' })
  if (out && out.status && out.body) return send(out.status, out.body)
  return send(200, { data: out, fetched_at: fetchedAt(), stale })
}

const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.json': 'application/json', '.woff2': 'font/woff2', '.woff': 'font/woff' }

const clu01 = createClu01({ root, fetchedAt })
const att01 = createAtt01({ fetchedAt, registry: clu01.registry })
const access01 = createAccess({ ME })
const lxc01 = createLxc01({ root, fetchedAt })
const bal01 = createBal01({ fetchedAt, ME, STATES: JSON.parse(readFileSync(join(root, 'fixtures/clu-01-synthetic/balance-states-acme-lab.json'), 'utf8')) })
const ops01 = createOps01({ root, F, resources, capture, guestState, startTask, haStatusOf, OPS_USER, ME, sessionResources, ctTasks: lxc01.tasks, ctPlan: (...a) => lxc02.planRow(...a), ctVmMove: (...a) => lxc02.vmMove(...a), ctUnknown: (...a) => lxc02.stateUnknown(...a) })
const lxc02 = createLxc02({ root, F, resources, startTask, haStatusOf, sessionResources, ops01, OPS_USER, toTemplate: (...a) => lxc04.convert(...a) })
const lxc04 = createLxc04({ root, F, resources, sessionResources, startTask, ops01, prov: provRoute, add: lxc02.add, OPS_USER })
const mig02 = createMig02({ ME, guestState, sessionResources, resources, prov: provRoute })
const personPve = createPersonPve({ root, port, fetchedAt })
const imp01 = createImp01({ F, ops01, ME, prov: provRoute, startTask, sessionResources })

const server = createServer((req, res) => {
  if (CLOCK_OFFSET) res.setHeader('date', new Date(Date.now()).toUTCString()) // Node writes the real time there, and the page takes the API's clock from it (netwatch.js)
  const url = new URL(req.url, `http://127.0.0.1:${port}`)
  const json = (b, headers = {}) => { res.writeHead(200, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(b)) }
  if (url.pathname === '/__mock/session') {
    const role = url.searchParams.get('role') ?? 'admin'
    if (!ME[role]) { res.writeHead(400); return res.end('unknown role') }
    const id = Math.random().toString(36).slice(2, 12).replace(/[^a-z0-9]/g, 'x')
    sessions.set(id, newSession(role, { taskMs: url.searchParams.get('task_ms') ?? undefined, fail: url.searchParams.get('fail') === '1' }))
    return json({ session: id, role }, { 'set-cookie': `pmsession=${id}; Path=/; SameSite=Strict` })
  }
  if (url.pathname === '/__mock/held') { // TIER-01: ?fit=no makes every held guest not fit (the Start asks "anyway"); ?ct=1 adds a held container (review L1)
    const S = sessionOf(req)
    S.heldFit = url.searchParams.get('fit') ?? 'yes'
    S.heldCt = url.searchParams.get('ct') === '1'
    return json({ fit: S.heldFit, ct: S.heldCt })
  }
  if (url.pathname === '/__mock/mode') {
    const S = sessionOf(req)
    S.mode = url.searchParams.get('m') ?? 'live'
    S.calls.length = 0
    return json({ mode: S.mode })
  }
  if (url.pathname === '/__mock/ct') lxc04.hook(sessionOf(req), url.searchParams)
  if (url.pathname === '/__mock/ct') return json(lxc02.hook(sessionOf(req), url.searchParams))
  if (url.pathname === '/__mock/calls') return json(sessionOf(req).calls)
  if (url.pathname === '/__mock/crs') return json(bal01.touch(sessionOf(req), url.searchParams))
  if (url.pathname === '/__mock/balance') { // N1-01: the overview's balance in one of the API-built states
    sessionOf(req).balanceState = url.searchParams.get('state')
    return json({ state: sessionOf(req).balanceState })
  }
  if (url.pathname === '/__mock/clusters') {
    const S = sessionOf(req)
    S.clusters = ['one', 'two', 'three'].includes(url.searchParams.get('set')) ? url.searchParams.get('set') : 'two'
    return json({ clusters: S.clusters })
  }
  if (url.pathname === '/__mock/attention') return json(att01.hook(sessionOf(req), url.searchParams)) // what needs attention: see mock-att01.mjs
  if (url.pathname === '/__mock/access') return json(access01.hook(sessionOf(req), url.searchParams)) // roles per cluster: ?roles=acme-lab:admin,lab2:viewer[&global=1]
  if (url.pathname === '/__mock/one-node') return json({ node: (sessionOf(req).oneNode = 'node1') }) // PWR-01: the session's cluster is node1 alone
  if (url.pathname === '/__mock/apt') return json(ops01.aptCase(sessionOf(req), url.searchParams)) // UI-05: ?case=broken|bounds|types
  if (url.pathname === '/__mock/vnc/drop') return json(ops01.dropConsole(sessionOf(req)))
  if (url.pathname === '/__mock/vnc') return json(ops01.st(sessionOf(req)).vnc)
  if (url.pathname === '/__mock/uploads') return json(ops01.st(sessionOf(req)).uploads)
  if (url.pathname === '/__mock/alerts') {
    const S = sessionOf(req)
    if (url.searchParams.has('add')) S.alertsExtra = [...(S.alertsExtra ?? []), url.searchParams.get('add')]
    else S.alertsOff = url.searchParams.get('off') === '1'
    return json({ ok: true })
  }
  if (url.pathname === '/__mock/ha') {
    const S = sessionOf(req)
    const vmid = Number(url.searchParams.get('vmid'))
    const state = url.searchParams.get('state')
    const g = guestState(S, vmid)
    if (!g || !haManaged(vmid) || !['stopped', 'started'].includes(state)) { res.writeHead(400); return res.end('no') }
    Object.assign(haOf(S, vmid), { state, request: state })
    g.status = state === 'started' ? 'running' : 'stopped'
    return json({ ok: true })
  }
  if (url.pathname === '/__mock/ha-moving') {
    // UI-04: the HA manager is migrating ?vmid= to ?target= (crm_state migrate); ?done=1 finishes it: the guest is on
    // the target and leaves the source node's table.
    const S = sessionOf(req)
    const vmid = Number(url.searchParams.get('vmid'))
    const target = url.searchParams.get('target')
    const g = guestState(S, vmid)
    if (!g || !haManaged(vmid) || !/^node\d$/.test(target ?? '')) { res.writeHead(400); return res.end('no') }
    const o = ops01.st(S)
    o.moving ??= {}
    if (url.searchParams.get('done') === '1') {
      delete o.moving[vmid]
      Object.assign(haOf(S, vmid), { node: target, state: 'started' })
      g.node = target
    } else o.moving[vmid] = target
    return json({ ok: true })
  }
  if (url.pathname === '/__mock/agent') {
    const S = sessionOf(req)
    S.agent ??= {}
    S.agent[Number(url.searchParams.get('vmid'))] = url.searchParams.get('reason') || undefined
    return json({ ok: true })
  }
  if (url.pathname === '/__mock/personpve') return json(personPve.hook(sessionOf(req), url.searchParams))
  if (url.pathname === '/__mock/freshsignin') return json(personPve.freshHook(sessionOf(req), url.searchParams))
  if (url.pathname === '/__mock/provider') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(personPve.provider(url.searchParams)) }
  if (url.pathname === '/__mock/imp01') return json(imp01.hook(sessionOf(req), url.searchParams))
  if (url.pathname === '/__mock/mig02') return json(mig02.hook(sessionOf(req), url.searchParams))
  if (url.pathname === '/__mock/firewall') return json(fw02.hook(sessionOf(req), url.searchParams)) // FW-01 phase 2: see mock-fw02.mjs
  if (url.pathname === '/__mock/network') { // NET-01
    const name = url.searchParams.get('case')
    if (name && !Object.hasOwn(NET_CASES, name)) { res.writeHead(400); return res.end('no such case') }
    sessionOf(req).netCase = name
    return json({ case: name })
  }
  if (url.pathname === '/__mock/network02') return json(net02.hook(sessionOf(req), url.searchParams)) // NET-01 phase 2: see mock-net02.mjs
  if (url.pathname === '/__mock/sdn02') return json(sdn02.hook(sessionOf(req), url.searchParams)) // SDN-01 phase 2: see mock-sdn02.mjs
  if (url.pathname === '/__mock/sdn') { // SDN-01
    const name = url.searchParams.get('case')
    if (name && !Object.hasOwn(SDN_CASES, name)) { res.writeHead(400); return res.end('no such case') }
    sessionOf(req).sdnCase = name
    return json({ case: name })
  }
  if (url.pathname === '/__mock/writes') return json(sessionOf(req).writes)
  if (url.pathname === '/__mock/touch') {
    const g = guestState(sessionOf(req), Number(url.searchParams.get('vmid')))
    if (!g) { res.writeHead(404); return res.end() }
    g.config.description = `${g.config.description ?? ''}\nedited elsewhere`
    bump(g)
    res.writeHead(200, { 'content-type': 'application/json' })
    return res.end(JSON.stringify({ digest: g.config.digest }))
  }
  if (url.pathname === '/__mock/template903') {
    // PROV-02: VM 903 win11-template (fixtures/synthetic) joins this session, a template on node4. ?storage=
    // moves its disks to that storage as template_create leaves them there (base-903-disk-N on lvmthin and the like).
    // UI-04: ?node= puts it on another node.
    const S = sessionOf(req)
    const tnode = /^node\d$/.test(url.searchParams.get('node') ?? '') ? url.searchParams.get('node') : 'node4'
    const cfg = clone(synthConfig(903))
    const st = url.searchParams.get('storage')
    if (st) for (const k of ['efidisk0', 'scsi0', 'tpmstate0']) cfg[k] = cfg[k].replace(/^san-vm:vm-903-disk-(\d+)\.qcow2/, `${st}:base-903-disk-$1`)
    S.extra = S.extra.filter((r) => r.vmid !== 903)
    S.extra.push({ id: 'qemu/903', type: 'qemu', vmid: 903, name: cfg.name, node: tnode, status: 'stopped', template: 1, tags: cfg.tags,
      maxcpu: 4, maxmem: 8 * 2 ** 30, mem: 0, cpu: 0, uptime: 0, maxdisk: 80 * 2 ** 30, disk: 0 })
    S.guests[903] = { node: tnode, status: 'stopped', name: cfg.name, config: cfg, snapshots: [{ name: 'current', description: 'You are here!', running: 0 }] }
    return json({ ok: true })
  }
  if (url.pathname === '/__mock/retag-fail') {
    // PROV-02 re-review RR3: Convert to template's tag step fails (its PUT refused), leaving a template tagged template-build.
    sessionOf(req).retagFail = url.searchParams.get('on') !== '0'
    return json({ ok: true })
  }
  if (url.pathname === '/__mock/rename') {
    // Someone renamed the VM in Proxmox meanwhile: the page still shows the old name until it refetches.
    const S = sessionOf(req)
    const g = guestState(S, Number(url.searchParams.get('vmid')))
    if (g) g.config.name = url.searchParams.get('name')
    return json({ ok: !!g })
  }
  if (url.pathname.startsWith('/api/')) {
    if (req.method === 'GET' || req.method === 'HEAD') return api(req, res, url, undefined)
    if (/\/upload$/.test(url.pathname) && req.method === 'POST') {
      // The upload body is the file: count it, never hold it (as the API streams it on).
      let n = 0
      req.on('data', (c) => { n += c.length })
      req.on('end', () => api(req, res, url, { __bytes: n, __length: Number(req.headers['content-length'] ?? -1) }))
      return undefined
    }
    const chunks = []
    req.on('data', (c) => chunks.push(c))
    req.on('end', () => {
      let body
      req.text = Buffer.concat(chunks).toString('utf8') // as it was sent: mock-fw02.mjs tells 1.0 from 1
      try { body = chunks.length ? JSON.parse(req.text) : undefined } catch { body = undefined }
      api(req, res, url, body)
    })
    return undefined
  }
  let file = normalize(join(dist, decodeURIComponent(url.pathname)))
  if (!file.startsWith(dist) || !existsSync(file) || statSync(file).isDirectory()) file = join(dist, 'index.html')
  res.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream' })
  res.end(readFileSync(file))
})
ops01.attachConsole(server, sessionOf)
server.listen(port, '127.0.0.1', () => console.log(`mock-api on http://127.0.0.1:${port} serving ${dist}`))
