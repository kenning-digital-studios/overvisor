// SPDX-License-Identifier: AGPL-3.0-or-later
// OPS-01 routes for the mock API (e2e/mock-api.mjs): nodes, maintenance, node power, HA resources/rules/arm/disarm,
// storage content, upload, download-url, restore, activity, alerts, and the console: POST …/console gives an opaque
// ticket, and the websocket at …/console/ws is a small VNC server (RFB 3.8, security type None as the API offers it,
// Raw encoding) that draws a fake boot screen and records the keys it gets (GET /__mock/vnc).
// The data the example data lack comes from fixtures/ops01-synthetic/mock.json: SYNTHETIC, labelled so in that file.
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { aptRepositories } from './aptRepositories.mjs'

export function createOps01(ctx) {
  const { root, F, resources, guestState, startTask, haStatusOf, OPS_USER, ME, sessionResources, ctTasks = [], ctPlan = () => ({}), ctVmMove = () => ({ along: [] }), ctUnknown = () => undefined } = ctx
  const SYN = JSON.parse(readFileSync(join(root, 'fixtures/ops01-synthetic/mock.json'), 'utf8'))
  // UI-05: node1's example apt/repositories, served for every node, as api/tests/pvemock.py
  const APT = JSON.parse(readFileSync(join(root, 'fixtures/acme-lab/apt-repositories-node1.json'), 'utf8'))
  const UPDATES = JSON.parse(readFileSync(join(root, 'fixtures/clu-01-synthetic/updates-acme-lab.json'), 'utf8'))
  const clone = (x) => JSON.parse(JSON.stringify(x))
  // BKP-01: the example cluster's backup server (a superset of ops01-synthetic's backup-a), as api/tests/pvemock.py
  const CONTENT = { ...SYN.content, 'backup-a': JSON.parse(readFileSync(join(root, 'fixtures/acme-lab/backup_content.json'), 'utf8')) }
  const ok = (body) => ({ status: 200, body })
  const env = (data) => ok({ data, fetched_at: Date.now() / 1000 - 1, stale: false })
  const refuse = (status, error, detail, extra = {}) => ({ status, body: { error, detail, ...extra } })
  const started = (t) => ({ status: 202, body: { upid: t.upid, node: t.node } })
  const NODES = ['node1', 'node2', 'node3', 'node4', 'node5']

  /** Per-session OPS-01 state, made on first use. */
  function st(S) {
    if (!S.o1) {
      S.o1 = {
        content: withFiles1(clone(CONTENT)), rules: clone(F('ha_rules') ?? []), haCfg: {}, armed: true, maintenance: new Set(),
        tickets: new Map(), vnc: { connections: 0, keys: [], pointer: 0 }, audit: [], uploads: [],
      }
    }
    return S.o1
  }
  const audit = (S, action, target, status, extra = {}) => {
    st(S).audit.push({ key: `${Date.now().toString(16)}-${st(S).audit.length}`, time: Date.now() / 1000, source: 'overvisor', user: ME[S.role]?.user ?? '-', by: null, action, ...target, status, detail: null, ...extra })
  }
  const storages = () => F('storage_cfg') ?? []
  const contentOf = (S, storage) => (st(S).content[storage] ??= [])

  // UI-02b: files1 (224) has 13 snapshots on the backup server's datastore 'store1' of 10.20.30.34,
  // which backup-a, backup-a-enc and backup-b-enc all point at, so each storage lists the same 13; all but one are
  // encrypted. As app/content.py: one row per snapshot of a location.
  function withFiles1(content) {
    const T0 = 1791082800
    for (const s of ['backup-a', 'backup-a-enc', 'backup-b-enc']) {
      content[s] = (content[s] ?? []).filter((r) => r.vmid !== 224)
      for (let i = 0; i < 13; i++) {
        const d = new Date((T0 - i * 86400) * 1000).toISOString().slice(0, 10)
        content[s].push({ volid: `${s}:backup/vm/224/${d}T03:00:00Z`, format: 'pbs-vm', size: 21000000000 + i * 1000000, ctime: T0 - i * 86400,
          content: 'backup', vmid: 224, subtype: 'qemu', notes: 'files1 nightly', protected: i === 12 ? 1 : 0, encrypted: i !== 3, verification: i % 2 ? 'failed' : 'ok' })
      }
    }
    return content
  }
  const locationId = (s) => (s.type === 'pbs' ? `pbs|${s.server}|${s.port ?? 8007}|${s.datastore}|${s.namespace ?? ''}` : `storage|${s.storage}`)
  function locations(node) {
    const out = new Map()
    for (const s of storages().filter((x) => String(x.content).split(',').includes('backup') && !x.disable && (!x.nodes || String(x.nodes).split(',').includes(node)))) {
      const id = locationId(s)
      if (!out.has(id)) out.set(id, { type: s.type, storages: [], decrypts: [], ...(s.type === 'pbs' ? { server: s.server, datastore: s.datastore, namespace: s.namespace ?? null } : {}) })
      out.get(id).storages.push(s.storage)
      if (s['encryption-key']) out.get(id).decrypts.push(s.storage)
    }
    return [...out.values()]
  }
  /** BKP-01: the backup storages other nodes have for themselves, as content.py local_elsewhere. */
  function elsewhere(node) {
    return storages().filter((s) => String(s.content).split(',').includes('backup') && !s.disable && !s.shared && s.type !== 'pbs')
      .map((s) => ({ storage: s.storage, nodes: (s.nodes ? String(s.nodes).split(',') : NODES).filter((n) => n !== node) })).filter((s) => s.nodes.length)
  }
  function oneBackup(r, loc, prefer = null) {
    const rest = r.volid.split(':').slice(1).join(':')
    const enc = !!r.encrypted
    const via = enc && loc.decrypts.length ? (loc.decrypts.includes(prefer) ? prefer : loc.decrypts[0]) : (loc.storages.includes(prefer) ? prefer : loc.storages[0])
    // as app/content.py: only the state of Proxmox's verification object
    const verification = r.verification && typeof r.verification === 'object' ? r.verification.state : r.verification
    return { ...r, ...(verification === undefined ? {} : { verification }), encrypted: enc, volid: `${via}:${rest}`, storage: via, storages: [...loc.storages], decrypts: enc ? [...loc.decrypts] : [],
      volids: Object.fromEntries(loc.storages.map((n) => [n, `${n}:${rest}`])), pbs: loc.type === 'pbs' }
  }


  /** GET /__mock/apt?case=broken: a file Proxmox could not parse and a warning for an entry it did not list.
   *  ?case=bounds (review F2): every list past the API's cap: 23 more warnings and 22 URIs on example.list, 202 more
   *  entries, 203 errors, 205 unmatched warnings. SYNTHETIC additions to the example data.
   *  ?case=types (Types column): src.list with a deb and a deb-src line for the same URI, and one entry
   *  with Types deb deb-src. SYNTHETIC additions to the example data. */
  function aptCase(S, params) {
    const a = clone(APT)
    if (params.get('case') === 'broken') {
      a.errors.push({ path: '/etc/apt/sources.list.d/broken.list', error: 'malformed entry on line 1 - unable to parse line' })
      a.infos.push({ index: 3, kind: 'warning', message: 'mock: warning for an entry that is not listed', path: '/etc/apt/sources.list.d/gone.list', property: 'URIs' })
    }
    if (params.get('case') === 'bounds') {
      const D = '/etc/apt/sources.list.d/'
      const third = a.files.find((f) => f.path === `${D}example.list`).repositories[0]
      third.URIs = Array.from({ length: 22 }, (_, n) => `https://mirror${n}.example.invalid/apt/`)
      for (let n = 0; n < 22; n++) a.infos.push({ index: 0, kind: 'warning', message: `mock warning ${n}`, path: `${D}example.list` })
      a.files.push({ 'file-type': 'list', path: `${D}many.list`, repositories: Array.from({ length: 202 }, (_, n) => ({ Enabled: 1, Types: ['deb'], URIs: [`http://m${n}.example.invalid/`], Suites: ['trixie'], Components: ['main'] })) })
      for (let n = 0; n < 203; n++) a.errors.push({ path: `${D}bad${n}.list`, error: 'mock error' })
      for (let n = 0; n < 205; n++) a.infos.push({ index: n, kind: 'warning', message: 'mock unmatched', path: `${D}gone.list` })
    }
    if (params.get('case') === 'types') {
      const one = (Types, Suites) => ({ Enabled: 1, FileType: 'list', Types, URIs: ['http://deb.debian.org/debian/'], Suites, Components: ['main'] })
      a.files.push({ 'file-type': 'list', path: '/etc/apt/sources.list.d/src.list', repositories: [one(['deb'], ['trixie']), one(['deb-src'], ['trixie']), one(['deb', 'deb-src'], ['trixie-backports'])] })
    }
    st(S).apt = a
    return { ok: true }
  }

  // ---- reads ----
  function read(S, path, query) {
    let m
    if ((m = /^\/nodes\/(node\d)\/detail$/.exec(path))) {
      const n = m[1]
      const cap = ctx.capture.nodes?.[n]?.status ?? {}
      return env({
        status: { ...cap, cpuinfo: cap.cpuinfo ? { ...cap.cpuinfo, flags: undefined } : undefined },
        disks: SYN.disks[n] ?? [], subscription: SYN.subscription, repositories: aptRepositories(st(S).apt ?? APT),
        updates: { count: (SYN.updates[n] ?? []).length, packages: SYN.updates[n] ?? [] },
        network: [{ iface: 'vmbr0', type: 'bridge', active: 1, autostart: 1, cidr: `192.0.2.${10 + NODES.indexOf(n)}/24`, bridge_ports: 'bond0', comments: 'LAN (mock)' }, { iface: 'bond0', type: 'bond', active: 1, slaves: 'enp1s0 enp2s0', bond_mode: '802.3ad' }],
      })
    }
    if (path === '/nodes/updates') { // the example answer, moved to now
      const by = Math.floor(Date.now() / 1000) - UPDATES.fetched_at
      return env({ ...UPDATES.data, nodes: UPDATES.data.nodes.map((n) => ({ ...n, refreshed: { ...n.refreshed, at: n.refreshed.at && n.refreshed.at + by } })) })
    }
    if ((m = /^\/nodes\/(node\d)\/rrd$/.exec(path))) return env(ctx.capture.nodes?.[m[1]]?.rrd_hour ?? [])
    if ((m = /^\/nodes\/(node\d)\/maintenance$/.exec(path))) return env(plan(S, m[1]))
    if (path === '/cluster/ha/resources') {
      // BAL-01: Proxmox's config names it auto-rebalance (0/1); the API's body auto_rebalance (a boolean)
      const conf = (c) => { const { auto_rebalance: a, ...rest } = c ?? {}; return a === undefined ? rest : { ...rest, 'auto-rebalance': a ? 1 : 0 } }
      return env(haStatusOf(S).filter((h) => h.type === 'service').map((h) => ({ sid: h.sid, type: h.sid.split(':')[0], state: h.request_state, max_restart: h.max_restart, max_relocate: h.max_relocate, failback: h.failback, 'auto-rebalance': h['auto-rebalance'] ?? 1, ...conf(st(S).haCfg[h.sid]), digest: 'f'.repeat(40) })))
    }
    if (path === '/cluster/ha/manager') return env(SYN.ha_manager)
    if ((m = /^\/nodes\/(node\d)\/storage\/([A-Za-z0-9_.-]+)\/content$/.exec(path))) {
      const kind = query.get('content') ?? 'iso'
      // LXC-01: a row with `nodes` is in the directory of these nodes only (`local` is each node's own)
      const now = () => contentOf(S, m[2]).filter((r) => r.content === kind && (!r.nodes || r.nodes.includes(m[1]))).map(({ nodes: _n, ...r }) => r).sort((a, b) => b.ctime - a.ctime)
      const rows = S.contentCache ? S.contentCache.read(`${m[1]} ${m[2]} ${kind}`, now) : now()
      const loc = kind === 'backup' ? locations(m[1]).find((l) => l.storages.includes(m[2])) : null
      return env(loc ? rows.map((r) => { const b = oneBackup(r, loc, m[2]); return { ...b, volid: r.volid, storage: m[2], restore_via: b.storage } }) : rows)
    }
    if ((m = /^\/vms\/(node\d)\/(\d+)\/backups$/.exec(path))) {
      const vmid = Number(m[2])
      const out = []
      const locs = locations(m[1])
      for (const loc of locs) {  // one read per location, as the API
        for (const r of contentOf(S, loc.storages[0])) if (r.content === 'backup' && r.vmid === vmid) out.push(oneBackup(r, loc))
      }
      return env({ backups: out.sort((a, b) => b.ctime - a.ctime || a.volid.localeCompare(b.volid)), errors: [], locations: locs, elsewhere: elsewhere(m[1]), listed_with: 'ops', note: null })
    }
    if (path === '/activity') return ok(activity(S, query))
    if (path === '/alerts') {
      if (S.alertsOff) return ok({ data: [], configured: false, fetched_at: Date.now() / 1000, stale: false })
      return ok({ data: alerts(S), configured: true, fetched_at: Date.now() / 1000, stale: false })
    }
    return undefined
  }

  // UI-04: the same rows as api/app/nodes.py plan_maintenance, for the rules the example data has (no rule Proxmox drops;
  // api/tests/test_ui04.py checks the API on the same example data). Facts only: an HA guest moves to one of the nodes its
  // rules allow (online, not in maintenance, not where a keep-apart partner runs); no target is predicted.
  // S.o1.moving = { vmid: target } marks a migration in progress (GET /__mock/ha-moving).
  // PWR-01: `only_node` is true when the session's cluster is this node alone (S.oneNode, GET /__mock/one-node) and no
  // resource and no HA row names another node.
  function plan(S, node) {
    const ha = haStatusOf(S)
    const services = ha.filter((h) => h.type === 'service')
    const bySid = new Map(services.map((h) => [h.sid, h]))
    const online = S.oneNode ? [] : NODES.filter((n) => n !== node && !st(S).maintenance.has(n))
    const inMaint = st(S).maintenance.has(node)
    const res = sessionResources(S, resources)
    const names = new Map(res.filter((r) => r.type === 'qemu' || r.type === 'lxc').map((r) => [`${r.type === 'lxc' ? 'ct' : 'vm'}:${r.vmid}`, r.name]))
    const rules = st(S).rules.filter((r) => !('disable' in r) || r.disable == null)
    const parseNodes = (t) => String(t ?? '').split(',').filter(Boolean).map((p) => { const [n, pri] = p.split(':'); return { node: n, priority: Number(pri ?? 0) } })
    const inRule = (r, sid) => String(r.resources ?? '').split(',').includes(sid)
    const tierOf = (tags) => {
      const t = String(tags ?? '').split(/[;,\s]+/).map((x) => /^tier-(\d+)$/.exec(x.trim().toLowerCase())).filter(Boolean).map((m) => Number(m[1])).filter((n) => n <= 3).sort()
      return t.length ? { tier: t[0], tagged: true } : { tier: 1, tagged: false }
    }
    const moving = st(S).moving ?? {}
    // Review F1: while disarmed Proxmox ignores maintenance requests; status/current shows the mode as the state
    const disarmed = !st(S).armed
    const guests = res.filter((r) => (r.type === 'qemu' || r.type === 'lxc') && r.node === node).map((r) => {
      const sid = `${r.type === 'lxc' ? 'ct' : 'vm'}:${r.vmid}`
      const e = bySid.get(sid)
      const running = r.status === 'running'
      const row = { vmid: r.vmid, sid, type: r.type, name: r.name, template: !!r.template, status: r.status, lock: r.lock ?? null, cpu: r.cpu, maxcpu: r.maxcpu,
        mem: r.mem, maxmem: r.maxmem, uptime: r.uptime, ha: null, tier: null, node_rules: [], affinity: [] }
      if (!e) return { ...row, on_maintenance: { kind: r.template ? 'template' : running ? 'stays_running' : 'stays_stopped' } }
      const crm = moving[r.vmid] ? 'migrate' : e.crm_state ?? e.state
      const na = rules.filter((x) => x.type === 'node-affinity' && inRule(x, sid))
      const ra = rules.filter((x) => x.type === 'resource-affinity' && inRule(x, sid))
      row.ha = { state: disarmed ? st(S).disarmMode : crm, request_state: e.request_state }
      row.tier = tierOf(r.tags)
      row.node_rules = na.map((x) => {
        const nodes = parseNodes(x.nodes)
        return { rule: x.rule, affinity: x.affinity ?? 'positive', strict: !!x.strict, nodes, dropped: false, via: [],
          any_node: (x.affinity ?? 'positive') === 'positive' && NODES.every((n) => nodes.some((y) => y.node === n)) && new Set(nodes.map((y) => y.priority)).size <= 1 }
      })
      row.affinity = ra.map((x) => ({ rule: x.rule, affinity: x.affinity, dropped: false,
        with: String(x.resources).split(',').filter((s) => s !== sid).map((s) => ({ sid: s, name: names.get(s) ?? null })) }))
      let om
      if (disarmed && (e.request_state === 'started' || e.request_state === 'enabled')) om = { kind: 'disarmed' }
      else if (crm === 'migrate' || crm === 'relocate') om = { kind: 'moving', state: crm, target: moving[r.vmid] ?? null }
      else if (e.request_state === 'ignored') om = { kind: running ? 'stays_running' : 'stays_stopped' }
      else if (e.request_state !== 'started' && e.request_state !== 'enabled') om = { kind: 'stays_stopped' }
      else {
        let pool = [...online]
        for (const x of na) {
          const ns = parseNodes(x.nodes).map((y) => y.node)
          if ((x.affinity ?? 'positive') === 'negative') pool = pool.filter((n) => !ns.includes(n))
          else if (x.strict) pool = pool.filter((n) => ns.includes(n))
        }
        for (const x of ra.filter((y) => y.affinity === 'negative')) {
          for (const s of String(x.resources).split(',')) if (s !== sid && bySid.get(s)?.state === 'started') pool = pool.filter((n) => n !== bySid.get(s).node)
        }
        om = pool.length ? { kind: 'moves', targets: pool.sort() } : { kind: 'no_target' }
      }
      return { ...row, on_maintenance: om, ...(r.type === 'lxc' ? ctPlan(S, r.vmid, om) : {}) }
    }).sort((a, b) => (a.template - b.template) || String(a.name).toLowerCase().localeCompare(String(b.name).toLowerCase()) || a.vmid - b.vmid)
    const remaining = services.filter((s) => s.node === node && (s.request_state === 'started' || s.request_state === 'enabled')).map((s) => s.sid)
    return { node, maintenance: inMaint, guests, remaining, empty: remaining.length === 0, candidates: online,
      armed_state: disarmed ? 'disarmed' : 'armed', disarmed,
      only_node: S.oneNode === node && [...res, ...ha].every((r) => !r.node || r.node === node) }
  }

  function activity(S, query) {
    const tasks = [...S.tasks, ...ctTasks].map((t) => ({ key: t.upid, source: 'cluster', time: t.starttime, user: t.user, action: t.type, task_type: t.type, node: t.node, vmid: /^\d+$/.test(t.id) ? Number(t.id) : null, status: t.endtime ? (t.status === 'OK' ? 'ok' : 'failed') : 'running', detail: t.endtime && t.status !== 'OK' ? t.status : null, upid: t.upid, finished: t.endtime ?? null, by: t.by ?? null }))
    const synth = Object.entries(SYN.tasks).flatMap(([node, list]) => list.map((t) => ({ key: t.upid, source: 'cluster', time: t.starttime, user: t.user, action: t.type, task_type: t.type, node, vmid: /^\d+$/.test(t.id ?? '') ? Number(t.id) : null, status: t.status === 'OK' ? 'ok' : /^WARNINGS/.test(t.status ?? '') ? 'warning' : 'failed', detail: t.status === 'OK' ? null : t.status, upid: t.upid, finished: t.endtime ?? null, by: null })))
    const admin = ME[S.role]?.roles.includes('admin')
    let rows = [...(admin ? st(S).audit : []), ...tasks, ...synth]
    const f = (k) => query.get(k)
    if (f('vmid')) rows = rows.filter((r) => String(r.vmid) === f('vmid'))
    if (f('node')) rows = rows.filter((r) => r.node === f('node'))
    if (f('user')) rows = rows.filter((r) => String(r.user).toLowerCase().includes(f('user').toLowerCase()))
    if (f('type')) rows = rows.filter((r) => r.action === f('type') || r.task_type === f('type'))
    if (f('failed') === '1') rows = rows.filter((r) => r.status === 'failed')
    rows.sort((a, b) => b.time - a.time || String(b.key).localeCompare(String(a.key)))
    const limit = Number(f('limit') ?? 100)
    const start = Number(f('cursor') ?? 0)
    const page = rows.slice(start, start + limit)
    return { data: page, next_cursor: start + limit < rows.length ? String(start + limit) : null, audit: !!admin, errors: [], fetched_at: Date.now() / 1000, stale: false }
  }

  // The API's adapter in miniature (api/app/alerts.py): Alertmanager v2, active and not silenced, no Watchdog;
  // vulnerability alerts flagged, never targeted; everything else matched by the instance host to a guest, then a node.
  // `/__mock/alerts?add=<instance>` adds a warning for that instance (tests of node badges and cluster-level alerts).
  function alerts(S) {
    const res = sessionResources(S, resources)
    const sev = { critical: 0, warning: 2, info: 3, none: 4 }
    const extra = (S.alertsExtra ?? []).map((inst, i) => ({ labels: { alertgroup: 'mock', alertname: `MockHostAlert${i + 1}`, severity: 'warning', instance: inst },
      annotations: { summary: `Mock alert for ${inst}` }, startsAt: '2026-10-06T04:30:00.000Z', status: { state: 'active', silencedBy: [], inhibitedBy: [] } }))
    return [...SYN.alerts_alertmanager, ...extra]
      .filter((a) => a.status?.state === 'active' && !a.status.silencedBy?.length && !a.status.inhibitedBy?.length && a.labels.alertname !== 'Watchdog')
      .map((a) => {
        const l = a.labels
        const vuln = l.alertgroup === 'vulns' || l.digest === 'vuln'
        const host = vuln ? '' : (l.instance ?? '').split('//').pop().split('/')[0].split(':')[0].split('.')[0].toLowerCase()
        const g = host && res.find((r) => r.vmid && String(r.name).toLowerCase() === host)
        const target = g ? { kind: 'guest', vmid: g.vmid, node: g.node, name: g.name } : host && NODES.includes(host) ? { kind: 'node', node: host } : null
        const labels = Object.fromEntries(['alertname', 'alertgroup', 'severity', 'instance', 'job', 'unit', 'fix_version', 'tier'].filter((k) => k in l).map((k) => [k, l[k]]))
        return { name: l.alertname, severity: (l.severity ?? 'none').toLowerCase(), state: 'firing', since: a.startsAt, summary: a.annotations?.summary ?? null,
          description: a.annotations?.description ?? null, vuln, labels, target }
      })
      .sort((a, b) => a.vuln - b.vuln || (sev[a.severity] ?? 5) - (sev[b.severity] ?? 5) || a.name.localeCompare(b.name) || String(a.labels.unit ?? '').localeCompare(String(b.labels.unit ?? '')))
  }

  /** A console ticket: for a VM here, for a container in mock-lxc02.mjs. */
  function ticketFor(S, node, vmid) {
    const ticket = randomBytes(32).toString('base64url')
    const port = 5900 + (vmid % 100)
    st(S).tickets.set(ticket, { node, vmid, port, exp: Date.now() + 30_000, user: ME[S.role].user })
    return { port, ticket, expires_in: 30 }
  }

  /** An HA rule as Proxmox keeps it, from a request's body; `now`: the rule that it changes. */
  function ruleOf(body, now = {}) {
    const flag = (k) => (k in body ? (body[k] ? { [k]: 1 } : {}) : now[k] ? { [k]: now[k] } : {})
    const { strict: _s, disable: _d, ...rest } = now
    return { ...rest, rule: now.rule ?? body.rule, type: body.type ?? now.type, resources: body.resources?.join(',') ?? now.resources,
      ...(body.nodes ? { nodes: body.nodes.map((n) => (n.priority != null ? `${n.node}:${n.priority}` : n.node)).join(',') } : {}),
      ...(body.affinity ? { affinity: body.affinity } : {}), ...(body.comment ? { comment: body.comment } : {}), ...flag('strict'), ...flag('disable') }
  }
  // ---- writes (the session's checks have run: intent header, admin, writes configured) ----
  function write(S, req, path, query, body) {
    let m
    if ((m = /^\/vms\/(node\d)\/(\d+)\/console$/.exec(path)) && req.method === 'POST') {
      const g = guestState(S, Number(m[2]))
      if (!g) return refuse(404, 'not_found', 'No such VM')
      // LXC-01: as app/writes.py guest()
      if (resources.some((r) => r.type === 'lxc' && r.vmid === Number(m[2]))) return refuse(400, 'bad_request', 'This is a container: use its own actions')
      if (g.node !== m[1]) return refuse(409, 'moved', `VM moved to ${g.node}`, { node: g.node })
      if (g.status !== 'running' && g.status !== 'paused') return refuse(409, 'not_running', `VM ${m[2]} is ${g.status}`)
      return ok(ticketFor(S, m[1], Number(m[2])))
    }
    if ((m = /^\/nodes\/(node\d)\/maintenance$/.exec(path)) && req.method === 'PUT') {
      if (typeof body?.enable !== 'boolean') return refuse(400, 'bad_request', [{ field: 'enable', msg: 'Input should be a valid boolean' }])
      // LXC-01: as nodes.py: not while a running HA container cannot move
      const blocked = body.enable ? plan(S, m[1]).guests.filter((g) => g.on_maintenance.kind === 'blocked') : []
      const unknown = blocked.map((g) => ctUnknown(S, g.vmid, 'snapshots')).find(Boolean)
      if (unknown) return unknown
      if (blocked.length) {
        const texts = blocked.flatMap((g) => g.on_maintenance.blockers.map((b) => `${g.name} cannot move, because ${b}. Proxmox would shut it down and keep it down for the whole maintenance.`))
        const only = blocked.every((g) => g.on_maintenance.blockers.every((b) => b.startsWith('Snapshot ')))
        return refuse(409, 'migrate_blocked', `${texts.join(' ')} ${only ? 'Delete the snapshots, or set' : 'Set'} its HA state to ignored (it then stays on the node and runs).`, { blockers: blocked.flatMap((g) => g.on_maintenance.blockers.map((b) => `${g.name}: ${b}`)), sids: blocked.map((g) => g.sid) })
      }
      if (body.enable) st(S).maintenance.add(m[1]); else st(S).maintenance.delete(m[1])
      audit(S, body.enable ? 'maintenance on' : 'maintenance off', { node: m[1] }, 'ok')
      return ok({ ok: true })
    }
    if ((m = /^\/nodes\/(node\d)\/power$/.exec(path)) && req.method === 'POST') {
      if (body?.confirm !== m[1]) return refuse(409, 'confirm_mismatch', `Type the node's name (${m[1]}) to confirm`)
      const { remaining: running, only_node: only } = plan(S, m[1])
      if (running.length && !body.ignore_ha && !only) {
        if (st(S).maintenance.has(m[1])) return refuse(409, 'still_moving', `Maintenance mode is on but HA has not moved everything off ${m[1]} yet: ${running.join(', ')}. Wait until the node is empty`, { sids: running })
        return refuse(409, 'ha_guests_running', `Started HA guests run on ${m[1]}: ${running.join(', ')}. Turn on maintenance mode first and wait until they have moved`, { sids: running })
      }
      audit(S, `node ${body.command}`, { node: m[1] }, 'ok')
      return ok({ ok: true })
    }
    // review L3: HA stopped/disabled on a running VM needs its name typed, as in the API
    const haStopRefused = (sid) => {
      const g = sessionResources(S, resources).find((r) => r.vmid === Number(sid.slice(3)) && r.type === 'qemu')
      if (['stopped', 'disabled'].includes(body?.state) && g?.status === 'running' && body.confirm !== g.name) return refuse(409, 'confirm_mismatch', `Type the VM's current name (${g.name}) to confirm`)
      return null
    }
    if (path === '/cluster/ha/resources' && req.method === 'POST') {
      const no = haStopRefused(body.sid)
      if (no) return no
      const { confirm: _c, restart: _r, ...cfg } = body
      st(S).haCfg[body.sid] = cfg
      audit(S, 'HA add', { vmid: Number(body.sid.slice(3)) }, 'ok')
      return ok({ ok: true })
    }
    if ((m = /^\/cluster\/ha\/resources\/(vm%3A|vm:)(\d+)(\/migrate|\/relocate)?$/.exec(path))) {
      const sid = `vm:${m[2]}`
      if (m[3]) { // ha.py move_answer
        const { refused, along, restart } = ctVmMove(S, sid, body.node, body)
        return refused ?? ok({ requested_node: body.node, blocking: [], comigrated: along, ...(restart ? { restart } : {}) })
      }
      if (req.method === 'PUT') {
        const no = haStopRefused(sid)
        if (no) return no
        const { confirm: _c, restart: _r, ...cfg } = body
        st(S).haCfg[sid] = { ...st(S).haCfg[sid], ...cfg }
        return ok({ ok: true })
      }
      if (req.method === 'DELETE') return ok({ ok: true })
    }
    if (path === '/cluster/ha/rules' && req.method === 'POST') {
      if (st(S).rules.some((r) => r.rule === body.rule)) return refuse(502, 'pve_refused', `rule '${body.rule}' already defined`)
      st(S).rules.push(ruleOf(body))
      return ok({ ok: true })
    }
    if ((m = /^\/cluster\/ha\/rules\/([A-Za-z][A-Za-z0-9_-]+)$/.exec(path))) {
      if (req.method === 'DELETE') { st(S).rules = st(S).rules.filter((r) => r.rule !== m[1]); return ok({ ok: true }) }
      if (req.method === 'PUT') {
        const now = st(S).rules.find((r) => r.rule === m[1])
        if (now) st(S).rules = st(S).rules.map((r) => (r === now ? ruleOf(body, now) : r))
        return ok({ ok: true })
      }
    }
    if (path === '/cluster/ha/arm' && req.method === 'POST') { st(S).armed = true; return ok({ ok: true }) }
    if (path === '/cluster/ha/disarm' && req.method === 'POST') {
      const cluster = (F('cluster_status') ?? []).find((x) => x.type === 'cluster')?.name ?? 'cluster'
      if (body?.confirm !== cluster) return refuse(409, 'confirm_mismatch', `Type the cluster's name (${cluster}) to confirm`)
      st(S).armed = false
      st(S).disarmMode = body?.resource_mode ?? 'freeze'
      return ok({ ok: true })
    }
    if ((m = /^\/nodes\/(node\d)\/storage\/([A-Za-z0-9_.-]+)\/upload$/.exec(path)) && req.method === 'POST') {
      const content = query.get('content'); const filename = query.get('filename') ?? ''
      if (!['iso', 'vztmpl'].includes(content) || !/^[A-Za-z0-9][A-Za-z0-9._+-]{0,250}\.(iso|img|tar\.gz|tar\.xz|tar\.zst|tgz)$/.test(filename)) return refuse(400, 'bad_request', 'bad content or filename')
      const list = contentOf(S, m[2])
      if (list.some((r) => r.volid === `${m[2]}:${content}/${filename}`)) return refuse(409, 'exists', `${m[2]} already has ${filename}: delete it first or pick another name`)
      const size = body?.__bytes ?? 0
      st(S).uploads.push({ node: m[1], storage: m[2], filename, size, contentLength: body?.__length ?? null })
      audit(S, 'upload', { node: m[1] }, 'ok')
      return started(startTask(S, m[1], 'imgcopy', '', [`starting file import from: /var/tmp/pveupload-mock`, `target file: /var/lib/vz/template/${content === 'iso' ? 'iso' : 'cache'}/${filename}`, `file size is: ${size}`, 'copy finished'], () => {
        list.push({ volid: `${m[2]}:${content}/${filename}`, format: content === 'iso' ? 'iso' : 'tzst', size, ctime: Math.floor(Date.now() / 1000), content })
      }))
    }
    if ((m = /^\/nodes\/(node\d)\/storage\/([A-Za-z0-9_.-]+)\/download-url$/.exec(path)) && req.method === 'POST') {
      if (!/^https:\/\//.test(body?.url ?? '')) return refuse(400, 'bad_request', [{ field: 'url', msg: 'https only' }])
      if (body.content === 'iso' && !body.checksum) return refuse(400, 'bad_request', [{ field: 'checksum', msg: 'required for an ISO' }])
      const list = contentOf(S, m[2])
      return started(startTask(S, m[1], 'download', '', [`downloading ${body.url} to /var/lib/vz/template/iso/${body.filename}`, 'download finished', `calculating checksum...OK, checksum verified`], () => {
        list.push({ volid: `${m[2]}:${body.content}/${body.filename}`, format: 'iso', size: 123456789, ctime: Math.floor(Date.now() / 1000), content: body.content })
      }))
    }
    if ((m = /^\/nodes\/(node\d)\/storage\/([A-Za-z0-9_.-]+)\/content$/.exec(path)) && req.method === 'DELETE') {
      const list = contentOf(S, m[2])
      const row = list.find((r) => r.volid === body?.volume)
      if (!row) return refuse(404, 'not_found', `No ${body?.volume}`)
      const name = row.volid.replace(/^[^:]+:[a-z]+\//, '')
      if (body.confirm !== name) return refuse(409, 'confirm_mismatch', `Type the file name (${name}) to confirm`)
      return started(startTask(S, m[1], 'imgdel', '', [`removing ${row.volid}`], () => { st(S).content[m[2]] = list.filter((r) => r !== row) }))
    }
    if ((m = /^\/vms\/(node\d)\/restore$/.exec(path)) && req.method === 'POST') {
      const node = m[1]
      const [storage] = String(body?.archive ?? '').split(':')
      const src = contentOf(S, storage).find((r) => r.volid === body.archive)
      if (!src) return refuse(404, 'not_found', `No backup ${body?.archive}`)
      const loc = locations(node).find((l) => l.storages.includes(storage))
      if (src.encrypted && loc && !loc.decrypts.includes(storage)) {
        return refuse(409, 'no_encryption_key', `This backup is encrypted and ${storage} has no encryption key configured. Restore through ${loc.decrypts.join(', ') || 'none of them'}`)
      }
      const exists = sessionResources(S, resources).some((r) => r.vmid === body.vmid)
      if (!body.overwrite && exists) return refuse(409, 'exists', `VM ${body.vmid} exists: pick a free ID, or restore over it`)
      if (body.overwrite) {
        const g = guestState(S, body.vmid)
        if (!g) return refuse(404, 'not_found', `No VM ${body.vmid}`)
        if (g.status !== 'stopped') return refuse(409, 'running', `VM ${body.vmid} is ${g.status}: shut it down before restoring over it`)
        if (body.confirm !== g.config.name) return refuse(409, 'confirm_mismatch', `Type the VM's current name (${g.config.name}) to confirm`)
      }
      audit(S, 'restore', { node, vmid: body.vmid }, 'ok')
      return started(startTask(S, node, 'qmrestore', body.vmid, [`restore vma archive: ${body.archive}`, 'progress 50% (read 3.0 GiB of 6.0 GiB)', 'progress 100% (read 6.0 GiB of 6.0 GiB)', 'rescan volumes...'], () => {
        if (!body.overwrite) {
          const orig = resources.find((r) => r.vmid === src.vmid)
          S.extra.push({ ...(orig ?? {}), id: `qemu/${body.vmid}`, vmid: body.vmid, node, name: `${orig?.name ?? 'restored'}-restore`, status: body.start ? 'running' : 'stopped', type: 'qemu', template: 0, uptime: 0, cpu: 0 })
        }
      }))
    }
    return undefined
  }

  // ---- the console websocket: a tiny VNC server ----
  const W = 320
  const H = 200
  function frame(pf) {
    // A fake boot screen: dark blue, a light bar with a progress block. In the client's pixel format (32 bpp only).
    const buf = Buffer.alloc(W * H * 4)
    for (let y = 0; y < H; y++) {
      for (let x = 0; x < W; x++) {
        let [r, g, b] = [15, 23, 42]
        if (y > 80 && y < 120 && x > 40 && x < 280) [r, g, b] = [226, 232, 240]
        if (y > 92 && y < 108 && x > 52 && x < 180) [r, g, b] = [2, 132, 199]
        const v = (r << pf.rs) | (g << pf.gs) | (b << pf.bs)
        if (pf.be) buf.writeUInt32BE(v >>> 0, (y * W + x) * 4); else buf.writeUInt32LE(v >>> 0, (y * W + x) * 4)
      }
    }
    return buf
  }

  // UI-07: the session's open console sockets, so a test can drop them (GET /__mock/vnc/drop: the connection is lost).
  const live = new WeakMap()
  function dropConsole(S) {
    const set = live.get(S) ?? new Set()
    for (const s of set) s.destroy()
    set.clear()
    return { dropped: true }
  }

  function attachConsole(server, sessionOf) {
    server.on('upgrade', (req, socket) => {
      const url = new URL(req.url, 'http://127.0.0.1')
      // CLU-01: /api/v1/clusters/acme-lab/vms/… (the cluster-scoped path) or the old alias
      const m = /^\/api\/v1\/(?:clusters\/acme-lab\/)?(?:vms|cts)\/(node\d)\/(\d+)\/console\/ws$/.exec(url.pathname)
      const S = sessionOf(req)
      const fail = () => { socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n'); socket.destroy() }
      if (!m || !req.headers.origin || !req.headers['sec-websocket-key']) return fail()
      const t = st(S).tickets.get(url.searchParams.get('ticket') ?? '')
      st(S).tickets.delete(url.searchParams.get('ticket') ?? '')
      if (!t || t.exp < Date.now() || t.node !== m[1] || t.vmid !== Number(m[2]) || String(t.port) !== url.searchParams.get('port')) return fail()
      const accept = createHash('sha1').update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64')
      const proto = String(req.headers['sec-websocket-protocol'] ?? '').split(',').map((x) => x.trim()).includes('binary') ? 'Sec-WebSocket-Protocol: binary\r\n' : ''
      socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n${proto}\r\n`)
      const vnc = st(S).vnc
      vnc.connections += 1
      if (!live.has(S)) live.set(S, new Set())
      live.get(S).add(socket)
      socket.on('close', () => live.get(S)?.delete(socket))
      const send = (data) => {
        const len = data.length
        const head = len < 126 ? Buffer.from([0x82, len]) : len < 65536 ? Buffer.from([0x82, 126, len >> 8, len & 255]) : Buffer.concat([Buffer.from([0x82, 127]), (() => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(len)); return b })()])
        socket.write(Buffer.concat([head, data]))
      }
      let inbuf = Buffer.alloc(0)
      let rfb = Buffer.alloc(0)
      let phase = 0
      let pf = { rs: 16, gs: 8, bs: 0, be: false }
      const name = Buffer.from(guestState(S, t.vmid)?.config?.name ?? `VM ${t.vmid}`)
      send(Buffer.from('RFB 003.008\n'))
      const onRfb = () => {
        for (;;) {
          if (phase === 0) { if (rfb.length < 12) return; rfb = rfb.subarray(12); phase = 1; send(Buffer.from([1, 1])); continue }
          if (phase === 1) { if (rfb.length < 1) return; rfb = rfb.subarray(1); phase = 2; send(Buffer.from([0, 0, 0, 0])); continue }
          if (phase === 2) {
            if (rfb.length < 1) return
            rfb = rfb.subarray(1); phase = 3
            const init = Buffer.alloc(24)
            init.writeUInt16BE(W, 0); init.writeUInt16BE(H, 2)
            Buffer.from([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]).copy(init, 4)
            init.writeUInt32BE(name.length, 20)
            send(Buffer.concat([init, name]))
            continue
          }
          if (!rfb.length) return
          const type = rfb[0]
          const need = { 0: 20, 3: 10, 4: 8, 5: 6, 150: 10, 248: 9 }[type] ?? (type === 2 ? (rfb.length >= 4 ? 4 + 4 * rfb.readUInt16BE(2) : Infinity) : type === 6 ? (rfb.length >= 8 ? 8 + rfb.readUInt32BE(4) : Infinity) : 1)
          if (rfb.length < need) return
          const msg = rfb.subarray(0, need)
          rfb = rfb.subarray(need)
          if (type === 0) pf = { be: !!msg[6], rs: msg[14], gs: msg[15], bs: msg[16] }
          if (type === 4) vnc.keys.push({ down: !!msg[1], keysym: msg.readUInt32BE(4) })
          if (type === 5) vnc.pointer += 1
          if (type === 3) {
            const head = Buffer.alloc(16)
            head[0] = 0; head.writeUInt16BE(1, 2)
            head.writeUInt16BE(0, 4); head.writeUInt16BE(0, 6); head.writeUInt16BE(W, 8); head.writeUInt16BE(H, 10); head.writeInt32BE(0, 12)
            if (!msg[1]) send(Buffer.concat([head, frame(pf)])) // full update requests only; incremental ones get nothing new
          }
        }
      }
      socket.on('data', (chunk) => {
        inbuf = Buffer.concat([inbuf, chunk])
        while (inbuf.length >= 2) {
          const op = inbuf[0] & 15
          let len = inbuf[1] & 127
          let off = 2
          if (len === 126) { if (inbuf.length < 4) return; len = inbuf.readUInt16BE(2); off = 4 } else if (len === 127) { if (inbuf.length < 10) return; len = Number(inbuf.readBigUInt64BE(2)); off = 10 }
          const masked = inbuf[1] & 128
          if (inbuf.length < off + (masked ? 4 : 0) + len) return
          const mask = masked ? inbuf.subarray(off, off + 4) : null
          off += masked ? 4 : 0
          const payload = Buffer.from(inbuf.subarray(off, off + len))
          if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3]
          inbuf = inbuf.subarray(off + len)
          if (op === 8) { socket.end(Buffer.from([0x88, 2, 0x03, 0xe8])); return }
          if (op === 9) { socket.write(Buffer.concat([Buffer.from([0x8a, payload.length]), payload])); continue }
          if (op === 2 || op === 0) { rfb = Buffer.concat([rfb, payload]); onRfb() }
        }
      })
      socket.on('error', () => {})
    })
  }

  return { read, write, attachConsole, dropConsole, st, ruleOf, SYN, aptCase, ticket: ticketFor }
}
