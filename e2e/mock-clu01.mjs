// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01: the mock's other clusters. acme-lab is the example data (every route in mock-api.mjs, under
// /api/v1/clusters/acme-lab/… and the old /api/v1/… aliases); lab2 is a small read-only cluster
// (fixtures/clu-01-synthetic/lab2.json: no ops token, so every change answers 503 writes_not_configured with its
// reason); edge is a cluster that does not answer. /api/v1/clusters, /cluster/overview and /cluster/rrd answer what
// api/tests/test_clu01_fixtures.py wrote from the API's own model.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { NOT_CONNECTED, demoCopies } from '../src/data/demoCopies.js'

export function createClu01({ root, fetchedAt }) {
  const J = (name) => JSON.parse(readFileSync(join(root, 'fixtures/clu-01-synthetic', `${name}.json`), 'utf8'))
  const REG = J('clusters')
  const LAB2 = J('lab2')
  const SETS = { one: ['acme-lab'], two: ['acme-lab', 'lab2'], three: ['acme-lab', 'lab2', 'edge'] }

  /** The session's registry (/__mock/clusters?set=one|two|three; two by default). */
  const idsOf = (S) => SETS[S.clusters ?? 'two']
  function registry(S) {
    const ids = idsOf(S)
    const rows = REG.data.filter((r) => ids.includes(r.id)).map((r) => (r.summary ? { ...r, summary: { ...r.summary, fetched_at: fetchedAt() } } : r))
    return { ...REG, data: rows, attention: REG.attention.filter((id) => ids.includes(id)), order: REG.order.filter((id) => ids.includes(id)), fetched_at: fetchedAt() }
  }

  /** /api/v1/clusters/<cid>/<rest> → { cid, rest }; the old routes → acme-lab. Null for /api/v1/clusters itself. */
  function split(pathname) {
    const m = /^\/api\/v1\/clusters\/([a-z][a-z0-9-]{1,30})(\/.*)?$/.exec(pathname)
    if (m) return { cid: m[1], rest: m[2] ?? '' }
    if (pathname === '/api/v1/clusters') return null
    return { cid: 'acme-lab', rest: pathname.slice('/api/v1'.length), alias: true }
  }

  const bal = (h) => `${Math.round((h.fit.free ?? 0) / 2 ** 30)} GiB`
  const ok = (data, extra = {}) => ({ status: 200, body: { data, fetched_at: fetchedAt(), stale: false, ...extra } })
  const VIEW = { 'acme-lab': () => J('overview-acme-lab'), lab2: () => J('overview-lab2') }

  /** BKP-01: the generated answer, moved in time so that it was read just now (ages and "late" stay as they are). */
  function backups(cid) {
    const b = J(`backups-${cid}`)
    // The screenshots' clock is the example's own day: nothing to move, and a run of a 20:00 job stays at 20:00.
    const d = process.env.CLOCK_OFFSET_MS ? 0 : Math.round(fetchedAt() - b.fetched_at)
    const TIMES = new Set(['ctime', 'started', 'ended', 'next_run', 'due'])
    const moved = JSON.parse(JSON.stringify(b.data), (k, v) => (TIMES.has(k) && typeof v === 'number' ? v + d : v))
    return { status: 200, body: { ...b, data: moved, fetched_at: fetchedAt() } }
  }

  /** The cluster view's routes for acme-lab and lab2. */
  function view(cid, rest, query) {
    if (rest === '/cluster/overview') {
      const o = VIEW[cid]?.()
      return o && { status: 200, body: { ...o, fetched_at: fetchedAt() } }
    }
    if (rest === '/cluster/backups') {
      return backups(cid)
    }
    if (rest === '/cluster/backup-copies') {
      // BKP-03: acme-lab has an invented backup server; lab2 has none.
      const b = backups(cid).body
      return ok(cid === 'acme-lab' ? demoCopies(b.data, b.fetched_at) : NOT_CONNECTED)
    }
    if (rest === '/cluster/rrd') {
      const tf = query.get('timeframe') ?? 'hour'
      if (!['hour', 'day', 'week'].includes(tf)) return { status: 422, body: { detail: 'timeframe' } }
      const r = J(`rrd-${cid}-${tf}`)
      // Shift the series so it ends now (the files were written at a fixed time).
      const last = Math.max(...r.data.cluster.map((p) => p.time))
      const d = Math.floor(Date.now() / 1000) - last
      const shift = (ps) => ps.map((p) => ({ ...p, time: p.time + d }))
      return ok({ cluster: shift(r.data.cluster), nodes: Object.fromEntries(Object.entries(r.data.nodes).map(([k, v]) => [k, shift(v)])) })
    }
    return undefined
  }

  // lab2's guests as a VM page reads them (config, status, snapshots).
  const lab2Guest = (vmid) => {
    const r = LAB2.cluster_resources.find((x) => x.vmid === vmid && (x.type === 'qemu' || x.type === 'lxc'))
    if (!r) return null
    return {
      r,
      config: { name: r.name, cores: r.maxcpu ?? 2, memory: Math.round((r.maxmem ?? 2 ** 31) / 2 ** 20), ostype: 'l26', scsi0: `local-lvm:vm-${vmid}-disk-0,size=32G`, net0: 'virtio=BC:24:11:00:02:01,bridge=vmbr0', digest: 'ab'.repeat(20), ...(r.tags ? { tags: r.tags } : {}) },
      status: { vmid, name: r.name, status: r.status, cpu: r.cpu ?? 0, cpus: r.maxcpu ?? 2, mem: r.mem ?? 0, maxmem: r.maxmem ?? 0, uptime: r.uptime ?? 0, qmpstatus: r.status, ha: { managed: 0 } },
    }
  }

  /** One lab2 request (GET reads; anything else is refused as the API refuses a cluster without an ops token). */
  function lab2(method, rest, query) {
    const me = LAB2.me
    if (rest === '/me') return { status: 200, body: { ...me, user: 'admin@acme.example', name: 'Acme Admin' } }
    if (method !== 'GET') return { status: 503, body: { error: 'writes_not_configured', detail: me.writes_reason } }
    const v = view('lab2', rest, query)
    if (v) return v
    const map = {
      '/cluster/resources': LAB2.cluster_resources, '/cluster/status': LAB2.cluster_status, '/cluster/ha/status': LAB2.ha_status,
      '/cluster/ha/rules': LAB2.ha_rules, '/nodes': LAB2.nodes, '/storage/config': LAB2.storage_cfg, '/remotes': [],
    }
    if (rest in map) return ok(map[rest])
    if (rest === '/meta') return { status: 200, body: { version: 'mock', ref: null, endpoint_in_use: 'https://10.20.0.31:8006', pve_version: '9.2.4', fetched_at: fetchedAt(), stale: false } }
    if (rest === '/live') return ok({ cluster_resources: LAB2.cluster_resources, guests: {}, nodes: {} })
    if (rest.startsWith('/tasks') || rest.startsWith('/jobs')) return ok([])
    if (rest === '/alerts') return { status: 200, body: { data: [], configured: false, stale: false } }
    if (rest === '/ips') return ok([])
    let m
    if ((m = /^\/nodes\/(lab-[ab])\/storage$/.exec(rest))) return ok([])
    if ((m = /^\/vms\/(lab-[ab])\/(\d+)$/.exec(rest))) {
      const g = lab2Guest(Number(m[2]))
      if (!g || g.r.node !== m[1]) return { status: 404, body: { error: 'not_found', detail: 'no such guest' } }
      return ok({ config: g.config, status: g.status, snapshots: [{ name: 'current', description: 'You are here!', running: g.r.status === 'running' ? 1 : 0 }] })
    }
    if ((m = /^\/vms\/(lab-[ab])\/(\d+)\/rrd$/.exec(rest))) return ok([])
    if ((m = /^\/vms\/(lab-[ab])\/(\d+)\/ips$/.exec(rest))) return ok({ interfaces: [], reason: 'not configured' })
    if ((m = /^\/vms\/(lab-[ab])\/(\d+)\/pending$/.exec(rest))) return ok([])
    return { status: 404, body: { detail: 'Not Found' } }
  }

  /**
   * Route one /api/ request. Returns { status, body } when this module answers it, else { cid, rest } for mock-api.mjs
   * to answer as acme-lab.
   */
  function handle(S, method, pathname, query) {
    const sp = split(pathname)
    if (!sp) return method === 'GET' ? { status: 200, body: registry(S) } : { status: 405, body: { detail: 'Method Not Allowed' } }
    const ids = idsOf(S)
    if (!ids.includes(sp.cid)) return { status: 404, body: { error: 'unknown_cluster', detail: `No cluster ${sp.cid}` } }
    if (sp.cid === 'edge') return { status: 503, body: { error: 'cluster_unreachable', detail: 'No endpoint of edge answered' } }
    if (sp.cid === 'lab2') return lab2(method, sp.rest, query)
    if (method === 'GET') {
      const v = view('acme-lab', sp.rest, query)
      if (v) return v
      // TIER-01: tierguard's holds (fixtures/clu-01-synthetic/held-acme-lab.json, invented); a guest the session has
      // started leaves the list. ?fit=no (on the session: /__mock/held?fit=no) makes every one not fit.
      if (sp.rest === '/cluster/tiers/held') {
        const started = S.heldStarted ?? new Set()
        const base = J('held-acme-lab').data
        const all = S.heldCt ? [...base, { ...base[0], sid: 'ct:313', vmid: 313, name: 'wiki1', node: 'node1' }] : base
        const rows = all.filter((h) => !started.has(h.vmid))
          .map((h) => (S.heldFit === 'no' ? { ...h, fit: { ...h.fit, fits: false, why: `${bal(h)} free on ${h.fit.node}, needs more: starting it would overcommit` } } : h))
        return ok(rows)
      }
    }
    // TIER-01: the normal start (the mock answers it below as acme-lab) takes a held guest off the list
    const pm = /^\/(?:vms|cts)\/node\d\/(\d+)\/power$/.exec(sp.rest)
    if (method === 'POST' && pm) (S.heldStarted ??= new Set()).add(Number(pm[1]))
    return { cid: sp.cid, rest: sp.rest }
  }

  return { handle, registry }
}
