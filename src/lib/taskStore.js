// SPDX-License-Identifier: AGPL-3.0-or-later
// The task tray at run time (ACT-01): holds the state from tasks.js, and polls.
//   - every 2 s, for each task started from this browser that is still running: its status and the new log lines;
//   - every 10 s: the cluster's task list of the last hour (Overvisor's and everyone else's);
//   - every 2 s while one of mine follows HA (OPS-01, tasks.js): the HA status, the resources and the task list.
// When a task ends: a toast with the result, and invalidate() so the pages showing that guest refetch.
// Polling pauses while the tab is hidden (as the fleet polling does) and only runs in a live build.
import { useSyncExternalStore } from 'react'
import { IS_LIVE, opsFor, readerFor } from '../data'
import { currentCluster, isLost, onClusterChange, onClusterLost } from './cluster'
import { invalidate } from './invalidate'
import { EMPTY, RESULT_TEXT, ended, following, jobsEnded, jobsToPoll, reduce, titleOf, toPoll, vmidOf } from './tasks'
import { toast } from './toasts'

export const STATUS_MS = 2000
export const LIST_MS = 10_000

// CLU-01: one tray per cluster. The tray shows (and polls) the cluster being looked at; another cluster's entries wait
// where they are and resume when it is looked at again. Every poll keeps the cluster it was made for, so an answer that
// arrives after a switch lands in its own cluster's tray.
const states = /** @type {Map<string, any>} */ (new Map())
let state = EMPTY
const listeners = new Set()
let timer = null
let ticks = 0
let busy = false
onClusterChange((cid) => {
  state = states.get(cid ?? currentCluster()) ?? EMPTY
  ticks = 0
  listeners.forEach((l) => l())
})

onClusterLost((cid) => {
  states.delete(cid)
  if (cid === currentCluster()) state = EMPTY
  listeners.forEach((l) => l())
})

function dispatch(ev, cid = currentCluster()) {
  if (isLost(cid)) return
  const mine = cid === currentCluster()
  const prev = mine ? state : (states.get(cid) ?? EMPTY)
  const next = reduce(prev, ev)
  if (next === prev) return
  states.set(cid, next)
  if (!mine) return
  state = next
  for (const e of ended(prev, state)) onEnded(e)
  for (const j of jobsEnded(prev, state)) onJobEnded(j)
  listeners.forEach((l) => l())
}

function onJobEnded(j) {
  for (const c of j.chains ?? []) invalidate({ vmid: c.vmid, node: c.node })
  invalidate({ vmid: null, node: null })
  if (!j.mine) return
  const tone = { ok: 'ok', warnings: 'warn', stopped: 'info' }[j.phase] ?? 'error'
  const failed = (j.chains ?? []).flatMap((c) => c.steps.filter((s) => s.status === 'failed').map((s) => `${c.name}: ${s.detail ?? s.label}`))
  toast({ tone, title: `${j.title}: ${RESULT_TEXT[j.phase]}`, body: (j.phase !== 'ok' && j.source?.outcome?.text) || failed[0], job: j.id })
}

function onEnded(e) {
  invalidate({ vmid: vmidOf(e), node: e.node })
  if (!e.mine) return
  const tone = e.phase === 'ok' ? 'ok' : e.phase === 'warnings' ? 'warn' : 'error'
  if (e.follow) invalidate({ vmid: e.follow.vmid, node: e.follow.moved ?? e.node })
  const moved = e.follow?.moved ? `HA moved it to ${e.follow.moved}.` : null
  const body = [moved, e.phase === 'ok' ? null : e.exitstatus].filter(Boolean).join(' ')
  toast({ tone, title: `${titleOf(e)}: ${RESULT_TEXT[e.phase]}`, body: body || undefined, upid: e.upid })
}

async function tick() {
  if (busy || (typeof document !== 'undefined' && document.hidden)) return
  busy = true
  const cid = currentCluster()
  const ops = opsFor(cid)
  const dispatch_ = (ev) => dispatch(ev, cid)
  try {
    const polls = toPoll(state).map(async (e) => {
      try {
        const [st, lines] = await Promise.all([ops.taskStatus(e.node, e.upid), ops.taskLog(e.node, e.upid, e.log.length ? e.log[e.log.length - 1].n : 0)])
        dispatch_({ type: 'log', upid: e.upid, lines })
        dispatch_({ type: 'status', task: { ...st, upid: e.upid } })
      } catch { /* the next tick tries again */ }
    })
    const now = () => Date.now() / 1000
    const follow = following(state).length > 0
    if (follow) {
      polls.push(readerFor(cid).then((r) => Promise.all([r.getHaStatus(), r.getClusterResources()]))
        .then(([haStatus, resources]) => dispatch_({ type: 'cluster', haStatus, resources, now: now() }), () => {}))
    }
    for (const j of jobsToPoll(state)) {
      polls.push(ops.getJob(j.id).then((job) => dispatch_({ type: 'job', job }), () => {}))
    }
    if (follow || ticks % (LIST_MS / STATUS_MS) === 0) {
      polls.push(ops.listTasks(now() - 3600).then((tasks) => dispatch_({ type: 'list', tasks, now: now() }), () => {}))
    }
    if (ticks % (LIST_MS / STATUS_MS) === 0) {
      polls.push(ops.listJobs(now() - 3600).then((jobs) => dispatch_({ type: 'jobs', jobs }), () => {}))
    }
    if (ticks % (LIST_MS / STATUS_MS) === 0) dispatch_({ type: 'prune', now: now() })
    if (follow) dispatch_({ type: 'tick', now: now() })
    ticks += 1
    await Promise.all(polls)
  } finally {
    busy = false
  }
}

function ensureRunning() {
  if (timer || !IS_LIVE) return
  timer = setInterval(tick, STATUS_MS)
  tick()
}

function subscribe(fn) {
  listeners.add(fn)
  ensureRunning()
  return () => listeners.delete(fn)
}

export function useTaskState() {
  return useSyncExternalStore(subscribe, () => state)
}

/**
 * Put a task the API just started in the tray, and poll it.
 * @param {import('../data/types').TaskStarted} started
 * @param {{ label: string, target: string, by?: string|null, vmid?: number|null }} what
 */
export function trackTask(started, what) {
  dispatch({ type: 'started', upid: started.upid, node: started.node, label: what.label, target: what.target, by: what.by ?? null })
  // The write itself changed the guest (status, lock): refetch now, and again when the task ends.
  invalidate({ vmid: what.vmid ?? null, node: started.node })
  ensureRunning()
  setTimeout(tick, 300)
}

/**
 * LXC-01: a change for which Proxmox starts a task and does not say which (a container that becomes a template). `send` it, then look in the task
 * list for the guest's new task of the type that the answer names (`task`; else `type`), and track it as any other. Not found within a minute: that is
 * said, and the pages read again. When the list cannot be read before the change, an old task could be taken for the new one: then nothing is
 * followed, and the answer has `followed: false` for the caller to say so.
 * @param {{ type?: string, vmid: number, node: string }} task @param {() => Promise<any>} send @param {{ label: string, target: string, by?: string|null }} what
 */
export async function trackListed({ type, vmid, node }, send, what) {
  const cid = currentCluster()
  const ops = opsFor(cid)
  const list = async () => (await ops.listTasks()).filter((t) => String(t.id) === String(vmid))
  const before = await list().then((ts) => new Set(ts.map((t) => t.upid)), () => null)
  const out = await send()
  invalidate({ vmid, node })
  if (!before) return { ...out, followed: false }
  const wanted = out?.task ?? type
  ;(async () => {
    for (const until = Date.now() + 60_000; Date.now() < until; await new Promise((r) => setTimeout(r, STATUS_MS))) {
      const t = (await list().catch(() => [])).find((x) => x.type === wanted && !before.has(x.upid))
      if (currentCluster() !== cid) return
      if (t) { trackTask({ upid: t.upid, node: t.node ?? node }, { ...what, vmid }); return }
    }
    if (currentCluster() !== cid) return
    invalidate({ vmid, node })
    toast({ tone: 'warn', title: `${what.label}: its task was not found, look at the container` })
  })()
  return out
}

/**
 * Put a job the API just started in the tray (one entry, its steps under it), and poll it.
 * @param {string} id @param {{ title: string, kind?: string, chains?: any[] }} what
 */
export function trackJob(id, what) {
  dispatch({ type: 'job', mine: true, job: { id, title: what.title, ...(what.kind ? { kind: what.kind } : {}), status: 'running', created: Date.now() / 1000, chains: what.chains ?? [] } })
  ensureRunning()
  setTimeout(tick, 300)
}

/** Follow a job opened from a link (the progress page): read it once, then the tray polls it while it runs. */
export async function followJob(id) {
  const job = await opsFor(currentCluster()).getJob(id)
  dispatch({ type: 'job', job })
  const known = jobOf(state, id)
  ensureRunning()
  return known
}

/** Make a job step's task known to the tray, so its log can be opened (TaskLogDialog reads it from the tray). */
export function knowTask(upid, node) {
  if (!state.byUpid[upid]) dispatch({ type: 'list', tasks: [{ upid, node, overvisor: true }] })
}

/** The job as the tray knows it (the progress page reads it from here, so there is one poller). */
export const jobOf = (state, id) => state.jobs?.[id] ?? null

export async function stopTask(e) {
  dispatch({ type: 'stopping', upid: e.upid })
  await opsFor(currentCluster()).stopTask(e.node, e.upid)
}

/** Load a task's log from the start (the log viewer for a cluster task that is not polled). */
export async function loadLog(e) {
  const lines = await opsFor(currentCluster()).taskLog(e.node, e.upid, e.log.length ? e.log[e.log.length - 1].n : 0)
  dispatch({ type: 'log', upid: e.upid, lines })
  if (e.phase === 'running' && !e.mine) {
    const st = await opsFor(currentCluster()).taskStatus(e.node, e.upid)
    dispatch({ type: 'status', task: { ...st, upid: e.upid } })
  }
}

/** For tests. */
export function _reset() { state = EMPTY; states.clear(); ticks = 0; if (timer) clearInterval(timer); timer = null }

/** Make sure the store knows a task by its UPID (the Activity page opens its log from a link). */
export function seeTask(upid) {
  if (state.byUpid[upid]) return
  const p = upid.split(':')
  dispatch({ type: 'list', tasks: [{ upid, node: p[1], type: p[5], id: p[6] || null, user: p[7], starttime: parseInt(p[4], 16) }] })
}
