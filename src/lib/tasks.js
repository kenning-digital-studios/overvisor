// SPDX-License-Identifier: AGPL-3.0-or-later
// The task tray's state machine (ACT-01). Pure: reduce(state, event) → state, no timers, no fetches (taskStore.js
// runs those). Every Proxmox task the console knows about is one entry:
//
//   started ─▶ running ─▶ ok | warnings | failed        (from the write's 202, then status polls or the task list)
//
// "Mine" are tasks started from this browser (they come with a label like "Shut down crm1"); the rest are cluster
// tasks of the last hour from GET /api/v1/tasks. The tray lists mine first.
//
// HA follow-through (OPS-01, from the first live ACT-01 test): for an HA-managed guest Proxmox answers a power
// request with an hastart/hastop task that ends OK at once; it only asks the HA manager. The LRM then runs the real
// qmstart/qmshutdown as root@pam seconds later, possibly on another node (ha-rebalance-on-start can qmigrate the guest
// first: VM 231, hastart on node4, then qmigrate node4→node5 and qmstart on node5). So when one of mine ha* tasks ends
// OK, the entry stays running and follows the guest: its HA state, its status and node, and the qm* tasks for that
// VMID on any node, until the guest reaches the requested state (ok), HA reports error or an LRM task fails (failed),
// or nothing settles within FOLLOW_MAX_S (warnings). Only then does it end, and so only then is there a toast.
//
// PROV-01: a job (create-as-template, deploy from a template) is several Proxmox tasks run one after another by the
// API. It is one tray entry with its steps; the tasks it started are not listed on their own.

import { guestWord } from './ct'
import { formatClock, formatTimestamp } from './time'

/** @typedef {import('../data/types').Task} Task */
/**
 * @typedef {{ want: 'running'|'stopped'|'moved', vmid: number, from: string, since: number, haState: string|null,
 *   haNode: string|null, status: string|null, node: string|null, moved: string|null, note: string|null,
 *   seen: boolean }} Follow
 */
/**
 * @typedef {'running'|'ok'|'warnings'|'failed'|'stopped'} Phase  stopped: only a job, by a person
 * @typedef {{ upid: string, node: string, type: string, id: string|null, user: string|null, by: string|null,
 *   starttime: number|null, endtime: number|null, phase: Phase, exitstatus: string|null, mine: boolean,
 *   overvisor: boolean, label: string, target: string, log: Array<{n: number, t: string}>, stopping: boolean,
 *   follow: Follow|null }} Entry
 * @typedef {{ id: string, kind: string, title: string, user: string|null, node: string|null, created: number,
 *   ended: number|null, status: string, chains: Array<{vmid: number, name: string, node: string, status: string,
 *   steps: Array<{key: string, label: string, status: string, upid: string|null, node: string|null, detail: string|null}>}>,
 *   phase: Phase, mine: boolean }} JobEntry
 * @typedef {{ byUpid: Record<string, Entry>, jobs: Record<string, JobEntry> }} State
 */

export const EMPTY = /** @type {State} */ ({ byUpid: {}, jobs: {} })
export const WINDOW_S = 3600
/** How long to follow HA after its task said OK before giving up with a warning (a migration can take minutes). */
export const FOLLOW_MAX_S = 15 * 60

// What each HA task asks for. hamigrate/harelocate: the guest ends up on another node.
const HA_WANT = { hastart: 'running', hastop: 'stopped', hashutdown: 'stopped', hamigrate: 'moved', harelocate: 'moved' }
// The LRM's own tasks for the guest (as root@pam, on whichever node holds it).
const LRM_TYPES = new Set(['qmstart', 'qmshutdown', 'qmstop', 'qmigrate', 'qmreboot', 'qmresume',
  'vzstart', 'vzshutdown', 'vzstop', 'vzmigrate', 'vzreboot'])
// HA states on the way somewhere: never "arrived" while in one of these.
const HA_MOVING = new Set(['migrate', 'relocate', 'request_stop', 'request_start', 'fence', 'recovery', 'freeze', 'queued'])
const MAX_LOG = 2000

const VERBS = {
  qmstart: 'Start', qmshutdown: 'Shut down', qmreboot: 'Reboot', qmstop: 'Stop', qmreset: 'Reset', qmsuspend: 'Suspend',
  qmresume: 'Resume', qmsnapshot: 'Snapshot', qmrollback: 'Roll back', qmdelsnapshot: 'Delete snapshot', vzdump: 'Backup',
  vzstart: 'Start', vzshutdown: 'Shut down', vzreboot: 'Reboot', vzstop: 'Stop', vzsuspend: 'Suspend', vzresume: 'Resume',
  vzsnapshot: 'Snapshot', vzrollback: 'Roll back', vzdelsnapshot: 'Delete snapshot', vzmigrate: 'Migrate', vzdestroy: 'Delete',
  vzclone: 'Clone', vzcreate: 'Create', vzrestore: 'Restore', vztemplate: 'Convert to template',
  qmigrate: 'Migrate', qmdestroy: 'Delete', qmconfig: 'Change config', qmclone: 'Clone', qmcreate: 'Create',
  hastart: 'Start (HA)', hastop: 'Stop (HA)', hamigrate: 'Migrate (HA)', hashutdown: 'Shut down (HA)', harelocate: 'Relocate (HA)',
  vncproxy: 'Console', vncshell: 'Shell', aptupdate: 'Update package lists', startall: 'Start all', stopall: 'Stop all',
}

/** "Shut down", "Backup", … for a Proxmox task type. */
export const verbOf = (type) => VERBS[type] ?? type ?? 'Task'

/**
 * LXC-01: how a sentence about the running task `held_by` starts: "Rollback has been running since 08:00". The task's name is the one of the lists; only
 * "Roll back" is a noun here, as in the API's own sentence about it. The day is there when it is not today.
 * @param {{ type: string, starttime: number }} task @param {number} [now] epoch seconds
 */
export function runningSince(task, now = Date.now() / 1000) {
  const verb = verbOf(task.type)
  const today = formatTimestamp(task.starttime).slice(0, 10) === formatTimestamp(now).slice(0, 10)
  return `${verb === 'Roll back' ? 'Rollback' : verb} has been running since ${today ? formatClock(task.starttime) : formatTimestamp(task.starttime)}`
}

/** LXC-01: the words for an activity row of a container's or an HA task; null where the list shows Proxmox's type alone, as for a VM's. */
export const ctTaskWords = (r) => (/^(vz(?!dump)|ha[a-z])/.test(r.task_type ?? '') && verbOf(r.action) !== r.action ? verbOf(r.action) : null)

/** The phase for Proxmox's exit status: none yet → running; "OK" → ok; "WARNINGS: n" → warnings; anything else failed. */
export function phaseOf(exitstatus) {
  if (exitstatus == null || exitstatus === '') return 'running'
  if (exitstatus === 'OK') return 'ok'
  if (/^WARNINGS/.test(exitstatus)) return 'warnings'
  return 'failed'
}

/** @param {Partial<Entry> & { upid: string }} e @returns {Entry} */
function entry(e) {
  const parts = e.upid.split(':')
  const given = Object.fromEntries(Object.entries(e).filter(([, v]) => v !== undefined))
  return {
    node: parts[1] ?? '', type: parts[5] ?? '', id: parts[6] || null, user: parts[7] ?? null, by: null,
    starttime: parts[4] ? parseInt(parts[4], 16) : null, endtime: null, phase: 'running', exitstatus: null, mine: false,
    overvisor: false, label: '', target: '', log: [], stopping: false, follow: null, ...given,
  }
}

const set = (state, e) => ({ ...state, byUpid: { ...state.byUpid, [e.upid]: e } })

/** A job's status as a tray phase: interrupted (the API restarted mid-job) counts as failed; stopped (by a person) is neither good nor bad. */
export const jobPhase = (status) => (status === 'running' || status === 'pending' ? 'running' : status === 'ok' ? 'ok' : status === 'warnings' || status === 'stopped' ? status : 'failed')

/** The step of a job that waits until its person signs in to Proxmox. @param {any} job */
const waitsAt = (job) => (job.status === 'running' ? job.chains?.flatMap((c) => c.steps ?? []).find((s) => s.status === 'waiting') : undefined)

/** @param {State} state @param {any} job @param {boolean} mine */
function setJob(state, job, mine) {
  if (!job?.id) return state
  const old = state.jobs?.[job.id]
  // the API's `mine`: this person's own job, wherever it was started
  const e = { ...job, phase: jobPhase(job.status), mine: mine || !!old?.mine, ...(waitsAt(job) ? { waits: true, own: job.mine === true } : {}) }
  if (old && JSON.stringify(old) === JSON.stringify(e)) return state
  return { ...state, jobs: { ...(state.jobs ?? {}), [job.id]: e } }
}

/** The UPIDs of the tasks jobs started (listed under their job, not on their own). */
export function childUpids(state) {
  const out = new Set()
  for (const j of Object.values(state.jobs ?? {})) for (const c of j.chains ?? []) for (const s of c.steps ?? []) if (s.upid) out.add(s.upid)
  return out
}

/**
 * The task `e` has ended with `exitstatus`. One of mine HA tasks that ended OK does not end the entry: it starts
 * following the guest. Returns the fields to merge.
 * @param {Entry} e @param {string} exitstatus @param {number|null} endtime
 */
function onTaskEnd(e, exitstatus, endtime) {
  const want = HA_WANT[e.type]
  const vmid = e.id && /^\d+$/.test(e.id) ? Number(e.id) : null
  if (e.follow) return {} // already following: the HA task's own end changes nothing, the follow decides
  if (e.mine && want && vmid != null && phaseOf(exitstatus) === 'ok') {
    return { phase: /** @type {Phase} */ ('running'), exitstatus: null, endtime: null,
      follow: { want, vmid, from: e.node, since: e.starttime ?? 0, haState: null, haNode: null, status: null, node: null,
        moved: null, note: 'Waiting for the HA manager', seen: false } }
  }
  return { phase: phaseOf(exitstatus), exitstatus, endtime }
}

/** The LRM's tasks for a followed guest: qm* (a container's vz*) for its VMID, on any node, started since the HA task. */
export function relatedTasks(state, e) {
  const f = e.follow
  if (!f) return []
  return Object.values(state.byUpid)
    .filter((t) => t.upid !== e.upid && LRM_TYPES.has(t.type) && t.id === String(f.vmid) && (t.starttime ?? 0) >= f.since - 2)
    .sort((a, b) => (a.starttime ?? 0) - (b.starttime ?? 0))
}

/**
 * Where a followed guest is: running (keep following), ok, failed or warnings. Pure.
 * @param {State} state @param {Entry} e @param {number|null} now
 * @returns {Entry}
 */
function judge(state, e, now) {
  const f = e.follow
  if (!f || e.phase !== 'running') return e
  const lrm = relatedTasks(state, e)
  const running = lrm.filter((t) => t.phase === 'running')
  const failed = lrm.find((t) => t.phase === 'failed')
  const where = f.haNode ?? f.node
  const moved = where && where !== f.from ? where : f.moved
  const lastLrm = lrm[lrm.length - 1]
  const verb = (t) => `${/^vz/.test(t.type) ? verbOf(t.type) : t.type} on ${t.node}`
  let note = running.length ? `${verb(running[0])} running` : lastLrm ? `${verb(lastLrm)}: ${RESULT_TEXT[lastLrm.phase]}` : 'Waiting for the HA manager'
  if (moved) note = `HA moved it to ${moved}. ${note}`
  const next = { ...f, moved, note }
  const end = (phase, exitstatus) => ({ ...e, follow: next, phase, exitstatus, endtime: now ?? e.endtime })
  if (f.haState === 'error') return end('failed', `HA reports an error for ${f.sid ?? `vm:${f.vmid}`}${lastLrm?.exitstatus && lastLrm.phase === 'failed' ? `: ${lastLrm.exitstatus}` : ''}`)
  if (failed) return end('failed', `${verb(failed)} failed: ${failed.exitstatus ?? 'unknown'}`)
  const settled = f.seen && !running.length && !HA_MOVING.has(f.haState ?? '')
  const arrived = f.want === 'moved' ? !!moved && f.status != null && (f.haState === 'started' || f.haState === 'stopped')
    : f.status === f.want && (f.haState == null || f.haState === (f.want === 'running' ? 'started' : 'stopped'))
  if (settled && arrived && (f.want !== 'moved' || f.node === f.haNode)) return end('ok', 'OK')
  if (now != null && f.since && now - f.since > FOLLOW_MAX_S) {
    return end('warnings', `HA has not finished after ${Math.round(FOLLOW_MAX_S / 60)} minutes (HA state ${f.haState ?? 'unknown'}, guest ${f.status ?? 'unknown'}); see the HA page`)
  }
  return { ...e, follow: next }
}

/** Re-judge every followed entry. */
function judgeAll(state, now) {
  let next = state
  for (const e of Object.values(state.byUpid)) {
    if (!e.follow || e.phase !== 'running') continue
    const j = judge(next, e, now)
    if (j !== e) next = set(next, j)
  }
  return next
}

/**
 * @param {State} state
 * @param {{ type: 'started', upid: string, node: string, label: string, target: string, by?: string|null }
 *   | { type: 'list', tasks: Task[], now?: number }
 *   | { type: 'status', task: Task }
 *   | { type: 'log', upid: string, lines: Array<{n: number, t: string}> }
 *   | { type: 'stopping', upid: string }
 *   | { type: 'cluster', haStatus: Array<Record<string, any>>, resources: Array<Record<string, any>>, now?: number }
 *   | { type: 'tick', now: number }
 *   | { type: 'prune', now: number }
 *   | { type: 'job', job: any, mine?: boolean }
 *   | { type: 'jobs', jobs: any[] }} ev
 * @returns {State}
 */
export function reduce(state, ev) {
  switch (ev.type) {
    case 'started': {
      const old = state.byUpid[ev.upid]
      const e = entry({ ...old, upid: ev.upid, node: ev.node, label: ev.label, target: ev.target, mine: true,
        overvisor: true, by: ev.by ?? old?.by ?? null, phase: old?.phase ?? 'running' })
      // A very short task may be listed as ended before its start is handled. Judge that end again now that it is mine:
      // an HA task's OK is only the request.
      const early = old && !old.mine && old.phase !== 'running'
      return set(state, early ? { ...e, ...onTaskEnd(e, old.exitstatus ?? 'unknown', old.endtime) } : e)
    }
    case 'list': {
      let next = state
      for (const t of ev.tasks) {
        if (!t?.upid) continue
        const old = next.byUpid[t.upid]
        const base = entry({
          ...old, upid: t.upid, node: t.node ?? old?.node, type: t.type ?? old?.type, id: t.id || old?.id,
          user: t.user ?? old?.user, by: t.by ?? old?.by, starttime: t.starttime ?? old?.starttime,
          overvisor: !!t.overvisor || !!old?.overvisor,
        })
        // The list says "status" only once a task has ended (its exit status).
        const ending = t.status && (!old || old.phase === 'running')
        next = set(next, ending ? { ...base, ...onTaskEnd(base, t.status, t.endtime ?? null) } : base)
      }
      return judgeAll(next, ev.now ?? null)
    }
    case 'status': {
      const t = ev.task
      const old = state.byUpid[t.upid]
      const base = entry({ ...old, upid: t.upid, node: t.node ?? old?.node, type: t.type ?? old?.type,
        by: t.by ?? old?.by, starttime: t.starttime ?? old?.starttime })
      if (t.status !== 'stopped') return set(state, { ...base, phase: base.follow ? base.phase : 'running' })
      if (old && old.phase !== 'running' && !old.follow) return state
      const done = { ...base, ...onTaskEnd(base, t.exitstatus ?? 'unknown', t.endtime ?? null) }
      return judgeAll(set(state, { ...done, stopping: done.phase === 'running' && !!old?.stopping && !done.follow }), null)
    }
    case 'cluster': {
      // What the HA manager and the resource list say now, for the guests being followed.
      let next = state
      for (const e of Object.values(state.byUpid)) {
        if (!e.follow || e.phase !== 'running') continue
        const f = e.follow
        const svc = (ev.haStatus ?? []).find((h) => h.type === 'service' && (h.sid === `vm:${f.vmid}` || h.sid === `ct:${f.vmid}`))
        const res = (ev.resources ?? []).find((r) => r.vmid === f.vmid)
        next = set(next, { ...e, follow: { ...f, ...(svc ? { sid: svc.sid } : {}), haState: svc ? svc.state : f.haState, haNode: svc?.node ?? f.haNode,
          status: res?.status ?? f.status, node: res?.node ?? f.node, seen: true } })
      }
      return judgeAll(next, ev.now ?? null)
    }
    case 'log': {
      const old = state.byUpid[ev.upid]
      if (!old) return state
      const last = old.log.length ? old.log[old.log.length - 1].n : 0
      const fresh = ev.lines.filter((l) => typeof l?.n === 'number' && l.n > last)
      if (!fresh.length) return state
      return set(state, { ...old, log: [...old.log, ...fresh].slice(-MAX_LOG) })
    }
    case 'stopping': {
      const old = state.byUpid[ev.upid]
      return old ? set(state, { ...old, stopping: true }) : state
    }
    case 'tick':
      return judgeAll(state, ev.now)
    case 'prune': {
      // Keep everything running, everything of mine, and the cluster's tasks of the last hour.
      const keep = Object.values(state.byUpid).filter((e) => e.phase === 'running' || e.mine || (e.starttime ?? 0) >= ev.now - WINDOW_S)
      const jobs = Object.values(state.jobs ?? {}).filter((j) => j.phase === 'running' || j.mine || (j.created ?? 0) >= ev.now - WINDOW_S)
      return { byUpid: Object.fromEntries(keep.map((e) => [e.upid, e])), jobs: Object.fromEntries(jobs.map((j) => [j.id, j])) }
    }
    case 'job':
      return setJob(state, ev.job, !!ev.mine)
    case 'jobs': {
      let next = state
      for (const j of ev.jobs ?? []) next = setJob(next, j, false)
      return next
    }
    default:
      return state
  }
}

/** Tasks that were running in `prev` and have ended in `next` (for the toast and the refetch), and those that had already
 * ended when they became mine: nobody has been told about them yet. */
export function ended(prev, next) {
  return Object.values(next.byUpid).filter((e) => {
    const was = prev.byUpid[e.upid]
    return e.phase !== 'running' && was && (was.phase === 'running' || (e.mine && !was.mine))
  })
}

/**
 * The tray's order: Overvisor's tasks first (started from this browser, or by anyone through Overvisor; newest
 * first), then the rest of the cluster's tasks of the last hour (newest first).
 */
export function visible(state, now) {
  const kids = childUpids(state)
  const all = Object.values(state.byUpid).filter((e) => !kids.has(e.upid))
  const newest = (a, b) => (b.starttime ?? 0) - (a.starttime ?? 0)
  const ours = (e) => e.mine || e.overvisor
  const recent = (e) => e.phase === 'running' || (e.starttime ?? 0) >= now - WINDOW_S
  const mine = all.filter((e) => ours(e) && (e.mine || recent(e))).sort(newest)
  const rest = all.filter((e) => !ours(e) && recent(e)).sort(newest)
  return [...mine, ...rest].slice(0, 60)
}

export function runningCount(state) {
  const kids = childUpids(state)
  return Object.values(state.byUpid).filter((e) => e.phase === 'running' && !kids.has(e.upid)).length
    + Object.values(state.jobs ?? {}).filter((j) => j.phase === 'running').length
}

/**
 * Mine and still running: the ones to poll every 2 s. Not those whose HA task ended and that now follow the guest
 * (OPS-01), nor a job's own tasks (PROV-01: followed through the job).
 */
export function toPoll(state) {
  const kids = childUpids(state)
  return Object.values(state.byUpid).filter((e) => e.mine && e.phase === 'running' && !e.follow && !kids.has(e.upid))
}

/** Mine and following HA: while there are any, the HA status, the resources and the task list are read every 2 s. */
export const following = (state) => Object.values(state.byUpid).filter((e) => e.follow && e.phase === 'running')

/** Jobs to poll every 2 s: every running one (they are Overvisor's). */
export const jobsToPoll = (state) => Object.values(state.jobs ?? {}).filter((j) => j.phase === 'running')

/** Jobs that were running in `prev` and have ended in `next`. */
export function jobsEnded(prev, next) {
  return Object.values(next.jobs ?? {}).filter((j) => j.phase !== 'running' && prev.jobs?.[j.id]?.phase === 'running')
}

/** The tray's jobs: started from this browser first, then the others of the last hour; newest first. */
export function visibleJobs(state, now) {
  const all = Object.values(state.jobs ?? {})
  const newest = (a, b) => (b.created ?? 0) - (a.created ?? 0)
  const recent = (j) => j.phase === 'running' || (j.created ?? 0) >= now - WINDOW_S
  return [...all.filter((j) => j.mine).sort(newest), ...all.filter((j) => !j.mine && recent(j)).sort(newest)].slice(0, 20)
}

/** "2 of 3 VMs done · cloning lab-k8s-3" for a job row. */
export function jobProgress(j) {
  const chains = j.chains ?? []
  const done = chains.filter((c) => ['ok', 'warnings'].includes(c.status)).length
  const cur = chains.find((c) => c.status === 'running')
  const step = cur?.steps.find((s) => s.status === 'running')
  const total = chains.reduce((n, c) => n + c.steps.length, 0)
  const finished = chains.reduce((n, c) => n + c.steps.filter((s) => !['pending', 'running', 'waiting'].includes(s.status)).length, 0)
  return {
    pct: total ? Math.round((finished / total) * 100) : 0,
    line: chains.length > 1 ? `${done} of ${chains.length} VMs done${cur && step ? ` · ${j.kind === 'import' ? 'importing' : step.label.toLowerCase()} ${cur.name}` : ''}` : (step ? `${step.label}…` : waitsAt(j)?.detail ?? null),
  }
}

/** "Shut down crm1" for mine; "Backup · VM 218" for the cluster's. `word`: "CT" where the page knows that it is one. */
export function titleOf(e, word = 'VM') {
  if (e.label) return e.label
  return `${verbOf(e.type)}${e.id ? ` · ${/^\d+$/.test(e.id) ? `${word} ${e.id}` : e.id}` : ''}`
}

/**
 * LXC-01: what the guest of a task is. A container's own tasks say so by their type; a backup, a console or an HA task names
 * only the ID, so the guest list decides, and an ID that is not in it is a "Guest".
 * @param {{ type?: string, id?: string|null }} e @param {Array<{ vmid: number, type?: string }>|null} [guests]
 */
export function wordOf(e, guests) {
  if (/^vz(?!dump)/.test(e.type ?? '')) return 'CT'
  if (/^qm/.test(e.type ?? '')) return 'VM'
  const g = guests?.find((x) => x.vmid === Number(e.id))
  return g ? guestWord(g.type) : 'Guest'
}

/** Who: the overvisor user for tasks it started, else Proxmox's user (root@pam, …). */
export const whoOf = (e) => e.by ?? (e.overvisor ? 'overvisor' : e.user ?? '—')

/**
 * Progress from the log tail: the newest percentage Proxmox printed (vzdump, migrate, clone do), and the last line.
 * @returns {{ pct: number|null, line: string|null }}
 */
export function progressOf(e) {
  for (let i = e.log.length - 1; i >= Math.max(0, e.log.length - 30); i--) {
    const m = /(\d{1,3}(?:\.\d+)?)\s?%/.exec(e.log[i].t)
    if (m && Number(m[1]) <= 100) return { pct: Number(m[1]), line: e.log[e.log.length - 1]?.t ?? null }
  }
  return { pct: null, line: e.log[e.log.length - 1]?.t ?? null }
}

export const RESULT_TEXT = { running: 'Running', ok: 'OK', warnings: 'Finished with warnings', failed: 'Failed', stopped: 'Stopped' }

/** The chip's words: "Waiting for HA" while following. */
export const chipText = (e) => (e.waits ? 'Waiting' : e.phase === 'running' && e.follow ? 'Waiting for HA' : RESULT_TEXT[e.phase])

/** The VMID a task is about, when its id is one. */
export const vmidOf = (e) => (e.id && /^\d+$/.test(e.id) ? Number(e.id) : null)
