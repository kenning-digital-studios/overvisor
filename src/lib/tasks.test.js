// SPDX-License-Identifier: AGPL-3.0-or-later
// ACT-01: the task tray's state machine, the typed confirmation and the write gate.
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { confirmMatches } from './confirm'
import { roleLabel, writeGate } from './session'
import { EMPTY, chipText, ended, jobProgress, phaseOf, progressOf, reduce, runningCount, runningSince, titleOf, toPoll, visible, whoOf } from './tasks'

const T0 = 1_791_188_200
const upid = (node, type, id, user = 'overvisor-ops@pve!console', start = T0) =>
  `UPID:${node}:00001001:00003001:${start.toString(16).toUpperCase().padStart(8, '0')}:${type}:${id}:${user}:`
const MINE = upid('node4', 'qmshutdown', '214')
const ROOT = upid('node2', 'vzdump', '', 'root@pam', T0 - 600)

describe('phases from Proxmox exit statuses', () => {
  it('none → running, OK → ok, WARNINGS → warnings, anything else → failed', () => {
    expect([phaseOf(undefined), phaseOf(''), phaseOf('OK'), phaseOf('WARNINGS: 2'), phaseOf('unexpected status'), phaseOf('VM is locked')])
      .toEqual(['running', 'running', 'ok', 'warnings', 'failed', 'failed'])
  })
})

describe('task tray state machine', () => {
  const started = reduce(EMPTY, { type: 'started', upid: MINE, node: 'node4', label: 'Shut down crm1', target: 'crm1 on node4', by: 'me@x' })

  it('a started task is mine, running, labelled, and polled', () => {
    const e = started.byUpid[MINE]
    expect(e).toMatchObject({ mine: true, phase: 'running', label: 'Shut down crm1', node: 'node4', type: 'qmshutdown', id: '214', starttime: T0, by: 'me@x' })
    expect(toPoll(started).map((x) => x.upid)).toEqual([MINE])
    expect(runningCount(started)).toBe(1)
  })

  it('status polls move it to ok, and ended() reports it once', () => {
    const still = reduce(started, { type: 'status', task: { upid: MINE, status: 'running' } })
    expect(ended(started, still)).toEqual([])
    const done = reduce(still, { type: 'status', task: { upid: MINE, status: 'stopped', exitstatus: 'OK', endtime: T0 + 9 } })
    expect(done.byUpid[MINE]).toMatchObject({ phase: 'ok', exitstatus: 'OK', endtime: T0 + 9 })
    expect(ended(still, done).map((e) => e.upid)).toEqual([MINE])
    expect(ended(done, reduce(done, { type: 'status', task: { upid: MINE, status: 'stopped', exitstatus: 'OK' } }))).toEqual([])
    expect(toPoll(done)).toEqual([])
  })

  it('a failed task keeps Proxmox\'s message', () => {
    const f = reduce(started, { type: 'status', task: { upid: MINE, status: 'stopped', exitstatus: 'VM 214 qmp command failed' } })
    expect(f.byUpid[MINE]).toMatchObject({ phase: 'failed', exitstatus: 'VM 214 qmp command failed' })
  })

  it('the cluster list adds other tasks, keeps my label, and ends tasks it reports finished', () => {
    const s = reduce(started, { type: 'list', tasks: [
      { upid: MINE, node: 'node4', type: 'qmshutdown', id: '214', user: 'overvisor-ops@pve!console', starttime: T0, overvisor: true, by: 'me@x' },
      { upid: ROOT, node: 'node2', type: 'vzdump', id: '', user: 'root@pam', starttime: T0 - 600, endtime: T0 - 300, status: 'OK', overvisor: false },
    ] })
    expect(s.byUpid[MINE]).toMatchObject({ label: 'Shut down crm1', phase: 'running', mine: true })
    expect(s.byUpid[ROOT]).toMatchObject({ mine: false, phase: 'ok', user: 'root@pam' })
    const fin = reduce(s, { type: 'list', tasks: [{ upid: MINE, status: 'OK', endtime: T0 + 5 }] })
    expect(ended(s, fin).map((e) => e.upid)).toEqual([MINE])
  })

  it('a list row without status does not revive a task that ended', () => {
    const done = reduce(started, { type: 'status', task: { upid: MINE, status: 'stopped', exitstatus: 'OK' } })
    const again = reduce(done, { type: 'list', tasks: [{ upid: MINE, node: 'node4' }] })
    expect(again.byUpid[MINE].phase).toBe('ok')
  })

  it('log lines are appended once, in order', () => {
    let s = reduce(started, { type: 'log', upid: MINE, lines: [{ n: 1, t: 'a' }, { n: 2, t: 'b' }] })
    s = reduce(s, { type: 'log', upid: MINE, lines: [{ n: 2, t: 'b' }, { n: 3, t: 'c 45%' }] })
    expect(s.byUpid[MINE].log.map((l) => l.t)).toEqual(['a', 'b', 'c 45%'])
    expect(progressOf(s.byUpid[MINE])).toEqual({ pct: 45, line: 'c 45%' })
    expect(reduce(s, { type: 'log', upid: 'nope', lines: [{ n: 1, t: 'x' }] })).toBe(s)
    expect(reduce(s, { type: 'log', upid: MINE, lines: [] })).toBe(s)
  })

  it('order: mine first (newest first), then the cluster\'s last hour; older cluster tasks drop out', () => {
    const old = upid('node5', 'qmstart', '236', 'root@pam', T0 - 7200)
    const recent = upid('node1', 'qmstart', '251', 'root@pam', T0 - 60)
    let s = reduce(started, { type: 'list', tasks: [
      { upid: ROOT, starttime: T0 - 600, status: 'OK' }, { upid: old, starttime: T0 - 7200, status: 'OK' }, { upid: recent, starttime: T0 - 60, status: 'OK' }] })
    expect(visible(s, T0).map((e) => e.upid)).toEqual([MINE, recent, ROOT])
    // A task Overvisor started (another admin, or before a reload) comes before root's.
    const viaApp = upid('node2', 'qmreboot', '218', 'overvisor-ops@pve!console', T0 - 900)
    const s2 = reduce(s, { type: 'list', tasks: [{ upid: viaApp, starttime: T0 - 900, status: 'OK', overvisor: true, by: 'other@x' }] })
    expect(visible(s2, T0).map((e) => e.upid)).toEqual([MINE, viaApp, recent, ROOT])
    s = reduce(s, { type: 'prune', now: T0 })
    expect(Object.keys(s.byUpid).sort()).toEqual([MINE, ROOT, recent].sort())
  })

  it('stopping is shown until the task ends', () => {
    const s = reduce(started, { type: 'stopping', upid: MINE })
    expect(s.byUpid[MINE].stopping).toBe(true)
    expect(reduce(s, { type: 'status', task: { upid: MINE, status: 'running' } }).byUpid[MINE].stopping).toBe(true)
    expect(reduce(s, { type: 'status', task: { upid: MINE, status: 'stopped', exitstatus: 'unexpected status' } }).byUpid[MINE]).toMatchObject({ stopping: false, phase: 'failed' })
  })

  it('titles and who', () => {
    expect(titleOf(started.byUpid[MINE])).toBe('Shut down crm1')
    const s = reduce(EMPTY, { type: 'list', tasks: [{ upid: ROOT, status: 'OK' }, { upid: upid('node2', 'qmstart', '218', 'root@pam'), overvisor: false }] })
    expect(titleOf(s.byUpid[ROOT])).toBe('Backup')
    expect(titleOf(Object.values(s.byUpid).find((e) => e.type === 'qmstart'))).toBe('Start · VM 218')
    expect(whoOf(s.byUpid[ROOT])).toBe('root@pam')
    expect(whoOf(started.byUpid[MINE])).toBe('me@x')
  })
})

describe('typed confirmation', () => {
  it('matches the name exactly', () => {
    expect(confirmMatches('crm1', 'crm1')).toBe(true)
    for (const t of ['PORTAL1', 'crm1 ', ' crm1', 'portal', '']) expect(confirmMatches(t, 'crm1')).toBe(false)
    expect(confirmMatches('', '')).toBe(false)
    expect(confirmMatches('x', null)).toBe(false)
  })
})

describe('write gate', () => {
  it('admins with writes may; viewers, no writes and the prototype say why', () => {
    expect(writeGate({ user: 'a', name: 'A', roles: ['viewer', 'admin'], writes: true })).toEqual({ allowed: true, reason: null })
    expect(writeGate({ user: 'v', name: 'V', roles: ['viewer'], writes: true }).reason).toBe('Needs overvisor-admins')
    expect(writeGate({ user: 'a', name: 'A', roles: ['admin'], writes: false, writes_reason: 'Writes not configured: the ops token is not installed' }).reason)
      .toBe('Writes not configured: the ops token is not installed')
    expect(writeGate({ user: null, name: 'Prototype', roles: [], writes: false, writes_reason: 'Prototype data: there is no cluster to change' }).reason)
      .toBe('Prototype data: there is no cluster to change')
    expect(writeGate(null)).toEqual({ allowed: false, reason: 'Checking your access…' })
  })
  it('role labels', () => {
    expect(roleLabel({ user: 'a', roles: ['viewer', 'admin'] })).toBe('Admin')
    expect(roleLabel({ user: 'a', roles: ['viewer'] })).toBe('Viewer')
    expect(roleLabel({ user: 'a', roles: [] })).toBe('No role')
    expect(roleLabel({ user: null, roles: [] })).toBe(null)
  })
})

describe('runningSince (LXC-01): the task that holds a container, in a sentence', () => {
  const at = Date.parse('2026-10-05T08:00:00Z') / 1000
  it('names it as the lists do, as a noun, with the clock today and the day otherwise', () => {
    expect(runningSince({ type: 'vzrollback', starttime: at }, at + 60)).toBe('Rollback has been running since 08:00')
    expect(runningSince({ type: 'vzdump', starttime: at }, at + 60)).toBe('Backup has been running since 08:00')
    expect(runningSince({ type: 'vzdelsnapshot', starttime: at }, at + 60)).toBe('Delete snapshot has been running since 08:00')
    expect(runningSince({ type: 'vzdump', starttime: at }, at + 86400)).toBe('Backup has been running since 2026-10-05 08:00 UTC')
  })
})

// A job that waits until its person signs in to Proxmox, from the API's own example answer.
describe('a waiting job', () => {
  const { job_waiting: { data: job } } = JSON.parse(readFileSync(new URL('../../api/tests/personpve.changes.example.json', import.meta.url), 'utf8'))
  const seen = (j) => Object.values(reduce(EMPTY, { type: 'job', job: j }).jobs)[0]
  it('is still running, says that it waits and for whom, and whose it is', () => {
    const e = seen(job)
    expect(e).toMatchObject({ phase: 'running', waits: true, own: true, mine: false })
    expect(chipText(e)).toBe('Waiting')
    expect(jobProgress(e)).toEqual({ pct: 33, line: 'Waits until admin@acme.example signs in to Proxmox' })
    expect(seen({ ...job, mine: false }).own).toBe(false)
  })
  it('that goes on waits no longer', () => {
    const on = structuredClone(job)
    on.chains[0].steps[1].status = 'running'
    expect(seen(on).waits).toBeUndefined()
  })
})
