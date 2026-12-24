// SPDX-License-Identifier: AGPL-3.0-or-later
// OPS-01: the tray follows an HA task through the HA manager (src/lib/tasks.js). The sequence for VM 231: hastart on node4 ends OK at once; HA's LRM then runs qmigrate node4→node5 (crs ha=dynamic,
// ha-rebalance-on-start=1) and qmstart on node5, as root@pam.
import { describe, expect, it } from 'vitest'
import { EMPTY, FOLLOW_MAX_S, chipText, ended, following, reduce, relatedTasks, runningCount, toPoll } from './tasks'

const T = 1791244400
const hex = (n) => n.toString(16).toUpperCase().padStart(8, '0')
const upid = (node, type, id, user, start) => `UPID:${node}:${hex(0x3000 + start % 997)}:00004000:${hex(start)}:${type}:${id}:${user}:`
const OPS = 'overvisor-ops@pve!console'
const HASTART = upid('node4', 'hastart', '231', OPS, T)
const MIGRATE = upid('node4', 'qmigrate', '231', 'root@pam', T + 4)
const QMSTART = upid('node5', 'qmstart', '231', 'root@pam', T + 31)

const svc = (state, node, request = 'started') => [{ type: 'service', sid: 'vm:231', state, node, request_state: request }]
const res = (status, node) => [{ type: 'qemu', vmid: 231, status, node }]
const row = (u, extra = {}) => {
  const p = u.split(':')
  return { upid: u, node: p[1], type: p[5], id: p[6], user: p[7], starttime: parseInt(p[4], 16), ...extra }
}

/** Run events through the reducer, collecting what ended at each step (what the store would toast). */
function run(events) {
  let s = EMPTY
  const toasts = []
  for (const ev of events) {
    const next = reduce(s, ev)
    toasts.push(...ended(s, next).filter((e) => e.mine))
    s = next
  }
  return { s, toasts, e: s.byUpid[HASTART] }
}

const start = { type: 'started', upid: HASTART, node: 'node4', label: 'Start queue1', target: 'VM 231 on node4' }

describe('HA follow-through: VM 231, hastart on node4, qmigrate to node5, qmstart on node5', () => {
  const steps = [
    start,
    // 1. Proxmox's hastart ends OK at once: not the end, the tray now follows the guest
    { type: 'status', task: { upid: HASTART, status: 'stopped', exitstatus: 'OK', endtime: T + 1 } },
    { type: 'cluster', haStatus: svc('request_start', 'node4'), resources: res('stopped', 'node4'), now: T + 2 },
    // 2. the LRM migrates it first (rebalance on start)
    { type: 'list', tasks: [row(HASTART, { status: 'OK', endtime: T + 1, overvisor: true }), row(MIGRATE)], now: T + 6 },
    { type: 'cluster', haStatus: svc('migrate', 'node4'), resources: res('stopped', 'node4'), now: T + 8 },
    { type: 'list', tasks: [row(MIGRATE, { status: 'OK', endtime: T + 30 })], now: T + 30 },
    { type: 'cluster', haStatus: svc('started', 'node5'), resources: res('stopped', 'node5'), now: T + 31 },
    // 3. then starts it on node5
    { type: 'list', tasks: [row(QMSTART)], now: T + 32 },
    { type: 'cluster', haStatus: svc('started', 'node5'), resources: res('running', 'node5'), now: T + 34 }, // running, task not ended yet
    { type: 'list', tasks: [row(QMSTART, { status: 'OK', endtime: T + 35 })], now: T + 36 },
  ]

  it('stays running through every step and ends OK only after qmstart on node5', () => {
    for (let i = 1; i < steps.length - 1; i++) {
      const { e, toasts } = run(steps.slice(0, i + 1))
      expect(toasts, `no toast after step ${i}`).toEqual([])
      expect(e.phase, `step ${i}`).toBe('running')
      expect(chipText(e)).toBe('Waiting for HA')
    }
    const { e, toasts, s } = run(steps)
    expect(e.phase).toBe('ok')
    expect(toasts.map((t) => t.upid)).toEqual([HASTART]) // exactly one toast, at the very end
    expect(e.follow.moved).toBe('node5')
    expect(runningCount(s)).toBe(0)
  })

  it('says where HA moved it as soon as the node changes, and what the LRM is doing', () => {
    expect(run(steps.slice(0, 4)).e.follow.note).toBe('qmigrate on node4 running')
    expect(run(steps.slice(0, 7)).e.follow.note).toBe('HA moved it to node5. qmigrate on node4: OK')
    expect(run(steps.slice(0, 8)).e.follow.note).toBe('HA moved it to node5. qmstart on node5 running')
  })

  it('links only the qm* tasks for that VMID since the HA task, on any node', () => {
    const other = upid('node5', 'qmstart', '104', 'root@pam', T + 33)
    const before = upid('node4', 'qmshutdown', '231', 'root@pam', T - 600)
    const backup = upid('node5', 'vzdump', '231', 'root@pam', T + 33)
    const { s, e } = run([...steps.slice(0, 8), { type: 'list', tasks: [row(other), row(before, { status: 'OK' }), row(backup)] }])
    expect(relatedTasks(s, e).map((t) => t.upid)).toEqual([MIGRATE, QMSTART])
  })

  it('polls the HA task until it ends, then the cluster instead', () => {
    const a = run(steps.slice(0, 1)).s
    expect(toPoll(a).map((e) => e.upid)).toEqual([HASTART])
    expect(following(a)).toEqual([])
    const b = run(steps.slice(0, 2)).s
    expect(toPoll(b)).toEqual([])
    expect(following(b).map((e) => e.upid)).toEqual([HASTART])
  })
})

describe('HA follow-through: other endings', () => {
  const hastop = upid('node4', 'hastop', '231', OPS, T)
  const shut = upid('node4', 'qmshutdown', '231', 'root@pam', T + 3)
  const stopStart = { type: 'started', upid: hastop, node: 'node4', label: 'Shut down queue1', target: 'VM 231 on node4' }
  const stopEnd = { type: 'status', task: { upid: hastop, status: 'stopped', exitstatus: 'OK', endtime: T + 1 } }

  it('hastop: ends when qmshutdown has ended and the guest is stopped, on the same node', () => {
    let { s } = run([stopStart, stopEnd, { type: 'cluster', haStatus: svc('request_stop', 'node4', 'stopped'), resources: res('running', 'node4'), now: T + 2 }])
    expect(s.byUpid[hastop].phase).toBe('running')
    s = reduce(s, { type: 'list', tasks: [row(shut)], now: T + 4 })
    s = reduce(s, { type: 'cluster', haStatus: svc('stopped', 'node4', 'stopped'), resources: res('running', 'node4'), now: T + 6 })
    expect(s.byUpid[hastop].phase).toBe('running')
    const before = s
    s = reduce(s, { type: 'list', tasks: [row(shut, { status: 'OK', endtime: T + 20 })], now: T + 21 })
    s = reduce(s, { type: 'cluster', haStatus: svc('stopped', 'node4', 'stopped'), resources: res('stopped', 'node4'), now: T + 22 })
    expect(s.byUpid[hastop].phase).toBe('ok')
    expect(s.byUpid[hastop].follow.moved).toBeNull()
    expect(ended(before, s).map((e) => e.upid)).toContain(hastop)
  })

  it('an LRM task that fails fails the entry with its message', () => {
    let { s } = run([stopStart, stopEnd, { type: 'list', tasks: [row(shut)], now: T + 4 }])
    s = reduce(s, { type: 'list', tasks: [row(shut, { status: 'VM quit/powerdown failed - got timeout', endtime: T + 200 })], now: T + 201 })
    expect(s.byUpid[hastop].phase).toBe('failed')
    expect(s.byUpid[hastop].exitstatus).toBe('qmshutdown on node4 failed: VM quit/powerdown failed - got timeout')
  })

  it('HA reporting error fails it', () => {
    const { s } = run([stopStart, stopEnd, { type: 'cluster', haStatus: svc('error', 'node4', 'stopped'), resources: res('running', 'node4'), now: T + 3 }])
    expect(s.byUpid[hastop].phase).toBe('failed')
    expect(s.byUpid[hastop].exitstatus).toMatch(/^HA reports an error for vm:231/)
  })

  it('gives up with a warning when nothing settles in time', () => {
    let { s } = run([stopStart, stopEnd, { type: 'cluster', haStatus: svc('request_stop', 'node4', 'stopped'), resources: res('running', 'node4'), now: T + 3 }])
    s = reduce(s, { type: 'tick', now: T + FOLLOW_MAX_S - 5 })
    expect(s.byUpid[hastop].phase).toBe('running')
    s = reduce(s, { type: 'tick', now: T + FOLLOW_MAX_S + 5 })
    expect(s.byUpid[hastop].phase).toBe('warnings')
    expect(s.byUpid[hastop].exitstatus).toMatch(/HA has not finished after 15 minutes/)
  })

  it('a failed HA task, a non-HA task and a cluster HA task end as before', () => {
    const { s } = run([stopStart, { type: 'status', task: { upid: hastop, status: 'stopped', exitstatus: 'unable to read HA state', endtime: T + 1 } }])
    expect(s.byUpid[hastop].phase).toBe('failed')
    expect(s.byUpid[hastop].follow).toBeNull()
    const qm = upid('node2', 'qmstart', '218', OPS, T)
    const s2 = run([{ type: 'started', upid: qm, node: 'node2', label: 'Start shop1', target: '' }, { type: 'status', task: { upid: qm, status: 'stopped', exitstatus: 'OK' } }]).s
    expect(s2.byUpid[qm].phase).toBe('ok')
    // someone else's hastart (not started from this browser) is not followed
    const s3 = reduce(EMPTY, { type: 'list', tasks: [row(upid('node4', 'hastart', '266', 'root@pam', T), { status: 'OK' })] })
    expect(Object.values(s3.byUpid)[0].phase).toBe('ok')
  })

  it('the guest already looking right before HA reported anything is not enough', () => {
    // a stale resource list could say "stopped" before the hastop is even seen: we need an HA status read first
    const { s } = run([stopStart, stopEnd, { type: 'list', tasks: [], now: T + 2 }])
    expect(s.byUpid[hastop].phase).toBe('running')
  })
})
