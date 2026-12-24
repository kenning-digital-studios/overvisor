// SPDX-License-Identifier: AGPL-3.0-or-later
// A very short task or job: the list may report it as finished before the browser has handled the answer that started
// it. The person who started it still gets one message with the result, and never one before the result is known.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ tasks: [], jobs: [], job: null }))
vi.mock('../data', async (original) => ({
  ...await original(),
  IS_LIVE: true,
  readerFor: async () => ({ getHaStatus: async () => [], getClusterResources: async () => [] }),
  opsFor: () => ({
    listTasks: async () => api.tasks, listJobs: async () => api.jobs, getJob: async () => api.job,
    taskStatus: async (node, upid) => ({ node, upid, status: 'running' }), taskLog: async () => [],
  }),
}))
const toasts = vi.hoisted(() => [])
vi.mock('./toasts', () => ({ toast: (t) => toasts.push(t) }))

const { trackJob, trackTask, seeTask, _reset } = await import('./taskStore')

const START = 1_791_188_200
const upid = (type, id, start = START) => `UPID:node4:00001001:00003001:${start.toString(16).toUpperCase().padStart(8, '0')}:${type}:${id}:overvisor-ops@pve!console:`
const OLD = upid('qmstart', '100', START - 60)
const titles = () => toasts.map((t) => `${t.tone} ${t.title}`)
/** The store polls because the page looks at the tray; here because an older task was opened. */
const listed = async () => { trackTask({ upid: OLD, node: 'node4' }, { label: 'Older', target: 'x' }); await vi.advanceTimersByTimeAsync(400) }

beforeEach(() => { vi.useFakeTimers({ now: START * 1000 }); toasts.length = 0; Object.assign(api, { tasks: [], jobs: [], job: null }) })
afterEach(() => { _reset(); vi.useRealTimers() })

describe('a task that is listed as finished before its start was handled', () => {
  const create = upid('qmcreate', '230')
  const start = () => trackTask({ upid: create, node: 'node4' }, { label: 'Create lab-win1', target: 'VM 230 on node4', vmid: 230 })

  it('one message, with the result', async () => {
    api.tasks = [{ upid: create, node: 'node4', type: 'qmcreate', id: '230', starttime: START, endtime: START + 1, status: 'OK', overvisor: true }]
    await listed()
    expect(titles()).toEqual([]) // somebody's task, as far as the browser knows
    start()
    expect(titles()).toEqual(['ok Create lab-win1: OK'])
    await vi.advanceTimersByTimeAsync(25_000)
    expect(titles()).toEqual(['ok Create lab-win1: OK'])
  })

  it('a failure says why', async () => {
    api.tasks = [{ upid: create, node: 'node4', type: 'qmcreate', id: '230', starttime: START, endtime: START + 1, status: 'no space left' }]
    await listed()
    start()
    expect(toasts).toMatchObject([{ tone: 'error', title: 'Create lab-win1: Failed', body: 'no space left' }])
  })

  it('an HA request that ended is not the result: it follows the guest and says nothing yet', async () => {
    const ha = upid('hastart', '214')
    api.tasks = [{ upid: ha, node: 'node4', type: 'hastart', id: '214', starttime: START, endtime: START + 1, status: 'OK' }]
    await listed()
    trackTask({ upid: ha, node: 'node4' }, { label: 'Start crm1', target: 'crm1 on node4', vmid: 214 })
    await vi.advanceTimersByTimeAsync(10_000)
    expect(titles()).toEqual([])
  })

  it('somebody else\'s finished task gives none, also when its log is opened', async () => {
    api.tasks = [{ upid: create, node: 'node4', type: 'qmcreate', id: '230', starttime: START, endtime: START + 1, status: 'OK' }]
    await listed()
    seeTask(create)
    await vi.advanceTimersByTimeAsync(25_000)
    expect(titles()).toEqual([])
  })
})

it('a job that is listed as finished before its start was handled: one message', async () => {
  api.job = { id: 'j1', title: 'Create template t1', status: 'ok', created: START, chains: [] }
  api.jobs = [api.job]
  await listed()
  expect(titles()).toEqual([])
  trackJob('j1', { title: 'Create template t1' })
  await vi.advanceTimersByTimeAsync(25_000)
  expect(titles()).toEqual(['ok Create template t1: OK'])
})
