// SPDX-License-Identifier: AGPL-3.0-or-later
// A very short task or job: the list may report it as finished before the browser has handled the answer that started
// it. The person who started it still gets one message with the result, and never one before the result is known.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ tasks: [], jobs: [], job: null, down: false }))
vi.mock('../data', async (original) => ({
  ...await original(),
  IS_LIVE: true,
  readerFor: async () => ({ getHaStatus: async () => [], getClusterResources: async () => [] }),
  opsFor: () => ({
    listTasks: async () => { if (api.down) throw new Error('no answer'); return api.tasks }, listJobs: async () => api.jobs, getJob: async () => api.job,
    taskStatus: async (node, upid) => ({ node, upid, ...(api.ended?.[upid] ? { status: 'stopped', exitstatus: api.ended[upid] } : { status: 'running' }) }), taskLog: async () => [],
  }),
}))
const toasts = vi.hoisted(() => [])
vi.mock('./toasts', () => ({ toast: (t) => toasts.push(t) }))

const { onInvalidate } = await import('./invalidate')
const { setCurrentCluster } = await import('./cluster')
const { trackJob, trackListed, trackTask, seeTask, _reset } = await import('./taskStore')

const START = 1_791_188_200
const upid = (type, id, start = START) => `UPID:node4:00001001:00003001:${start.toString(16).toUpperCase().padStart(8, '0')}:${type}:${id}:overvisor-ops@pve!console:`
const OLD = upid('qmstart', '100', START - 60)
const titles = () => toasts.map((t) => `${t.tone} ${t.title}`)
/** The store polls because the page looks at the tray; here because an older task was opened. */
const listed = async () => { trackTask({ upid: OLD, node: 'node4' }, { label: 'Older', target: 'x' }); await vi.advanceTimersByTimeAsync(400) }

beforeEach(() => { vi.useFakeTimers({ now: START * 1000 }); toasts.length = 0; Object.assign(api, { tasks: [], jobs: [], job: null, ended: null, down: false }) })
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

describe('LXC-01: a change whose task Proxmox does not name', () => {
  const row = (start, over = {}) => ({ upid: upid('vztemplate', '313', start), node: 'node1', type: 'vztemplate', id: '313', starttime: start, ...over })
  const what = { label: 'Convert wiki1 to a template', target: 'CT 313 on node1' }
  const go = (send) => trackListed({ type: 'vztemplate', vmid: 313, node: 'node1' }, send, what)

  it('the new task of that type and guest is followed to its end; one from before, another guest\'s and another type are not', async () => {
    api.tasks = [row(START - 100, { endtime: START - 99, status: 'failed before' })]
    expect(await go(async () => { api.tasks = [...api.tasks, row(START, { id: '314', upid: upid('vztemplate', '314') }), row(START, { type: 'vzstart', upid: upid('vzstart', '313') })]; return { ok: true } })).toEqual({ ok: true })
    await vi.advanceTimersByTimeAsync(4000)
    expect(titles()).toEqual([])
    api.tasks = [...api.tasks, row(START + 2, { endtime: START + 3, status: 'OK' })]
    api.ended = { [row(START + 2).upid]: 'OK' }
    await vi.advanceTimersByTimeAsync(15_000)
    expect(titles()).toEqual(['ok Convert wiki1 to a template: OK'])
  })

  it('a refusal is the caller\'s, and nothing is followed', async () => {
    await expect(go(async () => { throw new Error('no') })).rejects.toThrow('no')
    api.tasks = [row(START, { endtime: START + 1, status: 'OK' })]
    await vi.advanceTimersByTimeAsync(15_000)
    expect(titles()).toEqual([])
  })

  // from the review of the UI half
  it('F4: one from before is not taken for the new one when the list could not be read before the change', async () => {
    api.tasks = [{ upid: upid('vztemplate', '313', START - 600), node: 'node1', type: 'vztemplate', id: '313', starttime: START - 600, endtime: START - 599, status: 'OK' }]
    api.down = true
    await trackListed({ type: 'vztemplate', vmid: 313, node: 'node1' }, async () => { api.down = false; return { ok: true } }, { label: 'Convert wiki1 to a template', target: 'CT 313 on node1' })
    await vi.advanceTimersByTimeAsync(8000)
    expect(toasts.map((t) => t.title)).toEqual([]) // now: "Convert wiki1 to a template: OK", about a task that ended ten minutes ago
  })
  it('F7: one that never shows in the list is said, after "Started … Follow it in Tasks"', async () => {
    api.tasks = []
    api.down = false
    await trackListed({ type: 'vztemplate', vmid: 313, node: 'node1' }, async () => ({ ok: true }), { label: 'Convert wiki1 to a template', target: 'CT 313 on node1' })
    await vi.advanceTimersByTimeAsync(75_000)
    expect(toasts.map((t) => t.title).join()).toContain('Convert wiki1 to a template') // now: nothing more is ever said
  })

  it('F4: the caller is told that nothing is followed', async () => {
    api.down = true
    expect(await go(async () => ({ ok: true, task: 'vztemplate' }))).toEqual({ ok: true, task: 'vztemplate', followed: false })
  })

  it('F7: the line comes once, when the minute is over, and the pages read the guest again', async () => {
    const read = []
    const off = onInvalidate((w) => read.push(w))
    await go(async () => ({ ok: true, task: 'vztemplate' }))
    expect(read).toEqual([{ vmid: 313, node: 'node1' }]) // the change itself
    read.length = 0
    await vi.advanceTimersByTimeAsync(55_000)
    expect([titles(), read]).toEqual([[], []])
    await vi.advanceTimersByTimeAsync(200_000)
    off()
    expect(titles()).toEqual(['warn Convert wiki1 to a template: its task was not found, look at the container'])
    expect(read).toEqual([{ vmid: 313, node: 'node1' }])
  })

  it('F7: the type of the task is the one that the answer names', async () => {
    await go(async () => { api.tasks = [row(START), row(START, { type: 'vzother', upid: upid('vzother', '313') })]; return { ok: true, task: 'vzother' } })
    api.ended = { [upid('vzother', '313')]: 'OK', [row(START).upid]: 'no' }
    await vi.advanceTimersByTimeAsync(15_000)
    expect(titles()).toEqual(['ok Convert wiki1 to a template: OK'])
  })

  it('after a change of cluster nothing is followed, said or read again', async () => {
    const read = []
    try {
      setCurrentCluster('acme-lab')
      await vi.advanceTimersByTimeAsync(0)
      await go(async () => ({ ok: true, task: 'vztemplate' }))
      await vi.advanceTimersByTimeAsync(3000)
      setCurrentCluster('lab2')
      await vi.advanceTimersByTimeAsync(0)
      const off = onInvalidate((w) => read.push(w))
      api.tasks = [row(START, { endtime: START + 1, status: 'OK' })]
      api.ended = { [row(START).upid]: 'OK' }
      await vi.advanceTimersByTimeAsync(75_000)
      off()
      expect([titles(), read]).toEqual([[], []])
    } finally { setCurrentCluster(null) }
  })

  it('a change of cluster in the last seconds of the minute: no line about it in the other one', async () => {
    try {
      setCurrentCluster('acme-lab')
      await go(async () => ({ ok: true, task: 'vztemplate' }))
      await vi.advanceTimersByTimeAsync(59_000)
      setCurrentCluster('lab2')
      await vi.advanceTimersByTimeAsync(75_000)
      expect(titles()).toEqual([])
    } finally { setCurrentCluster(null) }
  })
})

it('a job that a person stopped: a neutral message with who and how many', async () => {
  const text = 'Stopped by ann: 1 of 3 VMs imported'
  api.job = { id: 'j2', kind: 'import', title: 'Import 3 VMs from esxi-lab', status: 'stopped', created: START, chains: [], source: { stopped_by: 'ann', outcome: { text } } }
  trackJob('j2', { title: 'Import 3 VMs from esxi-lab' })
  await vi.advanceTimersByTimeAsync(5000)
  expect(toasts).toMatchObject([{ tone: 'info', title: 'Import 3 VMs from esxi-lab: Stopped', body: text }])
})
