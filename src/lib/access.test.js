// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// A cluster on which the person no longer has a role: who notices, and what is forgotten.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../data', async (orig) => ({ ...(await orig()), IS_LIVE: false, getClusters: vi.fn() }))
import { getClusters } from '../data'
import { createOpsClient } from '../data/ops'
import { createPveAdapter } from '../data/pve'
import { _resetCluster, askedNow, foundClusters, getDefaultCluster, isLost, loseCluster, onClusterLost, setCurrentCluster } from './cluster'
import { _resetClusters, adminNeed, refreshClusters, roleOn, sameRole, seesCluster } from './clusters'
import { _resetSession, alertFigure, writeGate } from './session'

const UNKNOWN = { error: 'not_found', detail: 'unknown cluster' }
const answers = (status, body) => async () => ({ ok: status < 400, status, type: 'basic', json: async () => body })
const row = (id, role) => ({ id, name: id, state: 'ok', reachable: true, ...(role ? { role } : {}) })
const list = (...data) => ({ data, default: data[0]?.id ?? null, order: data.map((c) => c.id), attention: data.map((c) => c.id) })
const refused = Object.assign(new Error('no'), { kind: 'forbidden' })
const read = async (answer) => { getClusters.mockImplementationOnce(answer instanceof Error ? async () => { throw answer } : async () => answer); await refreshClusters() }

beforeEach(() => { _resetCluster(); _resetClusters(); _resetSession(); localStorage.clear() })
afterEach(() => _resetCluster('acme-lab'))

describe('who notices', () => {
  it('a read or a write of the cluster that is asked, and only the answer for a cluster that is not there', async () => {
    const pve = (cid, status, body) => createPveAdapter({ cluster: cid, fetch: answers(status, body) }).getNodes().catch(() => {})
    await pve('lab2', 404, { error: 'not_found', detail: 'no such guest' })
    await pve('lab2', 403, { error: 'forbidden', detail: 'Needs admin on lab2' })
    await pve('lab2', 503, { error: 'cluster_unreachable' })
    expect(isLost('lab2')).toBe(false)
    await pve('lab2', 404, UNKNOWN)
    expect(isLost('lab2')).toBe(true)
    await createOpsClient({ cluster: 'edge', fetch: answers(404, UNKNOWN) }).listTasks().catch(() => {})
    expect(isLost('edge')).toBe(true)
    expect(isLost('acme-lab')).toBe(false)
  })
  it('the cluster asked is lost, not the one that is looked at when the answer comes', async () => {
    setCurrentCluster('lab2')
    let answer
    const read = createPveAdapter({ fetch: () => new Promise((r) => { answer = r }) }).getNodes().catch(() => {})
    setCurrentCluster('acme-lab')
    answer(await answers(404, UNKNOWN)())
    await read
    expect([isLost('lab2'), isLost('acme-lab')]).toEqual([true, false])
  })
  it('the list: a cluster that has left it, and all of them when it is refused', async () => {
    await read(list(row('acme-lab', 'admin'), row('lab2', 'viewer')))
    await read(list(row('lab2', 'viewer')))
    expect([isLost('acme-lab'), isLost('lab2'), getDefaultCluster()]).toEqual([true, false, 'lab2'])
    await read(refused)
    expect([isLost('lab2'), getDefaultCluster(), seesCluster('lab2')]).toEqual([true, null, true])
  })
  it('without roles per cluster a refused list is kept, as any list that cannot be read again', async () => {
    await read(list(row('acme-lab')))
    await read(refused)
    expect(isLost('acme-lab')).toBe(false)
    expect(seesCluster('lab2')).toBe(false)
  })
})

describe('what is forgotten', () => {
  it('what this browser keeps of the cluster, once', () => {
    localStorage.setItem('pm:fw-watch-going:lab2:v1', 'x')
    localStorage.setItem('pm:net-watch-closed:lab2:v1', 'x')
    localStorage.setItem('pm:fw-watch-going:acme-lab:v1', 'x')
    localStorage.setItem('pm:theme', 'dark')
    const heard = []
    const off = onClusterLost((c) => heard.push(c))
    loseCluster('lab2')
    loseCluster('lab2')
    off()
    expect(Object.keys(localStorage).sort()).toEqual(['pm:fw-watch-going:acme-lab:v1', 'pm:theme'])
    expect(heard).toEqual(['lab2'])
  })
  it('a list asked for before the loss does not bring the cluster back, a later one does', async () => {
    const before = askedNow()
    loseCluster('lab2')
    foundClusters(['lab2'], before)
    expect(isLost('lab2')).toBe(true)
    await read(list(row('lab2', 'viewer')))
    expect(isLost('lab2')).toBe(false)
  })
})

it('an alert count that is not all there is says so; without a count nothing else is said', () => {
  const of = (more) => alertFigure({ configured: true, error: null, ...more })
  expect(of({ count: 0, hidden: true })).toEqual({ value: 'Not all shown', sub: null })
  expect(of({ count: 2, hidden: true })).toEqual({ value: '2 firing', sub: 'Not all shown' })
  expect([of({ count: 0 }), of({ count: 2 })]).toEqual([{ value: 'None', sub: null }, { value: '2 firing', sub: null }])
  expect(of({ count: null, hidden: true }).value).toBe('Unknown')
  expect(of({ configured: false, count: 0, hidden: true }).value).toBe('Not set up')
})

describe('what a role is called', () => {
  it('only where there are roles per cluster', async () => {
    expect([roleOn(row('a', 'admin')), roleOn(row('a', 'viewer')), roleOn(row('a')), roleOn({ role: 'constructor' }), roleOn(null)]).toEqual(['Admin', 'Viewer', null, null, null])
    expect(sameRole([row('a'), row('b')])).toBe(true)
    expect(sameRole([row('a', 'admin'), row('b', 'viewer')])).toBe(false)
    const viewer = { user: 'v', name: 'V', roles: ['viewer'], writes: true }
    setCurrentCluster('lab2')
    expect(writeGate(viewer).reason).toBe('Needs overvisor-admins')
    await read(list(row('acme-lab', 'admin'), row('lab2', 'viewer')))
    expect(writeGate(viewer).reason).toBe('Needs admin on lab2')
    expect(adminNeed('gone')).toBe('overvisor-admins')
  })
})
