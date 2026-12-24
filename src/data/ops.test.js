// SPDX-License-Identifier: AGPL-3.0-or-later
// ACT-01: the write client. Every write carries the intent header; answers and refusals come back as the API says.
// CLU-01: every call goes to /api/v1/clusters/<the cluster being looked at>/ (acme-lab until one is chosen).
import { describe, expect, it } from 'vitest'
import { OpsError, PROTOTYPE_ME, createOpsClient, createPrototypeOps, messageOf } from './ops'

const UPID = 'UPID:node4:00001001:00003001:6AC37711:qmstart:214:overvisor-ops@pve!console:'

function fake(responses) {
  const calls = []
  const fetch = async (url, init) => {
    calls.push({ url, ...init, body: init.body ? JSON.parse(init.body) : undefined })
    const r = typeof responses === 'function' ? responses(url, init) : responses
    return { ok: r.status >= 200 && r.status < 300, status: r.status, type: 'basic', json: async () => r.body }
  }
  return { calls, client: createOpsClient({ fetch }) }
}

describe('write client', () => {
  it('sends each write with X-Overvisor-Intent and JSON, and returns {upid, node}', async () => {
    const { calls, client } = fake({ status: 202, body: { upid: UPID, node: 'node4' } })
    expect(await client.power('node4', 214, { action: 'start' })).toEqual({ upid: UPID, node: 'node4' })
    await client.snapshot('node2', 218, { name: 'pre-up', vmstate: true })
    await client.rollback('node2', 218, 'pre-up', { confirm: 'shop1' })
    await client.deleteSnapshot('node2', 218, 'pre-up')
    await client.backup('node2', 218, { storage: 'backup-a', mode: 'snapshot' })
    await client.migrate('node2', 218, { target: 'node4', online: true })
    await client.setOptions('node2', 218, { onboot: true })
    await client.deleteVm('node4', 266, { purge: true, destroy_unreferenced_disks: false, confirm: 'queue2' })
    await client.stopTask('node4', UPID)
    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      'POST /api/v1/clusters/acme-lab/vms/node4/214/power', 'POST /api/v1/clusters/acme-lab/vms/node2/218/snapshots', 'POST /api/v1/clusters/acme-lab/vms/node2/218/snapshots/pre-up/rollback',
      'DELETE /api/v1/clusters/acme-lab/vms/node2/218/snapshots/pre-up', 'POST /api/v1/clusters/acme-lab/vms/node2/218/backup', 'POST /api/v1/clusters/acme-lab/vms/node2/218/migrate',
      'PUT /api/v1/clusters/acme-lab/vms/node2/218/options', 'DELETE /api/v1/clusters/acme-lab/vms/node4/266', `DELETE /api/v1/clusters/acme-lab/tasks/node4/${encodeURIComponent(UPID)}`,
    ])
    for (const c of calls) {
      expect(c.headers['X-Overvisor-Intent']).toBe('1')
      expect(c.credentials).toBe('same-origin')
      expect(c.redirect).toBe('manual')
    }
    expect(calls[0].body).toEqual({ action: 'start' })
    expect(calls[0].headers['Content-Type']).toBe('application/json')
  })
  it('reads (me, tasks) carry no intent header', async () => {
    const { calls, client } = fake({ status: 200, body: { data: [] } })
    await client.getMe()
    await client.listTasks(1000)
    await client.taskLog('node4', UPID, 3)
    expect(calls.map((c) => c.url)).toEqual(['/api/v1/clusters/acme-lab/me', '/api/v1/clusters/acme-lab/tasks?since=1000', `/api/v1/clusters/acme-lab/tasks/node4/${encodeURIComponent(UPID)}/log?start=3`])
    for (const c of calls) expect(c.headers['X-Overvisor-Intent']).toBeUndefined()
  })
  it('throws the API message', async () => {
    const { client } = fake({ status: 409, body: { error: 'confirm_mismatch', detail: "Type the VM's current name (crm1) to confirm" } })
    const e = await client.power('node4', 214, { action: 'stop', confirm: 'x' }).catch((x) => x)
    expect(e).toBeInstanceOf(OpsError)
    expect([e.message, e.status, e.code]).toEqual(["Type the VM's current name (crm1) to confirm", 409, 'confirm_mismatch'])
  })
  it('turns validation lists, 401 and missing bodies into sentences', () => {
    expect(messageOf(400, { detail: [{ field: 'name', msg: 'too long' }, { field: '', msg: 'x' }] })).toBe('name: too long; x')
    expect(messageOf(401, null)).toBe('Your session has expired: sign in again')
    expect(messageOf(502, { error: 'pve_unauthorized' })).toBe('Proxmox refused the write token')
    expect(messageOf(429, null)).toMatch(/Too many/)
  })
  it('refuses bad arguments before sending', async () => {
    const { calls, client } = fake({ status: 202, body: {} })
    expect(() => client.power('node2;x', 218, { action: 'start' })).toThrow(TypeError)
    expect(() => client.power('node2', 42, { action: 'start' })).toThrow(TypeError)
    expect(() => client.rollback('node2', 218, '../x', { confirm: 'a' })).toThrow(TypeError)
    await expect(client.taskStatus('node2', 'UPID:../../x')).rejects.toThrow(TypeError)
    expect(calls).toEqual([])
  })
  it('a network failure or a redirect (session gone) is an OpsError', async () => {
    const down = createOpsClient({ fetch: async () => { throw new Error('offline') } })
    await expect(down.getMe()).rejects.toMatchObject({ code: 'network' })
    const redirected = createOpsClient({ fetch: async () => ({ ok: false, status: 0, type: 'opaqueredirect', json: async () => null }) })
    await expect(redirected.getMe()).rejects.toMatchObject({ status: 401, code: 'signed_out' })
  })
})

describe('the fixture build', () => {
  it('has no cluster to change, and says so', async () => {
    const p = createPrototypeOps()
    expect(await p.getMe()).toEqual(PROTOTYPE_ME)
    await expect(p.power('node2', 218, { action: 'start' })).rejects.toThrow('Prototype data: there is no cluster to change')
    expect(await p.listTasks()).toEqual([])
  })
})
