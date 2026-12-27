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
  it('LXC-01: a container has its own routes, by the contract', async () => {
    const { calls, client } = fake({ status: 202, body: { upid: UPID, node: 'node1', data: { running: true }, port: 1, ticket: 't' } })
    const { ct } = client
    await ct.power('node1', 312, { action: 'stop', confirm: 'ci1' })
    await ct.snapshot('node1', 312, { name: 'pre-up' })
    await ct.rollback('node1', 312, 'clean', { confirm: 'ci1' })
    await ct.deleteSnapshot('node1', 312, 'clean')
    await ct.backup('node1', 312, { storage: 'backup-a', mode: 'snapshot' })
    expect(await ct.migrateCheck('node1', 312, 'node2')).toEqual({ running: true })
    await ct.migrate('node1', 312, { target: 'node2', restart: true, timeout: 180 })
    await ct.clone('node1', 312, { newid: 400, hostname: 'ci2', full: true })
    await ct.remove('node1', 313, { confirm: 'wiki1', purge: true, destroy_unreferenced_disks: false })
    await ct.restore('node1', { volid: 'backup-a:backup/ct/313/x', vmid: 401, storage: 'san-vm' })
    const t = await ct.consoleTicket('node1', 312)
    await client.haUpdate('ct:311', { state: 'stopped' })
    const base = '/api/v1/clusters/acme-lab'
    expect(calls.map((c) => `${c.method} ${c.url.replace(base, '')}`)).toEqual([
      'POST /cts/node1/312/power', 'POST /cts/node1/312/snapshots', 'POST /cts/node1/312/snapshots/clean/rollback', 'DELETE /cts/node1/312/snapshots/clean', 'POST /cts/node1/312/backup',
      'GET /cts/node1/312/migrate?target=node2', 'POST /cts/node1/312/migrate', 'POST /cts/node1/312/clone', 'DELETE /cts/node1/313', 'POST /cts/node1/restore', 'POST /cts/node1/312/console',
      expect.stringMatching(/^PUT \/cluster\/ha\/resources\/ct%3A311$/),
    ])
    for (const c of calls) expect(c.headers['X-Overvisor-Intent']).toBe(c.method === 'GET' ? undefined : '1')
    expect(ct.consoleUrl('node1', 312, t)).toContain(`${base}/cts/node1/312/console/ws?port=1&ticket=t`)
    expect(() => ct.power('node1', 42, { action: 'start' })).toThrow(TypeError)
    // the same names in the example data's client, and each of them a name of the VM functions or a container's own
    expect(Object.keys(createPrototypeOps().ct).sort()).toEqual(Object.keys(ct).sort())
  })
  it('LXC-01 phase 3: the routes that edit a container; a volume in a path is one; a refusal is the sentence of the API alone', async () => {
    const { calls, client: { ct } } = fake({ status: 200, body: { ok: true } })
    await ct.setOptions('node1', 312, { hostname: 'ci1' })
    await ct.setResources('node1', 312, { digest: 'd', changes: { cores: 2 } })
    await ct.resizeVolume('node1', 312, 'rootfs', { grow_gb: 1 })
    await ct.moveVolume('node1', 312, 'mp0', { storage: 'scratch', delete_source: false })
    await ct.detachVolume('node1', 312, 'mp255', { confirm: 'ci1' })
    await ct.attachVolume('node1', 312, 'unused0', { key: 'mp1', mp: '/data' })
    await ct.deleteVolume('node1', 312, 'unused1', { confirm: 'ci1', digest: 'd' })
    await ct.revertPending('node1', 312, ['features'], 'd')
    expect(calls.map((c) => `${c.method} ${c.url.replace('/api/v1/clusters/acme-lab/cts/node1/312', '')}`)).toEqual(['PUT /options', 'PUT /resources', 'PUT /volumes/rootfs/resize', 'POST /volumes/mp0/move',
      'POST /volumes/mp255/detach', 'POST /volumes/unused0/attach', 'DELETE /volumes/unused1', 'POST /pending/revert'])
    expect(calls.slice(-2).map((c) => c.body)).toEqual([{ confirm: 'ci1', digest: 'd' }, { keys: ['features'], digest: 'd' }])
    for (const c of calls) expect(c.headers['X-Overvisor-Intent']).toBe('1')
    for (const bad of ['scsi0', '../x', 'mp', 'mp01', 'net0', 'rootfs/x']) expect(() => ct.deleteVolume('node1', 312, bad, {}), bad).toThrow(TypeError)
    const { client } = fake({ status: 409, body: { error: 'wrong_state', detail: 'Stop the container to move a volume.' } })
    await expect(client.ct.moveVolume('node1', 312, 'mp0', {})).rejects.toThrow(/^Stop the container to move a volume\.$/)
    await expect(client.ct.power('node1', 312, { action: 'start' })).rejects.toThrow(/look again\.$/)
  })
  it('LXC-01 phase 4: create, plan, the templates to download, to a template; a refusal is the sentence of the API alone', async () => {
    const { calls, client } = fake({ status: 200, body: { data: [{ template: 'x' }], ok: true } })
    await client.ct.planCreate({ hostname: 'board1' })
    await client.ct.create({ hostname: 'board1', password: 'canary-Pa55-word' })
    await client.ct.convertToTemplate('node1', 313, { confirm: 'wiki1', digest: 'd' })
    expect(await client.appliances('node1')).toEqual([{ template: 'x' }])
    await client.downloadAppliance('node1', 'local', 'x.tar.zst')
    expect(calls.map((c) => `${c.method} ${c.url.replace('/api/v1/clusters/acme-lab', '')}`)).toEqual(['POST /cts/plan', 'POST /cts', 'POST /cts/node1/313/template', 'GET /nodes/node1/appliances', 'POST /nodes/node1/storage/local/appliances'])
    expect(calls.map((c) => c.body)).toEqual([{ hostname: 'board1' }, { hostname: 'board1', password: 'canary-Pa55-word' }, { confirm: 'wiki1', digest: 'd' }, undefined, { template: 'x.tar.zst' }])
    expect(calls.map((c) => c.url).join()).not.toContain('canary') // the body only
    for (const c of calls) expect(c.headers['X-Overvisor-Intent']).toBe(c.method === 'GET' ? undefined : '1')
    expect(() => client.downloadAppliance('node1', '../x', 'y')).toThrow(TypeError)
    const refused = fake({ status: 409, body: { error: 'wrong_state', detail: 'Container 313 is running: shut it down first' } }).client
    await expect(refused.ct.convertToTemplate('node1', 313, {})).rejects.toThrow(/^Container 313 is running: shut it down first$/)
    const named = fake({ status: 502, body: { error: 'pve_refused', detail: 'Proxmox refused to create the container', errors: { rootfs: 'Proxmox refused this value' } } }).client
    await expect(named.ct.create({})).rejects.toThrow(/^Proxmox refused to create the container: rootfs$/)
  })
  it("LXC-01: a container's refusal says why and what to do; a VM's stays as the API says it", async () => {
    // as api/app/lxc.py answers: the detail has the text of every block, each with where to change it
    const text = "mp0 is the node's directory /srv/media. Change it in Proxmox: Resources."
    const body = { error: 'not_managed', detail: `Overvisor does not change container 315. ${text}`, blocks: [{ code: 'bind_mount', key: 'mp0', text, pending: false }] }
    const { client } = fake({ status: 409, body })
    await expect(client.ct.power('node1', 315, { action: 'start' })).rejects.toMatchObject({ code: 'not_managed', message: body.detail })
    await expect(client.haAdd({ sid: 'ct:315', state: 'started' })).rejects.toThrow(/mp0 .* Change it in Proxmox: Resources\.$/)
    const wrong = fake({ status: 409, body: { error: 'wrong_state', detail: 'It is running' } }).client
    await expect(wrong.ct.power('node1', 312, { action: 'start' })).rejects.toThrow('It is running. Its state has changed: close this and look again.')
    await expect(wrong.power('node1', 205, { action: 'start' })).rejects.toThrow(/^It is running$/)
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
  it("LXC-01: power, delete and rollback: the API's sentence about HA alone, for a container and a VM, without the part for a program", async () => {
    const said = 'This can make HA move ci1, and it restarts a running container when it moves it.'
    const asked = fake({ status: 409, body: { error: 'restart_required', detail: `${said} Send restart: true to accept that`, containers: [{ sid: 'ct:312', name: 'ci1' }] } }).client
    const detail = 'ci1: Snapshot x on scratch: no. HA could not move it; delete the snapshots or let the HA rules keep it on node1'
    const stuck = fake({ status: 409, body: { error: 'migrate_blocked', detail, blockers: ['ci1: Snapshot x on scratch: no'], sids: ['ct:312'] } }).client
    const sends = (c) => [() => c.power('node1', 224, { action: 'start' }), () => c.ct.power('node1', 313, { action: 'start' }), () => c.deleteVm('node1', 224, {}), () => c.ct.remove('node1', 313, {}),
      () => c.rollback('node1', 224, 'x1', { start: true }), () => c.ct.rollback('node1', 313, 'x1', {})]
    for (const send of sends(asked)) await expect(send()).rejects.toMatchObject({ code: 'restart_required', message: said, body: { containers: [{ sid: 'ct:312', name: 'ci1' }] } })
    for (const send of sends(stuck)) await expect(send()).rejects.toMatchObject({ code: 'migrate_blocked', message: detail })
    // a container's own move still says what to do
    await expect(stuck.ct.migrate('node1', 313, { target: 'node2', restart: false })).rejects.toThrow('Choose another node.')
  })
  it('LXC-01: an HA route says it all itself, for a VM too; a container route gets what to do', async () => {
    const [a, b] = ['ci1: the storage scratch is not on node2', 'ci1: Snapshot x on scratch: no']
    const body = { error: 'migrate_blocked', detail: 'ci1: the storage scratch is not on node2; Snapshot x on scratch: no. HA could not move it; leave it out of the rule', blockers: [a, b], sids: ['ct:312'] }
    const { client } = fake({ status: 409, body })
    for (const send of [() => client.haUpdate('vm:214', {}), () => client.haAdd({ sid: 'ct:312' }), () => client.haMove('ct:312', 'relocate', { node: 'node2' }), () => client.ruleAdd({}), () => client.ruleRemove('pair'), () => client.haArm()]) expect((await send().catch((x) => x)).message).toBe(body.detail)
    const asks = fake({ status: 409, body: { error: 'restart_required', detail: 'HA restarts ci1. Send restart: true to accept that', containers: [{ sid: 'ct:312', name: 'ci1' }] } }).client
    expect((await asks.haUpdate('vm:214', {}).catch((x) => x))).toMatchObject({ message: 'HA restarts ci1.', code: 'restart_required', body: { containers: [{ sid: 'ct:312', name: 'ci1' }] } })
    expect((await client.ct.migrate('node1', 312, {}).catch((x) => x)).message).toContain('Snapshot x')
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
