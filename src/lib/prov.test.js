// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-01: the planning functions answer as app/prov.py does (prov.cases.json), and the tray's jobs.
import { describe, expect, it } from 'vitest'
import cases from './prov.cases.json'
import {
  addressErrors, chooseNode, createParams, defaultsFor, expandNames, ipconfig, linkedCloneBlockers, parseCidr, sshKeyProblem,
} from './prov'
import { fakeKey } from './fakeKey.test-util.js'
import { stepLook } from '../components/prov/JobSteps'
import { EMPTY, RESULT_TEXT, childUpids, jobProgress, jobsEnded, jobsToPoll, reduce, runningCount, toPoll, visible, visibleJobs } from './tasks'

describe('the shared cases (also checked by api/tests/test_prov.py)', () => {
  it.each(cases.create_params.map((c) => [c.name, c]))('create params: %s', (_n, c) => {
    expect(createParams(c.body, c.vmid)).toEqual(c.params)
  })
  it.each(cases.choose_node.map((c) => [c.name, c]))('node choice: %s', (_n, c) => {
    const a = c.args
    const run = () => chooseNode(a.nodes, a.storages, a.bridges, a.memory, a.fixed ?? null, a.only ?? null)
    if (c.error) expect(run).toThrow(c.error)
    else {
      const r = run()
      expect({ chosen: r.chosen, auto: r.auto, why: r.why }).toEqual(c.result)
    }
  })
  it.each(cases.linked.map((c) => [c.name, c]))('linked clones: %s', (_n, c) => {
    expect(linkedCloneBlockers(c.volumes, c.types)).toEqual(c.blockers)
  })
})

describe('defaults and batches', () => {
  it('Windows gets OVMF with EFI and TPM; Linux SeaBIOS', () => {
    expect(defaultsFor('win11')).toMatchObject({ bios: 'ovmf', efi: true, tpm: true, machine: 'q35', scsihw: 'virtio-scsi-single' })
    expect(defaultsFor('l26')).toMatchObject({ bios: 'seabios', efi: false, tpm: false })
  })
  it('names from a pattern, consecutive static addresses', () => {
    expect(expandNames(3, null, 'web-{n}', 7)).toEqual(['web-7', 'web-8', 'web-9'])
    expect(expandNames(2, ['a', 'b'], null)).toEqual(['a', 'b'])
    const ci = { ipconfig0: { mode: 'static', ip: '10.20.0.200/24', gw: '10.20.0.1' } }
    expect([0, 1, 2].map((i) => ipconfig(ci, i))).toEqual([
      'ip=10.20.0.200/24,gw=10.20.0.1', 'ip=10.20.0.201/24,gw=10.20.0.1', 'ip=10.20.0.202/24,gw=10.20.0.1'])
    expect(ipconfig({ ipconfig0: { mode: 'dhcp' } }, 4)).toBe('ip=dhcp')
  })
  it('address checks', () => {
    const ci = (ip, gw = '10.20.0.1') => ({ ipconfig0: { mode: 'static', ip, gw } })
    expect(addressErrors(ci('10.20.0.200/24'), 3)).toEqual([])
    expect(addressErrors(ci('10.20.0.253/24'), 3)).toEqual(['10.20.0.255 is not a host address of 10.20.0.0/24'])
    expect(addressErrors(ci('10.20.0.200/24', '10.0.0.1'), 1)).toEqual(['The gateway 10.0.0.1 is not in 10.20.0.0/24'])
    expect(addressErrors(ci('10.20.0.1/24'), 1)).toEqual(['10.20.0.1 is the gateway'])
    expect(addressErrors(ci('10.20.0.200'), 1)[0]).toMatch(/with its prefix/)
    expect(parseCidr('010.020.000.001/24')).toBeNull()
  })
  it('SSH keys: public ones only, one per line', () => {
    const k = fakeKey(1, 'me@laptop')
    expect(sshKeyProblem(k)).toBeNull()
    expect(sshKeyProblem(`ssh-ed25519 ${'A'.repeat(68)} me@laptop`)).toMatch(/does not match|does not decode/) // the API's check
    expect(sshKeyProblem(fakeKey(1, 'José'))).toMatch(/plain ASCII/)
    expect(sshKeyProblem('-----BEGIN OPENSSH PRIVATE KEY-----')).toMatch(/private key/)
    expect(sshKeyProblem(`${k}\n${k}`)).toMatch(/One key per line/)
    expect(sshKeyProblem('ssh-dss AAAA')).toMatch(/Not a supported/)
  })
})

describe('jobs in the task tray', () => {
  const T0 = 1_791_188_200
  const u = (type, id) => `UPID:node4:00001001:00003001:${T0.toString(16).toUpperCase()}:${type}:${id}:overvisor-ops@pve!console:`
  const CLONE = u('qmclone', '901')
  const job = (status, cloneStatus) => ({
    id: '0123456789abcdef', kind: 'deploy', title: 'Deploy 2 from ubuntu', created: T0, status,
    chains: [
      { vmid: 100, name: 'a', node: 'node4', status: cloneStatus === 'ok' ? 'ok' : 'running', steps: [{ key: 'clone', label: 'Clone', status: cloneStatus, upid: CLONE, node: 'node4' }] },
      { vmid: 101, name: 'b', node: 'node5', status: 'pending', steps: [{ key: 'clone', label: 'Clone', status: 'pending', upid: null }] },
    ],
  })
  const s1 = reduce(reduce(EMPTY, { type: 'job', job: job('running', 'running'), mine: true }),
    { type: 'list', tasks: [{ upid: CLONE, node: 'node4', type: 'qmclone', id: '901', overvisor: true }] })

  it('one entry per job; its tasks are not listed or counted on their own', () => {
    expect(childUpids(s1)).toEqual(new Set([CLONE]))
    expect(visible(s1, T0).map((e) => e.upid)).toEqual([])
    expect(runningCount(s1)).toBe(1)
    expect(toPoll(s1)).toEqual([])
    expect(jobsToPoll(s1).map((j) => j.id)).toEqual(['0123456789abcdef'])
    expect(visibleJobs(s1, T0)[0]).toMatchObject({ mine: true, phase: 'running' })
    expect(jobProgress(s1.jobs['0123456789abcdef'])).toEqual({ pct: 0, line: '0 of 2 VMs done · clone a' })
  })

  it('ends once, stays mine, and interrupted counts as failed', () => {
    const s2 = reduce(s1, { type: 'jobs', jobs: [job('ok', 'ok')] })
    expect(jobsEnded(s1, s2).map((j) => j.phase)).toEqual(['ok'])
    expect(jobsEnded(s2, reduce(s2, { type: 'jobs', jobs: [job('ok', 'ok')] }))).toEqual([])
    expect(s2.jobs['0123456789abcdef'].mine).toBe(true)
    expect(reduce(s1, { type: 'job', job: job('interrupted', 'interrupted') }).jobs['0123456789abcdef'].phase).toBe('failed')
  })

  it('a job that a person stopped is neither good nor bad, and does not run any more', () => {
    const s2 = reduce(s1, { type: 'job', job: job('stopped', 'ok') })
    expect(jobsEnded(s1, s2).map((j) => [j.phase, RESULT_TEXT[j.phase]])).toEqual([['stopped', 'Stopped']])
    expect(runningCount(s2)).toBe(0)
    expect(jobsToPoll(s2)).toEqual([])
    expect(stepLook('stopped')).toMatchObject({ text: 'Stopped' })
    expect(stepLook('stopped').cls).not.toMatch(/rose|emerald|amber/)
  })

  it('prune keeps jobs of the last hour and mine', () => {
    const other = { ...job('ok', 'ok'), id: 'fedcba9876543210', created: T0 - 7200 }
    const s = reduce(reduce(s1, { type: 'jobs', jobs: [other] }), { type: 'prune', now: T0 })
    expect(Object.keys(s.jobs).sort()).toEqual(['0123456789abcdef'])
  })
})

describe('the New VM form', async () => {
  const { initialForm, toCreateBody, withOstype, ostypeFromIso } = await import('./newVm')
  const ctx = { storages: [{ storage: 'local-lvm', thin: true, active: 1 }, { storage: 'san-vm', thin: false, active: 1 }], bridges: [{ iface: 'vmbr1' }, { iface: 'vmbr0' }] }
  const used = { names: new Set(['shop1']), usedIds: new Set([218]) }

  it('defaults: q35, SeaBIOS, virtio-scsi-single, iothread, discard on thin, VirtIO on vmbr0, agent on', () => {
    const f = { ...initialForm('vm', ctx), name: 'lab-web1', iso: 'local:iso/ubuntu.iso' }
    const { body, errors } = toCreateBody(f, 'vm', used)
    expect(errors).toEqual([])
    expect(body).toEqual({
      node: 'auto', name: 'lab-web1', ostype: 'l26', cores: 2, sockets: 1, cpu: 'x86-64-v2-AES', memory: 4096,
      disks: [{ bus: 'scsi', storage: 'local-lvm', size_gb: 32, discard: 'on', iothread: true }], // VM-01's newDisk body
      nets: [{ model: 'virtio', bridge: 'vmbr0' }], bios: 'seabios', machine: 'q35', scsihw: 'virtio-scsi-single', agent: true,
      start_after: false, as_template: false, iso: 'local:iso/ubuntu.iso',
    })
  })
  it('Windows: OVMF, EFI disk with keys, TPM 2.0, bigger disk and memory; and back', () => {
    const w = withOstype({ ...initialForm('vm', ctx), name: 'win1', iso: 'local:iso/w.iso' }, 'win11')
    const { body } = toCreateBody(w, 'vm', used)
    expect(body).toMatchObject({ bios: 'ovmf', memory: 8192, efidisk: { storage: 'local-lvm', efitype: '4m', pre_enrolled_keys: true }, tpm: { storage: 'local-lvm', version: 'v2.0' } })
    expect(body.disks[0].size_gb).toBe(80)
    const l = toCreateBody(withOstype(w, 'l26'), 'vm', used).body
    expect(l).toMatchObject({ bios: 'seabios', memory: 4096 })
    expect(l.efidisk).toBeUndefined()
    expect(ostypeFromIso('local:iso/Win2025_Server_EVAL_x64FRE_en-us.iso')).toBe('win11')
    expect(ostypeFromIso('local:iso/virtio-win-0.1.285.iso')).toBeNull()
  })
  it('template mode: no ISO needed, never started, tagged', () => {
    const { body } = toCreateBody({ ...initialForm('template', ctx), name: 'tpl-1', start_after: true }, 'template', used)
    expect(body).toMatchObject({ as_template: true, start_after: false, tags: ['template'] })
  })
  it('errors name their field', () => {
    const f = { ...initialForm('vm', ctx), name: 'SHOP1', vmid: '218', tags: 'a b A', cores: '0', description: 'x\u0007' }
    expect(toCreateBody(f, 'vm', used).errors.map((e) => e.field)).toEqual(['vm-name', 'vm-id', 'vm-tags', 'vm-iso', 'vm-cores', 'vm-desc'])
    expect(toCreateBody({ ...f, name: 'has.dot' }, 'vm', used).errors[0].msg).toMatch(/letters, digits/)
  })
})

describe('the deploy form', async () => {
  const { initialDeploy, patternFor, toDeployBody } = await import('./deployForm')
  const T = { vmid: 901, node: 'node4', name: 'debian-13-cloud', cloudinit: true, ciuser: 'debian', disks: [{ slot: 'scsi0' }] }
  const KEY = fakeKey(1, 'me@laptop')
  const ctx = { names: new Set(['queue1']), savedKeys: [{ id: 'aaaaaaaaaaaa', sshkey: fakeKey(2) }] }

  it('a pattern from the template name', () => {
    expect(patternFor('rocky-9-cloudinit-template')).toBe('rocky-9-{n}')
    expect(patternFor('Windows_SERVER')).toBe('windows-server-{n}')
  })
  it('3 with cloud-init: saved and pasted keys, consecutive static addresses', () => {
    const f = { ...initialDeploy(T), count: '3', pattern: 'lab-k8s-{n}', pasted: KEY, saved: ['aaaaaaaaaaaa'], ipMode: 'static', ip: '10.20.0.200/24', gw: '10.20.0.1', nameserver: '10.20.0.60 10.20.0.61' }
    const { body, errors, names } = toDeployBody(f, T, ctx)
    expect(errors).toEqual([])
    expect(names).toEqual(['lab-k8s-1', 'lab-k8s-2', 'lab-k8s-3'])
    expect(body).toEqual({
      count: 3, target_node: 'auto', full: true, start_after: true, name_pattern: 'lab-k8s-{n}',
      cloudinit: { user: 'debian', sshkeys: [ctx.savedKeys[0].sshkey, KEY], ipconfig0: { mode: 'static', ip: '10.20.0.200/24', gw: '10.20.0.1' }, nameserver: '10.20.0.60 10.20.0.61' },
    })
    expect(JSON.stringify(body)).not.toMatch(/password/)
  })
  it('refuses what the API would', () => {
    const f = { ...initialDeploy(T), count: '2', naming: 'list', list: 'queue1 b.c', pasted: '-----BEGIN OPENSSH PRIVATE KEY-----', growGb: '5000' }
    expect(toDeployBody(f, T, ctx).errors.map((e) => e.field)).toEqual(['dep-names', 'dep-names', 'dep-keys', 'dep-grow'])
    expect(toDeployBody({ ...initialDeploy(T), pattern: 'web' }, T, ctx).errors[0].field).toBe('dep-pattern')
  })
  it('no cloud-init block for a template without a drive; HA with a rule', () => {
    const W = { ...T, cloudinit: false, ciuser: null }
    const { body } = toDeployBody({ ...initialDeploy(W), haOn: true, haRule: 'san-nodes' }, W, ctx)
    expect(body.cloudinit).toBeUndefined()
    expect(body.ha).toEqual({ rule: 'san-nodes' })
  })
})
