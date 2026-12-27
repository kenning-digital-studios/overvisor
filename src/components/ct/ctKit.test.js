// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 3: a container's kit for components/VmHardware.jsx: the sentences of its review and of its answers.
import { readFileSync } from 'node:fs'
import { expect, it } from 'vitest'
import { ctKit } from './ctKit'

const { config, ct, status } = JSON.parse(readFileSync('fixtures/lxc-01-synthetic/containers-acme-lab.json', 'utf8'))[312].page.data

it('F2: the review says what an option becomes: null is Proxmox\'s default, which for replication is on', () => {
  const mp0 = ct.volumes.find((v) => v.key === 'mp0')
  const volumes = [...ct.volumes.filter((v) => v !== mp0), { ...mp0, options: ['replicate=0', 'acl=1'] }]
  const kit = ctKit({ config, ct: { ...ct, volumes }, status, running: true, pending: {}, snapshots: [] })
  const m = kit.modelOf(kit.rowsOf().find((r) => r.id === 'mp0'))
  const on = kit.describe(m.diff(m.from(), { ...m.from(), replicate: true }))
  expect(on.join()).not.toContain('no replicate')
  const acl = kit.describe(m.diff(m.from(), { ...m.from(), acl: '' }))
  expect(acl.join()).not.toContain('no acl')
})

const kit = ctKit({ config, ct, status, running: true, pending: {}, snapshots: [] })
const NOTHING = { changes: {}, delete: [], add_disks: [] }

it('the review: a volume in words, a new one with its size, the rest as for a VM', () => {
  expect(kit.describe({ changes: { mp0: { mp: '/srv', backup: null, ro: true, acl: null, quota: null, replicate: null, mountoptions: ['noatime', 'nodev'] }, rootfs: { acl: false, replicate: false, mountoptions: null }, cores: 2 }, delete: ['net1'],
    add_disks: [{ key: 'mp1', storage: 'scratch', size_gb: 12, mp: '/data' }] })).toEqual([
    'mp0: path /srv, backup off, read-only on, ACLs default, quotas off, replication on, mount options noatime nodev', 'rootfs: ACLs off, replication off, mount options default', 'cores: 2', 'net1: remove', 'new mount point mp1: 12 GiB on scratch at /data',
  ])
  expect(kit.describe({ changes: { mp0: { backup: null }, rootfs: { ro: null } }, delete: [], add_disks: [] })).toEqual(['mp0: backup off', 'rootfs: read-only off'])
  expect(kit.describe(NOTHING)).toEqual([])
})

it("after a detach: what Proxmox's pending list says, and nothing when it could not be read", () => {
  expect(kit.detached('mp0', { pending: [{ key: 'mp0', value: 'x', delete: 1 }] })).toEqual({ tone: 'info', title: 'mp0 is taken out at the next restart' })
  expect(kit.detached('mp0', { pending: [{ key: 'mp1', delete: 1 }] })).toEqual({ tone: 'ok', title: 'Detached mp0' })
  expect(kit.detached('mp0', { pending: null }).title).toMatch(/could not be read/)
})
