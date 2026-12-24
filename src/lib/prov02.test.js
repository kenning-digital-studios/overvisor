// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-02: the New VM / New template form's template-build mode and virtio-win drivers CD (src/lib/newVm.js), and
// the planning helpers mirrored from app/prov.py (src/lib/prov.js). The create_params cases in prov.cases.json
// (checked by prov.test.js and pytest) cover the parameters themselves.
import { describe, expect, it } from 'vitest'
import { initialForm, toCreateBody, virtioIsoFor, virtioOn, virtioPin, withOstype } from './newVm'
import { hardwareRows } from './hw'
import { BUILD_TAG, baseImageSlots, buildTags, createParams, diskKeys, isBuild, needsVirtioDrivers, tagsAfterBuild } from './prov'
import { buildSteps, isTemplateBuild } from '../components/prov/TemplateView'

const ctx = { storages: [{ storage: 'local-lvm', thin: true, active: 1 }], bridges: [{ iface: 'vmbr0' }] }
const used = { names: new Set(), usedIds: new Set() }
const ISOS = [
  { volid: 'local:iso/Win2025_STD_EN.iso', name: 'Win2025_STD_EN.iso', nodes: ['node2', 'node4', 'node5'] },
  { volid: 'local:iso/virtio-win-0.1.271.iso', name: 'virtio-win-0.1.271.iso', nodes: ['node2', 'node4', 'node5'] },
  { volid: 'local:iso/virtio-win-0.1.285.iso', name: 'virtio-win-0.1.285.iso', nodes: ['node4'] },
  { volid: 'nas-iso:iso/virtio-win.iso', name: 'virtio-win.iso', nodes: ['node1'] },
  { volid: 'local:iso/ubuntu-26.04-live-server-amd64.iso', name: 'ubuntu-26.04-live-server-amd64.iso', nodes: ['node2'] },
]

describe('virtioIsoFor: the drivers CD the target node reaches', () => {
  it('a fixed node: the newest virtio-win it has', () => {
    expect(virtioIsoFor(ISOS, 'node4', '')).toBe('local:iso/virtio-win-0.1.285.iso')
    expect(virtioIsoFor(ISOS, 'node2', '')).toBe('local:iso/virtio-win-0.1.271.iso')
    expect(virtioIsoFor(ISOS, 'node1', '')).toBe('nas-iso:iso/virtio-win.iso')
  })
  it('auto: one on every node that has the install ISO, else any', () => {
    expect(virtioIsoFor(ISOS, 'auto', 'local:iso/Win2025_STD_EN.iso')).toBe('local:iso/virtio-win-0.1.271.iso')
    expect(virtioIsoFor(ISOS, 'auto', '')).toBe('local:iso/virtio-win-0.1.285.iso')
  })
  it('none found: empty; not an ISO list yet: empty', () => {
    expect(virtioIsoFor(ISOS.filter((i) => !i.name.startsWith('virtio')), 'node4', '')).toBe('')
    expect(virtioIsoFor(undefined, 'node4', '')).toBe('')
    expect(virtioIsoFor(ISOS, 'node3', '')).toBe('')
  })
})

describe('the drivers CD in the form', () => {
  const win = (patch = {}) => ({ ...withOstype({ ...initialForm('vm', ctx), name: 'win1', iso: 'local:iso/Win2025_STD_EN.iso' }, 'win11'), ...patch })
  it('on by default for Windows, with the ISO found for the node', () => {
    expect(virtioOn(win())).toBe(true)
    const { body, errors } = toCreateBody(win(), 'vm', { ...used, ...ctx, virtioIso: 'local:iso/virtio-win-0.1.285.iso' })
    expect(errors).toEqual([])
    expect(body.virtio_iso).toBe('local:iso/virtio-win-0.1.285.iso')
    expect(createParams(body, 100)).toMatchObject({ ide0: 'local:iso/virtio-win-0.1.285.iso,media=cdrom', boot: 'order=scsi0;ide2;net0' })
  })
  it('off by default for Linux; untick on Windows leaves it out', () => {
    const lin = { ...initialForm('vm', ctx), name: 'l1', iso: 'local:iso/ubuntu.iso' }
    expect(virtioOn(lin)).toBe(false)
    expect(toCreateBody(lin, 'vm', { ...used, virtioIso: 'local:iso/virtio-win-0.1.285.iso' }).body.virtio_iso).toBeUndefined()
    expect(toCreateBody(win({ virtioOn: false }), 'vm', { ...used, virtioIso: 'local:iso/virtio-win-0.1.285.iso' }).body.virtio_iso).toBeUndefined()
  })
  it('a chosen ISO wins over the one found', () => {
    const { body } = toCreateBody(win({ virtioIso: 'local:iso/virtio-win-0.1.271.iso' }), 'vm', { ...used, virtioIso: 'local:iso/virtio-win-0.1.285.iso' })
    expect(body.virtio_iso).toBe('local:iso/virtio-win-0.1.271.iso')
  })
  it('the default with nothing found is no CD (the plan warns); ticked by hand with nothing found is an error at its field', () => {
    expect(toCreateBody(win(), 'vm', used).body.virtio_iso).toBeUndefined()
    const { body, errors } = toCreateBody(win({ virtioOn: true }), 'vm', used)
    expect(body).toBeNull()
    expect(errors.map((e) => e.field)).toEqual(['vm-virtio'])
  })
})

describe('New template: a VM to install first unless "Convert immediately"', () => {
  const tpl = (patch = {}) => ({ ...initialForm('template', ctx), name: 'tpl-1', iso: 'local:iso/ubuntu.iso', ...patch })
  it('by default: as_template without convert_now, a template-build VM tagged template-build instead of template', () => {
    const { body } = toCreateBody(tpl(), 'template', used)
    expect(body).toMatchObject({ as_template: true, start_after: false, tags: ['template'] })
    expect(body.convert_now).toBeUndefined()
    expect(isBuild(body)).toBe(true)
    expect(createParams(body, 9102).tags).toBe(BUILD_TAG)
  })
  it('Convert immediately: one step, the tags as typed', () => {
    const { body } = toCreateBody(tpl({ convertNow: true, tags: 'template ubuntu' }), 'template', used)
    expect(body.convert_now).toBe(true)
    expect(isBuild(body)).toBe(false)
    expect(createParams(body, 9102).tags).toBe('template;ubuntu')
  })
  it('New VM never sends convert_now', () => {
    expect(toCreateBody({ ...initialForm('vm', ctx), name: 'v', iso: 'local:iso/u.iso', convertNow: true }, 'vm', used).body.convert_now).toBeUndefined()
  })
})

describe('planning helpers (as app/prov.py)', () => {
  it('buildTags drops template, keeps the rest, adds template-build once', () => {
    expect(buildTags(['Template', 'windows', 'template-build'])).toEqual(['windows', 'template-build'])
    expect(buildTags(undefined)).toEqual(['template-build'])
  })
  it('diskKeys steps over ide0 (drivers CD) and ide2 (install ISO)', () => {
    const ide = [{ bus: 'ide' }, { bus: 'ide' }, { bus: 'scsi' }]
    expect(diskKeys(ide, true, true)).toEqual(['ide1', 'ide3', 'scsi0'])
    expect(diskKeys(ide, true, false)).toEqual(['ide0', 'ide1', 'scsi0'])
    expect(diskKeys(ide, false, true)).toEqual(['ide1', 'ide2', 'scsi0'])
  })
  it('needsVirtioDrivers: Windows on VirtIO SCSI, VirtIO block or VirtIO net only', () => {
    const b = { ostype: 'win11', scsihw: 'virtio-scsi-single', disks: [{ bus: 'scsi' }], nets: [{ model: 'virtio' }] }
    expect(needsVirtioDrivers(b)).toEqual(['VirtIO SCSI disk', 'VirtIO network card'])
    expect(needsVirtioDrivers({ ...b, scsihw: 'lsi', nets: [{ model: 'e1000e' }] })).toEqual([])
    expect(needsVirtioDrivers({ ...b, disks: [{ bus: 'virtio' }], nets: [] })).toEqual(['VirtIO block disk'])
    expect(needsVirtioDrivers({ ...b, ostype: 'l26' })).toEqual([])
  })
  it('the template-build banner: its tag, and the steps per OS', () => {
    expect(isTemplateBuild(['windows', 'Template-Build'])).toBe(true)
    expect(isTemplateBuild(['template'])).toBe(false)
    expect(buildSteps('win11')[1]).toMatch(/sysprep \/generalize \/oobe \/shutdown/)
    expect(buildSteps('l26')[1]).toMatch(/cloud-init clean/)
    expect(buildSteps('l26').at(-1)).toBe('More → Convert to template.')
  })
})

describe('PROV-02 review fixes', () => {
  it('L6: auto with no install ISO prefers a virtio-win on every candidate node over a newer node-local one', () => {
    const nodes = ['node2', 'node4', 'node5']
    expect(virtioIsoFor(ISOS, 'auto', '', nodes)).toBe('local:iso/virtio-win-0.1.271.iso')
    expect(virtioPin(ISOS, 'auto', '', 'local:iso/virtio-win-0.1.271.iso', nodes)).toBeNull()
  })
  it('L6: only node-local copies: the newest, and it says which node it pins to', () => {
    const local = ISOS.filter((i) => i.volid !== 'local:iso/virtio-win-0.1.271.iso')
    const nodes = ['node1', 'node2', 'node3', 'node4', 'node5']
    expect(virtioIsoFor(local, 'auto', '', nodes)).toBe('local:iso/virtio-win-0.1.285.iso')
    expect(virtioPin(local, 'auto', '', 'local:iso/virtio-win-0.1.285.iso', nodes)).toEqual(['node4'])
  })
  it('L6: a fixed node, or a drivers CD on every node with the install ISO, pins nothing more', () => {
    expect(virtioPin(ISOS, 'node4', '', 'local:iso/virtio-win-0.1.285.iso', ['node2', 'node4'])).toBeNull()
    expect(virtioPin(ISOS, 'auto', 'local:iso/Win2025_STD_EN.iso', 'local:iso/virtio-win-0.1.271.iso', ['node1', 'node2', 'node3', 'node4', 'node5'])).toBeNull()
    expect(virtioPin(ISOS, 'auto', 'local:iso/Win2025_STD_EN.iso', 'local:iso/virtio-win-0.1.285.iso', ['node2'])).toEqual(['node4'])
  })
  it('L3: baseImageSlots finds base images on every volume slot, not CD-ROMs or own volumes', () => {
    expect(baseImageSlots({ scsi0: 'local-lvm:base-903-disk-1,size=80G', efidisk0: 'nfs:903/base-903-disk-0.qcow2,efitype=4m', ide2: 'local:iso/x.iso,media=cdrom', unused0: 'tank:base-100-disk-0/base-903-disk-3' }))
      .toEqual(['efidisk0', 'scsi0', 'unused0'])
    expect(baseImageSlots({ scsi0: 'san-vm:vm-903-disk-1.qcow2,size=80G', ide0: 'local:iso/virtio-win.iso,media=cdrom', name: 'base-x' })).toEqual([])
    expect(baseImageSlots(null)).toEqual([])
  })
  it('re-review RR1: a new OVMF VM sends no ms-cert (Proxmox sets it); the Hardware tab shows the stored value', () => {
    const win = { ...withOstype({ ...initialForm('vm', ctx), name: 'w', iso: 'local:iso/Win2025_STD_EN.iso' }, 'win11'), virtioOn: false }
    expect(initialForm('vm', ctx)).not.toHaveProperty('msCert')
    const { body } = toCreateBody(win, 'vm', used)
    expect(body.efidisk).toEqual({ storage: 'local-lvm', efitype: '4m', pre_enrolled_keys: true })
    expect(createParams(body, 100).efidisk0).toBe('local-lvm:1,efitype=4m,pre-enrolled-keys=1')
    expect(createParams({ ...body, efidisk: { ...body.efidisk, ms_cert: '2011' } }, 100).efidisk0).toBe('local-lvm:1,efitype=4m,pre-enrolled-keys=1')
    const efi = (v) => hardwareRows({ efidisk0: v }).find((r) => r.id === 'special:efidisk0').summary
    expect(efi('san-vm:vm-903-disk-0.qcow2,efitype=4m,ms-cert=2023k,pre-enrolled-keys=1,size=528K'))
      .toBe('san-vm:vm-903-disk-0.qcow2 · 4m · keys enrolled · Microsoft certificates 2023k')
    expect(efi('scratch:vm-290-disk-1,efitype=4m,size=4M')).toBe('scratch:vm-290-disk-1 · 4m')
  })
  it('re-review RR3: tagsAfterBuild mirrors template_tags_after_build (the retag a template left with template-build gets)', () => {
    expect(tagsAfterBuild(['windows', 'template-build'])).toEqual(['windows', 'template'])
    expect(tagsAfterBuild(['Template-Build', 'template'])).toEqual(['template'])
    expect(tagsAfterBuild(['windows'])).toBeNull()
    expect(tagsAfterBuild([])).toBeNull()
  })
})
