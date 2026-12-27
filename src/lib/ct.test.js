// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { pendingLines } from '../components/HardwareTable'
import { CT_ACTIONS, CT_PANELS, coresText, ctChips, ctDetail, ctPanelReason, ctPower, ctRows, ctTabs, guestWord, osLabel, unreadParts, unreadText } from './ct'
import { CT_EDITORS } from './ctEdit'
import { buildHealth } from './fleetHealth'
import { guestCpuState } from './health'
import { pendingChanges } from './hw'
import { ctReasonText } from './ips'
import { titleOf, verbOf } from './tasks'
import { PANEL_IDS, panelTitle, powerItems } from './vmMenus'

const C = JSON.parse(readFileSync(new URL('../../fixtures/lxc-01-synthetic/containers-acme-lab.json', import.meta.url)))
const page = (id) => C[id].page.data
const rows = (id, pending = {}) => ctRows({ config: page(id).config, ct: page(id).ct, status: page(id).status, pending })
const text = (list) => Object.fromEntries(list.map((r) => [r.id, r.summary]))
const EMPTY = { managed: true, blocks: [], unprivileged: true, nesting: false, features: [], volumes: [], unused: [], nets: [], env_names: [], lxc_keys: [] }

describe('container page logic', () => {
  it('chips say what the container is', () => {
    const of = (id) => ctChips(page(id).ct, id === 314).map((c) => c.label)
    expect([311, 312, 313, 314, 315].map(of)).toEqual([
      ['Unprivileged'], ['Unprivileged', 'Nesting'], ['Unprivileged'], ['Unprivileged', 'Template'], ['Privileged', 'Not managed']])
    expect(ctChips(null, true).map((c) => c.id)).toEqual(['template']) // config unread: nothing is claimed
  })

  it('what did not answer is not empty: null snapshots, null live values', () => {
    const none = { snapshots: false, live: false }
    expect([311, 312, 313, 314, 315].map((id) => unreadParts(page(id)))).toEqual([none, none, none, none, none])
    expect(unreadParts({ snapshots: [], status: { status: 'stopped' } })).toEqual(none) // no field is not a null value
    expect([undefined, null].map(unreadParts)).toEqual([none, none])
    expect(unreadParts({ snapshots: null, status: { uptime: 5 } })).toEqual({ snapshots: true, live: false })
    expect(unreadParts({ snapshots: [], status: { uptime: null } })).toEqual({ snapshots: false, live: true })
    expect(unreadParts({ snapshots: [], status: {}, unanswered: ['status'] })).toEqual({ snapshots: false, live: true })
    expect(unreadText('snapshots', 'ct')).toBe("Proxmox does not answer for this container's snapshots while a task holds it. They come back when the task ends.")
    expect(unreadText('live values', 'ct', 'Backup has been running since 08:00')).toBe("Backup has been running since 08:00: Proxmox does not answer for this container's live values while this task holds it. They come back when the task ends.")
  })

  it('an answer is used only when it is this container\'s and has a config', () => {
    expect(ctDetail({ data: page(311), loading: false }, 311).state).toBe('ok')
    expect(ctDetail({ data: page(311), loading: true }, 312)).toMatchObject({ state: 'loading', data: null }) // the previous page's
    // another container's answer, or its error, says nothing about this one: the first render after a change (review 2)
    expect(ctDetail({ data: page(311), loading: false }, 312)).toMatchObject({ state: 'loading', data: null })
    expect(ctDetail({ data: page(311), loading: false, own: false }, 311)).toMatchObject({ state: 'loading', data: null })
    expect(ctDetail({ data: undefined, loading: false, own: false, error: new Error('x') }, 311)).toEqual({ state: 'loading', data: null, why: null })
    expect(ctDetail({ data: null, loading: false }, 311).state).toBe('loading')
    expect(ctDetail({ data: undefined, loading: true }, 311).state).toBe('loading')
    // an own answer that holds nothing
    expect(ctDetail({ data: null, loading: false, own: true }, 311).state).toBe('unreadable')
    expect(ctDetail({ data: { ...page(311), ct: null }, loading: false, own: true }, 311).state).toBe('unreadable')
    expect(ctDetail({ data: { ...page(311), config: {} }, loading: false }, 311)).toMatchObject({ state: 'unreadable', data: null })
    expect(ctDetail({ data: null, loading: false, error: new Error('no answer') }, 311)).toEqual({ state: 'unreadable', data: null, why: 'no answer' })
    expect(ctDetail({ data: page(311), loading: false, error: new Error('x') }, 311).state).toBe('ok') // a failed refresh keeps what was read
  })

  it('tabs: Resources in the place of Hardware, the rest as they are', () => {
    const tabs = [{ id: 'overview' }, { id: 'hardware' }, { id: 'backups' }, { id: 'firewall' }]
    expect(ctTabs(tabs).map((t) => t.id)).toEqual(['overview', 'resources', 'backups', 'firewall'])
  })

  it('power: start, shut down, reboot, stop; nothing about VMs', () => {
    const p = ctPower(powerItems({ status: 'running', template: false, config: {}, node: 'node1' }, () => 'Needs a role'))
    expect([...p.main, ...p.hard].map((x) => x.id).sort()).toEqual(['reboot', 'shutdown', 'start', 'stop'])
    expect([...p.main, ...p.hard].every((x) => x.reason)).toBe(true)
    for (const a of [...CT_ACTIONS, ...p.main, ...p.hard]) expect(a.effect).not.toMatch(/\bVM\b|agent|guest/i)
  })

  it('resources of the example containers', () => {
    expect(text(rows(312))).toEqual({
      memory: '2.0 GiB', swap: '1.0 GiB', cores: '4 cores · no limit', rootfs: 'scratch:vm-312-disk-0 · 12.0 GiB', mp0: '/var/lib/ci · scratch:vm-312-disk-1 · 40.0 GiB',
      net0: 'eth0 · vmbr0 · 10.20.0.82/24 · gateway 10.20.0.1 · BC:24:11:A7:82:94', dns: 'servers 10.20.0.60 10.20.0.61 · search acme.example', features: 'nesting', console: 'tty (default) · 2 ttys' })
    expect(rows(315).find((r) => r.id === 'mp0')).toMatchObject({ type: 'Bind mount', summary: "/media · the node's /srv/media · read-only · not backed up" })
    expect(text(rows(314)).net0).toContain('IPv4 by DHCP')
  })

  it('every kind of row, and what is not set', () => {
    const ct = {
      ...EMPTY, features: ['fuse', 'keyctl'], env_names: ['APP_MODE', 'TOKEN'], lxc_keys: ['lxc.cap.drop'],
      volumes: [{ key: 'mp1', kind: 'device', storage: null, volume: '/dev/sdb1', mp: '/data', size: null, backup: true, ro: false, idmap: 'x', options: ['noatime'] }],
      unused: [{ key: 'unused0', storage: 'san-vm', volume: 'vm-9-disk-3' }],
      nets: [{ key: 'net0', name: 'eth0', bridge: 'vmbr0', hwaddr: null, ip: null, gw: null, ip6: 'auto', gw6: null, tag: 20, firewall: true, mtu: 1400, rate: 5, link_down: true },
        { key: 'net1', name: 'eth1', bridge: 'vmbr1', hwaddr: null, ip: null, gw: null, ip6: null, gw6: null, tag: null, firewall: false, mtu: null, rate: null, link_down: false }],
    }
    const config = { cpulimit: '1.5', cpuunits: 50, swap: 0, cmode: 'shell', tty: 1, console: 0, entrypoint: '/bin/app', dev0: '/dev/ttyS0', hookscript: 'local:snippets/x.sh' }
    const t = text(ctRows({ config, ct, status: { cpus: 32, maxmem: 2 ** 30 } }))
    expect(t).toEqual({
      memory: '1.0 GiB', swap: 'None', cores: "all of the node's cores (32) · limit 1.5 CPUs · weight 50", mp1: "/data · the node's /dev/sdb1 · own ID mapping · noatime", unused0: 'san-vm:vm-9-disk-3',
      net0: 'eth0 · vmbr0 · IPv6 by SLAAC · VLAN 20 · MTU 1400 · limit 5 MB/s · firewall on · disconnected', net1: 'eth1 · vmbr1 · no address set',
      dns: "The node's settings", features: 'fuse, keyctl', console: 'shell · root shell without sign-in · 1 tty · /dev/console off', entrypoint: '/bin/app', env: 'APP_MODE, TOKEN', lxc: 'lxc.cap.drop',
      dev0: '/dev/ttyS0', hookscript: 'local:snippets/x.sh' })
  })

  it('no pending change is left out, and a hidden value stays hidden', () => {
    const p = pendingChanges(C[312].pending.data)
    expect(Object.keys(p).sort()).toEqual(['features', 'nameserver', 'searchdomain'])
    const list = rows(312, { ...p, timezone: { pending: 'host' }, env: { secret: true } })
    for (const k of [...Object.keys(p), 'timezone', 'env']) expect(list.some((r) => r.keys.includes(k))).toBe(true)
    expect(text(list)).toMatchObject({ timezone: 'Not set', env: 'Value not shown' })
  })

  it('time zone, startup order and description have a row; an option without a name in the policy only its name', () => {
    const config = { ...page(312).config, timezone: 'host', startup: 'order=2', description: 'Build runner.\nAsk first.\n', newoption: null, Memory: null }
    const list = ctRows({ config, ct: page(312).ct, status: page(312).status, pending: { newoption: { value: null, pending: null, delete: false, secret: true } } })
    expect(list.slice(-5).map((r) => [r.key, r.type, r.summary])).toEqual([
      ['timezone', 'Time zone', 'host'], ['startup', 'Startup order', 'order=2'], ['description', 'Description', 'Build runner.\nAsk first.'],
      ['Memory', 'Unknown option', 'Value not shown'], ['newoption', 'Unknown option', 'Value not shown']])
    expect(rows(312).some((r) => ['timezone', 'startup', 'description'].includes(r.id))).toBe(false) // not set: no row
    expect(ctRows({ config: { ...config, description: '\n' }, ct: page(312).ct }).some((r) => r.id === 'description')).toBe(false)
  })

  it('a pending deletion is called removed, also of a value that is not shown', () => {
    const p = pendingChanges([{ key: 'env', set: true, delete: 1 }, { key: 'lxc', set: true, pending_set: true }, { key: 'nameserver', value: '10.20.0.60', delete: 1 }])
    expect(pendingLines(['env', 'lxc', 'nameserver'], p)).toBe('env: removed; lxc: changed; nameserver: removed')
  })

  it('CPU health counts cores for a container and vCPU for a VM', () => {
    const of = (container, maxcpu) => guestCpuState({ running: true, cpu: 0.5, maxcpu, container }).text
    expect([of(true, 4), of(true, 1), of(false, 4)]).toEqual([expect.stringContaining('of 4 cores'), expect.stringMatching(/of 1 core\b/), expect.stringContaining('of 4 vCPU')])
    const h = buildHealth({ guests: [{ vmid: 312, type: 'lxc', status: 'running', cpu: 0.5, maxcpu: 4, mem: 1, maxmem: 2 }], nodes: [], live: null })
    expect(h.byGuest.get(312).cpu.text).toContain('of 4 cores')
  })

  it('a task and a panel are named for what the guest is', () => {
    const e = { type: 'vzstart', id: '312' }
    expect([titleOf(e, 'CT'), titleOf({ ...e, type: 'qmstart' }), titleOf({ ...e, label: 'Start ci1' }, 'CT')]).toEqual(['Start · CT 312', 'Start · VM 312', 'Start ci1'])
    for (const t of ['start', 'shutdown', 'reboot', 'stop', 'suspend', 'resume', 'snapshot', 'rollback', 'delsnapshot', 'migrate', 'destroy', 'clone', 'create', 'restore', 'template']) expect(verbOf(`vz${t}`)).toMatch(/^[A-Z]/)
    expect([panelTitle('delete', 'ci1', { ct: true }), panelTitle('delete', 'crm1')]).toEqual(['Delete container · ci1', 'Delete VM · crm1'])
  })

  it('every panel is a container\'s own, or has a true reason: an editor, or what a container does not have', () => {
    expect(CT_PANELS.every((p) => PANEL_IDS.includes(p))).toBe(true)
    const rest = PANEL_IDS.filter((p) => !CT_PANELS.includes(p))
    // phase 3: the editors that a container has too; every other panel says what a container has not
    expect(rest.filter((p) => CT_EDITORS.includes(p)).sort()).toEqual([...CT_EDITORS].sort())
    for (const p of rest.filter((x) => !CT_EDITORS.includes(x) && x !== 'convert-vm')) expect(ctPanelReason(p), p).toMatch(/^A container has no (?!such setting)/)
    expect(CT_PANELS).toContain('convert') // phase 4: a container's own; ctActions.js ctReason says when it is not possible
    expect([ctPanelReason('convert-vm', true), ctPanelReason('convert-vm')]).toEqual(['A container template cannot be turned back', 'Not a template'])
    expect([panelTitle('convert-vm', 'x', { ct: true }), panelTitle('convert-vm', 'x')]).toEqual(['Template · x', 'Convert to VM · x'])
  })

  it('words', () => {
    expect([guestWord('lxc'), guestWord('qemu'), guestWord(undefined)]).toEqual(['CT', 'VM', 'VM'])
    expect([osLabel('alpine'), osLabel('newos'), osLabel(undefined)]).toEqual(['Alpine', 'newos', 'Not set'])
    expect([coresText({ cores: 1 }), coresText({ cores: 4 }), coresText({}, { cpus: 8 })]).toEqual(['1 core', '4 cores', "all of the node's cores (8)"])
    for (const r of ['timeout', 'not permitted', 'read error', 'unreachable', 'container not running', 'template', null]) expect(ctReasonText(r)).not.toMatch(/agent/)
    expect(['timeout', 'not permitted', 'read error'].map(ctReasonText)).toEqual(['Proxmox did not answer in time', 'not permitted to read the addresses', 'Proxmox could not read the addresses'])
  })
})
