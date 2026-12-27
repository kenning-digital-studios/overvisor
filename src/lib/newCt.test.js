// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 4: the New container form's body, its checks, the sign-in rule and the password.
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { ctNet } from './ctEdit'
import { NO_SIGN_IN, PASSWORD_AGAIN, applianceAt, initialCt, mayBeMade, passwordProblem, planWarnings, reviewRows, rootStorages, searchAppliances, templateStorages, toCtBody, withoutPassword } from './newCt'

const J = (f) => JSON.parse(readFileSync(new URL(`../../fixtures/${f}`, import.meta.url), 'utf8'))
const resources = J('acme-lab/cluster_resources.json')
const fleet = { storageConfig: J('acme-lab/storage_cfg.json'), resources, nodes: resources.filter((r) => r.type === 'node'), guests: [] }
const KEY = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${'A'.repeat(43)} alex@acme.example`
const VOLID = 'local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst'
const SECRET = 'canary-Pa55-word'
const bridges = [{ iface: 'vmbr0' }, { iface: 'vmbr1' }]
const storages = rootStorages(fleet, 'auto')
const ctx = (over = {}) => ({ names: new Set(['ci1']), usedIds: new Set([312]), templates: [{ volid: VOLID, name: 'debian-13-standard_13.1-1_amd64.tar.zst', storage: 'local', nodes: ['node1', 'node2'] }], storages, bridges, savedKeys: [], ...over })
const form = (over = {}) => ({ ...initialCt({ storages, bridges }), template: VOLID, hostname: 'board1', pasted: KEY, storage: 'san-vm', ...over })
const said = (f, c = {}) => toCtBody(form(f), ctx(c)).errors.map((e) => `${e.field} ${e.msg}`)
const net = (over) => ({ ...form().net, ...over })

describe('the form', () => {
  it('offers the storages that can hold a container, and those that take templates', () => {
    expect(storages.map((s) => s.storage).sort()).toEqual(['local-lvm', 'san-vm', 'scratch'])
    expect(rootStorages(fleet, 'node2').map((s) => s.storage)).not.toContain('scratch') // node1's
    expect(templateStorages(fleet)).toEqual([{ storage: 'local', shared: false, nodes: ['node1', 'node2', 'node3', 'node4', 'node5'] }])
    expect(templateStorages({ ...fleet, storageConfig: [] })).toEqual([])
  })

  it('makes the smallest body, and one with everything', () => {
    expect(toCtBody(form(), ctx())).toEqual({ errors: [], body: {
      node: 'auto', hostname: 'board1', ostemplate: VOLID, rootfs: { storage: 'san-vm', size_gb: 8 }, cores: 1, memory: 512, swap: 512, net0: { name: 'eth0', bridge: 'vmbr0', ip: 'dhcp', firewall: true }, sshkeys: [KEY], nesting: true } })
    const all = form({ node: 'node2', vmid: '330', pool: 'web', tags: 'Prod, web', size_gb: '20', cores: '2', memory: '1024', swap: '0', nameserver: '10.20.0.60', searchdomain: 'acme.example', onboot: true, ha: true, start: true, nesting: false,
      net: net({ mode: 'static', ip: '10.20.0.90/24', gw: '10.20.0.1', tag: '30' }) })
    expect(toCtBody(all, ctx()).body).toEqual({
      node: 'node2', vmid: 330, hostname: 'board1', ostemplate: VOLID, rootfs: { storage: 'san-vm', size_gb: 20 }, cores: 2, memory: 1024, swap: 0,
      net0: { name: 'eth0', bridge: 'vmbr0', ip: '10.20.0.90/24', gw: '10.20.0.1', tag: 30, firewall: true }, nameserver: ['10.20.0.60'], searchdomain: ['acme.example'],
      sshkeys: [KEY], tags: ['prod', 'web'], pool: 'web', onboot: true, ha: true, start: true })
  })

  it('no body ever has a name that Overvisor does not send, nor the password', () => {
    const allowed = ['node', 'vmid', 'hostname', 'ostemplate', 'rootfs', 'cores', 'memory', 'swap', 'net0', 'nameserver', 'searchdomain', 'sshkeys', 'nesting', 'onboot', 'tags', 'pool', 'ha', 'start']
    const extra = { unprivileged: false, features: 'fuse=1', hookscript: 'x', mp0: 'x', dev0: 'x', ostype: 'unmanaged', force: true, password: SECRET }
    const { body } = toCtBody(form({ ...extra, onboot: true, ha: true, start: true, vmid: '330', tags: 'a', pool: 'web' }), ctx({ password: SECRET }))
    expect(Object.keys(body).filter((k) => !allowed.includes(k))).toEqual([])
    expect(JSON.stringify(body)).not.toContain(SECRET)
    expect(Object.keys(body.rootfs)).toEqual(['storage', 'size_gb'])
  })

  it('names each problem at its field, in the order of the page', () => {
    expect(said({ template: '' })).toEqual(['ct-template Template: choose one'])
    expect(said({ template: 'local:vztmpl/gone.tar.zst' })[0]).toMatch(/not on the storage any more/)
    expect(said({ node: 'node3' })).toEqual(['ct-template Template: local of node3 does not have it: download it there, or choose another node'])
    expect(said({ hostname: '' })).toEqual(['ct-hostname Host name: required'])
    for (const h of ['-a', 'a_b', 'a.b', 'x'.repeat(64)]) expect(said({ hostname: h })[0], h).toMatch(/^ct-hostname .*at most 63/)
    expect(said({ hostname: 'CI1' })).toEqual(['ct-hostname Host name: a guest named CI1 already exists'])
    expect(said({ vmid: '312' })).toEqual(['ct-id ID: 312 is in use'])
    expect(said({ vmid: '99' })).toEqual(['ct-id ID: 100 to 999999999'])
    expect(said({ node: 'node2', storage: 'scratch' }, { storages: rootStorages(fleet, 'node2') })).toEqual(['ct-storage Storage: scratch does not hold container volumes on node2'])
    expect(said({ size_gb: '0', cores: '', memory: '15', swap: '' })).toEqual(['ct-size Size: 1 to 65536 GiB', 'ct-cores Cores: 1 to 8192', 'ct-memory Memory: 16 to 16777216 MiB', 'ct-swap Swap: 0 to 16777216 MiB'])
    expect(said({ net: net({ mode: 'static', ip: '10.20.0.90' }), nameserver: 'dns' }).map((x) => x.split(' ')[0])).toEqual(['ct-net', 'ct-dns'])
    expect(said({ net: net({ bridge: 'vmbr9' }) })[0]).toMatch(/no bridge vmbr9/)
    expect(said({ net: net({ bridge: 'vmbr9' }) }, { bridges: null })).toEqual([]) // not read: the API says
    expect(said({ tags: 'a a' })).toEqual(['ct-tags Tags: a tag repeats'])
  })
})

describe('sign-in', () => {
  it('needs a key or a password', () => {
    expect(said({ pasted: '' })).toEqual([`dep-keys Sign-in: ${NO_SIGN_IN}`])
    expect(said({ pasted: '' }, { password: SECRET })).toEqual([])
    const savedKeys = [{ id: 'a', sshkey: KEY }, { id: 'b', sshkey: 'x', problem: 'no key' }]
    expect(toCtBody(form({ pasted: KEY, saved: ['a', 'b'] }), ctx({ savedKeys })).body.sshkeys).toEqual([KEY])
    expect(said({ pasted: '', saved: ['b'] }, { savedKeys })).toEqual([`dep-keys Sign-in: ${NO_SIGN_IN}`]) // one that the API refuses is none
    expect(said({ pasted: 'nonsense' })[0]).toMatch(/^dep-keys SSH key 1: /)
  })
  it('a password of 8 to 128 characters, by character and not by code unit; no message repeats it', () => {
    expect(['', '12345678', 'x'.repeat(128), '😀'.repeat(8)].map(passwordProblem)).toEqual([null, null, null, null])
    for (const p of ['1234567', 'x'.repeat(129), '😀'.repeat(7)]) expect(passwordProblem(p)).toBe('8 to 128 characters')
    for (const p of ['12345678\n', 'secret\u0000word', 'secret\u2028word']) expect(passwordProblem(p)).toMatch(/^no control characters/)
    for (const p of ['kurz', 'canary\u0007Pa55']) expect(JSON.stringify(toCtBody(form(), ctx({ password: p })))).not.toMatch(/kurz|canary|Pa55/)
    expect(withoutPassword(`Proxmox refused ${SECRET}, ${SECRET}`, SECRET)).toBe('Proxmox refused (password), (password)')
    expect(withoutPassword('Proxmox refused', '')).toBe('Proxmox refused')
  })
  it('the plan, which never gets the password, does not say that nobody can sign in when there is one', () => {
    const w = ['Neither an SSH key nor a password: nobody can sign in to the container', 'local-lvm is not shared: …']
    expect([planWarnings(w, true), planWarnings(w, false), planWarnings(undefined, true)]).toEqual([[w[1]], w, []])
  })
})

it('the review says what will be made in words, the password only as set', () => {
  const { body } = toCtBody(form({ tags: 'prod', pool: 'web', ha: true, start: true, onboot: true, swap: '0', net: net({ mode: 'static', ip: '10.20.0.90/24', gw: '10.20.0.1', tag: '30', mode6: 'auto' }) }), ctx({ password: SECRET }))
  const rows = reviewRows(body, { vmid: 330, node: 'node2' }, true)
  expect(rows).toEqual([
    ['Container', 'board1 (CT 330) on node2'], ['Template', 'debian-13-standard_13.1-1_amd64.tar.zst on local'], ['Root disk', '8 GiB on san-vm'], ['Size', '1 core, 512 MiB memory, no swap'],
    ['Network', 'eth0 on vmbr0, VLAN 30, 10.20.0.90/24, gateway 10.20.0.1, IPv6 by SLAAC, firewall on'], ['Sign-in', '1 SSH key, password set'],
    ['Options', 'unprivileged, nesting, starts at boot, pool web, tags prod'], ['Afterwards', 'its configuration is checked, it is added to HA, HA starts it'],
  ])
})

it("Proxmox's list: where a template is already, and the search over every column", () => {
  const rows = J('acme-lab/appliances.json')
  const t = [{ name: rows[0].template, storage: 'local', nodes: ['node1'] }]
  expect(applianceAt(rows[0], t, { storage: 'local', node: 'node1' }).here).toBe(t[0])
  expect(applianceAt(rows[0], t, { storage: 'local', node: 'node2' })).toEqual({ here: null, elsewhere: t[0] })
  expect(applianceAt(rows[1], t, { storage: 'local', node: 'node1' })).toEqual({ here: null, elsewhere: null })
  expect(searchAppliances(rows, ' DEBIAN turnkey ').map((r) => r.section)).toEqual(['turnkeylinux', 'turnkeylinux'])
  expect(searchAppliances([{ template: 'x', headline: null, os: null }], 'null')).toEqual([])
  expect(searchAppliances(rows, '')).toHaveLength(rows.length)
})

it('the review names a link that is down, and the VLAN, IPv6 and DNS only when they are there', () => {
  const words = (over) => reviewRows(toCtBody(form(over), ctx()).body, { vmid: 330, node: 'node2' }, false).find(([k]) => k === 'Network')[1]
  expect(words({ net: net({ link_down: true }) })).toBe('eth0 on vmbr0, IPv4 by DHCP, firewall on, unplugged')
  expect(words({})).toBe('eth0 on vmbr0, IPv4 by DHCP, firewall on')
})

// ---- from the review of the UI half ----

describe('F3: the 256 bytes of a password (order, 15:18, point 1)', () => {
  it('128 characters of four bytes are refused by the form, 64 are not', () => {
    expect(passwordProblem('😀'.repeat(64))).toBeNull()
    expect(passwordProblem('😀'.repeat(65))).toMatch(/256 bytes/)
    expect(passwordProblem('😀'.repeat(128))).toMatch(/256 bytes/)
  })
})

it('F3: both sides of the limit, in the words of the API; the number of characters is said first', () => {
  const over = 'at most 256 bytes: an accented letter takes 2 of them, an emoji 4'
  expect(['é'.repeat(128), `${'é'.repeat(100)}${'x'.repeat(28)}`, '€'.repeat(85)].map(passwordProblem)).toEqual([null, null, null])
  expect(['€'.repeat(86), '😀'.repeat(65)].map(passwordProblem)).toEqual([over, over])
  expect(passwordProblem('😀'.repeat(129))).toBe('8 to 128 characters')
  expect(said({}, { password: '😀'.repeat(65) })).toEqual([`ct-password Password: ${over}`])
})

it('F5: a password that was emptied is asked for, also with a key; what is typed then is judged as ever', () => {
  expect(said({}, { emptied: true })).toEqual([`ct-password Password: ${PASSWORD_AGAIN}`])
  expect(said({ pasted: '' }, { emptied: true }).map((e) => e.split(' ')[0])).toEqual(['ct-password', 'dep-keys'])
  expect(said({}, { emptied: true, password: 'short' })).toEqual(['ct-password Password: 8 to 128 characters'])
})

it('F9: after which answers the container may be there although nobody said so', () => {
  const e = (status, body = null, code = null) => ({ status, body, code })
  expect([e(null, null, 'network'), e(502), e(504), e(504, { message: 'x' })].map(mayBeMade)).toEqual([true, true, true, true])
  // S3: the API's own answer without a sentence: a read before the create failed, nothing was sent
  expect([e(502, { error: 'pve_error', upstream_status: 500 }), e(502, { error: 'pve_unauthorized' }), e(504, { error: 'x' })].map(mayBeMade)).toEqual([false, false, false])
  expect([e(504, { detail: 'It was the create of container 330 on node2' }), e(502, { detail: 'Proxmox refused' }), e(503), e(409, { detail: 'taken' }), e(400, { detail: [] }), e(401, null, 'signed_out')].map(mayBeMade)).toEqual([false, false, false, false, false, false])
})

describe('F8: what the page lets through and the API refuses', () => {
  const VOLID = 'local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst'
  const key = (c, comment) => `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${c.repeat(43)}${comment ? ` ${comment}` : ''}`
  const bridges = [{ iface: 'vmbr0' }]
  const storages = [{ storage: 'san-vm' }]
  const made = (over) => toCtBody({ ...initialCt({ storages, bridges }), template: VOLID, hostname: 'board1', pasted: key('A'), ...over },
    { names: new Set(), usedIds: new Set(), templates: null, storages, bridges, savedKeys: [{ id: 'a', sshkey: key('A', 'laptop') }] })
  it('the same key twice with another comment (a saved one, pasted again)', () => {
    const { body, errors } = made({ saved: ['a'] })
    expect(body ? body.sshkeys.length : errors[0].field).toBe(body ? 1 : 'dep-keys') // one of them is sent, or the form says so; now both are sent
  })
  it('a prefix with a leading zero', () => expect(made({ net: { ...ctNet.empty({ nets: [] }, bridges), mode: 'static', ip: '10.20.0.90/024' } }).errors.map((e) => e.field)).toEqual(['ct-net']))
})

it('F8: a prefix without a leading zero, of both kinds; 0 itself is one', () => {
  const wrong = (over) => ctNet.diff('net0', null, { ...form().net, ...over }, { nets: [] }).errors.length
  for (const p of ['0', '8', '24', '32']) expect(wrong({ mode: 'static', ip: `10.20.0.90/${p}` }), p).toBe(0)
  for (const p of ['00', '08', '024', '33']) expect(wrong({ mode: 'static', ip: `10.20.0.90/${p}` }), p).toBe(1)
  for (const [p, n] of [['64', 0], ['128', 0], ['064', 1], ['129', 1]]) expect(wrong({ mode6: 'static', ip6: `2001:db8::10/${p}` }), p).toBe(n)
})
