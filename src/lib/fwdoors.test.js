// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 4: the words of the table "Access to nodes" and of the steps for a cluster that does not answer any more.
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { changeSign } from './firewall'
import { DOORS, closedDoors, doorColumns, doorRows, doorStatus, doorsAfter, passesBy, recovery, sectionOf } from './fwdoors'

const row = (node, check, verdict = 'pass', more = {}) => ({ node, check, link: null, verdict, by: null, detail: `${node} ${check} ${verdict}`, ...more })
const all = (node, over = {}) => DOORS.map(({ check }) => over[check] ?? row(node, check))

describe('one check', () => {
  it('open says nothing more; blocked and unknown say what decides and the way out; only blocked is red', () => {
    expect(doorStatus(row('node1', 'console'))).toEqual({ tone: 'good', label: 'OK', why: [] })
    expect(doorStatus(row('node1', 'console', 'blocked'))).toEqual({ tone: 'bad', label: 'Blocked', why: ['node1 console blocked'] })
    expect(doorStatus(row('node1', 'console', 'unknown'))).toEqual({ tone: 'unknown', label: 'Unknown', why: ['node1 console unknown'] })
  })
  it('a verdict that is none of the three, and a row that is not there, are unknown and never OK', () => {
    expect(doorStatus(row('node1', 'console', 'maybe'))).toMatchObject({ tone: 'unknown', label: 'Unknown' })
    expect(doorStatus(undefined)).toMatchObject({ tone: 'unknown', label: 'Unknown', why: ['Overvisor did not say'] })
  })
})

describe('the table', () => {
  it('has one row per node and one cell per check, in the order of the columns', () => {
    const rows = doorRows([...all('node1'), ...all('node2', { admin_ssh: row('node2', 'admin_ssh', 'blocked') })])
    expect(rows.map((r) => r.node)).toEqual(['node1', 'node2'])
    expect(rows[0].cells.map((c) => c.check)).toEqual(['console', 'admin_web', 'admin_ssh', 'peers_web', 'peers_ssh', 'peers_migration', 'corosync', 'served', 'outbound', 'overvisor_guest'])
    expect(rows[0].worst).toBeNull()
    expect(rows[1].worst).toEqual({ tone: 'bad', label: 'Blocked: 1', why: [] })
  })
  it('names corosync\'s links when there is more than one', () => {
    const links = (n) => [0, 1].map((link) => row('node1', 'corosync', link === n ? 'blocked' : 'pass', { link }))
    const cell = (rows) => doorRows(rows)[0].cells.find((c) => c.check === 'corosync').list.map((x) => [x.link, x.status.label])
    expect(cell([...all('node1').filter((r) => r.check !== 'corosync'), ...links(1)])).toEqual([[0, 'OK'], [1, 'Blocked']])
    expect(cell(all('node1', { corosync: row('node1', 'corosync', 'pass', { link: 0 }) }))).toEqual([[null, 'OK']])
  })
  it('a reason that holds for the whole node is said once', () => {
    const why = 'The version of pve-firewall on node1 could not be read.'
    const cells = doorRows(all('node1').map((r) => ({ ...r, verdict: 'unknown', detail: why })))[0].cells
    expect(cells.slice(0, 3).map((c) => c.list[0].status.why)).toEqual([[why], ['The same as under "Overvisor"'], ['The same as under "Overvisor"']])
  })
  it('an old table has no colour, and says that it was so', () => {
    const [r] = doorRows(all('node1', { console: row('node1', 'console', 'blocked'), admin_web: row('node1', 'admin_web', 'unknown') }), { old: true })
    expect(r.cells.slice(0, 3).map((c) => [c.list[0].status.tone, c.list[0].status.label])).toEqual([['unknown', 'Was blocked'], ['unknown', 'Unknown'], ['unknown', 'Was OK']])
    expect(r.worst).toEqual({ tone: 'unknown', label: 'Was blocked: 1', why: [] })
  })
  it('what lets a check pass, in the API\'s words; nothing for one that does not', () => {
    const by = (detail, verdict) => passesBy(row('node1', 'console', verdict, { detail }))
    expect(by('Let through by rule 1 of the cluster.')).toBe('Rule 1 of the cluster')
    expect(by('Let through by Proxmox\'s own rule for corosync.')).toBe('Proxmox\'s own rule for corosync')
    expect(by('Migrations are encrypted and go through SSH.')).toBe('Migrations are encrypted and go through SSH')
    expect([by(''), by('X.', 'blocked'), passesBy(undefined)]).toEqual([null, null, null])
  })
  it('a check that is missing for a node is unknown', () => {
    const [, second] = doorRows([...all('node1'), ...all('node2').slice(1)])
    expect(second.cells[0].list[0].status.label).toBe('Unknown')
    expect(second.worst).toMatchObject({ tone: 'unknown', label: 'Unknown: 1' })
  })
})

describe('the columns are the checks that are in the answer', () => {
  const heads = (rows) => doorColumns(rows).map((c) => c.head)
  it('no column for a check that was not asked', () => {
    expect(doorColumns(all('node1')).map((c) => c.check)).toEqual(DOORS.map((d) => d.check))
    expect(heads(all('node1').filter((r) => r.check !== 'corosync'))).not.toContain('Corosync')
    expect(doorColumns([])).toEqual([])
  })
  it('one that is not known here has its plain name, at the end; a node without a row for it is unknown', () => {
    const rows = [row('node1', 'new_check', 'blocked'), ...all('node1'), ...all('node2')]
    expect(heads(rows).slice(-2)).toEqual(['Overvisor\'s guest', 'new_check'])
    const [one, two] = doorRows(rows)
    expect([one.cells.at(-1).list[0].status.label, one.worst.label]).toEqual(['Blocked', 'Blocked: 1'])
    expect([two.cells.at(-1).list[0].status.label, two.worst.label]).toEqual(['Unknown', 'Unknown: 1'])
    expect(closedDoors(rows)[0].label).toBe('new_check')
  })
  it('several rows for one check: each is shown, and a node is named once', () => {
    const two = [row('node1', 'served', 'blocked', { detail: 'a' }), row('node1', 'served', 'blocked', { detail: 'b' }), row('node1', 'served', 'pass')]
    expect(doorRows([...all('node1').filter((r) => r.check !== 'served'), ...two])[0].cells.find((c) => c.check === 'served').list.map((x) => x.status.label)).toEqual(['Blocked', 'Blocked', 'OK'])
    expect(closedDoors(two)[0].nodes).toEqual(['node1'])
  })
})

describe('after a refusal', () => {
  it('the rows that do not pass take the place of what was read before, and what passes now is open', () => {
    const on = [...all('node1', { console: row('node1', 'console', 'unknown') }), ...all('node2')]
    const shut = row('node2', 'admin_ssh', 'blocked')
    const after = doorsAfter(on, [shut])
    expect(after).toHaveLength(on.length)
    expect(after.filter((r) => r.verdict !== 'pass')).toEqual([shut])
    expect(doorsAfter(on, null)).toBe(on)
    expect(doorsAfter(null, [shut])).toBeNull()
  })
  it('a row that the page has not read is in the table too', () => {
    const more = [row('node3', 'served', 'blocked'), row('node1', 'corosync', 'blocked', { link: 1 })]
    expect(doorsAfter(all('node1'), more).slice(-2)).toEqual(more)
  })
  it('the closed doors are one line per check and verdict', () => {
    expect(closedDoors([row('node1', 'admin_ssh', 'blocked'), row('node2', 'admin_ssh', 'blocked'), row('node3', 'admin_ssh', 'unknown'), row('node3', 'corosync', 'blocked', { link: 1 }), row('node4', 'console')])).toEqual([
      { key: 'admin_ssh/null/blocked', label: 'Admins to SSH', tone: 'bad', chip: 'Blocked', nodes: ['node1', 'node2'] },
      { key: 'admin_ssh/null/unknown', label: 'Admins to SSH', tone: 'unknown', chip: 'Unknown', nodes: ['node3'] },
      { key: 'corosync/1/blocked', label: 'Corosync, link 1', tone: 'bad', chip: 'Blocked', nodes: ['node3'] },
    ])
  })
})

it('the steps for the console need nothing from the API', () => {
  const commands = ['systemctl stop pve-firewall proxmox-firewall', 'pvecm expected 1', null, 'systemctl start pve-firewall proxmox-firewall']
  expect(recovery('enable').map((s) => s.command)).toEqual(commands)
  expect(recovery('enable')[2].text).toBe('In Proxmox, Datacenter, Firewall, Options: set Firewall to No.')
  expect(recovery('cluster_rule_add', 'a new rule 0 of the cluster').map((s) => s.command)).toEqual(commands)
  expect(recovery('cluster_rule_add', 'a new rule 0 of the cluster')[2].text).toBe('In Proxmox, Datacenter, Firewall: take this back: a new rule 0 of the cluster.')
})

it('a change of what reaches the nodes shows in the firewall\'s digests', () => {
  const read = () => JSON.parse(readFileSync(new URL('../../fixtures/clu-01-synthetic/firewall-shared.json', import.meta.url), 'utf8')).firewall
  const with_ = (change) => { const d = read(); change(d); return changeSign(d) }
  const was = changeSign(read())
  expect(with_(() => {})).toBe(was)
  expect(with_((d) => { d.at = 5; d.nodes[0].state = 'unknown' })).toBe(was)
  for (const change of [(d) => { d.cluster.enabled = false }, (d) => { d.cluster.rules.forEach((r) => { r.digest = 'x' }) }, (d) => { d.nodes[0].rules[0].digest = 'x' }, (d) => { d.aliases[0].digest = 'x' }, (d) => { d.ipsets[0].entries.pop() }, (d) => { d.nodes[1].online = false }, (d) => { d.cluster.rules = null }]) expect(with_(change)).not.toBe(was)
})

it('where a change was made', () => {
  expect(['cluster_rule_add', 'cluster_rule_move', 'cluster_options', 'enable', 'group_edit', 'rule_add', 'alias_edit', 'ipset_add', 'entry_delete', 'something'].map(sectionOf))
    .toEqual(['rules', 'rules', 'levels', 'levels', 'groups', 'groups', 'aliases', 'ipsets', 'ipsets', 'levels'])
})
