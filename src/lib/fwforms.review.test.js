// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 2, UI half: the tests of an independent review. A test with the
// number of a finding failed until that was fixed.
import { describe, expect, it, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { createFirewallWriter } from '../data/pve'
import { groupRuleStatus, refFilters } from './firewall'
import { planOf, refusal, relocate, ruleBody, ruleForm, ruleText } from './fwforms'

const web1 = JSON.parse(readFileSync(new URL('../../fixtures/clu-01-synthetic/firewall-acme-lab.json', import.meta.url), 'utf8')).vms[251]
const row = (over) => ({ type: 'in', action: 'ACCEPT', enable: true, macro: null, proto: 'tcp', source: null, dest: null, sport: null, dport: '443', iface: null, log: null, icmp_type: null, comment: null, digest: 'd1', ...over })
const writer = (status, body) => createFirewallWriter({ base: '', fetch: vi.fn(async () => new Response(body, { status })) })
const failed = (status, body) => writer(status, body).change('node1', 251, 'rule_add', {}, {}).then(() => { throw new Error('no error') }, (e) => refusal(e))

describe('F4: what a write that went wrong is called', () => {
  it('Proxmox refuses the ops token (401, 403): not "could not be read"', async () => {
    const no = await failed(502, JSON.stringify({ error: 'pve_unauthorized', upstream_status: 403 }))
    expect(no.check).not.toMatch(/could not be read/)
  })
  it('an answer that is not the API\'s (a proxy\'s 504): whether it was saved is not known', async () => {
    const no = await failed(504, '<html>Gateway Timeout</html>')
    expect(no.why).toMatch(/not known/)
  })
  it('200 without a readable answer: it was not refused', async () => {
    const no = await failed(200, '')
    expect(no.check).not.toBe('Refused')
  })
})

it('F9: one of two equal rules is gone: which one is left cannot be told, so nothing can be sent', () => {
  const was = [row(), row({ dport: '80' }), row()]
  expect(relocate(was, 0, [row({ dport: '80' }), row()])).toBeNull()
})

it('F11: the line of a rule tells two rules apart that differ in the ICMP type', () => {
  const icmp = (t) => ruleText(row({ proto: 'icmp', dport: null, icmp_type: t }))
  expect(icmp('echo-request')).not.toBe(icmp('redirect'))
})

describe('what is sent', () => {
  it('an edit that changes one field sends every other field of the rule as it is', () => {
    const all = row({ source: '+dc/management', dest: '10.20.0.68', sport: '1024:65535', dport: '80,443', iface: 'net0', log: 'info', comment: 'Web' })
    const { digest: _d, icmp_type: _i, ...sent } = all
    expect(ruleBody({ ...ruleForm(all), log: 'err' })).toEqual({ ...sent, log: 'err' })
  })
  it('no plan carries a confirmation: only what the person typed does', () => {
    const d = { ...web1, rules: [row()] }
    for (const t of [{ op: 'options' }, { op: 'rule_add' }, { op: 'rule_delete', pos: 0 }, { op: 'rule_toggle', pos: 0 }, { op: 'alias_delete', name: web1.aliases[0].name }, { op: 'ipset_delete', name: web1.ipsets[0].name }]) {
      expect(planOf({ seen: d, ...t }, d, {}).body).not.toHaveProperty('confirm')
    }
  })
  it('a name from Proxmox that is no name never becomes part of a path', async () => {
    const fetch = vi.fn()
    await expect(createFirewallWriter({ base: '', fetch }).change('node1', 251, 'alias_delete', { name: '../rules/0' }, {})).rejects.toThrow(TypeError)
    await expect(createFirewallWriter({ base: '', fetch }).change('node1', 251, 'rule_delete', { pos: '0/move' }, {})).rejects.toThrow(TypeError)
    expect(fetch).not.toHaveBeenCalled()
  })
})

it('N3: a group that only a VNet names: the use and the rule both say that it is not known', () => {
  const use = { level: 'vnet', vnet: 'vnet1', node: null, vmid: null, pos: 0, active: null }
  const d = { nodes: [], errors: [], cluster: { rules: [] } }
  expect(refFilters(use, d)).toBeNull()
  expect(groupRuleStatus({ ...row(), active: false, why: ['unknown'] }, { used_by: [use], used_by_partial: false }, d, () => '')).toMatchObject({ tone: 'unknown' })
})
