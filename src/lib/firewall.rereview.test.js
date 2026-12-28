// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 1: a second independent review. These pass: they hold behaviour that is right
// today and that the vitest files did not notice when it broke.
import { describe, expect, it } from 'vitest'
import { answersDisagree, guestStatus, guestsSayCluster, nodeRuleStatus, sortGuests } from './firewall'

const d = (enabled) => ({ cluster: { enabled } })
const guest = (over = {}) => ({ vmid: 1, name: 'a', node: 'node1', status: 'running', enabled: true, nics: [{ key: 'net0', firewall: true }], rules: 1, rules_on: 1, state: 'active', verified: true, ...over })

describe('gap: right today, and nothing noticed when it broke', () => {
  it('guests of whom nothing is known say nothing about the cluster firewall', () => {
    expect(guestsSayCluster([guest({ state: 'unknown' })])).toBeNull()
    expect(answersDisagree(d(false), { guests: [guest({ state: 'unknown' })] })).toBe(false)
  })
  it('the answers disagree in both directions', () => {
    expect(answersDisagree(d(true), { guests: [guest({ state: 'cluster_off' })] })).toBe(true)
    expect(answersDisagree(d(false), { guests: [guest()] })).toBe(true)
  })
  it('the guest tab: rules whose `enable` makes no sense are not "none of its rules is on"', () => {
    const rules = [{ enable: null, active: false, why: ['unknown'] }]
    expect(guestStatus(guest({ rules }), { clusterEnabled: true, errors: [] }).why.join()).not.toContain('none of its rules')
  })
  it('a rule with an odd `enable` on a node that was not read names both', () => {
    const why = nodeRuleStatus({ type: 'in', enable: null, active: false, why: ['unknown'] }, { node: 'node1' }, [{ scope: 'node.options', node: 'node1', vmid: null, error: 'timeout' }]).why
    expect(why).toHaveLength(2)
    expect(why[1]).toContain('the firewall options of node1')
  })
  it('a guest that may not run stands with the unknown ones, before those that filter', () => {
    expect(sortGuests([guest({ name: 'a' }), guest({ name: 'z', vmid: 2, status: 'unknown' })]).map((g) => g.vmid)).toEqual([2, 1])
  })
})
