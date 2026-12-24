// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-04: regression tests for its review.
import { describe, expect, test } from 'vitest'
import { maintenanceSummary, nodeList, nodeRuleText, sortRows } from './nodeGuests'

const n = (...names) => names.map((node) => ({ node, priority: 0 }))

describe('UI-04 review', () => {
  test('ok: plain consecutive names compress, gaps and priorities do not', () => {
    expect(nodeList(n('node3', 'node4', 'node5'))).toBe('node3–node5')
    expect(nodeList(n('node2', 'node5', 'node1'))).toBe('node2, node5, node1')
    expect(nodeList([{ node: 'node2', priority: 2 }, { node: 'node4', priority: 0 }])).toBe('node2:2, node4')
  })

  // F5: zero-padded node names are rewritten into names that do not exist ("node01–node03" becomes "node1–node3").
  test('regression F5: zero-padded node names keep their real spelling', () => {
    expect(nodeList(n('node01', 'node02', 'node03'))).toBe('node01–node03')
  })

  test('ok: a dropped rule keeps its own text; the chip says dropped', () => {
    expect(nodeRuleText({ rule: 'a', affinity: 'positive', strict: true, nodes: n('node2'), any_node: false })).toBe('a · node2 · strict')
  })

  test('ok: templates last in both directions; nulls last', () => {
    const rows = [{ vmid: 1, name: 'b', template: true }, { vmid: 2, name: 'a', status: 'stopped' }, { vmid: 3, name: 'c', status: 'running', cpu: 0.5 }]
    expect(sortRows(rows, 'cpu', 'desc').map((r) => r.vmid)).toEqual([3, 2, 1])
    expect(sortRows(rows, 'cpu', 'asc').map((r) => r.vmid)).toEqual([3, 2, 1])
  })

  test('ok: the dialog line has no predicted target', () => {
    const g = (name, om, ha = true) => ({ name, ha: ha ? { state: 'started' } : null, status: 'running', on_maintenance: om })
    expect(maintenanceSummary([g('a', { kind: 'moves', targets: ['node2', 'node4'] }), g('p', { kind: 'stays_running' }, false)]))
      .toEqual(['1 HA guest moves (to node2 or node4)', 'not HA-managed, stay running: p'])
  })
})
