// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest'
import {
  affinityText, maintenanceSummary, nodeList, nodeRuleText, notHaRunning, onMaintenanceText, orList, requestedDiffers, sortRows,
} from './nodeGuests'

const n = (...names) => names.map((x) => (typeof x === 'string' ? { node: x, priority: 0 } : x))

describe('UI-04 node guests: cell text', () => {
  it('lists nodes compactly, with priorities as Proxmox writes them', () => {
    expect(nodeList(n('node3', 'node4', 'node5'))).toBe('node3–node5')
    expect(nodeList(n('node2', 'node4'))).toBe('node2, node4')
    expect(nodeList(n('node2', 'node5', 'node1'))).toBe('node2, node5, node1')
    expect(nodeList(n('node03', 'node01', 'node02'))).toBe('node01–node03')
    expect(nodeList(n('node9', 'node10', 'node11'))).toBe('node9–node11')
    expect(nodeList(n('node2', 'node02', 'node5'))).toBe('node2, node02, node5')  // mixed padding: no range
    expect(nodeList(n({ node: 'node2', priority: 2 }, 'node4'))).toBe('node2:2, node4')
    expect(orList(['node2', 'node4', 'node5'])).toBe('node2, node4 or node5')
    expect(orList(['node2'])).toBe('node2')
  })

  it('node rules: name · nodes · strict/preferred; any node; negative; via; the example of the work order', () => {
    expect(nodeRuleText({ rule: 'erp1-nodes', affinity: 'positive', strict: true, nodes: n('node3', 'node4', 'node5'), any_node: false })).toBe('erp1-nodes · node3–node5 · strict')
    expect(nodeRuleText({ rule: 'san-nodes', affinity: 'positive', strict: true, nodes: n('node1', 'node2', 'node3', 'node4', 'node5'), any_node: true })).toBe('san-nodes · any node')
    expect(nodeRuleText({ rule: 'x', affinity: 'negative', strict: false, nodes: n('node1'), any_node: false })).toBe('x · not node1 · preferred')
    expect(nodeRuleText({ rule: 'pin', affinity: 'positive', strict: true, nodes: n('node2', 'node4'), any_node: false, via: [{ sid: 'vm:2', name: 'cms1' }] })).toBe('pin · node2, node4 · strict · via cms1')
  })

  it('affinity and on-maintenance text', () => {
    expect(affinityText({ affinity: 'negative', with: [{ sid: 'vm:252', name: 'web2' }] })).toBe('apart from web2')
    expect(affinityText({ affinity: 'positive', with: [{ sid: 'vm:227', name: 'cms1' }] })).toBe('with cms1')
    expect(onMaintenanceText({ kind: 'moves', targets: ['node2', 'node4', 'node5'] })).toBe('moves to node2, node4 or node5')
    expect(onMaintenanceText({ kind: 'no_target' })).toBe("can't move: no allowed node")
    expect(onMaintenanceText({ kind: 'stays_running' })).toBe('stays running, stops if the node goes down')
    expect(onMaintenanceText({ kind: 'stays_stopped' })).toBe('stays stopped')
    expect(onMaintenanceText({ kind: 'moving', state: 'migrate', target: 'node4' })).toBe('migrating → node4')
    expect(onMaintenanceText({ kind: 'moving', state: 'relocate', target: null })).toBe('relocating')
    expect(onMaintenanceText({ kind: 'template' })).toBe('—')
    expect(onMaintenanceText({ kind: 'disarmed' })).toBe('stays: HA disarmed, maintenance ignored')
    expect(onMaintenanceText({ kind: 'moving', state: 'request_start_balance', target: 'node4' })).toBe('starting on node4')
  })

  it('the requested state shows only when it differs (enabled is started)', () => {
    expect(requestedDiffers({ state: 'started', request_state: 'started' })).toBe(false)
    expect(requestedDiffers({ state: 'started', request_state: 'enabled' })).toBe(false)
    expect(requestedDiffers({ state: 'started', request_state: 'stopped' })).toBe(true)
    expect(requestedDiffers({ state: 'migrate', request_state: 'started' })).toBe(false)
    expect(requestedDiffers({ state: 'error', request_state: 'started' })).toBe(true)
    expect(requestedDiffers({ state: 'stopped', request_state: 'disabled' })).toBe(true)
    expect(requestedDiffers({ state: 'request_stop', request_state: 'stopped' })).toBe(false)
  })
})

const row = (vmid, name, extra = {}) => ({ vmid, name, status: 'running', template: false, ha: null, on_maintenance: { kind: 'stays_running' }, ...extra })
const ha = (targets) => ({ ha: { state: 'started', request_state: 'started' }, tier: { tier: 1, tagged: false }, on_maintenance: { kind: 'moves', targets } })

describe('UI-04 node guests: sorting and the dialog lines', () => {
  const rows = [
    row(903, 'a-template', { template: true, status: 'stopped', on_maintenance: { kind: 'template' } }),
    row(290, 'render1', { cpu: 0.5 }), row(291, 'license1', { cpu: 0.1 }),
    row(251, 'web1', { ...ha(['node2', 'node4']), cpu: 0.2 }), row(242, 'jobs1', { ...ha(['node2', 'node4', 'node5']), cpu: 0.3 }),
  ]
  it('by name (case-insensitive) by default; templates last in every order; nulls last', () => {
    expect(sortRows(rows).map((g) => g.vmid)).toEqual([242, 291, 290, 251, 903])
    expect(sortRows(rows, 'name', 'desc').map((g) => g.vmid)).toEqual([251, 290, 291, 242, 903])
    expect(sortRows(rows, 'cpu', 'desc').map((g) => g.vmid)).toEqual([290, 242, 251, 291, 903])
    expect(sortRows(rows, 'tier').map((g) => g.vmid)).toEqual([242, 251, 291, 290, 903])
  })
  it('maintenance summary: N HA guests move (to the union of allowed nodes); not HA-managed stay running', () => {
    expect(maintenanceSummary(sortRows(rows))).toEqual(['2 HA guests move (to node2, node4 or node5)', 'not HA-managed, stay running: license1, render1'])
    expect(maintenanceSummary([row(1, 'x', { ...ha([]), on_maintenance: { kind: 'no_target' } })])).toEqual(["can't move, no allowed node: x"])
    expect(notHaRunning(sortRows(rows)).map((g) => g.name)).toEqual(['license1', 'render1'])
  })
  it('review F1: disarmed HA: Proxmox ignores the request; the HA guests stay', () => {
    const d = [row(290, 'render1'), row(251, 'web1', { ha: { state: 'ignore', request_state: 'started' }, on_maintenance: { kind: 'disarmed' } })]
    expect(maintenanceSummary(d, { disarmed: true })).toEqual(['HA is disarmed: Proxmox ignores maintenance requests; HA guests stay: web1', 'not HA-managed, stay running: render1'])
    expect(maintenanceSummary([row(290, 'render1')], { disarmed: true })[0]).toBe('HA is disarmed: Proxmox ignores maintenance requests')
  })
})
