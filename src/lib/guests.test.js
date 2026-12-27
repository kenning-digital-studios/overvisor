// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import {
  clusterSummary, filterGuests, formatUptimeShort, groupByNode, haStates, keepApartOf, nodeCards, osOf, parseChips, pinInfo,
  sortGuests, toggleChip,
} from './guests'
import { buildHealth } from './fleetHealth'

const fx = (name) => JSON.parse(readFileSync(new URL(`../../fixtures/acme-lab/${name}.json`, import.meta.url)))
const resources = fx('cluster_resources')
const guests = resources.filter((r) => r.type === 'qemu' || r.type === 'lxc').sort((a, b) => a.vmid - b.vmid)
const nodes = resources.filter((r) => r.type === 'node').sort((a, b) => a.node.localeCompare(b.node))
const haStatus = fx('ha_status')
const rules = fx('ha_rules')
const ctx = { ha: haStates(haStatus) }
const g = (vmid) => guests.find((x) => x.vmid === vmid)

describe('guests logic', () => {
  it('OS from tags', () => {
    expect([osOf('critical;erp;windows'), osOf('dev;kube;debian'), osOf('prod;app;ubuntu'), osOf('prod;voice;appliance'), osOf('')]).toEqual(['windows', 'debian', 'ubuntu', null, null])
  })

  it('compact uptime', () => {
    expect([formatUptimeShort(108000), formatUptimeShort(3725), formatUptimeShort(600), formatUptimeShort(0)]).toEqual(['1 d 6 h', '1 h 2 m', '10 m', null])
  })

  it('summary from the example data', () => {
    const s = clusterSummary({ guests, nodes, haStatus, status: fx('cluster_status') })
    expect(s).toMatchObject({ running: 26, stopped: 1, templates: 3, ctTemplates: 1, haManaged: 22, guests: 27, cpuTotal: 192, quorate: true, nodesOnline: 5, nodesTotal: 5 })
  })

  it('node markers come from the data: GPU from an example config, node-only local storage', () => {
    const cards = nodeCards({ nodes, guests, resources, configs: { 290: fx('vm290_config') } })
    const node1 = cards.find((c) => c.node === 'node1')
    expect(node1.markers.map((m) => `${m.kind}:${m.label}`)).toEqual(['gpu:GPU', 'storage:scratch'])
    expect(cards.filter((c) => c.node !== 'node1').every((c) => c.markers.length === 0)).toBe(true)
    // Without the config there is no GPU evidence, so no GPU marker.
    expect(nodeCards({ nodes, guests, resources }).find((c) => c.node === 'node1').markers.map((m) => m.kind)).toEqual(['storage'])
  })

  it('keep-apart rules name the partner', () => {
    expect(keepApartOf(g(251), rules, guests)).toEqual([{ rule: 'web-apart', partners: [{ vmid: 252, name: 'web2', node: 'node5' }] }])
    expect(keepApartOf(g(218), rules, guests)).toEqual([])
  })

  it('pin reason from config, else from the pinned tag', () => {
    expect(pinInfo(g(290), fx('vm290_config'))).toMatchObject({ kind: 'gpu' })
    expect(pinInfo(g(291), null).reason).toMatch(/not in the prototype data/)
    expect(pinInfo(g(218), fx('vm218_config'))).toBeNull()
  })

  it('chips: parse, toggle, Running/Stopped exclusive', () => {
    expect(parseChips('critical,bogus,running,stopped,mem75')).toEqual(['critical', 'running'])
    expect(toggleChip(['running', 'critical'], 'stopped')).toEqual(['stopped', 'critical'])
    expect(toggleChip(['critical'], 'critical')).toEqual([])
  })

  it('filter, sort (nulls last), group with subtotals', () => {
    const crit = filterGuests(guests, { chips: ['critical'] }, ctx)
    expect(crit.map((x) => x.vmid)).toEqual([205, 210, 214, 245, 251, 252, 291])
    // Needs attention: nothing in the 10:00 example data; a guest with a reclaiming balloon would be.
    const cap = JSON.parse(readFileSync(new URL('../../fixtures/acme-lab/metrics.json', import.meta.url)))
    const live = { guests: cap.guests, nodes: cap.nodes, resources: cap.cluster_resources }
    const health = buildHealth({ guests, nodes, live }).byGuest
    expect(filterGuests(guests, { chips: ['attention'] }, { ...ctx, health })).toEqual([])
    const squeezed = structuredClone(live)
    squeezed.guests[218].status.ballooninfo.actual = 40 * 2 ** 30
    const health2 = buildHealth({ guests, nodes, live: squeezed }).byGuest
    expect(filterGuests(guests, { chips: ['attention'] }, { ...ctx, health: health2 }).map((x) => x.vmid)).toEqual([218])
    const byMem = sortGuests(guests, 'mem', 'desc', ctx)
    expect(byMem.slice(0, 3).map((x) => x.vmid)).toEqual([218, 214, 248])
    expect(byMem.slice(-2).map((x) => x.vmid)).toEqual([901, 902]) // templates: no value, last
    const groups = groupByNode(guests.filter((x) => !x.template), nodes.map((n) => n.node))
    expect(groups.map((x) => [x.node, x.total.count])).toEqual([['node1', 10], ['node2', 4], ['node3', 4], ['node4', 4], ['node5', 5]])
    expect(groups[0].total.cpuTotal).toBe(32)
  })
})
