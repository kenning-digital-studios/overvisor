// SPDX-License-Identifier: AGPL-3.0-or-later
// N1-01: the balance state chip for every state (§D) and the monitoring's failover alert lines (B), from the API's own output
// (fixtures/clu-01-synthetic, written by api/tests/test_clu01_fixtures.py).
import { describe, expect, it } from 'vitest'
import { GRADE_TONE, gradeText } from '../components/cluster/Grade'
import { splitAt } from '../components/cluster/N1Alerts'
import states from '../../fixtures/clu-01-synthetic/balance-states-acme-lab.json'
import overview from '../../fixtures/clu-01-synthetic/overview-acme-lab.json'

const FORBIDDEN = ['score', 'grade', 'sigma_mem', 'sigma_cpu', 'suggestions', 'never_suggested', 'formula', 'db1', 'nplus1', 'penalty_mem']

describe('balance states from the API', () => {
  it.each([
    ['balanced', 'Balanced', 'green'], ['rebalancing', 'Rebalancing', 'neutral'], ['uneven', 'Uneven', 'amber'],
    ['uneven-off', 'Uneven', 'amber'], ['unknown', 'Unknown', 'neutral'],
  ])('%s is %s in %s, with its detail in the name', (key, state, colour) => {
    const b = states[key]
    expect(b.state).toBe(state)
    expect(b.colour).toBe(colour)
    expect(GRADE_TONE[b.colour]).toBeTruthy()
    const t = gradeText(b)
    expect(t.visible).toBe(`Balance · ${state}`)
    expect(t.label).toBe(`Balance · ${state}: ${b.detail}`)
  })
  it('Uneven always carries a Why and a Fix, the others none', () => {
    for (const b of Object.values(states)) {
      if (b.state === 'Uneven') expect(b.blockers.every((x) => x.why && x.fix)).toBe(true)
      else expect(b.blockers).toEqual([])
    }
  })
  it('the rebalancing detail shows the measured hold', () => {
    expect(states.rebalancing.detail).toMatch(/above 15 % for 2 of 5 min, as measured by Overvisor$/)
  })
  it('the overview the UI reads has no rating fields left', () => {
    const keys = new Set()
    const walk = (x) => { if (Array.isArray(x)) x.forEach(walk); else if (x && typeof x === 'object') for (const [k, v] of Object.entries(x)) { keys.add(k); walk(v) } }
    walk(overview)
    for (const k of FORBIDDEN) expect(keys.has(k), k).toBe(false)
  })
})

describe("the monitoring's failover alert lines", () => {
  it('one line per alert, the guest linkable', () => {
    const lines = overview.data.n1_alerts.lines
    expect(lines.map((x) => x.text)).toEqual(['If node2 fails: shop1 (tier 1, 72 GiB) has nowhere to restart (no room)'])
    expect(splitAt(lines[0].text, lines[0].guest)).toEqual(['If node2 fails: ', 'shop1', ' (tier 1, 72 GiB) has nowhere to restart (no room)'])
  })
  it('a line without the guest in it is not split', () => {
    expect(splitAt('ClusterNPlusOneNotMet (an older db1 rule …)', undefined)).toBeNull()
    expect(splitAt('x', 'y')).toBeNull()
  })
})
