// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01 re-review fixes: N1 (the balance chip's accessible name contains its visible text) and R3/R5 (the Clusters
// page says when a cluster's duplicate check is pending or it is slow).
import { describe, expect, it } from 'vitest'
import { gradeText } from '../components/cluster/Grade'
import { clusterHealth, clusterProblem } from './clusters'

describe('gradeText (WCAG 2.5.3: the name contains the visible text; N1-01: the state, not a score)', () => {
  const b = { state: 'Rebalancing', colour: 'neutral', detail: '12.4 % · above 10 % for 2 of 5 min' }
  it.each([[{}, 'Balance · Rebalancing'], [{ compact: true }, 'Rebalancing']])('%o shows %s and names it', (opts, visible) => {
    const t = gradeText(b, opts)
    expect(t.visible).toBe(visible)
    expect(t.label).toContain(visible)
    expect(t.label).toContain(b.detail)
    expect(t.label).not.toMatch(/of 100|score/i)
  })
  it('unknown', () => {
    const t = gradeText(null)
    expect(t.label).toContain(t.visible)
  })
})

describe('registry rows: slow and duplicate check pending', () => {
  it('a slow cluster without a summary is unknown, with a sentence', () => {
    const c = { id: 'lab2', state: 'ok', reachable: null, error: 'slow', pending: true }
    expect(clusterHealth(c)).toBe('unknown')
    expect(clusterProblem(c)).toMatch(/^Slow: no answer within 2 s/)
  })
  it('a slow cluster shown from its last summary is ok', () => {
    const c = { id: 'lab2', state: 'ok', reachable: true, slow: true, summary: { quorate: true, stale: true } }
    expect(clusterHealth(c)).toBe('ok')
    expect(clusterProblem(c)).toBeNull()
  })
  it('a pending duplicate check needs attention and says why', () => {
    const c = { id: 'lab2', state: 'ok', reachable: true, summary: { quorate: true }, duplicate_check: 'pending', duplicate_check_detail: 'lab2: identity not yet checked' }
    expect(clusterHealth(c)).toBe('warn')
    expect(clusterProblem(c)).toBe('Duplicate check pending: lab2: identity not yet checked')
  })
})
