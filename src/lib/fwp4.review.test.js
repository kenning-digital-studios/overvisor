// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 4, independent review of the page: findings in the pure part, all repaired.
import { describe, expect, test } from 'vitest'
import { doorsAfter } from './fwdoors'
import { viewOf } from './fwwatch'

const door = (node, check, link, verdict = 'pass') => ({ node, check, link, verdict, by: null, detail: verdict === 'pass' ? '' : 'Shut.' })
const watch = (state, more) => ({ id: 'w1', op: 'cluster_rule_add', what: 'a new rule 0 of the cluster', state, failed: ['node4 is offline'], detail: null, steps: [], started: 100, until: null, ended: null, ...more })

describe('findings', () => {
  test('5: a row of the refusal that the page has not read is kept: a second corosync link', () => {
    const shut = door('node1', 'corosync', 1, 'blocked')
    expect(doorsAfter([door('node1', 'corosync', 0)], [shut])).toContainEqual(shut)
  })
  test('6: undo_waiting without a word of the API is the way back that begins, not one that cannot be done', () => {
    expect(viewOf({ watch: watch('undo_waiting'), at: 110, failures: 0, error: null, pending: null }).status).toMatchObject({ tone: 'warn', label: 'Taking the change back' })
  })
  test('7: "Last change checked" is not green once nothing answers', () => {
    const passed = watch('passed', { failed: [], ended: 130, detail: 'All nodes answer, and the cluster is whole.' })
    expect(viewOf({ watch: passed, at: 131, failures: 40, error: new Error('Cannot reach overvisor-api'), pending: null })?.status.tone).not.toBe('good')
  })
})
