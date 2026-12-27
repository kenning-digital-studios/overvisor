// SPDX-License-Identifier: AGPL-3.0-or-later
// Second look at BKP-08. A test named test_regression_... failed until its finding was fixed.
import { describe, expect, it } from 'vitest'
import { answer, backupsOf, copies } from '../../e2e/bkp03-data.mjs'
import { copyChips, deletedRows, lastRuns, noticeErrors, unknowns } from './backupCopies'

const chips = (c, d = backupsOf()) => deletedRows(d, c).find((r) => r.key === 'vm/260').copies.map((g) => `${g.loc.label}: ${copyChips(g)[0].label}`)
/** A job that copies on from Offsite. No storage of the cluster is on Offsite, so the API does not follow it: it is only in `syncs`. */
const onward = (to) => copies((c) => {
  const job = structuredClone(c.servers[0].syncs[0])
  c.servers[0].syncs.push({ ...job, id: 'onward', from: { ...job.to }, to: { ...job.to, ...to } })
})

describe('"Only here" while a sync job copies on from this very copy', () => {
  it('test_regression_only_here_with_a_copy_of_the_copy: into a datastore that the answer does not list', () => {
    expect(chips(onward({ store: 'third' }))).not.toContain('Offsite: Only here')
  })
  it('test_regression_only_here_with_a_copy_of_the_copy: to a server that is not set up here', () => {
    expect(chips(onward({ remote: 'far', server: null, store: 'third' }))).not.toContain('Offsite: Only here')
  })
  it('a job that copies another namespace of that datastore on changes nothing', () => {
    const c = onward({ store: 'third' })
    c.servers[0].syncs.at(-1).from.ns = 'other'
    expect(chips(c)).toContain('Offsite: Only here')
  })
})

it('a server that is down is named once by what the page says is not known', () => {
  const c = answer('second_down')
  expect(noticeErrors(c)).toEqual([])
  expect(unknowns(backupsOf(), c)).toEqual(['some copies'])
  expect(unknowns(backupsOf(), { ...c, errors: [] })).toEqual(['some copies'])
  expect(lastRuns(backupsOf(), c)).toEqual(lastRuns(backupsOf(), { ...c, errors: [] }))
})
