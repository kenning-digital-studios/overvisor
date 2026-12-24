// SPDX-License-Identifier: AGPL-3.0-or-later
// BKP-01: the Backups page's rules. What could not be read is unknown, never 0 and never "ok".
import { describe, expect, it } from 'vitest'
import { AT, backups, noJobsRead, noOpsToken } from '../../e2e/bkp01-data.mjs'
import { cp } from './cluster'
import { freshness, inFuture, isContainerBackup, jobLabel, notCovered, restorable, runOf, selectionText, sortGuests, summarize } from './backups'

const name = (id) => ({ 214: 'crm1', 251: 'web1' })[id] ?? `VM ${id}`

describe('freshness and summary', () => {
  it('counts fresh, late, never, uncovered and failed; templates only where they have a failed backup', () => {
    expect(summarize(backups())).toEqual({ total: 5, templates: 1, fresh: 3, freshFailed: 1, late: 1, never: 1, uncovered: 2, paused: 0, failed: 1 })
  })
  it('late + never is what the cluster tile counts: the guests the API marks late', () => {
    const d = backups()
    const s = summarize(d)
    expect(s.late + s.never).toBe(d.guests.filter((g) => g.late && !g.template).length)
  })
  it('without an ops token every guest is unknown and the figures are null, not 0', () => {
    const d = noOpsToken()
    expect(d.guests.map((g) => freshness(g, d.known))).toEqual(d.guests.map(() => 'unknown'))
    expect(summarize(d)).toMatchObject({ fresh: null, late: null, never: null, failed: null, uncovered: 2 })
  })
  it('one guest whose coverage is unknown makes the uncovered figure unknown', () => {
    const d = backups()
    d.guests[0].covered = null
    expect(summarize(d).uncovered).toBeNull()
    expect(summarize(noJobsRead()).uncovered).toBeNull()
  })
  it('a template never counts as late or never', () => {
    expect(freshness({ template: true, last: null, late: true }, true)).toBe('template')
  })
})

describe('order', () => {
  it('never, late, failed verification, not covered, fresh, templates', () => {
    expect(sortGuests(backups()).map((g) => g.name)).toEqual(['web1', 'erp1', 'files1', 'crm1', 'shop1', 'ubuntu-template'])
  })
  it('the oldest late guest comes first, and the input is not changed', () => {
    const d = backups()
    d.guests[0] = { ...d.guests[0], late: true, last: { ...d.guests[0].last, ctime: AT - 500 * 3600 } }
    const before = d.guests.map((g) => g.vmid)
    expect(sortGuests(d).slice(0, 3).map((g) => g.name)).toEqual(['web1', 'shop1', 'erp1'])
    expect(d.guests.map((g) => g.vmid)).toEqual(before)
  })
})

describe('a backup dated in the future', () => {
  it('is a problem, whatever the API says about the guest being late; a small clock difference is not', () => {
    const d = { ...backups(), at: AT }
    expect([inFuture({ ctime: AT + 601 }, AT), inFuture({ ctime: AT + 600 }, AT), inFuture(null, AT)]).toEqual([true, false, false])
    d.guests[0] = { ...d.guests[0], last: { ...d.guests[0].last, ctime: AT + 9e6 } }
    expect(sortGuests(d).map((g) => g.name).indexOf('shop1')).toBeLessThan(sortGuests(d).map((g) => g.name).indexOf('crm1'))
  })
})

describe('coverage', () => {
  it('lists guests and templates apart; unknown is said', () => {
    const n = notCovered(backups())
    expect([n.guests.map((g) => g.name), n.templates.map((g) => g.name), n.unknown]).toEqual([['web1', 'crm1'], ['ubuntu-template'], false])
    expect(notCovered(noJobsRead())).toEqual({ guests: [], paused: [], templates: [], unknown: true })
  })
  it('a guest that only a disabled job names is backed up by nothing, although Proxmox calls it covered', () => {
    const d = backups()
    d.guests[0] = { ...d.guests[0], jobs: [], covered: true }
    expect(notCovered(d).paused.map((g) => g.name)).toEqual(['shop1'])
    expect(summarize(d).paused).toBe(1)
    d.guests.push({ ...d.guests[0], vmid: 999, name: 'aaa', jobs: ['backup-nightly'] })
    expect(sortGuests(d).map((g) => g.name).indexOf('shop1')).toBeLessThan(sortGuests(d).map((g) => g.name).indexOf('aaa'))
    d.jobs = d.jobs.filter((j) => j.enabled)  // nothing explains it then: not claimed
    expect(notCovered(d).paused).toEqual([])
  })
})

describe('jobs', () => {
  it('says what a job selects', () => {
    const [nightly, weekly, old] = backups().jobs
    expect(selectionText(nightly, name)).toBe('All guests except crm1, web1')
    expect(selectionText(weekly, name)).toBe('Chosen guests')
    expect(selectionText(old, name)).toBe('Pool archive, only on node3')
    expect([jobLabel(nightly, nightly.id), jobLabel(weekly, weekly.id), jobLabel(undefined, 'gone')]).toEqual(['Nightly', 'backup-weekly', 'gone'])
  })
  it('a result is OK only when the API says ok; anything else unrecognised is unknown with a reason', () => {
    expect(runOf({ state: 'ok', why: null })).toEqual({ state: 'ok', label: 'OK', why: null })
    for (const r of [null, undefined, {}, { state: 'done' }, { state: 'toString' }]) {
      expect(runOf(r)).toEqual({ state: 'unknown', label: 'Unknown', why: 'No scheduled run of this job could be identified' })
    }
    expect(runOf({ state: 'unknown', why: 'two jobs' }).why).toBe('two jobs')
    expect(runOf({ state: 'ok', why: 'node2: finished with warnings' }).label).toBe('OK, with warnings')
  })
  it('a pool job has no exclusions: Proxmox ignores them', () => {
    expect(selectionText({ ...backups().jobs[2], exclude: [214] }, name)).toBe('Pool archive, only on node3')
  })
})

describe('deleted guests', () => {
  it('gives RestoreDialog the backup with its node and storage', () => {
    const [vm, ct] = backups().deleted
    expect(restorable(vm)).toMatchObject({ volid: vm.last.volid, ctime: vm.last.ctime, node: 'node1', storage: 'backup-a-enc' })
    expect([isContainerBackup(vm), isContainerBackup(ct)]).toEqual([false, true])
  })
})

it('/backups belongs to one cluster', () => {
  expect(cp('/backups', 'lab2')).toBe('/c/lab2/backups')
})
