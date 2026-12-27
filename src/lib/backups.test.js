// SPDX-License-Identifier: AGPL-3.0-or-later
// BKP-01: the Backups page's rules. What could not be read is unknown, never 0 and never "ok".
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { AT, backups, noJobsRead, noOpsToken } from '../../e2e/bkp01-data.mjs'
import { AT as COPIES_AT, EXAMPLE, answer, backupsOf, copies, only } from '../../e2e/bkp03-data.mjs'
import {
  allCopiesRead, checkedCopies, copiesByGuest, copyChips, copyCounts, copyState, deletedRows, errorText, gcOf, guestRows, labelOf, lastChips, lastIsElsewhere, lastIsIn, lastRuns, nextSyncOf, runChip, runItems, shortJobLabel, syncName,
  syncOf, syncsOfStore, unknowns, verifiedCount,
} from './backupCopies'
import { cp } from './cluster'
import { formatDate, formatShort } from './time'
import { demoCopies } from '../data/demoCopies'
import { freshness, inFuture, isContainerBackup, jobLabel, notCovered, restorable, runOf, selectionText, summarize } from './backups'

const name = (id) => ({ 214: 'crm1', 251: 'web1' })[id] ?? `VM ${id}`

describe('freshness and summary', () => {
  it('counts fresh, late, never, uncovered and failed; templates only where they have a failed backup', () => {
    expect(summarize(backups())).toEqual({ total: 5, templates: 1, fresh: 3, freshFailed: 1, late: 1, never: 1, uncovered: 2, paused: 0 })
    expect(verifiedCount(backups(), null)).toEqual({ total: 4, ok: 2, failed: 1 })
  })
  it('late + never is what the cluster tile counts: the guests the API marks late', () => {
    const d = backups()
    const s = summarize(d)
    expect(s.late + s.never).toBe(d.guests.filter((g) => g.late && !g.template).length)
  })
  it('without an ops token every guest is unknown and the figures are null, not 0', () => {
    const d = noOpsToken()
    expect(d.guests.map((g) => freshness(g, d.known))).toEqual(d.guests.map(() => 'unknown'))
    expect(summarize(d)).toMatchObject({ fresh: null, late: null, never: null, uncovered: 2 })
    expect(verifiedCount(d, null)).toBeNull()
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
    expect(guestRows(backups(), null).map((g) => g.name)).toEqual(['web1', 'erp1', 'files1', 'crm1', 'shop1', 'ubuntu-template'])
  })
  it('the oldest late guest comes first, and the input is not changed', () => {
    const d = backups()
    d.guests[0] = { ...d.guests[0], late: true, last: { ...d.guests[0].last, ctime: AT - 500 * 3600 } }
    const before = d.guests.map((g) => g.vmid)
    expect(guestRows(d, null).slice(0, 3).map((g) => g.name)).toEqual(['web1', 'shop1', 'erp1'])
    expect(d.guests.map((g) => g.vmid)).toEqual(before)
  })
})

describe('a backup dated in the future', () => {
  it('is a problem, whatever the API says about the guest being late; a small clock difference is not', () => {
    const d = { ...backups(), at: AT }
    expect([inFuture({ ctime: AT + 601 }, AT), inFuture({ ctime: AT + 600 }, AT), inFuture(null, AT)]).toEqual([true, false, false])
    d.guests[0] = { ...d.guests[0], last: { ...d.guests[0].last, ctime: AT + 9e6 } }
    expect(guestRows(d, null).map((g) => g.name).indexOf('shop1')).toBeLessThan(guestRows(d, null).map((g) => g.name).indexOf('crm1'))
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
    expect(guestRows(d, null).map((g) => g.name).indexOf('shop1')).toBeLessThan(guestRows(d, null).map((g) => g.name).indexOf('aaa'))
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

// ---- BKP-03: the copies. Everything starts from the contract's own example file. ----

const labels = (chips) => chips.map((x) => `${x.label}/${x.tone}`)
const offsite = (c, vmid) => c.guests.find((g) => g.vmid === vmid).copies[1]
const main = (c, vmid) => c.guests.find((g) => g.vmid === vmid).copies[0]
const server = (c) => c.servers[0]

/** The structure of a value: its keys and the types in it. */
const shape = (v) => (Array.isArray(v) ? [...new Set(v.map((x) => JSON.stringify(shape(x))))].sort() : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, shape(v[k])])) : v === null ? 'null' : typeof v)
const keysOf = (v) => (Array.isArray(v) ? v.flatMap(keysOf) : v && typeof v === 'object' ? Object.entries(v).flatMap(([k, x]) => [k, ...keysOf(x)]) : [])

describe('the contract example', () => {
  it('is understood: every state of the example is one the page knows', () => {
    const of = copiesByGuest(EXAMPLE)
    expect(Object.fromEntries(EXAMPLE.guests.map((g) => [g.vmid, of(g.vmid).map((x) => labels(copyChips(x)))]))).toEqual({
      205: [['Verified/good'], ['Synced/good', 'Not verified/none']],
      210: [['Verified/good'], ['Behind 1/warn', 'Not verified/none']],
      215: [['Not verified/none'], ['Waiting/none', 'Not verified/none']],
      220: [['Verify failed/bad', 'Not encrypted/none'], ['Missing/bad']],
      230: [['Verified/good'], ['Excluded/none']],
      240: [],
    })
  })
  it('the demonstration data have the same keys, at every level', () => {
    const demo = demoCopies(backups(), AT)
    expect(new Set(keysOf(demo))).toEqual(new Set(keysOf(EXAMPLE)))
    const one = (d) => shape({ ...d, guests: [d.guests.find((g) => g.copies.length === 2)], deleted: [d.deleted[0]], servers: [server(d)].map((s) => ({ ...s, datastores: [s.datastores[0]] })) })
    const text = (d) => JSON.stringify(one(d)).replaceAll('null', 'string')
    expect(text(demo)).toBe(text(EXAMPLE))
  })
})

describe('one copy', () => {
  const chipsOf = (edit) => { const c = copies(edit); return labels(copyChips(copiesByGuest(c)(205)[1])) }
  it('a state that is not in the contract, or none, is unknown and never synced', () => {
    for (const state of [null, undefined, '', 'ok', 'SYNCED', 'toString']) expect(chipsOf((c) => { offsite(c, 205).state = state })[0]).toBe('Unknown/none')
    expect(copyState(null)).toBe('unknown')
  })
  it('syncing; behind without a number; a failed or unknown fact of the newest snapshot', () => {
    expect(chipsOf((c) => { offsite(c, 205).state = 'syncing' })[0]).toBe('Syncing/none')
    expect(chipsOf((c) => { Object.assign(offsite(c, 205), { state: 'behind', behind: null }) })[0]).toBe('Behind/warn')
    expect(chipsOf((c) => { Object.assign(offsite(c, 205), { verified: 'failed', encrypted: false }) })).toEqual(['Synced/good', 'Verify failed/bad', 'Not encrypted/none'])
    expect(chipsOf((c) => { Object.assign(offsite(c, 205), { verified: 'ok', encrypted: null }) })).toEqual(['Synced/good', 'Encryption unknown/none'])
  })
  it('a primary location without a backup is not called unverified; one that was not read is unknown', () => {
    const p = (over) => { const c = copies((x) => Object.assign(main(x, 205), over)); return copiesByGuest(c)(205).map((x) => labels(copyChips(x))[0]) }
    expect(p({ count: 0, first: null, last: null, verified: null, encrypted: null })[0]).toBe('No backup/none')
    expect(p({ count: null, first: null, last: null, verified: null, encrypted: null })[0]).toBe('Unknown/none')
  })
  it('with an empty source there is nothing to copy, and it is not counted', () => {
    const c = copies((x) => { Object.assign(main(x, 220), { count: 0 }); offsite(x, 220).state = null })
    expect(labels(copyChips(copiesByGuest(c)(220)[1]))).toEqual(['Nothing to copy/none'])
    expect(copyCounts(c)[0]).toMatchObject({ total: 4, states: { unknown: 0, missing: 0 } })
  })
  it('the primary comes first whatever the order, and a location that is not listed is unknown', () => {
    const c = copies((x) => { x.guests[0].copies.reverse(); x.guests[0].copies.push({ ...x.guests[0].copies[0], location: 'gone' }) })
    const all = copiesByGuest(c)(205)
    expect(all.map((x) => [x.loc.role, x.loc.label, copyState(x.copy)])).toEqual([['primary', 'vault', 'unknown'], ['copy', 'Offsite', 'synced'], ['copy', 'gone', 'unknown']])
    expect([all[2].copy.count, all[2].copy.why]).toEqual([null, 'The answer does not say what this place is'])
    expect(copiesByGuest(null)(205)).toEqual([])
    expect(copiesByGuest({ ...copies(), configured: false })(205)).toEqual([])
  })
  it("Proxmox's own list is shown when no primary location covers its storage", () => {
    const [g] = backupsOf().guests
    const own = copiesByGuest(EXAMPLE)(205)
    expect([lastIsElsewhere(g, own), lastIsElsewhere(g, []), lastIsElsewhere({ ...g, last: null }, [])]).toEqual([false, true, false])
    expect(lastIsElsewhere({ ...g, last: { ...g.last, volid: 'local:backup/x' } }, own)).toBe(true)
    expect(lastIsElsewhere(g, copiesByGuest(copies((c) => { main(c, 205).count = 0 }))(205))).toBe(true)
    // a copy that a storage of the cluster shows too
    expect(lastIsElsewhere({ ...g, last: { ...g.last, volid: 'offsite:backup/x' } }, copiesByGuest(answer('copy_is_a_storage'))(205))).toBe(false)
    // on a location that could not be read it takes that location's line; a read and empty one is not claimed
    const unread = copiesByGuest(copies((c) => { main(c, 205).count = null }))(205)
    expect([lastIsElsewhere(g, unread), lastIsIn(g, unread)?.loc.key, lastIsIn(g, own), lastIsIn({ ...g, last: null }, unread)]).toEqual([true, 'pbs-a/vault', null, null])
    expect(lastIsIn({ ...g, last: { ...g.last, volid: 'local:backup/x' } }, unread)).toBeNull()
    expect(labels(lastChips(g.last))).toEqual(['Verified/good', 'Encrypted/none'])
    expect(labels(lastChips({ ...g.last, verified: null, encrypted: null }))).toEqual(['Not verified/none', 'Encryption unknown/none'])
  })
})

describe('summary with copies', () => {
  it('counts each state of each copy location, and the copies that are verified', () => {
    expect(copyCounts(EXAMPLE)).toEqual([{
      key: 'pbs-a/copy-s3', label: 'Offsite', unread: false, total: 5, states: { synced: 1, uncompared: 0, unchecked: 0, waiting: 1, syncing: 0, behind: 1, missing: 1, excluded: 1, unknown: 0 }, present: 3, verified: 0, verifyFailed: 0,
    }])
    const c = copies((x) => { offsite(x, 205).verified = 'ok'; offsite(x, 210).verified = 'failed'; offsite(x, 215).state = 'new' })
    expect(copyCounts(c)[0]).toMatchObject({ verified: 1, verifyFailed: 1, states: { waiting: 0, unknown: 1 } })
    expect([copyCounts(null), copyCounts({ ...EXAMPLE, configured: false })]).toEqual([[], []])
  })
  it('verified: the newer of the two answers counts, and of the same backup the failed view', () => {
    const d = backupsOf()
    expect(verifiedCount(d, EXAMPLE)).toEqual({ total: 5, ok: 3, failed: 1 })
    d.guests[0].last.verified = 'failed'
    expect(verifiedCount(d, EXAMPLE)).toEqual({ total: 5, ok: 2, failed: 2 })
    d.guests[0].last.ctime -= 60 // an older view
    expect(verifiedCount(d, EXAMPLE)).toEqual({ total: 5, ok: 3, failed: 1 })
    d.guests[0].last.ctime += 120
    expect(verifiedCount(d, EXAMPLE)).toEqual({ total: 5, ok: 2, failed: 2 })
  })
  it('verified without the ops token comes from the backup server alone; without either it is not known', () => {
    const d = { ...backupsOf(), known: false }
    d.guests = d.guests.map((g) => ({ ...g, last: null, count: 0 }))
    expect(verifiedCount(d, EXAMPLE)).toEqual({ total: 5, ok: 3, failed: 1 })
    expect(verifiedCount(d, copies((c) => { for (const g of c.guests) for (const x of g.copies) x.count = null }))).toBeNull()
  })
})

describe('problems and order with copies', () => {
  const names = (c, filter, d = backupsOf(c)) => guestRows(d, c, filter).map((g) => g.name)
  it('never, failed, missing or behind, fine', () => {
    expect(names(EXAMPLE)).toEqual(['new1', 'old1', 'erp1', 'db1', 'scratch1', 'wiki1'])
  })
  it('problems only: waiting, syncing, excluded and not verified are no problem; behind, missing, unknown and failed are', () => {
    expect(names(EXAMPLE, { problems: true })).toEqual(['new1', 'old1', 'erp1'])
    const with_ = (over) => names(copies((c) => Object.assign(offsite(c, 205), over)), { problems: true }).includes('db1')
    expect(['waiting', 'syncing', 'excluded', 'synced'].map((state) => with_({ state }))).toEqual([false, false, false, false])
    expect(['behind', 'missing', 'unknown', null].map((state) => with_({ state }))).toEqual([true, true, true, true])
    expect(with_({ verified: 'failed' })).toBe(true)
  })
  it('late, not covered and a disabled job only are problems without any copies', () => {
    expect(guestRows(backups(), null, { problems: true }).map((g) => g.name)).toEqual(['web1', 'erp1', 'files1', 'crm1'])
    const d = backups()
    d.guests[0] = { ...d.guests[0], jobs: [], covered: true }
    expect(guestRows(d, null, { problems: true }).map((g) => g.name)).toContain('shop1')
  })
  it('missing before not covered, not covered before unknown; a template with a bad copy is a problem', () => {
    const c = copies((x) => { offsite(x, 205).state = 'unknown' })
    const d = backupsOf(c)
    d.guests.find((g) => g.vmid === 230).covered = false
    expect(names(c, {}, d)).toEqual(['new1', 'old1', 'erp1', 'scratch1', 'db1', 'wiki1'])
    d.guests.find((g) => g.vmid === 210).template = true
    expect(names(c, { problems: true }, d)).toContain('erp1')
  })
  it('the filter finds a part of the name or the id, in any case, together with the switch', () => {
    expect(names(EXAMPLE, { q: ' ERP' })).toEqual(['erp1'])
    expect(names(EXAMPLE, { q: '23' })).toEqual(['scratch1'])
    expect(names(EXAMPLE, { q: '2', problems: true })).toEqual(['new1', 'old1', 'erp1'])
    expect(names(EXAMPLE, { q: 'nothing' })).toEqual([])
  })
})

describe('the short job label', () => {
  const label = (id, comment = null) => shortJobLabel({ comment }, id)
  it('is the id when somebody chose it', () => {
    expect([label('backup-nightly', 'Nightly'), label('weekly', 'x'), label('deadbee')]).toEqual(['backup-nightly', 'weekly', 'deadbee'])
  })
  it('is the start of the comment when Proxmox made the id', () => {
    const made = 'backup-d4976eeb-6649'
    expect(['Every night (all; new)', 'Mail: encrypted', 'Mail, encrypted', 'Mail. Encrypted', 'Mail - encrypted', 'Mail\nencrypted', '  Mail  '].map((c) => label(made, c)))
      .toEqual(['Every night', 'Mail', 'Mail', 'Mail', 'Mail', 'Mail', 'Mail'])
    expect(label(made, 'Off-site copy')).toBe('Off-site copy')
    const long = label(made, 'A comment that goes on and on without any stop')
    expect([long, long.length <= 32]).toEqual(['A comment that goes on and on w…', true])
    expect(label('d4976eeb-6649-4c1e-9a3f-0123456789ab', 'Mail')).toBe('Mail')
    expect(label('0123456789abcdef0123456789abcdef01234567:1', 'Mail')).toBe('Mail')
  })
  it('is the start of the made part of the id when there is no usable comment', () => {
    expect([label('backup-d4976eeb-6649'), label('d4976eeb-6649-4c1e-9a3f-0123456789ab', ' '), label('backup-d4976eeb-6649', '(old)'), shortJobLabel(undefined, 'backup-d4976eeb-6649')])
      .toEqual(['d4976eeb', 'd4976eeb', 'd4976eeb', 'd4976eeb'])
  })
})

describe('last run', () => {
  const text = (r) => r.items.map((i) => `${i.kind}${i.name ? ` ${i.name}` : ''}: ${i.label}`)
  it('one good chip per kind, with the latest end; a sync names its places', () => {
    const r = lastRuns(backupsOf(), EXAMPLE)
    expect(text(r)).toEqual(['Backup: OK', 'Verify: OK', 'Prune copy-prune: Warnings', 'Sync vault → Offsite: OK', 'Garbage collection: OK'])
    expect(r.items[2]).toMatchObject({ tone: 'warn', why: 'The job ended with 1 warning' })
    expect(r.items.map((i) => i.at)).toEqual([1794942600, 1794967800, 1794982320, 1794974400, 1794978600])
    expect([r.syncs, r.nextSync]).toEqual([1, 1795055400])
  })
  it('a job that failed or is unknown is named, and no good chip hides it', () => {
    const c = copies((x) => { server(x).datastores[0].prune[0].last.state = 'failed'; server(x).datastores[1].gc.last = null; server(x).datastores[0].verify[0].last = { state: 'running', started: 5, ended: null } })
    const r = lastRuns(backupsOf(), c)
    expect(text(r)).toEqual(['Backup: OK', 'Verify: Running', 'Prune prune-vault: Failed', 'Prune copy-prune: Warnings', 'Sync vault → Offsite: OK', 'Garbage collection Offsite: Unknown'])
    expect(r.items[1].at).toBe(5)
  })
  it('the backup jobs: disabled ones do not count, failed before unknown', () => {
    expect(text(lastRuns(backups(), copies())).slice(0, 2)).toEqual(['Backup backup-nightly: Failed', 'Backup backup-weekly: Unknown'])
    expect(text(lastRuns(noJobsRead(), null))[0]).toBe('Backup: Unknown')
    expect(text(lastRuns({ ...backups(), jobs: [] }, null))[0]).toBe('Backup: No job')
  })
  it('without the second answer the server jobs are unknown; an unread server is named', () => {
    expect(text(lastRuns(backupsOf(), null)).slice(1)).toEqual(['Verify: Unknown', 'Prune: Unknown', 'Sync: Unknown', 'Garbage collection: Unknown'])
    const c = copies((x) => { x.servers.push({ id: 'pbs-b', name: 'Backup server B', known: false, why: 'No answer', version: null, datastores: [], syncs: [] }) })
    expect(text(lastRuns(backupsOf(), c)).slice(1)).toEqual([
      'Verify Backup server B: Unknown', 'Prune copy-prune: Warnings', 'Prune Backup server B: Unknown', 'Sync vault → Offsite: OK', 'Sync: Unknown', 'Garbage collection Backup server B: Unknown',
    ])
  })
  it('no job of a kind is said, and a run with warnings is not a plain OK', () => {
    const c = copies((x) => { server(x).syncs = []; server(x).datastores.forEach((d) => Object.assign(d, { verify: [], gc: null })) })
    const r = lastRuns(backupsOf(), c)
    expect(text(r)).toEqual(['Backup: OK', 'Verify: No job', 'Prune copy-prune: Warnings', 'Sync: No job', 'Garbage collection: No job'])
    expect(r.nextSync).toBeNull()
    expect(runItems('Backup', [{ name: 'a', last: { state: 'ok', why: 'warnings', ended: 9 } }])[0]).toMatchObject({ state: 'warned', tone: 'warn', label: 'OK, with warnings' })
    expect(runChip({ state: 'warnings', ended: 9, why: 'two' })).toEqual({ state: 'warnings', label: 'Warnings', tone: 'warn', at: 9, why: 'two' })
    expect(runItems('Prune', [{ name: 'p', last: { state: 'warnings', why: 'two' } }])[0].name).toBe('p')
    expect(runChip({ state: 'done' })).toMatchObject({ state: 'unknown', tone: 'none' })
  })
})

describe('sync jobs', () => {
  it('fill the location that names them; another namespace or another server is not this one', () => {
    const loc = EXAMPLE.locations[1]
    expect(syncOf(EXAMPLE, loc).id).toBe('vault-to-s3')
    expect(syncOf(EXAMPLE, { ...loc, ns: 'other' })).toBeNull()
    const c = copies((x) => { x.servers.unshift({ ...structuredClone(server(x)), id: 'pbs-b' }); x.servers[0].syncs[0].next_run = 1 })
    expect(syncOf(c, loc).next_run).toBe(1795055400)
  })
  it('a job fills the namespaces below its own too, each from the same place below its source', () => {
    const c = answer('namespaces')
    expect(c.locations[1].ns).toBe('acme/lab')
    expect(syncOf(c, c.locations[1])?.next_run).toBe(1795055400)
    expect(syncOf(c, { ...c.locations[1], ns: 'acme' })).toBeNull()
    for (const over of [{ store: 'other' }, { via: 'other' }, { server: 'pbs-b' }]) expect(syncOf(c, { ...c.locations[1], ...over })).toBeNull()
    expect(syncOf({ ...c, locations: [{ ...c.locations[0], ns: 'x' }, c.locations[1]] }, c.locations[1])).toBeNull()
    c.servers[0].syncs[0].to.ns = 'acme/la'
    expect(syncOf(c, c.locations[1])).toBeNull()
  })
  it('the next sync of a copy: only when all its jobs name the same time', () => {
    const c = answer('two_sources')
    const loc = c.locations.find((l) => l.role === 'copy')
    expect([nextSyncOf(EXAMPLE, EXAMPLE.locations[1]), nextSyncOf(c, loc)]).toEqual([1795055400, 1795055400])
    c.servers[0].syncs[1].next_run += 60
    expect(nextSyncOf(c, loc)).toBeNull()
    // a job into another place does not count
    for (const over of [{ store: 'other' }, { server: 'pbs-b' }, { ns: 'x' }]) {
      const other = structuredClone(c)
      Object.assign(other.servers[0].syncs[1].to, over)
      expect(nextSyncOf(other, loc)).toBe(1795055400)
    }
    expect(nextSyncOf({ ...c, servers: [] }, loc)).toBeNull()
  })
  it('are in the row of the datastore they fill, on whichever server, or of the one they leave when the target has no row', () => {
    const ids = (c, id, store) => syncsOfStore(c, id, store).map((s) => s.id)
    expect([ids(EXAMPLE, 'pbs-a', 'vault'), ids(EXAMPLE, 'pbs-a', 'copy-s3')]).toEqual([[], ['vault-to-s3']])
    expect(ids(copies((x) => { server(x).datastores.pop() }), 'pbs-a', 'vault')).toEqual(['vault-to-s3'])
    expect(ids(answer('push_elsewhere'), 'pbs-a', 'vault')).toEqual(['to-site-b'])
    const second = answer('push_to_second')
    expect([ids(second, 'pbs-a', 'vault'), ids(second, 'pbs-b', 'vault')]).toEqual([[], ['to-second']])
  })
  it('are named by the labels here; an end elsewhere has its server in front, or the name of the remote', () => {
    const [job] = server(EXAMPLE).syncs
    expect(syncName(EXAMPLE, job)).toBe('vault → Offsite')
    expect(syncName(EXAMPLE, { ...job, from: { remote: 'site-b', server: null, store: 'vault', ns: 'lab' } })).toBe('site-b: vault/lab → Offsite')
    const name = (c) => syncName(c, server(c).syncs[0])
    expect(name(answer('push_elsewhere'))).toBe('vault → site-b: vault')
    expect(name(answer('push_to_second'))).toBe('vault → Backup server B: vault')
  })
})

describe('what the answer does not say', () => {
  const states = (c, vmid, d = null) => copiesByGuest(c, d)(vmid).map((x) => [x.loc.label, labels(copyChips(x))[0], x.copy.why])
  const problems = (d, c) => guestRows(d, c, { problems: true }).map((g) => g.vmid)
  const healthy = () => only(backupsOf(), 205)

  it.each([['down', 'The backup server does not answer'], ['refused', 'The backup server refused the token']])('a server that is %s: every guest with a backup is unknown and counted', (name, why) => {
    const c = answer(name)
    expect(states(c, 205)).toEqual([['vault', 'Unknown/none', null], ['Backup server A', 'Copies unknown/none', why]])
    expect(problems(backupsOf(), c)).toEqual([240, 220, 205, 210, 230, 215])
    // 240 has no backup at all, as Proxmox says: there is nothing to copy
    expect(copyCounts(c, backupsOf())).toMatchObject([{ label: 'Backup server A', unread: true, total: 5, states: { unknown: 5 } }])
    const gaps = { ...backupsOf(), errors: [{ storage: 'backup-a', error: 'x' }] }
    expect(copyCounts(c, gaps)[0].total).toBe(6)
    expect(copyCounts(c, { ...backupsOf(), known: false })[0].total).toBe(6)
  })
  it('a second server that is down may hold copies, though the first one is fine', () => {
    const c = answer('second_down')
    expect(states(c, 205)).toEqual([['vault', 'Verified/good', null], ['Offsite', 'Synced/good', null], ['Backup server B', 'Copies unknown/none', 'The backup server does not answer']])
    expect(states(c, 240)).toEqual([])
    expect(problems(healthy(), c)).toEqual([205])
    expect(copyCounts(c, backupsOf()).map((x) => [x.label, x.unread, x.total])).toEqual([['Offsite', false, 5], ['Backup server B', true, 5]])
  })
  it('a copy that the token may not read is a copy with the reason, unknown', () => {
    const c = answer('copy_forbidden')
    expect(states(c, 205)).toEqual([['vault', 'Verified/good', null], ['copy-s3', 'Unknown/none', 'The token has no right to read this']])
    expect(states(c, 240)).toEqual([])
    expect(copyCounts(c, backupsOf())).toMatchObject([{ key: 'pbs-a/copy-s3', unread: false, total: 5, states: { unknown: 5, synced: 0 } }])
    expect(problems(healthy(), c)).toEqual([205])
    c.errors = []
    expect(states(c, 205)[1][2]).toBe('The backup server does not say what is in this copy')
  })
  it('a push to a server that is not set up here: not checked, and no problem; only the places the job reaches', () => {
    const c = answer('push_elsewhere')
    expect(states(c, 205)[1]).toEqual(['site-b: vault', 'Not checked/none', 'site-b is not set up here'])
    expect(problems(healthy(), c)).toEqual([])
    expect(copyCounts(c, backupsOf())).toMatchObject([{ label: 'site-b: vault', unread: false, total: 5, states: { unchecked: 5, unknown: 0, synced: 0 } }])
    const deep = (max) => { const x = answer('push_elsewhere'); x.locations[0].ns = 'a/b'; x.servers[0].syncs[0].limits.max_depth = max; return copiesByGuest(x)(205).slice(1).map((y) => y.loc.label) }
    expect([deep(null), deep(2), deep(1)]).toEqual([['site-b: vault/a/b'], ['site-b: vault/a/b'], []])
    const other = (edit) => { const x = answer('push_elsewhere'); edit(x); return copiesByGuest(x)(205).length }
    expect(other((x) => { x.servers[0].syncs[0].from.ns = 'elsewhere' })).toBe(1)
    expect(other((x) => { x.servers[0].syncs[0].from.store = 'elsewhere' })).toBe(1)
    expect(other((x) => { x.servers[0].syncs[0].from.server = 'pbs-b' })).toBe(1)
    expect(other((x) => { x.locations[0].storages = [] })).toBe(1)
  })
  describe('a push to a server that is not set up here is a problem when the job is', () => {
    const T = 1795055400
    const push = (over, { cAt = COPIES_AT, dAt = COPIES_AT } = {}) => {
      const c = { ...answer('push_elsewhere'), at: cAt }
      Object.assign(c.servers[0].syncs[0], over)
      const d = { ...healthy(), at: dAt }
      const [, chip, why] = states(c, 205, d)[1]
      return [chip, why, problems(d, c).length]
    }
    const last = (state, why = null) => ({ last: { state, started: 1, ended: 2, why } })
    it('fine: ok, warnings, running', () => {
      for (const state of ['ok', 'warnings', 'running']) expect(push(last(state, 'x'))).toEqual(['Not checked/none', 'site-b is not set up here', 0])
    })
    it('the last run failed or is unknown', () => {
      expect(push(last('failed', 'The job ended with an error'))).toEqual(['Unknown/none', 'Sync job to-site-b: The job ended with an error', 1])
      expect(push(last('failed'))).toEqual(['Unknown/none', 'Sync job to-site-b: The last run failed', 1])
      expect(push(last('unknown', 'No run of this job is recorded'))).toEqual(['Unknown/none', 'Sync job to-site-b: No run of this job is recorded', 1])
      for (const over of [{ last: null }, last('done')]) expect(push(over)).toEqual(['Unknown/none', 'Sync job to-site-b: It is not known how the last run ended', 1])
    })
    it('it has no next run, or that is more than 900 s ago, by the later of the two answers', () => {
      expect(push({ next_run: null })).toEqual(['Unknown/none', 'Sync job to-site-b: It has no next run', 1])
      const late = ['Unknown/none', 'Sync job to-site-b: It was due at 2026-11-19 02:30 UTC and no run since then is known', 1]
      const fine = ['Not checked/none', 'site-b is not set up here', 0]
      expect([push({}, { cAt: T + 900 }), push({}, { cAt: T + 901 })]).toEqual([fine, late])
      expect([push({}, { dAt: T + 900 }), push({}, { dAt: T + 901 })]).toEqual([fine, late])
      expect(push(last('running'), { cAt: T + 901 })).toEqual(late)
    })
    it('two jobs into one place: the worse one counts, in either order, and only for the guests of its own source', () => {
      const two = (first, second, store = 'vault') => {
        const c = answer('push_elsewhere')
        c.locations.push({ ...c.locations[0], key: 'pbs-a/old', store: 'old', label: 'old' })
        const [job] = c.servers[0].syncs
        c.servers[0].syncs = [{ ...job, ...last(first) }, { ...job, ...last(second), id: 'other', from: { ...job.from, store } }]
        c.guests.find((g) => g.vmid === 210).copies[0].location = 'pbs-a/old'
        return [205, 210].map((v) => states(c, v).filter((x) => x[0] === 'site-b: vault').map((x) => x[1]))
      }
      expect([two('ok', 'failed'), two('failed', 'ok')]).toEqual([[['Unknown/none'], []], [['Unknown/none'], []]])
      expect(two('ok', 'failed', 'old')).toEqual([['Not checked/none'], ['Unknown/none']])
    })
    it('a newer backup in the list of Proxmox changes nothing about it', () => {
      const c = { ...answer('push_elsewhere'), at: COPIES_AT }
      const d = { ...healthy(), at: COPIES_AT + 1000 }
      d.guests[0].last.ctime += 60
      expect(states(c, 205, d)[1][1]).toBe('Not checked/none')
      main(c, 205).count = 0
      expect(states(c, 205, d).map((x) => x[1])).toEqual(['No backup/none'])
      expect(problems(d, c)).toEqual([])
    })
    it('a guest that the answer does not name is unknown there too', () => {
      expect(states(only(answer('push_elsewhere'), 205), 210)).toEqual([['site-b: vault', 'Unknown/none', 'The answer about the copies does not name this guest']])
    })
  })
  it('what is said of the newest backup in a copy that is unknown does not count: it may be another guest\'s', () => {
    const edit = (state) => copies((x) => { Object.assign(offsite(x, 205), { state, verified: 'failed', encrypted: false }); Object.assign(offsite(x, 210), { state, verified: 'ok' }) })
    const c = edit('unknown')
    expect(labels(copyChips(copiesByGuest(c)(205)[1]))).toEqual(['Unknown/none'])
    expect(copyCounts(c)[0]).toMatchObject({ present: 1, verified: 0, verifyFailed: 0, states: { unknown: 2 } })
    expect(copyCounts(edit('synced'))[0]).toMatchObject({ present: 3, verified: 1, verifyFailed: 1 })
    // 205 is a problem because it is unknown, not because of the verification: after a guest without a job
    const d = only(backupsOf(c), 205, 230)
    d.guests[1].covered = false
    expect([problems(d, c), problems(d, edit('synced'))]).toEqual([[230, 205], [205, 230]])
    expect(problems(only(backupsOf(), 205), copies((x) => { Object.assign(offsite(x, 205), { count: 0, verified: 'failed', state: 'waiting' }) }))).toEqual([])
    // the first place has no state, and what is said there counts
    expect(labels(copyChips(copiesByGuest(copies((x) => { main(x, 205).verified = 'failed' }))(205)[0]))).toEqual(['Verify failed/bad'])
  })
  it('the reason is the one that names the job and the place', () => {
    const c = answer('copy_forbidden')
    const e = { location: 'pbs-a/vault', error: 'Sync job vault-to-s3 cannot copy this' }
    c.errors = [{ location: 'pbs-a/vault', error: 'about something else' }, { ...e, location: 'pbs-a/other', error: 'Sync job vault-to-s3 elsewhere' }, e]
    expect(states(c, 205)[1][2]).toBe(e.error)
    expect(copiesByGuest(answer('copy_forbidden'))(205)[1].loc).toMatchObject({ server: 'pbs-a', store: 'copy-s3', via: 'vault-to-s3', from: 'pbs-a/vault' })
  })
  it('a copy with two sources: the job that failed counts, and a newer backup in the second source too', () => {
    const c = { ...answer('two_sources'), at: COPIES_AT }
    expect(states(c, 205)).toEqual([['vault', 'Verified/good', null], ['vault2', 'Verified/good', null], ['Offsite', 'Behind 2/warn', "vault2: The last sync failed and ended without this guest's newest backup"]])
    const d = { ...backupsOf(), at: COPIES_AT + 1000 }
    d.guests[0].last = { ...d.guests[0].last, ctime: 1794965400 + 60, volid: 'backup-new:backup/x' }
    Object.assign(c.guests[0].copies[2], { state: 'synced', why: null })
    expect(states(c, 205, d)[2][1]).toBe('Unknown/none')
  })
  it('a copy that another cluster fills too is unknown with the reason, and nothing is said of its newest backup', () => {
    const c = answer('copy_shared')
    expect(states(c, 205)[1]).toEqual(['Offsite', 'Unknown/none', "Sync job other-to-s3 fills this copy from a place that is not this cluster's: these can be another guest's backups"])
    expect(copyCounts(c, backupsOf())[0]).toMatchObject({ present: 0, verified: 0, states: { unknown: 5 } })
    expect(problems(healthy(), c)).toEqual([205])
  })
  it('a hidden copy that a guest does name is shown once', () => {
    const c = answer('copy_forbidden')
    c.guests[0].copies.push({ ...c.guests[0].copies[0], location: 'pbs-a/copy-s3' })
    expect(states(c, 205).map((x) => x[0])).toEqual(['vault', 'pbs-a/copy-s3'])
  })
  it('a copy concerns only the guests that its own source holds', () => {
    const c = copies((x) => {
      x.locations.push({ ...x.locations[0], key: 'pbs-a/old', store: 'old', label: 'old', storages: ['old'] })
      x.guests[0].copies = [{ ...x.guests[0].copies[0], location: 'pbs-a/old' }]
    })
    expect(states(c, 205).map((x) => x[0])).toEqual(['old'])
    // also when Proxmox lists a backup there that the answer does not know yet
    c.guests[0].copies = []
    const d = healthy()
    expect(states(c, 205, d).map((x) => x[0])).toEqual(['Offsite'])
    d.guests[0].last.volid = 'old:backup/x'
    expect(states(c, 205, d)).toEqual([])
  })
  it('one copy filled from two places is one line, and concerns the guests of both', () => {
    const c = answer('push_elsewhere')
    c.locations.push({ ...c.locations[0], key: 'pbs-a/old', store: 'old' })
    const [job] = c.servers[0].syncs
    c.servers[0].syncs.push({ ...job, id: 'old-too', from: { ...job.from, store: 'old' } })
    for (const g of c.guests) g.copies = g.copies.map((x) => (g.vmid === 210 ? { ...x, location: 'pbs-a/old' } : x))
    expect([205, 210, 240].map((v) => copiesByGuest(c)(v).filter((x) => x.loc.role === 'copy').length)).toEqual([1, 1, 0])
  })
  it('a primary place whose list could not be read makes its guests unknown, with and without a copy', () => {
    expect(problems(healthy(), answer('primary_unread_no_copy'))).toEqual([205])
    expect(copyCounts(answer('primary_unread_no_copy'), backupsOf())).toMatchObject([{ label: 'vault', unread: true, total: 5 }])
    expect(states(answer('primary_unread'), 205)[1]).toEqual(['Offsite', 'Unknown/none', 'vault: The backup server answered with an error (500)'])
    expect(problems(healthy(), answer('primary_unread'))).toEqual([205])
    // 240 has no backup, as Proxmox says of every storage: there is nothing to copy, and it is not counted
    expect(copyCounts(answer('primary_unread'), backupsOf()).map((x) => [x.label, x.total, x.states.unknown])).toEqual([['Offsite', 5, 5], ['vault', 5, 5]])
    expect(copiesByGuest(answer('primary_unread'), backupsOf())(240).map((x) => labels(copyChips(x))[0])).toEqual(['No backup/none', 'Nothing to copy/none'])
    // what the backup server did list stays, whatever Proxmox says
    const listed = copies((c) => { c.guests.find((g) => g.vmid === 240).copies = structuredClone(c.guests[0].copies) })
    expect(copiesByGuest(listed, backupsOf())(240)[0].copy.count).toBe(7)
    // a template without any backup has nothing that could be unknown
    const d = only(backupsOf(), 240)
    Object.assign(d.guests[0], { template: true, late: false })
    expect(problems(d, answer('primary_unread_no_copy'))).toEqual([])
  })
  it('a guest or a copy that the answer leaves out is unknown and counted', () => {
    const c = only(copies(), 205)
    const d = only(backupsOf(), 205, 210)
    expect(states(c, 210)).toEqual([['Offsite', 'Unknown/none', 'The answer about the copies does not name this guest']])
    expect(copyCounts(c, d)[0]).toMatchObject({ total: 2, states: { synced: 1, unknown: 1 } })
    expect(problems(d, c)).toEqual([210])
    c.locations.pop(); c.servers[0].syncs = []; c.guests[0].copies.pop()
    expect(states(c, 210)).toEqual([['Backup servers', 'Copies unknown/none', 'The answer about the copies does not name this guest']])
    const half = copies((x) => { x.guests[0].copies.pop() })
    expect(states(half, 205)[1]).toEqual(['Offsite', 'Unknown/none', 'The answer says nothing about this copy'])
    // a guest that is gone since is not counted
    expect(copyCounts(EXAMPLE, only(backupsOf(), 205))[0].total).toBe(1)
  })

  describe('Proxmox lists a newer backup than the one that was compared', () => {
    const P = 1794942000
    const newer = (dAt, cAt, edit = () => {}) => {
      const d = { ...healthy(), at: dAt }
      d.guests[0].last = { ...d.guests[0].last, ctime: P + 60, verified: null }
      const c = { ...only(copies(), 205), at: cAt }
      edit(d, c)
      return [d, c]
    }
    const first = ([d, c]) => labels(copyChips(copiesByGuest(c, d)(205)[1]))[0]
    it('is no longer "synced"; within the 300 s of the caches it is only not compared yet, and no problem', () => {
      expect([first(newer(P + 1000, P + 999)), first(newer(P + 1000, P + 700)), first(newer(P + 1000, P + 699))]).toEqual(['Not compared yet/none', 'Not compared yet/none', 'Unknown/none'])
      // read after Proxmox's list, or at an unknown time: the caches do not explain it
      expect([first(newer(P + 1000, P + 1000)), first(newer(P + 1000, null)), first(newer(null, P))]).toEqual(['Unknown/none', 'Unknown/none', 'Unknown/none'])
      expect([problems(...newer(P + 1000, P + 700)), problems(...newer(P + 1000, P + 699))]).toEqual([[], [205]])
      expect(copyCounts(newer(P + 1000, P + 700)[1], newer(P + 1000, P + 700)[0])[0].states).toMatchObject({ synced: 0, uncompared: 1 })
      expect(unknowns(...newer(P + 1000, P + 700))).toEqual(['whether the newest backups are copied'])
    })
    it("the primary line then says what Proxmox says of the newest one", () => {
      const [d, c] = newer(P + 1000, P + 700)
      expect(labels(copyChips(copiesByGuest(c, d)(205)[0]))).toEqual(['Not verified/none'])
    })
    it('a newer one on a storage of the copy says nothing about the verification of the primary one', () => {
      const [d, c] = newer(P + 1000, P, (x, y) => { x.guests[0].last.volid = 'offsite:backup/x'; y.locations[1].storages = ['offsite'] })
      expect(copiesByGuest(c, d)(205).map((x) => labels(copyChips(x))[0])).toEqual(['Verified/good', 'Unknown/none'])
    })
    it('the same backup, a storage elsewhere, or no list from Proxmox changes nothing', () => {
      expect(first(newer(P + 1000, P, (d) => { d.guests[0].last.ctime = P }))).toBe('Synced/good')
      expect(first(newer(P + 1000, P, (d) => { d.guests[0].last.volid = 'local:backup/x' }))).toBe('Synced/good')
      expect(first(newer(P + 1000, P, (d) => { d.known = false }))).toBe('Synced/good')
    })
    it('another state stays what it is', () => {
      for (const [state, chip] of [['behind', 'Behind'], ['missing', 'Missing'], ['excluded', 'Excluded']]) expect(first(newer(P + 1000, P, (d, c) => { Object.assign(offsite(c, 205), { state, behind: null }) }))).toMatch(chip)
    })
    it('"waiting" and "syncing" hold within the 300 s; later they are as unknown as "synced"', () => {
      const at = (state, cAt) => { const x = newer(P + 1000, cAt, (d, c) => { offsite(c, 205).state = state }); return [first(x), problems(...x).length] }
      for (const [state, chip] of [['waiting', 'Waiting/none'], ['syncing', 'Syncing/none']]) {
        expect([at(state, P + 700), at(state, P + 699)]).toEqual([[chip, 0], ['Unknown/none', 1]])
      }
    })
    it('a copy with two sources: a newer backup in either of them counts', () => {
      const two = (volid) => newer(P + 1000, P, (d, c) => {
        c.locations.push({ ...c.locations[0], key: 'pbs-a/old', store: 'old', label: 'old', storages: ['old'] })
        const [job] = server(c).syncs
        server(c).syncs.push({ ...job, id: 'old-too', from: { ...job.from, store: 'old' } })
        c.guests[0].copies.push({ ...main(c, 205), location: 'pbs-a/old' })
        d.guests[0].last.volid = volid
      })
      const offsiteOf = ([d, c]) => labels(copyChips(copiesByGuest(c, d)(205).find((x) => x.loc.label === 'Offsite')))[0]
      expect(['old:backup/x', 'backup-a:backup/x', 'local:backup/x'].map((v) => offsiteOf(two(v)))).toEqual(['Unknown/none', 'Unknown/none', 'Synced/good'])
      // the second job fills another place: this copy is not made from "old"
      for (const over of [{ store: 'other' }, { server: 'pbs-b', remote: 'site-b' }]) {
        const [d, c] = two('old:backup/x')
        Object.assign(server(c).syncs[1], { to: { ...server(c).syncs[1].to, ...over } })
        expect(offsiteOf([d, c])).toBe('Synced/good')
      }
      // one source is empty, the other is not: what was said of the copy was said of a backup, and "behind" stays
      const [d3, c3] = two('offsite:backup/x')
      c3.locations[1].storages = ['offsite']
      Object.assign(main(c3, 205), { count: 0, last: null })
      Object.assign(offsite(c3, 205), { state: 'behind', behind: 2 })
      expect(offsiteOf([d3, c3])).toBe('Behind 2/warn')
      // a guest that only the second source holds: the copy is due, and is missed when the answer leaves it out
      const [d, c] = two('local:backup/x')
      c.guests[0].copies = c.guests[0].copies.filter((x) => x.location === 'pbs-a/old')
      expect(states(c, 205, d).map((x) => x.slice(0, 2))).toEqual([['old', 'Verified/good'], ['Offsite', 'Unknown/none']])
      const [d2, c2] = two('local:backup/x')
      Object.assign(main(c2, 205), { count: 0, last: null })
      expect(offsiteOf([d2, c2])).toBe('Synced/good')
      expect(copyCounts(c2, d2)[0].total).toBe(1)
    })
    it('a backup that the copy itself is known to hold is not a newer one', () => {
      const [d, c] = newer(P + 1000, P, (x, y) => { x.guests[0].last.volid = 'offsite:backup/x'; y.locations[1].storages = ['offsite']; offsite(y, 205).last = P + 60 })
      expect(first([d, c])).toBe('Synced/good')
    })
    it('a guest whose first backup the copies do not know yet', () => {
      const pair = (cAt) => newer(P + 1000, cAt, (d, c) => { c.guests[0].copies = [] })
      const get = ([d, c]) => copiesByGuest(c, d)(205).map((x) => [x.loc.label, x.copy.state])
      expect([get(pair(P + 900)), get(pair(P))]).toEqual([[['Offsite', 'uncompared']], [['Offsite', 'unknown']]])
      // the primary one is read and empty, and the copy is not in the answer
      expect(get(newer(P + 1000, P, (d, c) => { Object.assign(main(c, 205), { count: 0, last: null }); c.guests[0].copies.pop() }))).toEqual([['vault', null], ['Offsite', 'unknown']])
      const empty = newer(P + 1000, P, (d, c) => { Object.assign(main(c, 205), { count: 0, last: null }); Object.assign(offsite(c, 205), { count: 0, state: null }) })
      expect(first(empty)).toBe('Unknown/none')
      // read before Proxmox's list: whatever was said of an empty source, it is only not compared yet
      for (const state of [null, 'missing']) {
        const early = newer(P + 1000, P + 900, (d, c) => { Object.assign(main(c, 205), { count: 0, last: null }); Object.assign(offsite(c, 205), { count: 0, state }) })
        expect([first(early), problems(...early)]).toEqual(['Not compared yet/none', []])
      }
    })
    it('a copy of the copy is compared with the first place too; a circle ends', () => {
      const chain = (edit = () => {}) => newer(P + 1000, P, (d, c) => {
        c.locations.push({ ...c.locations[1], key: 'pbs-a/third', store: 'third', label: 'Third', from: 'pbs-a/copy-s3' })
        c.guests[0].copies.push({ ...offsite(c, 205), location: 'pbs-a/third' })
        edit(c)
      })
      const get = ([d, c]) => copiesByGuest(c, d)(205).map((x) => x.copy.state)
      expect(get(chain())).toEqual([null, 'unknown', 'unknown'])
      expect(get(chain((c) => { c.locations[1].from = 'pbs-a/third'; server(c).syncs = [] }))).toEqual([null, 'synced', 'synced'])
    })
  })

  it('unknowns: empty only when both answers were read and everything in them is known', () => {
    const d = healthy()
    expect(unknowns(d, only(copies(), 205))).toEqual([])
    expect(unknowns(d, answer('not_configured'))).toEqual([])
    const alone = only(copies((c) => { c.locations.pop(); c.servers[0].syncs = []; c.guests[0].copies.pop() }), 205)
    expect(unknowns(d, alone)).toEqual([])
    const two = only(copies((c) => { c.locations.push({ ...c.locations[1], key: 'pbs-a/third' }); c.guests[0].copies.push({ ...offsite(c, 205), location: 'pbs-a/third', state: 'unknown' }) }), 205)
    expect(unknowns(d, two)).toEqual(['some copies'])
    expect(unknowns({ ...d, known: false }, null)).toEqual(['the last backups', 'the copies'])
    expect(unknowns(d, null, { loading: true })).toEqual(['the copies, which are still being read'])
    expect(unknowns({ ...d, errors: [{ storage: 'x', error: 'y' }] }, answer('not_configured'))).toEqual(['what is on the storages that could not be read'])
    expect(unknowns({ ...d, jobs_known: false }, answer('not_configured'))).toEqual(['which guests a job covers'])
    const covered = (over) => unknowns({ ...d, guests: [{ ...d.guests[0], covered: null, ...over }] }, answer('not_configured')).length
    expect([covered({}), covered({ template: true })]).toEqual([1, 0])
    expect(unknowns(d, answer('no_collection'))).toEqual(['what the notice above names'])
    expect(unknowns(d, answer('push_elsewhere'))).toEqual([])
    expect(unknowns({ ...d, guests: [] }, answer('second_down'))).toEqual(['some copies'])
    expect(unknowns(d, copies((c) => { offsite(c, 205).state = 'new' }))).toEqual(['some copies'])
    for (const [x, c, q] of [[d, copies(), { old: true }], [{ ...d, stale: true }, copies(), {}], [d, { ...copies(), stale: true }, {}]]) expect(unknowns(x, c, q)).toEqual(['what has changed since the last good answer'])
  })
})

describe('an answer that cannot be shown is an error', () => {
  it('the real ones are accepted, and so is the demonstration', () => {
    for (const name of ['down', 'copy_forbidden', 'push_to_second', 'no_collection', 'not_configured', 'syncing']) expect(checkedCopies(answer(name)).errors).toBeInstanceOf(Array)
    expect(checkedCopies(EXAMPLE)).toBe(EXAMPLE)
    checkedCopies(demoCopies(backups(), AT))
    checkedCopies({ ...copies((c) => { server(c).datastores[0].gc = null }), more: 1 })
  })
  it('one without its lists, or with a part of another kind, is refused', () => {
    for (const x of [null, undefined, 'x', [], {}, { configured: true }, { configured: false }, { configured: true, servers: null, locations: null, guests: null, errors: null }]) expect(() => checkedCopies(x)).toThrow('Unexpected answer')
    const edits = [
      (c) => { c.configured = 'yes' }, (c) => { c.errors = {} }, (c) => { c.errors = [{ location: null }] }, (c) => { c.guests[0].copies = null }, (c) => { c.guests[0] = null },
      (c) => { c.locations[0].storages = null }, (c) => { c.locations[0].label = {} }, (c) => { server(c).syncs[0].from = null }, (c) => { server(c).syncs[0].to = {} }, (c) => { server(c).datastores = undefined },
      (c) => { server(c).datastores[0].verify = 'x' }, (c) => { server(c).datastores[0].stored = { bytes: 'x', at: 1 } }, (c) => { server(c).datastores[0].gc = 5 }, (c) => { server(c).why = {} },
      (c) => { server(c).syncs[0].last.why = {} }, (c) => { main(c, 205).last = 'yesterday' },
    ]
    for (const edit of edits) expect(() => checkedCopies(copies(edit)), String(edit)).toThrow('Unexpected answer')
  })
})

describe('garbage collection', () => {
  const gcs = (c) => server(c).datastores.map((ds) => gcOf(c, 'pbs-a', ds)?.last.state ?? 'no job')
  it('a datastore without a schedule and without a run has no job; one that the server says nothing about is unknown', () => {
    const c = answer('no_collection')
    expect(gcs(c)).toEqual(['no job', 'unknown'])
    expect(lastRuns(backupsOf(), c).items.filter((i) => i.kind === 'Garbage collection').map((i) => [i.label, i.why])).toEqual([['Unknown', "The backup server does not say anything about this datastore's garbage collection"]])
    expect(gcs(EXAMPLE)).toEqual(['ok', 'ok'])
    // a datastore that is no place of this cluster is not in the errors: its own reason says it
    const other = answer('no_collection_elsewhere')
    expect([other.errors, gcs(other)]).toEqual([[], ['ok', 'ok', 'unknown']])
  })
  it('compares the sentence that the API says: api/app/backupcopies.py, NEVER (its test: api/tests/test_bkp02_rules.py)', () => {
    const said = 'No run of this job is recorded'
    expect(readFileSync('api/app/backupcopies.py', 'utf8')).toMatch(new RegExp(`^NEVER = .*"why": "${said}"`, 'm'))
    const gc = { schedule: null, next_run: null, last: { state: 'unknown', started: null, ended: null, why: said } }
    const c = copies()
    expect(gcOf(c, 'pbs-a', { ...server(c).datastores[0], gc })).toBe(null)
  })
  it('a schedule, a next run or a run is a job; without an entry the reason comes from the errors', () => {
    const with_ = (gc) => { const c = copies(); return gcOf(c, 'pbs-a', { ...server(c).datastores[0], gc })?.last?.state ?? 'no job' }
    const none = { schedule: null, next_run: null, last: { state: 'unknown', started: null, ended: null, why: 'No run of this job is recorded' } }
    expect([with_(none), with_(null), with_({ ...none, schedule: 'daily' }), with_({ ...none, next_run: 5 }), with_({ ...none, last: { ...none.last, started: 5 } }), with_({ ...none, last: { ...none.last, state: 'ok' } }), with_({ ...none, last: { ...none.last, why: null } })])
      .toEqual(['no job', 'no job', 'unknown', 'unknown', 'unknown', 'ok', 'unknown'])
    const c = copies((x) => { x.errors = [{ location: 'pbs-a/vault', error: 'refused' }] })
    expect(gcOf(c, 'pbs-a', { ...server(c).datastores[0], gc: null })?.last).toMatchObject({ state: 'unknown', why: 'refused' })
  })
})

describe('labels', () => {
  it('two places with one label say which server they are on', () => {
    const c = answer('push_to_second')
    expect(c.locations.map((l) => labelOf(c, l))).toEqual(['vault (Backup server A)', 'vault (Backup server B)'])
    expect(EXAMPLE.locations.map((l) => labelOf(EXAMPLE, l))).toEqual(['vault', 'Offsite'])
  })
  it('an entry of errors has the label of its place in front, or its key, or nothing', () => {
    const text = (location, error = 'refused.') => errorText(EXAMPLE, { location, error })
    expect([text('pbs-a/copy-s3'), text('pbs-a/other'), text(null, 'The datastore of storage x was not understood')]).toEqual(['Offsite: refused', 'pbs-a/other: refused', 'The datastore of storage x was not understood'])
  })
})

it('short dates carry the year only when it is another one', () => {
  expect(formatDate(1790800000, COPIES_AT)).toBe('30 Sep')
  expect([formatDate(1792350000, COPIES_AT), formatDate(1735689600, COPIES_AT), formatDate(null, COPIES_AT), formatShort(1795055400, COPIES_AT)]).toEqual(['18 Oct', '1 Jan 2025', '—', '19 Nov 02:30'])
})

// ---- BKP-08: the copies of deleted guests ----

describe('deleted guests and their copies', () => {
  const NONE = { ...only(backupsOf(), 205), deleted: [] }
  const LOCAL = { vmid: 270, name: 'lab1', count: 1, node: 'node2', storage: 'local', last: { ctime: 1794500000, size: 1e9, verified: null, encrypted: false, volid: 'local:backup/vzdump-qemu-270-x.vma.zst', location: 'local' } }
  /** Each row: number, name, whether Proxmox lists it, and its lines. */
  const said = (d, c) => deletedRows(d, c).map((r) => [r.key, r.name, !!r.backup, r.copies.map((x) => [x.loc.label, labels(copyChips(x))[0], x.copy.count])])

  it('from both answers, once each, by number', () => {
    expect(said(backupsOf(), EXAMPLE)).toEqual([
      ['vm/250', 'intra1', true, [['vault', 'Verified/good', 3], ['Offsite', 'Synced/good', 3]]],
      ['vm/260', null, false, [['vault', 'No backup/none', 0], ['Offsite', 'Only here/none', 2]]],
    ])
    const [a, b] = deletedRows(backupsOf(), EXAMPLE)
    expect([a.last, a.noRestore]).toEqual([backupsOf().deleted[0].last, null])
    expect([b.last, b.noRestore]).toEqual([{ ctime: 1794510360, size: null, encrypted: true }, 'This cluster has no storage on Offsite'])
  })
  it('a container and a VM of one number are two rows', () => {
    const c = copies((x) => { x.deleted.push({ ...structuredClone(x.deleted[1]), type: 'ct', vmid: 250 }) })
    expect(deletedRows(backupsOf(), c).map((r) => [r.key, r.name])).toEqual([['ct/250', null], ['vm/250', 'intra1'], ['vm/260', null]])
  })
  it('a guest that Proxmox still, or already, has is not a deleted one', () => {
    const c = copies((x) => { x.deleted.push({ ...x.deleted[0], vmid: 205 }) })
    expect(deletedRows(backupsOf(), c).map((r) => r.vmid)).toEqual([250, 260])
  })
  it('one that is in a place with a storage, but not in what Proxmox lists, is not said to have no storage', () => {
    expect(deletedRows({ ...backupsOf(), deleted: [] }, EXAMPLE)[0]).toMatchObject({ name: null, noRestore: 'Proxmox does not list this backup' })
    expect(deletedRows({ ...backupsOf(), known: false, deleted: [] }, EXAMPLE).map((r) => r.vmid)).toEqual([250, 260])
  })
  it('without the second answer, and while it does not say it: what Proxmox lists, and every copy unknown', () => {
    for (const c of [null, undefined, answer('not_configured')]) expect(said(backupsOf(), c)).toEqual([['vm/250', 'intra1', true, []]])
    for (const edit of [(x) => { x.deleted = null }, (x) => { delete x.deleted }]) {
      expect(said(backupsOf(), checkedCopies(copies(edit)))).toEqual([['vm/250', 'intra1', true, [['Offsite', 'Unknown/none', null]]]])
      expect(allCopiesRead(copies(edit))).toBe(false)
    }
    expect(() => checkedCopies(copies((x) => { x.deleted = [{ vmid: 1 }] }))).toThrow('Unexpected answer')
    expect(() => checkedCopies(copies((x) => { x.deleted[0].type = 'host' }))).toThrow('Unexpected answer')
  })
  it('a backup on another storage: no copy when all was read, unknown ones when not', () => {
    const d = { ...NONE, deleted: [LOCAL] }
    const of = (c) => said(d, { ...c, deleted: c.deleted && [] })[0][3]
    expect(of(copies())).toEqual([])
    expect(of(answer('copy_shared'))).toEqual([['Offsite', 'Unknown/none', null]])
    expect(of(answer('down'))).toEqual([['vault', 'Unknown/none', null], ['Backup server A', 'Copies unknown/none', null]])
    expect(of(answer('second_down'))).toEqual([['Backup server B', 'Copies unknown/none', null]])
    expect(of(answer('copy_forbidden'))).toEqual([['copy-s3', 'Unknown/none', null]])
    expect(of(answer('push_elsewhere'))).toEqual([['site-b: vault', 'Not checked/none', null]])
    expect(of(answer('primary_unread'))).toEqual([['vault', 'Unknown/none', null], ['Offsite', 'Unknown/none', null]])
  })
  it('Proxmox lists a backup that the copies were read before: not compared yet, never synced', () => {
    const d = { ...backupsOf(), at: COPIES_AT + 100 }
    d.deleted[0].last.ctime += 86400
    expect(said(d, { ...copies(), at: COPIES_AT })[0][3][1]).toEqual(['Offsite', 'Not compared yet/none', 3])
    expect(said(d, { ...copies((x) => { x.deleted = [] }), at: COPIES_AT })[0][3]).toEqual([['Offsite', 'Not compared yet/none', null]])
    expect(said({ ...d, at: COPIES_AT + 301 }, { ...copies(), at: COPIES_AT })[0][3][1][1]).toBe('Unknown/none')
  })
  it('"not in source" is no state of a guest that exists', () => {
    const c = copies((x) => { offsite(x, 205).state = 'not_in_source' })
    expect(labels(copyChips(copiesByGuest(c)(205)[1]))).toEqual(['Unknown/none'])
    expect(copyCounts(c)[0].states).toMatchObject({ unknown: 1, synced: 0 })
  })
  it('none is said of all copies only when every place was read', () => {
    expect(allCopiesRead(copies((x) => { x.deleted = [] }))).toBe(true)
    for (const name of ['down', 'refused', 'copy_forbidden', 'primary_unread', 'copy_shared', 'push_elsewhere', 'push_failed', 'second_down', 'not_configured']) expect([name, allCopiesRead({ ...answer(name), deleted: [] })]).toEqual([name, false])
    expect([allCopiesRead(null), allCopiesRead({ ...EXAMPLE, stale: true })]).toEqual([false, false])
  })
  it('they change no count, no order and no problem', () => {
    const [with_, without] = [copies(), copies((x) => { x.deleted = [] })]
    const all = (c) => [copyCounts(c, backupsOf()), verifiedCount(backupsOf(), c), unknowns(backupsOf(), c), guestRows(backupsOf(), c, { problems: true }).map((g) => g.vmid)]
    expect(all(with_)).toEqual(all(without))
  })
  it('the example cluster: its two deleted guests are in both places, with fewer restore points in the copy', () => {
    const file = JSON.parse(readFileSync(new URL('../../fixtures/clu-01-synthetic/backups-acme-lab.json', import.meta.url), 'utf8'))
    expect(said(file.data, demoCopies(file.data, file.fetched_at))).toEqual([
      ['vm/226', 'intranet1', true, [['store1', 'Verified/good', 3], ['Offsite', 'Synced/good', 2]]],
      ['vm/239', null, true, [['store1', 'Verified/good', 1], ['Offsite', 'Synced/good', 1]]],
    ])
  })
})
