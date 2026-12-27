// SPDX-License-Identifier: AGPL-3.0-or-later
// Independent review of BKP-08. A test named test_regression_... is a finding that was fixed.
import { describe, expect, it } from 'vitest'
import { answer, backupsOf, copies } from '../../e2e/bkp03-data.mjs'
import { allDeletedRead, copyChips, copyState, deletedRows, noBackupServer, noticeErrors } from './backupCopies'

const LOCAL = { vmid: 260, name: 'old2', count: 1, node: 'node2', storage: 'local', last: { ctime: 1794500000, size: 1e9, verified: null, encrypted: false, volid: 'local:backup/vzdump-qemu-260-x.vma.zst', location: 'local' } }
const row = (d, c, key = 'vm/260') => deletedRows(d, c).find((r) => r.key === key)
const chips = (r) => r.copies.map((x) => `${x.loc.label}: ${copyChips(x)[0].label}`)
/** copies() with a second copy of vault beside Offsite; `second`: what it says of guest 260. */
const sibling = (second) => copies((c) => {
  const loc = structuredClone(c.locations.find((l) => l.role === 'copy'))
  c.locations.push({ ...loc, key: 'pbs-a/fourth', store: 'fourth', label: 'fourth', via: 'second' })
  const job = structuredClone(c.servers[0].syncs[0])
  c.servers[0].syncs.push({ ...job, id: 'second', to: { ...job.to, store: 'fourth' } })
  c.deleted[1].copies.push({ ...c.deleted[1].copies[1], location: 'pbs-a/fourth', ...second })
})

describe('"Only here" is true', () => {
  it('when every place was read and no other holds the guest', () => expect(chips(row(backupsOf(), copies()))).toEqual(['vault: No backup', 'Offsite: Only here']))
  it('test_regression_only_here_or_restore: not when two copies hold the guest', () => {
    expect(chips(row(backupsOf(), sibling({}))).filter((x) => x.includes('Only here'))).toEqual([])
  })
  it('test_regression_only_here_or_restore: not beside a copy that was not read', () => {
    const c = sibling({ state: 'unknown', count: null, first: null, last: null, why: 'x' })
    c.errors.push({ location: 'pbs-a/fourth', error: 'x' })
    expect(chips(row(backupsOf(), c))).not.toContain('Offsite: Only here')
  })
  it('test_regression_only_here_or_restore: not when Proxmox lists a backup of the guest on another storage', () => {
    const d = { ...backupsOf(), deleted: [...backupsOf().deleted, LOCAL] }
    expect(chips(row(d, copies()))).not.toContain('Offsite: Only here')
  })
  it('test_regression_only_here_or_restore: not when what Proxmox lists is unknown, or a storage was not read', () => {
    for (const d of [{ ...backupsOf(), known: false, deleted: [] }, { ...backupsOf(), errors: [{ node: 'node2', storage: 'local', error: 'x' }] }]) {
      expect(chips(row(d, copies()))).not.toContain('Offsite: Only here')
    }
  })
})

describe('the rule of "Only here": without one of its four conditions it is "Not in source"', () => {
  /** What the row of 260 says of the copy Offsite. */
  const offsite = (d, c, q) => copyChips(deletedRows(d, c, q).find((r) => r.key === 'vm/260').copies.find((x) => x.loc.label === 'Offsite'))[0]
  const [ONLY, NOT] = [{ label: 'Only here', tone: 'none' }, { label: 'Not in source', tone: 'none' }]
  const d = (over = {}) => ({ ...backupsOf(), ...over })

  it('1: every copy was read', () => {
    expect(offsite(d(), copies())).toEqual(ONLY)
    // Each of these answers has the guest in Offsite, as the only place that is known to hold it.
    const forbidden = copies((c) => { c.errors.push({ location: 'pbs-a/fourth', error: 'The token has no right to read this' }) })
    const elsewhere = copies((c) => {
      c.servers[0].syncs.push({ ...structuredClone(answer('push_elsewhere').servers[0].syncs[0]) })
    })
    for (const [what, c] of Object.entries({ forbidden, elsewhere, second_down: answer('second_down'), stale: { ...copies(), stale: true } })) {
      expect([what, offsite(d(), c)]).toEqual([what, NOT])
    }
    expect(offsite(d(), copies(), { old: true })).toEqual(NOT) // the last refresh of one of the answers failed
    expect(offsite(d(), copies(), { old: false })).toEqual(ONLY)
  })
  it('2: no other place in the row holds the guest, or may hold it', () => {
    expect(chips(row(d(), sibling({})))).toEqual(['vault: No backup', 'Offsite: Not in source', 'fourth: Not in source'])
    expect(offsite(d(), sibling({ state: 'unknown', count: null, first: null, last: null, why: 'x' }))).toEqual(NOT)
    expect(offsite(d(), sibling({ state: 'unknown', count: 0, first: null, last: null, why: 'x' }))).toEqual(ONLY)
  })
  it('3: what Proxmox lists was read', () => {
    for (const over of [{ known: false, deleted: [] }, { errors: [{ storage: 'local', error: 'x' }] }, { stale: true }]) expect([over, offsite(d(over), copies())]).toEqual([over, NOT])
  })
  it('4: Proxmox lists no backup of the number anywhere else', () => {
    const lists = (over) => d({ deleted: [...backupsOf().deleted, { ...LOCAL, ...over }] })
    expect(offsite(lists({}), copies())).toEqual(NOT)
    // The other type of the number: Proxmox does not tell them apart in its list.
    const lxc = lists({ last: { ...LOCAL.last, volid: 'local:backup/vzdump-lxc-260-x.tar.zst' } })
    expect(deletedRows(lxc, copies()).map((r) => r.key)).toEqual(['vm/250', 'ct/260', 'vm/260'])
    expect(offsite(lxc, copies())).toEqual(NOT)
  })
  it('4: a storage on the copy itself is not another place, unless Proxmox counts more than the copy holds', () => {
    const c = copies((x) => { x.locations.find((l) => l.label === 'Offsite').storages.push('direct') })
    const last = c.deleted[1].copies[1].last
    const lists = (count) => d({ deleted: [...backupsOf().deleted, { ...LOCAL, storage: 'direct', count, last: { ...LOCAL.last, ctime: last, volid: 'direct:backup/vm/260/x' } }] })
    expect([1, 2, 3].map((n) => offsite(lists(n), c).label)).toEqual(['Only here', 'Only here', 'Not in source'])
  })
  it('a copy of a copy: the first is not the only place, and the one made from it is compared as usual', () => {
    const c = sibling({ state: 'synced', behind: 0 })
    Object.assign(c.locations.at(-1), { from: 'pbs-a/copy-s3' })
    c.servers[0].syncs.at(-1).from.store = 'copy-s3'
    expect(chips(row(d(), c))).toEqual(['vault: No backup', 'Offsite: Not in source', 'fourth: Synced'])
  })
  it('the page decides, not the API: a state of that name in the answer is unknown', () => {
    expect([copyState({ state: 'only_here' }), copyState({ state: 'not_in_source' })]).toEqual(['unknown', 'not_in_source'])
  })
})

describe('a cluster without a backup server', () => {
  const none = (over = {}) => ({ ...answer('not_configured'), ...over })
  it('nothing was left unread when Proxmox\'s list and all its storages were read', () => {
    expect([noBackupServer(none()), allDeletedRead(backupsOf(), none())]).toEqual([true, true])
    for (const d of [{ known: false, deleted: [] }, { errors: [{ storage: 'local', error: 'x' }] }, { stale: true }]) expect([d, allDeletedRead({ ...backupsOf(), ...d }, none())]).toEqual([d, false])
    expect(allDeletedRead(backupsOf(), none(), { old: true })).toBe(false)
  })
  it('it is not known without a good answer that says so: none, an old one, one with an error, one without the key', () => {
    const { deleted, ...older } = none()
    expect(deleted).toBe(null)
    for (const c of [null, undefined, older, none({ stale: true }), none({ errors: [{ location: null, error: 'x' }] }), copies(), copies((x) => { x.deleted = null })]) expect(noBackupServer(c)).toBe(false)
    for (const c of [null, older, none({ stale: true }), none({ errors: [{ location: null, error: 'x' }] }), copies((x) => { x.deleted = null })]) expect(allDeletedRead(backupsOf(), c)).toBe(false)
  })
})

it('a server that was not read is named in `errors`, and the notice leaves it to the server\'s own row', () => {
  const c = answer('second_down')
  expect(c.errors).toEqual([{ location: 'pbs-b', error: 'The backup server does not answer' }])
  c.errors.push({ location: 'pbs-a/copy-s3', error: 'x' })
  expect(noticeErrors(c)).toEqual([{ location: 'pbs-a/copy-s3', error: 'x' }])
  expect([noticeErrors(null), noticeErrors(copies())]).toEqual([[], []])
})

describe('rows', () => {
  it('Restore: what Proxmox lists is unknown when its list, or one of its storages, was not read', () => {
    const why = (d) => row(d, copies(), 'vm/250').noRestore
    expect(why({ ...backupsOf(), known: false, deleted: [] })).toBe('What Proxmox lists is unknown')
    expect(why({ ...backupsOf(), deleted: [], errors: [{ storage: 'backup-a', error: 'x' }] })).toBe('What Proxmox lists is unknown')
    expect(why({ ...backupsOf(), deleted: [] })).toBe('Proxmox does not list this backup')
    // What is known of the places does not depend on Proxmox's list.
    expect(row({ ...backupsOf(), known: false, deleted: [] }, copies()).noRestore).toBe('This cluster has no storage on Offsite')
  })
  it('a guest that the answer does not name: a copy is unknown for the reason that its source, or the source of that, was not read', () => {
    const c = sibling({})
    Object.assign(c.locations.at(-1), { from: 'pbs-a/copy-s3' })
    c.servers[0].syncs.at(-1).from.store = 'copy-s3'
    Object.assign(c, { deleted: [], errors: [{ location: 'pbs-a/vault', error: 'It was not read' }] })
    const said = row({ ...backupsOf(), deleted: [LOCAL] }, c).copies
    expect(said.map((x) => [x.loc.label, copyChips(x)[0].label, x.copy.why])).toEqual(['vault', 'Offsite', 'fourth'].map((l) => [l, 'Unknown', 'It was not read']))
  })
  it('"Nothing to copy" needs no second sentence; a copy that was not read keeps its reason', () => {
    const why = 'The source holds no backup of this guest to compare with'
    const of = (second) => row(backupsOf(), sibling({ state: 'unknown', first: null, last: null, why, ...second })).copies[2]
    expect([copyChips(of({ count: 0 }))[0].label, of({ count: 0 }).copy.why]).toEqual(['Nothing to copy', null])
    expect(of({ count: null }).copy.why).toBe(why)
  })
  it('test_regression_only_here_or_restore: "Proxmox does not list this backup" is not said when its list could not be read', () => {
    expect(row({ ...backupsOf(), known: false, deleted: [] }, copies(), 'vm/250').noRestore).not.toBe('Proxmox does not list this backup')
  })
  it('Proxmox counts by number alone: the other type of a number it lists has a row of its own that cannot be restored', () => {
    const c = copies((x) => { x.deleted.unshift({ ...structuredClone(x.deleted[0]), type: 'ct' }) })
    expect(deletedRows(backupsOf(), c).map((r) => [r.key, r.noRestore])).toEqual([['ct/250', 'This cluster cannot restore it from here'], ['vm/250', null], ['vm/260', 'This cluster has no storage on Offsite']])
  })
  it('a restorable row stays so with every answer about the copies', () => {
    for (const c of [null, copies(), answer('down'), answer('copy_shared'), answer('copy_forbidden'), answer('not_configured'), copies((x) => { x.deleted = null }), copies((x) => { x.deleted = [] })]) {
      expect(row(backupsOf(), c, 'vm/250')).toMatchObject({ noRestore: null, backup: backupsOf().deleted[0] })
    }
  })
  it('the last backup of a row that Proxmox does not list is the newest of all copies, and a storage at any of them counts', () => {
    const newer = sibling({ last: 1794600000, encrypted: false })
    expect(row(backupsOf(), newer)).toMatchObject({ last: { ctime: 1794600000, encrypted: false }, noRestore: 'This cluster has no storage on fourth' })
    newer.locations.find((l) => l.label === 'Offsite').storages.push('direct')
    expect(row(backupsOf(), newer).noRestore).toBe('Proxmox does not list this backup')
  })
})
