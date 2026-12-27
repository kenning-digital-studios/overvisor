// SPDX-License-Identifier: AGPL-3.0-or-later
// BKP-03: GET /cluster/backup-copies for the tests, always made from the contract's own example file, with the
// GET /cluster/backups answer of the same guests. Names and ids are the example's or invented.
import { readFileSync } from 'node:fs'

export const EXAMPLE = JSON.parse(readFileSync(new URL('../fixtures/bkp02-contract.example.json', import.meta.url), 'utf8'))
/** What the route really answers in each state: made by e2e/bkp03_answers.py, which also checks that it still does. */
const ANSWERS = JSON.parse(readFileSync(new URL('./bkp03-answers.json', import.meta.url), 'utf8'))
/** A fresh copy of one of them. */
export const answer = (name) => structuredClone(ANSWERS[name])
export const AT = 1794997200 // 2026-11-18 10:20 UTC: after guest 215's extra backup of the morning, before the next sync

/** A fresh copy of the example, changed by `edit`. */
export function copies(edit = () => {}) {
  const c = structuredClone(EXAMPLE)
  edit(c)
  return c
}
/** Only these guests of an answer. */
export const only = (d, ...vmids) => ({ ...d, guests: d.guests.filter((g) => vmids.includes(g.vmid)) })

const NAMES = { 205: 'db1', 210: 'erp1', 215: 'wiki1', 220: 'old1', 230: 'scratch1', 240: 'new1' }
/** The two that no longer exist: 250 is in both places, 260 only in the copy, where Proxmox cannot see it. */
const DELETED = [{ vmid: 250, name: 'intra1', count: 3, node: 'node1', storage: 'backup-a', last: { ctime: 1794596700, size: 12_000_000_000, verified: 'ok', encrypted: true, volid: 'backup-a:backup/vm/250/x', location: 'vault on 10.20.0.44' } }]
/** What Proxmox VE lists for the example's guests: 240 has no backup, the others what the primary copy says. */
export const backupsOf = (c = EXAMPLE) => ({
  known: true, why: null, hours: 36, jobs_known: true, jobs_why: null, errors: [], deleted: structuredClone(DELETED),
  guests: Object.entries(NAMES).map(([id, name], i) => {
    const vmid = Number(id)
    const main = c.guests.find((g) => g.vmid === vmid)?.copies[0]
    return {
      vmid, name, node: `node${(i % 5) + 1}`, type: 'qemu', template: false, count: main?.count ?? 0, late: !main, jobs: ['backup-d4976eeb-6649'], covered: true,
      last: main ? { ctime: main.last, size: 21_000_000_000, verified: main.verified, encrypted: main.encrypted, volid: `backup-a:backup/vm/${vmid}/x`, location: 'vault on 10.20.0.44' } : null,
    }
  }),
  jobs: [{
    id: 'backup-d4976eeb-6649', comment: 'Every night (all guests; since the move to the new server)', enabled: true, schedule: '19:00', next_run: 1795028400, storage: 'backup-a', mode: 'snapshot',
    all: true, pool: null, node: null, exclude: [], guests: [205, 210, 215, 220, 230, 240], last: { state: 'ok', started: 1794942000, ended: 1794942600, upid: null, why: null },
  }],
})
