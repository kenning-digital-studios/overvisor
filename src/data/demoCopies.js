// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// BKP-03: an invented backup server for the example cluster, made from its GET /cluster/backups answer: every guest's
// backups are in "store1" and copied to a second datastore each morning, with one guest behind, one missing and one left
// out. The example data and the tests' mock API both answer with it; a live build does not contain it.

const DAY = 86400
const HOUR = 3600
const BEHIND = 242 // jobs1
const MISSING = 261 // cache1
const EXCLUDED = 902 // windows-server

/** What the API says when no backup server is connected. */
export const NOT_CONNECTED = { configured: false, why: "No backup server is connected for this cluster's storages", servers: [], locations: [], guests: [], deleted: null, errors: [] }

/** @param {any} b the data of /cluster/backups @param {number} at when it was read @returns {import('../lib/backupCopies').BackupCopies} */
export function demoCopies(b, at) {
  const newest = Math.max(...b.guests.map((g) => g.last?.ctime ?? 0))
  // The night after the newest backup (of the 20:00 run): the daily jobs run between 01:30 and 06:10, the copy's garbage collection on Saturdays.
  const night = (h) => Math.round((Math.floor(newest / HOUR) + h + 4) * HOUR)
  const next = (t) => { let n = t; while (n <= at) n += DAY; return n }
  const run = (h, minutes, schedule) => ({ schedule, next_run: next(night(h) + DAY), last: { state: 'ok', started: night(h), ended: night(h) + minutes * 60, why: null } })
  // The last Saturday 09:00 before that night (day 0 of the clock was a Thursday).
  const nine = night(9) - DAY
  const saturday = nine - ((Math.floor(nine / DAY) + 5) % 7) * DAY
  const weekly = { schedule: 'sat 09:00', next_run: saturday + 7 * DAY, last: { state: 'ok', started: saturday, ended: saturday + 15 * 60, why: null } }
  /** @param {any} g @returns {any[]} */
  const copies = (g) => {
    if (!g.last) return []
    const { ctime, verified, encrypted } = g.last
    const main = { location: 'pbs-a/store1', count: g.count, first: ctime - (g.count - 1) * DAY, last: ctime, verified, encrypted, state: null, behind: null, why: null }
    const none = { count: 0, first: null, last: null, verified: null, encrypted: null }
    const copy = g.vmid === MISSING ? { ...none, state: 'missing', behind: g.count, why: 'No backup of this guest is in the copy, though a sync has run since its first backup' }
      : g.vmid === EXCLUDED ? { ...none, state: 'excluded', behind: null, why: "The sync job's group filter leaves this guest out" }
        : g.vmid === BEHIND ? { count: g.count - 1, first: main.first, last: ctime - DAY, verified: null, encrypted, state: 'behind', behind: 1, why: "The last sync ended without this guest's newest backup" }
          : { count: g.count, first: main.first, last: ctime, verified: null, encrypted, state: 'synced', behind: 0, why: null }
    return [main, { location: 'pbs-a/copy-s3', ...copy }]
  }
  /** A deleted guest: the copy keeps fewer of its restore points. @param {any} g */
  const kept = (g) => {
    const [main, copy] = copies(g)
    const count = Math.max(1, g.count - 1)
    return [main, { ...copy, count, first: main.last - (count - 1) * DAY }]
  }
  const storages = ['backup-a', 'backup-a-enc', 'backup-b-enc']
  return {
    configured: true, why: null, errors: [],
    servers: [{
      id: 'pbs-a', name: 'Backup server A', known: true, why: null, version: '4.2.16',
      datastores: [
        {
          store: 'store1', backend: 'filesystem', disk: { used: 3000e9, total: 12000e9, avail: 9000e9 }, stored: { bytes: 2700e9, at: night(4.75) + 25 * 60 },
          verify: [{ id: 'verify-store1', ...run(1.5, 40, '01:30') }], prune: [{ id: 'prune-store1', ...run(3.25, 3, '03:15') }], gc: run(4.75, 25, '04:45'),
        },
        {
          store: 'copy-s3', backend: 's3', disk: { used: 50e9, total: 200e9, avail: 140e9 }, stored: { bytes: 2400e9, at: weekly.last.ended },
          verify: [], prune: [{ id: 'copy-prune', ...run(6 + 1 / 6, 2, '06:10') }], gc: weekly,
        },
      ],
      syncs: [{
        id: 'store1-to-s3', from: { remote: null, server: 'pbs-a', store: 'store1', ns: '' }, to: { remote: null, server: 'pbs-a', store: 'copy-s3', ns: '' }, direction: 'pull', ...run(2.5, 90, '02:30'),
        limits: { group_filter: [`exclude:group:vm/${EXCLUDED}`], max_depth: null, encrypted_only: false, verified_only: false },
      }],
    }],
    locations: [
      { key: 'pbs-a/store1', server: 'pbs-a', store: 'store1', ns: '', role: 'primary', label: 'store1', storages, via: null, from: null },
      { key: 'pbs-a/copy-s3', server: 'pbs-a', store: 'copy-s3', ns: '', role: 'copy', label: 'Offsite', storages: [], via: 'store1-to-s3', from: 'pbs-a/store1' },
    ],
    guests: b.guests.map((g) => ({ vmid: g.vmid, copies: copies(g) })),
    deleted: b.deleted.filter((g) => storages.includes(g.storage)).map((g) => ({ type: 'vm', vmid: g.vmid, copies: kept(g) })),
  }
}
