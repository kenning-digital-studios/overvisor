// SPDX-License-Identifier: AGPL-3.0-or-later
// BKP-01: one invented GET /cluster/backups answer in the contract's shape, with every case the page has a text for. The
// unit tests and the browser tests of the page's states start from it; names and ids are the example cluster's.
export const AT = 1791188200 // 2026-10-05 08:16:40 UTC
const H = 3600

const last = (hoursAgo, vmid, over = {}) => ({
  ctime: AT - hoursAgo * H, size: 21_000_000_000, verified: 'ok', encrypted: true, volid: `backup-a-enc:backup/vm/${vmid}/x`, location: 'backup-a', ...over,
})
const guest = (vmid, name, node, over = {}) => ({
  vmid, name, node, type: 'qemu', template: false, count: 7, late: false, last: last(8, vmid), jobs: ['backup-nightly'], covered: true, ...over,
})
const job = (id, over = {}) => ({
  id, comment: null, enabled: true, schedule: '02:00', next_run: AT + 18 * H, storage: 'backup-a-enc', mode: 'snapshot', all: false, pool: null, node: null,
  exclude: [], guests: [], last: { state: 'ok', started: AT - 8 * H, ended: AT - 7 * H, upid: null, why: null }, ...over,
})

export const backups = () => ({
  known: true, why: null, hours: 36, jobs_known: true, jobs_why: null, errors: [],
  guests: [
    guest(218, 'shop1', 'node2'),
    guest(210, 'erp1', 'node5', { late: true, last: last(80, 210) }),
    guest(224, 'files1', 'node1', { last: last(9, 224, { verified: 'failed' }) }),
    guest(251, 'web1', 'node1', { late: true, last: null, count: 0, jobs: [], covered: false }),
    guest(214, 'crm1', 'node4', { last: last(20, 214, { verified: null, encrypted: false }), jobs: [], covered: false }),
    guest(901, 'ubuntu-template', 'node1', { template: true, last: null, count: 0, jobs: [], covered: false }),
  ],
  deleted: [
    { vmid: 330, name: 'oldshop1', count: 3, last: last(900, 330, { volid: 'backup-a-enc:backup/vm/330/2026-08-28T20:16:40Z' }), node: 'node1', storage: 'backup-a-enc' },
    { vmid: 331, name: null, count: 1, last: last(2000, 331, { verified: null, encrypted: false, volid: 'local:backup/vzdump-lxc-331-2026_07_14-00_16_40.tar.zst', location: 'local' }), node: 'node3', storage: 'local' },
  ],
  jobs: [
    job('backup-nightly', { comment: 'Nightly', all: true, exclude: [214, 251], guests: [210, 218, 224], last: { state: 'failed', started: AT - 8 * H, ended: AT - 7 * H, upid: 'UPID:node2:00000FA0:00002328:6AC20000:vzdump::root@pam:', why: 'node2: job errors' } }),
    job('backup-weekly', { schedule: 'sun 04:00', next_run: null, guests: [218], last: { state: 'unknown', started: null, ended: null, upid: null, why: 'Two jobs started in the same second' } }),
    job('backup-old', { enabled: false, next_run: null, pool: 'archive', node: 'node3', last: null }),
  ],
})

/** Without an ops token: jobs and coverage are still read with the read token. */
export const noOpsToken = () => {
  const d = backups()
  return { ...d, known: false, why: 'Backups are listed with the ops token, which this cluster does not have', deleted: [], guests: d.guests.map((g) => ({ ...g, last: null, count: 0, late: false })) }
}
/** Neither the jobs nor Proxmox's list of guests without a job could be read. */
export const noJobsRead = () => {
  const d = backups()
  return { ...d, jobs: [], jobs_known: false, jobs_why: 'Proxmox answered 403', guests: d.guests.map((g) => ({ ...g, jobs: [], covered: null })) }
}
