// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// BKP-01: what the Backups page says about GET /cluster/backups. Pure, so every state is tested without a browser. Two
// rules: what could not be read is "unknown", never good news; and late guests are counted as the cluster tile counts
// them (the API's backup_freshness: guests that are not templates and have no backup from the last `hours`).

/**
 * @typedef {{ storage: string, state: 'sign_in'|'part', text: string }} Unread a storage that was not read for this person, or not read whole
 * @typedef {{ ctime: number, size: number|null, verified: 'ok'|'failed'|null, encrypted: boolean|null, volid: string, location: string }} LastBackup
 * @typedef {{ vmid: number, name: string|null, node: string, type: string, template: boolean, count: number, late: boolean,
 *   last: LastBackup|null, jobs: string[], covered: boolean|null, late_why?: string|null, late_job?: string|null, due?: number|null,
 *   unknown?: string|null }} GuestBackups `unknown`: why nothing can be said about it; `last` is then only the newest that was found, and `late` says nothing
 * @typedef {{ vmid: number, name: string|null, count: number, last: LastBackup, node: string, storage: string }} DeletedBackups
 * @typedef {{ state: 'ok'|'warnings'|'failed'|'running'|'unknown', started: number|null, ended: number|null, upid: string|null, why: string|null }} JobRun
 * @typedef {{ id: string, comment: string|null, enabled: boolean, schedule: string|null, next_run: number|null, storage: string|null,
 *   mode: string|null, all: boolean, pool: string|null, node: string|null, exclude: number[], guests: number[], last: JobRun|null }} BackupJob
 * @typedef {{ known: boolean, why: string|null, hours: number, guests: GuestBackups[], deleted: DeletedBackups[], jobs: BackupJob[],
 *   jobs_known: boolean, jobs_why: string|null, errors: Array<{ storage: string, error: string }>, unread?: Unread[], at?: number|null, stale?: boolean }} ClusterBackups
 */

/** @typedef {'unknown'|'template'|'never'|'late'|'fresh'} Freshness */

/** @param {GuestBackups} g @param {boolean} known whether the backups could be read at all @returns {Freshness} */
export function freshness(g, known) {
  if (!known) return 'unknown'
  if (g.template) return 'template'
  if (g.unknown) return 'unknown'
  if (!g.last) return 'never'
  return g.late ? 'late' : 'fresh'
}

/** Something was not read, so what is not listed may still be there. @param {ClusterBackups} d */
export const hasGaps = (d) => d.errors.length > 0 || !!d.unread?.length

/** How many guests nothing can be said about, of those that the summary counts. @param {ClusterBackups} d */
export const notKnown = (d) => (d.known ? d.guests.filter((g) => !g.template && freshness(g, true) === 'unknown').length : 0)

/** Why nothing can be said about a guest, to follow words that say so already. @param {GuestBackups} g */
export const unknownWhy = (g) => (g.unknown ? g.unknown.replace(/^not known: /, '') : null)

/** The API's CLOCK_SLACK_S: a backup dated further ahead than this says nothing about its age. */
const CLOCK_SLACK_S = 600
/** @param {LastBackup|null|undefined} last @param {number|null|undefined} at when the backups were read */
export const inFuture = (last, at) => !!last && at != null && last.ctime > at + CLOCK_SLACK_S

const failedVerify = (g) => g.last?.verified === 'failed'

/**
 * Proxmox counts a disabled job as covering its guests. A guest it calls covered, that no enabled job selects, is backed
 * up by nothing. Said only when there is a disabled job that explains it.
 * @param {ClusterBackups} d @returns {(g: GuestBackups) => boolean}
 */
export const onlyDisabled = (d) => {
  const possible = d.jobs_known && d.jobs.some((j) => !j.enabled)
  return (g) => possible && g.covered === true && g.jobs.length === 0
}

/** 0 is the worst. A template is a problem only when its backup failed verification. @param {GuestBackups} g @param {boolean} known @param {(g: GuestBackups) => boolean} [paused] @param {number|null} [at] */
export function problemRank(g, known, paused = () => false, at = null) {
  const f = freshness(g, known)
  if (f === 'never') return 0
  if (f === 'late') return 1
  if (known && (failedVerify(g) || inFuture(g.last, at))) return 2
  if ((g.covered === false || paused(g)) && !g.template) return 3
  return g.template ? 5 : 4
}

/**
 * The summary line's figures. null: not known, so the page must say "unknown" and not 0. `late + never` is the cluster
 * tile's "not backed up".
 * @param {ClusterBackups} d
 */
export function summarize(d) {
  const real = d.guests.filter((g) => !g.template)
  const n = (f) => (d.known ? real.filter((g) => freshness(g, true) === f).length : null)
  return {
    total: real.length, templates: d.guests.length - real.length,
    fresh: n('fresh'), late: n('late'), never: n('never'),
    freshFailed: d.known ? real.filter((g) => freshness(g, true) === 'fresh' && failedVerify(g)).length : null,
    // One guest whose coverage could not be read makes the count unknown, not smaller.
    uncovered: real.some((g) => g.covered == null) ? null : real.filter((g) => g.covered === false).length,
    paused: real.filter(onlyDisabled(d)).length,
  }
}

/** Guests no job covers, as Proxmox reports them. @param {ClusterBackups} d */
export function notCovered(d) {
  const rows = d.guests.filter((g) => g.covered === false)
  return { guests: rows.filter((g) => !g.template), paused: d.guests.filter((g) => !g.template && onlyDisabled(d)(g)), templates: rows.filter((g) => g.template), unknown: d.guests.some((g) => g.covered == null) }
}

const names = (ids, nameOf) => ids.map(nameOf).join(', ')

/** Which guests a job selects, in words. @param {BackupJob} j @param {(vmid: number) => string} nameOf */
export function selectionText(j, nameOf) {
  const on = j.node ? `, only on ${j.node}` : ''
  const not = j.exclude?.length ? ` except ${names(j.exclude, nameOf)}` : ''
  if (j.all) return `All guests${not}${on}`
  if (j.pool) return `Pool ${j.pool}${on}`  // Proxmox ignores the exclusions of a pool job
  return `Chosen guests${on}`
}

/** A job's short name: its comment, or its id. @param {BackupJob|undefined} j @param {string} id */
export const jobLabel = (j, id) => j?.comment?.trim() || id

const RUN = { ok: 'OK', warnings: 'Warnings', failed: 'Failed', running: 'Running', unknown: 'Unknown' }
/**
 * A job's last result. Anything but a state we know is "unknown": never "ok" by default.
 * @param {JobRun|null|undefined} r
 */
export function runOf(r) {
  const state = r && Object.hasOwn(RUN, r.state) ? r.state : 'unknown'
  return { state, label: state === 'ok' && r?.why ? 'OK, with warnings' : RUN[state], why: r?.why ?? (state === 'unknown' ? 'No scheduled run of this job could be identified' : null) }
}

/**
 * A deleted guest's backup as RestoreDialog takes it. Containers cannot be restored here (as on the Storage page).
 * @param {DeletedBackups} d
 */
export const restorable = (d) => ({ ...d.last, node: d.node, storage: d.storage })
/** @param {DeletedBackups} d */
export const isContainerBackup = (d) => /vzdump-lxc-|backup\/ct\//.test(d.last?.volid ?? '')
