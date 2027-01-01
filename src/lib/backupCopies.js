// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// BKP-03: what the Backups page says about GET /cluster/backup-copies: where each guest's backups are, whether every copy
// is current, and whether the backup server's jobs ran. Pure. The rule of lib/backups.js holds here too: what could not be
// read, or is not understood, is "unknown" and never good news.
import { freshness, hasGaps, isContainerBackup, onlyDisabled, problemRank, runOf } from './backups'
import { formatTimestamp } from './time'

/**
 * @typedef {{ state: string, started: number|null, ended: number|null, why: string|null }} PbsRun
 * @typedef {{ id: string, schedule: string|null, next_run: number|null, last: PbsRun|null }} PbsJob
 * @typedef {{ store: string, backend: string|null, disk: { used: number|null, total: number|null, avail: number|null }|null,
 *   stored: { bytes: number, at: number }|null, verify: PbsJob[], prune: PbsJob[], gc: Omit<PbsJob, 'id'>|null }} Datastore
 * @typedef {{ remote: string|null, server: string|null, store: string, ns: string }} End `remote`: null for the job's own server; `server`: null when it is not set up here
 * @typedef {{ id: string, from: End, to: End, direction: string,
 *   schedule: string|null, next_run: number|null, last: PbsRun|null, limits: any }} SyncJob
 * @typedef {{ id: string, name: string, known: boolean, why: string|null, version: string|null, datastores: Datastore[], syncs: SyncJob[] }} BackupServer
 * @typedef {{ key: string, server: string, store: string, ns: string, role: 'primary'|'copy', label: string, storages: string[],
 *   via: string|null, from: string|null, unread?: boolean }} Location `from`: the first place it is filled from; `unread`: only in the places that this file adds
 * @typedef {{ location: string, count: number|null, first: number|null, last: number|null, verified: 'ok'|'failed'|null, encrypted: boolean|null,
 *   state: string|null, behind: number|null, why: string|null }} Copy
 * @typedef {{ configured: boolean, why: string|null, servers: BackupServer[], locations: Location[], guests: Array<{ vmid: number, copies: Copy[] }>,
 *   deleted?: Array<{ type: 'vm'|'ct', vmid: number, copies: Copy[] }>|null, errors: Array<{ location: string|null, error: string }>, at?: number|null, stale?: boolean }} BackupCopies
 * @typedef {import('./backups').GuestBackups} GuestBackups
 * @typedef {import('./backups').ClusterBackups} ClusterBackups
 * @typedef {'good'|'warn'|'bad'|'none'} Tone
 * @typedef {{ label: string, tone: Tone }} Chip
 */

/**
 * Two are the page's own. `uncompared`: Proxmox lists a backup so new that the copies were not read since. `unchecked`: a push
 * sends the backups to a server that is not set up here, and as far as the job says all is well.
 */
const COPY_STATES = ['synced', 'uncompared', 'unchecked', 'waiting', 'syncing', 'behind', 'missing', 'excluded', 'unknown']
/** The API says it of deleted guests only: the copy holds the guest, and no place that it is made from does. Another place may: see `isOnlyHere`. */
const NOT_IN_SOURCE = 'not_in_source'
/** A copy's state; one we do not know is unknown. @param {Copy|null|undefined} c */
export const copyState = (c) => (c && [...COPY_STATES, NOT_IN_SOURCE].includes(String(c.state)) ? String(c.state) : 'unknown')

// ---- the short label of a backup job ----

/** Ids that Proxmox made: "backup-d4976eeb-6649", a UUID, a hash with a line number (from the old cron file). */
const MADE_ID = /^(?:backup-)?([0-9a-f]{8}(?:-?[0-9a-f]{4,})*(?::\d+)?)$/i
const LABEL_MAX = 32
/**
 * A job in a few words: its id when somebody chose it, else the start of its comment, else the start of its id.
 * @param {{ comment: string|null }|undefined} job @param {string} id
 */
export function shortJobLabel(job, id) {
  const made = MADE_ID.exec(id)
  if (!made) return id
  const start = (job?.comment ?? '').split(/[(:,.\n]| - /)[0].trim()
  if (!start) return made[1].slice(0, 8)
  return start.length > LABEL_MAX ? `${start.slice(0, LABEL_MAX - 1).trimEnd()}…` : start
}

// ---- is it an answer? ----

const str = (v) => typeof v === 'string'
const num = (v) => Number.isFinite(v)
const orNull = (is) => (v) => v == null || is(v)
const listOf = (is) => (v) => Array.isArray(v) && v.every(is)
/** An object whose named values are as they must be; other keys do not matter. */
const having = (keys) => (v) => !!v && typeof v === 'object' && Object.entries(keys).every(([k, is]) => is(v[k]))
const [strN, numN] = [orNull(str), orNull(num)]
const JOB = { schedule: strN, next_run: numN, last: orNull(having({ started: numN, ended: numN, why: strN })) }
const isJob = having({ id: str, ...JOB })
const isEnd = having({ remote: strN, server: strN, store: str, ns: str })
const isCopies = listOf(having({ location: str, count: numN, first: numN, last: numN, behind: numN, why: strN }))
const isAnswer = having({
  configured: (v) => typeof v === 'boolean',
  servers: listOf(having({
    id: str, name: str, known: (v) => typeof v === 'boolean', why: strN, version: strN,
    datastores: listOf(having({
      store: str, backend: strN, disk: orNull(having({ used: numN, total: numN })), stored: orNull(having({ bytes: num, at: num })), verify: listOf(isJob), prune: listOf(isJob), gc: orNull(having(JOB)),
    })),
    syncs: listOf(having({ id: str, from: isEnd, to: isEnd, ...JOB })),
  })),
  locations: listOf(having({ key: str, server: str, store: str, ns: str, role: str, label: str, storages: listOf(str), via: strN, from: strN })),
  guests: listOf(having({ vmid: num, copies: isCopies })),
  deleted: orNull(listOf(having({ type: (v) => v === 'vm' || v === 'ct', vmid: num, copies: isCopies }))), // an older API does not have it
  errors: listOf(having({ location: strN, error: str })),
})
/** The second answer, or an error: one that cannot be shown is a failed one, and must not take the first answer's tables away. @param {any} data @returns {BackupCopies} */
export function checkedCopies(data) {
  if (!isAnswer(data)) throw new Error('Unexpected answer from overvisor-api')
  return data
}

// ---- the places ----

/** @param {BackupCopies|null|undefined} c @returns {c is BackupCopies} */
export const hasCopies = (c) => !!c?.configured

/** The part of a namespace below another one; null: it is not there. @param {string} ns @param {string} top */
function below(ns, top) {
  const [parts, first] = [ns, top].map((n) => (n ? n.split('/') : []))
  return first.every((x, i) => parts[i] === x) ? parts.slice(first.length) : null
}

/** What the notice at the top names. A whole server that was not read is not among it: its own row says so. @param {BackupCopies|null|undefined} c */
export const noticeErrors = (c) => (c?.errors ?? []).filter((e) => !c?.servers.some((s) => s.id === e.location))

/** What the API says about a place it could not show, or null. @param {BackupCopies} c @param {string} key */
const errorAt = (c, key) => c.errors.find((e) => e.location === key)?.error ?? null

/** The namespace that a sync job fills from a place; null: it does not copy that place. @param {SyncJob} s @param {Location} from */
function targetNs(s, from) {
  const rest = from.server === s.from.server && from.store === s.from.store ? below(from.ns, s.from.ns) : null
  if (!rest || (s.limits?.max_depth != null && rest.length > s.limits.max_depth)) return null
  return [s.to.ns, ...rest].filter(Boolean).join('/')
}
/** As the API does: only the places that the cluster's storages use are followed. @param {BackupCopies} c */
const followed = (c) => c.locations.filter((l) => l.storages.length > 0)
/** @param {BackupCopies} c */
const allSyncs = (c) => c.servers.flatMap((s) => s.syncs)

/** A run this much later than `next_run` has not come: the API's own limit. */
const OVERDUE_S = 900
/**
 * What is known of the copies that a push makes on a server that is not set up here: only how the job is doing.
 * @param {SyncJob} s @param {number} now @returns {{ state: string, why: string }}
 */
function pushed(s, now) {
  const state = runOf(s.last).state
  const bad = state === 'failed' ? s.last?.why ?? 'The last run failed'
    : state === 'unknown' ? s.last?.why ?? 'It is not known how the last run ended'
      : s.next_run == null ? 'It has no next run'
        : now - s.next_run > OVERDUE_S ? `It was due at ${formatTimestamp(s.next_run)} and no run since then is known` : null
  return bad ? { state: 'unknown', why: `Sync job ${s.id}: ${bad}` } : { state: 'unchecked', why: `${s.to.remote ?? 'The server'} is not set up here` }
}

/**
 * The places that may hold copies and that the answer does not list: each server that could not be read (its sync jobs are
 * not known, so neither are its copies), and each target of a sync job that fills it from a listed place, when this token may
 * not read the target or its server is not set up here. `said`: what is known, for each place that it is filled from.
 * @param {BackupCopies} c @param {number} now
 * @returns {Array<{ loc: Location, said: Array<{ from: string|null, state: string, why: string }> }>}
 */
function unlistedPlaces(c, now) {
  /** @type {ReturnType<typeof unlistedPlaces>} */
  const out = []
  const listed = new Set(c.locations.map((l) => l.key))
  for (const s of allSyncs(c)) {
    for (const from of followed(c)) {
      const ns = targetNs(s, from)
      if (ns == null) continue
      const key = [s.to.server ?? `${s.to.remote}:`, s.to.store, ns].filter(Boolean).join('/')
      if (listed.has(key)) continue
      const what = s.to.server == null ? pushed(s, now)
        : { state: 'unknown', why: errorAt(c, key) ?? c.errors.find((e) => e.location === from.key && e.error.includes(`Sync job ${s.id} `))?.error ?? 'The backup server does not say what is in this copy' }
      const have = out.find((x) => x.loc.key === key)
      if (have) have.said.push({ from: from.key, ...what })
      else out.push({ said: [{ from: from.key, ...what }], loc: { key, server: s.to.server ?? '', store: s.to.store, ns, role: 'copy', label: placeName(c, s.to, ns), storages: [], via: s.id, from: from.key } })
    }
  }
  for (const s of c.servers.filter((x) => !x.known)) {
    out.push({ said: [{ from: null, state: 'unknown', why: s.why ?? 'The backup server could not be read' }], loc: { key: `${s.id}:`, server: s.id, store: '', ns: '', role: 'copy', label: s.name, storages: [], via: null, from: null, unread: true } })
  }
  return out
}

// ---- one guest's copies ----

/** The API keeps Proxmox's backup listing up to 300 s and PBS's snapshots 120 s: so far two answers may differ. */
const LAG_S = 300
const NOTHING = { count: null, first: null, last: null, verified: null, encrypted: null, behind: null }
/** @param {string} location @param {string} state @param {string|null} why @returns {Copy} */
const unseen = (location, state, why) => ({ ...NOTHING, location, state, why })
const storageOf = (last) => last.volid.split(':')[0]

/** False only when every storage was read and none has a backup of the guest. @param {ClusterBackups} d @param {GuestBackups|undefined} g */
const mayHaveBackup = (d, g) => !(d.known && g && !g.last && !hasGaps(d))

/**
 * The copies of one guest with their locations. `source`: the copy this one is made from. What the answer leaves out is
 * there too, as unknown. With `d`, Proxmox's own list is compared: when it has a newer backup than the one that the
 * copies were compared with, no copy is "synced".
 * @typedef {{ loc: Location, copy: Copy, source: Copy|null, only?: boolean }} GuestCopy `only`: this copy is the only place that holds the guest
 * @param {BackupCopies|null|undefined} c @param {ClusterBackups|null} [d] @returns {(vmid: number) => GuestCopy[]}
 */
export function copiesByGuest(c, d = null) {
  if (!hasCopies(c)) return () => []
  const known = (/** @type {Copy} */ x) => (x.state === NOT_IN_SOURCE ? { ...x, state: 'unknown' } : x)
  return lister(c, d, new Map(c.guests.map((g) => [g.vmid, g.copies.map(known)])), new Map((d?.guests ?? []).map((g) => [g.vmid, g])))
}

/**
 * The same for the deleted guests, by their type and number ("vm/250").
 * @param {BackupCopies|null|undefined} c @param {ClusterBackups} d @returns {(group: string) => GuestCopy[]}
 */
export function copiesOfDeleted(c, d) {
  if (!hasCopies(c)) return () => []
  return lister(c, d, new Map((c.deleted ?? []).map((g) => [groupOf(g), g.copies])), new Map(d.deleted.map((g) => [groupOf(typed(g)), g])), true)
}

/**
 * @template K
 * @param {BackupCopies} c @param {ClusterBackups|null} d @param {Map<K, Copy[]>} guests what the answer says of each
 * @param {Map<K, { last: import('./backups').LastBackup|null }>} proxmox what Proxmox lists of each @param {boolean} [gone] they are deleted guests
 * @returns {(id: K) => GuestCopy[]}
 */
function lister(c, d, guests, proxmox, gone = false) {
  const locs = new Map(c.locations.map((l) => [l.key, l]))
  const extra = unlistedPlaces(c, Math.max(c.at ?? 0, d?.at ?? 0))
  const extraKeys = new Set(extra.map((x) => x.loc.key))
  const copyLocs = c.locations.filter((l) => l.role === 'copy')
  /** The places a copy is filled from. `from` names only the first; the jobs name them all. @type {Map<string, string[]>} */
  const sources = new Map(copyLocs.map((loc) => {
    const jobs = allSyncs(c).filter((s) => s.to.server === loc.server && s.to.store === loc.store)
    const all = followed(c).filter((from) => from !== loc && jobs.some((s) => targetNs(s, from) === loc.ns)).map((from) => from.key)
    return [loc.key, [...new Set([loc.from, ...all])].filter((k) => k != null)]
  }))
  /** The first places of the chains that end in a place; for a primary one, itself. @param {string} key @returns {Set<string>} */
  const rootsOf = (key) => {
    const [seen, roots, next] = [new Set(), new Set(), [key]]
    for (let at = next.pop(); at != null; at = next.pop()) {
      if (seen.has(at)) continue
      seen.add(at)
      const from = sources.get(at) ?? []
      if (from.length) next.push(...from)
      else roots.add(at)
    }
    return roots
  }

  /** Why a place may hold something that the answer does not say: an error at it, or at one that it is filled from. @param {string} key @param {Set<string>} [seen] @returns {string|null} */
  function doubt(key, seen = new Set()) {
    if (seen.has(key)) return null
    seen.add(key)
    return errorAt(c, key) ?? (sources.get(key) ?? []).reduce((why, from) => why ?? doubt(from, seen), /** @type {string|null} */ (null))
  }
  /**
   * A deleted guest that the answer does not name. It is in none of the places that were read, unless `deleted` itself is not
   * known. The API leaves out a guest that may be another cluster's, and names that copy in `errors`.
   */
  const notNamed = () => c.locations.flatMap((loc) => {
    const why = doubt(loc.key) ?? (c.deleted == null && loc.role === 'copy' ? 'The answer about the copies does not name the deleted guests' : null)
    return why ? [unseen(loc.key, loc.role === 'copy' ? 'unknown' : '', why)] : []
  })

  /** @param {K} vmid @returns {GuestCopy[]} */
  function listed(vmid) {
    const named = guests.has(vmid)
    const said = guests.get(vmid) ?? (gone ? notNamed() : null)
    if (!said) {
      const why = 'The answer about the copies does not name this guest'
      const places = [...copyLocs, ...extra.map((x) => x.loc)]
      const all = places.length ? places : [/** @type {Location} */ ({ key: ':', server: '', store: '', ns: '', role: 'copy', label: 'Backup servers', storages: [], via: null, from: null, unread: true })]
      return all.map((loc) => ({ loc, copy: unseen(loc.key, 'unknown', why), source: null }))
    }
    // Proxmox read every storage and lists no backup of the guest: then a primary place that could not be read here holds none.
    const none = !gone && !!d && !mayHaveBackup(d, /** @type {GuestBackups|undefined} */ (proxmox.get(vmid)))
    const own = none ? said.map((x) => (x.count == null && locs.get(x.location)?.role === 'primary' ? { ...x, count: 0 } : x)) : said
    const has = (key) => own.some((x) => x.location === key && x.count !== 0)
    const out = own.map((copy) => {
      const loc = locs.get(copy.location)
      if (loc) {
        const from = own.filter((x) => sources.get(loc.key)?.includes(x.location))
        return { loc, copy, source: from.find((x) => x.count !== 0) ?? from[0] ?? null }
      }
      const gone = /** @type {Location} */ ({ key: copy.location, server: '', store: '', ns: '', role: 'copy', label: copy.location, storages: [], via: null, from: null })
      return { loc: gone, copy: unseen(copy.location, 'unknown', 'The answer does not say what this place is'), source: null }
    })
    for (const loc of copyLocs) {
      if (sources.get(loc.key)?.some(has) && !own.some((x) => x.location === loc.key)) out.push({ loc, copy: unseen(loc.key, 'unknown', 'The answer says nothing about this copy'), source: null })
    }
    for (const { loc, said: all } of extra) {
      if (out.some((x) => x.loc.key === loc.key)) continue
      const mine = gone && !named ? all : loc.unread ? (!none && own.some((x) => x.count !== 0) ? all : []) : all.filter((x) => has(x.from))
      const worst = mine.find((x) => x.state === 'unknown') ?? mine[0]
      if (worst) out.push({ loc, copy: unseen(loc.key, worst.state, worst.why), source: null })
    }
    return out
  }

  /** @param {GuestCopy[]} copies @param {{ last: import('./backups').LastBackup|null }|undefined} g @returns {GuestCopy[]} */
  function compared(copies, g) {
    const last = d?.known ? g?.last : null
    const home = last && c?.locations.find((l) => l.storages.includes(storageOf(last)))
    if (!last || !home) return copies
    const roots = rootsOf(home.key)
    const mains = copies.filter((x) => roots.has(x.loc.key))
    const seen = [...mains, ...copies.filter((x) => x.loc === home)]
    if (mains.some((x) => x.copy.count == null) || seen.some((x) => last.ctime <= (x.copy.last ?? 0))) return copies
    const empty = !mains.some((x) => x.copy.count)
    const lag = d?.at != null && c?.at != null && c.at < d.at && d.at - c.at <= LAG_S
    const state = lag ? 'uncompared' : 'unknown'
    const why = lag ? 'Proxmox lists a newer backup; the copies were read before it' : 'Proxmox lists a newer backup than the one that was compared'
    // Said of an older backup. Right after the new one "waiting" and "syncing" still hold; later nobody knows.
    const old = lag ? ['synced'] : ['synced', 'waiting', 'syncing']
    const touched = (/** @type {string} */ key) => !extraKeys.has(key) && [...rootsOf(key)].some((k) => roots.has(k))
    const out = copies.map((x) => {
      if (x.loc.role !== 'copy') return x.loc === home && x.copy.count ? { ...x, copy: { ...x.copy, last: last.ctime, verified: last.verified, encrypted: last.encrypted } } : x
      if (!touched(x.loc.key)) return x
      return { ...x, source: null, copy: empty || old.includes(copyState(x.copy)) ? { ...x.copy, state, why, behind: null } : x.copy }
    })
    for (const loc of copyLocs) if (touched(loc.key) && !out.some((x) => x.loc.key === loc.key)) out.push({ loc, copy: unseen(loc.key, state, why), source: null })
    return out
  }

  return (vmid) => (guests.has(vmid) || (gone && c.deleted != null) ? compared(listed(vmid), proxmox.get(vmid)) : listed(vmid)).sort((a, b) => Number(a.loc.role === 'copy') - Number(b.loc.role === 'copy'))
}

/** Is there anything to copy? Only a source that was read and is empty says no. @param {GuestCopy} g */
export const isDue = (g) => g.loc.role === 'copy' && g.source?.count !== 0

/**
 * Is the guest's last backup, as Proxmox lists it, on a storage that none of the shown places covers?
 * @param {GuestBackups} g @param {GuestCopy[]} copies
 */
export function lastIsElsewhere(g, copies) {
  if (!g.last) return false
  const storage = storageOf(g.last)
  return !copies.some(({ loc, copy }) => (copy.count ?? 0) > 0 && loc.storages.includes(storage))
}

/**
 * The primary location that could not be read but, as its storages say, holds the last backup that Proxmox lists.
 * @param {GuestBackups} g @param {GuestCopy[]} copies
 */
export const lastIsIn = (g, copies) => (g.last ? copies.find(({ loc, copy }) => loc.role === 'primary' && copy.count == null && loc.storages.includes(storageOf(g.last))) ?? null : null)

/** What there is to say about the newest snapshot of a copy that has one. @param {{ verified: any, encrypted: boolean|null }} s @param {boolean} [verified] say "Verified" too */
function snapshotChips(s, verified = false) {
  /** @type {Chip[]} */
  const out = []
  if (s.verified === 'failed') out.push({ label: 'Verify failed', tone: 'bad' })
  else if (s.verified !== 'ok') out.push({ label: 'Not verified', tone: 'none' })
  else if (verified) out.push({ label: 'Verified', tone: 'good' })
  if (s.encrypted === false) out.push({ label: 'Not encrypted', tone: 'none' })
  else if (s.encrypted !== true) out.push({ label: 'Encryption unknown', tone: 'none' })
  return out
}

/** The chips of a guest's last backup when only Proxmox's list is known. @param {import('./backups').LastBackup} last @returns {Chip[]} */
export const lastChips = (last) => [...snapshotChips(last, true), ...(last.encrypted === true ? [{ label: 'Encrypted', tone: /** @type {Tone} */ ('none') }] : [])]

/** @type {Record<string, Chip>} */
const COPY_CHIP = {
  synced: { label: 'Synced', tone: 'good' }, [NOT_IN_SOURCE]: { label: 'Not in source', tone: 'none' }, uncompared: { label: 'Not compared yet', tone: 'none' }, unchecked: { label: 'Not checked', tone: 'none' }, waiting: { label: 'Waiting', tone: 'none' }, syncing: { label: 'Syncing', tone: 'none' },
  behind: { label: 'Behind', tone: 'warn' }, missing: { label: 'Missing', tone: 'bad' }, excluded: { label: 'Excluded', tone: 'none' },
  unknown: { label: 'Unknown', tone: 'none' },
}

/** In a copy whose state is unknown the newest backup may be another guest's: what is said of it is not said of this one. @param {GuestCopy} g */
const isOurs = (g) => g.loc.role !== 'copy' || copyState(g.copy) !== 'unknown'

/** @param {GuestCopy} g @returns {Chip[]} */
export function copyChips(g) {
  const { copy, loc } = g
  const has = (copy.count ?? 0) > 0
  if (loc.unread) return [{ label: 'Copies unknown', tone: 'none' }]
  if (loc.role === 'primary') return has ? snapshotChips(copy, true) : [{ label: copy.count === 0 ? 'No backup' : 'Unknown', tone: 'none' }]
  if (!isDue(g) && !has) return [{ label: 'Nothing to copy', tone: 'none' }]
  const state = copyState(copy)
  if (state === NOT_IN_SOURCE && g.only) return [{ label: 'Only here', tone: 'none' }, ...snapshotChips(copy)]
  const chip = state === 'behind' && copy.behind ? { ...COPY_CHIP.behind, label: `Behind ${copy.behind}` } : COPY_CHIP[state]
  return [chip, ...(has && isOurs(g) ? snapshotChips(copy) : [])]
}

/** The sync job that fills a copy location. A job copies the namespaces below its own too. @param {BackupCopies} c @param {Location} loc @returns {SyncJob|null} */
export function syncOf(c, loc) {
  const own = (s) => Number(s.id === loc.server)
  const source = c.locations.find((l) => l.key === loc.from)
  for (const server of [...c.servers].sort((a, b) => own(b) - own(a))) {
    const job = server.syncs.find((s) => {
      const rest = s.id === loc.via && s.to.server === loc.server && s.to.store === loc.store ? below(loc.ns, s.to.ns) : null
      return rest && (!source || below(source.ns, s.from.ns)?.join('/') === rest.join('/'))
    })
    if (job) return job
  }
  return null
}

/** When a copy is filled next; null when that is not known, or when it is filled by several jobs at different times. @param {BackupCopies} c @param {Location} loc */
export function nextSyncOf(c, loc) {
  const jobs = allSyncs(c).filter((s) => s.to.server === loc.server && s.to.store === loc.store && followed(c).some((from) => targetNs(s, from) === loc.ns))
  return new Set(jobs.map((s) => s.next_run)).size > 1 ? null : syncOf(c, loc)?.next_run ?? null
}

/** A place of the cluster's own storages whose list could not be read. @param {GuestCopy} g */
const isUnreadPrimary = (g) => g.loc.role === 'primary' && g.copy.count == null

// ---- the backups of deleted guests ----

/** @param {{ type: string, vmid: number }} g */
const groupOf = (g) => `${g.type}/${g.vmid}`
/** @param {import('./backups').DeletedBackups} g @returns {{ type: 'vm'|'ct', vmid: number }} */
const typed = (g) => ({ type: isContainerBackup(g) ? 'ct' : 'vm', vmid: g.vmid })

/**
 * Does the answer say that this cluster has no backup server? Then there are no copies, and nothing was left unread. An answer that is old, names
 * an error or does not know the deleted guests (an older API) does not count.
 * @param {BackupCopies|null|undefined} c
 */
export const noBackupServer = (c) => !!c && !c.configured && c.deleted !== undefined && !c.stale && !c.errors.length

/**
 * Does a sync job copy this very place on to one that the answer does not list? The API follows a copy only when a storage is on it, and a push can
 * go to a server that is not set up here: only the job itself says that there is one more place.
 * @param {BackupCopies} c @param {Location} loc
 */
const copiedOn = (c, loc) => allSyncs(c).some((s) => {
  const ns = targetNs(s, loc)
  return ns != null && !c.locations.some((l) => l.server === s.to.server && l.store === s.to.store && l.ns === ns)
})

/** Whether both answers say of every place that may hold a deleted guest what is in it. @param {ClusterBackups} d @param {BackupCopies|null|undefined} c @param {{ old?: boolean }} [q] */
export const allDeletedRead = (d, c, { old = false } = {}) => !old && (noBackupServer(c) || allCopiesRead(c)) && d.known && !hasGaps(d) && !d.stale

/**
 * Is a copy that holds what its source does not the only place that holds it? Asked only when everything was read. Proxmox's list goes by the
 * number alone, and what it lists must be this very copy, seen through a storage of the cluster.
 * @param {GuestCopy} g @param {GuestCopy[]} copies all of the row @param {BackupCopies} c @param {ClusterBackups} d @param {number} vmid
 */
function isOnlyHere(g, copies, c, d, vmid) {
  if (copies.some((x) => x !== g && x.copy.count !== 0) || copiedOn(c, g.loc)) return false
  return d.deleted.filter((x) => x.vmid === vmid).every((x) => x.last && g.loc.storages.includes(storageOf(x.last)) && x.count <= (g.copy.count ?? 0))
}

/** Why a guest that Proxmox's list does not name, and that is in a place with a storage, cannot be restored. @param {ClusterBackups} d @param {number} vmid */
function notListed(d, vmid) {
  if (d.deleted.some((x) => x.vmid === vmid)) return 'This cluster cannot restore it from here' // it names the number, as the other type
  return !d.known || hasGaps(d) ? 'What Proxmox lists is unknown' : 'Proxmox does not list this backup'
}

/**
 * Every deleted guest that one of the two answers names, once. `backup`: what Proxmox lists of it, null when it lists nothing;
 * `last` is then the newest backup in the copies. `noRestore`: why there is nothing to restore from.
 * @typedef {{ key: string, type: 'vm'|'ct', vmid: number, name: string|null, backup: import('./backups').DeletedBackups|null, copies: GuestCopy[],
 *   last: { ctime: number, size: number|null, encrypted: boolean|null }|null, noRestore: string|null }} DeletedGuest
 * @param {ClusterBackups} d @param {BackupCopies|null|undefined} c @param {{ old?: boolean }} [q] `old`: a refresh of one of the answers failed since
 * @returns {DeletedGuest[]}
 */
export function deletedRows(d, c, { old = false } = {}) {
  const copiesOf = copiesOfDeleted(c, d)
  const allRead = allDeletedRead(d, c, { old })
  /** @param {string} key @param {number} vmid @returns {GuestCopy[]} */
  const of = (key, vmid) => {
    const copies = copiesOf(key).map((x) => (x.loc.role === 'copy' && !isDue(x) && x.copy.count === 0 ? { ...x, copy: { ...x.copy, why: null } } : x))
    return copies.map((x) => (copyState(x.copy) === NOT_IN_SOURCE ? { ...x, only: allRead && isOnlyHere(x, copies, /** @type {BackupCopies} */ (c), d, vmid) } : x))
  }
  /** @type {DeletedGuest[]} */
  const rows = !d.known ? [] : d.deleted.map((g) => {
    const key = groupOf(typed(g))
    return { ...typed(g), key, name: g.name, backup: g, copies: of(key, g.vmid), last: g.last, noRestore: null }
  })
  const [listed, exists] = [new Set(rows.map((r) => r.key)), new Set(d.guests.map((g) => g.vmid))]
  for (const g of (hasCopies(c) && c.deleted) || []) {
    const key = groupOf(g)
    if (listed.has(key) || exists.has(g.vmid)) continue // `exists`: the two answers are not of the same moment
    const copies = of(key, g.vmid)
    const held = copies.filter((x) => (x.copy.count ?? 0) > 0 && x.copy.last != null)
    const newest = held.reduce((a, b) => (!a || (b.copy.last ?? 0) > (a.copy.last ?? 0) ? b : a), /** @type {GuestCopy|null} */ (null))
    rows.push({
      type: g.type, vmid: g.vmid, key, name: null, backup: null, copies,
      last: newest && { ctime: newest.copy.last ?? 0, size: null, encrypted: newest.copy.encrypted },
      noRestore: !newest || held.some((x) => x.loc.storages.length) ? notListed(d, g.vmid) : `This cluster has no storage on ${labelOf(/** @type {BackupCopies} */ (c), newest.loc)}`,
    })
  }
  return rows.sort((a, b) => a.vmid - b.vmid || a.type.localeCompare(b.type))
}

/** Whether the second answer says of every place that may hold copies what is in it. @param {BackupCopies|null|undefined} c */
export const allCopiesRead = (c) => hasCopies(c) && c.deleted != null && !c.stale && !c.errors.length && !unlistedPlaces(c, c.at ?? 0).length

// ---- problems, order, filter ----

/** @param {GuestCopy} g */
const copyFailed = (g) => isOurs(g) && (g.copy.count ?? 0) > 0 && g.copy.verified === 'failed'

/**
 * 0 is the worst: never, late, a failed verification, a copy that is missing or behind, no job, a copy we know nothing
 * about, fine, a template.
 * @param {ClusterBackups} d @param {BackupCopies|null|undefined} c @returns {(g: GuestBackups) => number}
 */
export function ranker(d, c) {
  const paused = onlyDisabled(d)
  const of = copiesByGuest(c, d)
  return (g) => {
    const base = problemRank(g, d.known, paused, d.at)
    const copies = of(g.vmid)
    if (base <= 2) return base
    if (copies.some(copyFailed)) return 2
    const states = copies.filter(isDue).map((x) => copyState(x.copy))
    if (states.includes('missing') || states.includes('behind')) return 3
    if (base === 3) return 4
    if (g.unknown || states.includes('unknown') || copies.some(isUnreadPrimary)) return 5
    return g.template ? 7 : 6
  }
}
const FINE = 6

/** What a link to the page can ask for (?show=), as the list of what needs attention counts it: a filter that can be taken off again. */
export const SHOW = {
  late: { label: 'Late or never backed up', none: 'No guest is late or without a backup.', is: (g, known) => ['late', 'never'].includes(freshness(g, known)) },
  unverified: { label: 'Failed verification', none: 'No newest backup failed its verification.', is: (g, known) => known && g.last?.verified === 'failed' },
}

/**
 * The guests table's rows: problems first, the oldest backup first among equals, then by name.
 * @param {ClusterBackups} d @param {BackupCopies|null|undefined} c @param {{ problems?: boolean, q?: string, show?: string|null }} [filter] `show`: a key of SHOW
 */
export function guestRows(d, c, { problems = false, q = '', show = null } = {}) {
  const rank = ranker(d, c)
  const want = q.trim().toLowerCase()
  return d.guests.map((g) => ({ g, r: rank(g) }))
    .filter(({ g, r }) => (!problems || r < FINE) && (!show || SHOW[show].is(g, d.known)) && (!want || String(g.name ?? '').toLowerCase().includes(want) || String(g.vmid).includes(want)))
    .sort((a, b) => a.r - b.r || (a.r < FINE ? (a.g.last?.ctime ?? 0) - (b.g.last?.ctime ?? 0) : 0)
      || String(a.g.name ?? '').localeCompare(String(b.g.name ?? '')) || a.g.vmid - b.g.vmid)
    .map(({ g }) => g)
}

/**
 * What is not known, so that an empty list of problems does not look like good news. Empty: everything was read.
 * @param {ClusterBackups} d @param {BackupCopies|null|undefined} c
 * @param {{ loading?: boolean, old?: boolean }} [q] `loading`: the second answer is on its way; `old`: a refresh failed since
 */
export function unknowns(d, c, { loading = false, old = false } = {}) {
  const out = []
  if (!d.known) out.push('the last backups')
  else if (d.errors.length) out.push('what is on the storages that could not be read')
  if (d.known && d.unread?.length) out.push(`what is on ${d.unread.map((u) => u.storage).join(', ')}`)
  if (!d.jobs_known || d.guests.some((g) => !g.template && g.covered == null)) out.push('which guests a job covers')
  if (!c) out.push(loading ? 'the copies, which are still being read' : 'the copies')
  else if (hasCopies(c)) {
    const states = copyCounts(c, d)
    if (c.servers.some((s) => !s.known) || states.some((x) => x.states.unknown)) out.push('some copies')
    if (states.some((x) => x.states.uncompared)) out.push('whether the newest backups are copied')
  }
  if (noticeErrors(c).length) out.push('what the notice above names')
  if (old || d.stale || c?.stale) out.push('what has changed since the last good answer')
  return out
}

// ---- the summary ----

/**
 * Of the guests that have a primary backup, how many of the newest ones are verified. Both answers are looked at; the newer
 * backup counts, and of two views of the same one the failed. Null: neither answer lists backups.
 * @param {ClusterBackups} d @param {BackupCopies|null|undefined} c
 */
export function verifiedCount(d, c) {
  const of = copiesByGuest(c)
  const seen = d.guests.map((g) => {
    const all = of(g.vmid).filter((x) => x.loc.role === 'primary' && (x.copy.count ?? 0) > 0).map((x) => ({ at: x.copy.last ?? 0, verified: x.copy.verified }))
    if (d.known && g.last) all.push({ at: g.last.ctime, verified: g.last.verified })
    const newest = Math.max(...all.map((x) => x.at))
    const of_ = all.filter((x) => x.at === newest).map((x) => x.verified)
    if (g.unknown && !of_.includes('failed')) return null // its newest backup may be another one
    return all.length ? (of_.includes('failed') ? 'failed' : of_.includes('ok') ? 'ok' : 'none') : null
  })
  const readable = d.known || (hasCopies(c) && c.guests.some((g) => g.copies.some((x) => x.count != null)))
  if (!readable) return null
  return { total: seen.filter(Boolean).length, ok: seen.filter((s) => s === 'ok').length, failed: seen.filter((s) => s === 'failed').length }
}

/**
 * One entry per copy location, and one per place that could not be read (`unread`): how many guests are in which state, of
 * those that have something to copy.
 * @param {BackupCopies|null|undefined} c @param {ClusterBackups|null} [d] the guests to count; without it, those the answer names
 */
export function copyCounts(c, d = null) {
  if (!hasCopies(c)) return []
  const of = copiesByGuest(c, d)
  const all = (d ?? c).guests.flatMap((g) => of(g.vmid))
  const down = new Set(c.servers.filter((s) => !s.known).map((s) => s.id))
  // A primary place counts only when it could not be read and its server's own entry does not say so already.
  const shown = (/** @type {GuestCopy} */ x) => x.loc.role === 'copy' || (isUnreadPrimary(x) && !down.has(x.loc.server))
  const places = new Map(c.locations.filter((l) => l.role === 'copy').map((l) => [l.key, l]))
  for (const x of all) if (shown(x) && !places.has(x.loc.key)) places.set(x.loc.key, x.loc)
  return [...places.values()].map((loc) => {
    const mine = all.filter((x) => x.loc.key === loc.key)
    const due = loc.role === 'copy' ? mine.filter(isDue) : mine.filter(isUnreadPrimary)
    const present = mine.filter((x) => (x.copy.count ?? 0) > 0 && isOurs(x))
    const n = Object.fromEntries(COPY_STATES.map((s) => [s, due.filter((x) => copyState(x.copy) === s).length]))
    return {
      key: loc.key, label: labelOf(c, loc), unread: !!loc.unread || loc.role !== 'copy', total: due.length, states: /** @type {Record<string, number>} */ (n),
      present: present.length, verified: present.filter((x) => x.copy.verified === 'ok').length, verifyFailed: present.filter(copyFailed).length,
    }
  })
}

// ---- the jobs of the backup server ----

/** @type {Record<string, Tone>} */
const RUN_TONE = { ok: 'good', warnings: 'warn', failed: 'bad', running: 'none', unknown: 'none' }
/** A run as a chip, with the time that belongs to it and the API's reason. @param {any} last */
export function runChip(last) {
  const run = runOf(last)
  const warned = run.state === 'ok' && !!last?.why
  return { state: warned ? 'warned' : run.state, label: run.label, tone: warned ? /** @type {Tone} */ ('warn') : RUN_TONE[run.state], at: (run.state === 'running' ? last?.started : last?.ended) ?? null, why: last?.why ?? null }
}

/** What a place is called: a location's label, else the datastore (and namespace). @param {BackupCopies} c @param {string|null} server @param {{ store: string, ns?: string }} p */
export function placeLabel(c, server, { store, ns = '' }) {
  const loc = server == null ? null : c.locations.find((l) => l.server === server && l.store === store && l.ns === ns)
  return loc?.label ?? (ns ? `${store}/${ns}` : store)
}

/** A location's label; with its server when another place has the same one. @param {BackupCopies} c @param {Location} loc */
export function labelOf(c, loc) {
  const server = c.locations.some((l) => l.key !== loc.key && l.label === loc.label && l.server !== loc.server) ? c.servers.find((s) => s.id === loc.server)?.name : null
  return server ? `${loc.label} (${server})` : loc.label
}

/** One end of a sync job; on another server than the job, that server's name first. @param {BackupCopies} c @param {End} end @param {string} [ns] */
function placeName(c, end, ns = end.ns) {
  const label = placeLabel(c, end.server, { store: end.store, ns })
  return end.remote == null ? label : `${c.servers.find((s) => s.id === end.server)?.name ?? end.remote}: ${label}`
}

/** "vault → Offsite". @param {BackupCopies} c @param {SyncJob} s */
export const syncName = (c, s) => `${placeName(c, s.from)} → ${placeName(c, s.to)}`

/** The sync jobs shown in a datastore's row: those that fill it, and those that leave it for a place that has no row. @param {BackupCopies} c @param {string} server @param {string} store */
export function syncsOfStore(c, server, store) {
  const hasRow = (/** @type {End} */ end) => c.servers.some((s) => s.id === end.server && s.datastores.some((d) => d.store === end.store))
  return c.servers.flatMap((s) => s.syncs).filter((s) => { const end = hasRow(s.to) ? s.to : s.from; return end.server === server && end.store === store })
}

/** The API's words for a job that has not run yet. */
const NO_RUN = 'No run of this job is recorded'

/**
 * A datastore's garbage collection, or null when it has none: no schedule and no run. That is not known when the API gives
 * another reason than that no run is recorded, or names the datastore in its errors.
 * @param {BackupCopies} c @param {string} server @param {Datastore} ds
 */
export function gcOf(c, server, ds) {
  const { gc } = ds
  const none = !gc || (gc.schedule == null && gc.next_run == null && gc.last?.state === 'unknown' && gc.last.started == null && gc.last.why === NO_RUN)
  if (!none) return gc
  const why = errorAt(c, `${server}/${ds.store}`)
  return why ? gc ?? { schedule: null, next_run: null, last: { state: 'unknown', started: null, ended: null, why } } : null
}

/**
 * One kind of job in the "Last run" line. A good result is shown for the kind only when every job of it is good; else the
 * jobs that are not good are named.
 * @typedef {{ kind: string, name: string|null, state: string, label: string, tone: Tone, at: number|null, why: string|null }} RunItem
 * @param {string} kind @param {Array<{ name: string, last: any }>} jobs @returns {RunItem[]}
 */
export function runItems(kind, jobs) {
  if (!jobs.length) return [{ kind, name: null, state: 'none', label: 'No job', tone: 'none', at: null, why: null }]
  const all = jobs.map((j) => ({ kind, name: j.name, ...runChip(j.last) }))
  const order = ['failed', 'warnings', 'warned', 'unknown', 'running']
  const not = all.filter((x) => x.state !== 'ok').sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state))
  if (not.length) return not.map((x) => (all.length === 1 && !['failed', 'warnings'].includes(x.state) ? { ...x, name: null } : x))
  return [{ ...all[0], name: null, at: Math.max(...all.map((x) => x.at ?? 0)) || null }]
}

/** @param {ClusterBackups} d @returns {RunItem[]} */
export function backupRuns(d) {
  if (!d.jobs_known) return runItems('Backup', [{ name: '', last: null }])
  return runItems('Backup', d.jobs.filter((j) => j.enabled).map((j) => ({ name: shortJobLabel(j, j.id), last: j.last })))
}

/**
 * The "Last run" line. `c` null: the second answer is missing, so its jobs are unknown.
 * @param {ClusterBackups} d @param {BackupCopies|null} c
 */
export function lastRuns(d, c) {
  const unread = c ? c.servers.filter((s) => !s.known).map((s) => ({ name: s.name, last: null })) : [{ name: '', last: null }]
  const servers = c ? c.servers.filter((s) => s.known) : []
  const stores = servers.flatMap((server) => server.datastores.map((ds) => ({ server, ds })))
  const syncs = servers.flatMap((server) => server.syncs.map((s) => ({ name: syncName(/** @type {BackupCopies} */ (c), s), s })))
  const items = [
    ...backupRuns(d),
    ...runItems('Verify', [...stores.flatMap(({ ds }) => ds.verify.map((j) => ({ name: j.id, last: j.last }))), ...unread]),
    ...runItems('Prune', [...stores.flatMap(({ ds }) => ds.prune.map((j) => ({ name: j.id, last: j.last }))), ...unread]),
    ...(syncs.length ? syncs.map(({ name, s }) => ({ kind: 'Sync', name, ...runChip(s.last) })) : unread.length ? [] : runItems('Sync', [])),
    ...(unread.length ? runItems('Sync', unread) : []),
    ...runItems('Garbage collection', [...stores.flatMap(({ server, ds }) => {
      const gc = gcOf(/** @type {BackupCopies} */ (c), server.id, ds)
      return gc ? [{ name: placeLabel(/** @type {BackupCopies} */ (c), server.id, ds), last: gc.last }] : []
    }), ...unread]),
  ]
  const next = syncs.map(({ s }) => s.next_run).filter((t) => t != null)
  return { items, syncs: syncs.length, nextSync: next.length ? Math.min(.../** @type {number[]} */ (next)) : null }
}

/** One entry of `errors`: the place by its label, and what the API says. @param {BackupCopies} c @param {{ location: string|null, error: string }} e */
export function errorText(c, { location, error }) {
  const text = error.trim().replace(/\.$/, '')
  if (!location) return text
  const loc = c.locations.find((l) => l.key === location)
  return `${loc ? labelOf(c, loc) : location}: ${text}`
}
