// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// A VM moves to another cluster (components/MoveCluster.jsx): the form, the API's plan, and what is sent. Without React.

/**
 * @typedef {{ cluster: string, node: string, vmid: string, storages: Record<string, string>, bridges: Record<string, string> }} MoveForm
 *   vmid: as typed, '' for the API's own choice; the maps: only what the person chose
 * @typedef {{ id: string, state: string, text: string, fix?: string|null }} MoveCheck
 * @typedef {{ source: { node: string, vmid: number, name: string, running: boolean, disks: Array<{ key: string, storage: string, size: number|null }>, nics: Array<{ key: string, bridge: string|null, tag: number|null }> },
 *   target: { cluster: string, node: string, vmid: number, storages: Array<{ storage: string, type: string, avail: number }>, bridges: Array<{ bridge: string, kind: string }> },
 *   storages: Record<string, string|null>, bridges: Record<string, string|null>, online: boolean, checks: MoveCheck[], ready: boolean, digest: string }} MovePlan
 * @typedef {{ cluster: string, name: string, node: string, vmid: number }} MoveTarget
 * @typedef {{ node: string, vmid: number, to: MoveTarget, there: boolean|null, remove: string[]|null }} Moved
 */

/** @returns {MoveForm} */
export const emptyForm = (cluster = '', node = '') => ({ cluster, node, vmid: '', storages: {}, bridges: {} })

/** The one ready node of a cluster, when there is only one. @param {{ nodes?: Array<{ node: string, ready: boolean }> }|undefined} cluster */
export function onlyNode(cluster) {
  const ready = (cluster?.nodes ?? []).filter((n) => n.ready)
  return ready.length === 1 ? ready[0].node : ''
}

/** @param {string} v */
export const vmidProblem = (v) => (v === '' || (/^[1-9]\d{2,8}$/.test(v)) ? null : 'A number from 100 to 999999999')

/** The plan's question; null while there is none to ask. The VM's own state decides between live and stopped. @param {MoveForm} f */
export function planBody(f) {
  if (!f.cluster || !f.node || vmidProblem(f.vmid)) return null
  return {
    cluster: f.cluster, node: f.node, ...(f.vmid ? { vmid: Number(f.vmid) } : {}),
    ...(Object.keys(f.storages).length ? { storages: f.storages } : {}), ...(Object.keys(f.bridges).length ? { bridges: f.bridges } : {}),
  }
}

/** Where a source storage or bridge goes: the person's choice, else the plan's. */
export const goesTo = (/** @type {Record<string, string>} */ chosen, /** @type {Record<string, string|null>} */ planned, /** @type {string} */ from) => (
  Object.hasOwn(chosen, from) ? chosen[from] : (Object.hasOwn(planned ?? {}, from) && planned[from]) || '')

/**
 * The rows of a table with those of one source together; `first` has the menu, since Proxmox maps a storage or bridge as a whole.
 * @template {{ key: string }} T @param {T[]} rows @param {'storage'|'bridge'} by @returns {Array<T & { from: string|null, first: boolean, count: number }>}
 */
export function mapRows(rows, by) {
  const from = (/** @type {any} */ r) => r[by] ?? null
  const groups = [...new Set(rows.map(from))]
  return groups.flatMap((g) => rows.filter((r) => from(r) === g).map((r, i, all) => ({ ...r, from: g, first: i === 0, count: all.length })))
}

const ORDER = ['blocked', 'unknown', 'warn']
const stateOf = (/** @type {MoveCheck} */ c) => (c.state === 'ok' || ORDER.includes(c.state) ? c.state : 'unknown')
/** The checks to show: all but the passed ones, what stops the move first. A state that is not known here is not a pass. @param {MoveCheck[]|undefined} checks */
export const openChecks = (checks) => (checks ?? []).map((c) => ({ ...c, state: stateOf(c) })).filter((c) => c.state !== 'ok')
  .sort((a, b) => ORDER.indexOf(a.state) - ORDER.indexOf(b.state))

/** Why this plan cannot be carried out; null when it can. `ready` alone is not believed. @param {MovePlan} plan */
export function planProblem(plan) {
  const open = (/** @type {Record<string, string|null>} */ map, /** @type {string|null} */ from) => !!from && !goesTo({}, map, from)
  if (plan.source.disks.some((d) => open(plan.storages, d.storage))) return 'Choose a storage for every disk.'
  if (plan.source.nics.some((n) => open(plan.bridges, n.bridge))) return 'Choose a bridge for every network card.'
  if (openChecks(plan.checks).some((c) => c.state !== 'warn') || !plan.checks.length) return 'The checks did not pass.'
  if (plan.source.running !== plan.online) return plan.source.running ? 'The VM is running.' : 'The VM is not running.'
  // nothing to choose and nothing to say in a check: a VM without disks or cards still needs one of each there
  return plan.ready ? null : 'The target has no storage or no bridge.'
}

/**
 * What is sent: the plan's own values, so that what was checked is what moves. The original is deleted only with its name.
 * @param {MovePlan} plan @param {'keep'|'delete'} after @param {string} [typed]
 */
export const moveBody = (plan, after, typed) => ({
  cluster: plan.target.cluster, node: plan.target.node, vmid: plan.target.vmid, storages: plan.storages, bridges: plan.bridges,
  online: plan.online, digest: plan.digest, after, ...(after === 'delete' ? { confirm: typed } : {}),
})

/** The colour of a move's end: green only for one that both clusters confirmed. @param {string} state */
export const outcomeTone = (state) => (state === 'moved' ? 'ok' : state === 'not_deleted' ? 'warn' : 'error')

/** The chip on the page of an original that was kept. It says "moved" by the record, and whether the VM is there as far as that could be read. @param {Moved|null|undefined} m */
export function movedChip(m) {
  if (!m) return null
  const text = `Moved to ${m.to.name}, VM ${m.to.vmid}`
  return { text: m.there === true ? text : `${text}: ${m.there === false ? 'not there now' : 'not known if it is there'}`, tone: m.there === false ? 'amber' : 'neutral', href: `/c/${m.to.cluster}/guests/${m.to.vmid}`,
    remove: m.there === true && m.remove?.length ? m.remove : null }
}
