// SPDX-License-Identifier: AGPL-3.0-or-later
// "Something changed in the cluster" (ACT-01): a write was accepted or a task ended. Pages that show that guest or
// node refetch at once instead of waiting for the next poll. The API drops its own cache entries at the same moments.
const subs = new Set()

/** @param {{ vmid?: number|null, node?: string|null }} [what] */
export function invalidate(what = {}) {
  for (const fn of [...subs]) fn(what)
}

/** @param {(what: { vmid?: number|null, node?: string|null }) => void} fn @returns {() => void} */
export function onInvalidate(fn) {
  subs.add(fn)
  return () => subs.delete(fn)
}
