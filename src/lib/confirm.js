// SPDX-License-Identifier: AGPL-3.0-or-later
// The typed confirmation for destructive actions (ACT-01): the guest's name exactly as Proxmox has it. No trimming, no
// case folding: "crm1 " and "PORTAL1" do not match "crm1". The API checks the same thing again against a fresh read.

/** @param {string} typed @param {string|null|undefined} name */
export function confirmMatches(typed, name) {
  return typeof name === 'string' && name.length > 0 && typed === name
}

/** The actions that need it (ACT-01 guard rails). */
export const TYPED_CONFIRM = new Set(['stop', 'reset', 'rollback', 'delete'])
