// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: whose firewall a dialog changes: one guest's, or the security groups, aliases and IP sets of the cluster. ChangeDialog.jsx is the same for both; what
// differs in where it asks, what it says and which name is typed is here.
import { firewallWriter, getFirewallChoices, getVmFirewallChoices } from '../data'
import { currentCluster } from './cluster'
import { clusterKey, guestKey } from './fwunsure'

/**
 * @typedef {{ whose: 'guest'|'cluster', id: any[], key: string, name: string, vm: any, about: { vmid?: number, node?: string }, its: string, one: string, reading: number,
 *   title: (plan: any, t: any) => string, typed: (plan: any) => string|null, check: (op: string, at: any, body: any) => Promise<any>, change: (op: string, at: any, body: any) => Promise<any>,
 *   choices: () => Promise<any>, unasked: (e: any, answer: any) => any }} Site
 *   id: part of what a check is about; about: what the pages read again after a write; reading: ms after a 409 `changed` until the new state counts as not read;
 *   typed: the name that confirms a change which closes a guest; unasked: what the check would have said, from a 409 `confirm_needed`
 */

/** @param {{ vmid: number, name: string, node: string, status: string }} vm @returns {Site} */
export const guestSite = (vm) => ({
  whose: 'guest', id: [vm.node, vm.vmid], key: guestKey(vm.vmid), name: vm.name, vm, about: { vmid: vm.vmid, node: vm.node }, its: 'This guest\'s', one: 'this guest', reading: 5000,
  title: (plan, t) => `${plan.title}${/^(options|rule_)/.test(t.op) ? ': ' : ' on guest '}${vm.name}`,
  typed: () => vm.name,
  check: (op, at, body) => firewallWriter().then((w) => w.check(vm.node, vm.vmid, op, at, body)),
  change: (op, at, body) => firewallWriter().then((w) => w.change(vm.node, vm.vmid, op, at, body)),
  choices: () => getVmFirewallChoices(vm.node, vm.vmid),
  unasked: (e) => ({ ok: true, confirm_needed: true, was_closed: false, inbound_after: e.body.inbound_after }),
})

/** Of the cluster that is being looked at. Reading it again takes longer than a guest: who uses what is read from every guest. @returns {Site} */
export const clusterSite = (cid = currentCluster()) => ({
  whose: 'cluster', id: [cid], key: clusterKey(), name: `cluster ${cid}`, vm: null, about: {}, its: 'The cluster\'s', one: 'this cluster', reading: 15_000,
  title: (plan, t) => (t.cluster || /^(cluster_options|enable)$/.test(t.op) ? `${plan.title}: cluster ${cid}` : t.op.startsWith('rule_') ? `${plan.title}: ${t.group}` : `${plan.title} on cluster ${cid}`),
  typed: (plan) => plan.object,
  check: (op, at, body) => firewallWriter().then((w) => w.cluster.check(op, at, body)),
  change: (op, at, body) => firewallWriter().then((w) => w.cluster.change(op, at, body)),
  choices: () => getFirewallChoices(),
  unasked: (e, answer) => ({ ok: true, confirm_needed: true, guests: answer?.guests ?? [], closes: e.body.closes ?? [], ...(answer?.doors ? { doors: answer.doors } : {}) }),
})
