// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// LXC-01: the API's own answers for the example cluster's containers (fixtures/lxc-01-synthetic, written by
// api/tests/test_lxc01_fixtures.py). The prototype build shows them as they are.
const files = /** @type {Record<string, any>} */ (import.meta.glob('/fixtures/lxc-01-synthetic/*.json', { eager: true, import: 'default' }))
const CONTAINERS = files['/fixtures/lxc-01-synthetic/containers-acme-lab.json']

/** One container's answers ({ page, pending, ips }), or null for any other guest. @param {string} node @param {number} vmid */
const of = (node, vmid) => (CONTAINERS[vmid]?.node === node ? CONTAINERS[vmid] : null)

/** @param {string} node @param {number} vmid */
export const ctPage = (node, vmid) => of(node, vmid)?.page.data ?? null
/** @param {string} node @param {number} vmid */
export const ctPending = (node, vmid) => ({ rows: of(node, vmid)?.pending.data ?? [], digest: of(node, vmid)?.pending.digest ?? null })
// `at` is null: the example data's addresses have no age.
/** @param {string} node @param {number} vmid */
export const ctIps = (node, vmid) => (of(node, vmid) ? { ...of(node, vmid).ips.data, at: null } : null)
/** The rows of GET /ips: the containers that run. */
export const ctIpRows = () => Object.entries(CONTAINERS).filter(([, c]) => c.page.data.status.status === 'running')
  .map(([vmid, c]) => ({ vmid: Number(vmid), node: c.node, ...c.ips.data, fetched_at: null }))
