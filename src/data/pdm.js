// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// Proxmox Datacenter Manager adapter: same interface, NOT wired. PDM is the multi-site backbone; this
// console reads from it and never reimplements it. getRemotes() is where remote clusters come from.
import { notWiredReader } from './notWired'

/** @type {import('./types').FleetReader} */
export const pdmAdapter = notWiredReader('pdm')
