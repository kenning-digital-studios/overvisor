// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
/** Thrown by the pve and pdm stubs: they define the interface but are not connected to any host. */
export class NotWiredError extends Error {
  /** @param {string} adapter @param {string} method */
  constructor(adapter, method) {
    super(`${adapter}.${method}() is not wired to any host in this prototype`)
    this.name = 'NotWiredError'
  }
}

/** @param {string} adapter @returns {import('./types').FleetReader} */
export function notWiredReader(adapter) {
  /** @param {string} m */
  const stub = (m) => () => Promise.reject(new NotWiredError(adapter, m))
  return {
    getClusterResources: stub('getClusterResources'),
    getClusterStatus: stub('getClusterStatus'),
    getHaStatus: stub('getHaStatus'),
    getHaRules: stub('getHaRules'),
    getNodes: stub('getNodes'),
    getStorageConfig: stub('getStorageConfig'),
    getStorage: stub('getStorage'),
    getVm: stub('getVm'),
    getVmRrd: stub('getVmRrd'),
    getRemotes: stub('getRemotes'),
    getLiveMetrics: stub('getLiveMetrics'),
  }
}
