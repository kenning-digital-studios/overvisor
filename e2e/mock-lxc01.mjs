// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01: the example cluster's containers for the mock API: the API's own answers (fixtures/lxc-01-synthetic, written by
// api/tests/test_lxc01_fixtures.py), as they are. Nothing changes a container, so there is no state here.
// Their finished tasks are made up: invented times, Proxmox's own type names.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

export function createLxc01({ root, fetchedAt }) {
  const CONTAINERS = JSON.parse(readFileSync(join(root, 'fixtures/lxc-01-synthetic/containers-acme-lab.json'), 'utf8'))
  const env = (body) => ({ status: 200, body: { ...body, fetched_at: fetchedAt() } })
  const task = (vmid, type, starttime, seconds, log) => {
    const { node } = CONTAINERS[vmid]
    const hex = (n) => n.toString(16).toUpperCase().padStart(8, '0')
    return { upid: `UPID:${node}:${hex(vmid * 16)}:${hex(vmid * 4096)}:${hex(starttime)}:${type}:${vmid}:root@pam:`, node, type, id: String(vmid), user: 'root@pam',
      starttime, endtime: starttime + seconds, status: 'OK', log: [...log, 'TASK OK'] }
  }
  return {
    /** Each container's finished tasks: for GET /activity and a task's own routes. Too old for the task tray. */
    tasks: [
      task(311, 'vzstart', 1790300000, 3, ['starting CT 311']),
      task(312, 'vzstart', 1790424688, 3, ['starting CT 312']),
      task(312, 'vzsnapshot', 1790926200, 5, ["snapshot 'clean' of CT 312"]),
      task(313, 'vzshutdown', 1790500000, 8, ['shutdown CT 313']),
      task(314, 'vztemplate', 1790200000, 2, ['convert CT 314 to a template']),
      task(315, 'vzstart', 1790400000, 3, ['starting CT 315']),
    ],
    /** The page, pending and ips routes of a container; undefined for every other path. @param {string} path */
    read(path) {
      const m = /^\/vms\/(node\d)\/(\d+)(\/pending|\/ips)?$/.exec(path)
      const c = m && CONTAINERS[m[2]]
      if (!c) return undefined
      if (c.node !== m[1]) return { status: 404, body: { error: 'not_found', detail: 'no such guest' } }
      return env({ '/pending': { ...c.pending, digest: c.page.data.config.digest ?? null }, '/ips': c.ips }[m[3]] ?? c.page)
    },
    /** The rows of GET /ips: the containers that run. */
    ipRows: () => Object.entries(CONTAINERS).filter(([, c]) => c.page.data.status.status === 'running')
      .map(([vmid, c]) => ({ vmid: Number(vmid), node: c.node, ...c.ips.data, fetched_at: fetchedAt() })),
  }
}
