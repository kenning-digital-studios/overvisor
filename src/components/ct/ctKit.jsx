// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 3: what components/VmHardware.jsx edits when the guest is a container (its VM_KIT is the VM's): the rows, forms, actions,
// routes and words of a container. The logic is lib/ctEdit.js.
import { getBridges, getStorageFor, ops } from '../../data'
import {
  CT_APART, CT_TEMPLATE, MOVE_SNAPSHOTS, ctBody, ctConsole, ctCpu, ctDns, ctEditRows, ctFreeKey, ctMemory, ctNeedsTyped, ctNesting, ctNet, ctNewVolume, ctNext, ctRevertable,
  ctRowActions, ctRowEditable, ctRowReason, ctTimezone, ctVolume, rebase,
} from '../../lib/ctEdit'
import { describeResult } from '../../lib/hw'
import { invalidate } from '../../lib/invalidate'
import { listOrNull } from '../VmHardware'
import { CtAttachLine, CtConsoleForm, CtCpuForm, CtDnsForm, CtMemoryForm, CtNestingForm, CtNetForm, CtNewVolumeForm, CtRootForm, CtTimezoneForm, CtVolumeForm } from './CtEditForms'

const MODELS = {
  processor: [ctCpu, CtCpuForm], memory: [ctMemory, CtMemoryForm], dns: [ctDns, CtDnsForm], timezone: [ctTimezone, CtTimezoneForm], console: [ctConsole, CtConsoleForm], features: [ctNesting, CtNestingForm],
}

async function choices(node) {
  const [bridges, imageStorages] = await Promise.all([listOrNull(getBridges(node)), listOrNull(getStorageFor(node, 'rootdir'))])
  return { bridges, imageStorages }
}

/**
 * Grow and move: a form that is drawn from the config of now. When the config had changed the page is read again, the form shows
 * what is there then, and its button sends that digest. A confirmation is not such a form: its text names what was there when it opened, so
 * VmHardware.jsx closes it (`onStale`), and it never gets a new digest. Attach closes too: its place is a number, and another volume may have it now.
 * @param {(node: string, vmid: number, ...rest: any[]) => Promise<any>} send
 */
const orRead = (send) => async (node, vmid, ...rest) => {
  try { return await send(node, vmid, ...rest) } catch (e) { if (e?.code === 'conflict') invalidate({ vmid, node }); throw e }
}

const OPTIONS = { mp: 'path', backup: 'backup', ro: 'read-only', acl: 'ACLs', quota: 'quotas', replicate: 'replication', mountoptions: 'mount options' }
/** What Proxmox's default is, where it is one of on and off for every container. */
const UNSET = { backup: 'off', ro: 'off', quota: 'off', replicate: 'on' }
/** What an option of a volume becomes; null is Proxmox's default. */
const optionText = ([k, v]) => `${OPTIONS[k] ?? k} ${v === null ? UNSET[k] ?? 'default' : v === true ? 'on' : v === false ? 'off' : [].concat(v).join(' ')}`
const NOTHING = { changes: {}, delete: [], add_disks: [] }
/** The review's lines: a volume's options in words, "new mount point mp1: 8 GiB on scratch at /data", and the rest as a VM's. */
const describe = (r) => [
  ...Object.entries(r.changes).flatMap(([k, v]) => (/^(?:rootfs|mp\d+)$/.test(k) ? `${k}: ${Object.entries(v).map(optionText).join(', ')}` : describeResult({ ...NOTHING, changes: { [k]: v } }))),
  ...describeResult({ ...NOTHING, delete: r.delete }), ...r.add_disks.map((v) => `new mount point ${v.key}: ${v.size_gb} GiB on ${v.storage} at ${v.mp}`),
]

/**
 * @param {{ config: Record<string, any>, ct: any, status: any, running: boolean, pending: Record<string, any>, snapshots: any[]|null, apart?: boolean }} c
 *   `snapshots`: null when Proxmox did not answer for them; the API says so then. `apart`: `config` and `pending` are not of one digest
 */
export function ctKit({ config, ct, status, running, pending, snapshots, apart = false }) {
  const next = ctNext({ config, ct, pending })
  const rows = ctEditRows({ config, ct, status, pending })
  /** @param {any} from @param {(w: any, n: any, c: any) => any} diff @param {any} Form */
  const model = (from, diff, Form) => ({ from: () => from, current: (edit) => rebase(edit, from), diff, Form })
  return {
    /** Why nothing is saved, reverted, removed or detached at the moment. */
    wait: apart ? CT_APART : null,
    word: 'container', change: 'change', disk: 'volume', wrap: 'break-words',
    rowsOf: () => rows,
    modelOf(row) {
      if (!ctRowEditable(row)) return null
      if (row.kind === 'net') return model(ctNet.from(next, row.id), (w, n, c) => ctNet.diff(row.id, w, n, next, c), CtNetForm)
      if (row.kind === 'volume') return model(ctVolume.from(next, row.id), (w, n) => ctVolume.diff(row.id, w, n, next), row.id === 'rootfs' ? CtRootForm : CtVolumeForm)
      const [m, Form] = MODELS[row.kind]
      return model(m.from(next), m.diff, Form)
    },
    adders: {
      disk: { label: 'Add mount point', make: (c) => ctNewVolume.empty(c?.imageStorages ?? []), diff: (_w, n, c) => ctNewVolume.diff(ctFreeKey(next, 'mp'), n, next, { storages: c.imageStorages }), Form: CtNewVolumeForm },
      net: { label: 'Add network card', make: (c) => ctNet.empty(next, c?.bridges ?? []), diff: (_w, n, c) => ctNet.diff(ctFreeKey(next, 'net'), null, n, next, c), Form: CtNetForm },
    },
    actions: ctRowActions,
    actionReason: (row, kind) => ctRowReason(row, kind, { config, ct, pending, status: running ? 'running' : 'stopped' }),
    /** Why none of these pending changes is taken back here. */
    revertReason: (keys) => (keys.some(ctRevertable) ? null : 'Overvisor does not change this. Revert it in Proxmox'),
    choices, describe,
    typed: (_config, r) => ctNeedsTyped(next, r),
    body: ctBody,
    readOnly: (template) => (template ? CT_TEMPLATE : null),
    ops: {
      set: ops.ct.setResources, revert: ops.ct.revertPending, resize: orRead(ops.ct.resizeVolume), move: orRead(ops.ct.moveVolume), detach: ops.ct.detachVolume, destroy: ops.ct.deleteVolume, power: ops.ct.power,
    },
    running: 'What cannot change while the container runs waits for the next restart and shows as pending.',
    restartNote: 'They apply when the container restarts.',
    restartEffect: 'Shuts the container down and starts it again, so that the pending changes apply.',
    resizeEffect: 'Proxmox cannot shrink a volume.',
    moveEffect: null,
    moveProblem: (del) => (del && snapshots?.length ? MOVE_SNAPSHOTS : null),
    destroyLabel: 'Delete volume', destroyed: (k, name) => `Deleted ${k} of ${name}`,
    detach: (_vm, _config, k) => ({
      typed: true, danger: true,
      summary: <><p className="font-semibold">{k} ({next.volumes.find((v) => v.key === k)?.mp}) is taken out of the container{running ? ' at the next restart' : ''}.</p><p>The volume is kept as an unused volume.</p></>,
    }),
    // Proxmox says whether it is out or waits for the restart, not this page
    detached: (k, out) => (!out?.pending ? { tone: 'info', title: `Proxmox accepted the detach of ${k}; the pending changes could not be read` }
      : out.pending.some((p) => p.key === k && p.delete) ? { tone: 'info', title: `${k} is taken out at the next restart` } : { tone: 'ok', title: `Detached ${k}` }),
    actionForm: { attach: (p) => <CtAttachLine {...p} send={ops.ct.attachVolume} next={next} mpKey={ctFreeKey(next, 'mp')} /> },
  }
}
