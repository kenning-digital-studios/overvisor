// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 2: the forms of a container that are not a VM's: roll back, clone, convert to a template, delete, restore. In the side panel of the
// container's page (the restore also in a dialog, components/VmOps.jsx RestoreDialog), with the VM forms' own parts.
import { useMemo, useRef, useState } from 'react'
import { ops } from '../../data'
import { HOSTNAME_RE, CT_PROTECTED, cloneAddressText, cloneText, rollbackText } from '../../lib/ctActions'
import { invalidate } from '../../lib/invalidate'
import { useNavigate } from '../../lib/router'
import { useMe } from '../../lib/session'
import { trackListed } from '../../lib/taskStore'
import { formatTimestamp } from '../../lib/time'
import { toast } from '../../lib/toasts'
import { useGuestNow } from '../../lib/useGuestNow'
import { ConfirmForm } from '../ConfirmDialog'
import InlineConfirm from '../InlineConfirm'
import { BackupInline, useRunTask } from '../VmActions'
import { freeVmid } from '../VmOps'
import { HaConfirmForm } from './HaRestart'
import { input, muted } from '../ui'

/** The enabled storages of this node that hold container volumes. */
const volumeStorages = (storageConfig, node) => storageConfig
  .filter((s) => String(s.content ?? '').split(',').includes('rootdir') && !Number(s.disable) && (!s.nodes || String(s.nodes).split(',').includes(node))).map((s) => s.storage)

const idProblem = (id, guests) => {
  const n = Number(id)
  const g = guests.find((x) => x.vmid === n)
  return g ? `${n} is in use (${g.name}).` : Number.isInteger(n) && n >= 100 && n <= 999999999 ? null : 'A number from 100.'
}

function IdField({ id, setId, problem, testid }) {
  return (
    <label className="block space-y-1"><span className="block">New ID</span>
      <input value={id} onChange={(e) => setId(e.target.value.replace(/\D/g, ''))} inputMode="numeric" aria-invalid={!!problem} data-testid={testid} className={`w-40 font-mono ${input}`} />
      {problem && <span className="block text-xs text-rose-700 dark:text-rose-300">{problem}</span>}
    </label>
  )
}

/** In place of a form until the container has been read again. */
function Reading({ vm, now }) {
  if (now.state === 'reading') return <p className={`text-sm ${muted}`} role="status" data-testid="ct-reading">Reading the state of {vm.name}…</p>
  return (
    <p role="alert" className="text-sm text-rose-700 dark:text-rose-300" data-testid="ct-read-error">
      The state of {vm.name} could not be read: {String(now.error?.message ?? now.error)}.{' '}
      <button type="button" className="font-medium underline" onClick={now.again} data-testid="ct-read-retry">Try again</button>
    </p>
  )
}

/**
 * Roll back to a snapshot: the typed name. A running container is stopped for it and started again, and that start can make HA move others.
 * One `restart: true` accepts both, so it is sent without at first, and the API says which it is (409 restart_required): without `containers` only
 * this container restarts. If that was on screen, the same click accepts it; if not, the form says it now. With `containers` HA may move those, and they are named and asked about.
 */
export function CtRollbackForm({ vm, snap, onDone }) {
  const run = useRunTask()
  const now = useGuestNow(vm)
  const [runs, setRuns] = useState(false) // the API said so, after the read
  if (now.state !== 'ok') return <Reading vm={vm} now={now} />
  const restarts = runs || now.status !== 'stopped'
  return (
    <HaConfirmForm confirmName={vm.name} confirmLabel="Roll back" onClose={onDone} testid="rollback-dialog"
      summary={(
        <>
          <p className="font-semibold">{vm.name} returns to snapshot {snap}.</p>
          {restarts && <p data-testid="ct-rollback-text">{rollbackText(snap)}</p>}
          <p>Everything written since then, on every volume in the snapshot, is lost. This cannot be undone.</p>
        </>
      )}
      onConfirm={async (ack) => {
        const send = (accepted) => run(ops.ct.rollback(vm.node, vm.vmid, snap, { confirm: vm.name, ...accepted }), { label: `Roll back ${vm.name} to ${snap}`, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid })
        try {
          await send(ack)
        } catch (e) {
          if (e?.code !== 'restart_required') throw e
          setRuns(true)
          if (e.body?.containers?.length) throw e // also when it names only this one: then HA would move it
          if (restarts) { await send({ restart: true }); return }
          throw new Error(`${vm.name} runs now. ${rollbackText(snap)} Nothing was changed yet: roll back again to accept that.`)
        }
      }} />
  )
}

/** Back up now: the VM's form, by the container's state now, since stop mode shuts a running one down and wants its name. */
export function CtBackupForm({ vm, ...rest }) {
  const now = useGuestNow(vm)
  if (now.state !== 'ok') return <Reading vm={vm} now={now} />
  return <BackupInline {...rest} vm={{ ...vm, status: now.status }} />
}

/** Clone: a template linked or in full, any other container in full, a running one from a snapshot. */
export function CtCloneForm({ vm, config, template, snapshots, fleet, onDone }) {
  const run = useRunTask()
  const running = vm.status === 'running'
  const [id, setId] = useState(() => String(freeVmid(fleet.guests)))
  const [hostname, setHostname] = useState(`${vm.name}-clone`.slice(0, 63))
  const [full, setFull] = useState(!template)
  const [snap, setSnap] = useState('')
  const [storage, setStorage] = useState('')
  const [description, setDescription] = useState('')
  const storages = volumeStorages(fleet.storageConfig, vm.node)
  const badId = idProblem(id, fleet.guests)
  const badName = !HOSTNAME_RE.test(hostname)
  const reason = badId ? 'Fix the ID first.' : badName ? 'Fix the host name first.' : running && !snap ? 'Pick a snapshot first.' : null
  const address = cloneAddressText(config, running || !!snap) // a running container clones from a snapshot only
  return (
    <InlineConfirm panel question={`Clone ${vm.name}?`} effect={cloneText({ template, running })} confirmLabel="Clone" disabled={!!reason} reason={reason} onCancel={onDone} testid="ct-clone-form"
      onConfirm={async () => {
        await run(ops.ct.clone(vm.node, vm.vmid, { newid: Number(id), hostname, full, ...(snap ? { snapname: snap } : {}), ...(full && storage ? { storage } : {}), ...(description ? { description } : {}) }),
          { label: `Clone ${vm.name} to ${hostname}`, target: `CT ${id} on ${vm.node}`, vmid: Number(id) })
        onDone()
      }}>
      {address && <p className={running || snap ? muted : 'text-sm text-amber-800 dark:text-amber-300'} data-testid="clone-address">{address}</p>}
      <IdField id={id} setId={setId} problem={badId} testid="clone-id" />
      <label className="block space-y-1"><span className="block">Host name</span>
        <input value={hostname} onChange={(e) => setHostname(e.target.value)} maxLength={63} aria-invalid={badName} spellCheck={false} className={`w-full font-mono ${input}`} data-testid="clone-hostname" />
        {badName && <span className="block text-xs text-rose-700 dark:text-rose-300">Letters, digits and -, not at the start or the end.</span>}</label>
      {template && (
        <label className="block space-y-1"><span className="block">Kind</span>
          <select value={full ? 'full' : 'linked'} onChange={(e) => setFull(e.target.value === 'full')} className={`w-full ${input}`} data-testid="clone-kind"><option value="linked">Linked clone</option><option value="full">Full clone</option></select></label>
      )}
      {!template && snapshots.length > 0 && (
        <label className="block space-y-1"><span className="block">Snapshot</span>
          <select value={snap} onChange={(e) => setSnap(e.target.value)} className={`w-full ${input}`} data-testid="clone-snapshot" aria-invalid={running && !snap}>
            <option value="">{running ? 'Pick a snapshot' : 'The current state'}</option>
            {snapshots.map((s) => <option key={s.name} value={s.name}>{s.name}{s.snaptime ? ` · ${formatTimestamp(s.snaptime)}` : ''}</option>)}
          </select></label>
      )}
      {full && (
        <label className="block space-y-1"><span className="block">Volumes to</span>
          <select value={storage} onChange={(e) => setStorage(e.target.value)} className={`w-full ${input}`} data-testid="clone-storage"><option value="">The same storages</option>{storages.map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
      )}
      <label className="block space-y-1"><span className="block">Description</span>
        <input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={8192} className={`w-full ${input}`} data-testid="clone-description" /></label>
    </InlineConfirm>
  )
}

/**
 * It becomes a template: one-way, the name typed, as a VM's. Proxmox starts a task and does not say which, so the task list is followed (trackListed),
 * and the page reads the container again when it has ended. When the list could not be read, nothing is followed, and that is said. `onStale`: the config had changed; the form, made anew for the config that is read then, asks again.
 */
export function CtConvertForm({ vm, config, onDone, onStale }) {
  const { me } = useMe()
  return (
    <ConfirmForm confirmName={vm.name} confirmLabel="Convert to template" onClose={onDone} testid="convert-dialog" showError={(e) => e?.code !== 'conflict'}
      summary={<><p className="font-semibold">CT {vm.vmid} ({vm.name}) on {vm.node} becomes a template.</p><p>It can be cloned, not started. There is no way back, only a full clone.</p></>}
      onConfirm={async () => {
        onStale(null)
        const label = `Convert ${vm.name} to a template`
        let out
        try {
          out = await trackListed({ vmid: vm.vmid, node: vm.node }, () => ops.ct.convertToTemplate(vm.node, vm.vmid, { confirm: vm.name, digest: config.digest }), { label, target: `CT ${vm.vmid} on ${vm.node}`, by: me?.user ?? null })
        } catch (e) {
          if (e?.code === 'conflict') { onStale({ base: config, said: e.body?.digest ? null : e.message, kept: false }); invalidate({ vmid: vm.vmid, node: vm.node }) }
          throw e
        }
        toast(out.followed === false ? { tone: 'warn', title: `Started: ${label}`, body: 'Its result is not known: the task list could not be read. Look at the container.' }
          : { tone: 'info', title: `Started: ${label}`, body: 'Follow it in Tasks.' })
      }} />
  )
}

/** Delete the container: the name typed. Proxmox checks no linked clones of a container template, so the form names the danger. */
export function CtDeleteForm({ vm, template, onDone }) {
  const run = useRunTask()
  const navigate = useNavigate()
  const [purge, setPurge] = useState(true)
  const [unref, setUnref] = useState(false)
  const deleted = useRef(false) // the page is gone after it: leave for the list, not "back" to the panel
  return (
    <HaConfirmForm of={JSON.stringify([purge, unref])} confirmName={vm.name} confirmLabel={template ? 'Delete template' : 'Delete container'} testid="delete-dialog"
      onClose={() => (deleted.current ? navigate('/guests', { replace: true }) : onDone())}
      summary={(
        <>
          <p className="font-semibold">CT {vm.vmid} ({vm.name}) on {vm.node} and every volume in its config are destroyed.</p>
          {template && <p data-testid="ct-delete-clones">Proxmox does not check for linked clones, which need this template&apos;s volumes.</p>}
          <p>Its backups are not touched. This cannot be undone.</p>
        </>
      )}
      onConfirm={async (ack) => {
        await run(ops.ct.remove(vm.node, vm.vmid, { purge, destroy_unreferenced_disks: unref, confirm: vm.name, ...ack }), { label: `Delete ${vm.name}`, target: `CT ${vm.vmid} on ${vm.node}`, vmid: vm.vmid })
        deleted.current = true
      }}>
      <fieldset className="space-y-2">
        <legend className="sr-only">Also remove</legend>
        <label className="flex items-start gap-2"><input type="checkbox" checked={purge} onChange={(e) => setPurge(e.target.checked)} className="mt-0.5 h-4 w-4" data-testid="delete-purge" />
          <span>Also remove it from backup jobs, replication and HA <span className={`block text-xs ${muted}`}>(purge)</span></span></label>
        <label className="flex items-start gap-2"><input type="checkbox" checked={unref} onChange={(e) => setUnref(e.target.checked)} className="mt-0.5 h-4 w-4" data-testid="delete-unreferenced" />
          <span>Also destroy volumes named for CT {vm.vmid} that are not in its config <span className={`block text-xs ${muted}`}>(destroy-unreferenced-disks)</span></span></label>
      </fieldset>
    </HaConfirmForm>
  )
}

/**
 * Restore a container's backup: to a new container, or over the one it came from (stopped, its name typed).
 * @param {{ backup: any, vm: { vmid: number, name: string, node: string, status: string, kind?: string, protection?: boolean, storage?: string|null }|null, fleet: any, onClose: () => void, cancelLabel?: string }} props
 */
export function CtRestoreForm({ backup, vm: over, fleet, onClose, cancelLabel = 'Cancel' }) {
  const run = useRunTask()
  const known = over?.kind === 'ct' ? over : null // a VM is never restored over with a container's backup
  // its state and its protection now; the Storage page knows only the guest list, which has no protection. Not read: the API decides
  const now = useGuestNow(known)
  const vm = known && now.state === 'ok' ? { ...known, status: now.status, protection: now.config ? !!Number(now.config.protection) : known.protection } : known
  const node = backup.node ?? over?.node
  const storages = useMemo(() => volumeStorages(fleet.storageConfig, node), [fleet.storageConfig, node])
  const vias = backup.storages?.length > 1 ? backup.storages : null
  const decrypts = backup.encrypted ? backup.decrypts ?? [] : null
  const [via, setVia] = useState(backup.restore_via ?? backup.storage)
  const [overwrite, setOverwrite] = useState(false)
  const [id, setId] = useState(() => String(freeVmid(fleet.guests)))
  const [storage, setStorage] = useState(storages.includes(vm?.storage) ? vm.storage : storages[0] ?? '')
  const badId = overwrite ? null : idProblem(id, fleet.guests)
  const overReason = !vm ? 'the container this backup came from is not in the cluster' : vm.node !== node ? `${vm.name} is on ${vm.node}`
    : now.state === 'reading' ? `reading the state of ${vm.name}`
    : vm.status !== 'stopped' ? `${vm.name} is ${vm.status}: shut it down first` : vm.protection ? CT_PROTECTED : null
  const start = async () => {
    if (badId) throw new Error(badId)
    if (!storage) throw new Error(`No storage on ${node} holds container volumes.`)
    const vmid = overwrite ? vm.vmid : Number(id)
    await run(ops.ct.restore(node, { volid: backup.volids?.[via] ?? backup.volid, vmid, storage, ...(overwrite ? { confirm: vm.name } : {}) }),
      { label: overwrite ? `Restore ${vm.name} from ${formatTimestamp(backup.ctime)}` : `Restore to new container ${vmid}`, target: `CT ${vmid} on ${node}`, vmid })
  }
  return (
    <ConfirmForm danger={overwrite} confirmLabel={overwrite ? `Restore over ${vm.name}` : 'Restore to new container'} cancelLabel={cancelLabel} confirmName={overwrite ? vm.name : null}
      testid="ct-restore-dialog" onClose={onClose} onConfirm={start}
      summary={overwrite ? <><p className="font-semibold">Everything on {vm.name}&apos;s volumes now is replaced by the backup.</p><p>Backup of {formatTimestamp(backup.ctime)}: {backup.volid}</p></>
        : <p>Backup of {formatTimestamp(backup.ctime)}: <span className="break-all">{backup.volid}</span></p>}>
      {vias && (
        <label className="block space-y-1"><span>Read the backup through</span>
          <select value={via} onChange={(e) => setVia(e.target.value)} data-testid="restore-via" className={`block w-full ${input}`}>
            {vias.map((s) => <option key={s} value={s} disabled={!!decrypts && !decrypts.includes(s)}>{s}{decrypts && !decrypts.includes(s) ? ' (no encryption key)' : ''}</option>)}
          </select></label>
      )}
      <fieldset className="space-y-1">
        <legend className="font-medium">Restore to</legend>
        <label className="flex gap-2"><input type="radio" checked={!overwrite} onChange={() => setOverwrite(false)} data-testid="restore-mode-new" />A new container (recommended)</label>
        <label className={`flex gap-2 ${overReason ? 'opacity-60' : ''}`}>
          <input type="radio" checked={overwrite} disabled={!!overReason} onChange={() => setOverwrite(true)} data-testid="restore-mode-overwrite" />
          Over {vm ? `${vm.name} (CT ${vm.vmid})` : 'the original container'}{overReason ? ` (unavailable: ${overReason})` : ''}
        </label>
      </fieldset>
      {!overwrite && <IdField id={id} setId={setId} problem={badId} testid="restore-vmid" />}
      <label className="block space-y-1"><span>Volumes to</span>
        <select value={storage} onChange={(e) => setStorage(e.target.value)} className={`w-full ${input}`} data-testid="restore-storage">
          {!storages.length && <option value="">no storage on {node} holds container volumes</option>}
          {storages.map((s) => <option key={s} value={s}>{s}</option>)}
        </select></label>
    </ConfirmForm>
  )
}
