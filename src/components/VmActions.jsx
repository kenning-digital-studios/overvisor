// SPDX-License-Identifier: AGPL-3.0-or-later
// The VM page's changes (ACT-01): the inline confirms under the action bar (power, snapshot, backup), the typed
// confirm for stop and reset, and the snapshot list's rollback and delete. Every change returns a Proxmox task,
// which goes to the task tray.
import { useState } from 'react'
import { ops } from '../data'
import { guestWord } from '../lib/ct'
import { guestOps } from '../lib/guestOps'
import { useMe } from '../lib/session'
import { trackTask } from '../lib/taskStore'
import { formatTimestamp } from '../lib/time'
import { toast } from '../lib/toasts'
import ConfirmDialog, { ConfirmForm } from './ConfirmDialog'
import { HaConfirmDialog, HaConfirmForm } from './ct/HaRestart'
import { useWriteGate } from './Gated'
import InlineConfirm from './InlineConfirm'
import { usePanelUp } from './SidePanel'
import Menu from './Menu'
import { input, muted } from './ui'

const POWER_DONE = { start: 'Start', shutdown: 'Shut down', reboot: 'Reboot', suspend: 'Suspend', resume: 'Resume', stop: 'Stop', reset: 'Reset' }

/** Send a change, put its task in the tray, say so. */
export function useRunTask() {
  const { me } = useMe()
  return async (promise, { label, target, vmid }) => {
    const started = await promise
    trackTask(started, { label, target, by: me?.user ?? null, vmid })
    toast({ tone: 'info', title: `Started: ${label}`, body: 'Follow it in Tasks.' })
    return started
  }
}

/** A snapshot name Proxmox accepts (pve-configid: a letter first, then letters, digits, - and _). */
export function defaultSnapshotName(now = new Date()) {
  const p = (n) => String(n).padStart(2, '0')
  return `snap-${now.getFullYear()}${p(now.getMonth() + 1)}${p(now.getDate())}-${p(now.getHours())}${p(now.getMinutes())}`
}
export const SNAPSHOT_NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{1,39}$/

/** The storages a backup can go to on this node: content includes backup, enabled, PBS first. */
export function backupTargets(storageConfig, node) {
  return storageConfig
    .filter((s) => String(s.content ?? '').split(',').includes('backup') && !Number(s.disable) && (!s.nodes || String(s.nodes).split(',').includes(node)))
    .sort((a, b) => (a.type === 'pbs' ? 0 : 1) - (b.type === 'pbs' ? 0 : 1) || a.storage.localeCompare(b.storage))
}

/**
 * Power: start, shutdown, reboot, suspend, resume. One line, no dialog. LXC-01: a start or a shutdown can make HA move a running container, which
 * restarts; the API knows, so it is sent without `restart` first. When the API asks (409 restart_required), nothing has been changed: the line gives
 * way to the confirm dialog with the names, and only its button sends `restart: true`, for this guest and this action. `line`: the line's own words
 * (the Held card has others).
 */
export function PowerInline({ action, vm, onDone, onCancel = onDone, line = {} }) {
  const run = useRunTask()
  const [named, setNamed] = useState(/** @type {Array<{ sid: string, name?: string }>|null} */ (null))
  const label = `${POWER_DONE[action.id]} ${vm.name}`
  const send = async (ack) => {
    await run(guestOps(vm.kind).power(vm.node, vm.vmid, { action: action.id, ...ack }), { label, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid })
    onDone()
  }
  if (named) {
    return <HaConfirmDialog title={`${action.label}: ${vm.name} (${guestWord(vm.kind)} ${vm.vmid})`} confirmLabel={action.label} danger={false} named={named} testid="power-restart"
      summary={<p>{action.effect}</p>} onConfirm={send} onClose={onCancel} />
  }
  return (
    <InlineConfirm question={`${action.label} ${vm.name}?`} effect={action.effect} confirmLabel={action.label} {...line} onCancel={onCancel}
      onConfirm={async () => {
        try { await send({}) } catch (e) {
          if (e?.code !== 'restart_required') throw e
          setNamed(e.body?.containers ?? [])
        }
      }} />
  )
}

/** Snapshot: name, RAM, note. One line, no dialog. */
export function SnapshotInline({ vm, ramReason, onDone, panel = false }) {
  const run = useRunTask()
  const [name, setName] = useState(defaultSnapshotName)
  const [vmstate, setVmstate] = useState(false)  // never for a container: it has no RAM to save
  const [description, setDescription] = useState('')
  const valid = SNAPSHOT_NAME_RE.test(name) && name.toLowerCase() !== 'current'
  return (
    <InlineConfirm panel={panel} question={`Snapshot ${vm.name}?`} confirmLabel="Take snapshot" disabled={!valid} reason="Fix the snapshot name first." onCancel={onDone} testid="snapshot-form"
      onConfirm={async () => {
        await run(guestOps(vm.kind).snapshot(vm.node, vm.vmid, { name, vmstate: vmstate || undefined, description: description || undefined }),
          { label: `Snapshot ${vm.name} (${name})`, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid })
        onDone()
      }}>
      <label className="flex items-center gap-2">
        <span className={muted}>Name</span>
        <input value={name} onChange={(e) => setName(e.target.value)} maxLength={40} aria-invalid={!valid} aria-label="Snapshot name"
          className={`w-48 font-mono ${input}`} data-testid="snapshot-name" autoFocus />
      </label>
      {vm.kind !== 'ct' && <label className="flex items-center gap-2" title={ramReason ?? undefined}>
        <input type="checkbox" checked={vmstate} disabled={!!ramReason} onChange={(e) => setVmstate(e.target.checked)} className="h-4 w-4" data-testid="snapshot-ram" />
        <span>Include RAM{ramReason ? ` (${ramReason})` : ''}</span>
      </label>}
      <label className="flex min-w-[12rem] flex-1 items-center gap-2">
        <span className={muted}>Note</span>
        <input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={1024} aria-label="Snapshot note" className={`min-w-0 flex-1 ${input}`} />
      </label>
      {!valid && <span className="basis-full text-xs text-rose-800 dark:text-rose-300">A letter first, then letters, digits, - or _ (2 to 40); not “current”.</span>}
    </InlineConfirm>
  )
}

/** Backup now: storage, mode, notes, protected. One line, no dialog. */
export function BackupInline({ vm, storageConfig, notes = [], onDone, panel = false }) {
  const run = useRunTask()
  const targets = backupTargets(storageConfig, vm.node)
  const [storage, setStorage] = useState(targets[0]?.storage ?? '')
  const [mode, setMode] = useState('snapshot')
  const [text, setText] = useState('')
  const [prot, setProt] = useState(false)
  const [typing, setTyping] = useState(false)
  usePanelUp(panel && typing, () => setTyping(false))  // "‹ Back up": back to the form; Cancel closes the panel
  // vzdump mode "stop" shuts a running VM down for the backup: the typed name, as for Stop (the API insists too).
  const [runs, setRuns] = useState(false)
  const stops = mode === 'stop' && (vm.status === 'running' || runs)
  const start = (confirm) => run(guestOps(vm.kind).backup(vm.node, vm.vmid, { storage, mode, notes: text || undefined, protected: prot || undefined, confirm }),
    { label: `Backup ${vm.name} to ${storage}`, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid })
  const typedSummary = <><p className="font-semibold">{vm.name} on {vm.node} is shut down, backed up to {storage}, then started again.</p><p>It is unavailable until the backup finishes.</p></>
  // In the side panel the typed name replaces the form there (UI-02); on its own it is the dialog over the page.
  if (panel && typing) {
    return <ConfirmForm confirmName={vm.name} confirmLabel="Stop and back up" onClose={() => setTyping(false)} testid="backup-stop-dialog"
      summary={typedSummary} onConfirm={async () => { await start(vm.name); onDone() }} />
  }
  return (
    <>
    <InlineConfirm panel={panel} question={`Back up ${vm.name} now?`} confirmLabel={stops ? 'Back up…' : 'Back up'} disabled={!storage} reason={`No backup storage on ${vm.node}: nothing to back up to.`} onCancel={onDone} testid="backup-form"
      onConfirm={async () => {
        if (stops) { setTyping(true); return }
        try {
          await start(undefined)
        } catch (e) {
          // LXC-01: a container that was started since the form read it: the API wants the name, so there is a field for it
          if (vm.kind !== 'ct' || mode !== 'stop' || e?.code !== 'confirm_mismatch') throw e
          setRuns(true)
          setTyping(true)
          return
        }
        onDone()
      }}>
      <label className="flex items-center gap-2">
        <span className={muted}>To</span>
        <select value={storage} onChange={(e) => setStorage(e.target.value)} className={input} aria-label="Backup storage" data-testid="backup-storage">
          {targets.length === 0 && <option value="">no backup storage on {vm.node}</option>}
          {targets.map((s) => <option key={s.storage} value={s.storage}>{s.storage} ({s.type})</option>)}
        </select>
      </label>
      <label className="flex items-center gap-2">
        <span className={muted}>Mode</span>
        <select value={mode} onChange={(e) => setMode(e.target.value)} className={input} aria-label="Backup mode">
          <option value="snapshot">{vm.kind === 'ct' ? 'Snapshot' : 'Snapshot (keeps running)'}</option>
          <option value="suspend">Suspend</option>
          <option value="stop">Stop</option>
        </select>
      </label>
      <label className="flex min-w-[10rem] flex-1 items-center gap-2">
        <span className={muted}>Notes</span>
        <input value={text} onChange={(e) => setText(e.target.value.replace(/[\r\n]/g, ' '))} maxLength={1024} aria-label="Backup notes" placeholder="{{guestname}} by hand" className={`min-w-0 flex-1 ${input}`} />
      </label>
      <label className="flex items-center gap-2">
        <input type="checkbox" checked={prot} onChange={(e) => setProt(e.target.checked)} className="h-4 w-4" />
        <span>Protected</span>
      </label>
      {notes.map((n) => <span key={n} className={`basis-full text-xs ${muted}`}>{n}</span>)}
      {stops && <span className="basis-full text-xs text-amber-800 dark:text-amber-300" data-testid="backup-stop-note">Stop mode shuts {vm.name} down for the length of the backup: you will be asked to type its name.</span>}
      <span className={`basis-full text-xs ${muted}`}>A backup started here never prunes older ones.</span>
    </InlineConfirm>
    {typing && (
      <ConfirmDialog title={`Back up ${vm.name} in stop mode`} confirmName={vm.name} confirmLabel="Stop and back up" onClose={() => setTyping(false)} testid="backup-stop-dialog"
        summary={typedSummary} onConfirm={async () => { await start(vm.name); onDone() }} />
    )}
    </>
  )
}

/**
 * UI-02: the Snapshots tab. A dense table, newest first; each row's ⋯ menu has Roll back… (the typed name, in the side
 * panel) and Delete… (the side panel). `onPanel(panel, snap)` opens them; `lacking(panel)`: what the person's Proxmox account lacks for it.
 */
export function SnapshotsTable({ snapshots, current, reason = null, onPanel, kind = 'vm', lacking = () => null }) {
  const gate = useWriteGate()
  const why = reason ?? (gate.allowed ? null : gate.reason)
  if (!snapshots.length) return <p className={`text-sm ${muted}`} data-testid="snapshots-empty">No snapshots.</p>
  return (
    <div className="relative overflow-x-auto rounded-xl bg-white ring-1 ring-slate-200 dark:bg-surface dark:ring-white/[0.08]" data-scroll-region="x">
      <table className="w-full text-left text-sm" data-testid="snapshot-list">
        <thead className={`bg-slate-50 text-xs uppercase tracking-wide dark:bg-white/[0.03] ${muted}`}>
          <tr><th className="px-3 py-1.5 font-medium">Name</th><th className="px-2 py-1.5 font-medium">Taken</th>{kind === 'vm' && <th className="px-2 py-1.5 font-medium">RAM</th>}<th className="px-2 py-1.5 font-medium">Note</th><th className="w-10 px-2"><span className="sr-only">Actions</span></th></tr>
        </thead>
        <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
          {snapshots.map((s) => (
            <tr key={s.name} data-snapshot={s.name}>
              <td className="whitespace-nowrap px-3 py-1.5"><span className="font-mono font-semibold">{s.name}</span>
                {s.name === current && <span className="ml-2 rounded-full bg-cobalt-tint px-2 text-xs text-cobalt-deep ring-1 ring-cobalt/30 dark:bg-cobalt-soft/10 dark:text-cobalt-pale">current state is based on this</span>}</td>
              <td className={`whitespace-nowrap px-2 py-1.5 font-mono tabular-nums ${muted}`}>{s.snaptime ? formatTimestamp(s.snaptime) : '—'}</td>
              {kind === 'vm' && <td className={`px-2 py-1.5 ${muted}`}>{s.vmstate ? 'with RAM' : '—'}</td>}
              <td className="max-w-[28rem] truncate px-2 py-1.5" title={s.description ?? ''}>{s.description}</td>
              <td className="px-2 py-1 text-right">
                <Menu label={`Snapshot ${s.name}: actions`} iconOnly align="right" width="w-44" testid="snapshot-menu" entries={[
                  { id: 'rollback', label: 'Roll back…', testid: 'snapshot-rollback', reason: why ?? lacking('rollback'), effect: `Returns the ${kind === 'ct' ? 'container' : 'VM'} to this snapshot. Changes since then are lost.`, onSelect: () => onPanel('rollback', s.name) },
                  { id: 'delete', label: 'Delete…', testid: 'snapshot-delete', reason: why ?? lacking('snapshot-delete'), danger: true, effect: `Removes the snapshot. The ${kind === 'ct' ? 'container' : 'VM'}'s current state is not touched.`, onSelect: () => onPanel('snapshot-delete', s.name) },
                ]} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** Roll back to a snapshot: the typed name (ACT-01), in the side panel. LXC-01: a start afterwards can make HA move a running container; the API asks, as for Start. */
export function RollbackForm({ vm, snap, onDone }) {
  const run = useRunTask()
  const [start, setStart] = useState(false)
  return (
    <HaConfirmForm of={String(start)} confirmName={vm.name} confirmLabel="Roll back" onClose={onDone} testid="rollback-dialog"
      summary={<><p className="font-semibold">{vm.name} returns to snapshot {snap}.</p><p>Everything written since then, on every disk in the snapshot, is lost. This cannot be undone.</p></>}
      onConfirm={(ack) => run(ops.rollback(vm.node, vm.vmid, snap, { start: start || undefined, confirm: vm.name, ...ack }), { label: `Roll back ${vm.name} to ${snap}`, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid })}>
      <label className="flex items-center gap-2">
        <input type="checkbox" checked={start} onChange={(e) => setStart(e.target.checked)} className="h-4 w-4" />
        <span>Start the VM after the rollback</span>
      </label>
    </HaConfirmForm>
  )
}

/** Delete a snapshot: one confirm (the VM itself is not changed), in the side panel. */
export function SnapshotDeleteForm({ vm, snap, onDone }) {
  const run = useRunTask()
  return (
    <ConfirmForm confirmLabel="Delete snapshot" onClose={onDone} testid="snapshot-delete-form"
      summary={<><p className="font-semibold">Delete snapshot {snap} of {vm.name}?</p><p>The {vm.kind === 'ct' ? 'container' : 'VM'} itself is not changed.</p></>}
      onConfirm={() => run(guestOps(vm.kind).deleteSnapshot(vm.node, vm.vmid, snap), { label: `Delete snapshot ${snap} of ${vm.name}`, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid })} />
  )
}
