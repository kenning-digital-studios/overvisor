// SPDX-License-Identifier: AGPL-3.0-or-later
// BAL-01: "Balancing settings", the Balance panel's side panel: Proxmox CRS, the only thing that moves guests (HA
// guests, cluster-wide): scheduler mode, automatic rebalancing (threshold, margin, hold duration, method), rebalance on
// start. Written with the ops token, as the current value plus the changes (unknown sub-options kept), compare-and-set
// on a digest, audited. N1-01 §D removed Overvisor's rating parameters from here (the API leaves their stored file
// alone). Admins edit; everyone else sees the same values read-only with the reason. Notes are inline text.
import { useId, useMemo, useState } from 'react'
import { ops } from '../../data'
import { invalidate } from '../../lib/invalidate'
import { toast } from '../../lib/toasts'
import { useAsync } from '../../lib/useAsync'
import {
  METHODS, MODES, crsBeforeAfter, crsChanges, crsErrors, crsForm, crsNotes, holdText, imbalanceText,
} from '../../lib/balanceSettings'
import ConfirmDialog from '../ConfirmDialog'
import { SlotFooter } from '../FooterSlot'
import SidePanel, { usePanel } from '../SidePanel'
import { Loading, PageError, btnNeutral, btnPrimary, input, muted } from '../ui'

const note = {
  warn: 'rounded-lg bg-amber-50 px-2.5 py-1.5 text-amber-950 ring-1 ring-inset ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30',
  info: 'rounded-lg bg-slate-100 px-2.5 py-1.5 text-slate-800 dark:bg-white/5 dark:text-slate-200',
}
const fieldErr = 'mt-0.5 block text-xs font-medium text-rose-700 dark:text-rose-300'
const sectionH = 'text-sm font-semibold'
const DEFAULT_ROUND_S = 10

export default function BalanceSettings({ onClose, readOnly }) {
  const s = useAsync(() => ops.balanceSettings(), [])
  return (
    <SidePanel open title="Balancing settings" subtitle="Proxmox CRS: how Proxmox places and rebalances HA guests" onClose={onClose} testid="balance-settings">
      {s.error && !s.data ? <PageError error={s.error} /> : !s.data ? <Loading /> : <Body s={s.data} readOnly={readOnly} />}
      <SlotFooter><button type="button" className={btnNeutral} onClick={onClose} data-testid="balance-settings-close">Close</button></SlotFooter>
    </SidePanel>
  )
}

function Body({ s, readOnly }) {
  return (
    <div className="space-y-6 text-sm">
      <CrsSection s={s} readOnly={readOnly} />
    </div>
  )
}

function ReadOnlyLine({ why, testid }) {
  return <p className={`text-xs ${muted}`} data-testid={testid}>Read-only: {why}</p>
}

// ---- 1. Proxmox CRS ----

function CrsSection({ s, readOnly }) {
  const id = useId()
  const panel = usePanel()
  const [base, setBase] = useState(s.crs)  // what the form was built from (its digest goes with the save)
  const [f, setF] = useState(() => crsForm(s.crs))
  const [confirm, setConfirm] = useState(false)
  const [conflict, setConflict] = useState(null)
  const live = s.crs
  const why = readOnly ?? (s.can_edit_crs ? null : s.why_not)
  const errors = crsErrors(f, s.schema?.['ha-auto-rebalance-hold-duration']?.maximum ?? 360)
  const changes = useMemo(() => (base ? crsChanges(base, f) : {}), [base, f])
  const notes = crsNotes(f)
  const changedElsewhere = base && live && live.digest !== base.digest
  if (!base) return (
    <section aria-labelledby={`${id}-h`} data-testid="crs-section" className="space-y-2">
      <h3 id={`${id}-h`} className={sectionH}>Proxmox CRS</h3>
      <p role="alert" className="text-rose-700 dark:text-rose-300">The CRS settings could not be read ({s.crs_error ?? 'unknown error'}).</p>
    </section>
  )
  const set = (k) => (e) => setF((x) => ({ ...x, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value }))
  const reload = (crs) => { setBase(crs); setF(crsForm(crs)); setConflict(null); panel?.setDirty(false) }
  const on = f.auto_rebalance
  const roundS = s.round_s ?? DEFAULT_ROUND_S
  return (
    <section aria-labelledby={`${id}-h`} data-testid="crs-section" className="space-y-3">
      <div>
        <h3 id={`${id}-h`} className={sectionH}>Proxmox CRS <span className={`font-normal ${muted}`}>· moves HA guests, whole cluster</span></h3>
        <p className={`text-xs ${muted}`}>The HA manager's scheduler. It moves only HA-managed guests. A guest can be kept out of automatic moves in its HA settings.</p>
      </div>
      {why && <ReadOnlyLine why={why} testid="crs-readonly" />}
      {changedElsewhere && (
        <p className={note.warn} data-testid="crs-changed-elsewhere">
          The CRS settings changed since this panel opened.{' '}
          <button type="button" className="font-medium underline" onClick={() => reload(live)}>Load the current values</button>
        </p>
      )}
      <fieldset disabled={!!why} className="space-y-3">
        <fieldset>
          <legend className="font-medium">Scheduler mode</legend>
          <div className="mt-1 space-y-1">
            {MODES.map((m) => (
              <label key={m.id} className="flex gap-2">
                <input type="radio" name={`${id}-mode`} checked={f.mode === m.id} onChange={() => setF((x) => ({ ...x, mode: m.id }))} data-testid={`crs-mode-${m.id}`} />
                <span><span className="font-medium">{m.label}</span> <span className={muted}>{m.help}</span></span>
              </label>
            ))}
          </div>
        </fieldset>
        <label className="flex gap-2">
          <input type="checkbox" checked={f.auto_rebalance} onChange={set('auto_rebalance')} data-testid="crs-auto" />
          <span><span className="font-medium">Automatic rebalancing</span> <span className={muted}>Proxmox migrates HA guests when the nodes' load stays uneven</span></span>
        </label>
        <p className={`text-xs ${on && f.mode !== 'basic' ? '' : muted}`} data-testid="crs-imbalance">
          Imbalance: {imbalanceText(s.imbalance, f)}
        </p>
        <div className={`grid grid-cols-1 gap-3 sm:grid-cols-3 ${on ? '' : 'opacity-70'}`}>
          <label className="block">
            <span className="block">Threshold (%)</span>
            <input inputMode="decimal" value={f.threshold} onChange={set('threshold')} className={`w-full ${input}`} data-testid="crs-threshold" aria-invalid={errors.threshold ? true : undefined} />
            <span className={`block text-xs ${muted}`}>acts when the imbalance stays above this</span>
            {errors.threshold && <span className={fieldErr}>{errors.threshold}</span>}
          </label>
          <label className="block">
            <span className="block">Improvement margin (%)</span>
            <input inputMode="decimal" value={f.margin} onChange={set('margin')} className={`w-full ${input}`} data-testid="crs-margin" aria-invalid={errors.margin ? true : undefined} />
            <span className={`block text-xs ${muted}`}>a move must cut the imbalance by at least this</span>
            {errors.margin && <span className={fieldErr}>{errors.margin}</span>}
          </label>
          <label className="block">
            <span className="block">Hold duration (rounds)</span>
            <input inputMode="numeric" value={f.hold_duration} onChange={set('hold_duration')} className={`w-full ${input}`} data-testid="crs-hold" aria-invalid={errors.hold_duration ? true : undefined} />
            <span className={`block text-xs ${muted}`} data-testid="crs-hold-time">{errors.hold_duration ? '' : `${holdText(f.hold_duration, roundS)} (one round ≈ ${roundS} s)`}</span>
            {errors.hold_duration && <span className={fieldErr}>{errors.hold_duration}</span>}
          </label>
        </div>
        <label className={`block ${on ? '' : 'opacity-70'}`}>
          <span className="block">Method</span>
          <select value={f.method} onChange={set('method')} className={`w-full ${input}`} data-testid="crs-method">
            {METHODS.map((m) => <option key={m.id} value={m.id}>{m.label}</option>)}
          </select>
          <span className={`block text-xs ${muted}`}>how candidate moves are scored; the move that lowers the imbalance most is chosen</span>
        </label>
        {!on && <p className={`text-xs ${muted}`} data-testid="crs-off-note">Automatic rebalancing is off: these values are kept and apply when it is turned on.</p>}
        <label className="flex gap-2">
          <input type="checkbox" checked={f.rebalance_on_start} onChange={set('rebalance_on_start')} data-testid="crs-on-start" />
          <span><span className="font-medium">Rebalance on start</span> <span className={muted}>pick the best node when an HA guest is started from stopped</span></span>
        </label>
      </fieldset>
      {notes.length > 0 && (
        <ul className="space-y-1 text-xs" data-testid="crs-notes">
          {notes.map((n) => <li key={n.code} className={note[n.level]} data-code={n.code}>{n.text}</li>)}
        </ul>
      )}
      {Object.keys(base.unknown ?? {}).length > 0 && (
        <p className={`text-xs ${muted}`} data-testid="crs-unknown">Also set in Proxmox and kept as it is: {Object.entries(base.unknown).map(([k, v]) => (v == null ? k : `${k}=${v}`)).join(', ')}.</p>
      )}
      {conflict && <p role="alert" className={note.warn} data-testid="crs-conflict">{conflict.message} <button type="button" className="font-medium underline" onClick={() => reload(conflict.current)}>Load the current values</button></p>}
      {!why && (
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" className={`${btnPrimary} disabled:cursor-not-allowed disabled:opacity-50`} data-testid="crs-save"
            disabled={!Object.keys(changes).length || Object.keys(errors).length > 0} onClick={() => setConfirm(true)}>Save CRS settings…</button>
          {Object.keys(changes).length > 0 && <button type="button" className={btnNeutral} onClick={() => reload(base)} data-testid="crs-undo">Undo changes</button>}
          <span className={`text-xs ${muted}`}>{Object.keys(changes).length ? `${Object.keys(changes).length} change${Object.keys(changes).length === 1 ? '' : 's'}` : 'No changes'}</span>
        </div>
      )}
      <p className={`text-xs ${muted}`} data-testid="crs-string">In datacenter.cfg: <span className="font-mono">crs: {base.string || '(not set: Proxmox defaults)'}</span></p>
      {confirm && (
        <ConfirmDialog title="Change Proxmox CRS settings?" danger={false} confirmLabel="Save CRS settings" testid="crs-confirm"
          summary={<>
            <p>Proxmox's HA manager uses the new values from its next round, for the whole cluster.</p>
            <BeforeAfter rows={crsBeforeAfter(base, changes)} testid="crs-before-after" />
          </>}
          onConfirm={async () => {
            try {
              const r = await ops.setCrs({ digest: base.digest, ...changes })
              reload(r.crs)
              toast({ tone: 'ok', title: r.unchanged ? 'CRS settings unchanged' : 'CRS settings saved' })
              invalidate({})
            } catch (err) {
              if (err?.code === 'changed' && err.body?.current) { setConflict({ message: err.message, current: err.body.current }); return }
              throw err
            }
          }}
          onClose={() => setConfirm(false)} />
      )}
    </section>
  )
}

function BeforeAfter({ rows, testid }) {
  return (
    <table className="mt-1 w-full text-left text-sm" data-testid={testid}>
      <thead className={`text-xs ${muted}`}><tr><th scope="col" className="pr-3 font-medium">Setting</th><th scope="col" className="pr-3 font-medium">Now</th><th scope="col" className="font-medium">After</th></tr></thead>
      <tbody>
        {rows.map((r) => <tr key={r.field} data-field={r.field}><td className="pr-3">{r.label}</td><td className={`pr-3 ${muted}`}>{r.before}</td><td className="font-medium">{r.after}</td></tr>)}
      </tbody>
    </table>
  )
}
