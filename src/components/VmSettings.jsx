// SPDX-License-Identifier: AGPL-3.0-or-later
// The VM page's options, edited in place, and the danger zone (ACT-01).
import { Pencil } from 'lucide-react'
import { useRef, useState } from 'react'
import { useNavigate } from '../lib/router'
import { ops } from '../data'
import { splitTags } from '../lib/format'
import { TIERS, TIER_MODE_NOTE, TIER_TEXT, isTierTag, tierOf, withTier } from '../lib/tiers'
import TierBadge from './TierBadge'
import { invalidate } from '../lib/invalidate'
import { toast } from '../lib/toasts'
import { HOSTNAME_RE } from '../lib/ctActions'
import { formOf, rebase } from '../lib/ctEdit'
import { guestOps } from '../lib/guestOps'
import { HaConfirmForm } from './ct/HaRestart'
import { SlotFooter } from './FooterSlot'
import { GatedButton, SubmitButton, focusFirstProblem } from './Gated'
import { usePanel, usePanelUp } from './SidePanel'
import { Tag, btnNeutral, btnPrimary, input, muted } from './ui'
import { useRunTask } from './VmActions'

const DNS_NAME_RE = /^(?:(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9-]*[A-Za-z0-9])\.)*(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9-]*[A-Za-z0-9])$/
const TAG_RE = /^[A-Za-z0-9_][A-Za-z0-9_+.-]*$/

/** "order=2,up=30" → { order: 2, up: 30 }. */
export function parseStartup(s) {
  const out = {}
  for (const part of String(s ?? '').split(',').filter(Boolean)) {
    const [k, v] = part.includes('=') ? part.split('=') : ['order', part]
    if (['order', 'up', 'down'].includes(k) && /^\d+$/.test(v)) out[k] = Number(v)
  }
  return out
}

/** The options form's fields, from the config. */
export function optionsFrom(config) {
  const st = parseStartup(config.startup)
  // TIER-01: the failover tier is its own field (one tier-N tag); the tags field holds the others
  const all = splitTags(config.tags)
  const t = tierOf(all)
  return {
    name: config.name ?? config.hostname ?? '', tags: all.filter((x) => !isTierTag(x)).join(' '), tier: t.tagged ? String(t.tier) : '',
    description: config.description ?? '',
    onboot: !!Number(config.onboot ?? 0), protection: !!Number(config.protection ?? 0),
    order: st.order ?? '', up: st.up ?? '', down: st.down ?? '',
  }
}

/**
 * Only what changed, in the API's shape. Returns { body, errors }.
 * @param {ReturnType<typeof optionsFrom>} was @param {ReturnType<typeof optionsFrom>} now @param {string} [kind] 'ct': its name is a host name, one DNS label (LXC-01)
 */
export function optionsDiff(was, now, kind = 'vm') {
  const body = {}
  const errors = []
  if (now.name !== was.name) {
    if (kind === 'ct') {
      if (!HOSTNAME_RE.test(now.name)) errors.push('Name: letters, digits and - (one DNS label), up to 63')
      body.hostname = now.name
    } else {
      if (!DNS_NAME_RE.test(now.name) || now.name.length > 63) errors.push('Name: letters, digits, - and dots (a DNS name), up to 63')
      body.name = now.name
    }
  }
  const typed = now.tags.split(/[\s,;]+/).filter(Boolean)
  const tierOfForm = (f) => (f.tier === '' || f.tier == null ? null : Number(f.tier))
  const tags = withTier(typed, tierOfForm(now))
  if (typed.some(isTierTag)) errors.push('Tags: set the failover tier with the Failover tier field, not as a tag')
  if (tags.join(' ') !== withTier(was.tags.split(' ').filter(Boolean), tierOfForm(was)).join(' ')) {
    const bad = typed.filter((t) => !TAG_RE.test(t) || t.length > 64)
    if (bad.length) errors.push(`Tags: ${bad.join(', ')}: letters, digits, _ + . - only, not starting with + . -`)
    if (new Set(tags.map((t) => t.toLowerCase())).size !== tags.length) errors.push('Tags: one is listed twice')
    body.tags = tags
  }
  if (now.description !== was.description) body.description = now.description
  if (now.onboot !== was.onboot) body.onboot = now.onboot
  if (now.protection !== was.protection) body.protection = now.protection
  const st = ['order', 'up', 'down']
  if (st.some((k) => String(now[k]) !== String(was[k]))) {
    const v = {}
    for (const k of st) {
      if (now[k] === '' || now[k] == null) continue
      if (!/^\d+$/.test(String(now[k]))) errors.push(`Start/stop ${k}: a whole number`)
      else v[k] = Number(now[k])
    }
    body.startup = Object.keys(v).length ? v : null
  }
  return { body, errors }
}

function Row({ label, children }) {
  return (
    <div className="grid gap-1 sm:grid-cols-[10rem_minmax(0,1fr)] sm:items-start">
      <dt className={`pt-1.5 text-sm font-medium ${muted}`}>{label}</dt>
      <dd className="min-w-0 text-sm">{children}</dd>
    </div>
  )
}

/** Name, tags, notes, start at boot, start/stop order, protection: shown, and edited in place by admins. `wait`: why a container's cannot be saved yet. */
export function VmOptions({ vm, config, template = false, startEditing = false, haManaged = null, wait = null }) {
  // TIER-01: a tier only matters to a guest HA manages (null: not known here)
  const haNote = haManaged === false ? ' This guest is not HA-managed: the tier has no effect until it is.' : ''
  const [editing, setEditing] = useState(startEditing)
  const isCt = vm.kind === 'ct'
  const start = (c) => (isCt ? formOf(optionsFrom(c)) : optionsFrom(c))
  const [form, setForm] = useState(startEditing && config ? start(config) : null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const panel = usePanel()
  // Opened for editing, the form is the panel; opened to read, "‹ Options" goes back to reading. Cancel closes the panel.
  usePanelUp(!!panel && editing && !startEditing, () => panel.guard(() => { setEditing(false); setForm(null); setError(null); panel.setDirty(false) }, { noKeep: true }))
  if (!config) return null
  const was = optionsFrom(config)
  const f = form && isCt ? rebase(form, start(config)) : form ?? was
  const { body, errors } = optionsDiff(was, f, vm.kind)
  // Templates: the API takes only name, tags, notes and protection (VM-01, review L2); the rest is locked.
  if (template) for (const k of Object.keys(body)) if (!['name', 'hostname', 'tags', 'description', 'protection'].includes(k)) delete body[k]
  const changed = Object.keys(body).length > 0
  const set = (k) => (e) => setForm({ ...f, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value })
  const save = async (e) => {
    e.preventDefault()
    if (!changed || errors.length || busy || wait) return
    setBusy(true)
    setError(null)
    try {
      await guestOps(vm.kind).setOptions(vm.node, vm.vmid, { ...body, digest: config.digest || undefined })
      toast({ tone: 'ok', title: `Saved options of ${body.name ?? body.hostname ?? vm.name}` })
      invalidate({ vmid: vm.vmid, node: vm.node })
      setEditing(false)
      setForm(null)
      panel?.setDirty(false)
    } catch (err) {
      setError(err)
      // a container's form then takes the values of now, beside what was typed: Save sends it again
      if (isCt && err?.code === 'conflict') invalidate({ vmid: vm.vmid, node: vm.node })
    } finally {
      setBusy(false)
    }
  }
  const startup = [was.order !== '' && `order ${was.order}`, was.up !== '' && `wait ${was.up} s after start`, was.down !== '' && `${was.down} s to shut down`].filter(Boolean).join(', ')
  return (
    <section aria-labelledby="opt-h" className="space-y-4" data-testid="vm-options">
      <div className="flex items-center justify-between gap-2">
        <h2 id="opt-h" className={`text-xs font-semibold uppercase tracking-wide ${muted}`}>Name, notes and boot</h2>
        {!editing && (
          <GatedButton className={btnNeutral} label="Edit options" tip={template ? "Change the template's name, tags, notes and protection." : "Change the name, tags, notes, boot and protection settings."} testid="options-edit"
            onClick={() => { setForm(start(config)); setEditing(true) }}>
            <Pencil aria-hidden="true" className="h-4 w-4" />Edit
          </GatedButton>
        )}
      </div>
      {!editing ? (
        <dl className="space-y-2">
          <Row label="Name">{was.name}</Row>
          <Row label="Tags">{was.tags ? <span className="flex flex-wrap gap-1">{was.tags.split(' ').map((t) => <Tag key={t}>{t}</Tag>)}</span> : <span className={muted}>none</span>}</Row>
          {!template && <Row label="Failover tier"><span className="flex flex-wrap items-center gap-2" data-testid="opt-tier-view"><TierBadge t={tierOf(was.tier === '' ? [] : [`tier-${was.tier}`])} long testid="opt-tier-badge" /><span className={`text-xs ${muted}`}>{TIER_TEXT[was.tier === '' ? 1 : Number(was.tier)]}{haNote}</span></span></Row>}
          {!template && <Row label="Start at boot">{was.onboot ? 'Yes' : 'No'}</Row>}
          {!template && <Row label="Start/stop order">{startup || <span className={muted}>default</span>}</Row>}
          <Row label="Protection">{was.protection ? isCt ? 'On: cannot be deleted, nor its volumes changed' : 'On: cannot be deleted, nor its disks removed' : 'Off'}</Row>
          <Row label="Notes">{was.description ? <span className="whitespace-pre-wrap">{was.description}</span> : <span className={muted}>none</span>}</Row>
          {panel && <SlotFooter><button type="button" className={btnNeutral} onClick={panel.close} data-testid="panel-done">Close</button></SlotFooter>}
        </dl>
      ) : (
        <form id={`opt-form-${vm.vmid}`} onSubmit={save} className="space-y-3" data-testid="options-form">
          <dl className="space-y-3">
            <Row label={<label htmlFor="opt-name">Name</label>}><input id="opt-name" value={f.name} onChange={set('name')} maxLength={63} className={`w-full max-w-sm font-mono ${input}`} autoFocus /></Row>
            <Row label={<label htmlFor="opt-tags">Tags</label>}><input id="opt-tags" value={f.tags} onChange={set('tags')} placeholder="space-separated" className={`w-full max-w-sm ${input}`} /></Row>
            {!template && <Row label={<label htmlFor="opt-tier">Failover tier</label>}>
              <span className="flex flex-wrap items-center gap-2">
                <select id="opt-tier" value={f.tier} onChange={set('tier')} className={`${isCt ? 'w-full ' : ''}max-w-sm ${input}`} data-testid="opt-tier">
                  <option value="">No tier tag (HA counts it as tier 1)</option>
                  {TIERS.map((t) => <option key={t} value={String(t)}>{`Tier ${t}: ${TIER_TEXT[t]}`}</option>)}
                </select>
                <span className={`text-xs ${muted}`} data-testid="opt-tier-note">Writes the tag tier-N (one at a time). {TIER_MODE_NOTE}{haNote}</span>
              </span>
            </Row>}
            {!template && <Row label="Start at boot"><label className="flex items-center gap-2 pt-1.5"><input type="checkbox" checked={f.onboot} onChange={set('onboot')} className="h-4 w-4" />Start when its node boots</label></Row>}
            {!template && <Row label="Start/stop order">
              <span className="flex flex-wrap gap-2">
                {[['order', 'Order'], ['up', 'Up delay (s)'], ['down', 'Down timeout (s)']].map(([k, l]) => (
                  <label key={k} className="flex items-center gap-1.5"><span className={muted}>{l}</span><input value={f[k]} onChange={set(k)} inputMode="numeric" className={`w-20 font-mono tabular-nums ${input}`} aria-label={l} /></label>
                ))}
              </span>
            </Row>}
            <Row label="Protection"><label className="flex items-center gap-2 pt-1.5"><input type="checkbox" checked={f.protection} onChange={set('protection')} className="h-4 w-4" data-testid="opt-protection" />Protect from deletion{isCt ? ' and its volumes from changes' : ''}</label></Row>
            <Row label={<label htmlFor="opt-desc">Notes</label>}><textarea id="opt-desc" value={f.description} onChange={set('description')} maxLength={8192} rows={4} className={`w-full ${input}`} /></Row>
          </dl>
          {errors.map((m) => <p key={m} className="text-sm text-rose-800 dark:text-rose-300" data-testid="options-problem">{m}</p>)}
          {error && <p role="alert" data-testid="options-error" className="text-sm text-rose-800 dark:text-rose-300">{String(error.message ?? error)}</p>}
          <SlotFooter>
            <button type="button" className={btnNeutral} onClick={() => (panel ? panel.requestClose() : (setEditing(false), setForm(null), setError(null)))}>Cancel</button>
            <SubmitButton form={`opt-form-${vm.vmid}`} className={`${btnPrimary} disabled:cursor-not-allowed disabled:opacity-50`} disabled={busy} busy={busy} testid="options-save"
              reason={busy ? null : errors.length ? `Fix ${errors.length === 1 ? 'the problem' : `the ${errors.length} problems`} above first.` : !changed ? 'Nothing changed yet.' : wait} reasonTone={errors.length ? 'danger' : 'muted'}
              onBlocked={() => { if (wait && changed && !errors.length) return; const fm = document.getElementById(`opt-form-${vm.vmid}`); focusFirstProblem({ root: fm, fallback: fm?.querySelector(errors.length ? '[data-testid=options-problem]' : 'input, textarea, select') }) }}>
              {busy ? 'Saving…' : 'Save'}
            </SubmitButton>
          </SlotFooter>
        </form>
      )}
    </section>
  )
}

/** Why Delete VM is not possible now (null when it is): protection off and stopped first (ACT-01). */
export function deleteReason(vm, config) {
  return !config ? 'its config could not be read' : Number(config.protection ?? 0) ? 'Protection is on: turn it off in Options first' : vm.status !== 'stopped' ? 'Shut it down first' : null
}

/** Delete the VM (ACT-01): the name typed, what goes with it chosen explicitly. UI-02: in the side panel (More → Delete VM…). */
export function DeleteVmForm({ vm, onDone }) {
  const run = useRunTask()
  const navigate = useNavigate()
  const [purge, setPurge] = useState(true)
  const [unref, setUnref] = useState(false)
  // After the delete the page is gone: leave for the list (replacing the panel's entry), not "back" to the panel.
  const deleted = useRef(false)
  return (
    <HaConfirmForm of={JSON.stringify([purge, unref])} confirmName={vm.name} confirmLabel="Delete VM" testid="delete-dialog"
      onClose={() => (deleted.current ? navigate('/guests', { replace: true }) : onDone())}
      summary={<><p className="font-semibold">VM {vm.vmid} ({vm.name}) on {vm.node} and every disk in its config are destroyed.</p><p>Backups on PBS are not touched. This cannot be undone.</p></>}
      onConfirm={async (ack) => {
        await run(ops.deleteVm(vm.node, vm.vmid, { purge, destroy_unreferenced_disks: unref, confirm: vm.name, ...ack }), { label: `Delete ${vm.name}`, target: `VM ${vm.vmid} on ${vm.node}`, vmid: vm.vmid })
        deleted.current = true
      }}>
      <fieldset className="space-y-2">
        <legend className="sr-only">Also remove</legend>
        <label className="flex items-start gap-2"><input type="checkbox" checked={purge} onChange={(e) => setPurge(e.target.checked)} className="mt-0.5 h-4 w-4" data-testid="delete-purge" />
          <span>Also remove it from backup jobs, replication and HA <span className={`block text-xs ${muted}`}>(purge)</span></span></label>
        <label className="flex items-start gap-2"><input type="checkbox" checked={unref} onChange={(e) => setUnref(e.target.checked)} className="mt-0.5 h-4 w-4" />
          <span>Also destroy disks named for VM {vm.vmid} that are not in its config <span className={`block text-xs ${muted}`}>(destroy-unreferenced-disks)</span></span></label>
      </fieldset>
    </HaConfirmForm>
  )
}
