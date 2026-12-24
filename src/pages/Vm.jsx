// SPDX-License-Identifier: AGPL-3.0-or-later
// The VM page. UI-02: one compact header (sticky under the top navigation) with everything you can do to a VM in
// menus: Console · Power ▾ · Edit Settings ▾ · Add hardware ▾ · Snapshots ▾ · Backup ▾ · Migrate… · ⋯ More. Every
// menu item that edits opens one right-side panel (src/components/SidePanel.jsx) holding that one form, reached by a
// deep link too (?panel=cpu, ?panel=add-disk, ?panel=snapshot, …), so the command palette and Back work. Below the
// header, tabs: Overview · Hardware · Snapshots · Backups · Activity (/guests/210/hardware).
// Every route, guard rail, typed confirmation, audit and HA follow-through is ACT-01's, VM-01's, PROV-01's and
// OPS-01's, unchanged: this page only decides where they are reached.
import {
  Archive, ArrowRightLeft, Camera, ChevronRight, Cpu, HardDrive, LayoutTemplate, MonitorUp, MoreHorizontal, Pause, Play, Plus, Power,
  RotateCcw, RotateCw, Settings2, Square, StepForward, TerminalSquare, Trash2,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, NavLink, useNavigate, useOutletContext, useParams, useSearchParams } from '../lib/router'
import ActionBar from '../components/ActionBar'
import ActionDialog from '../components/ActionDialog'
import { AlertBadge } from '../components/Alerts'
import Console from '../components/Console'
import { ReasonButton, useWriteGate } from '../components/Gated'
import HardwareTable, { rowPanelKinds, tableRows } from '../components/HardwareTable'
import HealthBar, { STATE_TEXT } from '../components/HealthBar'
import Menu from '../components/Menu'
import MigrateDialog from '../components/MigrateDialog'
import ConvertTemplateForm, { convertReason } from '../components/prov/ConvertTemplate'
import ConvertToVmForm, { convertToVmReason } from '../components/prov/ConvertToVm'
import { TemplateBanner, TemplateBuildBanner, isTemplateBuild } from '../components/prov/TemplateView'
import SidePanel from '../components/SidePanel'
import { TaskLogDialog } from '../components/TaskTray'
import { ActionTip } from '../components/Tooltip'
import { BackupInline, PowerInline, RollbackForm, SnapshotDeleteForm, SnapshotInline, SnapshotsTable } from '../components/VmActions'
import VmCharts from '../components/VmCharts'
import VmHardware from '../components/VmHardware'
import VmIpFact from '../components/VmIps'
import { VmBackups, VmHa } from '../components/VmOps'
import { DeleteVmForm, VmOptions, deleteReason } from '../components/VmSettings'
import TierBadge from '../components/TierBadge'
import { tierOf } from '../lib/tiers'
import { Loading, NOT_IN_DATA, NotInData, PageError, StatusBadge, Tag, btnNeutral, btnPrimary, card, ease, focusRing, muted } from '../components/ui'
import { IS_LIVE, getMappings, getPending, getVm, getVmRrd, ops } from '../data'
import { haStateOf } from '../lib/fleet'
import { formatBytes, formatDuration, formatPct, splitTags } from '../lib/format'
import { STATE_LABEL } from '../lib/health'
import { pendingChanges } from '../lib/hw'
import { seeTask } from '../lib/taskStore'
import { formatTimestamp } from '../lib/time'
import { usePanelRoute } from '../lib/usePanelRoute'
import { useAsync } from '../lib/useAsync'
import { usePersistentState } from '../lib/usePersistentState'
import { usePolling } from '../lib/usePolling'
import { ACTIONS, actionStates, parseDisks } from '../lib/vm'
import {
  ADD_ITEMS, EDIT_ITEMS, addHardwareReasons, hasCloudinitDrive, likelyPower, newestSnapshots, panelTitle, pendingLabel,
  powerItems, ROW_PANELS,
} from '../lib/vmMenus'

const ICONS = { start: Play, shutdown: Power, reboot: RotateCw, suspend: Pause, resume: StepForward, stop: Square, reset: RotateCcw }
const TIMEFRAMES = [
  { id: 'hour', label: '1 h' },
  { id: 'day', label: '24 h' },
  { id: 'week', label: '7 d' },
]
const TABS = [
  { id: 'overview', label: 'Overview', path: '' },
  { id: 'hardware', label: 'Hardware', path: 'hardware' },
  { id: 'snapshots', label: 'Snapshots', path: 'snapshots' },
  { id: 'backups', label: 'Backups', path: 'backups' },
  { id: 'activity', label: 'Activity', path: 'activity' },
]
const CT_REASON = 'Containers (LXC) are out of scope for changes'

/** Memory or CPU health in the summary strip: state, bar and the reasons, in words. */
function HealthFact({ label, health, testid }) {
  if (!health) return null
  return (
    <div className="col-span-2 min-w-0" data-testid={testid} data-state={health.state}>
      <dt className={`text-[11px] font-medium uppercase tracking-wide ${muted}`}>{label}</dt>
      <dd className="mt-0.5">
        <span className="flex items-center gap-2">
          <HealthBar health={health} label={label} className="h-1.5 flex-1" />
          <span className={`w-12 text-right text-sm font-mono tabular-nums ${STATE_TEXT[health.state]}`}>{formatPct(health.value)}</span>
          <span className={`w-14 text-sm font-semibold ${STATE_TEXT[health.state]}`} data-testid={`${testid}-state`}>{STATE_LABEL[health.state]}</span>
        </span>
        <span className={`mt-0.5 line-clamp-2 block text-xs ${muted}`} title={health.text} data-testid={`${testid}-why`}>{health.text}</span>
      </dd>
    </div>
  )
}

function Fact({ label, children, testid, className = '' }) {
  return (
    <div className={`min-w-0 ${className}`} data-testid={testid}>
      <dt className={`text-[11px] font-medium uppercase tracking-wide ${muted}`}>{label}</dt>
      <dd className="mt-0.5 break-words text-sm">{children}</dd>
    </div>
  )
}

/** "One-minute", "30-minute": the RRD step, from the first two points. */
function stepLabel(points) {
  const step = points.length > 1 ? Math.round((points[1].time - points[0].time) / 60) : 1
  const words = { 1: 'One-minute', 30: '30-minute', 180: '3-hour' }
  return words[step] ?? `${step}-minute`
}

/** This VM's tasks and audit lines (OPS-01's activity route, filtered to the VMID). */
function VmActivity({ vmid }) {
  const list = useAsync(() => (IS_LIVE ? ops.activity({ vmid: String(vmid), limit: 50 }) : Promise.resolve(null)), [vmid])
  const [upid, setUpid] = useState(null)
  if (!IS_LIVE) return <NotInData>The audit log and the task history come from the API; the example data have neither.</NotInData>
  const rows = list.data?.data ?? []
  return (
    <section aria-label="Activity" className="space-y-2" data-testid="vm-activity">
      <div className="flex items-center gap-2">
        <h2 className="mr-auto text-sm font-semibold">Tasks and audit lines for VM {vmid}</h2>
        <Link to={`/activity?vmid=${vmid}`} className="text-sm underline-offset-2 hover:underline">All activity for VM {vmid}</Link>
      </div>
      {list.data?.audit === false && <p className={`text-sm ${muted}`}>The task history only: Overvisor's audit log is for overvisor-admins.</p>}
      {list.error && <PageError error={list.error} />}
      {list.loading && !list.data && <Loading />}
      {list.data && (
        <div className="overflow-x-auto rounded-xl bg-white ring-1 ring-slate-200 dark:bg-surface dark:ring-white/[0.08]" data-scroll-region="x">
          <table className="w-full text-left text-sm">
            <thead className={`bg-slate-50 text-xs uppercase tracking-wide dark:bg-white/[0.03] ${muted}`}><tr><th className="px-3 py-1.5 font-medium">Time</th><th className="px-2 font-medium">Who</th><th className="px-2 font-medium">What</th><th className="px-2 font-medium">Result</th><th className="px-2 font-medium">Detail</th></tr></thead>
            <tbody className="font-mono text-[13px] divide-y divide-slate-100 dark:divide-white/[0.06]">
              {rows.map((r) => (
                <tr key={r.key} data-testid="vm-activity-row" data-source={r.source}>
                  <td className="whitespace-nowrap px-3 py-1.5 font-mono tabular-nums">{formatTimestamp(r.time)}</td>
                  <td className="px-2">{r.user}{r.source === 'overvisor' && <span className={`ml-1 text-xs ${muted}`}>overvisor</span>}</td>
                  <td className="px-2">{r.action}{r.node ? <span className={muted}> on {r.node}</span> : null}</td>
                  <td className="px-2">{r.status}</td>
                  <td className="max-w-[28rem] px-2">
                    {r.detail && <span className="block truncate" title={r.detail}>{r.detail}</span>}
                    {r.upid && <button type="button" className="text-xs underline-offset-2 hover:underline" onClick={() => { seeTask(r.upid); setUpid(r.upid) }}>task log</button>}
                  </td>
                </tr>
              ))}
              {rows.length === 0 && <tr><td colSpan={5} className={`px-3 py-4 text-center ${muted}`}>Nothing yet.</td></tr>}
            </tbody>
          </table>
        </div>
      )}
      {upid && <TaskLogDialog upid={upid} onClose={() => setUpid(null)} />}
    </section>
  )
}

export default function Vm() {
  const fleet = useOutletContext()
  const { vmid: raw, tab: tabParam } = useParams()
  const vmid = Number(raw)
  const tab = TABS.find((t) => t.path === (tabParam ?? ''))?.id ?? null
  const guest = fleet.data?.guests.find((g) => g.vmid === vmid)
  const detail = useAsync(() => (guest ? getVm(guest.node, vmid) : Promise.resolve(null)), [guest?.node, vmid])
  const [timeframe, setTimeframe] = usePersistentState('pm:vm:timeframe:v1', 'hour', (v) => TIMEFRAMES.some((t) => t.id === v))
  // Charts: on view, and every 60 s for a live cluster.
  const rrd = usePolling(() => (guest && (tab ?? 'overview') === 'overview' ? getVmRrd(guest.node, vmid, timeframe) : Promise.resolve(null)), [guest?.node, vmid, timeframe, tab], IS_LIVE ? 60_000 : null)
  const [dialog, setDialog] = useState(null)
  const [migrateTarget, setMigrateTarget] = useState('')
  const gate = useWriteGate()
  const [params, setParams] = useSearchParams()
  const navigate = useNavigate()
  // The side panel is in the URL (src/lib/usePanelRoute.js): deep links open it, Back closes it.
  const route = usePanelRoute()
  const panelApi = useRef(null)
  const [panelDirty, setPanelDirty] = useState(false)
  // Review M4: hardware row edits outlive one panel ("Keep for one Save"), so edits in several groups go out in one
  // request, as VM-01's review bar did. Per VM.
  const [hwEdits, setHwEdits] = useState({})
  useEffect(() => { setHwEdits({}) }, [vmid])
  // UI-07 re-review R1: the console panel belongs to the guest it was opened for. The page stays mounted from one
  // guest to the next (/guests/:vmid), so when it shows another guest (another vmid, or the VM moved to another node)
  // the panel closes and its socket ends (Console unmounts); it never carries over, and never connects to the other
  // guest by itself. Another cluster needs no key: ClusterScope keys the whole Layout by cluster, so it unmounts this page.
  // UI-07b (re-review observation): one gate. The reset happens while rendering (React's "adjust state when a prop
  // changes"), so no commit ever shows the console panel on the new guest and `dialog === 'console'` alone decides.
  const guestKey = `${guest?.node}/${vmid}`
  const [shownKey, setShownKey] = useState(guestKey)
  if (shownKey !== guestKey) {
    setShownKey(guestKey)
    if (dialog === 'console') setDialog(null)
  }
  // ?do=console opens it the way the Console button does (same reasons); set each render below, once the guest is known.
  const openConsoleRef = useRef(/** @type {null|(() => void)} */ (null))
  /** Review M2: from inside a panel (its "Add …" links, a snapshot's row menu), another panel goes through the dirty
   *  guard like every other way out. */
  const openPanel = (id, extra) => {
    if (route.panel && panelApi.current) panelApi.current.guard(() => route.open(id, extra))
    else route.open(id, extra)
  }
  // Review M3: Back with unsaved changes asks first. When the panel turns dirty, a guard entry (same URL) is pushed;
  // Back then lands on the entry below it (same URL: the panel and its edits stay) and the panel asks. Discard (or
  // "Keep for one Save") goes back for real; "Keep editing" puts the guard entry back. Closing from inside goes back
  // over it (its panelDepth counts it). The Back is recognised in `popstate` by the router's history index, so a
  // quick Back right after an edit is caught too.
  const guardIdx = useRef(null)
  const closingOverGuard = useRef(false)
  const [overGuard, setOverGuard] = useState(null) // the key of the entry a Back over the guard landed on
  const pushGuard = () => {
    const h = window.history.state
    if (h?.usr?.guard) { guardIdx.current = h.idx; return }
    navigate({ pathname: window.location.pathname, search: window.location.search }, { state: { ...(h?.usr ?? {}), panelDepth: (h?.usr?.panelDepth ?? 0) + 1, guard: true } })
    guardIdx.current = window.history.state?.idx ?? null
  }
  const onPanelDirty = (d) => {
    setPanelDirty(d)
    if (d && route.panel) pushGuard()
  }
  useEffect(() => {
    const onPop = () => {
      const g = guardIdx.current
      const h = window.history.state
      const idx = h?.idx
      if (h?.usr?.guard) { guardIdx.current = idx; return }  // arrived on a guard entry (Back from a later panel)
      if (g == null || typeof idx !== 'number' || idx >= g) return
      guardIdx.current = null
      // handled once the router shows that entry (it applies a Back as a transition, after this urgent update)
      if (idx === g - 1) setOverGuard(h?.key ?? 'default')
      else closingOverGuard.current = false  // went back further (a close over several panels): nothing to ask
    }
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])
  useEffect(() => {
    if (!overGuard || route.key !== overGuard) return
    setOverGuard(null)
    if (closingOverGuard.current) { closingOverGuard.current = false; route.close(); return }
    if (!route.panel) return
    if (panelApi.current?.isDirty()) {
      panelApi.current.guard(() => navigate(-1), { onKeep: pushGuard })
      return
    }
    navigate(-1)  // nothing unsaved any more (saved meanwhile): this Back is the one the person meant
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [overGuard, route.key])
  const closePanel = () => {
    const h = window.history.state
    if (h?.usr?.guard) { closingOverGuard.current = true; guardIdx.current = h.idx }
    else guardIdx.current = null
    route.close()
  }
  const want = params.get('do')
  const panel = route.panel
  const ready = !!detail.data && !!guest
  const isVm = guest?.type !== 'lxc'
  const template = !!guest?.template
  // Pending changes (VM-01): the header's chip, the Hardware tab and the panels.
  const pendingQ = useAsync(() => (guest && isVm && !template && IS_LIVE ? getPending(guest.node, vmid) : Promise.resolve([])), [guest?.node, vmid, isVm, template])
  const pending = useMemo(() => pendingChanges(pendingQ.data ?? []), [pendingQ.data])
  // PCI mappings for Add hardware's "no PCI mappings on nodeN", loaded when that menu first opens.
  const [wantMappings, setWantMappings] = useState(false)
  const mappings = useAsync(() => (wantMappings && guest ? getMappings('pci', guest.node).catch(() => []) : Promise.resolve(null)), [wantMappings, guest?.node])
  // a deep link to Add PCI device needs them too (review L2: the panel applies the menu's reason)
  useEffect(() => { if (route.panel === 'add-pci') setWantMappings(true) }, [route.panel])

  // From the command palette: /guests/218?do=shutdown opens that action's confirm, once. Snapshot and backup are
  // panels now (?panel=snapshot, ?panel=backup); an old ?do= link still opens them.
  useEffect(() => {
    if (!want || !ready || !gate.allowed) return
    const a = ACTIONS.find((x) => x.id === want)
    if (a && (a.id === 'snapshot' || a.id === 'backup')) {
      setParams((p) => { p.delete('do'); p.set('panel', a.id); return p }, { replace: true })
      return
    }
    if (a?.id === 'migrate') setMigrateTarget(params.get('target') ?? '')  // CLU-01: a target given in the URL (?do=migrate&target=)
    setParams((p) => { p.delete('do'); p.delete('target'); return p }, { replace: true })
    if (a?.id === 'console') { openConsoleRef.current?.(); return }
    const st = a && actionStates({ status: detail.data?.status?.status ?? guest.status, template: !!guest.template, config: detail.data?.config ?? null, node: guest.node })[a.id]
    if (a && a.confirm && !st.disabled) setDialog(a.id)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [want, ready, gate.allowed])

  if (fleet.error) return <PageError error={fleet.error} />
  if (fleet.loading || !fleet.data) return <Loading />
  if (!guest) {
    return (
      <div className="space-y-2">
        <h1 className="text-xl font-semibold">No guest with ID {raw}</h1>
        {IS_LIVE && <p className={muted}>A VM that was just created or cloned shows here within a few seconds.</p>}
        <p><Link className="text-cobalt underline dark:text-cobalt-soft" to="/guests">Back to guests</Link></p>
      </div>
    )
  }
  if (detail.error) return <PageError error={detail.error} />
  if (tab == null) return <PageError error={`No tab "${tabParam}" on a VM page`} />

  const data = fleet.data
  const kind = guest.type === 'lxc' ? 'ct' : 'vm'
  const config = detail.data?.config ?? null
  const status = detail.data?.status ?? null
  const snapshots = detail.data ? detail.data.snapshots.filter((s) => s.name !== 'current') : null
  const haState = status ? (status.ha?.managed ? status.ha.state : null) : haStateOf(data.haStatus, kind, vmid)
  const vm = { vmid, name: guest.name, node: guest.node, status: status?.status ?? guest.status, kind, haManaged: !!haState }
  const states = actionStates({ status: vm.status, template, config, node: guest.node })
  const disks = config ? parseDisks(config, data.storageConfig) : null
  const ip = config?.ipconfig0 ? /ip=([^,]+)/.exec(config.ipconfig0)?.[1] : null
  // Fixtures: live figures (uptime, health) come from the 10:00 example data; config and snapshots from 08:00.
  const health = data.health.byGuest.get(vmid)
  const liveStatus = data.live?.guests?.[vmid]?.status ?? null
  const uptime = health?.uptime ?? status?.uptime ?? guest.uptime
  const asOf = liveStatus ? data.liveAt : (status?.ballooninfo?.last_update ?? data.asOf)
  const tags = splitTags(config?.tags ?? guest.tags)
  const current = detail.data?.snapshots.find((s) => s.name === 'current')?.parent ?? null
  const hasPassthrough = !!config && Object.keys(config).some((k) => /^hostpci\d+$/.test(k))
  const nodeInfo = data.nodes?.find((n) => n.node === guest.node) ?? null
  const pendingKeys = Object.keys(pending)
  const heldCount = Object.keys(hwEdits).filter((id) => !id.startsWith('add:')).length
  const writeReason = kind === 'ct' ? CT_REASON : gate.allowed ? null : gate.reason

  // Why an action is disabled: the action itself first (already running…), then the person (viewer, no writes).
  // Migrate still opens for viewers and the example data (target loads, HA rules, disks are worth seeing); only its
  // button is gated. Containers: Overvisor changes VMs only (LXC is out of scope; the API refuses them too).
  const whyNot = (a) => states[a.id].reason
    ?? (a.confirm && kind === 'ct' ? (a.id === 'console' ? 'The container console is out of scope' : CT_REASON) : null)
    ?? (a.id === 'console' && !IS_LIVE ? 'Prototype data: there is no VM to connect to' : null)
    ?? (a.confirm && a.confirm !== 'dialog' && !gate.allowed ? gate.reason : null)
  const extraWhy = (a) => (a.confirm && kind === 'ct' ? CT_REASON : a.confirm && a.confirm !== 'dialog' && !gate.allowed ? gate.reason : null)
  // UI-07 review S1: once open, the panel stays until the person closes it. If the VM stops meanwhile it keeps the
  // reason and Connect again (gated by Console's own `running`); the console's reasons only stop it opening.
  // Re-review R1: and only on the guest it was opened for (the reset above closes it when the guest changes).
  const consoleOpen = dialog === 'console'
  const openConsole = () => {
    if (states.console.disabled || whyNot(ACTIONS.find((x) => x.id === 'console'))) return
    setDialog('console')
  }
  openConsoleRef.current = openConsole
  const act = (id) => {
    const a = ACTIONS.find((x) => x.id === id)
    // UI-07: Console toggles. An open panel always closes with it, even when the VM has stopped since (the button then
    // describes why it cannot open again, but it still closes what is open).
    if (id === 'console') { if (consoleOpen) setDialog(null); else openConsole(); return }
    if (states[a.id].disabled || whyNot(a)) return
    setDialog((d) => (d === a.id && a.confirm === 'inline' ? null : a.id))
  }
  // UI-07: the console ended by the person (Disconnect, Pop out) closes the panel, as the Console button does, and
  // focus goes back to that button (or to More when the bar has collapsed it). Unmounting the Console disconnects.
  const closeConsole = () => {
    setDialog((d) => (d === 'console' ? null : d))
    requestAnimationFrame(() => {
      const bar = document.querySelector('[data-testid="vm-actions"]')
      const btn = bar?.querySelector('[data-action="console"]')
      /** @type {HTMLElement|null|undefined} */
      const target = btn && btn.getClientRects().length ? btn : bar?.querySelector('[data-testid="menu-more"]')
      target?.focus()
    })
  }
  const actionNotes = (id) => {
    const notes = []
    if (id === 'backup' && disks) {
      const excluded = disks.filter((d) => !d.backup)
      if (excluded.length) notes.push(`Not included in the backup (backup=0): ${excluded.map((d) => `${d.key} (${d.storage}, ${d.sizeLabel})`).join(', ')}.`)
    }
    if (id === 'stop' || id === 'reset') notes.push('Prefer Shut down or Reboot unless the guest is hung.')
    if (vm.haManaged && id === 'stop') notes.push('HA-managed: the HA manager records the VM as stopped and does not restart it.')
    return notes
  }

  // ---- the header's menus ---------------------------------------------------------------------------------------
  const power = powerItems({ status: vm.status, template, config, node: guest.node }, extraWhy)
  const likely = likelyPower(vm.status)
  const likelyAction = ACTIONS.find((a) => a.id === likely)
  const powerEntry = (p) => ({ id: p.id, label: `${p.label}${p.typed ? '…' : ''}`, icon: ICONS[p.id], effect: p.effect, reason: p.reason, danger: p.danger, testid: `power-${p.id}`, data: { 'data-action': p.id }, onSelect: () => act(p.id) })
  const powerEntries = [...power.main.map(powerEntry), { separator: true }, ...power.hard.map(powerEntry)]

  const ciDrive = hasCloudinitDrive(config)
  const editEntries = EDIT_ITEMS
    .filter((e) => (template ? e.id === 'options' : true))
    .filter((e) => e.id !== 'cloudinit' || ciDrive)
    .filter((e) => e.id !== 'ha' || IS_LIVE)
    .map((e) => ({
      id: e.id, label: `${e.label}…`, testid: `edit-${e.id}`,
      reason: kind === 'ct' ? CT_REASON : !config && e.id !== 'ha' ? (detail.loading ? 'Loading the VM configuration…' : 'The VM configuration could not be read') : null,
      hint: e.id === 'cpu' && config ? `${(Number(config.sockets ?? 1) * Number(config.cores ?? 1))} vCPU` : e.id === 'memory' && config ? `${Math.round(Number(String(config.memory ?? 512).replace(/^current=/, '').split(',')[0]) / 1024 * 10) / 10} GiB` : undefined,
      onSelect: () => openPanel(e.id),
    }))
  const addReasons = addHardwareReasons(config, { node: guest.node, template, kind, mappingsPci: mappings.data ?? null, gate: gate.allowed ? null : gate.reason, loading: detail.loading })
  // The reason shows under a disabled item too ("EFI disk needs OVMF"), not only in its tooltip.
  const addEntries = ADD_ITEMS.map((a) => ({ id: a.id, label: `${a.label}…`, testid: `add-${a.id}`, reason: addReasons[a.id], sub: gate.allowed ? addReasons[a.id] ?? undefined : undefined, onSelect: () => openPanel(a.panel) }))
  const snapReason = kind === 'ct' ? CT_REASON : gate.allowed ? null : gate.reason
  const newest = newestSnapshots(snapshots ?? [], 5)
  const snapEntries = [
    { id: 'take', label: 'Take snapshot…', icon: Camera, testid: 'snap-take', reason: snapReason, effect: ACTIONS.find((a) => a.id === 'snapshot').effect, onSelect: () => openPanel('snapshot') },
    ...(newest.length ? [{ separator: true }] : []),
    ...newest.map((s) => ({
      group: `${s.name}${s.snaptime ? ` · ${formatTimestamp(s.snaptime)}` : ''}`, testid: `snap-group-${s.name}`,
      items: [
        { id: `rb-${s.name}`, label: 'Roll back…', icon: RotateCcw, testid: 'snap-rollback', reason: snapReason, data: { 'data-snap': s.name }, onSelect: () => openPanel('rollback', { snap: s.name }) },
        { id: `del-${s.name}`, label: 'Delete…', icon: Trash2, danger: true, testid: 'snap-delete', reason: snapReason, data: { 'data-snap': s.name }, onSelect: () => openPanel('snapshot-delete', { snap: s.name }) },
      ],
    })),
    { separator: true },
    { id: 'all', label: `All snapshots (${snapshots?.length ?? 0})…`, testid: 'snap-all', onSelect: () => navigate(`/guests/${vmid}/snapshots`) },
  ]
  const backupReason = kind === 'ct' ? CT_REASON : gate.allowed ? null : gate.reason
  const backupEntries = [
    { id: 'now', label: 'Back up now…', icon: Archive, testid: 'backup-now', reason: backupReason, effect: ACTIONS.find((a) => a.id === 'backup').effect, onSelect: () => openPanel('backup') },
    { id: 'restore', label: 'Restore…', icon: RotateCcw, testid: 'backup-restore-open', reason: !IS_LIVE ? 'Prototype data: the example data have no backup list' : kind === 'ct' ? CT_REASON : null, onSelect: () => openPanel('restore') },
    { separator: true },
    { id: 'all', label: 'All backups…', testid: 'backup-all', onSelect: () => navigate(`/guests/${vmid}/backups`) },
  ]
  const delWhy = deleteReason(vm, config) ?? writeReason
  const toVmWhy = convertToVmReason(vm) ?? writeReason
  const moreOwn = kind === 'ct' ? [] : template ? [
    // PROV-02: back to a VM, where its disks allow it (the panel asks the plan and says why not, inline).
    { id: 'convert-vm', label: 'Convert to VM…', icon: MonitorUp, testid: 'vm-convert-vm', reason: toVmWhy, effect: 'Makes the template an ordinary VM again, when nothing depends on its disks.', onSelect: () => openPanel('convert-vm') },
    { separator: true },
    { id: 'delete', label: 'Delete template…', icon: Trash2, danger: true, testid: 'vm-delete', reason: delWhy, effect: 'Destroys the template and its disks.', onSelect: () => openPanel('delete') },
  ] : [
    // Clone: PROV-01 clones templates only (Deploy from template); it has no clone of a VM, so it is left out here.
    { id: 'convert', label: 'Convert to template…', icon: LayoutTemplate, testid: 'vm-convert', reason: convertReason(vm, config) ?? writeReason, effect: 'One-way: the VM becomes a template.', onSelect: () => openPanel('convert') },
    { separator: true },
    { id: 'delete', label: 'Delete VM…', icon: Trash2, danger: true, testid: 'vm-delete', reason: delWhy, effect: 'Destroys the VM and its disks.', onSelect: () => openPanel('delete') },
  ]

  const consoleA = ACTIONS.find((a) => a.id === 'console')
  const migrateA = ACTIONS.find((a) => a.id === 'migrate')
  const consoleWhy = whyNot(consoleA)
  const migrateWhy = whyNot(migrateA)
  // UI-03: the reason a header button is disabled is shown in one line under the action bar (the bar never wraps, so
  // a reason under each button would push them into More), and is the button's description; its tooltip only says
  // what it does.
  const powerWhy = power.main.find((p) => p.id === likely)?.reason ?? null
  const barWhy = template ? [] : [
    { id: 'console', label: 'Console', why: consoleWhy }, { id: 'power-main', label: likelyAction.label, why: powerWhy },
    { id: 'migrate', label: 'Migrate', why: migrateWhy },
  ].filter((x) => x.why)
  const tipButton = (a, why, onClick, Icon, primary = false, label = a.label) => {
    const isConsole = a.id === 'console'
    // UI-07 re-review R2: while its panel is open the Console button closes it, so it is not dimmed (aria-disabled);
    // the reason it could not open again stays as its description.
    const closes = isConsole && consoleOpen
    const reason = closes ? null : why
    return (
      <ReasonButton tip={<ActionTip label={label} effect={a.effect} />} label={label} reason={reason} reasonAt={reason ? `vm-why-${a.id}` : null} data-action={a.id} onClick={onClick}
        aria-pressed={isConsole ? consoleOpen : undefined} {...(closes && why ? { 'aria-describedby': `vm-why-${a.id}` } : {})}
        testid={`action-${a.id}`} className={`${primary && !why ? btnPrimary : btnNeutral} ${(isConsole ? consoleOpen : dialog === a.id) && !primary ? 'bg-cobalt-tint ring-cobalt dark:bg-cobalt-soft/10' : ''}`}>
        <Icon aria-hidden="true" className="h-4 w-4" /><span>{label}</span>
      </ReasonButton>
    )
  }

  const barItems = template ? [] : [
    { key: 'console', node: tipButton(consoleA, consoleWhy, () => act('console'), TerminalSquare, vm.status === 'running'), more: [{ id: 'console', label: 'Console', testid: 'more-console', icon: TerminalSquare, reason: consoleOpen ? null : consoleWhy, onSelect: () => act('console') }] },
    {
      key: 'power',
      node: (
        <Menu label="Power" menuLabel="Power" entries={powerEntries} testid="menu-power" tip="Power: start, shut down, reboot, suspend, resume, stop, reset" width="w-56"
          split={{ label: likelyAction.label, icon: ICONS[likely], action: likely, effect: likelyAction.effect, reason: powerWhy, reasonAt: 'vm-why-power-main', onClick: () => act(likely), testid: 'power-main' }} />
      ),
      more: [{ group: 'Power', items: powerEntries.filter((e) => !e.separator) }],
    },
    ...(kind === 'vm' ? [
      { key: 'edit', node: <Menu label="Edit Settings" icon={Settings2} entries={editEntries} testid="menu-edit" tip="Edit Settings: processor, memory, storage, network, options, HA…" width="w-64" />, more: [{ group: 'Edit Settings', items: editEntries }] },
      { key: 'add', node: <Menu label="Add hardware" icon={Plus} entries={addEntries} testid="menu-add" tip="Add hardware: disks, network cards, drives, devices" width="w-72" onOpen={() => setWantMappings(true)} />, more: [{ group: 'Add hardware', items: addEntries }] },
    ] : []),
    { key: 'snapshots', node: <Menu label="Snapshots" icon={Camera} entries={snapEntries} testid="menu-snapshots" tip="Snapshots: take one, roll back, delete" width="w-72" />, more: [{ group: 'Snapshots', items: snapEntries.filter((e) => !e.separator) }] },
    ...(kind === 'vm' ? [{ key: 'backup', node: <Menu label="Backup" icon={Archive} entries={backupEntries} testid="menu-backup" tip="Backup: back up now, restore" width="w-56" />, more: [{ group: 'Backup', items: backupEntries.filter((e) => !e.separator) }] }] : []),
    { key: 'migrate', node: tipButton(migrateA, migrateWhy, () => act('migrate'), ArrowRightLeft, false, 'Migrate…'), more: [{ id: 'migrate', label: 'Migrate…', testid: 'more-migrate', icon: ArrowRightLeft, reason: migrateWhy, onSelect: () => act('migrate') }] },
  ]
  const moreMenu = (hidden) => {
    const collapsed = barItems.filter((it) => hidden.includes(it.key)).flatMap((it) => it.more)
    const entries = [...collapsed, ...(collapsed.length && moreOwn.length ? [{ separator: true }] : []), ...moreOwn]
    if (!entries.length) return null
    return <Menu label="More" icon={MoreHorizontal} caret={false} entries={entries} testid="menu-more" align="right" width="w-72" tip={template ? 'More: convert to VM, delete' : 'More: convert to template, delete'} />
  }

  // ---- the side panel -----------------------------------------------------------------------------------------
  const panelOk = !!route.panel
  const rowId = route.row
  const snap = route.snap
  const scopeFor = (id) => {
    const e = EDIT_ITEMS.find((x) => x.id === id)
    if (e && e.groups) return { groups: e.groups, open: e.open, filter: e.filter }
    const a = ADD_ITEMS.find((x) => x.panel === id)
    if (a) return { adder: a.id }
    if (id.startsWith('hw-') && rowId) return { rows: [rowId], action: id.slice(3), open: id === 'hw-edit' ? [rowId] : [] }
    if (id === 'pending') return { pendingOnly: true }
    if (id === 'review') return { review: true }
    return null
  }
  const PANEL_LINKS = {
    storage: [['add-disk', 'Add hard disk']], network: [['add-net', 'Add network card']], cdrom: [['add-cdrom', 'Add CD/DVD drive']],
    devices: [['add-pci', 'Add PCI device'], ['add-usb', 'Add USB device']], firmware: [['add-efi', 'Add EFI disk'], ['add-tpm', 'Add TPM state']], display: [['add-serial', 'Add serial port']],
  }
  // The snapshot list: the Snapshots tab, and the ?panel=snapshots deep link (the same table in the panel).
  const snapshotList = (testid) => (
    <section aria-label="Snapshots" className="space-y-2" data-testid={testid}>
      <div className="flex items-center gap-2">
        <h2 className="mr-auto text-sm font-semibold">{snapshots ? `${snapshots.length} snapshot${snapshots.length === 1 ? '' : 's'}` : 'Snapshots'}</h2>
        {kind === 'vm' && (
          <ReasonButton className={btnNeutral} wrapClassName="items-end" reason={snapReason} tip="Saves the current disk state (and RAM, if chosen)." onClick={() => openPanel('snapshot')} testid="snapshot-new"><Camera aria-hidden="true" className="h-4 w-4" />Take snapshot…</ReasonButton>
        )}
      </div>
      {snapshots ? <SnapshotsTable reason={kind === 'ct' ? CT_REASON : null} snapshots={[...snapshots].sort((x, y) => (y.snaptime ?? 0) - (x.snaptime ?? 0))} current={current} onPanel={(p, s) => openPanel(p, { snap: s })} /> : <p className={`text-sm ${muted}`}>{NOT_IN_DATA}</p>}
    </section>
  )

  /** Review L2: a deep link gets the same front-end guards as the menus (the API refuses each write anyway). */
  const unavailable = (why) => <p className={muted} data-testid="panel-unavailable">Unavailable: {why}.</p>
  const panelBody = () => {
    if (!panelOk) return null
    // containers stay read-only, as on main: their snapshot list (with its reasons) and HA only
    if (kind === 'ct' && !['snapshots', 'ha'].includes(panel)) return unavailable(CT_REASON)
    if (!config && panel !== 'ha' && panel !== 'restore') return <p className={`text-sm ${muted}`}>{detail.loading ? 'Loading…' : 'The VM configuration could not be read.'}</p>
    const scope = scopeFor(panel)
    if (scope?.adder && addReasons[scope.adder]) return unavailable(addReasons[scope.adder])
    if (panel.startsWith('hw-')) {
      const row = tableRows(config).find((r) => r.id === rowId)
      if (!row) return <p className={muted} data-testid="panel-unavailable">No device {rowId ?? ''} on {guest.name}.</p>
      if (!rowPanelKinds(row).includes(panel.slice(3))) return unavailable(`${row.label} has no ${ROW_PANELS[panel]?.toLowerCase() ?? panel.slice(3)} action`)
    }
    if (scope) {
      return <VmHardware key={`${panel}-${rowId ?? ''}`} vm={vm} config={config} nodeInfo={nodeInfo} template={template} pending={pending} scope={scope}
        edits={hwEdits} setEdits={setHwEdits}
        links={(PANEL_LINKS[panel] ?? []).filter(([p]) => !addReasons[ADD_ITEMS.find((x) => x.panel === p)?.id])} onLink={(p) => openPanel(p)} />
    }
    const done = () => closePanel()
    const ramReason = hasPassthrough ? 'PCI passthrough: disks only' : vm.status !== 'running' ? 'not running' : null
    switch (panel) {
      case 'options': return <VmOptions key={vmid} vm={vm} config={config} template={template} startEditing={gate.allowed} haManaged={haState != null} />
      case 'ha': return <VmHa vm={vm} fleet={data} />
      case 'snapshots': return snapshotList('panel-snapshots')
      case 'snapshot': return snapReason ? <p className={muted}>{snapReason}</p> : <SnapshotInline panel vm={vm} ramReason={ramReason} onDone={done} />
      case 'rollback': return snapReason ? <p className={muted}>{snapReason}</p> : snap && snapshots?.some((s) => s.name === snap) ? <RollbackForm vm={vm} snap={snap} onDone={done} /> : <p className={muted}>No snapshot {snap}.</p>
      case 'snapshot-delete': return snapReason ? <p className={muted}>{snapReason}</p> : snap && snapshots?.some((s) => s.name === snap) ? <SnapshotDeleteForm vm={vm} snap={snap} onDone={done} /> : <p className={muted}>No snapshot {snap}.</p>
      case 'backup': return backupReason ? <p className={muted}>{backupReason}</p> : <BackupInline panel vm={vm} storageConfig={data.storageConfig} notes={actionNotes('backup')} onDone={done} />
      case 'restore': return IS_LIVE ? <VmBackups vm={vm} fleet={data} picking /> : <NotInData>The example data have no backup list.</NotInData>
      case 'convert': { const why = template ? 'Already a template' : convertReason(vm, config) ?? writeReason; return why ? <p className={muted} data-testid="panel-unavailable">Unavailable: {why}.</p> : <ConvertTemplateForm vm={vm} onDone={done} buildTagged={isTemplateBuild(tags)} /> }
      case 'convert-vm': { const why = !template ? 'Not a template' : kind === 'ct' ? CT_REASON : toVmWhy; return why ? <p className={muted} data-testid="panel-unavailable">Unavailable: {why}.</p> : <ConvertToVmForm vm={vm} onDone={done} /> }
      case 'delete': return delWhy ? <p className={muted} data-testid="panel-unavailable">Unavailable: {delWhy}.</p> : <DeleteVmForm vm={vm} onDone={done} />
      default: return null
    }
  }

  // ---- the page -------------------------------------------------------------------------------------------------
  const inline = ACTIONS.find((x) => x.id === dialog && x.confirm === 'inline' && !['snapshot', 'backup'].includes(x.id))
  const rowLabel = rowId ? (config ? tableRows(config).find((r) => r.id === rowId)?.label : null) ?? rowId : null
  const timeSwitch = (
    <div role="radiogroup" aria-label="Time range" className="inline-flex rounded-lg bg-slate-200 p-0.5 dark:bg-well dark:ring-1 dark:ring-white/10">
      {TIMEFRAMES.map((t) => (
        <button key={t.id} type="button" role="radio" aria-checked={timeframe === t.id} onClick={() => setTimeframe(t.id)}
          className={`rounded-md px-2.5 py-0.5 text-xs font-medium ${focusRing} ${timeframe === t.id ? 'bg-cobalt text-white shadow' : 'text-slate-700 dark:text-slate-300'}`}>
          {t.label}
        </button>
      ))}
    </div>
  )

  return (
    <div className="space-y-3">
      <header className={`z-30 space-y-2 px-3 py-2.5 md:sticky md:top-[var(--app-header-h,3.3rem)] sm:px-4 ${card}`} data-testid="vm-header">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
          <nav aria-label="Breadcrumb" className={`flex items-center gap-1 text-sm ${muted}`}>
            <Link to="/guests" className={`rounded hover:underline ${focusRing}`}>Guests</Link>
            <ChevronRight aria-hidden="true" className="h-3.5 w-3.5" />
          </nav>
          <h1 className="truncate text-lg font-semibold leading-tight">{guest.name}</h1>
          <span className="rounded-md bg-slate-100 px-1.5 py-0.5 text-xs font-medium font-mono tabular-nums dark:bg-white/5 dark:ring-1 dark:ring-white/10">VMID {vmid}</span>
          <StatusBadge status={vm.status} />
          <AlertBadge vmid={vmid} />
          <span className="text-sm" data-testid="vm-node">on <Link to={`/nodes/${guest.node}`} className="font-mono font-medium hover:underline">{guest.node}</Link> <span className={`hidden sm:inline ${muted}`}>· cluster {data.cluster}</span></span>
          <span className="text-sm" data-testid="vm-ha">HA: <span className="font-medium">{haState ?? 'not managed'}</span></span>
          {haState && <TierBadge t={tierOf(tags)} long testid="vm-tier" />}
          {tags.length > 0 && <span className="flex flex-wrap gap-1" aria-label="Tags">{tags.map((t) => <Tag key={t}>{t}</Tag>)}</span>}
          {heldCount > 0 && !panelOk && (
            <button type="button" onClick={() => openPanel('review')} data-testid="header-edits"
              className={`${pendingKeys.length ? '' : 'ml-auto '}inline-flex items-center gap-1.5 rounded-full bg-cobalt/10 px-2.5 py-0.5 text-xs font-medium text-cobalt-deep ring-1 ring-inset ring-cobalt/30 hover:bg-cobalt/20 dark:bg-cobalt-soft/15 dark:text-cobalt-pale dark:ring-cobalt-soft/30 dark:hover:bg-cobalt-soft/25 ${ease} ${focusRing}`}>
              <span className="h-1.5 w-1.5 rounded-full bg-cobalt" aria-hidden="true" />{heldCount} unsaved hardware edit{heldCount > 1 ? 's' : ''} · <span className="underline underline-offset-2">Review</span>
            </button>
          )}
          {pendingKeys.length > 0 && (
            <button type="button" onClick={() => openPanel('pending')} data-testid="header-pending"
              className={`ml-auto inline-flex items-center gap-1.5 rounded-full bg-amber-100 px-2.5 py-0.5 text-xs font-medium text-amber-900 ring-1 ring-inset ring-amber-600/30 hover:bg-amber-200 dark:bg-amber-500/15 dark:text-amber-200 dark:ring-amber-400/30 dark:hover:bg-amber-500/25 ${ease} ${focusRing}`}>
              <span className="h-1.5 w-1.5 rounded-full bg-amber-500" aria-hidden="true" />{pendingLabel(pendingKeys.length)} · <span className="underline underline-offset-2">Review</span>
            </button>
          )}
        </div>
        {template ? <TemplateBanner vm={vm} config={config} onConvertToVm={kind === 'vm' ? () => openPanel('convert-vm') : null} extra={(
          <>
            <Menu label="Edit Settings" icon={Settings2} entries={editEntries} testid="menu-edit" tip="Edit Settings: a template's options" width="w-56" />
            {moreMenu([])}
          </>
        )} /> : (
          <ActionBar label="VM actions" testid="vm-actions" items={barItems} more={moreMenu} />
        )}
        {barWhy.length > 0 && (
          <p className={`text-xs ${muted}`} data-testid="vm-actions-why">
            {barWhy.map((x, i) => <span key={x.id}>{i ? ' · ' : ''}<span id={`vm-why-${x.id}`} data-why={x.id}>{x.label}: {x.why}</span></span>)}
          </p>
        )}
        {!template && kind === 'vm' && isTemplateBuild(tags) && <TemplateBuildBanner vm={vm} ostype={config?.ostype} onConvert={() => openPanel('convert')} />}
        {inline && <PowerInline key={`${vmid}-${inline.id}`} action={inline} vm={vm} onDone={() => setDialog(null)} />}
      </header>

      {consoleOpen && (
        <section className={`p-3 ${card}`} aria-label="Console">
          <Console key={`${guest.node}-${vmid}`} node={guest.node} vmid={vmid} name={guest.name} running={vm.status === 'running' || vm.status === 'paused'} autoConnect onClose={closeConsole} />
        </section>
      )}

      <nav aria-label="VM sections" className="flex gap-1 overflow-x-auto border-b border-slate-200 dark:border-white/[0.08]" data-testid="vm-tabs" data-scroll-region="x">
        {TABS.filter((t) => kind === 'vm' || (t.id !== 'hardware' && t.id !== 'backups')).map((t) => (
          <NavLink key={t.id} to={`/guests/${vmid}${t.path ? `/${t.path}` : ''}`} end data-tab={t.id} aria-current={tab === t.id ? 'page' : undefined}
            className={`-mb-px whitespace-nowrap border-b-2 px-3 py-1.5 text-sm font-medium ${ease} ${focusRing} ${tab === t.id ? 'border-cobalt text-ink dark:border-cobalt-soft dark:text-white' : 'border-transparent text-slate-600 hover:text-ink dark:text-slate-400 dark:hover:text-white'}`}>
            {t.label}
            {t.id === 'snapshots' && snapshots ? <span className={`ml-1 text-xs ${muted}`}>{snapshots.length}</span> : null}
            {t.id === 'hardware' && pendingKeys.length ? <span className="ml-1 text-xs text-amber-700 dark:text-amber-300">{pendingKeys.length}</span> : null}
          </NavLink>
        ))}
      </nav>

      {tab === 'overview' && (
        <div className="space-y-3" data-testid="vm-overview">
          <section aria-label="Summary" className={`px-4 py-3 ${card}`}>
            <dl className="grid grid-cols-2 gap-x-5 gap-y-3 sm:grid-cols-4 xl:grid-cols-[repeat(13,minmax(0,1fr))]">
              <VmIpFact vm={vm} template={template} cloudinit={ip} />
              <Fact label="Uptime" testid="fact-uptime">
                {vm.status === 'running' ? formatDuration(uptime) : '—'}
                {vm.status === 'running' && asOf ? <span className={`block text-xs ${muted}`}>since {formatTimestamp(asOf - uptime)}</span> : null}
              </Fact>
              <Fact label="HA state" testid="fact-ha">{haState ?? 'Not HA-managed'}</Fact>
              <Fact label="Snapshots" testid="fact-snapshots">{snapshots ? snapshots.length : <span className={muted}>{NOT_IN_DATA}</span>}</Fact>
              <Fact label="CPU"><span className="inline-flex items-center gap-1"><Cpu aria-hidden="true" className="h-3.5 w-3.5 opacity-70" />{config ? `${Number(config.sockets ?? 1) * Number(config.cores ?? 1)} vCPU` : `${guest.maxcpu} vCPU`}</span>{config ? <span className={`block truncate text-xs ${muted}`}>{config.cpu ?? 'default'}</span> : null}</Fact>
              <Fact label="Memory">{formatBytes(status?.maxmem ?? guest.maxmem)}</Fact>
              <HealthFact label="CPU health" health={health?.cpu} testid="fact-cpu-health" />
              <HealthFact label="Memory health" health={health?.mem} testid="fact-mem-health" />
              <div className="col-span-2 min-w-0 sm:col-span-4 xl:col-span-2">
                <dt className={`text-[11px] font-medium uppercase tracking-wide ${muted}`}>Disks</dt>
                {disks ? (
                  <dd><ul className="mt-0.5 space-y-0.5 text-xs" data-testid="disk-list">
                    {disks.map((d) => (
                      <li key={d.key} className="truncate" title={`${d.key} ${d.storage} ${d.sizeLabel ?? ''}`}><HardDrive aria-hidden="true" className="mr-1 inline h-3 w-3 opacity-60" /><span className="font-mono">{d.key}</span> {d.storage} {d.sizeLabel ?? ''}{d.isCloudinit ? ' (cloud-init)' : ''} <span className={muted}>{d.shared ? 'shared' : 'local'}{d.backup ? '' : ', not backed up'}</span></li>
                    ))}
                    {disks.length === 0 && <li className={muted}>none</li>}
                  </ul></dd>
                ) : <dd className={`mt-0.5 text-sm ${muted}`}>{NOT_IN_DATA}</dd>}
              </div>
            </dl>
          </section>

          <section aria-labelledby="perf-h" className="min-w-0 space-y-2">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <h2 id="perf-h" className="text-sm font-semibold">Performance</h2>
              {timeSwitch}
              {rrd.data?.length > 0 && <p className={`text-xs ${muted}`}>{stepLabel(rrd.data)} averages, {formatTimestamp(rrd.data[0]?.time)} to {formatTimestamp(rrd.data[rrd.data.length - 1]?.time)}.</p>}
              <p className={`ml-auto text-xs ${muted}`} data-testid="as-of">
                {liveStatus
                  ? <>Live metrics (uptime, health, charts) as of {formatTimestamp(data.liveAt)}; config, disks and snapshots as of {formatTimestamp(data.asOf)}.</>
                  : <>Data as of {formatTimestamp(asOf)}</>}
              </p>
            </div>
            {rrd.loading && !rrd.data ? <Loading /> : <VmCharts rrd={rrd.data} compact />}
          </section>
        </div>
      )}

      {tab === 'hardware' && kind === 'ct' && <p className={`text-sm ${muted}`} data-testid="panel-unavailable">{CT_REASON}.</p>}
      {tab === 'hardware' && kind !== 'ct' && (
        <HardwareTable vm={vm} config={config} template={template} pending={pending}
          onPanel={(p, row) => openPanel(p, { row })}
          addMenu={!template && <Menu label="Add hardware" icon={Plus} entries={addEntries} testid="tab-add-hardware" width="w-72" onOpen={() => setWantMappings(true)} />} />
      )}

      {tab === 'snapshots' && snapshotList('vm-snapshots')}

      {tab === 'backups' && (IS_LIVE ? (
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <h2 className="mr-auto text-sm font-semibold">Backups of {vm.name}</h2>
            <ReasonButton className={btnNeutral} wrapClassName="items-end" reason={backupReason} tip="Runs a backup to Proxmox Backup Server now." onClick={() => openPanel('backup')} testid="backup-new"><Archive aria-hidden="true" className="h-4 w-4" />Back up now…</ReasonButton>
          </div>
          <VmBackups vm={vm} fleet={data} />
        </div>
      ) : <NotInData>The example data have no backup list.</NotInData>)}

      {tab === 'activity' && <VmActivity vmid={vmid} />}

      <SidePanel open={!!panelOk} onClose={closePanel} testid="side-panel" api={panelApi} onDirtyChange={onPanelDirty}
        title={panelOk ? panelTitle(panel, guest.name, { key: rowLabel, snap }) : ''}
        subtitle={panelOk ? `VM ${vmid} on ${guest.node}` : null}>
        {panelBody()}
      </SidePanel>

      {dialog === 'migrate' && <MigrateDialog vm={vm} config={config} fleet={data} initialTarget={migrateTarget} onClose={() => { setDialog(null); setMigrateTarget('') }} />}
      {(dialog === 'stop' || dialog === 'reset') && (
        <ActionDialog action={ACTIONS.find((a) => a.id === dialog)} vm={vm} notes={actionNotes(dialog)} onClose={() => setDialog(null)} />
      )}
    </div>
  )
}

