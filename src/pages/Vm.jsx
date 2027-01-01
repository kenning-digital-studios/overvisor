// SPDX-License-Identifier: AGPL-3.0-or-later
// The VM page. UI-02: one compact header (sticky under the top navigation) with everything you can do to a VM in
// menus: Console · Power ▾ · Edit Settings ▾ · Add hardware ▾ · Snapshots ▾ · Backup ▾ · Migrate… · ⋯ More. Every
// menu item that edits opens one right-side panel (src/components/SidePanel.jsx) holding that one form, reached by a
// deep link too (?panel=cpu, ?panel=add-disk, ?panel=snapshot, …), so the command palette and Back work. Below the
// header, tabs: Overview · Hardware · Snapshots · Backups · Activity (/guests/210/hardware).
// Every route, guard rail, typed confirmation, audit and HA follow-through is ACT-01's, VM-01's, PROV-01's and
// OPS-01's, unchanged: this page only decides where they are reached.
import {
  Archive, ArrowRightLeft, Camera, ChevronRight, Copy, Cpu, HardDrive, LayoutTemplate, MonitorUp, MoreHorizontal, Pause, Play, Plus, Power,
  RotateCcw, RotateCw, Settings2, Square, StepForward, TerminalSquare, Trash2,
} from 'lucide-react'
import { Fragment, useEffect, useMemo, useRef, useState } from 'react'
import { Link, NavLink, useNavigate, useOutletContext, useParams, useSearchParams } from '../lib/router'
import { toast } from '../lib/toasts'
import ActionBar from '../components/ActionBar'
import ActionDialog from '../components/ActionDialog'
import { AlertBadge } from '../components/Alerts'
import Console from '../components/Console'
import GuestFirewall from '../components/fw/GuestFirewall'
import { CtBlocks, CtChips, CtFacts, CtResources, CtRootDisk, CtUnreadable } from '../components/ct/CtFacts'
import { CtBackupForm, CtCloneForm, CtConvertForm, CtDeleteForm, CtRollbackForm } from '../components/ct/CtForms'
import { CtChanged } from '../components/ct/CtEditForms'
import { ctKit } from '../components/ct/ctKit'
import CtMigrateDialog from '../components/ct/CtMigrateDialog'
import { ReasonButton, useWriteGate } from '../components/Gated'
import HardwareTable, { rowPanelKinds, tableRows } from '../components/HardwareTable'
import HealthBar, { STATE_TEXT } from '../components/HealthBar'
import Menu from '../components/Menu'
import { Chip } from '../components/NodeGuests'
import { Commands } from '../components/MoveResult'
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
import { CT_ACTIONS, CT_PANELS, coresText, ctDetail, ctPanelReason, ctPower, ctTabs, guestWord, unreadParts, unreadText } from '../lib/ct'
import { CT_PROTECTED, ctBlocked, ctReason, ctRestoreBlocked } from '../lib/ctActions'
import { CT_ADD_ITEMS, CT_EDITORS, CT_EDIT_ITEMS, CT_ONLY_PANELS, ctEditReason, ctNext, ctRowActions, ctRowEditable } from '../lib/ctEdit'
import { haStateOf } from '../lib/fleet'
import { formatBytes, formatDuration, formatPct, splitTags } from '../lib/format'
import { STATE_LABEL } from '../lib/health'
import { fmtMiB, pendingChanges } from '../lib/hw'
import { lacks } from '../lib/may'
import { seeTask } from '../lib/taskStore'
import { movedChip } from '../lib/moves'
import { ADMIN_GROUP_NAME, adminNeed, seesCluster } from '../lib/clusters'
import { ctTaskWords, runningSince } from '../lib/tasks'
import { formatTimestamp } from '../lib/time'
import { usePanelRoute } from '../lib/usePanelRoute'
import { useAsync } from '../lib/useAsync'
import { useMay } from '../lib/useMay'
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
  { id: 'firewall', label: 'Firewall', path: 'firewall' },
  { id: 'activity', label: 'Activity', path: 'activity' },
]

const HELD_READ_MS = 10_000
/** The pause before the config and the pending list are read again; the API keeps each for up to 10 s. */
const APART_READ_MS = 3000
const UNREAD_HEALTH = { state: 'unknown', value: null, reasons: [], text: '', hatched: true }

/** Memory or CPU health in the summary strip: state, bar and the reasons, in words. */
function HealthFact({ label, health, testid, stateWidth = 'w-14' }) {
  if (!health) return null
  return (
    <div className="col-span-2 min-w-0" data-testid={testid} data-state={health.state}>
      <dt className={`text-[11px] font-medium uppercase tracking-wide ${muted}`}>{label}</dt>
      <dd className="mt-0.5">
        <span className="flex items-center gap-2">
          <HealthBar health={health} label={label} className="h-1.5 flex-1" />
          <span className={`w-12 text-right text-sm font-mono tabular-nums ${STATE_TEXT[health.state]}`}>{formatPct(health.value)}</span>
          <span className={`${stateWidth} text-sm font-semibold ${STATE_TEXT[health.state]}`} data-testid={`${testid}-state`}>{STATE_LABEL[health.state]}</span>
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
function VmActivity({ vmid, word = 'VM' }) {
  const list = useAsync(() => (IS_LIVE ? ops.activity({ vmid: String(vmid), limit: 50 }) : Promise.resolve(null)), [vmid])
  const [upid, setUpid] = useState(null)
  if (!IS_LIVE) return <NotInData>The audit log and the task history come from the API; the example data have neither.</NotInData>
  const data = list.own ? list.data : null  // never the previous guest's
  const rows = data?.data ?? []
  return (
    <section aria-label="Activity" className="space-y-2" data-testid="vm-activity">
      <div className="flex items-center gap-2">
        <h2 className="mr-auto text-sm font-semibold">Tasks and audit lines for {word} {vmid}</h2>
        <Link to={`/activity?vmid=${vmid}`} className="text-sm underline-offset-2 hover:underline">All activity for {word} {vmid}</Link>
      </div>
      {data?.audit === false && <p className={`text-sm ${muted}`}>The task history only: Overvisor's audit log {adminNeed() === ADMIN_GROUP_NAME ? 'is for' : 'needs'} {adminNeed()}.</p>}
      {list.own && list.error && <PageError error={list.error} />}
      {!data && !(list.own && list.error) && <Loading />}
      {data && (
        <div className="overflow-x-auto rounded-xl bg-white ring-1 ring-slate-200 dark:bg-surface dark:ring-white/[0.08]" data-scroll-region="x">
          <table className="w-full text-left text-sm">
            <thead className={`bg-slate-50 text-xs uppercase tracking-wide dark:bg-white/[0.03] ${muted}`}><tr><th className="px-3 py-1.5 font-medium">Time</th><th className="px-2 font-medium">Who</th><th className="px-2 font-medium">What</th><th className="px-2 font-medium">Result</th><th className="px-2 font-medium">Detail</th></tr></thead>
            <tbody className="font-mono text-[13px] divide-y divide-slate-100 dark:divide-white/[0.06]">
              {rows.map((r) => (
                <tr key={r.key} data-testid="vm-activity-row" data-source={r.source}>
                  <td className="whitespace-nowrap px-3 py-1.5 font-mono tabular-nums">{formatTimestamp(r.time)}</td>
                  <td className="px-2">{r.user}{r.source === 'overvisor' && <span className={`ml-1 text-xs ${muted}`}>overvisor</span>}</td>
                  <td className="px-2">{word === 'CT' && ctTaskWords(r) ? <>{ctTaskWords(r)} <span className={`text-xs ${muted}`}>{r.action}</span></> : r.action}{r.node ? <span className={muted}> on {r.node}</span> : null}</td>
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
      {upid && <TaskLogDialog upid={upid} word={word} onClose={() => setUpid(null)} />}
    </section>
  )
}

export default function Vm() {
  const fleet = useOutletContext()
  const { vmid: raw, tab: tabParam } = useParams()
  const vmid = Number(raw)
  const guest = fleet.data?.guests.find((g) => g.vmid === vmid)
  const tabs = guest?.type === 'lxc' ? ctTabs(TABS) : TABS
  const tab = tabs.find((t) => t.path === (tabParam ?? ''))?.id ?? null
  const detail = useAsync(() => (guest ? getVm(guest.node, vmid) : Promise.resolve(null)), [guest?.node, vmid])
  const [timeframe, setTimeframe] = usePersistentState('pm:vm:timeframe:v1', 'hour', (v) => TIMEFRAMES.some((t) => t.id === v))
  // Charts: on view, and every 60 s for a live cluster.
  const rrd = usePolling(() => (guest && (tab ?? 'overview') === 'overview' ? getVmRrd(guest.node, vmid, timeframe) : Promise.resolve(null)), [guest?.node, vmid, timeframe, tab], IS_LIVE ? 60_000 : null)
  const [dialog, setDialog] = useState(null)
  const [migrateTarget, setMigrateTarget] = useState('')
  const gate = useWriteGate()
  // What this person's Proxmox account lacks for an action (lib/may.js). Only said at the buttons: a form that is open stays, with what was typed.
  const may = useMay(gate.allowed && guest ? `vms/${vmid}` : null)
  const lacking = (id) => lacks(may, guest?.type === 'lxc' ? 'ct' : 'vm', id)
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
  // LXC-01: a container's confirmation that closed because the config had changed, said in this panel until it is left
  const [stale, setStale] = useState(null)
  useEffect(() => { setStale(null) }, [vmid, route.panel, route.row])
  // UI-07 re-review R1: the console panel belongs to the guest it was opened for. The page stays mounted from one
  // guest to the next (/guests/:vmid), so when it shows another guest (another vmid, or the VM moved to another node)
  // the panel closes and its socket ends (Console unmounts); it never carries over, and never connects to the other
  // guest by itself. Another cluster needs no key: ClusterScope keys the whole Layout by cluster, so it unmounts this page.
  // UI-07b (re-review observation): one gate. The reset happens while rendering (React's "adjust state when a prop
  // changes"), so no commit ever shows the console panel on the new guest and `dialog === 'console'` alone decides.
  // LXC-01: every other dialog too: it was opened for the guest before, and this one may not even have that action.
  const guestKey = `${guest?.node}/${vmid}`
  const [shownKey, setShownKey] = useState(guestKey)
  const [movedTo, setMovedTo] = useState(/** @type {{ name: string, node: string }|null} */ (null))
  if (shownKey !== guestKey) {
    // the same guest on another node: its dialog was for the node before, and closing it is said (below)
    if (dialog && dialog !== 'console' && guest && shownKey.endsWith(`/${vmid}`)) setMovedTo({ name: guest.name, node: guest.node })
    setShownKey(guestKey)
    setDialog(null)
    setMigrateTarget('')
  }
  useEffect(() => { if (movedTo) toast({ tone: 'info', title: `${movedTo.name} is on ${movedTo.node} now; the open dialog was closed` }) }, [movedTo])
  // ?do=console opens it the way the Console button does (same reasons); set each render below, once the guest is known.
  const openConsoleRef = useRef(/** @type {null|(() => void)} */ (null))
  const actRef = useRef(/** @type {null|((id: string) => void)} */ (null))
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
  const ready = !!detail.data && !!guest && (guest.type !== 'lxc' || detail.own !== false)
  const isVm = guest?.type !== 'lxc'
  // A task may have been started anywhere, so nothing here says when it ends: until then the page is read again by itself. An answer from just
  // before the task lacks nothing: then the fleet's live metrics say it (they leave out a running container that does not answer), or a refresh that got no answer.
  const leftOut = !isVm && guest?.status === 'running' && !!fleet.data?.live && !fleet.data.live.guests?.[vmid]
  const parts = unreadParts(detail.data)
  const heldNow = !!detail.own && (leftOut || [detail.error, detail.refreshError].some((e) => e?.kind === 'no_answer') || parts.snapshots || parts.live || !!detail.data?.config?.lock)
  // Counted from the answer, never while a read is open: a new read throws the open one away, so slow answers would never be shown.
  const { again: readAgain, loading: reading, data: answer, error: noAnswer, refreshError: noRefresh } = detail
  useEffect(() => {
    if (!heldNow || reading || !IS_LIVE) return undefined
    const t = setTimeout(readAgain, HELD_READ_MS)
    return () => clearTimeout(t)
  }, [heldNow, reading, readAgain, answer, noAnswer, noRefresh])  // each answer starts it anew
  const template = !!guest?.template
  // The original of a VM that moved to another cluster stays here, stopped and locked
  const wasMoving = IS_LIVE && isVm && !!detail.own && detail.data?.config?.lock === 'migrate'
  const movedQ = useAsync(() => (wasMoving && guest ? ops.moved(guest.node, vmid) : Promise.resolve(null)), [guest?.node, vmid, wasMoving])
  const gone = wasMoving && movedQ.own ? movedChip(movedQ.data) : null
  // Pending changes (VM-01): the header's chip, the Hardware tab and the panels.
  const pendingQ = useAsync(() => (guest && !template && (IS_LIVE || !isVm) ? getPending(guest.node, vmid) : Promise.resolve({ rows: [], digest: null })), [guest?.node, vmid, isVm, template])
  const pendingRows = pendingQ.own ? pendingQ.data?.rows : null  // never the previous guest's
  // LXC-01, S2: a container's pending list and its config belong together only when both have one digest. Until then nothing is saved or reverted
  // (an older pending value would go with the new digest), and both are read again. What is open stays: this is not "could not be read".
  const pendingDigest = pendingQ.own ? pendingQ.data?.digest : null
  const configDigest = detail.own ? detail.data?.config?.digest : null
  const apart = !isVm && !!pendingDigest && !!configDigest && pendingDigest !== configDigest
  const { again: readPending, loading: readingPending } = pendingQ
  useEffect(() => {
    if (!apart || reading || readingPending) return undefined
    const t = setTimeout(() => { readAgain(); readPending() }, APART_READ_MS)
    return () => clearTimeout(t)
  }, [apart, reading, readingPending, readAgain, readPending])
  const pending = useMemo(() => pendingChanges(pendingRows ?? []), [pendingRows])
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
    if (!isVm) { if (a) actRef.current?.(a.id); return }  // LXC-01: as its menu does it, with the same reasons
    const st = a && actionStates({ status: detail.data?.status?.status ?? guest.status, template: !!guest.template, config: detail.data?.config ?? null, node: guest.node })[a.id]
    if (a && a.confirm && !st.disabled && !lacking(a.id)) setDialog(a.id)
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
  if (detail.error && isVm) return <PageError error={detail.error} />
  if (tab == null) return <PageError error={`No tab "${tabParam}" on a ${isVm ? 'VM' : 'container'} page`} />

  const data = fleet.data
  const kind = guest.type === 'lxc' ? 'ct' : 'vm'
  const word = guestWord(guest.type)
  // LXC-01: a container's page says "could not be read" in its frame; `ct` is the API's reading of its config.
  const ctInfo = kind === 'ct' ? ctDetail(detail, vmid) : null
  const own = ctInfo ? ctInfo.data : detail.data
  const ct = ctInfo?.data?.ct ?? null
  const config = own?.config ?? null
  const status = own?.status ?? null
  const unread = unreadParts(own)
  const holder = own?.held_by ? runningSince(own.held_by) : null
  const snapshots = own?.snapshots?.filter((s) => s.name !== 'current') ?? null
  const haState = status ? (status.ha?.managed ? status.ha.state : null) : haStateOf(data.haStatus, kind, vmid)
  const vm = { vmid, name: guest.name, node: guest.node, status: status?.status ?? guest.status, kind, haManaged: !!haState, ...(ct ? { protection: !!Number(config.protection), storage: ct.volumes.find((v) => v.key === 'rootfs')?.storage ?? null } : {}) }
  const states = actionStates({ status: vm.status, template, config, node: guest.node })
  const disks = config && kind === 'vm' ? parseDisks(config, data.storageConfig) : null
  const ip = config?.ipconfig0 ? /ip=([^,]+)/.exec(config.ipconfig0)?.[1] : null
  // Fixtures: live figures (uptime, health) come from the 10:00 example data; config and snapshots from 08:00.
  // Values that Proxmox did not give in this read are dashes: the guest list's are older, and may be of before the task.
  const health = unread.live ? { cpu: UNREAD_HEALTH, mem: UNREAD_HEALTH } : data.health.byGuest.get(vmid)
  const liveStatus = unread.live ? null : data.live?.guests?.[vmid]?.status ?? null
  const ctHealth = kind === 'ct' ? { stateWidth: 'min-w-14' } : {}  // "Unknown" is wider than w-14 and would run into the next column
  const uptime = unread.live ? null : health?.uptime ?? status?.uptime ?? guest.uptime
  const asOf = liveStatus ? data.liveAt : (status?.ballooninfo?.last_update ?? data.asOf)
  const tags = splitTags(config?.tags ?? guest.tags)
  const current = own?.snapshots?.find((s) => s.name === 'current')?.parent ?? null
  const hasPassthrough = !!config && Object.keys(config).some((k) => /^hostpci\d+$/.test(k))
  const nodeInfo = data.nodes?.find((n) => n.node === guest.node) ?? null
  const pendingKeys = Object.keys(pending)
  const heldCount = Object.keys(hwEdits).filter((id) => !id.startsWith('add:')).length
  const writeReason = gate.allowed ? null : gate.reason
  // LXC-01: a container's own reason comes first (not managed, a template, its state), then the person's
  // The editors (phase 3): none while its config cannot be read, or without the pending changes that a form starts from.
  const silent = !!ctInfo && [detail.error, detail.refreshError].some((e) => e?.kind === 'no_answer')
  // An answer from before a failed read is not what is pending now: no form starts from it.
  const pendingWhy = pendingQ.own ? pendingQ.error ?? pendingQ.refreshError : null
  const ctEditWhy = (id) => (ctInfo ? ctEditReason(id, { info: ctInfo, template, silent, pending: pendingWhy ? 'error' : pendingRows ? 'ok' : 'loading' }) : null)
  const kit = ct ? ctKit({ config, ct, status, running: vm.status === 'running', pending, snapshots, apart }) : undefined
  const ctWhy = (id) => (ctInfo ? ctReason(id, { info: ctInfo, status: vm.status, template, snapshots, unread: unread.snapshots }) : null)

  // Why an action is disabled: the action itself first (already running…), then the person (viewer, no writes).
  // Migrate still opens for viewers and the example data (target loads, HA rules, disks are worth seeing); only its
  // button is gated.
  const whyNot = (a) => (ctInfo ? ctWhy(a.id) : states[a.id].reason)
    ?? (a.id === 'console' && !IS_LIVE ? 'Prototype data: there is no VM to connect to' : null)
    ?? (a.confirm && a.confirm !== 'dialog' && !gate.allowed ? gate.reason : null) ?? lacking(a.id)
  const extraWhy = (a) => (a.id === 'start' && gone && movedQ.data?.there !== false ? gone.text : null) ?? (a.confirm && a.confirm !== 'dialog' && !gate.allowed ? gate.reason : null) ?? lacking(a.id)
  // UI-07 review S1: once open, the panel stays until the person closes it. If the VM stops meanwhile it keeps the
  // reason and Connect again (gated by Console's own `running`); the console's reasons only stop it opening.
  // Re-review R1: and only on the guest it was opened for (the reset above closes it when the guest changes).
  const consoleOpen = dialog === 'console'
  const openConsole = () => {
    if (whyNot(ACTIONS.find((x) => x.id === 'console'))) return
    setDialog('console')
  }
  openConsoleRef.current = openConsole
  const act = (id) => {
    const a = ACTIONS.find((x) => x.id === id)
    // UI-07: Console toggles. An open panel always closes with it, even when the VM has stopped since (the button then
    // describes why it cannot open again, but it still closes what is open).
    if (id === 'console') { if (consoleOpen) setDialog(null); else openConsole(); return }
    if (!acts.some((x) => x.id === id) || whyNot(a)) return
    setDialog((d) => (d === a.id && a.confirm === 'inline' ? null : a.id))
  }
  actRef.current = act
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
    if (vm.haManaged && id === 'stop') notes.push(`HA-managed: the HA manager records the ${kind === 'ct' ? 'container' : 'VM'} as stopped and does not restart it.`)
    return notes
  }

  // ---- the header's menus ---------------------------------------------------------------------------------------
  const acts = kind === 'ct' ? CT_ACTIONS : ACTIONS
  const allPower = powerItems({ status: vm.status, template, config, node: guest.node }, extraWhy)
  const power = kind === 'ct' ? ctPower(allPower, (id) => ctWhy(id) ?? writeReason ?? lacking(id)) : allPower
  const likely = likelyPower(vm.status)
  const likelyAction = acts.find((a) => a.id === likely)
  const powerEntry = (p) => ({ id: p.id, label: `${p.label}${p.typed ? '…' : ''}`, icon: ICONS[p.id], effect: p.effect, reason: p.reason, danger: p.danger, testid: `power-${p.id}`, data: { 'data-action': p.id }, onSelect: () => act(p.id) })
  const powerEntries = [...power.main.map(powerEntry), { separator: true }, ...power.hard.map(powerEntry)]

  const ciDrive = hasCloudinitDrive(config)
  const ctHint = { cpu: () => config.cores && `${config.cores} core${Number(config.cores) === 1 ? '' : 's'}`, memory: () => fmtMiB(Number(config.memory ?? 512)) }
  const editEntries = kind === 'ct' ? CT_EDIT_ITEMS.filter((e) => !template || e.id === 'options').map((e) => ({
    id: e.id, label: `${e.label}…`, testid: `edit-${e.id}`, reason: ctEditWhy(e.id) ?? lacking(e.id), hint: (config && ctHint[e.id]?.()) || undefined, onSelect: () => openPanel(e.id),
  })) : EDIT_ITEMS
    .filter((e) => (template ? e.id === 'options' : true))
    .filter((e) => e.id !== 'cloudinit' || ciDrive)
    .filter((e) => e.id !== 'ha' || IS_LIVE)
    .map((e) => ({
      id: e.id, label: `${e.label}…`, testid: `edit-${e.id}`,
      reason: !config && e.id !== 'ha' ? (detail.loading ? 'Loading the VM configuration…' : 'The VM configuration could not be read') : lacking(e.id),
      hint: e.id === 'cpu' && config ? `${(Number(config.sockets ?? 1) * Number(config.cores ?? 1))} vCPU` : e.id === 'memory' && config ? `${Math.round(Number(String(config.memory ?? 512).replace(/^current=/, '').split(',')[0]) / 1024 * 10) / 10} GiB` : undefined,
      onSelect: () => openPanel(e.id),
    }))
  const ctAddWhy = (a) => ctEditWhy(a.panel) ?? (a.id === 'disk' && Number(config?.protection) ? CT_PROTECTED : null) ?? writeReason
  const addReasons = kind === 'ct' ? Object.fromEntries(CT_ADD_ITEMS.map((a) => [a.id, ctAddWhy(a)])) : addHardwareReasons(config, { node: guest.node, template, mappingsPci: mappings.data ?? null, gate: gate.allowed ? null : gate.reason, loading: detail.loading })
  // The reason shows under a disabled item too ("EFI disk needs OVMF"), not only in its tooltip.
  const addItems = kind === 'ct' ? CT_ADD_ITEMS : ADD_ITEMS
  const addEntries = addItems.map((a) => ({ id: a.id, label: `${a.label}…`, testid: `add-${a.id}`, reason: addReasons[a.id] ?? lacking(a.panel), sub: gate.allowed ? addReasons[a.id] ?? undefined : undefined, onSelect: () => openPanel(a.panel) }))
  const snapReason = ctWhy('snapshot') ?? writeReason
  const newest = newestSnapshots(snapshots ?? [], 5)
  const snapEntries = [
    { id: 'take', label: 'Take snapshot…', icon: Camera, testid: 'snap-take', reason: snapReason ?? lacking('snapshot'), effect: acts.find((a) => a.id === 'snapshot').effect, onSelect: () => openPanel('snapshot') },
    ...(newest.length ? [{ separator: true }] : []),
    ...newest.map((s) => ({
      group: `${s.name}${s.snaptime ? ` · ${formatTimestamp(s.snaptime)}` : ''}`, testid: `snap-group-${s.name}`,
      items: [
        { id: `rb-${s.name}`, label: 'Roll back…', icon: RotateCcw, testid: 'snap-rollback', reason: snapReason ?? lacking('rollback'), data: { 'data-snap': s.name }, onSelect: () => openPanel('rollback', { snap: s.name }) },
        { id: `del-${s.name}`, label: 'Delete…', icon: Trash2, danger: true, testid: 'snap-delete', reason: snapReason ?? lacking('snapshot-delete'), data: { 'data-snap': s.name }, onSelect: () => openPanel('snapshot-delete', { snap: s.name }) },
      ],
    })),
    { separator: true },
    { id: 'all', label: unread.snapshots ? 'All snapshots…' : `All snapshots (${snapshots?.length ?? 0})…`, testid: 'snap-all', onSelect: () => navigate(`/guests/${vmid}/snapshots`) },
  ]
  const backupReason = ctWhy('backup') ?? writeReason
  const restoreWhy = ctInfo ? ctRestoreBlocked(ctInfo) : null
  const backupEntries = [
    { id: 'now', label: 'Back up now…', icon: Archive, testid: 'backup-now', reason: backupReason ?? lacking('backup'), effect: acts.find((a) => a.id === 'backup').effect, onSelect: () => openPanel('backup') },
    { id: 'restore', label: 'Restore…', icon: RotateCcw, testid: 'backup-restore-open', reason: !IS_LIVE ? 'Prototype data: the example data have no backup list' : restoreWhy, onSelect: () => openPanel('restore') },
    { separator: true },
    { id: 'all', label: 'All backups…', testid: 'backup-all', onSelect: () => navigate(`/guests/${vmid}/backups`) },
  ]
  const delWhy = (ctInfo ? ctWhy('delete') : deleteReason(vm, config)) ?? writeReason
  const cloneWhy = ctWhy('clone') ?? writeReason ?? lacking('clone')
  const ctConvertWhy = ctWhy('convert') ?? writeReason
  const toVmWhy = convertToVmReason(vm) ?? writeReason
  const cloneA = { id: 'clone', label: 'Clone…', effect: template ? 'Creates a container from this template.' : 'Copies the container to a new one.' }
  const moreOwn = kind === 'ct' ? [
    ...(template ? [] : [{ id: 'clone', label: 'Clone…', icon: Copy, testid: 'ct-clone', reason: cloneWhy, effect: cloneA.effect, onSelect: () => openPanel('clone') }]),
    ...(IS_LIVE && !template ? [{ id: 'ha', label: 'High availability…', icon: Settings2, testid: 'ct-ha', onSelect: () => openPanel('ha') }] : []),
    ...(template ? [] : [{ id: 'convert', label: 'Convert to template…', icon: LayoutTemplate, testid: 'ct-convert', reason: ctConvertWhy ?? lacking('convert'), effect: 'One-way: the container becomes a template.', onSelect: () => openPanel('convert') }, { separator: true }]),
    { id: 'delete', label: template ? 'Delete template…' : 'Delete container…', icon: Trash2, danger: true, testid: 'vm-delete', reason: delWhy ?? lacking('delete'), effect: `Destroys the ${template ? 'template' : 'container'} and its volumes.`, onSelect: () => openPanel('delete') },
  ] : template ? [
    // PROV-02: back to a VM, where its disks allow it (the panel asks the plan and says why not, inline).
    { id: 'convert-vm', label: 'Convert to VM…', icon: MonitorUp, testid: 'vm-convert-vm', reason: toVmWhy ?? lacking('convert-vm'), effect: 'Makes the template an ordinary VM again, when nothing depends on its disks.', onSelect: () => openPanel('convert-vm') },
    { separator: true },
    { id: 'delete', label: 'Delete template…', icon: Trash2, danger: true, testid: 'vm-delete', reason: delWhy ?? lacking('delete'), effect: 'Destroys the template and its disks.', onSelect: () => openPanel('delete') },
  ] : [
    // Clone: PROV-01 clones templates only (Deploy from template); it has no clone of a VM, so it is left out here.
    { id: 'convert', label: 'Convert to template…', icon: LayoutTemplate, testid: 'vm-convert', reason: convertReason(vm, config) ?? writeReason ?? lacking('convert'), effect: 'One-way: the VM becomes a template.', onSelect: () => openPanel('convert') },
    { separator: true },
    { id: 'delete', label: 'Delete VM…', icon: Trash2, danger: true, testid: 'vm-delete', reason: delWhy ?? lacking('delete'), effect: 'Destroys the VM and its disks.', onSelect: () => openPanel('delete') },
  ]

  const consoleA = acts.find((a) => a.id === 'console')
  const migrateA = acts.find((a) => a.id === 'migrate')
  const consoleWhy = whyNot(consoleA)
  const migrateWhy = whyNot(migrateA)
  // UI-03: the reason a header button is disabled is shown in one line under the action bar (the bar never wraps, so
  // a reason under each button would push them into More), and is the button's description; its tooltip only says
  // what it does.
  const powerWhy = power.main.find((p) => p.id === likely)?.reason ?? null
  const barWhy = (template ? (kind === 'ct' ? [{ id: 'clone', label: 'Clone', why: cloneWhy }, { id: 'migrate', label: 'Migrate', why: migrateWhy }] : []) : [
    { id: 'console', label: 'Console', why: consoleWhy }, { id: 'power-main', label: likelyAction.label, why: powerWhy },
    { id: 'migrate', label: 'Migrate', why: migrateWhy },
  ]).filter((x) => x.why)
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

  const allItems = [
    { key: 'console', node: tipButton(consoleA, consoleWhy, () => act('console'), TerminalSquare, vm.status === 'running'), more: [{ id: 'console', label: 'Console', testid: 'more-console', icon: TerminalSquare, reason: consoleOpen ? null : consoleWhy, onSelect: () => act('console') }] },
    {
      key: 'power',
      node: (
        <Menu label="Power" menuLabel="Power" entries={powerEntries} testid="menu-power" tip={kind === 'ct' ? 'Power: start, shut down, reboot, stop' : 'Power: start, shut down, reboot, suspend, resume, stop, reset'} width="w-56"
          split={{ label: likelyAction.label, icon: ICONS[likely], action: likely, effect: likelyAction.effect, reason: powerWhy, reasonAt: 'vm-why-power-main', onClick: () => act(likely), testid: 'power-main' }} />
      ),
      more: [{ group: 'Power', items: powerEntries.filter((e) => !e.separator) }],
    },
    ...(kind === 'ct' ? [
      { key: 'edit', node: <Menu label="Edit Settings" icon={Settings2} entries={editEntries} testid="menu-edit" tip="Edit Settings: processor, memory, storage, network, options…" width="w-64" />, more: [{ group: 'Edit Settings', items: editEntries }] },
      ...(template ? [] : [{ key: 'add', node: <Menu label="Add" icon={Plus} entries={addEntries} testid="menu-add" tip="Add a mount point or a network card" width="w-64" />, more: [{ group: 'Add', items: addEntries }] }]),
    ] : [
      { key: 'edit', node: <Menu label="Edit Settings" icon={Settings2} entries={editEntries} testid="menu-edit" tip="Edit Settings: processor, memory, storage, network, options, HA…" width="w-64" />, more: [{ group: 'Edit Settings', items: editEntries }] },
      { key: 'add', node: <Menu label="Add hardware" icon={Plus} entries={addEntries} testid="menu-add" tip="Add hardware: disks, network cards, drives, devices" width="w-72" onOpen={() => setWantMappings(true)} />, more: [{ group: 'Add hardware', items: addEntries }] },
    ]),
    { key: 'snapshots', node: <Menu label="Snapshots" icon={Camera} entries={snapEntries} testid="menu-snapshots" tip="Snapshots: take one, roll back, delete" width="w-72" />, more: [{ group: 'Snapshots', items: snapEntries.filter((e) => !e.separator) }] },
    { key: 'backup', node: <Menu label="Backup" icon={Archive} entries={backupEntries} testid="menu-backup" tip="Backup: back up now, restore" width="w-56" />, more: [{ group: 'Backup', items: backupEntries.filter((e) => !e.separator) }] },
    { key: 'migrate', node: tipButton(migrateA, migrateWhy, () => act('migrate'), ArrowRightLeft, false, 'Migrate…'), more: [{ id: 'migrate', label: 'Migrate…', testid: 'more-migrate', icon: ArrowRightLeft, reason: migrateWhy, onSelect: () => act('migrate') }] },
  ]
  // a container template clones, backs up and moves; a VM template has its banner
  const barItems = !template ? allItems : kind === 'vm' ? [] : [
    { key: 'clone', node: tipButton(cloneA, cloneWhy, () => { if (!cloneWhy) openPanel('clone') }, Copy, true), more: [{ id: 'clone', label: 'Clone…', testid: 'more-clone', icon: Copy, reason: cloneWhy, onSelect: () => openPanel('clone') }] },
    ...allItems.filter((it) => ['edit', 'backup', 'migrate'].includes(it.key)),
  ]
  const moreMenu = (hidden) => {
    const collapsed = barItems.filter((it) => hidden.includes(it.key)).flatMap((it) => it.more)
    const entries = [...collapsed, ...(collapsed.length && moreOwn.length ? [{ separator: true }] : []), ...moreOwn]
    if (!entries.length) return null
    return <Menu label="More" icon={MoreHorizontal} caret={false} entries={entries} testid="menu-more" align="right" width="w-72" tip={kind === 'ct' ? 'More actions' : template ? 'More: convert to VM, delete' : 'More: convert to template, delete'} />
  }

  // ---- the side panel -----------------------------------------------------------------------------------------
  const panelOk = !!route.panel && (kind === 'ct' || !CT_ONLY_PANELS.includes(route.panel))
  const rowId = route.row
  const snap = route.snap
  const scopeFor = (id) => {
    const e = (kind === 'ct' ? CT_EDIT_ITEMS : EDIT_ITEMS).find((x) => x.id === id)
    if (e && e.groups) return { groups: e.groups, open: e.open, filter: e.filter }
    const a = addItems.find((x) => x.panel === id)
    if (a) return { adder: a.id }
    if (id.startsWith('hw-') && rowId) return { rows: [rowId], action: id.slice(3), open: id === 'hw-edit' ? [rowId] : [] }
    if (id === 'pending') return { pendingOnly: true }
    if (id === 'review') return { review: true }
    return null
  }
  const PANEL_LINKS = kind === 'ct' ? { storage: [['add-disk', 'Add mount point']], network: [['add-net', 'Add network card']] } : {
    storage: [['add-disk', 'Add hard disk']], network: [['add-net', 'Add network card']], cdrom: [['add-cdrom', 'Add CD/DVD drive']],
    devices: [['add-pci', 'Add PCI device'], ['add-usb', 'Add USB device']], firmware: [['add-efi', 'Add EFI disk'], ['add-tpm', 'Add TPM state']], display: [['add-serial', 'Add serial port']],
  }
  // The snapshot list: the Snapshots tab, and the ?panel=snapshots deep link (the same table in the panel).
  const snapshotList = (testid) => (
    <section aria-label="Snapshots" className="space-y-2" data-testid={testid}>
      <div className="flex items-center gap-2">
        <h2 className="mr-auto text-sm font-semibold">{snapshots ? `${snapshots.length} snapshot${snapshots.length === 1 ? '' : 's'}` : 'Snapshots'}</h2>
        <ReasonButton className={btnNeutral} wrapClassName="items-end" reason={snapReason ?? lacking('snapshot')} tip={kind === 'ct' ? acts.find((a) => a.id === 'snapshot').effect : 'Saves the current disk state (and RAM, if chosen).'} onClick={() => openPanel('snapshot')} testid="snapshot-new"><Camera aria-hidden="true" className="h-4 w-4" />Take snapshot…</ReasonButton>
      </div>
      {snapshots ? <SnapshotsTable kind={kind} lacking={lacking} reason={ctWhy('snapshot')} snapshots={[...snapshots].sort((x, y) => (y.snaptime ?? 0) - (x.snaptime ?? 0))} current={current} onPanel={(p, s) => openPanel(p, { snap: s })} /> : unread.snapshots ? <p className={`text-sm ${muted}`} data-testid="snapshots-unanswered">{unreadText('snapshots', kind, holder)}</p> : ctInfo ? <p className={`text-sm ${muted}`} data-testid="snapshots-unreadable">{ctInfo.state === 'loading' ? 'Loading…' : 'The snapshots could not be read.'}</p> : <p className={`text-sm ${muted}`}>{NOT_IN_DATA}</p>}
    </section>
  )

  /** Review L2: a deep link gets the same front-end guards as the menus (the API refuses each write anyway). */
  const unavailable = (why) => <p className={muted} data-testid="panel-unavailable">Unavailable: {why}.</p>
  const panelBody = () => {
    if (!panelOk) return null
    if (kind === 'ct') {
      const edits = CT_EDITORS.includes(panel)
      if (!edits && !CT_PANELS.includes(panel)) return unavailable(ctPanelReason(panel, template))
      if (ctInfo.state === 'loading' || (edits && !template && !ctBlocked(ctInfo) && !pendingRows && !pendingQ.error)) return <p className={`text-sm ${muted}`}>Loading…</p>
      // these three show their list or state, and give the reason at each button
      const why = ['snapshots', 'ha', 'restore'].includes(panel) ? null : edits ? ctEditWhy(panel) : ctWhy(panel) ?? writeReason
      if (why) return unavailable(why)
    }
    if (!config && kind === 'vm' && panel !== 'ha' && panel !== 'restore') return <p className={`text-sm ${muted}`}>{detail.loading ? 'Loading…' : 'The VM configuration could not be read.'}</p>
    const scope = scopeFor(panel)
    if (scope?.adder && addReasons[scope.adder]) return unavailable(addReasons[scope.adder])
    if (panel.startsWith('hw-')) {
      const row = (kit ? kit.rowsOf() : tableRows(config)).find((r) => r.id === rowId)
      if (!row) return <p className={muted} data-testid="panel-unavailable">No device {rowId ?? ''} on {guest.name}.</p>
      const kinds = kit ? [...(ctRowEditable(row) ? ['edit'] : []), ...ctRowActions(row).map(([k]) => k)] : rowPanelKinds(row)
      const no = kinds.includes(panel.slice(3)) && kit?.actionReason(row, panel.slice(3))
      if (no) return unavailable(no.replace(/\.$/, ''))
      if (!kinds.includes(panel.slice(3))) return unavailable(`${row.label} has no ${ROW_PANELS[panel]?.toLowerCase() ?? panel.slice(3)} action`)
    }
    if (scope) {
      return <VmHardware key={`${panel}-${rowId ?? ''}`} vm={vm} config={config} nodeInfo={nodeInfo} template={template} pending={pending} scope={scope} kit={kit}
        edits={hwEdits} setEdits={setHwEdits} onStale={kit ? setStale : undefined}
        links={(PANEL_LINKS[panel] ?? []).filter(([p]) => !addReasons[addItems.find((x) => x.panel === p)?.id])} onLink={(p) => openPanel(p)} />
    }
    const done = () => closePanel()
    const ramReason = hasPassthrough ? 'PCI passthrough: disks only' : vm.status !== 'running' ? 'not running' : null
    switch (panel) {
      case 'options': return <VmOptions key={vmid} vm={vm} config={ct ? ctNext({ config, ct, pending: pendingWhy ? {} : pending }).config : config} template={template} startEditing={gate.allowed} haManaged={haState != null} wait={pendingWhy ? null : kit?.wait} />
      case 'ha': return <VmHa vm={vm} fleet={data} ctWhy={ctInfo ? ctBlocked(ctInfo) : null} />
      case 'snapshots': return snapshotList('panel-snapshots')
      case 'snapshot': return snapReason ? <p className={muted}>{snapReason}</p> : <SnapshotInline panel vm={vm} ramReason={ramReason} onDone={done} />
      case 'rollback': return snapReason ? <p className={muted}>{snapReason}</p> : unread.snapshots ? <p className={muted} data-testid="panel-unavailable">{unreadText('snapshots', kind, holder)}</p> : snap && snapshots?.some((s) => s.name === snap) ? (kind === 'ct' ? <CtRollbackForm vm={vm} snap={snap} onDone={done} /> : <RollbackForm vm={vm} snap={snap} onDone={done} />) : <p className={muted}>No snapshot {snap}.</p>
      case 'snapshot-delete': return snapReason ? <p className={muted}>{snapReason}</p> : unread.snapshots ? <p className={muted} data-testid="panel-unavailable">{unreadText('snapshots', kind, holder)}</p> : snap && snapshots?.some((s) => s.name === snap) ? <SnapshotDeleteForm vm={vm} snap={snap} onDone={done} /> : <p className={muted}>No snapshot {snap}.</p>
      case 'backup': return backupReason ? <p className={muted}>{backupReason}</p> : kind === 'ct' ? <CtBackupForm panel vm={vm} storageConfig={data.storageConfig} notes={actionNotes('backup')} onDone={done} /> : <BackupInline panel vm={vm} storageConfig={data.storageConfig} notes={actionNotes('backup')} onDone={done} />
      case 'restore': return IS_LIVE ? <VmBackups key={vmid} vm={vm} fleet={data} picking ctWhy={restoreWhy} /> : <NotInData>The example data have no backup list.</NotInData>
      case 'convert': if (kind === 'ct') return <CtConvertForm key={config.digest} vm={vm} config={config} onDone={done} onStale={setStale} />
      { const why = template ? 'Already a template' : convertReason(vm, config) ?? writeReason; return why ? <p className={muted} data-testid="panel-unavailable">Unavailable: {why}.</p> : <ConvertTemplateForm vm={vm} onDone={done} buildTagged={isTemplateBuild(tags)} /> }
      case 'convert-vm': { const why = !template ? 'Not a template' : toVmWhy; return why ? <p className={muted} data-testid="panel-unavailable">Unavailable: {why}.</p> : <ConvertToVmForm vm={vm} onDone={done} /> }
      case 'clone': return <CtCloneForm key={vmid} vm={vm} config={config} template={template} snapshots={snapshots ?? []} fleet={data} onDone={done} />
      case 'delete': return delWhy ? <p className={muted} data-testid="panel-unavailable">Unavailable: {delWhy}.</p> : kind === 'ct' ? <CtDeleteForm vm={vm} template={template} onDone={done} /> : <DeleteVmForm vm={vm} onDone={done} />
      default: return null
    }
  }

  // ---- the page -------------------------------------------------------------------------------------------------
  // LXC-01: whatever opened it, a container that is not managed has no dialog
  const asked = ctInfo && ctBlocked(ctInfo) ? null : dialog
  const inline = acts.find((x) => x.id === asked && x.confirm === 'inline' && !['snapshot', 'backup'].includes(x.id))
  const rowLabel = rowId ? (config ? (kit ? kit.rowsOf() : tableRows(config)).find((r) => r.id === rowId)?.label : null) ?? rowId : null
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
          {kind === 'ct' && <span className="rounded-md bg-slate-100 px-1.5 py-0.5 text-xs font-medium font-mono tabular-nums dark:bg-white/5 dark:ring-1 dark:ring-white/10" data-testid="ct-id">CT {vmid}</span>}
          <h1 className="truncate text-lg font-semibold leading-tight">{guest.name}</h1>
          {kind === 'vm' && <span className="rounded-md bg-slate-100 px-1.5 py-0.5 text-xs font-medium font-mono tabular-nums dark:bg-white/5 dark:ring-1 dark:ring-white/10">VMID {vmid}</span>}
          <StatusBadge status={vm.status} />
          {config?.lock && <Chip tone="amber" testid="vm-lock">{config.lock}</Chip>}
          {gone && (seesCluster(movedQ.data.to.cluster)
            ? <Link to={gone.href} className={`inline-flex rounded-md hover:underline ${focusRing}`}><Chip tone={gone.tone} testid="vm-moved">{gone.text}</Chip></Link>
            : <Chip tone={gone.tone} testid="vm-moved">{gone.text}</Chip>)}
          <AlertBadge vmid={vmid} />
          <span className="text-sm" data-testid="vm-node">on <Link to={`/nodes/${guest.node}`} className="font-mono font-medium hover:underline">{guest.node}</Link> <span className={`hidden sm:inline ${muted}`}>· cluster {data.cluster}</span></span>
          <CtChips ct={ct} template={kind === 'ct' && template} />
          {/* a container has a chip "Not managed" of its own meaning */}
          {kind === 'ct' && !haState ? <span className="text-sm" data-testid="vm-ha">Not HA-managed</span>
            : <span className="text-sm" data-testid="vm-ha">HA: <span className="font-medium">{haState ?? 'not managed'}</span></span>}
          {haState && <TierBadge t={tierOf(tags)} long testid="vm-tier" />}
          {tags.length > 0 && <span className="flex flex-wrap gap-1" aria-label="Tags">{tags.map((t) => <Tag key={t}>{t}</Tag>)}</span>}
          {heldCount > 0 && !panelOk && (
            <button type="button" onClick={() => openPanel('review')} data-testid="header-edits"
              className={`${pendingKeys.length ? '' : 'ml-auto '}inline-flex items-center gap-1.5 rounded-full bg-cobalt/10 px-2.5 py-0.5 text-xs font-medium text-cobalt-deep ring-1 ring-inset ring-cobalt/30 hover:bg-cobalt/20 dark:bg-cobalt-soft/15 dark:text-cobalt-pale dark:ring-cobalt-soft/30 dark:hover:bg-cobalt-soft/25 ${ease} ${focusRing}`}>
              <span className="h-1.5 w-1.5 rounded-full bg-cobalt" aria-hidden="true" />{heldCount} unsaved {kind === 'ct' ? '' : 'hardware '}edit{heldCount > 1 ? 's' : ''} · <span className="underline underline-offset-2">Review</span>
            </button>
          )}
          {pendingKeys.length > 0 && (
            <button type="button" onClick={() => (ctEditWhy('pending') ? navigate(`/guests/${vmid}/resources`) : openPanel('pending'))} data-testid="header-pending"
              className={`ml-auto inline-flex items-center gap-1.5 rounded-full bg-amber-100 px-2.5 py-0.5 text-xs font-medium text-amber-900 ring-1 ring-inset ring-amber-600/30 hover:bg-amber-200 dark:bg-amber-500/15 dark:text-amber-200 dark:ring-amber-400/30 dark:hover:bg-amber-500/25 ${ease} ${focusRing}`}>
              <span className="h-1.5 w-1.5 rounded-full bg-amber-500" aria-hidden="true" />{pendingLabel(pendingKeys.length)} · <span className="underline underline-offset-2">Review</span>
            </button>
          )}
        </div>
        {template && kind === 'vm' ? <TemplateBanner vm={vm} config={config} onConvertToVm={() => openPanel('convert-vm')} convertWhy={lacking('convert-vm')} extra={(
          <>
            <Menu label="Edit Settings" icon={Settings2} entries={editEntries} testid="menu-edit" tip="Edit Settings: a template's options" width="w-56" />
            {moreMenu([])}
          </>
        )} /> : (
          <ActionBar label={kind === 'ct' ? 'Container actions' : 'VM actions'} testid="vm-actions" items={barItems} more={moreMenu} />
        )}
        {barWhy.length > 0 && (
          <p className={`text-xs ${muted}`} data-testid="vm-actions-why">
            {barWhy.map((x, i) => <span key={x.id}>{i ? ' · ' : ''}<span id={`vm-why-${x.id}`} data-why={x.id}>{x.label}: {x.why}</span></span>)}
          </p>
        )}
        {gone?.remove && <Commands label="Delete the original: shell of" node={guest.node} cluster={data.cluster} lines={gone.remove} testid="vm-moved-remove" />}
        {ctInfo?.state === 'unreadable' && <CtUnreadable why={ctInfo.why} />}
        {!template && kind === 'vm' && isTemplateBuild(tags) && <TemplateBuildBanner vm={vm} ostype={config?.ostype} onConvert={() => openPanel('convert')} convertWhy={lacking('convert')} />}
        {inline && <PowerInline key={`${vmid}-${inline.id}`} action={inline} vm={vm} onDone={() => setDialog(null)} />}
      </header>
      <CtBlocks ct={ct} />

      {consoleOpen && (
        <section className={`p-3 ${card}`} aria-label="Console">
          <Console key={`${guest.node}-${vmid}`} node={guest.node} vmid={vmid} name={guest.name} running={vm.status === 'running' || vm.status === 'paused'} autoConnect onClose={closeConsole} kind={kind} cmode={config?.cmode} />
        </section>
      )}

      <nav aria-label={kind === 'ct' ? 'Container sections' : 'VM sections'} className="flex gap-1 overflow-x-auto border-b border-slate-200 dark:border-white/[0.08]" data-testid="vm-tabs" data-scroll-region="x">
        {tabs.map((t) => (
          <NavLink key={t.id} to={`/guests/${vmid}${t.path ? `/${t.path}` : ''}`} end data-tab={t.id} aria-current={tab === t.id ? 'page' : undefined}
            className={`-mb-px whitespace-nowrap border-b-2 px-3 py-1.5 text-sm font-medium ${ease} ${focusRing} ${tab === t.id ? 'border-cobalt text-ink dark:border-cobalt-soft dark:text-white' : 'border-transparent text-slate-600 hover:text-ink dark:text-slate-400 dark:hover:text-white'}`}>
            {t.label}
            {t.id === 'snapshots' && snapshots ? <span className={`ml-1 text-xs ${muted}`}>{snapshots.length}</span> : null}
            {(t.id === 'hardware' || t.id === 'resources') && pendingKeys.length ? <span className="ml-1 text-xs text-amber-700 dark:text-amber-300">{pendingKeys.length}</span> : null}
          </NavLink>
        ))}
      </nav>

      {tab === 'overview' && (
        <div className="space-y-3" data-testid="vm-overview">
          <section aria-label="Summary" className={`px-4 py-3 ${card}`}>
            <dl className="grid grid-cols-2 gap-x-5 gap-y-3 sm:grid-cols-4 xl:grid-cols-[repeat(13,minmax(0,1fr))]">
              <VmIpFact vm={vm} template={template} cloudinit={ip} held={unread.live} />
              <Fact label="Uptime" testid="fact-uptime">
                {vm.status === 'running' ? formatDuration(uptime) : '—'}
                {vm.status === 'running' && asOf && uptime != null ? <span className={`block text-xs ${muted}`}>since {formatTimestamp(asOf - uptime)}</span> : null}
              </Fact>
              <Fact label="HA state" testid="fact-ha">{haState ?? 'Not HA-managed'}</Fact>
              <Fact label="Snapshots" testid="fact-snapshots">{snapshots ? snapshots.length : unread.snapshots ? '—' : <span className={muted}>{NOT_IN_DATA}</span>}</Fact>
              <Fact label="CPU" testid="fact-cpu"><span className="inline-flex items-center gap-1"><Cpu aria-hidden="true" className="h-3.5 w-3.5 opacity-70" />{kind === 'ct' ? coresText(config ?? { cores: guest.maxcpu }, status) : config ? `${Number(config.sockets ?? 1) * Number(config.cores ?? 1)} vCPU` : `${guest.maxcpu} vCPU`}</span>{config && kind === 'vm' ? <span className={`block truncate text-xs ${muted}`}>{config.cpu ?? 'default'}</span> : null}</Fact>
              <Fact label="Memory">{formatBytes(status?.maxmem ?? guest.maxmem)}</Fact>
              <HealthFact label="CPU health" health={health?.cpu} testid="fact-cpu-health" {...ctHealth} />
              <HealthFact label="Memory health" health={health?.mem} testid="fact-mem-health" {...ctHealth} />
              {kind === 'ct' && <CtRootDisk ct={ct} running={vm.status === 'running'} disk={unread.live ? null : liveStatus?.disk ?? guest.disk} maxdisk={liveStatus?.maxdisk ?? guest.maxdisk} />}
              {kind === 'ct' && <CtFacts Fact={Fact} state={ctInfo.state} config={config} running={vm.status === 'running'} swap={(liveStatus ?? status)?.swap} maxswap={(liveStatus ?? status)?.maxswap ?? (unread.live && config?.swap != null ? Number(config.swap) * 2 ** 20 : undefined)} />}
              {kind === 'vm' && <div className="col-span-2 min-w-0 sm:col-span-4 xl:col-span-2">
                <dt className={`text-[11px] font-medium uppercase tracking-wide ${muted}`}>Disks</dt>
                {disks ? (
                  <dd><ul className="mt-0.5 space-y-0.5 text-xs" data-testid="disk-list">
                    {disks.map((d) => (
                      <li key={d.key} className="truncate" title={`${d.key} ${d.storage} ${d.sizeLabel ?? ''}`}><HardDrive aria-hidden="true" className="mr-1 inline h-3 w-3 opacity-60" /><span className="font-mono">{d.key}</span> {d.storage} {d.sizeLabel ?? ''}{d.isCloudinit ? ' (cloud-init)' : ''} <span className={muted}>{d.shared ? 'shared' : 'local'}{d.backup ? '' : ', not backed up'}</span></li>
                    ))}
                    {disks.length === 0 && <li className={muted}>none</li>}
                  </ul></dd>
                ) : <dd className={`mt-0.5 text-sm ${muted}`}>{NOT_IN_DATA}</dd>}
              </div>}
            </dl>
            {unread.live && vm.status === 'running' && <p className={`mt-3 text-sm ${muted}`} data-testid="live-unanswered">{unreadText('live values', kind, holder)} Its state here is the cluster list's.</p>}
            {unread.live && vm.status !== 'running' && holder && <p className={`mt-3 text-sm ${muted}`} data-testid="held-not-running">{holder}. Its state here is the cluster list's.</p>}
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
            {rrd.loading && !rrd.data ? <Loading /> : <VmCharts rrd={rrd.data} compact subject={kind === 'ct' ? 'container' : 'guest'} none={IS_LIVE && !rrd.error ? 'No data yet' : undefined} />}
          </section>
        </div>
      )}

      {tab === 'resources' && <CtResources detail={ctInfo} status={status} pending={pending} pendingError={pendingWhy}
        edit={ctInfo.state !== 'ok' || ctBlocked(ctInfo) ? null : {
          why: (row, k) => ctEditWhy(row ? `hw-${k}` : 'options') ?? writeReason ?? (row && kit.actionReason(row, k)) ?? lacking(row ? `hw:${row.kind}` : 'options'), kit,
          open: (row, k) => (row ? openPanel(`hw-${k}`, { row: row.id }) : openPanel('options')),
          add: !template && <Menu label="Add" icon={Plus} entries={addEntries} testid="tab-add-hardware" width="w-64" align="right" />,
        }} />}
      {tab === 'hardware' && (
        <HardwareTable vm={vm} config={config} template={template} pending={pending} lacking={lacking}
          onPanel={(p, row) => openPanel(p, { row })}
          addMenu={!template && <Menu label="Add hardware" icon={Plus} entries={addEntries} testid="tab-add-hardware" width="w-72" onOpen={() => setWantMappings(true)} />} />
      )}

      {tab === 'snapshots' && snapshotList('vm-snapshots')}

      {tab === 'backups' && (IS_LIVE ? (
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <h2 className="mr-auto text-sm font-semibold">Backups of {vm.name}</h2>
            <ReasonButton className={btnNeutral} wrapClassName="items-end" reason={backupReason ?? lacking('backup')} tip="Runs a backup now, to a storage you choose." onClick={() => openPanel('backup')} testid="backup-new"><Archive aria-hidden="true" className="h-4 w-4" />Back up now…</ReasonButton>
          </div>
          <VmBackups key={vmid} vm={vm} fleet={data} ctWhy={restoreWhy} />
        </div>
      ) : <NotInData>The example data have no backup list.</NotInData>)}

      {tab === 'firewall' && <GuestFirewall vm={vm} lack={lacking('firewall')} />}

      {tab === 'activity' && <VmActivity key={vmid} vmid={vmid} word={word} />}

      <SidePanel open={!!panelOk} onClose={closePanel} testid="side-panel" api={panelApi} onDirtyChange={onPanelDirty}
        title={panelOk ? panelTitle(panel, guest.name, { key: rowLabel, snap, ct: kind === 'ct' }) : ''}
        subtitle={panelOk ? `${word} ${vmid} on ${guest.node}` : null}>
        {/* LXC-01: a form's state (a typed name, an open dialog of the HA panel) is this guest's only */}
        <Fragment key={vmid}>{stale && kind === 'ct' && <CtChanged {...stale} config={config} />}{panelBody()}</Fragment>
      </SidePanel>

      {asked === 'migrate' && kind === 'ct' && <CtMigrateDialog vm={vm} fleet={data} initialTarget={migrateTarget} onClose={() => { setDialog(null); setMigrateTarget('') }} />}
      {asked === 'migrate' && kind === 'vm' && <MigrateDialog vm={vm} config={config} fleet={data} initialTarget={migrateTarget} onClose={() => { setDialog(null); setMigrateTarget('') }} />}
      {(asked === 'stop' || asked === 'reset') && acts.some((a) => a.id === asked) && (
        <ActionDialog key={`${vmid}-${asked}`} action={acts.find((a) => a.id === asked)} vm={vm} notes={actionNotes(asked)} onClose={() => setDialog(null)} />
      )}
    </div>
  )
}

