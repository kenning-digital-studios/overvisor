// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useOutletContext, useSearchParams } from '../lib/router'
import {
  ArrowDown, ArrowUp, ArrowUpDown, CheckSquare, ChevronRight, Cpu, Database, FileStack, HardDrive, LayoutList, Pin, Rows3, SearchX,
  ShieldAlert, ShieldCheck, Smile, Split, Users, X,
} from 'lucide-react'
import { IS_LIVE, getVm } from '../data'
import { guestWord } from '../lib/ct'
import { formatBytes, formatPct, isMetric, splitTags } from '../lib/format'
import {
  CHIPS, DEFAULT_SORT, clusterSummary, filterGuests, formatUptimeShort, groupByNode, haStates, keepApartOf,
  keepApartText, nodeCards, osOf, parseChips, pinInfo, sidOf, sortGuests, toggleChip, SORTS,
} from '../lib/guests'
import { STATE_LABEL } from '../lib/health'
import { ctReasonText, reasonText, useIps } from '../lib/ips'
import { hasTag } from '../lib/site'
import { useAsync } from '../lib/useAsync'
import { usePersistentState } from '../lib/usePersistentState'
import HealthBar, { AnimateBars, HealthCell, STATE_TEXT, StatePill } from '../components/HealthBar'
import BulkBar from '../components/BulkActions'
import { GatedButton } from '../components/Gated'
import { Chip } from '../components/NodeGuests'
import OsIcon from '../components/OsIcon'
import Tooltip from '../components/Tooltip'
import { Loading, PageError, Tag, btnNeutral, card, ease, focusRing, input, muted } from '../components/ui'
import TierBadge from '../components/TierBadge'
import { tierOf } from '../lib/tiers'
import AllGuests from '../components/cluster/AllGuests'
import { currentCluster } from '../lib/cluster'
import { useClusters } from '../lib/clusters'

// VMs with full example data (config, status, rrd, snapshots). Every other guest has a summary page.
// A live cluster has full detail for every guest, so the badge is for the example data only.
export const FULL_DATA = new Set(IS_LIVE ? [] : [214, 218, 290])
// Where the live figures come from, in the sentences that name it (empty for a live cluster: it is just live).
const LIVE_SOURCE = IS_LIVE ? '' : '10:00 UTC example data'

const GROUP_KEY = 'pm:guests:group:v1'
const COLS = 11

// Bars grow to their value once per page load (not on every filter change), and never with reduced motion.
let barsPlayed = false
const prefersReducedMotion = () => typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches

// Column-header note: what the bar colours mean (each bar's tooltip gives its reasons).
const STATE_TEXT_OF = (h) => (h ? STATE_TEXT[h.state] : '')

const COLOUR_NOTE = 'Bar length is usage; colour is health from pressure (Normal, Watch, Act; hatched grey = no pressure data). Hover a bar for its reasons.'

function Tile({ label, value, sub, tip, children, testid }) {
  return (
    <Tooltip content={tip}>
      <div tabIndex={0} role="group" aria-label={label} data-testid={testid}
        className={`flex min-w-0 flex-col gap-1 p-4 ${card} ${ease} hover:ring-slate-300 dark:hover:ring-white/20 ${focusRing}`}>
        <span className={`text-xs font-medium uppercase tracking-wide ${muted}`}>{label}</span>
        <span className={`text-3xl font-semibold tracking-tight tabular-nums ${isMetric(value) ? 'font-mono' : ''}`}>{value}</span>
        {children}
        {sub && <span className={`text-xs ${muted}`}>{sub}</span>}
      </div>
    </Tooltip>
  )
}

function SummaryBand({ s, c, liveNote }) {
  const cpuH = { ...c.cpu, hatched: false, text: '' }
  const memH = { ...c.mem, hatched: false, text: '' }
  const why = (x, what) => (x.flagged ? `${STATE_LABEL[x.state]}: ${x.flagged}.` : `Normal: no node needs attention for ${what}.`)
  return (
    <section aria-label="Cluster at a glance" className="grid grid-cols-2 gap-3 sm:grid-cols-4 2xl:grid-cols-7">
      <Tile testid="tile-running" label="Running" value={<span className="flex items-center gap-2"><span aria-hidden="true" className="h-2.5 w-2.5 rounded-full bg-emerald-500 shadow-[0_0_8px_rgb(16_185_129/0.7)]" />{s.running}</span>}
        sub={`of ${s.guests} guests`} tip="Guests (VMs and containers, not templates) whose status is running" />
      <Tile testid="tile-stopped" label="Stopped" value={s.stopped} sub="guests, templates not counted" tip="Guests whose status is not running. Templates are counted separately." />
      <Tile testid="tile-templates" label="Templates" value={s.templates} sub={s.ctTemplates ? 'VM and CT templates' : 'VM templates'} tip={`${s.ctTemplates ? 'VM and container' : 'VM'} templates: stopped by design, used to clone new guests`} />
      <Tile testid="tile-ha" label="HA-managed" value={s.haManaged} sub={`of ${s.guests} guests`} tip="Guests the HA manager runs (service entries in the HA status). It restarts them on another node if theirs fails." />
      <Tile testid="tile-cpu" label="Cluster CPU" value={formatPct(c.cpu.value)} sub={`15-min average of ${c.cpu.cores} cores · ${STATE_LABEL[c.cpu.state]}`}
        tip={`CPU across the nodes: each node's 15-minute average weighted by its cores${liveNote}. Colour: the most serious node CPU state. ${why(c.cpu, 'CPU')}`}>
        <HealthBar health={cpuH} label="Cluster CPU" className="h-1.5 w-full" tip={false} testid="tile-cpu-bar" />
      </Tile>
      <Tile testid="tile-mem" label="Cluster memory" value={formatPct(c.mem.value)} sub={`${formatBytes(c.mem.memInUse)} of ${formatBytes(c.mem.memTotal)} not available · ${STATE_LABEL[c.mem.state]}`}
        tip={`Memory across the nodes that is not available (total minus available, so cache that can be freed does not count)${liveNote}. Colour: the most serious node memory state. ${why(c.mem, 'memory')}`}>
        <HealthBar health={memH} label="Cluster memory" className="h-1.5 w-full" tip={false} testid="tile-mem-bar" />
      </Tile>
      <Tile testid="tile-quorum" label="Quorum" tip="Whether the cluster has quorum (more than half the votes), so it can start guests and change configuration"
        value={<span className={`flex items-center gap-2 text-2xl ${s.quorate ? 'text-emerald-700 dark:text-emerald-300' : 'text-rose-700 dark:text-rose-300'}`}>
          {s.quorate ? <ShieldCheck aria-hidden="true" className="h-6 w-6" /> : <ShieldAlert aria-hidden="true" className="h-6 w-6" />}
          {s.quorate == null ? 'Unknown' : s.quorate ? 'Quorate' : 'No quorum'}</span>}
        sub={`${s.nodesOnline} of ${s.nodesTotal} nodes online`} />
    </section>
  )
}

function NodeStrip({ cards, active, onPick, health }) {
  return (
    <section aria-label="Nodes" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {cards.map((n) => {
        const on = active === n.node
        const h = health.byNode.get(n.node)
        return (
          // A click anywhere on the card filters, on a meter or a marker too (they lie over the button and have tooltips); the
          // button's own click, from the keyboard too, arrives here. The button lies over the name and the meters only: its
          // middle, between the two, stays free however often the last line wraps. Its focus ring is the whole card's;
          // a selected card has that ring already and gets a second one around it.
          <div key={n.node} data-testid={`node-card-${n.node}`} data-active={on || undefined} onClick={() => onPick(on ? '' : n.node)}
            className={`relative flex min-w-0 cursor-pointer flex-col gap-3 p-4 ${card} ${ease} has-[button:focus-visible]:ring-2 has-[button:focus-visible]:ring-cobalt dark:has-[button:focus-visible]:ring-cobalt-soft ${on ? '!ring-2 !ring-cobalt outline-cobalt outline-offset-2 has-[button:focus-visible]:outline has-[button:focus-visible]:outline-2 dark:outline-cobalt-soft bg-cobalt-tint dark:!ring-cobalt-soft dark:bg-cobalt-soft/10' : 'hover:ring-slate-300 dark:hover:ring-white/20'}`}>
            <div className="relative flex flex-col gap-3">
              <Tooltip content={on ? `Showing only guests on ${n.node}. Click to show every node.` : `Show only guests on ${n.node}`}>
                <button type="button" aria-pressed={on} aria-label={`Filter guests to ${n.node}`} className="absolute -inset-x-4 -top-4 bottom-0 focus-visible:outline-none" />
              </Tooltip>
              <div className="pointer-events-none flex items-center justify-between gap-2">
                <span className="flex items-center gap-2 text-base font-semibold">
                  <span aria-hidden="true" className={`h-2 w-2 rounded-full ${n.online ? 'bg-emerald-500 shadow-[0_0_6px_rgb(16_185_129/0.8)]' : 'bg-rose-500'}`} />
                  <span className="font-mono">{n.node}</span>
                </span>
                <span className={`text-xs ${n.online ? 'text-emerald-700 dark:text-emerald-300' : 'text-rose-700 dark:text-rose-300'}`}>{n.online ? 'online' : n.status}</span>
              </div>
              <div className="pointer-events-none grid grid-cols-[3.5rem_minmax(0,1fr)_3.5rem] items-center gap-x-2 gap-y-1.5 text-xs">
                <span className={muted}>CPU</span>
                <span className="pointer-events-auto relative z-10"><HealthBar health={h?.cpu} label={`${n.node} CPU`} className="h-1.5 w-full" testid={`node-cpu-${n.node}`} /></span>
                <span className={`text-right font-mono tabular-nums ${STATE_TEXT_OF(h?.cpu)}`}>{formatPct(h?.cpu.value)}</span>
                <span className={muted}>Memory</span>
                <span className="pointer-events-auto relative z-10"><HealthBar health={h?.mem} label={`${n.node} memory`} className="h-1.5 w-full" testid={`node-mem-${n.node}`} /></span>
                <span className={`text-right font-mono tabular-nums ${STATE_TEXT_OF(h?.mem)}`}>{formatPct(h?.mem.value)}</span>
              </div>
            </div>
            <div className="pointer-events-none flex flex-wrap items-center gap-2 text-xs">
              <span className={`inline-flex items-center gap-1 ${muted}`}><Users aria-hidden="true" className="h-3.5 w-3.5" />{n.guests} guest{n.guests === 1 ? '' : 's'}{n.running !== n.guests ? `, ${n.running} running` : ''}</span>
              {h && ['mem', 'cpu'].filter((k) => h[k].state !== 'normal').map((k) => (
                <span key={k} className="pointer-events-auto relative z-10">
                  <StatePill health={h[k]} label={k === 'mem' ? 'Memory' : 'CPU'} testid={`node-state-${k}-${n.node}`} />
                </span>
              ))}
              {n.markers.map((m) => (
                <Tooltip key={m.kind + m.label} content={m.detail}>
                  <span tabIndex={0} data-testid={`node-marker-${m.kind}`} aria-label={`${m.label}: ${m.detail}`}
                    className={`pointer-events-auto relative z-10 inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 font-medium ring-1 ring-inset ${m.kind === 'gpu' ? 'bg-violet-50 text-violet-800 ring-violet-600/25 dark:bg-violet-500/10 dark:text-violet-300 dark:ring-violet-400/30' : 'bg-blue-50 text-blue-800 ring-blue-600/25 dark:bg-blue-500/10 dark:text-blue-300 dark:ring-blue-400/30'} ${focusRing}`}>
                    {m.kind === 'gpu' ? <Cpu aria-hidden="true" className="h-3 w-3" /> : <HardDrive aria-hidden="true" className="h-3 w-3" />}
                    {m.label}
                  </span>
                </Tooltip>
              ))}
            </div>
          </div>
        )
      })}
    </section>
  )
}

function SortTh({ id, label, sort, onSort, align = 'left', tip, className = '' }) {
  const active = sort.key === id
  const Icon = active ? (sort.dir === 'asc' ? ArrowUp : ArrowDown) : ArrowUpDown
  const next = active && sort.dir === 'asc' ? 'descending' : 'ascending'
  return (
    <th scope="col" aria-sort={active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined} data-col={id}
      className={`whitespace-nowrap px-3 py-2 font-semibold ${align === 'right' ? 'text-right' : 'text-left'} ${className}`}>
      <Tooltip content={`Sort by ${label.toLowerCase()}, ${next}.${tip ? ` ${tip}` : ''}`}>
        <button type="button" onClick={() => onSort(id)} aria-label={`Sort by ${label}`}
          className={`inline-flex items-center gap-1 rounded uppercase tracking-wide ${ease} hover:text-ink dark:hover:text-white ${active ? 'text-ink dark:text-white' : ''} ${focusRing}`}>
          {label}
          <Icon aria-hidden="true" className={`h-3 w-3 ${active ? '' : 'opacity-50'}`} />
        </button>
      </Tooltip>
    </th>
  )
}

function Badge({ icon: Icon, label, tip, tone, testid }) {
  const tones = {
    cobalt: 'text-cobalt dark:text-cobalt-pale',
    violet: 'text-violet-700 dark:text-violet-300',
    amber: 'text-amber-700 dark:text-amber-300',
    blue: 'text-blue-700 dark:text-blue-300',
  }
  return (
    <Tooltip content={tip}>
      <span tabIndex={0} role="img" aria-label={label} data-testid={testid}
        className={`inline-flex h-5 w-5 items-center justify-center rounded ${tones[tone]} hover:bg-slate-100 dark:hover:bg-white/10 ${focusRing}`}>
        <Icon aria-hidden="true" className="h-3.5 w-3.5" />
      </span>
    </Tooltip>
  )
}

function HaCell({ state, tags }) {
  if (!state) {
    // TIER-01: a tier tag on a guest HA does not manage means nothing to tierguard; it is shown, struck through
    const t = tierOf(tags)
    return <span className={`inline-flex items-center gap-1.5 text-xs ${muted}`}>not managed{t.tagged && <span className="line-through" title="tier tag on a guest HA does not manage: no effect">T{t.tier}</span>}</span>
  }
  const ok = state === 'started'
  const Icon = ok ? ShieldCheck : ShieldAlert
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className={`inline-flex items-center gap-1 ${ok ? 'text-emerald-700 dark:text-emerald-300' : 'text-amber-800 dark:text-amber-300'}`}>
        <Icon aria-hidden="true" className="h-3.5 w-3.5" />{state}
      </span>
      <TierBadge t={tierOf(tags)} />
    </span>
  )
}

/** UI-02: the primary address and "+N" with the rest in a tooltip; "—" with the reason when there is none. */
function IpCell({ g, ip, hasList }) {
  if (g.template || g.status !== 'running') return <span className={muted}>—</span>
  // UI-03 review F4: the reason is shown, not only on hover
  // LXC-01: the example data have the containers' addresses and no guest agent's
  const ct = g.type === 'lxc'
  if (!hasList || (!IS_LIVE && !ip)) return <span className={`text-xs ${muted}`} data-testid="ip-none"><span aria-hidden="true">— </span><span className="sr-only">No address: </span>{IS_LIVE || ct ? 'Loading…' : 'No guest-agent data'}</span>
  if (!ip?.primary) {
    // UI-03: the reason is shown, not only on hover
    return <span className={`text-xs ${muted}`} data-testid="ip-none"><span aria-hidden="true">— </span><span className="sr-only">No address: </span>{(ct ? ctReasonText : reasonText)(ip?.reason)}</span>
  }
  return (
    <span className="inline-flex items-center gap-1.5" data-testid="ip-cell">
      <span className="font-mono text-[13px] tabular-nums">{ip.primary}</span>
      {ip.rest.length > 0 && (
        <Tooltip content={<span className="block space-y-0.5">{ip.rest.map((a) => <span key={`${a.iface}${a.address}`} className="block font-mono text-xs">{a.address}{a.prefix != null ? `/${a.prefix}` : ''}{a.iface ? ` · ${a.iface}` : ''}</span>)}</span>}>
          <span tabIndex={0} data-testid="ip-more" aria-label={`${ip.rest.length} more addresses`}
            className={`rounded px-1 text-xs ${muted} ring-1 ring-inset ring-slate-300 dark:ring-white/15 ${focusRing}`}>+{ip.rest.length}</span>
        </Tooltip>
      )}
    </span>
  )
}

function GuestRow({ g, ctx }) {
  const navigate = useNavigate()
  const tags = splitTags(g.tags)
  const critical = hasTag(tags, 'critical')
  const running = g.status === 'running'
  const pin = pinInfo(g, ctx.configs[g.vmid])
  const apart = keepApartOf(g, ctx.rules, ctx.guests)
  const health = ctx.health.get(g.vmid)
  const ha = ctx.ha.get(sidOf(g)) ?? null
  const onClick = (e) => {
    const hit = e.target.closest('a,button,input,label,[tabindex]')
    if ((hit && e.currentTarget.contains(hit)) || window.getSelection()?.toString()) return
    navigate(`/guests/${g.vmid}`)
  }
  const td = 'px-3 py-2 align-middle'
  return (
    <tr data-vmid={g.vmid} data-critical={critical || undefined} onClick={onClick}
      className={`cursor-pointer border-b border-slate-100 last:border-0 ${ease} hover:bg-slate-50 dark:border-white/[0.05] dark:hover:bg-white/[0.04]`}>
      <td className={`${td} w-8 ${critical ? 'shadow-[inset_3px_0_0_0_theme(colors.rose.500)]' : ''}`}>
        <span className="flex items-center justify-center gap-2">
        {ctx.selecting && !g.template && (
          <label className="flex cursor-pointer items-center p-0.5">
            <input type="checkbox" checked={ctx.selected.has(g.vmid)} onChange={() => ctx.toggle(g.vmid)} data-testid="select-guest"
              aria-label={`Select ${g.name}`} className={`h-4 w-4 accent-cobalt dark:accent-cobalt-soft ${focusRing}`} />
          </label>
        )}
        <span className="flex items-center justify-center" data-testid="status-dot" data-status={g.status}>
          <span aria-hidden="true" className={`h-2.5 w-2.5 rounded-full ${running ? 'bg-emerald-500 shadow-[0_0_0_3px_rgb(16_185_129/0.15),0_0_8px_rgb(16_185_129/0.6)]' : 'bg-slate-400 dark:bg-slate-500'}`} />
          <span className="sr-only">{running ? 'Running' : g.status === 'stopped' ? 'Stopped' : g.status}</span>
        </span>
        </span>
      </td>
      <td className={`${td} font-medium`}>
        <span className="flex items-center gap-1.5">
          <Link to={`/guests/${g.vmid}`} className={`rounded text-ink underline-offset-2 hover:text-cobalt hover:underline dark:text-slate-100 dark:hover:text-cobalt-soft ${focusRing}`}>{g.name ?? `${guestWord(g.type)} ${g.vmid}`}</Link>
          {g.type === 'lxc' && <Chip testid="chip-ct">CT</Chip>}
          {FULL_DATA.has(g.vmid) && <Badge icon={Database} tone="cobalt" label="Full detail in prototype data" tip="Full detail in prototype data: config, status, charts and snapshots were captured for this guest" testid="full-detail" />}
          {pin && <Badge icon={pin.kind === 'gpu' ? Cpu : Pin} tone="violet" label={pin.kind === 'gpu' ? 'GPU passthrough' : 'Pinned to its node'} tip={`${pin.kind === 'gpu' ? 'GPU passthrough, pinned to its node' : 'Pinned to its node'}. ${pin.reason}.`.replace('..', '.')} testid="badge-pinned" />}
          {apart.length > 0 && <Badge icon={Split} tone="blue" label={`Keep-apart HA rule ${apart.map((a) => a.rule).join(', ')}`} tip={`${keepApartText(apart)}.`} testid="badge-apart" />}
        </span>
      </td>
      <td className={td}><OsIcon os={osOf(g.tags)} className="h-[18px] w-[18px]" /></td>
      <td className={`${td} text-right font-mono tabular-nums`}>{g.vmid}</td>
      <td className={`${td} font-mono`}>{g.node}</td>
      <td className={`${td} whitespace-nowrap`}><IpCell g={g} ip={ctx.ips?.get(g.vmid)} hasList={!!ctx.ips} /></td>
      <td className={`${td} whitespace-nowrap`}><HaCell state={ha} tags={g.tags} /></td>
      <td className={`${td} whitespace-nowrap font-mono text-[13px] tabular-nums`}>{health?.running ? formatUptimeShort(health.uptime) ?? '—' : <span className={muted}>—</span>}</td>
      <td className={`${td} text-right`}><HealthCell health={health?.cpu} label={`CPU, ${g.name}`} testid="cpu-bar" numberTestid="cpu-num" /></td>
      <td className={`${td} text-right`}><HealthCell health={health?.mem} label={`Memory, ${g.name}`} testid="mem-bar" numberTestid="mem-num" /></td>
      <td className={td}><span className="flex flex-wrap gap-1">{tags.map((t) => <Tag key={t}>{t}</Tag>)}</span></td>
    </tr>
  )
}

function GroupHeader({ title, total, testid, node }) {
  return (
    <tr data-testid={testid} className="bg-slate-50 dark:bg-white/[0.03]">
      <th scope="colgroup" colSpan={COLS} className="border-y border-slate-200 px-3 py-2 text-left text-xs font-normal dark:border-white/[0.08]">
        <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span className="text-sm font-semibold">{title}</span>
          <span className={muted} data-testid="subtotal-guests">{total.count} guest{total.count === 1 ? '' : 's'}{total.running !== total.count ? `, ${total.running} running` : ''}</span>
          <span className={muted} data-testid="subtotal-cpu">CPU {total.cpuUsed.toFixed(2)} of {total.cpuTotal} vCPU</span>
          <span className={muted} data-testid="subtotal-mem">Guest memory {formatBytes(total.memUsed)} of {formatBytes(total.memTotal)}</span>
          {node && (
            <span className={`flex items-center gap-2 ${muted}`} data-testid="subtotal-node-mem">Node memory
              <HealthBar health={node.mem} label={`${title} node memory`} className="h-1.5 w-20" testid={`group-mem-${title}`} />
              <span className={STATE_TEXT_OF(node.mem)}>{formatPct(node.mem.value)} · {STATE_LABEL[node.mem.state]}</span>
            </span>
          )}
        </span>
      </th>
    </tr>
  )
}

export default function Guests() {
  const { data, error, loading } = useOutletContext()
  const [params, setParams] = useSearchParams()
  const [group, setGroup] = usePersistentState(GROUP_KEY, 'flat', (v) => v === 'flat' || v === 'node')
  const [templatesOpen, setTemplatesOpen] = useState(false)
  // Bulk power (ACT-01): a selection mode, so the list stays a plain list for everyone else.
  const [selecting, setSelecting] = useState(false)
  const [selected, setSelected] = useState(() => new Set())
  const [animate] = useState(() => !barsPlayed && !prefersReducedMotion())
  useEffect(() => { barsPlayed = true }, [])
  const groupRefs = useRef({})
  // Configs (pinning, GPU, keep-apart): once per set of guests and nodes, not on every live refresh.
  const guestKey = data ? data.guests.map((g) => `${g.vmid}@${g.node}`).join(',') : ''
  const configs = useAsync(
    () => (data ? Promise.all(data.guests.map((g) => getVm(g.node, g.vmid).then((d) => [g.vmid, d?.config ?? null], () => [g.vmid, null]))).then(Object.fromEntries) : Promise.resolve({})),
    [guestKey],
  )

  const q = params.get('q') ?? ''
  const node = params.get('node') ?? ''
  const chips = parseChips(params.get('f'))
  const sort = { key: SORTS[params.get('sort')] ? params.get('sort') : DEFAULT_SORT.key, dir: params.get('dir') === 'desc' ? 'desc' : 'asc' }

  // UI-02: the guest agent's addresses (live only; the example data have none), refreshed every 60 s.
  // LXC-01: the example data have the containers' addresses.
  const ips = useIps()
  const ctx = useMemo(() => (data ? { ha: haStates(data.haStatus), rules: data.haRules, guests: data.guests, configs: configs.data ?? {}, health: data.health.byGuest, ips } : null), [data, configs.data, ips])
  const summary = useMemo(() => (data ? clusterSummary(data) : null), [data])
  const cards = useMemo(() => (data ? nodeCards({ nodes: data.nodes, guests: data.guests, resources: data.resources, configs: configs.data ?? {} }) : []), [data, configs.data])

  // CLU-01: "This cluster" or "All clusters" (?scope=all), shown when there is more than one cluster.
  const { list: clusterList } = useClusters()
  const allMode = params.get('scope') === 'all'
  const scopeSwitch = clusterList.length > 1 && (
    <div role="radiogroup" aria-label="Which clusters" className="inline-flex rounded-lg bg-slate-100 p-0.5 ring-1 ring-inset ring-slate-200 dark:bg-well dark:ring-white/10" data-testid="guests-scope">
      {[['', 'This cluster', 'guests-scope-this'], ['all', 'All clusters', 'guests-scope-all']].map(([v, label, tid]) => {
        const on = (v === 'all') === allMode
        return (
          <button key={tid} type="button" role="radio" aria-checked={on} data-testid={tid}
            onClick={() => { const n = new URLSearchParams(params); if (v) n.set('scope', v); else n.delete('scope'); setParams(n, { replace: true }) }}
            className={`rounded-md px-2.5 py-1 text-xs font-medium ${ease} ${focusRing} ${on ? 'bg-cobalt text-white shadow-sm' : 'text-slate-600 dark:text-slate-400'}`}>{label}</button>
        )
      })}
    </div>
  )
  if (allMode && clusterList.length > 1) {
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight">Guests</h1>
            <p className={`text-sm ${muted}`}>All clusters · {clusterList.length} clusters</p>
          </div>
          {scopeSwitch}
        </div>
        <AllGuests cid={currentCluster()} fleet={data} q={q} onQuery={(v) => { const n = new URLSearchParams(params); if (v) n.set('q', v); else n.delete('q'); setParams(n, { replace: true }) }} />
      </div>
    )
  }

  if (error) return <PageError error={error} />
  if (loading || !data) return <Loading />

  const update = (patch) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(patch)) (v ? next.set(k, v) : next.delete(k))
    setParams(next, { replace: true })
  }
  const onSort = (key) => {
    const dir = sort.key === key && sort.dir === 'asc' ? 'desc' : 'asc'
    update(key === DEFAULT_SORT.key && dir === DEFAULT_SORT.dir ? { sort: '', dir: '' } : { sort: key, dir: dir === 'asc' ? '' : 'desc' })
  }
  const clearFilters = () => update({ q: '', node: '', f: '' })
  const anyFilter = !!(q || node || chips.length)
  const anyOtherFilter = !!(q || node || chips.some((c) => c !== 'attention'))
  // How many running guests the other filters leave: if none, the generic empty state applies, not the calm one.
  const withoutAttention = chips.includes('attention')
    ? filterGuests(data.guests, { q, node, chips: chips.filter((c) => c !== 'attention') }, ctx).filter((g) => !g.template).length : 0

  const matched = sortGuests(filterGuests(data.guests, { q, node, chips }, ctx), sort.key, sort.dir, ctx)
  const rows = matched.filter((g) => !g.template)
  const templates = matched.filter((g) => g.template)
  const groups = group === 'node' ? groupByNode(rows, data.nodes.map((n) => n.node)) : null

  const thProps = { sort, onSort }
  const toggle = (vmid) => setSelected((s) => { const n = new Set(s); if (n.has(vmid)) n.delete(vmid); else n.add(vmid); return n })
  const rowCtx = { ...ctx, selecting, selected, toggle }
  const selectedGuests = data.guests.filter((g) => selected.has(g.vmid))
  return (
    <AnimateBars.Provider value={animate}>
      <div className="space-y-6">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight">Guests</h1>
            <p className={`text-sm ${muted}`}>Cluster {data.cluster} · {data.guests.length} guests on {data.nodes.length} nodes</p>
          </div>
          {scopeSwitch}
        </div>

        <SummaryBand s={summary} c={data.health.cluster} liveNote={data.liveAt && LIVE_SOURCE ? `, from the ${LIVE_SOURCE}` : ''} />
        <NodeStrip cards={cards} active={node} onPick={(n) => update({ node: n })} health={data.health} />

        <section aria-labelledby="list-h" className="space-y-3">
          <h2 id="list-h" className="sr-only">Guest list</h2>
          <div className="flex flex-wrap items-center gap-2">
            <label className="sr-only" htmlFor="guest-q">Filter guests</label>
            <Tooltip content={IS_LIVE ? "Filter by name, VMID, tag or IP address" : "Filter by name, VMID or tag"}>
              <input id="guest-q" type="search" value={q} onChange={(e) => update({ q: e.target.value })} placeholder={IS_LIVE ? "Filter by name, ID, tag or IP" : "Filter by name, ID or tag"} className={`w-56 ${input}`} />
            </Tooltip>
            <label className="sr-only" htmlFor="guest-node">Node</label>
            <Tooltip content="Show guests on one node (the node cards above do the same)">
              <select id="guest-node" value={node} onChange={(e) => update({ node: e.target.value })} className={input}>
                <option value="">All nodes</option>
                {data.nodes.map((n) => <option key={n.node} value={n.node}>{n.node}</option>)}
              </select>
            </Tooltip>
            <div role="group" aria-label="Quick filters" className="flex flex-wrap items-center gap-1.5">
              {CHIPS.map((c) => {
                const on = chips.includes(c.id)
                return (
                  <Tooltip key={c.id} content={`${c.tip}${on ? ' (on; click to turn off)' : ''}`}>
                    <button type="button" aria-pressed={on} data-chip={c.id} onClick={() => update({ f: toggleChip(chips, c.id).join(',') })}
                      className={`rounded-full px-3 py-1 text-xs font-medium ring-1 ring-inset ${ease} ${focusRing} ${on
                        ? 'bg-cobalt text-white ring-cobalt'
                        : 'bg-white text-slate-700 ring-slate-300 hover:bg-slate-50 dark:bg-white/5 dark:text-slate-300 dark:ring-white/15 dark:hover:bg-white/10'}`}>
                      {c.label}
                    </button>
                  </Tooltip>
                )
              })}
            </div>
            <div className="ml-auto flex flex-wrap items-center gap-3">
              {!selecting && (
                <GatedButton className={btnNeutral} label="Select guests" tip="Select several guests to start, shut down or reboot them together." testid="select-mode" onClick={() => setSelecting(true)}>
                  <CheckSquare aria-hidden="true" className="h-4 w-4" />Select
                </GatedButton>
              )}
              <span className={`text-sm ${muted}`} role="status" data-testid="guest-count">Showing {matched.length} of {data.guests.length}</span>
              <div role="radiogroup" aria-label="Layout" className="inline-flex rounded-lg bg-slate-100 p-0.5 ring-1 ring-inset ring-slate-200 dark:bg-well dark:ring-white/10">
                {[{ id: 'flat', label: 'Flat', icon: LayoutList, tip: 'One flat list' }, { id: 'node', label: 'By node', icon: Rows3, tip: 'Group by node, with subtotals per node' }].map((o) => (
                  <Tooltip key={o.id} content={`${o.tip}${group === o.id ? ' (current)' : ''}`}>
                    <button type="button" role="radio" aria-checked={group === o.id} data-group={o.id} onClick={() => setGroup(o.id)}
                      onKeyDown={(e) => { if (['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key)) { e.preventDefault(); const to = o.id === 'flat' ? 'node' : 'flat'; setGroup(to); groupRefs.current[to]?.focus() } }}
                      ref={(el) => { groupRefs.current[o.id] = el }} tabIndex={group === o.id ? 0 : -1}
                      className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium ${ease} ${focusRing} ${group === o.id ? 'bg-cobalt text-white shadow-sm' : 'text-slate-600 hover:text-ink dark:text-slate-400 dark:hover:text-slate-100'}`}>
                      <o.icon aria-hidden="true" className="h-3.5 w-3.5" />{o.label}
                    </button>
                  </Tooltip>
                ))}
              </div>
            </div>
          </div>

          {selecting && (
            <BulkBar selected={selectedGuests} shown={rows.length}
              onSelectAll={() => setSelected(new Set(rows.map((g) => g.vmid)))}
              onClear={(keep) => { if (keep) setSelected(new Set(keep)); else { setSelected(new Set()); setSelecting(false) } }} />
          )}

          {matched.length === 0 && chips.includes('attention') && withoutAttention > 0 ? (
            <div data-testid="guests-calm" role="status" className={`flex flex-col items-center gap-3 px-6 py-12 text-center ${card}`}>
              <span aria-hidden="true" className="flex h-12 w-12 items-center justify-center rounded-full bg-emerald-50 text-emerald-700 ring-1 ring-emerald-600/20 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/30">
                <Smile className="h-6 w-6" />
              </span>
              <p className="text-lg font-semibold">Nothing needs attention</p>
              <p className={`max-w-xl text-sm ${muted}`}>
                {anyOtherFilter ? `All ${withoutAttention} guests these filters show are` : `All ${summary.running} running guests are`} Normal for CPU and memory{data.liveAt && LIVE_SOURCE ? ` in the ${LIVE_SOURCE}` : ''}:
                nothing is waiting for memory or CPU, however full some of them look.
              </p>
              <Tooltip content="Turn off the Needs attention filter and show every guest again">
                <button type="button" onClick={() => update({ f: chips.filter((c) => c !== 'attention').join(',') })} className={btnNeutral}>Show all guests</button>
              </Tooltip>
            </div>
          ) : matched.length === 0 ? (
            <div data-testid="guests-empty" className={`flex flex-col items-center gap-3 px-6 py-12 text-center ${card}`}>
              <SearchX aria-hidden="true" className={`h-8 w-8 ${muted}`} />
              <p className="font-medium">No guests match these filters.</p>
              <p className={`text-sm ${muted}`}>{data.guests.length} guests are hidden by the text, node or quick filters.</p>
              {anyFilter && (
                <Tooltip content="Clear the text, node and quick filters (sorting stays)">
                  <button type="button" onClick={clearFilters} className={btnNeutral}><X aria-hidden="true" className="h-4 w-4" />Clear filters</button>
                </Tooltip>
              )}
            </div>
          ) : (
            <div data-scroll-region="x" role="region" aria-label="Guests" tabIndex={0} className={`relative overflow-x-auto ${card} ${focusRing}`}>
              <table className="w-full min-w-[1080px] text-sm" data-testid="guest-table" data-layout={group}>
                <caption className="sr-only">Guests{node ? ` on ${node}` : ''}{group === 'node' ? ', grouped by node' : ''}. Select a name to open the guest.</caption>
                <thead className={`text-xs ${muted}`}>
                  <tr className="border-b border-slate-200 dark:border-white/[0.08]">
                    <SortTh id="status" label="Status" {...thProps} className="w-8" />
                    <SortTh id="name" label="Name" {...thProps} />
                    <SortTh id="os" label="OS" {...thProps} tip="OS is read from the guest's tags." />
                    <SortTh id="vmid" label="VMID" align="right" {...thProps} />
                    <SortTh id="node" label="Node" {...thProps} />
                    <SortTh id="ip" label="IP" {...thProps} tip="The guest's main address, refreshed every minute: a VM's from its guest agent, a container's from Proxmox. +N: the other addresses, in the tooltip." />
                    <SortTh id="ha" label="HA" {...thProps} />
                    <SortTh id="uptime" label="Uptime" {...thProps} />
                    <SortTh id="cpu" label="CPU" align="right" {...thProps} tip={`The bar is the 15-minute average. ${COLOUR_NOTE}`} />
                    <SortTh id="mem" label="Memory" align="right" {...thProps} tip={COLOUR_NOTE} />
                    <SortTh id="tags" label="Tags" {...thProps} className="w-[28%]" />
                  </tr>
                </thead>
                {groups
                  ? groups.map((gr) => (
                    <tbody key={gr.node} data-group={gr.node}>
                      <GroupHeader title={gr.node} total={gr.total} testid={`group-${gr.node}`} node={data.health.byNode.get(gr.node)} />
                      {gr.rows.map((g) => <GuestRow key={g.id} g={g} ctx={rowCtx} />)}
                    </tbody>
                  ))
                  : <tbody data-group="all">{rows.map((g) => <GuestRow key={g.id} g={g} ctx={rowCtx} />)}</tbody>}
                {templates.length > 0 && (
                  <tbody data-group="templates" id="templates-rows">
                    <tr className="bg-slate-50 dark:bg-white/[0.03]">
                      <th scope="colgroup" colSpan={COLS} className="border-t border-slate-200 px-3 py-1.5 text-left dark:border-white/[0.08]">
                        <Tooltip content={templatesOpen ? 'Hide the templates' : `Show the ${templates.length} template${templates.length === 1 ? '' : 's'}`}>
                          <button type="button" aria-expanded={templatesOpen} onClick={() => setTemplatesOpen((o) => !o)} data-testid="templates-toggle"
                            className={`inline-flex items-center gap-1.5 rounded px-1 py-0.5 text-sm font-semibold ${ease} ${focusRing}`}>
                            <ChevronRight aria-hidden="true" className={`h-4 w-4 transition-transform duration-150 motion-reduce:transition-none ${templatesOpen ? 'rotate-90' : ''}`} />
                            <FileStack aria-hidden="true" className={`h-4 w-4 ${muted}`} />
                            Templates ({templates.length})
                          </button>
                        </Tooltip>
                      </th>
                    </tr>
                    {templatesOpen && templates.map((g) => <GuestRow key={g.id} g={g} ctx={rowCtx} />)}
                  </tbody>
                )}
              </table>
            </div>
          )}
        </section>
      </div>
    </AnimateBars.Provider>
  )
}
