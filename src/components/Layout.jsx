// SPDX-License-Identifier: AGPL-3.0-or-later
import { LogOut, Moon, Search, Sun, SunMoon, UserRound } from 'lucide-react'
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { NavLink, Outlet } from '../lib/router'
import { NavLink as PlainNavLink } from 'react-router-dom'
import { IS_LIVE } from '../data'
import { BUILD } from '../lib/build'
import { useOtherClusters } from '../lib/clusterSearch'
import { adminNeed, roleOn, sameRole, useClusters } from '../lib/clusters'
import { useFleet } from '../lib/fleet'
import { useIps } from '../lib/ips'
import { useTaskState } from '../lib/taskStore'
import { reloadMe, roleLabel, signOutHref, useMe, writeGate } from '../lib/session'
import { getSite } from '../lib/site'
import { useThemeChoice } from '../lib/theme'
import { formatTimestamp } from '../lib/time'
import CommandPalette, { buildIndex } from './CommandPalette'
import Logo from './Logo'
import LiveLabel from './LiveLabel'
import { AlertIndicator } from './Alerts'
import NewMenu from './prov/NewMenu'
import { SigninBar, SigninQuestion } from './PveSignin'
import TaskTray from './TaskTray'
import Toasts from './Toasts'
import Tooltip from './Tooltip'
import { ease, focusRing, muted } from './ui'
import ClusterSwitcher from './cluster/ClusterSwitcher'
import GradeChip from './cluster/Grade'
import RoleTag from './cluster/RoleTag'

const THEMES = [
  { id: 'dark', label: 'Dark', icon: Moon },
  { id: 'light', label: 'Light', icon: Sun },
  { id: 'system', label: 'System', icon: SunMoon },
]

/** Dark / Light / System as a radio group: one tab stop, arrow keys move and choose, the choice shows. */
function ThemeSwitch() {
  const [choice, setChoice] = useThemeChoice()
  const refs = useRef({})
  const onKey = (e) => {
    const i = THEMES.findIndex((t) => t.id === choice)
    const d = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0
    const to = e.key === 'Home' ? 0 : e.key === 'End' ? THEMES.length - 1 : d ? (i + d + THEMES.length) % THEMES.length : null
    if (to == null) return
    e.preventDefault()
    setChoice(THEMES[to].id)
    refs.current[THEMES[to].id]?.focus()
  }
  return (
    <div role="radiogroup" aria-label="Theme" data-testid="theme-switch" onKeyDown={onKey}
      className="inline-flex items-center rounded-lg bg-slate-100 p-0.5 ring-1 ring-inset ring-slate-200 dark:bg-well dark:ring-white/10">
      {THEMES.map((t) => {
        const on = choice === t.id
        const Icon = t.icon
        return (
          <Tooltip key={t.id} content={`Theme: ${t.label}${t.id === 'system' ? ' (follow the operating system)' : ''}${on ? '. Current.' : ''}`}>
            <button ref={(el) => { refs.current[t.id] = el }} type="button" role="radio" aria-checked={on} tabIndex={on ? 0 : -1}
              data-theme-choice={t.id} onClick={() => setChoice(t.id)}
              className={`inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-xs font-medium ${ease} ${focusRing} ${on ? 'bg-cobalt text-white shadow-sm' : 'text-slate-600 hover:text-ink dark:text-slate-400 dark:hover:text-slate-100'}`}>
              <Icon aria-hidden="true" className="h-3.5 w-3.5" />
              <span>{t.label}</span>
            </button>
          </Tooltip>
        )
      })}
    </div>
  )
}

const navCls = ({ isActive }) =>
  `rounded-lg px-2 py-1.5 text-sm font-medium ${ease} ${focusRing} ${isActive ? 'bg-cobalt text-white' : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-white/5 dark:hover:text-white'}`

/** Who is signed in, and their role (ACT-01). Viewers see why the change controls are disabled. Sign out (OPS-01) is a
 * plain link, a top-level navigation to oauth2-proxy's /oauth2/sign_out: it clears the session cookie and redirects to
 * /, which signs in again. OIDC-01: when the sign-in provider has a sign-out address, the API gives the address that ends
 * its session too. */
function WhoAmI({ cid }) {
  const { me } = useMe()
  const { list } = useClusters()
  const role = roleLabel(me)
  if (!role) return null
  const gate = writeGate(me)
  // On the Clusters page there is no one role to say when it is not the same on every cluster: each card has its own.
  const each = cid === null && !sameRole(list)
  const tip = each ? me.user : !me.roles.length ? `${me.user}: signed in, without a role` : gate.allowed ? `${me.user}: may change things (${adminNeed()})` : `${me.user}: can look, not change. ${gate.reason}.`
  // FW-01: when the bar breaks into rows, this counts with its smallest width (w-0 with min-w), so a long name never makes a row of
  // its own. Then it grows into the room that is left, up to its content (max-w-max), and the name is cut where that ends.
  return (
    <Tooltip content={tip}>
      <span tabIndex={0} data-testid="whoami" data-role={each ? undefined : role.toLowerCase()}
        className={`inline-flex w-0 min-w-[8.5rem] max-w-max grow items-center gap-1.5 rounded-lg px-2 py-1 text-sm ${focusRing}`}>
        <UserRound aria-hidden="true" className="h-4 w-4 shrink-0" />
        <span title={me.name || me.user} data-testid="whoami-name" className="min-w-0 max-w-[12rem] truncate font-medium">{me.name || me.user}</span>
        {!each && <RoleTag role={role} />}
      </span>
    </Tooltip>
  )
}

/** OIDC-01: signed in, but nobody here: say why, instead of only "Needs overvisor-users" on every card. */
function NoRole() {
  const { me } = useMe()
  if (!me?.no_role || me.roles.length) return null
  return (
    <div role="alert" data-testid="no-role" className="mx-auto mt-4 w-full max-w-[1920px] px-4 sm:px-6">
      <p className="rounded-xl bg-amber-50 p-4 text-sm text-amber-950 ring-1 ring-amber-300 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30">
        You are signed in as <strong>{me.user}</strong>, but you cannot see anything here. {me.no_role} Ask the person who runs this console.
      </p>
    </div>
  )
}

function SignOut() {
  const { me } = useMe()
  if (!roleLabel(me)) return null
  return (
    <a href={signOutHref(me)} data-testid="sign-out"
      className={`inline-flex items-center gap-1.5 rounded-lg px-2 py-1 text-sm text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-white/5 dark:hover:text-white ${ease} ${focusRing}`}>
      <LogOut aria-hidden="true" className="h-4 w-4" />Sign out
    </a>
  )
}

/**
 * CLU-01: `cid` is the cluster being looked at (the scope keys this layout by it, so switching cluster remounts it);
 * null on the Clusters page, which belongs to no cluster: no cluster nav, tray, alerts or New menu there.
 * `children`: a page in place of the route's.
 * @param {{ cid: string|null, children?: any }} props
 */
export default function Layout({ cid = null, children = null }) {
  const scoped = cid !== null
  const fleet = useFleet(scoped)
  const clusters = useClusters()
  const here = clusters.list.find((c) => c.id === cid) ?? null
  const many = clusters.list.length > 1
  // The list is read more often than who is signed in: when it says another role, that is asked again at once.
  const { me } = useMe()
  const role = roleLabel(me)
  useEffect(() => { if (role && roleOn(here) && role !== roleOn(here)) reloadMe() }, [here]) // eslint-disable-line react-hooks/exhaustive-deps
  const [searchOpen, setSearchOpen] = useState(false)
  const tasks = useTaskState()
  const ips = useIps(IS_LIVE && scoped)  // UI-02: the palette finds a VM by its IP address
  // CLU-01: the search covers every cluster; each result says which cluster it is in (when there is more than one).
  const others = useOtherClusters(searchOpen, cid)
  const index = useMemo(() => {
    const mine = scoped && fleet.data ? buildIndex({ ...fleet.data, tasks: Object.values(tasks.byUpid), ips }, { cid, name: here?.name ?? cid, show: many }) : []
    const rest = others.byCluster.flatMap((c) => buildIndex({ guests: c.guests, nodes: c.nodes, storageConfig: [] }, { cid: c.cid, name: c.name, show: true, others: true }))
    return [...mine, ...rest]
  }, [scoped, fleet.data, tasks, ips, cid, here?.name, many, others.byCluster])
  const headerRef = useRef(null)
  // UI-02: the VM page's header sticks right under this one; --app-header-h is this header's height.
  useEffect(() => {
    const el = headerRef.current
    if (!el || typeof ResizeObserver === 'undefined') return undefined
    const ro = new ResizeObserver(() => document.documentElement.style.setProperty('--app-header-h', `${el.offsetHeight}px`))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  // before the page is painted: whoever sees the page can use the key at once
  useLayoutEffect(() => {
    const onKey = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setSearchOpen(true)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  return (
    <div className="relative isolate flex min-h-screen flex-col">
      {/* A soft glow behind the header (decoration only; clipped so it can never widen the page). */}
      <div aria-hidden="true" className="pointer-events-none absolute inset-x-0 top-0 -z-10 h-72 overflow-hidden">
        <div className="absolute inset-0 bg-gradient-to-b from-cobalt-tint to-transparent dark:from-cobalt/[0.12]" />
        <div className="absolute left-1/2 top-[-10rem] h-80 w-[60rem] max-w-full -translate-x-1/2 rounded-full bg-cobalt-soft/10 blur-3xl dark:bg-cobalt/10" />
      </div>
      <a href="#main" className={`sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded-lg focus:bg-white focus:px-3 focus:py-2 dark:focus:bg-surface ${focusRing}`}>Skip to content</a>
      <header ref={headerRef} className="sticky top-0 z-40 border-b border-slate-200/80 bg-white/80 backdrop-blur-md dark:border-white/[0.08] dark:bg-surface/90">
        <div className="mx-auto flex max-w-[1920px] flex-wrap items-center gap-x-3 gap-y-2 px-4 py-2 sm:px-6">
          <div className="flex items-center gap-2">
            <PlainNavLink to="/" end className={`flex items-center gap-2 rounded-lg font-semibold ${focusRing}`}>
              <Logo name={getSite().name} />
            </PlainNavLink>
            {/* CLU-01: the cluster switcher right after the product name, and (N1-01) the cluster's balance state. */}
            <ClusterSwitcher cid={cid} />
            {scoped && here?.summary?.balance && <GradeChip balance={here.summary.balance} to={`/c/${cid}#balance`} compact testid="topbar-grade" />}
          </div>
          {scoped && (
            <nav aria-label="Main" className="-mx-1 flex min-w-0 max-w-full flex-wrap items-center gap-1 overflow-x-auto px-1 sm:flex-nowrap" data-cluster={cid}>
              <PlainNavLink to={`/c/${cid}`} end className={navCls}>Cluster</PlainNavLink>
              <NavLink to="/guests" className={navCls}>Guests</NavLink>
              <NavLink to="/storage" className={navCls}>Storage</NavLink>
              {/* FW-01: -mx-1 gives up the gap on both sides: with eight items the bar is one row at 1920 px only by this */}
              <NavLink to="/network" className={(s) => `-mx-1 ${navCls(s)}`}>Network</NavLink>
              <NavLink to="/backups" className={navCls}>Backups</NavLink>
              <NavLink to="/nodes" className={navCls}>Nodes</NavLink>
              <NavLink to="/ha" className={navCls}>HA</NavLink>
              <NavLink to="/activity" className={navCls}>Activity</NavLink>
            </nav>
          )}
          <div className="flex grow flex-wrap items-center justify-end gap-1.5">
            {IS_LIVE && scoped && <LiveLabel />}
            {scoped && <AlertIndicator guests={fleet.data?.guests} />}
            {scoped && <NewMenu />}
            {/* BKP-01: the shortcut is in the tooltip: with seven tabs the bar has no room for it in one row at 1920 px */}
            <Tooltip content="Search (Ctrl K)">
            <button type="button" onClick={() => setSearchOpen(true)} aria-keyshortcuts="Control+K" data-testid="open-search"
              className={`flex items-center gap-2 rounded-lg bg-white/60 px-3 py-1.5 text-sm text-slate-600 ring-1 ring-inset ring-slate-300 hover:bg-white dark:bg-white/5 dark:text-slate-300 dark:ring-white/10 dark:hover:bg-white/10 ${ease} ${focusRing}`}>
              <Search aria-hidden="true" className="h-4 w-4" />
              <span>Search</span>
            </button>
            </Tooltip>
            {scoped && <TaskTray guests={fleet.data?.guests} />}
            <WhoAmI cid={cid} />
            <SignOut />
            <ThemeSwitch />
          </div>
        </div>
      </header>
      {IS_LIVE && scoped && <SigninBar cid={cid} name={here?.name ?? cid} />}
      <NoRole />
      <main id="main" data-testid="main" className="mx-auto w-full min-w-0 max-w-[1920px] flex-1 px-4 py-6 sm:px-6">
        {children ?? <Outlet context={fleet} />}
      </main>
      <footer className={`mx-auto w-full max-w-[1920px] px-4 pb-6 pt-2 text-xs sm:px-6 ${muted}`}>
        <div className="flex flex-wrap gap-x-4 gap-y-1">
          <span data-testid="build-version" title={`Commit ${BUILD.sha}`}>{getSite().name} {BUILD.version}</span>
          {/* AGPL-3.0 section 13: the source of the version that is running, for everyone who uses it (site.json source_url) */}
          {getSite().source_url && <a data-testid="source-link" href={getSite().source_url} target="_blank" rel="noreferrer" className={`rounded underline underline-offset-2 ${focusRing}`}>Source code (AGPL-3.0-or-later)</a>}
          {!scoped ? (
            <span data-testid="data-sources">Data: {clusters.list.length} cluster{clusters.list.length === 1 ? '' : 's'} through overvisor-api{IS_LIVE ? '' : ' (example data)'}</span>
          ) : IS_LIVE ? (
            <span data-testid="data-sources">Data: live from cluster {here?.name ?? cid}{fleet.data?.cluster && fleet.data.cluster !== (here?.name ?? cid) ? ` (Proxmox: ${fleet.data.cluster})` : ''} through overvisor-api
              {fleet.data?.meta?.pve_version ? ` (Proxmox VE ${fleet.data.meta.pve_version})` : ''}</span>
          ) : (
            <span data-testid="data-sources">Data: Example data of cluster {here?.name ?? cid}
              {fleet.data?.asOf ? `; config, HA and storage as of ${formatTimestamp(fleet.data.asOf)}` : ''}
              {fleet.data?.liveAt ? `; live metrics (CPU, memory, pressure, uptime) as of ${formatTimestamp(fleet.data.liveAt)}` : ''}</span>
          )}
        </div>
      </footer>
      <CommandPalette open={searchOpen} onClose={() => setSearchOpen(false)} index={index} />
      <Toasts />
      <SigninQuestion />
    </div>
  )
}
