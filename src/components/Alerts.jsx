// SPDX-License-Identifier: AGPL-3.0-or-later
// Alerts from the deployment's Alertmanager (OPS-01 §7): GET /api/v1/alerts. The API drops Watchdog, flags vulnerability alerts
// (`vuln`, never matched to a guest) and matches the rest by their `instance` host to a guest or node; no match is a
// cluster-level alert. Badges show host alerts only; the header lists them all, with the vulnerability alerts as a count
// that opens their list. One shared poll every 30 s for every badge on the page; nothing in the fixture build. When the
// API's OVERVISOR_ALERTS_URL is empty the indicator says "Alerts not configured" and nothing else shows.
import { BellOff, BellRing, ChevronDown, ChevronRight, ShieldAlert } from 'lucide-react'
import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { IS_LIVE, ops } from '../data'
import { currentCluster, isLost, onClusterChange } from '../lib/cluster'
import { guestWord } from '../lib/ct'
import { formatTimestamp } from '../lib/time'
import Tooltip from './Tooltip'
import { ALERTS_HIDDEN } from '../lib/session'
import { ease, focusRing, muted } from './ui'

export const ALERTS_MS = 30_000
let state = { alerts: [], configured: null, error: null, at: null }
const subs = new Set()
let timer = null

async function pull() {
  const cid = currentCluster()
  const left = () => currentCluster() !== cid || isLost(cid) // an answer for a cluster that is no longer looked at
  try {
    const r = await ops.alerts()
    if (left()) return
    state = { alerts: r.data ?? [], configured: r.configured !== false, error: r.error ?? null, at: Date.now(), hidden: r.hidden === true }
  } catch (e) {
    if (left()) return
    state = { ...state, error: String(e?.message ?? e), at: Date.now() }
  }
  subs.forEach((f) => f())
}

// CLU-01: the alerts are the cluster's being looked at (the API keeps a cluster's own hosts and guests).
onClusterChange(() => {
  state = { alerts: [], configured: null, error: null, at: null }
  subs.forEach((f) => f())
  if (timer) pull()
})

function subscribe(fn) {
  subs.add(fn)
  if (!timer && IS_LIVE) {
    pull()
    timer = setInterval(() => { if (typeof document === 'undefined' || !document.hidden) pull() }, ALERTS_MS)
  }
  return () => {
    subs.delete(fn)
    if (!subs.size && timer) { clearInterval(timer); timer = null }
  }
}

export function useAlerts() {
  return useSyncExternalStore(subscribe, () => state)
}

/** Alerts for one guest (by VMID) or one node. */
export const alertsFor = (alerts, { vmid = null, node = null }) => alerts.filter((a) => !a.vuln && a.target
  && (vmid != null ? a.target.kind === 'guest' && a.target.vmid === vmid : a.target.kind === 'node' && a.target.node === node))

const TONE = {
  critical: 'bg-rose-50 text-rose-800 ring-rose-600/30 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30',
  warning: 'bg-amber-50 text-amber-900 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30',
  info: 'bg-cobalt-tint text-cobalt-deep ring-cobalt/30 dark:bg-cobalt-soft/10 dark:text-cobalt-pale dark:ring-cobalt-soft/30',
}
const toneOf = (alerts) => (alerts.some((a) => a.severity === 'critical') ? 'critical' : alerts.some((a) => a.severity === 'warning') ? 'warning' : 'info')

function AlertList({ alerts }) {
  return (
    <ul className="space-y-1 text-left">
      {alerts.map((a, i) => (
        <li key={`${a.name}-${i}`}>
          <span className="font-semibold">{a.name}</span> <span className="opacity-80">({a.severity})</span>
          {a.summary && <span className="block">{a.summary}</span>}
          {a.since && <span className="block text-xs opacity-80">since {formatTimestamp(Date.parse(a.since) / 1000)}</span>}
        </li>
      ))}
    </ul>
  )
}

/** A small badge next to a guest's or node's name: how many alerts fire for it; the tooltip lists them. */
export function AlertBadge({ vmid = null, node = null }) {
  const { alerts } = useAlerts()
  const mine = alertsFor(alerts, { vmid, node })
  if (!mine.length) return null
  const tone = toneOf(mine)
  return (
    <Tooltip content={<AlertList alerts={mine} />}>
      <span tabIndex={0} data-testid="alert-badge" data-severity={tone} aria-label={`${mine.length} alert${mine.length > 1 ? 's' : ''}: ${mine.map((a) => a.name).join(', ')}`}
        className={`inline-flex items-center gap-1 rounded-full px-1.5 py-0.5 text-xs font-semibold ring-1 ring-inset ${TONE[tone]} ${focusRing}`}>
        <BellRing aria-hidden="true" className="h-3 w-3" />{mine.length}
      </span>
    </Tooltip>
  )
}

/** The guest an alert is about. The API does not say its kind: the guest list does. */
export function guestText(target, guests) {
  const word = guestWord(guests?.find((g) => g.vmid === target.vmid)?.type)
  return `${target.name ?? `${word} ${target.vmid}`} (${word} ${target.vmid}, ${target.node})`
}

/** Header: how many alerts fire across the cluster; the panel lists them all, with what each is about. */
export function AlertIndicator({ guests = [] }) {
  const { alerts, configured, error, at, hidden } = useAlerts()
  const [open, setOpen] = useState(false)
  const [showVulns, setShowVulns] = useState(false)
  const panel = useRef(null)
  const button = useRef(null)
  useEffect(() => {
    if (!open) return undefined
    const onKey = (e) => { if (e.key === 'Escape') { setOpen(false); button.current?.focus() } }
    const onDown = (e) => { if (panel.current && !panel.current.contains(e.target) && !button.current?.contains(e.target)) setOpen(false) }
    window.addEventListener('keydown', onKey)
    window.addEventListener('mousedown', onDown)
    return () => { window.removeEventListener('keydown', onKey); window.removeEventListener('mousedown', onDown) }
  }, [open])
  if (!IS_LIVE || configured === null) return null
  const host = alerts.filter((a) => !a.vuln)
  const vulns = alerts.filter((a) => a.vuln)
  const n = host.length
  const v = vulns.length
  const tone = n ? toneOf(host) : null
  const vulnText = `${v} vulnerability alert${v === 1 ? '' : 's'}`
  const label = !configured ? 'Alerts not configured' : error ? `Alerts unavailable (${error})`
    : `${n} alert${n === 1 ? '' : 's'} firing${v ? `, ${vulnText}` : ''}${hidden ? ', not all shown' : ''}`
  return (
    <div className="relative">
      <Tooltip content={!configured ? 'Alerts are not configured: no Alertmanager URL is set on the API' : label}>
        <button ref={button} type="button" data-testid="alert-indicator" data-count={n} data-vulns={v} aria-expanded={open} aria-label={label}
          onClick={() => { setOpen((o) => !o); setShowVulns(false) }}
          className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-sm ring-1 ring-inset ${ease} ${focusRing} ${tone ? TONE[tone] : 'bg-white/60 ring-slate-300 dark:bg-white/5 dark:ring-white/10'}`}>
          {configured && !error ? <BellRing aria-hidden="true" className="h-4 w-4" /> : <BellOff aria-hidden="true" className="h-4 w-4" />}
          <span className="tabular-nums">{configured ? (error ? '?' : n) : 'Off'}</span>
          {configured && !error && v > 0 && <span className="inline-flex items-center gap-0.5 text-xs tabular-nums opacity-80"><ShieldAlert aria-hidden="true" className="h-3.5 w-3.5" />{v}</span>}
        </button>
      </Tooltip>
      {open && (
        <section ref={panel} role="region" aria-label="Alerts" data-testid="alert-panel"
          className="absolute right-0 top-full z-50 mt-2 w-[min(28rem,calc(100vw-2rem))] rounded-xl bg-white p-4 text-sm shadow-2xl ring-1 ring-slate-200 dark:bg-surface dark:ring-white/10">
          <h2 className="mb-2 font-semibold">Alerts from Alertmanager</h2>
          {/* UI-03: "Off" says why when clicked, not only on hover */}
          {!configured ? <p className={muted} data-testid="alerts-off">Not configured: no Alertmanager URL is set on the API (OVERVISOR_ALERTS_URL, or alerts_url in site.json).</p> : <>
          {error && <p className="mb-2 text-rose-700 dark:text-rose-300">{error}</p>}
          <div className="max-h-[60vh] space-y-3 overflow-y-auto" data-scroll-region="y">
            {n === 0 ? <p className={muted}>No host alert is firing.</p> : (
              <ul className="space-y-2">
                {host.map((a, i) => (
                  <li key={`${a.name}-${i}`} data-testid="alert-row" data-cluster={a.target ? undefined : ''} className="rounded-lg p-2 ring-1 ring-inset ring-slate-200 dark:ring-white/10">
                    <span className={`mr-2 rounded-full px-1.5 text-xs font-semibold ring-1 ring-inset ${TONE[a.severity] ?? TONE.info}`}>{a.severity}</span>
                    <span className="font-semibold">{a.name}</span>
                    <span className={`block ${muted}`}>{a.target ? (a.target.kind === 'guest' ? guestText(a.target, guests) : `node ${a.target.node}`)
                      : `Cluster-level${a.labels?.instance ? `: ${a.labels.instance} is not a guest or node of this cluster` : ''}`}</span>
                    {a.summary && <span className="block">{a.summary}</span>}
                  </li>
                ))}
              </ul>
            )}
            {v > 0 && (
              <div>
                <button type="button" data-testid="alert-vulns" aria-expanded={showVulns} onClick={() => setShowVulns((o) => !o)}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-2 py-1 font-semibold ring-1 ring-inset ${TONE.info} ${focusRing}`}>
                  {showVulns ? <ChevronDown aria-hidden="true" className="h-4 w-4" /> : <ChevronRight aria-hidden="true" className="h-4 w-4" />}
                  <ShieldAlert aria-hidden="true" className="h-4 w-4" />{vulnText}
                </button>
                {showVulns && (
                  <ul className="mt-2 space-y-1" aria-label="Vulnerability alerts">
                    {vulns.map((a, i) => (
                      <li key={`${a.name}-${a.labels?.unit}-${i}`} data-testid="vuln-row" className="rounded-lg px-2 py-1 ring-1 ring-inset ring-slate-200 dark:ring-white/10">
                        <span className="font-mono text-xs">{(a.labels?.unit ?? '').replace(/^image /, '') || 'unknown image'}</span>
                        <span className={`block text-xs ${muted}`}>
                          {a.name === 'VulnInternetFacingNoFix' ? 'Internet-facing, no fix yet' : a.name === 'VulnFixAvailable' ? 'Fix available' : a.name}
                          {a.labels?.fix_version ? ` (${a.labels.fix_version})` : ''}{a.labels?.tier ? ` · ${a.labels.tier}` : ''}
                        </span>
                        {a.summary && <span className="block text-xs">{a.summary}</span>}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
          {hidden && <p className={`mt-2 ${muted}`} data-testid="alerts-hidden">{ALERTS_HIDDEN}</p>}
          {at && <p className={`mt-2 text-xs ${muted}`}>Checked {formatTimestamp(at / 1000)}; every 30 s.</p>}
          </>}
        </section>
      )}
    </div>
  )
}
