// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-02 addition: a VM's IP addresses, from its guest agent (GET /api/v1/ips and
// /api/v1/vms/{node}/{vmid}/ips; app/ips.py), with the cloud-init address as the labelled fallback.
//
// The primary address is the one a person means by "the VM's IP": the first IPv4 on an interface that is not
// one of the site's skipped interfaces (loopback, container and VPN bridges) and is not in one of its skipped ranges
// (loopback, link-local, Docker's default pools): site.json primary_ip. If no address passes, the first IPv4.
import { useEffect, useMemo, useState } from 'react'
import { getIps } from '../data'
import { currentCluster, onClusterChange } from './cluster'
import { onInvalidate } from './invalidate'
import { getSite } from './site'


/** "a.b.c.d" → [a, b, c, d], or null. */
const octets = (ip) => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip))
  return m ? m.slice(1).map(Number) : null
}

const toInt = (o) => ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0

/** Is an address in "a.b.c.d/n"? @param {number[]} o @param {string} cidr */
function inRange(o, cidr) {
  const [net, bits] = cidr.split('/')
  const n = octets(net)
  const mask = Number(bits) === 0 ? 0 : (0xffffffff << (32 - Number(bits))) >>> 0
  return !!n && ((toInt(o) & mask) >>> 0) === ((toInt(n) & mask) >>> 0)
}

/** True for addresses that are not the VM's own: the site's skipped ranges (site.json primary_ip.skip_ranges). */
export function isNoiseV4(ip) {
  const o = octets(ip)
  return !o || getSite().primary_ip.skip_ranges.some((r) => inRange(o, r))
}

/** Is an interface one the site never takes an address from? Names, or a prefix with a * at the end; any case. */
export function isSkippedInterface(name) {
  const n = String(name ?? '').toLowerCase()
  return getSite().primary_ip.skip_interfaces.some((p) => (p.endsWith('*') ? n.startsWith(p.slice(0, -1).toLowerCase()) : n === p.toLowerCase()))
}

/**
 * Every address of the interfaces, with its interface, primary first.
 * @param {Array<{name: string|null, mac: string|null, ipv4: Array<{address: string, prefix: number|null}>, ipv6: Array<{address: string, prefix: number|null}>}>} interfaces
 * @returns {{ primary: string|null, rest: Array<{address: string, prefix: number|null, iface: string|null, v: 4|6}> }}
 */
export function addressesOf(interfaces) {
  const all = []
  for (const i of interfaces ?? []) {
    for (const a of i.ipv4 ?? []) all.push({ ...a, iface: i.name, v: 4 })
    for (const a of i.ipv6 ?? []) all.push({ ...a, iface: i.name, v: 6 })
  }
  const v4 = all.filter((a) => a.v === 4 && octets(a.address)?.[0] !== 127)
  const good = v4.find((a) => !isSkippedInterface(a.iface) && !isNoiseV4(a.address))
  const pick = good ?? v4[0] ?? null
  // The rest leaves out IPv6 link-local (fe80::/10): every interface has one and nobody connects to it.
  const rest = all.filter((a) => a !== pick && !(a.v === 6 && /^fe[89ab]/i.test(a.address)) && a.address !== '::1')
  return { primary: pick ? pick.address : null, rest }
}

/** The primary address alone. */
export const primaryIp = (interfaces) => addressesOf(interfaces).primary

/** ipconfig0 "ip=10.20.0.64/24,gw=…" → "10.20.0.64" (dhcp and IPv6-only give null). */
export function cloudinitIp(config) {
  const m = /(?:^|,)ip=([^,/]+)(?:\/\d+)?/.exec(String(config?.ipconfig0 ?? ''))
  return m && octets(m[1]) ? m[1] : null
}

/** "guest agent, 40 s ago". */
export function ageLabel(at, now = Date.now() / 1000) {
  if (typeof at !== 'number') return ''
  const s = Math.max(0, Math.round(now - at))
  return s < 60 ? `${s} s ago` : s < 3600 ? `${Math.round(s / 60)} min ago` : `${Math.round(s / 3600)} h ago`
}

/** What to say when the agent gave no address. */
export const REASON_TEXT = {
  'not configured': 'no guest agent configured',
  'not running': 'guest agent not running',
  timeout: 'guest agent did not answer in time',
  'not permitted': 'not permitted to ask the guest agent',
  'VM not running': 'VM not running',
  template: 'template',
  unreachable: 'node did not answer',
  'unknown node': 'unknown node',
  'agent error': 'guest agent error',
}
export const reasonText = (r) => REASON_TEXT[r] ?? (r ? String(r) : 'no address reported')
/** LXC-01: the same for a container. Proxmox reads its addresses itself: there is no guest agent. */
const CT_REASON_TEXT = {
  timeout: 'Proxmox did not answer in time',
  'not permitted': 'not permitted to read the addresses',
  'read error': 'Proxmox could not read the addresses',
}
export const ctReasonText = (r) => CT_REASON_TEXT[r] ?? reasonText(r)

// ---- the list, shared by the Guests page and the command palette: one request per minute, however many use it ----

let shared = { data: /** @type {null|{rows: any[], at: number|null}} */ (null), at: 0, inflight: /** @type {Promise<any>|null} */ (null) }
const listeners = new Set()
const TTL_MS = 55_000

function refresh(force = false) {
  if (!force && shared.data && Date.now() - shared.at < TTL_MS) return Promise.resolve(shared.data)
  const cid = currentCluster()
  shared.inflight ??= getIps().then(
    (d) => {
      if (currentCluster() !== cid) return null  // CLU-01: an answer for the cluster just left
      shared = { data: d, at: Date.now(), inflight: null }; for (const l of listeners) l(d); return d
    },
    () => { shared = { ...shared, inflight: null }; return shared.data },
  )
  return shared.inflight
}
// CLU-01: the list is one cluster's; another cluster starts empty.
onClusterChange(() => { shared = { data: null, at: 0, inflight: null } })

/**
 * The guest agent's addresses for every running VM, as a Map vmid → { primary, rest, reason, at }; null until loaded
 * and in the prototype build (no agent data). Refreshes every 60 s while something uses it.
 */
export function useIps(enabled = true) {
  const [data, setData] = useState(shared.data)
  useEffect(() => {
    if (!enabled) return undefined
    listeners.add(setData)
    refresh().then(setData)
    const t = setInterval(() => refresh(), 60_000)
    const off = onInvalidate(() => { refresh(true) })
    return () => { listeners.delete(setData); clearInterval(t); off() }
  }, [enabled])
  return useMemo(() => (data ? ipMap(data) : null), [data])
}

/** {rows} → Map vmid → { primary, rest, reason, at }. */
export function ipMap(data) {
  const m = new Map()
  for (const r of data?.rows ?? []) m.set(r.vmid, { ...addressesOf(r.interfaces), reason: r.reason ?? null, at: r.fetched_at ?? data.at ?? null })
  return m
}

/** Test hook: forget the shared list. */
export const _resetIps = () => { shared = { data: null, at: 0, inflight: null } }
