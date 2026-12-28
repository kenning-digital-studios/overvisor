// SPDX-License-Identifier: AGPL-3.0-or-later
import { Activity, Box, Copy, Disc, HardDrive, LayoutTemplate, ListChecks, Monitor, Plus, Search, Server, ShieldCheck, Zap } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from '../lib/router'
import { IS_LIVE } from '../data'
import { cp } from '../lib/cluster'
import { CT_ACTIONS, guestWord } from '../lib/ct'
import { splitTags } from '../lib/format'
import { useWriteGate } from './Gated'
import { muted } from './ui'

const PAGES = [
  { key: 'pnetwork', title: 'Network', sub: 'Page · firewall: levels, rules, security groups, aliases, IP sets', to: '/network', terms: ['network', 'firewall', 'security groups', 'ip sets'] },
  { key: 'pnodenetworks', title: 'Node networks', sub: 'Page · interfaces of every node and what each carries', to: '/network/nodes', terms: ['node networks', 'interfaces', 'bridges', 'bonds', 'vlans', 'mtu', 'corosync'] },
  { key: 'psdn', title: 'SDN', sub: 'Page · zones, VNets and subnets, and what waits to be applied', to: '/network/sdn', terms: ['sdn', 'zones', 'vnets', 'subnets', 'vxlan', 'evpn'] },
  { key: 'pbackups', title: 'Backups', sub: 'Page · last backups, backup jobs, deleted guests', to: '/backups', terms: ['backups', 'backup jobs', 'deleted guests'] },
  { key: 'pnodes', title: 'Nodes', sub: 'Page · nodes, maintenance mode', to: '/nodes', terms: ['nodes', 'maintenance'] },
  { key: 'pha', title: 'HA', sub: 'Page · HA resources, rules, arm and disarm', to: '/ha', terms: ['ha', 'high availability', 'rules'] },
  { key: 'pactivity', title: 'Activity', sub: 'Page · audit log and task history', to: '/activity', terms: ['activity', 'audit', 'history', 'log'] },
]

/**
 * Build the search index (OPS-01: global search): guests (name, VMID, tags), VM templates, nodes, storage, the pages,
 * and the tasks the tray knows (found by their UPID or a part of it).
 */
export function buildIndex({ guests, nodes, storageConfig, tasks = [], ips = null }, where = null) {
  // CLU-01: `where` ({ cid, name, show }) is the cluster these come from: its links are that cluster's (/c/<cid>/…)
  // and, when there is more than one cluster, every result says which cluster it is in.
  const at = (to) => (where ? cp(to, where.cid) : to)
  const tag = where?.show ? ` · ${where.name ?? where.cid}` : ''
  const ck = where ? `${where.cid}:` : ''
  const cl = where ? { cluster: where.cid } : {}
  // UI-02: a VM's addresses from its guest agent (ips: vmid → { primary, rest }) are search terms, and the primary
  // one is shown, so "10.20.0.60" finds erp1.
  const addrs = (g) => {
    const ip = ips?.get?.(g.vmid)
    return ip ? [ip.primary, ...ip.rest.map((a) => a.address)].filter(Boolean) : []
  }
  return [
    ...guests.map((g) => ({
      kind: g.template ? 'template' : 'guest', key: `${ck}g${g.vmid}`, title: g.name ?? `${guestWord(g.type)} ${g.vmid}`,
      sub: `${!g.template ? guestWord(g.type) : g.type === 'lxc' ? 'CT template' : 'Template'} ${g.vmid} · ${g.node}${g.template ? '' : ` · ${g.status}`}${ips?.get?.(g.vmid)?.primary ? ` · ${ips.get(g.vmid).primary}` : ''}${tag}`,
      terms: [g.name, String(g.vmid), ...splitTags(g.tags), ...(g.template ? ['template'] : []), ...addrs(g)], to: at(`/guests/${g.vmid}`), tags: splitTags(g.tags),
      vmid: g.vmid, qemu: g.type !== 'lxc', template: !!g.template, ...cl,
    })),
    ...nodes.map((n) => ({ kind: 'node', key: `${ck}n${n.node}`, title: n.node, sub: `Node · ${n.status}${tag}`, terms: [n.node], to: at(`/nodes/${n.node}`), tags: [], ...cl })),
    ...(storageConfig ?? []).map((s) => ({ kind: 'storage', key: `${ck}s${s.storage}`, title: s.storage, sub: `Storage · ${s.type}${tag}`, terms: [s.storage, s.type], to: at(`/storage?q=${encodeURIComponent(s.storage)}`), tags: [], ...cl })),
    ...(where?.others ? [] : PAGES.map((p) => ({ kind: 'page', tags: [], ...p }))),
    ...tasks.filter((t) => t?.upid).map((t) => ({
      kind: 'task', key: `${ck}t${t.upid}`, title: `${t.type ?? 'task'}${t.id ? ` ${t.id}` : ''} on ${t.node}`, sub: `${t.upid}${tag}`,
      terms: [t.upid], to: at(`/activity?task=${encodeURIComponent(t.upid)}`), tags: [], taskOnly: true, ...cl,
    })),
  ]
}

/** "UPID:node4:…" (or a part of one, 8+ characters): the matching tasks only. */
const looksLikeUpid = (q) => /^upid:/i.test(q.trim()) || /^[0-9A-F]{8,}$/i.test(q.trim())

/** The search for ISO images and container templates: they live on storages, so the Storage page searches them. */
export function contentSearch(q) {
  const t = q.trim()
  if (t.length < 2 || looksLikeUpid(t)) return []
  return [{ kind: 'content', key: `c${t}`, title: `Search ISO images and templates for “${t}”`, sub: 'Storage · content of every storage', terms: [], to: `/storage?content=${encodeURIComponent(t)}`, tags: [] }]
}

export function searchIndex(index, q) {
  const needle = q.trim().toLowerCase()
  if (!needle) return index.filter((i) => !i.taskOnly).slice(0, 12)
  // Tasks only match by their UPID; everything else does not match a UPID.
  index = looksLikeUpid(needle) ? index.filter((i) => i.taskOnly) : index.filter((i) => !i.taskOnly)
  const scored = []
  for (const item of index) {
    let best = -1
    for (const t of item.terms) {
      const s = String(t).toLowerCase()
      if (s === needle) best = Math.max(best, 3)
      else if (s.startsWith(needle)) best = Math.max(best, 2)
      else if (s.includes(needle)) best = Math.max(best, 1)
    }
    if (best >= 0) scored.push({ item, best })
  }
  return scored.sort((a, b) => b.best - a.best).slice(0, 20).map((s) => s.item)
}

// Actions (ACT-01): "start render1", "snapshot 218", "shut down crm1". The palette never runs anything itself: it opens
// the guest's page with that action's own confirm (inline, or the typed dialog for stop and reset).
export const VERBS = [
  { words: ['start', 'boot'], action: 'start', label: 'Start' },
  { words: ['shut down', 'shutdown'], action: 'shutdown', label: 'Shut down' },
  { words: ['reboot', 'restart'], action: 'reboot', label: 'Reboot' },
  { words: ['suspend', 'pause'], action: 'suspend', label: 'Suspend' },
  { words: ['resume'], action: 'resume', label: 'Resume' },
  { words: ['stop'], action: 'stop', label: 'Stop (hard)' },
  { words: ['reset'], action: 'reset', label: 'Reset (hard)' },
  { words: ['snapshot', 'snap'], action: 'snapshot', label: 'Snapshot' },
  { words: ['backup', 'back up'], action: 'backup', label: 'Back up' },
  { words: ['migrate', 'move'], action: 'migrate', label: 'Migrate' },
]

// UI-02: "edit cpu erp1", "add disk 103": open the VM page with that side panel (?panel=…). Longest words first.
// LXC-01: what a container has of these, too; and what only it has
const CT_HAS = ['cpu', 'memory', 'storage', 'network', 'options', 'ha', 'add-net']
const ctOnly = (i) => !i.qemu && !i.template
export const PANEL_VERBS = [
  { words: ['edit processor', 'edit cpu', 'edit cores'], panel: 'cpu', label: 'Edit processor of' },
  { words: ['edit memory', 'edit ram'], panel: 'memory', label: 'Edit memory of' },
  { words: ['edit storage', 'edit disks', 'edit disk'], panel: 'storage', label: 'Edit storage of' },
  { words: ['edit network', 'edit nic', 'edit net'], panel: 'network', label: 'Edit network of' },
  { words: ['edit cdrom', 'edit cd', 'edit dvd'], panel: 'cdrom', label: 'Edit CD/DVD of' },
  { words: ['edit boot order', 'edit boot'], panel: 'boot', label: 'Edit boot order of' },
  { words: ['edit firmware', 'edit bios', 'edit machine'], panel: 'firmware', label: 'Edit firmware & machine of' },
  { words: ['edit devices', 'edit pci', 'edit usb'], panel: 'devices', label: 'Edit devices of' },
  { words: ['edit display', 'edit serial'], panel: 'display', label: 'Edit display & serial of' },
  { words: ['edit agent'], panel: 'agent', label: 'Edit QEMU agent of' },
  { words: ['edit cloud-init', 'edit cloudinit'], panel: 'cloudinit', label: 'Edit Cloud-Init of' },
  { words: ['edit options', 'edit notes', 'edit tags', 'rename'], panel: 'options', label: 'Edit options of' },
  { words: ['edit ha'], panel: 'ha', label: 'Edit high availability of' },
  { words: ['add disk', 'add hard disk'], panel: 'add-disk', label: 'Add a hard disk to' },
  { words: ['add network card', 'add network', 'add nic'], panel: 'add-net', label: 'Add a network card to' },
  { words: ['add cdrom', 'add cd', 'add dvd'], panel: 'add-cdrom', label: 'Add a CD/DVD drive to' },
  { words: ['add pci'], panel: 'add-pci', label: 'Add a PCI device to' },
  { words: ['add usb'], panel: 'add-usb', label: 'Add a USB device to' },
  { words: ['add serial'], panel: 'add-serial', label: 'Add a serial port to' },
  { words: ['add efi'], panel: 'add-efi', label: 'Add an EFI disk to' },
  { words: ['add tpm'], panel: 'add-tpm', label: 'Add a TPM to' },
  { words: ['add cloud-init', 'add cloudinit'], panel: 'add-cloudinit', label: 'Add a Cloud-Init drive to' },
  { words: ['edit dns'], panel: 'dns', label: 'Edit DNS of', of: ctOnly },
  { words: ['edit time zone', 'edit timezone'], panel: 'timezone', label: 'Edit time zone of', of: ctOnly },
  { words: ['edit console'], panel: 'console-settings', label: 'Edit console settings of', of: ctOnly },
  { words: ['edit nesting'], panel: 'nesting', label: 'Edit nesting of', of: ctOnly },
  { words: ['add mount point', 'add volume'], panel: 'add-disk', label: 'Add a mount point to', of: ctOnly },
  // LXC-01: a container clones from its own page; a VM template is deployed ("clone ubuntu", newResults)
  { words: ['clone'], panel: 'clone', label: 'Clone', of: (i) => !i.qemu },
]

/** "edit cpu erp1" → panel entries for the guests that match "erp1" and have that panel. */
export function panelResults(index, q) {
  const text = q.trim().toLowerCase().replace(/\s+/g, ' ')
  for (const v of PANEL_VERBS) {
    for (const w of v.words) {
      if (text !== w && !text.startsWith(`${w} `)) continue
      const rest = text.slice(w.length).trim()
      const guests = index.filter(v.of ? (i) => ['guest', 'template'].includes(i.kind) && v.of(i) : (i) => i.kind === 'guest' && !i.template && (i.qemu || CT_HAS.includes(v.panel)))
      const hits = rest ? searchIndex(guests, rest).slice(0, 5) : guests.slice(0, 5)
      return hits.map((g) => ({
        kind: 'action', key: `p${v.panel}${g.vmid}`, title: `${v.label} ${g.title}`, sub: `${g.sub} · opens the guest with that panel`,
        terms: [], to: `${g.to ?? `/guests/${g.vmid}`}?panel=${v.panel}`, tags: [],
      }))
    }
  }
  return []
}

/**
 * "start render1" → action entries for the guests that match "render1" (exact name or VMID first). Templates are left out,
 * and so are containers for what a container does not have (suspend, resume, reset).
 */
export function actionResults(index, q) {
  const text = q.trim().toLowerCase().replace(/\s+/g, ' ')
  for (const v of VERBS) {
    for (const w of v.words) {
      if (text !== w && !text.startsWith(`${w} `)) continue
      const rest = text.slice(w.length).trim()
      const guests = index.filter((i) => i.kind === 'guest' && !i.template && (i.qemu || CT_ACTIONS.some((a) => a.id === v.action)))
      const hits = rest ? searchIndex(guests, rest).slice(0, 5) : guests.slice(0, 5)
      return hits.map((g) => ({
        kind: 'action', key: `a${v.action}${g.vmid}`, title: `${v.label} ${g.title}`, sub: `${g.sub} · opens the guest with its confirm`,
        terms: [], to: `${g.to ?? `/guests/${g.vmid}`}?do=${v.action}`, tags: [],
      }))
    }
  }
  return []
}

// PROV-01: New VM · Deploy from template · New template, and "deploy ubuntu" for a template by name or ID.
export const NEW_ITEMS = [
  { kind: 'new', key: 'new-vm', title: 'New VM', sub: 'Create a VM from an ISO', terms: ['new vm', 'create vm', 'new', 'create'], to: '/new/vm', tags: [], icon: 'vm' },
  { kind: 'new', key: 'new-deploy', title: 'Deploy from template', sub: 'Clone one or more VMs from a template, with cloud-init', terms: ['deploy', 'clone', 'new', 'from template'], to: '/deploy', tags: [], icon: 'deploy' },
  { kind: 'new', key: 'new-container', title: 'New container', sub: 'Create a container from a container template', terms: ['new container', 'create container', 'container', 'new', 'create', 'lxc'], to: '/new/container', tags: [], icon: 'container' },
  { kind: 'new', key: 'new-template', title: 'New template', sub: 'Create a VM and convert it to a template', terms: ['new template', 'create template', 'template', 'new'], to: '/new/template', tags: [], icon: 'template' },
]

export function newResults(index, q) {
  const text = q.trim().toLowerCase().replace(/\s+/g, ' ')
  if (!text) return []
  const m = /^(?:deploy|clone)\s+(.+)$/.exec(text)
  if (m) {
    const tpl = searchIndex(index.filter((i) => i.template && i.qemu), m[1]).slice(0, 5)
    if (tpl.length) {
      return tpl.map((t) => ({ kind: 'new', key: `deploy${t.vmid}`, title: `Deploy from ${t.title}`, sub: `Template ${t.vmid} · opens the deploy form`, terms: [], to: `/deploy?template=${t.vmid}`, tags: [], icon: 'deploy' }))
    }
  }
  return NEW_ITEMS.filter((n) => n.terms.some((t) => t.startsWith(text) || text.startsWith(t)))
}

const NEW_ICON = { vm: Plus, deploy: Copy, container: Box, template: LayoutTemplate }
const ICON = { guest: Monitor, template: Copy, node: Server, storage: HardDrive, action: Zap, page: Activity, task: ListChecks, content: Disc, ha: ShieldCheck }

export default function CommandPalette({ open, onClose, index }) {
  const [q, setQ] = useState('')
  const [active, setActive] = useState(0)
  const ref = useRef(null)
  const input = useRef(null)
  const navigate = useNavigate()
  const gate = useWriteGate()
  const results = useMemo(() => [...(gate.allowed ? [...newResults(index, q), ...panelResults(index, q), ...actionResults(index, q)] : []), ...searchIndex(index, q), ...(IS_LIVE ? contentSearch(q) : [])], [index, q, gate.allowed])

  useEffect(() => {
    const d = ref.current
    if (!d) return
    if (open && !d.open) {
      setQ('')
      setActive(0)
      d.showModal()
      input.current?.focus()
    }
    if (!open && d.open) d.close()
  }, [open])
  useEffect(() => setActive(0), [q])

  const go = (item) => {
    if (!item) return
    onClose()
    navigate(item.to)
  }

  // The native 'close' event is a queued task: if the dialog was reopened before it ran, ignore it.
  return (
    <dialog ref={ref} onClose={() => { if (!ref.current?.open) onClose() }} aria-label="Search" onClick={(e) => e.target === ref.current && onClose()}
      className="mx-auto mt-[12vh] w-[calc(100%-2rem)] max-w-xl overflow-hidden rounded-2xl bg-white p-0 text-ink shadow-2xl ring-1 ring-slate-200 backdrop:bg-slate-950/70 backdrop:backdrop-blur-sm dark:bg-surface dark:text-slate-100 dark:ring-white/10">
      <div className="flex items-center gap-2 border-b border-slate-200 px-4 dark:border-white/[0.08]">
        <Search aria-hidden="true" className={`h-5 w-5 ${muted}`} />
        <input ref={input} value={q} onChange={(e) => setQ(e.target.value)} role="combobox" aria-expanded="true" aria-controls="palette-list"
          aria-activedescendant={results[active] ? `opt-${results[active].key}` : undefined} aria-label="Search guests, nodes and storage, templates, pages and tasks (by UPID), or type an action"
          placeholder={gate.allowed ? 'Search, or “start render1”, “new vm”, “deploy ubuntu”' : 'Search guests, nodes, storage, tasks (UPID)'}
          onKeyDown={(e) => {
            if (e.key === 'ArrowDown') { e.preventDefault(); setActive((a) => Math.min(results.length - 1, a + 1)) }
            if (e.key === 'ArrowUp') { e.preventDefault(); setActive((a) => Math.max(0, a - 1)) }
            if (e.key === 'Enter') { e.preventDefault(); go(results[active]) }
          }}
          className="h-12 min-w-0 flex-1 bg-transparent text-base outline-none placeholder:text-slate-500 dark:placeholder:text-slate-400" />
        <kbd className={`rounded border border-slate-300 px-1.5 text-xs dark:border-slate-600 ${muted}`}>Esc</kbd>
      </div>
      <ul id="palette-list" role="listbox" aria-label="Results" data-scroll-region="y" className="max-h-[50vh] overflow-y-auto p-2">
        {results.length === 0 && <li className={`px-3 py-6 text-center text-sm ${muted}`}>Nothing matches “{q}”.</li>}
        {results.map((r, i) => {
          const Icon = r.kind === 'new' ? NEW_ICON[r.icon] : ICON[r.kind]
          return (
            <li key={r.key} id={`opt-${r.key}`} role="option" aria-selected={i === active} onMouseEnter={() => setActive(i)} onClick={() => go(r)}
              className={`flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2 ${i === active ? 'bg-cobalt/10 dark:bg-cobalt-soft/10' : ''}`}>
              <Icon aria-hidden="true" className="h-4 w-4 shrink-0" />
              <span className="min-w-0 flex-1">
                <span className="block truncate font-medium">{r.title}</span>
                <span className={`block truncate text-xs ${muted}`}>{r.sub}{r.tags.length ? ` · ${r.tags.join(', ')}` : ''}</span>
              </span>
            </li>
          )
        })}
      </ul>
    </dialog>
  )
}
