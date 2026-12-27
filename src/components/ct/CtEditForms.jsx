// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 3: the forms of a container's resources, made of the VM forms' fields (components/hw/fields.jsx). Controlled, as those are;
// their models are in lib/ctEdit.js. No form has a field for what Overvisor never sends.
import { useState } from 'react'
import { MOUNT_OPTIONS, NESTING_TEXT, QUOTA_TEXT, ctAttach } from '../../lib/ctEdit'
import { changedKeys, fmtGiB, fmtMiB } from '../../lib/hw'
import { invalidate } from '../../lib/invalidate'
import { toast } from '../../lib/toasts'
import { CheckField, Field, SelectField, TextField } from '../hw'
import { BridgeField } from '../hw/NetForm'
import { STORAGES_UNREAD } from '../hw/NewDiskForm'
import InlineConfirm from '../InlineConfirm'
import { input } from '../ui'

export const CtCpuForm = ({ value, onChange }) => (
  <div className="space-y-3">
    <TextField label="Cores" value={value} k="cores" onChange={onChange} width="w-24" inputMode="numeric" placeholder="all" testid="hw-cores" />
    <TextField label="CPU limit" value={value} k="cpulimit" onChange={onChange} width="w-24" inputMode="decimal" placeholder="none" testid="hw-cpulimit" />
    <TextField label="CPU units" value={value} k="cpuunits" onChange={onChange} width="w-24" inputMode="numeric" placeholder="default" testid="hw-cpuunits" />
  </div>
)

const mib = (v) => (/^\d+$/.test(v) && Number(v) > 0 ? fmtMiB(Number(v)) : null)
export const CtMemoryForm = ({ value, onChange }) => (
  <div className="space-y-3">
    <TextField label="Memory (MiB)" value={value} k="memory" onChange={onChange} width="w-32" inputMode="numeric" testid="hw-memory" hint={mib(value.memory)} />
    <TextField label="Swap (MiB)" value={value} k="swap" onChange={onChange} width="w-32" inputMode="numeric" testid="hw-swap" hint={mib(value.swap)} />
  </div>
)

export const CtDnsForm = ({ value, onChange }) => (
  <div className="space-y-3">
    <TextField label="DNS servers" value={value} k="nameserver" onChange={onChange} width="w-80" mono placeholder="node's setting" testid="hw-nameserver" />
    <TextField label="Search domains" value={value} k="searchdomain" onChange={onChange} width="w-80" mono placeholder="node's setting" testid="hw-searchdomain" />
  </div>
)

export const CtTimezoneForm = ({ value, onChange }) => (
  <TextField label="Time zone" value={value} k="timezone" onChange={onChange} width="w-64" mono placeholder="not set" hint="Area/City, or host for the node's." testid="hw-timezone" />
)

export const CtConsoleForm = ({ value, onChange }) => (
  <div className="space-y-3">
    <TextField label="Number of ttys" value={value} k="tty" onChange={onChange} width="w-24" inputMode="numeric" testid="hw-tty" />
    <CheckField label="/dev/console" value={value} k="console" onChange={onChange} text="Attach a console device" testid="hw-console" />
  </div>
)

export const CtNestingForm = ({ value, onChange }) => <CheckField label="Nesting" value={value} k="nesting" onChange={onChange} text={NESTING_TEXT} testid="hw-nesting" />

const IP = {
  4: { modes: [['none', 'Not set'], ['dhcp', 'DHCP'], ['static', 'Static'], ['manual', 'Set in the container']], keys: ['mode', 'ip', 'gw'], eg: '10.20.0.80/24' },
  6: { modes: [['none', 'Not set'], ['auto', 'SLAAC'], ['dhcp', 'DHCPv6'], ['static', 'Static'], ['manual', 'Set in the container']], keys: ['mode6', 'ip6', 'gw6'], eg: '2001:db8::10/64' },
}
function IpField({ v, value, onChange }) {
  const { modes, keys: [mode, ip, gw], eg } = IP[v]
  const set = (k) => (e) => onChange({ ...value, [k]: e.target.value })
  return (
    <Field label={`IPv${v}`}>
      <div className="flex flex-wrap items-center gap-2">
        <select value={value[mode]} onChange={set(mode)} aria-label={`IPv${v}`} className={input} data-testid={`hw-ip${v}-mode`}>{modes.map(([x, l]) => <option key={x} value={x}>{l}</option>)}</select>
        {value[mode] === 'static' && <>
          <input value={value[ip]} onChange={set(ip)} placeholder={eg} aria-label={`IPv${v} address`} spellCheck={false} className={`w-44 font-mono ${input}`} data-testid={`hw-ip${v}`} />
          <input value={value[gw]} onChange={set(gw)} placeholder="gateway" aria-label={`IPv${v} gateway`} spellCheck={false} className={`w-36 font-mono ${input}`} data-testid={`hw-gw${v}`} />
        </>}
      </div>
    </Field>
  )
}

export const CtNetForm = ({ value, onChange, choices }) => (
  <div className="space-y-3">
    <TextField label="Name" value={value} k="name" onChange={onChange} width="w-40" mono testid="hw-net-name" />
    <BridgeField value={value} onChange={onChange} choices={choices} />
    <IpField v={4} value={value} onChange={onChange} />
    <IpField v={6} value={value} onChange={onChange} />
    <TextField label="VLAN tag" value={value} k="tag" onChange={onChange} width="w-24" inputMode="numeric" placeholder="none" testid="hw-net-tag" />
    <CheckField label="Firewall" value={value} k="firewall" onChange={onChange} text="Protect with the Proxmox firewall (rules are managed in Proxmox)" testid="hw-net-firewall" />
    <CheckField label="Disconnect" value={value} k="link_down" onChange={onChange} text="Unplug the cable (link down)" testid="hw-net-down" />
    <TextField label="MAC address" value={value} k="hwaddr" onChange={onChange} width="w-48" mono placeholder={value.base?.hwaddr ? 'kept' : 'generated'} testid="hw-net-mac" />
    <TextField label="MTU" value={value} k="mtu" onChange={onChange} width="w-24" inputMode="numeric" placeholder="bridge" testid="hw-net-mtu" />
    <TextField label="Rate limit (MB/s)" value={value} k="rate" onChange={onChange} width="w-24" inputMode="decimal" placeholder="none" testid="hw-net-rate" />
  </div>
)

/** The options of a volume. The root disk has neither a path nor a backup option: it is in every backup. */
export function CtVolumeForm({ value, onChange, root = false }) {
  const toggle = (o) => (e) => onChange({ ...value, mountoptions: e.target.checked ? [...value.mountoptions, o].sort() : value.mountoptions.filter((x) => x !== o) })
  return (
    <div className="space-y-3">
      {!root && <TextField label="Path" value={value} k="mp" onChange={onChange} width="w-64" mono placeholder="/data" testid="hw-mp" />}
      {!root && <CheckField label="Backup" value={value} k="backup" onChange={onChange} text="Include in backups" testid="hw-vol-backup" />}
      <CheckField label="Read-only" value={value} k="ro" onChange={onChange} text="Mount read-only" testid="hw-vol-ro" />
      <SelectField label="ACLs" value={value} k="acl" onChange={onChange} options={[['', 'Default'], ['on', 'On'], ['off', 'Off']]} width="w-40" testid="hw-vol-acl" />
      {value.base?.quota && <CheckField label="Quotas" value={value} k="quota" onChange={onChange} text={QUOTA_TEXT} testid="hw-vol-quota" />}
      <CheckField label="Replication" value={value} k="replicate" onChange={onChange} text="Include in replication" testid="hw-vol-replicate" />
      <Field label="Mount options">
        <div className="grid grid-cols-2 gap-1 pt-1.5 sm:grid-cols-3">
          {MOUNT_OPTIONS.map((o) => <label key={o} className="flex items-center gap-2"><input type="checkbox" checked={value.mountoptions.includes(o)} onChange={toggle(o)} className="h-4 w-4" data-testid={`hw-mo-${o}`} /><span className="font-mono text-xs">{o}</span></label>)}
        </div>
      </Field>
    </div>
  )
}
export const CtRootForm = (p) => <CtVolumeForm {...p} root />

export function CtNewVolumeForm({ value, onChange, choices = {} }) {
  const storages = (choices.imageStorages ?? []).filter((s) => s.enabled !== 0)
  return (
    <div className="space-y-3">
      <SelectField label="Storage" value={value} k="storage" onChange={onChange} testid="hw-new-storage" hint={choices.imageStorages === null ? STORAGES_UNREAD : null}
        options={[['', 'Choose…'], ...storages.map((s) => [s.storage, `${s.storage} (${s.type}${Number.isFinite(s.avail) ? `, ${fmtGiB(s.avail)} free` : ''}${s.active ? '' : ', inactive'})`])]} />
      <TextField label="Size (GiB)" value={value} k="size_gb" onChange={onChange} width="w-28" inputMode="numeric" testid="hw-new-size" />
      <CtVolumeForm value={value} onChange={onChange} />
    </div>
  )
}

/** An unused volume gets a path again. `next`: the config as it will be; `mpKey`: the mount point it becomes. `onConflict`: the config had changed. */
export function CtAttachLine({ vm, row, digest, next, mpKey, send, onDone, onConflict, panel }) {
  const [value, setValue] = useState(ctAttach.empty)
  const problem = ctAttach.problem(mpKey, value, next)
  return (
    <div className={panel ? '' : 'mt-2'}>
      <InlineConfirm panel={panel} question={`Attach ${row.key} as ${mpKey}?`} confirmLabel="Attach volume" disabled={!!problem} reason={problem} onCancel={() => onDone()} testid="attach-form"
        onConfirm={async () => {
          try { await send(vm.node, vm.vmid, row.key, ctAttach.body(mpKey, value, digest)) } catch (e) { if (e?.code !== 'conflict') throw e; onConflict(e); return }
          toast({ tone: 'ok', title: `Attached ${row.key} of ${vm.name} as ${mpKey}` })
          invalidate({ vmid: vm.vmid, node: vm.node })
          onDone(`${row.key} attached as ${mpKey}`)
        }}>
        <div className="w-full"><CtVolumeForm value={value} onChange={setValue} /></div>
      </InlineConfirm>
    </div>
  )
}

/**
 * The line after a confirmation, or an attach form, that closed because the config had changed (409 conflict). `base`: the config its text was made from;
 * `said`: the API's sentence when Proxmox gave no digest; `kept`: open edits that are still there.
 */
export function CtChanged({ base, said, kept, config }) {
  const keys = config && config.digest !== base.digest ? changedKeys(base, config) : []
  return (
    <p role="alert" data-testid="ct-changed" className="mb-4 rounded-lg bg-amber-50 p-3 text-sm text-amber-950 ring-1 ring-amber-300 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30">
      {said ?? <>The configuration changed meanwhile{keys.length ? <>: <span className="font-mono">{keys.join(', ')}</span></> : ''}. Nothing was {kept ? 'saved: check your edits and review them again.' : 'done: choose again.'}</>}
    </p>
  )
}
