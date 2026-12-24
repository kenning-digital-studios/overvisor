// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: Processor row form. value: processor.from(config) (src/lib/hw.js); choices.cpuModels, choices.cpuFlags.
import { CheckField, Field, SelectField, TextField } from './fields'

export default function ProcessorForm({ value, onChange, choices = {} }) {
  const models = choices.cpuModels ?? []
  const names = models.map((m) => m.name)
  const options = [['', 'kvm64 (Proxmox default)'], ...(value.type && !names.includes(value.type) ? [[value.type, `${value.type} (current)`]] : []), ...models.map((m) => [m.name, `${m.name}${m.vendor && m.vendor !== 'default' ? ` (${m.vendor})` : ''}`])]
  const flags = choices.cpuFlags ?? []
  const state = (name) => (value.flags.includes(`+${name}`) ? '+' : value.flags.includes(`-${name}`) ? '-' : '')
  const setFlag = (name, s) => onChange({ ...value, flags: [...value.flags.filter((f) => f.slice(1) !== name), ...(s ? [`${s}${name}`] : [])] })
  const total = Number(value.sockets) * Number(value.cores)
  return (
    <div className="space-y-3">
      <TextField label="Sockets" value={value} k="sockets" onChange={onChange} width="w-24" inputMode="numeric" testid="hw-sockets" />
      <TextField label="Cores" value={value} k="cores" onChange={onChange} width="w-24" inputMode="numeric" testid="hw-cores"
        hint={Number.isFinite(total) ? `${total} vCPU in total` : null} />
      <SelectField label="CPU type" value={value} k="type" onChange={onChange} options={options} testid="hw-cpu-type"
        hint="x86-64-v2-AES runs on every node; host is fastest but ties live migration to identical CPUs." />
      {flags.length > 0 && (
        <Field label="CPU flags" hint="Default leaves the model's setting.">
          <div className="grid gap-1 sm:grid-cols-2">
            {flags.map((f) => (
              <label key={f.name} className="flex items-center gap-2" title={f.description}>
                <select value={state(f.name)} onChange={(e) => setFlag(f.name, e.target.value)} aria-label={`Flag ${f.name}`} className="rounded border-0 bg-transparent py-0 text-sm ring-1 ring-inset ring-slate-300 dark:ring-white/15">
                  <option value="">default</option><option value="+">on</option><option value="-">off</option>
                </select>
                <span className="font-mono text-xs">{f.name}</span>
              </label>
            ))}
          </div>
        </Field>
      )}
      <CheckField label="NUMA" value={value} k="numa" onChange={onChange} text="Emulate NUMA (needed for CPU and memory hotplug)" />
      <TextField label="vCPUs (hotplug)" value={value} k="vcpus" onChange={onChange} width="w-24" inputMode="numeric" hint="Empty: all. Fewer than sockets × cores starts with that many." />
      <TextField label="CPU limit" value={value} k="cpulimit" onChange={onChange} width="w-24" inputMode="decimal" hint="Host CPUs' worth of time, 0 to 128; empty or 0 is unlimited." />
      <TextField label="CPU units" value={value} k="cpuunits" onChange={onChange} width="w-24" inputMode="numeric" hint="Relative weight, 1 to 262144 (default 100)." />
      <TextField label="CPU affinity" value={value} k="affinity" onChange={onChange} width="w-40" mono placeholder="0-3,8" hint="Host CPUs this VM may run on; empty is all." />
    </div>
  )
}
