// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: Memory row form. value: memory.from(config). ctx.node: { node, maxmem } for the bound shown.
import { fmtMiB } from '../../lib/hw'
import { CheckField, TextField } from './fields'

export default function MemoryForm({ value, onChange, ctx = {} }) {
  const maxMiB = ctx.node?.maxmem ? Math.floor(ctx.node.maxmem / 2 ** 20) : null
  return (
    <div className="space-y-3">
      <TextField label="Memory (MiB)" value={value} k="memory" onChange={onChange} width="w-32" inputMode="numeric" testid="hw-memory"
        hint={`${/^\d+$/.test(value.memory) ? `${fmtMiB(Number(value.memory))}. ` : ''}${maxMiB ? `${ctx.node.node} has ${fmtMiB(maxMiB)}; above 80 % is flagged, above 100 % is refused.` : ''}`} />
      <CheckField label="Ballooning" value={value} k="ballooning" onChange={onChange} text="Let the host reclaim unused memory (needs the balloon driver in the guest)" />
      {value.ballooning && <TextField label="Minimum (MiB)" value={value} k="balloon" onChange={onChange} width="w-32" inputMode="numeric" hint="Empty: the same as Memory." />}
      {value.ballooning && <TextField label="Shares" value={value} k="shares" onChange={onChange} width="w-24" inputMode="numeric" hint="Weight for auto-ballooning, 0 to 50000 (default 1000)." />}
    </div>
  )
}
