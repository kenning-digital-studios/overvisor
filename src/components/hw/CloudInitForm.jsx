// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: cloud-init. value: cloudinit.from(config). The password is write-only: the form never shows the current
// one (the API never returns it), only whether one is set.
import { CheckField, Field, SelectField, TextField } from './fields'
import { input, muted } from '../ui'

const IP4 = [['none', 'Not set'], ['dhcp', 'DHCP'], ['static', 'Static']]
const IP6 = [['none', 'Not set'], ['dhcp', 'DHCPv6'], ['auto', 'SLAAC'], ['static', 'Static']]

export default function CloudInitForm({ value, onChange }) {
  const setIp = (i, ip) => onChange({ ...value, ips: { ...value.ips, [i]: ip } })
  return (
    <div className="space-y-3">
      <TextField label="User" value={value} k="ciuser" onChange={onChange} width="w-48" mono placeholder="image default" testid="hw-ciuser" />
      <Field label="Password" hint={value.passwordSet ? 'A password is set. It is never shown; type a new one to replace it.' : 'No password set. SSH keys are better.'}>
        <input type="password" value={value.password} onChange={(e) => onChange({ ...value, password: e.target.value })} autoComplete="new-password" aria-label="New cloud-init password"
          placeholder={value.passwordSet ? '•••••••• (unchanged)' : 'none'} className={`w-64 max-w-full ${input}`} data-testid="hw-cipassword" />
        {value.passwordSet && (
          <label className="flex items-center gap-2"><input type="checkbox" checked={value.clearPassword} onChange={(e) => onChange({ ...value, clearPassword: e.target.checked })} className="h-4 w-4" />Remove the password</label>
        )}
      </Field>
      <SelectField label="Type" value={value} k="citype" onChange={onChange} options={[['', 'Default (nocloud for Linux, configdrive2 for Windows)'], 'nocloud', 'configdrive2', 'opennebula']} />
      <Field label="SSH public keys" hint="One OpenSSH public key per line.">
        <textarea value={value.sshkeys} onChange={(e) => onChange({ ...value, sshkeys: e.target.value })} rows={3} spellCheck={false} aria-label="SSH public keys"
          className={`w-full font-mono text-xs ${input}`} data-testid="hw-sshkeys" />
      </Field>
      {Object.entries(value.ips).map(([i, ip]) => (
        <Field key={i} label={`IP config (net${i})`}>
          <div className="flex flex-wrap items-center gap-2">
            <select value={ip.mode} onChange={(e) => setIp(i, { ...ip, mode: e.target.value })} aria-label={`net${i} IPv4`} className={input} data-testid={`hw-ip-mode-${i}`}>{IP4.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
            {ip.mode === 'static' && <>
              <input value={ip.ip} onChange={(e) => setIp(i, { ...ip, ip: e.target.value })} placeholder="10.20.0.80/24" aria-label={`net${i} IPv4 address`} className={`w-44 font-mono ${input}`} />
              <input value={ip.gw} onChange={(e) => setIp(i, { ...ip, gw: e.target.value })} placeholder="gateway" aria-label={`net${i} IPv4 gateway`} className={`w-36 font-mono ${input}`} />
            </>}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select value={ip.mode6} onChange={(e) => setIp(i, { ...ip, mode6: e.target.value })} aria-label={`net${i} IPv6`} className={input}>{IP6.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
            {ip.mode6 === 'static' && <>
              <input value={ip.ip6} onChange={(e) => setIp(i, { ...ip, ip6: e.target.value })} placeholder="2001:db8::10/64" aria-label={`net${i} IPv6 address`} className={`w-48 font-mono ${input}`} />
              <input value={ip.gw6} onChange={(e) => setIp(i, { ...ip, gw6: e.target.value })} placeholder="gateway" aria-label={`net${i} IPv6 gateway`} className={`w-40 font-mono ${input}`} />
            </>}
          </div>
        </Field>
      ))}
      {Object.keys(value.ips).length === 0 && <p className={`text-sm ${muted}`}>No network device: IP config is per NIC.</p>}
      <TextField label="DNS servers" value={value} k="nameserver" onChange={onChange} width="w-80" mono placeholder="host's setting" />
      <TextField label="Search domains" value={value} k="searchdomain" onChange={onChange} width="w-80" mono placeholder="host's setting" />
      <CheckField label="Upgrade packages" value={value} k="ciupgrade" onChange={onChange} text="Upgrade packages on first boot" />
    </div>
  )
}
