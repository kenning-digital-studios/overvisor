// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: a network device. value: net.from(configValue) or net.empty(bridges). choices.bridges: the node's bridges.
import { NET_MODELS } from '../../lib/hw'
import { CheckField, SelectField, TextField } from './fields'

/** The bridge: a VM's and a container's network have the same field (LXC-01). `choices.bridges` null: they could not be read, so nothing is said about this one. */
export function BridgeField({ value, onChange, choices = {} }) {
  const bridges = choices.bridges ?? []
  const names = bridges.map((b) => b.iface)
  const br = bridges.find((b) => b.iface === value.bridge)
  return (
    <SelectField label="Bridge" value={value} k="bridge" onChange={onChange} testid="hw-net-bridge"
      options={[...(value.bridge && !names.includes(value.bridge) ? [[value.bridge, `${value.bridge}${choices.bridges === null ? '' : ' (not on this node)'}`]] : []), ...bridges.map((b) => [b.iface, `${b.iface}${Number(b.bridge_vlan_aware) ? ' (VLAN-aware)' : ''}${b.comments ? ` · ${b.comments}` : ''}`])]}
      hint={br && Number(br.bridge_vlan_aware) ? `VLAN-aware${br.bridge_vids ? `, VLANs ${br.bridge_vids}` : ''}` : null} />
  )
}

export default function NetForm({ value, onChange, choices = {} }) {
  return (
    <div className="space-y-3">
      <SelectField label="Model" value={value} k="model" onChange={onChange} options={NET_MODELS.map((m) => [m, m === 'virtio' ? 'VirtIO (paravirtualised)' : m])} width="w-56" testid="hw-net-model" />
      <BridgeField value={value} onChange={onChange} choices={choices} />
      <TextField label="VLAN tag" value={value} k="tag" onChange={onChange} width="w-24" inputMode="numeric" placeholder="none" testid="hw-net-tag" />
      <CheckField label="Firewall" value={value} k="firewall" onChange={onChange} text="Protect with the Proxmox firewall (rules are managed in Proxmox)" />
      <CheckField label="Disconnect" value={value} k="link_down" onChange={onChange} text="Unplug the cable (link down)" />
      <TextField label="MAC address" value={value} k="macaddr" onChange={onChange} width="w-48" mono placeholder="generated" hint="Changing it can change the guest's interface name and DHCP lease." />
      <TextField label="MTU" value={value} k="mtu" onChange={onChange} width="w-24" inputMode="numeric" placeholder="bridge" hint="VirtIO only; 1 uses the bridge's MTU." />
      <TextField label="Rate limit (MB/s)" value={value} k="rate" onChange={onChange} width="w-24" inputMode="decimal" placeholder="none" />
      <TextField label="Multiqueue" value={value} k="queues" onChange={onChange} width="w-24" inputMode="numeric" placeholder="off" />
      <TextField label="VLAN trunks" value={value} k="trunks" onChange={onChange} width="w-40" mono placeholder="none" hint="VLAN-aware bridges only, e.g. 30;32-33." />
    </div>
  )
}
