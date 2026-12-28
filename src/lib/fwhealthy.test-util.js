// SPDX-License-Identifier: AGPL-3.0-or-later
/** The example with a node2 whose files have no fault (FW-01): for the tests that are about something else. @param {any} lab `{ firewall, guests, vms? }` */
export function healthy(lab) {
  const well = ({ state_detail: fault, faults: _faults, ...x }, state) => (fault ? { ...x, state } : x)
  const nicOn = (g) => (g.nics ?? []).some((n) => n.firewall)
  // a guest's own answer has its rules too: those that wait for the node's files are active then
  const detail = (g) => (g.state_detail ? { ...well(g, !g.enabled ? 'off' : nicOn(g) ? 'active' : 'nic_off'), rules: g.rules.map((r) => (r.why.join() === 'unknown' ? { ...r, active: true, why: [] } : r)) } : g)
  return { ...lab, ...(lab.vms ? { vms: Object.fromEntries(Object.entries(lab.vms).map(([k, g]) => [k, detail(g)])) } : {}), firewall: { ...lab.firewall, nodes: lab.firewall.nodes.map((n) => well(n, 'active')) },
    guests: { ...lab.guests, guests: lab.guests.guests.map((g) => well(g, !g.enabled ? 'off' : nicOn(g) ? 'active' : 'nic_off')) } }
}
