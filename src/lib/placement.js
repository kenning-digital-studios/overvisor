// SPDX-License-Identifier: AGPL-3.0-or-later
// HA placement rules (Proxmox VE 9 ha_rules). Given a guest and a candidate target node, name every
// rule the move would break, so the migrate dialog can warn before anything is requested.

const list = (s) => String(s ?? '').split(',').map((x) => x.trim()).filter(Boolean)
/** "node2:2,node4" -> ['node2','node4'] (priorities dropped) */
const nodeList = (s) => list(s).map((x) => x.split(':')[0])

/**
 * @param {{ vmid: number, kind?: 'vm'|'ct', target: string, rules: any[], resources: any[], along?: string[], together?: boolean }} p
 *   `along`: the guests (sids) that HA moves with it to this target, from the API's check: a keep-together rule is not broken for them.
 *   `together` false: leave the keep-together rules out, where `along` is not known (LXC-01: HA moves such partners along)
 * @returns {Array<{ rule: string, type: string, severity: 'error'|'warning', message: string, comment?: string }>}
 */
export function placementViolations({ vmid, kind = 'vm', target, rules, resources, along = [], together = true }) {
  const sid = `${kind}:${vmid}`
  const where = (s) => {
    const [k, id] = s.split(':')
    const r = resources.find((x) => (x.type === (k === 'ct' ? 'lxc' : 'qemu')) && String(x.vmid) === id)
    return r ? { node: r.node, name: r.name } : null
  }
  const out = []
  for (const rule of rules) {
    if (Number(rule.disable) === 1) continue
    const members = list(rule.resources)
    if (!members.includes(sid)) continue
    if (rule.type === 'node-affinity') {
      const allowed = nodeList(rule.nodes)
      if (allowed.length && !allowed.includes(target)) {
        const strict = Number(rule.strict) === 1
        out.push({
          rule: rule.rule, type: rule.type, severity: strict ? 'error' : 'warning', comment: rule.comment,
          message: `${target} is not in node-affinity rule "${rule.rule}" (allowed: ${allowed.join(', ')})${strict ? '. The rule is strict: HA will not keep the guest there' : ''}.`,
        })
      }
    } else if (rule.type === 'resource-affinity') {
      const partners = members.filter((m) => m !== sid).map((m) => ({ sid: m, at: where(m) }))
      if (rule.affinity === 'negative') {
        const clash = partners.filter((p) => p.at?.node === target)
        if (clash.length) {
          out.push({
            rule: rule.rule, type: rule.type, severity: 'error', comment: rule.comment,
            message: `Breaks resource-affinity rule "${rule.rule}": ${clash.map((p) => `${p.sid}${p.at.name ? ` (${p.at.name})` : ''}`).join(', ')} already runs on ${target}, and the rule keeps them apart.`,
          })
        }
      } else if (rule.affinity === 'positive' && together) {
        const away = partners.filter((p) => p.at && p.at.node !== target && !along.includes(p.sid))
        if (away.length) {
          out.push({
            rule: rule.rule, type: rule.type, severity: 'warning', comment: rule.comment,
            message: `Breaks resource-affinity rule "${rule.rule}": it keeps this guest with ${away.map((p) => `${p.sid}${p.at.name ? ` (${p.at.name})` : ''} on ${p.at.node}`).join(', ')}.`,
          })
        }
      }
    }
  }
  return out
}
