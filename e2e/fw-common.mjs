// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: what e2e/mock-fw02.mjs (a guest's firewall) and e2e/mock-fw03.mjs (the cluster's objects) share.

export class Refused extends Error {
  constructor(status, error, detail, more = {}) { super(detail); this.answer = { status, body: { error, detail, ...more } } }
}
export const invalid = (errors) => new Refused(400, 'invalid', `Not sent to Proxmox: ${Object.entries(errors).slice(0, 5).map(([k, t]) => `${k}: ${t}`).join('; ')}`, { errors })
export const clone = (x) => JSON.parse(JSON.stringify(x))
export const nul = (v) => v ?? null
export const RULE_KEYS = ['type', 'action', 'enable', 'macro', 'proto', 'source', 'dest', 'sport', 'dport', 'iface', 'log', 'comment']
export const IPFILTER_RE = /^ipfilter-net([0-9]+)$/i
export const REF_RE = /^\+?(?:(?:dc|guest|sdn)\/)?[A-Za-z][A-Za-z0-9_-]{1,63}$/
