// SPDX-License-Identifier: AGPL-3.0-or-later
// The one set of rules for input strings, SSH public keys and cloud-init values: the twin of api/app/inputs.py
// (PROV-01 review M1, VM-01 review M2, merged for PROV-01's L2). Used by PROV-01's forms and VM-01's cloud-init form.
// Characters refused: every control (Cc, C1's NEL U+0085 included), format (Cf), surrogate (Cs), line and paragraph
// separator (Zl U+2028, Zp U+2029) and every space but the plain space (Zs). Multi-line fields may also hold \t \n \r.
// src/lib/inputs.cases.json is checked against both.

const REFUSED = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Zs}]/u

const hex = (cp) => `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`

/** null when the string is fine; else a sentence naming the first refused character (code point only: JS has no
 *  Unicode names, the API's message adds it). */
export function textProblem(value, { multiline = false } = {}) {
  for (const ch of String(value ?? '')) {
    if (ch === ' ' || (multiline && (ch === '\t' || ch === '\n' || ch === '\r'))) continue
    if (REFUSED.test(ch)) {
      const what = multiline ? 'control or separator characters' : 'control, separator or line-break characters'
      return `${hex(ch.codePointAt(0))} is not allowed: no ${what}${multiline ? '' : ' (one line; plain spaces only)'}`
    }
  }
  return null
}

// ---- SSH public keys: type, base64 that decodes to a blob naming the same type, printable-ASCII comment ----

export const SSH_KEY_TYPES = ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa', 'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com']
export const MAX_SSH_KEYS = 8
const SSH_LINE_RE = /^([a-z0-9@.-]{7,40}) ([A-Za-z0-9+/]{40,8000}={0,3})(?: ([\x20-\x7e]{0,200}))?$/

/** The type written inside a key's base64 blob, or null when it does not decode. */
function blobType(b64) {
  try {
    const bin = atob(b64)
    if (bin.length < 4) return null
    const n = ((bin.charCodeAt(0) << 24) | (bin.charCodeAt(1) << 16) | (bin.charCodeAt(2) << 8) | bin.charCodeAt(3)) >>> 0
    return n > 64 || bin.length < 4 + n ? null : bin.slice(4, 4 + n)
  } catch { return null }
}

/** null when `line` is one acceptable OpenSSH public key; else a sentence. */
export function sshKeyProblem(line) {
  const s = String(line ?? '').trim()
  if (!s) return 'Empty'
  if (/PRIVATE KEY/.test(s)) return 'This is a private key: paste the public one (.pub)'
  if (/[\r\n]/.test(s)) return 'One key per line'
  const bad = textProblem(s)
  if (bad) return `The key line holds a character that is not allowed: ${bad}`
  const m = SSH_LINE_RE.exec(s)
  if (!m) {
    if (/^\S+ \S+ /.test(s) && /[^\x20-\x7e]/.test(s)) return "The key's comment must be plain ASCII (letters, digits, spaces and symbols)"
    const type = s.split(' ')[0]
    if (!SSH_KEY_TYPES.includes(type)) return `Not a supported public key type (${SSH_KEY_TYPES.slice(0, 3).join(', ')}, …)`
    return 'Not an OpenSSH public key line (type, base64, optional comment)'
  }
  if (!SSH_KEY_TYPES.includes(m[1])) return `Not a supported public key type (${SSH_KEY_TYPES.slice(0, 3).join(', ')}, …)`
  const t = blobType(m[2])
  if (t === null) return "The key's base64 does not decode"
  if (t !== m[1]) return "The key's type does not match its contents"
  return null
}

/** A list of keys: each acceptable, at most MAX_SSH_KEYS, none twice. */
export function sshKeysProblem(keys) {
  if (keys.length > MAX_SSH_KEYS) return `At most ${MAX_SSH_KEYS} SSH keys`
  for (const [i, k] of keys.entries()) { const p = sshKeyProblem(k); if (p) return `Key ${i + 1}: ${p}` }
  const blobs = keys.map((k) => k.trim().split(' ')[1])
  if (new Set(blobs).size !== blobs.length) return 'The same key is listed twice'
  return null
}

// ---- cloud-init values ----

export const CIUSER_RE = /^[a-z_][a-z0-9_-]{0,31}$/
export const MAX_NAMESERVERS = 3
export const MAX_SEARCHDOMAINS = 6
const DNS_NAME_RE = /^(?:(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9-]*[A-Za-z0-9])\.)*(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9-]*[A-Za-z0-9])$/
const V4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/

function isV6(s) {
  if (!/^[0-9A-Fa-f:.]+$/.test(s) || s.split('::').length > 2) return false
  const [head, tail] = s.includes('::') ? s.split('::') : [s, null]
  const parts = (x) => (x ? x.split(':') : [])
  const all = [...parts(head), ...parts(tail)]
  let groups = all.length
  if (all.length && V4.test(all[all.length - 1])) groups += 1
  else if (all.some((g) => !/^[0-9A-Fa-f]{1,4}$/.test(g))) return false
  return tail === null ? groups === 8 : groups < 8
}
export const isIp = (s) => V4.test(s) || isV6(s)

export const ciuserProblem = (v) => (CIUSER_RE.test(v) ? null : 'A Linux user name: lower case letters, digits, _ and -, starting with a letter or _')
export function nameserversProblem(list) {
  if (list.length < 1 || list.length > MAX_NAMESERVERS) return `One to ${MAX_NAMESERVERS} DNS server addresses`
  return list.every(isIp) ? null : 'DNS servers are IP addresses (no scope ID)'
}
export function searchdomainsProblem(list) {
  if (list.length < 1 || list.length > MAX_SEARCHDOMAINS) return `One to ${MAX_SEARCHDOMAINS} search domains`
  return list.every((d) => d.length <= 253 && DNS_NAME_RE.test(d)) ? null : 'Search domains are DNS names'
}
