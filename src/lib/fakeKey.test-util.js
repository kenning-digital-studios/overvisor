// SPDX-License-Identifier: AGPL-3.0-or-later
// Made-up OpenSSH public keys for tests: a well-formed blob (type, then 32 bytes of `seed`), so the shared key check
// (src/lib/inputs.js) accepts them; there is no private half. Mirrors api/tests/test_prov.py's fake_key.
export function fakeKey(seed, comment = '', kind = 'ssh-ed25519') {
  const bytes = [0, 0, 0, kind.length, ...[...kind].map((c) => c.charCodeAt(0)), 0, 0, 0, 32, ...Array(32).fill(seed)]
  return `${kind} ${btoa(String.fromCharCode(...bytes))}${comment ? ` ${comment}` : ''}`
}
