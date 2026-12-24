// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest'
import cases from './inputs.cases.json'
import { textProblem } from './inputs.js'
import { fakeKey } from './fakeKey.test-util.js'
import { ciuserProblem, nameserversProblem, searchdomainsProblem, sshKeyProblem, sshKeysProblem } from './inputs.js'

// The same cases are checked against api/app/inputs.py (api/tests/test_inputs.py).
describe('one rule for characters (PROV-01 review M1)', () => {
  for (const c of cases.cases) {
    it(c.name, () => {
      const p = textProblem(String.fromCodePoint(...c.cps), { multiline: c.multiline })
      if (c.refused == null) expect(p).toBeNull()
      else expect(p).toMatch(new RegExp(`^U\\+${c.refused.toString(16).toUpperCase().padStart(4, '0')} is not allowed`))
    })
  }
  it('an SSH key comment with a line separator is refused in the form', () => {
    expect(sshKeyProblem(fakeKey(3, 'x\u2028runcmd:'))).toMatch(/U\+2028 is not allowed/)
    expect(sshKeyProblem(fakeKey(3, 'x\u0085y'))).toMatch(/U\+0085/)
    expect(sshKeyProblem(fakeKey(3, "José's laptop"))).toMatch(/plain ASCII/) // VM-01's rule, the stricter
    expect(sshKeyProblem(fakeKey(3, 'admin@build1 (laptop) #1'))).toBeNull()
  })
})

// The same values the API refuses on both routes (api/tests/test_inputs.py).
describe('SSH keys and cloud-init values: one rule for deploy and the cloud-init edit', () => {
  it('keys: decode, the type inside matches, at most 8, none twice', () => {
    expect(sshKeyProblem('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFake0001')).toMatch(/does not decode|does not match/)
    expect(sshKeyProblem(fakeKey(9, '', 'ssh-rsa').replace('ssh-rsa', 'ssh-ed25519'))).toMatch(/does not match/)
    expect(sshKeysProblem(Array.from({ length: 9 }, (_, i) => fakeKey(i + 10)))).toMatch(/At most 8/)
    expect(sshKeysProblem([fakeKey(1), fakeKey(1, 'again')])).toMatch(/twice/)
    expect(sshKeysProblem([fakeKey(1), fakeKey(2, '', 'ssh-rsa')])).toBeNull()
  })
  it('user, DNS servers, search domains', () => {
    expect(ciuserProblem('Administrator')).toMatch(/lower case/)
    expect(ciuserProblem('deploy')).toBeNull()
    expect(nameserversProblem(['fe80::1%eth0'])).toMatch(/no scope ID/)
    expect(nameserversProblem(['1.1.1.1', '8.8.8.8', '9.9.9.9', '1.0.0.1'])).toMatch(/One to 3/)
    expect(nameserversProblem(['10.20.0.60', '2001:db8::1'])).toBeNull()
    expect(searchdomainsProblem('abcdefg'.split(''))).toMatch(/One to 6/)
    expect(searchdomainsProblem(['acme.example'])).toBeNull()
  })
})
