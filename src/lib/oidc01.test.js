// SPDX-License-Identifier: AGPL-3.0-or-later
// OIDC-01: where "Sign out" goes.
import { expect, it } from 'vitest'
import { signOutHref } from './session'

it('the API\'s own address when it gives one, else oauth2-proxy\'s', () => {
  const link = '/api/v1/sign-out'
  expect(signOutHref({ user: 'a', sign_out: link })).toBe(link)
  for (const bad of [undefined, '', 'https://evil.example/', '//evil.example', '/oauth2/sign_out?rd=https://id.acme.example/x?y={id_token}', '/api/v1/sign-out?x', 'javascript:alert(1)']) {
    expect(signOutHref({ user: 'a', sign_out: bad })).toBe('/oauth2/sign_out')
  }
  expect(signOutHref(null)).toBe('/oauth2/sign_out')
})
