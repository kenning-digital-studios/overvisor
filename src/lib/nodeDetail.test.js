// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05 re-review R1: a node-detail part that is an error is "Not available (<error>)", never empty data; the Disks
// permission reason only for Proxmox's 403 ("PveForbidden").
import { describe, expect, it } from 'vitest'
import { disksHint, listState, notAvailableText, partError } from './nodeDetail'

describe('nodeDetail', () => {
  it('partError: only an object with a string error', () => {
    expect(partError({ error: 'Unreadable' })).toBe('Unreadable')
    for (const x of [null, undefined, [], [{ error: 'x' }], { error: 5 }, {}, 'Unreadable']) expect(partError(x)).toBeNull()
  })
  it('listState: error before loading; a list is data; anything else missing or loading', () => {
    expect(listState({ error: 'Unreadable' }, true)).toBe('error')
    expect(listState([], false)).toBe('data')
    expect(listState(undefined, true)).toBe('loading')
    expect(listState(undefined, false)).toBe('missing')
    expect(listState({ x: 1 }, false)).toBe('missing')
  })
  it('disksHint: only for a 403', () => {
    expect(disksHint('PveForbidden')).toBe('SMART needs Sys.Audit on /')
    for (const e of ['Unreadable', 'PveUnauthorized', 'PveUnreachable', 'PveHttpError', null]) expect(disksHint(e)).toBeNull()
  })
  it('notAvailableText', () => {
    expect(notAvailableText('Unreadable')).toBe('Not available (Unreadable).')
    expect(notAvailableText('PveForbidden', null, 'SMART needs Sys.Audit on /')).toBe('Not available (PveForbidden; SMART needs Sys.Audit on /).')
    expect(notAvailableText('PveUnreachable', 'Subscription')).toBe('Subscription not available (PveUnreachable).')
    expect(notAvailableText(null)).toBe('Not available.')
  })
})
