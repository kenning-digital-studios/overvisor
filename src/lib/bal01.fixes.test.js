// SPDX-License-Identifier: AGPL-3.0-or-later
// BAL-01 review fixes: F1's change set of the HA dialog, F5's untouched fields.
import { describe, expect, it } from 'vitest'
import { haChanges } from '../components/VmOps'
import { crsChanges, crsErrors, crsForm } from './balanceSettings'

const svc = { sid: 'vm:214', request_state: 'started', max_restart: 1, max_relocate: 1, failback: 1, 'auto-rebalance': 1, digest: 'f'.repeat(40) }
const form = { state: 'started', maxRestart: '1', maxRelocate: '1', failback: true, autoRebalance: true, comment: '' }

describe('F1: the HA dialog sends only what changed', () => {
  it('nothing changed: nothing to send', () => expect(haChanges(svc, form)).toEqual({}))
  it('one field each', () => {
    expect(haChanges(svc, { ...form, autoRebalance: false })).toEqual({ auto_rebalance: false })
    expect(haChanges(svc, { ...form, state: 'stopped' })).toEqual({ state: 'stopped' })
    expect(haChanges(svc, { ...form, maxRestart: '3' })).toEqual({ max_restart: 3 })
    expect(haChanges(svc, { ...form, failback: false })).toEqual({ failback: false })
    expect(haChanges({ ...svc, comment: 'x' }, { ...form, comment: '' })).toEqual({ comment: '' })  // clears it
  })
  it('an unset max_restart stays unset unless changed (Proxmox default 1)', () => {
    const { max_restart: _m, ...noMax } = svc
    expect(haChanges(noMax, form)).toEqual({})
  })
  it('the requested state the dialog started from is not re-sent', () => {
    expect(haChanges({ ...svc, request_state: 'stopped' }, { ...form, state: 'stopped', autoRebalance: false })).toEqual({ auto_rebalance: false })
  })
})

describe('F5: only fields the user changed are held to the form rules', () => {
  const v = (e) => ({ set: true, value: e, effective: e, text: String(e) })
  const crs = { digest: 'a'.repeat(64), values: { ha: v('dynamic'), 'ha-auto-rebalance': v(true), 'ha-auto-rebalance-threshold': v(12.25), 'ha-auto-rebalance-margin': v(10), 'ha-auto-rebalance-hold-duration': v(400) } }
  it('an untouched 12.25 or 400 passes; the same value retyped too; a changed value is checked', () => {
    const f = crsForm(crs)
    expect(crsErrors(f)).toEqual({})
    expect(crsErrors({ ...f, threshold: '12.250' })).toEqual({})
    expect(Object.keys(crsErrors({ ...f, threshold: '12.3' }))).toEqual([])
    expect(Object.keys(crsErrors({ ...f, threshold: '12.35' }))).toEqual(['threshold'])
    expect(Object.keys(crsErrors({ ...f, hold_duration: '401' }))).toEqual(['hold_duration'])
    expect(Object.keys(crsErrors({ ...f, threshold: '' }))).toEqual(['threshold'])
    expect(crsChanges(crs, { ...f, threshold: '12.250' })).toEqual({})
  })
})
