// SPDX-License-Identifier: AGPL-3.0-or-later
// BAL-01: regression test for its review.
import { describe, expect, it } from 'vitest'
import { crsChanges, crsErrors, crsForm } from './balanceSettings'

const v = (effective) => ({ set: true, value: effective, effective, text: String(effective) })
const crsWith = (over) => ({
  digest: 'a'.repeat(64), string: '', unknown: {},
  values: {
    ha: v('dynamic'), 'ha-auto-rebalance': v(true), 'ha-auto-rebalance-threshold': v(15), 'ha-auto-rebalance-margin': v(10),
    'ha-auto-rebalance-hold-duration': v(30), 'ha-auto-rebalance-method': { set: false, value: null, effective: 'bruteforce', text: null },
    'ha-rebalance-on-start': v(true), ...over,
  },
})

describe('BAL-01 review', () => {
  it('sends only the field the user changed (live value)', () => {
    const crs = crsWith({})
    expect(crsChanges(crs, { ...crsForm(crs), mode: 'static' })).toEqual({ mode: 'static' })
    expect(crsChanges(crs, { ...crsForm(crs), threshold: '15.0' })).toEqual({})
  })

  // Regression for review F5 (fixed). Proxmox accepts threshold 12.25 and hold duration 400 (apidoc: number 0–100; number ≥ 0, no maximum). The
  // form validates every field, touched or not, and disables "Save" on any error, so an admin cannot change the mode
  // (or anything else) while such a value is set. Only the fields being changed should be held to the form's rules.
  it('review F5: a schema-valid value the user did not touch does not block saving another field', () => {
    const crs = crsWith({ 'ha-auto-rebalance-threshold': v(12.25), 'ha-auto-rebalance-hold-duration': v(400) })
    const f = { ...crsForm(crs), mode: 'static' }
    expect(crsChanges(crs, f)).toEqual({ mode: 'static' })
    expect(crsErrors(f)).toEqual({})
  })
})
