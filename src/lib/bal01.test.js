// SPDX-License-Identifier: AGPL-3.0-or-later
// BAL-01: the Balancing settings panel's logic (src/lib/balanceSettings.js) and the HA auto-rebalance reading.
import { describe, expect, it } from 'vitest'
import {
  crsBeforeAfter, crsChanges, crsErrors, crsForm, crsNotes, holdText, imbalanceText,
} from './balanceSettings'
import { autoRebalanceOf } from '../components/VmOps'

const v = (effective, set = true, value = effective) => ({ set, value: set ? value : null, effective, text: set ? String(value) : null })
// acme-lab: method not set
const CRS = {
  digest: 'a'.repeat(64), string: 'ha=dynamic,…', unknown: {},
  values: {
    ha: v('dynamic'), 'ha-auto-rebalance': v(true), 'ha-auto-rebalance-threshold': v(15), 'ha-auto-rebalance-margin': v(10),
    'ha-auto-rebalance-hold-duration': v(30), 'ha-auto-rebalance-method': v('bruteforce', false), 'ha-rebalance-on-start': v(true),
  },
}

describe('CRS form', () => {
  it('starts from what Proxmox uses now; an unset method is "default"', () => {
    expect(crsForm(CRS)).toEqual({ mode: 'dynamic', auto_rebalance: true, threshold: '15', margin: '10', hold_duration: '30', method: 'default', rebalance_on_start: true, start: { threshold: '15', margin: '10', hold_duration: '30' } })
    expect(crsForm({ values: {} }).mode).toBe('basic')
  })

  it('sends only what changed, numbers as numbers', () => {
    const f = { ...crsForm(CRS), threshold: '20.5', method: 'topsis' }
    expect(crsChanges(CRS, f)).toEqual({ threshold: 20.5, method: 'topsis' })
    expect(crsChanges(CRS, crsForm(CRS))).toEqual({})
    expect(crsChanges(CRS, { ...crsForm(CRS), threshold: '15.0' })).toEqual({})
    expect(crsChanges(CRS, { ...crsForm(CRS), auto_rebalance: false, mode: 'static' })).toEqual({ auto_rebalance: false, mode: 'static' })
  })

  it('refuses what the API refuses: ranges, one decimal, whole rounds', () => {
    const ok = crsForm(CRS)
    expect(crsErrors(ok)).toEqual({})
    expect(Object.keys(crsErrors({ ...ok, threshold: '101' }))).toEqual(['threshold'])
    expect(Object.keys(crsErrors({ ...ok, threshold: '-1' }))).toEqual(['threshold'])
    expect(Object.keys(crsErrors({ ...ok, margin: '1.25' }))).toEqual(['margin'])
    expect(Object.keys(crsErrors({ ...ok, margin: 'ten' }))).toEqual(['margin'])
    expect(Object.keys(crsErrors({ ...ok, hold_duration: '2.5' }))).toEqual(['hold_duration'])
    expect(Object.keys(crsErrors({ ...ok, hold_duration: '361' }))).toEqual(['hold_duration'])
    expect(crsErrors({ ...ok, threshold: '100', margin: '0', hold_duration: '360' })).toEqual({})
  })

  it('shows the inline notes: basic mode, threshold and margin both 0', () => {
    expect(crsNotes(crsForm(CRS))).toEqual([])
    expect(crsNotes({ ...crsForm(CRS), mode: 'basic' }).map((n) => n.code)).toEqual(['basic_no_balancer'])
    expect(crsNotes({ ...crsForm(CRS), threshold: '0', margin: '0' }).map((n) => n.code)).toEqual(['zero_threshold_margin'])
    expect(crsNotes({ ...crsForm(CRS), mode: 'basic', auto_rebalance: false })).toEqual([])
  })

  it('turns hold rounds into time', () => {
    expect(holdText(3)).toBe('≈ 30 s')
    expect(holdText(30)).toBe('≈ 5 min')
    expect(holdText(9)).toBe('≈ 1.5 min')
    expect(holdText('x')).toBe('')
  })

  it('puts the live imbalance next to the threshold', () => {
    const f = crsForm(CRS)
    expect(imbalanceText({ pct: 7.06 }, f)).toBe('7.1 % now, acts above 15 %')
    expect(imbalanceText({ pct: 17.2 }, f)).toBe('17.2 % now, above the 15 % threshold: Proxmox acts after 30 rounds above it')
    expect(imbalanceText({ pct: null }, f)).toBe('not reported now, acts above 15 %')
    expect(imbalanceText({ pct: 7 }, { ...f, auto_rebalance: false })).toBe('7 % now; automatic rebalancing is off')
    expect(imbalanceText({ pct: 7 }, { ...f, mode: 'basic' })).toBe('7 % now; basic mode does not rebalance')
  })

  it('lists before → after for the confirm dialog', () => {
    expect(crsBeforeAfter(CRS, { threshold: 20, method: 'default', auto_rebalance: false })).toEqual([
      { field: 'threshold', label: 'Threshold', before: '15 %', after: '20 %' },
      { field: 'method', label: 'Method', before: 'Proxmox default', after: 'Proxmox default' },
      { field: 'auto_rebalance', label: 'Automatic rebalancing', before: 'on', after: 'off' },
    ])
  })
})

// N1-01 §D: the rating parameters were removed with the rating (their tests with them).

describe('HA auto-rebalance', () => {
  it('defaults to "may be moved" and reads Proxmox 0/1 and the API boolean', () => {
    expect(autoRebalanceOf(undefined)).toBe(true)
    expect(autoRebalanceOf({})).toBe(true)
    expect(autoRebalanceOf({ 'auto-rebalance': 0 })).toBe(false)
    expect(autoRebalanceOf({ 'auto-rebalance': '0' })).toBe(false)
    expect(autoRebalanceOf({ 'auto-rebalance': 1 })).toBe(true)
    expect(autoRebalanceOf({ auto_rebalance: false })).toBe(false)
  })
})
