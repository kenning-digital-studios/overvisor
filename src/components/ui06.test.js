// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-06: the node page's Pressure says "for this node" (the VM page keeps "for this guest"), the CPU title says CPUs
// on the node page and vCPU on the VM page, and the Updates line is the count only.
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { createElement as h } from 'react'
import { afterEach, beforeAll, describe, expect, it } from 'vitest'
import { UpdatesLine } from '../pages/Node'
import VmCharts from './VmCharts'

beforeAll(() => {
  globalThis.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} }
})
afterEach(cleanup)

// RRD points with no PSI fields: the pressure chart has no data.
const rrd = [1, 2, 3].map((i) => ({ time: 1_700_000_000 + i * 60, cpu: 0.1, maxcpu: 8, mem: 1e9, maxmem: 4e9 }))
const open = () => fireEvent.click(screen.getByTestId('pressure-toggle'))

describe('VmCharts subject', () => {
  for (const [props, subject] of [[{}, 'guest'], [{ subject: 'guest' }, 'guest'], [{ subject: 'node' }, 'node']]) {
    it(`${JSON.stringify(props)}: no PSI data says "for this ${subject}", in the line and in the chart`, () => {
      render(h(VmCharts, { rrd, compact: true, ...props }))
      expect(screen.getByTestId('pressure-toggle').textContent).toBe(`PressureNo pressure data for this ${subject}`)
      open()
      expect(screen.getByTestId('chart-pressure').textContent).toContain(`No pressure data for this ${subject}`)
      expect(document.body.textContent).not.toContain(subject === 'node' ? 'this guest' : 'this node')
    })
    it(`${JSON.stringify(props)}: empty RRD, the Pressure line says "for this ${subject}"`, () => {
      render(h(VmCharts, { rrd: [], compact: true, ...props }))
      expect(screen.getByTestId('pressure-toggle').textContent).toBe(`PressureNo pressure data for this ${subject}`)
    })
  }

  it('CPU title: vCPU for a guest, CPUs for a node', () => {
    render(h(VmCharts, { rrd, compact: true }))
    expect(screen.getByTestId('chart-cpu').querySelector('h3').textContent).toBe('CPU (8 vCPU)')
    cleanup()
    render(h(VmCharts, { rrd, compact: true, subject: 'node' }))
    expect(screen.getByTestId('chart-cpu').querySelector('h3').textContent).toBe('CPU (8 CPUs)')
    expect(document.body.textContent).not.toContain('vCPU')
    cleanup()
    render(h(VmCharts, { rrd: rrd.map((p) => ({ ...p, maxcpu: 1 })), compact: true, subject: 'node' }))
    expect(screen.getByTestId('chart-cpu').querySelector('h3').textContent).toBe('CPU (1 CPU)')
  })
})

describe('Updates line', () => {
  it('singular: the count only', () => {
    render(h(UpdatesLine, { count: 1 }))
    expect(screen.getByTestId('updates-line').textContent).toBe('1 package update pending')
  })
  it('plural: the count only', () => {
    render(h(UpdatesLine, { count: 12 }))
    expect(screen.getByTestId('updates-line').textContent).toBe('12 package updates pending')
  })
  it('zero is plural', () => {
    render(h(UpdatesLine, { count: 0 }))
    expect(screen.getByTestId('updates-line').textContent).toBe('0 package updates pending')
  })
})
